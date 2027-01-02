//! The storage that deleted users left in a cluster (HOME-04). The cluster
//! is one in memory; what a real one does, the tests of the launcher show.

use super::*;
use crate::homes::{Candidate, Class, Clusters, Done, Report};
use openseat_studio_types::kubernetes::homes::{HomeClaim, VolumeState};
use openseat_studio_types::kubernetes::names::home_claim;
use openseat_studio_types::kubernetes::quantity::Quantity;
use openseat_studio_types::launcher::HomeRemovalAuthority;
use std::collections::BTreeSet;

const KEYS: &str = r#"
[server]
host = "studio.example.org"
[content]
domain = "sessions.example.net"
[agent]
url = "https://studio.example.org/api/v1/agent/connect"
trust_anchor = "/ca.pem"
[[backends]]
name = "k8s"
kind = "kubernetes"
default = true
session_namespace = "sessions"
agent_image = "registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;
const ALLOCATED: &str = "storage_class = \"fast\"\n";
const DIRECTORY: &str = "identity_mode = \"directory\"\nshared_home_claim = \"campus\"\n\
                         shared_home_servers = [\"10.9.9.9\"]\n";
const UID: u32 = 2_100_000_000;

/// How a removal goes.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Way {
    #[default]
    Well,
    /// The claim goes, and nobody hears of it.
    Lost,
    /// A pod came and holds it.
    Held,
}

#[derive(Default)]
struct State {
    claims: Vec<HomeClaim>,
    /// The volumes that are there, and none where nobody may look.
    volumes: Option<BTreeSet<String>>,
    is_down: bool,
    way: Way,
    /// The users of the removals that came.
    removals: Vec<UserId>,
    /// What the store had as the volume when the removal came.
    noted: Vec<Option<String>>,
}

#[derive(Clone)]
struct Cluster {
    state: Arc<Mutex<State>>,
    store: Arc<SqliteStore>,
}

impl Cluster {
    fn answers(&self, backend: &str) -> Result<()> {
        assert_eq!(backend, "k8s");
        if lock(&self.state).is_down {
            return Err(Error::of(ErrorCode::LauncherUnavailable));
        }
        Ok(())
    }
}

impl Clusters for Cluster {
    fn claims<'a>(&'a self, backend: &'a str, _: Instant) -> BoxFuture<'a, Result<Vec<HomeClaim>>> {
        Box::pin(async move {
            self.answers(backend)?;
            Ok(lock(&self.state).claims.clone())
        })
    }

    fn volume<'a>(
        &'a self,
        backend: &'a str,
        volume: &'a str,
        _: Instant,
    ) -> BoxFuture<'a, Result<VolumeState>> {
        Box::pin(async move {
            self.answers(backend)?;
            Ok(match &lock(&self.state).volumes {
                None => VolumeState::NotPermitted,
                Some(there) if there.contains(volume) => VolumeState::Present,
                Some(_) => VolumeState::Gone,
            })
        })
    }

    fn remove<'a>(
        &'a self,
        backend: &'a str,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        _: Instant,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.answers(backend)?;
            authority.check(&identity)?;
            let user = authority.owner();
            let row = self.store.deleted_user(user).await?.unwrap();
            let entry = row.home_cleanup.iter().find(|e| e.backend == backend);
            let noted = entry.and_then(|e| e.volume.clone());
            let mut state = lock(&self.state);
            state.removals.push(user);
            state.noted.push(noted);
            let way = state.way;
            if way == Way::Held {
                let text = "The claim is not gone: it is in use by s-late-g1.";
                return Err(Error::new(ErrorCode::StorageCleanupFailed, text));
            }
            state.claims.retain(|claim| claim.user != user);
            if way == Way::Lost {
                return Err(Error::of(ErrorCode::LauncherUnavailable));
            }
            Ok(())
        })
    }
}

fn claim(user: UserId, volume: Option<&str>) -> HomeClaim {
    HomeClaim {
        name: home_claim(user),
        user,
        volume: volume.map(str::to_owned),
        capacity: volume.and(Quantity::parse("10Gi")),
        pods: Vec::new(),
        is_terminating: false,
    }
}

/// A host and a cluster. Ana had a home on both and is deleted.
struct Both {
    homes: Homes,
    cluster: Cluster,
}

impl Both {
    async fn new() -> Self {
        Self::with(ALLOCATED).await
    }

    async fn with(mode: &str) -> Self {
        let keys = Config::parse(&format!("{KEYS}{mode}")).unwrap();
        let mut homes = Homes::tuned(1001, |config| config.backends.extend(keys.backends)).await;
        let cluster = Cluster {
            state: Arc::default(),
            store: homes.world.store.clone(),
        };
        homes.cleanup.clusters = Arc::new(cluster.clone());
        Self { homes, cluster }
    }

    /// Adds a user with a pin and a claim in the cluster.
    async fn person(&self, name: &str, uid: u32) -> UserId {
        let who = newcomer(name);
        let user = who.caller.user;
        self.homes.world.add(&who, uid).await;
        self.homes.pin_on("k8s", user, name, uid).await;
        let volume = format!("pvc-{name}");
        self.state().claims.push(claim(user, Some(&volume)));
        user
    }

    /// The same, deleted so long ago that the grace period is over.
    async fn gone(&self, name: &str) -> UserId {
        let user = self.person(name, UID).await;
        self.homes.delete(user).await;
        self.homes.world.clock.advance(GRACE);
        user
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.cluster.state)
    }

    async fn report(&self) -> Report {
        self.homes.cleanup.dry_run().await.unwrap()
    }

    async fn confirm(&self, report: &Report) -> Vec<Done> {
        let digest = report.digest().unwrap();
        let confirmed = self.homes.cleanup.confirmed(&digest).await.unwrap();
        self.homes.cleanup.remove(&confirmed).await.unwrap()
    }

    async fn entry(&self, user: UserId) -> HomeCleanup {
        let row = self.homes.world.store.deleted_user(user).await;
        let entries = row.unwrap().unwrap().home_cleanup.into_iter();
        let mut of_cluster = entries.filter(|e| e.backend == "k8s");
        of_cluster.next().unwrap()
    }

    /// The last event of a removal.
    async fn last(&self) -> AuditEvent {
        let kind = AuditKind::StorageCleanupRemoved;
        self.homes.world.events(kind).await.pop().unwrap()
    }
}

/// The one row of a user.
fn of(report: &Report, user: UserId) -> &Candidate {
    let mut rows = report.candidates.iter().filter(|c| c.user == user);
    let row = rows.next().unwrap();
    assert!(rows.next().is_none());
    row
}

fn result(done: &[Done], user: UserId) -> &Done {
    done.iter().find(|d| d.user == user).unwrap()
}

/// AT-STOR-04-1, NT-HOME-03b: one report has every backend, a claim in its
/// grace period stays, and that of a live user is no row at all.
#[tokio::test]
async fn at_stor_04_1_one_report_has_the_claims_too() {
    let both = Both::new().await;
    let user = both.person("cleo", UID).await;
    both.homes.delete(user).await;
    let live = both.person("dora", UID + 1).await;
    let report = both.report().await;
    assert_eq!(report.backends, ["local", "k8s"]);
    assert!(report.not_seen.is_empty());
    assert_eq!(report.candidates.len(), 2);
    assert!(report.candidates.iter().all(|c| c.user != live));
    let row = of(&report, user);
    assert_eq!(row.class, Some(Class::AllocatedClaim));
    assert_eq!(row.action, Action::NotYet);
    assert_eq!(row.uid, Some(UID));
    let name = format!("sessions/{}", home_claim(user));
    assert_eq!(row.object, Some(name));
    assert_eq!(row.volume.as_deref(), Some("pvc-cleo"));
    assert_eq!(
        (row.size.as_str(), row.size_bytes),
        ("10Gi", Some(10 << 30))
    );

    let done = both.confirm(&report).await;
    let code = Some(ErrorCode::StorageCleanupRefused);
    assert!(done.iter().all(|d| !d.removed && d.code == code));
    assert_eq!(both.state().removals, []);
    let reports = both.homes.told(AuditKind::StorageCleanupReported).await;
    assert!(reports[0].2.contains(r#""backend":"local,k8s""#));
    assert!(reports[0].2.contains(r#""candidates":2"#));
}

/// AT-STOR-04-3, AT-STOR-04-4: a claim goes in two steps, and its volume is
/// in the store before the first. Without the right to read volumes the word
/// of the operator ends it.
#[tokio::test]
async fn at_stor_04_3_a_claim_goes_and_its_volume_waits() {
    let both = Both::new().await;
    let user = both.gone("cleo").await;
    let live = both.person("dora", UID + 1).await;
    let report = both.report().await;
    assert_eq!(of(&report, user).action, Action::Remove);
    let done = both.confirm(&report).await;
    assert!(result(&done, user).removed);
    assert!(
        result(&done, user)
            .why
            .as_ref()
            .unwrap()
            .contains("pvc-cleo")
    );
    {
        let state = both.state();
        assert_eq!(state.removals, [user]);
        assert_eq!(state.noted, [Some("pvc-cleo".to_owned())]);
        assert!(state.claims.iter().any(|c| c.user == live));
    }
    let event = both.last().await;
    assert_eq!(event.outcome, Outcome::Success);
    assert_eq!(event.detail["candidate_class"], "allocated_claim");
    let name = format!("sessions/{}", home_claim(user));
    assert_eq!(event.detail["object"], name);
    assert_eq!(
        (&event.detail["uid"], &event.detail["size"]),
        (&UID.into(), &(10_u64 << 30).into())
    );
    assert!(
        !serde_json::to_string(&event.detail["object"])
            .unwrap()
            .contains("cleo")
    );

    let report = both.report().await;
    let row = of(&report, user);
    assert_eq!(row.class, Some(Class::ReleasedVolume));
    assert_eq!(row.action, Action::OperatorRemoves);
    assert_eq!(row.object.as_deref(), Some("pvc-cleo"));
    let done = both.confirm(&report).await;
    assert!(result(&done, user).removed);
    let event = both.last().await;
    assert_eq!(event.detail["candidate_class"], "released_volume");
    assert_eq!(event.detail["verified"], false);
    assert_eq!(both.entry(user).await.state, CleanupState::Complete);
    assert!(
        both.report()
            .await
            .candidates
            .iter()
            .all(|c| c.user != user)
    );
    assert_eq!(both.state().removals, [user]);
}

/// AT-STOR-04-4: where the Studio may read volumes, one that is there is
/// reported again, and the same report holds once it is gone.
#[tokio::test]
async fn at_stor_04_4_a_volume_that_is_there_is_reported_again() {
    let both = Both::new().await;
    let user = both.gone("cleo").await;
    both.state().volumes = Some(["pvc-cleo".to_owned()].into());
    both.confirm(&both.report().await).await;
    let report = both.report().await;
    let done = both.confirm(&report).await;
    let code = Some(ErrorCode::StorageCleanupRefused);
    assert_eq!(
        (result(&done, user).removed, result(&done, user).code),
        (false, code)
    );
    assert_eq!(both.last().await.outcome, Outcome::Denied);

    // A cluster that says nothing closes nothing either.
    both.state().is_down = true;
    let silent = both.homes.cleanup.remove(&report).await.unwrap();
    assert!(!result(&silent, user).removed);
    both.state().is_down = false;
    assert_eq!(both.entry(user).await.state, CleanupState::Pending);

    both.state().volumes = Some(BTreeSet::new());
    assert_eq!(both.report().await, report);
    assert!(result(&both.confirm(&report).await, user).removed);
    assert_eq!(both.last().await.detail["verified"], true);
    assert_eq!(both.entry(user).await.state, CleanupState::Complete);
}

/// AT-STOR-04-2, NT-HOME-03a: what can change between the report and the
/// removal. Nothing is asked of the cluster then.
#[tokio::test]
async fn at_stor_04_2_a_change_in_the_cluster_refuses_the_removal() {
    for change in [
        "a pod names the claim",
        "a session has not ended",
        "the claim has another volume",
        "the claim is gone",
        "the cluster does not answer",
        "the operator dismissed it",
    ] {
        let both = Both::new().await;
        let user = both.gone("cleo").await;
        let world = &both.homes.world;
        let report = both.report().await;
        let digest = report.digest().unwrap();
        assert_eq!(of(&report, user).action, Action::Remove, "{change}");
        match change {
            "a pod names the claim" => {
                both.state().claims[0].pods = vec!["s-x-g1".to_owned()];
            }
            "a session has not ended" => {
                let who = newcomer("erin");
                world.add(&who, 1009).await;
                let id = world.life.start(&who, request(), None, origin());
                let id = id.await.unwrap().id;
                sqlx::query("UPDATE sessions SET owner_id = ? WHERE id = ?")
                    .bind(user.to_string())
                    .bind(id.to_string())
                    .execute(&rows(world).await)
                    .await
                    .unwrap();
            }
            "the claim has another volume" => {
                both.state().claims[0].volume = Some("pvc-other".to_owned());
            }
            "the claim is gone" => both.state().claims.clear(),
            "the cluster does not answer" => both.state().is_down = true,
            _ => {
                let cleanup = &both.homes.cleanup;
                cleanup.dismiss(user, "k8s", &digest).await.unwrap();
            }
        }
        let code = Some(ErrorCode::StorageCleanupRefused);
        let error = both.homes.cleanup.confirmed(&digest).await.unwrap_err();
        assert_eq!(Some(error.code), code, "{change}");
        let done = both.homes.cleanup.remove(&report).await.unwrap();
        let one = result(&done, user);
        assert_eq!((one.removed, one.code), (false, code), "{change}");
        if change == "a pod names the claim" {
            assert!(one.why.as_ref().unwrap().contains("the pod s-x-g1"));
            let report = both.report().await;
            let pod = Reference::Pod("s-x-g1".to_owned());
            assert_eq!(of(&report, user).references, [pod]);
        }
        assert_eq!(both.state().removals, [], "{change}");
        let report = both.report().await;
        let mut rows = report.candidates.iter().filter(|c| c.user == user);
        // Another volume is another report, and that one can be confirmed.
        let is_new = change == "the claim has another volume";
        assert!(rows.all(|c| c.action.is_tried() == is_new), "{change}");
    }
}

/// A second view of the store.
async fn rows(world: &World) -> sqlx::SqlitePool {
    let file = world.dir.join("studio.db");
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(file);
    sqlx::SqlitePool::connect_with(options).await.unwrap()
}

/// AT-STOR-04-2: an older state was restored, and the store does not know
/// a person who is there. Nothing of the Studio removes that home.
#[tokio::test]
async fn at_stor_04_2_a_home_without_a_record_is_only_reported() {
    let both = Both::new().await;
    let kim = UserId::new();
    both.state().claims.push(claim(kim, Some("pvc-kim")));
    both.homes.world.clock.advance(GRACE);
    let report = both.report().await;
    let row = of(&report, kim);
    assert_eq!(row.class, Some(Class::NoDeletionRecord));
    assert_eq!(row.action, Action::ReportOnly);
    assert_eq!((row.deleted_at, row.grace_until), (None, None));
    let done = both.confirm(&report).await;
    let code = Some(ErrorCode::StorageCleanupRefused);
    assert_eq!(
        (result(&done, kim).removed, result(&done, kim).code),
        (false, code)
    );
    let event = both.last().await;
    assert_eq!(event.outcome, Outcome::Denied);
    assert_eq!(event.detail["candidate_class"], "no_deletion_record");
    assert_eq!(event.detail["user"], kim.to_string());
    assert!(!format!("{:?}", event.subject).contains(&kim.to_string()));
    let digest = both.report().await.digest().unwrap();
    let error = both.homes.cleanup.dismiss(kim, "k8s", &digest).await;
    assert_eq!(Some(error.unwrap_err().code), code);
    assert_eq!(both.state().removals, []);
}

/// A removal that is cut after the claim went. The volume is not lost.
#[tokio::test]
async fn a_removal_without_an_answer_leaves_the_volume_in_the_report() {
    let both = Both::new().await;
    let user = both.gone("cleo").await;
    both.state().way = Way::Lost;
    let done = both.confirm(&both.report().await).await;
    let code = Some(ErrorCode::StorageCleanupFailed);
    assert_eq!(
        (result(&done, user).removed, result(&done, user).code),
        (false, code)
    );
    assert_eq!(both.last().await.outcome, Outcome::Failed);
    let report = both.report().await;
    assert_eq!(of(&report, user).class, Some(Class::ReleasedVolume));
    assert_eq!(of(&report, user).object.as_deref(), Some("pvc-cleo"));
}

/// AT-STOR-04-2: a claim that a pod holds is a failure that names the pod, and
/// it is a candidate of the next report.
#[tokio::test]
async fn a_claim_that_is_held_stays_a_candidate() {
    let both = Both::new().await;
    let user = both.gone("cleo").await;
    both.state().way = Way::Held;
    let done = both.confirm(&both.report().await).await;
    let one = result(&done, user);
    assert_eq!(one.code, Some(ErrorCode::StorageCleanupFailed));
    assert!(one.why.as_ref().unwrap().contains("s-late-g1"));
    both.state().way = Way::Well;
    let report = both.report().await;
    assert_eq!(of(&report, user).class, Some(Class::AllocatedClaim));
    assert!(result(&both.confirm(&report).await, user).removed);
}

/// A claim without a volume leaves nothing behind.
#[tokio::test]
async fn a_claim_that_was_never_used_is_one_step() {
    let both = Both::new().await;
    let user = both.gone("cleo").await;
    both.state().claims[0] = claim(user, None);
    let report = both.report().await;
    assert!(of(&report, user).size.starts_with("unmeasured"));
    assert!(result(&both.confirm(&report).await, user).removed);
    assert_eq!(both.entry(user).await.state, CleanupState::Complete);
}

/// A claim of a deleted user of which the deletion knew nothing, because the
/// pin was cleared and the sessions were forgotten.
#[tokio::test]
async fn a_claim_that_the_deletion_did_not_know_of_is_found() {
    let both = Both::new().await;
    let who = newcomer("cleo");
    let user = who.caller.user;
    both.homes.world.add(&who, UID).await;
    both.homes.delete(user).await;
    both.state().claims.push(claim(user, Some("pvc-cleo")));
    let report = both.report().await;
    assert_eq!(of(&report, user).action, Action::NotYet);
    both.homes.world.clock.advance(GRACE);
    let report = both.report().await;
    assert_eq!(of(&report, user).action, Action::Remove);
    assert!(result(&both.confirm(&report).await, user).removed);
    assert_eq!(both.state().noted, [Some("pvc-cleo".to_owned())]);
    let report = both.report().await;
    assert_eq!(of(&report, user).class, Some(Class::ReleasedVolume));

    // Dismissed, the claim is not reported any more.
    let other = Both::new().await;
    let who = newcomer("cleo");
    let user = who.caller.user;
    other.homes.world.add(&who, UID).await;
    other.homes.delete(user).await;
    other.state().claims.push(claim(user, Some("pvc-cleo")));
    let digest = other.report().await.digest().unwrap();
    let cleanup = &other.homes.cleanup;
    cleanup.dismiss(user, "k8s", &digest).await.unwrap();
    let report = other.report().await;
    assert!(report.candidates.iter().all(|c| c.user != user));
    assert_eq!(other.state().removals, []);
}

/// A cluster that does not answer is named in the report, and the homes of
/// the host can still be removed.
#[tokio::test]
async fn a_silent_cluster_does_not_hide_itself() {
    let both = Both::new().await;
    let user = both.gone("cleo").await;
    both.state().is_down = true;
    let report = both.report().await;
    assert_eq!(report.not_seen, ["k8s"]);
    assert_eq!(of(&report, user).action, Action::Refuse);
    let done = both.confirm(&report).await;
    let ana = both.homes.world.ana.caller.user;
    assert!(result(&done, ana).removed && !result(&done, user).removed);
}

/// NT-HOME-03d, AT-STOR-04-4: the data on the shared storage stays, the event
/// says so, and only the dismissal ends the entry.
#[tokio::test]
async fn at_stor_04_4_a_directory_home_is_detached_and_reported() {
    let both = Both::with(DIRECTORY).await;
    let world = &both.homes.world;
    let who = newcomer("cleo");
    let user = who.caller.user;
    world.add(&who, 70_001).await;
    both.homes.pin_on("k8s", user, "cleo", 70_001).await;
    both.homes.account("cleo", 70_001);
    both.homes.delete(user).await;
    world.clock.advance(GRACE);
    // The account is still in the directory, or is another one.
    for uid in [70_001, 70_009] {
        both.homes.account("cleo", uid);
        assert_eq!(of(&both.report().await, user).action, Action::Refuse);
    }
    lock(&both.homes.host.0).remove("cleo");
    let report = both.report().await;
    let row = of(&report, user);
    assert_eq!(row.class, Some(Class::DirectoryHome));
    assert_eq!(row.action, Action::DetachAndReport);
    assert_eq!(row.object.as_deref(), Some("sessions/campus:/cleo"));
    // The name alone was asked for, and an account that got another name
    // still has the uid.
    assert!(row.why.as_ref().unwrap().contains("uid 70001"));
    let done = both.confirm(&report).await;
    let one = result(&done, user);
    assert!(!one.removed && !one.was_tried && one.code.is_none());
    let event = both.last().await;
    assert_eq!(event.outcome, Outcome::Success);
    assert_eq!(event.reason.as_deref(), Some("detach_and_report"));
    assert_eq!(event.detail["object"], "home");
    assert_eq!(both.entry(user).await.state, CleanupState::Pending);
    assert_eq!(both.state().removals, []);

    // A claim from before the backend changed its mode is not touched.
    both.state().claims.push(claim(user, Some("pvc-cleo")));
    let report = both.report().await;
    assert_eq!(of(&report, user).class, Some(Class::AllocatedClaim));
    assert_eq!(of(&report, user).action, Action::Refuse);
    both.state().claims.clear();

    let digest = both.report().await.digest().unwrap();
    let cleanup = &both.homes.cleanup;
    cleanup.dismiss(user, "k8s", &digest).await.unwrap();
    assert_eq!(both.entry(user).await.state, CleanupState::Complete);
}
