//! The cleanup of the homes of deleted users (HOME-04). The bad cases stand
//! before the good one: a home that goes by mistake does not come back.

mod cluster;
mod containers;

use super::*;
use crate::homes::{Action, Cleanup, Reference};
use openseat_studio_store::model::{CleanupState, HomeCleanup, IdentityPin};
use openseat_studio_store::repo::Pins as _;
use openseat_studio_types::audit::Actor;
use openseat_studio_types::identity::{IdentitySource, LookupAnswer};
use std::collections::BTreeMap;

const DAY: u64 = 24 * 3600;
const GRACE: Duration = Duration::from_secs(30 * DAY);

/// The accounts that the host has now.
#[derive(Clone, Default)]
struct Host(Arc<Mutex<HashMap<String, PosixIdentity>>>);

impl Lookup for Host {
    fn lookup(&self, name: String) -> BoxFuture<'_, Result<Resolution>> {
        let found = lock(&self.0).get(&name).cloned();
        let answer = found.map_or(LookupAnswer::NotFound, LookupAnswer::Found);
        let local = true;
        Box::pin(async move { Ok(Resolution { answer, local }) })
    }
}

struct Homes {
    world: World,
    host: Host,
    cleanup: Cleanup,
}

impl Homes {
    /// Ana, who was deleted, and Ben, who is there. Both have a home.
    async fn new() -> Self {
        Self::tuned(1001, |_| {}).await
    }

    /// The same on a host whose backend has this kind.
    async fn of_kind(kind: BackendKind, uid: u32) -> Self {
        Self::tuned(uid, |config| config.backends[0].kind = kind).await
    }

    /// The same with this uid of Ana and another configuration.
    async fn tuned(uid: u32, tune: impl FnOnce(&mut Config)) -> Self {
        let world = World::tuned("[retention]\ndeleted_user_name = \"30d\"\n", |c| {
            c.auth.login_name_is_account = true;
            tune(c);
        })
        .await;
        let host = Host::default();
        let cleanup = cleanup(&world, &host, true).await;
        let homes = Self {
            world,
            host,
            cleanup,
        };
        for (name, uid) in [("ana", uid), ("ben", 1003)] {
            homes.account(name, uid);
            homes.world.host.write_home(&home(name), "work");
        }
        let ana = homes.world.ana.caller.user;
        homes.pin(ana, "ana", uid).await;
        homes.delete(ana).await;
        homes
    }

    fn account(&self, name: &str, uid: u32) {
        lock(&self.host.0).insert(name.to_owned(), account(name, uid));
    }

    async fn pin(&self, user: UserId, name: &str, uid: u32) {
        self.pin_on("local", user, name, uid).await;
    }

    async fn pin_on(&self, backend: &str, user: UserId, name: &str, uid: u32) {
        let pin = IdentityPin {
            user_id: user,
            backend: backend.to_owned(),
            account: account(name, uid).account(),
            source: IdentitySource::Host,
            pinned_at: self.world.now(),
        };
        let store = &self.world.store;
        store
            .pin_identity(pin, vec![], self.world.now())
            .await
            .unwrap();
    }

    async fn delete(&self, user: UserId) {
        let store = &self.world.store;
        store
            .delete_user(
                user,
                Actor::ANONYMOUS,
                GRACE.into(),
                None,
                vec![],
                self.world.now(),
            )
            .await
            .unwrap();
    }

    async fn entry(&self) -> HomeCleanup {
        let ana = self.world.ana.caller.user;
        let row = self.world.store.deleted_user(ana).await.unwrap().unwrap();
        row.home_cleanup[0].clone()
    }

    fn is_there(&self, name: &str) -> bool {
        self.world.host.home(&home(name)).is_some()
    }

    /// The result, the reason and the whole detail of the events of a kind.
    async fn told(&self, kind: AuditKind) -> Vec<(Outcome, Option<String>, String)> {
        let events = self.world.events(kind).await.into_iter();
        events
            .map(|e| {
                assert_eq!(e.actor, Actor::ANONYMOUS);
                assert_eq!(e.detail["via"], "command");
                let detail = serde_json::to_string(&e.detail).unwrap();
                (e.outcome, e.reason, detail)
            })
            .collect()
    }
}

async fn cleanup(world: &World, host: &Host, allowed: bool) -> Cleanup {
    let installation = world.store.installation_id().await.unwrap();
    let mut backends = Backends::default();
    let launcher = world.host.launcher("local", installation);
    backends.insert("local", Arc::new(launcher));
    Cleanup::over(
        world.config.clone(),
        world.store.clone(),
        world.clock.clone(),
        Arc::new(host.clone()),
        backends,
        BTreeMap::from([("local".to_owned(), allowed)]),
    )
}

fn home(name: &str) -> PathBuf {
    PathBuf::from(format!("/home/{name}"))
}

/// Another user of the Studio, who signs in as this account.
fn newcomer(name: &str) -> Admitted {
    admitted(name, false)
}

/// AT-STOR-04-1, AT-STOR-04-2: everything that can change between the report
/// and the removal. Neither the digest nor a report that was confirmed just
/// before the change removes anything then.
#[tokio::test]
async fn at_stor_04_2_a_change_after_the_report_refuses_the_removal() {
    for change in [
        "the account is another one of the same name",
        "the account is gone",
        "the account has another home",
        "a new user signs in with the account",
        "a new user has the account",
        "another deleted user had the account a short time ago",
        "a session runs as the account",
        "the operator dismissed it",
        "the name was forgotten",
    ] {
        let homes = Homes::new().await;
        let world = &homes.world;
        world.clock.advance(GRACE);
        let report = homes.cleanup.dry_run().await.unwrap();
        let digest = report.digest().unwrap();
        assert_eq!(report.candidates[0].action, Action::Remove, "{change}");
        assert_eq!(homes.cleanup.confirmed(&digest).await.unwrap(), report);

        let user = newcomer("other");
        match change {
            "the account is another one of the same name" => homes.account("ana", 1009),
            "the account is gone" => drop(lock(&homes.host.0).remove("ana")),
            "the account has another home" => {
                let mut moved = account("ana", 1001);
                moved.home = home("ben");
                lock(&homes.host.0).insert("ana".to_owned(), moved);
            }
            "a new user signs in with the account" => world.add(&newcomer("ana"), 1001).await,
            "a new user has the account" => {
                world.add(&user, 1001).await;
                homes.pin(user.caller.user, "ana", 1001).await;
            }
            "another deleted user had the account a short time ago" => {
                world.add(&user, 1001).await;
                homes.pin(user.caller.user, "ana", 1001).await;
                homes.delete(user.caller.user).await;
            }
            "a session runs as the account" => {
                world.add(&user, 1001).await;
                lock(&world.accounts).insert(user.caller.user, account("ana", 1001));
                let session = world.life.start(&user, request(), None, origin());
                world.drive(session.await.unwrap().id).await;
            }
            "the operator dismissed it" => {
                let ana = world.ana.caller.user;
                homes.cleanup.dismiss(ana, "local", &digest).await.unwrap();
            }
            _ => {
                // The retention of the name is as long as the grace period.
                world.life.clean_up().await.unwrap();
            }
        }

        let refused = ErrorCode::StorageCleanupRefused;
        let error = homes.cleanup.confirmed(&digest).await.unwrap_err();
        assert_eq!(error.code, refused, "{change}");
        let done = homes.cleanup.remove(&report).await.unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(
            (done[0].removed, done[0].code),
            (false, Some(refused)),
            "{change}"
        );
        assert!(homes.is_there("ana") && homes.is_there("ben"), "{change}");
        assert_eq!(world.count("remove_home"), 0, "{change}");
        let told = homes.told(AuditKind::StorageCleanupRemoved).await;
        let denied = told.iter().filter(|(outcome, reason, _)| {
            *outcome == Outcome::Denied && reason.as_deref() == Some("storage.cleanup_refused")
        });
        assert_eq!(denied.count(), 2, "{change}: {told:?}");

        // Only the helper can tell whose directory another home is.
        if change == "the account has another home" {
            continue;
        }
        // A new report has no home to remove either.
        let report = homes.cleanup.dry_run().await.unwrap();
        assert!(
            report.candidates.iter().all(|c| !c.action.is_tried()),
            "{change}"
        );
    }
}

/// AT-STOR-04-1: the report removes nothing, and neither does its
/// confirmation inside the grace period.
#[tokio::test]
async fn at_stor_04_1_nothing_goes_in_the_grace_period() {
    let homes = Homes::new().await;
    let world = &homes.world;
    world.clock.advance(GRACE - seconds(1));
    let report = homes.cleanup.dry_run().await.unwrap();
    let row = &report.candidates[0];
    assert_eq!(row.action, Action::NotYet);
    assert_eq!(row.grace_until, Some(world.now().plus(seconds(1))));
    assert_eq!(
        (row.uid, row.object.as_ref()),
        (Some(1001), Some(&"/home/ana".to_owned()))
    );
    let told = homes.told(AuditKind::StorageCleanupReported).await;
    assert_eq!((told.len(), told[0].0), (1, Outcome::Success));
    assert!(told[0].2.contains(r#""candidates":1"#), "{}", told[0].2);

    let digest = report.digest().unwrap();
    let confirmed = homes.cleanup.confirmed(&digest).await.unwrap();
    // The grace ends between the confirmation and the removal: the report
    // that was read did not say that it goes.
    world.clock.advance(seconds(1));
    let done = homes.cleanup.remove(&confirmed).await.unwrap();
    assert_eq!(done[0].code, Some(ErrorCode::StorageCleanupRefused));
    assert!(homes.is_there("ana"));
    assert_eq!(world.count("remove_home"), 0);

    // Passes of the reconciliation, and the cleanup of the store, take no home.
    world.passes(seconds(120)).await;
    world.life.clean_up().await.unwrap();
    assert!(homes.is_there("ana"));
    assert_eq!(world.count("remove_home"), 0);
}

/// A user who was deleted while a session runs: the home stays until the
/// session has stopped.
#[tokio::test]
async fn a_session_that_does_not_stop_holds_the_home() {
    let homes = Homes::new().await;
    let world = &homes.world;
    let user = newcomer("cleo");
    world.add(&user, 1004).await;
    homes.account("cleo", 1004);
    homes.pin(user.caller.user, "cleo", 1004).await;
    world.host.write_home(&home("cleo"), "work");
    let id = world.life.start(&user, request(), None, origin());
    let id = id.await.unwrap().id;
    world.drive(id).await;
    world.ready(id).await;
    homes.delete(user.caller.user).await;
    world.clock.advance(GRACE);
    let find = async || {
        let report = homes.cleanup.dry_run().await.unwrap();
        let mut rows = report.candidates.into_iter();
        rows.find(|c| c.user == user.caller.user).unwrap()
    };
    let row = find().await;
    assert_eq!(row.action, Action::Refuse);
    assert_eq!(row.references, [Reference::Session(id.to_string())]);
    assert_eq!(row.last_session.unwrap().ended_at, None);
    // The end of the session was late by weeks. That it failed is no proof
    // that nothing of it runs.
    let session = world.drive(id).await;
    assert_eq!(session.state, SessionState::Failed);
    assert_eq!(find().await.action, Action::Refuse);
    // An administrator deletes it.
    let life = &world.life;
    life.delete(&world.adm, session, origin()).await.unwrap();
    assert_eq!(world.drive(id).await.state, SessionState::Deleted);
    let row = find().await;
    assert_eq!(row.action, Action::Remove);
    assert!(row.last_session.unwrap().ended_at.is_some());
}

/// AT-STOR-04-3: exactly the confirmed home goes, the events say so without
/// the name of the user, and the digest works once.
#[tokio::test]
async fn at_stor_04_3_a_confirmed_home_goes_once() {
    let homes = Homes::new().await;
    let world = &homes.world;
    world.clock.advance(GRACE);
    let report = homes.cleanup.dry_run().await.unwrap();
    let digest = report.digest().unwrap();
    assert_eq!(digest.len(), 7 + 64);
    // The same state, the same digest, from another run of the command.
    let again = cleanup(world, &homes.host, true).await;
    assert_eq!(again.dry_run().await.unwrap().digest().unwrap(), digest);

    let wrong = format!("sha256:{}", "0".repeat(64));
    assert!(homes.cleanup.confirmed(&wrong).await.is_err());
    assert!(homes.is_there("ana"));

    let confirmed = homes.cleanup.confirmed(&digest).await.unwrap();
    let done = homes.cleanup.remove(&confirmed).await.unwrap();
    assert!(done[0].removed);
    assert!(!homes.is_there("ana") && homes.is_there("ben"));
    let helper = homes.told(AuditKind::HelperHomeRemoved).await;
    assert_eq!((helper.len(), helper[0].0), (1, Outcome::Success));
    let removed = homes.told(AuditKind::StorageCleanupRemoved).await;
    assert_eq!(removed.last().unwrap().0, Outcome::Success);
    for (_, _, detail) in helper.iter().chain(&removed) {
        assert!(
            !detail.contains("ana") && !detail.contains("/home"),
            "{detail}"
        );
    }
    let detail = &removed.last().unwrap().2;
    assert!(detail.contains(r#""object":"home""#) && detail.contains(r#""uid":1001"#));

    let ana = world.ana.caller.user;
    let row = world.store.deleted_user(ana).await.unwrap().unwrap();
    assert_eq!(row.home_cleanup_state, "complete");
    // The home of somebody who came later under the same path.
    world.host.write_home(&home("ana"), "new");
    assert!(homes.cleanup.confirmed(&digest).await.is_err());
    let done = homes.cleanup.remove(&confirmed).await.unwrap();
    assert!(!done[0].removed && homes.is_there("ana"));
    assert!(homes.cleanup.dry_run().await.unwrap().candidates.is_empty());
}

/// A removal that ends half way is a failure, the entry stays open, and the
/// same report can be confirmed again. The other homes go all the same.
#[tokio::test]
async fn a_removal_that_failed_is_tried_again() {
    let homes = Homes::new().await;
    let world = &homes.world;
    let user = newcomer("cleo");
    world.add(&user, 1004).await;
    homes.account("cleo", 1004);
    homes.pin(user.caller.user, "cleo", 1004).await;
    world.host.write_home(&home("cleo"), "work");
    homes.delete(user.caller.user).await;
    world.clock.advance(GRACE);
    let late = ErrorCode::LauncherUnavailable;
    world.host.fail("remove_home", late, Some(1));

    let report = homes.cleanup.dry_run().await.unwrap();
    let digest = report.digest().unwrap();
    let confirmed = homes.cleanup.confirmed(&digest).await.unwrap();
    let done = homes.cleanup.remove(&confirmed).await.unwrap();
    assert_eq!(done[0].code, Some(ErrorCode::StorageCleanupFailed));
    assert!(!done[0].removed && done[1].removed);
    assert!(homes.is_there("ana") && !homes.is_there("cleo"));
    let told = homes.told(AuditKind::StorageCleanupRemoved).await;
    assert_eq!(told[0].0, Outcome::Failed);
    assert_eq!(told[0].1.as_deref(), Some("storage.cleanup_failed"));
    let told = homes.told(AuditKind::HelperHomeRemoved).await;
    assert_eq!(told[0].1.as_deref(), Some("launcher.unavailable"));
    assert_eq!(homes.entry().await.state, CleanupState::Pending);

    let digest = homes.cleanup.dry_run().await.unwrap().digest().unwrap();
    let confirmed = homes.cleanup.confirmed(&digest).await.unwrap();
    assert!(homes.cleanup.remove(&confirmed).await.unwrap()[0].removed);
    assert!(!homes.is_there("ana") && homes.is_there("ben"));
}

/// AT-STOR-04-4, AT-IDEN-02-8: the helper has the last word. Where its policy
/// allows no removal the report says so before, and the refusal is recorded.
#[tokio::test]
async fn at_stor_04_4_the_helper_refuses_where_its_policy_does() {
    let homes = Homes::new().await;
    let world = &homes.world;
    let closed = cleanup(world, &homes.host, false).await;
    world.clock.advance(GRACE);
    let report = closed.dry_run().await.unwrap();
    assert_eq!(report.candidates[0].action, Action::HelperRefuses);
    let denied = ErrorCode::AccessDenied;
    world.host.fail("remove_home", denied, Some(1));
    let confirmed = closed.confirmed(&report.digest().unwrap()).await.unwrap();
    let done = closed.remove(&confirmed).await.unwrap();
    assert_eq!(done[0].code, Some(ErrorCode::StorageCleanupRefused));
    assert!(done[0].why.as_ref().unwrap().contains("access.denied"));
    assert!(homes.is_there("ana"));
    let told = homes.told(AuditKind::HelperHomeRemovalRefused).await;
    assert_eq!((told.len(), told[0].0), (1, Outcome::Denied));
    let told = homes.told(AuditKind::StorageCleanupRemoved).await;
    assert_eq!((told.len(), told[0].0), (1, Outcome::Denied));

    // The operator allows it, which makes another report.
    let digest = report.digest().unwrap();
    assert!(homes.cleanup.confirmed(&digest).await.is_err());
    let digest = homes.cleanup.dry_run().await.unwrap().digest().unwrap();
    let confirmed = homes.cleanup.confirmed(&digest).await.unwrap();
    assert!(homes.cleanup.remove(&confirmed).await.unwrap()[0].removed);
}

/// DL-288: an entry is closed against the report and no data goes.
#[tokio::test]
async fn an_entry_is_dismissed_and_its_home_stays() {
    let homes = Homes::new().await;
    let ana = homes.world.ana.caller.user;
    lock(&homes.host.0).clear();
    let report = homes.cleanup.dry_run().await.unwrap();
    assert_eq!(report.candidates[0].action, Action::Refuse);
    let digest = report.digest().unwrap();
    for (user, backend, digest) in [
        (UserId::new(), "local", digest.as_str()),
        (ana, "other", digest.as_str()),
        (ana, "local", "sha256:0"),
    ] {
        let error = homes.cleanup.dismiss(user, backend, digest).await;
        assert_eq!(error.unwrap_err().code, ErrorCode::StorageCleanupRefused);
    }
    homes.cleanup.dismiss(ana, "local", &digest).await.unwrap();
    assert_eq!(homes.entry().await.state, CleanupState::Complete);
    assert!(homes.is_there("ana"));
    let told = homes.told(AuditKind::StorageCleanupRemoved).await;
    let last = told.last().unwrap();
    assert_eq!(
        (last.0, last.1.as_deref()),
        (Outcome::Success, Some("dismissed"))
    );
    assert!(homes.cleanup.dry_run().await.unwrap().candidates.is_empty());
}
