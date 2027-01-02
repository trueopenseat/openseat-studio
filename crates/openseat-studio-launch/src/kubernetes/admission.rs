//! The admission boundary of directory mode (KUBE-04) as the launches and
//! `check` see it: what is read each time, and what the last dry runs found.
//! [`super::directory`] has the judgement of each part.

use super::directory::boundary::{Expected, Standing, mapping, read};
use super::directory::dry_run::{LIMIT, Outcome, Run, Times};
use super::directory::pod;
use super::status::ProbePod;
use super::{KubernetesLauncher, client};
use crate::LaunchRequest;
use openseat_studio_types::config::Homes;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::time::Timestamp;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long the outcome of the dry runs counts.
const COUNTS: Duration = Duration::from_secs(15 * 60);
/// What step 6 of the refusal order may take.
const STEP: Duration = Duration::from_secs(10);

/// The newest outcome of the dry runs and its time. It is in memory only, so
/// a server that has just become the active one has none.
#[derive(Default)]
pub(super) struct Newest(Mutex<Option<(Timestamp, Vec<String>)>>);

impl Newest {
    fn lock(&self) -> MutexGuard<'_, Option<(Timestamp, Vec<String>)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, at: Timestamp, broken: Vec<String>) {
        *self.lock() = Some((at, broken));
    }

    fn is_none(&self) -> bool {
        self.lock().is_none()
    }

    /// Why the dry runs do not show that the boundary holds now.
    fn doubt(&self, now: Timestamp) -> Option<String> {
        match &*self.lock() {
            None => Some("no dry run has shown yet that the policy holds".into()),
            Some((_, broken)) if !broken.is_empty() => broken.first().cloned(),
            // A clock that went back must not make it count for longer.
            Some((at, _)) => (now.since(*at) > COUNTS || at.since(now) > COUNTS)
                .then(|| "the newest dry runs are more than 15 minutes old".into()),
        }
    }
}

/// What `check` says of the boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Boundary {
    /// Each fault. With one the boundary is broken, and every launch of the
    /// backend is refused.
    pub broken: Vec<String>,
    /// The holders of rights that are exempt.
    pub exempt: Vec<String>,
    /// Remarks, the limit of the mechanism among them.
    pub notes: Vec<String>,
}

fn expected(launcher: &KubernetesLauncher) -> Option<Expected<'_>> {
    let config = launcher.config();
    match &config.homes {
        Homes::Allocated { .. } => None,
        Homes::Directory {
            claim,
            operator_subjects,
            ..
        } => Some(Expected {
            namespace: &config.session_namespace,
            claim,
            operators: operator_subjects,
        }),
    }
}

async fn dry_runs(
    launcher: &KubernetesLauncher,
    client: &kube::Client,
    deadline: Instant,
) -> Result<Outcome> {
    let run = Run {
        client,
        config: launcher.config(),
        installation: launcher.settings.installation,
        times: Times::default(),
        deadline,
    };
    run.make().await
}

/// Submits the dry-run pods and keeps the outcome. An error is no outcome:
/// the cluster gave no answer, and the one from before counts until it is
/// too old.
pub(super) async fn probe(launcher: &KubernetesLauncher, deadline: Instant) -> Result<()> {
    if launcher.config().identity_mode() == IdentityMode::Allocated {
        return Ok(());
    }
    let client = client::connect(launcher, deadline).await?;
    let outcome = dry_runs(launcher, &client, deadline).await?;
    keep(launcher, outcome.broken);
    Ok(())
}

fn keep(launcher: &KubernetesLauncher, broken: Vec<String>) {
    for what in &broken {
        tracing::error!(
            code = ErrorCode::KubernetesAdmissionBoundaryBroken.as_str(),
            backend = launcher.name(),
            what,
            "the admission boundary does not hold"
        );
    }
    let now = launcher.settings.clock.now();
    launcher.boundary.keep(now, broken);
}

/// Reads and tries the whole boundary for CHK-KUBE-05 and keeps nothing.
/// `None` in allocated mode, which has none. A boundary that holds takes one
/// or two seconds; one that does not takes up to 90 more, because a fault
/// counts only when it is there again.
pub(super) async fn examine(
    launcher: &KubernetesLauncher,
    deadline: Instant,
) -> Result<Option<Boundary>> {
    let Some(expected) = expected(launcher) else {
        return Ok(None);
    };
    let client = client::connect(launcher, deadline).await?;
    let standing = read(&client, expected, deadline.min(Instant::now() + STEP)).await?;
    // Where the objects are not in place the pods could show nothing new.
    let tried = if standing.is_installed {
        dry_runs(launcher, &client, deadline).await?
    } else {
        Outcome::default()
    };
    Ok(Some(report(standing, tried)))
}

fn report(standing: Standing, tried: Outcome) -> Boundary {
    let mut out = Boundary {
        broken: standing.broken,
        exempt: standing.holders.exempt,
        notes: tried.notes,
    };
    out.broken.extend(tried.broken);
    out.notes.push(LIMIT.to_owned());
    out
}

/// Whether the boundary is shown to hold, for the protections that rest on
/// it. In allocated mode none does.
pub(super) async fn holds(launcher: &KubernetesLauncher, deadline: Instant) -> Result<bool> {
    let Some(expected) = expected(launcher) else {
        return Ok(true);
    };
    let client = client::connect(launcher, deadline).await?;
    if !read(&client, expected, deadline).await?.broken.is_empty() {
        return Ok(false);
    }
    if launcher.boundary.is_none() {
        // The command `check` is a program of its own, and the server asks
        // before its first run too. One that fails may need more time than
        // there is, and then nothing was shown.
        let tried = dry_runs(launcher, &client, deadline).await;
        return Ok(tried.is_ok_and(|t| t.broken.is_empty()));
    }
    let now = launcher.settings.clock.now();
    Ok(launcher.boundary.doubt(now).is_none())
}

/// The correct pod of the first user of the mapping, or why there is none.
pub(super) async fn correct_pod(
    launcher: &KubernetesLauncher,
    deadline: Instant,
) -> Result<ProbePod> {
    let client = client::connect(launcher, deadline).await?;
    let config = launcher.config();
    let mapping = match mapping(&client, &config.session_namespace, deadline).await? {
        Ok(mapping) => mapping,
        Err(why) => return Ok(Err(why)),
    };
    let Some(first) = mapping.people().next() else {
        return Ok(Err(
            "the owner mapping has no user of whom a pod could be tried".into(),
        ));
    };
    pod::probe(config, launcher.settings.installation, &first).map(Ok)
}

/// Step 6 of the refusal order, which allocated mode does not have:
/// `launcher.protection_missing` or `identity.mapping_conflict` where the
/// boundary does not hold for this person now.
pub(super) async fn require(
    launcher: &KubernetesLauncher,
    request: &LaunchRequest,
    deadline: Instant,
) -> Result<()> {
    let Some(expected) = expected(launcher) else {
        return Ok(());
    };
    let deadline = deadline.min(Instant::now() + STEP);
    let client = client::connect(launcher, deadline).await?;
    let standing = read(&client, expected, deadline).await?;
    let now = launcher.settings.clock.now();
    judge(launcher.name(), &standing, &launcher.boundary, now, request)
}

fn judge(
    backend: &str,
    standing: &Standing,
    newest: &Newest,
    now: Timestamp,
    request: &LaunchRequest,
) -> Result<()> {
    let doubt = standing.broken.first().cloned();
    if let Some(what) = doubt.or_else(|| newest.doubt(now)) {
        return Err(broken(backend, &what));
    }
    match &standing.mapping {
        Some(mapping) => mapping.judge(request.owner, &request.identity),
        None => Err(broken(backend, "the owner mapping was not read")),
    }
}

/// The person who starts a session reads this, so it names no holder and no
/// object. The log and `check` do.
fn broken(backend: &str, what: &str) -> Error {
    tracing::warn!(
        backend,
        what,
        "a launch was refused at the admission boundary"
    );
    Error::new(
        ErrorCode::LauncherProtectionMissing,
        format!(
            "The admission boundary of the backend {backend} is not shown to hold, so no session starts there. Its operator sees the cause with `openseat-studio check --probe-external`."
        ),
    )
    .with("backend", backend)
    .with("protection", "admission_boundary")
}

/// The groups of a user whose sign-in gives the uid and the name alone.
pub(super) async fn mapped_groups(
    launcher: &KubernetesLauncher,
    owner: UserId,
    deadline: Instant,
) -> Result<Vec<u32>> {
    let client = client::connect(launcher, deadline).await?;
    let namespace = &launcher.config().session_namespace;
    match mapping(&client, namespace, deadline).await? {
        Ok(mapping) => mapping.groups(owner),
        Err(what) => Err(broken(launcher.name(), &what)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::directory::tests::{Cluster, NAMESPACE, config, request, soon, user};
    use super::*;

    fn at(minutes: u64) -> Timestamp {
        Timestamp::from_millis(1_800_000_000_000).plus(Duration::from_secs(60 * minutes))
    }

    async fn standing(cluster: &Cluster) -> Standing {
        let expected = Expected {
            namespace: NAMESPACE,
            claim: "homes",
            operators: &[],
        };
        read(&cluster.client(), expected, soon()).await.unwrap()
    }

    fn passed() -> Newest {
        let newest = Newest::default();
        newest.keep(at(0), Vec::new());
        newest
    }

    /// Step 6 with a boundary that holds.
    #[tokio::test]
    async fn a_launch_passes_where_the_boundary_holds_and_the_entry_fits() {
        let good = standing(&Cluster::good()).await;
        let request = request();
        assert_eq!(judge("k8s-dir", &good, &passed(), at(15), &request), Ok(()));
    }

    /// AT-IDEN-07-4: no outcome, an old one, a bad one, a broken object.
    #[tokio::test]
    async fn at_iden_07_4_a_boundary_that_is_not_shown_refuses_the_launch() {
        let good = standing(&Cluster::good()).await;
        let failed = Newest::default();
        failed.keep(at(0), vec!["a pod with uid 0 was admitted".into()]);
        let cluster = Cluster::good();
        cluster.fail(
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/openseat-studio-directory-identity",
            404,
        );
        let open = standing(&cluster).await;
        for (standing, newest, now) in [
            (&good, &Newest::default(), at(0)),
            (&good, &passed(), at(16)),
            (&good, &failed, at(1)),
            (&open, &passed(), at(1)),
        ] {
            let error = judge("k8s-dir", standing, newest, now, &request()).unwrap_err();
            assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
            assert_eq!(error.detail["backend"], "k8s-dir");
        }
        // The clock went back by a day.
        let newest = Newest::default();
        newest.keep(at(24 * 60), Vec::new());
        assert!(newest.doubt(at(0)).is_some());
    }

    /// AT-IDEN-07-6.
    #[tokio::test]
    async fn at_iden_07_6_somebody_else_than_the_mapping_says_is_refused() {
        let good = standing(&Cluster::good()).await;
        let changes: [fn(&mut LaunchRequest); 4] = [
            |r| r.owner = user(3),
            |r| r.owner = user(2),
            |r| r.identity.uid = 1002,
            |r| r.identity.groups.push(5),
        ];
        for change in changes {
            let mut request = request();
            change(&mut request);
            let error = judge("k8s-dir", &good, &passed(), at(1), &request).unwrap_err();
            assert_eq!(error.code, ErrorCode::IdentityMappingConflict);
        }
    }

    /// AT-IDEN-07-5: the limit is always said.
    #[tokio::test]
    async fn at_iden_07_5_the_report_says_what_the_boundary_is_not() {
        let cluster = Cluster::good();
        let good = standing(&cluster).await;
        let run = Run {
            client: &cluster.client(),
            config: &config(),
            installation: request().labels.installation_id,
            times: Times::default(),
            deadline: soon(),
        };
        let report = report(good, run.make().await.unwrap());
        assert!(report.broken.is_empty());
        assert!(report.exempt.iter().any(|e| e.contains("system:masters")));
        assert!(report.notes.iter().any(|n| n.contains("was admitted")));
        let limit = report.notes.last().unwrap();
        assert!(limit.contains("does not show that an owner was authenticated"));
    }
}
