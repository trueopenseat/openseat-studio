//! Sessions as pods of a Kubernetes cluster (parts 35, 36 and 38).
//!
//! The Studio asks the cluster and writes pods, claims and Secrets in one
//! namespace. What keeps a session in its place is what the operator
//! installed there, and it is read back before a launch.
//!
//! One template makes the pods of both identity modes, and of the dry runs.

mod admission;
mod checks;
mod claims;
mod client;
mod compare;
mod directory;
mod fate;
mod logs;
mod network;
mod start;
mod status;
mod stop;
mod template;

#[cfg(all(test, feature = "test-support"))]
mod fake_api;

use crate::*;
use openseat_studio_types::config::{Backend, Endpoint, Kubernetes};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::kubernetes::evidence::NetworkEvidence;
use openseat_studio_types::kubernetes::homes::{HomeClaim, KeptHome, VolumeState};
use openseat_studio_types::time::Clock;
use std::time::{Duration, Instant};

/// What the server keeps for a backend of this kind, because the cluster
/// cannot tell it. A launch reads it anew each time.
pub trait StoredEvidence: Send + Sync + 'static {
    /// The newest record of the network test of a backend (KINS-04).
    fn newest<'a>(&'a self, backend: &'a str) -> BoxFuture<'a, Result<Option<NetworkEvidence>>>;

    /// The home claim that a person got on a backend, as it was seen last.
    fn home<'a>(
        &'a self,
        backend: &'a str,
        owner: UserId,
    ) -> BoxFuture<'a, Result<Option<KeptHome>>>;

    /// Keeps it.
    fn keep_home<'a>(
        &'a self,
        backend: &'a str,
        owner: UserId,
        home: KeptHome,
    ) -> BoxFuture<'a, Result<()>>;
}

/// Nothing was ever recorded.
pub struct NoEvidence;

impl StoredEvidence for NoEvidence {
    fn newest<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<NetworkEvidence>>> {
        Box::pin(async { Ok(None) })
    }

    fn home<'a>(&'a self, _: &'a str, _: UserId) -> BoxFuture<'a, Result<Option<KeptHome>>> {
        Box::pin(async { Ok(None) })
    }

    fn keep_home<'a>(&'a self, _: &'a str, _: UserId, _: KeptHome) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// What the cluster has now of what a record was made for. Both go into
/// [`NetworkEvidence::doubt`], and into a new record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkFacts {
    /// The uid of the session namespace, which tells this cluster from
    /// another. `None` where the Studio may not read the namespace.
    pub cluster_id: Option<String>,
    /// The version of the cluster.
    pub cluster_version: String,
    /// The digest of the network policies for the sessions.
    pub policy_digest: String,
    /// The names of those of them that are not the Studio's.
    pub foreign_policies: Vec<String>,
}

/// What a backend of this kind is made of.
pub struct Settings {
    /// Its entry in the configuration.
    pub backend: Backend,
    /// The keys of its kind.
    pub kubernetes: Kubernetes,
    /// The installation.
    pub installation: InstallationId,
    /// The records of the network test.
    pub evidence: Arc<dyn StoredEvidence>,
    /// The time.
    pub clock: Arc<dyn Clock>,
    /// Where the agents dial, for CHK-LIFE-03.
    pub endpoint: Option<Endpoint>,
    /// `identity.allocated_uid_max`, for the pod of the dry run.
    pub allocated_uid_max: u32,
}

/// The backend of the kind `kubernetes`.
pub struct KubernetesLauncher {
    settings: Settings,
    door: client::Door,
    /// What the last dry runs of directory mode found.
    boundary: admission::Newest,
    /// How long one step of a start may take.
    step: Duration,
}

/// What steps 7 and 8 get, each of them (KUBE-05). A start that waits for a
/// slow cluster until its own end would hold a stop up for as long.
const STEP: Duration = Duration::from_secs(30);

impl KubernetesLauncher {
    /// A backend. The cluster is asked when something is wanted of it.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            door: client::Door::default(),
            boundary: admission::Newest::default(),
            step: STEP,
        }
    }

    /// The name of the backend.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.settings.backend.name
    }

    /// Its keys.
    #[must_use]
    pub const fn config(&self) -> &Kubernetes {
        &self.settings.kubernetes
    }

    /// Runs one step of a start, until its own limit or that of the start. Of
    /// the two only the second one is the end of the start, so the first is
    /// told as a cluster that does not answer, which is asked again.
    async fn step<T>(
        &self,
        deadline: Instant,
        run: impl AsyncFnOnce(Instant) -> Result<T>,
    ) -> Result<T> {
        let end = deadline.min(Instant::now() + self.step);
        run(end).await.map_err(|error| {
            if end == deadline || !error.detail.contains_key("deadline") {
                return error;
            }
            let (name, step) = (self.name(), self.step.as_secs());
            let text =
                format!("The cluster of the backend {name} gave no answer for {step} seconds.");
            Error::new(ErrorCode::LauncherUnavailable, text).with("backend", name)
        })
    }

    /// What a record of the network test is held against.
    pub async fn network_facts(&self, deadline: Instant) -> Result<NetworkFacts> {
        network::facts(self, deadline).await
    }

    /// Submits the dry-run pods that show whether the admission boundary of
    /// directory mode holds, and keeps the outcome for the launches
    /// (KUBE-04). The server calls it when it becomes the active one and
    /// every ten minutes from then on. In allocated mode it does nothing.
    ///
    /// It takes one or two seconds where the boundary holds. Where it does
    /// not, it asks again for up to 90 seconds, so the deadline is two minutes
    /// or more. An error says that the cluster gave no answer; what was found
    /// is kept and logged.
    pub async fn probe_admission(&self, deadline: Instant) -> Result<()> {
        admission::probe(self, deadline).await
    }

    /// The supplementary groups that the owner mapping gives a user, for the
    /// route on which a sign-in brings the uid and no groups (SIGN-12). It is
    /// for directory mode alone. `identity.mapping_conflict` where the user
    /// has no entry.
    pub async fn mapped_groups(&self, owner: UserId, deadline: Instant) -> Result<Vec<u32>> {
        admission::mapped_groups(self, owner, deadline).await
    }

    /// The probes of `check` that ask the cluster, CHK-KUBE-01 to CHK-KUBE-06.
    /// Each has a deadline of its own and one result. [`Launcher::check`]
    /// gives the two of every backend, and none of these.
    pub async fn probe_cluster(&self) -> Vec<ProbeResult> {
        checks::cluster(self).await
    }

    /// Every home claim of this installation, for the cleanup of deleted
    /// users. [`Launcher::remove_home`] removes one of them.
    pub async fn home_claims(&self, deadline: Instant) -> Result<Vec<HomeClaim>> {
        claims::list(self, deadline).await
    }

    /// Whether a volume that a removed claim left is still there.
    pub async fn volume_state(&self, volume: &str, deadline: Instant) -> Result<VolumeState> {
        claims::volume_state(self, volume, deadline).await
    }
}

impl Launcher for KubernetesLauncher {
    fn kind(&self) -> BackendKind {
        BackendKind::Kubernetes
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        status::capabilities(self).await
    }

    async fn check(&self, deadline: Instant) -> Result<CheckReport> {
        checks::run(self, deadline).await
    }

    async fn validate(&self, request: LaunchRequest) -> Result<Validation> {
        start::validate(self, &request).await
    }

    async fn prepare_home(
        &self,
        owner: UserId,
        identity: PosixIdentity,
        home: HomeSpec,
        deadline: Instant,
    ) -> Result<HomeReady> {
        self.step(deadline, async |end| {
            claims::prepare(self, owner, &identity, &home, end).await
        })
        .await
    }

    async fn agent_bootstrap(
        &self,
        object: ObjectName,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<Delivered> {
        start::deliver(self, &object, &material, deadline).await
    }

    async fn start(
        &self,
        request: LaunchRequest,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<ObjectRef> {
        start::start(self, &request, &material, deadline).await
    }

    async fn stop(&self, object: ObjectRef, grace: Duration, deadline: Instant) -> Result<()> {
        object.require_nonce()?;
        stop::stop(self, &object, grace, deadline).await
    }

    async fn delete(&self, object: ObjectRef, deadline: Instant) -> Result<()> {
        object.require_nonce()?;
        stop::delete(self, &object, deadline).await
    }

    async fn list(&self, scope: ListScope) -> Result<Listing> {
        status::list(self, scope).await
    }

    async fn status(&self, object: ObjectRef) -> Result<ObjectStatus> {
        status::status(self, &object).await
    }

    async fn logs(&self, object: ObjectRef, query: LogQuery) -> Result<Box<dyn Source<LogChunk>>> {
        logs::logs(self, &object, &query).await
    }

    async fn events(&self, _: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>> {
        Ok(logs::events())
    }

    async fn remove_home(
        &self,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        deadline: Instant,
    ) -> Result<()> {
        authority.check(&identity)?;
        claims::remove(self, &authority, deadline).await
    }
}

#[cfg(all(test, feature = "test-support"))]
mod tests;
