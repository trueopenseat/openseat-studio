//! The root helper (part 30). It has a fixed list of operations, trusts no
//! field of a request and looks every account up itself.
//!
//! [`server`] speaks the protocol, [`Helper`] decides, [`accounts`] asks the
//! name service, [`files`] works in directories of other people, and
//! [`units`] speaks to systemd.

#![warn(missing_docs)]

pub mod accounts;
pub mod files;
pub mod server;
pub mod units;

use accounts::{Accounts, HostAccount};
use openseat_studio_types::agent::BootstrapFile;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::helper::{
    Bootstrap, CheckHost, DeleteSession, Ended, HomePrepared, HomeRemoved, HostFacts, ImagePull,
    Operation, PlaceBootstrap, Placed, Placement, Policy, Pong, Probe, PullImage, RemoveHome,
    SessionLogs, StartContainer, StartSession, Started, StatusAnswer, StopSession,
};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{
    BootstrapMaterial, ContainerMode, LogQuery, ObjectRef, ObjectStatus, deadline_passed,
};
use openseat_studio_types::{names, pamd};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::hash::Hash;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use units::containers::{ContainerSpec, Containers, Root};
use units::{UnitSpec, Units};

/// What a request holds while anything is done for it: its place among the
/// requests at once, and the object it works on.
#[derive(Default)]
struct Hold {
    _slot: Option<OwnedSemaphorePermit>,
    _object: Option<OwnedMutexGuard<()>>,
}

/// One lock for each thing that has work now.
#[derive(Default)]
struct Turns<K>(Mutex<HashMap<K, Weak<tokio::sync::Mutex<()>>>>);

impl<K: Eq + Hash> Turns<K> {
    async fn take(&self, key: K) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locks.retain(|_, lock| lock.strong_count() > 0);
            let known = locks.get(&key).and_then(Weak::upgrade);
            known.unwrap_or_else(|| {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(key, Arc::downgrade(&lock));
                lock
            })
        };
        lock.lock_owned().await
    }
}

/// The work in homes. A home can be on a file server that is dead, or on one
/// of the person that never answers, and a thread that hangs there cannot be
/// ended. So one account has one thread at a time, and all together have half
/// of the places: what needs no home goes on. A thread here holds nothing
/// else of its request.
struct Homes {
    people: Turns<u32>,
    places: Arc<Semaphore>,
    wait: Duration,
}

impl Homes {
    fn new(policy: &Policy) -> Self {
        let places = policy.max_concurrent as usize / 2;
        Self {
            people: Turns(Mutex::default()),
            places: Arc::new(Semaphore::new(places.clamp(1, Semaphore::MAX_PERMITS))),
            wait: Duration::from_millis(policy.deadline.millis()),
        }
    }

    async fn work<T: Send + 'static>(
        &self,
        uid: u32,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let enter = async {
            let turn = self.people.take(uid).await;
            (turn, self.places.clone().acquire_owned().await)
        };
        let place = tokio::time::timeout(self.wait, enter).await.map_err(|_| {
            tracing::error!(uid, "the work in homes does not end");
            Error::new(
                ErrorCode::LauncherUnavailable,
                "The home directory does not answer.",
            )
        })?;
        blocking(place, work).await
    }
}

/// Serves the operations under a policy.
pub struct Helper {
    policy: Policy,
    accounts: Arc<dyn Accounts>,
    units: Arc<dyn Units>,
    containers: Option<Arc<dyn Containers>>,
    runtime_root: PathBuf,
    /// Two requests about one object do not run at once.
    objects: Turns<ObjectName>,
    homes: Homes,
}

impl Helper {
    /// A helper over these parts.
    #[must_use]
    pub fn new(policy: Policy, accounts: Arc<dyn Accounts>, units: Arc<dyn Units>) -> Self {
        Self {
            homes: Homes::new(&policy),
            policy,
            accounts,
            units,
            containers: None,
            runtime_root: names::SESSION_RUNTIME_ROOT.into(),
            objects: Turns(Mutex::default()),
        }
    }

    /// With a runtime for containers.
    #[must_use]
    pub fn with_containers(mut self, containers: Arc<dyn Containers>) -> Self {
        self.containers = Some(containers);
        self
    }

    /// Another place for the runtime directories, which a test needs.
    #[must_use]
    pub fn with_runtime_root(mut self, root: PathBuf) -> Self {
        self.runtime_root = root;
        self
    }

    /// The policy.
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Does one operation and gives the members of the answer. The request
    /// was read and checked against its form; against the policy and the
    /// host it is checked here.
    ///
    /// The slot is given back when nothing works for the request any more,
    /// which can be after the answer.
    pub async fn answer(
        &self,
        operation: Operation,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<Value> {
        // The limit of the whole operation is held by the caller. What works
        // for it stops a little earlier, so that it can clean up.
        let time = operation.deadline();
        let limit = Instant::now() + time - Duration::from_secs(1).min(time / 4);
        let hold = Hold {
            _object: match object_of(&operation) {
                Some(name) => Some(self.objects.take(name).await),
                None => None,
            },
            _slot: slot,
        };
        let hold = Arc::new(hold);
        match operation {
            Operation::Ping(_) => members(&Pong {
                helper_version: env!("CARGO_PKG_VERSION").to_owned(),
            }),
            Operation::StartSession(o) => {
                members(&self.start(&*self.units, o, None, limit, &hold).await?)
            }
            Operation::StartContainer(o) => {
                let runtime = self.runtime(o.container_mode)?;
                let (o, container) = parts(o);
                let container = Some(container);
                members(&self.start(runtime, o, container, limit, &hold).await?)
            }
            Operation::PullImage(o) => members(&self.pull(o, limit).await?),
            Operation::StopSession(o) => members(&self.stop(&*self.units, o, limit).await?),
            Operation::StopContainer(o) => {
                let runtime = self.runtime(o.container_mode)?;
                let o = StopSession {
                    backend: o.backend,
                    generation: o.generation,
                    object_name: o.object_name,
                    nonce: o.nonce,
                    grace: o.grace,
                };
                members(&self.stop(runtime, o, limit).await?)
            }
            Operation::DeleteSession(o) => {
                members(&self.delete(&*self.units, o, limit, &hold).await?)
            }
            Operation::DeleteContainer(o) => {
                let runtime = self.runtime(o.container_mode)?;
                let o = DeleteSession {
                    backend: o.backend,
                    generation: o.generation,
                    object_name: o.object_name,
                    nonce: o.nonce,
                };
                members(&self.delete(runtime, o, limit, &hold).await?)
            }
            Operation::PlaceBootstrap(o) => members(&Placed {
                placement: self.place(o, &hold).await?,
            }),
            Operation::ListSessions(o) => {
                members(&self.units.list(o.backend, o.installation_id).await?)
            }
            Operation::ListContainers(o) => {
                let runtime = self.runtime(o.container_mode)?;
                members(&runtime.list(o.backend, o.installation_id).await?)
            }
            Operation::SessionStatus(o) => members(&StatusAnswer {
                status: self
                    .units
                    .status(reference(o.backend, o.object_name, o.nonce))
                    .await?,
            }),
            Operation::ContainerStatus(o) => members(&StatusAnswer {
                status: self
                    .runtime(o.container_mode)?
                    .status(reference(o.backend, o.object_name, o.nonce))
                    .await?,
            }),
            Operation::SessionLogs(o) => Self::logs(&*self.units, o).await,
            Operation::ContainerLogs(o) => {
                let runtime = self.runtime(o.container_mode)?;
                let o = SessionLogs {
                    backend: o.backend,
                    object_name: o.object_name,
                    nonce: o.nonce,
                    since: o.since,
                    tail: o.tail,
                    cursor: o.cursor,
                };
                Self::logs(runtime, o).await
            }
            Operation::PrepareHome(o) => {
                let account = self.account(&o.user_name, time).await?;
                accounts::admit(&account, &self.policy)?;
                members(&self.home(account.identity).await?)
            }
            Operation::RemoveHome(o) => members(&self.remove_home(o, limit).await?),
            Operation::Probe(o) => self.probe(o, limit).await,
            Operation::CheckHost(o) => members(&self.check_host(o, limit).await?),
        }
    }

    /// The runtime of containers. There is one mode of them: none runs as
    /// root on the host.
    fn runtime(&self, ContainerMode::Rootless: ContainerMode) -> Result<&dyn Containers> {
        self.containers.as_deref().ok_or_else(|| {
            Error::new(
                ErrorCode::LauncherUnavailable,
                "This helper runs no containers.",
            )
        })
    }

    async fn pull(&self, o: PullImage, limit: Instant) -> Result<ImagePull> {
        let runtime = self.runtime(o.container_mode)?;
        let time = limit.saturating_duration_since(Instant::now());
        let account = self.account(&o.user_name, time).await?;
        accounts::admit(&account, &self.policy)?;
        let ids = o.container_uid.zip(o.container_gid);
        runtime.pull(account.identity, o.image, ids, limit).await
    }

    fn runtime_dir(&self, object: &ObjectName) -> PathBuf {
        let dir = names::session_runtime_dir(object);
        dir.file_name()
            .map_or_else(|| dir.clone(), |name| self.runtime_root.join(name))
    }

    /// The account of a name. A lookup has a third of the time.
    async fn account(&self, name: &str, time: Duration) -> Result<HostAccount> {
        self.accounts
            .lookup(name, Instant::now() + time / 3)
            .await?
            .ok_or_else(accounts::no_account)
    }

    /// Looks an account up and goes through the whole order of refusals
    /// (HLPR-03). It changes nothing.
    async fn admitted(
        &self,
        name: &str,
        needs_shell: bool,
        time: Duration,
    ) -> Result<PosixIdentity> {
        let account = self.account(name, time).await?;
        accounts::admit(&account, &self.policy)?;
        let (identity, policy) = (account.identity, self.policy.clone());
        let work = self.homes.work(identity.uid, move || {
            files::check_home(&identity, &policy).map(|_| identity)
        });
        let identity = work.await?;
        if needs_shell {
            accounts::admit_shell(&identity)?;
        }
        Ok(identity)
    }

    async fn home(&self, owner: PosixIdentity) -> Result<HomePrepared> {
        let policy = self.policy.clone();
        let work = self
            .homes
            .work(owner.uid, move || files::prepare_home(&owner, &policy));
        let home = work.await?;
        if home.created {
            tracing::info!(
                audit = "helper.home_created",
                outcome = "success",
                uid = home.account.uid,
                user_name = home.account.name,
                "a home was created"
            );
        }
        Ok(home)
    }

    async fn start(
        &self,
        units: &(impl Units + ?Sized),
        o: StartSession,
        container: Option<ContainerSpec>,
        limit: Instant,
        hold: &Arc<Hold>,
    ) -> Result<Started> {
        let time = limit.saturating_duration_since(Instant::now());
        self.policy.admit(&o.profile)?;
        let identity = self.admitted(&o.user_name, o.needs_shell, time).await?;
        let account = identity.account();
        let dir = self.runtime_dir(&o.object_name);
        let spec = UnitSpec {
            backend: o.backend,
            object: o.object_name.clone(),
            identity: identity.clone(),
            resources: o.profile,
            labels: o.labels,
            network: o.network,
            runtime_dir: dir.clone(),
            start_mark: o.start_mark,
            container,
        };
        let material = bootstrap_file(o.bootstrap, o.session_id, o.generation);
        // An object that stands is found before anything is made for it.
        // Another one of the same name is a conflict and stays as it is.
        if let Some(object) = units.find(&spec).await? {
            let placed = blocking(hold.clone(), move || {
                files::place_bootstrap(&dir, &identity, &material)
            });
            return match placed.await? {
                Placement::Placed => Ok(Started { object, account }),
                Placement::Absent => Err(start_failed("the unit has no runtime directory")),
            };
        }
        self.home(identity.clone()).await?;
        let contained = spec.container.is_some();
        if contained {
            // Podman runs as the person and has to come to what it mounts.
            let owner = identity.clone();
            let way = move || files::check_way(&owner.home, &owner);
            self.homes.work(identity.uid, way).await?;
        }
        blocking(hold.clone(), {
            let dir = dir.clone();
            move || {
                files::make_runtime_dir(&dir, &identity)?;
                if contained {
                    files::make_inner_dir(&dir, names::XDG_DIR, &identity)?;
                }
                files::place_bootstrap(&dir, &identity, &material)
            }
        })
        .await?;
        let reference = |nonce| ObjectRef {
            backend: spec.backend.clone(),
            name: spec.object.clone(),
            nonce,
        };
        let any = reference(String::new());
        match units.start(spec, limit).await {
            Ok(object) => Ok(Started { object, account }),
            Err(error) => {
                // Nothing is left of a failed start, unless a unit still
                // uses the directory: then the delete removes both.
                if matches!(units.status(any).await, Ok(ObjectStatus::Absent)) {
                    let _ = blocking(hold.clone(), move || files::remove_runtime_dir(&dir)).await;
                }
                Err(error)
            }
        }
    }

    async fn stop(
        &self,
        units: &(impl Units + ?Sized),
        o: StopSession,
        limit: Instant,
    ) -> Result<Ended> {
        let object = ObjectRef {
            backend: o.backend,
            name: o.object_name,
            nonce: o.nonce,
        };
        let grace = Duration::from_millis(o.grace.millis());
        units.stop(object, grace, limit).await
    }

    async fn delete(
        &self,
        units: &(impl Units + ?Sized),
        o: DeleteSession,
        limit: Instant,
        hold: &Arc<Hold>,
    ) -> Result<Ended> {
        let dir = self.runtime_dir(&o.object_name);
        let object = ObjectRef {
            backend: o.backend,
            name: o.object_name,
            nonce: o.nonce,
        };
        let any = ObjectRef {
            nonce: String::new(),
            ..object.clone()
        };
        let ended = units.delete(object.clone(), limit).await?;
        // The directory is found by the name alone, so it goes only when no
        // unit has the name: another incarnation may be using it. A unit that
        // is not surely another one is the one that was to go.
        match units.status(any).await? {
            ObjectStatus::Absent => {
                blocking(hold.clone(), move || files::remove_runtime_dir(&dir)).await?;
            }
            ObjectStatus::Unknown { .. } => {
                return Err(Error::of(ErrorCode::LauncherStopFailed));
            }
            _ if units.status(object).await? != ObjectStatus::Absent => {
                return Err(Error::of(ErrorCode::LauncherStopFailed));
            }
            _ => tracing::warn!("a unit of the name stands after the delete of another one"),
        }
        Ok(ended)
    }

    async fn place(&self, o: PlaceBootstrap, hold: &Arc<Hold>) -> Result<Placement> {
        let dir = self.runtime_dir(&o.object_name);
        let any = ObjectRef {
            backend: o.backend,
            name: o.object_name,
            nonce: String::new(),
        };
        // The request does not say of which kind the session is.
        let mut status = self.units.status(any.clone()).await?;
        if let (ObjectStatus::Absent, Some(containers)) = (&status, &self.containers) {
            status = containers.status(any).await?;
        }
        match status {
            ObjectStatus::Absent => return Ok(Placement::Absent),
            ObjectStatus::Unknown { .. } => {
                return Err(start_failed("the state of the unit is not known"));
            }
            _ => {}
        }
        let material = bootstrap_file(o.bootstrap, o.session_id, o.generation);
        blocking(hold.clone(), move || {
            files::replace_bootstrap(&dir, &material)
        })
        .await
    }

    async fn logs(units: &(impl Units + ?Sized), o: SessionLogs) -> Result<Value> {
        let object = ObjectRef {
            backend: o.backend,
            name: o.object_name,
            nonce: o.nonce,
        };
        let query = LogQuery {
            since: o.since,
            tail: o.tail,
            follow: false,
        };
        members(&units.logs(object, query, o.cursor).await?)
    }

    async fn remove_home(&self, o: RemoveHome, limit: Instant) -> Result<HomeRemoved> {
        let refused = |why: &str| {
            // The line of the refusal itself comes with the answer.
            tracing::warn!(
                by = %o.authority.request_id,
                user_name = o.user_name,
                why,
                "a home was not removed"
            );
            Error::of(ErrorCode::AccessDenied).with("refused", "home_removal")
        };
        if !self.policy.allow_home_removal {
            return Err(refused("the policy has no allow_home_removal"));
        }
        let time = limit.saturating_duration_since(Instant::now());
        // Whether the account is locked or has expired says nothing here: a
        // person who left is the reason for the removal.
        let account = self.account(&o.user_name, time).await?.identity;
        accounts::admit_uid(&account, &self.policy)?;
        if (account.uid, account.name.as_str()) != (o.authority.uid, o.authority.name.as_str()) {
            return Err(refused("the authority names another account"));
        }
        let roots = self.policy.home_roots.clone();
        let uid = account.uid;
        let work = move || files::remove_home(&account, &roots, limit);
        let removed = self.homes.work(uid, work).await;
        match &removed {
            Ok(HomeRemoved { removed: true }) => tracing::info!(
                audit = "helper.home_removed",
                outcome = "success",
                by = %o.authority.request_id,
                uid,
                user_name = o.user_name,
                "a home was removed"
            ),
            Ok(HomeRemoved { removed: false }) => {}
            Err(error) if error.code == ErrorCode::AccessDenied => {
                return Err(refused("the home is not a directory of the account"));
            }
            Err(error) => tracing::error!(
                audit = "helper.home_removed",
                outcome = "failed",
                by = %o.authority.request_id,
                uid,
                user_name = o.user_name,
                reason = error.code.as_str(),
                "a home was not removed to its end"
            ),
        }
        removed
    }

    async fn probe(&self, o: Probe, limit: Instant) -> Result<Value> {
        self.policy.admit(&o.profile)?;
        let time = Duration::from_secs(20);
        let a = self.admitted(&o.canary_user_a, true, time).await?;
        let b = self.admitted(&o.canary_user_b, true, time).await?;
        if a.uid == b.uid {
            return Err(openseat_studio_types::helper::bad_request("canary_user_b"));
        }
        let answer = match o.container_mode {
            None => self.units.attempt(o, a, b, limit),
            Some(mode) => self.runtime(mode)?.attempt(o, a, b, limit),
        };
        members(&answer.await?)
    }

    /// Who has a user manager without a sign-in, and whether a person can
    /// get one without a password.
    async fn linger(&self, canary: Option<PosixIdentity>, limit: Instant) -> Value {
        const MOST: usize = 50;
        let Some(who) = canary else {
            return json!({ "accounts": [], "may": null });
        };
        let time = Duration::from_secs(2);
        let mut accounts = Vec::new();
        for name in units::linger::names(MOST) {
            // One that no session can have is no matter of the Studio.
            let account = self.account(&name, time).await;
            if account.is_ok_and(|a| accounts::admit_uid(&a.identity, &self.policy).is_ok()) {
                accounts.push(name);
            }
        }
        // Late, it must not cost what else is known.
        let limit = limit.checked_sub(Duration::from_secs(2)).unwrap_or(limit);
        let may = self.units.may_linger(who, limit).await;
        let may = may.inspect_err(|e| tracing::warn!(error = %e.message, "polkit was not asked"));
        json!({ "accounts": accounts, "may": may.ok() })
    }

    async fn check_host(&self, o: CheckHost, limit: Instant) -> Result<HostFacts> {
        let mut facts = match o.container_mode {
            None => self.units.facts().await?,
            Some(mode) => self.runtime(mode)?.facts().await?,
        };
        let mut say = |name: &str, value: Value| facts.facts.insert(name.to_owned(), value);
        let policy = &self.policy;
        say("min_uid", policy.min_uid.into());
        say("max_uid", policy.max_uid.into());
        say("create_missing_home", policy.create_missing_home.into());
        say("allow_home_removal", policy.allow_home_removal.into());
        // The two ranges are meant to be one (CHK-HOST-13). A file that
        // cannot be read gives no fact, which is not the same as no file.
        match std::fs::read_to_string(names::PAMD_CONFIG_FILE) {
            Ok(text) => {
                if let Ok(pamd) = pamd::Config::parse(&text) {
                    say("pamd_min_uid", pamd.min_uid.into());
                    say("pamd_max_uid", pamd.max_uid.into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                say("pamd_min_uid", Value::Null);
                say("pamd_max_uid", Value::Null);
            }
            Err(_) => {}
        }
        let roots = policy.home_roots.clone();
        // Under the number of root, which no person has.
        let roots = self.homes.work(0, move || {
            let facts = roots.iter().map(|root| files::root_facts(root));
            Ok(Value::Array(facts.collect()))
        });
        say("home_roots", roots.await?);
        let time = limit.saturating_duration_since(Instant::now());
        let mut canary = Vec::new();
        for (name, user) in [
            ("canary_user_a", o.canary_user_a),
            ("canary_user_b", o.canary_user_b),
        ] {
            let Some(user) = user else { continue };
            let account = match self.admitted(&user, true, time).await {
                Ok(identity) => {
                    let account = json!({"account": identity.account()});
                    canary.push(identity);
                    account
                }
                Err(error) => json!({"refused": error.code.as_str(), "detail": error.detail}),
            };
            say(name, account);
        }
        // Only `check` names the accounts. A launch asks this often, and
        // needs nothing of the people.
        let first = canary.first().cloned();
        let details = async {
            match o.container_mode.filter(|_| !canary.is_empty()) {
                Some(mode) => self.runtime(mode)?.details(canary, limit).await.map(Some),
                None => Ok(None),
            }
        };
        let (details, linger) = tokio::join!(details, self.linger(first, limit));
        facts
            .facts
            .extend(details?.into_iter().flat_map(|d| d.facts));
        facts.facts.insert(
            openseat_studio_types::helper::fact::LINGER.to_owned(),
            linger,
        );
        Ok(facts)
    }
}

const fn reference(backend: String, name: ObjectName, nonce: String) -> ObjectRef {
    ObjectRef {
        backend,
        name,
        nonce,
    }
}

/// The start of a container as the start of a session and what is more.
fn parts(o: StartContainer) -> (StartSession, ContainerSpec) {
    let container = ContainerSpec {
        root: Root::Image(o.image),
        ids: o.container_uid.zip(o.container_gid),
    };
    let session = StartSession {
        backend: o.backend,
        session_id: o.session_id,
        generation: o.generation,
        object_name: o.object_name,
        user_name: o.user_name,
        profile: o.profile,
        labels: o.labels,
        needs_shell: o.needs_shell,
        network: o.network,
        start_mark: o.start_mark,
        bootstrap: o.bootstrap,
    };
    (session, container)
}

/// The object whose requests take turns. The questions about an object do
/// not wait for what is done to it.
fn object_of(operation: &Operation) -> Option<ObjectName> {
    match operation {
        Operation::StartSession(o) => Some(o.object_name.clone()),
        Operation::StopSession(o) => Some(o.object_name.clone()),
        Operation::DeleteSession(o) => Some(o.object_name.clone()),
        Operation::StartContainer(o) => Some(o.object_name.clone()),
        Operation::StopContainer(o) => Some(o.object_name.clone()),
        Operation::DeleteContainer(o) => Some(o.object_name.clone()),
        Operation::PlaceBootstrap(o) => Some(o.object_name.clone()),
        _ => None,
    }
}

/// The error of an operation that did not end within its time.
#[must_use]
pub fn late(operation: &str) -> Error {
    deadline_passed(match operation {
        "start_session" | "start_container" | "place_bootstrap" | "prepare_home" => {
            ErrorCode::LauncherStartFailed
        }
        "stop_session" | "delete_session" | "stop_container" | "delete_container" => {
            ErrorCode::LauncherStopFailed
        }
        _ => ErrorCode::LauncherUnavailable,
    })
}

fn start_failed(why: &str) -> Error {
    tracing::error!(why, "a start failed");
    Error::of(ErrorCode::LauncherStartFailed)
}

fn bootstrap_file(b: Bootstrap, session_id: SessionId, generation: u32) -> BootstrapFile {
    BootstrapFile::from(&BootstrapMaterial {
        launch_token: b.launch_token,
        server_address: b.server_address,
        trust_anchor: b.trust_anchor,
        session_id,
        generation,
        handle: b.handle,
    })
}

fn members<A: Serialize>(answer: &A) -> Result<Value> {
    serde_json::to_value(answer).map_err(|_| Error::of(ErrorCode::InternalUnexpected))
}

/// Runs file work on a thread of its own, since it can take long. What is
/// held for it is given back when the thread ends.
async fn blocking<T: Send + 'static>(
    hold: impl Send + 'static,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let task = tokio::task::spawn_blocking(move || {
        let _hold = hold;
        work()
    });
    task.await
        .unwrap_or_else(|_| Err(Error::of(ErrorCode::InternalUnexpected)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn homes_that_hang_take_one_place_each_and_not_the_last_ones() {
        let homes = Arc::new(Homes::new(&Policy {
            max_concurrent: 4,
            deadline: openseat_studio_types::units::Duration::secs(1),
            ..Policy::default()
        }));
        let mut hanging = Vec::new();
        let mut hang = async |uid| {
            let (go_on, held) = std::sync::mpsc::channel::<()>();
            let (homes, (began, begins)) = (homes.clone(), tokio::sync::oneshot::channel());
            let task = tokio::spawn(async move {
                let work = homes.work(uid, move || {
                    let _ = began.send(());
                    let _ = held.recv();
                    Ok(())
                });
                work.await
            });
            begins.await.unwrap();
            hanging.push((go_on, task));
        };
        let refused = async |uid| {
            let answer = homes.work(uid, || Ok(())).await;
            assert_eq!(answer.unwrap_err().code, ErrorCode::LauncherUnavailable);
        };
        hang(1001).await;
        refused(1001).await;
        homes.work(1002, || Ok(())).await.unwrap();
        // A caller that goes away leaves its thread, which keeps the place.
        hang(1002).await;
        refused(1003).await;
        let (go_on, task) = hanging.remove(0);
        task.abort();
        refused(1001).await;
        drop(go_on);
        homes.work(1001, || Ok(())).await.unwrap();
        homes.work(1003, || Ok(())).await.unwrap();
    }
}
