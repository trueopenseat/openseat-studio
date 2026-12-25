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
    Bootstrap, CheckHost, DeleteSession, Ended, HomePrepared, HomeRemoved, HostFacts, Operation,
    PlaceBootstrap, Placed, Placement, Policy, Pong, Probe, RemoveHome, SessionLogs, StartSession,
    Started, StatusAnswer, StopSession,
};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{
    BootstrapMaterial, LogQuery, ObjectRef, ObjectStatus, deadline_passed,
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
use units::{UnitSpec, Units};

/// What a request holds while anything is done for it: its place among the
/// requests at once, and the object it works on.
#[derive(Default)]
struct Hold {
    _slot: Option<OwnedSemaphorePermit>,
    _object: Option<OwnedMutexGuard<()>>,
}

/// One lock for each thing that has work now.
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
            runtime_root: names::SESSION_RUNTIME_ROOT.into(),
            objects: Turns(Mutex::default()),
        }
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
            Operation::StartSession(o) => members(&self.start(o, limit, &hold).await?),
            Operation::StopSession(o) => members(&self.stop(o, limit).await?),
            Operation::DeleteSession(o) => members(&self.delete(o, limit, &hold).await?),
            Operation::PlaceBootstrap(o) => members(&Placed {
                placement: self.place(o, &hold).await?,
            }),
            Operation::ListSessions(o) => {
                members(&self.units.list(o.backend, o.installation_id).await?)
            }
            Operation::SessionStatus(o) => members(&StatusAnswer {
                status: self
                    .units
                    .status(ObjectRef {
                        backend: o.backend,
                        name: o.object_name,
                        nonce: o.nonce,
                    })
                    .await?,
            }),
            Operation::SessionLogs(o) => self.logs(o).await,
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

    async fn start(&self, o: StartSession, limit: Instant, hold: &Arc<Hold>) -> Result<Started> {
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
        };
        let material = bootstrap_file(o.bootstrap, o.session_id, o.generation);
        // An object that stands is found before anything is made for it.
        // Another one of the same name is a conflict and stays as it is.
        if let Some(object) = self.units.find(&spec).await? {
            let placed = blocking(hold.clone(), move || {
                files::place_bootstrap(&dir, &identity, &material)
            });
            return match placed.await? {
                Placement::Placed => Ok(Started { object, account }),
                Placement::Absent => Err(start_failed("the unit has no runtime directory")),
            };
        }
        self.home(identity.clone()).await?;
        blocking(hold.clone(), {
            let dir = dir.clone();
            move || {
                files::make_runtime_dir(&dir, &identity)?;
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
        match self.units.start(spec, limit).await {
            Ok(object) => Ok(Started { object, account }),
            Err(error) => {
                // Nothing is left of a failed start, unless a unit still
                // uses the directory: then the delete removes both.
                if matches!(self.units.status(any).await, Ok(ObjectStatus::Absent)) {
                    let _ = blocking(hold.clone(), move || files::remove_runtime_dir(&dir)).await;
                }
                Err(error)
            }
        }
    }

    async fn stop(&self, o: StopSession, limit: Instant) -> Result<Ended> {
        let object = ObjectRef {
            backend: o.backend,
            name: o.object_name,
            nonce: o.nonce,
        };
        let grace = Duration::from_millis(o.grace.millis());
        self.units.stop(object, grace, limit).await
    }

    async fn delete(&self, o: DeleteSession, limit: Instant, hold: &Arc<Hold>) -> Result<Ended> {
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
        let ended = self.units.delete(object, limit).await?;
        // The directory is found by the name alone, so it goes only when no
        // unit has the name: another incarnation may be using it.
        match self.units.status(any).await? {
            ObjectStatus::Absent => {
                blocking(hold.clone(), move || files::remove_runtime_dir(&dir)).await?;
            }
            ObjectStatus::Unknown { .. } => {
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
        match self.units.status(any).await? {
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

    async fn logs(&self, o: SessionLogs) -> Result<Value> {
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
        members(&self.units.logs(object, query, o.cursor).await?)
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
        members(&self.units.attempt(o, a, b, limit).await?)
    }

    async fn check_host(&self, o: CheckHost, limit: Instant) -> Result<HostFacts> {
        let mut facts = self.units.facts().await?;
        let mut say = |name: &str, value: Value| facts.facts.insert(name.to_owned(), value);
        let policy = &self.policy;
        say("min_uid", policy.min_uid.into());
        say("max_uid", policy.max_uid.into());
        say("create_missing_home", policy.create_missing_home.into());
        say("allow_home_removal", policy.allow_home_removal.into());
        say(
            "allow_rootful_containers",
            policy.allow_rootful_containers.into(),
        );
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
        for (name, user) in [
            ("canary_user_a", o.canary_user_a),
            ("canary_user_b", o.canary_user_b),
        ] {
            let Some(user) = user else { continue };
            let account = match self.admitted(&user, true, time).await {
                Ok(identity) => json!({"account": identity.account()}),
                Err(error) => json!({"refused": error.code.as_str(), "detail": error.detail}),
            };
            say(name, account);
        }
        Ok(facts)
    }
}

/// The object whose requests take turns. The questions about an object do
/// not wait for what is done to it.
fn object_of(operation: &Operation) -> Option<ObjectName> {
    match operation {
        Operation::StartSession(o) => Some(o.object_name.clone()),
        Operation::StopSession(o) => Some(o.object_name.clone()),
        Operation::DeleteSession(o) => Some(o.object_name.clone()),
        Operation::PlaceBootstrap(o) => Some(o.object_name.clone()),
        _ => None,
    }
}

/// The error of an operation that did not end within its time.
#[must_use]
pub fn late(operation: &str) -> Error {
    deadline_passed(match operation {
        "start_session" | "place_bootstrap" | "prepare_home" => ErrorCode::LauncherStartFailed,
        "stop_session" | "delete_session" => ErrorCode::LauncherStopFailed,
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
