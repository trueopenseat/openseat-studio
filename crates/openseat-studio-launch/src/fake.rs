//! A launcher over a host in memory (LCON-06). It runs no process; tests
//! script what the host does and read what the launcher was asked.

use crate::*;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::session_type::host_local_state;
use openseat_studio_types::time::{Clock, FakeClock, Timestamp};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How a listing fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListingMode {
    /// It holds what was found, with `complete` false.
    Partial,
    /// It is `launcher.unavailable`.
    Error,
}

/// One call that the launcher got.
#[derive(Clone, Debug)]
pub struct Record {
    /// The order of arrival, from 1.
    pub seq: u64,
    /// The time of the clock.
    pub at: Timestamp,
    /// The operation.
    pub operation: &'static str,
    /// The input, without the launch token.
    pub arguments: Value,
    /// What the store probe of the test gave before the host changed.
    pub store: Value,
    /// `ok`, or the code of the failure.
    pub result: Option<&'static str>,
}

#[derive(Clone, Debug)]
struct Object {
    nonce: String,
    labels: Labels,
    created_at: Timestamp,
    /// `None` until the first poll after a start: then it runs.
    status: Option<ObjectStatus>,
    lines: Vec<String>,
}

type Probe = Box<dyn Fn() -> Value + Send + Sync>;

struct State {
    objects: BTreeMap<ObjectName, Object>,
    created: u64,
    protections: BTreeMap<Protection, ProtectionState>,
    violated: BTreeSet<Protection>,
    homes: BTreeMap<PathBuf, BTreeSet<String>>,
    delivered: BTreeMap<ObjectName, u32>,
    events: Vec<LauncherEvent>,
    failures: BTreeMap<&'static str, (ErrorCode, Option<u32>)>,
    incomplete: Option<(Timestamp, Timestamp, ListingMode)>,
    records: Vec<Record>,
    probe: Option<Probe>,
}

/// The host. It outlives every launcher that is built on it.
#[derive(Clone)]
pub struct FakeHost {
    clock: Arc<FakeClock>,
    state: Arc<Mutex<State>>,
}

impl FakeHost {
    /// A host whose nine protections are all `tested`.
    #[must_use]
    pub fn new(clock: Arc<FakeClock>) -> Self {
        let shown = ProtectionState {
            established: Established::Tested,
            evidence: "fake attempt".into(),
            detail: String::new(),
        };
        let state = State {
            objects: BTreeMap::new(),
            created: 0,
            protections: Protection::ALL
                .iter()
                .map(|p| (*p, shown.clone()))
                .collect(),
            violated: BTreeSet::new(),
            homes: BTreeMap::new(),
            delivered: BTreeMap::new(),
            events: Vec::new(),
            failures: BTreeMap::new(),
            incomplete: None,
            records: Vec::new(),
            probe: None,
        };
        Self {
            clock,
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// A launcher over the host.
    #[must_use]
    pub fn launcher(&self, backend: &str, installation: InstallationId) -> FakeLauncher {
        FakeLauncher {
            host: self.clone(),
            backend: backend.to_owned(),
            installation,
        }
    }

    /// The clock of the host, which the lifecycle reads too.
    #[must_use]
    pub fn clock(&self) -> Arc<FakeClock> {
        self.clock.clone()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reports a protection in this state from now on.
    pub fn claim(
        &self,
        protection: Protection,
        established: Established,
        evidence: &str,
        detail: &str,
    ) {
        let state = ProtectionState {
            established,
            evidence: evidence.into(),
            detail: detail.into(),
        };
        self.state().protections.insert(protection, state);
    }

    /// Lets the attempt against a protection succeed, whatever is claimed.
    pub fn violate(&self, protection: Protection) {
        self.state().violated.insert(protection);
    }

    /// Whether the attempt against a protection is held off.
    #[must_use]
    pub fn holds(&self, protection: Protection) -> bool {
        !self.state().violated.contains(&protection)
    }

    /// Ends the process of an object by itself.
    pub fn exit(&self, name: &ObjectName, code: i32) {
        let at = self.clock.now();
        self.set_status(
            name,
            ObjectStatus::Exited {
                at,
                code: Some(code),
                signal: None,
            },
        );
        self.script_events(name, &[LauncherEventKind::Exited]);
    }

    /// Gives an object this status.
    pub fn set_status(&self, name: &ObjectName, status: ObjectStatus) {
        if let Some(object) = self.state().objects.get_mut(name) {
            object.status = Some(status);
        }
    }

    /// Takes an object away without a call.
    pub fn vanish(&self, name: &ObjectName) {
        self.state().objects.remove(name);
    }

    /// Lets every listing between two times fail.
    pub fn incomplete_listing(&self, from: Timestamp, to: Timestamp, mode: ListingMode) {
        self.state().incomplete = Some((from, to, mode));
    }

    /// Lets the next calls of an operation fail, or every call.
    pub fn fail(&self, operation: &'static str, code: ErrorCode, times: Option<u32>) {
        self.state().failures.insert(operation, (code, times));
    }

    /// Lets an operation work again.
    pub fn heal(&self, operation: &'static str) {
        self.state().failures.remove(operation);
    }

    /// Sets the output of an object.
    pub fn log_lines(&self, name: &ObjectName, lines: &[&str]) {
        if let Some(object) = self.state().objects.get_mut(name) {
            object.lines = lines.iter().map(|&l| l.to_owned()).collect();
        }
    }

    /// Lets the host report events about an object.
    pub fn script_events(&self, name: &ObjectName, kinds: &[LauncherEventKind]) {
        let at = self.clock.now();
        let mut state = self.state();
        let nonce = state
            .objects
            .get(name)
            .map_or_else(String::new, |o| o.nonce.clone());
        for kind in kinds {
            let cursor = (state.events.len() + 1).to_string();
            state.events.push(LauncherEvent {
                at,
                object: ObjectRef {
                    backend: String::new(),
                    name: name.clone(),
                    nonce: nonce.clone(),
                },
                kind: *kind,
                detail: String::new(),
                cursor,
            });
        }
    }

    /// Puts an object there that no start made: of another installation, or
    /// older than an intent.
    pub fn plant(&self, name: &ObjectName, labels: Labels, created_at: Timestamp) -> String {
        let mut state = self.state();
        state.created += 1;
        let nonce = format!("fake-{}", state.created);
        let object = Object {
            nonce: nonce.clone(),
            labels,
            created_at,
            status: Some(ObjectStatus::Running { since: created_at }),
            lines: Vec::new(),
        };
        state.objects.insert(name.clone(), object);
        nonce
    }

    /// Writes a file into a home.
    pub fn write_home(&self, home: &std::path::Path, file: &str) {
        self.state()
            .homes
            .entry(home.to_owned())
            .or_default()
            .insert(file.to_owned());
    }

    /// The files of a home, or `None` where there is no home.
    #[must_use]
    pub fn home(&self, home: &std::path::Path) -> Option<BTreeSet<String>> {
        self.state().homes.get(home).cloned()
    }

    /// The generation whose material was last placed for an object.
    #[must_use]
    pub fn delivered(&self, name: &ObjectName) -> Option<u32> {
        self.state().delivered.get(name).copied()
    }

    /// Reads the store of the test at each call, before the host changes.
    pub fn watch_store(&self, probe: impl Fn() -> Value + Send + Sync + 'static) {
        self.state().probe = Some(Box::new(probe));
    }

    /// Every call so far.
    #[must_use]
    pub fn records(&self) -> Vec<Record> {
        self.state().records.clone()
    }

    /// The names of the operations so far.
    #[must_use]
    pub fn operations(&self) -> Vec<&'static str> {
        self.state().records.iter().map(|r| r.operation).collect()
    }
}

/// A launcher over a [`FakeHost`].
pub struct FakeLauncher {
    host: FakeHost,
    backend: String,
    installation: InstallationId,
}

impl FakeLauncher {
    fn call<T>(
        &self,
        operation: &'static str,
        arguments: Value,
        act: impl FnOnce(&mut State) -> Result<T>,
    ) -> Result<T> {
        let mut state = self.host.state();
        let store = state.probe.as_ref().map_or(Value::Null, |probe| probe());
        let failure = match state.failures.get_mut(operation) {
            Some((code, None)) => Some(*code),
            Some((code, Some(times))) if *times > 0 => {
                *times -= 1;
                Some(*code)
            }
            _ => None,
        };
        let out = match failure {
            Some(code) => Err(Error::of(code)),
            None => act(&mut state),
        };
        let seq = state.records.len() as u64 + 1;
        state.records.push(Record {
            seq,
            at: self.host.clock.now(),
            operation,
            arguments,
            store,
            result: out.as_ref().err().map(|e| e.code.as_str()),
        });
        out
    }

    fn capable(&self, state: &State) -> Capabilities {
        Capabilities {
            kind: BackendKind::Systemd,
            protections: state.protections.clone(),
            logs_follow: true,
            events: true,
            session_network: false,
        }
    }

    fn mine(&self, object: &Object) -> bool {
        object.labels.installation_id == self.installation
    }

    fn reference(&self, name: &ObjectName, object: &Object) -> ObjectRef {
        ObjectRef {
            backend: self.backend.clone(),
            name: name.clone(),
            nonce: object.nonce.clone(),
        }
    }

    fn in_time(deadline: Instant, code: ErrorCode) -> Result<()> {
        if Instant::now() < deadline {
            Ok(())
        } else {
            Err(deadline_passed(code))
        }
    }
}

fn seen(object: &Object) -> ObjectStatus {
    object.status.clone().unwrap_or(ObjectStatus::Creating)
}

impl Launcher for FakeLauncher {
    fn kind(&self) -> BackendKind {
        BackendKind::Systemd
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        self.call("capabilities", Value::Null, |s| Ok(self.capable(s)))
    }

    async fn check(&self, _deadline: Instant) -> Result<CheckReport> {
        self.call("check", Value::Null, |_| {
            Ok(CheckReport {
                backend: self.backend.clone(),
                results: Vec::new(),
            })
        })
    }

    async fn validate(&self, request: LaunchRequest) -> Result<Validation> {
        let arguments = serde_json::to_value(&request).unwrap_or_default();
        self.call("validate", arguments, |s| {
            let needs = request.needs(&self.backend)?;
            self.capable(s).admit(&self.backend, &needs)?;
            Ok(Validation {
                needs,
                notes: Vec::new(),
            })
        })
    }

    async fn prepare_home(
        &self,
        identity: PosixIdentity,
        home: HomeSpec,
        _deadline: Instant,
    ) -> Result<HomeReady> {
        let arguments = json!({ "identity": identity, "home": home });
        self.call("prepare_home", arguments, |s| {
            let created_by = if s.homes.contains_key(&identity.home) {
                HomeCreator::Existing
            } else {
                HomeCreator::Launcher
            };
            s.homes.entry(identity.home.clone()).or_default();
            Ok(HomeReady {
                path: identity.home.clone(),
                created_by,
            })
        })
    }

    async fn agent_bootstrap(
        &self,
        object: ObjectName,
        material: BootstrapMaterial,
        _deadline: Instant,
    ) -> Result<Delivered> {
        let arguments = json!({
            "object_name": object, "launch_token": "redacted", "session_id": material.session_id,
            "generation": material.generation, "server_address": material.server_address,
        });
        self.call("agent_bootstrap", arguments, |s| {
            s.delivered.insert(object.clone(), material.generation);
            Ok(Delivered {
                object_name: object.clone(),
                generation: material.generation,
                at: self.host.clock.now(),
            })
        })
    }

    async fn start(&self, request: LaunchRequest, deadline: Instant) -> Result<ObjectRef> {
        let arguments = serde_json::to_value(&request).unwrap_or_default();
        self.call("start", arguments, |s| {
            Self::in_time(deadline, ErrorCode::LauncherStartFailed)?;
            let needs = request.needs(&self.backend)?;
            self.capable(s).admit(&self.backend, &needs)?;
            let name = &request.object_name;
            if let Some(object) = s.objects.get(name) {
                if object.labels != request.labels || object.created_at < request.intent_at {
                    return Err(Error::of(ErrorCode::LauncherObjectConflict));
                }
                return Ok(self.reference(name, object));
            }
            s.created += 1;
            let object = Object {
                nonce: format!("fake-{}", s.created),
                labels: request.labels,
                created_at: self.host.clock.now(),
                status: None,
                lines: Vec::new(),
            };
            // The agent keeps its state in the home, as a real one does.
            s.homes
                .entry(request.identity.home.clone())
                .or_default()
                .insert(
                    host_local_state(&request.identity.home)
                        .display()
                        .to_string(),
                );
            let reference = self.reference(name, &object);
            s.objects.insert(name.clone(), object);
            Ok(reference)
        })
    }

    async fn stop(&self, object: ObjectRef, grace: Duration, _deadline: Instant) -> Result<()> {
        let arguments = json!({ "ref": object, "grace_ms": grace.as_millis() as u64 });
        let at = self.host.clock.now();
        self.call("stop", arguments, |s| {
            object.require_nonce()?;
            match s.objects.get_mut(&object.name) {
                Some(found) if self.mine(found) && found.nonce == object.nonce => {
                    if !matches!(found.status, Some(ObjectStatus::Exited { .. })) {
                        found.status = Some(ObjectStatus::Exited {
                            at,
                            code: None,
                            signal: Some(15),
                        });
                    }
                    Ok(())
                }
                // Another incarnation is not the one that was meant.
                _ => Ok(()),
            }
        })
    }

    async fn delete(&self, object: ObjectRef, _deadline: Instant) -> Result<()> {
        self.call("delete", json!({ "ref": object }), |s| {
            object.require_nonce()?;
            if s.objects
                .get(&object.name)
                .is_some_and(|o| self.mine(o) && o.nonce == object.nonce)
            {
                s.objects.remove(&object.name);
                s.delivered.remove(&object.name);
            }
            Ok(())
        })
    }

    async fn list(&self, scope: ListScope) -> Result<Listing> {
        let now = self.host.clock.now();
        self.call(
            "list",
            serde_json::to_value(scope).unwrap_or_default(),
            |s| {
                let broken = s
                    .incomplete
                    .filter(|(from, to, _)| (*from..*to).contains(&now))
                    .map(|(.., mode)| mode);
                if broken == Some(ListingMode::Error) {
                    return Err(Error::of(ErrorCode::LauncherUnavailable));
                }
                let foreign = s.objects.values().filter(|o| !self.mine(o)).count();
                let objects = s
                    .objects
                    .iter()
                    .filter(|(_, o)| self.mine(o))
                    .filter(|(_, o)| match scope {
                        ListScope::Studio => true,
                        ListScope::Session { session_id } => o.labels.session_id == session_id,
                    });
                let objects = objects.map(|(name, o)| ListedObject {
                    reference: self.reference(name, o),
                    session_id: o.labels.session_id,
                    generation: o.labels.generation,
                    status: seen(o),
                    installation_id: o.labels.installation_id,
                    created_at: o.created_at,
                });
                Ok(Listing {
                    objects: objects.collect(),
                    complete: broken.is_none(),
                    foreign: u32::try_from(foreign).unwrap_or(u32::MAX),
                })
            },
        )
    }

    async fn status(&self, object: ObjectRef) -> Result<ObjectStatus> {
        let now = self.host.clock.now();
        self.call("status", json!({ "ref": object }), |s| {
            let found = s.objects.get_mut(&object.name);
            let found = found.filter(|o| object.nonce.is_empty() || o.nonce == object.nonce);
            Ok(found.map_or(ObjectStatus::Absent, |o| {
                let answer = seen(o);
                o.status.get_or_insert(ObjectStatus::Running { since: now });
                answer
            }))
        })
    }

    async fn logs(&self, object: ObjectRef, query: LogQuery) -> Result<Box<dyn Source<LogChunk>>> {
        let at = self.host.clock.now();
        self.call("logs", json!({ "ref": object, "query": query }), |s| {
            let lines = s
                .objects
                .get(&object.name)
                .map(|o| o.lines.clone())
                .unwrap_or_default();
            let skip = query
                .tail
                .map_or(0, |n| lines.len().saturating_sub(n as usize));
            let chunks = lines.into_iter().skip(skip).map(|line| LogChunk {
                at,
                stream: LogStream::Stdout,
                bytes: format!("{line}\n").into_bytes(),
            });
            Ok(Box::new(Given(chunks.collect::<Vec<_>>().into_iter()))
                as Box<dyn Source<LogChunk>>)
        })
    }

    async fn events(&self, cursor: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>> {
        self.call("events", json!({ "cursor": cursor }), |s| {
            let after = match &cursor {
                None => 0,
                Some(text) => text
                    .parse::<usize>()
                    .map_err(|_| Error::of(ErrorCode::LauncherUnavailable))?,
            };
            let events: Vec<_> = s.events.iter().skip(after).cloned().collect();
            let mine = events.into_iter().map(|mut e| {
                e.object.backend.clone_from(&self.backend);
                e
            });
            Ok(Box::new(Given(mine.collect::<Vec<_>>().into_iter()))
                as Box<dyn Source<LauncherEvent>>)
        })
    }

    async fn remove_home(
        &self,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        _deadline: Instant,
    ) -> Result<()> {
        self.call("remove_home", json!({ "identity": identity }), |s| {
            authority.check(&identity)?;
            s.homes.remove(&identity.home);
            Ok(())
        })
    }
}

/// A source that yields what stands in it and ends.
struct Given<T>(std::vec::IntoIter<T>);

impl<T: Send> Source<T> for Given<T> {
    fn next(&mut self) -> BoxFuture<'_, Option<Result<T>>> {
        let item = self.0.next().map(Ok);
        Box::pin(async move { item })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::handle::Handle;
    use openseat_studio_types::id::SessionId;

    fn host() -> (FakeHost, Box<dyn DynLauncher>, ObjectName, Labels) {
        let host = FakeHost::new(Arc::new(FakeClock::at(Timestamp::from_millis(1000))));
        let installation_id = InstallationId::new();
        let launcher: Box<dyn DynLauncher> = Box::new(host.launcher("host", installation_id));
        let labels = Labels {
            installation_id,
            session_id: SessionId::new(),
            generation: 1,
        };
        (
            host,
            launcher,
            Handle::random().unwrap().object_name(1),
            labels,
        )
    }

    #[tokio::test]
    async fn stop_and_delete_touch_only_the_incarnation_that_was_meant() {
        let (host, launcher, name, labels) = host();
        let nonce = host.plant(&name, labels, host.clock().now());
        let object = |nonce: &str| ObjectRef {
            backend: "host".into(),
            name: name.clone(),
            nonce: nonce.into(),
        };
        let soon = Instant::now() + Duration::from_secs(5);
        launcher
            .stop(object("another"), Duration::ZERO, soon)
            .await
            .unwrap();
        assert!(matches!(
            launcher.status(object(&nonce)).await.unwrap(),
            ObjectStatus::Running { .. }
        ));
        assert!(
            launcher
                .stop(object(""), Duration::ZERO, soon)
                .await
                .is_err()
        );
        launcher
            .stop(object(&nonce), Duration::ZERO, soon)
            .await
            .unwrap();
        assert!(matches!(
            launcher.status(object(&nonce)).await.unwrap(),
            ObjectStatus::Exited { .. }
        ));
        launcher.delete(object(&nonce), soon).await.unwrap();
        assert_eq!(
            launcher.status(object(&nonce)).await.unwrap(),
            ObjectStatus::Absent
        );
    }

    #[tokio::test]
    async fn a_listing_counts_what_is_foreign_and_can_be_short() {
        let (host, launcher, name, labels) = host();
        host.plant(&name, labels, host.clock().now());
        let other = Handle::random().unwrap().object_name(1);
        host.plant(
            &other,
            Labels {
                installation_id: InstallationId::new(),
                ..labels
            },
            host.clock().now(),
        );
        let listing = launcher.list(ListScope::Studio).await.unwrap();
        assert_eq!(
            (listing.objects.len(), listing.foreign, listing.complete),
            (1, 1, true)
        );

        let now = host.clock().now();
        host.incomplete_listing(now, now.plus(Duration::from_secs(1)), ListingMode::Partial);
        assert!(!launcher.list(ListScope::Studio).await.unwrap().complete);
        host.clock().advance(Duration::from_secs(1));
        host.fail("list", ErrorCode::LauncherUnavailable, Some(1));
        assert!(launcher.list(ListScope::Studio).await.is_err());
        assert!(launcher.list(ListScope::Studio).await.unwrap().complete);
        assert_eq!(host.operations(), ["list"; 4]);
        assert_eq!(host.records()[2].result, Some("launcher.unavailable"));
    }
}
