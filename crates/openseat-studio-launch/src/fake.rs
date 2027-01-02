//! A launcher over a host in memory (LCON-06). It runs no process; tests
//! script what the host does and read what the launcher was asked.

use crate::*;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::secret::Secret;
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
    start_mark: Option<StartMark>,
    created_at: Timestamp,
    /// `None` until the first poll after a start: then it runs.
    status: Option<ObjectStatus>,
    lines: Vec<String>,
    processes: usize,
}

type Probe = Box<dyn Fn() -> Value + Send + Sync>;

struct State {
    objects: BTreeMap<ObjectName, Object>,
    created: u64,
    protections: BTreeMap<Protection, ProtectionState>,
    violated: BTreeSet<Protection>,
    homes: BTreeMap<PathBuf, BTreeSet<String>>,
    delivered: BTreeMap<ObjectName, (u32, Secret)>,
    /// Processes that a stop left behind, by nonce.
    strays: BTreeMap<String, usize>,
    events: Vec<LauncherEvent>,
    failures: BTreeMap<&'static str, (ErrorCode, Option<u32>)>,
    incomplete: Option<(Timestamp, Timestamp, ListingMode)>,
    /// The accounts for which no listing is complete.
    silent: Vec<String>,
    records: Vec<Record>,
    probe: Option<Probe>,
    results: Vec<ProbeResult>,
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
            strays: BTreeMap::new(),
            events: Vec::new(),
            failures: BTreeMap::new(),
            incomplete: None,
            silent: Vec::new(),
            records: Vec::new(),
            probe: None,
            results: Vec::new(),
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

    /// What `check` answers from now on.
    pub fn check_gives(&self, results: Vec<ProbeResult>) {
        self.state().results = results;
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

    /// Lets the session start two children.
    pub fn fork(&self, name: &ObjectName) {
        if let Some(object) = self.state().objects.get_mut(name) {
            object.processes += 2;
        }
    }

    /// How many processes the session has, a stopped one included.
    #[must_use]
    pub fn processes(&self, object: &ObjectRef) -> usize {
        let state = self.state();
        let live = state
            .objects
            .get(&object.name)
            .filter(|o| o.nonce == object.nonce)
            .map_or(0, |o| o.processes);
        live + state.strays.get(&object.nonce).copied().unwrap_or(0)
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
            if matches!(status, ObjectStatus::Exited { .. }) {
                object.processes = 0;
            }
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

    /// Lets listings work again.
    pub fn complete_listing(&self) {
        let mut state = self.state();
        state.incomplete = None;
        state.silent.clear();
    }

    /// Lets every listing be incomplete for this account alone.
    pub fn incomplete_for(&self, account: &str) {
        self.state().silent.push(account.to_owned());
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
    /// with another start mark or none.
    pub fn plant(
        &self,
        name: &ObjectName,
        labels: Labels,
        start_mark: Option<StartMark>,
    ) -> String {
        let created_at = self.clock.now();
        let mut state = self.state();
        state.created += 1;
        let nonce = format!("fake-{}", state.created);
        let object = Object {
            nonce: nonce.clone(),
            labels,
            start_mark,
            created_at,
            status: Some(ObjectStatus::Running { since: created_at }),
            lines: Vec::new(),
            processes: 1,
        };
        state.objects.insert(name.clone(), object);
        nonce
    }

    /// Takes the start mark off an object, as if a version without marks had
    /// made it.
    pub fn unmark(&self, name: &ObjectName) {
        if let Some(object) = self.state().objects.get_mut(name) {
            object.start_mark = None;
        }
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
        self.state().delivered.get(name).map(|(g, _)| *g)
    }

    /// The launch token that was last placed for an object.
    #[must_use]
    pub fn placed_token(&self, name: &ObjectName) -> Option<String> {
        let state = self.state();
        state
            .delivered
            .get(name)
            .map(|(_, t)| t.expose().to_owned())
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

/// Ends the tree of a stopped object, unless the host is told not to.
fn end_processes(state: &mut State, name: &ObjectName) {
    let leaks = state.violated.contains(&Protection::ProcessCleanup);
    if let Some(object) = state.objects.get_mut(name) {
        let left = std::mem::take(&mut object.processes).saturating_sub(1);
        if leaks && left > 0 {
            state.strays.insert(object.nonce.clone(), left);
        }
    }
}

impl Launcher for FakeLauncher {
    fn kind(&self) -> BackendKind {
        BackendKind::Systemd
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        self.call("capabilities", Value::Null, |s| Ok(self.capable(s)))
    }

    async fn check(&self, _deadline: Instant) -> Result<CheckReport> {
        self.call("check", Value::Null, |s| {
            Ok(CheckReport {
                backend: self.backend.clone(),
                results: s.results.clone(),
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
        owner: UserId,
        identity: PosixIdentity,
        home: HomeSpec,
        _deadline: Instant,
    ) -> Result<HomeReady> {
        let arguments = json!({ "owner": owner, "identity": identity, "home": home });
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
            "trust_anchor": material.trust_anchor,
        });
        self.call("agent_bootstrap", arguments, |s| {
            if s.objects.get(&object).is_some_and(|o| !self.mine(o)) {
                return Err(Error::of(ErrorCode::LauncherObjectConflict));
            }
            s.delivered.insert(
                object.clone(),
                (material.generation, material.launch_token.clone()),
            );
            Ok(Delivered {
                object_name: object.clone(),
                generation: material.generation,
                at: self.host.clock.now(),
            })
        })
    }

    async fn start(
        &self,
        request: LaunchRequest,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<ObjectRef> {
        let arguments = serde_json::to_value(&request).unwrap_or_default();
        self.call("start", arguments, |s| {
            Self::in_time(deadline, ErrorCode::LauncherStartFailed)?;
            let needs = request.needs(&self.backend)?;
            self.capable(s).admit(&self.backend, &needs)?;
            let name = &request.object_name;
            let placed = (material.generation, material.launch_token.clone());
            if let Some(object) = s.objects.get(name) {
                let made = object.start_mark.as_ref() == Some(&request.start_mark);
                if object.labels != request.labels || !made {
                    return Err(Error::of(ErrorCode::LauncherObjectConflict));
                }
                let reference = self.reference(name, object);
                s.delivered.insert(name.clone(), placed);
                return Ok(reference);
            }
            s.created += 1;
            let object = Object {
                nonce: format!("fake-{}", s.created),
                labels: request.labels,
                start_mark: Some(request.start_mark),
                created_at: self.host.clock.now(),
                status: None,
                lines: Vec::new(),
                processes: 1,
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
            s.delivered.insert(name.clone(), placed);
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
                }
                // Another incarnation is not the one that was meant.
                _ => return Ok(()),
            }
            end_processes(s, &object.name);
            Ok(())
        })
    }

    async fn delete(&self, object: ObjectRef, _deadline: Instant) -> Result<()> {
        self.call("delete", json!({ "ref": object }), |s| {
            object.require_nonce()?;
            if s.objects
                .get(&object.name)
                .is_some_and(|o| self.mine(o) && o.nonce == object.nonce)
            {
                end_processes(s, &object.name);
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
                    start_mark: o.start_mark.clone(),
                    created_at: Some(o.created_at),
                });
                Ok(Listing {
                    objects: objects.collect(),
                    complete: broken.is_none() && s.silent.is_empty(),
                    foreign: u32::try_from(foreign).unwrap_or(u32::MAX),
                    incomplete_for: match broken {
                        None => s.silent.clone(),
                        Some(_) => Vec::new(),
                    },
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
                .filter(|o| object.nonce.is_empty() || o.nonce == object.nonce)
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
            let next = match &cursor {
                None => s.events.len(),
                Some(text) => text
                    .parse()
                    .map_err(|_| Error::of(ErrorCode::LauncherUnavailable))?,
            };
            Ok(Box::new(Reported {
                host: self.host.clone(),
                backend: self.backend.clone(),
                next,
            }) as Box<dyn Source<LauncherEvent>>)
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

/// The events of the host from a place on. It ends where a real stream would
/// wait, so that a test never hangs; the next call sees what came since.
struct Reported {
    host: FakeHost,
    backend: String,
    next: usize,
}

impl Source<LauncherEvent> for Reported {
    fn next(&mut self) -> BoxFuture<'_, Option<Result<LauncherEvent>>> {
        let event = self.host.state().events.get(self.next).cloned();
        let event = event.map(|mut e| {
            self.next += 1;
            e.object.backend.clone_from(&self.backend);
            Ok(e)
        });
        Box::pin(async move { event })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::conformance::{self, Report, Subject, Verdict};
    use openseat_studio_types::config::Backend;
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
        let nonce = host.plant(&name, labels, None);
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
        host.plant(&name, labels, None);
        let other = Handle::random().unwrap().object_name(1);
        host.plant(
            &other,
            Labels {
                installation_id: InstallationId::new(),
                ..labels
            },
            None,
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

    /// Another way to the host than the launcher of this file.
    pub(crate) type Way = Box<dyn Fn(InstallationId) -> Arc<dyn DynLauncher> + Send + Sync>;

    pub(crate) struct FakeSubject {
        pub(crate) host: FakeHost,
        pub(crate) way: Option<(BackendKind, Way)>,
        accounts: [PosixIdentity; 2],
    }

    impl FakeSubject {
        pub(crate) fn new() -> Self {
            // Not a whole second, so that the precision of a date shows.
            let clock = FakeClock::at(Timestamp::from_millis(1_700_000_000_400));
            let host = FakeHost::new(Arc::new(clock));
            let accounts = [("ana", 1000), ("ben", 1001)].map(|(name, uid)| PosixIdentity {
                uid,
                gid: uid,
                groups: vec![],
                name: name.into(),
                home: format!("/home/{name}").into(),
                shell: "/bin/bash".into(),
            });
            for account in &accounts {
                host.write_home(&account.home, "a-file");
            }
            Self {
                host,
                way: None,
                accounts,
            }
        }
    }

    fn done<'a, T: Send + 'a>(value: T) -> BoxFuture<'a, Result<T>> {
        Box::pin(async move { Ok(value) })
    }

    impl Subject for FakeSubject {
        fn launcher(&self, installation: InstallationId) -> Arc<dyn DynLauncher> {
            match &self.way {
                Some((_, way)) => way(installation),
                None => Arc::new(self.host.launcher("host", installation)),
            }
        }
        fn backend(&self) -> Backend {
            let kind = self.way.as_ref().map_or(BackendKind::Systemd, |w| w.0);
            conformance::test_backend("host", kind)
        }
        fn accounts(&self) -> [PosixIdentity; 2] {
            self.accounts.clone()
        }
        fn now(&self) -> Timestamp {
            self.host.clock().now()
        }
        fn break_listing(&self, broken: bool) -> BoxFuture<'_, Result<()>> {
            let now = self.now();
            if broken {
                let later = now.plus(Duration::from_secs(60));
                self.host
                    .incomplete_listing(now, later, ListingMode::Partial);
            } else {
                self.host.complete_listing();
            }
            done(())
        }
        fn fork<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<()>> {
            self.host.fork(&object.name);
            done(())
        }
        fn processes<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<usize>> {
            done(self.host.processes(object))
        }
        fn exit<'a>(&'a self, object: &'a ObjectRef, code: i32) -> BoxFuture<'a, Result<()>> {
            self.host.log_lines(&object.name, &["it ends"]);
            self.host.exit(&object.name, code);
            done(())
        }
        fn placed_token<'a>(
            &'a self,
            name: &'a ObjectName,
        ) -> BoxFuture<'a, Result<Option<String>>> {
            done(self.host.placed_token(name))
        }
        fn write_home<'a>(
            &'a self,
            account: &'a PosixIdentity,
            file: &'a str,
        ) -> BoxFuture<'a, Result<()>> {
            self.host.write_home(&account.home, file);
            done(())
        }
        fn home_has<'a>(
            &'a self,
            account: &'a PosixIdentity,
            file: &'a str,
        ) -> BoxFuture<'a, Result<Option<bool>>> {
            done(self.host.home(&account.home).map(|h| h.contains(file)))
        }
        fn make_events<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<()>> {
            use LauncherEventKind::{Exited, Started, Warning};
            self.host
                .script_events(&object.name, &[Started, Warning, Exited]);
            done(())
        }
        fn attempt<'a>(
            &'a self,
            protection: Protection,
            _: &'a ObjectRef,
        ) -> BoxFuture<'a, Result<bool>> {
            done(self.host.holds(protection))
        }
    }

    fn failed(report: &Report) -> Vec<&'static str> {
        report.failures().iter().map(|(case, _)| *case).collect()
    }

    #[tokio::test]
    async fn at_lnch_01_1_the_fake_passes_every_case() {
        let subject = FakeSubject::new();
        let report = conformance::run_all(&subject).await;
        assert!(
            report.0.iter().all(|(.., v)| *v == Verdict::Passed),
            "{report}"
        );
    }

    #[tokio::test]
    async fn at_lnch_01_2_a_backend_that_claims_too_much_fails() {
        let subject = FakeSubject::new();
        subject.host.violate(Protection::PeerIsolation);
        let report = conformance::run_all(&subject).await;
        assert_eq!(failed(&report), ["L16", "L23"], "{report}");
        for (_, why) in report.failures() {
            assert!(why.contains("peer_isolation"), "{why}");
        }
    }

    #[tokio::test]
    async fn every_false_claim_fails_the_case_of_its_protection_and_l23() {
        for (protection, case) in [
            (Protection::ProcessCleanup, "L06"),
            (Protection::CredentialPrivacy, "L13"),
            (Protection::DistinctIdentity, "L14"),
            (Protection::FsIsolation, "L15"),
            (Protection::PrivateListener, "L17"),
            (Protection::ResourceLimits, "L18"),
            (Protection::SurvivesStudioRestart, "L19"),
        ] {
            let subject = FakeSubject::new();
            subject.host.violate(protection);
            let report = conformance::run_all(&subject).await;
            assert_eq!(failed(&report), [case, "L23"], "{report}");
        }
    }

    #[tokio::test]
    async fn a_claim_that_is_too_small_fails_l23_and_a_partial_one_does_not() {
        // Judged on a protection that no plain launch needs.
        let subject = FakeSubject::new();
        let limits = Protection::ResourceLimits;
        subject
            .host
            .claim(limits, Established::Missing, "", "no controllers");
        assert!(matches!(
            conformance::run(&subject, "L18").await,
            Verdict::Passed
        ));
        assert!(matches!(
            conformance::run(&subject, "L23").await,
            Verdict::Failed(_)
        ));
    }

    /// The object that stood there before a start, seen by the start.
    async fn planted(
        host: &FakeHost,
        on_it: Option<&StartMark>,
        asked: &StartMark,
    ) -> Result<bool> {
        let subject = FakeSubject {
            host: host.clone(),
            accounts: FakeSubject::new().accounts,
            way: None,
        };
        let installation = InstallationId::new();
        let mut request = conformance::request(&subject, installation)?;
        request.start_mark = asked.clone();
        let nonce = host.plant(&request.object_name, request.labels, on_it.cloned());
        let launcher = subject.launcher(installation);
        let soon = Instant::now() + Duration::from_secs(5);
        let material = conformance::material(&request)?;
        let answer = launcher.start(request.clone(), material, soon).await;
        assert_eq!(
            host.placed_token(&request.object_name).is_some(),
            answer.is_ok()
        );
        let listed = launcher.list(ListScope::Studio).await?.objects;
        assert_eq!(listed[0].reference.nonce, nonce);
        answer.map(|o| o.nonce == nonce)
    }

    #[tokio::test]
    async fn at_lnch_01_1_l04_judges_a_planted_object_by_its_start_mark() {
        let [mark, another] = [(); 2].map(|()| StartMark::random().unwrap());
        for (on_it, taken) in [(Some(&mark), true), (Some(&another), false), (None, false)] {
            let host = FakeSubject::new().host;
            match planted(&host, on_it, &mark).await {
                Ok(same) => assert!(taken && same, "{on_it:?}"),
                Err(e) => {
                    assert!(!taken, "{on_it:?}");
                    assert_eq!(e.code, ErrorCode::LauncherObjectConflict);
                }
            }
        }
    }

    #[tokio::test]
    async fn at_lnch_01_3_no_path_of_a_session_removes_a_home() {
        let subject = FakeSubject::new();
        for case in ["L08", "L22"] {
            assert_eq!(conformance::run(&subject, case).await, Verdict::Passed);
        }
        let [a, b] = &subject.accounts;
        // L22 removed the home of A and made it again, empty.
        assert!(!subject.host.home(&a.home).unwrap().contains("a-file"));
        assert!(subject.host.home(&b.home).unwrap().contains("a-file"));
    }

    #[tokio::test]
    async fn at_lnch_02_what_a_launch_needs_is_judged_by_the_state() {
        let subject = FakeSubject::new();
        let launcher = subject.launcher(InstallationId::new());
        let request = conformance::request(&subject, InstallationId::new()).unwrap();
        // 02-2: derived is enough, and the needs are the baseline.
        for name in Protection::BASELINE {
            subject
                .host
                .claim(*name, Established::Derived, "a fact", "");
        }
        let valid = launcher.validate(request.clone()).await.unwrap();
        assert_eq!(valid.needs, Protection::BASELINE);
        // 02-1: partial is not.
        subject.host.claim(
            Protection::ProcessCleanup,
            Established::Partial,
            "",
            "children outlive a stop",
        );
        let refusal = launcher.validate(request).await.unwrap_err();
        assert_eq!(refusal.code, ErrorCode::LauncherProtectionMissing);
        assert!(refusal.message.contains("process_cleanup"));
    }
}
