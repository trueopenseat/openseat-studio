//! Sessions: their operations, the worker that drives them, the lease and
//! reconciliation (parts 20, 21, 24 and 25).
//!
//! The store says what was asked for and the backend says what exists. An
//! intent is written before the backend is called, so whatever stops this
//! program, the next run finds in the store where to go on. Every change of a
//! session is one compare-and-set, and all of them go through
//! [`Lifecycle::write`].
//!
//! - `requests` decides what people ask for,
//! - `worker` carries out the intent of one session, step by step,
//! - `helper_events` stores what the root helper refused and made,
//! - `reports` takes what agents say,
//! - `idle` warns and stops what a policy has to end,
//! - `reconcile` compares a backend with the store, and `dry_run` tells what
//!   that would do,
//! - `run` holds the lease and keeps all of this going.

mod boot_clock;
mod dry_run;
mod helper_events;
mod hooks;
mod idle;
mod lease;
mod logs;
mod people;
mod reconcile;
mod reports;
mod requests;
mod run;
mod startup_log;
#[cfg(test)]
mod tests;
mod worker;

pub use dry_run::{BackendRun, Counts, DryFinding, DryRun, dry_run};
pub use idle::{Limits, lead_of};
pub use logs::LogQuery;
pub use reconcile::Class;
pub(crate) use requests::with_decision;

use crate::agents::Agents;
use crate::catalogue::Catalogue;
#[cfg(test)]
pub(crate) use boot_clock::boot_clock;
pub(crate) use lease::{Held, Keeper, Term};
use openseat_studio_auth::identity::Accounts;
use openseat_studio_launch::{Backends, Capabilities};
use openseat_studio_store::Store;
use openseat_studio_store::model::{Finding, Page, SessionChange, SessionFilter, Step};
use openseat_studio_types::agent::PortListener;
use openseat_studio_types::api::PolicyWarning;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::config::{Backend, Config};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::{InstallationId, SessionEventId, SessionId};
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::session::{
    EventActor, LifecycleActor, Reason, Session, SessionState, StateReason,
};
use openseat_studio_types::time::{Clock, Timestamp};
use people::Directory;
pub use people::People;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, watch};

/// How long a backend may think about a call that has no deadline of its own.
const ASK_LIMIT: Duration = Duration::from_secs(30);

/// What the lifecycle works with.
pub struct Parts {
    /// The configuration.
    pub config: Arc<Config>,
    /// The store.
    pub store: Arc<dyn Store>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// Host accounts.
    pub accounts: Accounts,
    /// The backends.
    pub backends: Backends,
    /// What can be started.
    pub catalogue: Arc<Catalogue>,
    /// The connected agents.
    pub agents: Arc<Agents>,
}

/// The key of a start that a client may repeat, with the digest of the
/// request. The lifecycle writes the answer with the session.
#[derive(Clone, Debug)]
pub struct Repeatable {
    /// The key.
    pub key: String,
    /// The digest of the request.
    pub request_digest: String,
}

/// What is known about a session and never stored (LIFE-02). No state
/// depends on it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signals {
    /// The agent of the generation is connected.
    pub agent_connected: bool,
    /// The last listing or call of the backend failed.
    pub backend_unreachable: bool,
    /// The latest input of the owner, through the proxy or in a terminal.
    pub last_activity_at: Option<Timestamp>,
    /// Since when a running session has had no activity.
    pub idle_since: Option<Timestamp>,
    /// What a policy will do.
    pub warnings: Vec<PolicyWarning>,
}

/// The listeners that the agent of a session reported last (SHAR-01).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listening {
    /// When the report came.
    pub at: Timestamp,
    /// The agent is away, or its next report is overdue.
    pub stale: bool,
    /// The whole list.
    pub listeners: Vec<PortListener>,
}

/// The sessions of this installation. The callers have authorised the
/// request; what the state of a session allows is decided here.
pub struct Lifecycle {
    parts: Parts,
    people: Arc<dyn People>,
    /// When this instance took the lease that it holds.
    since: watch::Sender<Option<Timestamp>>,
    active: watch::Sender<bool>,
    /// The backends whose first pass has ended in this run.
    passed: watch::Sender<BTreeSet<String>>,
    /// Set by [`Self::shut_down`].
    ending: watch::Sender<bool>,
    running: watch::Sender<bool>,
    /// A write found another holder of the lease.
    lost: Notify,
    /// How long the lease is good if no renewal follows.
    term: Arc<Term>,
    /// How the start asks for the lease, and the one that it took, until the
    /// run goes on with them.
    begun: Mutex<Option<(Keeper, Option<Held>)>>,
    /// Who is told of a session that runs no more.
    left_running: OnceLock<Box<dyn Fn(SessionId) + Send + Sync>>,
    memory: Mutex<Memory>,
    /// One start or resume counts the sessions of its owner at a time, so
    /// that two of them cannot take one place.
    counting: tokio::sync::Mutex<()>,
    /// The idle policy and an owner who keeps a session act one after the
    /// other.
    ladder: tokio::sync::Mutex<()>,
    capabilities: Mutex<HashMap<String, (Timestamp, Capabilities)>>,
    /// The sessions that have a task now, and how to wake it.
    working: Mutex<HashMap<SessionId, Arc<Notify>>>,
    queue: mpsc::UnboundedSender<SessionId>,
    queued: tokio::sync::Mutex<mpsc::UnboundedReceiver<SessionId>>,
    /// Starts a pass of a backend early.
    hints: HashMap<String, Notify>,
}

/// What one run of the active instance knows and does not store.
#[derive(Default)]
struct Memory {
    /// The generation whose agent is connected.
    connected: HashMap<SessionId, u32>,
    /// When the connection of an agent ended.
    away: HashMap<SessionId, Timestamp>,
    /// When the run began, by the clock that never jumps.
    began: i64,
    idle: HashMap<SessionId, idle::Watched>,
    /// The generation of the latest report of listeners, its time, and it.
    ports: HashMap<SessionId, (u32, Timestamp, Vec<PortListener>)>,
    unreachable: BTreeSet<String>,
    /// The backends that have had a complete pass.
    listed: BTreeSet<String>,
    /// The sessions that were `running` or `lost` when the run began, until
    /// their adoption is written.
    carried: HashSet<SessionId>,
    /// The sessions that nobody drives, because the mode is a dry run and
    /// their intent is older than the run. The time is the one of the intent.
    held: HashMap<SessionId, Option<Timestamp>>,
    /// The findings of a dry run, which stores none.
    seen: HashMap<reconcile::FindingId, Finding>,
    /// The objects of other installations, by backend.
    foreign: BTreeMap<String, u32>,
    tails: startup_log::Tails,
    /// The workers that wait for the results of hooks, and the generation.
    hooks: HashMap<SessionId, (u32, hooks::Waiting)>,
}

/// How late a report of the listeners may come after its interval. The agent
/// looks once a second, and the way takes a while.
const LATE_REPORT: Duration = Duration::from_secs(2);

const SYSTEM: EventActor = by(LifecycleActor::System);

const fn by(kind: LifecycleActor) -> EventActor {
    EventActor { kind, id: None }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A reason with the sentence of its code.
fn plain(code: Reason) -> StateReason {
    because(code, code.sentence())
}

fn because(code: Reason, detail: impl Into<String>) -> StateReason {
    StateReason {
        code,
        detail: detail.into(),
    }
}

/// What a person may read of a failure of the backend: the code, for a missing
/// protection its name, and the home claim and the volume that it is about. The message can
/// name things of the host.
fn told(error: &Error) -> String {
    if error.code == ErrorCode::LauncherProtectionMissing {
        return format!("{}: {}", error.code, error.message);
    }
    let mut text = format!("{}: {}", error.code, error.code.title());
    // Nothing but the operator can cure this one.
    let lacking = ErrorCode::KubernetesRoleInsufficient;
    if error.detail.get("reason").and_then(|r| r.as_str()) == Some(lacking.as_str()) {
        text = format!("{text} {lacking}: {}", lacking.title());
    }
    let named = |key: &str| error.detail.get(key).and_then(|name| name.as_str());
    if let Some(claim) = named("claim") {
        text = format!("{text} It is about the claim {claim}.");
    }
    if let Some(volume) = named("volume") {
        text = format!("{text} Its files may still be on the volume {volume}.");
    }
    text
}

/// A change with nothing beside its step.
fn change(session: &Session, step: Step, actor: EventActor) -> SessionChange {
    SessionChange {
        id: session.id,
        row_version: session.row_version,
        step,
        actor,
        event_id: SessionEventId::new(),
        intent: None,
        object: None,
        end_content_access: None,
        revoke_agent: false,
        by: None,
    }
}

impl Lifecycle {
    /// Over these parts. Nothing runs before [`Self::run`].
    #[must_use]
    pub fn new(parts: Parts) -> Self {
        let people = Directory {
            accounts: parts.accounts.clone(),
            store: parts.store.clone(),
        };
        Self::over(parts, Arc::new(people))
    }

    pub(crate) fn over(parts: Parts, people: Arc<dyn People>) -> Self {
        let (queue, queued) = mpsc::unbounded_channel();
        let hints = parts
            .backends
            .iter()
            .map(|(name, _)| (name.to_owned(), Notify::new()))
            .collect();
        Self {
            parts,
            people,
            since: watch::Sender::new(None),
            active: watch::Sender::new(false),
            passed: watch::Sender::default(),
            ending: watch::Sender::new(false),
            running: watch::Sender::new(false),
            lost: Notify::new(),
            term: Arc::default(),
            begun: Mutex::default(),
            left_running: OnceLock::new(),
            memory: Mutex::default(),
            counting: tokio::sync::Mutex::default(),
            ladder: tokio::sync::Mutex::default(),
            capabilities: Mutex::default(),
            working: Mutex::default(),
            queue,
            queued: tokio::sync::Mutex::new(queued),
            hints,
        }
    }

    /// Goes on as the start has begun, with the lease where it has taken it
    /// (DATA-03). A store that several servers reach needs it before anything
    /// reads the store.
    pub(crate) fn go_on_with(&self, keeper: Keeper, held: Option<Held>) {
        *lock(&self.begun) = Some((keeper, held));
    }

    /// Whether this instance holds the lease. While it does not, nothing of
    /// this server may be served (RECN-02).
    #[must_use]
    pub fn active(&self) -> watch::Receiver<bool> {
        self.active.subscribe()
    }

    /// Until when the lease is good, for the health listener.
    pub(crate) fn term(&self) -> Arc<Term> {
        self.term.clone()
    }

    /// Has `tell` called after each committed change that takes a session out
    /// of `running`, whoever asked for it, so that open connections do not
    /// wait for their next check. The first call counts.
    pub fn on_left_running(&self, tell: impl Fn(SessionId) + Send + Sync + 'static) {
        let _ = self.left_running.set(Box::new(tell));
    }

    /// What is known about a session beside its record.
    #[must_use]
    pub fn signals(&self, session: &Session) -> Signals {
        let last_activity_at = self.last_activity(session);
        let warnings = self.warnings(session);
        let memory = lock(&self.memory);
        Signals {
            agent_connected: memory.connected.get(&session.id) == Some(&session.generation),
            backend_unreachable: memory.unreachable.contains(&session.spec.backend),
            last_activity_at,
            idle_since: (session.state == SessionState::Running).then(|| {
                last_activity_at.map_or(session.state_changed_at, |at| {
                    at.max(session.state_changed_at)
                })
            }),
            warnings,
        }
    }

    /// What the agent of this generation said last of its listeners. `None`
    /// before its first report.
    #[must_use]
    pub fn listening(&self, session: &Session) -> Option<Listening> {
        let memory = lock(&self.memory);
        let (generation, at, listeners) = memory.ports.get(&session.id)?;
        if *generation != session.generation {
            return None;
        }
        let here = memory.connected.get(&session.id) == Some(generation);
        let due = at.plus(self.parts.config.agent.ports_interval.std() + LATE_REPORT);
        Some(Listening {
            at: *at,
            stale: !here || self.now() > due,
            listeners: listeners.clone(),
        })
    }

    /// The entry of a backend in the configuration.
    fn entry(&self, backend: &str) -> Option<&Backend> {
        let all = &self.parts.config.backends;
        all.iter().find(|b| b.name == backend)
    }

    fn runs_pods(&self, backend: &str) -> bool {
        let entry = self.entry(backend);
        entry.is_some_and(|b| b.kind == BackendKind::Kubernetes)
    }

    fn now(&self) -> Timestamp {
        self.parts.clock.now()
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        lock(&self.memory)
    }

    fn active_since(&self) -> Option<Timestamp> {
        *self.since.borrow()
    }

    fn session_host(&self, handle: &Handle) -> String {
        let domain = self.parts.config.content.domain.as_deref();
        format!("{handle}.{}", domain.unwrap_or_default())
    }

    async fn installation(&self) -> Result<InstallationId> {
        self.parts.store.installation_id().await
    }

    /// Notes a write that another instance's lease refused. This one stops
    /// at once then.
    fn watched<T>(&self, answer: Result<T>) -> Result<T> {
        if matches!(&answer, Err(e) if e.code == ErrorCode::StoreLeaseHeld) {
            self.lost.notify_one();
        }
        answer
    }

    /// Makes one change of a session. `None` says that the record is another
    /// one by now, and nothing was written: read it and decide again.
    async fn write(
        &self,
        session: &Session,
        change: SessionChange,
        mut events: Vec<NewAuditEvent>,
    ) -> Result<Option<Session>> {
        if let Step::Transition(transition, reason) = &change.step {
            let kind = match transition.rule().to {
                SessionState::Failed => Some(AuditKind::SessionFailed),
                SessionState::Lost => Some(AuditKind::SessionLost),
                _ => None,
            };
            if let Some(kind) = kind {
                let event = NewAuditEvent::new(kind, Actor::SYSTEM, Outcome::Success)
                    .about(session.id)
                    .with("generation", session.generation)
                    .with("reason", reason.code.as_str());
                events.push(event);
            }
            tracing::info!(
                session = %session.id,
                generation = session.generation,
                %transition,
                reason = %reason.code,
                "a session changes",
            );
        }
        let now = self.now();
        let written = self.watched(self.parts.store.change_session(change, events, now).await)?;
        if session.state == SessionState::Running
            && written
                .as_ref()
                .is_some_and(|s| s.state != SessionState::Running)
            && let Some(tell) = self.left_running.get()
        {
            tell(session.id);
        }
        if session.state == SessionState::Lost
            && written
                .as_ref()
                .is_some_and(|s| s.state == SessionState::Stopping)
        {
            // It came back to an owner who may not use it any more.
            self.nudge(session.id);
        }
        Ok(written)
    }

    /// Every session of these states, page by page.
    async fn sessions_in(
        &self,
        states: &[SessionState],
        backend: Option<&str>,
    ) -> Result<Vec<Session>> {
        every_session(&*self.parts.store, states, backend).await
    }

    /// Notes whether a backend answered.
    fn note_backend(&self, name: &str, answered: bool) {
        let mut memory = self.memory();
        if answered {
            memory.unreachable.remove(name);
        } else {
            memory.unreachable.insert(name.to_owned());
        }
    }
}

async fn every_session(
    store: &dyn Store,
    states: &[SessionState],
    backend: Option<&str>,
) -> Result<Vec<Session>> {
    const PAGE: u32 = 500;
    let mut all: Vec<Session> = Vec::new();
    loop {
        let filter = SessionFilter {
            states: states.to_vec(),
            backend: backend.map(str::to_owned),
            ..SessionFilter::default()
        };
        let page = Page {
            after: all.last().map(|s| s.id),
            limit: PAGE,
        };
        let found = store.sessions(filter, page).await?;
        let last = found.len() < PAGE as usize;
        all.extend(found);
        if last {
            return Ok(all);
        }
    }
}

/// Asks a backend something that has no deadline of its own.
async fn ask<T>(call: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(ASK_LIMIT, call)
        .await
        .unwrap_or_else(|_| {
            Err(Error::new(
                ErrorCode::LauncherUnavailable,
                "The backend did not answer in time.",
            ))
        })
}
