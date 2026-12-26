//! The hooks of the operator, on the server's side (HOOK-03, HOOK-04): which
//! one is next, what its end means, and what is written of it. The agent runs
//! them; nothing of them runs here.
//!
//! How far the start hooks are stands in the object row, so an instance that
//! begins again goes on where the last one was.

use super::worker::Progress;
use super::{Lifecycle, SYSTEM, because, change, lock};
use openseat_studio_store::model::{ObjectChange, SessionObject, Step};
use openseat_studio_types::agent::{HookResult, HookRun, StopOrder};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{ErrorCode, Result};
use openseat_studio_types::hooks::{
    Hook, HookOutcome, HookPoint, HookProgress, OnFailure, StartHook,
};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::session::{Reason, Session, SessionState, StateReason, Transition};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time::timeout_at;

/// What the backend keeps of a stop for itself, after the hooks.
const FOR_THE_BACKEND: Duration = Duration::from_secs(30);
/// The least grace of the backend's stop after the hooks.
const LEAST_GRACE: Duration = Duration::from_secs(5);
/// How long a stop waits for the start hook that it interrupted.
const INTERRUPTED: Duration = Duration::from_secs(5);
/// The shortest time that a hook can be given.
const SHORTEST: Duration = Duration::from_secs(1);

/// Takes the results of a session that is being ended to its worker.
pub(super) type Waiting = mpsc::UnboundedSender<HookResult>;

/// The place of a worker that waits for results. Dropping it gives it back.
struct Listener<'a> {
    life: &'a Lifecycle,
    session: SessionId,
    results: mpsc::UnboundedReceiver<HookResult>,
}

impl Drop for Listener<'_> {
    fn drop(&mut self) {
        lock(&self.life.memory).hooks.remove(&self.session);
    }
}

/// Why no result came.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Silence {
    /// The connection ended.
    Lost,
    /// The time was over.
    Late,
}

impl Listener<'_> {
    /// The result of this hook. One of another hook changes nothing.
    async fn result(&mut self, identity: &str, until: Instant) -> Result<HookResult, Silence> {
        loop {
            match timeout_at(until.into(), self.results.recv()).await {
                Ok(Some(result)) if result.identity() == identity => return Ok(result),
                Ok(Some(other)) => ignored(self.session, &other),
                Ok(None) => return Err(Silence::Lost),
                Err(_) => return Err(Silence::Late),
            }
        }
    }
}

fn ignored(session: SessionId, result: &HookResult) {
    tracing::warn!(%session, hook = %result.identity(), "a result that nobody waits for was ignored");
}

/// The one event of a hook that was run, or that a stop could not deliver.
fn ran(
    session: &Session,
    point: HookPoint,
    identity: &str,
    hook: &Hook,
    well: bool,
) -> NewAuditEvent {
    let outcome = if well {
        Outcome::Success
    } else {
        Outcome::Failed
    };
    NewAuditEvent::new(AuditKind::HookRan, Actor::SYSTEM, outcome)
        .about(session.id)
        .with("hook_point", point.as_str())
        .with("hook", identity)
        .with("on_failure", hook.on_failure.as_str())
}

fn failed_start(why: &str) -> StateReason {
    because(
        Reason::StartHookFailed,
        format!("{}: {why}", ErrorCode::HookFailed),
    )
}

/// What a failed hook did, after its identity.
fn told(result: &HookResult) -> String {
    match (result.outcome, result.exit_code, &result.signal) {
        (HookOutcome::TimedOut, ..) => "was ended at its time limit".to_owned(),
        (HookOutcome::Refused, ..) => "was refused by the agent".to_owned(),
        (HookOutcome::Succeeded, ..) => "succeeded".to_owned(),
        (HookOutcome::Failed, Some(code), _) => format!("failed with the exit code {code}"),
        (HookOutcome::Failed, None, Some(signal)) => format!("was ended by the signal {signal}"),
        (HookOutcome::Failed, None, None) => "could not be run".to_owned(),
    }
}

/// The change that ends the hook which was sent, where nobody will hear of it
/// any more, with its event.
fn given_up(session: &Session, row: &SessionObject) -> Option<(StartHook, Vec<StartHook>)> {
    debug_assert_eq!(session.generation, row.generation);
    let mut hooks = row.extension.start_hooks.clone();
    let sent = hooks.iter_mut().find(|h| h.result == HookProgress::Sent)?;
    sent.result = HookProgress::Failed;
    Some((sent.clone(), hooks))
}

fn with_hooks(row: &SessionObject, hooks: Vec<StartHook>) -> ObjectChange {
    ObjectChange {
        generation: row.generation,
        start_hooks: Some(hooks),
        ..ObjectChange::default()
    }
}

/// When a start waits no longer for the hook that was sent.
pub(super) fn overdue_at(row: &SessionObject, reconnect_grace: Duration) -> Option<Timestamp> {
    let hooks = &row.extension.start_hooks;
    let sent = hooks.iter().find(|h| h.result == HookProgress::Sent)?;
    let since = sent.sent_at?;
    Some(since.plus(sent.hook.timeout.std() + reconnect_grace))
}

/// The reason of a start whose hook was never heard of again. The agent holds
/// the product and cannot be told to go on, so this ends every start.
pub(super) fn never_answered(row: &SessionObject) -> StateReason {
    let hooks = &row.extension.start_hooks;
    let sent = hooks.iter().find(|h| h.result == HookProgress::Sent);
    let identity = sent.map_or("", |h| &h.identity);
    failed_start(&format!(
        "the start hook {identity} gave no answer in time."
    ))
}

impl Lifecycle {
    /// Judges the hooks before an agent without a plan gets one. `None` says
    /// that it may; the reason is the one of a start that has failed.
    pub(super) async fn hooks_before_plan(
        &self,
        session: &Session,
        runs_hooks: bool,
    ) -> Result<Before> {
        let Some(row) = self
            .parts
            .store
            .object(session.id, session.generation)
            .await?
        else {
            return Ok(Before::Plan);
        };
        let start = &row.extension.start_hooks;
        if !runs_hooks {
            let stop = self.parts.config.hooks.stop.first();
            let stop = stop.map(|h| h.identity(HookPoint::Stop, 0));
            let Some(first) = start.first().map(|h| h.identity.clone()).or(stop) else {
                return Ok(Before::Plan);
            };
            let why = format!(
                "the hook {first} cannot run, because the agent of the session does not support hooks."
            );
            return self.fail_for_hook(session, &row, None, &why).await;
        }
        // The process that had the hook is gone, and with it the answer. It
        // is not run twice to find out.
        let Some((lost, hooks)) = given_up(session, &row) else {
            return Ok(Before::Plan);
        };
        let why = format!(
            "nobody can tell how the start hook {} ended, because the agent began again.",
            lost.identity
        );
        if lost.hook.on_failure == OnFailure::Fail {
            return self
                .fail_for_hook(session, &row, Some((lost, hooks)), &why)
                .await;
        }
        self.log_note(session, format!("Warning: {why}")).await;
        let event = ran(session, HookPoint::Start, &lost.identity, &lost.hook, false);
        let mut noted = change(session, Step::Same, SYSTEM);
        noted.object = Some(with_hooks(&row, hooks));
        self.write(session, noted, vec![event]).await?;
        Ok(Before::Again)
    }

    async fn fail_for_hook(
        &self,
        session: &Session,
        row: &SessionObject,
        ended: Option<(StartHook, Vec<StartHook>)>,
        why: &str,
    ) -> Result<Before> {
        let reason = failed_start(why);
        self.log_note(session, reason.detail.clone()).await;
        let step = Step::Transition(Transition::T5, reason);
        let mut failed = change(session, step, SYSTEM);
        let mut events = Vec::new();
        if let Some((hook, hooks)) = ended {
            let (identity, hook) = (&hook.identity, &hook.hook);
            events.push(ran(session, HookPoint::Start, identity, hook, false));
            failed.object = Some(with_hooks(row, hooks));
        }
        if self.write(session, failed, events).await?.is_some() {
            self.close_log(session.id, session.generation);
        }
        Ok(Before::Again)
    }

    /// Sends the start hook that comes next, now that the agent has its plan.
    /// One that was sent before is sent once more: the frame may be lost, and
    /// the agent knows whether it is.
    pub(super) async fn next_start_hook(&self, id: SessionId, generation: u32) -> Result<()> {
        loop {
            let Some((session, row)) = self.starting(id, generation).await? else {
                return Ok(());
            };
            let mut hooks = row.extension.start_hooks.clone();
            let Some((index, hook)) = hooks
                .iter_mut()
                .enumerate()
                .find(|(_, h)| matches!(h.result, HookProgress::Pending | HookProgress::Sent))
            else {
                return Ok(());
            };
            hook.result = HookProgress::Sent;
            hook.sent_at = Some(self.now());
            let run = HookRun::of(&hook.hook, HookPoint::Start, index, hook.hook.timeout);
            let mut sent = change(&session, Step::Same, SYSTEM);
            sent.object = Some(with_hooks(&row, hooks));
            if self.write(&session, sent, Vec::new()).await?.is_some() {
                // Where the connection has just ended, the next one does this
                // again.
                let _ = self.parts.agents.hook(id, generation, run);
                self.nudge(id);
                return Ok(());
            }
        }
    }

    async fn starting(
        &self,
        id: SessionId,
        generation: u32,
    ) -> Result<Option<(Session, SessionObject)>> {
        let store = &self.parts.store;
        let Some(session) = store
            .session(id)
            .await?
            .filter(|s| s.generation == generation && s.state == SessionState::Starting)
        else {
            return Ok(None);
        };
        let row = store.object(id, generation).await?;
        Ok(row.map(|row| (session, row)))
    }

    /// Whether every start hook has ended, so that the product may be ready.
    pub(super) async fn hooks_are_over(&self, id: SessionId, generation: u32) -> Result<bool> {
        let row = self.parts.store.object(id, generation).await?;
        Ok(row.is_none_or(|r| {
            r.extension
                .start_hooks
                .iter()
                .all(|h| matches!(h.result, HookProgress::Succeeded | HookProgress::Failed))
        }))
    }

    /// Takes a result of an agent.
    pub(super) async fn hook_ended(
        &self,
        id: SessionId,
        generation: u32,
        result: HookResult,
    ) -> Result<()> {
        let waiting = self.memory().hooks.get(&id).cloned();
        if let Some((of, worker)) = waiting
            && of == generation
        {
            // The worker has gone where this fails, and so has the question.
            let _ = worker.send(result);
            return Ok(());
        }
        let mut written = false;
        loop {
            let session = self.parts.store.session(id).await?;
            let row = self.parts.store.object(id, generation).await?;
            let (Some(session), Some(row)) = (session, row) else {
                return Ok(());
            };
            let live = matches!(
                session.state,
                SessionState::Starting | SessionState::Stopping | SessionState::Deleting
            );
            let known = row
                .extension
                .start_hooks
                .iter()
                .find(|h| h.result == HookProgress::Sent && h.identity == result.identity());
            let Some(hook) = known.filter(|_| live && session.generation == generation) else {
                ignored(id, &result);
                return Ok(());
            };
            if !written {
                self.log_hook(&session, &result).await;
                written = true;
            }
            if self
                .note_start_hook(&session, &row, &hook.clone(), &result)
                .await?
            {
                return if session.state == SessionState::Starting {
                    self.next_start_hook(id, generation).await
                } else {
                    Ok(())
                };
            }
        }
    }

    /// Writes how a start hook ended, with what it means for the start. It
    /// says whether the record was still the same.
    async fn note_start_hook(
        &self,
        session: &Session,
        row: &SessionObject,
        hook: &StartHook,
        result: &HookResult,
    ) -> Result<bool> {
        let well = result.outcome == HookOutcome::Succeeded;
        let mut hooks = row.extension.start_hooks.clone();
        for entry in hooks.iter_mut().filter(|h| h.identity == hook.identity) {
            entry.result = if well {
                HookProgress::Succeeded
            } else {
                HookProgress::Failed
            };
        }
        let fails = !well
            && hook.hook.on_failure == OnFailure::Fail
            && session.state == SessionState::Starting;
        let step = if fails {
            let why = format!("the start hook {} {}.", hook.identity, told(result));
            Step::Transition(Transition::T5, failed_start(&why))
        } else {
            Step::Same
        };
        let event = ran(session, HookPoint::Start, &hook.identity, &hook.hook, well);
        let mut noted = change(session, step, SYSTEM);
        noted.object = Some(with_hooks(row, hooks));
        let written = self.write(session, noted, vec![event]).await?.is_some();
        if written && fails {
            self.close_log(session.id, session.generation);
        }
        Ok(written)
    }

    /// What a hook printed, below a line of the Studio that says whose it is.
    /// The stream tells the two apart, whatever the hook prints.
    async fn log_hook(&self, session: &Session, result: &HookResult) {
        let warning = if result.outcome == HookOutcome::Succeeded {
            ""
        } else {
            "Warning: "
        };
        let mut head = format!(
            "{warning}The {} hook {} {} ({}).",
            result.point,
            result.identity(),
            told(result),
            result.outcome
        );
        if result.output_truncated {
            let dropped = result.output_dropped_bytes;
            head.push_str(&format!(
                " Its output is cut: {dropped} bytes are not shown."
            ));
        }
        self.log_note(session, head).await;
        if result.output.is_empty() {
            return;
        }
        let lines: Vec<_> = result.output.lines().map(str::to_owned).collect();
        let (id, generation, now) = (session.id, session.generation, self.now());
        let added = self.log_lines(id, generation, now, "stdout", &lines).await;
        if let Err(error) = added {
            tracing::warn!(%error, session = %id, "the output of a hook was not kept");
        }
    }

    /// What a start that fails now says of the hook which still runs: its
    /// row and its event.
    pub(super) async fn abandon_hook(
        &self,
        session: &Session,
        row: &SessionObject,
    ) -> (Option<ObjectChange>, Vec<NewAuditEvent>) {
        let Some((hook, hooks)) = given_up(session, row) else {
            return (None, Vec::new());
        };
        let note = format!("The start hook {} had not ended.", hook.identity);
        self.log_note(session, note).await;
        let event = ran(session, HookPoint::Start, &hook.identity, &hook.hook, false);
        (Some(with_hooks(row, hooks)), vec![event])
    }

    /// Whether the product of this generation was started, as far as the
    /// server let it.
    async fn product_started(&self, session: &Session, row: &SessionObject) -> Result<bool> {
        let hooks = &row.extension.start_hooks;
        let released = hooks.iter().all(|h| match h.result {
            HookProgress::Succeeded => true,
            HookProgress::Failed => h.hook.on_failure == OnFailure::Warn,
            HookProgress::Pending | HookProgress::Sent => false,
        });
        if !released {
            return Ok(false);
        }
        let events = self.parts.store.session_events(session.id).await?;
        let mine = || events.iter().filter(|e| e.generation == row.generation);
        // An agent came, and no hook kept the plan from it.
        Ok(mine()
            .any(|e| e.reason == Reason::StartingProduct || e.to_state == SessionState::Running)
            && !mine().any(|e| e.reason == Reason::StartHookFailed))
    }

    /// Ends the product through the agent, and has it run the stop hooks
    /// (HOOK-04). None of them changes what comes next, and all of them end
    /// before the time that the backend needs.
    pub(super) async fn end_through_agent(
        &self,
        session: &Session,
        row: Option<&SessionObject>,
        mut order: StopOrder,
        deadline: Instant,
        progress: &mut Progress,
    ) -> Result<()> {
        let id = session.id;
        let hooks = &self.parts.config.hooks.stop;
        let Some(row) = row else {
            let _ = self.parts.agents.stop(id, order).await;
            return Ok(());
        };
        let (worker, results) = mpsc::unbounded_channel();
        self.memory().hooks.insert(id, (session.generation, worker));
        let mut listener = Listener {
            life: self,
            session: id,
            results,
        };
        // Read once more: until now the results went to the row.
        let fresh = self.parts.store.object(id, session.generation).await?;
        let row = fresh.as_ref().unwrap_or(row);
        let begun = row.extension.stop_hooks_started_at.is_some();
        let started = !hooks.is_empty() && self.product_started(session, row).await?;
        if started && !begun {
            order.stop_hooks = u32::try_from(hooks.len()).unwrap_or(u32::MAX);
        }
        // An agent that is not there hears nothing, and the backend ends the
        // processes in any case.
        let asked = self.parts.agents.stop(id, order).await.is_ok();
        if let Some((hook, _)) = given_up(session, row) {
            self.interrupted(session, &hook, asked, &mut listener)
                .await?;
        }
        if hooks.is_empty() {
            return Ok(());
        }
        if begun {
            self.log_note(session, "The stop hooks were not sent again.".to_owned())
                .await;
            return Ok(());
        }
        if !started {
            let note = "The stop hooks were not run: the product never started.";
            self.log_note(session, note.to_owned()).await;
            return Ok(());
        }
        let began = ObjectChange {
            generation: session.generation,
            stop_hooks_started_at: Some(self.now()),
            ..ObjectChange::default()
        };
        self.watched(self.parts.store.change_object(id, began, self.now()).await)?;
        progress.hooks_since = Some(Instant::now());
        self.run_stop_hooks(session, asked, deadline, &mut listener)
            .await
    }

    /// The end of the start hook that a stop has interrupted.
    async fn interrupted(
        &self,
        session: &Session,
        hook: &StartHook,
        asked: bool,
        listener: &mut Listener<'_>,
    ) -> Result<()> {
        let until = Instant::now() + if asked { INTERRUPTED } else { Duration::ZERO };
        let result = listener.result(&hook.identity, until).await.ok();
        match &result {
            Some(result) => self.log_hook(session, result).await,
            None => {
                let note = format!("The start hook {} had not ended.", hook.identity);
                self.log_note(session, note).await;
            }
        }
        let well = result.is_some_and(|r| r.outcome == HookOutcome::Succeeded);
        let store = &self.parts.store;
        let Some(row) = store.object(session.id, session.generation).await? else {
            return Ok(());
        };
        let Some((_, mut hooks)) = given_up(session, &row) else {
            return Ok(());
        };
        if well {
            for entry in hooks.iter_mut().filter(|h| h.identity == hook.identity) {
                entry.result = HookProgress::Succeeded;
            }
        }
        // Only the worker writes the row of a session that is being ended.
        let changed = with_hooks(&row, hooks);
        self.watched(store.change_object(session.id, changed, self.now()).await)?;
        let event = ran(session, HookPoint::Start, &hook.identity, &hook.hook, well);
        self.watched(store.record(vec![event], self.now()).await)
    }

    async fn run_stop_hooks(
        &self,
        session: &Session,
        asked: bool,
        deadline: Instant,
        listener: &mut Listener<'_>,
    ) -> Result<()> {
        let end = deadline.checked_sub(FOR_THE_BACKEND);
        let end = end.unwrap_or_else(Instant::now);
        let mut lost = !asked;
        for (index, hook) in self.parts.config.hooks.stop.iter().enumerate() {
            let identity = hook.identity(HookPoint::Stop, index);
            let left = end.saturating_duration_since(Instant::now());
            if !lost && left < SHORTEST {
                let note =
                    format!("The stop hook {identity} was not run: the stop has no time left.");
                self.log_note(session, note).await;
                continue;
            }
            let result = if lost {
                Err(Silence::Lost)
            } else {
                let most = units::Duration::secs(left.as_secs());
                let run = HookRun::of(hook, HookPoint::Stop, index, most);
                match self.parts.agents.hook(session.id, session.generation, run) {
                    Ok(()) => listener.result(&identity, end).await,
                    Err(_) => Err(Silence::Lost),
                }
            };
            match &result {
                Ok(result) => self.log_hook(session, result).await,
                Err(silence) => {
                    lost |= *silence == Silence::Lost;
                    let why = match silence {
                        Silence::Lost => "the agent of the session is not connected",
                        Silence::Late => "it had not ended when the time of the stop was over",
                    };
                    let note = format!("Warning: The stop hook {identity} failed: {why}.");
                    self.log_note(session, note).await;
                }
            }
            if lost {
                // An administrator who no longer waits has ended this too.
                let now = self.parts.store.session(session.id).await?;
                if now.is_none_or(|s| s.state == SessionState::Deleted) {
                    return Ok(());
                }
            }
            let well = result.is_ok_and(|r| r.outcome == HookOutcome::Succeeded);
            let event = ran(session, HookPoint::Stop, &identity, hook, well);
            let store = &self.parts.store;
            self.watched(store.record(vec![event], self.now()).await)?;
        }
        Ok(())
    }

    /// Says that a deletion which was forced ran no stop hook.
    pub(super) async fn note_forced(&self, session: &Session) -> Result<()> {
        if self.parts.config.hooks.stop.is_empty() {
            return Ok(());
        }
        let row = self
            .parts
            .store
            .object(session.id, session.generation)
            .await?;
        if row.is_some_and(|r| r.extension.stop_hooks_started_at.is_none()) {
            // The logs of the session have gone with it.
            tracing::info!(
                session = %session.id,
                "the stop hooks were not run: the deletion was forced"
            );
        }
        Ok(())
    }
}

/// What the hooks say before a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Before {
    /// The agent gets it.
    Plan,
    /// The record has changed: look again.
    Again,
}

/// What is left of the grace for the backend's stop.
pub(super) fn grace_after(hooks_since: Option<Instant>, grace: Duration) -> Duration {
    hooks_since.map_or(grace, |since| {
        grace.saturating_sub(since.elapsed()).max(LEAST_GRACE)
    })
}
