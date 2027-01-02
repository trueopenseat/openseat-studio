//! The worker: it carries out the intent of a session (LIFE-04, SOPS-01,
//! SOPS-03 and SOPS-06).
//!
//! [`Lifecycle::step`] looks at the store, does the one thing that comes
//! next and says when to look again. Nothing that it remembers between two
//! steps is needed: a step after a restart goes on from the store. So a
//! crash anywhere costs at most a repeated call, and every call is
//! idempotent by the name of the object.

use super::{Lifecycle, SYSTEM, ask, because, change, hooks, plain, told};
use openseat_studio_launch::DynLauncher;
use openseat_studio_store::model::{
    AgentCredential, IntentChange, LaunchToken, ObjectChange, SessionObject, Step,
};
use openseat_studio_types::agent::StopOrder;
use openseat_studio_types::error::{Error, ErrorCode, LastError, Result};
use openseat_studio_types::id::{AgentCredentialId, SessionId};
use openseat_studio_types::launcher::{
    BootstrapMaterial, HomeCreator, ListScope, ListedObject, ObjectRef, ObjectStatus, StartMark,
};
use openseat_studio_types::secret::AgentSecretKind;
use openseat_studio_types::session::{
    Intent, ObjectRowStatus, Reason, Session, SessionState, StateReason, Transition,
    is_starting_step,
};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How often the object of a start is looked at. Its events are quicker.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// How many launch tokens a generation gets. Each lives for
/// `agent.launch_token_ttl`, and all of them within the limit of the start.
const MOST_TOKENS: u32 = 32;
/// The signal of a stop where the plan cannot be made any more.
const STOP_SIGNAL: &str = "SIGTERM";

/// When a session is looked at again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    /// At once.
    Again,
    /// At this time, or when somebody wakes the worker.
    At(Timestamp),
    /// Nothing is left to do.
    Done,
}

/// What the worker remembers of the operation that it carries out.
#[derive(Default)]
pub(super) struct Progress {
    operation: Option<(SessionState, u32, Intent, Option<Timestamp>)>,
    /// From when the limits of the state count.
    began: Option<Timestamp>,
    /// The clock at the last step.
    looked: Option<Timestamp>,
    failures: u32,
    next_at: Option<Timestamp>,
    /// The start failed in a way that no repetition cures.
    hopeless: bool,
    last: Option<Error>,
    /// When the object of a start was first seen running.
    running_since: Option<Timestamp>,
    /// When the launch token is looked at again.
    token_at: Option<Timestamp>,
    /// The launch token that the backend did not deliver.
    undelivered: Option<AgentCredentialId>,
    /// The agent was asked to end the product, and its secrets are revoked.
    asked: bool,
    /// When the stop hooks of the generation began.
    pub(super) hooks_since: Option<Instant>,
}

impl Progress {
    /// Forgets another operation, and says from when the limits of this one
    /// count. A limit runs while an instance is active, and no longer
    /// (RECN-06).
    ///
    /// The clock of the host can be set back. The times that this remembers go
    /// back with it, so that nothing waits longer than it would have.
    fn follow(&mut self, session: &Session, since: Timestamp, now: Timestamp) -> Timestamp {
        let operation = (
            session.state,
            session.generation,
            session.intent,
            session.intent_at,
        );
        if self.operation != Some(operation) {
            // What comes after another operation waited for the call of that
            // one, so its time begins only here.
            let began = self.operation.is_some().then_some(now);
            *self = Self {
                operation: Some(operation),
                began,
                ..Self::default()
            };
        }
        if let Some(back) = self.looked.map(|l| l.since(now)).filter(|b| !b.is_zero()) {
            for time in [
                &mut self.began,
                &mut self.next_at,
                &mut self.running_since,
                &mut self.token_at,
            ] {
                *time = time.map(|t| t.minus(back));
            }
        }
        self.looked = Some(now);
        *self
            .began
            .get_or_insert(session.state_changed_at.max(since).min(now))
    }

    fn failed(&mut self, error: Error, now: Timestamp) {
        self.failures += 1;
        self.next_at = Some(now.plus(back_off(self.failures)));
        self.last = Some(error);
    }

    fn told(&self, reason: Reason) -> String {
        match &self.last {
            Some(error) => format!("{} The backend answered {}", reason.sentence(), told(error)),
            None => reason.sentence().to_owned(),
        }
    }
}

/// What stands first in the reason of a pod that failed to start where the
/// cluster itself said nothing (KUBE-05): the last error of a call, or what
/// did not happen.
fn verdict(reason: &StateReason, last: Option<&Error>) -> String {
    let code = match reason.code {
        Reason::AgentNeverConnected => ErrorCode::AgentNotConnected,
        _ => ErrorCode::LauncherStartFailed,
    };
    last.map_or_else(|| told(&Error::of(code)), told)
}

/// Five seconds, doubled after each failure, up to five minutes (LIFE-06).
pub(super) fn back_off(failures: u32) -> Duration {
    let steps = failures.saturating_sub(1).min(6);
    Duration::from_secs((5 << steps).min(300))
}

/// Why an operation did not get to its end.
enum Halt {
    /// Another writer changed the session. What it wants now is in the store.
    Moved,
    /// The backend refused or failed.
    Backend(Error),
    /// The Studio's own failure, such as a store that is away.
    Own(Error),
}

impl From<Error> for Halt {
    fn from(error: Error) -> Self {
        Self::Own(error)
    }
}

/// The point of the monotonic clock that lies this long ahead.
fn ahead(left: Duration) -> Instant {
    Instant::now() + left
}

pub(super) fn reference(row: &SessionObject, nonce: String) -> ObjectRef {
    ObjectRef {
        backend: row.backend.clone(),
        name: row.object_name.clone(),
        nonce,
    }
}

/// Whether an object with the name of a row was made by the start of the row
/// (RECN-04 rule 5). Without a mark on either side nobody can say so, also
/// where both are from before the marks.
pub(super) fn made_for(row: &SessionObject, object: &ListedObject) -> bool {
    object.generation == row.generation
        && row.start_mark.is_some()
        && object.start_mark == row.start_mark
}

/// Whether a program of the operator does not know a part of the request. It
/// would not know it the next time either (BCON-02).
fn is_not_understood(error: &Error) -> bool {
    let detail = error.detail.get("detail").and_then(|d| d.as_str());
    detail.is_some_and(|d| d.starts_with("unknown_field:") || d.starts_with("unknown_operation:"))
}

impl Lifecycle {
    /// Does what comes next for a session.
    pub(super) async fn step(&self, id: SessionId, progress: &mut Progress) -> Result<Next> {
        let Some(since) = self.active_since() else {
            return Ok(Next::Done);
        };
        let Some(session) = self.parts.store.session(id).await? else {
            return Ok(Next::Done);
        };
        if self.is_held(&session) {
            return Ok(Next::Done);
        }
        let from = progress.follow(&session, since, self.now());
        match session.state {
            SessionState::Pending => self.take(&session, from, progress).await,
            SessionState::Starting => self.launch(&session, from, progress).await,
            SessionState::Stopping => self.finish_stop(&session, from, progress).await,
            SessionState::Deleting => self.finish_delete(&session, progress).await,
            _ => Ok(Next::Done),
        }
    }

    /// Whether nobody drives the session, because this run only reports and
    /// the intent is older than it (RECN-07).
    pub(super) fn is_held(&self, session: &Session) -> bool {
        self.memory().held.get(&session.id) == Some(&session.intent_at)
    }

    async fn row(&self, session: &Session) -> Result<SessionObject> {
        self.parts
            .store
            .object(session.id, session.generation)
            .await?
            .ok_or_else(|| {
                tracing::error!(session = %session.id, "a session has no row for its object");
                Error::of(ErrorCode::InternalUnexpected)
            })
    }

    /// The start mark of a row. A row of a version without marks gets one
    /// here, before a backend is asked to start anything for it (DL-357).
    async fn mark(&self, session: &Session, row: &SessionObject) -> Result<StartMark> {
        if let Some(mark) = &row.start_mark {
            return Ok(mark.clone());
        }
        let marked = ObjectChange {
            generation: row.generation,
            start_mark: Some(StartMark::random()?),
            ..ObjectChange::default()
        };
        let store = &self.parts.store;
        self.watched(store.change_object(session.id, marked, self.now()).await)?;
        // The one that stands in the row is the one that counts.
        self.row(session)
            .await?
            .start_mark
            .ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))
    }

    /// `pending`: judges the start once more, and takes it or ends it.
    /// A backend that does not answer has refused nothing, so it is asked
    /// again until the limit.
    async fn take(
        &self,
        session: &Session,
        from: Timestamp,
        progress: &mut Progress,
    ) -> Result<Next> {
        let limit = from.plus(self.parts.config.lifecycle.pending_timeout.std());
        let left = limit.since(self.now());
        if let Some(at) = progress.next_at.filter(|at| self.now() < *at) {
            return Ok(Next::At(at.min(limit)));
        }
        let mut unanswered = None;
        let judged = async {
            let owner = self.people.user(session.spec.owner).await?;
            if owner.is_none_or(|u| u.disabled_at.is_some()) {
                let reason = plain(Reason::OwnerNotPermitted);
                return Ok(Step::Transition(Transition::T3, reason));
            }
            let row = self.row(session).await?;
            let refused = |error: &Error| {
                let code = match error.code {
                    ErrorCode::LauncherProtectionMissing => Reason::LaunchRefusedProtection,
                    // There the owner mapping is what keeps people apart.
                    ErrorCode::IdentityMappingConflict if self.runs_pods(&row.backend) => {
                        Reason::LaunchRefusedProtection
                    }
                    _ => Reason::LauncherError,
                };
                let text = format!("{} {}", code.sentence(), told(error));
                Ok(Step::Transition(Transition::T3, because(code, text)))
            };
            let identity = identity(&row)?;
            let mark = self.mark(session, &row).await?;
            let request = self
                .launch_request(
                    session,
                    session.generation,
                    mark,
                    &identity,
                    row.extension.scripted.as_ref(),
                )
                .await;
            let request = match request {
                Ok(request) => request,
                Err(error) if error.code == ErrorCode::StoreUnavailable => return Err(error),
                Err(error) => return refused(&error),
            };
            match self.judge(&request, &row.backend, true).await {
                Ok(_) => Ok(Step::Transition(
                    Transition::T2,
                    plain(Reason::CreatingSession),
                )),
                Err(error)
                    if error.code == ErrorCode::LauncherUnavailable
                        && !is_not_understood(&error) =>
                {
                    unanswered = Some(error);
                    Ok(Step::Same)
                }
                Err(error) => refused(&error),
            }
        };
        let step = match tokio::time::timeout(left, judged).await {
            Ok(step) if !left.is_zero() => step?,
            _ => {
                let code = Reason::PendingTimeout;
                Step::Transition(Transition::T3, because(code, progress.told(code)))
            }
        };
        if let Some(error) = unanswered {
            tracing::warn!(session = %session.id, %error, "a backend did not judge a start");
            progress.failed(error, self.now());
            // The limit is short, so the pauses do not grow as elsewhere.
            progress.next_at = Some(self.now().plus(back_off(1)));
            return Ok(Next::Again);
        }
        if let Step::Transition(Transition::T3, reason) = &step {
            self.log_note(session, reason.detail.clone()).await;
        }
        self.write(session, change(session, step, SYSTEM), vec![])
            .await?;
        Ok(Next::Again)
    }

    fn start_limit(&self, backend: &str, from: Timestamp) -> Timestamp {
        let config = &self.parts.config;
        let limit = self.entry(backend).and_then(|b| b.start_timeout);
        from.plus(limit.unwrap_or(config.lifecycle.start_timeout).std())
    }

    /// `starting`: makes the object, and then watches it until the agent
    /// says that the product is ready.
    async fn launch(
        &self,
        session: &Session,
        from: Timestamp,
        progress: &mut Progress,
    ) -> Result<Next> {
        let row = self.row(session).await?;
        let limit = self.start_limit(&row.backend, from);
        let now = self.now();
        if now >= limit {
            let reason = because(Reason::StartTimeout, progress.told(Reason::StartTimeout));
            // With an object there, the call that failed was repeated and worked.
            let last = progress.last.as_ref().filter(|_| row.nonce.is_none());
            return self.fail_start(session, &row, reason, last).await;
        }
        if let Some(nonce) = row.nonce.clone() {
            return self.watch(session, &row, nonce, limit, progress).await;
        }
        if progress.hopeless {
            return Ok(Next::At(limit));
        }
        if let Some(at) = progress.next_at.filter(|at| now < *at) {
            return Ok(Next::At(at.min(limit)));
        }
        match self.create(session, &row, ahead(limit.since(now))).await {
            Ok(()) | Err(Halt::Moved) => Ok(Next::Again),
            Err(Halt::Own(error)) => Err(error),
            Err(Halt::Backend(error)) => {
                self.note_refusal(session, &error).await?;
                progress.hopeless = !matches!(
                    error.code,
                    ErrorCode::LauncherUnavailable | ErrorCode::LauncherStartFailed
                ) || is_not_understood(&error);
                if error.code == ErrorCode::LauncherUnavailable {
                    self.note_backend(&row.backend, false);
                }
                tracing::warn!(session = %session.id, %error, "a call of a start failed");
                self.log_note(session, told(&error)).await;
                progress.failed(error, self.now());
                self.explain(session, progress).await?;
                Ok(Next::Again)
            }
        }
    }

    /// Writes the last failure of the backend beside the reason.
    async fn explain(&self, session: &Session, progress: &Progress) -> Result<()> {
        let Some(now) = self.parts.store.session(session.id).await? else {
            return Ok(());
        };
        if now.state != session.state || now.generation != session.generation {
            return Ok(());
        }
        let code = now.reason.code;
        let detail = progress.told(code);
        if detail != now.reason.detail {
            let step = Step::Reason(because(code, detail));
            self.write(&now, change(&now, step, SYSTEM), vec![]).await?;
        }
        Ok(())
    }

    /// Moves a start to its next sub-step, unless it is there or further.
    async fn progress_to(&self, session: &Session, code: Reason) -> Result<Session, Halt> {
        if !is_starting_step(session.reason.code, code) {
            return Ok(session.clone());
        }
        let step = Step::Reason(plain(code));
        self.write(session, change(session, step, SYSTEM), vec![])
            .await?
            .ok_or(Halt::Moved)
    }

    /// Whether the generation is still wanted. Asked between two calls, so
    /// that a stop or a delete goes on as soon as the call in flight is back.
    async fn still_starts(&self, session: &Session) -> Result<(), Halt> {
        match self.parts.store.session(session.id).await? {
            Some(now)
                if now.state == SessionState::Starting && now.generation == session.generation =>
            {
                Ok(())
            }
            _ => Err(Halt::Moved),
        }
    }

    async fn create(
        &self,
        session: &Session,
        row: &SessionObject,
        deadline: Instant,
    ) -> Result<(), Halt> {
        let launcher = self.parts.backends.get(&row.backend);
        let launcher = launcher.map_err(Halt::Backend)?;
        self.progress_to(session, Reason::PreparingHome).await?;
        let identity = identity(row)?;
        let mark = self.mark(session, row).await?;
        let request = self
            .launch_request(
                session,
                session.generation,
                mark,
                &identity,
                row.extension.scripted.as_ref(),
            )
            .await
            .map_err(|error| match error.code {
                ErrorCode::StoreUnavailable => Halt::Own(error),
                _ => Halt::Backend(error),
            })?;
        let home = launcher
            .prepare_home(
                session.spec.owner,
                identity.clone(),
                session.spec.home,
                deadline,
            )
            .await
            .map_err(Halt::Backend)?;
        if home.created_by == HomeCreator::Launcher {
            self.note_new_home(session, &identity).await?;
        }
        self.still_starts(session).await?;

        // A new token for each attempt: the agent of an earlier one may have
        // used the last.
        let (credential, material) = self.launch_token(session, &row.backend)?;
        let store = &self.parts.store;
        self.watched(store.add_agent_credential(credential).await)?;
        // `start` judges an object that has the name already before it places
        // the material, so nothing is placed ahead of it (DL-381).
        let object = launcher
            .start(request, material, deadline)
            .await
            .map_err(Halt::Backend)?;
        self.note_backend(&row.backend, true);
        self.record(session, object.nonce).await?;
        Ok(())
    }

    /// A new launch token, and the material that brings it to the agent.
    fn launch_token(
        &self,
        session: &Session,
        backend: &str,
    ) -> Result<(AgentCredential, BootstrapMaterial)> {
        let token = AgentSecretKind::Launch.random()?;
        let config = &self.parts.config;
        let backend = config.backends.iter().find(|b| b.name == backend);
        // The caller has the launcher of this name already.
        let backend = backend.unwrap_or_else(|| config.default_backend());
        let (server_address, trust_anchor) = config.agent_address(backend);
        let credential = AgentCredential {
            id: AgentCredentialId::new(),
            session_id: session.id,
            generation: session.generation,
            kind: AgentSecretKind::Launch,
            secret_hash: token.hash(),
            expires_at: self.now().plus(config.agent.launch_token_ttl.std()),
            used_at: None,
            revoked_at: None,
            replaced_by: None,
        };
        let material = BootstrapMaterial {
            launch_token: token,
            server_address,
            trust_anchor,
            session_id: session.id,
            generation: session.generation,
            handle: session.handle.clone(),
        };
        Ok((credential, material))
    }

    /// Gives the object of a start a fresh launch token once the one it has
    /// expired unused, as in a long pull of an image (AGNT-02 step 1). It says
    /// when to look again, and nothing where the generation gets no other.
    ///
    /// The store voids the old token before the new one is on its way. A crash
    /// between the two costs the life of one token.
    async fn renew_token(
        &self,
        session: &Session,
        row: &SessionObject,
        limit: Timestamp,
        progress: &mut Progress,
    ) -> Result<Option<Timestamp>> {
        let now = self.now();
        if let Some(at) = progress.token_at.filter(|at| now < *at) {
            return Ok(Some(at));
        }
        let (credential, material) = self.launch_token(session, &row.backend)?;
        let (id, end) = (credential.id, credential.expires_at);
        let store = &self.parts.store;
        let renewed = store.renew_launch_token(credential, progress.undelivered, MOST_TOKENS, now);
        progress.token_at = match self.watched(renewed.await)? {
            // Not before the start is over.
            LaunchToken::Closed => Some(limit),
            LaunchToken::Stands(end) => Some(end),
            LaunchToken::Renewed => {
                let object = session.handle.object_name(session.generation);
                let launcher = self.parts.backends.get(&row.backend)?;
                let deadline = ahead(limit.since(now));
                match launcher.agent_bootstrap(object, material, deadline).await {
                    Ok(_) => {
                        progress.undelivered = None;
                        Some(end)
                    }
                    Err(error) => {
                        tracing::warn!(session = %session.id, %error, "a launch token was not delivered");
                        progress.undelivered = Some(id);
                        progress.failures += 1;
                        Some(self.now().plus(back_off(progress.failures)))
                    }
                }
            }
        };
        Ok(progress.token_at)
    }

    /// Records the object that a start made. The session may have moved on
    /// in the meantime; the object is recorded all the same, so that what
    /// follows finds it.
    async fn record(&self, session: &Session, nonce: String) -> Result<()> {
        loop {
            let Some(now) = self.parts.store.session(session.id).await? else {
                return Ok(());
            };
            let mine = now.generation == session.generation;
            let mut object = ObjectChange {
                generation: session.generation,
                nonce: Some(nonce.clone()),
                ..ObjectChange::default()
            };
            if !mine || matches!(now.state, SessionState::Stopping | SessionState::Deleting) {
                // The row says already what is to become of the object.
                let store = &self.parts.store;
                return self.watched(store.change_object(session.id, object, self.now()).await);
            }
            object.status = Some(ObjectRowStatus::Present);
            let step = if now.state == SessionState::Starting
                && is_starting_step(now.reason.code, Reason::WaitingForAgent)
            {
                Step::Reason(plain(Reason::WaitingForAgent))
            } else {
                // The agent was quicker than the answer of the backend.
                Step::Same
            };
            let mut recorded = change(&now, step, SYSTEM);
            recorded.object = Some(object);
            if self.write(&now, recorded, vec![]).await?.is_some() {
                return Ok(());
            }
        }
    }

    async fn watch(
        &self,
        session: &Session,
        row: &SessionObject,
        nonce: String,
        limit: Timestamp,
        progress: &mut Progress,
    ) -> Result<Next> {
        let launcher = self.parts.backends.get(&row.backend);
        let status = match launcher {
            Ok(launcher) => ask(launcher.status(reference(row, nonce))).await,
            Err(error) => Err(error),
        };
        // After the status, so that the last lines of an object that ended
        // are in the copy.
        self.copy_log(session, row).await;
        let now = self.now();
        let answered = !matches!(status, Err(_) | Ok(ObjectStatus::Unknown { .. }));
        self.note_backend(&row.backend, answered);
        // Whether there is something that the material can be placed in.
        let there = matches!(
            status,
            Ok(ObjectStatus::Creating | ObjectStatus::Running { .. })
        );
        match status {
            Ok(ObjectStatus::Exited { code, signal, .. }) => {
                let detail = ended(code, signal);
                return self
                    .fail_start(session, row, because(Reason::ObjectExited, detail), None)
                    .await;
            }
            Ok(ObjectStatus::Running { .. }) => {
                progress.running_since.get_or_insert(now);
            }
            // Only the limit ends the start then. An object that is not there
            // is not made twice, and one that nobody can see may be there.
            Ok(ObjectStatus::Absent) => {
                let missing = "The process or container of the session is missing.";
                if session.reason.detail != missing {
                    let step = Step::Reason(because(session.reason.code, missing));
                    self.write(session, change(session, step, SYSTEM), vec![])
                        .await?;
                    return Ok(Next::Again);
                }
            }
            Ok(ObjectStatus::Creating | ObjectStatus::Unknown { .. }) | Err(_) => {}
        }
        let mut next = limit.min(now.plus(LOOK_EVERY));
        let reconnect_grace = self.parts.config.agent.reconnect_grace.std();
        if let Some(at) = hooks::overdue_at(row, reconnect_grace) {
            if now >= at {
                let reason = hooks::never_answered(row);
                return self.fail_start(session, row, reason, None).await;
            }
            next = next.min(at);
        }
        let waits = is_starting_step(session.reason.code, Reason::StartingProduct);
        if let Some(seen) = progress.running_since.filter(|_| waits) {
            let timeout = self.parts.config.agent.connect_timeout.std();
            let connect = seen.plus(timeout);
            if now >= connect {
                return self
                    .fail_start(session, row, plain(Reason::AgentNeverConnected), None)
                    .await;
            }
            next = next.min(connect);
        }
        if there
            && waits
            && let Some(at) = self.renew_token(session, row, limit, progress).await?
        {
            next = next.min(at);
        }
        Ok(Next::At(next))
    }

    /// Ends a start (T5). The object stays, and the log keeps its last lines.
    /// A pod whose agent never connected goes: there is nothing in it that
    /// the log has not, and it would hold the home of its person (LIFE-04,
    /// rule 4).
    async fn fail_start(
        &self,
        session: &Session,
        row: &SessionObject,
        mut reason: StateReason,
        last: Option<&Error>,
    ) -> Result<Next> {
        self.copy_log(session, row).await;
        let goes = self.runs_pods(&row.backend) && self.never_connected(session);
        if goes {
            let said = self.verdict_of_backend(session).await;
            let said = said.unwrap_or_else(|| verdict(&reason, last));
            reason.detail = format!("{said} {}", reason.detail);
        }
        self.log_note(session, reason.detail.clone()).await;
        let step = Step::Transition(Transition::T5, reason);
        let mut failed = change(session, step, SYSTEM);
        let (object, events) = self.abandon_hook(session, row).await;
        failed.object = object;
        if self.write(session, failed, events).await?.is_some() {
            self.close_log(session.id, session.generation);
            if goes {
                self.clear_away(session, row).await?;
            }
        }
        Ok(Next::Again)
    }

    fn never_connected(&self, session: &Session) -> bool {
        is_starting_step(session.reason.code, Reason::StartingProduct)
            && self.memory().connected.get(&session.id) != Some(&session.generation)
    }

    /// Deletes the object of a start that failed, once. Where that does not
    /// work, it stays as after every other start that failed.
    async fn clear_away(&self, session: &Session, row: &SessionObject) -> Result<()> {
        let Some(nonce) = row.nonce.clone() else {
            return Ok(());
        };
        let deadline = ahead(self.parts.config.lifecycle.delete_timeout.std());
        let deleted = async {
            let launcher = self.parts.backends.get(&row.backend)?;
            launcher.delete(reference(row, nonce), deadline).await
        };
        if let Err(error) = deleted.await {
            tracing::warn!(session = %session.id, %error, "the object of a start that failed stays");
            return Ok(());
        }
        let removed = ObjectChange {
            generation: row.generation,
            status: Some(ObjectRowStatus::Removed),
            ..ObjectChange::default()
        };
        let store = &self.parts.store;
        self.watched(store.change_object(session.id, removed, self.now()).await)
    }

    /// `stopping`: ends and removes every object of the session, and says so
    /// only when the backend confirmed it.
    async fn finish_stop(
        &self,
        session: &Session,
        from: Timestamp,
        progress: &mut Progress,
    ) -> Result<Next> {
        let limit = from.plus(self.parts.config.lifecycle.stop_timeout.std());
        let now = self.now();
        let give_up = |code: Reason, progress: &Progress| {
            let reason = because(code, progress.told(code));
            change(session, Step::Transition(Transition::T9, reason), SYSTEM)
        };
        if now >= limit {
            let change = give_up(Reason::StopTimeout, progress);
            self.write(session, change, vec![]).await?;
            return Ok(Next::Again);
        }
        if let Some(at) = progress.next_at.filter(|at| now < *at) {
            return Ok(Next::At(at.min(limit)));
        }
        match self
            .remove_objects(session, progress, ahead(limit.since(now)))
            .await
        {
            Ok(()) => {
                let step = Step::Transition(Transition::T8, plain(Reason::Stopped));
                self.write(session, change(session, step, SYSTEM), vec![])
                    .await?;
                self.close_log(session.id, session.generation);
                Ok(Next::Again)
            }
            Err(Halt::Moved) => Ok(Next::Again),
            Err(Halt::Own(error)) => Err(error),
            Err(Halt::Backend(error)) => {
                tracing::warn!(session = %session.id, %error, "a stop failed");
                self.note_refusal(session, &error).await?;
                let unavailable = error.code == ErrorCode::LauncherUnavailable;
                let not_understood = is_not_understood(&error);
                let late = error.detail.contains_key("deadline");
                progress.failed(error, self.now());
                if unavailable && !not_understood {
                    return Ok(Next::Again);
                }
                let code = if late {
                    Reason::StopTimeout
                } else {
                    Reason::LauncherError
                };
                let change = give_up(code, progress);
                self.write(session, change, vec![]).await?;
                Ok(Next::Again)
            }
        }
    }

    /// `deleting`: as a stop, again and again until the backend confirms it.
    async fn finish_delete(&self, session: &Session, progress: &mut Progress) -> Result<Next> {
        let now = self.now();
        // The count and the time stand in the store, so a restart neither
        // hurries nor forgets. A failure of the future is one before the clock
        // was set back, and holds nothing up.
        let last = session.intent_last_error.as_ref().filter(|l| l.at <= now);
        let next = last.map(|l| l.at.plus(back_off(session.intent_attempts)));
        if let Some(at) = next.filter(|at| now < *at) {
            return Ok(Next::At(at));
        }
        let limit = self.parts.config.lifecycle.delete_timeout.std();
        match self.remove_objects(session, progress, ahead(limit)).await {
            Ok(()) => {
                let step = Step::Transition(Transition::T17, plain(Reason::Deleted));
                let mut gone = change(session, step, SYSTEM);
                gone.revoke_agent = true;
                if self.write(session, gone, vec![]).await?.is_some() {
                    self.forget(session.id);
                }
                Ok(Next::Again)
            }
            Err(Halt::Moved) => Ok(Next::Again),
            Err(Halt::Own(error)) => Err(error),
            Err(Halt::Backend(error)) => {
                tracing::warn!(session = %session.id, %error, "an attempt to delete failed");
                // The attempts have no end, and the same refusal is told once.
                let last = session.intent_last_error.as_ref();
                if last.is_none_or(|last| last.code != error.code) {
                    self.note_refusal(session, &error).await?;
                }
                let code = Reason::DeleteRequested;
                let detail = format!("{} The backend answered {}", code.sentence(), told(&error));
                let step = Step::Reason(because(code, detail));
                let mut failed = change(session, step, SYSTEM);
                failed.intent = Some(IntentChange {
                    intent: Intent::Delete,
                    at: None,
                    actor: None,
                    attempts: session.intent_attempts + 1,
                    last_error: Some(LastError {
                        code: error.code,
                        at: self.now(),
                    }),
                });
                self.write(session, failed, vec![]).await?;
                Ok(Next::Again)
            }
        }
    }

    /// Ends the product through the agent, takes the agent's secrets, and
    /// then stops and deletes every object that may exist.
    async fn remove_objects(
        &self,
        session: &Session,
        progress: &mut Progress,
        deadline: Instant,
    ) -> Result<(), Halt> {
        let rows = self.parts.store.objects(session.id).await?;
        let current = rows.iter().find(|r| r.generation == session.generation);
        let order = self.stop_order(session, current);
        let grace = order.grace.std();
        if !progress.asked {
            self.end_through_agent(session, current, order, deadline, progress)
                .await?;
            self.watched(self.parts.agents.revoke(session.id).await)?;
            progress.asked = true;
        }
        let grace = hooks::grace_after(progress.hooks_since, grace);
        // The one that runs comes first, and one that cannot be removed keeps
        // no other: what fails is told when all of them were tried.
        let mut first = Ok(());
        for row in rows
            .iter()
            .rev()
            .filter(|r| r.status != ObjectRowStatus::Removed)
        {
            let gone = match self.parts.backends.get(&row.backend) {
                Ok(launcher) => {
                    self.remove_object(session, row, &launcher, grace, deadline)
                        .await
                }
                Err(error) => Err(Halt::Backend(error)),
            };
            self.note_backend(
                &row.backend,
                !matches!(&gone, Err(Halt::Backend(e)) if e.code == ErrorCode::LauncherUnavailable),
            );
            match gone {
                Ok(()) => {}
                Err(Halt::Backend(error)) => {
                    if first.is_ok() {
                        first = Err(Halt::Backend(error));
                    }
                }
                // Another writer or the store itself: nothing goes on.
                other => return other,
            }
        }
        first
    }

    async fn remove_object(
        &self,
        session: &Session,
        row: &SessionObject,
        launcher: &Arc<dyn DynLauncher>,
        grace: Duration,
        deadline: Instant,
    ) -> Result<(), Halt> {
        let unsure = |what: &str| {
            Halt::Backend(Error::new(
                ErrorCode::LauncherUnavailable,
                format!("The backend did not say {what}."),
            ))
        };
        let nonce = if let Some(nonce) = row.nonce.clone() {
            nonce
        } else {
            // The start may have made an object whose name alone is known.
            let scope = ListScope::Session {
                session_id: session.id,
            };
            let listing = ask(launcher.list(scope)).await.map_err(Halt::Backend)?;
            let account = row.identity.as_ref().map(|i| i.name.as_str());
            if !listing.is_complete_for(account) {
                return Err(unsure("which objects exist"));
            }
            let named = |o: &&ListedObject| o.reference.name == row.object_name;
            let named: Vec<_> = listing.objects.iter().filter(named).collect();
            let nonce = match named[..] {
                [] => return Ok(()),
                [one] if made_for(row, one) => one.reference.nonce.clone(),
                // It may be ours, from before the marks, or somebody
                // else's. So it is not touched, and nobody says that
                // nothing of the session runs.
                _ => return Err(Halt::Backend(Error::of(ErrorCode::LauncherObjectConflict))),
            };
            let known = ObjectChange {
                generation: row.generation,
                nonce: Some(nonce.clone()),
                ..ObjectChange::default()
            };
            let store = &self.parts.store;
            self.watched(store.change_object(session.id, known, self.now()).await)?;
            nonce
        };
        let object = reference(row, nonce.clone());
        launcher
            .stop(object.clone(), grace, deadline)
            .await
            .map_err(Halt::Backend)?;
        if row.generation == session.generation
            && session.state == SessionState::Stopping
            && self.never_ran(session).await?
        {
            let known = SessionObject {
                nonce: Some(nonce),
                ..row.clone()
            };
            self.copy_log(session, &known).await;
        }
        launcher
            .delete(object.clone(), deadline)
            .await
            .map_err(Halt::Backend)?;
        match ask(launcher.status(object)).await {
            Ok(ObjectStatus::Absent) => Ok(()),
            Ok(ObjectStatus::Unknown { .. }) | Err(_) => Err(unsure("whether the object is gone")),
            Ok(_) => Err(Halt::Backend(Error::new(
                ErrorCode::LauncherStopFailed,
                "The object exists after its deletion.",
            ))),
        }
    }

    /// Whether the stop replaced a start, whose log is still open.
    async fn never_ran(&self, session: &Session) -> Result<bool> {
        let events = self.parts.store.session_events(session.id).await?;
        Ok(events
            .iter()
            .rev()
            .find(|e| e.to_state == SessionState::Stopping)
            .is_some_and(|e| e.from_state == Some(SessionState::Starting)))
    }

    /// The signal of the plan and the grace of a stop, which is the shorter
    /// of the plan's and the configuration's.
    fn stop_order(&self, session: &Session, row: Option<&SessionObject>) -> StopOrder {
        let most = self.parts.config.lifecycle.stop_grace;
        let host = self.session_host(&session.handle);
        let plan = row.and_then(|row| {
            let identity = row.identity.as_ref()?;
            let name = &row.object_name;
            self.parts
                .catalogue
                // A script has no say in how its session ends.
                .plan(
                    &session.spec.session_type,
                    &row.backend,
                    name,
                    identity,
                    &host,
                    None,
                )
                .ok()
        });
        match plan {
            Some(plan) => StopOrder {
                signal: plan.stop_signal,
                grace: if plan.stop_grace.std() < most.std() {
                    plan.stop_grace
                } else {
                    most
                },
                stop_hooks: 0,
            },
            None => StopOrder {
                signal: STOP_SIGNAL.to_owned(),
                grace: units::Duration::clone(&most),
                stop_hooks: 0,
            },
        }
    }

    /// Drops what is remembered about a session that is gone.
    pub(super) fn forget(&self, id: SessionId) {
        let mut memory = self.memory();
        memory.tails.retain(|(session, _), _| *session != id);
        memory.connected.remove(&id);
        memory.away.remove(&id);
        memory.idle.remove(&id);
        memory.ports.remove(&id);
        memory.carried.remove(&id);
        memory.held.remove(&id);
    }
}

fn identity(row: &SessionObject) -> Result<openseat_studio_types::identity::PosixIdentity> {
    row.identity.clone().ok_or_else(|| {
        tracing::error!(session = %row.session_id, "the row of an object has no identity");
        Error::of(ErrorCode::InternalUnexpected)
    })
}

/// How a process ended, for a person.
pub(super) fn ended(code: Option<i32>, signal: Option<i32>) -> String {
    let sentence = Reason::ObjectExited.sentence();
    match (code, signal) {
        (Some(code), _) => format!("{sentence} Its exit code was {code}."),
        (None, Some(signal)) => format!("{sentence} The signal {signal} ended it."),
        (None, None) => sentence.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::back_off;

    #[test]
    fn the_pause_doubles_up_to_five_minutes() {
        let seconds: Vec<_> = (1..9).map(|n| back_off(n).as_secs()).collect();
        assert_eq!(seconds, [5, 10, 20, 40, 80, 160, 300, 300]);
    }
}
