//! What agents say (parts 20 and 23).

use super::{Lifecycle, SYSTEM, because, by, change, plain};
use crate::agents::Events;
use openseat_studio_store::model::Step;
use openseat_studio_types::agent::{AgentFrame, AgentLogStream, ExitReason, ExitReport};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::launcher::{BoxFuture, ObjectStatus, Plan};
use openseat_studio_types::session::{
    LifecycleActor, Reason, Session, SessionState, Transition, is_starting_step,
};
use openseat_studio_types::time::Timestamp;

impl Lifecycle {
    async fn agent_connected(
        &self,
        id: SessionId,
        generation: u32,
    ) -> Result<(Session, Option<Plan>)> {
        if self.active_since().is_none() {
            // The next run would not know that the agent is there.
            return Err(Error::of(ErrorCode::StoreLeaseHeld));
        }
        loop {
            let session = self.parts.store.session(id).await?;
            let Some(session) = session.filter(|s| s.generation == generation) else {
                return Err(Error::of(ErrorCode::AgentCredentialRevoked));
            };
            let agent = by(LifecycleActor::Agent);
            let step = match session.state {
                SessionState::Starting
                    if is_starting_step(session.reason.code, Reason::StartingProduct) =>
                {
                    Step::Reason(plain(Reason::StartingProduct))
                }
                SessionState::Failed if session.reason.code == Reason::AgentUnreachable => {
                    Step::Transition(Transition::T12, plain(Reason::AgentReconnected))
                }
                SessionState::Lost if self.is_found(&session).await? => {
                    Step::Transition(Transition::T14, plain(Reason::ObjectFound))
                }
                _ => {
                    if !self.note_agent(id, generation) {
                        // Read once more now that the check of the contacts
                        // sees the agent: it may have just failed the session.
                        continue;
                    }
                    // An agent that already has a plan keeps it. One that
                    // began again inside a running session needs it.
                    let plan = match (session.state, self.plan(&session).await) {
                        (SessionState::Failed, _) => None,
                        (_, Ok(plan)) => Some(plan),
                        (SessionState::Starting, Err(error)) => return Err(error),
                        (_, Err(error)) => {
                            tracing::warn!(%error, session = %id, "the plan cannot be made any more");
                            None
                        }
                    };
                    return Ok((session, plan));
                }
            };
            let found = matches!(step, Step::Transition(Transition::T14, _));
            let moved = self
                .write(&session, change(&session, step, agent), vec![])
                .await?;
            if let Some(session) = moved.filter(|_| found) {
                self.owner_may(session).await?;
            }
        }
    }

    /// Notes that the agent is there, and says whether that was known.
    fn note_agent(&self, id: SessionId, generation: u32) -> bool {
        let mut memory = self.memory();
        memory.away.remove(&id);
        memory.connected.insert(id, generation) == Some(generation)
    }

    async fn plan(&self, session: &Session) -> Result<Plan> {
        let row = self
            .parts
            .store
            .object(session.id, session.generation)
            .await?;
        let identity = row
            .as_ref()
            .and_then(|r| r.identity.as_ref())
            .ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))?;
        let name = session.handle.object_name(session.generation);
        let host = self.session_host(&session.handle);
        self.parts
            .catalogue
            .plan(&session.spec.session_type, &name, identity, &host)
    }

    /// Whether the backend says that the object of a lost session is there.
    async fn is_found(&self, session: &Session) -> Result<bool> {
        let row = self
            .parts
            .store
            .object(session.id, session.generation)
            .await?;
        let status = match row {
            Some(row) => self.status_of(&row).await,
            None => return Ok(false),
        };
        Ok(matches!(
            status,
            Ok(ObjectStatus::Creating | ObjectStatus::Running { .. })
        ))
    }

    /// Stops a session that came back while its owner may not use it any
    /// more (DL-308).
    pub(super) async fn owner_may(&self, session: Session) -> Result<()> {
        let owner = self.people.user(session.spec.owner).await?;
        if owner.is_none_or(|u| u.disabled_at.is_some()) {
            self.stop_by_policy(session).await?;
        }
        Ok(())
    }

    async fn report(&self, id: SessionId, generation: u32, frame: AgentFrame) -> Result<()> {
        let now = self.now();
        match frame {
            AgentFrame::Ready(_) => self.product_ready(id, generation).await,
            AgentFrame::Exit(exit) => self.product_ended(id, generation, &exit).await,
            AgentFrame::Log(report) => {
                let session = self.parts.store.session(id).await?;
                if !session.is_some_and(|s| {
                    s.generation == generation && s.state == SessionState::Starting
                }) {
                    return Ok(());
                }
                let stream = match report.stream {
                    AgentLogStream::Stdout => "stdout",
                    AgentLogStream::Stderr => "stderr",
                    AgentLogStream::Log => "log",
                };
                self.log_lines(id, generation, now, stream, &report.lines)
                    .await
            }
            AgentFrame::Activity(report) => {
                let told = report
                    .last_stream_activity_at
                    .into_iter()
                    .chain(report.terminal_input_at)
                    .max();
                if let Some(at) = told {
                    self.note_activity(id, generation, at.min(now));
                }
                Ok(())
            }
            // A product that is slow for a while changes no state, and the
            // ports are read when the stage that shares them needs them.
            _ => Ok(()),
        }
    }

    fn note_activity(&self, id: SessionId, generation: u32, at: Timestamp) {
        let mut memory = self.memory();
        if memory.connected.get(&id) == Some(&generation) {
            let last = memory.activity.entry(id).or_insert(at);
            *last = at.max(*last);
        }
    }

    async fn product_ready(&self, id: SessionId, generation: u32) -> Result<()> {
        loop {
            let session = self.parts.store.session(id).await?;
            let Some(session) =
                session.filter(|s| s.generation == generation && s.state == SessionState::Starting)
            else {
                return Ok(());
            };
            if let Some(row) = self.parts.store.object(id, generation).await? {
                self.copy_log(&session, &row).await;
            }
            let step = Step::Transition(Transition::T4, plain(Reason::Ready));
            let ready = change(&session, step, by(LifecycleActor::Agent));
            if self.write(&session, ready, vec![]).await?.is_some() {
                self.close_log(id, generation);
                self.nudge(id);
                return Ok(());
            }
        }
    }

    async fn product_ended(&self, id: SessionId, generation: u32, exit: &ExitReport) -> Result<()> {
        let how = match (exit.code, &exit.signal) {
            (Some(code), _) => format!("Its exit code was {code}."),
            (None, Some(signal)) => {
                // The text comes from the session, so it is held to a name.
                let name: String = signal
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .take(16)
                    .collect();
                format!("The signal {name} ended it.")
            }
            (None, None) => String::new(),
        };
        // A product that was ended because it was never ready did not end by
        // itself.
        let reason = match exit.reason {
            Some(ExitReason::ReadinessTimeout) => Reason::StartTimeout,
            None => Reason::ProductExited,
        };
        let detail = format!("{} {how}", reason.sentence());
        let detail = detail.trim_end();
        loop {
            let session = self.parts.store.session(id).await?;
            let Some(session) = session.filter(|s| s.generation == generation) else {
                return Ok(());
            };
            let transition = match session.state {
                SessionState::Starting => {
                    if let Some(row) = self.parts.store.object(id, generation).await? {
                        self.copy_log(&session, &row).await;
                    }
                    self.log_note(&session, detail.to_owned()).await;
                    Transition::T5
                }
                SessionState::Running if reason == Reason::ProductExited => Transition::T10,
                // It was asked to end, or the end is known.
                _ => return Ok(()),
            };
            let step = Step::Transition(transition, because(reason, detail));
            let ended = change(&session, step, by(LifecycleActor::Agent));
            if self.write(&session, ended, vec![]).await?.is_some() {
                self.close_log(id, generation);
                return Ok(());
            }
        }
    }

    fn agent_gone(&self, id: SessionId, generation: u32) {
        let now = self.now();
        let mut memory = self.memory();
        if memory.connected.get(&id) == Some(&generation) {
            memory.connected.remove(&id);
            memory.away.insert(id, now);
        }
    }

    /// Fails the running sessions whose agent has been away for too long
    /// while their object lives (T11). Where the backend cannot say, nothing
    /// changes; what it says of an object that ended or is missing belongs to
    /// the reconcile pass, except that an end is taken at once.
    pub(super) async fn check_contacts(&self) -> Result<()> {
        let Some(since) = self.active_since() else {
            return Ok(());
        };
        let grace = self.parts.config.agent.reconnect_grace.std();
        for session in self.sessions_in(&[SessionState::Running], None).await? {
            let signals = self.signals(&session);
            let away = self.memory().away.get(&session.id).copied();
            let away = away.unwrap_or(session.state_changed_at).max(since);
            if signals.agent_connected || self.now() < away.plus(grace) {
                continue;
            }
            let row = self
                .parts
                .store
                .object(session.id, session.generation)
                .await?;
            let Some(row) = row else { continue };
            let (transition, reason, actor) = match self.status_of(&row).await {
                Ok(ObjectStatus::Running { .. } | ObjectStatus::Creating) => {
                    (Transition::T11, plain(Reason::AgentUnreachable), SYSTEM)
                }
                Ok(ObjectStatus::Exited { code, signal, .. }) => (
                    Transition::T10,
                    because(Reason::ObjectExited, super::worker::ended(code, signal)),
                    by(LifecycleActor::Launcher),
                ),
                Ok(ObjectStatus::Absent | ObjectStatus::Unknown { .. }) | Err(_) => continue,
            };
            // The agent may have come back while the backend was asked.
            if !self.signals(&session).agent_connected {
                let step = Step::Transition(transition, reason);
                let failed = change(&session, step, actor);
                let failed = self.write(&session, failed, vec![]).await?;
                if failed.is_some() && self.signals(&session).agent_connected {
                    // It came back at this very moment, and brings the
                    // session back as any agent does.
                    self.agent_connected(session.id, session.generation).await?;
                }
            }
        }
        Ok(())
    }
}

impl Events for Lifecycle {
    fn connected(
        &self,
        session: SessionId,
        generation: u32,
    ) -> BoxFuture<'_, Result<(Session, Option<Plan>)>> {
        Box::pin(self.agent_connected(session, generation))
    }
    fn reported(
        &self,
        session: SessionId,
        generation: u32,
        frame: AgentFrame,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.report(session, generation, frame))
    }
    fn disconnected(&self, session: SessionId, generation: u32) -> BoxFuture<'_, Result<()>> {
        self.agent_gone(session, generation);
        Box::pin(async { Ok(()) })
    }
}
