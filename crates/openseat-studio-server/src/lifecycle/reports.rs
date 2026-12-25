//! What agents say (parts 20 and 23).

use super::{Lifecycle, SYSTEM, because, by, change, plain};
use crate::agents::Events;
use futures_util::future::join_all;
use openseat_studio_store::model::Step;
use openseat_studio_types::agent::{AgentFrame, AgentLogStream, ExitReason, ExitReport};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::launcher::{BoxFuture, ObjectStatus, Plan};
use openseat_studio_types::session::{
    LifecycleActor, Reason, Session, SessionState, Transition, is_starting_step,
};
use openseat_studio_types::time::Timestamp;

/// How many objects of a backend are asked for at one time.
const TOGETHER: usize = 8;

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
            // The store stops one whose owner was disabled at once, and the
            // next look sees it.
            self.write(&session, change(&session, step, agent), vec![])
                .await?;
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

    /// Fails the running sessions of a backend whose agent has been away for
    /// too long while their object lives (T11). Where the backend cannot say,
    /// nothing changes; what it says of an object that ended or is missing
    /// belongs to the reconcile pass, except that an end is taken at once.
    pub(super) async fn check_agents(&self, backend: &str) -> Result<()> {
        let running = [SessionState::Running];
        let mut late = self.sessions_in(&running, Some(backend)).await?;
        late.retain(|session| self.is_unheard(session));
        // One that does not answer holds up only a few others.
        for some in late.chunks(TOGETHER) {
            for judged in join_all(some.iter().map(|s| self.judge_unheard(s))).await {
                judged?;
            }
        }
        Ok(())
    }

    /// Whether the agent of a running session is away for longer than its
    /// grace. A time of the future is one before the clock was set back, and
    /// where only such times are known the grace begins now.
    fn is_unheard(&self, session: &Session) -> bool {
        let Some(since) = self.active_since() else {
            return false;
        };
        if self.signals(session).agent_connected {
            return false;
        }
        let now = self.now();
        let mut memory = self.memory();
        let away = memory.away.get(&session.id).copied();
        let from = [away, Some(session.state_changed_at), Some(since)]
            .into_iter()
            .flatten()
            .filter(|at| *at <= now)
            .max();
        let from = from.unwrap_or_else(|| {
            memory.away.insert(session.id, now);
            now
        });
        now >= from.plus(self.parts.config.agent.reconnect_grace.std())
    }

    async fn judge_unheard(&self, session: &Session) -> Result<()> {
        let row = self
            .parts
            .store
            .object(session.id, session.generation)
            .await?;
        let Some(row) = row else { return Ok(()) };
        let (transition, reason, actor) = match self.status_of(&row).await {
            Ok(ObjectStatus::Running { .. } | ObjectStatus::Creating) => {
                (Transition::T11, plain(Reason::AgentUnreachable), SYSTEM)
            }
            Ok(ObjectStatus::Exited { code, signal, .. }) => (
                Transition::T10,
                because(Reason::ObjectExited, super::worker::ended(code, signal)),
                by(LifecycleActor::Launcher),
            ),
            Ok(ObjectStatus::Absent | ObjectStatus::Unknown { .. }) | Err(_) => return Ok(()),
        };
        // The agent may have come back while the backend was asked.
        if !self.signals(session).agent_connected {
            let step = Step::Transition(transition, reason);
            let failed = change(session, step, actor);
            let failed = self.write(session, failed, vec![]).await?;
            if failed.is_some() && self.signals(session).agent_connected {
                // It came back at this very moment, and brings the session
                // back as any agent does.
                self.agent_connected(session.id, session.generation).await?;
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
