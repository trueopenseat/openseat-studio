//! One agent after its upgrade: `hello`, `welcome`, the plan, the reports,
//! the rotation of the credential, and the end (AGNT-02 to AGNT-05).

use super::admission::{self, Admitted, Peer};
use super::{Claim, Events, Greeting, Open, Order, Seen, Shared, lock};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use openseat_studio_agent::channel::{
    self, ChannelStream, Inbound, Mux, Role, VERSION, WsByteStream,
};
use openseat_studio_store::model::AgentCredential;
use openseat_studio_types::agent::{
    self, AgentFrame, ChannelLimits, Close, Credential, Hello, MAX_DETAIL, MAX_LOG_FRAME, Rotation,
    SESSION_HOOKS, ServerFrame, Welcome, close, protocol_error,
};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::hooks::MAX_HOOK_OUTPUT;
use openseat_studio_types::id::AgentCredentialId;
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::launcher::Plan;
use openseat_studio_types::secret::{AgentSecretKind, Secret};
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units::Size;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

/// How long an agent has to take the last frame.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// How a connection ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct End {
    /// The code of the `close` frame. `None` is `normal`.
    code: Option<ErrorCode>,
    /// The code of the WebSocket.
    ws: u16,
    /// Whether the agent can still read a `close` frame.
    tell: bool,
}

impl End {
    /// The session stops.
    pub(super) const NORMAL: Self = Self::with(None, close::NORMAL);
    /// The Studio stops, or the agent went silent.
    pub(super) const GOING_AWAY: Self = Self::with(None, close::GOING_AWAY);
    /// The agent has gone.
    const LOST: Self = Self {
        code: None,
        ws: close::NORMAL,
        tell: false,
    };

    const fn with(code: Option<ErrorCode>, ws: u16) -> Self {
        Self {
            code,
            ws,
            tell: true,
        }
    }

    /// A refusal after the upgrade.
    pub(super) const fn refused(code: ErrorCode) -> Self {
        Self::with(Some(code), close::REFUSED)
    }
}

impl From<Error> for End {
    fn from(error: Error) -> Self {
        match error.code {
            ErrorCode::AgentNotConnected => Self::LOST,
            ErrorCode::AgentProtocolError => {
                tracing::info!(%error, "an agent broke the protocol");
                Self::with(Some(error.code), close::PROTOCOL)
            }
            code @ (ErrorCode::AgentVersionUnsupported
            | ErrorCode::AgentWrongSession
            | ErrorCode::AgentLaunchTokenInvalid
            | ErrorCode::AgentCredentialRevoked) => Self::refused(code),
            _ => {
                tracing::error!(%error, "an agent connection failed");
                Self::with(None, close::INTERNAL)
            }
        }
    }
}

/// The bytes of a frame, and the stream for the next one.
type Body = (Result<Vec<u8>>, ReadHalf<ChannelStream>);

/// A frame that is being read. Reading cannot be stopped half way, so it
/// lives across the turns of the loop.
type Reading = Pin<Box<dyn Future<Output = Body> + Send>>;

fn read(mut from: ReadHalf<ChannelStream>) -> Reading {
    Box::pin(async move { (channel::read_body(&mut from).await, from) })
}

/// Serves an agent until its connection ends.
pub(super) async fn run(
    shared: &Arc<Shared>,
    events: &dyn Events,
    admitted: Admitted,
    io: TokioIo<Upgraded>,
) {
    let agent = &shared.config.agent;
    let max = usize::try_from(agent.max_message.get()).unwrap_or(usize::MAX);
    let config = Some(channel::websocket_config(max));
    let socket = WebSocketStream::from_raw_socket(io, WsRole::Server, config).await;
    let bytes = WsByteStream::new(socket, max);
    let code = bytes.close_code();
    // What the agent sees where this task is dropped: the server went away.
    code.set(close::GOING_AWAY);
    let streams = usize::try_from(agent.max_streams).unwrap_or(usize::MAX);
    let (mux, mut inbound) = Mux::start(bytes, Role::Studio, streams);
    let window = agent.heartbeat_interval.std() * agent.heartbeat_misses;
    let Admitted {
        mut claim,
        row,
        session,
        peer,
    } = admitted;
    let (id, generation) = (session.id, session.generation);
    let control = tokio::select! {
        control = inbound.recv() => control,
        // Without a control stream there is nowhere to write a frame.
        order = claim.orders.recv() => {
            if let Some(Order::Close(end)) = order {
                code.set(end.ws);
            }
            None
        }
        () = tokio::time::sleep(window) => None,
    };
    let Some(control) = control else {
        return;
    };
    let (reader, writer) = tokio::io::split(control);
    let mut connection = Connection {
        shared,
        events,
        peer,
        session,
        current: row,
        unconfirmed: None,
        pending: None,
        rotate_at: Timestamp::from_millis(i64::MAX),
        writer,
        mux,
        claim,
        window,
        announced: false,
        started_at: Timestamp::from_millis(0),
    };
    let end = match connection.serve(reader, &mut inbound).await {
        Err(end) => end,
        Ok(never) => match never {},
    };
    tracing::info!(session = %id, generation, ?end, "an agent connection ended");
    let Connection {
        claim,
        mut writer,
        mux,
        announced,
        ..
    } = connection;
    // From here nobody opens a stream, and the place stays taken until the
    // lifecycle knows of the end: it never hears of two at once.
    claim.set_open(None);
    code.set(end.ws);
    if end.tell {
        let frame = ServerFrame::Close(Close {
            code: end.code.map_or("normal", ErrorCode::as_str).to_owned(),
            reason: end.code.map_or("", ErrorCode::title).to_owned(),
        });
        let tell = async {
            channel::write_control(&mut writer, &frame).await?;
            // Not a reset, which could overtake the frame at the agent.
            writer
                .shutdown()
                .await
                .map_err(|_| Error::of(ErrorCode::AgentNotConnected))
        };
        let _ = tokio::time::timeout(CLOSE_WAIT, tell).await;
    }
    drop((writer, mux, inbound));
    if announced && let Err(error) = events.disconnected(id, generation).await {
        tracing::error!(%error, session = %id, "the end of an agent connection was not noted");
    }
    drop(claim);
}

pub(super) struct Connection<'a> {
    pub(super) shared: &'a Arc<Shared>,
    events: &'a dyn Events,
    peer: Peer,
    pub(super) session: Session,
    /// The newest secret that the agent is known to hold, or was just given
    /// in `welcome`. The connection ends when it is revoked.
    current: AgentCredential,
    /// The credential of `welcome` until the agent has shown that it came.
    unconfirmed: Option<AgentCredentialId>,
    /// The next credential until the agent has acknowledged it.
    pending: Option<AgentCredential>,
    rotate_at: Timestamp,
    writer: WriteHalf<ChannelStream>,
    mux: Mux,
    claim: Claim,
    /// How long the agent may be silent.
    window: Duration,
    /// Whether the lifecycle knows of the connection.
    announced: bool,
    started_at: Timestamp,
}

enum Never {}

impl Connection<'_> {
    async fn serve(
        &mut self,
        reader: ReadHalf<ChannelStream>,
        inbound: &mut Inbound,
    ) -> Result<Never, End> {
        let mut next = read(reader);
        let hello = tokio::select! {
            biased;
            order = self.claim.orders.recv() => {
                return Err(match order {
                    Some(Order::Close(end)) => end,
                    _ => End::NORMAL,
                });
            }
            (body, reader) = &mut next => {
                next = read(reader);
                match agent::decode(VERSION, &body?)? {
                    Some(AgentFrame::Hello(hello)) => hello,
                    _ => return Err(protocol_error("the first frame is not hello").into()),
                }
            }
            () = tokio::time::sleep(self.window) => return Err(End::GOING_AWAY),
        };
        self.welcome(&hello).await?;
        self.rotate_when_due().await?;
        let mut silent_at = Instant::now() + self.window;
        loop {
            tokio::select! {
                // An order is never kept waiting by an agent that talks, and
                // the last frames of an agent are read before its end.
                biased;
                order = self.claim.orders.recv() => match order {
                    Some(order) => self.obey(order).await?,
                    None => return Err(End::NORMAL),
                },
                (body, reader) = &mut next => {
                    next = read(reader);
                    silent_at = Instant::now() + self.window;
                    self.frame(&body?).await?;
                }
                stream = inbound.recv() => return Err(match stream {
                    Some(_) => protocol_error("the agent opened a second stream").into(),
                    None => End::LOST,
                }),
                () = tokio::time::sleep_until(silent_at) => return Err(End::GOING_AWAY),
            }
        }
    }

    /// Writes a frame. An agent that takes none is as good as gone.
    async fn write(&mut self, frame: &ServerFrame) -> Result<(), End> {
        tokio::time::timeout(self.window, channel::write_control(&mut self.writer, frame))
            .await
            .map_err(|_| End::LOST)?
            .map_err(End::from)
    }

    async fn obey(&mut self, order: Order) -> Result<(), End> {
        match order {
            Order::Stop(stop) => self.write(&ServerFrame::Stop(stop)).await,
            Order::Hook(run) => self.write(&ServerFrame::HookRun(run)).await,
            Order::Close(end) => Err(end),
        }
    }

    pub(super) fn now(&self) -> Timestamp {
        self.shared.clock.now()
    }

    /// A new session credential, its row and its form for the agent.
    fn mint(&self, now: Timestamp) -> Result<(Credential, AgentCredential)> {
        let secret: Secret = AgentSecretKind::Session.random()?;
        let agent = &self.shared.config.agent;
        let expires_at = now.plus(agent.credential_max_age.std());
        let row = AgentCredential {
            id: AgentCredentialId::new(),
            session_id: self.session.id,
            generation: self.session.generation,
            kind: AgentSecretKind::Session,
            secret_hash: secret.hash(),
            expires_at,
            used_at: None,
            revoked_at: None,
            replaced_by: None,
        };
        let credential = Credential {
            secret,
            rotate_at: now.plus(agent.credential_rotate_interval.std()),
            expires_at,
        };
        Ok((credential, row))
    }

    /// Answers `hello`: the first credential after a launch token, `welcome`,
    /// and the plan where the agent has none and the session wants one.
    async fn welcome(&mut self, hello: &Hello) -> Result<(), End> {
        agent::choose_version(&hello.protocol_versions)?;
        if hello.session_id != self.session.id
            || hello.generation != self.session.generation
            || hello.handle != self.session.handle
        {
            return self.refuse(ErrorCode::AgentWrongSession).await;
        }
        self.started_at = hello.started_at;
        // Until the store was asked for the last time. Nothing in between waits
        // for the agent, so no agent can keep the turn.
        let shared = self.shared;
        let turn = shared.welcomes.acquire().await;
        let kind = self.current.kind;
        let now = self.now();
        let config = &self.shared.config.agent;
        let mut credential = None;
        if kind == AgentSecretKind::Launch {
            let (fresh, row) = self.mint(now)?;
            let store = &self.shared.store;
            let token = self.current.id;
            if !store
                .first_agent_credential(token, row.clone(), now)
                .await?
            {
                return self.refuse(ErrorCode::AgentLaunchTokenInvalid).await;
            }
            self.rotate_at = fresh.rotate_at;
            self.unconfirmed = Some(row.id);
            self.current = row;
            credential = Some(fresh);
        } else if self.current.replaced_by.is_some() {
            // It was to be replaced, and the agent does not hold the next one.
            self.rotate_at = now;
        } else {
            let issued = self
                .current
                .expires_at
                .minus(config.credential_max_age.std());
            self.rotate_at = issued.plus(config.credential_rotate_interval.std());
        }

        self.announced = true;
        let greeting = Greeting {
            has_plan: hello.has_plan,
            runs_hooks: hello.features.iter().any(|f| f == SESSION_HOOKS),
        };
        let (session, plan) = self
            .events
            .connected(self.session.id, self.session.generation, greeting)
            .await?;
        if session.generation != self.session.generation
            || !(admission::admits(kind, session.state)
                || admission::admits(AgentSecretKind::Session, session.state))
        {
            // It was stopped or resumed in the meantime.
            return Err(End::NORMAL);
        }
        let welcome = Welcome {
            protocol_version: VERSION,
            credential,
            heartbeat_interval: config.heartbeat_interval,
            heartbeat_misses: config.heartbeat_misses,
            activity_interval: config.activity_interval,
            ports_interval: config.ports_interval,
            log_ring_bytes: config.log_ring_bytes,
            limits: ChannelLimits {
                max_streams: config.max_streams,
                max_frame: Size::mib(1),
                max_message: config.max_message,
            },
            server_time: now,
            shared_loopback: self.shares_loopback(),
            ssh: self.ssh_rules().await?,
        };
        drop(turn);
        self.write(&ServerFrame::Welcome(Box::new(welcome))).await?;
        let streams = usize::try_from(config.max_streams).unwrap_or(usize::MAX);
        self.claim.set_open(Some(Open {
            mux: self.mux.clone(),
            streams: Arc::new(Semaphore::new(streams.min(Semaphore::MAX_PERMITS))),
        }));
        // The agent of a failed session stays for its logs only (DL-116).
        if !hello.has_plan && session.state != SessionState::Failed {
            self.plan(plan).await?;
        }
        self.events
            .welcomed(self.session.id, self.session.generation)
            .await?;
        Ok(())
    }

    /// Whether others can be on the loopback of this session. A pod has one of
    /// its own. Everywhere else the agent looks whose a listener is.
    fn shares_loopback(&self) -> bool {
        let name = &self.session.spec.backend;
        let mut backends = self.shared.config.backends.iter();
        backends.all(|b| b.name != *name || b.kind != BackendKind::Kubernetes)
    }

    async fn plan(&mut self, plan: Option<Plan>) -> Result<(), End> {
        let Some(plan) = plan else {
            tracing::warn!(session = %self.session.id, "an agent waits for a plan and there is none");
            return Ok(());
        };
        plan.check()?;
        self.write(&ServerFrame::Plan(Box::new(plan))).await
    }

    async fn refuse(&self, code: ErrorCode) -> Result<(), End> {
        Err(
            admission::refuse(self.shared, &self.current, code, self.peer)
                .await
                .into(),
        )
    }

    async fn frame(&mut self, body: &[u8]) -> Result<(), End> {
        let now = self.now();
        let hash = &self.current.secret_hash;
        let rows = self.shared.store.agent_credentials(hash.lookup()).await?;
        let live = rows
            .iter()
            .any(|row| row.id == self.current.id && !admission::is_revoked(row, now));
        if !live {
            // What was ordered before the revocation still goes out.
            while let Ok(order) = self.claim.orders.try_recv() {
                self.obey(order).await?;
            }
            return Err(End::refused(ErrorCode::AgentCredentialRevoked));
        }
        let frame = agent::decode::<AgentFrame>(VERSION, body)?;
        if let Some(first) = self.unconfirmed.take() {
            // Any frame after `welcome` shows that it arrived: the launch
            // token is used from here on.
            let store = &self.shared.store;
            store.confirm_agent_credential(first, now).await?;
        }
        match frame {
            // Of a type that this version does not know.
            None => {}
            Some(AgentFrame::Hello(_)) => return Err(protocol_error("a second hello").into()),
            Some(AgentFrame::Close(close)) => {
                tracing::info!(session = %self.session.id, code = ?close.code, "the agent closed");
                return Err(End::LOST);
            }
            Some(AgentFrame::CredentialAck {}) => {
                if let Some(next) = self.pending.take() {
                    let store = &self.shared.store;
                    store.confirm_agent_credential(next.id, now).await?;
                    self.current = next;
                }
            }
            Some(AgentFrame::Heartbeat(seq)) => {
                self.is_new(seq.seq);
                self.write(&ServerFrame::HeartbeatAck(seq)).await?;
            }
            Some(report) if report.seq().is_some_and(|seq| self.is_new(seq)) => match report {
                AgentFrame::SshHostKey(key) => self.ssh_host_key(&key.public_key)?,
                AgentFrame::SshEvent(event) => self.ssh_event(event).await?,
                report => {
                    self.events
                        .reported(self.session.id, self.session.generation, bounded(report))
                        .await?;
                }
            },
            Some(_) => {}
        }
        self.rotate_when_due().await
    }

    /// Whether the number is above every one of this agent process, whose
    /// highest number it then is.
    fn is_new(&self, seq: u64) -> bool {
        let mut all = lock(&self.shared.seen);
        let (generation, started_at) = (self.session.generation, self.started_at);
        match all.get_mut(&self.session.id) {
            Some(seen) if seen.generation == generation && seen.started_at == started_at => {
                let new = seq > seen.seq;
                seen.seq = seen.seq.max(seq);
                new
            }
            _ => {
                let seen = Seen {
                    generation,
                    started_at,
                    seq,
                };
                all.insert(self.session.id, seen);
                true
            }
        }
    }

    /// Sends the next credential when its time has come. The frames of the
    /// agent carry this: it sends one at each heartbeat.
    async fn rotate_when_due(&mut self) -> Result<(), End> {
        let now = self.now();
        if now < self.rotate_at {
            return Ok(());
        }
        let (credential, row) = self.mint(now)?;
        self.rotate_at = credential.rotate_at;
        let store = &self.shared.store;
        // `false` is a revocation, which the next frame meets.
        if store
            .rotate_agent_credential(self.current.id, row.clone(), now)
            .await?
        {
            self.pending = Some(row);
            let rotation = Rotation {
                credential,
                valid_from: now,
            };
            self.write(&ServerFrame::RotateCredential(Box::new(rotation)))
                .await?;
        }
        Ok(())
    }
}

/// Cuts a report to the lengths that the protocol gives it, and to what can be
/// stored.
fn bounded(mut frame: AgentFrame) -> AgentFrame {
    match &mut frame {
        AgentFrame::Ready(report) | AgentFrame::NotReady(report) => {
            // The store has no such text (DATA-01).
            report.detail.retain(|c| c != '\0');
            if let Some((end, _)) = report.detail.char_indices().nth(MAX_DETAIL) {
                report.detail.truncate(end);
            }
        }
        AgentFrame::Log(report) => {
            let mut room = MAX_LOG_FRAME;
            report.lines.retain(|line| {
                let fits = line.len() <= room;
                room = room.saturating_sub(line.len());
                fits
            });
        }
        AgentFrame::HookResult(result) => {
            const LONGEST_NAME: usize = 64;
            result.output.retain(|c| c != '\0');
            let cut = |text: &mut String, most| text.truncate(text.floor_char_boundary(most));
            cut(&mut result.output, MAX_HOOK_OUTPUT);
            cut(&mut result.point, LONGEST_NAME);
            cut(&mut result.digest, LONGEST_NAME);
            if let Some(signal) = &mut result.signal {
                signal.retain(|c| c.is_ascii_alphanumeric());
                cut(signal, 16);
            }
        }
        _ => {}
    }
    frame
}
