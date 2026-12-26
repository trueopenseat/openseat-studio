//! The SSH server of the agent (SSH-01 to SSH-03). It listens nowhere: a
//! client reaches it through a stream that the server opened for the owner of
//! the session, so it asks for no second proof and offers no way to give one.
//!
//! What the policy does not name is refused, also what a later version of the
//! library may allow by itself.

mod forward;
mod program;
mod pty;
mod sftp;

pub(crate) use sftp::MAX_FILES;

use crate::channel::ChannelStream;
use crate::link::Out;
use crate::session::Agent;
use crate::streams::Noted;
use crate::terminal::{home, is_term};
use forward::AgentSocket;
use openseat_studio_types::agent::{AgentFrame, MAX_SSH_USER, SshEvent, SshHappened, SshRules};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::secret::random;
use program::{Program, copy_in, finish, pump_in, pump_out};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::certificate::Certificate;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, ChannelOpenHandle, Config, Handler, Msg, Session};
use russh::{
    Channel, ChannelId, ChannelOpenFailure, Disconnect, MethodKind, MethodSet, Sig, SshId,
};
use rustix::process::{Pid, Signal, kill_process_group};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

/// The most sign-in attempts on one connection.
const ATTEMPTS: usize = 3;
/// How long a client may take to leave when it was told that it was idle.
const GOODBYE: Duration = Duration::from_secs(5);
/// How often a connection is asked whether it was cut.
const LOOK: Duration = Duration::from_secs(1);
/// The refusals that one connection may report in a minute. The session can
/// make them without end, and each goes to the server.
const REPORTS: u32 = 60;
/// The messages that may wait for the reader of a channel. The library puts
/// each step of the client's window among them, and a full queue stops the
/// whole connection. With its own 100, `cat` with a slow reader stopped for
/// ever: the input waited for the output, and that for the queue. OpenSSH
/// makes a step of 4 KiB at the least, and what can wait is a few MiB. The
/// places take memory only when they are used, about 2 MiB for all of them.
const WAITING: usize = 16 * 1024;
/// The most text in the requests of one channel. No window bounds them, and
/// the library keeps each until the channel is read. No client needs it.
const ASKED: usize = 1 << 20;
/// What a copy holds at a time.
const PART: usize = 32 * 1024;

/// The host key of a generation. It lives in the memory of the agent alone and
/// ends with it.
pub(crate) struct HostKey {
    private: PrivateKey,
    /// The public half as one line, `ssh-ed25519 <base64>`.
    pub public: String,
}

impl HostKey {
    pub fn generate() -> Result<Self, Error> {
        let private: PrivateKey = Ed25519Keypair::from_seed(&random::<32>()?).into();
        let public = private.public_key().to_openssh().map_err(|_| {
            Error::new(
                ErrorCode::InternalUnexpected,
                "The SSH host key has no text form.",
            )
        })?;
        Ok(Self { private, public })
    }
}

#[allow(clippy::field_reassign_with_default)] // The library forbids a struct expression.
fn config(key: &HostKey) -> Config {
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::None);
    let mut config = Config::default();
    config.server_id = SshId::Standard("SSH-2.0-OpenSeat-Studio".into());
    config.methods = methods;
    config.keys = vec![key.private.clone()];
    config.max_auth_attempts = ATTEMPTS;
    // The channels are counted here, where a refusal can be reported. This
    // one only has to lie above every value of the configuration.
    config.max_channels = 4096;
    config.channel_buffer_size = WAITING;
    // On by default, and it counts the keep-alives of the client.
    config.inactivity_timeout = None;
    config
}

/// When a channel last carried bytes.
#[derive(Clone)]
struct Activity(Instant, Arc<AtomicU64>);

impl Activity {
    fn note(&self) {
        let now = u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.1.store(now, Ordering::Relaxed);
    }

    /// Returns once nothing has crossed for so long.
    async fn silent_for(&self, limit: Duration) {
        loop {
            let last = Duration::from_millis(self.1.load(Ordering::Relaxed));
            let silent = self.0.elapsed().saturating_sub(last);
            if silent >= limit {
                return;
            }
            sleep(limit - silent).await;
        }
    }
}

/// The stream of a connection. The library does not read while it waits for a
/// channel whose program does not, and learns of no end then.
#[derive(Clone)]
struct Line(Arc<Mutex<Noted<ChannelStream, Arc<Agent>>>>);

impl Line {
    fn lock(&self) -> MutexGuard<'_, Noted<ChannelStream, Arc<Agent>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns once the server has let the connection go.
    async fn cut(&self) {
        while !self.lock().0.get_ref().is_closed() {
            sleep(LOOK).await;
        }
    }
}

impl AsyncRead for Line {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_read(cx, buf)
    }
}

impl AsyncWrite for Line {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.lock()).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_shutdown(cx)
    }
}

/// Tells the server what it cannot see itself.
#[derive(Clone)]
struct Reports {
    request_id: RequestId,
    to: UnboundedSender<Out>,
    /// The refusals of the minute that began then.
    minute: Arc<(Mutex<Instant>, AtomicU32)>,
}

impl Reports {
    fn send(&self, event: SshHappened, code: Option<ErrorCode>, channel: Option<&str>, user: &str) {
        // The connection may be gone; then nobody is there to be told.
        let _ = self.to.send(Out::Report(AgentFrame::SshEvent(SshEvent {
            seq: 0,
            request_id: self.request_id,
            event,
            code,
            channel: channel.map(str::to_owned),
            ssh_user: Some(user.chars().take(MAX_SSH_USER).collect()),
        })));
    }

    fn refused(&self, code: ErrorCode, channel: Option<&str>, user: &str) {
        tracing::info!(
            request_id = %self.request_id,
            code = code.as_str(),
            channel,
            "SSH refused something."
        );
        let (begun, count) = &*self.minute;
        let mut begun = begun.lock().unwrap_or_else(PoisonError::into_inner);
        if begun.elapsed() >= Duration::from_secs(60) {
            *begun = Instant::now();
            count.store(0, Ordering::Relaxed);
        }
        if count.fetch_add(1, Ordering::Relaxed) < REPORTS {
            self.send(SshHappened::Refused, Some(code), channel, user);
        }
    }
}

/// A channel of the type `session` until its program starts, and what later
/// requests can still reach of it.
#[derive(Default)]
struct Open {
    /// Whether the client opened it, and not this side for a key agent.
    of_client: bool,
    channel: Option<Channel<Msg>>,
    /// The bytes of text in its requests.
    asked: usize,
    terminal: Option<pty::Request>,
    agent_socket: Option<AgentSocket>,
    /// The terminal of the program, for later sizes.
    control: Arc<OnceLock<OwnedFd>>,
    /// The process group of the program, for signals.
    group: Arc<OnceLock<Pid>>,
}

/// The open channels of a connection. The library tells of the end of a
/// channel only where the client closes first, so whoever closes one here
/// removes it too.
#[derive(Clone, Default)]
struct Channels(Arc<Mutex<HashMap<ChannelId, Open>>>);

impl Channels {
    fn lock(&self) -> MutexGuard<'_, HashMap<ChannelId, Open>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a stream of the kind `ssh` needs from the connection that opened it.
#[derive(Clone)]
pub(crate) struct Offer {
    pub rules: Arc<SshRules>,
    pub shared_loopback: bool,
    pub reports: UnboundedSender<Out>,
}

struct Server {
    agent: Arc<Agent>,
    rules: Arc<SshRules>,
    shared_loopback: bool,
    reports: Reports,
    attempts: usize,
    authenticated: Option<oneshot::Sender<()>>,
    activity: Activity,
    channels: Channels,
    gone: watch::Receiver<bool>,
}

/// Serves one connection to its end. The end of this call ends the stream.
pub(crate) async fn serve(
    agent: &Arc<Agent>,
    offer: Offer,
    request_id: RequestId,
    stream: ChannelStream,
) {
    let deadline = Instant::now() + offer.rules.auth_timeout.std();
    let reports = Reports {
        request_id,
        to: offer.reports,
        minute: Arc::new((Mutex::new(Instant::now()), AtomicU32::new(0))),
    };
    let rules = offer.rules;
    let late = || reports.refused(ErrorCode::SshLimitReached, None, "");
    let (authenticated, mut wait) = oneshot::channel();
    let (going, gone) = watch::channel(false);
    let activity = Activity(Instant::now(), Arc::default());
    let channels = Channels::default();
    let server = Server {
        agent: Arc::clone(agent),
        rules: Arc::clone(&rules),
        shared_loopback: offer.shared_loopback,
        reports: reports.clone(),
        attempts: 0,
        authenticated: Some(authenticated),
        activity: activity.clone(),
        channels: channels.clone(),
        gone,
    };
    let line = Line(Arc::new(Mutex::new(Noted(stream, Arc::clone(agent)))));
    let config = Arc::new(config(&agent.host_key));
    // The library waits for the first line of the client without a limit.
    let started = russh::server::start_stream(config, line.clone(), server);
    let (handle, session) = match timeout_at(deadline, started).await {
        Ok(Ok(started)) => started,
        Ok(Err(_)) => return reports.send(SshHappened::Closed, None, None, ""),
        Err(_) => return late(),
    };
    let mut session = pin!(session);
    let ended = tokio::select! {
        ended = &mut session => Some(ended),
        _ = &mut wait => None,
        () = sleep_until(deadline) => return late(),
    };
    let user = if ended.is_none() {
        rules.user.as_str()
    } else {
        ""
    };
    let ended = match ended {
        Some(ended) => ended,
        None => {
            let idle = async {
                match rules.idle_timeout {
                    Some(limit) => activity.silent_for(limit.std()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                ended = &mut session => ended,
                () = line.cut() => {
                    // The library goes on when nothing takes from it any more.
                    going.send_replace(true);
                    timeout(GOODBYE, session).await.unwrap_or(Ok(()))
                }
                () = idle => {
                    reports.refused(ErrorCode::SshLimitReached, None, user);
                    let text = "The connection was idle for too long.".to_owned();
                    let goodbye = async {
                        let _ = handle
                            .disconnect(Disconnect::ByApplication, text, "en".into())
                            .await;
                        session.await
                    };
                    timeout(GOODBYE, goodbye).await.unwrap_or(Ok(()))
                }
            }
        }
    };
    // The programs learn from it that nobody reads or writes any more.
    going.send_replace(true);
    // Also the ones that never got a program, with the socket of a key agent.
    channels.lock().clear();
    if let Err(error) = ended {
        tracing::debug!(%request_id, %error, "an SSH connection ended early");
    }
    reports.send(SshHappened::Closed, None, None, user);
}

impl Server {
    fn refused(&self, what: &str) {
        self.reports
            .refused(ErrorCode::SshChannelRefused, Some(what), &self.rules.user);
    }

    fn refuse(&self, id: ChannelId, what: &str, session: &mut Session) -> Result<(), russh::Error> {
        self.refused(what);
        session.channel_failure(id)
    }

    /// Counts the text of a request, and ends the connection of a client that
    /// sends too much of it.
    fn asks(&self, id: ChannelId, bytes: usize) -> Result<(), russh::Error> {
        if let Some(open) = self.channels.lock().get_mut(&id) {
            open.asked = open.asked.saturating_add(bytes);
            if open.asked > ASKED {
                tracing::info!("An SSH client sent too long requests.");
                return Err(russh::Error::Inconsistent);
            }
        }
        Ok(())
    }

    /// Whether the connection has all the channels that it may have.
    fn is_full(&self) -> bool {
        let max = usize::try_from(self.rules.max_channels).unwrap_or(usize::MAX);
        let full = self.channels.lock().len() >= max;
        if full {
            let user = &self.rules.user;
            self.reports.refused(ErrorCode::SshLimitReached, None, user);
        }
        full
    }

    /// Turns a sign-in down. The library closes the connection after the
    /// third one.
    fn reject(&mut self, user: &str) -> Auth {
        self.attempts += 1;
        if self.attempts == 1 && user != self.rules.user {
            self.reports
                .refused(ErrorCode::SshIdentityMismatch, None, user);
        }
        if self.attempts == ATTEMPTS {
            self.reports.refused(ErrorCode::SshLimitReached, None, user);
        }
        // The client of OpenSSH takes an empty list for all methods, and asks
        // the person for a password. This one it cannot go on with.
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::None][..])),
            partial_success: false,
        }
    }

    fn start(
        &mut self,
        id: ChannelId,
        command: Option<&[u8]>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let mut channels = self.channels.lock();
        let Some(open) = channels.get_mut(&id) else {
            return Ok(());
        };
        // One channel runs one program.
        let Some(channel) = open.channel.take() else {
            return session.channel_failure(id);
        };
        let program = Program {
            agent: Arc::clone(&self.agent),
            command: command.map(|c| OsStr::from_bytes(c).to_owned()),
            agent_socket: open.agent_socket.as_ref().map(AgentSocket::path),
            handle: session.handle(),
            activity: self.activity.clone(),
            gone: self.gone.clone(),
            control: Arc::clone(&open.control),
            group: Arc::clone(&open.group),
            channels: self.channels.clone(),
        };
        let terminal = open.terminal.take();
        drop(channels);
        let (read, write) = channel.split();
        let started = match terminal {
            Some(request) => program.on_terminal(&request, read, write),
            None => program.on_pipes(read, write),
        };
        match started {
            Ok(()) => {
                self.agent.traffic.note_ssh_input();
                session.channel_success(id)
            }
            Err(error) => {
                tracing::warn!(%error, "A program cannot be started over SSH.");
                session.channel_failure(id)
            }
        }
    }
}

impl Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, russh::Error> {
        // As it stands: another spelling is another name.
        if user == self.rules.user {
            return Ok(Auth::Accept);
        }
        Ok(self.reject(user))
    }

    async fn auth_password(&mut self, user: &str, _: &str) -> Result<Auth, russh::Error> {
        Ok(self.reject(user))
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        _: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, russh::Error> {
        Ok(self.reject(user))
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        _: &Certificate,
    ) -> Result<Auth, russh::Error> {
        Ok(self.reject(user))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _: &str,
        _: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, russh::Error> {
        Ok(self.reject(user))
    }

    async fn auth_succeeded(&mut self, _: &mut Session) -> Result<(), russh::Error> {
        self.activity.note();
        let user = &self.rules.user;
        self.reports
            .send(SshHappened::Authenticated, None, None, user);
        if let Some(authenticated) = self.authenticated.take() {
            let _ = authenticated.send(());
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        if self.is_full() {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        let id = channel.id();
        let open = Open {
            of_client: true,
            channel: Some(channel),
            ..Open::default()
        };
        self.channels.lock().insert(id, open);
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(&mut self, id: ChannelId, _: &mut Session) -> Result<(), russh::Error> {
        self.channels.lock().remove(&id);
        Ok(())
    }

    async fn data(&mut self, id: ChannelId, _: &[u8], _: &mut Session) -> Result<(), russh::Error> {
        self.activity.note();
        // What a key agent answers was asked by a program of the session.
        if self.channels.lock().get(&id).is_some_and(|o| o.of_client) {
            self.agent.traffic.note_ssh_input();
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.asks(id, term.len() + size_of_val(modes))?;
        // A client that has no terminal itself, as with `ssh -tt` in a script.
        let term = if term.is_empty() { "dumb" } else { term };
        let request = pty::Request {
            term: term.to_owned(),
            size: (cols, rows),
            modes: modes.to_vec(),
        };
        let taken = match self.channels.lock().get_mut(&id) {
            Some(open) if is_term(term) && open.channel.is_some() => {
                open.terminal = Some(request);
                true
            }
            _ => false,
        };
        if taken {
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }

    async fn window_change_request(
        &mut self,
        id: ChannelId,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        if let Some(control) = self.channels.lock().get(&id).and_then(|o| o.control.get()) {
            pty::resize(control, (cols, rows));
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.start(id, None, session)
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.asks(id, command.len())?;
        self.start(id, Some(command), session)
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.asks(id, name.len())?;
        if name != "sftp" {
            return self.refuse(id, "subsystem", session);
        }
        let mut channels = self.channels.lock();
        let channel = channels.get_mut(&id).and_then(|o| o.channel.take());
        drop(channels);
        let Some(channel) = channel else {
            return session.channel_failure(id);
        };
        let (near, far) = tokio::io::duplex(8 * PART);
        if let Err(error) = sftp::start(home(), Arc::clone(&self.agent.files), far) {
            tracing::warn!(%error, "The SFTP server cannot be started.");
            return session.channel_failure(id);
        }
        self.agent.traffic.note_ssh_input();
        session.channel_success(id)?;
        let (read, write) = channel.split();
        let (activity, channels) = (self.activity.clone(), self.channels.clone());
        let mut gone = self.gone.clone();
        tokio::spawn(async move {
            let (from, to) = tokio::io::split(near);
            let input = tokio::spawn(pump_in(read, to));
            tokio::select! {
                () = pump_out(from, &write, None, &activity) => {}
                _ = gone.wait_for(|gone| *gone) => {}
            }
            channels.lock().remove(&id);
            // `scp` asks how the subsystem ended.
            finish(&write, None).await;
            input.abort();
        });
        Ok(())
    }

    async fn signal(
        &mut self,
        id: ChannelId,
        signal: Sig,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        let signal = match signal {
            Sig::HUP => Signal::HUP,
            Sig::INT => Signal::INT,
            Sig::QUIT => Signal::QUIT,
            Sig::TERM => Signal::TERM,
            Sig::KILL => Signal::KILL,
            Sig::USR1 => Signal::USR1,
            _ => return Ok(()),
        };
        if let Some(group) = self.channels.lock().get(&id).and_then(|o| o.group.get()) {
            let _ = kill_process_group(*group, signal);
        }
        Ok(())
    }

    async fn agent_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<bool, russh::Error> {
        if !self.rules.agent_forwarding {
            self.refused("auth-agent-req");
            return Ok(false);
        }
        let max = usize::try_from(self.rules.max_channels).unwrap_or(usize::MAX);
        let made = AgentSocket::open(
            &self.agent.runtime_dir,
            session.handle(),
            self.channels.clone(),
            max,
        );
        let socket = match made {
            Ok(socket) => socket,
            Err(error) => {
                tracing::warn!(%error, "A key agent cannot be forwarded.");
                return Ok(false);
            }
        };
        match self.channels.lock().get_mut(&id) {
            Some(open) => open.agent_socket = Some(socket),
            None => return Ok(false),
        }
        Ok(true)
    }

    /// Ordinary clients send some at every connection, so it is a line in the
    /// log of the agent and no event.
    async fn env_request(
        &mut self,
        id: ChannelId,
        name: &str,
        value: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.asks(id, name.len() + value.len())?;
        tracing::info!(
            request_id = %self.reports.request_id,
            code = ErrorCode::SshChannelRefused.as_str(),
            channel = "env",
            "SSH refused something."
        );
        session.channel_failure(id)
    }

    async fn x11_request(
        &mut self,
        id: ChannelId,
        _: bool,
        protocol: &str,
        cookie: &str,
        _: u32,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.asks(id, protocol.len() + cookie.len())?;
        self.refuse(id, "x11-req", session)
    }

    async fn tcpip_forward(
        &mut self,
        _: &str,
        _: &mut u32,
        _: &mut Session,
    ) -> Result<bool, russh::Error> {
        self.refused("tcpip-forward");
        Ok(false)
    }

    async fn streamlocal_forward(
        &mut self,
        _: &str,
        _: &mut Session,
    ) -> Result<bool, russh::Error> {
        self.refused("streamlocal-forward");
        Ok(false)
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _: Channel<Msg>,
        _: &str,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.refused("direct-streamlocal");
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        if self.is_full() {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        // It counts from now on, before the answer.
        let id = channel.id();
        let open = Open {
            of_client: true,
            ..Open::default()
        };
        self.channels.lock().insert(id, open);
        let destination = forward::Destination {
            host: host.to_owned(),
            port,
            allowed: self.rules.allow_direct_tcpip,
            shared_loopback: self.shared_loopback,
            uid: self.agent.uid,
        };
        let (reports, user) = (self.reports.clone(), self.rules.user.clone());
        let (activity, channels) = (self.activity.clone(), self.channels.clone());
        let mut gone = self.gone.clone();
        // A slow connection must not hold up the other channels.
        tokio::spawn(async move {
            let local = match destination.connect().await {
                Ok(local) => local,
                Err(why) => {
                    tracing::info!("A port was not forwarded: {why}.");
                    let what = Some("direct-tcpip");
                    reports.refused(ErrorCode::SshChannelRefused, what, &user);
                    channels.lock().remove(&id);
                    let why = ChannelOpenFailure::AdministrativelyProhibited;
                    return reply.reject(why).await;
                }
            };
            reply.accept().await;
            let (mut read, write) = channel.split();
            let (from, to) = local.into_split();
            // Each direction ends by itself, as in TCP. The client may leave
            // the close to this side, so nothing waits for it.
            let output = async {
                pump_out(from, &write, None, &activity).await;
                let _ = write.eof().await;
            };
            tokio::select! {
                _ = async { tokio::join!(copy_in(&mut read, to), output) } => {}
                _ = gone.wait_for(|gone| *gone) => return,
            }
            channels.lock().remove(&id);
            let _ = write.close().await;
        });
        Ok(())
    }
}
