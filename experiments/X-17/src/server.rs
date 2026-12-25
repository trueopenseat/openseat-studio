//! The SSH server of the agent: russh with the channel policy of the Studio.

use crate::agent::Settings;
use crate::sockets::Tables;
use crate::terminal::{self, Request};
use crate::{event, sftp::Sftp};
use russh::server::{Auth, ChannelOpenHandle, Config, Handle, Handler, Msg, Session};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf,
    Disconnect, Limits, MethodKind, MethodSet, Sig,
};
use rustix::process::{Pid, Signal, kill_process_group};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, sleep, timeout};

const PART: usize = 32 * 1024;
const CONNECT: Duration = Duration::from_secs(10);
/// How long the terminal may be silent after the end of its shell.
const LAST_OUTPUT: Duration = Duration::from_millis(200);
const TERMINATED: &str = "The connection was idle for too long.";

#[allow(clippy::field_reassign_with_default)]
pub fn config(settings: &Settings) -> Config {
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::None);
    // Not a struct expression: newer versions forbid it.
    let mut config = Config::default();
    config.methods = methods;
    config.keys = vec![settings.host_key.clone()];
    config.limits = Limits::new(
        settings.rekey_bytes,
        settings.rekey_bytes,
        Duration::from_secs(3600),
    );
    config.max_auth_attempts = 3;
    // The default ends every connection after ten silent minutes.
    config.inactivity_timeout = None;
    config
}

/// When a channel last carried bytes.
#[derive(Clone)]
struct Activity(Instant, Arc<AtomicU64>);

impl Activity {
    fn note(&self) {
        let now = self.0.elapsed().as_millis();
        self.1
            .store(u64::try_from(now).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    fn silent_for(&self) -> Duration {
        let last = Duration::from_millis(self.1.load(Ordering::Relaxed));
        self.0.elapsed().saturating_sub(last)
    }
}

/// A channel of the type `session` until its program starts, and what later
/// requests can still reach of it.
#[derive(Default)]
struct Open {
    channel: Option<Channel<Msg>>,
    terminal: Option<Request>,
    agent_socket: Option<AgentSocket>,
    control: Arc<OnceLock<OwnedFd>>,
    group: Arc<OnceLock<Pid>>,
}

/// The directory with the socket of a forwarded key agent.
struct AgentSocket(PathBuf, tokio::task::JoinHandle<()>);

impl Drop for AgentSocket {
    fn drop(&mut self) {
        self.1.abort();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The open channels of a connection. russh calls `channel_close` only where the
/// client closes first, so the end of a program has to remove its channel too.
#[derive(Clone, Default)]
struct Channels(Arc<Mutex<HashMap<ChannelId, Open>>>);

impl Channels {
    fn lock(&self) -> MutexGuard<'_, HashMap<ChannelId, Open>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A stream that can be ended from outside. `run_stream` puts the connection
/// in a task of its own, and dropping what it returns does not end that task.
struct Cut<S>(S, oneshot::Receiver<()>);

impl<S: AsyncRead + Unpin> AsyncRead for Cut<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // The other half is dropped, never used.
        if pin!(&mut self.1).poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Cut<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct Server {
    settings: Arc<Settings>,
    authenticated: Option<oneshot::Sender<()>>,
    activity: Activity,
    channels: Channels,
    gone: watch::Receiver<bool>,
}

pub async fn serve<S>(settings: Arc<Settings>, config: Arc<Config>, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (authenticated, mut wait) = oneshot::channel();
    let activity = Activity(Instant::now(), Arc::default());
    let (going, gone) = watch::channel(false);
    let server = Server {
        settings: Arc::clone(&settings),
        authenticated: Some(authenticated),
        activity: activity.clone(),
        channels: Channels::default(),
        gone,
    };
    let deadline = Instant::now() + settings.auth_timeout;
    // Its end, at the latest with this function, ends the stream.
    let (_cut, cut) = oneshot::channel();
    let started = russh::server::run_stream(config, Cut(stream, cut), server);
    let mut session = match tokio::time::timeout_at(deadline, started).await {
        Ok(Ok(session)) => session,
        Ok(Err(error)) => return event("closed", &format!("before the start: {error}")),
        Err(_) => return event("refused", "ssh.limit_reached auth_timeout"),
    };
    let handle = session.handle();
    let ended = tokio::select! {
        ended = &mut session => Some(ended),
        _ = &mut wait => None,
        () = tokio::time::sleep_until(deadline) => {
            event("refused", "ssh.limit_reached auth_timeout");
            return;
        }
    };
    let ended = match ended {
        Some(ended) => ended,
        None => {
            let idle = async {
                let Some(limit) = settings.idle_timeout else {
                    return std::future::pending().await;
                };
                loop {
                    let silent = activity.silent_for();
                    if silent >= limit {
                        return;
                    }
                    sleep(limit - silent).await;
                }
            };
            tokio::select! {
                ended = &mut session => ended,
                () = idle => {
                    event("refused", "ssh.limit_reached idle_timeout");
                    let text = TERMINATED.to_owned();
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, text, "en".into())
                        .await;
                    match timeout(Duration::from_secs(5), &mut session).await {
                        Ok(ended) => ended,
                        Err(_) => Ok(()),
                    }
                }
            }
        }
    };
    // The programs learn from it that nobody reads or writes any more.
    going.send_replace(true);
    match ended {
        Ok(()) => event("closed", ""),
        Err(error) => event("closed", &error.to_string()),
    }
}

impl Server {
    fn refuse(&self, id: ChannelId, what: &str, session: &mut Session) -> Result<(), russh::Error> {
        event("refused", &format!("ssh.channel_refused {what}"));
        session.channel_failure(id)
    }

    /// The channels that are open now, the ones that wait included.
    fn is_full(&self) -> bool {
        let full = self.channels.lock().len() >= self.settings.max_channels;
        if full {
            event("refused", "ssh.limit_reached channels");
        }
        full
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
        let Some(channel) = open.channel.take() else {
            drop(channels);
            return self.refuse(id, "second-program", session);
        };
        let (read, write) = channel.split();
        let socket = open.agent_socket.as_ref().map(|s| s.0.join("agent"));
        let program = Program {
            settings: Arc::clone(&self.settings),
            command: command.map(|c| OsStr::from_bytes(c).to_owned()),
            socket,
            handle: session.handle(),
            activity: self.activity.clone(),
            gone: self.gone.clone(),
            control: Arc::clone(&open.control),
            group: Arc::clone(&open.group),
            channels: self.channels.clone(),
        };
        let terminal = open.terminal.take();
        drop(channels);
        let started = match terminal {
            Some(request) => program.on_terminal(&request, read, write),
            None => program.on_pipes(read, write),
        };
        match started {
            Ok(()) => session.channel_success(id),
            Err(error) => {
                event("failed", &error.to_string());
                session.channel_failure(id)
            }
        }
    }
}

impl Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, russh::Error> {
        if user == self.settings.user {
            return Ok(Auth::Accept);
        }
        event("refused", "ssh.identity_mismatch");
        Ok(Auth::reject())
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), russh::Error> {
        let client = String::from_utf8_lossy(session.remote_sshid()).into_owned();
        event("connected", &client);
        self.activity.note();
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
        let open = Open {
            channel: Some(channel),
            ..Open::default()
        };
        let id = open.channel.as_ref().map(Channel::id);
        if let Some(id) = id {
            self.channels.lock().insert(id, open);
        }
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(&mut self, id: ChannelId, _: &mut Session) -> Result<(), russh::Error> {
        self.channels.lock().remove(&id);
        Ok(())
    }

    async fn data(&mut self, _: ChannelId, _: &[u8], _: &mut Session) -> Result<(), russh::Error> {
        self.activity.note();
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
        let fits = term.len() <= 64
            && term
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b));
        let request = Request {
            term: term.to_owned(),
            size: (cols, rows),
            modes: modes.to_vec(),
        };
        let taken = match self.channels.lock().get_mut(&id) {
            Some(open) if fits && open.channel.is_some() => {
                open.terminal = Some(request);
                true
            }
            _ => false,
        };
        if taken {
            session.channel_success(id)
        } else {
            self.refuse(id, "pty-req", session)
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
            terminal::resize(control, (cols, rows));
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
        self.start(id, Some(command), session)
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if name != "sftp" {
            return self.refuse(id, &format!("subsystem {name:?}"), session);
        }
        let channel = self
            .channels
            .lock()
            .get_mut(&id)
            .and_then(|o| o.channel.take());
        let Some(channel) = channel else {
            return self.refuse(id, "second-program", session);
        };
        session.channel_success(id)?;
        let (read, write) = channel.split();
        // The crate says nothing when it has ended, and `scp` needs an exit
        // status before the close, so it does not get the channel itself.
        let (near, far) = tokio::io::duplex(PART);
        let sftp = Sftp::new(self.settings.home.clone());
        russh_sftp::server::run_with_config(far, sftp, crate::sftp::limits()).await;
        let (activity, channels) = (self.activity.clone(), self.channels.clone());
        tokio::spawn(async move {
            let (from, to) = tokio::io::split(near);
            let input = tokio::spawn(pump_in(read, to));
            pump_out(from, &write, None, &activity).await;
            channels.lock().remove(&id);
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
        if !self.settings.agent_forwarding {
            event("refused", "ssh.channel_refused agent-forwarding");
            return Ok(false);
        }
        let mut name = [0; 8];
        getrandom::fill(&mut name).map_err(io::Error::other)?;
        let name = format!("ssh-{:016x}", u64::from_ne_bytes(name));
        let dir = self.settings.runtime.join(name);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let listener = UnixListener::bind(dir.join("agent"))?;
        let handle = session.handle();
        let task = tokio::spawn(async move {
            while let Ok((mut local, _)) = listener.accept().await {
                let handle = handle.clone();
                tokio::spawn(async move {
                    if let Ok(channel) = handle.channel_open_agent().await {
                        let mut channel = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut local, &mut channel).await;
                    }
                });
            }
        });
        let socket = AgentSocket(dir, task);
        match self.channels.lock().get_mut(&id) {
            Some(open) => open.agent_socket = Some(socket),
            None => return Ok(false),
        }
        Ok(true)
    }

    async fn env_request(
        &mut self,
        id: ChannelId,
        name: &str,
        _: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.refuse(id, &format!("env {name:?}"), session)
    }

    async fn x11_request(
        &mut self,
        id: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.refuse(id, "x11", session)
    }

    async fn tcpip_forward(
        &mut self,
        _: &str,
        _: &mut u32,
        _: &mut Session,
    ) -> Result<bool, russh::Error> {
        event("refused", "ssh.channel_refused tcpip-forward");
        Ok(false)
    }

    async fn streamlocal_forward(
        &mut self,
        _: &str,
        _: &mut Session,
    ) -> Result<bool, russh::Error> {
        event("refused", "ssh.channel_refused streamlocal-forward");
        Ok(false)
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _: Channel<Msg>,
        _: &str,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        event("refused", "ssh.channel_refused direct-streamlocal");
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
        self.channels.lock().insert(id, Open::default());
        let (uid, allowed) = (self.settings.uid, self.settings.direct_tcpip);
        let (host, activity) = (host.to_owned(), self.activity.clone());
        let channels = self.channels.clone();
        // A slow connection must not hold up the other channels.
        tokio::spawn(async move {
            let local = async {
                if !allowed {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                dial(&host, port, uid).await
            };
            let local = match timeout(CONNECT, local).await {
                Ok(Ok(local)) => local,
                other => {
                    let why = match other {
                        Ok(Err(e)) => e.to_string(),
                        _ => "timeout".into(),
                    };
                    event(
                        "refused",
                        &format!("ssh.channel_refused direct-tcpip {why}"),
                    );
                    channels.lock().remove(&id);
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                    return;
                }
            };
            reply.accept().await;
            let (read, write) = channel.split();
            let (from, to) = local.into_split();
            // Each direction ends by itself, as in TCP.
            let input = pump_in(read, to);
            let output = async {
                pump_out(from, &write, None, &activity).await;
                let _ = write.eof().await;
            };
            tokio::join!(input, output);
            channels.lock().remove(&id);
            let _ = write.close().await;
        });
        Ok(())
    }
}

/// Connects to a listener of this account on the loopback address.
async fn dial(host: &str, port: u32, uid: u32) -> io::Result<TcpStream> {
    let refused = |why: &str| io::Error::new(io::ErrorKind::PermissionDenied, why.to_owned());
    let port = u16::try_from(port).map_err(|_| refused("no such port"))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let found: Vec<IpAddr> = match bare.parse::<IpAddr>() {
        Ok(address) => vec![address],
        Err(_) if bare.eq_ignore_ascii_case("localhost") => {
            vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
        }
        Err(_) => tokio::net::lookup_host((bare, port))
            .await?
            .map(|a| a.ip())
            .collect(),
    };
    let mut why = refused("nothing listens there");
    for address in found {
        let address = match address.to_canonical() {
            a if a.is_loopback() => a,
            a if a.is_unspecified() && a.is_ipv4() => Ipv4Addr::LOCALHOST.into(),
            a if a.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            _ => return Err(refused("outside the session")),
        };
        if let Err(error) = is_own(address, port, uid) {
            why = error;
            continue;
        }
        let io = TcpStream::connect((address, port)).await?;
        // The port could have changed hands before the connection.
        is_own(address, port, uid)?;
        io.set_nodelay(true)?;
        return Ok(io);
    }
    Err(why)
}

fn is_own(address: IpAddr, port: u16, uid: u32) -> io::Result<()> {
    let tables = Tables::read()?;
    let mut behind = tables.behind(address, port).peekable();
    let why = if behind.peek().is_none() {
        "nothing listens there"
    } else if behind.all(|l| l.uid == uid) {
        return Ok(());
    } else {
        "another account listens there"
    };
    Err(io::Error::new(io::ErrorKind::PermissionDenied, why))
}

/// Carries what the client sends, to its end.
async fn pump_in(mut read: ChannelReadHalf, mut to: impl AsyncWrite + Unpin) {
    while let Some(message) = read.wait().await {
        match message {
            ChannelMsg::Data { data } => {
                if to.write_all(&data).await.is_err() || to.flush().await.is_err() {
                    break;
                }
            }
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    let _ = to.shutdown().await;
    drop(to);
    // A reader that is gone must not stop the rest of the connection.
    while read.wait().await.is_some() {}
}

async fn pump_out(
    mut from: impl AsyncRead + Unpin,
    write: &ChannelWriteHalf<Msg>,
    ext: Option<u32>,
    activity: &Activity,
) {
    let mut buffer = vec![0; PART];
    // Linux answers with an error once the last process of a terminal is gone.
    while let Ok(n @ 1..) = from.read(&mut buffer).await {
        activity.note();
        let part = buffer[..n].to_vec();
        let sent = match ext {
            None => write.data_bytes(part).await,
            Some(ext) => write.extended_data_bytes(ext, part).await,
        };
        if sent.is_err() {
            break;
        }
    }
}

/// Tells how the program ended and closes the channel. `None` is a program of
/// our own that ended well.
async fn finish(write: &ChannelWriteHalf<Msg>, ended: Option<(ExitStatus, &Handle)>) {
    let signal = ended.and_then(|(s, h)| Some((s, h, s.signal()?)));
    if let Some((status, handle, signal)) = signal {
        let name = match signal {
            1 => Sig::HUP,
            2 => Sig::INT,
            3 => Sig::QUIT,
            4 => Sig::ILL,
            6 => Sig::ABRT,
            8 => Sig::FPE,
            9 => Sig::KILL,
            10 => Sig::USR1,
            11 => Sig::SEGV,
            13 => Sig::PIPE,
            14 => Sig::ALRM,
            15 => Sig::TERM,
            n => Sig::Custom(format!("SIG{n}@openseat")),
        };
        let core = status.core_dumped();
        let _ = handle
            .exit_signal_request(write.id(), name, core, String::new(), String::new())
            .await;
    } else {
        let code = ended.and_then(|(s, _)| s.code()).unwrap_or(0);
        let _ = write.exit_status(code.cast_unsigned()).await;
    }
    let _ = write.eof().await;
    let _ = write.close().await;
}

/// The shell of the person, or one command in it.
struct Program {
    settings: Arc<Settings>,
    command: Option<OsString>,
    socket: Option<PathBuf>,
    handle: Handle,
    activity: Activity,
    gone: watch::Receiver<bool>,
    control: Arc<OnceLock<OwnedFd>>,
    group: Arc<OnceLock<Pid>>,
    channels: Channels,
}

impl Program {
    fn name(&self) -> OsString {
        // A leading hyphen in its own name makes a shell a login shell.
        let mut name = OsString::from(if self.command.is_none() { "-" } else { "" });
        name.push(self.settings.shell.file_name().unwrap_or_default());
        name
    }

    fn environment(&self) -> Vec<(&'static str, OsString)> {
        // A shell of Debian reads `.bashrc` for a command of SSH only when it
        // finds one of these.
        let mut env = vec![
            ("SSH_CLIENT", "UNKNOWN 65535 65535".into()),
            ("SSH_CONNECTION", "UNKNOWN 65535 UNKNOWN 65535".into()),
        ];
        if let Some(socket) = &self.socket {
            env.push(("SSH_AUTH_SOCK", socket.into()));
        }
        env
    }

    fn started(&self, pid: Option<u32>) {
        if let Some(pid) = pid.and_then(|p| Pid::from_raw(p.cast_signed())) {
            let _ = self.group.set(pid);
        }
    }

    fn on_terminal(
        mut self,
        request: &Request,
        read: ChannelReadHalf,
        write: ChannelWriteHalf<Msg>,
    ) -> io::Result<()> {
        let (pty, pts, control, tty) = terminal::open(request)?;
        let mut command = pty_process::Command::new(&self.settings.shell)
            .arg0(self.name())
            .envs(self.environment())
            .env("TERM", &request.term)
            .env("SSH_TTY", tty)
            .current_dir(&self.settings.home);
        if let Some(text) = &self.command {
            command = command.arg("-c").arg(text);
        }
        let mut child = command.spawn(pts).map_err(io::Error::other)?;
        self.started(child.id());
        let _ = self.control.set(control);
        tokio::spawn(async move {
            let (mut from, to) = pty.into_split();
            // It ends when the client has closed the channel.
            let mut input = tokio::spawn(pump_in(read, to));
            let mut buffer = vec![0; PART];
            let mut ended = None;
            loop {
                // After the end of the shell what is left is read, but nobody
                // waits for a program that it left behind.
                let limit = if ended.is_some() {
                    LAST_OUTPUT
                } else {
                    Duration::MAX
                };
                let n = tokio::select! {
                    n = timeout(limit, from.read(&mut buffer)) => match n {
                        Ok(Ok(n @ 1..)) => n,
                        _ => break,
                    },
                    status = child.wait(), if ended.is_none() => {
                        ended = status.ok();
                        continue;
                    }
                    _ = &mut input => break,
                    _ = self.gone.wait_for(|gone| *gone) => break,
                };
                self.activity.note();
                if write.data_bytes(buffer[..n].to_vec()).await.is_err() {
                    break;
                }
            }
            if !input.is_finished() {
                input.abort();
                let _ = input.await;
            }
            // The last handles of the terminal: its shell gets `SIGHUP`.
            drop(from);
            drop(self.control);
            self.channels.lock().remove(&write.id());
            if ended.is_none() {
                ended = child.wait().await.ok();
            }
            if let Some(status) = ended {
                finish(&write, Some((status, &self.handle))).await;
            }
        });
        Ok(())
    }

    fn on_pipes(mut self, read: ChannelReadHalf, write: ChannelWriteHalf<Msg>) -> io::Result<()> {
        let mut command = std::process::Command::new(&self.settings.shell);
        std::os::unix::process::CommandExt::arg0(&mut command, self.name());
        if let Some(text) = &self.command {
            command.arg("-c").arg(text);
        }
        command
            .envs(self.environment())
            .env_remove("TERM")
            .current_dir(&self.settings.home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = tokio::process::Command::from(command).spawn()?;
        self.started(child.id());
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(io::Error::other("a pipe is missing"));
        };
        tokio::spawn(async move {
            let mut input = tokio::spawn(pump_in(read, stdin));
            let output = async {
                tokio::join!(
                    pump_out(stdout, &write, None, &self.activity),
                    pump_out(stderr, &write, Some(1), &self.activity),
                );
            };
            // Without its reader a program ends at its next write, and without
            // its input when it reads. One that does neither goes on, as under
            // OpenSSH.
            tokio::select! {
                () = output => {}
                _ = &mut input => {}
                _ = self.gone.wait_for(|gone| *gone) => {}
            }
            input.abort();
            let status = child.wait().await;
            self.channels.lock().remove(&write.id());
            if let Ok(status) = status {
                finish(&write, Some((status, &self.handle))).await;
            }
        });
        Ok(())
    }
}
