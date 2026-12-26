//! The data streams: what the server may reach in the session, and the
//! bytes between them (AGNT-04). The agent applies these rules itself,
//! whatever the server asks.

use crate::channel::{ChannelStream, VERSION, read_body, write_all};
use crate::files::OwnSocket;
use crate::http;
use crate::logs::Ring;
use crate::product::Io;
use crate::session::Agent;
use crate::sockets::Tables;
use crate::{ssh, terminal};
use openseat_studio_types::agent::{
    LogRing, RefusalReason, StreamOpen, StreamResult, StreamTarget,
};
use openseat_studio_types::error::Result;
use openseat_studio_types::launcher::Listen;
use openseat_studio_types::names::PRODUCT_SOCKET;
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use std::io;
use std::net::IpAddr;
use std::ops::Deref;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// How long a new stream waits for a place when the limit is reached. The
/// server counts the same streams but sees the end of one before the agent
/// does; without the wait a busy session is refused below the limit (X-28).
const PLACE_WAIT: Duration = Duration::from_secs(1);
/// How long the first frame of a stream may take.
const OPEN_WAIT: Duration = Duration::from_secs(10);
/// The bytes that a relay holds for each direction.
const RELAY: usize = 32 * 1024;
/// How much of a log is sent in one write.
const LOG_PART: usize = 64 * 1024;

/// The signals of activity that the streams give. A time of 0 is none.
#[derive(Default)]
pub(crate) struct Traffic {
    open: AtomicU32,
    last: AtomicI64,
    terminal_input: AtomicI64,
    ssh_input: AtomicI64,
}

impl Traffic {
    pub fn open(&self) -> u32 {
        self.open.load(Ordering::Relaxed)
    }

    pub fn last(&self) -> Option<Timestamp> {
        time(&self.last)
    }

    pub fn terminal_input(&self) -> Option<Timestamp> {
        time(&self.terminal_input)
    }

    pub fn note_terminal_input(&self) {
        self.terminal_input
            .store(SystemClock.now().millis(), Ordering::Relaxed);
    }

    pub fn ssh_input(&self) -> Option<Timestamp> {
        time(&self.ssh_input)
    }

    pub fn note_ssh_input(&self) {
        self.ssh_input
            .store(SystemClock.now().millis(), Ordering::Relaxed);
    }

    fn note(&self) {
        self.last
            .store(SystemClock.now().millis(), Ordering::Relaxed);
    }
}

fn time(cell: &AtomicI64) -> Option<Timestamp> {
    Some(cell.load(Ordering::Relaxed))
        .filter(|t| *t != 0)
        .map(Timestamp::from_millis)
}

/// Counts one open stream until it is dropped.
struct Open<'a>(&'a Traffic);

impl<'a> Open<'a> {
    fn new(traffic: &'a Traffic) -> Self {
        traffic.open.fetch_add(1, Ordering::Relaxed);
        Self(traffic)
    }
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A stream that notes when bytes cross it. The agent is a reference or an
/// `Arc`.
pub(crate) struct Noted<S, A>(pub S, pub A);

impl<S: AsyncRead + Unpin, A: Deref<Target = Agent> + Unpin> AsyncRead for Noted<S, A> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.0).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.1.traffic.note();
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin, A: Deref<Target = Agent> + Unpin> AsyncWrite for Noted<S, A> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.0).poll_write(cx, buf);
        if matches!(polled, Poll::Ready(Ok(n)) if n > 0) {
            self.1.traffic.note();
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// What holds for every stream of one connection.
pub(crate) struct Terms {
    pub places: Semaphore,
    /// Without it there is no SSH.
    pub ssh: Option<ssh::Offer>,
}

/// Serves one stream of the server to its end. A stream that fails is reset
/// by its drop and says nothing about the others.
pub(crate) async fn serve(agent: Arc<Agent>, mut stream: ChannelStream, terms: Arc<Terms>) {
    let _open = Open::new(&agent.traffic);
    let Ok(Ok(body)) = timeout(OPEN_WAIT, read_body(&mut stream)).await else {
        return;
    };
    let _place = match timeout(PLACE_WAIT, terms.places.acquire()).await {
        Ok(Ok(place)) => place,
        _ => return refuse(stream, RefusalReason::LimitReached).await,
    };
    let open = match StreamOpen::decode(&body) {
        Ok(open) => open,
        Err(reason) => return refuse(stream, reason).await,
    };
    let request_id = open.request_id;
    // Nothing new begins in a session that ends, also not while its hooks
    // run. Its logs can be read to the last.
    if agent.ending.borrow().is_some() && !matches!(open.target, StreamTarget::Log { .. }) {
        return refuse(stream, RefusalReason::ConnectFailed).await;
    }
    let done = match open.target {
        StreamTarget::Log {
            source,
            tail_bytes,
            follow,
        } => {
            let ring = match source {
                LogRing::Agent => &agent.lines,
                LogRing::Runtime => &agent.output,
            };
            send_log(stream, ring, tail_bytes, follow).await
        }
        StreamTarget::Pty(target) => match terminal::Terminal::open(&agent, &target, request_id) {
            Ok(Some(terminal)) => terminal.serve(&agent, stream).await,
            Ok(None) => finish(stream).await,
            Err(reason) => return refuse(stream, reason).await,
        },
        StreamTarget::Ssh {} => match terms.ssh.clone() {
            Some(offer) => match accept(&mut stream).await {
                Ok(()) => {
                    ssh::serve(&agent, offer, request_id, stream).await;
                    Ok(())
                }
                Err(error) => Err(error),
            },
            None => return refuse(stream, RefusalReason::ConnectFailed).await,
        },
        target => match open_local(&agent, target).await {
            Ok(local) => relay(&agent, stream, local).await,
            Err(reason) => {
                tracing::info!(%request_id, reason = reason.as_str(), "A stream was refused.");
                return refuse(stream, reason).await;
            }
        },
    };
    if let Err(error) = done {
        tracing::debug!(%request_id, %error, "a stream ended early");
    }
}

/// Answers that the stream is open.
pub(crate) async fn accept(stream: &mut ChannelStream) -> io::Result<()> {
    answer(stream, StreamResult::OPEN)
        .await
        .map_err(|e| io::Error::other(e.message))
}

async fn answer(stream: &mut ChannelStream, result: StreamResult) -> Result<()> {
    write_all(stream, &result.encode(VERSION)?).await
}

async fn refuse(mut stream: ChannelStream, reason: RefusalReason) {
    if answer(&mut stream, StreamResult::refused(reason))
        .await
        .is_ok()
    {
        let _ = stream.shutdown().await;
    }
}

/// Answers a stream that has nothing more to say.
async fn finish(mut stream: ChannelStream) -> io::Result<()> {
    accept(&mut stream).await?;
    stream.shutdown().await
}

/// A connection inside the session.
struct Local {
    io: Box<dyn Io>,
    /// Whether it leads to the listener of the plan.
    is_product: bool,
}

/// Opens the connection that a target names, where the rules allow it.
async fn open_local(
    agent: &Agent,
    target: StreamTarget,
) -> std::result::Result<Local, RefusalReason> {
    let listen = agent.accepted.get().map(|a| &a.plan.listen);
    match target {
        StreamTarget::Tcp { host, port } => {
            // The literal alone: a name could lead anywhere.
            let address: IpAddr = match host.as_str() {
                "127.0.0.1" => std::net::Ipv4Addr::LOCALHOST.into(),
                "::1" => std::net::Ipv6Addr::LOCALHOST.into(),
                _ => return Err(RefusalReason::TargetNotAllowed),
            };
            let io = if agent.shared_loopback.load(Ordering::Relaxed) {
                reach_own(agent, address, port).await?
            } else {
                reach(address, port, false, agent.uid).await?
            };
            Ok(Local {
                io: Box::new(io),
                is_product: matches!(listen, Some(Listen::Port(p)) if *p == port)
                    && address.is_ipv4(),
            })
        }
        StreamTarget::Unix { path } => {
            if !path.is_absolute() {
                return Err(RefusalReason::BadTarget);
            }
            // The server knows the product by this name alone. The port of one
            // that has no socket stands in the plan, which the agent holds.
            if let Some(Listen::Port(port)) = listen
                && path == agent.runtime_dir.join(PRODUCT_SOCKET)
            {
                return Ok(Local {
                    io: Box::new(reach_product(agent, *port).await?),
                    is_product: true,
                });
            }
            let real = path
                .canonicalize()
                .map_err(|_| RefusalReason::ConnectFailed)?;
            let is_product = matches!(listen, Some(Listen::Socket(p)) if is_same(p, &real));
            if !is_product && !real.starts_with(&agent.runtime_dir) {
                return Err(RefusalReason::TargetNotAllowed);
            }
            let connect = async { OwnSocket::open(&real)?.connect().await };
            match connect.await {
                Ok(io) => Ok(Local {
                    io: Box::new(io),
                    is_product,
                }),
                // Not an error of the kernel but a check of the agent: it is
                // no socket, or not one of this account.
                Err(e) if e.raw_os_error().is_none() => Err(RefusalReason::TargetNotAllowed),
                Err(_) => Err(RefusalReason::ConnectFailed),
            }
        }
        StreamTarget::Ssh {} | StreamTarget::Pty(_) | StreamTarget::Log { .. } => {
            Err(RefusalReason::BadTarget)
        }
    }
}

fn is_same(path: &Path, real: &Path) -> bool {
    path.canonicalize().is_ok_and(|p| p == real)
}

/// Connects to a port that only programs of this session hold, where other
/// sessions of the same person have the same loopback address. The one behind
/// the port can change by itself, and a visitor of a share would then reach
/// what nobody shared.
async fn reach_own(
    agent: &Agent,
    address: IpAddr,
    port: u16,
) -> std::result::Result<TcpStream, RefusalReason> {
    agent.holders.may_reach(address, port, agent.uid).await?;
    let io = reach(address, port, true, agent.uid).await?;
    // The port could have changed hands before the connection.
    agent.holders.may_reach(address, port, agent.uid).await?;
    Ok(io)
}

/// Connects to the port that the plan gave the product.
pub(crate) async fn reach_product(
    agent: &Agent,
    port: u16,
) -> std::result::Result<TcpStream, RefusalReason> {
    let address = std::net::Ipv4Addr::LOCALHOST.into();
    if agent.shared_loopback.load(Ordering::Relaxed) {
        reach_own(agent, address, port).await
    } else {
        reach(address, port, true, agent.uid).await
    }
}

/// Connects to a port of this account on a loopback address. A person who
/// signed in with SSH reaches all of theirs.
pub(crate) async fn reach(
    address: IpAddr,
    port: u16,
    shared_loopback: bool,
    uid: u32,
) -> std::result::Result<TcpStream, RefusalReason> {
    if shared_loopback {
        may_reach(address, port, uid)?;
    }
    let io = TcpStream::connect((address, port))
        .await
        .map_err(|_| RefusalReason::ConnectFailed)?;
    // The port could have changed hands before the connection.
    if shared_loopback {
        may_reach(address, port, uid)?;
    }
    // Keystrokes and small answers must not wait for more bytes.
    io.set_nodelay(true)
        .map_err(|_| RefusalReason::ConnectFailed)?;
    Ok(io)
}

/// Whether only listeners of this account can answer on the address. The
/// loopback of a host is open to every account on it.
fn may_reach(address: IpAddr, port: u16, uid: u32) -> std::result::Result<(), RefusalReason> {
    let tables = Tables::read().map_err(|_| RefusalReason::TargetNotAllowed)?;
    let mut behind = tables.behind(address, port).peekable();
    if behind.peek().is_none() {
        Err(RefusalReason::ConnectFailed)
    } else if behind.all(|l| l.uid == uid) {
        Ok(())
    } else {
        Err(RefusalReason::TargetNotAllowed)
    }
}

async fn relay(agent: &Agent, mut stream: ChannelStream, local: Local) -> io::Result<()> {
    let accepted = agent.accepted.get().filter(|_| local.is_product);
    let injection = match accepted {
        Some(a) if a.plan.bridge.is_some() => match a.injection.get() {
            Some(injection) => Some(injection),
            // No request reaches the product without the secret.
            None => {
                refuse(stream, RefusalReason::ConnectFailed).await;
                return Ok(());
            }
        },
        _ => None,
    };
    accept(&mut stream).await?;
    let mut stream = Noted(stream, agent);
    let mut io = local.io;
    match injection {
        Some(injection) => http::bridge(stream, io, injection).await,
        None => tokio::io::copy_bidirectional_with_sizes(&mut stream, &mut io, RELAY, RELAY)
            .await
            .map(drop),
    }
}

/// Sends the end of a ring and, where it is asked for, what follows until
/// the reader closes the stream.
async fn send_log(
    mut stream: ChannelStream,
    ring: &Ring,
    tail: u64,
    follow: bool,
) -> io::Result<()> {
    accept(&mut stream).await?;
    let mut grown = ring.follow();
    let mut from = ring.tail(tail);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let send = async {
        loop {
            grown.borrow_and_update();
            loop {
                let (lines, next) = ring.read(from, LOG_PART);
                if lines.is_empty() {
                    break;
                }
                from = next;
                let mut bytes = Vec::new();
                lines.iter().for_each(|l| l.encode(&mut bytes));
                writer.write_all(&bytes).await?;
            }
            writer.flush().await?;
            if !follow || grown.changed().await.is_err() {
                return writer.shutdown().await;
            }
        }
    };
    let mut end = [0];
    if follow {
        tokio::select! {
            sent = send => sent,
            // Nothing comes from the reader but the end.
            _ = reader.read(&mut end) => Ok(()),
        }
    } else {
        send.await
    }
}
