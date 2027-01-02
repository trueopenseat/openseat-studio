//! The endpoint that agents dial, and the channels that are open now
//! (part 23, the server's side).
//!
//! [`listener`] has the socket and the HTTP request, [`handshakes`] bounds
//! those that come there, [`endpoint`] takes those that come by a URL,
//! [`admission`] decides who may connect, and [`connection`] is one agent
//! after its upgrade.

mod admission;
mod connection;
pub(crate) mod endpoint;
mod handshakes;
pub(crate) mod listener;
mod refusals;
mod ssh;
#[cfg(test)]
pub(crate) mod tests;
mod turns;

use admission::Source;
use connection::End;
use openseat_studio_agent::channel::{self, ChannelStream, Mux};
use openseat_studio_proxy::{ByteStream, Channels};
use openseat_studio_store::Store;
use openseat_studio_types::agent::{AgentFrame, HookRun, RefusalReason, StopOrder, StreamOpen};
use openseat_studio_types::audit::{AuditKind, NewAuditEvent};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::launcher::{BoxFuture, Plan};
use openseat_studio_types::session::Session;
use openseat_studio_types::time::{Clock, Timestamp};
use refusals::Refusals;
use ssh::Lines;
pub(crate) use ssh::{Line, SshStream};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

/// How long the opening of a data stream may take (part 41).
const OPEN_WAIT: Duration = Duration::from_secs(10);
/// How many agents are made known to the lifecycle at once. After a takeover
/// all come at one moment (AGNT-05), and each asks the store several times. The
/// store has few connections and lets nobody wait for one longer than five
/// seconds, so a crowd without an order would fail there and dial again.
const WELCOMES_AT_ONCE: usize = 32;

/// What the lifecycle learns from agents. The endpoint calls it in the order
/// of the frames of one agent, and never for two connections of one session
/// at the same time.
///
/// An error from [`Self::connected`] or [`Self::reported`] says that the
/// event was not taken, and ends the connection: the agent comes back and
/// reports again. A report that came too late to matter is not an error.
pub trait Events: Send + Sync {
    /// An agent was admitted. The answer is the session after the change
    /// that this makes, and the plan where the session still waits for one.
    /// Its channel opens after the answer.
    fn connected(
        &self,
        session: SessionId,
        generation: u32,
        hello: Greeting,
    ) -> BoxFuture<'_, Result<(Session, Option<Plan>)>>;
    /// The agent has its `welcome`, and the plan where it needed one. Orders
    /// reach it from here on.
    fn welcomed(&self, session: SessionId, generation: u32) -> BoxFuture<'_, Result<()>>;
    /// A report: `ready`, `not_ready`, `activity`, `ports`, `log`, `exit` or
    /// `hook_result`.
    fn reported(
        &self,
        session: SessionId,
        generation: u32,
        frame: AgentFrame,
    ) -> BoxFuture<'_, Result<()>>;
    /// The channel of a generation ended. It follows every [`Self::connected`],
    /// also one that failed, unless the endpoint itself was dropped.
    fn disconnected(&self, session: SessionId, generation: u32) -> BoxFuture<'_, Result<()>>;
}

/// What an agent says of itself when it comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Greeting {
    /// It has taken on a plan.
    pub has_plan: bool,
    /// It can run hooks.
    pub runs_hooks: bool,
}

impl Greeting {
    /// An agent of this version that has its plan.
    pub(crate) const KNOWN: Self = Self {
        has_plan: true,
        runs_hooks: true,
    };
}

/// The agents of this server.
pub struct Agents {
    shared: Arc<Shared>,
}

struct Shared {
    config: Arc<Config>,
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    /// The one connection of each session, from before its upgrade.
    entries: Mutex<HashMap<SessionId, Entry>>,
    /// The highest number of a report of each agent process. It outlives
    /// the connection, because an agent goes on counting.
    seen: Mutex<HashMap<SessionId, Seen>>,
    refusals: Mutex<Refusals<Source>>,
    ssh_refusals: Mutex<Refusals<Option<IpAddr>>>,
    /// Where an agent goes that came by a URL, while [`Agents::serve`] runs.
    arrivals: Mutex<Option<mpsc::UnboundedSender<endpoint::Arrival>>>,
    /// For the secrets that come over the network.
    turns: turns::Turns,
    /// For the agents that wait for their `welcome`.
    welcomes: Semaphore,
    /// Whether [`Agents::shut_down`] was called.
    ending: watch::Sender<bool>,
}

struct Entry {
    generation: u32,
    orders: mpsc::UnboundedSender<Order>,
    /// Set while streams can be opened: from `welcome` to the end.
    open: Option<Open>,
    ssh: Lines,
}

#[derive(Clone)]
struct Open {
    mux: Mux,
    streams: Arc<Semaphore>,
}

struct Seen {
    generation: u32,
    started_at: Timestamp,
    seq: u64,
}

/// What the rest of the server asks of a connection.
pub(crate) enum Order {
    Stop(StopOrder),
    Hook(Box<HookRun>),
    Close(End),
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The place of the one connection of a session. Dropping it frees the
/// place, however the connection ended.
struct Claim {
    shared: Arc<Shared>,
    session: SessionId,
    orders: mpsc::UnboundedReceiver<Order>,
}

impl Claim {
    /// Takes the place, or says `agent.already_connected`.
    fn take(shared: &Arc<Shared>, session: SessionId, generation: u32) -> Result<Self> {
        let mut entries = lock(&shared.entries);
        if entries.contains_key(&session) {
            return Err(Error::of(ErrorCode::AgentAlreadyConnected));
        }
        let (sender, orders) = mpsc::unbounded_channel();
        let entry = Entry {
            generation,
            orders: sender,
            open: None,
            ssh: Lines::default(),
        };
        entries.insert(session, entry);
        Ok(Self {
            shared: shared.clone(),
            session,
            orders,
        })
    }

    /// Lets others open streams, or ends that.
    fn set_open(&self, open: Option<Open>) {
        if let Some(entry) = lock(&self.shared.entries).get_mut(&self.session) {
            entry.open = open;
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        lock(&self.shared.entries).remove(&self.session);
    }
}

impl Agents {
    /// No agent is connected at first.
    #[must_use]
    pub fn new(config: Arc<Config>, store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self {
            shared: Arc::new(Shared {
                config,
                store,
                clock,
                entries: Mutex::default(),
                seen: Mutex::default(),
                refusals: Mutex::new(Refusals::new(AuditKind::AgentRefused)),
                ssh_refusals: Mutex::new(Refusals::new(AuditKind::SshRefused)),
                arrivals: Mutex::default(),
                turns: turns::Turns::new(turns::AT_ONCE),
                welcomes: Semaphore::new(WELCOMES_AT_ONCE),
                ending: watch::Sender::new(false),
            }),
        }
    }

    /// Serves the agents while this instance holds the lease: those of the
    /// socket, which it makes where a backend needs it, and those that the
    /// listener for everybody hands over. It ends after [`Self::shut_down`],
    /// or with an error where the socket cannot be made. Dropping it ends
    /// every connection at once and removes the socket;
    /// [`Events::disconnected`] is not called then.
    pub async fn serve(&self, events: Arc<dyn Events>) -> Result<()> {
        listener::serve(&self.shared, &events).await
    }

    /// Ends [`Self::serve`] in order: no agent is admitted any more, and
    /// each connected one is told. It does not wait for the end of `serve`,
    /// which comes within a few seconds.
    pub fn shut_down(&self) {
        self.shared.ending.send_replace(true);
        for entry in lock(&self.shared.entries).values() {
            // A connection that is ending already needs no order.
            let _ = entry.orders.send(Order::Close(End::GOING_AWAY));
        }
    }

    /// Whether an agent of the generation is connected, from its `welcome`
    /// to the end of the connection.
    #[must_use]
    pub fn is_connected(&self, session: SessionId, generation: u32) -> bool {
        lock(&self.shared.entries)
            .get(&session)
            .is_some_and(|e| e.generation == generation && e.open.is_some())
    }

    /// Makes a session look connected, for the tests of others. No stream can
    /// be opened to it.
    #[cfg(test)]
    pub(crate) fn pretend_connected(&self, session: SessionId, generation: u32) {
        drop(self.pretend_agent(session, generation));
    }

    /// The same, and gives what an agent would be told.
    #[cfg(test)]
    pub(crate) fn pretend_agent(
        &self,
        session: SessionId,
        generation: u32,
    ) -> mpsc::UnboundedReceiver<Order> {
        let (io, _) = tokio::io::duplex(64);
        let (sender, orders) = mpsc::unbounded_channel();
        let entry = Entry {
            generation,
            orders: sender,
            open: Some(Open {
                mux: Mux::start(io, channel::Role::Studio, 1).0,
                streams: Arc::new(Semaphore::new(1)),
            }),
            ssh: Lines::default(),
        };
        lock(&self.shared.entries).insert(session, entry);
        orders
    }

    /// Takes away what [`Self::pretend_agent`] made.
    #[cfg(test)]
    pub(crate) fn pretend_gone(&self, session: SessionId) {
        lock(&self.shared.entries).remove(&session);
    }

    /// Asks the product of a session to end. The order is written before
    /// anything that is asked later, so a [`Self::revoke`] may follow at once.
    pub async fn stop(&self, session: SessionId, order: StopOrder) -> Result<()> {
        lock(&self.shared.entries)
            .get(&session)
            .filter(|e| e.open.is_some())
            .and_then(|e| e.orders.send(Order::Stop(order)).ok())
            .ok_or_else(|| Error::of(ErrorCode::AgentNotConnected))
    }

    /// Has the agent of a generation run a hook. The result comes as a report.
    pub fn hook(&self, session: SessionId, generation: u32, run: HookRun) -> Result<()> {
        lock(&self.shared.entries)
            .get(&session)
            .filter(|e| e.generation == generation && e.open.is_some())
            .and_then(|e| e.orders.send(Order::Hook(Box::new(run))).ok())
            .ok_or_else(|| Error::of(ErrorCode::AgentNotConnected))
    }

    /// Closes the channel of a session and revokes its credentials. It does
    /// not wait for the close, so a caller may hold what [`Events`] needs.
    pub async fn revoke(&self, session: SessionId) -> Result<()> {
        self.end(session, Vec::new(), End::NORMAL).await
    }

    /// [`Self::revoke`] on the word of an administrator, with the audit
    /// event of it.
    pub async fn revoke_by(&self, session: SessionId, event: NewAuditEvent) -> Result<()> {
        let end = End::refused(ErrorCode::AgentCredentialRevoked);
        self.end(session, vec![event], end).await
    }

    async fn end(&self, session: SessionId, events: Vec<NewAuditEvent>, end: End) -> Result<()> {
        let now = self.shared.clock.now();
        // The store first: an agent that is admitted at this moment reads
        // its credential once more after it has its entry.
        self.shared
            .store
            .revoke_agent_credentials(session, events, now)
            .await?;
        if let Some(entry) = lock(&self.shared.entries).get_mut(&session) {
            entry.open = None;
            let _ = entry.orders.send(Order::Close(end));
        }
        lock(&self.shared.seen).remove(&session);
        Ok(())
    }

    async fn open_stream(&self, session: SessionId, open: StreamOpen) -> Result<Counted> {
        let not_connected = || Error::of(ErrorCode::AgentNotConnected);
        let (channel, orders) = lock(&self.shared.entries)
            .get(&session)
            .and_then(|e| Some((e.open.clone()?, e.orders.clone())))
            .ok_or_else(not_connected)?;
        // Counted here too: the agent refuses the stream above the limit,
        // but yamux would end the whole connection some way above it.
        let permit = channel.streams.try_acquire_owned().map_err(|_| {
            Error::of(ErrorCode::AgentStreamRefused)
                .with("reason", RefusalReason::LimitReached.as_str())
        })?;
        let opened = tokio::time::timeout(OPEN_WAIT, channel::open_stream(&channel.mux, &open));
        match opened.await {
            Ok(Ok(stream)) => Ok(Counted {
                stream,
                _permit: permit,
            }),
            Ok(Err(error)) if error.code == ErrorCode::AgentProtocolError => {
                let _ = orders.send(Order::Close(error.into()));
                Err(not_connected())
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(not_connected()),
        }
    }
}

impl Channels for Agents {
    fn open(
        &self,
        session: SessionId,
        open: StreamOpen,
    ) -> BoxFuture<'_, Result<Box<dyn ByteStream>>> {
        Box::pin(async move {
            let stream = self.open_stream(session, open).await?;
            Ok(Box::new(stream) as Box<dyn ByteStream>)
        })
    }
}

/// A data stream that counts towards `agent.max_streams` until it is dropped.
struct Counted {
    stream: ChannelStream,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
