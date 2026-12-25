//! yamux over a byte stream, driven by a task of its own. From experiment
//! X-28.

use std::future::poll_fn;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode};

use openseat_studio_types::agent::MAX_STREAMS;
use openseat_studio_types::error::{Error, ErrorCode, Result};

/// One stream of the channel. Dropping it before it is shut down resets it.
pub type ChannelStream = Compat<yamux::Stream>;

/// Streams that yamux allows beyond the data streams that the protocol allows.
///
/// yamux ends the whole connection when its own limit is passed, so that limit
/// must never be the one that a peer meets first. The room is for the control
/// stream and for streams that one end has closed and the other still holds.
const SPARE_STREAMS: usize = 256;

/// How long a peer that takes no bytes can hold up a close.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// The end that this program is. The agent is the yamux client on every
/// route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The agent.
    Agent,
    /// The server.
    Studio,
}

/// The limits of yamux.
///
/// The window of a stream stays at its first size. Without that a large
/// transfer fills every buffer on a slow way and the keystrokes wait behind
/// it: 650 ms against 100 ms in X-28.
fn config(max_streams: usize) -> Config {
    let streams = max_streams.min(MAX_STREAMS as usize) + SPARE_STREAMS;
    let mut config = Config::default();
    // yamux checks each of the two values against the other as it is set.
    config.set_max_connection_receive_window(None);
    config.set_max_num_streams(streams);
    config.set_max_connection_receive_window(Some(streams * yamux::DEFAULT_CREDIT as usize));
    config
}

/// Opens streams on a yamux connection that a task of its own drives.
///
/// The connection closes when the last clone is dropped.
#[derive(Clone)]
pub struct Mux {
    open: mpsc::Sender<oneshot::Sender<ChannelStream>>,
}

/// The streams that the peer opened. It ends when the connection has ended.
pub type Inbound = mpsc::UnboundedReceiver<ChannelStream>;

impl Mux {
    /// Starts the connection. `max_streams` is the limit of the protocol, at
    /// most [`MAX_STREAMS`]. The agent gives that highest value: it has to
    /// choose before it hears the number of the server.
    pub fn start<S>(io: S, role: Role, max_streams: usize) -> (Self, Inbound)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mode = match role {
            Role::Agent => Mode::Client,
            Role::Studio => Mode::Server,
        };
        let (open, open_requests) = mpsc::channel(1);
        // Unbounded in type only: yamux admits no more streams than `config`.
        let (inbound_sender, inbound) = mpsc::unbounded_channel();
        let driver = Driver {
            connection: Connection::new(io.compat(), config(max_streams), mode),
            open_requests,
            waiting: None,
            inbound: inbound_sender,
        };
        tokio::spawn(driver.run());
        (Self { open }, inbound)
    }

    /// Opens a stream. The caller keeps to the stream limit of the protocol.
    pub async fn open(&self) -> Result<ChannelStream> {
        let (reply, stream) = oneshot::channel();
        self.open.send(reply).await.map_err(|_| closed())?;
        stream.await.map_err(|_| closed())
    }
}

fn closed() -> Error {
    Error::of(ErrorCode::AgentNotConnected)
}

struct Driver<S> {
    connection: Connection<Compat<S>>,
    open_requests: mpsc::Receiver<oneshot::Sender<ChannelStream>>,
    waiting: Option<oneshot::Sender<ChannelStream>>,
    inbound: mpsc::UnboundedSender<ChannelStream>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Driver<S> {
    async fn run(mut self) {
        let wants_close = poll_fn(|cx| self.poll_drive(cx)).await;
        if wants_close {
            // The error of a close has no reader: the peer is gone either way.
            let close = poll_fn(|cx| self.connection.poll_close(cx));
            let _ = tokio::time::timeout(CLOSE_WAIT, close).await;
        }
    }

    /// Ready with true when every handle is gone, and with false when the
    /// connection has ended by itself.
    fn poll_drive(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        loop {
            if self.waiting.is_none() {
                match self.open_requests.poll_recv(cx) {
                    Poll::Ready(Some(request)) => self.waiting = Some(request),
                    Poll::Ready(None) => return Poll::Ready(true),
                    Poll::Pending => {}
                }
            }
            if self.waiting.is_some() {
                match self.connection.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => {
                        if let Some(reply) = self.waiting.take() {
                            // A caller that stopped waiting drops the stream.
                            let _ = reply.send(stream.compat());
                        }
                        continue;
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(false),
                    Poll::Pending => {}
                }
            }
            // This call is also what moves the bytes of every stream.
            match self.connection.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    let _ = self.inbound.send(stream.compat());
                }
                Poll::Ready(Some(Err(_)) | None) => return Poll::Ready(false),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}
