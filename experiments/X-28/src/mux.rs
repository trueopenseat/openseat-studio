use std::future::poll_fn;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode};

use crate::{Error, MAX_STREAMS, Result};

/// One stream of the channel. Dropping it before it is shut down resets it.
pub type ChannelStream = Compat<yamux::Stream>;

/// Streams that yamux allows beyond the data streams that the protocol allows.
///
/// yamux ends the whole connection when its own limit is passed, so that limit
/// must never be the one that a peer meets first. The room is for the control
/// stream and for streams that one end has closed and the other still holds.
const SPARE_STREAMS: usize = 256;

/// The receive window that every stream has from its start, which yamux fixes.
const INITIAL_WINDOW: usize = yamux::DEFAULT_CREDIT as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Agent,
    Studio,
}

/// How far yamux may grow the receive windows of the streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowLimit {
    /// The default of the crate: 1 GiB for the connection.
    CrateDefault,
    /// Bytes that all streams together may gain above their initial windows.
    Growth(usize),
}

fn config(window: WindowLimit) -> Config {
    let streams = MAX_STREAMS + SPARE_STREAMS;
    let mut config = Config::default();
    config.set_max_num_streams(streams);
    if let WindowLimit::Growth(growth) = window {
        config.set_max_connection_receive_window(Some(streams * INITIAL_WINDOW + growth));
    }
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
    pub fn start<S>(io: S, role: Role, window: WindowLimit) -> (Self, Inbound)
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
            connection: Connection::new(io.compat(), config(window), mode),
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
        self.open.send(reply).await.map_err(|_| Error::Closed)?;
        stream.await.map_err(|_| Error::Closed)
    }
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
            let _ = poll_fn(|cx| self.connection.poll_close(cx)).await;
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
