//! A WebSocket as a byte stream (AGNT-01). From experiment X-28.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream};
use openseat_studio_types::agent::close;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message};

/// The room beside a message that waits to be written: more than the library
/// gathers before it writes, and the answers to pings.
const SPARE: usize = 1 << 20;

/// The limits that both ends give to the WebSocket layer.
#[must_use]
pub fn websocket_config(max_message: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(max_message))
        .max_frame_size(Some(max_message))
        // Without it a peer that sends pings and reads nothing makes this end
        // keep every answer. Now a new answer takes the place of the last.
        .max_write_buffer_size(max_message + SPARE)
}

/// The code of the close message that a channel sends when it ends. Without
/// a call of [`CloseCode::set`] it is 1000.
#[derive(Clone, Debug)]
pub struct CloseCode(Arc<AtomicU16>);

impl CloseCode {
    /// Chooses one of the codes of [`close`]. Call it before the last handle
    /// of the channel is dropped.
    pub fn set(&self, code: u16) {
        self.0.store(code, Ordering::Relaxed);
    }
}

/// A WebSocket seen as a byte stream.
///
/// A write is one binary message of at most `max_message` bytes. A read
/// returns the rest of the current message before it takes the next one, so
/// the borders of messages carry no meaning. A text message is an error.
pub struct WsByteStream<S> {
    socket: WebSocketStream<S>,
    unread: Bytes,
    max_message: usize,
    code: CloseCode,
    closing: bool,
}

impl<S> WsByteStream<S> {
    /// The byte stream of a WebSocket that was made with
    /// [`websocket_config`] of the same size.
    pub fn new(socket: WebSocketStream<S>, max_message: usize) -> Self {
        Self {
            socket,
            unread: Bytes::new(),
            max_message,
            code: CloseCode(Arc::new(AtomicU16::new(close::NORMAL))),
            closing: false,
        }
    }

    /// The code that a shutdown will send.
    #[must_use]
    pub fn close_code(&self) -> CloseCode {
        self.code.clone()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsByteStream<S> {
    fn send_close(&mut self) -> Result<(), tungstenite::Error> {
        self.closing = true;
        let frame = CloseFrame {
            code: self.code.0.load(Ordering::Relaxed).into(),
            reason: "".into(),
        };
        Pin::new(&mut self.socket).start_send(Message::Close(Some(frame)))
    }

    /// Tells the peer why the channel ends, as far as the socket takes the
    /// few bytes now. The error that follows ends it in any case.
    fn refuse(&mut self, cx: &mut Context<'_>, code: u16) {
        self.code.set(code);
        if !self.closing && self.send_close().is_ok() {
            let _ = Pin::new(&mut self.socket).poll_flush(cx);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.unread.is_empty() {
            match ready!(Pin::new(&mut self.socket).poll_next(cx)) {
                Some(Ok(Message::Binary(message))) => self.unread = message,
                Some(Ok(Message::Text(_))) => {
                    self.refuse(cx, close::PROTOCOL);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text message on the agent channel",
                    )));
                }
                // tungstenite answers a ping itself; a close ends the iterator
                // once the closing handshake is over.
                Some(Ok(_)) => {}
                Some(Err(error)) => {
                    match error {
                        tungstenite::Error::Capacity(_) => self.refuse(cx, close::TOO_BIG),
                        tungstenite::Error::Protocol(_) | tungstenite::Error::Utf8(_) => {
                            self.refuse(cx, close::PROTOCOL);
                        }
                        _ => {}
                    }
                    return Poll::Ready(Err(to_io(error)));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = self.unread.len().min(buf.remaining());
        buf.put_slice(&self.unread[..n]);
        self.unread.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // The wait here is what carries back-pressure up into yamux.
        ready!(Pin::new(&mut self.socket).poll_ready(cx)).map_err(to_io)?;
        let n = buf.len().min(self.max_message);
        let message = Message::Binary(Bytes::copy_from_slice(&buf[..n]));
        Pin::new(&mut self.socket)
            .start_send(message)
            .map_err(to_io)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx).map_err(to_io)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            ready!(Pin::new(&mut self.socket).poll_ready(cx)).map_err(to_io)?;
            self.send_close().map_err(to_io)?;
        }
        Pin::new(&mut self.socket).poll_close(cx).map_err(to_io)
    }
}

fn to_io(error: tungstenite::Error) -> io::Error {
    match error {
        tungstenite::Error::Io(error) => error,
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            io::ErrorKind::NotConnected.into()
        }
        other => io::Error::other(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pings;
    use std::future::poll_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::protocol::Role;

    const MAX: usize = 1024;

    /// The adapter over one end, and the bare WebSocket of the other.
    async fn pair() -> (
        WsByteStream<tokio::io::DuplexStream>,
        WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let config = Some(websocket_config(MAX));
        let a = WebSocketStream::from_raw_socket(a, Role::Client, config).await;
        let b = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        (WsByteStream::new(a, MAX), b)
    }

    async fn close_code(socket: &mut WebSocketStream<tokio::io::DuplexStream>) -> u16 {
        loop {
            match poll_fn(|cx| Pin::new(&mut *socket).poll_next(cx)).await {
                Some(Ok(Message::Close(Some(frame)))) => return frame.code.into(),
                Some(Ok(_)) => {}
                other => panic!("no close message: {other:?}"),
            }
        }
    }

    async fn send(socket: &mut WebSocketStream<tokio::io::DuplexStream>, message: Message) {
        Pin::new(&mut *socket).start_send(message).unwrap();
        poll_fn(|cx| Pin::new(&mut *socket).poll_flush(cx))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_shutdown_sends_the_chosen_code() {
        for (chosen, expected) in [(None, 1000), (Some(close::GOING_AWAY), 1001)] {
            let (mut stream, mut peer) = pair().await;
            if let Some(code) = chosen {
                stream.close_code().set(code);
            }
            let closing = tokio::spawn(async move { stream.shutdown().await });
            assert_eq!(close_code(&mut peer).await, expected);
            drop(peer);
            let _ = closing.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_text_or_a_long_message_ends_the_channel_with_its_code() {
        for (message, expected) in [
            (Message::Text("x".into()), close::PROTOCOL),
            (Message::Binary(vec![0; MAX + 1].into()), close::TOO_BIG),
        ] {
            let (mut stream, mut peer) = pair().await;
            send(&mut peer, message).await;
            assert!(stream.read_u8().await.is_err());
            assert_eq!(close_code(&mut peer).await, expected);
        }
    }

    /// AT-PRXY-02-9: a peer that sends pings and reads nothing gets no memory
    /// for the answers, and one that reads again has lost nothing. The server
    /// is one of these ends and the agent the other.
    #[tokio::test]
    async fn at_prxy_02_9_pings_of_a_peer_that_does_not_read_fill_no_memory() {
        for role in [Role::Server, Role::Client] {
            let (near, peer) = tokio::io::duplex(pings::PIPE);
            let is_client = role == Role::Server;
            let config = Some(websocket_config(MAX));
            let socket = WebSocketStream::from_raw_socket(near, role, config).await;
            let (mut reader, mut writer) = tokio::io::split(WsByteStream::new(socket, MAX));
            let reading = tokio::spawn(async move { reader.read_u8().await });
            let bytes: Vec<u8> = (0..100_000u32).flat_map(u32::to_le_bytes).collect();
            let said = bytes.clone();
            let writing = tokio::spawn(async move {
                writer.write_all(&said).await.unwrap();
                writer.flush().await.unwrap();
                writer
            });
            let peer = pings::flood(peer, is_client, &bytes, MAX + SPARE).await;
            writing.await.unwrap();
            drop(peer);
            assert!(reading.await.unwrap().is_err());
        }
    }
}
