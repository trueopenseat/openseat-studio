//! The bytes of an SSH connection in a WebSocket between the command line and
//! the server (SSH-01, step 6). Both ends do the same with it.
//!
//! What cannot be written on is not read: nothing is held but one message in
//! each direction.

use crate::channel;
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use openseat_studio_types::ssh::MAX_MESSAGE;
use std::pin::pin;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{MissedTickBehavior, interval, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error, Message};

/// How much is read at a time.
const PART: usize = 32 * 1024;
/// How long the other end may take to answer a close.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// Why the bytes ended: a code of a WebSocket close, and a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    /// The code.
    pub code: u16,
    /// The word, for the log and for a person.
    pub why: &'static str,
}

impl End {
    /// One of the two sides had nothing more to say.
    pub const DONE: Self = Self::new(1000, "done");
    /// The other end went away without a word.
    pub const LOST: Self = Self::new(1006, "the connection was cut");
    /// The credential, the user or the session is not what it was.
    pub const REVOKED: Self = Self::new(1008, "the right to the connection ended");
    /// The server stops.
    pub const RESTART: Self = Self::new(1012, "the server stops");
    /// The other end is silent.
    const DEAD: Self = Self::new(1011, "the other end does not answer");
    const LOCAL: Self = Self::new(1011, "the bytes could not be passed on");

    const fn new(code: u16, why: &'static str) -> Self {
        Self { code, why }
    }
}

/// The limits of the WebSocket.
#[must_use]
pub fn websocket_config() -> WebSocketConfig {
    channel::websocket_config(MAX_MESSAGE)
}

/// Carries bytes until a side ends or `stop` says why it must. A ping goes
/// out at every interval, and an end that is silent for two of them is dead.
pub async fn carry<S, R, W>(
    socket: WebSocketStream<S>,
    mut from: R,
    mut to: W,
    ping: Duration,
    stop: impl Future<Output = End>,
) -> End
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut send, mut receive) = socket.split();
    let end = {
        let outward = pin!(async {
            let mut pings = interval(ping);
            pings.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut part = BytesMut::new();
            loop {
                part.reserve(PART);
                let message = tokio::select! {
                    read = from.read_buf(&mut part) => match read {
                        Ok(0) => return End::DONE,
                        Ok(_) => Message::Binary(part.split().freeze()),
                        Err(_) => return End::LOCAL,
                    },
                    _ = pings.tick() => Message::Ping(bytes::Bytes::new()),
                };
                if send.send(message).await.is_err() {
                    return End::LOST;
                }
            }
        });
        let inward = pin!(async {
            loop {
                // Only while this end reads: what is passed on slowly is no
                // sign of a dead peer.
                let Ok(message) = timeout(2 * ping, receive.next()).await else {
                    return End::DEAD;
                };
                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        if to.write_all(&bytes).await.is_err() || to.flush().await.is_err() {
                            return End::LOCAL;
                        }
                    }
                    Some(Ok(Message::Text(_))) => return End::new(1002, "a text message"),
                    Some(Ok(Message::Close(frame))) => return told(frame.as_ref()),
                    // The library answers a ping.
                    Some(Ok(_)) => {}
                    Some(Err(Error::Capacity(_))) => return End::new(1009, "too long a message"),
                    Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) => {
                        return End::LOST;
                    }
                    Some(Err(Error::Protocol(_) | Error::Utf8(_))) => {
                        return End::new(1002, "a broken message");
                    }
                    Some(Err(_)) | None => return End::LOST,
                }
            }
        });
        tokio::select! {
            // A revocation goes before what still waits.
            biased;
            end = stop => end,
            end = inward => end,
            end = outward => end,
        }
    };
    // The session is let go before the other end has answered, which it may
    // never do.
    drop((from, to));
    let close = async {
        let frame = CloseFrame {
            code: end.code.into(),
            reason: end.why.into(),
        };
        if end == End::LOST || send.send(Message::Close(Some(frame))).await.is_err() {
            return;
        }
        while let Some(Ok(_)) = receive.next().await {}
    };
    let _ = timeout(CLOSE_WAIT, close).await;
    end
}

/// What the other end said with its close.
fn told(frame: Option<&CloseFrame>) -> End {
    match frame.map_or(1000, |f| f.code.into()) {
        1000 | 1001 => End::DONE,
        1008 => End::REVOKED,
        1012 => End::RESTART,
        code => End::new(code, "the other end closed the connection"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pings;
    use std::future::pending;
    use tokio::io::{DuplexStream, duplex, sink, split};
    use tokio_tungstenite::tungstenite::protocol::Role;

    async fn pair() -> (WebSocketStream<DuplexStream>, WebSocketStream<DuplexStream>) {
        let (a, b) = duplex(4096);
        let config = Some(websocket_config());
        (
            WebSocketStream::from_raw_socket(a, Role::Client, config).await,
            WebSocketStream::from_raw_socket(b, Role::Server, None).await,
        )
    }

    const PING: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn bytes_cross_both_ways_and_an_end_is_told() {
        let (a, b) = pair().await;
        let (mut near, near_io) = duplex(100);
        let (mut far, far_io) = duplex(100);
        let (read, write) = split(near_io);
        let one = tokio::spawn(carry(a, read, write, PING, pending()));
        let (read, write) = split(far_io);
        let two = tokio::spawn(carry(b, read, write, PING, pending()));
        let bytes: Vec<u8> = (0..300_000u32).map(|n| n.to_le_bytes()[0]).collect();
        let sent = bytes.clone();
        let writing = tokio::spawn(async move {
            near.write_all(&sent).await.unwrap();
            near
        });
        let mut got = vec![0; bytes.len()];
        far.read_exact(&mut got).await.unwrap();
        assert!(got == bytes);
        let mut near = writing.await.unwrap();
        far.write_all(b"back").await.unwrap();
        let mut got = [0; 4];
        near.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"back");
        drop(far);
        assert_eq!(two.await.unwrap(), End::DONE);
        assert_eq!(one.await.unwrap(), End::DONE);
        assert_eq!(near.read(&mut got).await.unwrap(), 0);
    }

    /// SSH-01: a text message is an error, and so is one that is too long.
    #[tokio::test]
    async fn only_binary_messages_of_a_bounded_size_are_taken() {
        for (message, code) in [
            (Message::text("ls"), 1002),
            (Message::binary(vec![0; MAX_MESSAGE + 1]), 1009),
        ] {
            let (a, mut b) = pair().await;
            let (_held, silent) = duplex(1);
            let one = tokio::spawn(carry(a, silent, sink(), PING, pending()));
            let sending = async {
                let _ = b.send(message).await;
                loop {
                    match b.next().await {
                        Some(Ok(Message::Close(frame))) => return frame.unwrap().code.into(),
                        Some(Ok(_)) => {}
                        other => panic!("{other:?}"),
                    }
                }
            };
            let told: u16 = sending.await;
            assert_eq!(told, code);
            assert_eq!(one.await.unwrap().code, code);
        }
    }

    #[tokio::test]
    async fn a_revocation_ends_it_at_once_and_says_so() {
        let (a, b) = pair().await;
        let (_held, silent) = duplex(1);
        let (_held_too, silent_too) = duplex(1);
        let two = tokio::spawn(carry(b, silent, sink(), PING, pending()));
        let end = carry(a, silent_too, sink(), PING, async { End::REVOKED }).await;
        assert_eq!(end, End::REVOKED);
        assert_eq!(two.await.unwrap(), End::REVOKED);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_is_dead_and_one_that_answers_is_not() {
        let (a, mut b) = pair().await;
        let (held, silent) = duplex(1);
        let one = tokio::spawn(carry(a, silent, sink(), PING, pending()));
        // Reading answers the pings.
        let reading = async { while b.next().await.is_some_and(|m| m.is_ok()) {} };
        assert!(timeout(PING * 10, reading).await.is_err());
        assert!(!one.is_finished());
        assert_eq!(one.await.unwrap(), End::DEAD);
        let (a, b) = pair().await;
        drop(b);
        let end = carry(a, held, sink(), PING, pending()).await;
        assert_eq!(end, End::LOST);
    }

    /// AT-PRXY-02-9: a peer that sends pings and reads nothing gets no memory
    /// for the answers, and one that reads again has lost nothing. The server
    /// is one of these ends and `openseat-studio ssh` the other.
    #[tokio::test]
    async fn at_prxy_02_9_pings_of_a_peer_that_does_not_read_fill_no_memory() {
        for role in [Role::Server, Role::Client] {
            let (near, peer) = duplex(pings::PIPE);
            let is_client = role == Role::Server;
            let config = Some(websocket_config());
            let socket = WebSocketStream::from_raw_socket(near, role, config).await;
            let (mut program, local) = duplex(4096);
            let long = Duration::from_secs(600);
            let one = tokio::spawn(carry(socket, local, sink(), long, pending()));
            let bytes: Vec<u8> = (0..100_000u32).flat_map(u32::to_le_bytes).collect();
            let said = bytes.clone();
            let writing = tokio::spawn(async move {
                program.write_all(&said).await.unwrap();
                program
            });
            let peer = pings::flood(peer, is_client, &bytes, MAX_MESSAGE + (1 << 20)).await;
            writing.await.unwrap();
            drop(peer);
            one.await.unwrap();
        }
    }
}
