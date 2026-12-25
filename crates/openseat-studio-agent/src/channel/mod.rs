//! The channel: one WebSocket carries one yamux connection. The agent opens
//! the control stream, and the server opens every other stream.

mod mux;
mod ws_stream;

pub use mux::{ChannelStream, Inbound, Mux, Role};
pub use ws_stream::{CloseCode, WsByteStream, websocket_config};

use openseat_studio_types::agent::{self, ControlFrame, StreamOpen, StreamResult, protocol_error};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::frame;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The version of the one protocol that exists.
pub const VERSION: u32 = agent::VERSIONS[0];

fn lost(error: std::io::Error) -> Error {
    tracing::debug!(%error, "the agent channel ended");
    Error::of(ErrorCode::AgentNotConnected)
}

/// Reads the body of one frame. Not cancel safe: a caller that stops waiting
/// has to drop the stream.
pub async fn read_body<R: AsyncRead + Unpin>(io: &mut R) -> Result<Vec<u8>> {
    let mut head = [0; 4];
    io.read_exact(&mut head).await.map_err(lost)?;
    let len = frame::body_len(head).map_err(|e| protocol_error(&e.to_string()))?;
    let mut body = vec![0; len];
    io.read_exact(&mut body).await.map_err(lost)?;
    Ok(body)
}

/// Writes the bytes of one frame.
pub async fn write_all<W: AsyncWrite + Unpin>(io: &mut W, bytes: &[u8]) -> Result<()> {
    io.write_all(bytes).await.map_err(lost)?;
    io.flush().await.map_err(lost)
}

/// Reads the next control frame. One of an unknown type is passed over. Not
/// cancel safe, as [`read_body`].
pub async fn read_control<F: ControlFrame, R: AsyncRead + Unpin>(io: &mut R) -> Result<F> {
    loop {
        if let Some(frame) = agent::decode(VERSION, &read_body(io).await?)? {
            return Ok(frame);
        }
    }
}

/// Writes a control frame.
pub async fn write_control<F: ControlFrame, W: AsyncWrite + Unpin>(
    io: &mut W,
    frame: &F,
) -> Result<()> {
    write_all(io, &agent::encode(VERSION, frame)?).await
}

/// The server's half of a data stream's start: asks, and waits for the
/// answer. After it the stream is raw bytes. A refusal is
/// `agent.stream_refused`.
pub async fn open_stream(mux: &Mux, open: &StreamOpen) -> Result<ChannelStream> {
    let mut stream = mux.open().await?;
    write_all(&mut stream, &open.encode(VERSION)?).await?;
    let answer = StreamResult::decode(&read_body(&mut stream).await?)?;
    match answer {
        StreamResult { ok: true, .. } => Ok(stream),
        StreamResult { reason, .. } => {
            let error = Error::of(ErrorCode::AgentStreamRefused);
            Err(match reason {
                Some(reason) => error.with("reason", reason.as_str()),
                None => error,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::agent::{AgentFrame, RefusalReason, Seq, ServerFrame, StreamTarget};
    use openseat_studio_types::id::RequestId;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

    const MAX: usize = 64 * 1024;

    async fn pair() -> ((Mux, Inbound), (Mux, Inbound)) {
        pair_with(Duration::ZERO, 8).await
    }

    /// Two ends with a way between them that takes so long.
    async fn pair_with(delay: Duration, streams: usize) -> ((Mux, Inbound), (Mux, Inbound)) {
        const WAY: usize = 1 << 20;
        let (a, near) = tokio::io::duplex(WAY);
        let (far, b) = tokio::io::duplex(WAY);
        let ((r1, w1), (r2, w2)) = (tokio::io::split(near), tokio::io::split(far));
        for (mut from, mut to) in [(r1, w2), (r2, w1)] {
            tokio::spawn(async move {
                let mut part = vec![0; WAY];
                while let Ok(n @ 1..) = from.read(&mut part).await {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if to.write_all(&part[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = to.shutdown().await;
            });
        }
        let config = Some(websocket_config(MAX));
        let a = WebSocketStream::from_raw_socket(a, WsRole::Client, config).await;
        let b = WebSocketStream::from_raw_socket(b, WsRole::Server, config).await;
        (
            Mux::start(WsByteStream::new(a, MAX), Role::Agent, streams),
            Mux::start(WsByteStream::new(b, MAX), Role::Studio, streams),
        )
    }

    /// X-28: the window of a stream does not grow, so a large transfer whose
    /// reader is slow cannot fill the way for the others. The number of
    /// streams is above what the crate takes with its own limits.
    #[tokio::test]
    async fn the_window_of_a_stream_does_not_grow() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let way = Duration::from_millis(5);
        let (agent, (studio, mut to_studio)) = pair_with(way, usize::MAX).await;
        let mut from = agent.0.open().await.unwrap();
        let written = std::sync::Arc::new(AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&written);
        tokio::spawn(async move {
            let part = [0; 16 * 1024];
            while from.write_all(&part).await.is_ok() {
                count.fetch_add(part.len(), Ordering::Relaxed);
            }
        });
        // A fast reader on a way with some delay is what lets the crate
        // enlarge a window.
        let mut stream = to_studio.recv().await.unwrap();
        let mut taken = vec![0; 8 << 20];
        stream.read_exact(&mut taken).await.unwrap();
        // Now the reader stops, and the sender has to stop soon after it.
        let mut before = usize::MAX;
        while before != written.load(Ordering::Relaxed) {
            before = written.load(Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let on_the_way = before - taken.len();
        let window = yamux::DEFAULT_CREDIT as usize;
        assert!(on_the_way <= window + 16 * 1024, "{on_the_way}");
        drop(studio);
    }

    #[tokio::test]
    async fn frames_and_streams_cross_a_websocket() {
        let ((agent, mut to_agent), (studio, mut to_studio)) = pair().await;
        let mut control = agent.open().await.unwrap();
        write_control(&mut control, &AgentFrame::Heartbeat(Seq { seq: 7 }))
            .await
            .unwrap();
        let mut server_control = to_studio.recv().await.unwrap();
        let got: AgentFrame = read_control(&mut server_control).await.unwrap();
        assert_eq!(got.seq(), Some(7));
        write_control(
            &mut server_control,
            &ServerFrame::HeartbeatAck(Seq { seq: 7 }),
        )
        .await
        .unwrap();
        assert!(
            matches!(read_control(&mut control).await.unwrap(), ServerFrame::HeartbeatAck(s) if s.seq == 7)
        );

        let answers = tokio::spawn(async move {
            for (n, answer) in [
                StreamResult::OPEN,
                StreamResult::refused(RefusalReason::ConnectFailed),
            ]
            .into_iter()
            .enumerate()
            {
                let mut stream = to_agent.recv().await.unwrap();
                StreamOpen::decode(&read_body(&mut stream).await.unwrap()).unwrap();
                write_all(&mut stream, &answer.encode(VERSION).unwrap())
                    .await
                    .unwrap();
                if n == 0 {
                    // More than one message of the WebSocket.
                    write_all(&mut stream, &vec![9; 3 * MAX]).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
            }
            to_agent
        });
        let open = StreamOpen {
            target: StreamTarget::Tcp {
                host: "127.0.0.1".into(),
                port: 1,
            },
            request_id: RequestId::new(),
        };
        let mut stream = open_stream(&studio, &open).await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, vec![9; 3 * MAX]);
        let error = open_stream(&studio, &open).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::AgentStreamRefused);
        assert_eq!(error.detail["reason"], "connect_failed");
        drop(answers.await.unwrap());
    }

    #[tokio::test]
    async fn a_channel_that_ended_opens_nothing() {
        let ((agent, inbound), (studio, _keep)) = pair().await;
        drop((agent, inbound));
        for _ in 0..100 {
            if let Err(error) = studio.open().await {
                assert_eq!(error.code, ErrorCode::AgentNotConnected);
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the other end did not notice");
    }
}
