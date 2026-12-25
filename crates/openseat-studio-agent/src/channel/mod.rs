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
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

    const MAX: usize = 64 * 1024;

    async fn pair() -> ((Mux, Inbound), (Mux, Inbound)) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let config = Some(websocket_config(MAX));
        let a = WebSocketStream::from_raw_socket(a, WsRole::Client, config).await;
        let b = WebSocketStream::from_raw_socket(b, WsRole::Server, config).await;
        (
            Mux::start(WsByteStream::new(a, MAX), Role::Agent, 8),
            Mux::start(WsByteStream::new(b, MAX), Role::Studio, 8),
        )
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
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the other end did not notice");
    }
}
