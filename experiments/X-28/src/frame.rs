use std::io;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Error, PROTOCOL_VERSION, Result};

/// The largest body of a control frame.
pub const MAX_FRAME: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Limits {
    pub max_streams: usize,
}

/// A control frame, or the first frame of a data stream in each direction.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Frame {
    Hello {
        protocol_versions: Vec<u32>,
        agent_version: String,
    },
    Welcome {
        protocol_version: u32,
        heartbeat_interval_ms: u64,
        heartbeat_misses: u32,
        limits: Limits,
    },
    Heartbeat {
        seq: u64,
    },
    HeartbeatAck {
        seq: u64,
    },
    StreamOpen {
        kind: String,
        target: serde_json::Value,
        request_id: String,
    },
    StreamResult {
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Serialize)]
struct Outgoing<'a> {
    v: u32,
    #[serde(flatten)]
    frame: &'a Frame,
}

#[derive(Deserialize)]
struct Incoming {
    v: u32,
    #[serde(default)]
    critical: bool,
    #[serde(flatten)]
    frame: Frame,
}

/// Writes one frame: a 4-byte big-endian length and a JSON body, in one write.
pub async fn write_frame<W: AsyncWrite + Unpin>(io: &mut W, frame: &Frame) -> Result<()> {
    let body = serde_json::to_vec(&Outgoing {
        v: PROTOCOL_VERSION,
        frame,
    })
    .map_err(io::Error::from)?;
    if body.len() > MAX_FRAME {
        return Err(Error::Protocol("frame above the size limit"));
    }
    let length = u32::try_from(body.len()).map_err(|_| Error::Protocol("frame length"))?;
    let mut message = Vec::with_capacity(4 + body.len());
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(&body);
    io.write_all(&message).await?;
    io.flush().await?;
    Ok(())
}

/// Reads one frame. A frame of a type this version does not know is returned
/// as [`Frame::Unknown`], or is an error when its sender marked it critical.
///
/// Not cancel safe: a caller that stops waiting must drop the stream.
pub async fn read_frame<R: AsyncRead + Unpin>(io: &mut R) -> Result<Frame> {
    let mut length = [0; 4];
    io.read_exact(&mut length).await?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(Error::Protocol("frame above the size limit"));
    }
    let mut body = vec![0; length];
    io.read_exact(&mut body).await?;
    let incoming: Incoming =
        serde_json::from_slice(&body).map_err(|_| Error::Protocol("frame is not valid"))?;
    if incoming.v != PROTOCOL_VERSION {
        return Err(Error::Protocol("frame of another protocol version"));
    }
    if incoming.critical && matches!(incoming.frame, Frame::Unknown) {
        return Err(Error::Protocol("critical frame of an unknown type"));
    }
    Ok(incoming.frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn round(body: &[u8]) -> Result<Frame> {
        let mut wire = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        wire.extend_from_slice(body);
        read_frame(&mut wire.as_slice()).await
    }

    #[tokio::test]
    async fn a_frame_survives_the_wire() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &Frame::Heartbeat { seq: 7 })
            .await
            .unwrap();
        let frame = read_frame(&mut wire.as_slice()).await.unwrap();
        assert!(matches!(frame, Frame::Heartbeat { seq: 7 }));
    }

    #[tokio::test]
    async fn an_unknown_type_is_an_error_only_when_critical() {
        assert!(matches!(
            round(br#"{"v":1,"type":"later","x":1}"#).await,
            Ok(Frame::Unknown)
        ));
        assert!(
            round(br#"{"v":1,"type":"later","critical":true}"#)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_length_above_the_limit_is_refused_before_it_is_read() {
        let wire = u32::MAX.to_be_bytes();
        assert!(matches!(
            read_frame(&mut wire.as_slice()).await,
            Err(Error::Protocol(_))
        ));
    }
}
