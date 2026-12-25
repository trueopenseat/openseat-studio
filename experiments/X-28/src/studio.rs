use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::heartbeat;
use crate::mux::{ChannelStream, Mux, Role, WindowLimit};
use crate::ws_stream::{WsByteStream, websocket_config};
use crate::{
    Error, Frame, Limits, MAX_STREAMS, PROTOCOL_VERSION, Result, SUBPROTOCOL, read_frame,
    write_frame,
};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const HEARTBEAT_MISSES: u32 = 3;

/// Accepts the WebSocket of an agent, or refuses it before the upgrade.
pub async fn accept<S>(io: S, is_known_secret: impl Fn(&str) -> bool) -> Result<WsByteStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    #[allow(clippy::result_large_err)] // The type is that of the crate's callback.
    let judge = |request: &Request, mut response: Response| {
        if !offers_subprotocol(request.headers()) {
            return Err(refusal(StatusCode::UPGRADE_REQUIRED));
        }
        if !bearer(request.headers()).is_some_and(&is_known_secret) {
            return Err(refusal(StatusCode::UNAUTHORIZED));
        }
        response.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(response)
    };
    let socket = accept_hdr_async_with_config(io, judge, Some(websocket_config())).await?;
    Ok(WsByteStream::new(socket))
}

fn refusal(status: StatusCode) -> ErrorResponse {
    let mut response = ErrorResponse::new(None);
    *response.status_mut() = status;
    response
}

fn offers_subprotocol(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|name| name.trim() == SUBPROTOCOL)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// The Studio's end of one connection.
#[derive(Clone)]
pub struct Session {
    mux: Mux,
    streams: Arc<Semaphore>,
    ended: watch::Receiver<bool>,
}

/// A data stream. It holds its place in the stream limit until it is dropped.
pub struct DataStream {
    pub io: ChannelStream,
    _place: OwnedSemaphorePermit,
}

impl Session {
    /// Waits for `hello`, answers `welcome` and answers heartbeats from then on.
    pub async fn start<S>(io: S, window: WindowLimit) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mux, mut inbound) = Mux::start(io, Role::Studio, window);
        let mut control = inbound.recv().await.ok_or(Error::Closed)?;
        let Frame::Hello {
            protocol_versions, ..
        } = read_frame(&mut control).await?
        else {
            return Err(Error::Protocol("the first frame is not hello"));
        };
        if !protocol_versions.contains(&PROTOCOL_VERSION) {
            return Err(Error::Protocol("no protocol version in common"));
        }
        let welcome = Frame::Welcome {
            protocol_version: PROTOCOL_VERSION,
            heartbeat_interval_ms: u64::try_from(HEARTBEAT_INTERVAL.as_millis())
                .unwrap_or(u64::MAX),
            heartbeat_misses: HEARTBEAT_MISSES,
            limits: Limits {
                max_streams: MAX_STREAMS,
            },
        };
        write_frame(&mut control, &welcome).await?;

        let (end, ended) = watch::channel(false);
        tokio::spawn(async move {
            tokio::select! {
                _ = heartbeat::answer(control, HEARTBEAT_INTERVAL, HEARTBEAT_MISSES) => {}
                // An agent opens no stream but the control stream, so both a
                // stream and the end of the streams finish the connection.
                _ = inbound.recv() => {}
            }
            let _ = end.send(true);
        });
        Ok(Self {
            mux,
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
            ended,
        })
    }

    /// Opens a data stream and waits for the answer of the agent.
    pub async fn open(
        &self,
        kind: &str,
        target: serde_json::Value,
        request_id: String,
    ) -> Result<DataStream> {
        let place = Arc::clone(&self.streams)
            .try_acquire_owned()
            .map_err(|_| Error::StreamRefused("limit_reached".to_owned()))?;
        let mut io = self.mux.open().await?;
        let open = Frame::StreamOpen {
            kind: kind.to_owned(),
            target,
            request_id,
        };
        write_frame(&mut io, &open).await?;
        match read_frame(&mut io).await? {
            Frame::StreamResult { ok: true, .. } => Ok(DataStream { io, _place: place }),
            Frame::StreamResult { reason, .. } => {
                Err(Error::StreamRefused(reason.unwrap_or_default()))
            }
            _ => Err(Error::Protocol("the first answer is not a stream result")),
        }
    }

    /// Returns when the connection has ended.
    pub async fn ended(&self) {
        let mut ended = self.ended.clone();
        // An error means that the task which reports the end is gone.
        let _ = ended.wait_for(|ended| *ended).await;
    }
}
