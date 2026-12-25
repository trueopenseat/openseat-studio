use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_tungstenite::client_async_with_config;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};

use crate::heartbeat;
use crate::mux::{ChannelStream, Inbound, Mux, Role, WindowLimit};
use crate::ws_stream::{WsByteStream, websocket_config};
use crate::{Error, Frame, PROTOCOL_VERSION, Result, SUBPROTOCOL, read_frame, write_frame};

/// How long a new stream waits for a place when the limit is reached.
///
/// The Studio counts the same streams, but it sees the end of one before the
/// agent does. Without the wait, a busy session is refused streams below the
/// limit.
const PLACE_WAIT: Duration = Duration::from_secs(1);

pub struct AgentConfig {
    /// The one directory whose sockets the Studio may reach.
    pub runtime_dir: PathBuf,
    pub window: WindowLimit,
}

/// Performs the WebSocket handshake over a connection that is already open.
pub async fn dial<S>(io: S, url: &str, bearer: &str) -> Result<WsByteStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = url.into_client_request()?;
    let mut secret = HeaderValue::try_from(format!("Bearer {bearer}"))
        .map_err(|_| Error::Protocol("the secret is not a header value"))?;
    secret.set_sensitive(true);
    let headers = request.headers_mut();
    headers.insert(header::AUTHORIZATION, secret);
    headers.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(SUBPROTOCOL),
    );
    let (socket, _response) =
        client_async_with_config(request, io, Some(websocket_config())).await?;
    Ok(WsByteStream::new(socket))
}

/// The agent's end of one connection.
pub struct Agent {
    // Held because the connection closes with the last handle.
    _mux: Mux,
    inbound: Inbound,
    control: ChannelStream,
    heartbeat: (Duration, u32),
    streams: Arc<Semaphore>,
    runtime_dir: Arc<Path>,
}

impl Agent {
    /// Opens the control stream and exchanges `hello` and `welcome`.
    pub async fn start<S>(io: S, config: AgentConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mux, inbound) = Mux::start(io, Role::Agent, config.window);
        let mut control = mux.open().await?;
        let hello = Frame::Hello {
            protocol_versions: vec![PROTOCOL_VERSION],
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        write_frame(&mut control, &hello).await?;
        let Frame::Welcome {
            protocol_version: PROTOCOL_VERSION,
            heartbeat_interval_ms,
            heartbeat_misses,
            limits,
        } = read_frame(&mut control).await?
        else {
            return Err(Error::Protocol("the first answer is not a usable welcome"));
        };
        Ok(Self {
            _mux: mux,
            inbound,
            control,
            heartbeat: (
                Duration::from_millis(heartbeat_interval_ms),
                heartbeat_misses,
            ),
            streams: Arc::new(Semaphore::new(limits.max_streams)),
            // The real path, so that a target is compared with what it opens.
            runtime_dir: config.runtime_dir.canonicalize()?.into(),
        })
    }

    /// Serves the streams of the Studio until the connection ends.
    pub async fn serve(mut self) -> Error {
        let (every, misses) = self.heartbeat;
        let heartbeat = heartbeat::beat(self.control, every, misses);
        tokio::pin!(heartbeat);
        loop {
            tokio::select! {
                error = &mut heartbeat => return error,
                stream = self.inbound.recv() => {
                    let Some(stream) = stream else { return Error::Closed };
                    let streams = Arc::clone(&self.streams);
                    let runtime_dir = Arc::clone(&self.runtime_dir);
                    // A stream that fails is reset by its drop, and says
                    // nothing about the others.
                    tokio::spawn(async move { serve_stream(stream, &streams, &runtime_dir).await });
                }
            }
        }
    }
}

async fn serve_stream(
    mut stream: ChannelStream,
    streams: &Semaphore,
    runtime_dir: &Path,
) -> Result<()> {
    let Frame::StreamOpen { kind, target, .. } = read_frame(&mut stream).await? else {
        return Err(Error::Protocol("the first frame does not open the stream"));
    };
    let Ok(Ok(_place)) = timeout(PLACE_WAIT, streams.acquire()).await else {
        return refuse(&mut stream, "limit_reached").await;
    };
    match connect(&kind, target, runtime_dir).await {
        Ok(Local::Tcp(mut local)) => relay(&mut stream, &mut local).await,
        Ok(Local::Unix(mut local)) => relay(&mut stream, &mut local).await,
        Err(reason) => refuse(&mut stream, reason).await,
    }
}

async fn relay<L>(stream: &mut ChannelStream, local: &mut L) -> Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
{
    let accepted = Frame::StreamResult {
        ok: true,
        code: None,
        reason: None,
    };
    write_frame(stream, &accepted).await?;
    copy_bidirectional(stream, local).await?;
    Ok(())
}

async fn refuse(stream: &mut ChannelStream, reason: &str) -> Result<()> {
    let refused = Frame::StreamResult {
        ok: false,
        code: Some("agent.stream_refused".to_owned()),
        reason: Some(reason.to_owned()),
    };
    write_frame(stream, &refused).await?;
    tokio::io::AsyncWriteExt::shutdown(stream).await?;
    Ok(())
}

enum Local {
    Tcp(TcpStream),
    Unix(UnixStream),
}

#[derive(Deserialize)]
struct TcpTarget {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct UnixTarget {
    path: PathBuf,
}

/// Opens the local connection, or gives the reason word of the refusal.
async fn connect(
    kind: &str,
    target: serde_json::Value,
    runtime_dir: &Path,
) -> Result<Local, &'static str> {
    match kind {
        "tcp" => {
            let TcpTarget { host, port } =
                serde_json::from_value(target).map_err(|_| "bad_target")?;
            if host != "127.0.0.1" && host != "::1" {
                return Err("target_not_allowed");
            }
            let local = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|_| "connect_failed")?;
            // Keystrokes and small answers must not wait for more bytes.
            local.set_nodelay(true).map_err(|_| "connect_failed")?;
            Ok(Local::Tcp(local))
        }
        "unix" => {
            let UnixTarget { path } = serde_json::from_value(target).map_err(|_| "bad_target")?;
            if !path.is_absolute() {
                return Err("bad_target");
            }
            let path = path.canonicalize().map_err(|_| "connect_failed")?;
            if !path.starts_with(runtime_dir) {
                return Err("target_not_allowed");
            }
            let local = UnixStream::connect(path)
                .await
                .map_err(|_| "connect_failed")?;
            Ok(Local::Unix(local))
        }
        _ => Err("target_not_allowed"),
    }
}
