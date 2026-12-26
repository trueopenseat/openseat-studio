//! The socket that agents dial and its one route (AGNT-01).

use super::admission::{self, Admitted, Peer};
use super::{Events, Shared, connection, lock};
use crate::api::problem;
use axum::body::Body;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::{AGENT_PATH, AGENT_SUBPROTOCOL};
use openseat_studio_types::secret::Secret;
use std::collections::HashMap;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

/// How long a client may take from the connect to the end of the handshake.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(10);
/// How many connections of one account may be in the handshake at once.
/// Every local account reaches the socket, and none may use it up.
const MOST_HANDSHAKES: u32 = 64;
/// How long the connections have at an orderly end.
const END_WAIT: Duration = Duration::from_secs(5);
const HEAD_LIMIT: usize = 16 * 1024;

/// The socket file that this instance made.
struct Socket {
    listener: UnixListener,
    path: PathBuf,
    file: (u64, u64),
}

impl Socket {
    /// Makes the socket. `None` where a live process holds the path: its
    /// file is never touched.
    async fn bind(path: &Path) -> io::Result<Option<Self>> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_socket() => {
                return Err(io::Error::other("the path holds something else"));
            }
            Ok(_) => match UnixStream::connect(path).await {
                Ok(_) => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path)?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                // The queue of a live listener is full.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(path)?;
        let meta = std::fs::symlink_metadata(path)?;
        let socket = Self {
            listener,
            path: path.to_owned(),
            file: (meta.dev(), meta.ino()),
        };
        // Every session user has to reach it. The secret and the uid of the
        // peer admit a connection, not the mode.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        Ok(Some(socket))
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // Only the file that is still ours: a successor may have its own.
        let ours = std::fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == self.file);
        if ours && let Err(error) = std::fs::remove_file(&self.path) {
            tracing::warn!(%error, "the agent socket was not removed");
        }
    }
}

pub(super) async fn serve(shared: &Arc<Shared>, events: &Arc<dyn Events>) -> Result<()> {
    let mut ending = shared.ending.subscribe();
    let path = &shared.config.agent.unix_socket;
    let again = shared.config.lifecycle.lease_ttl.std() / 3;
    let socket = loop {
        match Socket::bind(path).await {
            Ok(Some(socket)) => break socket,
            Ok(None) => {
                tracing::warn!(path = %path.display(), "a live process holds the agent socket");
            }
            Err(error) => {
                tracing::error!(%error, path = %path.display(), "the agent socket cannot be made");
                return Err(Error::new(
                    ErrorCode::InternalUnexpected,
                    "The agent socket cannot be made.",
                ));
            }
        }
        tokio::select! {
            () = tokio::time::sleep(again) => {}
            () = asked_to_end(&mut ending) => return Ok(()),
        }
    };
    // Dropped with this future, and every connection with it.
    let mut connections = JoinSet::new();
    let handshakes = Handshakes::default();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            accepted = socket.listener.accept() => match accepted {
                Ok((stream, _)) => {
                    if let Some(handshake) = handshakes.begin(&stream) {
                        connections.spawn(connect(shared.clone(), events.clone(), stream, handshake));
                    }
                }
                Err(error) => {
                    // Such as no free descriptor. A pause, or it would spin.
                    tracing::warn!(%error, "an agent connection was not accepted");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(done) = connections.join_next() => {
                if let Err(error) = done {
                    tracing::error!(%error, "an agent connection failed");
                }
            }
            _ = tick.tick() => {
                let now = shared.clock.now();
                let mut over = lock(&shared.refusals).ended(now);
                over.extend(lock(&shared.ssh_refusals).ended(now));
                admission::record(shared, over, now).await;
            }
            () = asked_to_end(&mut ending) => break,
        }
    }
    drop(socket);
    let all = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(END_WAIT, all).await;
    let mut rest = lock(&shared.refusals).all();
    rest.extend(lock(&shared.ssh_refusals).all());
    admission::record(shared, rest, shared.clock.now()).await;
    Ok(())
}

/// Answers once [`super::Agents::shut_down`] was called.
async fn asked_to_end(ending: &mut watch::Receiver<bool>) {
    // The sender lives as long as the agents, which the caller borrows.
    let _ = ending.wait_for(|end| *end).await;
}

/// The connections in the handshake, by account.
#[derive(Default)]
struct Handshakes(Arc<Mutex<HashMap<u32, u32>>>);

struct Handshake {
    counts: Arc<Mutex<HashMap<u32, u32>>>,
    uid: u32,
}

impl Handshakes {
    fn begin(&self, stream: &UnixStream) -> Option<Handshake> {
        let uid = stream.peer_cred().ok()?.uid();
        let mut counts = lock(&self.0);
        let count = counts.entry(uid).or_default();
        if *count >= MOST_HANDSHAKES {
            tracing::warn!(uid, "too many open handshakes on the agent socket");
            return None;
        }
        *count += 1;
        Some(Handshake {
            counts: self.0.clone(),
            uid,
        })
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        let mut counts = lock(&self.counts);
        if let Some(count) = counts.get_mut(&self.uid) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.uid);
            }
        }
    }
}

/// One connection, from its request to its end.
async fn connect(
    shared: Arc<Shared>,
    events: Arc<dyn Events>,
    stream: UnixStream,
    handshake: Handshake,
) {
    let peer = Peer {
        uid: handshake.uid,
        request_id: RequestId::new(),
    };
    let admitted = Mutex::new(None);
    let service = service_fn(|mut request: Request<Incoming>| {
        let (shared, admitted) = (&shared, &admitted);
        async move {
            let upgrade = hyper::upgrade::on(&mut request);
            Ok::<_, std::convert::Infallible>(match answer(shared, &request, peer).await {
                Ok(Some((agent, response))) => {
                    *lock(admitted) = Some((agent, upgrade));
                    response
                }
                Ok(None) => status(StatusCode::NOT_FOUND),
                Err(error) => refused(&error, peer.request_id),
            })
        }
    });
    let http = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(HEAD_LIMIT)
        .header_read_timeout(None)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    // The timeout covers the head, whose own one is therefore off.
    let served = tokio::time::timeout(HANDSHAKE_WAIT, http).await;
    let taken: Option<(Admitted, OnUpgrade)> = lock(&admitted).take();
    let (Ok(Ok(())), Some((agent, upgrade))) = (served, taken) else {
        return;
    };
    let Ok(Ok(io)) = tokio::time::timeout(HANDSHAKE_WAIT, upgrade).await else {
        return;
    };
    drop(handshake);
    connection::run(&shared, events.as_ref(), agent, TokioIo::new(io)).await;
}

/// The answer that upgrades, with the agent that it admits. `None` is any
/// request but the one of the route.
async fn answer(
    shared: &Arc<Shared>,
    request: &Request<Incoming>,
    peer: Peer,
) -> Result<Option<(Admitted, Response<Body>)>> {
    let uri = request.uri();
    if request.method() != Method::GET || uri.authority().is_some() || uri.path() != AGENT_PATH {
        return Ok(None);
    }
    let headers = request.headers();
    if !lists(headers, header::SEC_WEBSOCKET_PROTOCOL, |p| {
        p == AGENT_SUBPROTOCOL
    }) {
        return Err(Error::of(ErrorCode::AgentVersionUnsupported));
    }
    let response = switching(request.version(), headers, AGENT_SUBPROTOCOL)?;
    let bearer = one(headers, header::AUTHORIZATION)
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(Secret::new);
    let agent = admission::admit(shared, bearer.as_ref(), peer).await?;
    Ok(Some((agent, response)))
}

/// The head that upgrades to a WebSocket with this subprotocol, where the
/// request asks for a WebSocket.
pub(crate) fn switching(
    version: http::Version,
    asked: &HeaderMap,
    protocol: &'static str,
) -> Result<Response<Body>> {
    let upgrade = |word: &str| word.eq_ignore_ascii_case("upgrade");
    let websocket = |word: &str| word.eq_ignore_ascii_case("websocket");
    let (Some(key), true) = (
        one(asked, header::SEC_WEBSOCKET_KEY),
        version == http::Version::HTTP_11
            && lists(asked, header::CONNECTION, upgrade)
            && lists(asked, header::UPGRADE, websocket)
            && one(asked, header::SEC_WEBSOCKET_VERSION) == Some("13"),
    ) else {
        return Err(Error::new(
            ErrorCode::RequestInvalid,
            "This is not a WebSocket handshake.",
        ));
    };
    let accept = HeaderValue::from_str(&derive_accept_key(key.as_bytes()))
        .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
    let mut response = status(StatusCode::SWITCHING_PROTOCOLS);
    let headers = response.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    headers.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(protocol),
    );
    Ok(response)
}

fn status(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn refused(error: &Error, request_id: RequestId) -> Response<Body> {
    let mut response = problem(error, request_id);
    if error.code == ErrorCode::AgentVersionUnsupported {
        let headers = response.headers_mut();
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(AGENT_SUBPROTOCOL),
        );
    }
    response
}

/// The value of a header that stands once.
pub(crate) fn one(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}

/// Whether a member of a list header is wanted.
pub(crate) fn lists(
    headers: &HeaderMap,
    name: header::HeaderName,
    wanted: impl Fn(&str) -> bool,
) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|member| wanted(member.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A live process that is too busy to accept keeps its socket.
    #[tokio::test]
    async fn a_full_queue_is_no_dead_process() {
        let path = std::env::temp_dir().join(format!("full-{}.sock", uuid::Uuid::new_v4()));
        let live = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // The number of places is one more than this.
        rustix::net::listen(&live, 0).unwrap();
        let _waits = std::os::unix::net::UnixStream::connect(&path).unwrap();
        assert!(Socket::bind(&path).await.unwrap().is_none());
        assert!(path.exists());
        std::fs::remove_file(&path).unwrap();
    }
}
