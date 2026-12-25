//! The server of the socket: one connection, one request, one reply. The peer
//! is checked before a byte of the request is read (HLPR-01).
//!
//! Adapted from the Hub, `crates/openseat-helper/src/server.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b. New here: a caller above the
//! limit of requests waits a while for a place and is then answered, every
//! operation has a deadline, and the helper ends when it is asked to.

use crate::{Helper, late};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::frame;
use openseat_studio_types::helper::{Request, bad_request, encode_reply};
use openseat_studio_types::id::RequestId;
use serde_json::Value;
use std::io::{Error as IoError, ErrorKind};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use zeroize::Zeroizing;

/// How long the helper stays with nothing to do. Its socket starts it again.
const IDLE: Duration = Duration::from_secs(300);
/// Connections that can wait for a place, as a multiple of the places. More
/// are closed unanswered, so that waiting has a bound too.
const WAITING: usize = 8;

/// Runs the server to its end and then waits no longer than a moment for
/// threads that hang in a system call. systemd starts no helper while this
/// one is there, so it has to go.
pub fn to_the_end<T>(work: impl Future<Output = T>) -> std::io::Result<T> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let answer = runtime.block_on(work);
    runtime.shutdown_timeout(Duration::from_secs(1));
    Ok(answer)
}

/// Serves until the process is asked to end or nobody asked for a while, and
/// lets what runs finish. `peer_uid` is the one uid that may ask.
pub async fn serve(listener: UnixListener, helper: Arc<Helper>, peer_uid: u32) -> Result<()> {
    if peer_uid == 0 {
        return Err(Error::new(
            ErrorCode::ConfigBadValue,
            "helper.toml: peer_user is root, which the helper does not accept.",
        ));
    }
    let no_signals = |_| Error::of(ErrorCode::InternalUnexpected);
    let mut end = signal(SignalKind::terminate()).map_err(no_signals)?;
    let places = helper.policy().max_concurrent as usize;
    let slots = Arc::new(Semaphore::new(places.min(Semaphore::MAX_PERMITS)));
    let mut running = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(_) if running.len() >= places.saturating_mul(WAITING) => {
                    tracing::warn!(audit = "helper.refused", "a connection was closed: too many wait");
                }
                Ok((stream, _)) => {
                    running.spawn(connection(stream, helper.clone(), peer_uid, slots.clone()));
                }
                Err(e) => {
                    // Out of descriptors, mostly. The pause lets some close.
                    tracing::error!(why = %e, "no connection was accepted");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = running.join_next(), if !running.is_empty() => {}
            _ = end.recv() => break,
            () = tokio::time::sleep(IDLE), if running.is_empty() => break,
        }
    }
    drop(listener);
    while running.join_next().await.is_some() {}
    Ok(())
}

/// The caller, as the kernel took it down when it connected.
#[derive(Clone, Copy)]
struct Peer {
    uid: u32,
    pid: i32,
}

async fn connection(
    mut stream: UnixStream,
    helper: Arc<Helper>,
    allowed: u32,
    slots: Arc<Semaphore>,
) {
    let time = Duration::from_millis(helper.policy().deadline.millis());
    let Ok(credentials) = rustix::net::sockopt::socket_peercred(&stream) else {
        // Who asks is not known, so nobody is answered.
        tracing::warn!(audit = "helper.refused", "a caller without credentials");
        return;
    };
    let peer = Peer {
        uid: credentials.uid.as_raw(),
        pid: credentials.pid.as_raw_pid(),
    };
    let mut id = None;
    let mut name = "";
    let answer = async {
        if peer.uid != allowed {
            return Err(Error::of(ErrorCode::AccessDenied).with("step", "peer"));
        }
        let slot = timeout(time, slots.acquire_owned())
            .await
            .ok()
            .and_then(std::result::Result::ok)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::LauncherUnavailable,
                    "The launch helper has too much to do.",
                )
            })?;
        let body = read(&mut stream, time).await?;
        let request = Request::decode(&body).map_err(|(known, error)| {
            id = known;
            error
        })?;
        drop(body);
        id = Some(request.id);
        name = request.operation.name();
        run(&helper, request, slot).await
    }
    .await;
    log(peer, id, name, &answer);
    // One who went away gets no answer, and the log has the line.
    if let Ok(bytes) = encode_reply(id, &answer) {
        let _ = timeout(time, async {
            stream.write_all(&bytes).await?;
            stream.shutdown().await
        })
        .await;
    }
}

/// Does the operation within its deadline. What still runs then is ended or,
/// where a thread hangs in a system call, holds its place until it is done.
async fn run(helper: &Helper, request: Request, slot: OwnedSemaphorePermit) -> Result<Value> {
    let (name, time) = (request.operation.name(), request.operation.deadline());
    timeout(time, helper.answer(request.operation, Some(slot)))
        .await
        .unwrap_or_else(|_| Err(late(name)))
}

/// Reads one frame. Its length is checked before anything is set aside.
async fn read(stream: &mut UnixStream, time: Duration) -> Result<Zeroizing<Vec<u8>>> {
    let read = async {
        let mut head = [0; 4];
        stream.read_exact(&mut head).await?;
        let length = frame::body_len(head).map_err(|_| IoError::from(ErrorKind::InvalidData))?;
        let mut body = Zeroizing::new(vec![0; length]);
        stream.read_exact(&mut body).await?;
        Ok::<_, IoError>(body)
    };
    match timeout(time, read).await {
        Ok(Ok(body)) => Ok(body),
        Ok(Err(_)) => Err(bad_request("frame")),
        Err(_) => Err(bad_request("frame").with("deadline", true)),
    }
}

/// One line for each request. It holds the class of what was refused and
/// never a value of the request.
fn log(peer: Peer, id: Option<RequestId>, operation: &str, answer: &Result<Value>) {
    let request_id = id.map(|i| i.to_string()).unwrap_or_default();
    let Err(error) = answer else {
        tracing::info!(
            request_id,
            operation,
            peer_uid = peer.uid,
            peer_pid = peer.pid,
            "done"
        );
        return;
    };
    let detail = Value::Object(error.detail.clone().into_iter().collect()).to_string();
    let reason = error.code.as_str();
    let audit = if error.detail.contains_key("refused") {
        "helper.home_removal_refused"
    } else if error.code == ErrorCode::HelperBadRequest || operation.is_empty() {
        "helper.refused"
    } else if error.detail.contains_key("step") {
        "identity.refused"
    } else {
        tracing::error!(
            reason,
            detail,
            request_id,
            operation,
            peer_uid = peer.uid,
            peer_pid = peer.pid,
            "failed"
        );
        return;
    };
    tracing::warn!(
        audit,
        outcome = "denied",
        reason,
        detail,
        request_id,
        operation,
        peer_uid = peer.uid,
        peer_pid = peer.pid,
        "refused"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_that_hangs_does_not_hold_the_helper() {
        let (free, held) = std::sync::mpsc::channel::<()>();
        let began = std::time::Instant::now();
        let answer = to_the_end(async {
            tokio::task::spawn_blocking(move || held.recv());
            7
        });
        assert_eq!(answer.unwrap(), 7);
        assert!(began.elapsed() < Duration::from_secs(10));
        drop(free);
    }
}
