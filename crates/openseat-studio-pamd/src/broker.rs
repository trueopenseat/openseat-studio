//! The parent: one listening socket, one request for each connection.

use crate::check::Job;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::frame;
use openseat_studio_types::pamd::{
    CONNECTION_TIMEOUT, Config, FRAME_TIMEOUT, MIN_ANSWER, Refusal, Reply, Request,
};
use std::ffi::OsString;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use zeroize::Zeroizing;

/// What the parent works with.
#[derive(Clone, Debug)]
pub struct Broker {
    /// The rules of `pamd.toml`.
    pub config: Config,
    /// The uid of `peer_user`, the only one that may ask for a password.
    pub peer: u32,
    /// The command that supervises a request. The time in milliseconds and
    /// `checker` follow it.
    pub supervisor: Vec<OsString>,
    /// The command that asks PAM.
    pub checker: Vec<OsString>,
}

impl Broker {
    /// The broker that runs its own program for both parts of a request.
    pub fn new(config: Config) -> Result<Self> {
        let bad = |why: String| Error::new(ErrorCode::ConfigBadValue, format!("peer_user: {why}."));
        let peer = nix::unistd::User::from_name(&config.peer_user)
            .map_err(|e| bad(format!("the name service failed: {e}")))?
            .ok_or_else(|| bad(format!("there is no account {}", config.peer_user)))?
            .uid;
        if peer.is_root() {
            return Err(bad("root may not ask for an authentication".into()));
        }
        // Not the path of the package: after an upgrade that holds another
        // program than this one.
        let command = |part: &str| vec!["/proc/self/exe".into(), part.into()];
        Ok(Self {
            config,
            peer: peer.as_raw(),
            supervisor: command("supervise"),
            checker: command("check"),
        })
    }

    /// Serves the socket for ever. A connection takes a place before it is
    /// accepted, so the others wait in the queue of the socket.
    pub async fn serve(self, listener: UnixListener) -> Result<()> {
        let broker = Arc::new(self);
        let places = Arc::new(Semaphore::new(broker.config.max_concurrent as usize));
        loop {
            let place = Arc::clone(&places)
                .acquire_owned()
                .await
                .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
            match listener.accept().await {
                Ok((stream, _)) => {
                    let broker = Arc::clone(&broker);
                    tokio::spawn(async move {
                        broker.connection(stream).await;
                        drop(place);
                    });
                }
                Err(error) => {
                    tracing::error!("the socket gives no connection: {error}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    async fn connection(&self, mut stream: UnixStream) {
        let limit = Instant::now() + CONNECTION_TIMEOUT;
        let uid = match stream.peer_cred() {
            Ok(peer) => peer.uid(),
            Err(error) => return tracing::warn!("a peer cannot be told: {error}"),
        };
        // Nothing is read from anybody else.
        if uid != self.peer && uid != 0 {
            return tracing::warn!(uid, "closed: not the configured peer");
        }
        let body = match timeout(FRAME_TIMEOUT, read_frame(&mut stream)).await {
            Ok(Some(body)) => body,
            _ => return tracing::warn!(uid, "closed: no whole frame"),
        };
        let reply = match Request::decode(&body) {
            Ok(Request::Ping {}) => Reply::Pong,
            _ if uid != self.peer => {
                return tracing::warn!(uid, "closed: root may ask for a ping only");
            }
            Ok(Request::Authenticate {
                user,
                password,
                client_address,
            }) => {
                drop(body);
                let job = Job::sign_in(user, password, client_address, &self.config);
                return self.judge(stream, &job, MIN_ANSWER, limit).await;
            }
            // No password can be guessed with it, so its answer waits for
            // nothing.
            Ok(Request::CheckAccount { user }) => {
                let job = Job::Account { user };
                return self.judge(stream, &job, Duration::ZERO, limit).await;
            }
            Err(Refusal::Unknown(error)) => {
                tracing::warn!(uid, "refused: an unknown operation");
                Reply::Refused(error.code)
            }
            Err(Refusal::Close) => {
                return tracing::warn!(uid, "closed: a malformed request");
            }
        };
        send(&mut stream, &reply, limit).await;
    }

    /// One question to PAM, whose answer is sent no sooner than after `least`.
    /// It returns when the supervisor has ended, and with it every process of
    /// the request.
    async fn judge(&self, mut stream: UnixStream, job: &Job, least: Duration, limit: Instant) {
        let arrived = Instant::now();
        let deadline = arrived + self.config.deadline.std();
        let mut supervisor = match self.start_supervisor() {
            Ok(child) => child,
            Err(error) => {
                tracing::error!("no process for a request: {error}");
                let reply = Reply::Refused(ErrorCode::IdentityDirectoryUnavailable);
                sleep_until(arrived + least).await;
                return send(&mut stream, &reply, limit).await;
            }
        };
        let (mut to, mut from) = (supervisor.stdin.take(), supervisor.stdout.take());
        let result = async {
            let job = Zeroizing::new(frame::encode(job).ok()?);
            to.as_mut()?.write_all(&job).await.ok()?;
            let body = read_frame(from.as_mut()?).await?;
            Reply::decode(&body).ok()
        };
        // The server says nothing more, so a byte or an end from it means
        // that nobody waits for the answer.
        let mut byte = [0];
        let answer = tokio::select! {
            result = timeout_at(deadline, result) => Some(match result {
                Ok(Some(reply)) => reply,
                Ok(None) => Reply::Refused(ErrorCode::IdentityDirectoryUnavailable),
                Err(_) => {
                    tracing::warn!("refused: PAM did not answer in time");
                    Reply::Refused(ErrorCode::AuthPamTimeout)
                }
            }),
            _ = stream.read(&mut byte) => None,
            () = sleep_until(limit) => None,
        };
        // The end of its input tells the supervisor to end the request. A
        // process that ends without a reply closes its output before it can be
        // waited for; the supervisor is left to see how it ended.
        let no_reply = matches!(
            answer,
            Some(Reply::Refused(ErrorCode::IdentityDirectoryUnavailable))
        );
        if !no_reply {
            drop(to.take());
        }
        let reply = async {
            if let Some(answer) = &answer {
                sleep_until(arrived + least).await;
                send(&mut stream, answer, limit).await;
            } else {
                tracing::info!("closed: the request was taken back");
            }
            drop(stream);
        };
        let (status, ()) = tokio::join!(supervisor.wait(), reply);
        match status {
            Ok(status) if status.success() => {}
            Ok(status) => tracing::error!("the supervisor of a request failed: {status}"),
            Err(error) => tracing::error!("the supervisor of a request: {error}"),
        }
    }

    fn start_supervisor(&self) -> std::io::Result<tokio::process::Child> {
        let [program, args @ ..] = &self.supervisor[..] else {
            return Err(std::io::Error::other("no supervisor is configured"));
        };
        Command::new(program)
            .args(args)
            .arg(self.config.deadline.millis().to_string())
            .args(&self.checker)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
    }
}

async fn read_frame(from: &mut (impl AsyncRead + Unpin)) -> Option<Zeroizing<Vec<u8>>> {
    let mut head = [0; 4];
    from.read_exact(&mut head).await.ok()?;
    let mut body = Zeroizing::new(vec![0; frame::body_len(head).ok()?]);
    from.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn send(to: &mut (impl AsyncWrite + Unpin), reply: &Reply, limit: Instant) {
    let Ok(bytes) = reply.encode() else {
        return tracing::error!("closed: a reply has no frame");
    };
    let limit = limit.min(Instant::now() + FRAME_TIMEOUT);
    if !matches!(timeout_at(limit, to.write_all(&bytes)).await, Ok(Ok(()))) {
        tracing::warn!("closed: the answer was not taken");
    }
}
