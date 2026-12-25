//! The server's side of the PAM broker (SIGN-04). The broker is another
//! program, because PAM needs root and runs foreign code.

use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::PAMD_SOCKET;
use openseat_studio_types::pamd::{Authenticated, Reply, Request};
use openseat_studio_types::{frame, secret::Secret};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;

/// The most passwords that wait for an answer of the broker. It keeps more
/// connections than this, so that the check of an account always reaches it.
const MOST_SIGN_INS: usize = 32;
/// When somebody may try again after there were too many, in seconds.
const TRY_AGAIN: u64 = 5;

/// Asks the broker. Each question has a connection of its own.
#[derive(Clone, Debug)]
pub struct Broker {
    socket: PathBuf,
    timeout: Duration,
    sign_ins: Arc<Semaphore>,
}

/// The broker did something that the protocol does not have.
fn defect(what: &str) -> Error {
    tracing::error!("the PAM broker broke the protocol: {what}");
    Error::of(ErrorCode::InternalUnexpected)
}

fn unavailable(why: &str) -> Error {
    tracing::warn!("the PAM broker cannot be asked: {why}");
    Error::of(ErrorCode::AuthBrokerUnavailable)
}

impl Broker {
    /// The broker of a socket, which has `timeout` for each answer.
    #[must_use]
    pub fn new(socket: PathBuf, timeout: Duration) -> Self {
        Self {
            socket,
            timeout,
            sign_ins: Arc::new(Semaphore::new(MOST_SIGN_INS)),
        }
    }

    /// The one of this host, with the time that the configuration gives it.
    #[must_use]
    pub fn of_this_host(config: &Config) -> Self {
        Self::new(PAMD_SOCKET.into(), config.auth.broker_timeout.std())
    }

    /// Whether a password is right, and whose it is.
    pub(crate) async fn authenticate(
        &self,
        user: String,
        password: Secret,
        client_address: String,
    ) -> Result<Authenticated> {
        let _place = self.sign_ins.try_acquire().map_err(|_| {
            tracing::warn!("too many sign-ins wait for the PAM broker");
            Error::of(ErrorCode::AuthRateLimited).retry_after(TRY_AGAIN)
        })?;
        let request = Request::Authenticate {
            user,
            password,
            client_address,
        };
        match self.ask(&request).await? {
            Reply::Authenticated(account) => Ok(account),
            Reply::Refused(code) => Err(Error::of(code)),
            Reply::Pong => Err(defect("a sign-in without an account")),
        }
    }

    /// Whether an account of the host is good now (DL-355).
    pub(crate) async fn check_account(&self, user: String) -> Result<()> {
        self.plain(&Request::CheckAccount { user }).await
    }

    /// Whether the broker is there and answers.
    pub async fn ping(&self) -> Result<()> {
        self.plain(&Request::Ping {}).await
    }

    async fn plain(&self, request: &Request) -> Result<()> {
        match self.ask(request).await? {
            Reply::Pong => Ok(()),
            Reply::Refused(code) => Err(Error::of(code)),
            Reply::Authenticated(_) => Err(defect("an account that nobody asked for")),
        }
    }

    async fn ask(&self, request: &Request) -> Result<Reply> {
        // The wait in the queue of the socket counts too.
        let reply = tokio::time::timeout(self.timeout, self.exchange(request)).await;
        let reply = reply.map_err(|_| {
            let waited = self.timeout.as_secs_f32();
            tracing::warn!("the PAM broker gave no answer in {waited} seconds");
            Error::of(ErrorCode::AuthPamTimeout)
        })??;
        match reply {
            Reply::Refused(ErrorCode::PamdBadRequest) => Err(defect("it does not know a request")),
            reply => Ok(reply),
        }
    }

    async fn exchange(&self, request: &Request) -> Result<Reply> {
        let connected = UnixStream::connect(&self.socket).await;
        let mut stream = connected.map_err(|e| unavailable(&e.to_string()))?;
        let bytes = frame::encode_secret(request).map_err(|e| defect(&e.to_string()))?;
        // It closes without an answer on a caller that it does not serve, and
        // when it is stopped.
        let closed = |_| unavailable("it closed the connection without an answer");
        stream.write_all(&bytes).await.map_err(closed)?;
        let mut head = [0; 4];
        stream.read_exact(&mut head).await.map_err(closed)?;
        let length = frame::body_len(head).map_err(|e| defect(&e.to_string()))?;
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.map_err(closed)?;
        Reply::decode(&body).map_err(|_| defect("an answer that cannot be read"))
    }
}
