//! The proxy of the session hosts (parts 40 to 42). Every session has an
//! origin of its own.
//!
//! [`framing::Guarded`] stands below the HTTP library, because the library
//! hides what has to be refused. [`Proxy`] admits a request and passes it
//! through a stream of the agent, which [`Channels`] opens.

#![warn(missing_docs)]

pub mod framing;
pub mod host;
pub mod origin;

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use openseat_studio_store::Store;
use openseat_studio_types::agent::StreamOpen;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{RequestId, SessionId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::session::Session;
use openseat_studio_types::time::Clock;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

/// The body of a request and of an answer.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;
/// The error of a body.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The bytes of a data stream.
pub trait ByteStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ByteStream for T {}

/// The channels of the agents that are connected now. The server implements
/// it over its agent endpoint.
pub trait Channels: Send + Sync {
    /// Opens a data stream to the running generation of a session. No agent
    /// is `agent.not_connected`, and a refusal of the agent
    /// `agent.stream_refused`.
    fn open(
        &self,
        session: SessionId,
        open: StreamOpen,
    ) -> BoxFuture<'_, Result<Box<dyn ByteStream>>>;
}

/// What the proxy asks of the lifecycle.
pub trait Resume: Send + Sync {
    /// Resumes a stopped session because its owner opened it (OPEN-03).
    fn resume_for_open(&self, session: SessionId, request: RequestId) -> BoxFuture<'_, Result<()>>;
}

/// The facts of a connection.
#[derive(Clone, Debug)]
pub struct Peer {
    /// The address of the client, behind the trusted proxies.
    pub address: SocketAddr,
    /// The id that the server gave the request.
    pub request_id: RequestId,
    /// The guard of the connection.
    pub framing: framing::FramingWatch,
}

/// The session hosts.
pub struct Proxy {
    #[allow(dead_code)] // The path of a request uses all of them.
    parts: Parts,
}

/// What the proxy works with.
pub struct Parts {
    /// The configuration.
    pub config: Arc<Config>,
    /// The store.
    pub store: Arc<dyn Store>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The agents.
    pub channels: Arc<dyn Channels>,
    /// The lifecycle.
    pub lifecycle: Arc<dyn Resume>,
}

impl Proxy {
    /// A proxy over these parts.
    #[must_use]
    pub const fn new(parts: Parts) -> Self {
        Self { parts }
    }

    /// Whether the proxy serves this host name, which has no port. Every
    /// other name belongs to the Studio itself or to nobody.
    #[must_use]
    pub fn serves(&self, host: &str) -> bool {
        self.parts
            .config
            .content
            .domain
            .as_deref()
            .is_some_and(|domain| {
                host.strip_suffix(domain)
                    .and_then(|label| label.strip_suffix('.'))
                    .is_some_and(|label| !label.is_empty() && !label.contains('.'))
            })
    }

    /// Answers a request to a session host. An error is shown by the server,
    /// as a page or as a problem document.
    pub async fn handle(
        &self,
        peer: Peer,
        request: http::Request<Body>,
    ) -> Result<http::Response<Body>> {
        let _ = (peer, request);
        Err(Error::unfinished("The proxy of the session hosts"))
    }

    /// Makes the one-time code with which the browser of the owner gets the
    /// content cookie, and gives the address to go to (ORIG-04, OPEN-01).
    pub async fn ticket(&self, session: &Session, sign_in: &Secret, path: &str) -> Result<String> {
        let _ = (session, sign_in, path);
        Err(Error::unfinished("The way to a session host"))
    }

    /// Closes what is open to a session, because its access ended.
    pub async fn close_session(&self, session: SessionId) -> Result<()> {
        let _ = session;
        Err(Error::unfinished("The end of open connections"))
    }
}
