//! The proxy of the session hosts (parts 40 to 42). Every session has an
//! origin of its own.
//!
//! [`framing::Guarded`] stands below the HTTP library, because the library
//! hides what has to be refused. [`Proxy`] admits a request and passes it
//! through a stream of the agent, which [`Channels`] opens.

#![warn(missing_docs)]

mod activity;
mod admission;
mod forward;
mod frames;
pub mod framing;
pub mod host;
pub mod ladder;
mod limit;
mod link;
mod live;
pub mod open;
mod origin;
mod port;
mod relay;
mod rewrite;
mod service;
mod upgrade;
mod visitors;

pub use link::{LinkWarning, Refused};
pub use live::Changed;
pub use origin::fetch_metadata;
pub use rewrite::seal_refusal;
pub use service::{Answer, is_navigation};

use admission::Core;
use bytes::Bytes;
use host::Label;
use http_body_util::combinators::UnsyncBoxBody;
use openseat_studio_store::Store;
use openseat_studio_store::model::User;
use openseat_studio_types::agent::StreamOpen;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{RequestId, SessionId, SignInSessionId, UserId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::session::Session;
use openseat_studio_types::time::Clock;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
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

/// Who is told of the work of a person. The proxy decides which traffic is
/// the input of a person, and keeps nothing of it.
pub trait Activity: Send + Sync {
    /// The owner typed, ran, saved or went somewhere in this generation.
    fn user_input(&self, session: SessionId, generation: u32);
}

/// The facts of a connection.
#[derive(Clone, Debug)]
pub struct Peer {
    /// The address of the client, behind the trusted proxies.
    pub address: SocketAddr,
    /// The id that the server gave the request.
    pub request_id: RequestId,
    /// The name that the client asked for in its TLS greeting, where the
    /// Studio ends TLS itself.
    pub server_name: Option<String>,
    /// The guard of the connection, which must stand below the HTTP library:
    /// the proxy also ends the connection through it.
    pub framing: framing::FramingWatch,
}

/// The session hosts.
pub struct Proxy {
    core: Arc<Core>,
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
    /// Who judges whether a session is idle.
    pub activity: Arc<dyn Activity>,
    /// What this installation can serve.
    pub ladder: ladder::Ladder,
}

/// An opening that the Studio host has authorized.
#[derive(Clone, Copy, Debug)]
pub struct Opening<'a> {
    /// The session, as it was read for the decision.
    pub session: &'a Session,
    /// Who opens it.
    pub user: UserId,
    /// The sign-in session of the browser.
    pub sign_in: SignInSessionId,
    /// The host to open.
    pub label: &'a Label,
    /// Where to go on it.
    pub path: &'a str,
    /// What names the browser, from the address of the open page.
    pub challenge: &'a str,
    /// Where the request came from.
    pub source: IpAddr,
}

/// The answer to an opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ticket {
    /// The address that the browser goes to next. It works once.
    Go(String),
    /// The browser came back without ever reaching its target, too often in
    /// a short time. The person gets a page with [`Proxy::retry_address`].
    NotCompleting,
}

/// How long a stopping Studio waits for its sockets.
const DRAIN: Duration = Duration::from_secs(30);

impl Proxy {
    /// A proxy over these parts.
    #[must_use]
    pub fn new(parts: Parts) -> Self {
        Self {
            core: Arc::new(Core::new(parts)),
        }
    }

    /// Whether the proxy answers for this host name. It does so for every
    /// name under the content domain, also for one that it only refuses.
    /// Every other name belongs to the Studio itself or to nobody.
    #[must_use]
    pub fn serves(&self, host: &str) -> bool {
        let config = &self.core.parts.config;
        config
            .content
            .domain
            .as_deref()
            .is_some_and(|domain| host != config.server.host && host::is_under(domain, host))
    }

    /// Answers a request to a session host or a port host. A refusal is shown
    /// by the server, as a page or as a problem document, with [`seal_refusal`]
    /// and [`Refused::seal`].
    pub async fn handle(
        &self,
        peer: Peer,
        request: http::Request<Body>,
    ) -> std::result::Result<Answer, Refused> {
        service::handle(&self.core, peer, request).await
    }

    /// Makes the one-time value with which the browser of the owner gets the
    /// content cookie, and gives the address to go to (ORIG-04, OPEN-01).
    pub async fn ticket(&self, opening: Opening<'_>) -> Result<Ticket> {
        service::ticket(&self.core, opening).await
    }

    /// Whether the Studio host may lead this user to the host of a port. A
    /// refusal is written to the audit log, and only the owner hears its cause.
    pub async fn may_open_port(
        &self,
        label: &Label,
        port: u16,
        user: &User,
        source: IpAddr,
        request: RequestId,
    ) -> Result<()> {
        self.core
            .may_open_port(label, port, user, source, request)
            .await
    }

    /// The open page for a target. It holds no secret.
    #[must_use]
    pub fn open_address(&self, label: &Label, path: &str) -> String {
        self.studio(&open::open_path(label, path, None))
    }

    /// The open page for a person who tries again after
    /// [`Ticket::NotCompleting`].
    #[must_use]
    pub fn retry_address(&self, label: &Label, path: &str) -> String {
        self.studio(&open::open_path(label, path, Some(("retry", "1"))))
    }

    /// The address of a path on a session host or a port host.
    #[must_use]
    pub fn address(&self, label: &Label, path: &str) -> String {
        self.core.on(label, path)
    }

    /// Where the open page sends a browser that brought no challenge.
    #[must_use]
    pub fn begin_address(&self, label: &Label, path: &str, retry: bool) -> String {
        self.core.on(label, &open::begin_path(path, retry))
    }

    fn studio(&self, path: &str) -> String {
        format!("{}{path}", self.core.parts.config.studio_origin())
    }

    /// The refusal of a session that is unknown or not the caller's, on the
    /// open page. It counts with those of the session hosts.
    #[must_use]
    pub fn refused(&self, source: IpAddr) -> Error {
        self.core.refusals.refuse(source, self.core.now())
    }

    /// Has the live connections judged at once that this change concerns.
    /// Call it after the change is committed.
    pub fn access_changed(&self, changed: Changed) {
        self.core.live.changed(changed);
    }

    /// Closes the open sockets at once, because another server may serve their
    /// sessions from now on. Later ones are admitted again.
    pub fn restart_sockets(&self) {
        self.core.live.restart_sockets();
    }

    /// Admits no new socket, closes the open ones and waits until they are
    /// gone, for a bounded time.
    pub async fn drain(&self) {
        self.core.live.begin_drain();
        let _ = tokio::time::timeout(DRAIN, self.core.live.no_sockets()).await;
        self.core.write_counts(true).await;
    }
}
