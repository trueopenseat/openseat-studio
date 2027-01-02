//! The endpoint over HTTPS, for the agents that do not run on this host
//! (AGNT-01, DL-433).
//!
//! The listener for everybody has the connection, TLS and the request head,
//! and bounds those that come. It hands the request over here. From its
//! upgrade on an agent belongs to [`Agents::serve`], as one of the socket
//! does, so both end together when the lease goes.

use super::admission::{Admitted, Carrier, Peer};
use super::{Agents, Events, Shared, connection, listener, lock};
use axum::body::Body;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use openseat_studio_types::config::{Backend, Config};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::AGENT_PATH;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// How long the connection of an admitted agent may take to become one.
const UPGRADE_WAIT: Duration = Duration::from_secs(10);

/// An agent that was admitted, and the connection that it will have.
pub(super) struct Arrival {
    agent: Admitted,
    upgrade: OnUpgrade,
}

/// Whether the agents of a backend dial `agent.url` and not the socket.
pub(super) fn dials_url(config: &Config, backend: &Backend) -> bool {
    let there = config.agent.endpoint.as_ref();
    there.is_some_and(|there| config.agent_address(backend).0 == there.url.as_str())
}

/// Whether any agent dials the socket of this host.
pub(super) fn needs_socket(config: &Config) -> bool {
    let all_dial_url = config.backends.iter().all(|b| dials_url(config, b));
    config.backends.is_empty() || !all_dial_url
}

/// Whether a request asks for this endpoint, whatever its host. Without
/// `agent.url` there is none.
pub(crate) fn is_asked<B>(config: &Config, request: &Request<B>) -> bool {
    config.agent.endpoint.is_some()
        && request.method() == Method::GET
        && request.uri().path() == AGENT_PATH
}

/// Whether the endpoint is on this host: that of the Studio, or the one that
/// `agent.url` names, such as the Service inside a cluster.
pub(crate) fn is_on(config: &Config, host: &str) -> bool {
    let there = config.agent.endpoint.as_ref();
    there.is_some_and(|there| {
        host == config.server.host || host.trim_matches(['[', ']']) == there.url.host()
    })
}

/// The way from the listener to [`Agents::serve`], while that runs.
pub(super) struct Arrivals<'a> {
    shared: &'a Shared,
    from: mpsc::UnboundedReceiver<Arrival>,
}

impl<'a> Arrivals<'a> {
    pub(super) fn open(shared: &'a Shared) -> Self {
        let (to, from) = mpsc::unbounded_channel();
        *lock(&shared.arrivals) = Some(to);
        Self { shared, from }
    }

    pub(super) async fn next(&mut self) -> Option<Arrival> {
        self.from.recv().await
    }
}

impl Drop for Arrivals<'_> {
    fn drop(&mut self) {
        *lock(&self.shared.arrivals) = None;
    }
}

impl Arrival {
    /// Serves the agent until its connection ends.
    pub(super) async fn run(self, shared: Arc<Shared>, events: Arc<dyn Events>) {
        if let Ok(Ok(io)) = tokio::time::timeout(UPGRADE_WAIT, self.upgrade).await {
            connection::run(&shared, events.as_ref(), self.agent, TokioIo::new(io)).await;
        }
    }
}

impl Agents {
    /// Answers a request for the endpoint that came over the network from
    /// this address. The connection of every answer but `101` ends.
    pub(crate) async fn answer(
        &self,
        mut request: Request<Incoming>,
        address: IpAddr,
        request_id: RequestId,
    ) -> Response<Body> {
        let peer = Peer {
            carrier: Carrier::Network(address),
            request_id,
        };
        let upgrade = hyper::upgrade::on(&mut request);
        let mut response = match self.admit(&request, upgrade, peer).await {
            Ok(Some(response)) => return response,
            Ok(None) => listener::status(StatusCode::NOT_FOUND),
            Err(error) => listener::refused(&error, request_id),
        };
        let close = HeaderValue::from_static("close");
        response.headers_mut().insert(header::CONNECTION, close);
        response
    }

    async fn admit(
        &self,
        request: &Request<Incoming>,
        upgrade: OnUpgrade,
        peer: Peer,
    ) -> Result<Option<Response<Body>>> {
        // Where nobody would serve the agent it is not admitted either.
        let to = lock(&self.shared.arrivals).clone();
        let to = to.filter(|_| !*self.shared.ending.borrow());
        let away = || {
            let what = "This server takes no agents now.";
            Error::new(ErrorCode::StoreUnavailable, what)
        };
        let to = to.ok_or_else(away)?;
        let Some((agent, response)) = listener::answer(&self.shared, request, peer).await? else {
            return Ok(None);
        };
        to.send(Arrival { agent, upgrade }).map_err(|_| away())?;
        Ok(Some(response))
    }
}
