//! The endpoint that agents dial, and the channels that are open now
//! (part 23, the server's side).

use openseat_studio_proxy::{ByteStream, Channels};
use openseat_studio_store::Store;
use openseat_studio_types::agent::{AgentFrame, StopOrder, StreamOpen};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::launcher::{BoxFuture, Plan};
use openseat_studio_types::session::Session;
use openseat_studio_types::time::Clock;
use std::sync::Arc;

/// What the lifecycle learns from agents. The endpoint calls it in the order
/// of the frames of one agent.
pub trait Events: Send + Sync {
    /// An agent was admitted. The answer is the session after the change
    /// that this makes, and the plan where the session still waits for one.
    fn connected(
        &self,
        session: SessionId,
        generation: u32,
    ) -> BoxFuture<'_, Result<(Session, Option<Plan>)>>;
    /// A report: `ready`, `not_ready`, `activity`, `ports`, `log` or `exit`.
    fn reported(
        &self,
        session: SessionId,
        generation: u32,
        frame: AgentFrame,
    ) -> BoxFuture<'_, Result<()>>;
    /// The last channel of a generation ended.
    fn disconnected(&self, session: SessionId, generation: u32) -> BoxFuture<'_, Result<()>>;
}

/// The agents of this server.
pub struct Agents {
    #[allow(dead_code)] // The endpoint uses all three.
    config: Arc<Config>,
    #[allow(dead_code)]
    store: Arc<dyn Store>,
    #[allow(dead_code)]
    clock: Arc<dyn Clock>,
}

impl Agents {
    /// No agent is connected at first.
    #[must_use]
    pub const fn new(config: Arc<Config>, store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self {
            config,
            store,
            clock,
        }
    }

    /// Serves the agent socket while this instance holds the lease.
    pub async fn serve(&self, events: Arc<dyn Events>) -> Result<()> {
        let _ = events;
        Err(Error::unfinished("The endpoint of the agents"))
    }

    /// Whether an agent of the generation is connected.
    #[must_use]
    pub fn is_connected(&self, session: SessionId, generation: u32) -> bool {
        let _ = (session, generation);
        false
    }

    /// Asks the product of a session to end.
    pub async fn stop(&self, session: SessionId, order: StopOrder) -> Result<()> {
        let _ = (session, order);
        Err(Error::unfinished("The stop order to an agent"))
    }

    /// Closes the channel of a session and revokes its credentials.
    pub async fn revoke(&self, session: SessionId) -> Result<()> {
        let _ = session;
        Err(Error::unfinished("The revocation of an agent"))
    }
}

impl Channels for Agents {
    fn open(&self, _: SessionId, _: StreamOpen) -> BoxFuture<'_, Result<Box<dyn ByteStream>>> {
        // No endpoint admits an agent yet, so none is connected.
        Box::pin(async { Err(Error::of(ErrorCode::AgentNotConnected)) })
    }
}
