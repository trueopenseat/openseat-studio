//! Sessions: their operations, the worker that drives them, the lease and
//! reconciliation (parts 20, 21 and 24).

use crate::agents::{Agents, Events};
use crate::catalogue::Catalogue;
use openseat_studio_auth::Admitted;
use openseat_studio_auth::identity::Accounts;
use openseat_studio_launch::Backends;
use openseat_studio_proxy::Resume;
use openseat_studio_store::Store;
use openseat_studio_store::model::KeptAnswer;
use openseat_studio_types::agent::AgentFrame;
use openseat_studio_types::api::{ForceDeleted, LogSource, LogView, StartSession};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{RequestId, SessionId};
use openseat_studio_types::launcher::{BoxFuture, Plan};
use openseat_studio_types::session::Session;
use openseat_studio_types::time::Clock;
use std::sync::Arc;

/// What the lifecycle works with.
pub struct Parts {
    /// The configuration.
    pub config: Arc<Config>,
    /// The store.
    pub store: Arc<dyn Store>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// Host accounts.
    pub accounts: Accounts,
    /// The backends.
    pub backends: Backends,
    /// What can be started.
    pub catalogue: Arc<Catalogue>,
    /// The connected agents.
    pub agents: Arc<Agents>,
}

/// The key of a start that a client may repeat, with the digest of the
/// request. The lifecycle writes the answer with the session.
pub struct Repeatable {
    /// The key.
    pub key: String,
    /// The digest of the request.
    pub request_digest: String,
}

/// The sessions of this installation. The callers have authorised the
/// request; what the state of a session allows is decided here.
pub struct Lifecycle {
    #[allow(dead_code)] // The operations use all of them.
    parts: Parts,
}

fn later<T>(what: &str) -> Result<T> {
    Err(Error::unfinished(what))
}

impl Lifecycle {
    /// Over these parts. Nothing runs before [`Self::run`].
    #[must_use]
    pub const fn new(parts: Parts) -> Self {
        Self { parts }
    }

    /// Takes the lease, reconciles, and drives sessions until the server
    /// ends or the lease is lost.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        later("The worker of the sessions")
    }

    /// Records a start. Sessions are driven after the answer.
    pub async fn start(
        &self,
        by: &Admitted,
        request: StartSession,
        repeat: Option<Repeatable>,
        request_id: RequestId,
    ) -> Result<Session> {
        let _ = (by, request, repeat, request_id);
        later("The start of a session")
    }

    /// The kept answer of a start that is repeated.
    pub async fn repeated(&self, by: &Admitted, repeat: &Repeatable) -> Result<Option<KeptAnswer>> {
        let _ = (by, repeat);
        later("The repeat of a start")
    }

    /// Records a resume.
    pub async fn resume(
        &self,
        by: &Admitted,
        session: Session,
        request_id: RequestId,
    ) -> Result<Session> {
        let _ = (by, session, request_id);
        later("The resume of a session")
    }

    /// Records a stop.
    pub async fn stop(
        &self,
        by: &Admitted,
        session: Session,
        request_id: RequestId,
    ) -> Result<Session> {
        let _ = (by, session, request_id);
        later("The stop of a session")
    }

    /// Records a deletion. The home stays.
    pub async fn delete(
        &self,
        by: &Admitted,
        session: Session,
        request_id: RequestId,
    ) -> Result<()> {
        let _ = (by, session, request_id);
        later("The deletion of a session")
    }

    /// Deletes a session whose backend does not answer.
    pub async fn force_delete(
        &self,
        by: &Admitted,
        session: Session,
        request_id: RequestId,
    ) -> Result<ForceDeleted> {
        let _ = (by, session, request_id);
        later("The forced deletion of a session")
    }

    /// Lines of one log of a session.
    pub async fn logs(&self, session: &Session, source: LogSource, tail: u32) -> Result<LogView> {
        let _ = (session, source, tail);
        later("The logs of a session")
    }
}

impl Resume for Lifecycle {
    fn resume_for_open(&self, session: SessionId, request: RequestId) -> BoxFuture<'_, Result<()>> {
        let _ = (session, request);
        Box::pin(async { later("The resume of a session that is opened") })
    }
}

impl Events for Lifecycle {
    fn connected(
        &self,
        session: SessionId,
        generation: u32,
    ) -> BoxFuture<'_, Result<(Session, Option<Plan>)>> {
        let _ = (session, generation);
        Box::pin(async { later("The connection of an agent") })
    }
    fn reported(
        &self,
        session: SessionId,
        generation: u32,
        frame: AgentFrame,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (session, generation, frame);
        Box::pin(async { later("The report of an agent") })
    }
    fn disconnected(&self, session: SessionId, generation: u32) -> BoxFuture<'_, Result<()>> {
        let _ = (session, generation);
        Box::pin(async { later("The end of an agent's connection") })
    }
}
