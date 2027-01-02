//! Who may connect as the agent of a session (AGNT-02).

use super::handshakes::Account;
use super::{Claim, Shared, endpoint, lock};
use crate::listener::network;
use openseat_studio_store::model::AgentCredential;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::secret::{AgentSecretKind, Secret, SecretHash};
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::time::Timestamp;
use std::net::IpAddr;
use std::sync::Arc;

/// A connection that may be upgraded.
pub(super) struct Admitted {
    pub(super) claim: Claim,
    /// The secret that was presented.
    pub(super) row: AgentCredential,
    /// The session of the secret.
    pub(super) session: Session,
    pub(super) peer: Peer,
}

/// Where a connection comes from.
#[derive(Clone, Copy)]
pub(super) struct Peer {
    pub(super) carrier: Carrier,
    pub(super) request_id: RequestId,
}

/// What a connection came over.
#[derive(Clone, Copy, Debug)]
pub(super) enum Carrier {
    /// The socket of this host.
    Socket {
        /// The uid at the other end.
        uid: u32,
        /// Whose it is, among those that count for themselves.
        account: Account,
    },
    /// The listener for everybody, from this address.
    Network(IpAddr),
}

/// What the refusals of a connection count for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Source {
    Account(Account),
    Network(IpAddr),
}

impl Peer {
    fn source(self) -> Source {
        match self.carrier {
            Carrier::Socket { account, .. } => Source::Account(account),
            Carrier::Network(address) => Source::Network(network(address)),
        }
    }

    fn address(self) -> Option<IpAddr> {
        match self.carrier {
            Carrier::Socket { .. } => None,
            Carrier::Network(address) => Some(address),
        }
    }
}

/// The one answer to every secret of a kind that is not accepted.
const fn refusal(kind: AgentSecretKind) -> ErrorCode {
    match kind {
        AgentSecretKind::Launch => ErrorCode::AgentLaunchTokenInvalid,
        AgentSecretKind::Session => ErrorCode::AgentCredentialRevoked,
    }
}

/// Whether an agent with a secret of this kind may be connected in the state.
pub(super) const fn admits(kind: AgentSecretKind, state: SessionState) -> bool {
    match kind {
        AgentSecretKind::Launch => matches!(state, SessionState::Pending | SessionState::Starting),
        AgentSecretKind::Session => matches!(
            state,
            SessionState::Starting
                | SessionState::Running
                | SessionState::Failed
                | SessionState::Lost
        ),
    }
}

/// Whether the secret has been revoked. The time of it can lie ahead.
pub(super) fn is_revoked(row: &AgentCredential, now: Timestamp) -> bool {
    row.revoked_at.is_some_and(|at| at <= now)
}

fn usable(row: &AgentCredential, session: &Session, now: Timestamp) -> bool {
    row.generation == session.generation
        && admits(row.kind, session.state)
        && !is_revoked(row, now)
        && now < row.expires_at
        && (row.kind == AgentSecretKind::Session || row.used_at.is_none())
}

/// Decides about the bearer of a request, before its upgrade.
pub(super) async fn admit(
    shared: &Arc<Shared>,
    bearer: Option<&Secret>,
    peer: Peer,
) -> Result<Admitted> {
    let secret = bearer.and_then(|s| Some((AgentSecretKind::of(s.expose())?, s.hash())));
    let Some((kind, hash)) = secret else {
        return Err(Error::of(ErrorCode::AgentLaunchTokenInvalid));
    };
    let _turn = match peer.carrier {
        Carrier::Network(address) => shared.turns.take(address).await,
        Carrier::Socket { .. } => None,
    };
    let (row, _) = check(shared, kind, &hash, peer).await?;
    let claim = match Claim::take(shared, row.session_id, row.generation) {
        Ok(claim) => claim,
        Err(error) => return Err(refuse(shared, &row, error.code, peer).await),
    };
    // Once more, now that a revocation finds the claim: one that came between
    // is seen here.
    let (row, session) = check(shared, kind, &hash, peer).await?;
    if kind == AgentSecretKind::Session {
        // Its use shows that the agent holds it.
        let now = shared.clock.now();
        shared.store.confirm_agent_credential(row.id, now).await?;
    }
    Ok(Admitted {
        claim,
        row,
        session,
        peer,
    })
}

async fn check(
    shared: &Shared,
    kind: AgentSecretKind,
    hash: &SecretHash,
    peer: Peer,
) -> Result<(AgentCredential, Session)> {
    let rows = shared.store.agent_credentials(hash.lookup()).await?;
    let row = rows
        .into_iter()
        .find(|row| row.secret_hash.matches(hash) && row.kind == kind);
    let Some(row) = row else {
        // No session is known, so there is nothing to write into the log.
        tracing::debug!(from = ?peer.carrier, "an unknown agent secret was refused");
        return Err(Error::of(refusal(kind)));
    };
    let session = shared.store.session(row.session_id).await?;
    let Some(session) = session.filter(|s| usable(&row, s, shared.clock.now())) else {
        return Err(refuse(shared, &row, refusal(kind), peer).await);
    };
    if !comes_right(shared, &session, peer).await? {
        return Err(refuse(shared, &row, ErrorCode::AgentWrongSession, peer).await);
    }
    Ok((row, session))
}

/// Whether the agents of this session come this way. The uid of the peer
/// counts on the socket alone, so a secret of a session on this host is worth
/// nothing over the network, where nobody could tell who shows it.
async fn comes_right(shared: &Shared, session: &Session, peer: Peer) -> Result<bool> {
    let config = &shared.config;
    let backend = config.backends.iter();
    let mut backend = backend.filter(|b| b.name == session.spec.backend);
    let by_url = backend.next().map(|b| endpoint::dials_url(config, b));
    match peer.carrier {
        Carrier::Network(_) => Ok(by_url == Some(true)),
        Carrier::Socket { .. } if by_url == Some(true) => Ok(false),
        Carrier::Socket { uid, .. } => {
            // A session with no known account admits nobody.
            let object = shared.store.object(session.id, session.generation);
            let identity = object.await?.and_then(|o| o.identity);
            Ok(identity.is_some_and(|i| i.uid == uid))
        }
    }
}

/// Writes the event of a refusal, and then gives the refusal.
pub(super) async fn refuse(
    shared: &Shared,
    row: &AgentCredential,
    code: ErrorCode,
    peer: Peer,
) -> Error {
    let now = shared.clock.now();
    let event = NewAuditEvent::new(AuditKind::AgentRefused, Actor::ANONYMOUS, Outcome::Denied)
        .about(row.session_id)
        .because(code)
        .from_request(peer.request_id, peer.address().map(|a| a.to_string()))
        .with("refusal", code.as_str().trim_start_matches("agent."));
    let events = lock(&shared.refusals).note(peer.source(), event, now);
    record(shared, events, now).await;
    tracing::info!(session = %row.session_id, from = ?peer.carrier, %code, "an agent was refused");
    Error::of(code)
}

pub(super) async fn record(shared: &Shared, events: Vec<NewAuditEvent>, now: Timestamp) {
    if events.is_empty() {
        return;
    }
    // What was refused stays refused where the event cannot be written.
    if let Err(error) = shared.store.record(events, now).await {
        tracing::error!(%error, "what an agent or a connection did is not in the audit log");
    }
}
