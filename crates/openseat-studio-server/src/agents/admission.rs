//! Who may connect as the agent of a session (AGNT-02).

use super::handshakes::Source;
use super::{Claim, Shared, lock};
use openseat_studio_store::model::AgentCredential;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::secret::{AgentSecretKind, Secret, SecretHash};
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::time::Timestamp;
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
    /// The account at the other end of the socket.
    pub(super) uid: u32,
    /// What its refusals count for.
    pub(super) source: Source,
    pub(super) request_id: RequestId,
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
        tracing::debug!(uid = peer.uid, "an unknown agent secret was refused");
        return Err(Error::of(refusal(kind)));
    };
    let session = shared.store.session(row.session_id).await?;
    let Some(session) = session.filter(|s| usable(&row, s, shared.clock.now())) else {
        return Err(refuse(shared, &row, refusal(kind), peer).await);
    };
    // A session with no known account admits nobody.
    let object = shared.store.object(session.id, session.generation).await?;
    let uid = object.and_then(|o| o.identity).map(|i| i.uid);
    if uid != Some(peer.uid) {
        return Err(refuse(shared, &row, ErrorCode::AgentWrongSession, peer).await);
    }
    Ok((row, session))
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
        .from_request(peer.request_id, None)
        .with("refusal", code.as_str().trim_start_matches("agent."));
    let events = lock(&shared.refusals).note(peer.source, event, now);
    record(shared, events, now).await;
    tracing::info!(session = %row.session_id, uid = peer.uid, %code, "an agent was refused");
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
