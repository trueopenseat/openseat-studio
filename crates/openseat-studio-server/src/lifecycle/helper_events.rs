//! The audit events of the root helper. It has no access to the store, so
//! they are written here from its answers (HLPR-03, DL-368).

use super::Lifecycle;
use openseat_studio_types::audit::{Actor, ActorKind, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::session::{LifecycleActor, Session, SessionState};

/// The kind of a refusal, read as the helper reads it for its own log.
/// `None` for a failure, which refuses nobody.
fn refusal(error: &Error) -> Option<AuditKind> {
    let step = error.detail.get("step");
    if error.code == ErrorCode::HelperBadRequest || step.is_some_and(|s| s == "peer") {
        Some(AuditKind::HelperRefused)
    } else {
        step.map(|_| AuditKind::IdentityRefused)
    }
}

/// Who asked for what the worker does now.
fn asked_by(session: &Session) -> Actor {
    match session.intent_actor {
        Some(by) => match (by.kind, by.id) {
            (LifecycleActor::User | LifecycleActor::Administrator, Some(id)) => Actor::user(id),
            (LifecycleActor::Policy, _) => Actor {
                kind: ActorKind::Policy,
                id: None,
            },
            _ => Actor::SYSTEM,
        },
        None => Actor::SYSTEM,
    }
}

impl Lifecycle {
    /// Stores what the helper refused, and nothing for another error.
    pub(super) async fn note_refusal(&self, session: &Session, error: &Error) -> Result<()> {
        let Some(kind) = refusal(error) else {
            return Ok(());
        };
        let mut event = NewAuditEvent::new(kind, asked_by(session), Outcome::Denied);
        event.detail = error.detail.clone();
        // Only the requests of a start name an account.
        if session.state == SessionState::Starting {
            event = event.about(session.spec.owner);
        }
        self.store_event(session, event.because(error.code)).await
    }

    /// Stores that the helper made the home of a person.
    pub(super) async fn note_new_home(
        &self,
        session: &Session,
        owner: &PosixIdentity,
    ) -> Result<()> {
        let kind = AuditKind::HelperHomeCreated;
        let event = NewAuditEvent::new(kind, asked_by(session), Outcome::Success)
            .about(session.spec.owner)
            .with("uid", owner.uid)
            .with("name", owner.name.clone())
            // The helper makes a home with this mode and no other (HLPR-04).
            .with("mode", "0700");
        self.store_event(session, event).await
    }

    async fn store_event(&self, session: &Session, event: NewAuditEvent) -> Result<()> {
        let event = event
            .with("backend", session.spec.backend.clone())
            .with("session", session.id.to_string());
        self.parts.store.record(vec![event], self.now()).await
    }
}
