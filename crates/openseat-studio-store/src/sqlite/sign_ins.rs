//! Sign-in sessions, failure counters and single steps.

use super::{SqliteStore, later};
use crate::model::{FlowStep, Page, SignInSession, ThrottleKind, User};
use crate::repo::{Events, SignIns};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{SignInSessionId, UserId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::SecretHash;

impl SignIns for SqliteStore {
    fn create_sign_in(
        &self,
        session: SignInSession,
        id_hash: SecretHash,
        most: u32,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (session, id_hash, most, events, now);
        later("SignIns::create_sign_in")
    }
    fn sign_in(&self, id_hash: SecretHash) -> BoxFuture<'_, Result<Option<(SignInSession, User)>>> {
        let _ = (id_hash,);
        later("SignIns::sign_in")
    }
    fn touch_sign_in(
        &self,
        id: SignInSessionId,
        last_active_at: Timestamp,
        expires_at: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (id, last_active_at, expires_at);
        later("SignIns::touch_sign_in")
    }
    fn end_sign_in(
        &self,
        user: UserId,
        id: SignInSessionId,
        reason: String,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        let _ = (user, id, reason, events, now);
        later("SignIns::end_sign_in")
    }
    fn end_sign_ins(
        &self,
        user: UserId,
        reason: String,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u32>> {
        let _ = (user, reason, events, now);
        later("SignIns::end_sign_ins")
    }
    fn sign_ins(
        &self,
        user: UserId,
        now: Timestamp,
        page: Page<SignInSessionId>,
    ) -> BoxFuture<'_, Result<Vec<SignInSession>>> {
        let _ = (user, now, page);
        later("SignIns::sign_ins")
    }
    fn failures(
        &self,
        kind: ThrottleKind,
        subject: String,
    ) -> BoxFuture<'_, Result<Vec<Timestamp>>> {
        let _ = (kind, subject);
        later("SignIns::failures")
    }
    fn add_failure(
        &self,
        kind: ThrottleKind,
        subject: String,
        at: Timestamp,
        keep_from: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<Timestamp>>> {
        let _ = (kind, subject, at, keep_from);
        later("SignIns::add_failure")
    }
    fn clear_failures(&self, kind: ThrottleKind, subject: String) -> BoxFuture<'_, Result<()>> {
        let _ = (kind, subject);
        later("SignIns::clear_failures")
    }
    fn create_step(&self, step: FlowStep) -> BoxFuture<'_, Result<()>> {
        let _ = (step,);
        later("SignIns::create_step")
    }
    fn step(&self, id_hash: SecretHash) -> BoxFuture<'_, Result<Option<FlowStep>>> {
        let _ = (id_hash,);
        later("SignIns::step")
    }
    fn use_step(
        &self,
        id_hash: SecretHash,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<FlowStep>>> {
        let _ = (id_hash, now);
        later("SignIns::use_step")
    }
    fn note_step(
        &self,
        id_hash: SecretHash,
        values: serde_json::Value,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (id_hash, values);
        later("SignIns::note_step")
    }
}
