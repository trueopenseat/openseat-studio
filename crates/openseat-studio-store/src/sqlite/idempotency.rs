//! Kept answers.

use super::{SqliteStore, later};
use crate::model::KeptAnswer;
use crate::repo::Idempotency;
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::UserId;
use openseat_studio_types::launcher::BoxFuture;

impl Idempotency for SqliteStore {
    fn kept_answer(
        &self,
        principal: UserId,
        operation: String,
        key: String,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<KeptAnswer>>> {
        let _ = (principal, operation, key, now);
        later("Idempotency::kept_answer")
    }
    fn keep_answer(&self, kept: KeptAnswer) -> BoxFuture<'_, Result<()>> {
        let _ = (kept,);
        later("Idempotency::keep_answer")
    }
}
