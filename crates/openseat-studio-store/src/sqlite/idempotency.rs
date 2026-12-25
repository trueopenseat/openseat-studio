//! Kept answers.

use super::{SqliteStore, db};
use crate::model::KeptAnswer;
use crate::repo::{Idempotency, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::UserId;
use openseat_studio_types::launcher::BoxFuture;
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;

/// Keeps an answer. `false` where one stands for the key and has not
/// expired: the first answer stands (API-03).
pub(super) async fn keep(
    tx: &mut SqliteConnection,
    kept: &KeptAnswer,
    now: Timestamp,
) -> Result<bool> {
    let done = sqlx::query(
        "INSERT INTO idempotency_keys (principal_id, operation, key, request_digest, answer,
             expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (principal_id, operation, key) DO UPDATE SET
             request_digest = excluded.request_digest, answer = excluded.answer,
             expires_at = excluded.expires_at
         WHERE idempotency_keys.expires_at <= ?7",
    )
    .bind(kept.principal.to_string())
    .bind(&kept.operation)
    .bind(&kept.key)
    .bind(&kept.request_digest)
    .bind(serde_json::to_string(&kept.answer).map_err(unavailable)?)
    .bind(kept.expires_at.millis())
    .bind(now.millis())
    .execute(tx)
    .await
    .map_err(db)?;
    Ok(done.rows_affected() == 1)
}

impl Idempotency for SqliteStore {
    fn kept_answer(
        &self,
        principal: UserId,
        operation: String,
        key: String,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<KeptAnswer>>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT request_digest, answer, expires_at FROM idempotency_keys
                 WHERE principal_id = ? AND operation = ? AND key = ? AND expires_at > ?",
            )
            .bind(principal.to_string())
            .bind(&operation)
            .bind(&key)
            .bind(now.millis())
            .fetch_optional(&self.readers)
            .await
            .map_err(db)?;
            row.map(|row| {
                let answer: &str = row.try_get("answer").map_err(db)?;
                Ok(KeptAnswer {
                    principal,
                    operation,
                    key,
                    request_digest: row.try_get("request_digest").map_err(db)?,
                    answer: serde_json::from_str(answer).map_err(unavailable)?,
                    expires_at: Timestamp::from_millis(row.try_get("expires_at").map_err(db)?),
                })
            })
            .transpose()
        })
    }

    fn keep_answer(&self, kept: KeptAnswer, now: Timestamp) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let done = keep(&mut tx, &kept, now).await?;
            tx.commit().await.map_err(db)?;
            Ok(done)
        })
    }
}
