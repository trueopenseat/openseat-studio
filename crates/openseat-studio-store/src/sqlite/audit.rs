//! The audit log.

use super::{SqliteStore, db, finish, later};
use crate::model::{AuditFilter, Page};
use crate::repo::{Audit, Events, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::AuditEventId;
use openseat_studio_types::launcher::BoxFuture;
use serde::Serialize;
use sqlx::sqlite::SqliteConnection;

/// The word of a value that JSON writes as a text.
fn word<T: Serialize>(value: &T) -> Result<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => Ok(word),
        _ => Err(unavailable("a stored word is not a text")),
    }
}

/// Numbers the events and writes them. It is the last statement of a
/// transaction (DATA-02, `audit_seq`).
pub(super) async fn append(
    tx: &mut SqliteConnection,
    events: Events,
    now: Timestamp,
) -> Result<()> {
    let count = i64::try_from(events.len()).map_err(unavailable)?;
    if count == 0 {
        return Ok(());
    }
    let last: i64 =
        sqlx::query_scalar("UPDATE audit_seq SET last_seq = last_seq + ? RETURNING last_seq")
            .bind(count)
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
    for (event, seq) in events.into_iter().zip(last - count + 1..) {
        sqlx::query(
            "INSERT INTO audit_events (id, seq, created_at, kind, actor_kind, actor_id, subject_kind,
                 subject_id, outcome, reason, request_id, source_addr, detail)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(AuditEventId::new().to_string())
        .bind(seq)
        .bind(now.millis())
        .bind(event.kind.as_str())
        .bind(word(&event.actor.kind)?)
        .bind(event.actor.id.map(|id| id.to_string()))
        .bind(word(&event.kind.subject())?)
        .bind(event.subject)
        .bind(word(&event.outcome)?)
        .bind(event.reason)
        .bind(event.request_id.map(|id| id.to_string()))
        .bind(event.source_addr)
        .bind(serde_json::to_string(&event.detail).map_err(unavailable)?)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }
    Ok(())
}

impl Audit for SqliteStore {
    fn record(&self, events: Events, now: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { finish(self.begin().await?, events, now).await })
    }
    fn audit_events(
        &self,
        filter: AuditFilter,
        page: Page<i64>,
    ) -> BoxFuture<'_, Result<Vec<AuditEvent>>> {
        let _ = (filter, page);
        later("Audit::audit_events")
    }
    fn audit_event(&self, id: AuditEventId) -> BoxFuture<'_, Result<Option<AuditEvent>>> {
        let _ = id;
        later("Audit::audit_event")
    }
}
