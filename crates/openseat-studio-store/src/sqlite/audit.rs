//! The audit log.

use super::{SqliteStore, db, finish};
use crate::model::{AuditFilter, Page};
use crate::repo::{Audit, Events, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::AuditEventId;
use openseat_studio_types::launcher::BoxFuture;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnection, SqliteRow};
use sqlx::{QueryBuilder, Row, Sqlite};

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
        Box::pin(async move {
            let mut query =
                QueryBuilder::new(format!("SELECT {COLUMNS} FROM audit_events WHERE 1"));
            matching(&mut query, &filter)?;
            let (after, order) = if filter.ascending {
                (" AND seq > ", " ORDER BY seq LIMIT ")
            } else {
                (" AND seq < ", " ORDER BY seq DESC LIMIT ")
            };
            if let Some(seq) = page.after {
                query.push(after).push_bind(seq);
            }
            query.push(order).push_bind(i64::from(page.limit));
            let rows = query.build().fetch_all(&self.readers).await.map_err(db)?;
            rows.iter().map(event).collect()
        })
    }
    fn audit_event(&self, id: AuditEventId) -> BoxFuture<'_, Result<Option<AuditEvent>>> {
        Box::pin(async move {
            let row = QueryBuilder::new(format!("SELECT {COLUMNS} FROM audit_events WHERE id = "))
                .push_bind(id.to_string())
                .build()
                .fetch_optional(&self.readers)
                .await
                .map_err(db)?;
            row.as_ref().map(event).transpose()
        })
    }
    fn count_audit_events(&self, filter: AuditFilter) -> BoxFuture<'_, Result<(i64, i64)>> {
        Box::pin(async move {
            // One statement, so both numbers are of one moment.
            let mut query = QueryBuilder::new(
                "SELECT count(*), (SELECT last_seq FROM audit_seq) FROM audit_events WHERE 1",
            );
            matching(&mut query, &filter)?;
            query
                .build_query_as()
                .fetch_one(&self.readers)
                .await
                .map_err(db)
        })
    }
}

const COLUMNS: &str = "id, seq, created_at, kind, actor_kind, actor_id, subject_kind, subject_id, \
     outcome, reason, request_id, source_addr, detail";

/// Adds the conditions of a filter. They hold together.
fn matching(query: &mut QueryBuilder<Sqlite>, filter: &AuditFilter) -> Result<()> {
    if !filter.kinds.is_empty() {
        query.push(" AND kind IN (");
        let mut kinds = query.separated(", ");
        for kind in &filter.kinds {
            kinds.push_bind(kind.as_str());
        }
        query.push(")");
    }
    let texts = [
        (" AND actor_id = ", filter.actor.map(|id| id.to_string())),
        (
            " AND subject_kind = ",
            filter.subject_kind.as_ref().map(word).transpose()?,
        ),
        (" AND subject_id = ", filter.subject.clone()),
        (
            " AND outcome = ",
            filter.outcome.as_ref().map(word).transpose()?,
        ),
        (" AND reason = ", filter.reason.clone()),
    ];
    for (column, value) in texts {
        if let Some(value) = value {
            query.push(column).push_bind(value);
        }
    }
    let numbers = [
        (" AND created_at >= ", filter.since.map(Timestamp::millis)),
        (" AND created_at < ", filter.until.map(Timestamp::millis)),
        (" AND seq >= ", filter.seq_from),
        (" AND seq <= ", filter.seq_to),
    ];
    for (column, value) in numbers {
        if let Some(value) = value {
            query.push(column).push_bind(value);
        }
    }
    Ok(())
}

/// An event from its row. The types read their own words, so a word that no
/// type has is an error.
fn event(row: &SqliteRow) -> Result<AuditEvent> {
    let text = |name: &str| row.try_get::<Option<String>, _>(name).map_err(db);
    let number = |name: &str| row.try_get::<i64, _>(name).map_err(db);
    let detail: Value =
        serde_json::from_str(&text("detail")?.unwrap_or_default()).map_err(unavailable)?;
    serde_json::from_value(json!({
        "id": text("id")?,
        "seq": number("seq")?,
        "created_at": Timestamp::from_millis(number("created_at")?),
        "kind": text("kind")?,
        "actor": { "kind": text("actor_kind")?, "id": text("actor_id")? },
        "subject": { "kind": text("subject_kind")?, "id": text("subject_id")? },
        "outcome": text("outcome")?,
        "reason": text("reason")?,
        "request_id": text("request_id")?,
        "source_addr": text("source_addr")?,
        "detail": detail,
    }))
    .map_err(unavailable)
}
