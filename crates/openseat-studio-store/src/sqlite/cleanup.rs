//! The cleanup of every table (DATA-06), in small transactions, so that it
//! never holds the one writer for long.

use super::{SqliteStore, audit, db, finish};
use crate::model::Retention;
use crate::repo::Events;
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::Result;
use sqlx::Row;
use std::time::Duration;

/// The most rows of one transaction.
const BATCH: i64 = 1000;

/// How long a used step is still counted after its expiry.
const STEP_AFTER: Duration = Duration::from_secs(600);

/// How long a visitor of a public link is still told that it has expired. The
/// browser keeps its cookie for as long (LINK-02).
const LINK_AFTER: Duration = Duration::from_secs(24 * 3600);

/// The longest memory of a counter of failed sign-ins (SIGN-11).
const THROTTLE_MEMORY: Duration = Duration::from_secs(3600);

const AUDIT_OLD: &str = "DELETE FROM audit_events WHERE seq IN
    (SELECT seq FROM audit_events WHERE created_at < ?1 ORDER BY seq LIMIT ?2)";

/// The names of people in events (DATA-05), with the kinds that hold them.
const AUDIT_NAMES: &str = "UPDATE audit_events
    SET detail = json_replace(detail, '$.name', NULL, '$.account_key', NULL, '$.ssh_user', NULL)
    WHERE seq IN (SELECT seq FROM audit_events
        WHERE created_at < ?1
          AND kind IN ('identity.pinned', 'identity.pin_cleared', 'sign_in_session.created',
                       'ssh.connected', 'ssh.refused')
          AND COALESCE(json_extract(detail, '$.name'), json_extract(detail, '$.account_key'),
                       json_extract(detail, '$.ssh_user')) IS NOT NULL
        LIMIT ?2)";

/// The tables with one statement each. `?1` is the time and `?2` the batch.
fn plain(retention: &Retention, now: Timestamp) -> [(&'static str, Timestamp, &'static str); 9] {
    [
        (
            "sign_in_sessions",
            now.minus(retention.sign_in_session),
            "DELETE FROM sign_in_sessions WHERE rowid IN
             (SELECT rowid FROM sign_in_sessions WHERE ended_at <= ?1 LIMIT ?2)",
        ),
        (
            "api_tokens",
            now.minus(retention.token),
            "DELETE FROM api_tokens WHERE rowid IN
             (SELECT rowid FROM api_tokens
              WHERE MIN(expires_at, COALESCE(revoked_at, expires_at)) <= ?1 LIMIT ?2)",
        ),
        (
            "device_grants",
            now,
            "DELETE FROM device_grants WHERE rowid IN
             (SELECT rowid FROM device_grants WHERE expires_at <= ?1 LIMIT ?2)",
        ),
        (
            "content_cookies",
            now,
            "DELETE FROM content_cookies WHERE rowid IN
             (SELECT rowid FROM content_cookies WHERE expires_at <= ?1 LIMIT ?2)",
        ),
        (
            "public_link_cookies",
            now.minus(LINK_AFTER),
            "DELETE FROM public_link_cookies WHERE rowid IN
             (SELECT rowid FROM public_link_cookies WHERE expires_at <= ?1 LIMIT ?2)",
        ),
        (
            "idempotency_keys",
            now,
            "DELETE FROM idempotency_keys WHERE rowid IN
             (SELECT rowid FROM idempotency_keys WHERE expires_at <= ?1 LIMIT ?2)",
        ),
        (
            "flow_steps",
            now.minus(STEP_AFTER),
            "DELETE FROM flow_steps WHERE rowid IN
             (SELECT rowid FROM flow_steps WHERE expires_at <= ?1 LIMIT ?2)",
        ),
        (
            "sign_in_throttle",
            now.minus(THROTTLE_MEMORY),
            "DELETE FROM sign_in_throttle WHERE rowid IN
             (SELECT rowid FROM sign_in_throttle
              WHERE COALESCE((SELECT MAX(value) FROM json_each(failures)), 0) <= ?1 LIMIT ?2)",
        ),
        (
            "deleted_users",
            now.minus(retention.deleted_user_name),
            "UPDATE deleted_users SET name = NULL WHERE rowid IN
             (SELECT rowid FROM deleted_users
              WHERE name IS NOT NULL AND deleted_at <= ?1 LIMIT ?2)",
        ),
    ]
}

impl SqliteStore {
    /// Every step is one that a crash may cut short: the next run goes on.
    pub(super) async fn run_cleanup(
        &self,
        retention: Retention,
        now: Timestamp,
    ) -> Result<Vec<(String, u64)>> {
        let mut done = vec![(
            "sign_in_sessions_ended",
            self.end_sign_ins(&retention, now).await?,
        )];
        for (table, before, sql) in plain(&retention, now) {
            done.push((table, self.in_batches(sql, before).await?));
        }
        let gone = now.minus(retention.session_tombstone);
        done.push(("sessions", self.delete_tombstones(gone).await?));
        if let Some(keep) = retention.audit {
            let purged = match self.purge_audit(now.minus(keep), now).await {
                Ok(purged) => purged,
                Err(error) => {
                    let failed =
                        NewAuditEvent::new(AuditKind::AuditPurged, Actor::SYSTEM, Outcome::Failed)
                            .because(error.code)
                            .with("purged_before", now.minus(keep).to_string());
                    // The first failure is the one that the caller reads.
                    if let Err(second) = self.write_events(vec![failed], now).await {
                        tracing::error!(%second, "a failed purge could not be recorded");
                    }
                    return Err(error);
                }
            };
            done.push(("audit_events", purged));
            let names = now.minus(retention.deleted_user_name);
            done.push(("audit_names", self.forget_names(names).await?));
        }
        Ok(done
            .into_iter()
            .filter(|(_, rows)| *rows > 0)
            .map(|(table, rows)| (table.to_owned(), rows))
            .collect())
    }

    async fn write_events(&self, events: Events, now: Timestamp) -> Result<()> {
        finish(self.begin_under_lease().await?, events, now).await
    }

    async fn in_batches(&self, sql: &'static str, before: Timestamp) -> Result<u64> {
        let mut all = 0;
        loop {
            let mut tx = self.begin_under_lease().await?;
            let rows = sqlx::query(sql)
                .bind(before.millis())
                .bind(BATCH)
                .execute(&mut *tx)
                .await
                .map_err(db)?
                .rows_affected();
            tx.commit().await.map_err(db)?;
            all += rows;
            if rows < BATCH.unsigned_abs() {
                return Ok(all);
            }
        }
    }

    /// Ends the sign-in sessions whose limit has passed (SIGN-08).
    async fn end_sign_ins(&self, retention: &Retention, now: Timestamp) -> Result<u64> {
        let mut all = 0;
        loop {
            let mut tx = self.begin_under_lease().await?;
            let rows = sqlx::query(
                "UPDATE sign_in_sessions SET ended_at = ?1,
                     end_reason = CASE WHEN created_at <= ?2 THEN 'absolute' ELSE 'idle' END
                 WHERE rowid IN (SELECT rowid FROM sign_in_sessions
                     WHERE ended_at IS NULL AND expires_at <= ?1 LIMIT ?3)
                 RETURNING id, end_reason",
            )
            .bind(now.millis())
            .bind(now.minus(retention.session_max).millis())
            .bind(BATCH)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            let mut events = Vec::with_capacity(rows.len());
            for row in &rows {
                let id: &str = row.try_get("id").map_err(db)?;
                let reason: &str = row.try_get("end_reason").map_err(db)?;
                events.push(
                    NewAuditEvent::new(
                        AuditKind::SignInSessionEnded,
                        Actor::SYSTEM,
                        Outcome::Success,
                    )
                    .about(id)
                    .because(reason),
                );
            }
            finish(tx, events, now).await?;
            all += rows.len() as u64;
            if rows.len() < BATCH.unsigned_abs() as usize {
                return Ok(all);
            }
        }
    }

    /// Deletes the records of sessions that were deleted long ago, each with
    /// every row that names it.
    async fn delete_tombstones(&self, before: Timestamp) -> Result<u64> {
        let mut all = 0;
        loop {
            let mut tx = self.begin_under_lease().await?;
            // One session has several rows in the other tables.
            let ids: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM sessions WHERE state = 'deleted' AND state_changed_at <= ? LIMIT 50",
            )
            .bind(before.millis())
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            if ids.is_empty() {
                return Ok(all);
            }
            for id in &ids {
                for sql in [
                    "DELETE FROM session_objects WHERE session_id = ?",
                    "DELETE FROM session_events WHERE session_id = ?",
                    "DELETE FROM agent_credentials WHERE session_id = ?",
                    "DELETE FROM content_cookies WHERE session_id = ?",
                    "DELETE FROM public_link_cookies WHERE session_id = ?",
                    "DELETE FROM port_grants WHERE session_id = ?",
                    "DELETE FROM session_startup_log WHERE session_id = ?",
                    "DELETE FROM sessions WHERE id = ?",
                ] {
                    sqlx::query(sql)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                }
            }
            tx.commit().await.map_err(db)?;
            all += ids.len() as u64;
        }
    }

    /// One batch of a change of the audit log. The mark that lets the trigger
    /// pass exists inside the transaction only.
    async fn audit_batch(
        &self,
        sql: &'static str,
        before: Timestamp,
        record: impl FnOnce(u64) -> Events,
        now: Timestamp,
    ) -> Result<u64> {
        let mut tx = self.begin_under_lease().await?;
        sqlx::query("UPDATE audit_seq SET cleanup = 1")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let rows = sqlx::query(sql)
            .bind(before.millis())
            .bind(BATCH)
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        audit::append(&mut tx, record(rows), now).await?;
        sqlx::query("UPDATE audit_seq SET cleanup = 0")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(rows)
    }

    /// Deletes old events, the oldest first. Each transaction records what
    /// it removed, so that no crash leaves a gap that nothing explains.
    async fn purge_audit(&self, before: Timestamp, now: Timestamp) -> Result<u64> {
        let mut all = 0;
        loop {
            let record = |rows| {
                if rows == 0 {
                    return Vec::new();
                }
                vec![
                    NewAuditEvent::new(AuditKind::AuditPurged, Actor::SYSTEM, Outcome::Success)
                        .with("purged_before", before.to_string())
                        .with("purged_count", rows),
                ]
            };
            let rows = self.audit_batch(AUDIT_OLD, before, record, now).await?;
            all += rows;
            if rows < BATCH.unsigned_abs() {
                return Ok(all);
            }
        }
    }

    async fn forget_names(&self, before: Timestamp) -> Result<u64> {
        let mut all = 0;
        loop {
            let rows = self
                .audit_batch(AUDIT_NAMES, before, |_| Vec::new(), before)
                .await?;
            all += rows;
            if rows < BATCH.unsigned_abs() {
                return Ok(all);
            }
        }
    }
}

#[cfg(test)]
#[path = "cleanup_tests.rs"]
mod tests;
