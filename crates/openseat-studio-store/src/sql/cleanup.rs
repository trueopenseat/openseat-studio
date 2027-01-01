//! The cleanup of every table (DATA-06), in small transactions, so that it
//! never holds the one writer for long.

use super::users::{json, to_json};
use super::{Engine, audit, db, dialect, finish};
use crate::model::{HomeCleanup, Retention};
use crate::repo::Events;
use crate::watch::Told;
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
    (SELECT seq FROM audit_events WHERE created_at < $1 ORDER BY seq LIMIT $2)";

/// The tables with one statement each. `?1` is the time and `?2` the batch.
fn plain(retention: &Retention, now: Timestamp) -> [(&'static str, Timestamp, &'static str); 9] {
    [
        (
            "sign_in_sessions",
            now.minus(retention.sign_in_session),
            "DELETE FROM sign_in_sessions WHERE id IN
             (SELECT id FROM sign_in_sessions WHERE ended_at <= $1 LIMIT $2)",
        ),
        (
            "api_tokens",
            now.minus(retention.token),
            "DELETE FROM api_tokens WHERE id IN
             (SELECT id FROM api_tokens
              WHERE expires_at <= $1 OR revoked_at <= $1 LIMIT $2)",
        ),
        (
            "device_grants",
            now,
            "DELETE FROM device_grants WHERE id IN
             (SELECT id FROM device_grants WHERE expires_at <= $1 LIMIT $2)",
        ),
        (
            "content_cookies",
            now,
            "DELETE FROM content_cookies WHERE id_hash IN
             (SELECT id_hash FROM content_cookies WHERE expires_at <= $1 LIMIT $2)",
        ),
        (
            "public_link_cookies",
            now.minus(LINK_AFTER),
            "DELETE FROM public_link_cookies WHERE id_hash IN
             (SELECT id_hash FROM public_link_cookies WHERE expires_at <= $1 LIMIT $2)",
        ),
        (
            "idempotency_keys",
            now,
            "DELETE FROM idempotency_keys WHERE (principal_id, operation, key) IN
             (SELECT principal_id, operation, key FROM idempotency_keys WHERE expires_at <= $1 LIMIT $2)",
        ),
        (
            "flow_steps",
            now.minus(STEP_AFTER),
            "DELETE FROM flow_steps WHERE id_hash IN
             (SELECT id_hash FROM flow_steps WHERE expires_at <= $1 LIMIT $2)",
        ),
        (
            "sign_in_throttle",
            now.minus(THROTTLE_MEMORY),
            dialect::OLD_COUNTERS,
        ),
        (
            "home_cleanups_overdue",
            now,
            "UPDATE deleted_users SET home_cleanup_state = 'deadline_passed' WHERE user_id IN
             (SELECT user_id FROM deleted_users
              WHERE home_cleanup_state = 'pending' AND home_cleanup_deadline <= $1 LIMIT $2)",
        ),
    ]
}

impl Engine {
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
        let names = now.minus(retention.deleted_user_name);
        done.push(("deleted_users", self.forget_deleted(names).await?));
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

    /// Erases the names of users who were deleted long ago, with the names of
    /// the accounts in their cleanup entries.
    async fn forget_deleted(&self, before: Timestamp) -> Result<u64> {
        let mut all = 0;
        loop {
            let mut tx = self.begin_under_lease().await?;
            let rows = sqlx::query(
                "SELECT user_id, home_cleanup FROM deleted_users
                 WHERE name IS NOT NULL AND deleted_at <= $1 LIMIT $2",
            )
            .bind(before.millis())
            .bind(BATCH)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            for row in &rows {
                let mut entries: Vec<HomeCleanup> = json(row, "home_cleanup")?;
                for entry in &mut entries {
                    entry.name = None;
                }
                sqlx::query(
                    "UPDATE deleted_users SET name = NULL, home_cleanup = $1 WHERE user_id = $2",
                )
                .bind(to_json(&entries)?)
                .bind(row.try_get::<&str, _>("user_id").map_err(db)?)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
            tx.commit().await.map_err(db)?;
            all += rows.len() as u64;
            if rows.len() < BATCH.unsigned_abs() as usize {
                return Ok(all);
            }
        }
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
                "UPDATE sign_in_sessions SET ended_at = $1,
                     end_reason = CASE WHEN created_at <= $2 THEN 'absolute' ELSE 'idle' END
                 WHERE id IN (SELECT id FROM sign_in_sessions
                     WHERE ended_at IS NULL AND expires_at <= $1 LIMIT $3)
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
                "SELECT id FROM sessions WHERE state = 'deleted' AND state_changed_at <= $1 LIMIT 50",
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
                    "DELETE FROM session_objects WHERE session_id = $1",
                    "DELETE FROM session_events WHERE session_id = $1",
                    "DELETE FROM agent_credentials WHERE session_id = $1",
                    "DELETE FROM content_cookies WHERE session_id = $1",
                    "DELETE FROM public_link_cookies WHERE session_id = $1",
                    "DELETE FROM port_grants WHERE session_id = $1",
                    "DELETE FROM session_startup_log WHERE session_id = $1",
                    "DELETE FROM sessions WHERE id = $1",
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
        let events = record(rows);
        let told = Told::of(&events);
        audit::append(&mut tx, events, now).await?;
        sqlx::query("UPDATE audit_seq SET cleanup = 0")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        told.written();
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
                .audit_batch(dialect::FORGET_NAMES, before, |_| Vec::new(), before)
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
