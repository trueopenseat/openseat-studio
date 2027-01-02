//! What a backup and an upgrade ask of the store (OPS-03, OPS-04).
//!
//! `upgrade prepare` runs on the store of the release before, so nothing here
//! but the check of a start reads a column that DATA-03 does not keep.

use super::migrations::{MIGRATIONS, Migration, version};
use super::{Connection, Engine, db, finish};
use crate::backup::BackupRecord;
use crate::model::Undrained;
use crate::repo::{Events, Upkeep, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::launcher::BoxFuture;
use sqlx::Row;

/// Refuses a new start while the Studio is drained for an upgrade. It stands
/// in the transaction of the start, so that none slips in beside the drain.
pub(super) async fn not_draining(tx: &mut Connection) -> Result<()> {
    let open: Option<i64> = sqlx::query_scalar("SELECT drain_opened_at FROM meta")
        .fetch_one(tx)
        .await
        .map_err(db)?;
    match open {
        None => Ok(()),
        Some(_) => Err(Error::of(ErrorCode::SessionDraining)),
    }
}

/// The oldest program that may serve a store once these steps were applied.
pub(super) fn oldest_after(steps: &[Migration], found: i64, oldest: String) -> String {
    let later = steps.iter().filter(|step| step.version > found);
    let raised = later.filter_map(|step| step.min_binary_version).next_back();
    raised.map_or(oldest, str::to_owned)
}

impl Engine {
    /// Notes which program serves the store from now on. Another one than
    /// before ends the drain that made room for it (DL-287).
    pub(super) async fn serve_by(&self, program: &str, now: Timestamp) -> Result<()> {
        let mut tx = self.begin().await?;
        let row = sqlx::query("SELECT serving_version, drain_opened_at FROM meta")
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        if row.try_get::<&str, _>("serving_version").map_err(db)? == program {
            return Ok(());
        }
        let drain: Option<i64> = row.try_get("drain_opened_at").map_err(db)?;
        sqlx::query("UPDATE meta SET serving_version = $1, drain_opened_at = NULL")
            .bind(program)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let events = drain.map(|_| {
            NewAuditEvent::new(AuditKind::UpgradePrepared, Actor::SYSTEM, Outcome::Success)
                .because("drain_closed")
                .with("session_survival", "drain_and_stop")
        });
        finish(tx, events.into_iter().collect(), now).await
    }

    async fn set_drain(&self, at: Option<i64>, events: Events, now: Timestamp) -> Result<bool> {
        let mut tx = self.begin().await?;
        let done = sqlx::query(
            "UPDATE meta SET drain_opened_at = $1
             WHERE (drain_opened_at IS NULL) = (CAST($2 AS BIGINT) = 1)",
        )
        .bind(at)
        .bind(i64::from(at.is_some()))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        finish(tx, events, now).await?;
        Ok(true)
    }
}

impl Upkeep for Engine {
    fn last_backup(&self) -> BoxFuture<'_, Result<Option<BackupRecord>>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT directory, created_at, store_kind, schema_version, manifest_checksum
                 FROM backups",
            )
            .fetch_optional(&self.readers())
            .await
            .map_err(db)?;
            let read = |row: super::Record| -> sqlx::Result<BackupRecord> {
                Ok(BackupRecord {
                    directory: row.try_get::<String, _>("directory")?.into(),
                    created_at: Timestamp::from_millis(row.try_get("created_at")?),
                    store_kind: row.try_get("store_kind")?,
                    schema_version: row.try_get("schema_version")?,
                    manifest_checksum: row.try_get("manifest_checksum")?,
                })
            };
            row.map(read).transpose().map_err(db)
        })
    }

    fn record_backup(
        &self,
        backup: BackupRecord,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let directory = backup.directory.to_str().map(str::to_owned);
            let directory = directory.ok_or_else(|| {
                Error::new(
                    ErrorCode::BackupInvalid,
                    "The name of the directory is not text, so it cannot be recorded.",
                )
            })?;
            let mut tx = self.begin().await?;
            sqlx::query(
                "INSERT INTO backups (one, directory, created_at, store_kind, schema_version,
                     manifest_checksum)
                 VALUES (1, $1, $2, $3, $4, $5)
                 ON CONFLICT (one) DO UPDATE SET directory = excluded.directory,
                     created_at = excluded.created_at, store_kind = excluded.store_kind,
                     schema_version = excluded.schema_version,
                     manifest_checksum = excluded.manifest_checksum",
            )
            .bind(directory)
            .bind(backup.created_at.millis())
            .bind(backup.store_kind)
            .bind(backup.schema_version)
            .bind(backup.manifest_checksum)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            finish(tx, events, now).await
        })
    }

    fn serving_version(&self) -> BoxFuture<'_, Result<String>> {
        Box::pin(async move {
            sqlx::query_scalar("SELECT serving_version FROM meta")
                .fetch_one(&self.readers())
                .await
                .map_err(db)
        })
    }

    fn rolls_back(&self) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let facts = self.read_facts().await?;
            let oldest = oldest_after(MIGRATIONS, facts.schema_version, facts.min_binary_version);
            Ok(version(&self.serving_version().await?) >= version(&oldest))
        })
    }

    fn open_drain(&self, events: Events, now: Timestamp) -> BoxFuture<'_, Result<bool>> {
        Box::pin(self.set_drain(Some(now.millis()), events, now))
    }

    fn close_drain(&self, events: Events, now: Timestamp) -> BoxFuture<'_, Result<bool>> {
        Box::pin(self.set_drain(None, events, now))
    }

    fn undrained(&self) -> BoxFuture<'_, Result<Vec<Undrained>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT s.id, s.owner_id, s.backend, s.state, u.name FROM sessions s
                 LEFT JOIN users u ON u.id = s.owner_id
                 WHERE s.state IN ('pending', 'starting', 'running', 'stopping', 'deleting')
                     OR (s.state <> 'deleted' AND EXISTS (SELECT 1 FROM session_objects o
                         WHERE o.session_id = s.id AND o.status NOT IN ('removed', 'stale')))
                 ORDER BY s.id",
            )
            .fetch_all(&self.readers())
            .await
            .map_err(db)?;
            let read = |row: &super::Record| -> sqlx::Result<Undrained> {
                Ok(Undrained {
                    session: row.try_get("id")?,
                    owner_id: row.try_get("owner_id")?,
                    owner: row.try_get("name")?,
                    backend: row.try_get("backend")?,
                    state: row.try_get("state")?,
                })
            };
            rows.iter()
                .map(read)
                .collect::<sqlx::Result<_>>()
                .map_err(unavailable)
        })
    }
}

#[cfg(test)]
#[path = "upkeep_tests.rs"]
mod tests;
