//! The installation and its lease.

use super::{MIGRATIONS, SqliteStore, db};
use crate::model::{Lease, Retention, StoreFacts};
use crate::repo::{Installation, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{InstallationId, InstanceId};
use openseat_studio_types::launcher::BoxFuture;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn lease(row: &SqliteRow) -> Result<Lease> {
    let time = |name: &str| row.try_get(name).map(Timestamp::from_millis).map_err(db);
    Ok(Lease {
        holder: InstanceId::parse(row.try_get("holder").map_err(db)?).map_err(unavailable)?,
        epoch: row.try_get("epoch").map_err(db)?,
        acquired_at: time("acquired_at")?,
        expires_at: time("expires_at")?,
    })
}

impl Installation for SqliteStore {
    fn installation_id(&self) -> BoxFuture<'_, Result<InstallationId>> {
        Box::pin(std::future::ready(Ok(self.installation)))
    }

    fn facts(&self) -> BoxFuture<'_, Result<StoreFacts>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT v.version, v.min_binary_version, m.drain_opened_at
                 FROM schema_version v CROSS JOIN meta m",
            )
            .fetch_one(&self.readers)
            .await
            .map_err(db)?;
            let held = sqlx::query("SELECT holder, epoch, acquired_at, expires_at FROM leases")
                .fetch_optional(&self.readers)
                .await
                .map_err(db)?;
            let drain: Option<i64> = row.try_get("drain_opened_at").map_err(db)?;
            Ok(StoreFacts {
                schema_version: row.try_get("version").map_err(db)?,
                binary_schema_version: MIGRATIONS.last().map_or(0, |m| m.version),
                min_binary_version: row.try_get("min_binary_version").map_err(db)?,
                lease: held.as_ref().map(lease).transpose()?,
                drain_opened_at: drain.map(Timestamp::from_millis),
            })
        })
    }

    fn take_lease(
        &self,
        holder: InstanceId,
        ttl: Duration,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<Lease>>> {
        Box::pin(async move {
            let row = sqlx::query(
                "INSERT INTO leases (name, holder, epoch, acquired_at, expires_at)
                 VALUES ('active_instance', ?1, 1, ?2, ?3)
                 ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, epoch = leases.epoch + 1,
                     acquired_at = excluded.acquired_at, expires_at = excluded.expires_at
                 WHERE leases.expires_at <= ?2
                 RETURNING holder, epoch, acquired_at, expires_at",
            )
            .bind(holder.to_string())
            .bind(now.millis())
            .bind(now.plus(ttl).millis())
            .fetch_optional(&self.writer)
            .await
            .map_err(db)?;
            self.taken(row.as_ref())
        })
    }

    fn take_still_lease(
        &self,
        seen: Lease,
        holder: InstanceId,
        ttl: Duration,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<Lease>>> {
        Box::pin(async move {
            let row = sqlx::query(
                "UPDATE leases SET holder = ?, epoch = epoch + 1, acquired_at = ?, expires_at = ?
                 WHERE holder = ? AND epoch = ? AND expires_at = ?
                 RETURNING holder, epoch, acquired_at, expires_at",
            )
            .bind(holder.to_string())
            .bind(now.millis())
            .bind(now.plus(ttl).millis())
            .bind(seen.holder.to_string())
            .bind(seen.epoch)
            .bind(seen.expires_at.millis())
            .fetch_optional(&self.writer)
            .await
            .map_err(db)?;
            self.taken(row.as_ref())
        })
    }

    fn renew_lease(
        &self,
        lease: Lease,
        ttl: Duration,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        self.set_lease_end(lease, now.plus(ttl))
    }

    fn release_lease(&self, lease: Lease, now: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.set_lease_end(lease, now).await.map(|_| ()) })
    }

    fn clean_up(
        &self,
        retention: Retention,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<(String, u64)>>> {
        Box::pin(self.run_cleanup(retention, now))
    }
}

impl SqliteStore {
    /// Notes the epoch of a lease that this store has just taken.
    fn taken(&self, row: Option<&SqliteRow>) -> Result<Option<Lease>> {
        let taken = row.map(lease).transpose()?;
        if let Some(taken) = &taken {
            self.epoch.store(taken.epoch, Ordering::SeqCst);
        }
        Ok(taken)
    }

    fn set_lease_end(&self, lease: Lease, end: Timestamp) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let done =
                sqlx::query("UPDATE leases SET expires_at = ? WHERE holder = ? AND epoch = ?")
                    .bind(end.millis())
                    .bind(lease.holder.to_string())
                    .bind(lease.epoch)
                    .execute(&self.writer)
                    .await
                    .map_err(db)?;
            Ok(done.rows_affected() == 1)
        })
    }
}
