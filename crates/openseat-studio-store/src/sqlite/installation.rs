//! The installation and its lease.

use super::migrations::PROGRAM;
use super::{SqliteStore, db};
use crate::model::{Lease, Retention, StoreFacts};
use crate::repo::Installation;
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{InstallationId, InstanceId};
use openseat_studio_types::launcher::BoxFuture;
use std::time::Duration;

impl Installation for SqliteStore {
    fn installation_id(&self) -> BoxFuture<'_, Result<InstallationId>> {
        Box::pin(std::future::ready(Ok(self.installation)))
    }

    fn facts(&self) -> BoxFuture<'_, Result<StoreFacts>> {
        Box::pin(self.read_facts())
    }

    /// The open brought the schema here: no other process has the file.
    fn prepare(&self, now: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.serve_by(PROGRAM, now))
    }

    fn key_fingerprint(&self) -> BoxFuture<'_, Result<Option<String>>> {
        Box::pin(self.read_key_fingerprint())
    }

    fn replace_key_fingerprint(
        &self,
        old: Option<String>,
        new: String,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(self.write_key_fingerprint(old, new))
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
                 WHERE leases.expires_at <= ?2 OR leases.holder = excluded.holder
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

    fn lease_refused(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.refused.notified().await;
            Ok(())
        })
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
