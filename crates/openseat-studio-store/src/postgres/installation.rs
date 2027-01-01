//! The installation and its lease. The clock of a lease is the one of the
//! database, which every server has in common (RECN-02).

use super::migrations::{MIGRATIONS, PROGRAM, apply_in, failed, mark_table, own_version};
use super::{PostgresStore, db, may_not_create, migrate, now_ms, restore_stands, restoring};
use crate::model::{Lease, Retention, StoreFacts};
use crate::repo::{Installation, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{InstallationId, InstanceId};
use openseat_studio_types::launcher::BoxFuture;
use sqlx::Executor;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Takes the lease where it is free and no restore stands.
///
/// A server that asks again after an answer was lost finds its own lease. That
/// it may have it is from the Hub, `crates/openseat-store/src/postgres/leases.rs`
/// at 489131b37549fe6f0b7360abc048ff3f370f41a9. The epoch grows here in this
/// case too, so that a run of this server that has ended changes nothing.
const TAKE: &str = concat!(
    "INSERT INTO leases (name, holder, epoch, acquired_at, expires_at)
     SELECT 'active_instance', $1, 1, t.now, t.now + $2 FROM (SELECT ",
    now_ms!(),
    " AS now) t WHERE NOT ",
    restoring!(),
    " ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, epoch = leases.epoch + 1,
         acquired_at = excluded.acquired_at, expires_at = excluded.expires_at
     WHERE leases.expires_at <= excluded.acquired_at OR leases.holder = excluded.holder
     RETURNING holder, epoch, acquired_at, expires_at"
);

const TAKE_STILL: &str = concat!(
    "UPDATE leases SET holder = $1, epoch = epoch + 1, acquired_at = t.now, expires_at = t.now + $2
     FROM (SELECT ",
    now_ms!(),
    " AS now) t
     WHERE holder = $3 AND epoch = $4 AND expires_at = $5 AND NOT ",
    restoring!(),
    " RETURNING holder, epoch, acquired_at, expires_at"
);

const RENEW: &str = concat!(
    "UPDATE leases SET expires_at = ",
    now_ms!(),
    " + $1 WHERE holder = $2 AND epoch = $3"
);

fn millis(ttl: Duration) -> i64 {
    i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX / 4)
}

impl Installation for PostgresStore {
    fn installation_id(&self) -> BoxFuture<'_, Result<InstallationId>> {
        Box::pin(self.installation())
    }

    fn facts(&self) -> BoxFuture<'_, Result<StoreFacts>> {
        Box::pin(self.read_facts())
    }

    fn prepare(&self, now: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            migrate(self, now).await?;
            self.note_version(self.read_facts().await?.schema_version);
            self.serve_by(PROGRAM, now).await
        })
    }

    fn key_fingerprint(&self) -> BoxFuture<'_, Result<Option<String>>> {
        Box::pin(async move {
            if self.found().await?.schema {
                self.read_key_fingerprint().await
            } else {
                Ok(None)
            }
        })
    }

    fn replace_key_fingerprint(
        &self,
        old: Option<String>,
        new: String,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(self.write_key_fingerprint(old, new))
    }

    /// It waits for the change that is under way, so a holder that has lost
    /// the lease has changed nothing after this.
    fn take_lease(
        &self,
        holder: InstanceId,
        ttl: Duration,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<Lease>>> {
        Box::pin(self.lease_step(async move {
            let found = self.found().await?;
            if !found.schema {
                if let Some(marker) = &found.restoring {
                    return Err(restore_stands(marker));
                }
                if self.seen.load(Ordering::SeqCst) != 0 {
                    // This process has served a store here. An empty one in
                    // its place would hide that it is gone.
                    return Err(unavailable("the store is not in the database any more"));
                }
                if !found.may_create {
                    return Err(may_not_create());
                }
                return self.make(holder, ttl, now).await;
            }
            let mut tx = self.begin_change().await?;
            let row = sqlx::query(TAKE)
                .bind(holder.to_string())
                .bind(millis(ttl))
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
            tx.commit().await.map_err(db)?;
            self.taken(row.as_ref())
        }))
    }

    fn take_still_lease(
        &self,
        seen: Lease,
        holder: InstanceId,
        ttl: Duration,
        _now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<Lease>>> {
        Box::pin(self.lease_step(async move {
            let mut tx = self.begin_change().await?;
            let row = sqlx::query(TAKE_STILL)
                .bind(holder.to_string())
                .bind(millis(ttl))
                .bind(seen.holder.to_string())
                .bind(seen.epoch)
                .bind(seen.expires_at.millis())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
            tx.commit().await.map_err(db)?;
            self.taken(row.as_ref())
        }))
    }

    /// It waits neither for a change nor for a connection: a long step of the
    /// schema would cost the lease that it needs.
    fn renew_lease(
        &self,
        lease: Lease,
        ttl: Duration,
        _now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        self.set_lease_end(lease, Some(ttl))
    }

    fn lease_refused(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.refused.notified().await;
            Ok(())
        })
    }

    fn release_lease(&self, lease: Lease, _now: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.set_lease_end(lease, None).await.map(|_| ()) })
    }

    fn clean_up(
        &self,
        retention: Retention,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<(String, u64)>>> {
        Box::pin(self.run_cleanup(retention, now))
    }
}

impl PostgresStore {
    pub(super) async fn installation(&self) -> Result<InstallationId> {
        let id: String = sqlx::query_scalar("SELECT installation_id FROM meta")
            .fetch_one(&self.readers())
            .await
            .map_err(db)?;
        InstallationId::parse(&id).map_err(unavailable)
    }

    /// Another version of the schema can give a statement other columns,
    /// which a connection that has prepared it refuses.
    fn note_version(&self, version: i64) {
        if self.seen.swap(version, Ordering::SeqCst) != version {
            *self.since.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        }
    }

    /// Makes the store: the schema, its tables and the lease of this server,
    /// in one transaction, so that no other server finds a part of it.
    async fn make(
        &self,
        holder: InstanceId,
        ttl: Duration,
        now: Timestamp,
    ) -> Result<Option<Lease>> {
        let mut tx = self.begin_change().await?;
        tx.execute("SET LOCAL statement_timeout TO 0")
            .await
            .map_err(db)?;
        let absent: bool = sqlx::query_scalar("SELECT to_regnamespace('openseat_studio') IS NULL")
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        // Another server may have made it since this one looked.
        // A restore holds this lock while it runs.
        let free: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('openseat_studio', 0))",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if absent && !free {
            return Err(Error::new(
                ErrorCode::StoreUnavailable,
                "A restore makes the store at this moment.",
            ));
        }
        if absent {
            tx.execute("CREATE SCHEMA openseat_studio")
                .await
                .map_err(db)?;
            mark_table(&mut tx).await?;
            for step in MIGRATIONS {
                apply_in(&mut tx, step, now)
                    .await
                    .map_err(|error| failed(step.version, error))?;
            }
        }
        let row = sqlx::query(TAKE)
            .bind(holder.to_string())
            .bind(millis(ttl))
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        if absent && row.is_none() {
            // The mark of a restore came in between. Nothing is made.
            return Err(restore_stands("openseat_studio_restoring_*"));
        }
        tx.commit().await.map_err(db)?;
        if absent {
            tracing::info!(schema = own_version(), "the store was made");
        }
        self.taken(row.as_ref())
    }

    /// Lets the lease live for this long from now on, or ends it.
    fn set_lease_end(&self, lease: Lease, ttl: Option<Duration>) -> BoxFuture<'_, Result<bool>> {
        Box::pin(self.lease_step(async move {
            let mut own = self.lease.lock().await;
            // It comes back after an answer only: one that failed, or that
            // the caller gave up, could hang and keep the next one waiting.
            let mut connection = self
                .lease_connection(own.take(), ttl.unwrap_or(Duration::MAX))
                .await?;
            let done = sqlx::query(RENEW)
                .bind(ttl.map_or(0, millis))
                .bind(lease.holder.to_string())
                .bind(lease.epoch)
                .execute(&mut connection)
                .await
                .map_err(db)?;
            *own = Some(connection);
            Ok(done.rows_affected() == 1)
        }))
    }
}
