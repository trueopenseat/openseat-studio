//! What both engines do in the same words.
//!
//! The files of `src/sql` are compiled twice, as modules of `sqlite` and of
//! `postgres`. Each of the two gives them the same names: `Engine`,
//! `Database`, `Connection`, `Record`, `Tx`, `db`, `begin`, `snapshot`,
//! `readers`, and in `dialect` the few
//! statements that differ. A query stands here once, in SQL that means the
//! same to both, with `$1` for a parameter.

use super::migrations::{KEY_FINGERPRINT, own_version};
use super::{Database, Engine, Record, Tx, audit, db};
use crate::model::{Lease, StoreFacts};
use crate::repo::{Events, unavailable};
use crate::watch::Told;
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstanceId;
use sqlx::Row;
use sqlx::query::Query;
use std::sync::atomic::Ordering;

/// A number that fits the type of its field. Postgres has no unsigned types.
pub(super) fn number<T: TryFrom<i64>>(row: &Record, name: &str) -> Result<T> {
    let stored: i64 = row.try_get(name).map_err(db)?;
    T::try_from(stored).map_err(|_| unavailable(format!("the number {name} is out of its range")))
}

/// The same for a number that may be absent.
pub(super) fn maybe_number<T: TryFrom<i64>>(row: &Record, name: &str) -> Result<Option<T>> {
    match row.try_get::<Option<i64>, _>(name).map_err(db)? {
        None => Ok(None),
        Some(_) => number(row, name).map(Some),
    }
}

impl Engine {
    /// Begins a change. A store that has had the lease and lost it changes
    /// nothing any more and says `store.lease_held` (RECN-02 rule 6). One
    /// that never had it belongs to a command beside the server.
    pub(crate) async fn begin(&self) -> Result<Tx> {
        match self.epoch.load(Ordering::SeqCst) {
            0 => self.begin_change().await,
            epoch => self.begin_in(epoch).await,
        }
    }

    /// [`Self::begin`] for a change of the lifecycle or of an agent, which
    /// only the holder of the lease makes.
    pub(crate) async fn begin_under_lease(&self) -> Result<Tx> {
        self.begin_in(self.epoch.load(Ordering::SeqCst)).await
    }

    async fn begin_in(&self, epoch: i64) -> Result<Tx> {
        let mut tx = self.begin_change().await?;
        let held: Option<i64> = sqlx::query_scalar("SELECT epoch FROM leases WHERE epoch = $1")
            .bind(epoch)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        if held.is_none() {
            self.refused.notify_one();
            return Err(Error::of(ErrorCode::StoreLeaseHeld));
        }
        Ok(tx)
    }

    /// A change of one statement that has no event.
    pub(super) async fn change_one(
        &self,
        change: Query<'_, Database, <Database as sqlx::Database>::Arguments>,
    ) -> Result<()> {
        let mut tx = self.begin().await?;
        change.execute(&mut *tx).await.map_err(db)?;
        tx.commit().await.map_err(db)
    }
}

/// Ends a change with its audit events. They are written last, so that the
/// order of their numbers is the order of the commits.
pub(super) async fn finish(mut tx: Tx, events: Events, now: Timestamp) -> Result<()> {
    let told = Told::of(&events);
    audit::append(&mut tx, events, now).await?;
    tx.commit().await.map_err(db)?;
    told.written();
    Ok(())
}

/// The columns of the row of the lease.
pub(super) fn lease_of(row: &Record) -> Result<Lease> {
    let time = |name: &str| row.try_get(name).map(Timestamp::from_millis).map_err(db);
    Ok(Lease {
        holder: InstanceId::parse(row.try_get("holder").map_err(db)?).map_err(unavailable)?,
        epoch: row.try_get("epoch").map_err(db)?,
        acquired_at: time("acquired_at")?,
        expires_at: time("expires_at")?,
    })
}

impl Engine {
    /// Notes the epoch of a lease that this store has just taken.
    pub(super) fn taken(&self, row: Option<&Record>) -> Result<Option<Lease>> {
        let taken = row.map(lease_of).transpose()?;
        if let Some(taken) = &taken {
            self.epoch.store(taken.epoch, Ordering::SeqCst);
        }
        Ok(taken)
    }

    /// The version of the schema as it is. None before the first server.
    pub(super) async fn version(&self) -> Result<Option<i64>> {
        sqlx::query_scalar("SELECT version FROM schema_version")
            .fetch_optional(&self.readers())
            .await
            .map_err(db)
    }

    /// The fingerprint of the keys. None too where the store is of a version
    /// that has no place for it.
    pub(super) async fn read_key_fingerprint(&self) -> Result<Option<String>> {
        if self
            .version()
            .await?
            .is_none_or(|version| version < KEY_FINGERPRINT)
        {
            return Ok(None);
        }
        sqlx::query_scalar("SELECT key_fingerprint FROM meta")
            .fetch_one(&self.readers())
            .await
            .map_err(db)
    }

    /// Writes another fingerprint in the place of `old`. `false` where that
    /// is not there any more.
    pub(super) async fn write_key_fingerprint(
        &self,
        old: Option<String>,
        new: String,
    ) -> Result<bool> {
        let mut tx = self.begin_under_lease().await?;
        let done = sqlx::query(
            "UPDATE meta SET key_fingerprint = $1 WHERE COALESCE(key_fingerprint, '') = $2",
        )
        .bind(new)
        .bind(old.unwrap_or_default())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(done.rows_affected() == 1)
    }

    pub(super) async fn read_facts(&self) -> Result<StoreFacts> {
        let mut tx = self.snapshot().await?;
        let row = sqlx::query(
            "SELECT v.version, v.min_binary_version, m.drain_opened_at
             FROM schema_version v CROSS JOIN meta m",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let held = sqlx::query("SELECT holder, epoch, acquired_at, expires_at FROM leases")
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        let lease = held.as_ref().map(lease_of).transpose()?;
        let own = self.epoch.load(Ordering::SeqCst);
        let drain: Option<i64> = row.try_get("drain_opened_at").map_err(db)?;
        Ok(StoreFacts {
            schema_version: row.try_get("version").map_err(db)?,
            binary_schema_version: own_version(),
            min_binary_version: row.try_get("min_binary_version").map_err(db)?,
            lease_is_own: lease.as_ref().is_some_and(|lease| lease.epoch == own),
            lease,
            drain_opened_at: drain.map(Timestamp::from_millis),
        })
    }
}
