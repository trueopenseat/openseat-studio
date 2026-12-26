//! The SQLite implementation: one file, one process, one writer.
//!
//! The set-up of the connections, the lock of the process and the order of a
//! close are adapted from the Hub, `crates/openseat-store/src/sqlite/mod.rs`
//! at 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

mod agent_credentials;
mod audit;
mod cleanup;
mod content_cookies;
mod idempotency;
mod installation;
mod pins;
mod sessions;
mod sharing;
mod sign_ins;
mod tokens;
mod users;

use crate::repo::{Events, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstallationId;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{Row, Sqlite, Transaction};
use std::collections::HashSet;
use std::fs::{File, OpenOptions, TryLockError};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// One step of the schema. Forward only: a file is never changed after a
/// release contains it (DATA-03).
struct Migration {
    version: i64,
    sql: &'static str,
    /// Set where the step removes something that an older program needs.
    min_binary_version: Option<&'static str>,
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: include_str!("../../migrations/0001_initial.sql"),
        min_binary_version: Some("0.1.0"),
    },
    Migration {
        version: 2,
        sql: include_str!("../../migrations/0002_start_mark.sql"),
        min_binary_version: None,
    },
    Migration {
        version: 3,
        sql: include_str!("../../migrations/0003_sharing.sql"),
        min_binary_version: None,
    },
];

/// The version of this program.
const PROGRAM: &str = env!("CARGO_PKG_VERSION");

/// Each commit reaches the disk before it is answered. The object of a session
/// is made after its intent is written, and an audit event says that something
/// was done, so a power cut must take back neither.
const DURABLE: SqliteSynchronous = SqliteSynchronous::Full;

const READERS: u32 = 8;
const CLOSE_WAIT: Duration = Duration::from_secs(10);

/// A failure of the database. Its text can hold values of a row, so only the
/// log gets it.
fn db(error: sqlx::Error) -> Error {
    unavailable(error)
}

/// A store over one file.
#[derive(Clone)]
pub struct SqliteStore {
    /// One connection: each write waits its turn here.
    writer: SqlitePool,
    readers: SqlitePool,
    /// Held from the open until the close, whatever clones live on.
    lock: Arc<Mutex<Option<File>>>,
    installation: InstallationId,
    /// The epoch of the lease that this store took, and 0 for none.
    epoch: Arc<AtomicI64>,
    /// The rows of sessions that could not be read, by column and id.
    unreadable: Arc<Mutex<HashSet<String>>>,
}

impl SqliteStore {
    /// Opens the file, makes it where it is absent, and applies the steps of
    /// the schema that it lacks.
    ///
    /// SQLite has one process on one host, so the lock of the file says at
    /// once what the lease says between hosts: a second server is
    /// `server.already_running`.
    pub async fn open(path: &Path, busy_timeout: Duration, now: Timestamp) -> Result<Self> {
        let lock = lock_file(path)?;
        let options = SqliteConnectOptions::new()
            .filename(path)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(DURABLE)
            .foreign_keys(true)
            .busy_timeout(busy_timeout);
        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone().create_if_missing(true))
            .await
            .map_err(db)?;
        let rest = async {
            let installation = migrate(&writer, now).await?;
            let readers = SqlitePoolOptions::new()
                .max_connections(READERS)
                .connect_with(options.read_only(true))
                .await
                .map_err(db)?;
            Ok((installation, readers))
        };
        match rest.await {
            Ok((installation, readers)) => Ok(Self {
                writer,
                readers,
                lock: Arc::new(Mutex::new(Some(lock))),
                installation,
                epoch: Arc::new(AtomicI64::new(0)),
                unreadable: Arc::default(),
            }),
            Err(error) => {
                // The writer closes before the lock is given up.
                close_pool(&writer).await;
                Err(error)
            }
        }
    }

    /// Opens the file for `check` and the dry run: it reads, takes no lock,
    /// and leaves no file beside it. A write fails.
    pub async fn open_for_check(path: &Path) -> Result<Self> {
        Self::open_existing(options_for_check(path)?, 1).await
    }

    /// Opens the file for a command on the server host, which may run beside
    /// the server (DL-305). It never makes the file, never changes the schema
    /// and takes no lease, so the changes that need one are refused.
    pub async fn open_beside(path: &Path, busy_timeout: Duration) -> Result<Self> {
        if !path.is_file() {
            return Err(start_first());
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .synchronous(DURABLE)
            .foreign_keys(true)
            .busy_timeout(busy_timeout);
        // The second connection serves a read beside an open change.
        let store = Self::open_existing(options, 2).await?;
        let judged = async {
            let row = sqlx::query("SELECT version, min_binary_version FROM schema_version")
                .fetch_one(&store.writer)
                .await
                .map_err(db)?;
            let found: i64 = row.try_get("version").map_err(db)?;
            let oldest: String = row.try_get("min_binary_version").map_err(db)?;
            match found.cmp(&MIGRATIONS.last().map_or(0, |m| m.version)) {
                std::cmp::Ordering::Less => Err(start_first()),
                std::cmp::Ordering::Equal => Ok(()),
                std::cmp::Ordering::Greater => newer_is_served(found, &oldest),
            }
        };
        match judged.await {
            Ok(()) => Ok(store),
            Err(error) => {
                store.close().await;
                Err(error)
            }
        }
    }

    /// One pool that serves as the writer and as the readers.
    async fn open_existing(options: SqliteConnectOptions, connections: u32) -> Result<Self> {
        let pool = SqlitePoolOptions::new()
            .max_connections(connections)
            .connect_with(options)
            .await
            .map_err(db)?;
        // A file that no server has finished to make has no installation.
        let id: std::result::Result<String, _> =
            sqlx::query_scalar("SELECT installation_id FROM meta")
                .fetch_one(&pool)
                .await;
        let installation = match id {
            Ok(id) => InstallationId::parse(&id).map_err(unavailable),
            Err(error) => {
                tracing::warn!(%error, "the store has no installation");
                Err(start_first())
            }
        };
        match installation {
            Ok(installation) => Ok(Self {
                writer: pool.clone(),
                readers: pool,
                lock: Arc::new(Mutex::new(None)),
                installation,
                epoch: Arc::new(AtomicI64::new(0)),
                unreadable: Arc::default(),
            }),
            Err(error) => {
                close_pool(&pool).await;
                Err(error)
            }
        }
    }

    /// Closes every connection and then gives the lock up.
    pub async fn close(&self) {
        close_pool(&self.readers).await;
        close_pool(&self.writer).await;
        let lock = {
            let mut lock = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
            lock.take()
        };
        // A child that this program has just forked has a copy of the file
        // until its `exec`, and would keep a lock that is only dropped.
        if let Some(Err(error)) = lock.map(|file| file.unlock()) {
            tracing::warn!(%error, "the lock of the store was not given up");
        }
    }

    /// Runs statements of a test, for rows whose queries belong to another
    /// part of the program.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn seed(&self, sql: &'static str) -> Result<()> {
        sqlx::raw_sql(sql)
            .execute(&self.writer)
            .await
            .map(drop)
            .map_err(db)
    }

    /// Begins a change. It takes the one writer, so nothing slow happens
    /// before [`finish`]. A transaction that is dropped changes nothing.
    pub(crate) async fn begin(&self) -> Result<Transaction<'static, Sqlite>> {
        self.writer.begin_with("BEGIN IMMEDIATE").await.map_err(db)
    }

    /// [`Self::begin`] for a change of the lifecycle or of an agent: a store
    /// that lost its lease changes nothing and says `store.lease_held`
    /// (RECN-02 rule 6).
    pub(crate) async fn begin_under_lease(&self) -> Result<Transaction<'static, Sqlite>> {
        let mut tx = self.begin().await?;
        let held: Option<i64> = sqlx::query_scalar("SELECT epoch FROM leases WHERE epoch = ?")
            .bind(self.epoch.load(Ordering::SeqCst))
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        held.map(|_| tx)
            .ok_or_else(|| Error::of(ErrorCode::StoreLeaseHeld))
    }
}

/// Ends a change with its audit events. They are written last, so that the
/// order of their numbers is the order of the commits.
async fn finish(
    mut tx: Transaction<'static, Sqlite>,
    events: Events,
    now: Timestamp,
) -> Result<()> {
    audit::append(&mut tx, events, now).await?;
    tx.commit().await.map_err(db)
}

/// How `check` opens the file: it reads, and leaves no file beside it.
/// Without the two side files the database is opened as immutable, and with
/// one of them alone it is not opened at all.
pub fn options_for_check(path: &Path) -> Result<SqliteConnectOptions> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .busy_timeout(Duration::from_secs(5));
    match (beside(path, "-wal").exists(), beside(path, "-shm").exists()) {
        (false, false) => Ok(options.immutable(true)),
        (true, true) => Ok(options),
        _ => Err(Error::new(
            ErrorCode::StoreUnavailable,
            "The database has one of its side files (-wal, -shm) without the other: a server opens or closes it at this moment, or stopped half way.",
        )),
    }
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn lock_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(beside(path, ".lock"))
        .map_err(unavailable)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::of(ErrorCode::ServerAlreadyRunning)),
        Err(TryLockError::Error(e)) => Err(unavailable(e)),
    }
}

/// Closes a pool and answers once no connection of it is open. The pool's own
/// `close` can answer before that.
async fn close_pool(pool: &SqlitePool) {
    let began = tokio::time::Instant::now();
    while pool.size() > 0 && began.elapsed() < CLOSE_WAIT {
        match pool.try_acquire() {
            Some(connection) => drop(connection.close().await),
            None => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    }
    pool.close().await;
}

fn start_first() -> Error {
    Error::new(
        ErrorCode::StoreUnavailable,
        "There is no store of this version yet. Start the server first.",
    )
}

/// Whether this program may serve a store that is newer than itself
/// (DATA-03).
fn newer_is_served(found: i64, oldest: &str) -> Result<()> {
    if version(PROGRAM) < version(oldest) {
        return Err(Error::of(ErrorCode::StoreSchemaNewer)
            .with("store_version", found)
            .with("min_binary_version", oldest)
            .with("binary_version", PROGRAM));
    }
    Ok(())
}

/// `1.2.3` as numbers. A version of another form is the lowest.
fn version(text: &str) -> (u64, u64, u64) {
    let mut parts = text.split(['.', '-', '+']).map(|p| p.parse().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0);
    (next(), next(), next())
}

/// Brings the schema to the version of this program, each step in one
/// transaction with its mark, and gives the id of the installation.
async fn migrate(writer: &SqlitePool, now: Timestamp) -> Result<InstallationId> {
    migrate_by(MIGRATIONS, writer, now).await
}

async fn migrate_by(
    steps: &[Migration],
    writer: &SqlitePool,
    now: Timestamp,
) -> Result<InstallationId> {
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS schema_version (
             one INTEGER PRIMARY KEY CHECK (one = 1),
             version BIGINT NOT NULL,
             applied_at BIGINT NOT NULL,
             min_binary_version TEXT NOT NULL
         )",
    )
    .execute(writer)
    .await
    .map_err(db)?;
    let row = sqlx::query("SELECT version, min_binary_version FROM schema_version")
        .fetch_optional(writer)
        .await
        .map_err(db)?;
    let from: i64 = row
        .as_ref()
        .map_or(Ok(0), |r| r.try_get("version"))
        .map_err(db)?;
    let known = steps.last().map_or(0, |m| m.version);
    if from > known {
        let oldest: String = row
            .map_or(Ok(String::new()), |r| r.try_get("min_binary_version"))
            .map_err(db)?;
        newer_is_served(from, &oldest)?;
        tracing::warn!(
            store = from,
            program = known,
            "the store is newer than this program"
        );
    }
    for step in steps.iter().filter(|m| m.version > from) {
        apply(writer, step, now).await.map_err(|error| {
            tracing::error!(%error, version = step.version, "a migration failed");
            Error::of(ErrorCode::StoreMigrationFailed).with("version", step.version)
        })?;
    }
    let id: String = sqlx::query_scalar("SELECT installation_id FROM meta")
        .fetch_one(writer)
        .await
        .map_err(db)?;
    InstallationId::parse(&id).map_err(unavailable)
}

async fn apply(writer: &SqlitePool, step: &Migration, now: Timestamp) -> sqlx::Result<()> {
    let mut tx = writer.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::raw_sql(step.sql).execute(&mut *tx).await?;
    if step.version == 1 {
        sqlx::query("INSERT INTO meta (one, installation_id, created_at, serving_version) VALUES (1, ?, ?, ?)")
            .bind(InstallationId::new().to_string())
            .bind(now.millis())
            .bind(PROGRAM)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "INSERT INTO schema_version (one, version, applied_at, min_binary_version) VALUES (1, ?, ?, ?)
         ON CONFLICT (one) DO UPDATE SET version = excluded.version, applied_at = excluded.applied_at,
             min_binary_version = CASE excluded.min_binary_version WHEN '' THEN min_binary_version
                                  ELSE excluded.min_binary_version END",
    )
    .bind(step.version)
    .bind(now.millis())
    .bind(step.min_binary_version.unwrap_or_default())
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

#[cfg(test)]
mod tests;
