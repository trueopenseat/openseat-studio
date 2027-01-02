//! The SQLite implementation: one file, one process, one writer.
//!
//! The set-up of the connections, the lock of the process and the order of a
//! close are adapted from the Hub, `crates/openseat-store/src/sqlite/mod.rs`
//! at 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

#[path = "../sql/agent_credentials.rs"]
mod agent_credentials;
#[path = "../sql/audit.rs"]
mod audit;
#[path = "../sql/cleanup.rs"]
mod cleanup;
#[path = "../sql/common.rs"]
mod common;
#[path = "../sql/content_cookies.rs"]
mod content_cookies;
mod dialect;
#[path = "../sql/home_cleanup.rs"]
mod home_cleanup;
#[path = "../sql/idempotency.rs"]
mod idempotency;
mod installation;
#[path = "../sql/migrations.rs"]
mod migrations;
#[path = "../sql/network_evidence.rs"]
mod network_evidence;
#[path = "../sql/pins.rs"]
mod pins;
mod restore;
#[path = "../sql/restore_rules.rs"]
mod restore_rules;
#[path = "../sql/sessions.rs"]
mod sessions;
#[path = "../sql/sharing.rs"]
mod sharing;
#[path = "../sql/sign_ins.rs"]
mod sign_ins;
mod snapshot;
#[path = "../sql/tokens.rs"]
mod tokens;
#[path = "../sql/upkeep.rs"]
mod upkeep;
#[path = "../sql/users.rs"]
mod users;

use crate::repo::unavailable;
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstallationId;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{Sqlite, Transaction};
use std::collections::HashSet;
use std::fs::{File, OpenOptions, TryLockError};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;

// The names that the files of `src/sql` use for this engine.
use SqliteStore as Engine;
use common::finish;
#[cfg(test)]
use migrations::{MIGRATIONS, Migration, migrate_by};
use migrations::{judge, judge_for_upgrade, migrate, start_first};
pub(crate) use migrations::{newer_is_served as may_serve, own_version};
pub use restore::Restorer;
pub(crate) use restore::{LOOKED_AT, old_store, open_snapshot, tables_of};
use sqlx::sqlite::{SqliteConnection as Connection, SqliteRow as Record};
use sqlx::{Sqlite as Database, SqlitePool as Migrator};

type Tx = Transaction<'static, Sqlite>;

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
    /// Rung when a change found another epoch.
    refused: Arc<Notify>,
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
                refused: Arc::default(),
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
        Self::open_on_host(path, busy_timeout, false).await
    }

    /// The same for `upgrade prepare`, which also takes the store of an older
    /// release and leaves its version as it is (DL-305).
    pub async fn open_for_upgrade(path: &Path, busy_timeout: Duration) -> Result<Self> {
        Self::open_on_host(path, busy_timeout, true).await
    }

    async fn open_on_host(path: &Path, busy_timeout: Duration, older: bool) -> Result<Self> {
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
        let judged = if older {
            judge_for_upgrade(&store.writer).await
        } else {
            judge(&store.writer).await
        };
        match judged {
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
                refused: Arc::default(),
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
    async fn begin_change(&self) -> Result<Tx> {
        self.writer.begin_with("BEGIN IMMEDIATE").await.map_err(db)
    }

    /// The connection that writes.
    #[cfg(test)]
    pub(crate) fn writer(&self) -> SqlitePool {
        self.writer.clone()
    }

    /// The connections that read.
    pub(crate) fn readers(&self) -> SqlitePool {
        self.readers.clone()
    }

    /// Several reads of one state of the store.
    pub(crate) async fn snapshot(&self) -> Result<Tx> {
        self.readers.begin().await.map_err(db)
    }
}

/// Begins one step of the schema.
async fn begin_step(writer: &Migrator) -> Result<Tx> {
    writer.begin_with("BEGIN IMMEDIATE").await.map_err(db)
}

fn reader(writer: &Migrator) -> SqlitePool {
    writer.clone()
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

#[cfg(test)]
mod tests;
