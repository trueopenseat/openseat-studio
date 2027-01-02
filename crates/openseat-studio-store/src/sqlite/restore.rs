//! A restore into a file (OPS-04).
//!
//! The new store is finished under a name of its own in the same directory, and
//! one rename puts it in place. So whatever cuts the command leaves one of the
//! two at the path.

use super::migrations::{MIGRATIONS, migrate, migrate_by};
use super::restore_rules::{accounts, apply, count, fill, read_replaced, take_accounts};
use super::{
    DURABLE, SqliteStore, beside, close_pool, db, lock_file, options_for_check, own_version,
};
use crate::backup::{Backup, sync_directory};
use crate::repo::unavailable;
use crate::restore::rows::{self, Rows, Table};
use crate::restore::{
    Account, Accounted, Counts, Done, Kept, Old, Order, Replaced, compact, judge_old, lease_held,
    reached,
};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};

use openseat_studio_types::time::Clock;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use sqlx::{AssertSqlSafe, Row};
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The tables that a dry run asks.
pub(crate) const LOOKED_AT: [&str; 12] = [
    "meta",
    "users",
    "login_identities",
    "identity_pins",
    "user_roles",
    "sign_in_sessions",
    "api_tokens",
    "deleted_users",
    "sessions",
    "session_objects",
    "port_grants",
    "leases",
];

/// Reads the store at a path and leaves no trace.
pub(crate) async fn old_store(path: &Path) -> Old {
    // A place that cannot be looked at may have a store.
    if !path.try_exists().unwrap_or(true) {
        return Old::Absent;
    }
    let read = async {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options_for_check(path)?)
            .await
            .map_err(db)?;
        let read = replaced(&pool).await;
        close_pool(&pool).await;
        read
    };
    match read.await {
        Ok(replaced) => Old::Readable(Box::new(replaced)),
        Err(_) => Old::Unreadable,
    }
}

async fn replaced(pool: &SqlitePool) -> Result<Replaced> {
    let mut tx = pool.begin().await.map_err(db)?;
    read_replaced(&mut tx).await
}

impl SqliteStore {
    /// An empty store in memory, at one version of the schema or at the last
    /// that this program knows. Its tables hold what a test of a backup puts
    /// there, and nothing refers to a row that is not there.
    pub(crate) async fn in_memory(version: i64, now: Timestamp) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .foreign_keys(false);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            // The store is gone with its connection.
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options)
            .await
            .map_err(db)?;
        let known = MIGRATIONS.iter().take_while(|m| m.version <= version);
        let steps = &MIGRATIONS[..known.count()];
        let installation = migrate_by(steps, &pool, now).await?;
        Ok(Self {
            writer: pool.clone(),
            readers: pool,
            lock: Arc::new(Mutex::new(None)),
            installation,
            epoch: Arc::new(AtomicI64::new(0)),
            refused: Arc::default(),
            unreadable: Arc::default(),
        })
    }

    /// Fills the tables with those of a dump. A column that this program does
    /// not know is left out.
    pub(crate) async fn load(&self, found: &[Rows]) -> Result<()> {
        let own = rows::tables(&self.writer).await?;
        for rows in found {
            let Some(own) = own.iter().find(|t| t.name == rows.table.name) else {
                continue;
            };
            let (at, columns): (Vec<usize>, Vec<_>) = rows
                .table
                .columns
                .iter()
                .enumerate()
                .filter_map(|(at, c)| {
                    let own = own.columns.iter().find(|own| own.name == c.name)?;
                    Some((at, own.clone()))
                })
                .unzip();
            let mut tx = self.begin_change().await?;
            // The name is one of this program's own.
            sqlx::query(AssertSqlSafe(format!(
                "DELETE FROM {}",
                rows::quoted(&own.name)
            )))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            for part in rows.rows.chunks(rows::PART) {
                let part: Vec<Vec<_>> = part
                    .iter()
                    .map(|row| at.iter().map(|&at| row[at].clone()).collect())
                    .collect();
                fill(&mut tx, &own.name, &columns, &part).await?;
            }
            tx.commit().await.map_err(db)?;
        }
        Ok(())
    }

    /// Fills the tables that a dry run asks with those of a snapshot.
    pub(crate) async fn load_file(&self, backup: &Backup) -> Result<()> {
        let source = open_snapshot(&backup.snapshot()).await?;
        let copied = async {
            let (installation, version, oldest) = super::snapshot::read(&source).await?;
            let installation = installation.to_string();
            backup.manifest.is_of(&installation, version, &oldest)?;
            for table in rows::tables(&source).await? {
                if !LOOKED_AT.contains(&table.name.as_str()) {
                    continue;
                }
                let mut all = Vec::new();
                let mut after = i64::MIN;
                loop {
                    let (part, last) = rows::read(&source, &table, after).await?;
                    if part.is_empty() {
                        break;
                    }
                    after = last;
                    all.extend(part);
                }
                self.load(&[Rows { table, rows: all }]).await?;
            }
            Ok(())
        };
        let copied = copied.await;
        close_pool(&source).await;
        copied
    }

    /// What a restore of this store would end, and whom it has. The store is
    /// brought to the version of this program first.
    pub(crate) async fn look(&mut self, now: Timestamp) -> Result<(Counts, Vec<Account>)> {
        self.installation = migrate(&self.writer, now).await?;
        let mut tx = self.begin_change().await?;
        Ok((count(&mut tx, now).await?, accounts(&mut tx).await?))
    }

    pub(crate) async fn take_accounts(&self, replaced: &Replaced) -> Result<Accounted> {
        let mut tx = self.begin_change().await?;
        let done = take_accounts(&mut tx, replaced).await?;
        tx.commit().await.map_err(db)?;
        Ok(done)
    }
}

/// Opens a snapshot to read it. The file is opened once, so its name may go
/// after this.
pub(crate) async fn open_snapshot(snapshot: &Path) -> Result<SqlitePool> {
    SqlitePoolOptions::new()
        .max_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(options_for_check(snapshot)?)
        .await
        .map_err(db)
}

/// The tables of a snapshot, for a copy into the other engine.
pub(crate) async fn tables_of(source: &SqlitePool) -> Result<Vec<Table>> {
    rows::tables(source).await
}

/// Who restores into one file. It holds the lock of that file.
pub struct Restorer {
    path: PathBuf,
    busy_timeout: Duration,
    lock: File,
}

impl Restorer {
    pub(crate) fn begin(path: &Path, busy_timeout: Duration) -> Result<Self> {
        let lock = lock_file(path).map_err(|error| match error.code {
            ErrorCode::ServerAlreadyRunning => lease_held(),
            _ => error,
        })?;
        Ok(Self {
            path: path.to_owned(),
            busy_timeout,
            lock,
        })
    }

    pub(crate) async fn run(
        self,
        backup: &Backup,
        order: &Order,
        clock: &dyn Clock,
    ) -> Result<Done> {
        let new = beside(&self.path, ".restore");
        let done = self.make(&new, backup, order, clock).await;
        if done.is_err() {
            // This run has made it, or removed the one before.
            let _ = remove_with_log(&new);
        }
        drop(self.lock);
        done
    }

    async fn make(
        &self,
        new: &Path,
        backup: &Backup,
        order: &Order,
        clock: &dyn Clock,
    ) -> Result<Done> {
        remove_with_log(new).map_err(failed)?;
        backup.copy_snapshot(new)?;
        reached("copied");
        let options = SqliteConnectOptions::new()
            .filename(new)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(DURABLE)
            .foreign_keys(true);
        let store = one(options).await?;
        let made = async {
            whole(&store).await?;
            migrate(&store, clock.now()).await?;
            reached("migrated");
            self.exchange(new, &store, backup, order, clock.now()).await
        };
        let made = made.await;
        if made.is_err() {
            close_pool(&store).await;
        }
        made
    }

    /// Reads the old store, applies the rules to the new one, and gives it
    /// the name of the old one.
    async fn exchange(
        &self,
        new: &Path,
        store: &SqlitePool,
        backup: &Backup,
        order: &Order,
        now: Timestamp,
    ) -> Result<Done> {
        let old = OldFile::open(&self.path, self.busy_timeout, now).await?;
        let applied = async {
            if old.found.is_served(now) {
                return Err(lease_held());
            }
            judge_old(&old.found, backup, order)?;
            let mut tx = store.begin_with("BEGIN IMMEDIATE").await.map_err(db)?;
            let replaced = old.found.readable();
            let (manifest, own) = (&backup.manifest, own_version());
            let schema = manifest.schema_version.max(own);
            let applied = apply(&mut tx, replaced, order, manifest, schema, now).await?;
            tx.commit().await.map_err(db)?;
            reached("applied");
            if fold(store).await != Fold::Done {
                return Err(unavailable("the log of the new store was not folded in"));
            }
            close_pool(store).await;
            File::open(new).and_then(|f| f.sync_all()).map_err(failed)?;
            Ok((applied, schema))
        };
        let (applied, schema) = match applied.await {
            Ok(applied) => applied,
            Err(error) => {
                old.leave().await;
                return Err(error);
            }
        };
        reached("closed");
        let readable = old.found.readable().is_some();
        let kept = old.give_way(&self.path, new).await?;
        Ok(Done {
            ended: applied.ended,
            set_back: applied.set_back,
            warnings: applied.warnings,
            replaced_was_read: readable,
            administrator_left: applied.administrator_left,
            schema_version_from: backup.manifest.schema_version,
            schema_version_to: schema,
            kept,
        })
    }
}

/// The store that stands at the path, while the new one is made.
struct OldFile {
    path: PathBuf,
    /// The connection to it, where it could be opened.
    pool: Option<SqlitePool>,
    found: Old,
    /// The name that it gets.
    name: PathBuf,
    /// The copy of its log, where that could not be folded in.
    log: Option<PathBuf>,
    /// Whether its log was folded in, so that it stands in one file.
    folded: bool,
}

impl OldFile {
    async fn open(path: &Path, busy_timeout: Duration, now: Timestamp) -> Result<Self> {
        // Two runs of one second keep a store each.
        let mut time = now;
        let name = loop {
            let name = beside(path, &format!(".before-restore-{}", compact(time)));
            if !name.try_exists().map_err(failed)? {
                break name;
            }
            time = time.plus(Duration::from_secs(1));
        };
        let mut old = Self {
            path: path.to_owned(),
            pool: None,
            found: Old::Absent,
            name,
            log: None,
            folded: false,
        };
        if !path.try_exists().map_err(failed)? {
            return Ok(old);
        }
        old.found = Old::Unreadable;
        // SQLite deletes the log with its last connection, also the one of a
        // damaged file, which needs it.
        let log = beside(path, "-wal");
        if log.try_exists().map_err(failed)? {
            let copied = beside(&old.name, "-wal");
            copy(&log, &copied).map_err(failed)?;
            sync_directory(directory_of(path)).map_err(failed)?;
            old.log = Some(copied);
        }
        reached("log-copied");
        let options = SqliteConnectOptions::new()
            .filename(path)
            .busy_timeout(busy_timeout);
        let Ok(pool) = one(options).await else {
            return Ok(old);
        };
        let fold = fold(&pool).await;
        let pool = old.pool.insert(pool);
        match fold {
            Fold::Busy => {
                old.leave().await;
                return Err(in_use());
            }
            Fold::Done => {
                old.folded = true;
                if let Some(copied) = old.log.take() {
                    remove(&copied).map_err(failed)?;
                }
            }
            Fold::Failed => {}
        }
        if let Ok(replaced) = replaced(pool).await {
            old.found = Old::Readable(Box::new(replaced));
        }
        reached("old-read");
        Ok(old)
    }

    /// Leaves the store as it was found.
    async fn leave(self) {
        if let Some(pool) = &self.pool {
            close_pool(pool).await;
        }
        let log = beside(&self.path, "-wal");
        let Some(copied) = &self.log else { return };
        let back = if log.exists() {
            remove(copied)
        } else {
            std::fs::rename(copied, &log)
        };
        if let Err(error) = back {
            tracing::error!(%error, copy = %copied.display(), "the log was not put back");
        }
    }

    /// Gives the old store its second name, and its first to the new one.
    async fn give_way(self, path: &Path, new: &Path) -> Result<Option<Kept>> {
        if let Some(pool) = &self.pool {
            close_pool(pool).await;
        }
        // The log goes with the last connection, so one that stays is of
        // another program, which can have written into it by now.
        if self.folded && beside(path, "-wal").try_exists().map_err(failed)? {
            return Err(in_use());
        }
        self.exchange(path, new).map_err(failed)
    }

    fn exchange(self, path: &Path, new: &Path) -> std::io::Result<Option<Kept>> {
        let exists = !matches!(self.found, Old::Absent);
        if exists {
            for side in ["-wal", "-shm"] {
                remove(&beside(path, side))?;
            }
            std::fs::hard_link(path, &self.name)?;
        }
        reached("linked");
        if let Err(error) = std::fs::rename(new, path) {
            if exists {
                remove(&self.name)?;
            }
            if let Some(log) = &self.log {
                std::fs::rename(log, beside(path, "-wal"))?;
            }
            return Err(error);
        }
        reached("renamed");
        sync_directory(directory_of(path))?;
        if !exists {
            return Ok(None);
        }
        let names: Vec<String> = std::iter::once(self.name)
            .chain(self.log)
            .map(|name| name.display().to_string())
            .collect();
        let quoted: Vec<String> = names
            .iter()
            .map(|name| format!("'{}'", name.replace('\'', "'\\''")))
            .collect();
        Ok(Some(Kept {
            remove: format!("rm {}", quoted.join(" ")),
            names,
        }))
    }
}

async fn one(options: SqliteConnectOptions) -> Result<SqlitePool> {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(db)
}

/// What came of folding the log of a file into it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fold {
    /// The file is whole without it.
    Done,
    /// Another program reads or writes the store.
    Busy,
    /// The file is damaged, or cannot be written.
    Failed,
}

async fn fold(pool: &SqlitePool) -> Fold {
    let row = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .fetch_one(pool)
        .await;
    match row.and_then(|row| row.try_get::<i64, _>(0)) {
        Ok(0) => Fold::Done,
        Ok(_) => Fold::Busy,
        Err(error) if is_busy(&error) => Fold::Busy,
        Err(_) => Fold::Failed,
    }
}

/// Whether SQLite says that another program has the lock. The low byte of its
/// code is the kind of the failure, and 5 is this one.
fn is_busy(error: &sqlx::Error) -> bool {
    let code = error.as_database_error().and_then(|e| e.code());
    code.and_then(|code| code.parse::<i32>().ok())
        .is_some_and(|code| code & 0xff == 5)
}

/// A store that somebody else has open is not taken away from under them, and
/// what was deleted in it cannot be told.
fn in_use() -> Error {
    Error::new(
        ErrorCode::StoreLeaseHeld,
        "Another program has the store open, for example a shell on its file or a copy that \
         runs. End it first. Nothing was changed.",
    )
}

async fn whole(pool: &SqlitePool) -> Result<()> {
    let said: std::result::Result<String, _> = sqlx::query_scalar("PRAGMA integrity_check(1)")
        .fetch_one(pool)
        .await;
    if said.is_ok_and(|said| said == "ok") {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::BackupInvalid,
        "The snapshot of the backup is not a sound database.",
    ))
}

/// Copies a file into a new one that only this account reads.
fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut source = File::open(from)?;
    let mut target = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)?;
    std::io::copy(&mut source, &mut target)?;
    target.sync_all()
}

fn remove(file: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn remove_with_log(file: &Path) -> std::io::Result<()> {
    remove(file)?;
    remove(&beside(file, "-wal"))?;
    remove(&beside(file, "-shm"))
}

fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    }
}

fn failed(error: std::io::Error) -> Error {
    tracing::error!(%error, "a file of the restore failed");
    Error::new(
        ErrorCode::StoreUnavailable,
        format!("The restore could not work on the files of the store: {error}."),
    )
}
