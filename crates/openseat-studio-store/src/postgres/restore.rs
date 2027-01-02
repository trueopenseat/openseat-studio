//! A restore into a database (OPS-04).
//!
//! The first change makes a schema that marks the database, and the last one
//! removes it. Until then servers stay away from the lease and the other
//! commands refuse, so a restore that was cut is undone by the next one before
//! anything else happens.

use super::migrations::{MIGRATIONS, apply_in, failed, mark_table, migrate, own_version};
use super::restore_rules::{apply, end_lease, fill, read_replaced};
use super::tools::{RESTORES, Temporary, Tool, database};
use super::{Address, BEGIN, Connection, PostgresStore, Tx, db, fitness, now_ms, restore_marker};
use crate::backup::{Backup, StoreKind};
use crate::repo::unavailable;
use crate::restore::rows::{self, Cell, Rows, quoted};
use crate::restore::{Done, Kept, Old, Order, compact, judge_old, lease_held, reached, refused};
use crate::sqlite::{LOOKED_AT, open_snapshot, tables_of};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::InstanceId;
use openseat_studio_types::time::Clock;
use sqlx::sqlite::SqlitePool;
use sqlx::{AssertSqlSafe, Connection as _, Executor};
use std::fs::File;
use std::sync::atomic::Ordering;
use std::time::Duration;

const MARKER: &str = "openseat_studio_restoring_";
const KEPT: &str = "openseat_studio_before_restore_";

/// What the comment of a marker says of the store that stood there before. A
/// marker without one of the two says nothing of whose `openseat_studio` is.
const HAD_A_STORE: &str = "the store before is kept";
const HAD_NONE: &str = "there was no store before";

/// What the connection of a restore is set to. It waits for its programs as
/// long as they take, and notices when the database is gone.
const SET_UP: &str = "SET search_path TO openseat_studio;
    SET statement_timeout TO 0;
    SET lock_timeout TO '30s';
    SET idle_in_transaction_session_timeout TO 0;
    SET tcp_keepalives_idle TO 30;
    SET tcp_keepalives_interval TO 10;
    SET tcp_keepalives_count TO 6;
    SET synchronous_commit TO on";

/// Takes the lease in the store that is replaced, where nobody holds it. It is
/// an hour long, which no server waits for: the marker keeps them away.
const TAKE: &str = concat!(
    "INSERT INTO leases (name, holder, epoch, acquired_at, expires_at)
     SELECT 'active_instance', $1, 1, t.now, t.now + 3600000 FROM (SELECT ",
    now_ms!(),
    " AS now) t
     ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, epoch = leases.epoch + 1,
         acquired_at = excluded.acquired_at, expires_at = excluded.expires_at
     WHERE leases.expires_at <= excluded.acquired_at
     RETURNING epoch"
);

async fn run(connection: &mut Connection, sql: String) -> Result<()> {
    connection
        .execute(AssertSqlSafe(sql))
        .await
        .map(drop)
        .map_err(db)
}

async fn exists(connection: &mut Connection, schema: &str) -> Result<bool> {
    sqlx::query_scalar("SELECT to_regnamespace($1) IS NOT NULL")
        .bind(schema)
        .fetch_one(connection)
        .await
        .map_err(db)
}

async fn marker(connection: &mut Connection) -> Result<Option<String>> {
    sqlx::query_scalar(concat!("SELECT ", restore_marker!()))
        .fetch_one(connection)
        .await
        .map_err(db)
}

/// A restore that did not end.
struct Cut {
    marker: String,
    /// The schema of the store before, where there was one.
    kept: Option<String>,
}

/// Looks for a restore that did not end. To undo one drops the schema that it
/// was filling, so a marker that does not say that it was is refused: somebody
/// can have given the kept store its name back, or have made the marker.
async fn cut(connection: &mut Connection) -> Result<Option<Cut>> {
    let Some(marker) = marker(connection).await? else {
        return Ok(None);
    };
    let kept = marker.replacen(MARKER, KEPT, 1);
    let had = exists(connection, &kept).await?;
    let note: Option<Option<String>> = sqlx::query_scalar(
        "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace
         WHERE nspname = $1 AND pg_get_userbyid(nspowner) = current_user",
    )
    .bind(&marker)
    .fetch_optional(&mut *connection)
    .await
    .map_err(db)?;
    let expected = if had { HAD_A_STORE } else { HAD_NONE };
    if note.flatten().as_deref() != Some(expected) && exists(connection, "openseat_studio").await? {
        return Err(refused(format!(
            "The schema {marker} says that a restore did not end, but nothing says that \
             openseat_studio is what it left. Nothing was changed. Look whether \
             openseat_studio is the store that you want. If it is, take the mark away with \
             DROP SCHEMA {}; and run the command again.",
            quoted(&marker)
        )));
    }
    Ok(Some(Cut {
        marker,
        kept: had.then_some(kept),
    }))
}

async fn connect(address: &Address) -> Result<Connection> {
    // The same statement means another table after each step.
    let options = address
        .options
        .clone()
        .statement_cache_capacity(0)
        .application_name("openseat-studio restore");
    let mut connection = Connection::connect_with(&options).await.map_err(db)?;
    fitness(&mut connection).await?;
    connection.execute(SET_UP).await.map_err(db)?;
    Ok(connection)
}

/// Reads the store of the database and changes nothing. Beside a restore that
/// did not end it is the one that comes back.
pub(crate) async fn old_store(address: &Address) -> Result<Old> {
    let mut connection = connect(address).await?;
    let schema = match cut(&mut connection).await? {
        Some(cut) => cut.kept,
        None => exists(&mut connection, "openseat_studio")
            .await?
            .then(|| "openseat_studio".to_owned()),
    };
    let found = if let Some(schema) = schema {
        let path = format!("SET search_path TO {}", quoted(&schema));
        run(&mut connection, path).await?;
        let mut tx = connection.begin_with(super::SNAPSHOT).await.map_err(db)?;
        match read_replaced(&mut tx).await {
            Ok(mut replaced) => {
                // The end of a lease is a time of the database.
                let now: i64 = sqlx::query_scalar(concat!("SELECT ", now_ms!()))
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
                replaced.lease_ends = replaced.lease_ends.filter(|end| end.millis() > now);
                Old::Readable(Box::new(replaced))
            }
            Err(_) => Old::Unreadable,
        }
    } else {
        Old::Absent
    };
    drop(connection.close().await);
    Ok(found)
}

/// The rows of a dump that a dry run asks. The manifest has to say what they
/// are.
pub(crate) async fn rows_of_dump(address: &Address, backup: &Backup) -> Result<Vec<Rows>> {
    let store = PostgresStore::connect(address, 1).await?;
    let major = store.major().await;
    store.close().await;
    let tables = LOOKED_AT.map(|table| format!("--table={table}"));
    let text = Tool::new("pg_restore", major?, &address.options)
        .await?
        .arguments(["--data-only", "--schema=openseat_studio", "--file=-"])
        .arguments(["--table=schema_version"])
        .arguments(tables)
        .arguments([backup.snapshot()])
        .run()
        .await?;
    let mut rows = rows::of_copy(&String::from_utf8(text).map_err(unavailable)?)?;
    backup.manifest.is_of(
        one(&rows, "meta", "installation_id"),
        one(&rows, "schema_version", "version").parse().unwrap_or(0),
        one(&rows, "schema_version", "min_binary_version"),
    )?;
    // The store that takes them has a version of its own.
    rows.retain(|rows| rows.table.name != "schema_version");
    Ok(rows)
}

/// A value of a table with one row, and nothing where it is not there.
fn one<'r>(found: &'r [Rows], table: &str, column: &str) -> &'r str {
    let value = || {
        let rows = found.iter().find(|rows| rows.table.name == table)?;
        let at = rows.table.columns.iter().position(|c| c.name == column)?;
        match rows.rows.first()?.get(at)? {
            Cell::Text(text) => Some(text.as_str()),
            _ => None,
        }
    };
    value().unwrap_or_default()
}

/// The snapshot of a backup, open. It is a copy without a name, so nobody
/// changes it between the check of its bytes and their use, and nothing of it
/// stays when this ends.
enum Source {
    Dump(File),
    Store(SqlitePool),
}

impl Source {
    async fn of(backup: &Backup) -> Result<Self> {
        let copy = Temporary::new("restore");
        backup.copy_snapshot(&copy.0)?;
        Ok(match backup.manifest.store_kind {
            StoreKind::Postgres => Self::Dump(File::open(&copy.0).map_err(unavailable)?),
            StoreKind::Sqlite => Self::Store(open_snapshot(&copy.0).await?),
        })
    }
}

/// Who restores into one database. Its connection holds the lock of the
/// restore, which ends with it.
pub struct Restorer {
    address: Address,
    connection: Connection,
}

impl Restorer {
    pub(crate) async fn begin(address: &Address) -> Result<Self> {
        let mut connection = connect(address).await?;
        let free: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_lock(hashtextextended('openseat_studio', 0))",
        )
        .fetch_one(&mut connection)
        .await
        .map_err(db)?;
        if !free {
            return Err(lease_held());
        }
        let mut restorer = Self {
            address: address.clone(),
            connection,
        };
        restorer.undo().await?;
        Ok(restorer)
    }

    /// Brings the old store back where a restore did not end.
    async fn undo(&mut self) -> Result<()> {
        // A command that was killed can have left its program behind, whose
        // tables would come in after this. Nobody else has this lock, so
        // every such program is of a run that has ended.
        sqlx::query(
            "SELECT pg_terminate_backend(pid, 10000) FROM pg_stat_activity
             WHERE application_name = $1 AND datname = current_database()
                 AND usename = current_user",
        )
        .bind(RESTORES)
        .fetch_all(&mut self.connection)
        .await
        .map_err(db)?;
        while let Some(Cut { marker, kept }) = cut(&mut self.connection).await? {
            let mut tx = self.connection.begin_with(BEGIN).await.map_err(db)?;
            run(
                &mut tx,
                "DROP SCHEMA IF EXISTS openseat_studio CASCADE".into(),
            )
            .await?;
            if let Some(kept) = kept {
                let back = format!("ALTER SCHEMA {} RENAME TO openseat_studio", quoted(&kept));
                run(&mut tx, back).await?;
                run(
                    &mut tx,
                    "UPDATE openseat_studio.leases SET expires_at = 0".into(),
                )
                .await?;
            }
            run(&mut tx, format!("DROP SCHEMA {}", quoted(&marker))).await?;
            tx.commit().await.map_err(db)?;
            tracing::warn!(%marker, "a restore that did not end was undone");
        }
        Ok(())
    }

    pub(crate) async fn run(
        mut self,
        backup: &Backup,
        order: &Order,
        clock: &dyn Clock,
    ) -> Result<Done> {
        let done = self.make(backup, order, clock).await;
        if done.is_err()
            && let Err(error) = self.undo().await
        {
            // The next restore does it.
            tracing::error!(%error, "the restore was not undone");
        }
        drop(self.connection.close().await);
        done
    }

    async fn make(&mut self, backup: &Backup, order: &Order, clock: &dyn Clock) -> Result<Done> {
        let now = clock.now();
        // Two runs of one second keep a store each.
        let mut time = now;
        while exists(&mut self.connection, &format!("{KEPT}{}", compact(time))).await? {
            time = time.plus(Duration::from_secs(1));
        }
        let time = compact(time);
        let marker = format!("{MARKER}{time}");
        let kept = format!("{KEPT}{time}");
        let source = Source::of(backup).await?;
        let old = self.set_aside(&marker, &kept, backup, order).await?;
        reached("marked");
        match source {
            Source::Dump(dump) => self.fill_from_dump(dump).await?,
            Source::Store(store) => {
                let version = backup.manifest.schema_version;
                self.fill_from_file(store, version, now).await?;
            }
        }
        reached("filled");
        let replaced = old.readable();
        // The steps of the schema stand under a lease, which is this number
        // and has ended already.
        let epoch = end_lease(&mut self.connection, replaced.map_or(0, |r| r.epoch)).await?;
        let store = PostgresStore::connect(&self.address, 2).await?;
        store.epoch.store(epoch, Ordering::SeqCst);
        let migrated = migrate(&store, now).await;
        store.close().await;
        migrated?;
        reached("migrated");

        let schema = backup.manifest.schema_version.max(own_version());
        let mut tx = self.connection.begin_with(BEGIN).await.map_err(db)?;
        let applied = apply(&mut tx, replaced, order, &backup.manifest, schema, now).await?;
        run(&mut tx, format!("DROP SCHEMA {}", quoted(&marker))).await?;
        tx.commit().await.map_err(db)?;
        reached("applied");
        Ok(Done {
            ended: applied.ended,
            set_back: applied.set_back,
            warnings: applied.warnings,
            replaced_was_read: replaced.is_some(),
            administrator_left: applied.administrator_left,
            schema_version_from: backup.manifest.schema_version,
            schema_version_to: schema,
            kept: (!matches!(old, Old::Absent)).then(|| Kept {
                remove: format!("DROP SCHEMA {} CASCADE;", quoted(&kept)),
                names: vec![kept],
            }),
        })
    }

    /// Takes the lease in the store that is replaced, reads that store, and
    /// gives it another name beside the marker, all in one transaction.
    pub(super) async fn set_aside(
        &mut self,
        marker: &str,
        kept: &str,
        backup: &Backup,
        order: &Order,
    ) -> Result<Old> {
        let there = exists(&mut self.connection, "openseat_studio").await?;
        let mut tx = self.connection.begin_with(BEGIN).await.map_err(db)?;
        let old = if there {
            take(&mut tx).await?
        } else {
            Old::Absent
        };
        judge_old(&old, backup, order)?;
        run(&mut tx, format!("CREATE SCHEMA {}", quoted(marker))).await?;
        let note = if there { HAD_A_STORE } else { HAD_NONE };
        let note = format!("COMMENT ON SCHEMA {} IS '{note}'", quoted(marker));
        run(&mut tx, note).await?;
        if there {
            let aside = format!("ALTER SCHEMA openseat_studio RENAME TO {}", quoted(kept));
            run(&mut tx, aside).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(old)
    }

    /// Lets the program of Postgres make the schema and everything in it.
    pub(super) async fn fill_from_dump(&self, dump: File) -> Result<()> {
        let store = PostgresStore::connect(&self.address, 1).await?;
        let major = store.major().await;
        store.close().await;
        Tool::new("pg_restore", major?, &self.address.options)
            .await?
            .arguments([
                "--single-transaction",
                "--exit-on-error",
                "--no-owner",
                "--no-privileges",
                "--no-password",
                &database(&self.address.options),
            ])
            .input(dump)
            .run()
            .await
            .map(drop)
    }

    /// Makes the schema as it was when the file was written, and copies every
    /// row of the file into it.
    async fn fill_from_file(
        &mut self,
        source: SqlitePool,
        version: i64,
        now: Timestamp,
    ) -> Result<()> {
        let copied = async {
            let tables = tables_of(&source).await?;
            let mut tx = self.writer().await?;
            run(&mut tx, "CREATE SCHEMA openseat_studio".into()).await?;
            mark_table(&mut tx).await?;
            for step in MIGRATIONS.iter().filter(|m| m.version <= version) {
                apply_in(&mut tx, step, now)
                    .await
                    .map_err(|error| failed(step.version, error))?;
            }
            for table in tables.iter().rev() {
                // The steps have written some rows of their own.
                run(&mut tx, format!("DELETE FROM {}", quoted(&table.name))).await?;
            }
            for table in &tables {
                let (mut after, mut sent) = (i64::MIN, 0);
                loop {
                    let (part, last) = rows::read(&source, table, after).await?;
                    if part.is_empty() {
                        break;
                    }
                    after = last;
                    sent += part.len();
                    let filled = fill(&mut tx, &table.name, &table.columns, &part).await;
                    // Postgres has no zero character in a text.
                    filled.map_err(|_| {
                        unavailable(format!("a row of {} cannot be stored", table.name))
                    })?;
                }
                let count = format!("SELECT COUNT(*) FROM {}", quoted(&table.name));
                let held: i64 = sqlx::query_scalar(AssertSqlSafe(count))
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
                if usize::try_from(held) != Ok(sent) {
                    return Err(unavailable(format!("not every row of {} came", table.name)));
                }
            }
            tx.commit().await.map_err(db)
        };
        let copied = copied.await;
        source.close().await;
        copied
    }

    /// A transaction on a connection of its own, as the steps of the schema
    /// want it.
    async fn writer(&self) -> Result<Tx> {
        let store = PostgresStore::connect(&self.address, 1).await?;
        let mut tx = store.current().1.begin_with(BEGIN).await.map_err(db)?;
        tx.execute(
            "SET LOCAL statement_timeout TO 0; SET LOCAL idle_in_transaction_session_timeout TO 0",
        )
        .await
        .map_err(db)?;
        Ok(tx)
    }
}

/// Takes the lease in the store that is replaced and reads it. One without
/// that table has no server to wait for, and cannot be read either.
async fn take(tx: &mut Connection) -> Result<Old> {
    let has_lease: bool =
        sqlx::query_scalar("SELECT to_regclass('openseat_studio.leases') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
    if !has_lease {
        return Ok(Old::Unreadable);
    }
    let epoch: Option<i64> = sqlx::query_scalar(TAKE)
        .bind(InstanceId::new().to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    if epoch.is_none() {
        return Err(lease_held());
    }
    // A failure inside ends only this part of the transaction.
    let mut part = tx.begin().await.map_err(db)?;
    Ok(match read_replaced(&mut part).await {
        Ok(replaced) => Old::Readable(Box::new(replaced)),
        Err(_) => Old::Unreadable,
    })
}
