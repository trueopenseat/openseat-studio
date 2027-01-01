//! The Postgres implementation: one schema in one database, which several
//! servers reach and one of them at a time changes.
//!
//! The changes wait for each other, as they do in SQLite: every one of them
//! holds the lock of `BEGIN` from its first statement to its commit. So a change
//! reads what the one before it has written, none is lost, none is sent back
//! by the database to be tried again, and a lease changes hands only between
//! two changes. The Studio writes little; what it needs is that both engines
//! say the same.

mod address;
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
mod tools;
#[path = "../sql/upkeep.rs"]
mod upkeep;
#[path = "../sql/users.rs"]
mod users;

use crate::repo::unavailable;
pub use address::Address;
use openseat_studio_types::error::{Error, ErrorCode, Result};
pub use restore::Restorer;
pub(crate) use restore::{old_store, rows_of_dump};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::{Connection as _, Executor, Row, Transaction};
use std::collections::HashSet;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

// The names that the files of `src/sql` use for this engine.
use PostgresStore as Engine;
use PostgresStore as Migrator;
use common::finish;
#[cfg(test)]
use migrations::{MIGRATIONS, Migration, migrate_by};
use migrations::{judge, judge_for_upgrade, migrate, start_first};
use sqlx::Postgres as Database;
use sqlx::postgres::{PgConnection as Connection, PgRow as Record};

type Tx = Transaction<'static, Database>;

/// The major versions that the specification names (DATA-01).
const SUPPORTED: std::ops::RangeInclusive<u32> = 15..=19;

/// How long a connection, or a place in the pool, is waited for.
const ACQUIRE: Duration = Duration::from_secs(5);
/// How long the whole of one step on the lease may take. The holder counts
/// its own time besides.
const LEASE_STEP: Duration = Duration::from_secs(10);
/// How long the connection of the lease is asked whether it is still there.
/// A short lease has less time for it.
const PING: Duration = Duration::from_secs(1);
const CLOSE_WAIT: Duration = Duration::from_secs(10);

/// Begins a change, and waits for the change before it. A key of 64 bits has
/// room enough that nobody else meets it by chance; the lock ends with the
/// transaction.
const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED;
    SELECT pg_advisory_xact_lock(hashtextextended('openseat_studio write', 0))";

/// Several reads of one state of the store.
const SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

/// What every connection is set to. A change that hangs ends by itself, and
/// one whose server is gone ends too, both before the shortest lease does
/// (6 seconds), so that it does not keep the next holder waiting. A commit is
/// answered once it is on the disk, whatever the database was told.
const SET_UP: &str = "SET search_path TO openseat_studio;
    SET statement_timeout TO '10s';
    SET lock_timeout TO '5s';
    SET idle_in_transaction_session_timeout TO '5s';
    SET tcp_keepalives_idle TO 5;
    SET tcp_keepalives_interval TO 2;
    SET tcp_keepalives_count TO 3;
    SET tcp_user_timeout TO '10s';
    SELECT set_config('synchronous_commit', 'on', false)
    WHERE current_setting('synchronous_commit') = 'off'";

/// The time of the database in milliseconds, by which a lease ends.
macro_rules! now_ms {
    () => {
        "CAST(extract(epoch FROM clock_timestamp()) * 1000 AS BIGINT)"
    };
}

/// Whether a restore has not ended (OPS-04). It leaves this mark.
macro_rules! restore_marker {
    () => {
        "(SELECT min(nspname::text) FROM pg_catalog.pg_namespace
          WHERE starts_with(nspname::text, 'openseat_studio_restoring_'))"
    };
}
macro_rules! restoring {
    () => {
        "EXISTS (SELECT 1 FROM pg_catalog.pg_namespace
                 WHERE starts_with(nspname::text, 'openseat_studio_restoring_'))"
    };
}
use {now_ms, restore_marker, restoring};

/// A failure of the database. Its text can hold values of a row, so only the
/// log gets it, and not even the log what the address says.
fn db(error: sqlx::Error) -> Error {
    let sqlx::Error::Database(refusal) = &error else {
        return unavailable(match &error {
            // It may quote the address.
            sqlx::Error::Configuration(_) => "the address of the database cannot be used".into(),
            other => other.to_string(),
        });
    };
    let code = refusal.code().unwrap_or_default().into_owned();
    match code.as_str() {
        // A zero character, which Postgres has in no text.
        "22021" => Error::new(
            ErrorCode::RequestInvalid,
            "The request holds a character that cannot be stored.",
        ),
        // These texts name the account and the database.
        c if c.starts_with("28") => {
            unavailable(format!("the database refused the sign-in ({code})"))
        }
        "3D000" => unavailable(format!("the database does not exist ({code})")),
        _ => unavailable(format!("{} ({code})", refusal.message())),
    }
}

struct Pools {
    /// Which pair this is, so that one failure replaces it once.
    number: u64,
    /// One connection: the changes of this process wait here, and do not
    /// keep the connections of the readers while they wait.
    writer: PgPool,
    readers: PgPool,
}

/// A store in one database.
#[derive(Clone)]
pub struct PostgresStore {
    options: PgConnectOptions,
    /// How many connections the two pools have together.
    pooled: u32,
    pools: Arc<RwLock<Pools>>,
    /// The connection of the lease, which a store that takes none has not. A
    /// long step of the schema and readers that have every other connection
    /// would else cost the lease.
    lease: Arc<tokio::sync::Mutex<Option<Connection>>>,
    /// The epoch of the lease that this store took, and 0 for none.
    epoch: Arc<AtomicI64>,
    /// Rung when a change found another epoch.
    refused: Arc<Notify>,
    /// The rows of sessions that could not be read, by column and id.
    unreadable: Arc<Mutex<HashSet<String>>>,
    /// The version of the schema that this store was last seen to have, and
    /// 0 for a store that this process has not seen.
    seen: Arc<AtomicI64>,
    /// Connections from before this are not used again: they remember
    /// statements of a schema that has changed.
    since: Arc<Mutex<Instant>>,
}

/// What stands in the database.
struct Found {
    schema: bool,
    /// The marker of a restore that has not ended.
    restoring: Option<String>,
    may_create: bool,
}

impl PostgresStore {
    /// Reaches the database. It makes nothing: the first
    /// [`take_lease`](crate::repo::Installation::take_lease) makes the store
    /// where there is none, and
    /// [`prepare`](crate::repo::Installation::prepare) brings an old one to
    /// the version of this program.
    ///
    /// One of the connections is for the lease alone. Where only one is
    /// allowed there are two all the same: the lease could not be kept
    /// while that one is at work. It is made here, beside another one, so that
    /// an account that may have fewer than two is told so at the start.
    pub async fn connect(address: &Address, max_connections: u32) -> Result<Self> {
        let pooled = max_connections.saturating_sub(1);
        Self::with(address.options.clone(), pooled, true).await
    }

    /// What a small `store.max_connections` costs, for the log of the start and
    /// for `check`.
    #[must_use]
    pub fn narrow(max_connections: u32) -> Option<&'static str> {
        match max_connections {
            0 | 1 => Some(
                "store.max_connections = 1 opens two connections, one of them for the lease \
                 alone, and reads wait for changes; from 3 on they do not",
            ),
            2 => Some(
                "with store.max_connections = 2 reads wait for changes, because one connection \
                 is for the lease alone; from 3 on they do not",
            ),
            _ => None,
        }
    }

    /// Reaches the database for `check` and the dry run: it reads only, and
    /// a write fails. `None` where the first start will make the store.
    pub async fn open_for_check(address: &Address) -> Result<Option<Self>> {
        let options = address
            .options
            .clone()
            .options([("default_transaction_read_only", "on")]);
        let store = Self::with(options, 2, false).await?;
        let judged = async {
            let found = store.found().await?;
            if let Some(marker) = &found.restoring {
                Err(restore_stands(marker))
            } else if found.schema {
                store.installation().await.map(|_| true)
            } else if found.may_create {
                Ok(false)
            } else {
                Err(may_not_create())
            }
        };
        match judged.await {
            Ok(true) => Ok(Some(store)),
            Ok(false) => {
                store.close().await;
                Ok(None)
            }
            Err(error) => {
                store.close().await;
                Err(error)
            }
        }
    }

    /// Reaches the store for a command on the server host, which may run
    /// beside the server (DL-305). It never makes the store, never changes
    /// the schema and takes no lease, so the changes that need one are
    /// refused.
    pub async fn open_beside(address: &Address) -> Result<Self> {
        Self::open_on_host(address, false).await
    }

    /// The same for `upgrade prepare`, which also takes the store of an older
    /// release and leaves its version as it is (DL-305).
    pub async fn open_for_upgrade(address: &Address) -> Result<Self> {
        Self::open_on_host(address, true).await
    }

    async fn open_on_host(address: &Address, older: bool) -> Result<Self> {
        let store = Self::with(address.options.clone(), 2, false).await?;
        let judged = async {
            let found = store.found().await?;
            if let Some(marker) = &found.restoring {
                return Err(restore_stands(marker));
            }
            if !found.schema {
                return Err(start_first());
            }
            if older {
                judge_for_upgrade(&store).await
            } else {
                judge(&store).await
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

    async fn with(options: PgConnectOptions, pooled: u32, leases: bool) -> Result<Self> {
        // By itself first: a pool tries a wrong address again and again, and
        // then says only that it took too long.
        let first = async {
            let mut connection = Connection::connect_with(&options).await.map_err(db)?;
            let fit = fitness(&mut connection).await;
            let lease = match fit {
                Ok(()) if leases => second(&options).await.map(Some),
                fit => fit.map(|()| None),
            };
            drop(connection.close().await);
            lease
        };
        let lease = tokio::time::timeout(ACQUIRE * 2, first)
            .await
            .unwrap_or_else(|_| Err(unavailable("the database did not answer in time")))?;
        let since = Arc::new(Mutex::new(Instant::now()));
        let pools = pools(&options, pooled, &since, 0);
        Ok(Self {
            options,
            pooled,
            pools: Arc::new(RwLock::new(pools)),
            lease: Arc::new(tokio::sync::Mutex::new(lease)),
            epoch: Arc::new(AtomicI64::new(0)),
            refused: Arc::default(),
            unreadable: Arc::default(),
            seen: Arc::new(AtomicI64::new(0)),
            since,
        })
    }

    /// Whether there is a store, for what stands or falls with it.
    pub async fn exists(&self) -> Result<bool> {
        Ok(self.found().await?.schema)
    }

    /// Refuses where a restore has not ended, for a server that starts. One
    /// that waits goes on waiting: it cannot take the lease (OPS-04).
    pub async fn no_restore_stands(&self) -> Result<()> {
        match self.found().await?.restoring {
            Some(marker) => Err(restore_stands(&marker)),
            None => Ok(()),
        }
    }

    async fn found(&self) -> Result<Found> {
        let row = sqlx::query(concat!(
            "SELECT to_regnamespace('openseat_studio') IS NOT NULL AS schema, ",
            restore_marker!(),
            " AS restoring,
              has_database_privilege(current_database(), 'CREATE') AS may_create"
        ))
        .fetch_one(&self.readers())
        .await
        .map_err(db)?;
        Ok(Found {
            schema: row.try_get("schema").map_err(db)?,
            restoring: row.try_get("restoring").map_err(db)?,
            may_create: row.try_get("may_create").map_err(db)?,
        })
    }

    /// Closes every connection.
    pub async fn close(&self) {
        let (writer, readers) = (self.current().1, self.readers());
        let lease = async {
            if let Some(connection) = self.lease.lock().await.take() {
                drop(connection.close().await);
            }
        };
        let closing = async { tokio::join!(readers.close(), writer.close(), lease) };
        // A connection to a database that is away does not answer.
        drop(tokio::time::timeout(CLOSE_WAIT, closing).await);
    }

    /// Runs statements of a test, for rows whose queries belong to another
    /// part of the program.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn seed(&self, sql: &'static str) -> Result<()> {
        // SQLite and Postgres write bytes in two ways.
        let sql = sql.replace(" x'", " BYTEA '\\x");
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&self.current().1)
            .await
            .map(drop)
            .map_err(db)
    }

    /// The number of the pair and its writer.
    fn current(&self) -> (u64, PgPool) {
        let pools = self.pools.read().unwrap_or_else(PoisonError::into_inner);
        (pools.number, pools.writer.clone())
    }

    /// The connection that writes.
    #[cfg(test)]
    pub(crate) fn writer(&self) -> PgPool {
        self.current().1
    }

    /// The connections that read.
    pub(crate) fn readers(&self) -> PgPool {
        let pools = self.pools.read().unwrap_or_else(PoisonError::into_inner);
        pools.readers.clone()
    }

    /// Puts new connections in the place of a pair that gives none. A
    /// connection whose other end went away without a word stays taken until
    /// the kernel gives up, which can take a quarter of an hour.
    fn replace(&self, number: u64) {
        let old = {
            let mut pools = self.pools.write().unwrap_or_else(PoisonError::into_inner);
            if pools.number != number {
                return;
            }
            let new = pools_of(self, number + 1);
            std::mem::replace(&mut *pools, new)
        };
        tracing::warn!("the connections to the database are made anew");
        tokio::spawn(async move {
            let closing = async { tokio::join!(old.readers.close(), old.writer.close()) };
            drop(tokio::time::timeout(CLOSE_WAIT, closing).await);
        });
    }

    /// Begins a change. It takes the lock of [`BEGIN`], so nothing slow
    /// happens before [`finish`]. A transaction that is dropped changes
    /// nothing.
    async fn begin_change(&self) -> Result<Tx> {
        let (number, writer) = self.current();
        let begun = writer.begin_with(BEGIN).await;
        if matches!(begun, Err(sqlx::Error::PoolTimedOut)) {
            self.replace(number);
        }
        begun.map_err(db)
    }

    /// Several reads of one state of the store.
    pub(crate) async fn snapshot(&self) -> Result<Tx> {
        self.readers().begin_with(SNAPSHOT).await.map_err(db)
    }

    /// One step on the lease, which does not wait for ever: the caller has to
    /// know in time that it does not hold it.
    async fn lease_step<T>(&self, step: impl Future<Output = Result<T>>) -> Result<T> {
        let number = self.current().0;
        let done = tokio::time::timeout(LEASE_STEP, step)
            .await
            .unwrap_or_else(|_| Err(unavailable("the database did not answer in time")));
        if done
            .as_ref()
            .is_err_and(|e| e.code == ErrorCode::StoreUnavailable)
        {
            self.replace(number);
        }
        done
    }

    /// The connection of the lease, which was `kept` from the last time, or a
    /// new one where that is gone.
    ///
    /// The whole takes at most a quarter of the `life` of the lease. A holder
    /// renews after one third and stops after two, and where a connection goes
    /// dead without a word it needs the answer over a new one before that.
    async fn lease_connection(
        &self,
        kept: Option<Connection>,
        life: Duration,
    ) -> Result<Connection> {
        if let Some(mut kept) = kept {
            match tokio::time::timeout(PING.min(life / 12), kept.ping()).await {
                Ok(Ok(())) => return Ok(kept),
                Ok(Err(_)) => {}
                // The others went the same way, and each would cost a wait.
                Err(_) => self.replace(self.current().0),
            }
        }
        let new = async {
            let mut new = Connection::connect_with(&self.options).await?;
            set_up(&mut new).await?;
            Ok(new)
        };
        tokio::time::timeout(ACQUIRE.min(life / 6), new)
            .await
            .map_err(|_| unavailable("the database gave no new connection in time"))?
            .map_err(db)
    }
}

/// The connection of the lease, while the first one is open.
async fn second(options: &PgConnectOptions) -> Result<Connection> {
    /// The database has no connection left, or none for this account.
    const TOO_MANY: &str = "53300";
    let made = async {
        let mut made = Connection::connect_with(options).await?;
        set_up(&mut made).await?;
        Ok(made)
    };
    made.await.map_err(|error: sqlx::Error| {
        let code = error.as_database_error().and_then(|e| e.code());
        if code.as_deref() != Some(TOO_MANY) {
            return db(error);
        }
        Error::new(
            ErrorCode::StoreUnavailable,
            "The database does not give its account two connections at once, and the Studio \
             needs at least two.",
        )
    })
}

fn pools_of(store: &PostgresStore, number: u64) -> Pools {
    pools(&store.options, store.pooled, &store.since, number)
}

/// The two pools, which together have no more connections than `most`. With
/// one connection they are one pool.
fn pools(options: &PgConnectOptions, most: u32, since: &Arc<Mutex<Instant>>, number: u64) -> Pools {
    let pool = |connections: u32| {
        let since = since.clone();
        PgPoolOptions::new()
            .max_connections(connections)
            .acquire_timeout(ACQUIRE)
            .after_connect(|connection, _| Box::pin(set_up(connection)))
            .before_acquire(move |_, about| {
                let since = *since.lock().unwrap_or_else(PoisonError::into_inner);
                Box::pin(std::future::ready(Ok(about.age < since.elapsed())))
            })
            .connect_lazy_with(options.clone())
    };
    let writer = pool(1);
    let readers = match most {
        0 | 1 => writer.clone(),
        more => pool(more - 1),
    };
    Pools {
        number,
        writer,
        readers,
    }
}

/// What comes first on every connection.
async fn set_up(connection: &mut Connection) -> sqlx::Result<()> {
    // The database can be another one since the start.
    fitness(connection)
        .await
        .map_err(|e| sqlx::Error::Protocol(e.message.to_string()))?;
    connection.execute(SET_UP).await.map(drop)
}

/// Whether the Studio can work with this server, which has to be one of the
/// supported versions and the one that takes changes.
async fn fitness(connection: &mut Connection) -> Result<()> {
    let refused = |what: String| {
        tracing::error!("{what}");
        Err(Error::new(ErrorCode::StoreUnavailable, what))
    };
    let row = sqlx::raw_sql(
        "SELECT current_setting('server_version_num') AS version,
                current_setting('server_encoding') AS encoding,
                pg_is_in_recovery() AS replica",
    )
    .fetch_one(connection)
    .await
    .map_err(db)?;
    let version: String = row.try_get("version").map_err(db)?;
    if let Some(what) = wrong_version(&version) {
        return refused(what);
    }
    let encoding: String = row.try_get("encoding").map_err(db)?;
    if encoding != "UTF8" {
        return refused(format!(
            "The database has the encoding {encoding}, and the Studio needs one that was made \
             with UTF8."
        ));
    }
    if row.try_get("replica").map_err(db)? {
        return refused("The database is a replica that takes no changes.".into());
    }
    Ok(())
}

/// What is wrong with a server of this version, as its `server_version_num`.
fn wrong_version(number: &str) -> Option<String> {
    let major = number.parse::<u32>().unwrap_or(0) / 10_000;
    (!SUPPORTED.contains(&major)).then(|| {
        format!(
            "The database is PostgreSQL {major}, and the Studio needs one from {} to {}.",
            SUPPORTED.start(),
            SUPPORTED.end()
        )
    })
}

fn restore_stands(marker: &str) -> Error {
    Error::new(
        ErrorCode::StoreUnavailable,
        format!(
            "A restore of this store has not ended: the schema {marker} stands. Run \
             `openseat-studio restore` again to its end."
        ),
    )
}

fn may_not_create() -> Error {
    Error::new(
        ErrorCode::StoreUnavailable,
        "The database has no store of the Studio, and its account may not make one: it needs \
         the right CREATE on the database.",
    )
}

/// Begins one step of the schema. The holder of the lease does it, and a long
/// step is not cut.
async fn begin_step(store: &Migrator) -> Result<Tx> {
    let mut tx = store.begin_under_lease().await?;
    tx.execute("SET LOCAL statement_timeout TO 0")
        .await
        .map_err(db)?;
    Ok(tx)
}

fn reader(store: &Migrator) -> PgPool {
    store.readers()
}

#[cfg(test)]
mod tests;
