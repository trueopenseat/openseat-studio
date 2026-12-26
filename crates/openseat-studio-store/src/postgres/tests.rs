//! The tests of what only Postgres has, and the database that the tests of
//! `src/sql` run in.
//!
//! They need a server: `OPENSEAT_TEST_POSTGRES_URL` holds the address of an
//! account that may make databases, and `scripts/postgres-tests.sh` starts
//! one. Without it each test says that it was skipped, and with
//! `OPENSEAT_TEST_POSTGRES_REQUIRED` it fails.

use super::*;
use crate::model::Lease;
use crate::repo::{Audit, Installation};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::id::InstanceId;
use std::io::Write;
use std::sync::atomic::Ordering;

pub(super) const NOW: Timestamp = Timestamp::from_millis(1_000_000);
pub(super) const TTL: Duration = Duration::from_secs(30);

/// A database of its own, removed at the end.
pub(super) struct Dir {
    server: String,
    name: String,
    made: tokio::sync::OnceCell<()>,
}

impl Dir {
    pub(super) fn ready() -> Option<Self> {
        let Ok(server) = std::env::var("OPENSEAT_TEST_POSTGRES_URL") else {
            assert!(
                std::env::var_os("OPENSEAT_TEST_POSTGRES_REQUIRED").is_none(),
                "OPENSEAT_TEST_POSTGRES_URL has to name a Postgres server"
            );
            // Past the capture of the test runner, which hides what a test
            // that passes has printed.
            let test = std::thread::current();
            let line = format!(
                "SKIPPED, no Postgres in OPENSEAT_TEST_POSTGRES_URL: {}\n",
                test.name().unwrap_or("?")
            );
            let _ = std::io::stderr().write_all(line.as_bytes());
            return None;
        };
        Some(Self {
            server,
            name: format!("studio_{}", uuid::Uuid::now_v7().simple()),
            made: tokio::sync::OnceCell::new(),
        })
    }

    /// The address of the server with another database in it.
    fn with_database(&self, name: &str) -> String {
        let (base, query) = self.server.split_once('?').unwrap_or((&self.server, ""));
        let end = base.rfind('/').unwrap();
        format!("{}/{name}?{query}", &base[..end])
    }

    async fn run(&self, sql: String) {
        let mut admin = Connection::connect(&self.server).await.unwrap();
        admin.execute(sqlx::AssertSqlSafe(sql)).await.unwrap();
        admin.close().await.unwrap();
    }

    /// The address of the database, which this makes.
    pub(super) async fn address(&self) -> Address {
        self.made
            .get_or_init(|| {
                // With the order of a language, which the store must not take.
                self.run(format!(
                    "CREATE DATABASE {} TEMPLATE template0 ENCODING 'UTF8'
                         LOCALE_PROVIDER icu ICU_LOCALE 'en' LOCALE 'C'",
                    self.name
                ))
            })
            .await;
        Address::parse(&self.with_database(&self.name)).unwrap()
    }

    pub(super) async fn connect(&self) -> PostgresStore {
        let address = self.address().await;
        PostgresStore::connect(&address, 4).await.unwrap()
    }

    /// The store as a server that has made it, which holds no lease.
    pub(super) async fn open(&self) -> Result<PostgresStore> {
        let store = self.connect().await;
        let lease = store.take_lease(InstanceId::new(), TTL, NOW).await?;
        // A test can open it beside a server that holds it.
        if let Some(lease) = lease {
            store.prepare(NOW).await?;
            store.release_lease(lease, NOW).await?;
            store.epoch.store(0, Ordering::SeqCst);
        }
        Ok(store)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        if !self.made.initialized() {
            return;
        }
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(self.run(format!("DROP DATABASE {} WITH (FORCE)", self.name)));
            });
        });
    }
}

fn event() -> NewAuditEvent {
    NewAuditEvent::new(AuditKind::UserCreated, Actor::SYSTEM, Outcome::Success)
}

async fn take(store: &PostgresStore) -> Option<Lease> {
    let taken = store.take_lease(InstanceId::new(), TTL, NOW).await;
    taken.unwrap()
}

async fn leased(dir: &Dir) -> (PostgresStore, Lease) {
    let store = dir.open().await.unwrap();
    let lease = take(&store).await.unwrap();
    (store, lease)
}

async fn count(store: &PostgresStore, sql: &'static str) -> i64 {
    let count = sqlx::query_scalar(sql).fetch_one(&store.readers()).await;
    count.unwrap()
}

/// DATA-01: what a column is for the other engine, as `pragma table_info`
/// and `information_schema` say it.
type Column = (String, String, bool, Option<String>);

/// AT-DEPL-03-1, AT-DEPL-03-2: both engines have the same tables, columns,
/// types, defaults, keys and indexes, and Postgres compares text by its bytes.
#[tokio::test]
async fn both_engines_have_one_schema() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.open().await.unwrap();
    let file = std::env::temp_dir().join(format!("schema-{}.db", uuid::Uuid::now_v7()));
    let sqlite = crate::SqliteStore::open(&file, Duration::from_secs(5), NOW)
        .await
        .unwrap();
    sqlite.close().await;
    let lite = sqlx::SqlitePool::connect_with(crate::options_for_check(&file).unwrap())
        .await
        .unwrap();
    let pg = store.readers();

    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
         ORDER BY name",
    )
    .fetch_all(&lite)
    .await
    .unwrap();
    let theirs: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = 'openseat_studio'
         ORDER BY tablename::text COLLATE \"C\"",
    )
    .fetch_all(&pg)
    .await
    .unwrap();
    assert_eq!(tables, theirs);
    assert!(tables.len() > 20, "{tables:?}");

    for table in &tables {
        let ours: Vec<Column> = sqlx::query_as(
            "SELECT name, type, \"notnull\" OR pk > 0, dflt_value FROM pragma_table_info($1)
             ORDER BY cid",
        )
        .bind(table)
        .fetch_all(&lite)
        .await
        .unwrap();
        let theirs: Vec<Column> = sqlx::query_as(
            "SELECT column_name::text,
                    CASE data_type WHEN 'bytea' THEN 'BYTEA' ELSE upper(data_type) END,
                    is_nullable = 'NO',
                    regexp_replace(column_default, '::[a-z]+$', '')
             FROM information_schema.columns
             WHERE table_schema = 'openseat_studio' AND table_name = $1
                 AND NOT (table_name = 'session_events' AND column_name = 'rowid')
             ORDER BY ordinal_position",
        )
        .bind(table)
        .fetch_all(&pg)
        .await
        .unwrap();
        assert_eq!(ours, theirs, "{table}");

        // Primary and other unique keys and indexes, by their columns.
        let mut ours: Vec<(bool, String)> = sqlx::query_as(
            "SELECT l.\"unique\" = 1, (SELECT group_concat(name, ',')
                 FROM (SELECT name FROM pragma_index_info(l.name) ORDER BY seqno))
             FROM pragma_index_list($1) l",
        )
        .bind(table)
        .fetch_all(&lite)
        .await
        .unwrap();
        // A key of one INTEGER is the rowid of SQLite and has no index.
        let alone: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM pragma_table_info($1) WHERE pk = 1 AND type = 'INTEGER'",
        )
        .bind(table)
        .fetch_all(&lite)
        .await
        .unwrap();
        ours.extend(alone.into_iter().map(|name| (true, name)));
        let mut theirs: Vec<(bool, String)> = sqlx::query_as(
            "SELECT i.indisunique, (SELECT string_agg(a.attname, ',' ORDER BY k.n)
                 FROM unnest(i.indkey::int[]) WITH ORDINALITY AS k (attnum, n)
                 JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum)
             FROM pg_index i WHERE i.indrelid = to_regclass('openseat_studio.' || $1)",
        )
        .bind(table)
        .fetch_all(&pg)
        .await
        .unwrap();
        ours.sort();
        theirs.sort();
        assert_eq!(ours, theirs, "the indexes of {table}");

        let mut ours: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT \"table\", \"from\", \"to\", on_delete FROM pragma_foreign_key_list($1)",
        )
        .bind(table)
        .fetch_all(&lite)
        .await
        .unwrap();
        let mut theirs: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT t.relname::text, a.attname::text, b.attname::text,
                    CASE c.confdeltype WHEN 'a' THEN 'NO ACTION' WHEN 'c' THEN 'CASCADE' ELSE '?' END
             FROM pg_constraint c JOIN pg_class t ON t.oid = c.confrelid
             JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
             JOIN pg_attribute b ON b.attrelid = c.confrelid AND b.attnum = c.confkey[1]
             WHERE c.contype = 'f' AND c.conrelid = to_regclass('openseat_studio.' || $1)",
        )
        .bind(table)
        .fetch_all(&pg)
        .await
        .unwrap();
        ours.sort();
        theirs.sort();
        assert_eq!(ours, theirs, "the foreign keys of {table}");
    }
    let by_language = "SELECT count(*) FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
         WHERE a.attrelid IN (SELECT oid FROM pg_class
                 WHERE relnamespace = to_regnamespace('openseat_studio') AND relkind = 'r')
             AND t.typname = 'text' AND a.attcollation <> '\"C\"'::regcollation";
    assert_eq!(count(&store, by_language).await, 0);
    lite.close().await;
    std::fs::remove_file(&file).unwrap();
    let _ = std::fs::remove_file(file.with_extension("db.lock"));
    store.close().await;
}

/// AT-DEPL-05-2, AT-DEPL-05-4, RECN-02: one of two servers works, the other
/// waits, and takes over when the first ends or falls silent.
#[tokio::test]
async fn two_servers_have_one_lease_by_the_clock_of_the_database() {
    let Some(dir) = Dir::ready() else { return };
    let (first, lease) = leased(&dir).await;
    let second = dir.connect().await;
    assert_eq!(take(&second).await, None);
    // The clock of a host says nothing: a day later there is no lease either.
    let day = NOW.plus(Duration::from_secs(86_400));
    let early = second.take_lease(InstanceId::new(), TTL, day).await;
    assert_eq!(early.unwrap(), None);

    // The first one ends, and the second takes over at once.
    first.release_lease(lease.clone(), NOW).await.unwrap();
    let next = take(&second).await.unwrap();
    assert_eq!(next.epoch, lease.epoch + 1);
    assert!(!first.renew_lease(lease, TTL, NOW).await.unwrap());
    // The first one does not know it yet, and can change nothing.
    let error = first.begin_under_lease().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    assert!(second.begin_under_lease().await.is_ok());

    // The second one crashes: its lease ends by itself.
    let short = Duration::from_millis(300);
    assert!(second.renew_lease(next, short, NOW).await.unwrap());
    assert_eq!(take(&first).await, None);
    tokio::time::sleep(short * 2).await;
    assert!(take(&first).await.is_some());
    first.close().await;
    second.close().await;
}

/// AT-SESS-07-3, DL-382: a lease that has not moved can be taken before its
/// end, and an old reading takes nothing.
#[tokio::test]
async fn a_lease_that_stood_still_is_taken_once() {
    let Some(dir) = Dir::ready() else { return };
    let (first, lease) = leased(&dir).await;
    let second = dir.connect().await;
    let next = InstanceId::new();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(first.renew_lease(lease.clone(), TTL, NOW).await.unwrap());
    let still = |seen: Lease| second.take_still_lease(seen, next, TTL, NOW);
    assert_eq!(still(lease).await.unwrap(), None);
    let now = second.facts().await.unwrap().lease.unwrap();
    let taken = still(now.clone()).await.unwrap().unwrap();
    assert_eq!((taken.holder, taken.epoch), (next, now.epoch + 1));
    assert_eq!(still(now).await.unwrap(), None);
    first.close().await;
    second.close().await;
}

/// RECN-02 rule 6: a change that has begun ends before the lease moves, and
/// a renewal waits for no change.
#[tokio::test]
async fn a_lease_moves_only_between_two_changes() {
    let Some(dir) = Dir::ready() else { return };
    let (first, lease) = leased(&dir).await;
    let second = dir.connect().await;
    let mut change = first.begin_under_lease().await.unwrap();
    assert!(first.renew_lease(lease.clone(), TTL, NOW).await.unwrap());
    first.release_lease(lease, NOW).await.unwrap();
    let taking = tokio::spawn({
        let second = second.clone();
        async move { take(&second).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!taking.is_finished());
    audit::append(&mut change, vec![event()], NOW)
        .await
        .unwrap();
    change.commit().await.unwrap();
    assert!(taking.await.unwrap().is_some());
    assert_eq!(count(&second, "SELECT count(*) FROM audit_events").await, 1);
    first.close().await;
    second.close().await;
}

/// Two servers that start at once on an empty database make one store.
#[tokio::test]
async fn two_first_starts_make_one_store() {
    let Some(dir) = Dir::ready() else { return };
    let (first, second) = (dir.connect().await, dir.connect().await);
    assert!(!first.exists().await.unwrap());
    let (one, two) = tokio::join!(take(&first), take(&second));
    assert_eq!(usize::from(one.is_some()) + usize::from(two.is_some()), 1);
    assert_eq!(
        first.installation_id().await.unwrap(),
        second.installation_id().await.unwrap()
    );
    first.close().await;
    second.close().await;
}

/// DATA-01, DL-306: nothing is made and no lease is taken beside a restore.
#[tokio::test]
async fn a_restore_keeps_every_server_away() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.connect().await;
    let refused = async || {
        let error = store.take_lease(InstanceId::new(), TTL, NOW).await;
        assert_eq!(error.unwrap_err().code, ErrorCode::StoreUnavailable);
        assert!(!store.exists().await.unwrap());
    };
    let mut restore = Connection::connect_with(&dir.address().await.options)
        .await
        .unwrap();
    restore
        .execute("SELECT pg_advisory_lock(hashtextextended('openseat_studio', 0))")
        .await
        .unwrap();
    refused().await;
    restore.close().await.unwrap();
    store
        .seed("CREATE SCHEMA openseat_studio_restoring_20261224t101530z")
        .await
        .unwrap();
    refused().await;
    let check = PostgresStore::open_for_check(&dir.address().await).await;
    assert_eq!(check.err().unwrap().code, ErrorCode::StoreUnavailable);

    let unmark = "DROP SCHEMA openseat_studio_restoring_20261224t101530z";
    store.seed(unmark).await.unwrap();
    let lease = take(&store).await.unwrap();
    store.release_lease(lease, NOW).await.unwrap();
    store
        .seed("CREATE SCHEMA openseat_studio_restoring_20261224t101530z")
        .await
        .unwrap();
    assert_eq!(take(&store).await, None);
    store.seed(unmark).await.unwrap();
    assert!(take(&store).await.is_some());
    store.close().await;
}

/// CHK-CFG-07, CHK-OPS-01: `check` and a host command make and change nothing.
#[tokio::test]
async fn who_only_looks_makes_nothing() {
    let Some(dir) = Dir::ready() else { return };
    let address = dir.address().await;
    assert!(
        PostgresStore::open_for_check(&address)
            .await
            .unwrap()
            .is_none()
    );
    let beside = PostgresStore::open_beside(&address).await;
    assert_eq!(beside.err().unwrap().code, ErrorCode::StoreUnavailable);

    let (server, _) = leased(&dir).await;
    let check = PostgresStore::open_for_check(&address).await;
    let check = check.unwrap().unwrap();
    assert!(check.facts().await.unwrap().lease.is_some());
    assert!(check.record(vec![event()], NOW).await.is_err());
    check.close().await;

    let command = PostgresStore::open_beside(&address).await.unwrap();
    command.record(vec![event()], NOW).await.unwrap();
    let error = command.begin_under_lease().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    command.close().await;

    for (sql, code) in [
        ("UPDATE schema_version SET version = 99", None),
        (
            "UPDATE schema_version SET min_binary_version = '99.0.0'",
            Some(ErrorCode::StoreSchemaNewer),
        ),
        (
            "UPDATE schema_version SET version = 0",
            Some(ErrorCode::StoreUnavailable),
        ),
    ] {
        server.seed(sql).await.unwrap();
        let opened = PostgresStore::open_beside(&address).await;
        assert_eq!(opened.as_ref().err().map(|e| e.code), code, "{sql}");
        if let Ok(store) = opened {
            store.close().await;
        }
    }
    server.close().await;
}

/// An account that may not make the store is told so, and the refusal of a
/// sign-in names neither the account nor the password.
#[tokio::test]
async fn an_account_without_rights_makes_no_store() {
    let Some(dir) = Dir::ready() else { return };
    let address = dir.address().await;
    let role = format!("weak_{}", uuid::Uuid::now_v7().simple());
    dir.run(format!("CREATE ROLE {role} LOGIN PASSWORD 'pw'"))
        .await;
    let mut weak = address;
    weak.options = weak.options.username(&role).password("pw");
    let store = PostgresStore::connect(&weak, 2).await.unwrap();
    let error = store.take_lease(InstanceId::new(), TTL, NOW).await;
    let error = error.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    assert!(error.message.contains("CREATE"), "{error}");
    let check = PostgresStore::open_for_check(&weak).await.err().unwrap();
    assert!(check.message.contains("CREATE"), "{check}");
    store.close().await;
    dir.run(format!("DROP ROLE {role}")).await;

    let error = PostgresStore::connect(&weak, 2).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    assert!(!format!("{error:?}").contains(&role));
}

/// AT-DEPL-03-3: the holder brings an old store to this version and says so,
/// a store that is too new is refused, and a waiting server changes nothing.
#[tokio::test]
async fn the_holder_migrates() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.connect().await;
    // As a program that knew the first step only has left it.
    store.seed("CREATE SCHEMA openseat_studio").await.unwrap();
    let mut tx = store.begin().await.unwrap();
    migrations::mark_table(&mut tx).await.unwrap();
    migrations::apply_in(&mut tx, &MIGRATIONS[0], NOW)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let error = store.prepare(NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    assert_eq!(store.facts().await.unwrap().schema_version, 1);

    assert!(take(&store).await.is_some());
    let id = store.installation_id().await.unwrap();
    store.prepare(NOW).await.unwrap();
    store.prepare(NOW).await.unwrap();
    let own = MIGRATIONS.last().unwrap().version;
    let facts = store.facts().await.unwrap();
    assert_eq!(facts.schema_version, own);
    assert_eq!(facts.min_binary_version, "0.1.0");
    assert_eq!(store.installation_id().await.unwrap(), id);
    let told: Vec<(String, String)> =
        sqlx::query_as("SELECT outcome, detail FROM audit_events WHERE kind = 'store.migrated'")
            .fetch_all(&store.readers())
            .await
            .unwrap();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].0, "success");
    let detail: serde_json::Value = serde_json::from_str(&told[0].1).unwrap();
    assert_eq!(detail["schema_version_from"], 1);
    assert_eq!(detail["schema_version_to"], own);

    store
        .seed("UPDATE schema_version SET version = 99")
        .await
        .unwrap();
    store.prepare(NOW).await.unwrap();
    store
        .seed("UPDATE schema_version SET min_binary_version = '99.0.0'")
        .await
        .unwrap();
    let error = store.prepare(NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreSchemaNewer);
    store.close().await;
}

/// DATA-03: a step that fails half way leaves nothing of itself, and the
/// store as it was, with an event that says so.
#[tokio::test]
async fn a_migration_that_fails_changes_nothing() {
    let Some(dir) = Dir::ready() else { return };
    let (store, _) = leased(&dir).await;
    let step = |version, sql| Migration {
        version,
        sql,
        min_binary_version: None,
    };
    let next = MIGRATIONS.last().unwrap().version + 1;
    let steps = [
        step(next, "CREATE TABLE whole (a TEXT)"),
        step(
            next + 1,
            "CREATE TABLE half (a TEXT); INSERT INTO nowhere VALUES (1)",
        ),
        step(next + 2, "CREATE TABLE late (a TEXT)"),
    ];
    let error = migrate_by(&steps, &store, NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreMigrationFailed);
    assert_eq!(error.detail["version"], next + 1);
    let made = "SELECT count(*) FROM pg_tables WHERE tablename IN ('whole', 'half', 'late')";
    assert_eq!(count(&store, made).await, 1);
    assert_eq!(store.facts().await.unwrap().schema_version, next);
    let told = "SELECT count(*) FROM audit_events WHERE kind = 'store.migrated'
                AND outcome = 'failed' AND reason = 'store.migration_failed'";
    assert_eq!(count(&store, told).await, 1);
    store.close().await;
}

/// A statement that was prepared before a step of the schema works after it.
#[tokio::test]
async fn a_connection_outlives_no_schema() {
    let Some(dir) = Dir::ready() else { return };
    let (store, _) = leased(&dir).await;
    let users = async || {
        let page = crate::model::Page {
            after: None,
            limit: 10,
        };
        crate::repo::Users::users(&store, None, None, page).await
    };
    for _ in 0..4 {
        users().await.unwrap();
    }
    store
        .seed("ALTER TABLE users ADD COLUMN later TEXT; UPDATE schema_version SET version = 99")
        .await
        .unwrap();
    store.prepare(NOW).await.unwrap();
    for _ in 0..4 {
        users().await.unwrap();
    }
    store.close().await;
}

/// INV-AUD-01 with two processes: the numbers have no gap, no change is lost,
/// and none fails because of another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_of_two_processes_wait_for_each_other() {
    let Some(dir) = Dir::ready() else { return };
    let (server, _) = leased(&dir).await;
    let command = PostgresStore::open_beside(&dir.address().await)
        .await
        .unwrap();
    let mut all = tokio::task::JoinSet::new();
    for n in 0..60 {
        let store = if n % 2 == 0 { &server } else { &command }.clone();
        all.spawn(async move { store.record(vec![event(), event()], NOW).await });
    }
    while let Some(done) = all.join_next().await {
        done.unwrap().unwrap();
    }
    let seqs: Vec<i64> = sqlx::query_scalar("SELECT seq FROM audit_events ORDER BY seq")
        .fetch_all(&server.readers())
        .await
        .unwrap();
    assert_eq!(seqs, (1..=120).collect::<Vec<_>>());
    for sql in [
        "UPDATE audit_events SET reason = 'x'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
    ] {
        assert!(server.seed(sql).await.is_err(), "{sql}");
    }
    command.close().await;
    server.close().await;
}

/// Connections that the database ends are made anew by themselves, and a
/// change that was under way has happened not at all.
#[tokio::test]
async fn a_lost_connection_is_made_anew() {
    let Some(dir) = Dir::ready() else { return };
    let (store, lease) = leased(&dir).await;
    let mut open = store.begin().await.unwrap();
    audit::append(&mut open, vec![event()], NOW).await.unwrap();
    dir.run(format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}'",
        dir.name
    ))
    .await;
    assert!(open.commit().await.is_err());
    assert!(store.renew_lease(lease, TTL, NOW).await.unwrap());
    store.record(vec![event()], NOW).await.unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM audit_events").await, 1);
    store.close().await;
}

/// A connection that never comes back keeps no change away for longer than
/// one wait.
#[tokio::test]
async fn a_writer_that_hangs_is_replaced() {
    let Some(dir) = Dir::ready() else { return };
    let (store, _) = leased(&dir).await;
    let hangs = store.writer().acquire().await.unwrap();
    let error = store.record(vec![event()], NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    store.record(vec![event()], NOW).await.unwrap();
    drop(hangs);
    store.close().await;
}

/// AT-DEPL-03-1: a lock that somebody else holds is waited for 5 seconds, and
/// then the change has not happened. The lock ends with its connection.
#[tokio::test]
async fn at_depl_03_1_a_change_waits_for_a_lock_only_so_long() {
    let Some(dir) = Dir::ready() else { return };
    let (store, _) = leased(&dir).await;
    let other = dir.connect().await;
    let mut held = other.begin_change().await.unwrap();
    // The Studio's own idle change would end after the same 5 seconds.
    held.execute("SET LOCAL idle_in_transaction_session_timeout TO 0")
        .await
        .unwrap();
    let began = Instant::now();
    let error = store.record(vec![event()], NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    let took = began.elapsed().as_millis();
    assert!((4_900..9_000).contains(&took), "{took} ms");
    let waits = tokio::spawn({
        let store = store.clone();
        async move { store.record(vec![event()], NOW).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    dir.run(format!(
        "SELECT pg_terminate_backend(l.pid) FROM pg_locks l
             JOIN pg_database d ON d.oid = l.database
             WHERE d.datname = '{}' AND l.locktype = 'advisory' AND l.granted",
        dir.name
    ))
    .await;
    waits.await.unwrap().unwrap();
    drop(held);
    assert_eq!(count(&store, "SELECT count(*) FROM audit_events").await, 1);
    other.close().await;
    store.close().await;
}

/// AT-DEPL-03-1: another encoding is refused with its name.
#[tokio::test]
async fn at_depl_03_1_a_database_of_another_encoding_is_refused() {
    let Some(dir) = Dir::ready() else { return };
    dir.made
        .get_or_init(|| {
            dir.run(format!(
                "CREATE DATABASE {} TEMPLATE template0 ENCODING 'LATIN1' LOCALE 'C'",
                dir.name
            ))
        })
        .await;
    let error = PostgresStore::connect(&dir.address().await, 2).await;
    let error = error.err().unwrap();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    assert!(error.message.contains("LATIN1"), "{error}");
}

/// `store.max_connections = 1` is allowed, and works.
#[tokio::test]
async fn one_connection_is_enough() {
    let Some(dir) = Dir::ready() else { return };
    let store = PostgresStore::connect(&dir.address().await, 1)
        .await
        .unwrap();
    assert!(take(&store).await.is_some());
    store.prepare(NOW).await.unwrap();
    store.record(vec![event()], NOW).await.unwrap();
    assert!(store.facts().await.unwrap().lease.is_some());
    store.close().await;
}

/// A text with a zero character is a mistake of the caller, and stops no
/// clean-up where it stands in a detail.
#[tokio::test]
async fn a_zero_character_is_refused_or_harmless() {
    let Some(dir) = Dir::ready() else { return };
    let (store, _) = leased(&dir).await;
    let page = crate::model::Page {
        after: None,
        limit: 10,
    };
    let error = crate::repo::Users::users(&store, Some("a\0b".into()), None, page).await;
    assert_eq!(error.unwrap_err().code, ErrorCode::RequestInvalid);
    let refused = NewAuditEvent::new(AuditKind::SshRefused, Actor::ANONYMOUS, Outcome::Denied)
        .with("ssh_user", "a\0\"b\\");
    store.record(vec![refused], NOW).await.unwrap();
    let day = Duration::from_secs(86_400);
    let keep = crate::model::Retention {
        audit: Some(day * 100),
        session_max: day,
        session_tombstone: day,
        sign_in_session: day,
        token: day,
        deleted_user_name: day,
    };
    let done = store.clean_up(keep, NOW.plus(day * 2)).await.unwrap();
    assert_eq!(done, [("audit_names".to_owned(), 1)]);
    let detail: String = sqlx::query_scalar("SELECT detail FROM audit_events")
        .fetch_one(&store.readers())
        .await
        .unwrap();
    let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(detail["ssh_user"], serde_json::Value::Null);
    store.close().await;
}

#[test]
fn a_version_outside_the_supported_ones_is_named() {
    for good in ["150000", "160015", "190002"] {
        assert_eq!(wrong_version(good), None);
    }
    for (bad, named) in [("140011", "PostgreSQL 14"), ("200000", "PostgreSQL 20")] {
        assert!(wrong_version(bad).unwrap().contains(named));
    }
}

/// The modes of TLS against a server whose certificate is for `localhost`
/// and of an authority that the host does not know.
#[tokio::test]
async fn a_certificate_is_checked_as_the_address_says() {
    let of = |name| std::env::var(name).ok();
    let (Some(url), Some(ca)) = (
        of("OPENSEAT_TEST_POSTGRES_TLS_URL"),
        of("OPENSEAT_TEST_POSTGRES_CA"),
    ) else {
        let line = "SKIPPED, scripts/postgres-tests.sh starts a Postgres with TLS\n";
        let _ = std::io::stderr().write_all(line.as_bytes());
        return;
    };
    let by_number = url.replace("@localhost:", "@127.0.0.1:");
    for (url, works) in [
        (format!("{url}?sslmode=verify-full&sslrootcert={ca}"), true),
        (format!("{url}?sslmode=verify-full"), false),
        (
            format!("{by_number}?sslmode=verify-full&sslrootcert={ca}"),
            false,
        ),
        (
            format!("{by_number}?sslmode=verify-ca&sslrootcert={ca}"),
            true,
        ),
        (
            format!("{by_number}?sslmode=require&sslrootcert={ca}"),
            true,
        ),
        (format!("{by_number}?sslmode=require"), true),
    ] {
        let address = Address::parse(&url).unwrap();
        let mode = url.split_once('?').unwrap().1.to_owned();
        match PostgresStore::connect(&address, 1).await {
            Ok(store) => {
                assert!(works, "{mode}");
                let encrypted: bool =
                    sqlx::query_scalar("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
                        .fetch_one(&store.readers())
                        .await
                        .unwrap();
                assert!(encrypted, "{mode}");
                store.close().await;
            }
            Err(error) => {
                assert!(!works, "{mode}");
                assert_eq!(error.code, ErrorCode::StoreUnavailable);
            }
        }
    }
    let wrong = url.replacen(":", ":x", 2).replacen(":x", ":", 1);
    let error = PostgresStore::connect(&Address::parse(&wrong).unwrap(), 1).await;
    assert_eq!(error.err().unwrap().code, ErrorCode::StoreUnavailable);
}
