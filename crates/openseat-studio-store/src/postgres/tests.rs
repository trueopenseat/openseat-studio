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

/// RECN-02 rule 1: a server whose answer was lost finds its own lease, with
/// a new epoch, and what it began under the one before changes nothing.
#[tokio::test]
async fn a_take_whose_answer_was_lost_is_repeated() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.open().await.unwrap();
    let own = InstanceId::new();
    let first = store.take_lease(own, TTL, NOW).await.unwrap().unwrap();
    let again = store.take_lease(own, TTL, NOW).await.unwrap();
    let again = again.expect("its own lease");
    assert_eq!((again.holder, again.epoch), (own, first.epoch + 1));
    assert!(store.begin_under_lease().await.is_ok());
    // Another one still waits for it.
    assert_eq!(take(&store).await, None);

    assert!(!store.renew_lease(first.clone(), TTL, NOW).await.unwrap());
    store.epoch.store(first.epoch, Ordering::SeqCst);
    let error = store.begin_under_lease().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    store.close().await;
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

/// A store as a program that knew the first step only has left it.
async fn of_version_one(dir: &Dir) -> PostgresStore {
    let store = dir.connect().await;
    store.seed("CREATE SCHEMA openseat_studio").await.unwrap();
    let mut tx = store.begin().await.unwrap();
    migrations::mark_table(&mut tx).await.unwrap();
    migrations::apply_in(&mut tx, &MIGRATIONS[0], NOW)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    store
}

/// AT-DEPL-03-3: the holder brings an old store to this version and says so,
/// a store that is too new is refused, and a waiting server changes nothing.
#[tokio::test]
async fn the_holder_migrates() {
    let Some(dir) = Dir::ready() else { return };
    let store = of_version_one(&dir).await;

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

/// Another program that has read a table and not ended its transaction, as a
/// dump does.
async fn reads(dir: &Dir, table: &str) -> Connection {
    let mut reader = Connection::connect_with(&dir.address().await.options)
        .await
        .unwrap();
    let sql = format!("BEGIN; LOCK TABLE openseat_studio.{table} IN ACCESS SHARE MODE");
    reader.execute(sqlx::AssertSqlSafe(sql)).await.unwrap();
    reader
}

/// The events of migrations: how each ended, and from and to which version.
async fn migrated(store: &PostgresStore) -> Vec<(String, i64, i64)> {
    sqlx::query_as(
        "SELECT outcome, (detail::jsonb ->> 'schema_version_from')::bigint,
                (detail::jsonb ->> 'schema_version_to')::bigint
         FROM audit_events WHERE kind = 'store.migrated' ORDER BY seq",
    )
    .fetch_all(&store.readers())
    .await
    .unwrap()
}

/// Renews as a holder with a lease of 6 seconds does, the shortest that the
/// configuration allows, until `work` has ended. No renewal may fail.
async fn keeps<T>(store: &PostgresStore, lease: &Lease, work: impl Future<Output = T>) -> T {
    let ttl = Duration::from_secs(6);
    let renewals = async {
        for n in 1.. {
            let renewal = store.renew_lease(lease.clone(), ttl, NOW);
            let renewed = tokio::time::timeout(ttl / 3, renewal).await;
            assert!(matches!(renewed, Ok(Ok(true))), "renewal {n}: {renewed:?}");
            tokio::time::sleep(ttl / 3).await;
        }
    };
    tokio::select! {
        done = work => done,
        () = renewals => unreachable!(),
    }
}

/// DATA-03: a step that waits longer than one wait for a table that somebody
/// reads is tried again, and the lease stays meanwhile.
#[tokio::test]
async fn a_migration_that_cannot_get_its_lock_is_tried_again() {
    let Some(dir) = Dir::ready() else { return };
    let store = of_version_one(&dir).await;
    let lease = take(&store).await.unwrap();
    let mut reader = reads(&dir, "session_objects").await;
    let (done, ()) = tokio::join!(keeps(&store, &lease, store.prepare(NOW)), async {
        tokio::time::sleep(Duration::from_secs(7)).await;
        reader.execute("COMMIT").await.unwrap();
    });
    done.unwrap();
    let own = MIGRATIONS.last().unwrap().version;
    assert_eq!(store.facts().await.unwrap().schema_version, own);
    assert_eq!(migrated(&store).await, [("success".to_owned(), 1, own)]);
    store.close().await;
}

/// The same where the table does not become free: that is no failure of the
/// step, and the next start goes on from where this one came to.
#[tokio::test]
async fn a_migration_that_never_gets_its_lock_has_not_failed() {
    let Some(dir) = Dir::ready() else { return };
    let store = of_version_one(&dir).await;
    let lease = take(&store).await.unwrap();
    // The steps before the one that changes this table do not need it.
    let reader = reads(&dir, "meta").await;
    let error = keeps(&store, &lease, store.prepare(NOW)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    let before = migrations::KEY_FINGERPRINT - 1;
    assert_eq!(store.facts().await.unwrap().schema_version, before);
    let first = ("success".to_owned(), 1, before);
    assert_eq!(migrated(&store).await, std::slice::from_ref(&first));

    reader.close().await.unwrap();
    store.prepare(NOW).await.unwrap();
    let own = MIGRATIONS.last().unwrap().version;
    let second = ("success".to_owned(), before, own);
    assert_eq!(migrated(&store).await, [first, second]);
    store.close().await;
}

/// Where the events cannot be written, as while somebody makes an index for
/// them, no step is applied either. The event comes with the last step, so none
/// is ever applied without a word.
#[tokio::test]
async fn a_migration_that_cannot_write_its_event_changes_nothing() {
    let Some(dir) = Dir::ready() else { return };
    let store = of_version_one(&dir).await;
    let lease = take(&store).await.unwrap();
    let mut other = reads(&dir, "meta").await;
    let sql = "COMMIT; BEGIN; LOCK TABLE openseat_studio.audit_events IN SHARE MODE";
    other.execute(sql).await.unwrap();
    let error = keeps(&store, &lease, store.prepare(NOW)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    assert_eq!(migrated(&store).await, []);
    assert_eq!(store.facts().await.unwrap().schema_version, 1);

    other.close().await.unwrap();
    store.prepare(NOW).await.unwrap();
    let own = MIGRATIONS.last().unwrap().version;
    assert_eq!(migrated(&store).await, [("success".to_owned(), 1, own)]);
    store.close().await;
}

/// The same for the event of a part of the way, which has no step to come
/// with: it is tried as often as a step.
#[tokio::test]
async fn the_event_of_a_part_of_the_way_waits_for_its_table() {
    let Some(dir) = Dir::ready() else { return };
    let (store, _) = leased(&dir).await;
    let next = MIGRATIONS.last().unwrap().version + 1;
    let step = |version, sql| Migration {
        version,
        sql,
        min_binary_version: None,
    };
    let steps = [
        step(next, "CREATE TABLE whole (a TEXT)"),
        step(
            next + 1,
            "SELECT pg_sleep(3); INSERT INTO nowhere VALUES (1)",
        ),
    ];
    let mut other = reads(&dir, "meta").await;
    other.execute("COMMIT").await.unwrap();
    let (done, ()) = tokio::join!(migrate_by(&steps, &store, NOW), async {
        while store.facts().await.unwrap().schema_version < next {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // It gets the table when the step that fails lets go of it.
        let sql = "BEGIN; LOCK TABLE openseat_studio.audit_events IN SHARE MODE";
        other.execute(sql).await.unwrap();
        tokio::time::sleep(Duration::from_secs(9)).await;
        other.execute("COMMIT").await.unwrap();
    });
    assert_eq!(done.unwrap_err().code, ErrorCode::StoreMigrationFailed);
    let told = [("failed".to_owned(), next - 1, next + 1)];
    assert_eq!(migrated(&store).await, told);
    store.close().await;
}

/// A step and another program that wait for each other: the database ends the
/// step, and it is tried again.
#[tokio::test]
async fn a_migration_that_a_deadlock_ends_is_tried_again() {
    let Some(dir) = Dir::ready() else { return };
    let (store, _) = leased(&dir).await;
    let next = MIGRATIONS.last().unwrap().version + 1;
    let steps = [Migration {
        version: next,
        sql: "ALTER TABLE meta ADD COLUMN later TEXT; ALTER TABLE users ADD COLUMN later TEXT",
        min_binary_version: None,
    }];
    let mut reader = reads(&dir, "users").await;
    // Of two that wait for each other, the one that looks first is ended.
    reader
        .execute("SET deadlock_timeout TO '60s'")
        .await
        .unwrap();
    let (done, ()) = tokio::join!(migrate_by(&steps, &store, NOW), async {
        let waits = "SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
                     WHERE d.datname = current_database() AND l.relation = 'users'::regclass
                         AND NOT l.granted";
        while count(&store, waits).await == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let other = "LOCK TABLE openseat_studio.meta IN ACCESS SHARE MODE; COMMIT";
        reader.execute(other).await.unwrap();
    });
    done.unwrap();
    assert_eq!(store.facts().await.unwrap().schema_version, next);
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

/// What a small number of connections costs is said, and a usual one is not
/// spoken of.
#[test]
fn a_number_of_connections_that_makes_reads_wait_is_told() {
    let told = |most| PostgresStore::narrow(most).unwrap_or_default();
    assert!(told(1).contains("opens two"), "{}", told(1));
    assert!(told(2).contains("wait"), "{}", told(2));
    for most in [3, 10, 100] {
        assert_eq!(PostgresStore::narrow(most), None);
    }
}

/// How many connections the store has, as the database counts them.
async fn connections(dir: &Dir) -> i64 {
    let mut admin = Connection::connect(&dir.server).await.unwrap();
    let count = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname = $1")
        .bind(&dir.name)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    admin.close().await.unwrap();
    count
}

/// RECN-02 rule 2: neither a long step of the schema nor readers that take
/// every connection keep a renewal waiting, and no connection is made anew
/// for it.
async fn a_busy_store_keeps_its_lease(most: u32) {
    let Some(dir) = Dir::ready() else { return };
    dir.open().await.unwrap().close().await;
    let store = PostgresStore::connect(&dir.address().await, most)
        .await
        .unwrap();
    let lease = take(&store).await.unwrap();
    let steps = [Migration {
        version: MIGRATIONS.last().unwrap().version + 1,
        sql: "SELECT pg_sleep(8)",
        min_binary_version: None,
    }];
    keeps(&store, &lease, migrate_by(&steps, &store, NOW))
        .await
        .unwrap();

    let mut readers = tokio::task::JoinSet::new();
    for _ in 0..most {
        let pool = store.readers();
        readers.spawn(async move { sqlx::query("SELECT pg_sleep(8)").execute(&pool).await });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut highest = 0;
    keeps(&store, &lease, async {
        while readers.join_next().await.is_some() {
            highest = highest.max(connections(&dir).await);
        }
    })
    .await;
    let found = store.facts().await.unwrap();
    assert!(found.lease_is_own);
    assert_eq!(found.lease.unwrap().epoch, lease.epoch);
    assert_eq!(store.current().0, 0, "the connections were made anew");
    // The lease has one of its own, also beside the only one.
    assert!(highest <= i64::from(most.max(2)), "{highest} connections");
    store.close().await;
}

#[tokio::test]
async fn one_connection_keeps_the_lease() {
    a_busy_store_keeps_its_lease(1).await;
}

#[tokio::test]
async fn two_connections_keep_the_lease() {
    a_busy_store_keeps_its_lease(2).await;
}

#[tokio::test]
async fn ten_connections_keep_the_lease() {
    a_busy_store_keeps_its_lease(10).await;
}

/// A renewal that was cut off leaves nothing that the next one waits for.
#[tokio::test]
async fn a_renewal_that_was_cut_off_holds_up_no_other() {
    let Some(dir) = Dir::ready() else { return };
    let (store, lease) = leased(&dir).await;
    let mut slow = Connection::connect_with(&dir.address().await.options)
        .await
        .unwrap();
    slow.execute("BEGIN; LOCK TABLE openseat_studio.leases IN SHARE MODE")
        .await
        .unwrap();
    let renew = || store.renew_lease(lease.clone(), TTL, NOW);
    let limit = Duration::from_millis(500);
    assert!(tokio::time::timeout(limit, renew()).await.is_err());
    slow.execute("COMMIT").await.unwrap();
    let next = tokio::time::timeout(limit * 2, renew()).await;
    assert!(next.expect("it waits").unwrap());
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

mod restore {
    use super::*;
    use crate::backup::{Backup, StoreKind, Target};
    use crate::restore::{Look, Old, Order, judge, old_store};
    use crate::{AnyStore, SqliteStore, restore};
    use openseat_studio_types::config;
    use openseat_studio_types::time::SystemClock;
    use std::path::{Path, PathBuf};

    const PEOPLE: &str = "
        INSERT INTO users (id, name, created_at, row_version) VALUES
          ('0199aa00-0000-7000-8000-00000000000a', 'ana', 1, 1);
        INSERT INTO sign_in_sessions (id, id_hash, user_id, method, created_at, auth_time,
          last_active_at, expires_at, groups, roles) VALUES
          ('s1', 'h1', '0199aa00-0000-7000-8000-00000000000a', 'local', 1, 1, 1, 9000000000000,
           '[]', '[]');";

    /// Files of a test, removed at the end.
    struct Files(PathBuf);

    impl Files {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("studio-pg-{}", uuid::Uuid::now_v7()));
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("source.toml"), "[server]\n").unwrap();
            Self(dir)
        }

        async fn config(&self, dir: &Dir) -> config::Store {
            dir.address().await;
            let file = self.0.join("url");
            std::fs::write(&file, dir.with_database(&dir.name)).unwrap();
            config::Store {
                path: PathBuf::new(),
                url_file: Some(file),
                busy_timeout: openseat_studio_types::units::Duration::secs(5),
                max_connections: 4,
                unused: vec![],
            }
        }

        async fn back_up(&self, store: AnyStore, name: &str) -> Backup {
            let target = Target::make(&self.0.join(name)).unwrap();
            let file = self.0.join("source.toml");
            let backup = store.back_up(target, &file, vec![], &SystemClock).await;
            backup.unwrap()
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn schemas(store: &PostgresStore) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT nspname::text FROM pg_namespace WHERE starts_with(nspname, 'openseat')
             ORDER BY 1",
        )
        .fetch_all(&store.readers())
        .await
        .unwrap()
    }

    async fn users(store: &PostgresStore) -> Vec<String> {
        sqlx::query_scalar("SELECT name FROM users ORDER BY name")
            .fetch_all(&store.readers())
            .await
            .unwrap()
    }

    async fn begin(config: &config::Store) -> Result<Restorer> {
        let file = config.url_file.as_deref().unwrap();
        Restorer::begin(&Address::read(file).unwrap()).await
    }

    /// AT-DEPL-04-2, AT-DEPL-04-3: a dump is one state while others write, and
    /// comes back with every row and every guard.
    #[tokio::test]
    async fn a_dump_comes_back_whole() {
        let Some(dir) = Dir::ready() else { return };
        let files = Files::new();
        let config = files.config(&dir).await;
        let store = dir.open().await.unwrap();
        store.seed(PEOPLE).await.unwrap();
        store.record(vec![event()], NOW).await.unwrap();
        let writer = store.clone();
        let writing = tokio::spawn(async move {
            loop {
                writer.record(vec![event(), event()], NOW).await.unwrap();
            }
        });
        let any = AnyStore::Postgres(Box::new(store.clone()));
        let backup = files.back_up(any, "backup").await;
        writing.abort();
        let _ = writing.await;
        let major = store.major().await.unwrap();
        assert_eq!(backup.manifest.postgres_major, Some(major));
        assert_eq!(backup.manifest.cluster_globals_included, Some(false));
        store
            .seed("UPDATE users SET name = 'renamed'")
            .await
            .unwrap();

        judge(&config, &backup).await.unwrap();
        assert!(old_store(&config).await.unwrap().readable().is_some());
        let look = Look::at(&config, &backup, &SystemClock).await.unwrap();
        assert_eq!(look.ended.sign_in_sessions, 1);
        assert_eq!(look.accounts[0].name, "ana");
        look.store.close().await;
        assert_eq!(schemas(&store).await, ["openseat_studio"]);

        // An instance that waits asks through the whole restore, and has the
        // lease only of the store that is whole.
        let waits = dir.connect().await;
        let waiting = tokio::spawn(async move {
            loop {
                if let Ok(Some(_)) = waits.take_lease(InstanceId::new(), TTL, NOW).await {
                    let ended: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM sign_in_sessions WHERE ended_at IS NOT NULL",
                    )
                    .fetch_one(&waits.readers())
                    .await
                    .unwrap();
                    waits.close().await;
                    return ended;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        // It may be first, and then the restore is refused.
        let mut done = None;
        let end = Instant::now() + Duration::from_secs(20);
        while done.is_none() && !waiting.is_finished() && Instant::now() < end {
            let restorer = begin(&config).await.unwrap();
            done = restorer
                .run(&backup, Order::default(), &SystemClock)
                .await
                .ok();
        }
        match done {
            Some(done) => {
                assert_eq!(waiting.await.unwrap(), 1);
                let kept = done.kept.unwrap().names.remove(0);
                assert_eq!(schemas(&store).await, ["openseat_studio".to_owned(), kept]);
            }
            None => assert_eq!(waiting.await.unwrap(), 0),
        }
        store.close().await;
    }

    /// The same without anybody else, so that each row can be looked at.
    #[tokio::test]
    async fn a_dump_takes_the_place_of_the_store() {
        let Some(dir) = Dir::ready() else { return };
        let files = Files::new();
        let config = files.config(&dir).await;
        let store = dir.open().await.unwrap();
        store.seed(PEOPLE).await.unwrap();
        store.record(vec![event(), event()], NOW).await.unwrap();
        let any = AnyStore::Postgres(Box::new(store.clone()));
        let backup = files.back_up(any, "backup").await;
        store
            .seed("UPDATE users SET name = 'renamed'")
            .await
            .unwrap();
        store.close().await;

        let restorer = begin(&config).await.unwrap();
        let second = begin(&config).await;
        assert_eq!(second.err().unwrap().code, ErrorCode::StoreLeaseHeld);
        let done = restorer.run(&backup, Order::default(), &SystemClock).await;
        let done = done.unwrap();
        assert!(done.replaced_was_read);
        let new = dir.open().await.unwrap();
        assert_eq!(users(&new).await, ["ana"]);
        assert_eq!(
            new.installation_id().await.unwrap(),
            backup.manifest.installation_id
        );
        let (count, last) = new.count_audit_events(Default::default()).await.unwrap();
        assert_eq!((count, last), (3, 3));
        let guarded = new.seed("DELETE FROM audit_events").await;
        assert!(guarded.is_err(), "the guard of the audit log came along");
        new.seed("SET search_path TO openseat_studio")
            .await
            .unwrap();
        new.close().await;

        // A lease that somebody holds refuses it and changes nothing.
        let served = dir.connect().await;
        assert!(take(&served).await.is_some());
        let restorer = begin(&config).await.unwrap();
        let error = restorer.run(&backup, Order::default(), &SystemClock).await;
        assert_eq!(error.unwrap_err().code, ErrorCode::StoreLeaseHeld);
        assert_eq!(schemas(&served).await.len(), 2);
        served.close().await;
    }

    /// AT-DEPL-04-3: a restore that was cut leaves a mark that keeps everybody
    /// away, and the next one brings the old store back before it judges.
    #[tokio::test]
    async fn a_cut_restore_is_undone_by_the_next() {
        let Some(dir) = Dir::ready() else { return };
        let files = Files::new();
        let config = files.config(&dir).await;
        let store = dir.open().await.unwrap();
        store.seed(PEOPLE).await.unwrap();
        let any = AnyStore::Postgres(Box::new(store.clone()));
        let backup = files.back_up(any, "backup").await;
        store
            .seed("UPDATE users SET name = 'renamed'")
            .await
            .unwrap();

        let time = "20261224t101530z";
        let (marker, kept) = (
            format!("openseat_studio_restoring_{time}"),
            format!("openseat_studio_before_restore_{time}"),
        );
        let mut cut = begin(&config).await.unwrap();
        let old = cut
            .set_aside(&marker, &kept, &backup, Order::default())
            .await
            .unwrap();
        assert!(matches!(old, Old::Readable(_)));
        let dump = std::fs::File::open(backup.snapshot()).unwrap();
        cut.fill_from_dump(dump).await.unwrap();
        drop(cut);
        let address = dir.address().await;
        for refused in [
            store.no_restore_stands().await.unwrap_err(),
            PostgresStore::open_beside(&address).await.err().unwrap(),
            PostgresStore::open_for_upgrade(&address)
                .await
                .err()
                .unwrap(),
            PostgresStore::open_for_check(&address).await.err().unwrap(),
        ] {
            assert_eq!(refused.code, ErrorCode::StoreUnavailable);
            assert!(refused.message.contains(&marker), "{}", refused.message);
        }
        assert_eq!(super::take(&store).await, None);
        // The dry run speaks of the store that comes back.
        assert!(old_store(&config).await.unwrap().readable().is_some());

        // The lock of the one that was cut ends when the server notices.
        let end = Instant::now() + Duration::from_secs(10);
        let next = loop {
            match begin(&config).await {
                Ok(next) => break next,
                Err(_) if Instant::now() < end => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("{error}"),
            }
        };
        assert_eq!(schemas(&store).await, ["openseat_studio"]);
        assert_eq!(users(&store).await, ["renamed"]);
        assert!(take(&store).await.is_some());
        drop(next);
        store.close().await;
    }

    /// A mark that no restore of this store has made takes nothing away: not a
    /// store that is served, and not for a schema that an earlier one kept.
    #[tokio::test]
    async fn a_mark_of_nobody_takes_no_store_away() {
        let Some(dir) = Dir::ready() else { return };
        let files = Files::new();
        let config = files.config(&dir).await;
        let store = dir.open().await.unwrap();
        store.seed(PEOPLE).await.unwrap();
        assert!(take(&store).await.is_some());
        let marker = "openseat_studio_restoring_20270101t000000z";
        let kept = "openseat_studio_before_restore_20270101t000000z";
        store
            .seed("CREATE SCHEMA openseat_studio_restoring_20270101t000000z")
            .await
            .unwrap();
        for there in [
            &["openseat_studio", marker][..],
            &["openseat_studio", kept, marker],
        ] {
            if there.contains(&kept) {
                store
                    .seed("CREATE SCHEMA openseat_studio_before_restore_20270101t000000z")
                    .await
                    .unwrap();
            }
            for error in [
                begin(&config).await.err().unwrap(),
                old_store(&config).await.err().unwrap(),
            ] {
                assert_eq!(error.code, ErrorCode::RestoreRefused);
                assert!(error.message.contains(marker), "{}", error.message);
            }
            assert_eq!(schemas(&store).await, there);
            assert_eq!(users(&store).await, ["ana"]);
        }

        // Where nothing stands that it could take, the mark goes.
        store
            .seed("DROP SCHEMA openseat_studio_before_restore_20270101t000000z")
            .await
            .unwrap();
        store
            .seed("DROP SCHEMA openseat_studio CASCADE")
            .await
            .unwrap();
        begin(&config).await.unwrap();
        assert!(schemas(&store).await.is_empty());
        store.close().await;
    }

    /// A restore into an empty place that was cut leaves it empty again.
    #[tokio::test]
    async fn a_cut_restore_into_an_empty_place_is_undone() {
        let Some(dir) = Dir::ready() else { return };
        let files = Files::new();
        let config = files.config(&dir).await;
        let store = dir.open().await.unwrap();
        store.seed(PEOPLE).await.unwrap();
        let any = AnyStore::Postgres(Box::new(store.clone()));
        let backup = files.back_up(any, "backup").await;
        store
            .seed("DROP SCHEMA openseat_studio CASCADE")
            .await
            .unwrap();
        let (marker, kept) = (
            "openseat_studio_restoring_20270101t000000z",
            "openseat_studio_before_restore_20270101t000000z",
        );
        let mut cut = begin(&config).await.unwrap();
        cut.set_aside(marker, kept, &backup, Order::default())
            .await
            .unwrap();
        let dump = std::fs::File::open(backup.snapshot()).unwrap();
        cut.fill_from_dump(dump).await.unwrap();
        drop(cut);
        assert_eq!(schemas(&store).await, ["openseat_studio", marker]);
        assert!(matches!(old_store(&config).await.unwrap(), Old::Absent));
        let end = Instant::now() + Duration::from_secs(10);
        while let Err(error) = begin(&config).await {
            assert!(Instant::now() < end, "{error}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(schemas(&store).await.is_empty());
        store.close().await;
    }

    /// DL-286, OPS-03: what is restored is what the checksum was given for, and
    /// its manifest says what it is.
    #[tokio::test]
    async fn a_backup_that_changed_since_it_was_read_is_not_restored() {
        let Some(dir) = Dir::ready() else { return };
        let files = Files::new();
        let config = files.config(&dir).await;
        let store = dir.open().await.unwrap();
        store.seed(PEOPLE).await.unwrap();
        let any = || AnyStore::Postgres(Box::new(store.clone()));
        store
            .seed("UPDATE users SET name = 'mallory'")
            .await
            .unwrap();
        let other = files.back_up(any(), "other").await;
        store.seed("UPDATE users SET name = 'ana'").await.unwrap();
        let dump = files.back_up(any(), "dump").await;
        let lite = sqlite(&files.0.join("studio.db")).await;
        let file = files.back_up(AnyStore::Sqlite(lite.clone()), "file").await;
        lite.seed("UPDATE users SET name = 'mallory'")
            .await
            .unwrap();
        let changed = files
            .back_up(AnyStore::Sqlite(lite.clone()), "changed")
            .await;
        lite.close().await;

        let mut foreign = dump.clone();
        foreign.manifest.installation_id = openseat_studio_types::id::InstallationId::new();
        let look = Look::at(&config, &foreign, &SystemClock).await;
        assert_eq!(look.err().unwrap().code, ErrorCode::BackupInvalid);

        std::fs::copy(other.snapshot(), dump.snapshot()).unwrap();
        std::fs::copy(changed.snapshot(), file.snapshot()).unwrap();
        // The file comes into an empty place, as it is of another store.
        for (backup, left) in [(&dump, &["openseat_studio"][..]), (&file, &[])] {
            if left.is_empty() {
                store
                    .seed("DROP SCHEMA openseat_studio CASCADE")
                    .await
                    .unwrap();
            }
            let restorer = begin(&config).await.unwrap();
            let done = restorer.run(backup, Order::default(), &SystemClock).await;
            assert_eq!(done.unwrap_err().code, ErrorCode::BackupInvalid);
            assert_eq!(schemas(&store).await, left);
            if !left.is_empty() {
                assert_eq!(users(&store).await, ["ana"]);
            }
        }
        store.close().await;
    }

    /// Everything of a table as text, in the order of its first column.
    async fn text_of(store: &PostgresStore, table: &str) -> String {
        let sql = format!(
            "SELECT COALESCE(string_agg(t::text, '|' ORDER BY t::text), '') FROM \"{table}\" t"
        );
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&store.readers())
            .await
            .unwrap()
    }

    /// AT-DEPL-04-5: a SQLite backup comes into an empty database with every
    /// row, or with none.
    #[tokio::test]
    async fn a_sqlite_backup_grows_into_postgres() {
        let Some(dir) = Dir::ready() else { return };
        let files = Files::new();
        let config = files.config(&dir).await;
        let file = files.0.join("studio.db");
        let source = sqlite(&file).await;
        let any = AnyStore::Sqlite(source.clone());
        let backup = files.back_up(any, "backup").await;
        assert_eq!(backup.manifest.store_kind, StoreKind::Sqlite);
        judge(&config, &backup).await.unwrap();
        let restorer = begin(&config).await.unwrap();
        let done = restorer.run(&backup, Order::default(), &SystemClock).await;
        assert!(done.unwrap().kept.is_none());
        let store = dir.connect().await;
        assert_eq!(schemas(&store).await, ["openseat_studio"]);
        for table in restore::rows::tables(&source.readers()).await.unwrap() {
            let sql = format!("SELECT COUNT(*) FROM \"{}\"", table.name);
            let there: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.clone()))
                .fetch_one(&store.readers())
                .await
                .unwrap();
            let here: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .fetch_one(&source.readers())
                .await
                .unwrap();
            // The restore writes its event and its lease.
            let own = i64::from(["audit_events", "leases"].contains(&table.name.as_str()));
            assert_eq!(there, here + own, "{}", table.name);
        }
        assert_eq!(text_of(&store, "users").await.matches("ana").count(), 1);
        let bytes: Vec<u8> = sqlx::query_scalar("SELECT secret_hash FROM agent_credentials")
            .fetch_one(&store.readers())
            .await
            .unwrap();
        assert_eq!(bytes, [0, 255]);
        let order: Vec<String> = sqlx::query_scalar("SELECT id FROM session_events ORDER BY rowid")
            .fetch_all(&store.readers())
            .await
            .unwrap();
        assert_eq!(order, ["z", "a"], "the order of writing");
        // The server takes it as any other store.
        let lease = store.take_lease(InstanceId::new(), TTL, NOW).await.unwrap();
        assert!(lease.is_some());
        store.prepare(NOW).await.unwrap();
        store.record(vec![event()], NOW).await.unwrap();
        store.close().await;
        source.close().await;
    }

    /// A row that Postgres cannot hold ends the restore, and nothing is there.
    #[tokio::test]
    async fn a_sqlite_backup_that_does_not_fit_leaves_nothing() {
        let Some(dir) = Dir::ready() else { return };
        let files = Files::new();
        let config = files.config(&dir).await;
        let source = sqlite(&files.0.join("studio.db")).await;
        source
            .seed("UPDATE users SET display_name = 'a' || char(0) || 'b'")
            .await
            .unwrap();
        let backup = files
            .back_up(AnyStore::Sqlite(source.clone()), "backup")
            .await;
        source.close().await;
        let restorer = begin(&config).await.unwrap();
        let error = restorer.run(&backup, Order::default(), &SystemClock).await;
        assert_eq!(error.unwrap_err().code, ErrorCode::StoreUnavailable);
        let store = dir.connect().await;
        assert!(schemas(&store).await.is_empty());
        store.close().await;
    }

    async fn sqlite(file: &Path) -> SqliteStore {
        let store = SqliteStore::open(file, Duration::from_secs(5), NOW)
            .await
            .unwrap();
        store.seed(PEOPLE).await.unwrap();
        store
            .seed(
                "INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                   generation, intent, intent_attempts, created_at, state_changed_at, row_version)
                 VALUES ('p1', '0199aa00-0000-7000-8000-00000000000a', '{}', 'host', 'h',
                   'stopped', '{}', 1, 'none', 0, 1, 1, 1);
                 INSERT INTO agent_credentials (id, session_id, generation, kind, secret_hash,
                   lookup, expires_at) VALUES ('a1', 'p1', 1, 'agent', x'00ff', x'00', 1);
                 INSERT INTO session_events (id, session_id, at, to_state, reason, actor_kind,
                   generation) VALUES ('z', 'p1', 1, 'pending', 'queued', 'user', 1),
                   ('a', 'p1', 1, 'starting', 'queued', 'user', 1);",
            )
            .await
            .unwrap();
        store.record(vec![event(), event()], NOW).await.unwrap();
        store
    }
}
