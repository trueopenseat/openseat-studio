use super::*;
use crate::model::Lease;
use crate::repo::{Audit, Installation};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::id::InstanceId;
use std::sync::atomic::Ordering;

pub(super) const NOW: Timestamp = Timestamp::from_millis(1_000_000);
pub(super) const TTL: Duration = Duration::from_secs(30);

/// A directory of its own, removed at the end.
pub(super) struct Dir(PathBuf);

impl Dir {
    pub(super) fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("studio-store-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    /// SQLite is always there. Postgres may not be.
    pub(super) fn ready() -> Option<Self> {
        Some(Self::new())
    }
    pub(super) fn file(&self) -> PathBuf {
        self.0.join("studio.db")
    }
    pub(super) async fn open(&self) -> Result<SqliteStore> {
        SqliteStore::open(&self.file(), Duration::from_secs(5), NOW).await
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn event() -> NewAuditEvent {
    NewAuditEvent::new(AuditKind::UserCreated, Actor::SYSTEM, Outcome::Success)
}

#[tokio::test]
async fn an_installation_keeps_its_id_and_has_one_server() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let id = store.installation_id().await.unwrap();
    assert_eq!(
        dir.open().await.err().unwrap().code,
        ErrorCode::ServerAlreadyRunning
    );
    store.close().await;
    let again = dir.open().await.unwrap();
    assert_eq!(again.installation_id().await.unwrap(), id);
    assert_eq!(
        again.facts().await.unwrap().schema_version,
        MIGRATIONS.last().unwrap().version
    );
    again.close().await;
}

/// A child between its fork and its `exec` has a copy of the lock file. That
/// copy keeps nobody from the store once it is closed.
#[tokio::test]
async fn a_copy_of_the_lock_file_holds_no_closed_store() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let copy = {
        let lock = store.lock.lock().unwrap();
        lock.as_ref().unwrap().try_clone().unwrap()
    };
    store.close().await;
    dir.open().await.unwrap().close().await;
    drop(copy);
}

#[tokio::test]
async fn a_newer_store_is_served_only_where_nothing_was_removed() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let set = |oldest: &'static str| {
        let writer = store.writer.clone();
        async move {
            sqlx::query("UPDATE schema_version SET version = 99, min_binary_version = ?")
                .bind(oldest)
                .execute(&writer)
                .await
                .unwrap();
        }
    };
    set("0.1.0").await;
    assert!(migrate(&store.writer, NOW).await.is_ok());
    set("99.0.0").await;
    let error = migrate(&store.writer, NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreSchemaNewer);
    store.close().await;
}

#[tokio::test]
async fn one_instance_holds_the_lease() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let first = store
        .take_lease(InstanceId::new(), TTL, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.epoch, 1);
    assert!(
        store
            .take_lease(InstanceId::new(), TTL, NOW)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.begin_under_lease().await.is_ok());

    let later = NOW.plus(TTL);
    let mine = store.epoch.load(Ordering::SeqCst);
    let second = store
        .take_lease(InstanceId::new(), TTL, later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.epoch, 2);
    assert!(!store.renew_lease(first, TTL, later).await.unwrap());
    // As the first instance sees it, which does not know yet.
    store.epoch.store(mine, Ordering::SeqCst);
    let error = store.begin_under_lease().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);

    store.release_lease(second, later).await.unwrap();
    assert!(
        store
            .take_lease(InstanceId::new(), TTL, later)
            .await
            .unwrap()
            .is_some()
    );
    store.close().await;
}

/// RECN-02 rule 1: a server whose answer was lost finds its own lease, with
/// a new epoch, and what it began under the one before changes nothing.
#[tokio::test]
async fn a_take_whose_answer_was_lost_is_repeated() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let own = InstanceId::new();
    let first = store.take_lease(own, TTL, NOW).await.unwrap().unwrap();
    let again = store.take_lease(own, TTL, NOW).await.unwrap();
    let again = again.expect("its own lease");
    assert_eq!((again.holder, again.epoch), (own, first.epoch + 1));
    assert!(store.begin_under_lease().await.is_ok());
    // Another one still waits for it.
    let other = store.take_lease(InstanceId::new(), TTL, NOW).await;
    assert_eq!(other.unwrap(), None);

    assert!(!store.renew_lease(first.clone(), TTL, NOW).await.unwrap());
    store.epoch.store(first.epoch, Ordering::SeqCst);
    let error = store.begin_under_lease().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    store.close().await;
}

/// AT-SESS-07-3: a lease that has not moved can be taken before its end, and
/// a write on an earlier reading of the row matches nothing.
#[tokio::test]
async fn a_lease_that_moved_is_not_taken_by_an_old_reading() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let first = store.take_lease(InstanceId::new(), TTL, NOW).await;
    let first = first.unwrap().unwrap();
    let next = InstanceId::new();
    let take = |seen: Lease| store.take_still_lease(seen, next, TTL, NOW);
    let a_moment = std::time::Duration::from_millis(1);
    assert!(
        store
            .renew_lease(first.clone(), TTL, NOW.plus(a_moment))
            .await
            .unwrap()
    );
    assert_eq!(take(first.clone()).await.unwrap(), None);
    let now = store.facts().await.unwrap().lease.unwrap();
    let taken = take(now.clone()).await.unwrap().unwrap();
    assert_eq!((taken.holder, taken.epoch), (next, 2));
    // It works as any other lease: the last holder has lost it.
    assert!(store.begin_under_lease().await.is_ok());
    assert!(!store.renew_lease(first, TTL, NOW).await.unwrap());
    assert_eq!(take(now).await.unwrap(), None);
    store.close().await;
}

/// INV-AUD-01: a change and its event stand or fall together, and the log
/// only grows.
#[tokio::test]
async fn events_are_numbered_in_order_and_never_changed() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    store.record(vec![event(), event()], NOW).await.unwrap();
    // A change that fails takes its events and their numbers with it.
    let mut tx = store.begin().await.unwrap();
    audit::append(&mut tx, vec![event()], NOW).await.unwrap();
    drop(tx);
    store.record(vec![event()], NOW).await.unwrap();
    let seqs: Vec<i64> = sqlx::query_scalar("SELECT seq FROM audit_events ORDER BY seq")
        .fetch_all(&store.readers)
        .await
        .unwrap();
    assert_eq!(seqs, [1, 2, 3]);
    for sql in [
        "UPDATE audit_events SET reason = 'x'",
        "DELETE FROM audit_events",
    ] {
        assert!(
            sqlx::query(sql).execute(&store.writer).await.is_err(),
            "{sql}"
        );
    }
    store.close().await;
}

#[tokio::test]
async fn check_leaves_no_file_behind() {
    let dir = Dir::new();
    dir.open().await.unwrap().close().await;
    let names = || {
        let mut names: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = names();
    let pool = SqlitePool::connect_with(options_for_check(&dir.file()).unwrap())
        .await
        .unwrap();
    let version: i64 = sqlx::query_scalar("SELECT version FROM schema_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(version, MIGRATIONS.last().unwrap().version);
    pool.close().await;
    assert_eq!(names(), before);
}

/// DL-305: a command of the host works beside the server and never makes or
/// changes a store.
#[tokio::test]
async fn a_host_command_opens_a_store_that_a_server_made() {
    let dir = Dir::new();
    let wait = Duration::from_secs(5);
    let error = SqliteStore::open_beside(&dir.file(), wait)
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    assert!(!dir.file().exists());

    let server = dir.open().await.unwrap();
    server
        .take_lease(InstanceId::new(), TTL, NOW)
        .await
        .unwrap();
    let command = SqliteStore::open_beside(&dir.file(), wait).await.unwrap();
    assert_eq!(
        command.installation_id().await.unwrap(),
        server.installation_id().await.unwrap()
    );
    command.record(vec![event()], NOW).await.unwrap();
    server.record(vec![event()], NOW).await.unwrap();
    assert!(command.begin_under_lease().await.is_err());
    command.close().await;
    let check = SqliteStore::open_for_check(&dir.file()).await.unwrap();
    assert!(check.facts().await.unwrap().lease.is_some());
    assert!(check.record(vec![event()], NOW).await.is_err());
    check.close().await;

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
        let opened = SqliteStore::open_beside(&dir.file(), wait).await;
        assert_eq!(opened.as_ref().err().map(|e| e.code), code, "{sql}");
        if let Ok(store) = opened {
            store.close().await;
        }
    }
    server.close().await;
}

/// DATA-03: a step of the schema that fails half way leaves nothing of
/// itself, and the store as it was.
#[tokio::test]
async fn a_migration_that_fails_changes_nothing() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let id = store.installation_id().await.unwrap();
    let step = |version, sql| Migration {
        version,
        sql,
        min_binary_version: Some("0.1.0"),
    };
    let next = MIGRATIONS.last().unwrap().version + 1;
    let half =
        "CREATE TABLE half (a); UPDATE meta SET created_at = 7; INSERT INTO nowhere VALUES (1)";
    let steps = [
        step(next, "CREATE TABLE whole (a)"),
        step(next + 1, half),
        step(next + 2, "CREATE TABLE late (a)"),
    ];
    let error = migrate_by(&steps, &store.writer, NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreMigrationFailed);
    assert_eq!(error.detail["version"], next + 1);
    let made = "SELECT name FROM sqlite_schema WHERE name IN ('whole', 'half', 'late')";
    let made: Vec<String> = sqlx::query_scalar(made)
        .fetch_all(&store.writer)
        .await
        .unwrap();
    assert_eq!(made, ["whole"]);
    let created: i64 = sqlx::query_scalar("SELECT created_at FROM meta")
        .fetch_one(&store.writer)
        .await
        .unwrap();
    assert_eq!(created, NOW.millis());
    assert_eq!(store.facts().await.unwrap().schema_version, next);
    // A repaired step goes on from there.
    let steps = [step(next + 1, "CREATE TABLE half (a)")];
    let again = migrate_by(&steps, &store.writer, NOW).await.unwrap();
    assert_eq!(again, id);
    assert_eq!(store.facts().await.unwrap().schema_version, next + 1);
    store.close().await;
}

/// Every connection that writes waits for the disk at each commit.
#[tokio::test]
async fn a_commit_is_on_the_disk_when_it_is_answered() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let beside = SqliteStore::open_beside(&dir.file(), TTL).await.unwrap();
    for store in [&store, &beside] {
        let level: i64 = sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&store.writer)
            .await
            .unwrap();
        assert_eq!(level, 2, "FULL");
    }
    beside.close().await;
    store.close().await;
}

/// AT-DEPL-04-1: the snapshot is one state of the store, made beside a server
/// that has it open, and what comes later is not in it.
#[tokio::test]
async fn a_backup_is_one_state_of_a_store_in_use() {
    use crate::AnyStore;
    use crate::backup::{Standing, StoreKind, Target};
    use crate::repo::Upkeep;
    use openseat_studio_types::time::SystemClock;
    let dir = Dir::new();
    let server = dir.open().await.unwrap();
    server.record(vec![event()], NOW).await.unwrap();
    // Somebody writes all the time.
    let writer = server.clone();
    let writing = tokio::spawn(async move {
        loop {
            writer.record(vec![event(), event()], NOW).await.unwrap();
        }
    });
    let config = dir.0.join("source.toml");
    std::fs::write(&config, "[server]\n").unwrap();
    let beside = SqliteStore::open_beside(&dir.file(), Duration::from_secs(5)).await;
    let beside = AnyStore::Sqlite(beside.unwrap());
    let target = Target::make(&dir.0.join("backup")).unwrap();
    let backup = beside
        .back_up(target, &config, vec![], &SystemClock)
        .await
        .unwrap();
    writing.abort();
    let id = server.installation_id().await.unwrap();
    assert_eq!(backup.manifest.installation_id, id);
    assert_eq!(backup.manifest.store_kind, StoreKind::Sqlite);
    assert_eq!(
        backup.manifest.schema_version,
        MIGRATIONS.last().unwrap().version
    );
    assert_eq!(backup.record().standing(), Standing::Verified);

    let copy = SqliteStore::open_for_check(&backup.snapshot())
        .await
        .unwrap();
    // Every change of the writer is there as a whole or not at all.
    let (count, last) = copy.count_audit_events(Default::default()).await.unwrap();
    assert_eq!(count % 2, 1);
    assert_eq!(count, last);
    let whole: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&copy.readers())
        .await
        .unwrap();
    assert_eq!(whole, "ok");
    copy.close().await;
    // Reading it has put nothing beside it.
    assert_eq!(backup.record().standing(), Standing::Verified);
    assert_eq!(server.last_backup().await.unwrap(), None);
    beside.close().await;
    server.close().await;
}

/// DL-305: `upgrade prepare` alone works on the store of an older release.
#[tokio::test]
async fn an_older_store_is_opened_for_an_upgrade_and_for_nothing_else() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    store
        .seed("UPDATE schema_version SET version = version - 1")
        .await
        .unwrap();
    let before = store.facts().await.unwrap().schema_version;
    let wait = Duration::from_secs(5);
    let beside = SqliteStore::open_beside(&dir.file(), wait).await;
    assert_eq!(beside.err().unwrap().code, ErrorCode::StoreUnavailable);
    let older = SqliteStore::open_for_upgrade(&dir.file(), wait)
        .await
        .unwrap();
    older.record(vec![event()], NOW).await.unwrap();
    assert_eq!(older.facts().await.unwrap().schema_version, before);
    older.close().await;
    store.close().await;
}

mod restore {
    use super::*;
    use crate::AnyStore;
    use crate::backup::{Backup, Target};
    use crate::restore::{Look, Order, Restorer, judge, judge_old, old_store};
    use openseat_studio_types::config;
    use openseat_studio_types::time::{Clock, SystemClock};

    const PEOPLE: &str = "
        INSERT INTO users (id, name, created_at, row_version) VALUES
          ('0199aa00-0000-7000-8000-00000000000a', 'ana', 1, 1);
        INSERT INTO user_roles (user_id, role) VALUES
          ('0199aa00-0000-7000-8000-00000000000a', 'administrator');
        INSERT INTO sign_in_sessions (id, id_hash, user_id, method, created_at, auth_time,
          last_active_at, expires_at, groups, roles) VALUES
          ('s1', 'h1', '0199aa00-0000-7000-8000-00000000000a', 'local', 1, 1, 1, 9000000000000,
           '[]', '[]');";

    pub(super) fn config(path: PathBuf) -> config::Store {
        config::Store {
            path,
            url_file: None,
            busy_timeout: openseat_studio_types::units::Duration::parse("5s").unwrap(),
            max_connections: 1,
            unused: vec![],
        }
    }

    /// A backup of the store of `dir`, which is closed after it.
    async fn backup(dir: &Dir) -> Backup {
        let store = dir.open().await.unwrap();
        store.seed(PEOPLE).await.unwrap();
        let store = AnyStore::Sqlite(store);
        let file = dir.0.join("source.toml");
        std::fs::write(&file, "[server]\n").unwrap();
        let target = Target::make(&dir.0.join("backup")).unwrap();
        let backup = store.back_up(target, &file, vec![], &SystemClock).await;
        store.close().await;
        backup.unwrap()
    }

    fn names(dir: &Dir) -> Vec<String> {
        let entries = std::fs::read_dir(&dir.0).unwrap();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("studio.db"))
            .collect();
        names.sort();
        names
    }

    async fn users(store: &SqliteStore) -> Vec<String> {
        sqlx::query_scalar("SELECT name FROM users ORDER BY name")
            .fetch_all(&store.readers())
            .await
            .unwrap()
    }

    /// AT-DEPL-04-3: the new store takes the place of the old one, which stays
    /// under the name that the command says.
    #[tokio::test]
    async fn a_backup_takes_the_place_of_the_store() {
        let dir = Dir::new();
        let backup = backup(&dir).await;
        let store = dir.open().await.unwrap();
        store
            .seed("UPDATE users SET name = 'renamed'")
            .await
            .unwrap();
        store.close().await;
        let config = config(dir.file());

        judge(&config, &backup).await.unwrap();
        let old = old_store(&config).await.unwrap();
        judge_old(&old, &backup, &Order::default()).unwrap();
        assert!(!old.is_served(SystemClock.now()));
        let before = names(&dir);
        let look = Look::at(&config, &backup, &SystemClock).await.unwrap();
        assert_eq!(look.ended.sign_in_sessions, 1);
        assert_eq!(look.accounts.len(), 1);
        assert!(look.accounts[0].administrator);
        look.store.close().await;
        assert_eq!(names(&dir), before, "a dry run leaves no trace");

        let restorer = Restorer::begin(&config).await.unwrap();
        let second = Restorer::begin(&config).await;
        assert_eq!(second.err().unwrap().code, ErrorCode::StoreLeaseHeld);
        let served = dir.open().await;
        assert_eq!(served.err().unwrap().code, ErrorCode::ServerAlreadyRunning);
        let done = restorer.run(&backup, &Order::default(), &SystemClock).await;
        let done = done.unwrap();
        assert_eq!(done.ended, look.ended);
        assert!(done.replaced_was_read && done.administrator_left);
        let kept = PathBuf::from(&done.kept.unwrap().names[0]);
        let old = SqliteStore::open_for_check(&kept).await.unwrap();
        assert_eq!(users(&old).await, ["renamed"]);
        old.close().await;
        let new = dir.open().await.unwrap();
        assert_eq!(users(&new).await, ["ana"]);
        assert_eq!(new.installation_id().await.unwrap(), old.installation);
        new.close().await;
        assert_eq!(
            names(&dir),
            [
                "studio.db".to_owned(),
                kept.file_name().unwrap().to_str().unwrap().to_owned(),
                "studio.db.lock".to_owned()
            ]
        );
    }

    /// AT-DEPL-04-3: a store of somebody else is not replaced, and one that a
    /// server has is not either.
    #[tokio::test]
    async fn a_backup_of_another_installation_needs_an_empty_place() {
        let (dir, other) = (Dir::new(), Dir::new());
        let backup = backup(&dir).await;
        let store = other.open().await.unwrap();
        let own = store.installation_id().await.unwrap();
        store.close().await;
        let run = async |config: &config::Store| {
            let restorer = Restorer::begin(config).await.unwrap();
            restorer.run(&backup, &Order::default(), &SystemClock).await
        };
        let error = run(&config(other.file())).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::RestoreRefused);
        let store = other.open().await.unwrap();
        assert_eq!(store.installation_id().await.unwrap(), own);
        store.close().await;
        assert_eq!(names(&other), ["studio.db", "studio.db.lock"]);

        let empty = Dir::new();
        let done = run(&config(empty.file())).await.unwrap();
        assert!(done.kept.is_none() && !done.replaced_was_read);
        let store = empty.open().await.unwrap();
        assert_eq!(
            store.installation_id().await.unwrap(),
            backup.manifest.installation_id
        );
        // A server that was killed left a lease that has not ended.
        let ttl = Duration::from_secs(3600);
        let lease = store.take_lease(InstanceId::new(), ttl, SystemClock.now());
        assert!(lease.await.unwrap().is_some());
        store.close().await;
        let error = run(&config(empty.file())).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    }

    /// AT-DEPL-04-3: a damaged store keeps its log beside it.
    #[tokio::test]
    async fn a_damaged_store_is_kept_with_its_log() {
        let dir = Dir::new();
        let backup = backup(&dir).await;
        std::fs::write(dir.file(), vec![7; 8192]).unwrap();
        std::fs::write(beside(&dir.file(), "-wal"), b"the log").unwrap();
        let config = config(dir.file());
        assert!(old_store(&config).await.unwrap().readable().is_none());
        let allocates = Order {
            allocates: true,
            ..Order::default()
        };
        let run = async |order: Order| {
            let restorer = Restorer::begin(&config).await.unwrap();
            restorer.run(&backup, &order, &SystemClock).await
        };
        // Refused, it is as it was.
        let error = run(allocates.clone()).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::RestoreRefused);
        let log = beside(&dir.file(), "-wal");
        assert_eq!(std::fs::read(&log).unwrap(), b"the log");
        assert_eq!(std::fs::read(dir.file()).unwrap(), vec![7; 8192]);
        assert_eq!(
            names(&dir),
            ["studio.db", "studio.db-wal", "studio.db.lock"]
        );

        let done = run(Order {
            floor: Some(300_000),
            ..allocates
        })
        .await
        .unwrap();
        assert!(!done.replaced_was_read);
        let kept = done.kept.unwrap().names;
        assert_eq!(kept.len(), 2);
        assert_eq!(std::fs::read(&kept[0]).unwrap(), vec![7; 8192]);
        assert_eq!(std::fs::read(&kept[1]).unwrap(), b"the log");
        let new = dir.open().await.unwrap();
        assert_eq!(users(&new).await, ["ana"]);
        new.close().await;
    }

    /// A store that another program has open is not replaced: its log cannot be
    /// taken away from under that program, and nobody says that it is damaged.
    #[tokio::test]
    async fn a_store_that_another_program_has_is_not_replaced() {
        let dir = Dir::new();
        let backup = backup(&dir).await;
        let mut config = config(dir.file());
        config.busy_timeout = openseat_studio_types::units::Duration::parse("100ms").unwrap();
        let store = dir.open().await.unwrap();
        let shell = async || {
            use sqlx::Connection as _;
            let options = SqliteConnectOptions::new().filename(dir.file());
            sqlx::SqliteConnection::connect_with(&options)
                .await
                .unwrap()
        };
        let run = async || {
            let restorer = Restorer::begin(&config).await.unwrap();
            restorer.run(&backup, &Order::default(), &SystemClock).await
        };
        // One in the middle of reading, so that the log stays.
        let mut reads = shell().await;
        sqlx::raw_sql("BEGIN; SELECT COUNT(*) FROM users")
            .execute(&mut reads)
            .await
            .unwrap();
        store
            .seed("UPDATE users SET name = 'renamed'")
            .await
            .unwrap();
        store.close().await;
        let error = run().await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StoreLeaseHeld, "{error}");
        let whole = [
            "studio.db",
            "studio.db-shm",
            "studio.db-wal",
            "studio.db.lock",
        ];
        assert_eq!(names(&dir), whole);
        let after = SqliteStore::open_for_check(&dir.file()).await.unwrap();
        assert_eq!(users(&after).await, ["renamed"]);
        after.close().await;

        // One that only has it open.
        sqlx::raw_sql("COMMIT").execute(&mut reads).await.unwrap();
        let error = run().await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StoreLeaseHeld, "{error}");
        assert_eq!(names(&dir), whole);

        sqlx::Connection::close(reads).await.unwrap();
        let done = run().await.unwrap();
        assert!(done.replaced_was_read);
    }

    /// A sound store whose log cannot be folded in is read all the same, and is
    /// kept with its log.
    #[tokio::test]
    async fn a_store_that_cannot_be_written_is_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new();
        let backup = backup(&dir).await;
        let store = dir.open().await.unwrap();
        store.seed("DELETE FROM user_roles").await.unwrap();
        let held: Vec<_> = ["", "-wal"]
            .map(|side| (side, std::fs::read(beside(&dir.file(), side)).unwrap()))
            .into();
        store.close().await;
        for (side, bytes) in held {
            std::fs::write(beside(&dir.file(), side), bytes).unwrap();
        }
        let mode = std::fs::Permissions::from_mode(0o400);
        std::fs::set_permissions(dir.file(), mode).unwrap();
        let restorer = Restorer::begin(&config(dir.file())).await.unwrap();
        let done = restorer.run(&backup, &Order::default(), &SystemClock).await;
        let done = done.unwrap();
        assert!(done.replaced_was_read);
        assert_eq!(done.set_back.len(), 1, "{:?}", done.set_back);
        assert!(!done.administrator_left);
    }

    /// OPS-03: a manifest that says something else than its snapshot is no
    /// manifest of it.
    #[tokio::test]
    async fn a_manifest_that_contradicts_its_snapshot_is_invalid() {
        let dir = Dir::new();
        let backup = backup(&dir).await;
        let config = config(dir.file());
        for (name, value) in [
            ("installation_id", InstallationId::new().to_string().into()),
            ("schema_version", (own_version() - 1).into()),
            ("min_binary_version", "0.0.1".into()),
        ] {
            let file = backup.directory.join(crate::backup::MANIFEST);
            let before = std::fs::read(&file).unwrap();
            let mut members: serde_json::Value = serde_json::from_slice(&before).unwrap();
            members[name] = value;
            std::fs::write(&file, members.to_string()).unwrap();
            let changed = Backup::read(&backup.directory).unwrap();
            let look = Look::at(&config, &changed, &SystemClock).await;
            let error = look.err().expect(name);
            assert_eq!(error.code, ErrorCode::BackupInvalid, "{name}");
            std::fs::write(&file, before).unwrap();
        }
    }

    /// DL-286: what is restored is what the checksum was given for.
    #[tokio::test]
    async fn a_snapshot_that_changed_since_it_was_read_is_not_restored() {
        let dir = Dir::new();
        let backup = backup(&dir).await;
        let store = dir.open().await.unwrap();
        store
            .seed("UPDATE users SET name = 'mallory'")
            .await
            .unwrap();
        sqlx::query("VACUUM INTO $1")
            .bind(dir.0.join("other").to_str().unwrap())
            .execute(&store.writer)
            .await
            .unwrap();
        store.seed("UPDATE users SET name = 'ana'").await.unwrap();
        store.close().await;
        std::fs::copy(dir.0.join("other"), backup.snapshot()).unwrap();
        let restorer = Restorer::begin(&config(dir.file())).await.unwrap();
        let done = restorer.run(&backup, &Order::default(), &SystemClock).await;
        assert_eq!(done.unwrap_err().code, ErrorCode::BackupInvalid);
        let store = dir.open().await.unwrap();
        assert_eq!(users(&store).await, ["ana"]);
        store.close().await;
        assert_eq!(names(&dir), ["studio.db", "studio.db.lock"]);
    }

    /// A backup of a release before is brought to this one, and one that this
    /// program may not serve is refused.
    #[tokio::test]
    async fn the_version_of_a_backup_is_judged() {
        let dir = Dir::new();
        let mut backup = backup(&dir).await;
        let config = config(dir.file());
        backup.manifest.min_binary_version = "99.0.0".into();
        backup.manifest.schema_version = 99;
        let error = judge(&config, &backup).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StoreSchemaNewer);
        backup.manifest.min_binary_version = "0.1.0".into();
        judge(&config, &backup).await.unwrap();
        backup.manifest.store_kind = crate::backup::StoreKind::Postgres;
        let error = judge(&config, &backup).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::RestoreRefused);

        // The schema of the third version, as a release before had it.
        let old = Dir::new();
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(old.file())
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        migrate_by(&MIGRATIONS[..3], &pool, NOW).await.unwrap();
        sqlx::raw_sql(PEOPLE).execute(&pool).await.unwrap();
        close_pool(&pool).await;
        let store = SqliteStore::open_for_upgrade(&old.file(), Duration::from_secs(5)).await;
        let store = AnyStore::Sqlite(store.unwrap());
        let file = old.0.join("source.toml");
        std::fs::write(&file, "[server]\n").unwrap();
        let target = Target::make(&old.0.join("backup")).unwrap();
        let backup = store.back_up(target, &file, vec![], &SystemClock).await;
        let backup = backup.unwrap();
        store.close().await;
        assert_eq!(backup.manifest.schema_version, 3);
        let empty = Dir::new();
        let config = super::restore::config(empty.file());
        let look = Look::at(&config, &backup, &SystemClock).await.unwrap();
        assert_eq!(look.ended.sign_in_sessions, 1);
        look.store.close().await;
        let restorer = Restorer::begin(&config).await.unwrap();
        let done = restorer.run(&backup, &Order::default(), &SystemClock).await;
        let done = done.unwrap();
        assert_eq!(done.schema_version_from, 3);
        assert_eq!(done.schema_version_to, own_version());
        let store = empty.open().await.unwrap();
        assert_eq!(store.facts().await.unwrap().schema_version, own_version());
        store.close().await;
    }
}
