use super::*;
use crate::repo::{Audit, Installation, Users};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::id::InstanceId;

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
async fn a_query_that_is_not_written_is_a_failure() {
    let dir = Dir::new();
    let store = dir.open().await.unwrap();
    let error = store
        .user(openseat_studio_types::id::UserId::new())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InternalUnexpected);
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
    assert_eq!(version, 1);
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
