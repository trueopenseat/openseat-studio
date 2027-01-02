use super::super::tests::{Dir, TTL};
use super::*;
use crate::model::{AccountUse, CleanupMark, CleanupState, Grace, Page};
use crate::repo::{Audit, HomeCleanups, Installation, Users};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::id::{InstanceId, SessionId, UserId};
use serde_json::{Value, json};

const DAY: Duration = Duration::from_secs(86_400);
/// Day 100 of the clock.
const NOW: Timestamp = Timestamp::from_millis(100 * 86_400_000);

const KEEP: Retention = Retention {
    audit: Some(Duration::from_secs(50 * 86_400)),
    session_max: Duration::from_secs(7 * 86_400),
    session_tombstone: Duration::from_secs(7 * 86_400),
    sign_in_session: Duration::from_secs(30 * 86_400),
    token: Duration::from_secs(30 * 86_400),
    deleted_user_name: Duration::from_secs(20 * 86_400),
};

async fn leased(dir: &Dir) -> Engine {
    let store = dir.open().await.unwrap();
    store
        .take_lease(InstanceId::new(), TTL, NOW)
        .await
        .unwrap()
        .unwrap();
    store
}

async fn texts(store: &Engine, sql: &'static str) -> Vec<String> {
    sqlx::query_scalar(sql)
        .fetch_all(&store.readers())
        .await
        .unwrap()
}

/// SIGN-08: the reason word says which limit passed.
#[tokio::test]
async fn sign_ins_past_their_limit_are_ended_and_later_deleted() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    store
        .seed(
            "INSERT INTO sign_in_sessions (id, id_hash, user_id, method, created_at, auth_time,
                 last_active_at, expires_at, ended_at, end_reason, groups, roles)
             SELECT column1, column1, 'u', 'local', column2 * CAST(86400000 AS BIGINT), 0, 0, column3 * CAST(86400000 AS BIGINT),
                 column4 * CAST(86400000 AS BIGINT), NULL, '[]', '[]'
             FROM (VALUES ('absolute', 90, 97, NULL), ('idle', 99, 100, NULL),
                          ('live', 99, 101, NULL), ('old', 60, 67, 70), ('kept', 60, 67, 71)) AS v",
        )
        .await
        .unwrap();
    let done = store.clean_up(KEEP, NOW).await.unwrap();
    assert_eq!(
        done,
        [
            ("sign_in_sessions_ended".to_owned(), 2),
            ("sign_in_sessions".to_owned(), 1)
        ]
    );
    let left = "SELECT id || ' ' || COALESCE(end_reason, '-') FROM sign_in_sessions ORDER BY id";
    assert_eq!(
        texts(&store, left).await,
        ["absolute absolute", "idle idle", "kept -", "live -"]
    );
    let events = "SELECT kind || ' ' || actor_kind || ' ' || subject_id || ' ' || reason
                  FROM audit_events ORDER BY subject_id";
    assert_eq!(
        texts(&store, events).await,
        [
            "sign_in_session.ended system absolute absolute",
            "sign_in_session.ended system idle idle"
        ]
    );
    assert!(store.clean_up(KEEP, NOW).await.unwrap().is_empty());
    store.close().await;
}

#[tokio::test]
async fn short_lived_rows_go_when_their_time_has_passed() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    store
        .seed(
            "INSERT INTO api_tokens (id, user_id, label, scopes, secret_hash, created_at, expires_at, revoked_at)
             SELECT column1, 'u', '', '[]', '', 0, column2 * CAST(86400000 AS BIGINT), column3 * CAST(86400000 AS BIGINT)
             FROM (VALUES ('expired', 70, NULL), ('revoked', 200, 70), ('recent', 71, NULL), ('live', 200, NULL)) AS v;
             INSERT INTO device_grants (id, device_code_hash, scopes, label, source_address, state,
                 created_at, expires_at, poll_interval)
             SELECT column1, column1, '[]', '', '', 'pending', 0, column2 * CAST(86400000 AS BIGINT), 5
             FROM (VALUES ('gone', 100), ('live', 101)) AS v;
             INSERT INTO idempotency_keys (principal_id, operation, key, request_digest, answer, expires_at)
             VALUES ('u', 'o', 'gone', '', '{}', 100 * CAST(86400000 AS BIGINT)), ('u', 'o', 'live', '', '{}', 101 * CAST(86400000 AS BIGINT));
             INSERT INTO flow_steps (id_hash, kind, source_address, created_at, expires_at, \"values\")
             VALUES ('gone', 'handoff', '', 0, 100 * CAST(86400000 AS BIGINT) - 600000, '{}'),
                    ('counted', 'handoff', '', 0, 100 * CAST(86400000 AS BIGINT) - 599999, '{}');
             INSERT INTO sign_in_throttle (kind, subject, failures)
             VALUES ('pair', 'gone', '[1, 2]'), ('pair', 'empty', '[]'),
                    ('pair', 'live', '[1, ' || (100 * CAST(86400000 AS BIGINT) - 1000) || ']');
             INSERT INTO deleted_users (user_id, name, deleted_at, deleting_actor_kind,
                 home_cleanup_state, home_cleanup_deadline, home_cleanup)
             VALUES ('old', 'ada', 80 * CAST(86400000 AS BIGINT), 'user', '', 0, '[]'),
                    ('new', 'bob', 81 * CAST(86400000 AS BIGINT), 'user', '', 0, '[]');",
        )
        .await
        .unwrap();
    store.clean_up(KEEP, NOW).await.unwrap();
    for (sql, left) in [
        (
            "SELECT id FROM api_tokens ORDER BY id",
            vec!["live", "recent"],
        ),
        ("SELECT id FROM device_grants", vec!["live"]),
        ("SELECT key FROM idempotency_keys", vec!["live"]),
        ("SELECT id_hash FROM flow_steps", vec!["counted"]),
        ("SELECT subject FROM sign_in_throttle", vec!["live"]),
        (
            "SELECT user_id || ' ' || COALESCE(name, '-') FROM deleted_users ORDER BY user_id",
            vec!["new bob", "old -"],
        ),
    ] {
        assert_eq!(texts(&store, sql).await, left, "{sql}");
    }
    store.close().await;
}

#[tokio::test]
async fn a_tombstone_goes_with_every_row_that_names_it() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    store
        .seed(
            "INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                 generation, intent, intent_attempts, created_at, state_changed_at, row_version)
             SELECT column1, 'u', '{}', 'local', column1, column2, '{}', 1, 'none', 0, 0,
                 column3 * CAST(86400000 AS BIGINT), 1
             FROM (VALUES ('gone', 'deleted', 93), ('recent', 'deleted', 94), ('stopped', 'stopped', 1)) AS v;
             INSERT INTO session_objects (session_id, generation, backend, object_name, needs, status, created_at)
             SELECT id, 1, 'local', id, '[]', 'removed', 0 FROM sessions;
             INSERT INTO session_events (id, session_id, at, to_state, reason, actor_kind, generation)
             SELECT id, id, 0, 'pending', 'queued', 'user', 1 FROM sessions;
             INSERT INTO agent_credentials (id, session_id, generation, kind, secret_hash, lookup, expires_at)
             SELECT id, id, 1, 'launch', x'00', x'00', 0 FROM sessions;
             INSERT INTO content_cookies (id_hash, user_id, session_id, generation, host_form,
                 sign_in_session_id, created_at, expires_at)
             SELECT id, 'u', id, 1, 'session', 's', 0, 200 * CAST(86400000 AS BIGINT) FROM sessions;
             INSERT INTO session_startup_log (session_id, generation, tail, truncated, updated_at)
             SELECT id, 1, '[]', 0, 0 FROM sessions;",
        )
        .await
        .unwrap();
    store.clean_up(KEEP, NOW).await.unwrap();
    for sql in [
        "SELECT id FROM sessions ORDER BY 1",
        "SELECT session_id FROM session_objects ORDER BY 1",
        "SELECT session_id FROM session_events ORDER BY 1",
        "SELECT session_id FROM agent_credentials ORDER BY 1",
        "SELECT session_id FROM content_cookies ORDER BY 1",
        "SELECT session_id FROM session_startup_log ORDER BY 1",
    ] {
        assert_eq!(texts(&store, sql).await, ["recent", "stopped"], "{sql}");
    }
    store.close().await;
}

/// AUDT-04: old events go, names go earlier, and the hold keeps both.
#[tokio::test]
async fn the_audit_log_records_its_own_shortening() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let named = |kind, member: &str| {
        vec![
            NewAuditEvent::new(kind, Actor::SYSTEM, Outcome::Success)
                .with(member, "ada")
                .with("uid", 7),
        ]
    };
    let day = |n: u32| Timestamp::from_millis(0).plus(DAY * n);
    for (kind, member, at) in [
        (AuditKind::IdentityPinned, "name", 49),
        (AuditKind::IdentityPinned, "name", 60),
        (AuditKind::SignInSessionCreated, "account_key", 61),
        (AuditKind::IdentityPinned, "name", 90),
    ] {
        store.record(named(kind, member), day(at)).await.unwrap();
    }
    let hold = Retention {
        audit: None,
        ..KEEP
    };
    assert!(store.clean_up(hold, NOW).await.unwrap().is_empty());

    let done = store.clean_up(KEEP, NOW).await.unwrap();
    assert_eq!(
        done,
        [
            ("audit_events".to_owned(), 1),
            ("audit_names".to_owned(), 2)
        ]
    );
    let rows = texts(
        &store,
        "SELECT seq || ' ' || detail FROM audit_events ORDER BY seq",
    )
    .await;
    assert_eq!(rows.len(), 4);
    assert!(rows[0].starts_with("2 ") && rows[0].contains("\"name\":null"));
    assert!(rows[0].contains("\"uid\":7"));
    assert!(rows[1].contains("\"account_key\":null") && !rows[1].contains("\"name\""));
    assert!(rows[2].contains("\"name\":\"ada\""));
    assert!(rows[3].contains("\"purged_count\":1") && rows[3].contains("purged_before"));
    // The mark is gone with the transaction.
    assert!(store.seed("DELETE FROM audit_events").await.is_err());
    assert!(store.clean_up(KEEP, NOW).await.unwrap().is_empty());
    store.close().await;
}

#[tokio::test]
async fn more_rows_than_one_batch_all_go() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    store
        .seed(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2500)
             INSERT INTO idempotency_keys (principal_id, operation, key, request_digest, answer, expires_at)
             SELECT 'u', 'o', i, '', '{}', 1 FROM n",
        )
        .await
        .unwrap();
    let done = store.clean_up(KEEP, NOW).await.unwrap();
    assert_eq!(done, [("idempotency_keys".to_owned(), 2500)]);
    store.close().await;
}

/// DATA-06: the cleanup is a task of the instance that holds the lease.
#[tokio::test]
async fn an_instance_without_the_lease_cleans_nothing() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.open().await.unwrap();
    let error = store.clean_up(KEEP, NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    store.close().await;
}

/// The clean-up asks for the lease at every step, because it can be lost
/// between two of them.
#[tokio::test]
async fn no_session_is_deleted_without_the_lease() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.open().await.unwrap();
    store
        .seed(
            "INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                 generation, intent, intent_attempts, created_at, state_changed_at, row_version)
             VALUES ('gone', 'u', '{}', 'local', 'h', 'deleted', '{}', 1, 'none', 0, 0, 1, 1)",
        )
        .await
        .unwrap();
    let error = store.delete_tombstones(NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    assert_eq!(texts(&store, "SELECT id FROM sessions").await, ["gone"]);
    store.close().await;
}

/// DL-399: the holder writes the fingerprint of the keys, in the place of
/// the one that it read. A store from before has no place for it.
#[tokio::test]
async fn the_fingerprint_of_the_keys_is_written_by_the_holder() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    store.prepare(NOW).await.unwrap();
    let read = async || store.key_fingerprint().await.unwrap();
    let write = async |old: Option<&str>, new: &str| {
        let old = old.map(str::to_owned);
        store.replace_key_fingerprint(old, new.into()).await
    };
    assert_eq!(read().await, None);
    assert!(write(None, "one").await.unwrap());
    assert_eq!(read().await.as_deref(), Some("one"));
    assert!(!write(None, "two").await.unwrap());
    assert!(!write(Some("other"), "two").await.unwrap());
    assert!(write(Some("one"), "two").await.unwrap());

    store.seed("DELETE FROM leases").await.unwrap();
    let error = write(Some("two"), "three").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    assert_eq!(read().await.as_deref(), Some("two"));

    // No other change of one that lost the lease is written either.
    let event = NewAuditEvent::new(AuditKind::UserCreated, Actor::SYSTEM, Outcome::Success);
    let error = store.record(vec![event], NOW).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    store
        .seed("UPDATE schema_version SET version = 3")
        .await
        .unwrap();
    assert_eq!(read().await, None);
    store.close().await;
}

/// AT-DEPL-03-1: a list has one order whatever the language of the database
/// is, that of the bytes, and page by page no name is left out.
#[tokio::test]
async fn at_depl_03_1_names_have_the_order_of_their_bytes() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.open().await.unwrap();
    let names = ["B", "Z", "a", "a-b", "ab", "b", "e", "z", "Ä", "É", "é"];
    let seed: String = names
        .iter()
        .rev()
        .enumerate()
        .map(|(n, name)| {
            format!(
                "INSERT INTO users (id, name, created_at, row_version)
                 VALUES ('01890a5d-ac96-774b-bcce-b302099a80{n:02}', '{name}', 0, 1);"
            )
        })
        .collect();
    store.seed(Box::leak(seed.into())).await.unwrap();
    let mut seen = Vec::new();
    loop {
        let page = Page {
            after: seen.last().cloned(),
            limit: 2,
        };
        let users = Users::users(&store, None, None, page).await.unwrap();
        if users.is_empty() {
            break;
        }
        seen.extend(users.into_iter().map(|user| user.name));
    }
    assert_eq!(seen, names);
    store.close().await;
}

/// HOME-04: how a cleanup entry of a deleted user ends, and that the name of
/// the account goes with the name of the user.
#[tokio::test]
async fn the_cleanup_entries_of_a_deleted_user_close_one_by_one() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let user = UserId::new();
    // The second entry is from before the account was kept in it.
    let entries = json!([
        {"backend": "host", "state": "pending", "deadline": NOW, "volume": null,
         "last_session": null, "uid": 1001, "name": "ada"},
        {"backend": "old", "state": "pending", "deadline": NOW, "volume": null,
         "last_session": null},
    ]);
    let day = 86_400_000_i64;
    store
        .seed(
            format!(
                "INSERT INTO deleted_users (user_id, name, deleted_at, deleting_actor_kind,
                 home_cleanup_state, home_cleanup_deadline, home_cleanup)
             VALUES ('{user}', 'ada', {}, 'user', 'pending', {now}, '{entries}'),
                    ('{}', 'bob', 0, 'user', 'complete', 0, '[]');",
                90 * day,
                UserId::new(),
                now = NOW.millis(),
            )
            .leak(),
        )
        .await
        .unwrap();
    let row = async || {
        let open = store.open_home_cleanups().await.unwrap();
        assert!(open.iter().all(|u| u.user_id == user));
        store.deleted_user(user).await.unwrap().unwrap()
    };
    let close = |user: UserId, backend: &str| {
        let kind = AuditKind::StorageCleanupRemoved;
        let event = NewAuditEvent::new(kind, Actor::ANONYMOUS, Outcome::Success).about(user);
        store.close_home_cleanup(user, backend.to_owned(), vec![event], NOW)
    };
    assert_eq!(row().await.home_cleanup[0].uid, Some(1001));
    assert_eq!(row().await.home_cleanup[1].uid, None);

    let before = Timestamp::from_millis(NOW.millis() - 1);
    store.clean_up(KEEP, before).await.unwrap();
    assert_eq!(row().await.home_cleanup_state, "pending");
    store.clean_up(KEEP, NOW).await.unwrap();
    assert_eq!(row().await.home_cleanup_state, "deadline_passed");
    assert_eq!(row().await.home_cleanup[0].name.as_deref(), Some("ada"));

    for (user, backend) in [(UserId::new(), "host"), (user, "other")] {
        let error = close(user, backend).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StorageCleanupRefused);
    }
    close(user, "host").await.unwrap();
    assert_eq!(row().await.home_cleanup_state, "partially_removed");
    let error = close(user, "host").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCleanupRefused);

    let later = Timestamp::from_millis(NOW.millis() + 30 * day);
    store.clean_up(KEEP, later).await.unwrap();
    let kept = row().await;
    assert_eq!((kept.name, kept.home_cleanup[0].name.clone()), (None, None));
    assert_eq!(kept.home_cleanup[0].uid, Some(1001));
    assert_eq!(kept.home_cleanup[0].state, CleanupState::Complete);

    close(user, "old").await.unwrap();
    assert_eq!(row().await.home_cleanup_state, "complete");
    assert!(store.open_home_cleanups().await.unwrap().is_empty());
    // One event for each entry that closed, and none for a refusal.
    let events = "SELECT kind FROM audit_events WHERE kind = 'storage.cleanup_removed'";
    assert_eq!(texts(&store, events).await.len(), 2);
    store.close().await;
}

/// HOME-04: what a removal leaves for later stands in the entry before
/// anything goes, and the entry stays open for it. A backend that the
/// deletion did not know of gets its entry then.
#[tokio::test]
async fn a_mark_keeps_an_entry_open_for_the_rest() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let (user, bare) = (UserId::new(), UserId::new());
    let entries = json!([
        {"backend": "k8s", "state": "pending", "deadline": NOW, "volume": null,
         "last_session": null, "uid": 2_100_000_000_u32, "name": "ada"},
        {"backend": "host", "state": "pending", "deadline": NOW, "volume": null,
         "last_session": null, "uid": 1001, "name": "ada"},
    ]);
    store
        .seed(
            format!(
                "INSERT INTO deleted_users (user_id, name, deleted_at, deleting_actor_kind,
                 home_cleanup_state, home_cleanup_deadline, home_cleanup)
             VALUES ('{user}', 'ada', 0, 'user', 'pending', {now}, '{entries}'),
                    ('{bare}', 'bob', 0, 'user', 'complete', 0, '[]');",
                now = NOW.millis(),
            )
            .leak(),
        )
        .await
        .unwrap();
    let row = async |user| store.deleted_user(user).await.unwrap().unwrap();
    let mark = async |user, backend: &str, mark| {
        let kind = AuditKind::StorageCleanupRemoved;
        let event = NewAuditEvent::new(kind, Actor::ANONYMOUS, Outcome::Success);
        store
            .mark_home_cleanup(user, backend.to_owned(), mark, vec![event], NOW)
            .await
    };
    let later = NOW.plus(DAY);
    let claim = |volume: Option<&str>| CleanupMark::Claim {
        volume: volume.map(str::to_owned),
        deadline: later,
    };

    mark(user, "k8s", claim(Some("pvc-1"))).await.unwrap();
    mark(user, "host", CleanupMark::HomeGone).await.unwrap();
    let there = row(user).await;
    assert_eq!(there.home_cleanup_state, "pending");
    let [k8s, host] = &there.home_cleanup[..] else {
        panic!("{there:?}")
    };
    assert_eq!(k8s.volume.as_deref(), Some("pvc-1"));
    // The rest of an entry that is there stays as it is.
    assert_eq!((k8s.deadline, k8s.home_is_gone), (NOW, false));
    assert_eq!(
        (k8s.uid, k8s.state),
        (Some(2_100_000_000), CleanupState::Pending)
    );
    assert!(host.home_is_gone && host.volume.is_none());

    mark(bare, "k8s", claim(None)).await.unwrap();
    let there = row(bare).await;
    assert_eq!(there.home_cleanup_state, "pending");
    assert_eq!(there.home_cleanup_deadline, later);
    let [made] = &there.home_cleanup[..] else {
        panic!("{there:?}")
    };
    assert_eq!((made.deadline, made.uid), (later, None));
    assert_eq!(store.open_home_cleanups().await.unwrap().len(), 2);

    // One that was closed stays closed, and nobody is made a deleted user.
    let event = || {
        vec![NewAuditEvent::new(
            AuditKind::StorageCleanupRemoved,
            Actor::ANONYMOUS,
            Outcome::Success,
        )]
    };
    store
        .close_home_cleanup(bare, "k8s".to_owned(), event(), NOW)
        .await
        .unwrap();
    for (user, backend, what) in [
        (bare, "k8s", claim(Some("pvc-2"))),
        (UserId::new(), "k8s", claim(Some("pvc-2"))),
        (user, "other", CleanupMark::HomeGone),
    ] {
        let error = mark(user, backend, what).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StorageCleanupRefused);
    }
    assert_eq!(row(bare).await.home_cleanup[0].volume, None);
    let events = "SELECT kind FROM audit_events WHERE kind = 'storage.cleanup_removed'";
    assert_eq!(texts(&store, events).await.len(), 4);
    store.close().await;
}

/// DATA-05: each backend has its own grace period, and the time of the whole
/// row is the last of them.
#[tokio::test]
async fn each_backend_has_its_grace_period() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let user = UserId::new();
    store
        .seed(
            format!(
                "INSERT INTO users (id, name, created_at, row_version) VALUES ('{user}', 'ada', 0, 1);
                 INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at)
                 VALUES ('{user}', 'host', 1, 1, 'ada', 'derived', 0),
                        ('{user}', 'long', 2, 2, 'ada', 'allocated', 0),
                        ('{user}', 'short', 2, 2, 'ada', 'allocated', 0);"
            )
            .leak(),
        )
        .await
        .unwrap();
    let grace = Grace {
        usual: DAY * 30,
        of: [("long".to_owned(), DAY * 90), ("short".to_owned(), DAY)].into(),
    };
    let left = store
        .delete_user(user, Actor::ANONYMOUS, grace, None, vec![], NOW)
        .await
        .unwrap();
    let days = |at: Timestamp| (at.millis() - NOW.millis()) / 86_400_000;
    let each: Vec<_> = left.home_cleanup.iter().map(|e| days(e.deadline)).collect();
    assert_eq!(each, [30, 90, 1]);
    assert_eq!(days(left.home_cleanup_deadline), 90);
    store.close().await;
}

/// HOME-04: an account is in use by whoever has its uid or its name, and by
/// a session that runs as it or belongs to the deleted user.
#[tokio::test]
async fn the_users_and_sessions_of_an_account_are_found() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let ids: Vec<UserId> = (0..4).map(|_| UserId::new()).collect();
    let [same_uid, same_name, other, gone] = ids[..] else {
        unreachable!()
    };
    let runs: Vec<SessionId> = (0..5).map(|_| SessionId::new()).collect();
    let who = |uid: u32, name: &str| json!({"uid": uid, "gid": 1, "groups": [], "name": name, "home": "/h", "shell": "/s"});
    let session = |id, owner, state, identity: Option<Value>| {
        let object = identity.map_or_else(String::new, |identity| {
            format!(
                "INSERT INTO session_objects (session_id, generation, backend, object_name, needs,
                     identity, status, created_at)
                 VALUES ('{id}', 1, 'host', '{id}', '[]', '{identity}', 'current', 0);"
            )
        });
        format!(
            "INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                 generation, intent, intent_attempts, created_at, state_changed_at, row_version)
             VALUES ('{id}', '{owner}', '{{}}', 'host', '{id}', '{state}', '{{}}', 1, 'none', 0, 0, 0, 1);
             {object}"
        )
    };
    let pin = |user, uid, name| {
        format!(
            "INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at)
             VALUES ('{user}', 'host', {uid}, 1, '{name}', 'derived', 0);"
        )
    };
    store
        .seed(
            [
                pin(same_uid, 1001, "bob"),
                pin(same_name, 1002, "ada"),
                pin(other, 1003, "cleo"),
                session(runs[0], other, "running", Some(who(1001, "bob"))),
                session(runs[1], other, "failed", Some(who(1009, "ada"))),
                session(runs[2], gone, "deleting", None),
                session(runs[3], gone, "stopped", Some(who(1001, "ada"))),
                session(runs[4], other, "running", Some(who(1003, "cleo"))),
            ]
            .concat()
            .leak(),
        )
        .await
        .unwrap();
    let mut found = store
        .account_use(gone, 1001, "ada".to_owned())
        .await
        .unwrap();
    found.users.sort();
    let mut users = vec![same_uid, same_name];
    users.sort();
    assert_eq!(found.users, users);
    let mut sessions = runs[..3].to_vec();
    sessions.sort();
    assert_eq!(found.sessions, sessions);
    let none = store.account_use(UserId::new(), 7, "x".to_owned()).await;
    assert_eq!(none.unwrap(), AccountUse::default());
    store.close().await;
}
