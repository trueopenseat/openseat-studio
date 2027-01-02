use super::super::tests::{Dir, NOW};
use super::super::{Engine, finish};
use super::*;
use crate::backup::{Manifest, StoreKind};
use crate::repo::{Audit, Installation};

/// Ids that stand in the statements below.
const ANA: &str = "0199aa00-0000-7000-8000-00000000000a";
const BOB: &str = "0199aa00-0000-7000-8000-00000000000b";

/// The state of the backup. Five people: ana with two ways to sign in, bob and
/// carol who are administrators, dave, and erin who came by a header.
const BACKUP: &str = "
INSERT INTO users (id, name, allocated_uid, created_at, row_version) VALUES
  ('0199aa00-0000-7000-8000-00000000000a', 'ana', 200001, 1, 1),
  ('0199aa00-0000-7000-8000-00000000000b', 'bob', 200002, 1, 1),
  ('0199aa00-0000-7000-8000-00000000000c', 'carol', NULL, 1, 1),
  ('0199aa00-0000-7000-8000-00000000000d', 'dave', NULL, 1, 1),
  ('0199aa00-0000-7000-8000-00000000000e', 'erin', NULL, 1, 1);
INSERT INTO allocated_uid_counter (one, highest_uid) VALUES (1, 200002);
INSERT INTO user_roles (user_id, role) VALUES
  ('0199aa00-0000-7000-8000-00000000000b', 'administrator'),
  ('0199aa00-0000-7000-8000-00000000000c', 'administrator');
INSERT INTO login_identities (id, user_id, method, account_key, password_hash) VALUES
  ('i1', '0199aa00-0000-7000-8000-00000000000a', 'local', 'ana', 'old-hash'),
  ('i2', '0199aa00-0000-7000-8000-00000000000a', 'oidc', 'issuer|ana', NULL),
  ('i3', '0199aa00-0000-7000-8000-00000000000b', 'local', 'bob', 'bob-hash'),
  ('i4', '0199aa00-0000-7000-8000-00000000000d', 'local', 'dave', 'dave-hash');
INSERT INTO sign_in_sessions (id, id_hash, user_id, method, created_at, auth_time,
  last_active_at, expires_at, ended_at, end_reason, groups, roles) VALUES
  ('s1', 'h1', '0199aa00-0000-7000-8000-00000000000a', 'local', 1, 1, 1, 9000000, NULL, NULL, '[]', '[]'),
  ('s2', 'h2', '0199aa00-0000-7000-8000-00000000000b', 'local', 1, 1, 1, 9000000, NULL, NULL, '[]', '[]'),
  ('s3', 'h3', '0199aa00-0000-7000-8000-00000000000a', 'local', 1, 1, 1, 500, NULL, NULL, '[]', '[]'),
  ('s4', 'h4', '0199aa00-0000-7000-8000-00000000000a', 'local', 1, 1, 1, 9000000, 77, 'sign_out', '[]', '[]');
INSERT INTO api_tokens (id, user_id, label, scopes, secret_hash, created_at, expires_at, revoked_at)
  VALUES
  ('t1', '0199aa00-0000-7000-8000-00000000000a', 'x', '[]', 'h', 1, 9000000, NULL),
  ('t2', '0199aa00-0000-7000-8000-00000000000a', 'y', '[]', 'h', 1, 9000000, 77);
INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason, generation, intent,
  intent_attempts, created_at, state_changed_at, row_version) VALUES
  ('p1', '0199aa00-0000-7000-8000-00000000000a', '{}', 'host', 'quiet-otter', 'stopped', '{}', 1,
   'none', 0, 1, 1, 1);
INSERT INTO content_cookies (id_hash, user_id, session_id, generation, host_form,
  sign_in_session_id, created_at, expires_at) VALUES
  ('c1', '0199aa00-0000-7000-8000-00000000000a', 'p1', 1, 'session', 's1', 1, 9000000);
INSERT INTO port_grants (id, session_id, generation, port, audience, principals, expires_at, state,
  created_at, credential_hash) VALUES
  ('g1', 'p1', 1, 8080, 'public', '[]', NULL, 'live', 1, 'secret-hash'),
  ('g2', 'p1', 1, 8081, 'users', '[]', 500, 'live', 1, NULL);
INSERT INTO public_link_cookies (id_hash, port_grant_id, session_id, generation, port_host,
  created_at, expires_at) VALUES ('l1', 'g1', 'p1', 1, 'x', 1, 9000000);
INSERT INTO device_grants (id, device_code_hash, scopes, label, source_address, state, created_at,
  expires_at, poll_interval) VALUES ('d1', 'h', '[]', 'x', '::1', 'pending', 1, 9000000, 5);
INSERT INTO flow_steps (id_hash, kind, source_address, created_at, expires_at, \"values\") VALUES
  ('f1', 'oidc', '::1', 1, 9000000, '{}');
INSERT INTO idempotency_keys (principal_id, operation, key, request_digest, answer, expires_at)
  VALUES ('x', 'y', 'z', 'd', '{}', 9000000);
INSERT INTO agent_credentials (id, session_id, generation, kind, secret_hash, lookup, expires_at)
  VALUES ('a1', 'p1', 1, 'agent', x'00ff', x'00', 9000000),
         ('a2', 'p1', 1, 'agent', x'01ff', x'01', 9000000);
INSERT INTO network_evidence (backend, recorded_at, result, cluster_id, cluster_version, cni,
  policy_digest) VALUES ('cluster', 1, '{}', 'x', '1.33', 'x/1', 'x');
UPDATE meta SET drain_opened_at = 5;
";

/// What happened after the backup (AT-DEPL-04-5).
const SINCE: &str = "
DELETE FROM login_identities WHERE id IN ('i2', 'i3');
DELETE FROM user_roles;
DELETE FROM users WHERE name = 'bob';
INSERT INTO deleted_users (user_id, name, deleted_at, deleting_actor_kind, allocated_uid,
  allocated_gid, home_cleanup_state, home_cleanup_deadline, home_cleanup) VALUES
  ('0199aa00-0000-7000-8000-00000000000b', 'bob', 500, 'anonymous', 200002, 200002, 'complete', 500, '[]'),
  ('0199aa00-0000-7000-8000-000000000001', 'zoe', 500, 'anonymous', NULL, NULL, 'complete', 500, '[]');
UPDATE users SET disabled_at = 600 WHERE name = 'dave';
UPDATE login_identities SET password_hash = 'new-hash' WHERE id = 'i1';
UPDATE agent_credentials SET replaced_by = 'a3' WHERE id = 'a1';
INSERT INTO users (id, name, allocated_uid, created_at, row_version) VALUES
  ('0199aa00-0000-7000-8000-00000000000f', 'frank', 200003, 1, 1);
INSERT INTO login_identities (id, user_id, method, account_key) VALUES
  ('i9', '0199aa00-0000-7000-8000-00000000000e', 'oidc', 'issuer|erin');
INSERT INTO user_roles (user_id, role) VALUES
  ('0199aa00-0000-7000-8000-00000000000e', 'administrator');
UPDATE allocated_uid_counter SET highest_uid = 200003;
UPDATE leases SET epoch = 41, expires_at = 0;
";

fn manifest() -> Manifest {
    Manifest {
        installation_id: InstallationId::new(),
        schema_version: 3,
        min_binary_version: "0.1.0".into(),
        created_at: NOW,
        store_kind: StoreKind::Sqlite,
        snapshot_checksum: String::new(),
        configuration_checksum: String::new(),
        secret_files: vec![],
        postgres_major: None,
        cluster_globals_included: None,
    }
}

/// A store with a lease row, as every store that was served has it.
async fn seeded(dir: &Dir, sql: &[&'static str]) -> Engine {
    let store = dir.open().await.unwrap();
    let lease = store
        .take_lease(InstanceId::new(), std::time::Duration::from_secs(1), NOW)
        .await
        .unwrap();
    for sql in sql {
        store.seed(sql).await.unwrap();
    }
    if let Some(lease) = lease {
        store.release_lease(lease, NOW).await.unwrap();
    }
    store
}

async fn texts(store: &Engine, sql: &'static str) -> Vec<String> {
    sqlx::query_scalar(sql)
        .fetch_all(&store.readers())
        .await
        .unwrap()
}

async fn number(store: &Engine, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&store.readers())
        .await
        .unwrap()
}

/// AT-DEPL-04-5: nothing that was ended or taken away comes back, nothing is
/// added, and no uid is given twice.
#[tokio::test]
async fn a_restore_brings_nothing_back_to_life() {
    let (Some(old), Some(new)) = (Dir::ready(), Dir::ready()) else {
        return;
    };
    let old = seeded(&old, &[BACKUP, SINCE]).await;
    let mut tx = old.begin_change().await.unwrap();
    let replaced = read_replaced(&mut tx).await.unwrap();
    drop(tx);
    assert_eq!((replaced.epoch, replaced.highest_uid), (41, 200_003));

    let new = seeded(&new, &[BACKUP]).await;
    let mut tx = new.begin_change().await.unwrap();
    let order = Order {
        orphans: 2,
        ..Order::default()
    };
    let applied = apply(&mut tx, Some(&replaced), &order, &manifest(), 5, NOW)
        .await
        .unwrap();
    finish(tx, vec![], NOW).await.unwrap();

    let ended = Counts {
        sign_in_sessions: 2,
        tokens: 1,
        port_grants: 1,
        repository_credentials: 0,
    };
    assert_eq!(applied.ended, ended);
    assert_eq!(
        applied.set_back,
        [
            "ana: the password of the replaced store taken over",
            "ana: the sign-in oidc issuer|ana removed again",
            "bob: deleted again",
            "carol: the role administrator removed again",
            "dave: disabled again",
            "session p1: an agent credential revoked again",
        ]
    );
    assert!(!applied.administrator_left);
    for (sql, left) in [
        (
            "SELECT COUNT(*) FROM sign_in_sessions WHERE ended_at IS NULL",
            0,
        ),
        // What had ended before says still why.
        (
            "SELECT COUNT(*) FROM sign_in_sessions WHERE end_reason = 'sign_out' AND ended_at = 77",
            1,
        ),
        (
            "SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL",
            0,
        ),
        (
            "SELECT COUNT(*) FROM content_cookies WHERE revoked_at IS NULL",
            0,
        ),
        (
            "SELECT COUNT(*) FROM port_grants WHERE state = 'live' OR credential_hash IS NOT NULL",
            0,
        ),
        ("SELECT COUNT(*) FROM public_link_cookies", 0),
        ("SELECT COUNT(*) FROM device_grants", 0),
        ("SELECT COUNT(*) FROM flow_steps", 0),
        ("SELECT COUNT(*) FROM idempotency_keys", 0),
        ("SELECT COUNT(*) FROM network_evidence", 0),
        (
            "SELECT COUNT(*) FROM meta WHERE drain_opened_at IS NOT NULL",
            0,
        ),
        ("SELECT COUNT(*) FROM deleted_users", 2),
        ("SELECT highest_uid FROM allocated_uid_counter", 200_003),
        ("SELECT epoch FROM leases", 42),
        ("SELECT expires_at FROM leases", 0),
        ("SELECT COUNT(*) FROM user_roles", 0),
        (
            "SELECT COUNT(*) FROM agent_credentials WHERE revoked_at IS NULL",
            1,
        ),
    ] {
        assert_eq!(number(&new, sql).await, left, "{sql}");
    }
    assert_eq!(
        texts(&new, "SELECT name FROM users ORDER BY name").await,
        ["ana", "carol", "dave", "erin"]
    );
    assert_eq!(
        texts(&new, "SELECT id FROM login_identities ORDER BY id").await,
        ["i1", "i4"]
    );
    assert_eq!(
        texts(
            &new,
            "SELECT password_hash FROM login_identities WHERE id = 'i1'"
        )
        .await,
        ["new-hash"]
    );
    let page = crate::model::Page {
        after: None,
        limit: 9,
    };
    let events = new.audit_events(Default::default(), page).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, AuditKind::RestoreCompleted);
    let expected = serde_json::json!({
        "via": "command",
        "backup_created_at": NOW.to_string(),
        "schema_version_from": 3,
        "schema_version_to": 5,
        "orphan_count": 2,
        "sign_in_sessions_ended": 2,
        "tokens_revoked": 1,
        "port_grants_revoked": 1,
        "repository_credentials_revoked": 0,
        "accounts_set_back": 6,
    });
    assert_eq!(serde_json::to_value(&events[0].detail).unwrap(), expected);
    old.close().await;
    new.close().await;
}

/// AT-DEPL-04-5: with the replaced store lost, the operator says which uid was
/// the last, and checks the accounts by hand.
#[tokio::test]
async fn a_restore_without_the_old_store_counts_from_the_floor() {
    let Some(dir) = Dir::ready() else { return };
    let store = seeded(&dir, &[BACKUP]).await;
    // Postgres takes the lease once more, to migrate.
    let epoch = number(&store, "SELECT epoch FROM leases").await;
    let mut tx = store.begin_change().await.unwrap();
    let accounts = accounts(&mut tx).await.unwrap();
    let order = Order {
        floor: Some(300_000),
        ..Order::default()
    };
    let applied = apply(&mut tx, None, &order, &manifest(), 5, NOW)
        .await
        .unwrap();
    finish(tx, vec![], NOW).await.unwrap();
    assert!(applied.set_back.is_empty());
    assert!(applied.administrator_left);
    let sql = "SELECT highest_uid FROM allocated_uid_counter";
    assert_eq!(number(&store, sql).await, 300_000);
    let after = number(&store, "SELECT epoch FROM leases").await;
    assert_eq!(after, epoch + 1);
    let names: Vec<_> = accounts.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["ana", "bob", "carol", "dave", "erin"]);
    assert_eq!(
        accounts[0].login_identities,
        ["local ana", "oidc issuer|ana"]
    );
    assert!(accounts[0].local_password && !accounts[0].administrator);
    assert!(accounts[2].administrator && !accounts[2].local_password);
    store.close().await;
}

/// DATA-05: the sessions of a user who is deleted or disabled again do not go
/// on, as with the change itself.
#[tokio::test]
async fn the_sessions_of_somebody_who_is_gone_are_asked_to_end() {
    let (Some(old), Some(new)) = (Dir::ready(), Dir::ready()) else {
        return;
    };
    let old = seeded(&old, &[BACKUP, SINCE]).await;
    let mut tx = old.begin_change().await.unwrap();
    let replaced = read_replaced(&mut tx).await.unwrap();
    drop(tx);
    assert!(replaced.users.contains_key(ANA) && !replaced.users.contains_key(BOB));
    let new = seeded(&new, &[BACKUP, RUNS]).await;
    let mut tx = new.begin_change().await.unwrap();
    apply(
        &mut tx,
        Some(&replaced),
        &Order::default(),
        &manifest(),
        5,
        NOW,
    )
    .await
    .unwrap();
    finish(tx, vec![], NOW).await.unwrap();
    let states = texts(&new, "SELECT state FROM sessions ORDER BY handle").await;
    assert_eq!(states, ["running", "stopping", "stopped"]);
    old.close().await;
    new.close().await;
}

/// A session of bob and one of ana that run.
const RUNS: &str = r#"
INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason, generation, intent,
  intent_attempts, created_at, state_changed_at, row_version) VALUES
  ('0199aa00-0000-7000-8000-0000000000f1', '0199aa00-0000-7000-8000-00000000000b',
   '{"owner":"0199aa00-0000-7000-8000-00000000000b","session_type":"terminal","environment":{"kind":"preset","name":"plain"},"resource_profile":"small","backend":"host","identity_source":"host","home":{"kind":"user"}}',
   'host', 'bobsession222222', 'running', '{"code":"ready","detail":"x"}', 1, 'none', 0, 1, 1, 1),
  ('0199aa00-0000-7000-8000-0000000000f2', '0199aa00-0000-7000-8000-00000000000a',
   '{"owner":"0199aa00-0000-7000-8000-00000000000a","session_type":"terminal","environment":{"kind":"preset","name":"plain"},"resource_profile":"small","backend":"host","identity_source":"host","home":{"kind":"user"}}',
   'host', 'anasession222222', 'running', '{"code":"ready","detail":"x"}', 1, 'none', 0, 1, 1, 1);
"#;

/// What was given after the backup: a uid with its pin and its home, another
/// uid in the place of one that was taken away, a generation of a session,
/// and a pin that was taken away.
const GIVEN: &str = "
UPDATE users SET allocated_uid = 200003 WHERE name = 'carol';
UPDATE users SET allocated_uid = 200004 WHERE name = 'ana';
UPDATE allocated_uid_counter SET highest_uid = 200004;
DELETE FROM identity_pins;
INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at, home_claim,
  home_volume) VALUES
  ('0199aa00-0000-7000-8000-00000000000c', 'cluster', 200003, 200003, 'u200003', 'allocated', 7,
   'claim-of-carol', 'pvc-carol'),
  ('0199aa00-0000-7000-8000-00000000000a', 'cluster', 200004, 200004, 'u200004', 'allocated', 8,
   NULL, NULL);
UPDATE sessions SET generation = 4 WHERE id = '0199aa00-0000-7000-8000-0000000000f2';
INSERT INTO session_objects (session_id, generation, backend, object_name, needs, status,
  created_at) VALUES
  ('0199aa00-0000-7000-8000-0000000000f2', 4, 'host', 's-anasession222222-g4', '[]', 'present', 5);
";

/// The pins at the time of the backup.
const PINNED: &str = "
INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at) VALUES
  ('0199aa00-0000-7000-8000-00000000000a', 'cluster', 200001, 200001, 'u200001', 'allocated', 1),
  ('0199aa00-0000-7000-8000-00000000000d', 'host', 1004, 1004, 'dave', 'host', 1);
INSERT INTO session_objects (session_id, generation, backend, object_name, needs, status,
  created_at) VALUES
  ('0199aa00-0000-7000-8000-0000000000f1', 1, 'host', 's-bobsession222222-g1', '[]', 'present', 1),
  ('0199aa00-0000-7000-8000-0000000000f2', 1, 'host', 's-anasession222222-g1', '[]', 'present', 1);
";

/// DL-307, AT-DEPL-04-5: everybody has the uid that the own files have, and
/// no name of an object is used twice (SOPS-04).
#[tokio::test]
async fn a_restore_keeps_who_has_which_uid_and_which_names_were_used() {
    let (Some(old), Some(new)) = (Dir::ready(), Dir::ready()) else {
        return;
    };
    let old = seeded(&old, &[BACKUP, RUNS, PINNED, GIVEN]).await;
    let mut tx = old.begin_change().await.unwrap();
    let replaced = read_replaced(&mut tx).await.unwrap();
    drop(tx);
    let new = seeded(&new, &[BACKUP, RUNS, PINNED]).await;
    // The cluster shows an object that neither store has.
    let bobs = openseat_studio_types::id::SessionId::parse("0199aa00-0000-7000-8000-0000000000f1")
        .unwrap();
    let order = Order {
        generations: vec![(bobs, 3), (bobs, 2)],
        ..Order::default()
    };
    let mut tx = new.begin_change().await.unwrap();
    let applied = apply(&mut tx, Some(&replaced), &order, &manifest(), 5, NOW)
        .await
        .unwrap();
    finish(tx, vec![], NOW).await.unwrap();
    assert_eq!(
        applied.set_back,
        [
            "ana: the account u200001 (200001) on cluster removed again",
            "ana: the account u200004 (200004) on cluster taken over",
            "ana: the uid 200004 in the place of 200001",
            "carol: the account u200003 (200003) on cluster taken over",
            "carol: the uid 200003 taken over",
            "dave: the account dave (1004) on host removed again",
        ]
    );
    assert!(applied.warnings.is_empty(), "{:?}", applied.warnings);
    let uids = "SELECT name || ' ' || allocated_uid FROM users
                WHERE allocated_uid IS NOT NULL ORDER BY name";
    assert_eq!(
        texts(&new, uids).await,
        ["ana 200004", "bob 200002", "carol 200003"]
    );
    let homes = "SELECT name || ' ' || COALESCE(home_claim || ' ' || home_volume, '-')
                 FROM identity_pins ORDER BY name";
    assert_eq!(
        texts(&new, homes).await,
        ["u200003 claim-of-carol pvc-carol", "u200004 -"]
    );
    // The sessions are where they were, and their next names are free.
    let names = "SELECT object_name || ' ' || status FROM session_objects ORDER BY object_name";
    assert_eq!(
        texts(&new, names).await,
        [
            "s-anasession222222-g1 present",
            "s-anasession222222-g4 removed",
            "s-bobsession222222-g1 present",
            "s-bobsession222222-g3 removed",
        ]
    );
    let generations = "SELECT MAX(generation) FROM sessions";
    assert_eq!(number(&new, generations).await, 1);
    old.close().await;
    new.close().await;
}

/// The same where somebody whom only the backup knows has the uid already:
/// nobody gets it, and the operator reads whose home it is.
#[tokio::test]
async fn a_uid_that_cannot_be_taken_over_is_told() {
    let (Some(old), Some(new)) = (Dir::ready(), Dir::ready()) else {
        return;
    };
    let old = seeded(&old, &[BACKUP, RUNS, GIVEN]).await;
    old.seed("DELETE FROM users WHERE name = 'bob'")
        .await
        .unwrap();
    let mut tx = old.begin_change().await.unwrap();
    let replaced = read_replaced(&mut tx).await.unwrap();
    drop(tx);
    let new = seeded(&new, &[BACKUP, RUNS]).await;
    new.seed("UPDATE users SET allocated_uid = 200003 WHERE name = 'bob'")
        .await
        .unwrap();
    let mut tx = new.begin_change().await.unwrap();
    let order = Order::default();
    let applied = apply(&mut tx, Some(&replaced), &order, &manifest(), 5, NOW)
        .await
        .unwrap();
    finish(tx, vec![], NOW).await.unwrap();
    let [told] = &applied.warnings[..] else {
        panic!("{:?}", applied.warnings);
    };
    assert!(told.contains("carol") && told.contains("200003"), "{told}");
    let uids = "SELECT name FROM users WHERE allocated_uid = 200003";
    assert_eq!(texts(&new, uids).await, ["bob"]);
    old.close().await;
    new.close().await;
}

/// What a restore does with each table. A new table fails this test until
/// somebody has decided it: a table with something that opens a door has to be
/// emptied or revoked by the rules above, and counted.
#[tokio::test]
async fn every_table_has_its_rule() {
    const DECIDED: [(&str, &str); 28] = [
        ("agent_credentials", "revoked where the old store had it so"),
        ("allocated_uid_counter", "never goes back"),
        ("api_tokens", "revoked"),
        ("audit_events", "kept"),
        ("audit_seq", "kept"),
        ("backups", "kept"),
        ("content_cookies", "revoked"),
        ("deleted_users", "those of the old store are added"),
        ("device_grants", "deleted"),
        ("flow_steps", "deleted"),
        ("idempotency_keys", "deleted"),
        ("identity_pins", "as the old store has them"),
        ("leases", "ended"),
        ("login_identities", "removed where the old store lacks it"),
        ("meta", "the drain is closed"),
        ("network_evidence", "deleted: a later test may have failed"),
        ("port_grants", "revoked"),
        ("public_link_cookies", "deleted"),
        ("reconcile_findings", "kept"),
        ("schema_version", "of this program"),
        ("session_events", "kept"),
        (
            "session_objects",
            "kept, and the last generation that the old store used",
        ),
        ("session_startup_log", "kept"),
        ("sessions", "kept, and reconciled"),
        ("sign_in_sessions", "ended"),
        ("sign_in_throttle", "kept"),
        ("user_roles", "removed where the old store lacks it"),
        (
            "users",
            "deleted or disabled where the old store has it so, with its uids",
        ),
    ];
    let store = crate::SqliteStore::in_memory(i64::MAX, NOW).await.unwrap();
    let tables = crate::restore::rows::tables(&store.readers())
        .await
        .unwrap();
    let mut names: Vec<_> = tables.iter().map(|t| t.name.as_str()).collect();
    names.sort_unstable();
    let decided: Vec<_> = DECIDED.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, decided);
    store.close().await;
}
