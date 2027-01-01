use super::super::tests::{Dir, NOW};
use super::*;
use crate::repo::{Audit, Installation};

fn step(version: i64, min_binary_version: Option<&'static str>) -> Migration {
    Migration {
        version,
        sql: "",
        min_binary_version,
    }
}

/// AT-DEPL-04-4, DL-283: what the steps leave says whether the program before
/// can go on.
#[test]
fn the_steps_that_are_missing_say_how_to_go_back() {
    let steps = [
        step(1, Some("0.1.0")),
        step(2, None),
        step(3, Some("0.3.0")),
        step(4, None),
    ];
    let of = |found| oldest_after(&steps, found, "0.1.0".into());
    assert_eq!(of(1), "0.3.0");
    assert_eq!(of(2), "0.3.0");
    assert_eq!(of(3), "0.1.0", "the store says it itself");
    assert_eq!(of(9), "0.1.0");
}

#[tokio::test]
async fn the_last_backup_is_remembered() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.open().await.unwrap();
    assert_eq!(store.last_backup().await.unwrap(), None);
    let mut backup = BackupRecord {
        directory: "/var/backups/one".into(),
        created_at: NOW,
        store_kind: "sqlite".into(),
        schema_version: 5,
        manifest_checksum: "sha256:00".into(),
    };
    for name in ["/var/backups/one", "/var/backups/two"] {
        backup.directory = name.into();
        let event =
            NewAuditEvent::new(AuditKind::BackupCreated, Actor::ANONYMOUS, Outcome::Success);
        let kept = store.record_backup(backup.clone(), vec![event], NOW);
        kept.await.unwrap();
        assert_eq!(store.last_backup().await.unwrap(), Some(backup.clone()));
    }
    assert_eq!(
        store.count_audit_events(Default::default()).await.unwrap(),
        (2, 2)
    );
    store.close().await;
}

#[tokio::test]
async fn a_drain_is_closed_by_hand() {
    let Some(dir) = Dir::ready() else { return };
    let store = dir.open().await.unwrap();
    assert!(!store.close_drain(vec![], NOW).await.unwrap());
    assert!(store.open_drain(vec![], NOW).await.unwrap());
    assert!(store.close_drain(vec![], NOW).await.unwrap());
    assert_eq!(store.facts().await.unwrap().drain_opened_at, None);
    assert!(store.rolls_back().await.unwrap());
    store.close().await;
}
