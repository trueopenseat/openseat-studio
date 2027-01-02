//! The container storage of deleted users (CNTR-03, HOME-04). The Studio
//! removes none, and the home does not take it along.

use super::*;
use crate::homes::{Class, Report};

/// The homes of a host whose backend runs containers, with a storage of Ana.
/// Its owner is the account of this test.
async fn with_storage() -> (Homes, PathBuf) {
    let uid = rustix::process::getuid().as_raw();
    let mut homes = Homes::of_kind(BackendKind::Container, uid).await;
    let root = homes.world.dir.join("storage");
    let storage = root.join("ana");
    std::fs::create_dir_all(&storage).unwrap();
    homes.cleanup.storage_root = root;
    (homes, storage)
}

fn rows(report: &Report) -> Vec<(Class, Action)> {
    let each = report.candidates.iter();
    each.map(|c| (c.class.unwrap(), c.action)).collect()
}

/// The storage stays in the report after the home is gone, until the operator
/// has removed it and confirms that.
#[tokio::test]
async fn a_storage_is_reported_until_the_operator_removed_it() {
    let (homes, storage) = with_storage().await;
    let world = &homes.world;
    let report = homes.cleanup.dry_run().await.unwrap();
    let (home, kept) = (Class::SingleHostHome, Class::ContainerStorage);
    assert_eq!(
        rows(&report),
        [(home, Action::NotYet), (kept, Action::NotYet)]
    );
    world.clock.advance(GRACE);
    let report = homes.cleanup.dry_run().await.unwrap();
    assert_eq!(
        rows(&report),
        [(home, Action::Remove), (kept, Action::OperatorRemoves)]
    );
    let path = storage.display().to_string();
    assert_eq!(report.candidates[1].object, Some(path.clone()));

    let confirmed = homes.cleanup.confirmed(&report.digest().unwrap()).await;
    let done = homes.cleanup.remove(&confirmed.unwrap()).await.unwrap();
    assert!(done[0].removed && !homes.is_there("ana"));
    assert!(!done[1].removed && !done[1].was_tried && storage.exists());
    assert_eq!(done[1].code, Some(ErrorCode::StorageCleanupRefused));
    assert_eq!(homes.entry().await.state, CleanupState::Pending);

    let report = homes.cleanup.dry_run().await.unwrap();
    assert_eq!(rows(&report), [(kept, Action::OperatorRemoves)]);
    // The operator removes it. The report that was read still holds.
    std::fs::remove_dir(&storage).unwrap();
    let digest = report.digest().unwrap();
    let confirmed = homes.cleanup.confirmed(&digest).await.unwrap();
    let done = homes.cleanup.remove(&confirmed).await.unwrap();
    assert!(done[0].removed, "{done:?}");
    assert_eq!(homes.entry().await.state, CleanupState::Complete);
    assert_eq!(world.count("remove_home"), 1);
    let told = homes.told(AuditKind::StorageCleanupRemoved).await;
    let (outcome, _, detail) = told.last().unwrap();
    assert_eq!(*outcome, Outcome::Success);
    assert!(
        detail.contains(r#""object":"container storage""#) && !detail.contains(&path),
        "{detail}"
    );
}

/// A directory of that name that belongs to somebody else is no storage of
/// the deleted user, and one that is in use is no candidate.
#[tokio::test]
async fn a_storage_of_somebody_else_is_not_named() {
    let (homes, storage) = with_storage().await;
    let world = &homes.world;
    world.clock.advance(GRACE);
    let user = newcomer("other");
    world.add(&user, 1009).await;
    homes.pin(user.caller.user, "ana", 1009).await;
    let report = homes.cleanup.dry_run().await.unwrap();
    let (home, kept) = (Class::SingleHostHome, Class::ContainerStorage);
    assert_eq!(
        rows(&report),
        [(home, Action::Refuse), (kept, Action::Refuse)]
    );
    assert_eq!(report.candidates[1].references.len(), 1);

    let uid = rustix::process::getuid().as_raw();
    let other = Homes::of_kind(BackendKind::Container, uid + 1).await;
    let mut cleanup = other.cleanup;
    cleanup.storage_root = storage.parent().unwrap().to_path_buf();
    other.world.clock.advance(GRACE);
    let report = cleanup.dry_run().await.unwrap();
    assert_eq!(rows(&report), [(home, Action::Remove)]);
}
