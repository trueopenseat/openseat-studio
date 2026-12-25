//! Failing tests of a review of the life cycle. Each one states what should
//! hold, and fails on the code as it was reviewed.

use super::*;

/// An old object that cannot be removed keeps the live one running, although
/// the person stopped the session.
#[tokio::test]
async fn a_stuck_old_object_does_not_keep_the_live_one_running() {
    let world = World::new().await;
    let session = world.running().await;
    world.say(&session, exit(1)).await;
    let failed = world.session(session.id).await;
    let resumed = world.life.resume(&world.ana, failed, origin()).await;
    let resumed = resumed.unwrap();
    world.drive(resumed.id).await;
    let running = world.ready(resumed.id).await;
    *lock(&world.script.stuck) = Some(session.handle.object_name(1));
    let live = session.handle.object_name(2);
    let is_live = async || {
        let objects = world.objects().await;
        objects.iter().any(|o| {
            o.reference.name == live
                && matches!(
                    o.status,
                    ObjectStatus::Running { .. } | ObjectStatus::Creating
                )
        })
    };
    world
        .life
        .delete(&world.ana, running, origin())
        .await
        .unwrap();
    world.work(session.id, seconds(3600)).await;
    assert!(!is_live().await, "an hour after the delete it still runs");
}

/// The program ends between T14 and the stop of DL-308. Nobody looks at the
/// owner of a running session again.
#[tokio::test]
async fn a_crash_after_a_return_does_not_keep_the_session_of_a_disabled_owner() {
    let mut world = World::new().await;
    let session = world.running().await;
    world.life.disconnected(session.id, 1).await.unwrap();
    let step = Step::Transition(Transition::T13, plain(Reason::ObjectMissing));
    let lost = world
        .life
        .write(&session, change(&session, step, SYSTEM), vec![])
        .await;
    let lost = lost.unwrap().unwrap();
    let ana = world.ana.caller.user;
    let disable = openseat_studio_store::model::UserChange::Disable;
    let store = &world.store;
    let now = world.now();
    store
        .change_user(ana, None, disable, None, vec![], now)
        .await
        .unwrap();
    // What `agent_connected` and `adopt` commit first.
    let step = Step::Transition(Transition::T14, plain(Reason::ObjectFound));
    let back = change(&lost, step, SYSTEM);
    world
        .life
        .write(&lost, back, vec![])
        .await
        .unwrap()
        .unwrap();

    world.restart(seconds(5)).await;
    world.pass().await;
    world.connect(&session).await;
    world.life.sweep().await.unwrap();
    world.life.check_contacts().await.unwrap();
    world.passes(seconds(3600)).await;
    let state = world.session(session.id).await.state;
    assert_ne!(state, SessionState::Running);
}
