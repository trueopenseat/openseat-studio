//! Failing tests of a review of the life cycle. Each one states what should
//! hold, and fails on the code as it was reviewed.

use super::run::soon;
use super::*;

/// The comment at `note` says that the sweep hands the session of a task
/// that panicked out again. Its entry in `working` stays, so nobody does.
#[tokio::test]
async fn a_session_whose_task_panicked_is_driven_again() {
    let mut world = World::new().await;
    world.fresh().await;
    let program = tokio::spawn(world.life.clone().run());
    let mut active = world.life.active();
    active.wait_for(|a| *a).await.unwrap();
    world.script.panics.store(true, Ordering::SeqCst);
    let session = world.start().await;
    // More than four sweeps.
    let started = tokio::time::timeout(
        seconds(9),
        soon("the start", async || world.row(&session, 1).await.nonce),
    );
    let started = started.await;
    let deleted = world
        .life
        .delete(&world.ana, world.session(session.id).await, origin())
        .await;
    tokio::time::sleep(seconds(1)).await;
    let state = world.session(session.id).await.state;
    program.abort();
    deleted.unwrap();
    assert!(started.is_ok(), "nobody drives it; after a delete: {state}");
}

/// A run that cannot begin releases the lease and takes it at once again.
#[tokio::test]
async fn a_run_that_cannot_begin_waits_before_it_tries_again() {
    let mut world = World::new().await;
    world.running().await;
    world.fresh().await;
    world
        .store
        .seed("UPDATE sessions SET state_reason = 'x'")
        .await
        .unwrap();
    let epoch = async || world.store.facts().await.unwrap().lease.unwrap().epoch;
    let before = epoch().await;
    let program = tokio::spawn(world.life.clone().run());
    tokio::time::sleep(seconds(2)).await;
    let taken = epoch().await - before;
    program.abort();
    assert!(taken <= 2, "the lease was taken {taken} times in 2 s");
}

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
    let disable = openseat_studio_store::model::UserChange::Disable { mapped: false };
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

/// The finding of an old generation has the key of an orphan. When a forced
/// delete makes an orphan of the object before the next pass, no event is
/// written and the list does not show it.
#[tokio::test]
async fn an_old_object_that_becomes_an_orphan_is_reported() {
    let world = World::new().await;
    let session = world.running().await;
    world.say(&session, exit(1)).await;
    let failed = world.session(session.id).await;
    let resumed = world.life.resume(&world.ana, failed, origin()).await;
    let resumed = resumed.unwrap();
    world.drive(resumed.id).await;
    let running = world.ready(resumed.id).await;
    world.pass().await;
    world.host.fail("stop", ErrorCode::LauncherStopFailed, None);
    world
        .life
        .delete(&world.ana, running, origin())
        .await
        .unwrap();
    world.drive(session.id).await;
    let deleting = world.session(session.id).await;
    let forced = world
        .life
        .force_delete(&world.adm, deleting, origin())
        .await;
    assert_eq!(forced.unwrap().leftover_objects.len(), 2);
    world.passes(seconds(120)).await;
    let listed = world.life.orphans().await.unwrap().items.len();
    let events = world.events(AuditKind::SessionOrphanFound).await.len();
    assert_eq!((listed, events), (2, 2));
}

/// The clock is set back by a day, as after a wrong start of the host.
#[tokio::test]
async fn a_clock_that_is_set_back_does_not_hold_a_delete_for_a_day() {
    let world = World::new().await;
    let session = world.running().await;
    world
        .host
        .fail("stop", ErrorCode::LauncherUnavailable, Some(1));
    world
        .life
        .delete(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    world.drive(session.id).await;
    world.clock.set(world.now().minus(seconds(24 * 3600)));
    let after = world.work(session.id, seconds(3600)).await;
    assert_eq!(after.state, SessionState::Deleted);
}

/// The clock steps back between the request and the start, and the answer of
/// the start is lost. The object is ours, and `stopped` is not true.
#[tokio::test]
async fn a_stop_says_stopped_only_when_nothing_of_the_session_runs() {
    let mut world = World::new().await;
    let session = world.start().await;
    world.clock.set(world.now().minus(seconds(3)));
    // Before and after: the home, the bootstrap material, the start.
    world.script.stop_after(5);
    {
        let mut progress = Progress::default();
        tokio::select! {
            _ = world.drive_with(session.id, &mut progress) => panic!("it was not stopped"),
            () = world.script.reached.notified() => {}
        }
    }
    world.script.free();
    assert_eq!(world.objects().await.len(), 1);
    world.restart(seconds(10)).await;
    let now = world.session(session.id).await;
    world.life.stop(&world.ana, now, origin()).await.unwrap();
    let now = world.drive(session.id).await;
    let left = world.objects().await.len();
    assert!(
        now.state != SessionState::Stopped || left == 0,
        "{} with {left} object",
        now.state
    );
}
