//! The program ends at every point around the calls of the backend, and a new
//! one goes on from the store (LIFE-05).
//!
//! Each operation is run once to count its points. Then it is run once for
//! each point: the call that is reached there never returns, everything in
//! memory is dropped, and a new program works until nothing is left to do.

use super::*;

/// Runs an operation until it ends or the program is stopped in it.
async fn until_stopped(world: &World, work: impl Future<Output = ()>) -> bool {
    tokio::select! {
        () = work => false,
        () = world.script.reached.notified() => true,
    }
}

async fn recover(world: &mut World) {
    world.script.free();
    world.restart(seconds(5)).await;
    go_on(world).await;
}

/// A new program works for a while: the worker, the agents and the passes.
async fn go_on(world: &World) {
    for _ in 0..8 {
        for session in world.sessions().await {
            if session.state.in_progress() {
                world.drive(session.id).await;
            }
            let now = world.session(session.id).await;
            if now.state == SessionState::Starting {
                assert_eq!(
                    world
                        .host
                        .delivered(&now.handle.object_name(now.generation)),
                    Some(now.generation),
                );
                world.ready(now.id).await;
            }
        }
        world.passes(seconds(60)).await;
    }
}

/// What holds whatever happened: no object without its row, no object of an
/// old generation, no home lost and nothing that was called an orphan.
async fn check(world: &World, state: SessionState, objects: usize, at: usize) {
    let sessions = world.sessions().await;
    let session = &sessions[0];
    assert_eq!(session.state, state, "after point {at}");
    let found = world.objects().await;
    assert_eq!(found.len(), objects, "after point {at}");
    for object in &found {
        let row = world.row(session, object.generation).await;
        assert_eq!(row.nonce.as_ref(), Some(&object.reference.nonce));
        assert_eq!(row.status, ObjectRowStatus::Present);
        assert_eq!(object.generation, session.generation);
    }
    let rows = world.store.objects(session.id).await.unwrap();
    let live = rows.iter().filter(|r| r.status != ObjectRowStatus::Removed);
    assert_eq!(live.count(), objects, "after point {at}");
    assert_eq!(world.count("remove_home"), 0);
    assert!(world.events(AuditKind::SessionOrphanFound).await.is_empty());
    assert!(world.events(AuditKind::SessionLost).await.is_empty());
}

/// Runs `work` with a stop at every point. `prepare` makes the world that it
/// begins in, and `work` must get to its end without a stop.
async fn at_every_point(
    prepare: impl AsyncFn(&World) -> SessionId,
    work: impl AsyncFn(&World, SessionId),
    end: SessionState,
    objects: usize,
    at_least: usize,
) {
    let mut at = 0;
    loop {
        let mut world = World::new().await;
        let id = prepare(&world).await;
        world.script.stop_after(at);
        let stopped = until_stopped(&world, work(&world, id)).await;
        if !stopped {
            assert!(at >= at_least, "only {at} points");
            return;
        }
        recover(&mut world).await;
        check(&world, end, objects, at).await;
        at += 1;
    }
}

async fn run_to_running(world: &World, id: SessionId) {
    world.drive(id).await;
    world.ready(id).await;
}

#[tokio::test]
async fn a_start_survives_a_crash_at_every_point() {
    at_every_point(
        async |world| world.start().await.id,
        run_to_running,
        SessionState::Running,
        1,
        6,
    )
    .await;
}

#[tokio::test]
async fn a_stop_survives_a_crash_at_every_point() {
    at_every_point(
        async |world| {
            let session = world.running().await;
            let id = session.id;
            world
                .life
                .stop(&world.ana, session, origin())
                .await
                .unwrap();
            id
        },
        async |world, id| drop(world.drive(id).await),
        SessionState::Stopped,
        0,
        6,
    )
    .await;
}

#[tokio::test]
async fn a_delete_survives_a_crash_at_every_point() {
    at_every_point(
        async |world| {
            let session = world.running().await;
            let id = session.id;
            world
                .life
                .delete(&world.ana, session, origin())
                .await
                .unwrap();
            id
        },
        async |world, id| drop(world.drive(id).await),
        SessionState::Deleted,
        0,
        6,
    )
    .await;
}

/// A stop that comes while the start waits for the backend, and a crash
/// after it.
#[tokio::test]
async fn a_stop_during_a_start_survives_a_crash_at_every_point() {
    for during in 0..6 {
        let mut world = World::new().await;
        let id = world.start().await.id;
        world.script.stop_after(during);
        assert!(until_stopped(&world, run_to_running(&world, id)).await);
        // The call never came back, and the person has no patience.
        let session = world.session(id).await;
        world
            .life
            .stop(&world.ana, session, origin())
            .await
            .unwrap();
        recover(&mut world).await;
        check(&world, SessionState::Stopped, 0, during).await;
    }
}

/// The resume of a failed session, whose old object is still there, up to
/// the removal of that object.
#[tokio::test]
async fn a_resume_and_the_collection_survive_a_crash_at_every_point() {
    at_every_point(
        async |world| {
            let session = world.running().await;
            world.say(&session, exit(1)).await;
            let failed = world.session(session.id).await;
            world.clock.advance(seconds(1));
            let resumed = world.life.resume(&world.ana, failed, origin()).await;
            resumed.unwrap().id
        },
        async |world, id| {
            run_to_running(world, id).await;
            world.passes(seconds(330)).await;
        },
        SessionState::Running,
        1,
        14,
    )
    .await;
}

/// The removal of an orphan is told once, whatever happens in it.
#[tokio::test]
async fn the_removal_of_an_orphan_survives_a_crash_at_every_point() {
    let mut at = 0;
    loop {
        let mut world = World::with("[lifecycle]\norphan_action = \"remove\"\n").await;
        let (name, id) = (Handle::random().unwrap().object_name(1), SessionId::new());
        world.plant(&name, id).await;
        world.script.stop_after(at);
        let work = async { world.passes(seconds(3700)).await };
        if !until_stopped(&world, work).await {
            assert!(at > 200, "the passes and the removal have {at} points");
            return;
        }
        world.script.free();
        world.restart(seconds(3700)).await;
        world.passes(seconds(3700)).await;
        assert!(world.objects().await.is_empty(), "after point {at}");
        let found = world.events(AuditKind::SessionOrphanFound).await.len();
        assert_eq!(found, 1, "after point {at}");
        let removed = world.events(AuditKind::SessionOrphanRemoved).await.len();
        assert_eq!(removed, 1, "after point {at}");
        // The passes before the removal are all alike.
        at += if (8..230).contains(&at) { 37 } else { 1 };
    }
}

/// RECN-02 rule 6: after another instance took the lease, this one writes
/// nothing and calls no backend for a session.
#[tokio::test]
async fn a_lost_lease_ends_every_write_and_call() {
    let world = World::with("[lifecycle]\nmax_active_per_user = 9\n").await;
    let starting = world.start().await;
    let running = world.running().await;
    let stopping = world.running().await;
    let stopping = world
        .life
        .stop(&world.ana, stopping, origin())
        .await
        .unwrap();

    let other = SqliteStore::open_beside(&world.dir.join("studio.db"), seconds(5))
        .await
        .unwrap();
    let ttl = world.config.lifecycle.lease_ttl.std();
    world.clock.advance(ttl);
    let lease = other.take_lease(InstanceId::new(), ttl, world.now()).await;
    assert!(lease.unwrap().is_some());

    let before = world.sessions().await;
    let calls = ["prepare_home", "agent_bootstrap", "start", "stop", "delete"];
    let made = || calls.map(|c| world.count(c));
    let counted = made();
    let refused = |error: Error| assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
    for id in [starting.id, stopping.id] {
        let step = world.life.step(id, &mut Progress::default()).await;
        refused(step.unwrap_err());
    }
    refused(
        world
            .life
            .start(&world.ana, request(), None, origin())
            .await
            .unwrap_err(),
    );
    refused(
        world
            .life
            .stop(&world.ana, running.clone(), origin())
            .await
            .unwrap_err(),
    );
    let report = world.life.reported(running.id, 1, exit(1)).await;
    refused(report.unwrap_err());
    world.host.vanish(&running.handle.object_name(1));
    refused(world.life.pass("local").await.unwrap_err());
    assert_eq!(world.sessions().await, before);
    assert_eq!(made(), counted);
    other.close().await;
}

/// AT-LNCH-01-4: sessions of a version without start marks are kept, and
/// where nobody can say whose an object is, it is left alone.
#[tokio::test]
async fn sessions_from_before_the_start_marks_are_kept() {
    let mut world = World::with("[lifecycle]\nmax_active_per_user = 9\n").await;
    let step = async |world: &World, id| {
        world.life.step(id, &mut Progress::default()).await.unwrap();
    };
    let runs = world.running().await;
    let (alone, taken) = (world.start().await, world.start().await);
    for session in [&alone, &taken] {
        step(&world, session.id).await;
        assert_eq!(
            world.session(session.id).await.state,
            SessionState::Starting
        );
    }
    let old = "UPDATE session_objects SET start_mark = NULL";
    world.store.seed(old).await.unwrap();
    let name = runs.handle.object_name(1);
    world.host.unmark(&name);
    let theirs = taken.handle.object_name(1);
    let nonce = world.plant(&theirs, taken.id).await;

    world.restart(seconds(5)).await;
    let calls = ["start", "stop", "delete", "agent_bootstrap"];
    let before = calls.map(|c| world.count(c));
    world.pass().await;
    world.connect(&runs).await;
    assert_eq!(calls.map(|c| world.count(c)), before);
    assert_eq!(world.session(runs.id).await, runs);
    assert_eq!(world.events(AuditKind::SessionAdopted).await.len(), 1);
    let orphans = world.life.orphans().await.unwrap();
    let names: Vec<_> = orphans.items.iter().map(|o| o.object.clone()).collect();
    assert_eq!(names, [theirs.to_string()]);
    assert!(orphans.foreign.iter().all(|f| f.count == 0));

    // Its next generation has a mark, in the row and on the object.
    world
        .life
        .stop(&world.ana, runs.clone(), origin())
        .await
        .unwrap();
    let stopped = world.drive(runs.id).await;
    assert_eq!(stopped.state, SessionState::Stopped);
    let resumed = world.life.resume(&world.ana, stopped, origin()).await;
    world.drive(runs.id).await;
    let mark_of = async |world: &World, session: &Session| {
        let row = world.row(session, session.generation).await;
        let listed = world.objects().await.into_iter();
        let mut listed = listed.filter(|o| o.reference.name == row.object_name);
        assert_eq!(listed.next().unwrap().start_mark, row.start_mark);
        row.start_mark
    };
    assert!(mark_of(&world, &resumed.unwrap()).await.is_some());

    // One without an object gets a mark before it is started.
    world.drive(alone.id).await;
    assert!(mark_of(&world, &alone).await.is_some());
    assert_eq!(world.ready(alone.id).await.state, SessionState::Running);

    // One whose name an unmarked object has is not started and not stopped.
    let refused = world.drive(taken.id).await;
    assert!(refused.reason.detail.contains("launcher.object_conflict"));
    assert_eq!(world.host.delivered(&theirs), None, "it got material");
    world
        .life
        .stop(&world.ana, refused, origin())
        .await
        .unwrap();
    let failed = world.drive(taken.id).await;
    assert_eq!(failed.state, SessionState::Failed);
    assert!(failed.reason.detail.contains("launcher.object_conflict"));
    let left = world.objects().await;
    let left = left.iter().find(|o| o.reference.name == theirs).unwrap();
    assert_eq!((&left.reference.nonce, &left.start_mark), (&nonce, &None));
    assert!(matches!(left.status, ObjectStatus::Running { .. }));
}

/// DL-354: the clock of the host is a day behind when the object is made, and
/// the program ends before the object is recorded. The mark tells that it is
/// the session's own.
#[tokio::test]
async fn a_clock_that_is_set_back_makes_no_stranger_of_an_object() {
    let day = seconds(86_400);
    for stop in [false, true] {
        let mut world = World::new().await;
        let mut at = 0;
        let session = loop {
            let session = world.start().await;
            world.clock.set(world.now().minus(day));
            world.script.stop_after(at);
            assert!(until_stopped(&world, run_to_running(&world, session.id)).await);
            if !world.objects().await.is_empty() {
                break session;
            }
            world = World::new().await;
            at += 1;
        };
        let nonce = world.objects().await[0].reference.nonce.clone();
        assert_eq!(world.row(&session, 1).await.nonce, None);
        // The lease of the ended program counts by the clock as well.
        world.clock.set(world.now().plus(day));
        world.script.free();
        world.restart(seconds(5)).await;
        if stop {
            let starting = world.session(session.id).await;
            world
                .life
                .stop(&world.ana, starting, origin())
                .await
                .unwrap();
        }
        go_on(&world).await;
        assert_eq!(
            world.row(&session, 1).await.nonce.as_ref(),
            Some(&nonce),
            "stop: {stop}"
        );
        let end = if stop {
            SessionState::Stopped
        } else {
            SessionState::Running
        };
        check(&world, end, usize::from(!stop), at).await;
    }
}
