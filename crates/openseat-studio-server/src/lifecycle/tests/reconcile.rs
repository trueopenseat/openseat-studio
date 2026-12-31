//! The passes: what they find, what they wait for and what they leave alone.

use super::*;

const REMOVE: &str = "[lifecycle]\norphan_action = \"remove\"\n";

fn stranger() -> (ObjectName, SessionId) {
    (Handle::random().unwrap().object_name(1), SessionId::new())
}

/// AT-SESS-05-2 (b): one listing is not enough, and neither is a short time.
#[tokio::test]
async fn a_missing_object_is_lost_after_two_listings_and_the_grace() {
    let world = World::new().await;
    let session = world.running().await;
    world.clock.advance(seconds(600));
    world.host.vanish(&session.handle.object_name(1));
    world.pass().await;
    world.clock.advance(seconds(59));
    world.pass().await;
    world.pass().await;
    assert_eq!(world.session(session.id).await.state, SessionState::Running);
    world.clock.advance(seconds(1));
    world.pass().await;
    let lost = world.session(session.id).await;
    assert_eq!(lost.state, SessionState::Lost);
    assert_eq!(lost.reason.code, Reason::ObjectMissing);
    let events = world.events(AuditKind::SessionLost).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail["reason"], "object_missing");
    assert!(world.store.findings().await.unwrap().is_empty());

    // A lost session is resumed as a new generation.
    let resumed = world.life.resume(&world.ana, lost, origin()).await.unwrap();
    world.drive(resumed.id).await;
    assert_eq!(world.ready(resumed.id).await.state, SessionState::Running);
}

/// One long pause between two listings shows the object missing twice, but an
/// object that is back in the second one starts the count again.
#[tokio::test]
async fn an_object_that_is_seen_again_starts_the_grace_again() {
    let world = World::new().await;
    let session = world.running().await;
    let name = session.handle.object_name(1);
    let nonce = world.row(&session, 1).await.nonce.unwrap();
    world.clock.advance(seconds(100));
    world.host.vanish(&name);
    world.pass().await;
    assert_eq!(world.store.findings().await.unwrap().len(), 1);
    // The host gives nonces in order, so another object has another one, and
    // an object with the same name is not the object of the session.
    let other = world.plant(&name, session.id).await;
    assert_ne!(other, nonce);
    world.clock.advance(seconds(60));
    world.pass().await;
    assert_eq!(world.session(session.id).await.state, SessionState::Lost);
    // It is an orphan and not the session.
    assert_eq!(world.events(AuditKind::SessionOrphanFound).await.len(), 1);
    assert_eq!(world.objects().await.len(), 1);
}

/// AT-SESS-08-4 and NT-SESS-04a.
#[tokio::test]
async fn an_incomplete_listing_marks_nothing_lost() {
    for mode in [ListingMode::Partial, ListingMode::Error] {
        let world = World::with(REMOVE).await;
        let session = world.running().await;
        let old = world
            .life
            .stop(&world.ana, session, origin())
            .await
            .unwrap();
        world.drive(old.id).await;
        let session = world.running().await;
        let (name, id) = stranger();
        world.plant(&name, id).await;
        world.pass().await;
        world.host.vanish(&session.handle.object_name(1));
        let from = world.now();
        world
            .host
            .incomplete_listing(from, from.plus(seconds(100_000)), mode);
        let deletes = world.count("delete");
        world.passes(seconds(7200)).await;
        assert!(!world.pass().await);
        let after = world.session(session.id).await;
        assert_eq!(after, session, "{mode:?}");
        assert!(world.life.signals(&after).backend_unreachable);
        assert_eq!(world.count("delete"), deletes);
        world.host.complete_listing();
        world.pass().await;
        assert!(!world.life.signals(&after).backend_unreachable);
    }
}

/// A session of the administrator, who is another person.
async fn of_another(world: &World) -> Session {
    let session = world
        .life
        .start(&world.adm, request(), None, origin())
        .await
        .unwrap();
    world.drive(session.id).await;
    world.ready(session.id).await
}

/// AT-SESS-08-4 for one person: what a listing does not know about one is
/// known about the others.
#[tokio::test]
async fn one_who_does_not_answer_holds_up_nobody_else() {
    let world = World::with(REMOVE).await;
    let (own, other) = (world.running().await, of_another(&world).await);
    let (name, id) = stranger();
    world.plant(&name, id).await;
    world.pass().await;
    assert_eq!(world.life.orphans().await.unwrap().items.len(), 1);
    for gone in [
        &own.handle.object_name(1),
        &other.handle.object_name(1),
        &name,
    ] {
        world.host.vanish(gone);
    }
    world.host.incomplete_for("ana");
    world.passes(seconds(7200)).await;
    assert!(!world.pass().await, "the listing is not complete");
    assert_eq!(world.session(own.id).await, own);
    assert_eq!(world.session(other.id).await.state, SessionState::Lost);
    assert!(world.life.orphans().await.unwrap().items.is_empty());
    assert!(!world.life.signals(&other).backend_unreachable);
    // Nothing was counted for the one while nothing was known.
    world.host.complete_listing();
    world.pass().await;
    assert_eq!(world.session(own.id).await.state, SessionState::Running);
    world.passes(seconds(120)).await;
    assert_eq!(world.session(own.id).await.state, SessionState::Lost);
}

/// Nothing of the one who does not answer is removed or marked as gone, and
/// what was found before is neither counted nor forgotten.
#[tokio::test]
async fn the_old_objects_of_one_who_does_not_answer_stay() {
    for vanish in [false, true] {
        let world = World::new().await;
        let session = world.running().await;
        world.say(&session, exit(1)).await;
        let failed = world.session(session.id).await;
        let resumed = world.life.resume(&world.ana, failed, origin()).await;
        let resumed = resumed.unwrap();
        world.drive(resumed.id).await;
        world.ready(resumed.id).await;
        world.pass().await;
        let before = world.store.findings().await.unwrap();
        assert_eq!(before.len(), 1);
        if vanish {
            world.host.vanish(&session.handle.object_name(1));
        }
        world.host.incomplete_for("ana");
        world.passes(seconds(7200)).await;
        assert_eq!(world.store.findings().await.unwrap(), before);
        assert_eq!(world.count("delete"), 0);
        let row = world.row(&resumed, 1).await;
        assert_ne!(row.status, ObjectRowStatus::Removed);
        world.host.complete_listing();
        world.passes(seconds(300)).await;
        let row = world.row(&resumed, 1).await;
        assert_eq!(row.status, ObjectRowStatus::Removed);
    }
}

/// AT-SESS-07-1 and AT-SESS-07-2. The start that waits for the pass is in
/// `run`.
#[tokio::test]
async fn a_restart_keeps_running_sessions_running() {
    let mut world = World::with("[lifecycle]\nmax_active_per_user = 100\n").await;
    let mut all = Vec::new();
    for _ in 0..50 {
        all.push(world.running().await);
    }
    for (away, adopted) in [(30, 50), (600, 100)] {
        world.restart(seconds(away)).await;
        world.pass().await;
        world.life.check_contacts().await.unwrap();
        // The agents take their time.
        world.clock.advance(seconds(60));
        world.pass().await;
        world.life.check_contacts().await.unwrap();
        for session in &all {
            let secret = world.host.placed_token(&session.handle.object_name(1));
            assert!(secret.is_some());
            world.connect(session).await;
        }
        world.clock.advance(seconds(300));
        world.pass().await;
        world.life.check_contacts().await.unwrap();
        for session in &all {
            let now = world.session(session.id).await;
            assert_eq!(&now, session, "no transition was recorded");
        }
        let events = world.events(AuditKind::SessionAdopted).await;
        assert_eq!(events.len(), adopted);
        assert!(events.iter().all(|e| e.outcome == Outcome::Success));
    }
}

/// What ended while the Studio was away is found by the first pass.
#[tokio::test]
async fn a_session_that_ended_during_an_outage_fails_with_its_exit() {
    let mut world = World::new().await;
    let session = world.running().await;
    world.host.exit(&session.handle.object_name(1), 9);
    world.restart(seconds(600)).await;
    world.pass().await;
    let failed = world.session(session.id).await;
    assert_eq!(failed.reason.code, Reason::ObjectExited);
    assert!(failed.reason.detail.contains('9'));
    let events = world.events(AuditKind::SessionAdopted).await;
    assert_eq!((events.len(), events[0].outcome), (1, Outcome::Failed));
}

/// Grace starts again with the Studio, also where the finding is old.
#[tokio::test]
async fn an_old_finding_does_not_lose_a_session_at_once() {
    let mut world = World::new().await;
    let session = world.running().await;
    world.host.vanish(&session.handle.object_name(1));
    world.pass().await;
    world.restart(seconds(3600)).await;
    world.pass().await;
    assert_eq!(world.session(session.id).await.state, SessionState::Running);
    world.clock.advance(seconds(60));
    world.pass().await;
    assert_eq!(world.session(session.id).await.state, SessionState::Lost);
}

/// AT-SESS-08-1. What `check` counts is a case of its own command.
#[tokio::test]
async fn an_orphan_is_reported_once_and_kept() {
    let world = World::new().await;
    let (name, id) = stranger();
    world.plant(&name, id).await;
    world.passes(seconds(7200)).await;
    let events = world.events(AuditKind::SessionOrphanFound).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].subject.id, Some(id.to_string()));
    assert_eq!(events[0].detail["object"], name.to_string());
    assert_eq!(world.objects().await.len(), 1);
    let list = world.life.orphans().await.unwrap();
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].object, name.to_string());
    assert_eq!(list.items[0].session_id, Some(id));
    assert_eq!(list.items[0].removable_at, None);
    // Somebody took it away by hand: then it is no finding, and no removal.
    world.host.vanish(&name);
    world.pass().await;
    assert!(world.life.orphans().await.unwrap().items.is_empty());
    assert!(
        world
            .events(AuditKind::SessionOrphanRemoved)
            .await
            .is_empty()
    );
}

/// AT-SESS-08-2.
#[tokio::test]
async fn an_orphan_is_removed_by_choice_and_after_its_grace() {
    let world = World::with(REMOVE).await;
    let (name, id) = stranger();
    world.plant(&name, id).await;
    world.pass().await;
    let first = world.now();
    let list = world.life.orphans().await.unwrap();
    assert_eq!(list.items[0].removable_at, Some(first.plus(seconds(3600))));
    world.passes(seconds(3599)).await;
    assert_eq!(world.objects().await.len(), 1);
    // An answer that says nothing keeps it.
    world.script.unknown.store(true, Ordering::SeqCst);
    world.passes(seconds(60)).await;
    assert_eq!(world.objects().await.len(), 1);
    world.script.unknown.store(false, Ordering::SeqCst);
    // A removal that fails is audited once.
    world
        .host
        .fail("delete", ErrorCode::LauncherStopFailed, Some(3));
    world.passes(seconds(90)).await;
    let events = world.events(AuditKind::SessionOrphanRemoved).await;
    assert_eq!((events.len(), events[0].outcome), (1, Outcome::Failed));
    world.passes(seconds(60)).await;
    assert!(world.objects().await.is_empty());
    let events = world.events(AuditKind::SessionOrphanRemoved).await;
    assert_eq!((events.len(), events[1].outcome), (2, Outcome::Success));
    assert_eq!(events[1].subject.id, Some(id.to_string()));
    assert!(world.store.findings().await.unwrap().is_empty());
}

/// RECN-05: an object of another installation is counted and never touched.
#[tokio::test]
async fn an_object_of_another_installation_is_left_alone() {
    let world = World::with(REMOVE).await;
    let (name, session_id) = stranger();
    let labels = Labels {
        installation_id: InstallationId::new(),
        session_id,
        generation: 1,
    };
    world.host.plant(&name, labels, None);
    world.passes(seconds(7200)).await;
    assert!(world.events(AuditKind::SessionOrphanFound).await.is_empty());
    assert_eq!(world.count("delete"), 0);
    let list = world.life.orphans().await.unwrap();
    assert_eq!((list.items.len(), list.foreign[0].count), (0, 1));
}

/// RECN-04 rule 5: the labels of an object can be copied, so a name with
/// another nonce, or with another start mark, is not the session's.
#[tokio::test]
async fn an_object_that_only_looks_like_one_of_ours_is_not_adopted() {
    let world = World::new().await;
    let session = world.start().await;
    world
        .life
        .step(session.id, &mut Progress::default())
        .await
        .unwrap();
    let labels = Labels {
        installation_id: world.store.installation_id().await.unwrap(),
        session_id: session.id,
        generation: 1,
    };
    let name = session.handle.object_name(1);
    let another = StartMark::random().unwrap();
    world.host.plant(&name, labels, Some(another));
    world.pass().await;
    assert_eq!(world.events(AuditKind::SessionOrphanFound).await.len(), 1);
    assert_eq!(world.row(&session, 1).await.nonce, None);
    // The start does not take it either.
    let now = world.drive(session.id).await;
    assert_eq!(now.state, SessionState::Starting);
    assert!(now.reason.detail.contains("launcher.object_conflict"));
    let calls = world.count("start");
    let failed = world.work(session.id, seconds(300)).await;
    assert_eq!(failed.reason.code, Reason::StartTimeout);
    assert_eq!(world.count("start"), calls + 1, "no repetition cures it");
}

/// AT-SESS-08-3. The exit status and the text are of the command.
#[tokio::test]
async fn a_dry_run_changes_nothing() {
    let world = World::with(REMOVE).await;
    // An object of an older generation.
    let old = world.start().await;
    world.drive(old.id).await;
    world.host.exit(&old.handle.object_name(1), 1);
    let failed = world.drive(old.id).await;
    let resumed = world
        .life
        .resume(&world.ana, failed, origin())
        .await
        .unwrap();
    world.drive(resumed.id).await;
    world.ready(resumed.id).await;
    // A session without its object, and an orphan.
    let missing = world.running().await;
    world.host.vanish(&missing.handle.object_name(1));
    let (name, id) = stranger();
    world.plant(&name, id).await;

    let state = async || {
        (
            world.sessions().await,
            world.store.findings().await.unwrap(),
            world.objects().await,
            world.row(&resumed, 1).await,
        )
    };
    let run = async || {
        let backends = &world.life.parts.backends;
        dry_run(&world.config, &*world.store, &*world.clock, backends, None)
            .await
            .unwrap()
    };
    let before = state().await;
    let told = run().await;
    assert_eq!(state().await, before);
    assert!(before.1.is_empty());
    let local = &told.backends[0];
    assert!(local.listing_complete);
    let find = |class| local.findings.iter().find(|f| f.class == class).unwrap();
    for (class, action, session) in [
        (Class::GarbageCollect, "remove", old.id),
        (Class::Orphan, "remove", id),
        (Class::MarkLost, "set_lost", missing.id),
    ] {
        let finding = find(class);
        assert_eq!((finding.action, finding.session), (action, Some(session)));
        assert_eq!(finding.grace_elapsed, Some(false));
        assert_eq!(finding.first_seen_at, None);
    }
    let text = serde_json::to_value(&told).unwrap();
    assert_eq!(text["mode"], "dry_run");
    assert_eq!(text["backends"][0]["counts"]["orphan"], 1);
    assert_eq!(text["backends"][0]["findings"][0]["class"], "adopt");

    // After an applying pass the times are known.
    let (seen, _) = (world.now(), world.pass().await);
    world.clock.advance(seconds(600));
    let told = run().await;
    let find = |class| {
        let mut found = told.backends[0].findings.iter();
        found.find(|f| f.class == class).unwrap()
    };
    assert_eq!(find(Class::GarbageCollect).grace_elapsed, Some(true));
    assert_eq!(find(Class::Orphan).grace_elapsed, Some(false));
    assert_eq!(find(Class::MarkLost).first_seen_at, Some(seen));

    let from = world.now();
    world
        .host
        .incomplete_listing(from, from.plus(seconds(1)), ListingMode::Partial);
    let told = run().await;
    let local = &told.backends[0];
    assert!(!local.listing_complete && local.findings.is_empty() && local.note.is_some());
}

/// RECN-07: the mode `dry_run` of the server tells and does nothing, but
/// what a person asks for after its start is done.
#[tokio::test]
async fn a_server_in_dry_mode_drives_only_new_requests() {
    let mode = "[lifecycle]\nreconcile_mode = \"dry_run\"\norphan_action = \"remove\"\n";
    let mut world = World::with(mode).await;
    let session = world.running().await;
    let waiting = world.start().await;
    let (name, id) = stranger();
    world.plant(&name, id).await;
    world.host.vanish(&session.handle.object_name(1));
    world.restart(seconds(10)).await;
    world.passes(seconds(7200)).await;
    world.life.sweep().await.unwrap();
    assert!(lock(&world.life.working).is_empty());
    assert_eq!(world.drive(waiting.id).await.state, SessionState::Pending);
    assert_eq!(world.session(session.id).await.state, SessionState::Running);
    assert!(world.store.findings().await.unwrap().is_empty());
    assert_eq!(world.objects().await.len(), 1);
    assert!(world.events(AuditKind::SessionOrphanFound).await.is_empty());
    assert_eq!(world.life.orphans().await.unwrap().items.len(), 1);
    // The person asks anew, and this intent is of now.
    world
        .life
        .delete(&world.ana, waiting.clone(), origin())
        .await
        .unwrap();
    assert_eq!(world.drive(waiting.id).await.state, SessionState::Deleted);
}

/// The object of an old generation goes after its grace, and one that
/// vanished by itself is noted as gone.
#[tokio::test]
async fn an_old_generation_is_collected() {
    for vanish in [false, true] {
        let world = World::new().await;
        let session = world.running().await;
        world.say(&session, exit(1)).await;
        let failed = world.session(session.id).await;
        let resumed = world
            .life
            .resume(&world.ana, failed, origin())
            .await
            .unwrap();
        world.drive(resumed.id).await;
        world.ready(resumed.id).await;
        let name = session.handle.object_name(1);
        world.pass().await;
        if vanish {
            world.host.vanish(&name);
            world.pass().await;
        } else {
            world.passes(seconds(299)).await;
            assert_eq!(world.objects().await.len(), 2);
            world.passes(seconds(1)).await;
        }
        assert_eq!(world.objects().await.len(), 1);
        let row = world.row(&resumed, 1).await;
        assert_eq!(row.status, ObjectRowStatus::Removed);
        assert!(world.events(AuditKind::SessionOrphanFound).await.is_empty());
        assert_eq!(world.session(session.id).await.state, SessionState::Running);
    }
}

/// The agent of a lost session proves nothing alone: the backend says
/// whether the object is there (T14).
#[tokio::test]
async fn a_lost_session_returns_when_its_object_is_found() {
    let world = World::new().await;
    let session = world.running().await;
    world.life.disconnected(session.id, 1).await.unwrap();
    // The backend forgot the object for a while and has it again.
    let step = Step::Transition(Transition::T13, plain(Reason::ObjectMissing));
    let lost = change(&session, step, SYSTEM);
    world
        .life
        .write(&session, lost, vec![])
        .await
        .unwrap()
        .unwrap();
    // The pass alone does not bring it back while no agent is there.
    world.pass().await;
    assert_eq!(world.session(session.id).await.state, SessionState::Lost);
    world.script.unknown.store(true, Ordering::SeqCst);
    world.connect(&session).await;
    assert_eq!(world.session(session.id).await.state, SessionState::Lost);
    world.script.unknown.store(false, Ordering::SeqCst);
    world.pass().await;
    let back = world.session(session.id).await;
    assert_eq!(back.state, SessionState::Running);
    assert_eq!(back.reason.code, Reason::ObjectFound);
}

/// DL-308: a lost session of a person who was disabled does not come back,
/// whether its agent or a pass finds the object. No moment lies between its
/// return and its stop, so no crash can keep it running.
#[tokio::test]
async fn a_lost_session_of_a_disabled_owner_is_stopped_with_its_return() {
    for by_pass in [false, true] {
        let world = World::new().await;
        let session = world.running().await;
        world.life.disconnected(session.id, 1).await.unwrap();
        let step = Step::Transition(Transition::T13, plain(Reason::ObjectMissing));
        let lost = change(&session, step, SYSTEM);
        let lost = world.life.write(&session, lost, vec![]).await;
        assert!(lost.unwrap().is_some());
        let disable = openseat_studio_store::model::UserChange::Disable { mapped: false };
        let (ana, now) = (world.ana.caller.user, world.now());
        world
            .store
            .change_user(ana, None, disable, None, vec![], now)
            .await
            .unwrap();
        assert_eq!(world.session(session.id).await.state, SessionState::Lost);
        world.script.unknown.store(by_pass, Ordering::SeqCst);
        world.connect(&session).await;
        world.script.unknown.store(false, Ordering::SeqCst);
        if by_pass {
            assert_eq!(world.session(session.id).await.state, SessionState::Lost);
            world.pass().await;
        }
        let stopping = world.session(session.id).await;
        assert_eq!(stopping.state, SessionState::Stopping, "{by_pass}");
        assert_eq!(stopping.reason.code, Reason::StopRequestedByPolicy);
        assert!(lock(&world.life.working).contains_key(&session.id));
        let events = world.events(AuditKind::SessionStopped).await;
        assert_eq!(events.last().unwrap().detail["generation"], 1);
        assert_eq!(world.drive(session.id).await.state, SessionState::Stopped);
        assert!(world.objects().await.is_empty());
    }
}

/// A session of two generations whose old object may be collected at the next
/// pass.
async fn with_an_old_object(world: &World) -> Session {
    let session = world.running().await;
    world.say(&session, exit(1)).await;
    let failed = world.session(session.id).await;
    let resumed = world.life.resume(&world.ana, failed, origin()).await;
    let resumed = resumed.unwrap();
    world.drive(resumed.id).await;
    let running = world.ready(resumed.id).await;
    world.pass().await;
    world.passes(seconds(299)).await;
    world.clock.advance(seconds(1));
    assert_eq!(world.count("delete"), 0);
    running
}

/// RECN-03: the last look at an old object is before the call, and one that
/// says nothing keeps the object.
#[tokio::test]
async fn an_old_object_without_a_status_is_not_collected() {
    let world = World::new().await;
    let session = with_an_old_object(&world).await;
    world.script.unknown.store(true, Ordering::SeqCst);
    world.pass().await;
    assert_eq!(world.count("delete"), 0);
    let row = world.row(&session, 1).await;
    assert_eq!(row.status, ObjectRowStatus::Stale);
    world.script.unknown.store(false, Ordering::SeqCst);
    // An object that stays after its deletion is not noted as removed.
    world.script.keeps.store(true, Ordering::SeqCst);
    world.pass().await;
    let row = world.row(&session, 1).await;
    assert_eq!(row.status, ObjectRowStatus::Removing);
    world.script.keeps.store(false, Ordering::SeqCst);
    world.pass().await;
    let row = world.row(&session, 1).await;
    assert_eq!(row.status, ObjectRowStatus::Removed);
}

/// RECN-03: a session that is asked to stop while a pass looks at its old
/// object belongs to the worker from then on.
#[tokio::test]
async fn an_old_object_is_left_to_the_worker_once_the_session_stops() {
    let world = World::new().await;
    let session = with_an_old_object(&world).await;
    // Before and after: the listing, and then the last look.
    world.script.stop_after(3);
    let stop = async {
        world.script.reached.notified().await;
        let now = world.session(session.id).await;
        world.life.stop(&world.ana, now, origin()).await.unwrap();
        world.script.free();
        world.script.go_on.notify_one();
    };
    let (complete, ()) = tokio::join!(world.pass(), stop);
    assert!(complete);
    assert_eq!(world.count("delete"), 0);
    assert_eq!(world.drive(session.id).await.state, SessionState::Stopped);
    assert!(world.objects().await.is_empty());
}

/// RECN-05: one listing removes no orphan. The configuration has a grace of
/// five minutes at least, so this holds even without that rule.
#[tokio::test]
async fn one_listing_removes_no_orphan() {
    let world = World::tuned(REMOVE, |config| {
        config.lifecycle.orphan_grace =
            openseat_studio_types::units::Duration::parse("0s").unwrap();
    })
    .await;
    let (name, id) = stranger();
    world.plant(&name, id).await;
    world.pass().await;
    assert_eq!(world.count("delete"), 0);
    world.pass().await;
    assert!(world.objects().await.is_empty());
}

/// A session whose row cannot be read is left alone, and its object is no
/// orphan, whatever may be removed.
#[tokio::test]
async fn the_object_of_an_unreadable_session_is_kept() {
    let world = World::with(REMOVE).await;
    let broken = world.running().await;
    world
        .store
        .seed("UPDATE sessions SET state_reason = 'x'")
        .await
        .unwrap();
    let other = world.start().await;
    world.life.sweep().await.unwrap();
    assert!(lock(&world.life.working).contains_key(&other.id));
    world.passes(seconds(7200)).await;
    let name = broken.handle.object_name(1);
    let objects = world.objects().await;
    assert!(objects.iter().any(|o| o.reference.name == name));
    assert!(world.events(AuditKind::SessionOrphanFound).await.is_empty());
}
