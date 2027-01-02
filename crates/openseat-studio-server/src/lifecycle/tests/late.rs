//! Calls that take their time: an object that comes when its session is over,
//! a stop behind a slow start, and a backend that is away for a moment.

use super::*;
use openseat_studio_types::agent::ExitReport;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::pod::{ENDED_BY_CLUSTER, ENDED_BY_LIMIT};

impl World {
    /// Puts the object of a generation there, as the start of its row makes
    /// it. Gives its nonce.
    async fn comes_late(&self, session: &Session, mark: Option<StartMark>) -> String {
        let labels = Labels {
            installation_id: self.store.installation_id().await.unwrap(),
            session_id: session.id,
            generation: session.generation,
        };
        let name = session.handle.object_name(session.generation);
        self.host.plant(&name, labels, mark)
    }

    async fn mark(&self, session: &Session) -> Option<StartMark> {
        self.row(session, session.generation).await.start_mark
    }

    /// A session whose start was cut in its call, and that was stopped then.
    async fn cut_and_stopped(&self) -> Session {
        let session = self.start().await;
        let refused = Error::of(ErrorCode::LauncherUnavailable);
        *lock(&self.script.refuses) = Some(("start", refused));
        let starting = self.drive(session.id).await;
        assert_eq!(starting.state, SessionState::Starting);
        *lock(&self.script.refuses) = None;
        let stopped = self.life.stop(&self.ana, starting, origin()).await.unwrap();
        self.drive(stopped.id).await
    }
}

/// Nobody has to allow the removal of an object that the Studio itself made
/// and had confirmed to be gone. It would run on without an owner.
#[tokio::test]
async fn an_object_that_comes_after_the_stop_goes_again() {
    let world = World::new().await;
    let session = world.cut_and_stopped().await;
    assert_eq!(session.state, SessionState::Stopped);
    let mark = world.mark(&session).await;
    assert!(mark.is_some());
    world.comes_late(&session, mark).await;
    world.pass().await;
    assert_eq!(world.objects().await.len(), 1, "one listing is not enough");
    // The command of the operator says what comes.
    let backends = &world.life.parts.backends;
    let told = dry_run(&world.config, &*world.store, &*world.clock, backends, None);
    let told = told.await.unwrap();
    let told = &told.backends[0].findings[0];
    assert_eq!((told.class, told.action), (Class::Orphan, "remove"));
    world.pass().await;
    assert!(world.objects().await.is_empty());
    let removed = world.events(AuditKind::SessionOrphanRemoved).await;
    assert_eq!((removed.len(), removed[0].outcome), (1, Outcome::Success));
    assert!(world.store.findings().await.unwrap().is_empty());
    assert_eq!(world.session(session.id).await.state, SessionState::Stopped);

    // One with the same name and labels and another mark is somebody else's.
    world.comes_late(&session, StartMark::random().ok()).await;
    world.passes(seconds(7200)).await;
    assert_eq!(world.objects().await.len(), 1);
}

/// The same where the session is deleted, and where the stop gave up.
#[tokio::test]
async fn an_object_of_a_session_that_is_over_has_no_other_end() {
    let world = World::new().await;
    let session = world.cut_and_stopped().await;
    let mark = world.mark(&session).await;
    let id = session.id;
    let deleted = world.life.delete(&world.ana, session, origin()).await;
    deleted.unwrap();
    let session = world.drive(id).await;
    assert_eq!(session.state, SessionState::Deleted);
    world.comes_late(&session, mark).await;
    world.passes(seconds(60)).await;
    assert!(world.objects().await.is_empty());

    let session = world.running().await;
    world
        .host
        .fail("stop", ErrorCode::LauncherUnavailable, None);
    let stop = world.life.stop(&world.ana, session, origin()).await;
    let failed = world.work(stop.unwrap().id, seconds(125)).await;
    assert_eq!(failed.reason.code, Reason::StopTimeout);
    assert_eq!(world.objects().await.len(), 1);
    world.passes(seconds(60)).await;
    assert!(world.objects().await.is_empty());
    let row = world.row(&failed, 1).await;
    assert_eq!(row.status, ObjectRowStatus::Removed);
    let failed = world.session(failed.id).await;
    assert_eq!(failed.reason.code, Reason::StopTimeout);
    world.host.heal("stop");
    let resumed = world.life.resume(&world.ana, failed, origin()).await;
    assert_eq!(resumed.unwrap().generation, 2);
}

/// The worker lets the call in flight return before it stops anything. What
/// that took is not taken from the time of the stop.
#[tokio::test]
async fn a_stop_behind_a_slow_start_has_its_whole_time() {
    let world = World::new().await;
    let session = world.start().await;
    let mut progress = Progress::default();
    world.drive_with(session.id, &mut progress).await;
    let session = world.session(session.id).await;
    world
        .host
        .fail("stop", ErrorCode::LauncherUnavailable, None);
    let stop = world.life.stop(&world.ana, session, origin()).await;
    world.clock.advance(seconds(200));
    let id = stop.unwrap().id;
    world.drive_with(id, &mut progress).await;
    assert_eq!(world.session(id).await.state, SessionState::Stopping);
    world.host.heal("stop");
    world.clock.advance(seconds(10));
    world.drive_with(id, &mut progress).await;
    assert_eq!(world.session(id).await.state, SessionState::Stopped);
}

/// LIFE-03: a backend that gives no answer has refused nothing.
#[tokio::test]
async fn a_start_that_is_not_judged_waits_until_its_limit() {
    let world = World::new().await;
    let away = Error::of(ErrorCode::LauncherUnavailable);
    let session = world.start().await;
    *lock(&world.script.refuses) = Some(("validate", away.clone()));
    let mut progress = Progress::default();
    world.drive_with(session.id, &mut progress).await;
    assert_eq!(world.session(session.id).await.state, SessionState::Pending);
    *lock(&world.script.refuses) = None;
    world.clock.advance(seconds(5));
    world.drive_with(session.id, &mut progress).await;
    let now = world.session(session.id).await;
    assert_eq!(now.state, SessionState::Starting);

    let session = world.start().await;
    *lock(&world.script.refuses) = Some(("validate", away.clone()));
    let mut progress = Progress::default();
    // The pauses fit into the limit, which is a minute.
    for second in 0..55 {
        if second == 42 {
            *lock(&world.script.refuses) = None;
        }
        world.drive_with(session.id, &mut progress).await;
        world.clock.advance(seconds(1));
    }
    let now = world.session(session.id).await;
    assert_ne!(now.state, SessionState::Pending);

    let session = world.start().await;
    *lock(&world.script.refuses) = Some(("validate", away));
    let waiting = world.work(session.id, seconds(59)).await;
    assert_eq!(waiting.state, SessionState::Pending);
    let failed = world.work(session.id, seconds(2)).await;
    assert_eq!(failed.reason.code, Reason::PendingTimeout);
    let detail = &failed.reason.detail;
    assert!(detail.contains("launcher.unavailable"), "{detail}");
}

/// KUBE-05: the agent ends its product well where the cluster ends the pod,
/// so the cluster is asked before anybody reads that the program ended.
#[tokio::test]
async fn the_end_of_a_pod_by_the_cluster_is_told_as_that() {
    let drained = format!("{ENDED_BY_CLUSTER}EvictionByEvictionAPI: evicting");
    let memory = format!("{ENDED_BY_LIMIT}OOMKilled: too much memory");
    let itself = "the container ended with 1: Error".to_owned();
    let exit = |code: i32| {
        AgentFrame::Exit(ExitReport {
            seq: 2,
            code: Some(code),
            signal: None,
            reason: None,
        })
    };
    for (word, is_by_cluster) in [(&drained, true), (&memory, true), (&itself, false)] {
        // What the agent says.
        let world = pods::cluster(IdentityMode::Allocated).await;
        let session = world.running().await;
        *lock(&world.script.last_word) = Some(format!("launcher.start_failed: {word}\n"));
        world.say(&session, exit(0)).await;
        let told = world.session(session.id).await;
        assert_eq!(told.state, SessionState::Failed);
        let code = match is_by_cluster {
            true => Reason::ObjectExited,
            false => Reason::ProductExited,
        };
        assert_eq!(told.reason.code, code);
        assert_eq!(told.reason.detail.contains(word.as_str()), is_by_cluster);

        // And what the listing shows where the agent said nothing.
        let world = pods::cluster(IdentityMode::Allocated).await;
        let session = world.running().await;
        *lock(&world.script.last_word) = Some(format!("launcher.start_failed: {word}\n"));
        world.host.exit(&session.handle.object_name(1), 137);
        world.pass().await;
        let told = world.session(session.id).await;
        assert_eq!(told.reason.code, Reason::ObjectExited);
        let detail = &told.reason.detail;
        assert_eq!(detail.contains(word.as_str()), is_by_cluster, "{detail}");
        assert_eq!(detail.contains("137"), !is_by_cluster, "{detail}");
    }

    // Somebody deleted the pod, and nothing of it is left.
    let world = pods::cluster(IdentityMode::Allocated).await;
    let session = world.running().await;
    world.host.vanish(&session.handle.object_name(1));
    world.say(&session, exit(0)).await;
    let told = world.session(session.id).await;
    assert_eq!(told.reason.code, Reason::ObjectExited);
    assert!(told.reason.detail.contains("not there any more"));

    // On another kind of backend nobody is asked.
    let world = World::new().await;
    let session = world.running().await;
    *lock(&world.script.last_word) = Some(format!("launcher.start_failed: {drained}\n"));
    world.say(&session, exit(0)).await;
    let told = world.session(session.id).await;
    assert_eq!(told.reason.code, Reason::ProductExited);
}
