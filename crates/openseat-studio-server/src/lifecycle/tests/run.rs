//! The program as a whole: the lease, the worker that wakes by itself, and
//! the end.

use super::*;

/// Waits for something that the running program does. It has no clock of its
/// own to move, so this looks again and again for a short while.
pub(super) async fn soon<T>(what: &str, look: impl AsyncFn() -> Option<T>) -> T {
    let looking = async {
        loop {
            if let Some(found) = look().await {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(seconds(20), looking)
        .await
        .unwrap_or_else(|_| panic!("{what} did not happen"))
}

impl World {
    /// The same store with a program that has not begun.
    pub(super) async fn fresh(&mut self) {
        self.restart(seconds(1)).await;
        self.clock.advance(self.config.lifecycle.lease_ttl.std());
        self.life = lifecycle(
            &self.config,
            &self.clock,
            &self.host,
            &self.script,
            &self.accounts,
            &self.store,
        )
        .await;
    }

    pub(super) async fn reaches(&self, id: SessionId, state: SessionState) -> Session {
        soon(state.as_str(), async || {
            Some(self.session(id).await).filter(|s| s.state == state)
        })
        .await
    }
}

/// A session goes through its life while the program runs, and a second
/// program takes over at once after an orderly end.
#[tokio::test]
async fn the_worker_wakes_by_itself_and_the_end_releases_the_lease() {
    let mut world = World::new().await;
    world.fresh().await;
    let early = world
        .life
        .start(&world.ana, request(), None, origin())
        .await;
    assert_eq!(early.unwrap_err().code, ErrorCode::StoreLeaseHeld);
    let program = tokio::spawn(world.life.clone().run());
    let mut active = world.life.active();
    active.wait_for(|a| *a).await.unwrap();

    let session = world.start().await;
    // AT-SESS-07-1: the first pass came before the start.
    let first = |operation| {
        let operations = world.host.operations();
        operations.iter().rposition(|o| *o == operation).unwrap()
    };
    assert!(first("list") < first("validate"));
    let name = session.handle.object_name(1);
    soon("the start", async || world.row(&session, 1).await.nonce).await;
    assert_eq!(world.host.delivered(&name), Some(1));
    world.ready(session.id).await;
    let running = world.reaches(session.id, SessionState::Running).await;
    world
        .life
        .stop(&world.ana, running, origin())
        .await
        .unwrap();
    let stopped = world.reaches(session.id, SessionState::Stopped).await;
    world
        .life
        .delete(&world.ana, stopped, origin())
        .await
        .unwrap();
    world.reaches(session.id, SessionState::Deleted).await;

    world.life.shut_down().await;
    assert!(!*active.borrow());
    program.await.unwrap().unwrap();
    // Nobody waits for the old lease.
    let lease = world
        .store
        .take_lease(InstanceId::new(), seconds(30), world.now())
        .await
        .unwrap();
    assert!(lease.is_some());
}

/// An intent that another process wrote is found without a request, and an
/// event of the backend starts a pass.
#[tokio::test]
async fn intents_and_events_are_found_without_a_request() {
    let mut world = World::new().await;
    let session = world.running().await;
    let pending = world.start().await;
    world.fresh().await;
    let program = tokio::spawn(world.life.clone().run());
    soon("the start", async || world.row(&pending, 1).await.nonce).await;
    world.connect(&session).await;
    // The listener begins with what comes after it.
    soon("the events", async || {
        (world.count("events") > 1).then_some(())
    })
    .await;
    world.host.exit(&session.handle.object_name(1), 4);
    let failed = world.reaches(session.id, SessionState::Failed).await;
    assert_eq!(failed.reason.code, Reason::ObjectExited);
    world.life.shut_down().await;
    program.await.unwrap().unwrap();
}

/// RECN-02: a program that lost its lease serves nothing, and takes it again
/// when it is free.
#[tokio::test]
async fn a_program_without_its_lease_is_not_active() {
    let mut world = World::with("[lifecycle]\nlease_ttl = \"6s\"\n").await;
    world.fresh().await;
    let program = tokio::spawn(world.life.clone().run());
    let mut active = world.life.active();
    active.wait_for(|a| *a).await.unwrap();
    // A start waits for the first pass. One that the loss of the lease cuts
    // off would hold the start below until this instance has the lease again.
    let mut passed = world.life.passed.subscribe();
    passed.wait_for(|p| !p.is_empty()).await.unwrap();
    let other = SqliteStore::open_beside(&world.dir.join("studio.db"), seconds(5))
        .await
        .unwrap();
    let ttl = seconds(6);
    world.clock.advance(ttl);
    let lease = other
        .take_lease(InstanceId::new(), ttl, world.now())
        .await
        .unwrap()
        .unwrap();
    // The first write or renewal finds out.
    let _ = world
        .life
        .start(&world.ana, request(), None, origin())
        .await;
    let lost = tokio::time::timeout(seconds(10), active.wait_for(|a| !*a)).await;
    lost.unwrap().unwrap();
    let refused = world
        .life
        .start(&world.ana, request(), None, origin())
        .await;
    assert_eq!(refused.unwrap_err().code, ErrorCode::StoreLeaseHeld);
    other.release_lease(lease, world.now()).await.unwrap();
    let again = tokio::time::timeout(seconds(10), active.wait_for(|a| *a)).await;
    again.unwrap().unwrap();
    world.life.shut_down().await;
    program.await.unwrap().unwrap();
    other.close().await;
}

/// RECN-06: a backend that does not answer holds a start up for a while, and
/// not for ever.
#[tokio::test]
async fn a_start_waits_for_the_first_pass_only_so_long() {
    let mut world = World::new().await;
    world.restart(seconds(1)).await;
    let start = || world.life.start(&world.ana, request(), None, origin());
    let mut waiting = Box::pin(start());
    let early = tokio::time::timeout(Duration::from_millis(50), &mut waiting).await;
    assert!(early.is_err(), "it waits for the pass");
    drop(waiting);
    world.clock.advance(world.config.lifecycle.adopt_wait.std());
    start().await.unwrap();
}

/// A run that cannot read its sessions waits before it takes the lease again.
#[tokio::test]
async fn a_run_that_cannot_read_its_sessions_waits() {
    let mut world = World::new().await;
    world.fresh().await;
    let epoch = async || world.store.facts().await.unwrap().lease.unwrap().epoch;
    let before = epoch().await;
    let sql = "ALTER TABLE sessions RENAME TO away";
    world.store.seed(sql).await.unwrap();
    let program = tokio::spawn(world.life.clone().run());
    tokio::time::sleep(seconds(2)).await;
    assert_eq!(epoch().await, before + 1);
    let sql = "ALTER TABLE away RENAME TO sessions";
    world.store.seed(sql).await.unwrap();
    let mut active = world.life.active();
    let again = tokio::time::timeout(seconds(20), active.wait_for(|a| *a)).await;
    again.unwrap().unwrap();
    world.life.shut_down().await;
    program.await.unwrap().unwrap();
}

/// RECN-02 rule 4: while no renewal succeeds the instance stops before the
/// lease can be another one's.
#[tokio::test]
async fn an_instance_that_cannot_renew_stops_before_the_lease_ends() {
    let mut world = World::tuned("", |config| {
        config.lifecycle.lease_ttl = openseat_studio_types::units::Duration::parse("3s").unwrap();
    })
    .await;
    world.fresh().await;
    let program = tokio::spawn(world.life.clone().run());
    let mut active = world.life.active();
    active.wait_for(|a| *a).await.unwrap();
    let sql = "ALTER TABLE leases RENAME TO away";
    world.store.seed(sql).await.unwrap();
    let began = Instant::now();
    let lost = tokio::time::timeout(seconds(20), active.wait_for(|a| !*a)).await;
    lost.unwrap().unwrap();
    assert!(began.elapsed() < seconds(3), "{:?}", began.elapsed());
    program.abort();
}

/// RECN-02 rule 4: two thirds of the lease end the run also where a renewal
/// that began before them hangs.
#[tokio::test]
async fn a_renewal_that_hangs_after_one_that_failed_ends_no_later() {
    let mut world = World::tuned("", |config| {
        config.lifecycle.lease_ttl = openseat_studio_types::units::Duration::parse("3s").unwrap();
    })
    .await;
    world.fresh().await;
    let program = tokio::spawn(world.life.clone().run());
    let mut active = world.life.active();
    active.wait_for(|a| *a).await.unwrap();
    let began = Instant::now();
    let sql = "CREATE TRIGGER none BEFORE UPDATE ON leases
               BEGIN SELECT RAISE(FAIL, 'no renewal'); END";
    world.store.seed(sql).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // From here on a change waits, and is not refused.
    let other = SqliteStore::open_beside(&world.dir.join("studio.db"), seconds(5))
        .await
        .unwrap();
    other.seed("BEGIN IMMEDIATE").await.unwrap();
    let lost = tokio::time::timeout(seconds(20), active.wait_for(|a| !*a)).await;
    lost.unwrap().unwrap();
    assert!(
        began.elapsed() < Duration::from_millis(2500),
        "{:?}",
        began.elapsed()
    );
    program.abort();
}

/// RECN-02 rule 4: after a standstill of the whole process the lease may be
/// another one's, so the run ends before it asks a store that is slow.
#[tokio::test]
async fn a_standstill_ends_the_run_before_the_store_answers() {
    let mut world = World::tuned("", |config| {
        config.lifecycle.lease_ttl = openseat_studio_types::units::Duration::parse("3s").unwrap();
    })
    .await;
    world.fresh().await;
    let program = tokio::spawn(world.life.clone().run());
    let mut active = world.life.active();
    active.wait_for(|a| *a).await.unwrap();
    let other = SqliteStore::open_beside(&world.dir.join("studio.db"), seconds(5))
        .await
        .unwrap();
    other.seed("BEGIN IMMEDIATE").await.unwrap();
    // The one thread of this test runs everything.
    std::thread::sleep(seconds(3));
    let began = Instant::now();
    let lost = tokio::time::timeout(seconds(20), active.wait_for(|a| !*a)).await;
    lost.unwrap().unwrap();
    assert!(
        began.elapsed() < Duration::from_millis(500),
        "{:?}",
        began.elapsed()
    );
    program.abort();
}

/// RECN-02 rule 4: the time in which the machine was suspended counts. The
/// timers of the program do not run then, so they alone would end the run
/// long after another server can have the lease.
#[tokio::test]
async fn a_suspended_machine_ends_the_run_at_two_thirds_of_the_lease() {
    let mut world = World::new().await;
    world.fresh().await;
    let ttl = seconds(30);
    let asleep = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut keeper = Keeper::new(world.store.clone(), world.clock.clone(), ttl);
    keeper.boot = Arc::new({
        let (began, asleep) = (Instant::now(), asleep.clone());
        move || began.elapsed() + seconds(asleep.load(Ordering::SeqCst))
    });
    let sleeps = |time: u64| {
        asleep.fetch_add(time, Ordering::SeqCst);
        world.clock.advance(seconds(time));
    };
    let end = async || {
        let lease = world.store.facts().await.unwrap().lease.unwrap();
        lease.expires_at
    };
    let held = keeper.ask().await.unwrap().unwrap();
    let first = end().await;
    let nobody = Notify::new();
    let hold = keeper.hold(&held, &nobody);
    tokio::pin!(hold);

    // More than a third: it goes on, and renews when it wakes.
    sleeps(12);
    let held = tokio::time::timeout(seconds(3), &mut hold).await;
    assert!(held.is_err(), "it holds the lease");
    assert!(end().await > first, "it has not renewed");
    // What a probe is told does not wait for the timers either.
    assert!(keeper.term.runs_at((keeper.boot)()));
    // Two thirds: somebody else may have it.
    sleeps(20);
    assert!(!keeper.term.runs_at((keeper.boot)()), "ready at a wake-up");
    let lost = tokio::time::timeout(seconds(3), &mut hold).await;
    assert!(lost.is_ok(), "it goes on");
}

/// The same where the process stood still right after it took the lease.
#[tokio::test]
async fn the_life_of_a_lease_counts_from_the_question_for_it() {
    let mut world = World::new().await;
    world.fresh().await;
    let ttl = seconds(3);
    let keeper = Keeper::new(world.store.clone(), world.clock.clone(), ttl);
    let held = keeper.ask().await.unwrap().unwrap();
    std::thread::sleep(ttl);
    let began = Instant::now();
    keeper.hold(&held, &Notify::new()).await;
    assert!(
        began.elapsed() < Duration::from_millis(500),
        "{:?}",
        began.elapsed()
    );
}

/// A store that was slow to give the lease does not cost it: nothing is
/// served yet, so it is renewed first.
#[tokio::test]
async fn a_lease_that_came_late_is_renewed_before_it_counts() {
    let mut world = World::new().await;
    world.fresh().await;
    let ttl = seconds(3);
    let keeper = Keeper::new(world.store.clone(), world.clock.clone(), ttl);
    let other = SqliteStore::open_beside(&world.dir.join("studio.db"), seconds(5))
        .await
        .unwrap();
    other.seed("BEGIN IMMEDIATE").await.unwrap();
    let late = async {
        tokio::time::sleep(Duration::from_millis(2500)).await;
        // The end of its connections ends the change.
        other.close().await;
    };
    let (held, ()) = tokio::join!(keeper.ask(), late);
    let held = held.unwrap().unwrap();
    let nobody = Notify::new();
    let lost = tokio::time::timeout(seconds(4), keeper.hold(&held, &nobody)).await;
    assert!(lost.is_err(), "it holds the lease");
}

/// A start that has the lease and cannot make the store ready, as where
/// somebody reads a table that a step of the schema changes, tries it again.
#[tokio::test]
async fn a_store_that_cannot_be_made_ready_yet_ends_no_start() {
    let mut world = World::new().await;
    world.fresh().await;
    let mut config = (*world.config).clone();
    config.server.keys_dir = world.dir.join("keys");
    crate::keys::open(&config, false).unwrap();
    let own = crate::keys::Own::read(&config).unwrap();
    let keeper = Keeper::new(world.store.clone(), world.clock.clone(), seconds(3)).with_keys(own);
    // The keys are the last thing that is written before the store is ready.
    let sql = "CREATE TRIGGER none BEFORE UPDATE ON meta BEGIN SELECT RAISE(FAIL, 'not yet'); END";
    world.store.seed(sql).await.unwrap();
    let start = tokio::spawn(async move { keeper.begin(std::future::pending()).await });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!start.is_finished(), "the start has ended");
    world.store.seed("DROP TRIGGER none").await.unwrap();
    let held = tokio::time::timeout(seconds(10), start).await;
    assert!(held.unwrap().unwrap().unwrap().is_some());
}

/// AT-SESS-07-3, the first run: the holder of the lease was killed and the
/// clock is a day behind since. The next instance needs one life of the
/// lease, and not the day.
#[tokio::test]
async fn a_clock_that_is_set_back_does_not_keep_the_studio_away() {
    let mut world = World::tuned("", |config| {
        config.lifecycle.lease_ttl = openseat_studio_types::units::Duration::parse("3s").unwrap();
    })
    .await;
    world.fresh().await;
    world.clock.set(world.now().minus(seconds(24 * 3600)));
    let program = tokio::spawn(world.life.clone().run());
    let began = Instant::now();
    let mut active = world.life.active();
    let taken = tokio::time::timeout(seconds(20), active.wait_for(|a| *a)).await;
    taken.expect("it waits for the clock").unwrap();
    assert!(began.elapsed() >= seconds(3), "{:?}", began.elapsed());
    world.life.shut_down().await;
    program.await.unwrap().unwrap();
}

/// AT-SESS-07-3, the second run: a holder that lives and renews keeps its
/// lease, whatever the clock says.
#[tokio::test]
async fn a_holder_that_renews_keeps_its_lease_from_one_that_waits() {
    let mut world = World::tuned("", |config| {
        config.lifecycle.lease_ttl = openseat_studio_types::units::Duration::parse("3s").unwrap();
    })
    .await;
    world.fresh().await;
    let ttl = seconds(3);
    let other = SqliteStore::open_beside(&world.dir.join("studio.db"), seconds(5))
        .await
        .unwrap();
    let held = other.take_lease(InstanceId::new(), ttl, world.now()).await;
    let held = held.unwrap().unwrap();
    world.clock.set(world.now().minus(seconds(24 * 3600)));
    let program = tokio::spawn(world.life.clone().run());
    for _ in 0..8 {
        tokio::time::sleep(ttl / 3).await;
        world.clock.advance(ttl / 3);
        let renewed = other.renew_lease(held.clone(), ttl, world.now()).await;
        assert!(renewed.unwrap(), "the lease went to the one that waits");
        assert!(!*world.life.active().borrow());
    }
    world.life.shut_down().await;
    program.await.unwrap().unwrap();
    other.close().await;
}

/// A defect in a pass ends one pass, and not the passes.
#[tokio::test]
async fn a_loop_that_panicked_begins_again() {
    let mut world = World::new().await;
    let session = world.running().await;
    world.fresh().await;
    let program = tokio::spawn(world.life.clone().run());
    world.life.active().wait_for(|a| *a).await.unwrap();
    soon("the events", async || {
        (world.count("events") > 1).then_some(())
    })
    .await;
    let panics = &world.script.panics_in_a_pass;
    panics.store(true, Ordering::SeqCst);
    world.host.exit(&session.handle.object_name(1), 4);
    world.reaches(session.id, SessionState::Failed).await;
    assert!(!panics.load(Ordering::SeqCst), "a pass panicked");
    world.life.shut_down().await;
    program.await.unwrap().unwrap();
}

/// A backend that hangs holds up neither the sessions of another one nor the
/// search for intents.
#[tokio::test]
async fn a_backend_that_hangs_holds_up_no_other() {
    let more = "[[backends]]\nname = \"other\"\nkind = \"systemd\"\n";
    let mut world = World::with(more).await;
    world.life.pass("other").await.unwrap();
    let passed = |p: &mut BTreeSet<String>| p.insert("other".to_owned());
    world.life.passed.send_if_modified(passed);
    let hanging = world.running().await;
    let mut on_other = request();
    on_other.backend = Some("other".to_owned());
    let started = world.life.start(&world.ana, on_other, None, origin()).await;
    let started = started.unwrap();
    world.drive(started.id).await;
    let other = world.ready(started.id).await;
    world.fresh().await;
    let program = tokio::spawn(world.life.clone().run());
    world.life.active().wait_for(|a| *a).await.unwrap();
    *lock(&world.script.hangs) = Some("local".to_owned());
    // Neither agent comes back.
    world.clock.advance(seconds(121));
    let failed = world.reaches(other.id, SessionState::Failed).await;
    assert_eq!(failed.reason.code, Reason::AgentUnreachable);
    let running = world.session(hanging.id).await;
    assert_eq!(running.state, SessionState::Running);
    // The check of the one asks nothing of the other.
    let check = world.life.check_agents("other");
    tokio::time::timeout(seconds(5), check)
        .await
        .unwrap()
        .unwrap();
    program.abort();
}
