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
