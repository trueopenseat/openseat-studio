//! The lease, and what runs while this instance holds it (RECN-02, RECN-06).

use super::worker::{Next, Progress};
use super::{Lifecycle, Memory};
use futures_util::FutureExt;
use openseat_studio_store::model::{Lease, Retention};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{InstanceId, SessionId};
use openseat_studio_types::launcher::LauncherEvent;
use openseat_studio_types::session::SessionState;
use std::collections::hash_map::Entry;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;

/// How often sessions with an intent are looked for. A command on the server
/// host may write one beside the server.
const SWEEP: Duration = Duration::from_secs(2);
const CONTACTS: Duration = Duration::from_secs(5);
const CLEAN_UP: Duration = Duration::from_secs(10 * 60);
/// The pause between two passes that events ask for.
const BREATH: Duration = Duration::from_secs(1);
/// The pause after a failure of the Studio itself.
const RECOVER: Duration = Duration::from_secs(5);
/// How long calls in flight get at the end.
const LAST_CALLS: Duration = Duration::from_secs(10);

const IN_PROGRESS: [SessionState; 4] = [
    SessionState::Pending,
    SessionState::Starting,
    SessionState::Stopping,
    SessionState::Deleting,
];

enum End {
    /// Somebody else may hold the lease now.
    Lost,
    /// The store could not be read.
    Failed,
    Asked,
}

impl Lifecycle {
    /// Waits for the lease, reconciles, and drives sessions while it holds
    /// it. When it loses the lease it waits for it again. It ends after
    /// [`Self::shut_down`].
    pub async fn run(self: Arc<Self>) -> Result<()> {
        self.running.send_replace(true);
        let holder = InstanceId::new();
        while let Some(lease) = self.take_lease(holder).await {
            let end = match self.begin_run().await {
                Ok(()) => tokio::select! {
                    () = self.hold(&lease) => End::Lost,
                    () = self.clone().drive() => End::Asked,
                },
                Err(error) => {
                    tracing::error!(%error, "the sessions could not be read");
                    End::Failed
                }
            };
            self.end_run();
            // This touches the lease only while it is still this one.
            if let Err(error) = self.release(lease).await {
                tracing::warn!(%error, "the lease was not released and has to expire");
            }
            match end {
                End::Asked => break,
                End::Lost => tracing::error!(
                    "this instance lost the lease and serves nothing until it has it again"
                ),
                End::Failed => tokio::select! {
                    () = tokio::time::sleep(RECOVER) => {}
                    () = self.ended() => break,
                },
            }
        }
        self.running.send_replace(false);
        Ok(())
    }

    /// Ends [`Self::run`]: no step begins any more, the calls in flight get a
    /// short while, and then the lease is released for the next instance.
    pub async fn shut_down(&self) {
        self.ending.send_replace(true);
        let mut running = self.running.subscribe();
        let _ = tokio::time::timeout(LAST_CALLS * 2, running.wait_for(|r| !r)).await;
    }

    async fn ended(&self) {
        // The sender lives as long as this value.
        let _ = self.ending.subscribe().wait_for(|end| *end).await;
    }

    async fn release(&self, lease: Lease) -> Result<()> {
        self.parts.store.release_lease(lease, self.now()).await
    }

    /// Waits for the lease, and gives none where the server ends before.
    ///
    /// The end of a lease is a time of the host, and that clock can be set
    /// back. So a lease is free too when nobody has renewed it for its whole
    /// life, by the monotonic clock of this instance (DL-382).
    async fn take_lease(&self, holder: InstanceId) -> Option<Lease> {
        let ttl = self.parts.config.lifecycle.lease_ttl.std();
        let mut told: Option<Instant> = None;
        let mut still: Option<(Lease, Instant)> = None;
        loop {
            if *self.ending.borrow() {
                return None;
            }
            match self.ask_for_lease(holder, ttl, &mut still).await {
                Ok(Some(lease)) => return Some(lease),
                Ok(None) => {
                    if told.is_none_or(|at| at.elapsed() >= ttl) {
                        let error = Error::of(ErrorCode::StoreLeaseHeld);
                        tracing::warn!(code = %error.code, "{}", error.message);
                        told = Some(Instant::now());
                    }
                }
                Err(error) => tracing::warn!(%error, "the lease could not be asked for"),
            }
            tokio::select! {
                () = tokio::time::sleep(ttl / 3) => {}
                () = self.ended() => return None,
            }
        }
    }

    /// Asks once for the lease. `still` is the lease of somebody else as it was
    /// read, and since when it has not changed.
    async fn ask_for_lease(
        &self,
        holder: InstanceId,
        ttl: Duration,
        still: &mut Option<(Lease, Instant)>,
    ) -> Result<Option<Lease>> {
        let store = &self.parts.store;
        if let Some(lease) = store.take_lease(holder, ttl, self.now()).await? {
            return Ok(Some(lease));
        }
        // The time of a reading is from before it when it ends the wait, and
        // from after it when it begins one: the wait is never too short.
        let asked = Instant::now();
        let Some(found) = store.facts().await?.lease else {
            return Ok(None);
        };
        match still {
            Some((seen, since)) if *seen == found => {
                if asked.saturating_duration_since(*since) < ttl {
                    return Ok(None);
                }
                tracing::warn!(
                    "nobody has renewed the lease for its whole life, so this instance takes it"
                );
                store.take_still_lease(found, holder, ttl, self.now()).await
            }
            _ => {
                *still = Some((found, Instant::now()));
                Ok(None)
            }
        }
    }

    /// Renews the lease, and returns when it is lost or may soon be. The time
    /// since the last good renewal is of the monotonic clock, so that no jump
    /// of the wall clock keeps two instances active.
    async fn hold(&self, lease: &Lease) {
        let ttl = self.parts.config.lifecycle.lease_ttl.std();
        let mut good = Instant::now();
        loop {
            tokio::select! {
                () = tokio::time::sleep(ttl / 3) => {}
                // The renewal says whether it is so. The word may be old.
                () = self.lost.notified() => {}
            }
            let began = Instant::now();
            let renewal = self.parts.store.renew_lease(lease.clone(), ttl, self.now());
            match tokio::time::timeout(ttl / 3, renewal).await {
                Ok(Ok(true)) => good = began,
                Ok(Ok(false)) => return,
                Ok(Err(error)) => tracing::warn!(%error, "the lease was not renewed"),
                Err(_) => tracing::warn!("the renewal of the lease takes too long"),
            }
            if good.elapsed() >= ttl * 2 / 3 {
                return;
            }
        }
    }

    /// The first steps of a run: from when its times count, and which
    /// sessions it takes over.
    pub(super) async fn begin_run(&self) -> Result<()> {
        let since = self.now();
        let mut memory = Memory {
            began: self.steady(),
            ..Memory::default()
        };
        for session in self
            .sessions_in(&[SessionState::Running, SessionState::Lost], None)
            .await?
        {
            memory.carried.insert(session.id);
        }
        if self.parts.config.lifecycle.reconcile_dry_run {
            for session in self.sessions_in(&IN_PROGRESS, None).await? {
                memory.held.insert(session.id, session.intent_at);
            }
        }
        {
            let mut now = self.memory();
            // An agent whose connection outlived the last run does not come
            // again to say so.
            memory.connected = std::mem::take(&mut now.connected);
            memory
                .connected
                .retain(|id, generation| self.parts.agents.is_connected(*id, *generation));
            memory.ports = std::mem::take(&mut now.ports);
            *now = memory;
        }
        self.passed.send_replace(Default::default());
        self.since.send_replace(Some(since));
        self.active.send_replace(true);
        tracing::info!("this instance is the active one");
        Ok(())
    }

    fn end_run(&self) {
        self.active.send_replace(false);
        self.since.send_replace(None);
        super::lock(&self.working).clear();
    }

    /// Hands a session to the worker, or wakes the task that has it.
    pub(super) fn nudge(&self, id: SessionId) {
        match super::lock(&self.working).entry(id) {
            Entry::Occupied(task) => task.get().notify_one(),
            Entry::Vacant(place) => {
                place.insert(Arc::new(Notify::new()));
                // The other end lives as long as this value.
                let _ = self.queue.send(id);
            }
        }
    }

    /// Runs the worker, the passes and the timers until the server ends. All
    /// of it stops at once when this is dropped, as after a lost lease.
    async fn drive(self: Arc<Self>) {
        let mut queued = self.queued.lock().await;
        // What an earlier run left here has no task any more.
        while queued.try_recv().is_ok() {}
        super::lock(&self.working).clear();
        let mut around = JoinSet::new();
        for (name, _) in self.parts.backends.iter() {
            // Each of them has its own task, so that a backend that hangs
            // holds up nothing else.
            let (life, backend) = (self.clone(), name.to_owned());
            let again = move || life.clone().reconcile(backend.clone());
            around.spawn(keep("the passes of a backend", again));
            let (life, backend) = (self.clone(), name.to_owned());
            let again = move || life.clone().listen(backend.clone());
            around.spawn(keep("the events of a backend", again));
            let (life, backend) = (self.clone(), name.to_owned());
            let again = move || life.clone().watch_agents(backend.clone());
            around.spawn(keep("the check of the agents", again));
        }
        let life = self.clone();
        around.spawn(keep("the search for intents", move || {
            life.clone().sweeps()
        }));
        let life = self.clone();
        around.spawn(keep("the clean-up", move || life.clone().clean_ups()));
        let life = self.clone();
        around.spawn(keep("the idle policy", move || life.clone().ladder()));
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(id) = queued.recv() => {
                    let wake = super::lock(&self.working).get(&id).cloned();
                    if let Some(wake) = wake {
                        tasks.spawn(self.clone().work(id, wake));
                    }
                }
                Some(done) = tasks.join_next() => note(done),
                Some(done) = around.join_next() => note(done),
                () = self.ended() => break,
            }
        }
        around.shutdown().await;
        let last = async { while tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(LAST_CALLS, last).await.is_err() {
            tracing::warn!("some calls of a backend had not ended; the next run repeats them");
        }
        tasks.shutdown().await;
    }

    /// The task of one session. At most one call of a backend is in flight
    /// for it, because it makes one after the other and nobody else makes
    /// any for a session with an intent.
    ///
    /// A request that comes after the last look finds this task still here
    /// and wakes nobody. The sweep hands its session out again.
    async fn work(self: Arc<Self>, id: SessionId, wake: Arc<Notify>) {
        let _working = Working {
            life: &self,
            id,
            wake: wake.clone(),
        };
        let mut progress = Progress::default();
        while !*self.ending.borrow() {
            let next = match self.step(id, &mut progress).await {
                Ok(next) => next,
                Err(error) => {
                    tracing::warn!(%error, session = %id, "a step of a session failed");
                    Next::At(self.now().plus(RECOVER))
                }
            };
            match next {
                Next::Again => {}
                Next::Done => break,
                Next::At(at) => tokio::select! {
                    () = tokio::time::sleep(at.since(self.now())) => {}
                    () = wake.notified() => {}
                    () = self.ended() => {}
                },
            }
        }
    }

    /// The passes of one backend: at the interval, and early after an event.
    /// Events that come during a pass ask for one more.
    async fn reconcile(self: Arc<Self>, backend: String) {
        let interval = self.parts.config.lifecycle.reconcile_interval.std();
        let Some(hint) = self.hints.get(&backend) else {
            return;
        };
        loop {
            if let Err(error) = self.pass(&backend).await {
                tracing::warn!(%error, backend, "a reconcile pass failed");
            }
            self.passed.send_if_modified(|p| p.insert(backend.clone()));
            tokio::time::sleep(BREATH).await;
            tokio::select! {
                () = tokio::time::sleep(interval.saturating_sub(BREATH)) => {}
                () = hint.notified() => {}
            }
        }
    }

    /// Follows the events of a backend. They only make things quicker, so a
    /// stream that ends is asked for again and what it missed is not.
    async fn listen(self: Arc<Self>, backend: String) {
        let mut cursor = None;
        loop {
            let stream = match self.parts.backends.get(&backend) {
                Ok(launcher) => launcher.events(cursor.clone()).await,
                Err(_) => return,
            };
            let mut pause = BREATH;
            match stream {
                Ok(mut stream) => {
                    while let Some(event) = stream.next().await {
                        match event {
                            Ok(event) => {
                                cursor = Some(event.cursor.clone());
                                self.hear(&backend, &event).await;
                            }
                            Err(error) => {
                                tracing::debug!(%error, backend, "the events of a backend ended");
                                (cursor, pause) = (None, RECOVER);
                                break;
                            }
                        }
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, backend, "a backend gives no events");
                    (cursor, pause) = (None, RECOVER);
                }
            }
            tokio::time::sleep(pause).await;
        }
    }

    /// Takes one event: a line of the start-up log, and a reason to look.
    pub(super) async fn hear(&self, backend: &str, event: &LauncherEvent) {
        let name = &event.object.name;
        match self.parts.store.session_of_handle(name.handle()).await {
            Ok(Some(session)) if session.generation == name.generation() => {
                if session.state == SessionState::Starting {
                    let kind = serde_json::to_value(event.kind).unwrap_or_default();
                    let kind = kind.as_str().unwrap_or_default().replace('_', " ");
                    let text = format!("{backend}: {kind} {}", event.detail);
                    let text = [text.trim_end().to_owned()];
                    let (id, generation) = (session.id, session.generation);
                    let added = self.log_lines(id, generation, event.at, "system", &text);
                    if let Err(error) = added.await {
                        tracing::warn!(%error, session = %id, "an event was not logged");
                    }
                }
                if IN_PROGRESS.contains(&session.state) && !self.is_held(&session) {
                    self.nudge(session.id);
                }
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "the session of an event could not be read"),
        }
        if let Some(hint) = self.hints.get(backend) {
            hint.notify_one();
        }
    }

    async fn sweeps(self: Arc<Self>) {
        let mut ticks = every(SWEEP);
        loop {
            ticks.tick().await;
            if let Err(error) = self.sweep().await {
                tracing::warn!(%error, "the search for intents failed");
            }
        }
    }

    async fn watch_agents(self: Arc<Self>, backend: String) {
        let mut ticks = every(CONTACTS);
        loop {
            ticks.tick().await;
            if let Err(error) = self.check_agents(&backend).await {
                tracing::warn!(%error, backend, "the check of the agents failed");
            }
        }
    }

    async fn ladder(self: Arc<Self>) {
        let mut ticks = every(super::idle::LADDER);
        loop {
            ticks.tick().await;
            if let Err(error) = self.judge_idleness().await {
                tracing::warn!(%error, "the idle policy could not read the sessions");
            }
        }
    }

    async fn clean_ups(self: Arc<Self>) {
        let mut ticks = every(CLEAN_UP);
        loop {
            ticks.tick().await;
            if let Err(error) = self.clean_up().await {
                tracing::warn!(%error, "the clean-up failed");
            }
        }
    }

    /// Hands every session with an intent to the worker.
    pub(super) async fn sweep(&self) -> Result<()> {
        for session in self.sessions_in(&IN_PROGRESS, None).await? {
            if !self.is_held(&session) {
                self.nudge(session.id);
            }
        }
        Ok(())
    }

    /// Deletes what no table has to keep any longer.
    pub(super) async fn clean_up(&self) -> Result<()> {
        let config = &self.parts.config;
        let retention = Retention {
            audit: (!config.retention.audit_hold).then(|| config.retention.audit.std()),
            session_max: config.auth.session_max.std(),
            session_tombstone: config.lifecycle.tombstone_retention.std(),
            sign_in_session: config.retention.sign_in_session_tombstone.std(),
            token: config.retention.token_tombstone.std(),
            deleted_user_name: config.retention.deleted_user_name.std(),
        };
        let gone = self.parts.store.clean_up(retention, self.now()).await;
        for (table, rows) in self.watched(gone)?.iter().filter(|(_, rows)| *rows > 0) {
            tracing::info!(table, rows, "old rows were deleted");
        }
        Ok(())
    }
}

/// Says that a session has a task, for as long as it has one: also when the
/// task ends by a panic.
struct Working<'a> {
    life: &'a Lifecycle,
    id: SessionId,
    wake: Arc<Notify>,
}

impl Drop for Working<'_> {
    fn drop(&mut self) {
        // A later run may have given the session to another task.
        if let Entry::Occupied(task) = super::lock(&self.life.working).entry(self.id)
            && Arc::ptr_eq(task.get(), &self.wake)
        {
            task.remove();
        }
    }
}

/// Runs a loop, and begins it again after a while where a defect ended it.
async fn keep<F: Future<Output = ()>>(what: &'static str, begin: impl Fn() -> F) {
    // What the loops share is behind locks that are taken again after a
    // panic, and is read anew at each turn.
    while AssertUnwindSafe(begin()).catch_unwind().await.is_err() {
        tracing::error!("{what} ended by a defect and will begin again");
        tokio::time::sleep(RECOVER).await;
    }
}

/// A tick that comes late is not made up for.
fn every(period: Duration) -> tokio::time::Interval {
    let mut ticks = tokio::time::interval(period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticks
}

/// A task that panicked is a defect. The sweep hands its session out again.
fn note(done: std::result::Result<(), tokio::task::JoinError>) {
    if let Err(error) = done
        && error.is_panic()
    {
        tracing::error!(%error, "a task of the sessions failed");
    }
}
