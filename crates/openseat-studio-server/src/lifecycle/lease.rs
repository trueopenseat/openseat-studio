//! Taking and keeping the lease (RECN-02).

use super::boot_clock::boot_clock;
use crate::keys;
use openseat_studio_store::Store;
use openseat_studio_store::model::Lease;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstanceId;
use openseat_studio_types::time::Clock;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// How long the boot clock is not looked at while something waits by it. The
/// timers of the program stand still while the machine is suspended.
const LOOK: Duration = Duration::from_secs(1);

/// Until when this server may count on its lease without another renewal, by
/// the boot clock. [`Keeper::hold`] moves it and ends by it. A process that
/// stood still is asked by it before it has heard that the lease went to
/// somebody else (RECN-02, OPS-05).
#[derive(Default)]
pub(crate) struct Term(Mutex<Option<Duration>>);

impl Term {
    fn set(&self, end: Option<Duration>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = end;
    }

    /// The lease was renewed.
    pub(crate) fn extend(&self, end: Duration) {
        self.set(Some(end));
    }

    /// Nothing counts on the lease any more.
    pub(super) fn end(&self) {
        self.set(None);
    }

    pub(crate) fn is_running(&self) -> bool {
        self.runs_at(boot_clock())
    }

    pub(super) fn runs_at(&self, now: Duration) -> bool {
        let end = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
        end.is_some_and(|end| now < end)
    }
}

/// One run of this program as somebody who holds the lease or waits for it.
#[derive(Clone)]
pub(crate) struct Keeper {
    pub(super) store: Arc<dyn Store>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) ttl: Duration,
    pub(super) holder: InstanceId,
    /// By what the life of a lease that is held counts. A test moves it.
    pub(super) boot: Arc<dyn Fn() -> Duration + Send + Sync>,
    /// What a server that serves under the lease is asked by.
    pub(super) term: Arc<Term>,
    /// The keys of this server. A test may have none.
    keys: Option<Arc<keys::Own>>,
}

/// A lease that this instance has taken.
pub(crate) struct Held {
    pub(super) lease: Lease,
    /// Just before the question that gave it, by the boot clock. Its life
    /// counts from here, so that a process that stood still between the
    /// answer and its next step does not count from too late.
    good: Duration,
}

/// Whether it is no use to wait and ask again: the operator has to act.
pub(super) fn is_final(error: &Error) -> bool {
    matches!(
        error.code,
        ErrorCode::StoreSchemaNewer
            | ErrorCode::StoreMigrationFailed
            | ErrorCode::StoreKeysDiffer
            | ErrorCode::ConfigBadValue
            | ErrorCode::ConfigSecretFileMissing
    )
}

impl Keeper {
    pub(crate) fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>, ttl: Duration) -> Self {
        Self {
            store,
            clock,
            ttl,
            holder: InstanceId::new(),
            boot: Arc::new(boot_clock),
            term: Arc::default(),
            keys: None,
        }
    }

    /// The same for a server whose keys have to be those of the store.
    pub(crate) fn with_keys(mut self, keys: keys::Own) -> Self {
        self.keys = Some(Arc::new(keys));
        self
    }

    /// Refuses where this server has other keys than the store was served
    /// with (TOPO-02).
    async fn agree(&self) -> Result<()> {
        match &self.keys {
            Some(keys) => keys.agree(&*self.store).await,
            None => Ok(()),
        }
    }

    /// Makes the store ready for this server, which holds the lease: its
    /// version, and the keys that it is served with from now on.
    pub(super) async fn prepare(&self) -> Result<()> {
        // With other keys nothing is changed either.
        self.agree().await?;
        self.store.prepare(self.clock.now()).await?;
        match &self.keys {
            Some(keys) => keys.record(&*self.store).await,
            None => Ok(()),
        }
    }

    /// Asks once.
    pub(crate) async fn ask(&self) -> Result<Option<Held>> {
        let good = (self.boot)();
        let store = &self.store;
        let taken = store.take_lease(self.holder, self.ttl, self.clock.now());
        Ok(self.fresh(taken.await?, good).await)
    }

    /// A lease that was asked for at `good`. Where the store was slow to give
    /// it, it is renewed first: nothing is served yet, so there is time.
    async fn fresh(&self, taken: Option<Lease>, good: Duration) -> Option<Held> {
        let held = Held {
            lease: taken?,
            good,
        };
        if (self.boot)().saturating_sub(good) < self.ttl / 3 {
            return Some(held);
        }
        self.renewed(held).await
    }

    /// Renews one that was taken some time ago. None where that fails.
    pub(super) async fn renewed(&self, held: Held) -> Option<Held> {
        let good = (self.boot)();
        let lease = held.lease;
        let renewal = self
            .store
            .renew_lease(lease.clone(), self.ttl, self.clock.now());
        matches!(renewal.await, Ok(true)).then_some(Held { lease, good })
    }

    pub(crate) async fn release(&self, held: Held) -> Result<()> {
        let now = self.clock.now();
        self.store.release_lease(held.lease, now).await
    }

    /// Waits for the lease, and gives none where `ended` completes before.
    ///
    /// The end of a lease is a time of the host, or of the database, and that
    /// clock can be set back. So a lease is free too when nobody has renewed
    /// it for its whole life, by the monotonic clock of this instance
    /// (DL-382).
    pub(crate) async fn take(&self, ended: impl Future<Output = ()>) -> Result<Option<Held>> {
        tokio::pin!(ended);
        let mut told: Option<Instant> = None;
        let mut still: Option<(Lease, Instant)> = None;
        loop {
            let asked = tokio::select! {
                biased;
                () = &mut ended => return Ok(None),
                asked = self.ask_or_wait(&mut still) => asked,
            };
            match asked {
                Ok(Some(held)) => return Ok(Some(held)),
                Ok(None) => {
                    if told.is_none_or(|at| at.elapsed() >= self.ttl) {
                        let error = Error::of(ErrorCode::StoreLeaseHeld);
                        tracing::warn!(code = %error.code, "{}", error.message);
                        told = Some(Instant::now());
                    }
                }
                Err(error) if is_final(&error) => return Err(error),
                Err(error) => tracing::warn!(%error, "the lease could not be asked for"),
            }
            tokio::select! {
                () = tokio::time::sleep(self.ttl / 3) => {}
                () = &mut ended => return Ok(None),
            }
        }
    }

    /// Asks once for the lease. `still` is the lease of somebody else as it was
    /// read, and since when it has not changed.
    async fn ask_or_wait(&self, still: &mut Option<(Lease, Instant)>) -> Result<Option<Held>> {
        // Each time: two first starts at one moment make two sets of keys,
        // and the one that waits finds out once the other has served.
        self.agree().await?;
        if let Some(held) = self.ask().await? {
            return Ok(Some(held));
        }
        // The time of a reading is from before it when it ends the wait, and
        // from after it when it begins one: the wait is never too short.
        let asked = Instant::now();
        let Some(found) = self.store.facts().await?.lease else {
            return Ok(None);
        };
        match still {
            Some((seen, since)) if *seen == found => {
                if asked.saturating_duration_since(*since) < self.ttl {
                    return Ok(None);
                }
                tracing::warn!(
                    "nobody has renewed the lease for its whole life, so this instance takes it"
                );
                let good = (self.boot)();
                let taken = self
                    .store
                    .take_still_lease(found, self.holder, self.ttl, self.clock.now())
                    .await?;
                Ok(self.fresh(taken, good).await)
            }
            _ => {
                *still = Some((found, Instant::now()));
                Ok(None)
            }
        }
    }

    /// Waits for a moment of the boot clock.
    async fn until(&self, moment: Duration) {
        loop {
            let left = moment.saturating_sub((self.boot)());
            if left.is_zero() {
                return;
            }
            tokio::time::sleep(left.min(LOOK)).await;
        }
    }

    /// Renews the lease, and returns when it is lost or may soon be. The time
    /// since the last good renewal is of the boot clock, so that neither a
    /// jump of the wall clock nor a machine that was suspended keeps two
    /// instances active. [`Term`] says the same to others meanwhile.
    pub(crate) async fn hold(&self, held: &Held, doubt: &Notify) {
        let ttl = self.ttl;
        let mut good = held.good;
        let mut next = good + ttl / 3;
        loop {
            let end = good + ttl * 2 / 3;
            self.term.extend(end);
            let renewal = async {
                tokio::select! {
                    () = self.until(next) => {}
                    // The renewal says whether it is so. The word may be old.
                    () = doubt.notified() => {}
                    // Whatever part of the server wanted the change.
                    _ = self.store.lease_refused() => {}
                }
                let began = (self.boot)();
                let lease = held.lease.clone();
                let renewal = self.store.renew_lease(lease, ttl, self.clock.now());
                (began, tokio::time::timeout(ttl / 3, renewal).await)
            };
            let (began, renewed) = tokio::select! {
                // Looked at first: after a standstill of the process somebody
                // else may serve, and the store may be slow to say so.
                biased;
                () = self.until(end) => return,
                renewed = renewal => renewed,
            };
            // After a failure there is time for some more before the end.
            next = (self.boot)() + ttl / 12;
            match renewed {
                Ok(Ok(true)) => (good, next) = (began, began + ttl / 3),
                Ok(Ok(false)) => return,
                Ok(Err(error)) => tracing::warn!(%error, "the lease was not renewed"),
                Err(_) => tracing::warn!("the renewal of the lease takes too long"),
            }
        }
    }

    /// Waits for the lease of a store that several servers reach, and brings
    /// the store to the version of this program. It gives none where `ended`
    /// completes before.
    ///
    /// A mistake that is there at the first look ends the start, and so does a
    /// store that gives no answer to this look twice. Later the
    /// store may be away, as while a restore builds it, or somebody reads for
    /// long what a step of the schema changes, and this waits.
    pub(crate) async fn begin(&self, ended: impl Future<Output = ()>) -> Result<Option<Held>> {
        tokio::pin!(ended);
        let nobody = Notify::new();
        self.agree().await?;
        let mut taken = match self.ask().await {
            // The store may have given the lease, and only the answer is
            // lost. Nobody would serve until it ends, as the next start is
            // another holder. This one has it at once.
            Err(error) if error.code == ErrorCode::StoreUnavailable => {
                tracing::warn!(%error, "the lease could not be asked for, and is asked for again");
                tokio::select! {
                    asked = self.ask() => asked?,
                    () = &mut ended => return Ok(None),
                }
            }
            asked => asked?,
        };
        loop {
            let held = match taken.take() {
                Some(held) => held,
                None => match self.take(&mut ended).await? {
                    Some(held) => held,
                    None => return Ok(None),
                },
            };
            let ready = tokio::select! {
                ready = self.prepare() => ready.map(|()| true),
                () = self.hold(&held, &nobody) => Err(Error::of(ErrorCode::StoreLeaseHeld)),
                () = &mut ended => Ok(false),
            };
            match ready {
                Ok(true) => return Ok(Some(held)),
                // Somebody else has it, and begins with the same step.
                Err(error) if error.code == ErrorCode::StoreLeaseHeld => {}
                other => {
                    if let Err(error) = self.release(held).await {
                        tracing::warn!(%error, "the lease was not released and has to expire");
                    }
                    match other {
                        Err(error) if !is_final(&error) => {
                            tracing::warn!(%error, "the store is not ready, and is tried again");
                        }
                        other => return other.map(|_| None),
                    }
                    tokio::select! {
                        () = tokio::time::sleep(self.ttl / 3) => {}
                        () = &mut ended => return Ok(None),
                    }
                }
            }
        }
    }
}
