//! Taking and keeping the lease (RECN-02).

use crate::keys;
use openseat_studio_store::Store;
use openseat_studio_store::model::Lease;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstanceId;
use openseat_studio_types::time::Clock;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// One run of this program as somebody who holds the lease or waits for it.
#[derive(Clone)]
pub(crate) struct Keeper {
    pub(super) store: Arc<dyn Store>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) ttl: Duration,
    pub(super) holder: InstanceId,
    /// The keys of this server. A test may have none.
    keys: Option<Arc<keys::Own>>,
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
    pub(crate) async fn ask(&self) -> Result<Option<Lease>> {
        self.store
            .take_lease(self.holder, self.ttl, self.clock.now())
            .await
    }

    pub(crate) async fn release(&self, lease: Lease) -> Result<()> {
        self.store.release_lease(lease, self.clock.now()).await
    }

    /// Waits for the lease, and gives none where `ended` completes before.
    ///
    /// The end of a lease is a time of the host, or of the database, and that
    /// clock can be set back. So a lease is free too when nobody has renewed
    /// it for its whole life, by the monotonic clock of this instance
    /// (DL-382).
    pub(crate) async fn take(&self, ended: impl Future<Output = ()>) -> Result<Option<Lease>> {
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
                Ok(Some(lease)) => return Ok(Some(lease)),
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
    async fn ask_or_wait(&self, still: &mut Option<(Lease, Instant)>) -> Result<Option<Lease>> {
        // Each time: two first starts at one moment make two sets of keys,
        // and the one that waits finds out once the other has served.
        self.agree().await?;
        if let Some(lease) = self.ask().await? {
            return Ok(Some(lease));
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
                self.store
                    .take_still_lease(found, self.holder, self.ttl, self.clock.now())
                    .await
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
    pub(crate) async fn hold(&self, lease: &Lease, doubt: &Notify) {
        let ttl = self.ttl;
        let mut good = Instant::now();
        loop {
            tokio::select! {
                () = tokio::time::sleep(ttl / 3) => {}
                // The renewal says whether it is so. The word may be old.
                () = doubt.notified() => {}
                // Whatever part of the server wanted the change.
                _ = self.store.lease_refused() => {}
            }
            let began = Instant::now();
            let renewal = self.store.renew_lease(lease.clone(), ttl, self.clock.now());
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

    /// Waits for the lease of a store that several servers reach, and brings
    /// the store to the version of this program. It gives none where `ended`
    /// completes before.
    ///
    /// A mistake that is there at the first look ends the start. Later the
    /// store may be away, as while a restore builds it, and this waits.
    pub(crate) async fn begin(&self, ended: impl Future<Output = ()>) -> Result<Option<Lease>> {
        tokio::pin!(ended);
        let nobody = Notify::new();
        self.agree().await?;
        let mut taken = self.ask().await?;
        loop {
            let lease = match taken.take() {
                Some(lease) => lease,
                None => match self.take(&mut ended).await? {
                    Some(lease) => lease,
                    None => return Ok(None),
                },
            };
            let ready = tokio::select! {
                ready = self.prepare() => ready.map(|()| true),
                () = self.hold(&lease, &nobody) => Err(Error::of(ErrorCode::StoreLeaseHeld)),
                () = &mut ended => Ok(false),
            };
            match ready {
                Ok(true) => return Ok(Some(lease)),
                // Somebody else has it, and begins with the same step.
                Err(error) if error.code == ErrorCode::StoreLeaseHeld => {}
                other => {
                    if let Err(error) = self.release(lease).await {
                        tracing::warn!(%error, "the lease was not released and has to expire");
                    }
                    return other.map(|_| None);
                }
            }
        }
    }
}
