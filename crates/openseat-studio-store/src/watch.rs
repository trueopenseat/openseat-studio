//! A store whose calls are watched: how long each one took, and which audit
//! events it wrote. The words are those of the domain; no statement, no table
//! and no value comes this way.

use crate::Store;
use openseat_studio_types::audit::{AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::Result;
use openseat_studio_types::launcher::BoxFuture;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Who watches. It is called from the calls themselves, so it never waits.
pub trait Watch: Send + Sync {
    /// A call has ended. `Denied` is a refusal that the store decided, and
    /// `Failed` a store that did not work.
    fn called(&self, took: Duration, outcome: Outcome);
    /// An audit event is committed.
    fn recorded(&self, kind: AuditKind, outcome: Outcome);
}

/// Another store with somebody who watches. The macro of the traits passes
/// each call on.
pub struct Watched {
    store: Arc<dyn Store>,
    watch: Arc<dyn Watch>,
}

impl Watched {
    /// Watches `store`.
    #[must_use]
    pub fn new(store: Arc<dyn Store>, watch: Arc<dyn Watch>) -> Self {
        Self { store, watch }
    }

    pub(crate) fn store(&self) -> &dyn Store {
        &*self.store
    }

    pub(crate) fn measured<'a, T: Send + 'a>(
        &'a self,
        name: &'static str,
        call: BoxFuture<'a, Result<T>>,
    ) -> BoxFuture<'a, Result<T>> {
        // It waits for something that may never come, and its length says
        // nothing about the store.
        if name == "lease_refused" {
            return call;
        }
        Box::pin(async move {
            let started = Instant::now();
            let answer = WATCH.scope(self.watch.clone(), call).await;
            self.watch.called(started.elapsed(), outcome(&answer));
            answer
        })
    }
}

fn outcome<T>(answer: &Result<T>) -> Outcome {
    match answer {
        Ok(_) => Outcome::Success,
        Err(error) if error.http_status() < 500 => Outcome::Denied,
        Err(_) => Outcome::Failed,
    }
}

tokio::task_local! {
    /// Who watches the call that runs. It saves every query a parameter.
    static WATCH: Arc<dyn Watch>;
}

/// The events of a change that is about to be committed. Without somebody who
/// watches it is empty.
pub(crate) struct Told {
    watch: Option<Arc<dyn Watch>>,
    events: Vec<(AuditKind, Outcome)>,
}

impl Told {
    pub(crate) fn of(events: &[NewAuditEvent]) -> Self {
        let watch = WATCH.try_with(Arc::clone).ok();
        let events = match &watch {
            Some(_) => events.iter().map(|e| (e.kind, e.outcome)).collect(),
            None => Vec::new(),
        };
        Self { watch, events }
    }

    /// Tells of them, once they are committed.
    pub(crate) fn written(self) {
        let Some(watch) = self.watch else { return };
        for (kind, outcome) in self.events {
            watch.recorded(kind, outcome);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteStore;
    use crate::repo::{Audit, Installation};
    use openseat_studio_types::audit::Actor;
    use openseat_studio_types::error::{Error, ErrorCode};
    use openseat_studio_types::id::{AuditEventId, InstanceId, SessionId};
    use openseat_studio_types::time::Timestamp;
    use std::sync::Mutex;

    const NOW: Timestamp = Timestamp::from_millis(1_000_000);

    #[derive(Default)]
    struct Notes {
        calls: Mutex<Vec<Outcome>>,
        events: Mutex<Vec<(AuditKind, Outcome)>>,
    }

    impl Watch for Notes {
        fn called(&self, took: Duration, outcome: Outcome) {
            assert!(took < Duration::from_secs(60));
            self.calls.lock().unwrap().push(outcome);
        }
        fn recorded(&self, kind: AuditKind, outcome: Outcome) {
            self.events.lock().unwrap().push((kind, outcome));
        }
    }

    #[tokio::test]
    async fn each_call_and_each_event_that_is_committed_is_told() {
        let dir = std::env::temp_dir().join(format!("studio-watch-{}", AuditEventId::new()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("studio.db");
        let store = SqliteStore::open(&file, Duration::from_secs(5), NOW)
            .await
            .unwrap();
        let notes = Arc::new(Notes::default());
        let watched: Arc<dyn Store> =
            Arc::new(Watched::new(Arc::new(store.clone()), notes.clone()));

        assert!(watched.session(SessionId::new()).await.unwrap().is_none());
        assert_eq!(*notes.calls.lock().unwrap(), [Outcome::Success]);

        let event = |kind, outcome| NewAuditEvent::new(kind, Actor::SYSTEM, outcome);
        let events = vec![
            event(AuditKind::UserCreated, Outcome::Success),
            event(AuditKind::AuditViewed, Outcome::Denied),
        ];
        watched.record(events.clone(), NOW).await.unwrap();
        let written = [
            (AuditKind::UserCreated, Outcome::Success),
            (AuditKind::AuditViewed, Outcome::Denied),
        ];
        assert_eq!(*notes.events.lock().unwrap(), written);

        // Nobody watches the store itself.
        store.record(events.clone(), NOW).await.unwrap();
        assert_eq!(notes.events.lock().unwrap().len(), 2);

        // A wait for something that may never come says nothing of the store.
        let refused = tokio::time::timeout(Duration::from_millis(20), watched.lease_refused());
        assert!(refused.await.is_err());
        assert_eq!(notes.calls.lock().unwrap().len(), 2);

        // Another instance has the lease, so the change is refused and its
        // events are not written.
        let ttl = Duration::from_secs(30);
        let lease = watched.take_lease(InstanceId::new(), ttl, NOW).await;
        let lease = lease.unwrap().unwrap();
        store.release_lease(lease, NOW).await.unwrap();
        let other = SqliteStore::open_beside(&file, Duration::from_secs(5)).await;
        let other = other.unwrap();
        other
            .take_lease(InstanceId::new(), ttl, NOW)
            .await
            .unwrap()
            .unwrap();
        let refused = watched.record(events.clone(), NOW).await.unwrap_err();
        assert_eq!(refused.code, ErrorCode::StoreLeaseHeld);
        assert_eq!(notes.events.lock().unwrap().len(), 2);

        // A store that is closed does not work.
        other.close().await;
        store.close().await;
        let failed = watched.record(events, NOW).await.unwrap_err();
        assert_eq!(failed.code, ErrorCode::StoreUnavailable);
        assert_eq!(notes.calls.lock().unwrap().last(), Some(&Outcome::Failed));
        assert_eq!(notes.events.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_refusal_is_no_failure_of_the_store() {
        let of = |code| outcome(&Err::<(), _>(Error::of(code)));
        assert_eq!(of(ErrorCode::UserIdentityTaken), Outcome::Denied);
        assert_eq!(of(ErrorCode::StoreUnavailable), Outcome::Failed);
        assert_eq!(outcome(&Ok(())), Outcome::Success);
    }
}
