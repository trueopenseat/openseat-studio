//! The connections that outlive their admission: sockets, and exchanges
//! older than a minute (WSOK-03). Each is judged again at intervals and as
//! soon as somebody says that a right may have ended.

use openseat_studio_types::id::{SessionId, SignInSessionId, UserId};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::Notify;

/// Whose rights may have ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Changed {
    /// A session stopped, resumed or was deleted, or a port of it was shared
    /// or is shared no more.
    Session(SessionId),
    /// A user was disabled or deleted, or has another role.
    User(UserId),
    /// A sign-in session ended.
    SignIn(SignInSessionId),
}

/// The parties of one connection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Parties {
    pub session: SessionId,
    /// A visitor of a public link is no user and has no sign-in.
    pub user: Option<UserId>,
    pub sign_in: Option<SignInSessionId>,
}

impl Parties {
    fn concerns(&self, changed: Changed) -> bool {
        match changed {
            Changed::Session(id) => id == self.session,
            Changed::User(id) => self.user == Some(id),
            Changed::SignIn(id) => self.sign_in == Some(id),
        }
    }
}

#[derive(Debug, Default)]
struct Bell {
    ring: Notify,
    restart: AtomicBool,
}

#[derive(Debug)]
struct Entry {
    parties: Parties,
    socket: bool,
    bell: Arc<Bell>,
}

#[derive(Debug, Default)]
struct Inner {
    next: u64,
    draining: bool,
    entries: HashMap<u64, Entry>,
}

/// The register of the live connections.
#[derive(Debug, Default)]
pub(crate) struct Live {
    inner: Mutex<Inner>,
    left: Notify,
}

/// The place of one connection in the register. It leaves with the value.
#[derive(Debug)]
pub(crate) struct Place {
    live: Arc<Live>,
    id: u64,
    bell: Arc<Bell>,
}

impl Live {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enters a connection. `None` for a socket while the Studio stops.
    ///
    /// A right that ends before this call is not told to the connection, so
    /// the caller judges it once more afterwards.
    pub(crate) fn enter(self: &Arc<Self>, parties: Parties, socket: bool) -> Option<Place> {
        let mut inner = self.inner();
        if socket && inner.draining {
            return None;
        }
        let id = inner.next;
        inner.next += 1;
        let bell = Arc::new(Bell::default());
        inner.entries.insert(
            id,
            Entry {
                parties,
                socket,
                bell: Arc::clone(&bell),
            },
        );
        Some(Place {
            live: Arc::clone(self),
            id,
            bell,
        })
    }

    /// Has the connections judged at once that this concerns.
    pub(crate) fn changed(&self, changed: Changed) {
        for entry in self.inner().entries.values() {
            if entry.parties.concerns(changed) {
                entry.bell.ring.notify_one();
            }
        }
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.inner().draining
    }

    /// Admits no socket from now on and tells the open ones to close.
    pub(crate) fn begin_drain(&self) {
        let mut inner = self.inner();
        inner.draining = true;
        for entry in inner.entries.values().filter(|e| e.socket) {
            entry.bell.restart.store(true, Ordering::SeqCst);
            entry.bell.ring.notify_one();
        }
    }

    /// Waits until no socket is left.
    pub(crate) async fn no_sockets(&self) {
        loop {
            let left = self.left.notified();
            if !self.inner().entries.values().any(|e| e.socket) {
                return;
            }
            left.await;
        }
    }
}

impl Place {
    /// Waits until the connection must be judged. `true` means that it must
    /// close because the Studio stops.
    pub(crate) async fn rung(&self) -> bool {
        self.bell.ring.notified().await;
        self.bell.restart.load(Ordering::SeqCst)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.live.inner().entries.remove(&self.id);
        self.live.left.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    fn parties() -> Parties {
        Parties {
            session: SessionId::new(),
            user: Some(UserId::new()),
            sign_in: Some(SignInSessionId::new()),
        }
    }

    #[tokio::test]
    async fn a_change_rings_those_it_concerns_and_is_not_lost() {
        let live = Arc::new(Live::default());
        let (mine, other) = (parties(), parties());
        let place = live.enter(mine, true).unwrap();
        let elsewhere = live.enter(other, false).unwrap();
        for change in [
            Changed::Session(mine.session),
            Changed::User(mine.user.unwrap()),
            Changed::SignIn(mine.sign_in.unwrap()),
        ] {
            // Nobody waits yet: the ring is kept.
            live.changed(change);
            assert_eq!(place.rung().now_or_never(), Some(false));
            assert_eq!(place.rung().now_or_never(), None);
        }
        assert_eq!(elsewhere.rung().now_or_never(), None);
    }

    #[tokio::test]
    async fn a_drain_closes_sockets_only_and_waits_for_them() {
        let live = Arc::new(Live::default());
        let socket = live.enter(parties(), true).unwrap();
        let exchange = live.enter(parties(), false).unwrap();
        live.begin_drain();
        assert!(live.is_draining());
        assert_eq!(socket.rung().now_or_never(), Some(true));
        assert_eq!(exchange.rung().now_or_never(), None);
        assert!(live.enter(parties(), true).is_none());
        assert!(live.enter(parties(), false).is_some());
        assert_eq!(live.no_sockets().now_or_never(), None);
        let waiting = tokio::spawn({
            let live = Arc::clone(&live);
            async move { live.no_sockets().await }
        });
        tokio::task::yield_now().await;
        drop(socket);
        waiting.await.unwrap();
    }
}
