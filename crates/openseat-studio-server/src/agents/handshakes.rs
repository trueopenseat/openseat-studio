//! The places of the connections in the handshake (AGNT-01).
//!
//! Every local account reaches the socket, and one person can have tens of
//! thousands of uids: the subordinate ids of their containers. So only the
//! account of a session that lives counts for itself. All other uids together
//! have what one such account has.

use super::{Shared, admission, endpoint, lock};
use crate::listener::most_files;
use openseat_studio_types::config::Backend;
use openseat_studio_types::error::Result;
use openseat_studio_types::secret::AgentSecretKind;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// Whose a connection is: the account of a session that lives, or `None` for
/// every other uid.
pub(super) type Account = Option<u32>;

/// The most of one source.
const MOST_OF_ONE: usize = 64;
/// The most of all together, however many files the server may open.
const MOST: usize = 8192;
/// How old the known accounts may be. An agent that was turned away dials
/// again after half a second or later, and its account is known by then.
const FRESH: Duration = Duration::from_millis(500);
/// How long the store may take to name them. Nobody is accepted meanwhile.
const READ_WAIT: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub(super) struct Handshakes {
    open: Arc<Mutex<Open>>,
    each: usize,
    all: usize,
}

#[derive(Default)]
struct Open {
    accounts: HashSet<u32>,
    read_at: Option<Instant>,
    all: usize,
    of: HashMap<Account, usize>,
    turned_away: u64,
}

/// The place of one connection, until it is dropped.
pub(super) struct Handshake {
    open: Arc<Mutex<Open>>,
    pub(super) uid: u32,
    pub(super) source: Account,
}

impl Handshakes {
    /// By the files that the process may open. An eighth of them is the most:
    /// people in the browser and the sessions need the rest.
    pub(super) fn of_process() -> Self {
        let all = (most_files() / 8).min(MOST);
        Self::new((all / 8).clamp(1, MOST_OF_ONE), all)
    }

    /// `each` for one source and `all` together.
    pub(super) fn new(each: usize, all: usize) -> Self {
        Self {
            open: Arc::default(),
            each,
            all,
        }
    }

    /// A place for a connection of this uid, or none where its source or all
    /// together have too many.
    pub(super) fn begin(&self, uid: u32) -> Option<Handshake> {
        let mut open = lock(&self.open);
        let source = open.accounts.contains(&uid).then_some(uid);
        let of = open.of.get(&source).copied().unwrap_or(0);
        if open.all >= self.all || of >= self.each {
            open.turned_away += 1;
            return None;
        }
        open.all += 1;
        open.of.insert(source, of + 1);
        Some(Handshake {
            open: self.open.clone(),
            uid,
            source,
        })
    }

    /// Asks the store for the accounts, unless it was asked just now: a flood
    /// must not become a flood of queries.
    pub(super) async fn learn(&self, shared: &Shared) {
        let read_at = lock(&self.open).read_at;
        if read_at.is_some_and(|at| at.elapsed() < FRESH) {
            return;
        }
        let began = Instant::now();
        let read = tokio::time::timeout(READ_WAIT, accounts(shared)).await;
        let mut open = lock(&self.open);
        if let Ok(Ok(accounts)) = read {
            open.accounts = accounts;
            open.read_at = Some(began);
        } else {
            // Those of before stay. Without the store nobody is admitted.
            tracing::warn!("the accounts of the sessions could not be read");
            open.read_at = Some(Instant::now());
        }
    }

    /// How many connections got no place since the last call.
    pub(super) fn turned_away(&self) -> u64 {
        std::mem::take(&mut lock(&self.open).turned_away)
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        let mut open = lock(&self.open);
        open.all -= 1;
        if let Some(of) = open.of.get_mut(&self.source) {
            *of -= 1;
            if *of == 0 {
                open.of.remove(&self.source);
            }
        }
    }
}

/// The accounts of the sessions that can have an agent at the socket.
async fn accounts(shared: &Shared) -> Result<HashSet<u32>> {
    let mut accounts = HashSet::new();
    // The uids of a cluster are not those of this host.
    let here = |b: &&Backend| !endpoint::dials_url(&shared.config, b);
    for backend in shared.config.backends.iter().filter(here) {
        let live = shared.store.live_objects(backend.name.clone()).await?;
        // A session that was deleted by force leaves its row behind.
        let can_have = live.rows.into_iter().filter(|(session, _)| {
            [AgentSecretKind::Launch, AgentSecretKind::Session]
                .into_iter()
                .any(|kind| admission::admits(kind, session.state))
        });
        accounts.extend(can_have.filter_map(|(_, object)| Some(object.identity?.uid)));
    }
    Ok(accounts)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANA: u32 = 1001;

    fn known(handshakes: &Handshakes, uid: u32) {
        lock(&handshakes.open).accounts.insert(uid);
    }

    /// AGNT-01: subordinate ids give a person no more places.
    #[test]
    fn all_uids_without_a_session_share_the_places_of_one_account() {
        let handshakes = Handshakes::new(4, 100);
        known(&handshakes, ANA);
        let mut held: Vec<_> = (100_000..165_536)
            .filter_map(|uid| handshakes.begin(uid))
            .collect();
        assert_eq!(held.len(), 4);
        assert!(held.iter().all(|h| h.source.is_none()));
        assert_eq!(handshakes.turned_away(), 65_532);
        assert_eq!(handshakes.turned_away(), 0);

        // The agents of a session come in all the same, up to their own limit.
        let own: Vec<_> = (0..9).filter_map(|_| handshakes.begin(ANA)).collect();
        assert_eq!(own.len(), 4);
        assert!(own.iter().all(|h| h.source == Some(ANA)));

        // A place that is free again is free for any of them.
        held.pop();
        assert!(handshakes.begin(200_000).is_some());
        drop((held, own));
        let open = lock(&handshakes.open);
        assert_eq!((open.all, open.of.len()), (0, 0));
    }

    /// The files of the server stay for the others, however many people work
    /// together.
    #[test]
    fn all_together_have_a_limit() {
        let handshakes = Handshakes::new(4, 10);
        for uid in 0..100 {
            known(&handshakes, uid);
        }
        let held: Vec<_> = (0..100).filter_map(|uid| handshakes.begin(uid)).collect();
        assert_eq!(held.len(), 10);
        let here = Handshakes::of_process();
        assert!(here.all <= most_files() / 8 && here.each <= here.all / 2);
    }
}
