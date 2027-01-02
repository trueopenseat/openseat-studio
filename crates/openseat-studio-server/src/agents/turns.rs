//! Turns for the secrets that come over the network.
//!
//! Everybody can send secrets, and the store has few connections, by default
//! ten, for everything that the server does. So few secrets are looked up at
//! once. An address has two turns at a time and waits for them in a line of its
//! own, so that an agent waits for the other addresses and not for the
//! thousands of secrets that one of them sends.

use super::lock;
use crate::listener::network;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How many secrets are looked up at once.
pub(super) const AT_ONCE: usize = 4;
/// How many of them for one address. Many agents can share one behind NAT.
const OF_ONE: usize = 2;

pub(super) struct Turns {
    all: Arc<Semaphore>,
    lines: Arc<Mutex<Lines>>,
}

/// The line of each address that has somebody in it.
type Lines = HashMap<IpAddr, Arc<Semaphore>>;

/// A turn, until it is dropped.
pub(super) struct Turn {
    // In this order: the line can go when nobody is in it any more.
    _at: [OwnedSemaphorePermit; 2],
    _line: Line,
}

struct Line {
    lines: Arc<Mutex<Lines>>,
    address: IpAddr,
}

impl Turns {
    pub(super) fn new(at_once: usize) -> Self {
        Self {
            all: Arc::new(Semaphore::new(at_once)),
            lines: Arc::default(),
        }
    }

    /// Waits for a turn. `None` never comes, because nothing closes a line.
    pub(super) async fn take(&self, address: IpAddr) -> Option<Turn> {
        let address = network(address);
        let _line = Line {
            lines: self.lines.clone(),
            address,
        };
        let line = lock(&self.lines)
            .entry(address)
            .or_insert_with(|| Arc::new(Semaphore::new(OF_ONE)))
            .clone();
        let first = line.acquire_owned().await.ok()?;
        let turn = self.all.clone().acquire_owned().await.ok()?;
        Some(Turn {
            _at: [turn, first],
            _line,
        })
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let mut lines = lock(&self.lines);
        // Whoever is in the line holds it too, and comes in under this lock.
        if lines
            .get(&self.address)
            .is_some_and(|line| Arc::strong_count(line) == 1)
        {
            lines.remove(&self.address);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn an_agent_does_not_wait_for_the_flood_of_another_address() {
        let turns = Arc::new(Turns::new(2));
        let done = Arc::new(Mutex::new(0));
        let mut flood = tokio::task::JoinSet::new();
        for n in 0..1000 {
            let (turns, done) = (turns.clone(), done.clone());
            flood.spawn(async move {
                // Three networks, one of them of IPv6 with an address each time.
                let address = match n % 3 {
                    0 => format!("2001:db8::{n}"),
                    n => format!("192.0.2.{n}"),
                };
                let turn = turns.take(address.parse().unwrap()).await;
                tokio::time::sleep(Duration::from_millis(10)).await;
                drop(turn);
                *lock(&done) += 1;
            });
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        let before = *lock(&done);
        let turn = turns.take("198.51.100.1".parse().unwrap()).await;
        assert!(turn.is_some());
        let waited_for = *lock(&done) - before;
        assert!(waited_for <= 3 * OF_ONE, "{waited_for} were before it");
        drop(turn);
        // One that gives up leaves its line.
        let two = ["198.51.100.1", "198.51.100.2"].map(|a| a.parse().unwrap());
        let _ = tokio::time::timeout(Duration::from_millis(1), turns.take(two[0])).await;
        assert!(!lock(&turns.lines).contains_key(&two[0]));
        while flood.join_next().await.is_some() {}
        assert_eq!(*lock(&done), 1000);
        assert!(lock(&turns.lines).is_empty());
        // One address does not get every turn.
        let turns = Turns::new(OF_ONE + 1);
        let (first, _second) = (turns.take(two[0]).await, turns.take(two[0]).await);
        let third = tokio::time::timeout(Duration::from_secs(1), turns.take(two[0]));
        assert!(third.await.is_err());
        assert!(turns.take(two[1]).await.is_some());
        drop(first);
        assert!(turns.take(two[0]).await.is_some());
    }
}
