//! How many requests the Podman of one person can hold up at once.
//!
//! A person can make every question to their Podman hang until its time is
//! over, and each request keeps one of the few places of the helper until
//! then. So one person never has all of them. What is too much is refused
//! at once, for a request that waits here would keep its place as well.

use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::Policy;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What a request does. The questions of a person never keep a session of
/// theirs from being stopped, so the two are counted apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Reads,
    Changes,
}

type Counts = HashMap<(Kind, Option<u32>), usize>;

pub struct Places {
    counts: Arc<Mutex<Counts>>,
    all: usize,
}

/// A place, until it is dropped.
#[derive(Debug)]
pub struct Place {
    counts: Arc<Mutex<Counts>>,
    of: [(Kind, Option<u32>); 2],
}

fn lock(counts: &Mutex<Counts>) -> MutexGuard<'_, Counts> {
    counts.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Places {
    pub fn new(policy: &Policy) -> Self {
        Self {
            counts: Arc::default(),
            all: policy.max_concurrent as usize,
        }
    }

    pub fn enter(&self, kind: Kind, uid: u32) -> Result<Place> {
        // All persons together leave places to what asks no Podman, and to
        // the changes.
        let (one, everybody) = match kind {
            Kind::Reads => (self.all / 8, self.all / 2),
            Kind::Changes => (self.all / 2, self.all),
        };
        let of = [(kind, Some(uid)), (kind, None)];
        let mut counts = lock(&self.counts);
        let used = |key| counts.get(&key).copied().unwrap_or(0);
        if used(of[0]) >= one.max(1) || used(of[1]) >= everybody.max(1) {
            tracing::warn!(uid, ?kind, "too many requests wait for a Podman");
            return Err(Error::new(
                ErrorCode::LauncherUnavailable,
                "Too many requests about containers of this account are not answered yet.",
            ));
        }
        for key in of {
            *counts.entry(key).or_default() += 1;
        }
        drop(counts);
        Ok(Place {
            counts: self.counts.clone(),
            of,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = lock(&self.counts);
        for key in self.of {
            if let Some(count) = counts.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(&key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_person_never_has_all_places() {
        let places = Places::new(&Policy {
            max_concurrent: 32,
            ..Policy::default()
        });
        let enter = |kind, uid| places.enter(kind, uid);
        let mut held: Vec<Place> = std::iter::from_fn(|| enter(Kind::Reads, 7).ok()).collect();
        assert_eq!(held.len(), 4);
        // Another person is asked, and what changes something goes on.
        held.push(enter(Kind::Reads, 8).unwrap());
        let changes: Vec<Place> = std::iter::from_fn(|| enter(Kind::Changes, 7).ok()).collect();
        assert_eq!(changes.len(), 16);
        // Many persons have half of the places with their questions.
        held.extend((100..200).filter_map(|uid| enter(Kind::Reads, uid).ok()));
        assert_eq!(held.len(), 16);
        drop((held, changes));
        assert!(lock(&places.counts).is_empty());
        assert!(enter(Kind::Reads, 7).is_ok());
    }

    /// With one place, one request goes on.
    #[test]
    fn the_least_is_one() {
        let places = Places::new(&Policy {
            max_concurrent: 1,
            ..Policy::default()
        });
        let one = places.enter(Kind::Reads, 7);
        assert!(one.is_ok());
    }
}
