//! How long an agent waits before it dials again (AGNT-05, DL-429).

use openseat_studio_types::secret::random;
use std::time::Duration;

const FIRST: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(60);
/// Over this time the agents of a URL spread their first wait. A restart of
/// the server or of a controller cuts all of them at one moment.
const SPREAD: Duration = Duration::from_secs(10);

/// The waits between the attempts.
pub(crate) struct Backoff {
    next: Duration,
    spread: bool,
}

impl Backoff {
    /// For a new agent.
    pub const fn new() -> Self {
        Self {
            next: FIRST,
            spread: true,
        }
    }

    /// Starts again, after a connection that was good.
    pub const fn reset(&mut self) {
        *self = Self::new();
    }

    /// The next wait: a random time between half of the back-off and all of
    /// it. The first one over a URL is anything up to [`SPREAD`].
    pub fn wait(&mut self, over_url: bool) -> Duration {
        let part = random::<2>().map_or(u16::MAX, u16::from_le_bytes);
        let part = f64::from(part) / f64::from(u16::MAX);
        let wait = if over_url && self.spread {
            SPREAD.mul_f64(part)
        } else {
            self.next / 2 + self.next.mul_f64(part / 2.0)
        };
        self.spread = false;
        self.next = (self.next * 2).min(LONGEST);
        wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AT-SESS-11-11, the waits.
    #[test]
    fn each_wait_is_between_half_of_the_backoff_and_all_of_it() {
        for over_url in [false, true] {
            let mut first = Vec::new();
            for _ in 0..200 {
                let mut backoff = Backoff::new();
                first.push(backoff.wait(over_url));
                for secs in [2, 4, 8, 16, 32, 60, 60, 60] {
                    let all = Duration::from_secs(secs);
                    let wait = backoff.wait(over_url);
                    assert!(wait >= all / 2 && wait <= all, "{wait:?} of {all:?}");
                }
                backoff.reset();
                first.push(backoff.wait(over_url));
            }
            first.sort_unstable();
            let (least, most) = (first[0], first[first.len() - 1]);
            if over_url {
                assert!(least < Duration::from_secs(1), "{least:?}");
                assert!(most > Duration::from_secs(9) && most <= SPREAD, "{most:?}");
            } else {
                assert!(least >= FIRST / 2 && most <= FIRST, "{least:?}, {most:?}");
            }
        }
    }
}
