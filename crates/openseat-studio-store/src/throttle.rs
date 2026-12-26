//! The arithmetic of the counters of failed sign-ins (SIGN-11).

use crate::model::ThrottleRule;
use openseat_studio_types::Timestamp;

const HOUR: i64 = 3600;

impl ThrottleRule {
    /// The delay after `count` failures.
    fn delay(free: u32, max_delay: u64, count: usize) -> i64 {
        let over = u32::try_from(count).unwrap_or(u32::MAX).checked_sub(free);
        let delay = over.map_or(0, |n| {
            1u64.checked_shl(n).unwrap_or(u64::MAX).min(max_delay)
        });
        i64::try_from(delay).unwrap_or(i64::MAX)
    }

    /// Drops the failures that count no more, and those above what the rule
    /// can tell apart, so that a counter never grows without end.
    pub(crate) fn keep(self, failures: &mut Vec<Timestamp>, now: Timestamp) {
        let window = match self {
            Self::Delay { window, .. } => window,
            Self::Cap { window, .. } => Some(window),
        };
        match (self, window) {
            (_, Some(window)) => {
                let window = i64::try_from(window).unwrap_or(i64::MAX);
                failures.retain(|at| at.seconds().saturating_add(window) > now.seconds());
            }
            (
                Self::Delay {
                    free, max_delay, ..
                },
                None,
            ) => {
                let delay = Self::delay(free, max_delay, failures.len());
                if failures
                    .last()
                    .is_some_and(|last| now.seconds() >= last.seconds() + delay + HOUR)
                {
                    failures.clear();
                }
            }
            (Self::Cap { .. }, None) => {}
        }
        // Twelve doublings reach the longest delay that a key allows.
        let most = match self {
            Self::Delay { free, .. } => free as usize + 13,
            Self::Cap { most, .. } => most as usize,
        };
        failures.drain(..failures.len().saturating_sub(most));
    }

    /// The seconds until the next attempt may be made.
    pub(crate) fn wait(self, failures: &[Timestamp], now: Timestamp) -> i64 {
        let left = |at: Timestamp, span: i64| {
            // A clock that was set back makes nobody wait longer than the rule.
            (at.seconds() + span - now.seconds()).clamp(0, span)
        };
        match self {
            Self::Delay {
                free, max_delay, ..
            } => failures.last().map_or(0, |last| {
                left(*last, Self::delay(free, max_delay, failures.len()))
            }),
            Self::Cap { most, window } => {
                if failures.len() < most as usize {
                    0
                } else {
                    let window = i64::try_from(window).unwrap_or(i64::MAX);
                    failures.first().map_or(0, |first| left(*first, window))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAIR: ThrottleRule = ThrottleRule::Delay {
        free: 5,
        max_delay: 300,
        window: None,
    };

    fn at(second: i64) -> Timestamp {
        Timestamp::from_millis(second * 1000)
    }

    /// The numbers that SIGN-11 gives for the default keys.
    #[test]
    fn the_delay_doubles_from_the_fifth_failure_to_its_cap() {
        for (count, delay) in [(4, 0), (5, 1), (6, 2), (13, 256), (14, 300), (900, 300)] {
            assert_eq!(ThrottleRule::delay(5, 300, count), delay, "{count}");
        }
    }

    /// One pair can make at most 24 attempts in the first hour, 14 of them
    /// in the first 511 seconds, and 12 an hour after that.
    #[test]
    fn a_guesser_who_never_waits_too_long_gets_24_attempts_in_an_hour() {
        let mut failures = Vec::new();
        let mut made = Vec::new();
        for second in 0..7200 {
            PAIR.keep(&mut failures, at(second));
            while PAIR.wait(&failures, at(second)) == 0 {
                failures.push(at(second));
                made.push(second);
            }
        }
        let within = |from, to| made.iter().filter(|s| (from..to).contains(*s)).count();
        assert_eq!(within(0, 512), 14);
        assert_eq!(within(0, 3600), 24);
        assert_eq!(within(3600, 7200), 12);
        assert!(failures.len() <= 19);
    }

    #[test]
    fn a_pair_is_forgotten_an_hour_after_its_last_delay() {
        let mut failures = vec![at(0); 6];
        PAIR.keep(&mut failures, at(3601));
        assert_eq!(failures.len(), 6);
        PAIR.keep(&mut failures, at(3602));
        assert!(failures.is_empty());
    }

    #[test]
    fn a_clock_that_was_set_back_adds_no_wait() {
        assert_eq!(PAIR.wait(&[at(10_000); 5], at(0)), 1);
    }
}
