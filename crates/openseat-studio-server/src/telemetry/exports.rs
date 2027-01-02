//! How the exports went, for `telemetry.status` and the log.

use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How often a queue that stays full is told in the log. Somebody without an
/// account can fill it, and the log is not to grow with that.
const TOLD_EVERY: Duration = Duration::from_secs(60);

/// How long the status shows that a queue was full. The next export already
/// succeeds again, so without this nobody would ever see it.
const SHOWN_FOR: Duration = Duration::from_secs(600);

const TOO_MUCH: &str = "more came than the collector took in time";

#[derive(Clone, Copy, Debug)]
pub(super) enum Signal {
    Traces,
    Metrics,
    Logs,
}

#[derive(Debug, Default)]
pub(super) struct Exports(Mutex<Last>);

#[derive(Debug, Default)]
struct Last {
    at: Option<Timestamp>,
    /// Why the last export of each signal failed.
    failed: [Option<&'static str>; 3],
    overflow: [Overflow; 3],
}

/// What a full queue did not take.
#[derive(Debug, Default)]
struct Overflow {
    last: Option<Instant>,
    told: Option<Instant>,
    untold: u64,
}

impl Exports {
    fn lock(&self) -> MutexGuard<'_, Last> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When something was last taken, and what is lost now.
    pub(super) fn last(&self) -> (Option<Timestamp>, Option<String>) {
        self.last_at(Instant::now())
    }

    fn last_at(&self, now: Instant) -> (Option<Timestamp>, Option<String>) {
        let last = self.lock();
        let lost = ["traces", "metrics", "logs"]
            .iter()
            .zip(last.failed.iter().zip(&last.overflow))
            .filter_map(|(signal, (failed, overflow))| {
                let full = overflow
                    .last
                    .is_some_and(|at| now.duration_since(at) < SHOWN_FOR);
                let why = failed.or(full.then_some(TOO_MUCH))?;
                Some(format!("{signal}: {why}"))
            });
        let lost: Vec<_> = lost.collect();
        (last.at, (!lost.is_empty()).then(|| lost.join("; ")))
    }

    /// An export has ended.
    pub(super) fn note(&self, signal: Signal, failed: Option<&'static str>) {
        let before = {
            let mut last = self.lock();
            if failed.is_none() {
                last.at = Some(SystemClock.now());
            }
            std::mem::replace(&mut last.failed[signal as usize], failed)
        };
        // Only the change is told: the next export fails for the same reason.
        match (before, failed) {
            (None, Some(why)) => {
                tracing::warn!(?signal, "telemetry is lost: {why}");
            }
            (Some(_), None) => tracing::info!(?signal, "the collector takes telemetry again"),
            _ => {}
        }
    }

    /// A queue was full. It can be a line of the log that was lost, so this
    /// writes none.
    pub(super) fn overflowed(&self, signal: Signal) {
        let overflow = &mut self.lock().overflow[signal as usize];
        overflow.last = Some(Instant::now());
        overflow.untold += 1;
    }

    /// Tells in the log what was lost since the last time.
    pub(super) fn tell_overflow(&self, signal: Signal) {
        if let Some(lost) = self.untold(signal, Instant::now()) {
            tracing::warn!(?signal, lost, "telemetry is lost: {TOO_MUCH}");
        }
    }

    fn untold(&self, signal: Signal, now: Instant) -> Option<u64> {
        let overflow = &mut self.lock().overflow[signal as usize];
        let soon = |told| now.duration_since(told) < TOLD_EVERY;
        if overflow.untold == 0 || overflow.told.is_some_and(soon) {
            return None;
        }
        overflow.told = Some(now);
        Some(std::mem::take(&mut overflow.untold))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_is_shown_for_a_while_and_told_once_in_a_minute() {
        let exports = Exports::default();
        let now = Instant::now();
        assert_eq!(exports.last_at(now), (None, None));
        assert_eq!(exports.untold(Signal::Logs, now), None);
        exports.overflowed(Signal::Logs);
        exports.overflowed(Signal::Logs);
        assert_eq!(exports.untold(Signal::Logs, now), Some(2));
        exports.overflowed(Signal::Logs);
        assert_eq!(exports.untold(Signal::Logs, now), None);
        let later = now + TOLD_EVERY;
        assert_eq!(exports.untold(Signal::Logs, later), Some(1));
        assert_eq!(exports.untold(Signal::Logs, later + TOLD_EVERY), None);

        // An export that succeeds does not hide it.
        exports.note(Signal::Logs, None);
        let error = || exports.last_at(now).1.unwrap();
        assert_eq!(error(), format!("logs: {TOO_MUCH}"));
        exports.note(Signal::Logs, Some("why"));
        assert_eq!(error(), "logs: why");
        exports.note(Signal::Logs, None);
        let later = Instant::now() + SHOWN_FOR;
        assert_eq!(exports.last_at(later).1, None);
    }
}
