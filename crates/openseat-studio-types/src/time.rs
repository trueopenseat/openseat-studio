//! Time as the Studio stores and writes it (CONV-03), and the clock.

use crate::error::{Error, ErrorCode, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::sync::Arc;

/// Milliseconds since the Unix epoch, as the store holds a time.
pub type Millis = i64;

/// The first moment of the year 10000. A time stays below it.
const END: Millis = 253_402_300_800_000;

/// A moment in UTC, in whole milliseconds. Its text is RFC 3339 with exactly
/// three digits after the point and a `Z`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(Millis);

impl Timestamp {
    /// From the stored form. A value outside the years 0 to 9999 is moved to
    /// the nearest end.
    #[must_use]
    pub const fn from_millis(ms: Millis) -> Self {
        const START: Millis = -62_167_219_200_000;
        Self(if ms < START {
            START
        } else if ms >= END {
            END - 1
        } else {
            ms
        })
    }

    /// The stored form.
    #[must_use]
    pub const fn millis(self) -> Millis {
        self.0
    }

    /// Whole seconds. Sign-in times are compared in them (SIGN-08).
    #[must_use]
    pub const fn seconds(self) -> i64 {
        self.0.div_euclid(1000)
    }

    /// The moment this much later.
    #[must_use]
    pub fn plus(self, span: std::time::Duration) -> Self {
        let ms = Millis::try_from(span.as_millis()).unwrap_or(Millis::MAX);
        Self::from_millis(self.0.saturating_add(ms))
    }

    /// The moment this much earlier.
    #[must_use]
    pub fn minus(self, span: std::time::Duration) -> Self {
        let ms = Millis::try_from(span.as_millis()).unwrap_or(Millis::MAX);
        Self::from_millis(self.0.saturating_sub(ms))
    }

    /// How long after `earlier` this is, and zero when it is not after it.
    #[must_use]
    pub fn since(self, earlier: Self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::try_from(self.0 - earlier.0).unwrap_or(0))
    }

    /// Reads the one text form.
    pub fn parse(text: &str) -> Result<Self> {
        Self::read(text).ok_or_else(|| {
            Error::new(
                ErrorCode::RequestInvalid,
                "A time is not RFC 3339 in UTC with three digits of milliseconds.",
            )
        })
    }

    fn read(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        let shape = b"0000-00-00T00:00:00.000Z";
        if b.len() != shape.len()
            || b.iter().zip(shape).any(|(b, s)| match s {
                b'0' => !b.is_ascii_digit(),
                _ => b != s,
            })
        {
            return None;
        }
        let n = |from: usize, to: usize| text[from..to].parse::<i64>().ok();
        let (year, month, day) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
        let (hour, minute, second, ms) = (n(11, 13)?, n(14, 16)?, n(17, 19)?, n(20, 23)?);
        if hour > 23 || minute > 59 || second > 59 || !(1..=12).contains(&month) {
            return None;
        }
        let days = days_from_civil(year, month, day);
        if civil_from_days(days) != (year, month, day) {
            return None;
        }
        Some(Self(
            (((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + ms,
        ))
    }
}

/// Days since 1970-01-01 of a date of the Gregorian calendar.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The inverse of [`days_from_civil`].
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day) = civil_from_days(self.0.div_euclid(86_400_000));
        let ms = self.0.rem_euclid(86_400_000);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
            ms / 3_600_000,
            ms / 60_000 % 60,
            ms / 1000 % 60,
            ms % 1000
        )
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::read(&text).ok_or_else(|| serde::de::Error::custom("not a time of the Studio"))
    }
}

/// Where the parts of the Studio read the time. Every part takes one, so
/// that a test moves the time instead of waiting for it.
pub trait Clock: Send + Sync + 'static {
    /// The time now. It can jump, because the host can be set to another time.
    fn now(&self) -> Timestamp;

    /// The time since some moment before, which never jumps. What ends a
    /// person's work counts with it.
    fn elapsed(&self) -> std::time::Duration;
}

/// The clock of the host.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Timestamp::from_millis(Millis::try_from(since.as_millis()).unwrap_or(Millis::MAX))
    }

    fn elapsed(&self) -> std::time::Duration {
        static BEGAN: std::sync::LazyLock<std::time::Instant> =
            std::sync::LazyLock::new(std::time::Instant::now);
        BEGAN.elapsed()
    }
}

/// A clock that a test sets and moves by hand.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct FakeClock {
    now: std::sync::atomic::AtomicI64,
    elapsed: std::sync::atomic::AtomicU64,
}

#[cfg(any(test, feature = "test-support"))]
impl FakeClock {
    /// A clock that stands at this time.
    #[must_use]
    pub const fn at(now: Timestamp) -> Self {
        Self {
            now: std::sync::atomic::AtomicI64::new(now.millis()),
            elapsed: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Lets time pass.
    pub fn advance(&self, span: std::time::Duration) {
        self.set(self.now().plus(span));
        let ms = u64::try_from(span.as_millis()).unwrap_or(u64::MAX);
        self.elapsed
            .fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
    }

    /// Sets the clock, also back, as a host does. No time passes with it.
    pub fn set(&self, now: Timestamp) {
        self.now
            .store(now.millis(), std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.now.load(std::sync::atomic::Ordering::SeqCst))
    }

    fn elapsed(&self) -> std::time::Duration {
        let ms = self.elapsed.load(std::sync::atomic::Ordering::SeqCst);
        std::time::Duration::from_millis(ms)
    }
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn now(&self) -> Timestamp {
        (**self).now()
    }

    fn elapsed(&self) -> std::time::Duration {
        (**self).elapsed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_written_with_three_digits_and_a_z() {
        for (ms, text) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_400_007, "2000-02-29T00:00:00.007Z"),
            (1_798_156_800_120, "2026-12-25T00:00:00.120Z"),
            (-1, "1969-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(Timestamp::from_millis(ms).to_string(), text);
            assert_eq!(Timestamp::parse(text).unwrap().millis(), ms);
        }
    }

    #[test]
    fn every_day_reads_back() {
        for day in (-719_528..2_932_896).step_by(97) {
            let (y, m, d) = civil_from_days(day);
            assert_eq!(days_from_civil(y, m, d), day);
        }
    }

    #[test]
    fn another_form_is_refused() {
        for bad in [
            "2026-12-25T00:00:00Z",
            "2026-12-25T00:00:00.12Z",
            "2026-12-25T00:00:00.120+00:00",
            "2026-12-25t00:00:00.120z",
            "2026-02-30T00:00:00.000Z",
            "2026-13-01T00:00:00.000Z",
            "2026-12-25T24:00:00.000Z",
            "2026-12-25T00:00:60.000Z",
            "+026-12-25T00:00:00.000Z",
        ] {
            assert!(Timestamp::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn arithmetic_does_not_overflow() {
        let last = Timestamp::from_millis(Millis::MAX);
        assert_eq!(last.to_string(), "9999-12-31T23:59:59.999Z");
        assert_eq!(last.plus(std::time::Duration::MAX), last);
        assert_eq!(
            Timestamp::from_millis(0).since(last),
            std::time::Duration::ZERO
        );
    }
}
