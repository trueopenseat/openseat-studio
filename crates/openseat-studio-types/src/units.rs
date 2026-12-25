//! Quantities with a unit: durations, sizes and processor shares (CONV-07,
//! PRST-03). Each has one text form, and a value without its unit is refused.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Reads a whole number with no sign and no leading zero.
fn whole(text: &str) -> Option<u64> {
    (!text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0')))
    .then(|| text.parse().ok())
    .flatten()
}

macro_rules! text_form {
    ($name:ident, $what:literal) => {
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                Self::parse(&text).ok_or_else(|| serde::de::Error::custom(concat!("not ", $what)))
            }
        }
    };
}

/// A duration, written as a whole number and `ms`, `s`, `m`, `h` or `d`. It
/// remembers the unit, so `"120s"` is not written back as `"2m"`.
#[derive(Clone, Copy, Debug)]
pub struct Duration {
    count: u64,
    unit: &'static str,
}

impl Duration {
    const UNITS: [(&'static str, u64); 5] = [
        ("ms", 1),
        ("s", 1000),
        ("m", 60_000),
        ("h", 3_600_000),
        ("d", 86_400_000),
    ];

    /// Whole seconds.
    #[must_use]
    pub const fn secs(count: u64) -> Self {
        Self { count, unit: "s" }
    }

    /// Whole minutes.
    #[must_use]
    pub const fn mins(count: u64) -> Self {
        Self { count, unit: "m" }
    }

    /// Whole hours.
    #[must_use]
    pub const fn hours(count: u64) -> Self {
        Self { count, unit: "h" }
    }

    /// Whole days.
    #[must_use]
    pub const fn days(count: u64) -> Self {
        Self { count, unit: "d" }
    }

    /// So many milliseconds, in the largest unit that divides them.
    #[must_use]
    pub fn shortest(millis: u64) -> Self {
        let (unit, scale) = Self::UNITS
            .into_iter()
            .rev()
            .find(|(_, scale)| millis > 0 && millis.is_multiple_of(*scale))
            .unwrap_or(("s", 1000));
        Self {
            count: millis / scale,
            unit,
        }
    }

    /// Reads the text form.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let at = text.find(|c: char| !c.is_ascii_digit())?;
        let (number, unit) = text.split_at(at);
        let (unit, scale) = Self::UNITS.into_iter().find(|(u, _)| *u == unit)?;
        let count = whole(number)?;
        count.checked_mul(scale)?;
        Some(Self { count, unit })
    }

    /// The value in milliseconds.
    #[must_use]
    pub fn millis(self) -> u64 {
        let scale = Self::UNITS
            .iter()
            .find(|(u, _)| *u == self.unit)
            .map_or(1, |(_, s)| *s);
        self.count.saturating_mul(scale)
    }

    /// The value for the standard library.
    #[must_use]
    pub fn std(self) -> std::time::Duration {
        std::time::Duration::from_millis(self.millis())
    }
}

impl PartialEq for Duration {
    fn eq(&self, other: &Self) -> bool {
        self.millis() == other.millis()
    }
}
impl Eq for Duration {}
impl PartialOrd for Duration {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Duration {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.millis().cmp(&other.millis())
    }
}
impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.count, self.unit)
    }
}
text_form!(Duration, "a duration");

/// A size in bytes, written as a whole number and `B`, `KiB`, `MiB` or
/// `GiB`. It is written back with the largest unit that divides it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Size(u64);

impl Size {
    const UNITS: [(&'static str, u64); 4] = [
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("B", 1),
    ];

    /// Whole bytes.
    #[must_use]
    pub const fn bytes(count: u64) -> Self {
        Self(count)
    }

    /// Whole KiB.
    #[must_use]
    pub const fn kib(count: u64) -> Self {
        Self(count << 10)
    }

    /// Whole MiB.
    #[must_use]
    pub const fn mib(count: u64) -> Self {
        Self(count << 20)
    }

    /// Whole GiB.
    #[must_use]
    pub const fn gib(count: u64) -> Self {
        Self(count << 30)
    }

    /// Reads the text form.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let at = text.find(|c: char| !c.is_ascii_digit())?;
        let (number, unit) = text.split_at(at);
        let (_, scale) = Self::UNITS.into_iter().find(|(u, _)| *u == unit)?;
        whole(number)?.checked_mul(scale).map(Self)
    }

    /// The value in bytes.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (unit, scale) = Self::UNITS
            .into_iter()
            .find(|(_, scale)| self.0 != 0 && self.0.is_multiple_of(*scale))
            .unwrap_or(("B", 1));
        write!(f, "{}{unit}", self.0 / scale)
    }
}
text_form!(Size, "a size");

/// A processor limit in thousandths of a core, written as cores: `"2"` or
/// `"0.5"`, above zero and with at most three digits after the point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cpu(u32);

impl Cpu {
    /// Reads the text form.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (cores, part) = text
            .split_once('.')
            .map_or((text, None), |(a, b)| (a, Some(b)));
        let mut milli = whole(cores)?.checked_mul(1000)?;
        if let Some(part) = part {
            if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            milli = milli.checked_add(format!("{part:0<3}").parse().ok()?)?;
        }
        (milli > 0)
            .then(|| u32::try_from(milli).ok().map(Self))
            .flatten()
    }

    /// Thousandths of a core.
    #[must_use]
    pub const fn millicores(self) -> u32 {
        self.0
    }

    /// The `CPUQuotaPerSecUSec` of systemd: microseconds of processor time
    /// for each second.
    #[must_use]
    pub const fn quota_usec_per_sec(self) -> u64 {
        self.0 as u64 * 1000
    }

    /// The weight of the limit: 100 for each core, rounded and held inside
    /// the range 1 to 10000 that systemd accepts.
    #[must_use]
    pub fn weight(self) -> u64 {
        ((u64::from(self.0) + 5) / 10).clamp(1, 10_000)
    }
}

impl fmt::Display for Cpu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (cores, part) = (self.0 / 1000, self.0 % 1000);
        if part == 0 {
            write!(f, "{cores}")
        } else {
            write!(f, "{cores}.{}", format!("{part:03}").trim_end_matches('0'))
        }
    }
}
text_form!(Cpu, "a number of cores");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_need_a_unit_and_keep_it() {
        assert_eq!(Duration::parse("120s").unwrap().to_string(), "120s");
        assert_eq!(Duration::parse("120s"), Duration::parse("2m"));
        assert_eq!(Duration::parse("250ms").unwrap().millis(), 250);
        for bad in [
            "",
            "5",
            "5 s",
            "1.5h",
            "-1s",
            "5S",
            "5sec",
            "05s",
            "s",
            "99999999999999999999d",
            "9999999999999999d",
        ] {
            assert_eq!(Duration::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn sizes_are_binary() {
        assert_eq!(Size::parse("4MiB").unwrap().get(), 4 << 20);
        assert_eq!(Size::parse("1024KiB").unwrap().to_string(), "1MiB");
        assert_eq!(Size::bytes(0).to_string(), "0B");
        for bad in ["4MB", "4M", "4", "4 MiB", "0.5GiB", "4mib"] {
            assert_eq!(Size::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn cores_are_exact_to_a_thousandth() {
        for (text, milli, weight) in [
            ("2", 2000, 200),
            ("0.5", 500, 50),
            ("1.250", 1250, 125),
            ("0.001", 1, 1),
            ("200", 200_000, 10_000),
        ] {
            let cpu = Cpu::parse(text).unwrap();
            assert_eq!((cpu.millicores(), cpu.weight()), (milli, weight), "{text}");
        }
        assert_eq!(Cpu::parse("1.250").unwrap().to_string(), "1.25");
        for bad in ["0", "0.0", ".5", "1.", "0.0001", "-1", "1e3", "two"] {
            assert_eq!(Cpu::parse(bad), None, "{bad}");
        }
    }
}
