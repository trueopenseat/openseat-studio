//! An amount as Kubernetes writes it, which is not a size of the Studio:
//! `10G` and `10Gi` are both good and are not the same.

use serde::{Deserialize, Serialize};

/// A resource quantity above zero. It keeps the text that the operator
/// wrote, because that is what the cluster gets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Quantity(String);

/// Digits of the number itself. More cannot be meant.
const LONGEST: usize = 18;

/// The factor of a suffix as a fraction.
fn factor(suffix: &str) -> Option<(u128, u128)> {
    const K: u128 = 1000;
    Some(match suffix {
        "n" => (1, K * K * K),
        "u" => (1, K * K),
        "m" => (1, K),
        "" => (1, 1),
        "k" => (K, 1),
        "M" => (K.pow(2), 1),
        "G" => (K.pow(3), 1),
        "T" => (K.pow(4), 1),
        "P" => (K.pow(5), 1),
        "E" => (K.pow(6), 1),
        "Ki" => (1 << 10, 1),
        "Mi" => (1 << 20, 1),
        "Gi" => (1 << 30, 1),
        "Ti" => (1 << 40, 1),
        "Pi" => (1 << 50, 1),
        "Ei" => (1 << 60, 1),
        // `1e3` and `1E3`.
        exponent => {
            let power: i32 = exponent.strip_prefix(['e', 'E'])?.parse().ok()?;
            let ten = 10u128
                .checked_pow(power.unsigned_abs())
                .filter(|_| power.abs() <= 18)?;
            if power < 0 { (1, ten) } else { (ten, 1) }
        }
    })
}

/// What a quantity is worth, as a fraction.
fn worth(text: &str) -> Option<(u128, u128)> {
    let end = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let (number, suffix) = text.split_at(end);
    let (whole, part) = number.split_once('.').unwrap_or((number, ""));
    let digits = format!("{whole}{part}");
    if digits.is_empty() || digits.len() > LONGEST || part.contains('.') {
        return None;
    }
    let (times, by) = factor(suffix)?;
    let tens = 10u128.checked_pow(u32::try_from(part.len()).ok()?)?;
    let amount = digits.parse::<u128>().ok()?.checked_mul(times)?;
    Some((amount, by.checked_mul(tens)?))
}

/// The whole units of a quantity, rounded up as the cluster does.
fn units(text: &str) -> Option<u128> {
    let (amount, over) = worth(text)?;
    Some(amount.div_ceil(over))
}

/// The fraction in its lowest terms, in which two equal ones are the same.
fn lowest((amount, over): (u128, u128)) -> (u128, u128) {
    let (mut a, mut b) = (amount, over);
    while b > 0 {
        (a, b) = (b, a % b);
    }
    (amount / a, over / a)
}

impl Quantity {
    /// Reads a quantity above zero.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        units(text)
            .is_some_and(|n| n > 0)
            .then(|| Self(text.to_owned()))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether two texts are worth the same, without any rounding. The API
    /// writes a quantity in a form of its own: `1000m` comes back as `1`. Two
    /// texts that are no quantities are the same only as texts.
    #[must_use]
    pub fn is_same(one: &str, other: &str) -> bool {
        match (worth(one), worth(other)) {
            (Some(one), Some(other)) => lowest(one) == lowest(other),
            _ => one == other,
        }
    }

    /// How many bytes it is, rounded up. A claim only ever grows, and this is
    /// what tells (HOME-02).
    #[must_use]
    pub fn bytes(&self) -> u128 {
        units(&self.0).unwrap_or(0)
    }
}

impl std::fmt::Display for Quantity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Quantity {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text).ok_or("no quantity")
    }
}

impl From<Quantity> for String {
    fn from(quantity: Quantity) -> Self {
        quantity.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases are those of the Hub, `crates/openseat-exec/src/kubernetes/quantity.rs`
    /// at 489131b37549fe6f0b7360abc048ff3f370f41a9, with some of our own.
    #[test]
    fn two_quantities_are_compared_by_their_worth() {
        for (one, other) in [
            ("1000m", "1"),
            ("1500m", "1.5"),
            ("1073741824", "1Gi"),
            ("2000000000", "2G"),
            ("1000", "1k"),
            ("1.5Gi", "1536Mi"),
            ("1e3", "1k"),
            ("0", "0"),
            ("abc", "abc"),
        ] {
            assert!(Quantity::is_same(one, other), "{one} {other}");
        }
        for (one, other) in [
            ("1Gi", "1G"),
            ("100m", "1"),
            // Both are one whole unit, rounded up.
            ("999m", "1"),
            ("1500m", "2"),
            ("abc", "abd"),
            ("1", ""),
        ] {
            assert!(!Quantity::is_same(one, other), "{one} {other}");
        }
        // Too long to be counted, and no reason to fall over.
        let long = format!("0.{}1", "0".repeat(60));
        assert!(!Quantity::is_same(&long, "0"));
        assert!(Quantity::is_same(&long, &long));
    }

    #[test]
    fn a_quantity_is_read_as_the_cluster_reads_it() {
        for (text, bytes) in [
            ("10Gi", 10 << 30),
            ("10G", 10_000_000_000),
            ("1.5Gi", 3 << 29),
            ("1e3", 1000),
            ("1E3", 1000),
            ("1E", 1_000_000_000_000_000_000),
            ("1500m", 2),
            ("0.1", 1),
            ("5", 5),
            (".5Ki", 512),
        ] {
            let quantity = Quantity::parse(text).unwrap_or_else(|| panic!("{text}"));
            assert_eq!(quantity.bytes(), bytes, "{text}");
            assert_eq!(quantity.as_str(), text);
        }
        for bad in [
            "",
            "0",
            "0Gi",
            "Gi",
            "10GiB",
            "10 Gi",
            "-1Gi",
            "+1Gi",
            "1.2.3",
            "ten",
            "1e",
            "1e99",
            "1Gi ",
            "10gi",
            "9999999999999999999",
            ".",
        ] {
            assert_eq!(Quantity::parse(bad), None, "{bad:?}");
        }
    }
}
