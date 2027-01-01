//! What a session uses of its host, as every surface shows it (OPS-01). It is
//! something that was read, with its source and its time, and never a guess.

use crate::id::SessionId;
use crate::time::Timestamp;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::time::Duration;

/// A reading that is older says nothing about now.
pub const STALE_AFTER: Duration = Duration::from_secs(120);

/// A number that was read, or the word `unknown`. It is never zero for
/// something that nobody read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reading(pub Option<u64>);

impl Serialize for Reading {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Some(number) => to.serialize_u64(number),
            None => to.serialize_str("unknown"),
        }
    }
}

impl<'de> Deserialize<'de> for Reading {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        match Value::deserialize(from)? {
            Value::String(word) if word == "unknown" => Ok(Self(None)),
            Value::Number(number) if number.is_u64() => Ok(Self(number.as_u64())),
            _ => Err(D::Error::custom("a number or the word unknown is wanted")),
        }
    }
}

/// Why something is unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unread {
    /// The session does not run.
    NotRunning,
    /// The backend, which is named, does not give one of the numbers, or
    /// none at all.
    NoReadback,
    /// Nothing was read yet, or the last try found nothing.
    NotSampled,
    /// The last sample is too old.
    Stale,
}

/// What one session uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUse {
    /// Processors, in thousandths of one, over the time between two samples.
    pub cpu: Reading,
    /// Memory, in bytes.
    pub memory: Reading,
    /// Processes and threads.
    pub processes: Reading,
    /// The backend that was read.
    pub source_backend: String,
    /// When it was read.
    pub sampled_at: Option<Timestamp>,
    /// The sample is older than [`STALE_AFTER`].
    pub stale: bool,
    /// Why something is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Unread>,
}

impl ResourceUse {
    /// Nothing is known.
    #[must_use]
    pub const fn unknown(backend: String, reason: Unread) -> Self {
        Self {
            cpu: Reading(None),
            memory: Reading(None),
            processes: Reading(None),
            source_backend: backend,
            sampled_at: None,
            stale: false,
            reason: Some(reason),
        }
    }
}

/// What the running sessions of one person use together. A number stands here
/// only where every one of them gave it, so a part is never shown as the
/// whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseSummary {
    /// The sum of [`ResourceUse::cpu`].
    pub cpu: Reading,
    /// The sum of [`ResourceUse::memory`].
    pub memory: Reading,
    /// The sum of [`ResourceUse::processes`].
    pub processes: Reading,
    /// How many sessions run.
    pub running: u32,
    /// The backends that were read.
    pub source_backends: Vec<String>,
    /// The time of the oldest sample in the sums.
    pub sampled_at: Option<Timestamp>,
    /// Whether one of the samples is stale.
    pub stale: bool,
    /// Why something is unknown, where no session runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Unread>,
    /// The running sessions that did not give every number.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<UnreadSession>,
}

/// A session that is missing in a sum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadSession {
    /// The session.
    pub session: SessionId,
    /// Its backend.
    pub source_backend: String,
    /// Why.
    pub reason: Unread,
}

impl UseSummary {
    /// Adds up the running sessions of a person.
    #[must_use]
    pub fn of(sessions: &[(SessionId, ResourceUse)]) -> Self {
        // `None` as soon as one is missing, and with no session at all.
        let sum = |of: fn(&ResourceUse) -> Reading| {
            let all: Option<Vec<u64>> = sessions.iter().map(|(_, u)| of(u).0).collect();
            Reading(
                all.filter(|all| !all.is_empty())
                    .map(|all| all.into_iter().fold(0, u64::saturating_add)),
            )
        };
        let mut backends: Vec<_> = sessions.iter().map(|(_, u)| &u.source_backend).collect();
        backends.sort();
        backends.dedup();
        Self {
            cpu: sum(|u| u.cpu),
            memory: sum(|u| u.memory),
            processes: sum(|u| u.processes),
            running: u32::try_from(sessions.len()).unwrap_or(u32::MAX),
            source_backends: backends.into_iter().cloned().collect(),
            sampled_at: sessions.iter().filter_map(|(_, u)| u.sampled_at).min(),
            stale: sessions.iter().any(|(_, u)| u.stale),
            reason: sessions.is_empty().then_some(Unread::NotRunning),
            unread: sessions
                .iter()
                .filter_map(|(id, u)| {
                    Some(UnreadSession {
                        session: *id,
                        source_backend: u.source_backend.clone(),
                        reason: u.reason?,
                    })
                })
                .collect(),
        }
    }
}

/// Processors with two digits, as `1.25`.
#[must_use]
pub fn cores(milli: u64) -> String {
    format!("{}.{:02}", milli / 1000, milli % 1000 / 10)
}

/// Bytes in the unit in which they are at least one, as `1.5 GiB`.
#[must_use]
pub fn bytes(count: u64) -> String {
    let units = [("GiB", 1_u64 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)];
    let Some((unit, scale)) = units.into_iter().find(|(_, scale)| count >= *scale) else {
        return format!("{count} B");
    };
    let tenths = u128::from(count) * 10 / u128::from(scale);
    if tenths >= 1000 {
        format!("{} {unit}", tenths / 10)
    } else {
        format!("{}.{} {unit}", tenths / 10, tenths % 10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(cpu: u64, at: i64) -> ResourceUse {
        ResourceUse {
            cpu: Reading(Some(cpu)),
            memory: Reading(Some(1 << 20)),
            processes: Reading(Some(3)),
            source_backend: "host".into(),
            sampled_at: Some(Timestamp::from_millis(at)),
            stale: false,
            reason: None,
        }
    }

    #[test]
    fn what_is_unknown_is_a_word_and_never_zero() {
        let none = ResourceUse::unknown("away".into(), Unread::NoReadback);
        let text = serde_json::to_value(&none).unwrap();
        assert_eq!(
            text,
            json!({
                "cpu": "unknown", "memory": "unknown", "processes": "unknown",
                "source_backend": "away", "sampled_at": null, "stale": false,
                "reason": "no_readback",
            })
        );
        assert_eq!(serde_json::from_value::<ResourceUse>(text).unwrap(), none);
        assert_eq!(serde_json::to_value(read(0, 1)).unwrap()["cpu"], 0);
        for wrong in [json!("none"), json!(-1), json!(null), json!(0.5)] {
            assert!(serde_json::from_value::<Reading>(wrong).is_err());
        }
    }

    #[test]
    fn a_sum_needs_every_running_session() {
        let (a, b) = (SessionId::new(), SessionId::new());
        let whole = UseSummary::of(&[(a, read(250, 9)), (b, read(500, 5))]);
        assert_eq!(whole.cpu, Reading(Some(750)));
        assert_eq!(whole.memory, Reading(Some(2 << 20)));
        assert_eq!(
            (whole.running, whole.sampled_at),
            (2, read(0, 5).sampled_at)
        );
        assert!(whole.unread.is_empty() && whole.reason.is_none());
        assert_eq!(whole.source_backends, ["host"]);

        let away = ResourceUse::unknown("away".into(), Unread::NoReadback);
        let part = UseSummary::of(&[(a, read(250, 9)), (b, away)]);
        assert_eq!(part.cpu, Reading(None));
        assert_eq!(part.running, 2);
        assert_eq!(part.unread[0].session, b);
        assert_eq!(part.unread[0].reason, Unread::NoReadback);

        // One number that is missing takes only its own sum away.
        let first = ResourceUse {
            cpu: Reading(None),
            reason: Some(Unread::NotSampled),
            ..read(0, 1)
        };
        let part = UseSummary::of(&[(a, first)]);
        assert_eq!(
            (part.cpu, part.processes),
            (Reading(None), Reading(Some(3)))
        );
        assert_eq!(part.unread.len(), 1);

        let none = UseSummary::of(&[]);
        assert_eq!(none.cpu, Reading(None));
        assert_eq!(none.reason, Some(Unread::NotRunning));
    }

    #[test]
    fn numbers_are_short_and_have_their_unit() {
        assert_eq!(cores(0), "0.00");
        assert_eq!(cores(1259), "1.25");
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(340 << 20), "340 MiB");
        assert_eq!(bytes(u64::MAX), "17179869183 GiB");
    }
}
