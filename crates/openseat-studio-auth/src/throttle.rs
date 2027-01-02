//! What slows guessing down (SIGN-11): the counters of the store, the
//! address that is counted, and the cap on the events of refusals.

use crate::{Auth, Origin};
use openseat_studio_store::model::{Counter, ThrottleKind, ThrottleRule};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::secret::SecretHash;
use openseat_studio_types::time::Timestamp;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

/// How long the failures of an address and of a person count, in seconds.
const WINDOW: u64 = 600;
/// The wrong user codes that a person may type in a window.
const WRONG_CODES: u32 = 5;
/// The refusals of an address in a minute that get an event of their own.
const EVENTS_A_MINUTE: u32 = 10;

/// Whether the text can be the name of a local user.
pub(crate) fn is_user_name(text: &str) -> bool {
    text.len() <= 64
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && text
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// The address that is counted. One subscriber holds a whole /64 of IPv6 and
/// could change the address at will, so all of it is one.
pub(crate) fn counted(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let mut parts = v6.segments();
            parts[4..].fill(0);
            format!("{}/64", std::net::Ipv6Addr::from(parts))
        }
    }
}

/// Whose refusals are counted together.
#[derive(Clone, Copy)]
pub(crate) enum Scope<'a> {
    /// Those of one reason from one address.
    Sender { address: &'a str, reason: &'a str },
    /// All of the header method. Their address is that of the proxy, which
    /// all people share.
    Header,
}

/// The refusals of one scope in the minute that runs.
struct Minute {
    began: Timestamp,
    written: u32,
    suppressed: u32,
    /// The reason of the suppressed ones, where they have one in common.
    reason: Option<String>,
}

/// The kind and the outcome of the events, with the address and the reason of
/// a scope.
type Key = (AuditKind, Outcome, Option<(String, String)>);

/// The refusals of the running minute.
#[derive(Default)]
pub(crate) struct Refusals(Mutex<HashMap<Key, Minute>>);

impl Refusals {
    /// Whether this refusal still gets an event of its own.
    fn admit(&self, event: &NewAuditEvent, scope: Scope<'_>, now: Timestamp) -> bool {
        let mut minutes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let sender = match scope {
            Scope::Sender { address, reason } => Some((address.to_owned(), reason.to_owned())),
            Scope::Header => None,
        };
        let minute = minutes
            .entry((event.kind, event.outcome, sender))
            .or_insert(Minute {
                began: now,
                written: 0,
                suppressed: 0,
                reason: None,
            });
        if minute.written < EVENTS_A_MINUTE {
            minute.written += 1;
            return true;
        }
        if minute.suppressed == 0 {
            minute.reason.clone_from(&event.reason);
        } else if minute.reason != event.reason {
            minute.reason = None;
        }
        minute.suppressed += 1;
        false
    }

    /// Takes the minutes that are over, with the summaries that they need.
    fn over(&self, now: Timestamp) -> Vec<NewAuditEvent> {
        let mut events = Vec::new();
        let mut minutes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        minutes.retain(|(kind, outcome, sender), minute| {
            // A clock that was set back ends the minute too.
            if (0..60).contains(&(now.seconds() - minute.began.seconds())) {
                return true;
            }
            if minute.suppressed > 0 {
                let mut event = NewAuditEvent::new(*kind, Actor::ANONYMOUS, *outcome)
                    .with("suppressed", minute.suppressed);
                event.reason = minute.reason.take();
                event.source_addr = sender.as_ref().map(|(address, _)| address.clone());
                events.push(event);
            }
            false
        });
        events
    }
}

/// Warnings that a sender can cause at will: one line in a minute, with how
/// many it stands for.
#[derive(Default)]
pub(crate) struct Warnings(Mutex<HashMap<&'static str, (Timestamp, u64)>>);

impl Warnings {
    pub(crate) fn count(&self, reason: &'static str, now: Timestamp) {
        let mut kinds = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (told, count) = kinds
            .entry(reason)
            .or_insert((Timestamp::from_millis(i64::MIN / 2), 0));
        *count += 1;
        if !(0..60).contains(&(now.seconds() - told.seconds())) {
            tracing::warn!(
                count = *count,
                reason,
                "requests were not taken as they came"
            );
            (*told, *count) = (now, 0);
        }
    }
}

impl Auth {
    /// The counters of a sign-in with a password. A user of the Studio and an
    /// account of the host can have one name and be two people, so a success
    /// of the one must not clear what was guessed about the other.
    pub(crate) fn password_counters(
        &self,
        method: SignInMethod,
        name: &str,
        origin: Origin,
    ) -> Vec<Counter> {
        vec![
            self.pair_counter(method, name, origin),
            self.address_counter(origin),
        ]
    }

    /// The counter of one name from one address.
    pub(crate) fn pair_counter(&self, method: SignInMethod, name: &str, origin: Origin) -> Counter {
        let address = counted(origin.address);
        let name = if is_user_name(name) {
            name.to_owned()
        } else {
            // A long value that a sender chose is never kept.
            format!("sha256:{}", SecretHash::of(name).to_hex())
        };
        let subject = match method {
            SignInMethod::Local => format!("{name} {address}"),
            other => format!("{} {name} {address}", other.as_str()),
        };
        Counter {
            kind: ThrottleKind::Pair,
            subject,
            rule: ThrottleRule::Delay {
                free: self.config.auth.throttle_free_failures,
                max_delay: self.max_delay(),
                window: None,
            },
        }
    }

    /// Lets somebody else judge a password, and keeps the counters. `judge` is
    /// not begun during a delay. Only a wrong password counts, and a right
    /// one clears what was counted for the name.
    pub(crate) async fn count_password<T>(
        &self,
        method: SignInMethod,
        name: &str,
        origin: Origin,
        judge: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let now = self.clock.now();
        let counters = self.password_counters(method, name, origin);
        self.count_attempt(counters, now, judge).await
    }

    /// The same with these counters, for an attempt that came at `now`.
    pub(crate) async fn count_attempt<T>(
        &self,
        counters: Vec<Counter>,
        now: Timestamp,
        judge: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        self.reserve(&counters, now).await?;
        let result = judge.await;
        if !matches!(&result, Err(e) if e.code == ErrorCode::AuthInvalidCredentials) {
            self.store.undo_attempt(counters.clone(), now).await?;
        }
        if result.is_ok()
            && let Some(pair) = counters.into_iter().find(|c| c.kind == ThrottleKind::Pair)
        {
            self.store.clear_failures(pair.kind, pair.subject).await?;
        }
        result
    }

    fn max_delay(&self) -> u64 {
        self.config.auth.throttle_max_delay.std().as_secs().max(1)
    }

    pub(crate) fn address_counter(&self, origin: Origin) -> Counter {
        Counter {
            kind: ThrottleKind::Address,
            subject: counted(origin.address),
            rule: ThrottleRule::Delay {
                free: self.config.auth.throttle_address_failures,
                max_delay: self.max_delay(),
                window: Some(WINDOW),
            },
        }
    }

    /// The counter of the wrong user codes of a person.
    pub(crate) fn code_counter(user: UserId) -> Counter {
        Counter {
            kind: ThrottleKind::UserCode,
            subject: user.to_string(),
            rule: ThrottleRule::Cap {
                most: WRONG_CODES,
                window: WINDOW,
            },
        }
    }

    /// Counts an attempt before it is judged, or says how long to wait.
    pub(crate) async fn reserve(&self, counters: &[Counter], now: Timestamp) -> Result<()> {
        match self.store.reserve_attempt(counters.to_vec(), now).await? {
            None => Ok(()),
            Some(seconds) => Err(Error::of(ErrorCode::AuthRateLimited).retry_after(seconds.max(1))),
        }
    }

    /// Writes the event of a refusal. Those that cost the sender nothing are
    /// capped, so that a flood of attempts cannot fill the log: a refusal by a
    /// delay, one of a value that was not looked at, one of a sign-in that
    /// nobody began, and one that the provider did not confirm. So are the failures, which no counter bounds: while the
    /// broker or the provider is away, each attempt is one.
    pub(crate) async fn record_refusal(&self, event: NewAuditEvent, origin: Origin) -> Result<()> {
        const CAPPED: [ErrorCode; 4] = [
            ErrorCode::AuthRateLimited,
            ErrorCode::RequestInvalid,
            ErrorCode::AuthFlowInvalid,
            ErrorCode::AuthReauthRequired,
        ];
        let address = counted(origin.address);
        let reason = event.reason.clone().unwrap_or_default();
        let scope = Scope::Sender {
            address: &address,
            reason: &reason,
        };
        let scope = (event.outcome == Outcome::Failed
            || CAPPED.iter().any(|c| c.as_str() == reason))
        .then_some(scope);
        self.record_within(event, scope).await
    }

    /// Writes the event of a refusal, within the cap of `scope` where there
    /// is one, and the summaries that are due.
    pub(crate) async fn record_within(
        &self,
        event: NewAuditEvent,
        scope: Option<Scope<'_>>,
    ) -> Result<()> {
        let now = self.clock.now();
        let mut events = self.refusals.over(now);
        if scope.is_none_or(|scope| self.refusals.admit(&event, scope, now)) {
            events.push(event);
        }
        if events.is_empty() {
            return Ok(());
        }
        self.store.record(events, now).await
    }

    /// Writes the summaries of the refusals that got no event of their own.
    /// The server calls it a few times in a minute, and once at its end.
    pub async fn write_summaries(&self) -> Result<()> {
        let now = self.clock.now();
        let events = self.refusals.over(now);
        if events.is_empty() {
            return Ok(());
        }
        self.store.record(events, now).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_counted_by_its_subscriber() {
        for (address, expected) in [
            ("198.51.100.7", "198.51.100.7"),
            ("::ffff:198.51.100.7", "198.51.100.7"),
            ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
            ("2001:db8:1:2:ffff::9", "2001:db8:1:2::/64"),
            ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
        ] {
            assert_eq!(counted(address.parse().unwrap()), expected);
        }
    }

    #[test]
    fn a_user_name_follows_its_rule() {
        for good in ["a", "ana", "a.b_c-9", &"a".repeat(64)] {
            assert!(is_user_name(good), "{good}");
        }
        for bad in ["", "Ana", "9a", ".a", "a b", "a\n", "é", &"a".repeat(65)] {
            assert!(!is_user_name(bad), "{bad:?}");
        }
    }
}
