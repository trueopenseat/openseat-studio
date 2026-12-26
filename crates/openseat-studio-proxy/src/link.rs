//! Public links (part 46): what a visitor gets from the Studio itself, the
//! limits on their requests, and the cap of the events about their refusals.

use crate::limit::source_of;
use http::HeaderMap;
use http::header::{CACHE_CONTROL, HeaderName, HeaderValue, REFERRER_POLICY, SET_COOKIE};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::PortGrantId;
use openseat_studio_types::names::LINK_COOKIE;
use openseat_studio_types::{Handle, Timestamp};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

const ROBOTS: HeaderName = HeaderName::from_static("x-robots-tag");
const CLEAR_SITE_DATA: HeaderName = HeaderName::from_static("clear-site-data");
/// How many live cookies one link has at most. Each is a row and an event, and
/// whoever has the link can be as many visitors as they like (DL-380).
pub(crate) const VISITORS: u32 = 10_000;
const MINUTE: Duration = Duration::from_secs(60);

/// What the page says that stands before the first visit of a public link.
/// The server writes it, because the proxy writes no page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkWarning {
    /// The name of the owner as the Studio shows it.
    pub owner: String,
    /// The type of the session.
    pub session_type: String,
    /// The handle of the session, which the address shows too.
    pub handle: Handle,
    /// The shared port.
    pub port: u16,
    /// When the link ends.
    pub expires_at: Timestamp,
}

impl LinkWarning {
    /// Sets the fields that the page needs. Nothing that the shared program
    /// left in the browser outlives it.
    pub fn seal(headers: &mut HeaderMap) {
        own_answer(headers);
        clear_storage(headers);
    }
}

/// A refusal on a session host or a port host. The server shows it as a page
/// or as a problem document.
#[derive(Clone, Debug)]
pub struct Refused {
    /// Why.
    pub error: Error,
    /// It answers a request by a public link.
    pub link: bool,
    /// Where the person can open the port with their own account. It is set
    /// where the browser held an old cookie of a link, which goes with this
    /// answer.
    pub own_account: Option<String>,
}

impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        Self {
            error,
            link: false,
            own_account: None,
        }
    }
}

impl Refused {
    /// Sets the fields of an answer to a visitor of a public link.
    pub fn seal(&self, headers: &mut HeaderMap) {
        if self.link {
            own_answer(headers);
        }
        if self.own_account.is_some() {
            let cookie =
                format!("{LINK_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax");
            let cookie = HeaderValue::from_str(&cookie).expect("a cookie of ours is ASCII");
            headers.append(SET_COOKIE, cookie);
        }
    }
}

/// The fields of every answer that the Studio itself gives to a visitor. With
/// `no-referrer` the form of the warning page would lose its origin.
pub(crate) fn own_answer(headers: &mut HeaderMap) {
    headers.insert(ROBOTS, HeaderValue::from_static("noindex"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("strict-origin"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

pub(crate) fn clear_storage(headers: &mut HeaderMap) {
    headers.insert(CLEAR_SITE_DATA, HeaderValue::from_static("\"storage\""));
}

/// The fields of an answer of the shared program, whatever it said itself.
pub(crate) fn proxied_answer(headers: &mut HeaderMap) {
    headers.insert(ROBOTS, HeaderValue::from_static("noindex"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
}

/// The keys that one window remembers. Past it a new key is refused.
const KEYS: usize = 100_000;

/// Counts requests in fixed windows of a minute.
#[derive(Debug)]
struct Window<K> {
    minute: i64,
    counts: HashMap<K, u32>,
}

impl<K: Eq + Hash> Window<K> {
    fn new() -> Self {
        Self {
            minute: 0,
            counts: HashMap::new(),
        }
    }

    fn admits(&mut self, key: K, most: u32, minute: i64) -> bool {
        // A clock that is set back begins a window too.
        if self.minute != minute {
            self.minute = minute;
            self.counts = HashMap::new();
        }
        if self.counts.len() >= KEYS && !self.counts.contains_key(&key) {
            return false;
        }
        let count = self.counts.entry(key).or_default();
        *count = count.saturating_add(1);
        *count <= most
    }
}

/// The limits of LINK-03. They live in memory and begin anew with the
/// program.
#[derive(Debug)]
pub(crate) struct Limits {
    sources: Mutex<Window<IpAddr>>,
    links: Mutex<Window<PortGrantId>>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            sources: Mutex::new(Window::new()),
            links: Mutex::new(Window::new()),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Limits {
    pub(crate) fn source(&self, from: IpAddr, most: u32, now: Timestamp) -> Result<(), Error> {
        count(&self.sources, source_of(from), most, now)
    }

    pub(crate) fn link(&self, link: PortGrantId, most: u32, now: Timestamp) -> Result<(), Error> {
        count(&self.links, link, most, now)
    }
}

fn count<K: Eq + Hash>(
    window: &Mutex<Window<K>>,
    key: K,
    most: u32,
    now: Timestamp,
) -> Result<(), Error> {
    const LENGTH: i64 = 60_000;
    let now = now.millis();
    if lock(window).admits(key, most, now.div_euclid(LENGTH)) {
        return Ok(());
    }
    let left = LENGTH - now.rem_euclid(LENGTH);
    let seconds = u64::try_from(left).unwrap_or_default().div_ceil(1000);
    Err(Error::of(ErrorCode::SharingLinkRateLimited).retry_after(seconds))
}

/// The refusals of links that are written for one source in a minute.
const MOST_EVENTS: u32 = 10;
/// The sources that are told apart. The refusals of the rest are only
/// counted, under one name.
const SOURCES: usize = 10_000;

type Key = (IpAddr, AuditKind);

#[derive(Debug)]
struct Minute {
    began: Timestamp,
    written: u32,
    suppressed: u64,
}

/// The cap of the events about refused visitors (SHAR-06). The answer never
/// depends on it.
#[derive(Debug, Default)]
pub(crate) struct Refusals(Mutex<HashMap<Key, Minute>>);

/// What to do with the event of one refusal.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Note {
    Write,
    /// The first of this minute that is only counted. The count is due after
    /// this time.
    CountDueIn(Duration),
    Counted,
}

impl Refusals {
    pub(crate) fn note(&self, from: IpAddr, kind: AuditKind, now: Timestamp) -> Note {
        let mut sources = lock(&self.0);
        let mut key = (source_of(from), kind);
        let mut most = MOST_EVENTS;
        if sources.len() >= SOURCES && !sources.contains_key(&key) {
            sources.retain(|_, minute| minute.suppressed > 0 || !minute.is_over(now));
            if sources.len() >= SOURCES {
                key.0 = Ipv4Addr::UNSPECIFIED.into();
                most = 0;
            }
        }
        let minute = sources.entry(key).or_insert(Minute {
            began: now,
            written: 0,
            suppressed: 0,
        });
        // One with a count stays until the count is taken.
        if minute.suppressed == 0 && minute.is_over(now) {
            minute.began = now;
            minute.written = 0;
        }
        if minute.written < most {
            minute.written += 1;
            return Note::Write;
        }
        minute.suppressed += 1;
        if minute.suppressed > 1 {
            return Note::Counted;
        }
        Note::CountDueIn(MINUTE.saturating_sub(now.since(minute.began)))
    }

    /// The events that count what was not written, for the minutes that have
    /// passed, or for all of them at the end of the program.
    pub(crate) fn counts(&self, now: Timestamp, all: bool) -> Vec<NewAuditEvent> {
        lock(&self.0)
            .extract_if(|_, minute| minute.suppressed > 0 && (all || minute.is_over(now)))
            .map(|((_, kind), minute)| {
                NewAuditEvent::new(kind, Actor::ANONYMOUS, Outcome::Denied)
                    .with("audience", "public_link")
                    .with("suppressed", minute.suppressed)
            })
            .collect()
    }
}

impl Minute {
    /// A clock that was set back ends a minute too.
    fn is_over(&self, now: Timestamp) -> bool {
        now < self.began || now.since(self.began) >= MINUTE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: Timestamp = Timestamp::from_millis(1_800_000_030_000);

    fn at(seconds: u64) -> Timestamp {
        START.plus(Duration::from_secs(seconds))
    }

    fn from(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// AT-PORT-05-7.
    #[test]
    fn a_window_is_one_minute_of_the_clock() {
        let limits = Limits::default();
        let one = from("203.0.113.9");
        for _ in 0..3 {
            limits.source(one, 3, START).unwrap();
        }
        let error = limits.source(one, 3, at(10)).unwrap_err();
        assert_eq!(error.code, ErrorCode::SharingLinkRateLimited);
        assert_eq!(error.retry_after, Some(20));
        limits.source(from("203.0.113.10"), 3, at(10)).unwrap();
        assert!(limits.source(one, 3, at(29)).is_err());
        limits.source(one, 3, at(30)).unwrap();
        // The addresses of one subscriber are one source.
        for i in 1..=3 {
            let address = from(&format!("2001:db8:1:2::{i}"));
            limits.source(address, 3, START).unwrap();
        }
        let last = limits.source(from("2001:db8:1:2:9::"), 3, START);
        assert!(last.is_err());

        let (a, b) = (PortGrantId::new(), PortGrantId::new());
        limits.link(a, 1, START).unwrap();
        assert!(limits.link(a, 1, START).is_err());
        limits.link(b, 1, START).unwrap();
    }

    #[test]
    fn the_memory_of_a_window_is_bounded() {
        let mut window = Window::new();
        for key in 0..KEYS {
            assert!(window.admits(key, 5, 1));
        }
        assert!(!window.admits(KEYS, 5, 1));
        assert!(window.admits(0, 5, 1));
        assert!(window.admits(KEYS, 5, 2));
    }

    /// AT-PORT-08-3.
    #[test]
    fn a_source_writes_ten_refusals_a_minute_and_a_count() {
        const KIND: AuditKind = AuditKind::PortAdmissionRefused;
        let refusals = Refusals::default();
        let (one, other) = (from("203.0.113.9"), from("203.0.113.10"));
        for _ in 0..10 {
            assert_eq!(refusals.note(one, KIND, START), Note::Write);
        }
        let due = Note::CountDueIn(Duration::from_secs(40));
        assert_eq!(refusals.note(one, KIND, at(20)), due);
        assert_eq!(refusals.note(one, KIND, at(21)), Note::Counted);
        // Another source and another kind have a minute of their own.
        assert_eq!(refusals.note(other, KIND, START), Note::Write);
        let exchanged = AuditKind::PublicLinkExchanged;
        assert_eq!(refusals.note(one, exchanged, START), Note::Write);
        assert!(refusals.counts(at(59), false).is_empty());
        let counts = refusals.counts(at(60), false);
        assert_eq!(counts.len(), 1);
        assert_eq!((counts[0].kind, &counts[0].subject), (KIND, &None));
        assert_eq!(counts[0].detail["suppressed"], 2);
        assert!(refusals.counts(at(61), true).is_empty());
        assert_eq!(refusals.note(one, KIND, at(61)), Note::Write);
        // A minute without a count begins anew too.
        for _ in 0..10 {
            assert_eq!(refusals.note(other, KIND, at(90)), Note::Write);
        }
    }

    #[test]
    fn sources_past_the_memory_are_only_counted() {
        let refusals = Refusals::default();
        let kind = AuditKind::PortAdmissionRefused;
        for i in 0..SOURCES as u32 {
            refusals.note(IpAddr::V4(i.wrapping_add(1).into()), kind, START);
        }
        let new = from("250.0.0.1");
        assert!(matches!(
            refusals.note(new, kind, START),
            Note::CountDueIn(_)
        ));
        assert_eq!(refusals.note(new, kind, START), Note::Counted);
        assert_eq!(refusals.counts(START, true).len(), 1);
        assert_eq!(refusals.note(new, kind, at(60)), Note::Write);
    }
}
