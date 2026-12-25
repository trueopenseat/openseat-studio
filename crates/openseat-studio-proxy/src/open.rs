//! The way of a browser to the content cookie: `begin`, the open page of the
//! Studio host and the exchange (ORIG-04, OPEN-01, OPEN-03).

use crate::host::Label;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::uri::PathAndQuery;
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// The first segment that the Studio keeps for itself on a session host.
const RESERVED: &str = ".openseat-studio";
pub(crate) const BEGIN: &str = "/.openseat-studio/begin";
pub(crate) const EXCHANGE: &str = "/.openseat-studio/exchange";

/// The longest target. Encoded it still fits in the head of a request.
const LONGEST: usize = 16 * 1024;

/// How long the state cookie and a handoff live.
pub(crate) const HANDOFF_LIFE: Duration = Duration::from_secs(600);

fn invalid(what: &str) -> Error {
    Error::new(ErrorCode::RequestInvalid, what)
}

/// Whether a path leads under the reserved segment, in whatever spelling a
/// product could read as that. Products differ in what they do with an escape
/// that is broken or no UTF-8, so such a piece stands for itself and hides
/// nothing of the rest.
pub(crate) fn is_reserved(path: &str) -> bool {
    let decoded = unescape(path);
    let mut kept: Vec<&[u8]> = Vec::new();
    for segment in decoded.split(|b| matches!(b, b'/' | b'\\')) {
        match segment {
            b"" | b"." => {}
            b".." => {
                kept.pop();
            }
            other => kept.push(other),
        }
    }
    kept.first() == Some(&RESERVED.as_bytes())
}

/// The rule for a target: a path with its query on the session host and
/// nothing else. It is checked at every step of the way.
pub fn check_target(target: &str) -> Result<()> {
    let refused = || invalid("The path to open is not a path on the session host.");
    let rest = target.strip_prefix('/').ok_or_else(refused)?;
    if rest.starts_with(['/', '\\'])
        || target.len() > LONGEST
        || !target.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
    {
        return Err(refused());
    }
    let parsed: PathAndQuery = target.parse().map_err(|_| refused())?;
    if is_reserved(parsed.path()) {
        return Err(refused());
    }
    Ok(())
}

/// Percent-encodes everything but the unreserved characters.
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The byte of a whole escape at the start of `bytes`.
fn escape(bytes: &[u8]) -> Option<u8> {
    let [b'%', high, low, ..] = bytes else {
        return None;
    };
    let digit = |b: &u8| char::from(*b).to_digit(16);
    Some((digit(high)? * 16 + digit(low)?) as u8)
}

/// Percent-decodes every whole escape and leaves the rest as it is.
fn unescape(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let whole = escape(&bytes[at..]);
        out.push(whole.unwrap_or(bytes[at]));
        at += if whole.is_some() { 3 } else { 1 };
    }
    out
}

/// Percent-decodes a text in which every escape must be whole.
fn decode(text: &str) -> Option<String> {
    let whole = |(at, _)| escape(&text.as_bytes()[at..]).is_some();
    if !text.match_indices('%').all(whole) {
        return None;
    }
    String::from_utf8(unescape(text)).ok()
}

/// Reads a query whose members have these names, each at most once. `None`
/// for any other query.
pub(crate) fn members<const N: usize>(
    query: Option<&str>,
    names: [&str; N],
) -> Option<[Option<String>; N]> {
    let mut found = [const { None }; N];
    for member in query.unwrap_or_default().split('&') {
        if member.is_empty() {
            continue;
        }
        let (name, value) = member.split_once('=')?;
        let at = names.iter().position(|n| *n == name)?;
        if found[at].replace(decode(value)?).is_some() {
            return None;
        }
    }
    Some(found)
}

fn retry(value: Option<&str>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(invalid("The member `retry` can only be 1.")),
    }
}

/// Reads the query of `begin`: the target, and whether the person tries
/// again.
pub(crate) fn begin_query(query: Option<&str>) -> Result<(String, bool)> {
    let [path, again] = members(query, ["path", "retry"])
        .ok_or_else(|| invalid("The members of the address are not valid."))?;
    let path = path.ok_or_else(|| invalid("The address names no path to open."))?;
    check_target(&path)?;
    Ok((path, retry(again.as_deref())?))
}

/// A request to the open page of the Studio host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The session host or port host to open.
    pub label: Label,
    /// Where to go on it.
    pub path: String,
    /// What names the browser. Without it the page leads to `begin`.
    pub challenge: Option<String>,
    /// The person tries again after opening did not complete.
    pub retry: bool,
}

impl Request {
    /// Reads the query of the open page. Everything that it does not know,
    /// or that stands twice, is `request.invalid`.
    pub fn parse(query: Option<&str>) -> Result<Self> {
        let [host, path, challenge, again] = members(query, ["host", "path", "challenge", "retry"])
            .ok_or_else(|| invalid("The members of the address are not valid."))?;
        let label = host
            .and_then(|h| Label::parse(&h))
            .ok_or_else(|| invalid("The address names no session host."))?;
        let path = path.ok_or_else(|| invalid("The address names no path to open."))?;
        check_target(&path)?;
        let retry = retry(again.as_deref())?;
        if challenge
            .as_deref()
            .is_some_and(|c| retry || bytes_of(c).is_none())
        {
            return Err(invalid("The address has a challenge that is not valid."));
        }
        Ok(Self {
            label,
            path,
            challenge,
            retry,
        })
    }
}

/// The query of `begin`.
pub(crate) fn begin_path(target: &str, retry: bool) -> String {
    let again = if retry { "&retry=1" } else { "" };
    format!("{BEGIN}?path={}{again}", encode(target))
}

/// The path of the open page.
pub(crate) fn open_path(label: &Label, target: &str, more: Option<(&str, &str)>) -> String {
    let more = more.map_or_else(String::new, |(name, value)| format!("&{name}={value}"));
    format!("/open?host={label}&path={}{more}", encode(target))
}

/// The 32 bytes behind a state cookie or a challenge that is well formed.
pub(crate) fn bytes_of(text: &str) -> Option<[u8; 32]> {
    if text.len() != 43 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

/// What the Studio host learns of a state cookie.
pub(crate) fn challenge_of(state: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(state))
}

/// How many exchanges for one browser and target may come to nothing.
const MOST: usize = 3;
const WINDOW: Duration = Duration::from_secs(300);
/// Targets that are remembered at once.
const TARGETS: usize = 10_000;
/// Exchanges that are remembered for one target, whichever browsers they
/// were for.
const EACH: usize = 4 * MOST;

/// The exchanges after which no request to the target was admitted yet
/// (OPEN-03). They stand in memory: after a restart a loop is counted from
/// its beginning, which ends it as well.
///
/// A target can be 16 KiB long and is the choice of whoever opens it, so only
/// its hash is kept.
#[derive(Debug, Default)]
pub(crate) struct Completions(Mutex<HashMap<Key, Vec<(Key, Timestamp)>>>);

type Key = [u8; 32];

/// A label has no `/` and a target begins with one, so no two pairs are the
/// same text.
fn key(label: &Label, target: &str) -> Key {
    Sha256::digest(format!("{label}{target}")).into()
}

fn hash(challenge: &str) -> Key {
    Sha256::digest(challenge).into()
}

impl Completions {
    /// An exchange succeeded or was sent back to `begin`.
    pub(crate) fn note(&self, label: &Label, target: &str, challenge: &str, now: Timestamp) {
        let mut targets = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        targets.retain(|_, times| {
            times.retain(|(_, at)| now.since(*at) < WINDOW);
            !times.is_empty()
        });
        let key = key(label, target);
        if targets.len() >= TARGETS && !targets.contains_key(&key) {
            // The target that was quiet the longest goes. To count no new one
            // would let many targets of one person switch the guard off for
            // everybody.
            let quiet = targets
                .iter()
                .min_by_key(|(_, times)| times.last().map(|(_, at)| at.millis()))
                .map(|(key, _)| *key);
            quiet.map(|key| targets.remove(&key));
        }
        let times = targets.entry(key).or_default();
        if times.len() >= EACH {
            times.remove(0);
        }
        times.push((hash(challenge), now));
    }

    /// A request to the target was admitted, so opening it works.
    pub(crate) fn admitted(&self, label: &Label, target: &str) {
        let mut targets = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !targets.is_empty() {
            targets.remove(&key(label, target));
        }
    }

    /// Whether another handoff would only go round again.
    pub(crate) fn loops(
        &self,
        label: &Label,
        target: &str,
        challenge: &str,
        now: Timestamp,
    ) -> bool {
        let who_asks = hash(challenge);
        let targets = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        targets.get(&key(label, target)).is_some_and(|times| {
            times
                .iter()
                .filter(|(who, at)| *who == who_asks && now.since(*at) < WINDOW)
                .count()
                >= MOST
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LABEL: &str = "abcdefghijklmnop";

    #[test]
    fn a_target_is_a_path_on_the_same_host() {
        for good in [
            "/",
            "/lab?x=1&y=/a//b",
            "/a%20b/%2e",
            "/?next=https://evil.net",
            "/.openseat",
        ] {
            assert!(check_target(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "lab",
            "//evil.net",
            "/\\evil.net",
            "https://evil.net/",
            "javascript:alert(1)",
            "/a\nb",
            "/a\u{7f}",
            "/a b",
            "/\u{e9}",
            "/a#b",
            "/.openseat-studio",
            "/.openseat-studio/begin?path=/",
            "/%2eopenseat-studio/begin",
            "/%2Fopen/../.openseat-studio/x",
            "/a/../.openseat-studio/begin",
            "/./.openseat-studio/",
            "/%2eopenseat-studio/%FF",
            "/%2eopenseat-studio/%zz",
            "/%zz/../%2eopenseat-studio/x%",
            &format!("/{}", "a".repeat(LONGEST)),
        ] {
            let error = check_target(bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::RequestInvalid, "{bad:?}");
        }
    }

    #[test]
    fn addresses_read_back() {
        let label = Label::parse(&format!("{LABEL}-p8080")).unwrap();
        let target = "/lab/tree/a%20b?x=1&y=+2%26";
        let challenge = challenge_of(&[7; 32]);
        let made = open_path(&label, target, Some(("challenge", &challenge)));
        let (path, query) = made.split_once('?').unwrap();
        assert_eq!(path, "/open");
        let read = Request::parse(Some(query)).unwrap();
        assert_eq!((read.label, read.path.as_str()), (label, target));
        assert_eq!((read.challenge, read.retry), (Some(challenge), false));
        let made = begin_path(target, true);
        let query = made.strip_prefix("/.openseat-studio/begin?").unwrap();
        assert_eq!(begin_query(Some(query)).unwrap(), (target.to_owned(), true));
    }

    #[test]
    fn a_query_with_anything_else_is_refused() {
        let c = challenge_of(&[7; 32]);
        for bad in [
            String::new(),
            format!("host={LABEL}"),
            "path=%2F".to_owned(),
            format!("host={LABEL}&path=%2F&path=%2F"),
            format!("host={LABEL}&path=%2F&next=x"),
            format!("host={LABEL}.evil.net&path=%2F"),
            format!("host={LABEL}-html&path=%2F"),
            format!("host={LABEL}&path=%2F%2Fevil.net"),
            format!("host={LABEL}&path=%2"),
            format!("host={LABEL}&path=%2F%FF"),
            format!("host={LABEL}&path=%2F&retry=2"),
            format!("host={LABEL}&path=%2F&challenge=short"),
            format!("host={LABEL}&path=%2F&challenge="),
            format!("host={LABEL}&path=%2F&retry=1&challenge={c}"),
        ] {
            let error = Request::parse(Some(&bad)).unwrap_err();
            assert_eq!(error.code, ErrorCode::RequestInvalid, "{bad}");
        }
        for bad in ["", "path=", "path=%2F&host=x", "retry=1"] {
            assert!(begin_query(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_state_value_has_one_spelling() {
        let state = URL_SAFE_NO_PAD.encode([255u8; 32]);
        assert_eq!(bytes_of(&state), Some([255; 32]));
        // The last character holds two bits that must be zero.
        let other = format!("{}9", &state[..42]);
        for bad in [&other, &state[..42], &format!("{state}="), ""] {
            assert_eq!(bytes_of(bad), None, "{bad}");
        }
    }

    /// AT-PRXY-03-11, the count.
    #[test]
    fn three_exchanges_without_an_admitted_request_are_a_loop() {
        let now = Timestamp::from_millis(1_000_000);
        let seen = Completions::default();
        let label = Label::parse(LABEL).unwrap();
        let loops = |at| seen.loops(&label, "/a", "me", at);
        for _ in 0..3 {
            assert!(!loops(now));
            seen.note(&label, "/a", "me", now);
        }
        assert!(loops(now));
        assert!(!seen.loops(&label, "/b", "me", now));
        assert!(!seen.loops(&label, "/a", "you", now));
        assert!(!loops(now.plus(WINDOW)));
        seen.admitted(&label, "/a");
        assert!(!loops(now));
    }

    /// What anybody can make the count remember has a bound, in number, in
    /// size and in time.
    #[test]
    fn the_count_of_the_exchanges_stays_small() {
        let start = Timestamp::from_millis(1_000_000);
        let seen = Completions::default();
        let label = Label::parse(LABEL).unwrap();
        for i in 0..100 {
            seen.note(&label, "/a", &format!("browser {i}"), start);
        }
        let held = |seen: &Completions| seen.0.lock().unwrap().values().map(Vec::len).sum();
        let count: usize = held(&seen);
        assert_eq!(count, EACH);
        // Full, with targets of this moment only: a loop is still found.
        let next = start.plus(Duration::from_secs(1));
        {
            let mut targets = seen.0.lock().unwrap();
            for i in targets.len()..TARGETS {
                targets.insert(key(&label, &format!("/{i}")), vec![([0; 32], next)]);
            }
        }
        for _ in 0..3 {
            assert!(!seen.loops(&label, "/new", "me", next));
            seen.note(&label, "/new", "me", next);
        }
        assert!(seen.loops(&label, "/new", "me", next));
        assert_eq!(seen.0.lock().unwrap().len(), TARGETS);
        // What is old goes with the next one that comes.
        seen.note(&label, "/late", "me", next.plus(WINDOW));
        let count: usize = held(&seen);
        assert_eq!(count, 1);
    }
}
