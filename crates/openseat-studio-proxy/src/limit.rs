//! The bound on refusals of one source (REQP-05). It counts refusals only,
//! so whoever opens their own sessions never meets it.

use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

const MOST: usize = 30;
const WINDOW: Duration = Duration::from_secs(60);
/// Sources that are remembered at once. Past it a new source is limited at
/// its first refusal, which costs nobody a session of their own.
const SOURCES: usize = 10_000;

/// The refusals of the last minute, by source.
#[derive(Debug, Default)]
pub(crate) struct Refusals(Mutex<HashMap<IpAddr, VecDeque<Timestamp>>>);

/// One subscriber has a whole /64, so an IPv6 address counts as its network.
pub(crate) fn source_of(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => {
            let bits = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(bits))
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Refusals {
    /// Counts a refusal and gives its error.
    pub(crate) fn refuse(&self, address: IpAddr, now: Timestamp) -> Error {
        // `since` is zero for a time that lies ahead, after the clock was set
        // back; such an entry stays until the clock has passed it.
        let old = |at: &Timestamp| now.since(*at) >= WINDOW;
        let mut sources = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = source_of(address);
        if sources.len() >= SOURCES && !sources.contains_key(&key) {
            sources.retain(|_, times| times.back().is_some_and(|at| !old(at)));
            if sources.len() >= SOURCES {
                return limited(WINDOW);
            }
        }
        let times = sources.entry(key).or_default();
        while times.front().is_some_and(old) {
            times.pop_front();
        }
        if times.len() >= MOST {
            return limited(WINDOW.saturating_sub(now.since(times[0])));
        }
        times.push_back(now);
        Error::of(ErrorCode::AccessDenied)
    }
}

fn limited(wait: Duration) -> Error {
    Error::of(ErrorCode::ProxyRateLimited).retry_after(wait.as_secs() + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: Timestamp = Timestamp::from_millis(1_000_000);

    fn at(seconds: u64) -> Timestamp {
        START.plus(Duration::from_secs(seconds))
    }

    /// AT-PRXY-01-6.
    #[test]
    fn the_31st_refusal_of_a_minute_is_limited_and_a_later_one_is_not() {
        let refusals = Refusals::default();
        let one: IpAddr = "203.0.113.9".parse().unwrap();
        for i in 0..30 {
            assert_eq!(refusals.refuse(one, at(i)).code, ErrorCode::AccessDenied);
        }
        let error = refusals.refuse(one, at(30));
        assert_eq!(error.code, ErrorCode::ProxyRateLimited);
        assert_eq!(error.retry_after, Some(31));
        // Another source is not concerned; the same one in IPv6 clothes is.
        let other = "203.0.113.10".parse().unwrap();
        assert_eq!(refusals.refuse(other, at(30)).code, ErrorCode::AccessDenied);
        let mapped = "::ffff:203.0.113.9".parse().unwrap();
        assert_eq!(
            refusals.refuse(mapped, at(31)).code,
            ErrorCode::ProxyRateLimited
        );
        assert_eq!(refusals.refuse(one, at(60)).code, ErrorCode::AccessDenied);
    }

    #[test]
    fn a_network_of_one_subscriber_is_one_source() {
        let refusals = Refusals::default();
        for i in 0..30u16 {
            let address = format!("2001:db8:1:2::{i:x}").parse().unwrap();
            refusals.refuse(address, START);
        }
        let code = |text: &str| refusals.refuse(text.parse().unwrap(), START).code;
        assert_eq!(code("2001:db8:1:2:ffff::1"), ErrorCode::ProxyRateLimited);
        assert_eq!(code("2001:db8:1:3::1"), ErrorCode::AccessDenied);
    }

    #[test]
    fn the_memory_is_bounded() {
        let refusals = Refusals::default();
        for i in 0..SOURCES as u32 {
            refusals.refuse(IpAddr::V4(i.into()), START);
        }
        let new = IpAddr::V4(u32::MAX.into());
        assert_eq!(
            refusals.refuse(new, START).code,
            ErrorCode::ProxyRateLimited
        );
        assert_eq!(refusals.refuse(new, at(60)).code, ErrorCode::AccessDenied);
        assert_eq!(refusals.0.lock().unwrap().len(), 1);
    }
}
