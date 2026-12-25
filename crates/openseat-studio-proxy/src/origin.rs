//! Exact `Origin` and Fetch Metadata (REQP-02).

use http::header::{ACCESS_CONTROL_REQUEST_METHOD, ORIGIN};
use http::{HeaderMap, HeaderName, Method};
use openseat_studio_types::error::{Error, ErrorCode, Result};

const SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const MODE: HeaderName = HeaderName::from_static("sec-fetch-mode");
/// What the browser wants the answer for.
pub(crate) const DEST: HeaderName = HeaderName::from_static("sec-fetch-dest");

fn mismatch() -> Error {
    Error::of(ErrorCode::ProxyOriginMismatch)
}

/// The one value of a field. `Err` for a field that stands twice.
fn single(headers: &HeaderMap, name: HeaderName) -> std::result::Result<Option<&[u8]>, ()> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(());
    }
    Ok(value.map(http::HeaderValue::as_bytes))
}

fn changes_state(method: &[u8]) -> bool {
    !matches!(method, b"GET" | b"HEAD" | b"OPTIONS")
}

/// Whether the request must name its origin: it changes something, opens a
/// socket, or is the question of a browser whether it may change something.
fn needs_origin(method: &Method, headers: &HeaderMap, upgrade: bool) -> bool {
    upgrade
        || changes_state(method.as_str().as_bytes())
        || (method == Method::OPTIONS
            && headers
                .get_all(ACCESS_CONTROL_REQUEST_METHOD)
                .iter()
                .any(|announced| changes_state(announced.as_bytes())))
}

/// The origin step of REQP-01. `own` is the serialized origin of the
/// requested host, and nothing but the same bytes is equal to it.
pub(crate) fn check(method: &Method, headers: &HeaderMap, upgrade: bool, own: &str) -> Result<()> {
    if needs_origin(method, headers, upgrade) && single(headers, ORIGIN) != Ok(Some(own.as_bytes()))
    {
        return Err(mismatch());
    }
    fetch_metadata(method, headers, upgrade)
}

/// A page of another host may lead a person here and may do nothing else. The
/// whole Studio host has the same rule, with a code of its own. A request without Fetch
/// Metadata comes from a program or from a browser of before 2023.
pub fn fetch_metadata(method: &Method, headers: &HeaderMap, upgrade: bool) -> Result<()> {
    match single(headers, SITE) {
        Ok(None | Some(b"same-origin" | b"none")) => Ok(()),
        Ok(Some(b"same-site" | b"cross-site"))
            if !upgrade
                && matches!(*method, Method::GET | Method::HEAD)
                && single(headers, MODE) == Ok(Some(b"navigate"))
                && single(headers, DEST) == Ok(Some(b"document")) =>
        {
            Ok(())
        }
        _ => Err(mismatch()),
    }
}

// The cases are those of the Hub, `crates/openseat-proxy/tests/origin.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b, under the stricter rule of the
// Studio.
#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    const OWN: &str = "https://abcdefghijklmnop.sessions.example";

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )
            })
            .fold(HeaderMap::new(), |mut map, (name, value)| {
                map.append(name, value);
                map
            })
    }

    /// AT-PRXY-06-3, NT-PRXY-03a.
    #[test]
    fn only_the_own_origin_in_its_own_spelling_changes_something() {
        let ok = headers(&[("origin", OWN)]);
        assert!(check(&Method::POST, &ok, false, OWN).is_ok());
        assert!(check(&Method::GET, &ok, true, OWN).is_ok());
        for other in [
            "HTTPS://abcdefghijklmnop.sessions.example",
            "https://Abcdefghijklmnop.sessions.example",
            "https://abcdefghijklmnop.sessions.example:443",
            "https://abcdefghijklmnop.sessions.example.",
            "https://abcdefghijklmnop.sessions.example/",
            "http://abcdefghijklmnop.sessions.example",
            "https://abcdefghijklmnop.sessions.example.evil.net",
            "https://abcdefghijklmnop.sessions.example@evil.net",
            "https://bbbbbbbbbbbbbbbb.sessions.example",
            "https://abcdefghijklmnop-p80.sessions.example",
            "https://abcdefghijklmnop-html.sessions.example",
            "https://studio.example",
            "https://sessions.example",
            "null",
            "",
        ] {
            let sent = headers(&[("origin", other)]);
            for (method, upgrade) in [
                (Method::POST, false),
                (Method::PUT, false),
                (Method::PATCH, false),
                (Method::DELETE, false),
                (Method::from_bytes(b"PROPFIND").unwrap(), false),
                (Method::GET, true),
            ] {
                let error = check(&method, &sent, upgrade, OWN).unwrap_err();
                assert_eq!(
                    error.code,
                    ErrorCode::ProxyOriginMismatch,
                    "{other} {method}"
                );
            }
            assert!(check(&Method::GET, &sent, false, OWN).is_ok());
        }
    }

    #[test]
    fn an_absent_and_a_repeated_origin_change_nothing() {
        for sent in [
            headers(&[]),
            headers(&[("origin", OWN), ("origin", OWN)]),
            headers(&[("origin", OWN), ("origin", "https://evil.net")]),
        ] {
            assert!(check(&Method::POST, &sent, false, OWN).is_err());
            assert!(check(&Method::GET, &sent, true, OWN).is_err());
            assert!(check(&Method::GET, &sent, false, OWN).is_ok());
        }
    }

    /// AT-PRXY-03-7.
    #[test]
    fn a_question_is_judged_by_what_it_announces() {
        let ask = |origin, method| {
            headers(&[
                ("origin", origin),
                ("access-control-request-method", method),
            ])
        };
        let other = "https://bbbbbbbbbbbbbbbb.sessions.example";
        assert!(check(&Method::OPTIONS, &ask(other, "PUT"), false, OWN).is_err());
        assert!(check(&Method::OPTIONS, &ask(OWN, "PUT"), false, OWN).is_ok());
        assert!(check(&Method::OPTIONS, &ask(other, "GET"), false, OWN).is_ok());
        assert!(check(&Method::OPTIONS, &headers(&[]), false, OWN).is_ok());
    }

    /// AT-PRXY-03-8.
    #[test]
    fn another_site_may_only_lead_here() {
        let fetch = |site, mode, dest| {
            headers(&[
                ("sec-fetch-site", site),
                ("sec-fetch-mode", mode),
                ("sec-fetch-dest", dest),
            ])
        };
        for site in ["same-site", "cross-site"] {
            let link = fetch(site, "navigate", "document");
            assert!(check(&Method::GET, &link, false, OWN).is_ok());
            assert!(check(&Method::HEAD, &link, false, OWN).is_ok());
            assert!(check(&Method::OPTIONS, &link, false, OWN).is_err());
            for (mode, dest) in [
                ("navigate", "iframe"),
                ("navigate", "frame"),
                ("navigate", "embed"),
                ("navigate", "object"),
                ("no-cors", "script"),
                ("no-cors", "image"),
                ("cors", "empty"),
                ("websocket", "empty"),
            ] {
                assert!(
                    check(&Method::GET, &fetch(site, mode, dest), false, OWN).is_err(),
                    "{site} {mode} {dest}"
                );
            }
            let mut post = link.clone();
            post.insert(ORIGIN, HeaderValue::from_static(OWN));
            assert!(check(&Method::POST, &post, false, OWN).is_err());
            assert!(check(&Method::GET, &post, true, OWN).is_err());
        }
        for site in ["same-origin", "none"] {
            assert!(check(&Method::GET, &fetch(site, "cors", "empty"), false, OWN).is_ok());
        }
        assert!(
            check(
                &Method::GET,
                &fetch("other", "navigate", "document"),
                false,
                OWN
            )
            .is_err()
        );
        let twice = headers(&[("sec-fetch-site", "none"), ("sec-fetch-site", "none")]);
        assert!(check(&Method::GET, &twice, false, OWN).is_err());
    }
}
