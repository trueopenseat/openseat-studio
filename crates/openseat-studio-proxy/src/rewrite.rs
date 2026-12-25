// Adapted from the Hub, `crates/openseat-proxy/src/rewrite.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! The one policy for the headers of a request and of an answer (REQP-03).
//! A plain request and an upgrade go through the same functions.
//!
//! No credential of the Studio reaches a session, no client can speak in
//! the name of the Studio, and no session can set a cookie of the Studio or
//! one that another host gets.

use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_SECURITY_POLICY, COOKIE, HeaderName,
    HeaderValue, SET_COOKIE,
};
use http::{HeaderMap, header};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::secret::{AgentSecretKind, ApiToken};

/// The name of `names::REQUEST_ID_HEADER` as the library compares it.
pub(crate) const REQUEST_ID: HeaderName = HeaderName::from_static("x-openseat-studio-request-id");
const CLEAR_SITE_DATA: HeaderName = HeaderName::from_static("clear-site-data");
/// The family that only the Studio speaks in.
const STUDIO: &str = "x-openseat-studio-";
/// What every cookie of the Studio begins with, in lower case.
const STUDIO_COOKIE: &str = "__host-openseat_studio_";

/// Fields that belong to one connection and are never passed on.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// A name as it is compared: many servers read `_` and `-` as the same
/// character, so `X_OpenSeat_Studio_User` would pass for the other one.
fn same(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

fn remove_where(headers: &mut HeaderMap, matches: impl Fn(&str) -> bool) {
    let names: Vec<HeaderName> = headers
        .keys()
        .filter(|name| matches(name.as_str()))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

/// Removes the fields of the connection and those that `Connection` names.
/// It runs before anything is read for a decision, so that nobody can show
/// the proxy a field that the product never sees.
pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .map(|token| same(String::from_utf8_lossy(token).trim()))
        .collect();
    remove_where(headers, |name| {
        let name = same(name);
        HOP_BY_HOP.contains(&name.as_str()) || named.contains(&name)
    });
}

/// The pairs of every `Cookie` field.
fn cookie_pairs(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b';'))
        .map(<[u8]>::trim_ascii)
        .filter(|pair| !pair.is_empty())
}

fn name_of(pair: &[u8]) -> &[u8] {
    pair.split(|&b| b == b'=')
        .next()
        .unwrap_or_default()
        .trim_ascii()
}

fn is_studio_cookie(name: &[u8]) -> bool {
    name.get(..STUDIO_COOKIE.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(STUDIO_COOKIE.as_bytes()))
}

/// The value of the cookie of the Studio with this name. Two cookies of one
/// name of the Studio refuse the request, whichever name is asked for: a
/// jar with two was written to by somebody else.
pub(crate) fn studio_cookies(headers: &HeaderMap) -> Result<Vec<(&str, &str)>> {
    let mut found: Vec<(&str, &str)> = Vec::new();
    for pair in cookie_pairs(headers).filter(|pair| is_studio_cookie(name_of(pair))) {
        let refused = || {
            Error::new(
                ErrorCode::RequestInvalid,
                "A cookie of the Studio is not valid or was sent twice.",
            )
        };
        let text = std::str::from_utf8(pair).map_err(|_| refused())?;
        let (name, value) = text.split_once('=').ok_or_else(refused)?;
        let name = name.trim();
        if found.iter().any(|(seen, _)| *seen == name) {
            return Err(refused());
        }
        found.push((name, value.trim()));
    }
    Ok(found)
}

/// Whether an `Authorization` value holds a credential of the Studio, under
/// any scheme or none, also inside a parameter.
fn holds_studio_credential(value: &HeaderValue) -> bool {
    value
        .as_bytes()
        .split(|b| {
            !b.is_ascii()
                || b.is_ascii_whitespace()
                || matches!(b, b',' | b'"' | b'=' | b';' | b':')
        })
        .filter_map(|piece| std::str::from_utf8(piece).ok())
        .any(|piece| ApiToken::parse(piece).is_some() || AgentSecretKind::of(piece).is_some())
}

/// Turns the fields that a client sent, without those of the connection,
/// into the fields that the product gets.
/// `identity` are the names that an authenticating proxy in front uses.
pub(crate) fn request_headers(headers: &mut HeaderMap, request: RequestId, identity: &[&str]) {
    let identity: Vec<String> = identity.iter().map(|name| same(name)).collect();
    remove_where(headers, |sent| {
        let name = same(sent);
        name.starts_with(STUDIO)
            || identity.contains(&name)
            || name.starts_with("x-forwarded-")
            || matches!(
                name.as_str(),
                "forwarded" | "x-real-ip" | "sec-websocket-extensions"
            )
            // Another spelling of a field that is read here or that frames
            // the message. Every other name with `_` is the product's own.
            || (sent.contains('_')
                && (name == "content-length"
                    || name.starts_with("sec-fetch-")
                    || name.starts_with("sec-websocket-")))
    });

    let kept: Vec<&[u8]> = cookie_pairs(headers)
        .filter(|pair| !is_studio_cookie(name_of(pair)))
        .collect();
    let kept = (!kept.is_empty()).then(|| kept.join(&b"; "[..]));
    headers.remove(COOKIE);
    if let Some(value) = kept.and_then(|c| HeaderValue::from_bytes(&c).ok()) {
        headers.insert(COOKIE, value);
    }

    if headers
        .get_all(AUTHORIZATION)
        .iter()
        .any(holds_studio_credential)
    {
        headers.remove(AUTHORIZATION);
    }
    headers.insert(REQUEST_ID, request_id_value(request));
}

pub(crate) fn request_id_value(request: RequestId) -> HeaderValue {
    HeaderValue::from_str(&request.to_string()).expect("an id is printable ASCII")
}

/// A `Set-Cookie` value of a product as the browser may get it: for its own
/// host only and never over plain HTTP. `None` drops it.
fn set_cookie(value: &HeaderValue) -> Option<HeaderValue> {
    let mut parts = value.as_bytes().split(|&b| b == b';');
    let pair = parts.next().unwrap_or_default();
    // A cookie without a name, `=name=value`, would come back as the pair
    // `name=value`.
    let start = pair
        .iter()
        .position(|&b| b != b'=' && !b.is_ascii_whitespace())?;
    if is_studio_cookie(name_of(&pair[start..])) {
        return None;
    }
    let mut out = pair.to_vec();
    let mut secure = false;
    for attribute in parts {
        let name = name_of(attribute);
        if name.eq_ignore_ascii_case(b"domain") {
            continue;
        }
        secure |= name.eq_ignore_ascii_case(b"secure");
        out.push(b';');
        out.extend_from_slice(attribute);
    }
    if !secure {
        out.extend_from_slice(b"; Secure");
    }
    HeaderValue::from_bytes(&out).ok()
}

/// Splits a list at its commas, but not inside quotes.
fn directives(value: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (at, c) in value.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(&value[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    out.push(&value[start..]);
    out.into_iter()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .collect()
}

/// What a product may clear in a browser: what belongs to its own origin.
/// `"cookies"` and `"*"` reach the whole registrable domain, so they would sign
/// the person out of every other session, and out of the Studio where it shares
/// that domain. A value that is not known here may reach as far.
const CLEARED: [&str; 6] = [
    "\"cache\"",
    "\"clientHints\"",
    "\"executionContexts\"",
    "\"prefetchCache\"",
    "\"prerenderCache\"",
    "\"storage\"",
];

fn clear_site_data(headers: &HeaderMap) -> Option<HeaderValue> {
    let kept: Vec<&str> = headers
        .get_all(CLEAR_SITE_DATA)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(directives)
        .filter(|directive| CLEARED.contains(directive))
        .collect();
    let value = HeaderValue::from_str(&kept.join(", ")).ok();
    value.filter(|_| !kept.is_empty())
}

/// Whether a field of an answer is an order to a proxy or a cache between the
/// Studio and the browser: to keep the answer, to send another file or another
/// address in its place, or to take the Studio out of service. The Studio
/// stands in front of the product, so no product gives such orders. The names
/// are those of nginx, Apache, lighttpd, LiteSpeed, h2o, Envoy and Akamai.
///
/// `X-Accel-Buffering` stays: it only says that a stream is not to be held
/// back, and products need it.
fn steers_a_proxy(name: &str) -> bool {
    const FAMILIES: [&str; 6] = [
        "x-accel-",
        "x-sendfile",
        "x-lighttpd-",
        "x-litespeed-",
        "x-reproxy-",
        "x-envoy-",
    ];
    name != "x-accel-buffering"
        && (FAMILIES.iter().any(|family| name.starts_with(family))
            || matches!(
                name,
                "surrogate-control" | "cdn-cache-control" | "edge-control"
            )
            || name.ends_with("-cdn-cache-control"))
}

/// The `Cache-Control` of an answer that only the person's own browser may
/// keep (DL-254).
fn cache_control(headers: &HeaderMap) -> HeaderValue {
    const PRIVATE: HeaderValue = HeaderValue::from_static("private");
    let mut kept: Vec<&str> = Vec::new();
    for value in headers.get_all(CACHE_CONTROL) {
        // A value that is not text says nothing that can be trusted.
        let Ok(text) = value.to_str() else {
            return PRIVATE;
        };
        kept.extend(directives(text).into_iter().filter(|directive| {
            let name = directive.split('=').next().unwrap_or_default().trim();
            !["public", "s-maxage", "proxy-revalidate"]
                .iter()
                .any(|gone| name.eq_ignore_ascii_case(gone))
        }));
    }
    // `private="Set-Cookie"` is about that field only, so it is not enough.
    if !kept
        .iter()
        .any(|d| d.eq_ignore_ascii_case("private") || d.eq_ignore_ascii_case("no-store"))
    {
        kept.push("private");
    }
    HeaderValue::from_str(&kept.join(", ")).unwrap_or(PRIVATE)
}

/// Turns the fields of a product's answer into those that the browser gets.
pub(crate) fn response_headers(headers: &mut HeaderMap, request: RequestId) {
    strip_hop_by_hop(headers);
    let cache = cache_control(headers);
    let cleared = clear_site_data(headers);
    let cookies: Vec<HeaderValue> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(set_cookie)
        .collect();
    remove_where(headers, |name| {
        let name = same(name);
        name.starts_with(STUDIO)
            || steers_a_proxy(&name)
            || name == "clear-site-data"
            || name == "sec-websocket-extensions"
    });
    if let Some(cleared) = cleared {
        headers.insert(CLEAR_SITE_DATA, cleared);
    }
    headers.remove(SET_COOKIE);
    for cookie in cookies {
        headers.append(SET_COOKIE, cookie);
    }
    headers.insert(CACHE_CONTROL, cache);
    headers.append(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'self'"),
    );
    headers.insert(REQUEST_ID, request_id_value(request));
}

/// Keeps the start page of Pluto from asking other hosts for its releases and
/// for a collection of notebooks, for which the product has no setting. That
/// page runs no notebook. The page that does has no such limit, so what a
/// person loads in a notebook of their own works.
pub(crate) fn keep_inside(headers: &mut HeaderMap, session_type: &str, path: &str) {
    if session_type == "pluto" && matches!(path, "/" | "/index.html") {
        headers.append(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("connect-src 'self'"),
        );
    }
}

/// What a refusal on a session host needs, whoever writes its body: nobody
/// keeps it, and its connection is not used again (REQP-03, REQP-04).
pub fn seal_refusal(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
}

// The cases are those of the Hub, `crates/openseat-proxy/tests/rewrite.rs` at
// the same revision, with the names and the rules of the Studio.
#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::names;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        map
    }

    fn sent(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = headers(pairs);
        strip_hop_by_hop(&mut map);
        request_headers(&mut map, RequestId::new(), &["Remote-User"]);
        map
    }

    fn answered(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = headers(pairs);
        response_headers(&mut map, RequestId::new());
        map
    }

    fn all<'a>(map: &'a HeaderMap, name: &str) -> Vec<&'a str> {
        map.get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }

    /// SIGN-06: a session never gets the headers by which the proxy in front
    /// names a person, in any spelling that a product could read as theirs.
    #[test]
    fn the_headers_of_an_authenticating_proxy_stay_here() {
        let got = sent(&[
            ("remote-user", "ana"),
            ("Remote_User", "ana"),
            ("remote-user-agent", "kept"),
        ]);
        assert!(!got.contains_key("remote-user") && !got.contains_key("remote_user"));
        assert_eq!(all(&got, "remote-user-agent"), ["kept"]);
    }

    #[test]
    fn a_product_clears_only_what_is_its_own() {
        for (sent, kept) in [
            (vec!["\"cookies\""], None),
            (vec!["\"*\""], None),
            (vec!["*", "cache", "\"CACHE\"", "\"unknown\""], None),
            (
                vec!["\"cache\", \"cookies\"", "\"storage\",\"*\""],
                Some("\"cache\", \"storage\""),
            ),
            (vec!["\"executionContexts\""], Some("\"executionContexts\"")),
            // A comma inside the quotes makes no second value.
            (vec!["\"x,\"cache\",y\""], None),
        ] {
            let pairs: Vec<_> = sent.iter().map(|v| ("clear-site-data", *v)).collect();
            let got = answered(&pairs);
            assert_eq!(
                all(&got, "clear-site-data"),
                Vec::from_iter(kept),
                "{sent:?}"
            );
        }
        assert!(
            all(
                &answered(&[("clear_site_data", "\"*\"")]),
                "clear_site_data"
            )
            .is_empty()
        );
    }

    #[test]
    fn a_product_gives_no_orders_to_the_proxies_in_front() {
        for name in [
            "X-Accel-Expires",
            "X-Accel-Redirect",
            "X-Accel-Charset",
            "X-Accel-Limit-Rate",
            "X_Accel_Redirect",
            "X-Sendfile",
            "X-Sendfile2",
            "X-LIGHTTPD-send-file",
            "X-LiteSpeed-Location",
            "X-LiteSpeed-Cache-Control",
            "X-Reproxy-URL",
            "X-Envoy-Immediate-Health-Check-Fail",
            "Surrogate-Control",
            "CDN-Cache-Control",
            "Cloudflare-CDN-Cache-Control",
            "Edge-Control",
        ] {
            let got = answered(&[(name, "x")]);
            assert!(all(&got, name).is_empty(), "{name}");
        }
        let got = answered(&[("x-accel-buffering", "no"), ("x-acceleration", "9.81")]);
        assert_eq!(all(&got, "x-accel-buffering"), ["no"]);
        assert_eq!(all(&got, "x-acceleration"), ["9.81"]);
    }

    #[test]
    fn the_names_agree_with_the_catalogue() {
        assert!(
            REQUEST_ID
                .as_str()
                .eq_ignore_ascii_case(names::REQUEST_ID_HEADER)
        );
        for cookie in [
            names::SESSION_COOKIE,
            names::CONTENT_COOKIE,
            names::FLOW_COOKIE,
            names::ROUTE_COOKIE,
            names::STATE_COOKIE,
        ] {
            assert!(is_studio_cookie(cookie.as_bytes()), "{cookie}");
        }
    }

    /// AT-PRXY-03-1.
    #[test]
    fn no_cookie_of_the_studio_reaches_the_product() {
        let map = sent(&[
            ("cookie", "a=1; __Host-openseat_studio_session=x; b=2"),
            ("cookie", "__Host-openseat_studio_content=y;c=\"3\""),
            (
                "cookie",
                "__host-OPENSEAT_studio_route=z; __Host-openseat_studio_new=n",
            ),
            (
                "cookie",
                " __Host-openseat_studio_state = s ; openseat_studio=d",
            ),
        ]);
        assert_eq!(
            all(&map, "cookie"),
            ["a=1; b=2; c=\"3\"; openseat_studio=d"]
        );
        let only = sent(&[("cookie", "__Host-openseat_studio_content=y")]);
        assert!(!only.contains_key(COOKIE));
    }

    /// AT-PRXY-03-1, AT-PRXY-03-2.
    #[test]
    fn nobody_speaks_in_the_name_of_the_studio() {
        let map = sent(&[
            ("X-OpenSeat-Studio-User", "root"),
            ("X_OpenSeat_Studio_Groups", "admin"),
            ("X-OpenSeat_Studio-Proxy-Secret", "s"),
            ("X-OpenSeat-Studio-Request-Id", "mine"),
            ("Forwarded", "for=1.2.3.4"),
            ("X-Forwarded-For", "1.2.3.4"),
            ("X_Forwarded_Host", "evil"),
            ("X-Real-IP", "1.2.3.4"),
            ("X_Real_IP", "1.2.3.4"),
            ("Content_Length", "5"),
            ("Transfer_Encoding", "chunked"),
            ("Sec_WebSocket_Extensions", "permessage-deflate"),
            ("Sec-WebSocket-Extensions", "permessage-deflate"),
            ("Sec_Fetch_Site", "none"),
            ("my_own_header", "kept"),
            ("X-Openseat", "kept"),
        ]);
        let mut left: Vec<&str> = map.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["my_own_header", "x-openseat", REQUEST_ID.as_str()]);
        assert_eq!(all(&map, "my_own_header"), ["kept"]);
        assert!(RequestId::parse(all(&map, REQUEST_ID.as_str())[0]).is_ok());
    }

    #[test]
    fn what_connection_names_is_gone_in_both_spellings() {
        let map = sent(&[
            ("connection", "keep-alive, X-Secret"),
            ("connection", " cookie ,x_other"),
            ("x-secret", "1"),
            ("X_Secret", "1"),
            ("x-other", "1"),
            ("cookie", "a=1"),
            ("te", "trailers"),
            ("trailer", "x"),
            ("keep-alive", "timeout=5"),
            ("proxy-authorization", "Basic x"),
            ("upgrade", "h2c"),
            ("x-kept", "1"),
        ]);
        let mut left: Vec<&str> = map.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["x-kept", REQUEST_ID.as_str()]);
    }

    /// AT-PRXY-03-4.
    #[test]
    fn a_token_of_the_studio_is_removed_and_another_one_is_kept() {
        let token = ApiToken::random().unwrap().expose();
        let agent = AgentSecretKind::Session.random().unwrap();
        for value in [
            format!("Bearer {}", token.expose()),
            format!("bearer\t{}", token.expose()),
            token.expose().to_owned(),
            format!("Basic x, Bearer {}", token.expose()),
            format!("Token token=\"{}\"", token.expose()),
            format!("Bearer {}", agent.expose()),
        ] {
            assert!(!sent(&[("authorization", &value)]).contains_key(AUTHORIZATION));
        }
        for value in ["Bearer oss_short", "token abc", "Basic dXNlcjpwYXNz"] {
            assert_eq!(
                all(&sent(&[("authorization", value)]), "authorization"),
                [value]
            );
        }
    }

    #[test]
    fn two_cookies_of_one_studio_name_refuse_the_request() {
        for name in [
            names::CONTENT_COOKIE,
            names::ROUTE_COOKIE,
            names::STATE_COOKIE,
        ] {
            let one = format!("a=1; {name}=x");
            let two = format!("{name}=x");
            let map = headers(&[("cookie", &one), ("cookie", &two)]);
            let error = studio_cookies(&map).unwrap_err();
            assert_eq!(error.code, ErrorCode::RequestInvalid);
            let map = headers(&[("cookie", &one), ("cookie", "a=2; a=3")]);
            assert_eq!(studio_cookies(&map).unwrap(), [(name, "x")]);
        }
    }

    /// AT-PRXY-02-8, AT-PRXY-03-1.
    #[test]
    fn a_product_sets_cookies_for_its_own_host_only() {
        let map = answered(&[
            (
                "set-cookie",
                "a=1; Path=/; Domain=.sessions.example; HttpOnly",
            ),
            ("set-cookie", "b=2; secure; DOMAIN = example"),
            ("set-cookie", "c=3; Expires=Wed, 21 Oct 2026 07:28:00 GMT"),
            (
                "set-cookie",
                "__Host-openseat_studio_content=evil; Path=/; Secure",
            ),
            ("set-cookie", " __host-openseat_studio_route =evil"),
            ("set-cookie", "=__Host-openseat_studio_content=evil"),
            ("set-cookie", "__Host-openseat_studio_state"),
        ]);
        assert_eq!(
            all(&map, "set-cookie"),
            [
                "a=1; Path=/; HttpOnly; Secure",
                "b=2; secure",
                "c=3; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure",
            ]
        );
    }

    /// AT-PRXY-03-9.
    #[test]
    fn no_shared_cache_keeps_an_answer() {
        for (sent, expected) in [
            (vec![], "private"),
            (
                vec!["public, max-age=31536000"],
                "max-age=31536000, private",
            ),
            (
                vec!["max-age=5", "s-maxage=9, Proxy-Revalidate"],
                "max-age=5, private",
            ),
            (vec!["no-store"], "no-store"),
            (vec!["Private, max-age=1"], "Private, max-age=1"),
            (
                vec!["private=\"set-cookie, public\", max-age=1"],
                "private=\"set-cookie, public\", max-age=1, private",
            ),
            (vec!["no-cache"], "no-cache, private"),
        ] {
            let pairs: Vec<_> = sent.iter().map(|v| ("cache-control", *v)).collect();
            assert_eq!(all(&answered(&pairs), "cache-control"), [expected]);
        }
        let map = answered(&[
            ("cdn-cache-control", "public"),
            ("cloudflare-cdn-cache-control", "public"),
            ("surrogate-control", "max-age=9"),
        ]);
        let mut left: Vec<&str> = map.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(
            left,
            [
                "cache-control",
                "content-security-policy",
                REQUEST_ID.as_str()
            ]
        );
    }

    #[test]
    fn only_the_start_page_of_pluto_is_kept_inside() {
        let policies = |session_type, path| {
            let mut map = HeaderMap::new();
            keep_inside(&mut map, session_type, path);
            map.len()
        };
        assert_eq!(policies("pluto", "/"), 1);
        assert_eq!(policies("pluto", "/index.html"), 1);
        assert_eq!(policies("pluto", "/edit"), 0);
        for other in ["jupyterlab", "jupyter-notebook", "code-server", "terminal"] {
            assert_eq!(policies(other, "/"), 0, "{other}");
        }
    }

    #[test]
    fn a_product_s_own_policy_and_cors_stay() {
        let map = answered(&[
            ("content-security-policy", "default-src 'self'"),
            ("access-control-allow-origin", "*"),
            ("x-openseat-studio-error", "access.denied"),
            ("connection", "close, x-hop"),
            ("x-hop", "1"),
        ]);
        assert_eq!(
            all(&map, "content-security-policy"),
            ["default-src 'self'", "frame-ancestors 'self'"]
        );
        assert_eq!(all(&map, "access-control-allow-origin"), ["*"]);
        assert!(!map.contains_key("x-openseat-studio-error"));
        assert!(!map.contains_key("x-hop") && !map.contains_key("connection"));
    }
}
