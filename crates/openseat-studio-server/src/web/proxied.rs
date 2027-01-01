//! The sign-in by an authenticating proxy (SIGN-06). It has no page: the
//! request that the proxy forwards signs the person in.

use super::visit::cookie;
use crate::App;
use http::{HeaderMap, HeaderValue, header};
use openseat_studio_auth::{Origin, SignedIn, kept_name};
use openseat_studio_types::config::{NameFrom, ProxyHeader};
use openseat_studio_types::error::Result;
use openseat_studio_types::identity::{ExternalIdentity, SignInMethod};
use openseat_studio_types::names::{PROXY_SECRET_HEADER, SESSION_COOKIE, UNATTENDED_HEADER};

/// The longest name of a person, in bytes.
const MAX_USER: usize = 255;
/// Requests that something else decides: the device flow of a program, and
/// the end of a sign-in, which must not begin another one.
const NOT_JUDGED: [&str; 3] = ["/auth/device/code", "/auth/device/token", "/auth/sign-out"];

/// Reads who the proxy says is asking, and takes the headers that say it out
/// of the request, so that nothing behind this can believe them. A person who
/// was signed in by it has the new cookie in `headers`; the answer has to
/// carry it to the browser too.
pub async fn sign_in(
    app: &App,
    headers: &mut HeaderMap,
    path: &str,
    trusted_peer: bool,
    origin: Origin,
) -> Result<Option<SignedIn>> {
    let Some(rules) = &app.config.auth.header else {
        return Ok(None);
    };
    let secrets = take(headers, PROXY_SECRET_HEADER);
    let users = take(headers, &rules.user_header);
    let groups = take(headers, &rules.groups_header);
    let name_from = match &rules.people.posix_name_from {
        NameFrom::Attribute(name) => Some(name.as_str()),
        NameFrom::Mapping | NameFrom::LoginName => None,
    };
    let names = name_from.map_or_else(Vec::new, |name| take(headers, name));
    if secrets.is_empty() && users.is_empty() && groups.is_empty() {
        return Ok(None);
    }
    if !trusted_peer {
        app.auth.dropped_identity("peer_not_trusted");
        return Ok(None);
    }
    let secret_fits =
        matches!(secrets.as_slice(), [one] if app.auth.is_proxy_secret(one.as_bytes()));
    if !secret_fits {
        app.auth.dropped_identity("secret_mismatch");
        return Ok(None);
    }
    if headers.contains_key(header::AUTHORIZATION) || NOT_JUDGED.contains(&path) {
        return Ok(None);
    }
    let person = person(rules, &users, &groups).map(|mut person| {
        // A header that stands twice names nobody.
        if let ([one], Some(from)) = (names.as_slice(), name_from) {
            person.posix_names.extend(kept_name(from, printable(one)));
        }
        person
    });
    let shown = cookie(headers, SESSION_COOKIE).ok().flatten();
    let used = !headers.contains_key(UNATTENDED_HEADER);
    let done = app
        .auth
        .sign_in_proxied(person, shown.as_ref(), used, origin)
        .await?;
    if let Some(done) = &done {
        replace_cookie(headers, done);
    }
    Ok(done)
}

/// Takes every header of a name out of a request.
fn take(headers: &mut HeaderMap, name: &str) -> Vec<HeaderValue> {
    let found = headers.get_all(name).iter().cloned().collect();
    headers.remove(name);
    found
}

fn printable(value: &HeaderValue) -> Option<&str> {
    let text = std::str::from_utf8(value.as_bytes()).ok()?;
    text.bytes()
        .all(|b| matches!(b, 0x20..=0x7e))
        .then_some(text)
}

/// The person of the headers, or `None` where they break their rule.
fn person(
    rules: &ProxyHeader,
    users: &[HeaderValue],
    groups: &[HeaderValue],
) -> Option<ExternalIdentity> {
    let [user] = users else { return None };
    let user = printable(user).filter(|u| (1..=MAX_USER).contains(&u.len()))?;
    let groups = match groups {
        [] => "",
        [one] => printable(one)?,
        _ => return None,
    };
    Some(ExternalIdentity {
        method: SignInMethod::Header,
        account_key: user.to_owned(),
        groups: groups
            .split(rules.groups_separator.as_str())
            .map(|group| group.trim_matches([' ', '\t']))
            .filter(|group| !group.is_empty())
            .map(str::to_owned)
            .collect(),
        posix_names: Vec::new(),
        proposed_uid: None,
        proposed_gid: None,
        // The Studio reads the time when it takes the word of the proxy.
        auth_time: None,
    })
}

/// Puts the new sign-in cookie in the place of the one that was sent.
fn replace_cookie(headers: &mut HeaderMap, done: &SignedIn) {
    let mut pairs: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|pair| pair.split('=').next() != Some(SESSION_COOKIE))
        .map(str::to_owned)
        .collect();
    pairs.push(format!("{SESSION_COOKIE}={}", done.cookie.expose()));
    if let Ok(value) = HeaderValue::from_str(&pairs.join("; ")) {
        headers.insert(header::COOKIE, value);
    }
}
