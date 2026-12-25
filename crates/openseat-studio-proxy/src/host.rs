//! The names of the session hosts (ORIG-01). A name that is not in its one
//! form is refused and never repaired.

use http::header::HOST;
use http::{HeaderMap, Uri};
use openseat_studio_types::Handle;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use std::fmt;

/// The label of a session host or of a port host.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Label {
    handle: Handle,
    port: Option<u16>,
}

impl Label {
    /// The label of the session host of a session.
    #[must_use]
    pub const fn session(handle: Handle) -> Self {
        Self { handle, port: None }
    }

    /// The label of the host of a port. There is no port 0.
    #[must_use]
    pub const fn of_port(handle: Handle, port: u16) -> Self {
        Self {
            handle,
            port: Some(port),
        }
    }

    /// Reads `<handle>` and `<handle>-p<port>` in their one form.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let handle = Handle::parse(text.get(..Handle::LEN)?).ok()?;
        let rest = &text[Handle::LEN..];
        if rest.is_empty() {
            return Some(Self::session(handle));
        }
        let digits = rest.strip_prefix("-p")?;
        let port: u16 = digits.parse().ok()?;
        (port > 0 && port.to_string() == digits).then_some(Self {
            handle,
            port: Some(port),
        })
    }

    /// The handle of the session.
    #[must_use]
    pub const fn handle(&self) -> &Handle {
        &self.handle
    }

    /// The port, for a port host.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            None => write!(f, "{}", self.handle),
            Some(port) => write!(f, "{}-p{port}", self.handle),
        }
    }
}

/// Which host a request is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ContentHost {
    /// A session or port host.
    Label(Label),
    /// The host for presented files, which has no cookie.
    Html,
}

fn invalid() -> Error {
    Error::new(
        ErrorCode::RequestInvalid,
        "The host name of the request is not the name of a session host.",
    )
}

/// The canonical-host step of REQP-01. It runs before anything of the
/// request is believed and reads no store. `server_name` is the name of the
/// TLS connection, where the Studio ended it.
pub(crate) fn content_host(
    config: &Config,
    uri: &Uri,
    headers: &HeaderMap,
    server_name: Option<&str>,
) -> Result<(ContentHost, String)> {
    let mut hosts = headers.get_all(HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return Err(invalid());
    };
    let host = host.to_str().map_err(|_| invalid())?;
    if uri.authority().is_some_and(|a| a.as_str() != host) {
        return Err(invalid());
    }
    // The name without its port. The port stands there exactly where the
    // origin has one, so an explicit 443 is refused too.
    let name = match config.server.public_port {
        443 => host,
        port => host.strip_suffix(&format!(":{port}")).ok_or_else(invalid)?,
    };
    if server_name.is_some_and(|sent| sent != name) {
        return Err(invalid());
    }
    let label = config
        .content
        .domain
        .as_deref()
        .and_then(|domain| name.strip_suffix(domain)?.strip_suffix('.'))
        .ok_or_else(invalid)?;
    let form = match label.strip_suffix("-html").map(Handle::parse) {
        Some(Ok(_)) => ContentHost::Html,
        Some(Err(_)) => return Err(invalid()),
        None => ContentHost::Label(Label::parse(label).ok_or_else(invalid)?),
    };
    Ok((form, name.to_owned()))
}

/// Whether a host name, as somebody sent it, lies under the content domain,
/// also in a form that [`content_host`] refuses.
pub(crate) fn is_under(domain: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.split(':').next().unwrap_or_default();
    host.trim_end_matches('.')
        .strip_suffix(domain)
        .is_some_and(|rest| rest.ends_with('.'))
}

/// A host as it is compared: lower case, without its port and without the
/// dot that may end a full name. `None` for a host that is empty or has
/// characters no host name has.
///
/// Adapted from the Hub, `crates/openseat-proxy/src/resolve.rs` at
/// 4689afc401cec0114899cb0c1bb891bb3dc08c6b. The Studio host reads its name
/// with it. A session host does not: [`content_host`] compares exactly.
pub fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        // An IPv6 literal: `[::1]` or `[::1]:8443`.
        let (addr, after) = rest.split_once(']')?;
        if !(after.is_empty() || is_port(after.strip_prefix(':')?)) {
            return None;
        }
        return Some(format!("[{}]", addr.to_ascii_lowercase()));
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if is_port(port) => name,
            Some(_) => return None,
            None => host,
        }
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    let fine = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    fine.then(|| name.to_ascii_lowercase())
}

fn is_port(text: &str) -> bool {
    !text.is_empty() && text.len() <= 5 && text.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AT-PRXY-01-2, the forms of a label.
    #[test]
    fn a_label_has_one_form() {
        for good in [
            "abcdefghijklmnop",
            "abcdefghijklmn27-p8888",
            "abcdefghijklmnop-p65535",
        ] {
            assert_eq!(Label::parse(good).unwrap().to_string(), good);
        }
        for bad in [
            "",
            "abc",
            "abcdefghijklmno1",
            "Abcdefghijklmnop",
            "abcdefghijklmnopq",
            "abcdefghijklmnop-",
            "abcdefghijklmnop-p",
            "abcdefghijklmnop-p0",
            "abcdefghijklmnop-p080",
            "abcdefghijklmnop-p+80",
            "abcdefghijklmnop-p65536",
            "abcdefghijklmnop-html",
            "abcdefghijklmno\u{e9}",
        ] {
            assert_eq!(Label::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_name_under_the_domain_is_the_proxy_s_in_every_spelling() {
        for name in [
            "a.c.example",
            "a.b.c.example",
            "A.C.Example.",
            "a.c.example:443",
            "_.c.example",
        ] {
            assert!(is_under("c.example", name), "{name}");
        }
        for name in [
            "c.example",
            "xc.example",
            "a.c.example.net",
            "studio.example",
            "",
        ] {
            assert!(!is_under("c.example", name), "{name}");
        }
    }
}
