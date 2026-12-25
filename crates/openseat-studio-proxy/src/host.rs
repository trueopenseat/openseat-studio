// Adapted from the Hub, `crates/openseat-proxy/src/resolve.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! Host names as they are compared.

/// A host as it is compared: lower case, without its port and without the
/// dot that may end a full name. `None` for a host that is empty or has
/// characters no host name has.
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

/// The port of a `Host` value, if it names one.
pub fn host_port(host: &str) -> Option<u16> {
    let host = host.trim();
    let after = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.1.strip_prefix(':')?,
        None => host.rsplit_once(':')?.1,
    };
    after.parse().ok()
}
