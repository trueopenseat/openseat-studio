//! Where an agent dials over the network, and whom it trusts there
//! (AGNT-01, DL-433).

use crate::error::{Error, ErrorCode, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// The longest file of certificates that is read.
pub const MAX_TRUST_ANCHOR: usize = 64 * 1024;

/// An `https` URL with a host and a path and nothing more. The agent speaks
/// `wss` there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentUrl {
    text: String,
    host: String,
    port: u16,
    path: String,
}

/// A name or an address as it stands in a URL.
fn is_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[') {
        return inner
            .strip_suffix(']')
            .is_some_and(|a| a.parse::<Ipv6Addr>().is_ok());
    }
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    // `10.0.0.300` is no address and no name either.
    let numeric = host
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    host.len() <= 253
        && host.split('.').all(label)
        && (!numeric || host.parse::<Ipv4Addr>().is_ok())
}

impl AgentUrl {
    /// Reads the URL. `None` for every other form.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix("https://")?;
        let plain = |b: u8| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'@' | b'\\');
        if !rest.bytes().all(plain) {
            return None;
        }
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let behind_address = authority.rfind(']').map_or(0, |at| at + 1);
        let (host, port) = match authority[behind_address..].find(':') {
            Some(at) => {
                let (host, port) = authority.split_at(behind_address + at);
                let digits = &port[1..];
                let plain = digits.bytes().all(|b| b.is_ascii_digit());
                let port = digits.parse().ok().filter(|n| plain && *n > 0)?;
                (host, port)
            }
            None => (authority, 443),
        };
        is_host(host).then(|| Self {
            text: text.to_owned(),
            host: host.trim_matches(['[', ']']).to_ascii_lowercase(),
            port,
            path: if path.is_empty() { "/" } else { path }.to_owned(),
        })
    }

    /// The URL as it was written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The host, against which the certificate is judged. An address of IPv6
    /// has no brackets here.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, 443 where none was written.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The path, at least `/`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// The certificates of a PEM text, each as its own block, and nothing of what
/// stands between them. The error says what is wrong and quotes nothing.
///
/// Whether a certificate can be used only the agent sees, which has a TLS
/// library.
pub fn certificates(pem: &str) -> std::result::Result<String, &'static str> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";
    let mut out = String::new();
    let mut lines = pem.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(label) = line.strip_prefix(BEGIN) else {
            continue;
        };
        if label.contains("PRIVATE KEY") {
            return Err("holds a private key");
        }
        if label != "CERTIFICATE-----" {
            return Err("holds something that is no certificate");
        }
        let mut body = String::new();
        loop {
            match lines.next() {
                Some(line) if line.strip_prefix(END) == Some("CERTIFICATE-----") => break,
                Some(line) if !line.starts_with("-----") => body.push_str(line),
                _ => return Err("holds a certificate without an end"),
            }
        }
        // A certificate is one DER sequence.
        let der = STANDARD.decode(&body).unwrap_or_default();
        if der.first() != Some(&0x30) || der.len() < 64 {
            return Err("holds a certificate that cannot be read");
        }
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let mut rest = body.as_str();
        while !rest.is_empty() {
            let (line, more) = rest.split_at(rest.len().min(64));
            out.push_str(line);
            out.push('\n');
            rest = more;
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    if out.is_empty() {
        return Err("holds no certificate");
    }
    Ok(out)
}

/// Reads the file of `agent.trust_anchor`.
pub fn read_trust_anchor(file: &Path) -> Result<String> {
    const KEY: &str = "agent.trust_anchor";
    let refuse = |what: &str| {
        let text = format!("The file of {KEY} {what}.");
        Error::new(ErrorCode::ConfigBadValue, text).with("key", KEY)
    };
    let mut bytes = Vec::new();
    // A pipe would never end, and it cannot be opened without a writer.
    let is_file = std::fs::metadata(file).is_ok_and(|m| m.is_file());
    let read = is_file.then(|| std::fs::File::open(file));
    read.transpose()
        .ok()
        .flatten()
        .and_then(|f| {
            let limit = MAX_TRUST_ANCHOR as u64 + 1;
            f.take(limit).read_to_end(&mut bytes).ok()
        })
        .ok_or_else(|| refuse("is missing or cannot be read"))?;
    if bytes.len() > MAX_TRUST_ANCHOR {
        return Err(refuse("is longer than 64 KiB"));
    }
    let text = String::from_utf8(bytes).map_err(|_| refuse("is no text"))?;
    certificates(&text).map_err(refuse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_is_taken_apart() {
        for (text, host, port, path) in [
            ("https://studio.example.com", "studio.example.com", 443, "/"),
            (
                "https://Studio.example.com:8490/a/b",
                "studio.example.com",
                8490,
                "/a/b",
            ),
            ("https://studio.svc/x", "studio.svc", 443, "/x"),
            ("https://studio/", "studio", 443, "/"),
            ("https://10.0.0.5:1/", "10.0.0.5", 1, "/"),
            ("https://[2001:db8::5]:8490/x", "2001:db8::5", 8490, "/x"),
            ("https://[::1]", "::1", 443, "/"),
        ] {
            let url = AgentUrl::parse(text).unwrap_or_else(|| panic!("{text}"));
            assert_eq!((url.host(), url.port(), url.path()), (host, port, path));
            assert_eq!(url.as_str(), text);
        }
    }

    /// AT-SESS-02, the forms that name no place to dial.
    #[test]
    fn every_other_form_is_refused() {
        for bad in [
            "",
            "https://",
            "https:///x",
            "http://studio.example.com/x",
            "wss://studio.example.com/x",
            "HTTPS://studio.example.com/x",
            "studio.example.com",
            "https://ada@studio.example.com/x",
            "https://ada:secret@studio.example.com/x",
            "https://studio.example.com/x?a=1",
            "https://studio.example.com/x#a",
            "https://studio.example.com:0/x",
            "https://studio.example.com:+1/x",
            "https://studio.example.com:/x",
            "https://studio.example.com:65536/x",
            "https://studio..example.com/x",
            "https://10.0.0.300/x",
            "https://[2001:db8::5/x",
            "https://[studio]/x",
            "https://2001:db8::5/x",
            "https://studio.example.com/a b",
            "https://studio.example.com\\x",
            "https://studio.example.com/\n",
            "https://stüdio.example.com/",
        ] {
            assert_eq!(AgentUrl::parse(bad), None, "{bad:?}");
        }
    }

    fn block(label: &str, first: u8) -> String {
        let body = STANDARD.encode([&[first][..], &[7; 100]].concat());
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    #[test]
    fn only_certificates_go_to_an_agent() {
        let one = block("CERTIFICATE", 0x30);
        let read = certificates(&format!("the root\r\n{one}\n# another\n{one}")).unwrap();
        assert_eq!(read.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(!read.contains("root") && !read.contains("another"));
        assert!(read.lines().all(|l| l.len() <= 64));
        // What was read once is read the same again.
        assert_eq!(certificates(&read).unwrap(), read);

        for (bad, says) in [
            (String::new(), "no certificate"),
            ("nothing".into(), "no certificate"),
            (
                format!("{one}{}", block("PRIVATE KEY", 0x30)),
                "private key",
            ),
            (block("EC PRIVATE KEY", 0x30) + &one, "private key"),
            (block("ENCRYPTED PRIVATE KEY", 0x30), "private key"),
            (block("CERTIFICATE REQUEST", 0x30), "no certificate"),
            (block("CERTIFICATE", 0x31), "cannot be read"),
            (one.replace("MA", "!!"), "cannot be read"),
            (
                one.replace("-----END CERTIFICATE-----", ""),
                "without an end",
            ),
        ] {
            let error = certificates(&bad).unwrap_err();
            assert!(error.contains(says), "{error}: {bad}");
        }
    }

    #[test]
    fn a_trust_anchor_is_a_file_that_can_be_read() {
        let dir = std::env::temp_dir().join(format!("studio-anchor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ca.pem");
        let refused = |what: &str| {
            let error = read_trust_anchor(&file).unwrap_err();
            assert_eq!(error.code, ErrorCode::ConfigBadValue);
            let good = error.message.contains("agent.trust_anchor") && error.message.contains(what);
            assert!(good, "{}", error.message);
        };
        refused("missing");
        let one = block("CERTIFICATE", 0x30);
        std::fs::write(&file, &one).unwrap();
        assert!(read_trust_anchor(&file).is_ok());
        std::fs::write(&file, one + &"x".repeat(MAX_TRUST_ANCHOR)).unwrap();
        refused("64 KiB");
        std::fs::write(&file, [0xff, 0xfe]).unwrap();
        refused("no text");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        refused("cannot be read");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
