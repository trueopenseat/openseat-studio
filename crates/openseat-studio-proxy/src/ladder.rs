//! Whether this installation has what `content.level` claims (ORIG-02,
//! OPEN-04, OPEN-05). The open of a session asks it, and so does `check`.
//!
//! Only facts that the server holds itself count: the names in the
//! configuration, the Public Suffix List and the certificate of the content
//! domain. DNS is the business of `check`.

use openseat_studio_types::config::{Config, Level};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::time::Timestamp;
use rustls::client::verify_server_name;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::ParsedCertificate;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

/// The list has about 330 KB. A file far beyond it is not the list.
const MOST_BYTES: u64 = 8 * 1024 * 1024;

/// The lines around the two sections of the list, in their order. A file
/// that lacks one is another file, or was cut off.
const SECTIONS: [&str; 4] = [
    "// ===BEGIN ICANN DOMAINS===",
    "// ===END ICANN DOMAINS===",
    "// ===BEGIN PRIVATE DOMAINS===",
    "// ===END PRIVATE DOMAINS===",
];

#[derive(Clone, Copy, Debug, Default)]
struct Rule {
    /// The name itself is a suffix.
    plain: bool,
    /// Each name directly under it is one.
    wildcard: bool,
    /// The name is no suffix in spite of a wildcard.
    exception: bool,
}

/// The rules of the Public Suffix List, of both of its sections, by the name
/// that they are about.
#[derive(Clone, Debug)]
pub struct SuffixList(HashMap<String, Rule>);

impl SuffixList {
    /// The list in the file that `content.public_suffix_list` names, or what
    /// is wrong with that file. The Studio ships no copy, and without the
    /// list nothing is known and nothing is guessed (DL-338).
    pub fn load(file: &Path) -> std::result::Result<Self, String> {
        let read = || {
            // The open of a pipe would wait for a writer.
            if !std::fs::metadata(file)?.is_file() {
                return Err(std::io::Error::other("not a regular file"));
            }
            let mut bytes = Vec::new();
            let file = std::fs::File::open(file)?;
            file.take(MOST_BYTES + 1).read_to_end(&mut bytes)?;
            Ok(bytes)
        };
        let bytes = read().map_err(|e| format!("cannot be read: {e}"))?;
        let list = || {
            let text = std::str::from_utf8(&bytes).ok()?;
            let mut lines = text.lines().map(str::trim_end);
            let whole = SECTIONS.iter().all(|mark| lines.any(|line| line == *mark));
            (whole && bytes.len() as u64 <= MOST_BYTES).then(|| Self::parse(text))?
        };
        list().ok_or_else(|| "is not the Public Suffix List, or not all of it".to_owned())
    }

    /// Reads the rules in a text. A text without a rule is no list.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut rules: HashMap<String, Rule> = HashMap::new();
        for line in text.lines() {
            // A rule ends at the first space.
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            if rule.starts_with("//") {
                continue;
            }
            let name = rule.trim_start_matches('!').trim_start_matches("*.");
            // A rule that cannot be written in ASCII matches no name of a
            // configuration, which is always in ASCII.
            let Some(name) = ascii_name(name) else {
                continue;
            };
            let entry = rules.entry(name).or_default();
            if rule.starts_with('!') {
                entry.exception = true;
            } else if rule.starts_with("*.") {
                entry.wildcard = true;
            } else {
                entry.plain = true;
            }
        }
        (!rules.is_empty()).then_some(Self(rules))
    }

    /// Whether the list has `name` as a suffix, so that the names directly
    /// under it are sites of their own.
    #[must_use]
    pub fn lists(&self, name: &str) -> bool {
        let rule = self.rule(name);
        let by_wildcard = || {
            name.split_once('.')
                .is_some_and(|(_, parent)| self.rule(parent).wildcard)
        };
        !rule.exception && (rule.plain || by_wildcard())
    }

    fn rule(&self, name: &str) -> Rule {
        self.0.get(name).copied().unwrap_or_default()
    }

    /// The registrable domain of a name: its public suffix and one label
    /// more. A name that is a suffix itself has none.
    #[must_use]
    pub fn registrable<'n>(&self, name: &'n str) -> Option<&'n str> {
        self.registrable_without(name, None)
    }

    /// [`Self::registrable`] as if the list did not have `without`.
    fn registrable_without<'n>(&self, name: &'n str, without: Option<&str>) -> Option<&'n str> {
        // From the whole name to its last label, so the first match is the
        // longest one. The last label is a suffix without any rule.
        let mut under = None;
        let mut rest = name;
        loop {
            if self.rule(rest).exception {
                return Some(rest);
            }
            let Some((_, next)) = rest.split_once('.') else {
                return under;
            };
            if Some(rest) != without && self.lists(rest) {
                return under;
            }
            under = Some(rest);
            rest = next;
        }
    }

    /// How the content domain stands to the Studio host.
    ///
    /// An entry of the list for the content domain itself does not count: it
    /// is reported, and no level rests on it.
    #[must_use]
    pub fn relation(&self, content: &str, studio: &str) -> Relation {
        let site = |name| {
            self.registrable_without(name, Some(content))
                .map_or_else(|| name.to_owned(), str::to_owned)
        };
        if site(content) == site(studio) {
            Relation::SameSite
        } else {
            Relation::Separate
        }
    }
}

/// A name with every label in its ASCII form, in lower case.
fn ascii_name(name: &str) -> Option<String> {
    let labels: Option<Vec<String>> = name
        .split('.')
        .map(|label| {
            if label.is_empty() {
                None
            } else if label.is_ascii() {
                Some(label.to_ascii_lowercase())
            } else {
                punycode(&label.to_lowercase()).map(|p| format!("xn--{p}"))
            }
        })
        .collect();
    labels.map(|l| l.join("."))
}

/// Encodes a label as RFC 3492 says. `None` for one that is far too long.
fn punycode(label: &str) -> Option<String> {
    const BASE: u32 = 36;
    const T_MAX: u32 = 26;
    // a to z, and then 0 to 9.
    let digit = |d: u32| char::from_digit((d + 10) % BASE, BASE);
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = u32::try_from(out.len()).ok()?;
    let total = u32::try_from(label.chars().count()).ok()?;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias, mut done) = (128_u32, 0_u32, 72_u32, basic);
    while done < total {
        let next = label.chars().map(u32::from).filter(|c| *c >= n).min()?;
        delta = delta.checked_add((next - n).checked_mul(done + 1)?)?;
        n = next;
        for c in label.chars().map(u32::from) {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c != n {
                continue;
            }
            let mut q = delta;
            let mut k = BASE;
            loop {
                let t = k.saturating_sub(bias).clamp(1, T_MAX);
                if q < t {
                    break;
                }
                out.push(digit(t + (q - t) % (BASE - t))?);
                q = (q - t) / (BASE - t);
                k += BASE;
            }
            out.push(digit(q)?);
            // The next number is expected to be of the size of this one.
            let mut d = if done == basic {
                delta / 700
            } else {
                delta / 2
            };
            d += d / (done + 1);
            bias = 0;
            while d > (BASE - 1) * T_MAX / 2 {
                d /= BASE - 1;
                bias += BASE;
            }
            bias += BASE * d / (d + 38);
            delta = 0;
            done += 1;
        }
        delta = delta.checked_add(1)?;
        n += 1;
    }
    Some(out)
}

/// How two hosts stand to each other in a browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// Their registrable domains differ.
    Separate,
    /// They share one, so they are the same site and share parent cookies.
    SameSite,
}

/// What the first certificate of a file says.
#[derive(Clone, Debug)]
pub struct Certificate {
    der: CertificateDer<'static>,
    /// It is not valid before.
    pub not_before: Timestamp,
    /// It is not valid after.
    pub not_after: Timestamp,
}

impl Certificate {
    /// Reads the first certificate of a PEM file. The answer of a failure is
    /// a text that follows the name of the key.
    pub fn read(file: &Path) -> std::result::Result<Self, String> {
        let der = CertificateDer::from_pem_file(file)
            .map_err(|e| format!("cannot be read as a certificate chain: {e}"))?;
        let (not_before, not_after) =
            validity(&der).ok_or("holds a certificate that cannot be understood")?;
        Ok(Self {
            der,
            not_before,
            not_after,
        })
    }

    /// Whether a browser accepts it for this host.
    #[must_use]
    pub fn names(&self, host: &str) -> bool {
        let Ok(name) = ServerName::try_from(host) else {
            return false;
        };
        ParsedCertificate::try_from(&self.der)
            .is_ok_and(|parsed| verify_server_name(&parsed, &name).is_ok())
    }

    /// Whether it is good for the hosts of all sessions under a domain.
    #[must_use]
    pub fn covers(&self, domain: &str) -> bool {
        // No certificate names this host, so only a wildcard accepts it.
        self.names(&format!("openseat-studio-wildcard-probe.{domain}"))
    }
}

/// One element of DER: its tag, what it holds and what follows it.
fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let (bytes, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
        if bytes.is_empty() || bytes.len() > 4 {
            return None;
        }
        let len = bytes.iter().fold(0, |n, b| (n << 8) | usize::from(*b));
        (len, rest)
    };
    let (held, rest) = rest.split_at_checked(len)?;
    Some((tag, held, rest))
}

/// The two dates of a certificate (RFC 5280, 4.1).
fn validity(certificate: &[u8]) -> Option<(Timestamp, Timestamp)> {
    const VERSION: u8 = 0xa0;
    let (_, certificate, _) = element(certificate)?;
    let (_, mut fields, _) = element(certificate)?;
    if fields.first() == Some(&VERSION) {
        fields = element(fields)?.2;
    }
    // The serial number, the algorithm and the issuer.
    for _ in 0..3 {
        fields = element(fields)?.2;
    }
    let (_, dates, _) = element(fields)?;
    let (tag, before, rest) = element(dates)?;
    let before = date(tag, before)?;
    let (tag, after, _) = element(rest)?;
    Some((before, date(tag, after)?))
}

/// A `UTCTime` or a `GeneralizedTime`.
fn date(tag: u8, text: &[u8]) -> Option<Timestamp> {
    let text = std::str::from_utf8(text).ok()?;
    let text = match tag {
        0x17 if text.len() == 13 => {
            let century = if text.get(..2)? < "50" { "20" } else { "19" };
            format!("{century}{text}")
        }
        0x18 if text.len() == 15 => text.to_owned(),
        _ => return None,
    };
    let part = |from: usize, to: usize| text.get(from..to);
    Timestamp::parse(&format!(
        "{}-{}-{}T{}:{}:{}.000Z",
        part(0, 4)?,
        part(4, 6)?,
        part(6, 8)?,
        part(8, 10)?,
        part(10, 12)?,
        part(12, 14)?
    ))
    .ok()
}

/// The facts behind `content.level`. They are read once: the server takes no
/// new certificate while it runs.
#[derive(Clone, Debug)]
pub struct Ladder {
    /// Why nothing may be opened, whatever the time is.
    refused: Option<&'static str>,
    /// The dates of the content certificate, where the Studio holds one.
    dates: Option<(Timestamp, Timestamp)>,
}

impl Ladder {
    /// The facts of this host.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        let list = SuffixList::load(&config.content.public_suffix_list);
        Self::with(config, list.as_ref().ok())
    }

    /// The facts of this host with this list.
    #[must_use]
    pub fn with(config: &Config, list: Option<&SuffixList>) -> Self {
        let Some(domain) = &config.content.domain else {
            return Self {
                refused: None,
                dates: None,
            };
        };
        // Only the full level claims a site of its own. The others claim
        // nothing that the relation could contradict.
        let mut refused = match list.map(|l| l.relation(domain, &config.server.host)) {
            _ if config.content.level != Level::Full => None,
            Some(Relation::Separate) => None,
            Some(Relation::SameSite) => {
                Some("the content domain and the Studio host are the same site")
            }
            None => Some("the file of content.public_suffix_list is missing or is not the list"),
        };
        let mut dates = None;
        if let Some(tls) = &config.content.tls {
            match Certificate::read(&tls.cert) {
                Ok(certificate) if certificate.covers(domain) => {
                    dates = Some((certificate.not_before, certificate.not_after));
                }
                Ok(_) => {
                    refused = Some("the content certificate does not cover the content domain")
                }
                Err(_) => refused = Some("the content certificate cannot be read"),
            }
        }
        if let Some(why) = refused {
            tracing::error!("no session can be opened: {why}; run openseat-studio check");
        }
        Self { refused, dates }
    }

    /// Refuses an open that the facts do not support. No session is served at
    /// a weaker level instead (INV-PRXY-06).
    pub fn admit(&self, now: Timestamp) -> Result<()> {
        let in_time = self
            .dates
            .is_none_or(|(from, to)| (from..=to).contains(&now));
        if self.refused.is_none() && in_time {
            Ok(())
        } else {
            Err(Error::of(ErrorCode::ProxyLadderRefused))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Relation::{SameSite, Separate};

    /// Rules of every form, written for this test.
    const LIST: &str = "// ===BEGIN ICANN DOMAINS===\n\
        com\norg\nuk\nco.uk trailing words\n\n*.ck\n!www.ck\nJP\n香港\n公司.香港\nmünchen.example\n\
        // ===BEGIN PRIVATE DOMAINS===\nhosting.example\n*.compute.example\nlisted.org\n";

    fn list() -> SuffixList {
        SuffixList::parse(LIST).unwrap()
    }

    #[test]
    fn the_longest_rule_gives_the_registrable_domain() {
        for (name, expected) in [
            ("com", None),
            ("example.com", Some("example.com")),
            ("a.b.example.com", Some("example.com")),
            ("co.uk", None),
            ("a.example.co.uk", Some("example.co.uk")),
            ("example.uk", Some("example.uk")),
            // No rule: the last label is the suffix.
            ("a.b.unknown", Some("b.unknown")),
            ("localhost", None),
            ("a.b.jp", Some("b.jp")),
            // A wildcard, and its exception.
            ("shop.ck", None),
            ("a.b.shop.ck", Some("b.shop.ck")),
            ("a.www.ck", Some("www.ck")),
            // The private section counts like the other.
            ("a.b.hosting.example", Some("b.hosting.example")),
            ("x.eu.compute.example", Some("x.eu.compute.example")),
            ("compute.example", Some("compute.example")),
            // Names that are not ASCII in the list.
            ("a.b.xn--j6w193g", Some("b.xn--j6w193g")),
            ("a.xn--55qx5d.xn--j6w193g", Some("a.xn--55qx5d.xn--j6w193g")),
            ("a.xn--mnchen-3ya.example", Some("a.xn--mnchen-3ya.example")),
        ] {
            assert_eq!(list().registrable(name), expected, "{name}");
        }
    }

    #[test]
    fn a_label_has_the_known_punycode() {
        for (label, expected) in [
            ("münchen", "mnchen-3ya"),
            ("bücher", "bcher-kva"),
            ("香港", "j6w193g"),
            ("中国", "fiqs8s"),
            ("рф", "p1ai"),
        ] {
            assert_eq!(punycode(label).as_deref(), Some(expected));
        }
    }

    #[test]
    fn the_relation_is_not_a_matter_of_the_last_two_labels() {
        for (content, studio, expected) in [
            ("example-sessions.org", "studio.example.org", Separate),
            ("sessions.example.org", "studio.example.org", SameSite),
            ("example.org", "studio.example.org", SameSite),
            ("a.co.uk", "b.co.uk", Separate),
            ("one.hosting.example", "two.hosting.example", Separate),
            // AT-PRXY-05-6: an entry for the content domain itself changes
            // nothing.
            ("listed.org", "studio.example.org", Separate),
            ("listed.org", "studio.listed.org", SameSite),
        ] {
            assert_eq!(list().relation(content, studio), expected, "{content}");
        }
        assert!(list().lists("listed.org") && !list().lists("example.org"));
        assert!(list().lists("eu.compute.example") && !list().lists("www.ck"));
    }

    #[test]
    fn a_file_that_is_no_list_is_no_list() {
        assert!(SuffixList::parse("").is_none());
        assert!(SuffixList::parse("// only words\n\n").is_none());
        for file in ["/nonexistent", "/dev/zero", "/etc"] {
            let error = SuffixList::load(Path::new(file)).unwrap_err();
            assert!(error.starts_with("cannot be read: "), "{file}: {error}");
        }
    }

    /// AT-PRXY-01-5, the variant without a list: the file that the
    /// configuration names decides, and no other rule takes its place.
    #[test]
    fn the_list_is_the_file_of_the_configuration() {
        let dir = Certificates::new();
        let write = |name: &str, bytes: &[u8]| {
            let file = dir.0.join(name);
            std::fs::write(&file, bytes).unwrap();
            file
        };
        let with = |file: &Path| {
            let mut config = config("full", "example-sessions.org", None);
            config.content.public_suffix_list = file.to_owned();
            Ladder::of(&config).admit(at("2026-06-01T00:00:00.000Z"))
        };
        let whole = SECTIONS.join("\norg\n");
        assert!(with(&write("list", whole.as_bytes())).is_ok());
        assert!(with(&write("crlf", whole.replace('\n', "\r\n").as_bytes())).is_ok());

        let mut large = whole.clone().into_bytes();
        large.resize(MOST_BYTES as usize + 1, b'\n');
        let latin = [whole.as_bytes(), b"m\xfcnchen\n"].concat();
        let page = b"<html><body>Not found</body></html>\n";
        for (name, bytes) in [
            ("empty", &b""[..]),
            ("page", page),
            ("rules alone", b"com\norg\n"),
            ("cut off", &whole.as_bytes()[..whole.len() - 10]),
            ("no rules", SECTIONS.join("\n").as_bytes()),
            ("not UTF-8", &latin),
            ("too large", &large),
        ] {
            let file = write(name, bytes);
            let error = SuffixList::load(&file).unwrap_err();
            assert!(error.contains("is not the Public Suffix List"), "{name}");
            let error = with(&file).unwrap_err();
            assert_eq!(error.code, ErrorCode::ProxyLadderRefused, "{name}");
        }
        let error = with(&dir.0.join("missing")).unwrap_err();
        assert_eq!(error.code, ErrorCode::ProxyLadderRefused);
    }

    #[test]
    fn a_broken_certificate_is_an_error_and_no_panic() {
        for bytes in [
            &[][..],
            &[0x30],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x80, 0, 0],
        ] {
            assert!(validity(bytes).is_none());
        }
        assert!(Certificate::read(Path::new("/nonexistent")).is_err());
    }

    /// A directory with certificates of different names and dates.
    struct Certificates(std::path::PathBuf);

    impl Certificates {
        fn new() -> Self {
            let name = format!("studio-ladder-{}", uuid::Uuid::new_v4());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, names: &[&str], from: i32, to: i32) -> std::path::PathBuf {
            let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
            let mut params = rcgen::CertificateParams::new(names).unwrap();
            params.not_before = rcgen::date_time_ymd(from, 1, 2);
            params.not_after = rcgen::date_time_ymd(to, 1, 2);
            let key = rcgen::KeyPair::generate().unwrap();
            let file = self.0.join("cert.pem");
            std::fs::write(&file, params.self_signed(&key).unwrap().pem()).unwrap();
            file
        }
    }

    impl Drop for Certificates {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap()
    }

    #[test]
    fn a_certificate_gives_its_dates_and_names() {
        let dir = Certificates::new();
        // The years from 2050 have another form in the file.
        for (from, to) in [(2020, 2049), (2020, 2050), (1999, 2101)] {
            let file = dir.write(&["*.sessions.example.org", "studio.example.org"], from, to);
            let certificate = Certificate::read(&file).unwrap();
            assert_eq!(
                certificate.not_before,
                at(&format!("{from}-01-02T00:00:00.000Z"))
            );
            assert_eq!(
                certificate.not_after,
                at(&format!("{to}-01-02T00:00:00.000Z"))
            );
            assert!(certificate.covers("sessions.example.org"));
            assert!(!certificate.covers("example.org"));
            assert!(certificate.names("studio.example.org"));
            assert!(!certificate.names("other.example.org"));
        }
    }

    fn config(level: &str, domain: &str, cert: Option<&Path>) -> Config {
        let tls = cert.map_or(String::new(), |c| {
            format!("tls_cert = {c:?}\ntls_key_file = \"/etc/x.key\"\n")
        });
        let text = format!(
            "[server]\nhost = \"studio.example.org\"\nlisten = \"127.0.0.1:8490\"\n\
             [content]\ndomain = \"{domain}\"\nlevel = \"{level}\"\n{tls}\
             [[backends]]\nname = \"local\"\nkind = \"systemd\"\ndefault = true\n"
        );
        Config::parse(&text).unwrap()
    }

    /// AT-PRXY-05-4, AT-PRXY-05-5: what the facts do not support is refused,
    /// and never served at a weaker level.
    #[test]
    fn an_open_needs_the_facts_of_its_level() {
        let list = list();
        let now = at("2026-06-01T00:00:00.000Z");
        let refused = |config: &Config, list: Option<&SuffixList>| match Ladder::with(config, list)
            .admit(now)
        {
            Ok(()) => false,
            Err(error) => {
                assert_eq!(error.code, ErrorCode::ProxyLadderRefused);
                true
            }
        };
        for (level, domain, listed, expected) in [
            ("full", "example-sessions.org", true, false),
            ("full", "sessions.example.org", true, true),
            // Nobody knows, so nobody confirms the claim.
            ("full", "example-sessions.org", false, true),
            ("subdomain", "sessions.example.org", true, false),
            ("subdomain", "sessions.example.org", false, false),
            ("per-name", "sessions.example.org", false, false),
        ] {
            let list = listed.then_some(&list);
            let got = refused(&config(level, domain, None), list);
            assert_eq!(got, expected, "{level} {domain} {listed}");
        }

        let dir = Certificates::new();
        for (name, from, to, expected) in [
            ("*.example-sessions.org", 2026, 2027, false),
            ("example-sessions.org", 2026, 2027, true),
            ("*.example-sessions.org", 2024, 2025, true),
            ("*.example-sessions.org", 2027, 2028, true),
        ] {
            let file = dir.write(&[name], from, to);
            let config = config("full", "example-sessions.org", Some(&file));
            assert_eq!(refused(&config, Some(&list)), expected, "{name} {to}");
        }
        let gone = config("subdomain", "sessions.example.org", Some(&dir.0.join("no")));
        assert!(refused(&gone, Some(&list)));
    }
}
