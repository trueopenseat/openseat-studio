//! Which Features a repository may use, and what each is pinned to (DCFG-03).

use super::json;
use crate::error::{Error, ErrorCode, Result};
use crate::image::{is_component, is_hash, is_registry, is_tag};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The most bytes of a reference.
const LONGEST: usize = 1024;

/// The name of a Feature, as a file or another Feature writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reference {
    /// In a registry.
    Registry {
        /// The registry and the path without the name, in lower case.
        place: String,
        /// The last component.
        name: String,
        /// The tag. Without a tag and a digest it is `latest`.
        tag: Option<String>,
        /// The digest, `sha256:` and 64 characters.
        digest: Option<String>,
    },
    /// An archive at an HTTPS address.
    Address(String),
    /// A directory of the repository, relative to `.devcontainer/`.
    Local(String),
}

fn is_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(is_hash)
}

/// `1.2.3`, which is no range and does not move.
fn is_full_version(text: &str) -> bool {
    let (numbers, rest) = text.split_once('-').unwrap_or((text, "0"));
    let parts: Vec<_> = numbers.split('.').collect();
    let number = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    parts.len() == 3 && parts.iter().all(|p| number(p)) && !rest.is_empty()
}

/// Joins a relative path to a directory, both of the repository. `None` where
/// it is absolute or leaves the repository.
pub(super) fn join(directory: &str, path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains(['\0', '\\']) {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in directory.split('/').chain(path.split('/')) {
        match part {
            "" | "." => {}
            ".." => drop(parts.pop()?),
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// The directory of a file of the repository.
pub(super) fn directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

impl Reference {
    /// Reads a reference. A local one is relative to the directory of the
    /// configuration, whichever Feature names it.
    #[must_use]
    pub fn parse(text: &str, config_path: &str) -> Option<Self> {
        if text.len() > LONGEST {
            return None;
        }
        if text.starts_with("./") || text.starts_with("../") {
            let path = join(directory(config_path), text)?;
            // The reference tool takes no path with two dots in a name either.
            let path = path.strip_prefix(".devcontainer/")?;
            // For it `./a` and `./a/` are two Features.
            let end = if text.ends_with('/') { "/" } else { "" };
            return (!path.contains("..")).then(|| Self::Local(format!("{path}{end}")));
        }
        if let Some(rest) = text.strip_prefix("https://") {
            let good = |b: u8| b.is_ascii_graphic() && !matches!(b, b'#' | b'?' | b'@' | b'\\');
            let (host, path) = rest.split_once('/')?;
            let host = host.to_ascii_lowercase();
            let fine = is_registry(&host) && rest.bytes().all(good);
            let fine = fine && !path.split('/').any(|p| p == "." || p == "..");
            return fine.then(|| Self::Address(format!("https://{host}/{path}")));
        }
        let text = text.to_ascii_lowercase();
        let (name, digest) = match text.split_once('@') {
            Some((name, digest)) => (name, Some(digest)),
            None => (&text[..], None),
        };
        let (place, name) = name.rsplit_once('/')?;
        let (name, tag) = match name.split_once(':') {
            Some((name, tag)) => (name, Some(tag)),
            None => (name, None),
        };
        let (registry, path) = place.split_once('/')?;
        let good = is_registry(registry)
            && path.split('/').all(is_component)
            && is_component(name)
            && tag.is_none_or(is_tag)
            && digest.is_none_or(is_digest);
        // The reference tool fetches from the new name of this publisher
        // whatever the file says. So this is the name that is judged.
        let path = match path.strip_prefix("devcontainers-contrib") {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                format!("devcontainers-extra{rest}")
            }
            _ => path.to_owned(),
        };
        good.then(|| Self::Registry {
            place: format!("{registry}/{path}"),
            name: name.to_owned(),
            tag: tag.map(str::to_owned),
            digest: digest.map(str::to_owned),
        })
    }

    /// Whether both name the same Feature, whatever the version.
    pub(super) fn is_same_feature(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Registry { place, name, .. },
                Self::Registry {
                    place: p, name: n, ..
                },
            ) => place == p && name == n,
            _ => self == other,
        }
    }
}

/// An entry of `repositories.feature_allowlist`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowed {
    feature: Reference,
    /// Of an address: the digest that its content has.
    content: Option<String>,
}

impl Allowed {
    /// Reads an entry in one of its four forms.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.bytes().any(|b| b.is_ascii_uppercase()) && !text.starts_with("https://") {
            return None;
        }
        let (text, content) = match text.split_once("#sha256=") {
            Some((address, hash)) if is_hash(hash) => (address, Some(format!("sha256:{hash}"))),
            Some(_) => return None,
            None => (text, None),
        };
        let feature = Reference::parse(text, "")?;
        let good = match &feature {
            Reference::Registry { tag, digest, .. } => {
                content.is_none()
                    && !(tag.is_some() && digest.is_some())
                    && tag.as_deref().is_none_or(is_full_version)
            }
            Reference::Address(_) => content.is_some(),
            Reference::Local(_) => false,
        };
        good.then_some(Self { feature, content })
    }

    fn accepts(&self, feature: &Reference, version: Option<&str>, digest: Option<&str>) -> bool {
        let wanted = match &self.feature {
            Reference::Registry { tag, digest, .. } => (tag.as_deref(), digest.as_deref()),
            _ => (None, self.content.as_deref()),
        };
        self.feature.is_same_feature(feature)
            && wanted.0.is_none_or(|v| version == Some(v))
            && wanted.1.is_none_or(|d| digest == Some(d))
    }
}

/// What the lockfile says about one Feature.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Locked {
    version: Option<String>,
    resolved: String,
    integrity: String,
}

/// The lockfile beside the configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lockfile(BTreeMap<String, Locked>);

/// The path of the lockfile of a configuration.
#[must_use]
pub fn lockfile_path(config_path: &str) -> String {
    let name = config_path.rsplit('/').next().unwrap_or_default();
    let dot = if name.starts_with('.') { "." } else { "" };
    join(
        directory(config_path),
        &format!("{dot}devcontainer-lock.json"),
    )
    .unwrap_or_default()
}

impl Lockfile {
    /// Reads the file.
    pub fn read(text: &[u8]) -> Result<Self> {
        let refuse =
            |why: &str| Error::new(ErrorCode::EnvironmentConfigInvalid, why).with("file", "lock");
        let value = json::read(text).map_err(|p| super::unreadable("lock", "The lockfile", &p))?;
        let features = value.value.get("features").and_then(Value::as_object);
        let features = features.ok_or_else(|| refuse("The lockfile has no `features`."))?;
        let text = |entry: &Value, name| entry.get(name)?.as_str().map(str::to_owned);
        let entry = |(reference, entry): (&String, &Value)| {
            let locked = Locked {
                version: text(entry, "version"),
                resolved: text(entry, "resolved")?,
                integrity: text(entry, "integrity")?,
            };
            Some((reference.clone(), locked))
        };
        let entries: Option<_> = features.iter().map(entry).collect();
        entries
            .map(Self)
            .ok_or_else(|| refuse("An entry of the lockfile has no `resolved` or no `integrity`."))
    }

    /// The entries for Features that nothing asked for, each worth a warning.
    pub fn without<'a>(&'a self, used: &'a [&str]) -> impl Iterator<Item = &'a str> {
        let names = self.0.keys().map(String::as_str);
        names.filter(|name| !used.contains(name))
    }
}

/// What the resolver job found under a reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The digest of the Feature: of its manifest, its archive or its files.
    pub digest: String,
    /// The text of its `devcontainer-feature.json`.
    pub metadata: String,
}

/// What the operator allows.
#[derive(Clone, Debug)]
pub struct Policy {
    /// `repositories.feature_allowlist`.
    pub allowed: Vec<Allowed>,
    /// `repositories.allow_local_features`.
    pub local: bool,
    /// `repositories.require_frozen_lockfile`.
    pub frozen: bool,
}

/// A refusal that names the Feature.
pub(super) fn not_allowed(reference: &str, why: &str) -> Error {
    Error::new(
        ErrorCode::EnvironmentFeatureNotAllowed,
        format!("A Feature {why}"),
    )
    .with("feature", reference)
}

impl Policy {
    /// Judges one Feature of the file or of the closure, before the resolver
    /// has fetched it and once more with its `version` and `digest`
    /// afterwards. The answer is the digest that the resolver has to fetch,
    /// where one is known already; a local Feature has none.
    pub fn judge(
        &self,
        reference: &str,
        config_path: &str,
        lock: &Lockfile,
        found: Option<(&str, &str)>,
    ) -> Result<Option<String>> {
        let refuse = |why| Err(not_allowed(reference, why));
        let Some(feature) = Reference::parse(reference, config_path) else {
            if reference.starts_with('.') || reference.starts_with('/') {
                return Err(Error::new(
                    ErrorCode::EnvironmentConfigInvalid,
                    "The path of a Feature leaves the directory `.devcontainer/`.",
                )
                .with("property", "features")
                .with("feature", reference));
            }
            return refuse(
                "has a name in none of the known forms, `registry/path/name` with a version or a digest.",
            );
        };
        if let Reference::Local(_) = feature {
            return if self.local {
                Ok(None)
            } else {
                refuse("lies in the repository, and such Features are switched off.")
            };
        }
        let (tag, own) = match &feature {
            Reference::Registry { tag, digest, .. } => (tag.as_deref(), digest.as_deref()),
            _ => (None, None),
        };
        let locked = lock.0.get(reference);
        let digest = match locked {
            Some(locked) => {
                let resolved = Reference::parse(&locked.resolved, "");
                let same = resolved
                    .as_ref()
                    .is_some_and(|r| r.is_same_feature(&feature));
                let pin = match resolved {
                    Some(Reference::Registry { digest, .. }) => digest,
                    _ => Some(locked.integrity.clone()).filter(|d| is_digest(d)),
                };
                // The reference tool goes by `integrity` alone.
                if !same || pin.as_ref() != Some(&locked.integrity) {
                    return refuse("has an entry in the lockfile that does not pin it.");
                }
                pin
            }
            None if self.frozen => return refuse("has no entry in the lockfile."),
            None => own.map(str::to_owned),
        };
        let pinned = digest.is_some() || tag.is_some_and(is_full_version);
        if !pinned {
            return refuse("is named without a digest and without a full version.");
        }
        let another = |known: Option<&str>| known.is_some() && known != digest.as_deref();
        if digest.is_some() && (another(own) || another(found.map(|(_, digest)| digest))) {
            return refuse("has another digest than the one that is asked for.");
        }
        let version = found
            .map(|(version, _)| version)
            .or(locked.and_then(|l| l.version.as_deref()))
            .or(tag);
        let known = found.map(|(_, digest)| digest).or(digest.as_deref());
        if !self
            .allowed
            .iter()
            .any(|a| a.accepts(&feature, version, known))
        {
            return refuse("is not on the list of the operator.");
        }
        Ok(digest)
    }
}

/// The most bytes of the options of one Feature. They stand in one argument
/// of a program, and Linux takes 128 KiB there.
const LARGEST_OPTIONS: usize = 64 << 10;

/// The options of a Feature: one text, one switch, or some of both by name.
pub(super) fn check_options(reference: &str, options: &Value) -> Result<()> {
    let simple = |v: &Value| v.is_string() || v.is_boolean();
    let several = |o: &Map<String, Value>| o.values().all(simple);
    let why = if !simple(options) && !options.as_object().is_some_and(several) {
        "An option of a Feature is neither a text nor `true` or `false`."
    } else if options.to_string().len() > LARGEST_OPTIONS {
        "The options of a Feature are larger than 64 KiB."
    } else {
        return Ok(());
    };
    Err(Error::new(ErrorCode::EnvironmentConfigInvalid, why)
        .with("property", "features")
        .with("feature", reference))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CONFIG: &str = ".devcontainer/devcontainer.json";
    const A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn a_reference_has_one_of_three_forms() {
        let local = |text, config| match Reference::parse(text, config) {
            Some(Reference::Local(path)) => Some(path),
            _ => None,
        };
        assert_eq!(local("./a", CONFIG), Some("a".into()));
        assert_eq!(local("./x/../a/", CONFIG), Some("a/".into()));
        assert_eq!(
            local("../a", ".devcontainer/one/devcontainer.json"),
            Some("a".into())
        );
        assert_eq!(
            local("./.devcontainer/a", ".devcontainer.json"),
            Some("a".into())
        );
        for (bad, config) in [
            ("../a", CONFIG),
            ("./../a", CONFIG),
            ("./", CONFIG),
            ("./a..b", CONFIG),
            ("../../../.devcontainer/a", CONFIG),
            ("./a", ".devcontainer.json"),
            ("/a", CONFIG),
            ("./a\\..\\..", CONFIG),
        ] {
            assert_eq!(Reference::parse(bad, config), None, "{bad}");
        }
        assert_eq!(
            Reference::parse(&format!("GHCR.io/A/b/C:1@{A}"), CONFIG),
            Some(Reference::Registry {
                place: "ghcr.io/a/b".into(),
                name: "c".into(),
                tag: Some("1".into()),
                digest: Some(A.into())
            })
        );
        for bad in [
            "node",
            "a/b/c",
            "ghcr.io/a",
            "ghcr.io/a/b@sha256:1",
            "ghcr.io/a//b",
            "ghcr.io/a/../b",
            "ghcr.io/a/b:",
            "http://a.example/b.tgz",
            "https://a.example",
            "https://user@a.example/b.tgz",
            "https://a.example/b.tgz?x",
            "https://a.example/../b.tgz",
            &format!("./{}", "x".repeat(LONGEST)),
            "",
        ] {
            assert_eq!(Reference::parse(bad, CONFIG), None, "{bad}");
        }
    }

    #[test]
    fn an_entry_of_the_list_has_one_of_four_forms() {
        for good in [
            "ghcr.io/a/b",
            "ghcr.io/a/b:1.2.3",
            &format!("ghcr.io/a/b@{A}"),
            &format!("https://a.example/B.tgz#sha256={}", &A[7..]),
        ] {
            assert!(Allowed::parse(good).is_some(), "{good}");
        }
        for bad in [
            "ghcr.io/a/*",
            "ghcr.io/a/b:1",
            "ghcr.io/a/b:latest",
            "ghcr.io/A/b",
            &format!("ghcr.io/a/b:1.2.3@{A}"),
            "https://a.example/b.tgz",
            "https://a.example/b.tgz#sha256=12",
            &format!("ghcr.io/a/b#sha256={}", &A[7..]),
            "./a",
            "a",
        ] {
            assert!(Allowed::parse(bad).is_none(), "{bad}");
        }
    }

    fn lock(entries: &[(&str, &str, &str, &str)]) -> Lockfile {
        let entries = entries.iter().map(|(name, version, resolved, integrity)| {
            let entry = serde_json::json!({
                "version": version, "resolved": resolved, "integrity": integrity
            });
            ((*name).to_owned(), entry)
        });
        let features: Map<_, _> = entries.collect();
        Lockfile::read(
            serde_json::json!({ "features": features })
                .to_string()
                .as_bytes(),
        )
        .unwrap()
    }

    fn policy(allowed: &[&str], frozen: bool) -> Policy {
        Policy {
            allowed: allowed.iter().map(|a| Allowed::parse(a).unwrap()).collect(),
            local: true,
            frozen,
        }
    }

    #[test]
    fn a_feature_is_allowed_and_pinned_or_refused() {
        let ask = |policy: &Policy, reference: &str, lock: &Lockfile, found| {
            policy
                .judge(reference, CONFIG, lock, found)
                .map_err(|e| (e.code, e.detail["feature"] == reference))
        };
        let refused = Err((ErrorCode::EnvironmentFeatureNotAllowed, true));
        let one = "ghcr.io/a/b:1";
        let locked = lock(&[(one, "1.2.3", &format!("ghcr.io/a/b@{A}"), A)]);
        let none = Lockfile::default();
        let any = policy(&["ghcr.io/a/b"], true);
        assert_eq!(ask(&any, one, &locked, None), Ok(Some(A.into())));
        assert_eq!(
            ask(&any, one, &locked, Some(("1.2.3", A))),
            Ok(Some(A.into()))
        );
        // Another content than the pin, no entry, another name.
        assert_eq!(ask(&any, one, &locked, Some(("1.2.3", B))), refused);
        assert_eq!(ask(&any, one, &none, None), refused);
        assert_eq!(ask(&any, "ghcr.io/a/b", &locked, None), refused);
        assert_eq!(ask(&policy(&[], true), one, &locked, None), refused);
        assert_eq!(
            ask(&policy(&["ghcr.io/a/bc"], true), one, &locked, None),
            refused
        );
        // An entry that leads to another Feature, or whose two digests differ.
        for (resolved, integrity) in [
            (format!("ghcr.io/evil/b@{A}"), A),
            (format!("ghcr.io/a/b@{A}"), B),
            ("ghcr.io/a/b:1.2.3".into(), A),
            (format!("ghcr.io/a/b@{A}"), "sha512:1"),
        ] {
            let lock = lock(&[(one, "1.2.3", &resolved, integrity)]);
            assert_eq!(ask(&any, one, &lock, None), refused, "{resolved}");
        }
        // The version is what the content says, once it is known.
        let version = policy(&["ghcr.io/a/b:1.2.3"], true);
        assert_eq!(ask(&version, one, &locked, None), Ok(Some(A.into())));
        assert_eq!(ask(&version, one, &locked, Some(("1.2.4", A))), refused);
        // Without the frozen lockfile a digest or a full version is enough.
        let free = policy(&["ghcr.io/a/b"], false);
        let digest = format!("ghcr.io/a/b@{B}");
        assert_eq!(ask(&free, &digest, &none, None), Ok(Some(B.into())));
        assert_eq!(ask(&free, &digest, &none, Some(("1.0.0", A))), refused);
        assert_eq!(ask(&free, "ghcr.io/a/b:1.2.3", &none, None), Ok(None));
        for floating in ["ghcr.io/a/b", "ghcr.io/a/b:latest", "ghcr.io/a/b:1.2"] {
            assert_eq!(ask(&free, floating, &none, None), refused);
        }
        // Local ones.
        assert_eq!(ask(&any, "./x", &none, None), Ok(None));
        assert_eq!(
            ask(&any, "../x", &none, None),
            Err((ErrorCode::EnvironmentConfigInvalid, true))
        );
        let off = Policy {
            local: false,
            ..any
        };
        assert_eq!(ask(&off, "./x", &none, None), refused);
        assert_eq!(ask(&off, "node", &none, None), refused);
    }

    #[test]
    fn an_address_is_pinned_by_its_content() {
        let name = "https://a.example/x/devcontainer-feature-b.tgz";
        let one = policy(&[&format!("{name}#sha256={}", &A[7..])], true);
        let ask = |lock: &Lockfile| one.judge(name, CONFIG, lock, None).ok();
        assert_eq!(
            ask(&lock(&[(name, "1.0.0", name, A)])),
            Some(Some(A.into()))
        );
        assert_eq!(ask(&lock(&[(name, "1.0.0", name, B)])), None);
        assert_eq!(
            ask(&lock(&[(name, "1.0.0", "https://b.example/b.tgz", A)])),
            None
        );
    }

    #[test]
    fn options_have_a_form_and_a_bound() {
        let check = |options| check_options("a", &options).map_err(|e| e.code);
        for good in [
            json!("1"),
            json!(true),
            json!({}),
            json!({"a": "1", "b": false}),
        ] {
            assert_eq!(check(good), Ok(()));
        }
        let large = "x".repeat(LARGEST_OPTIONS);
        for bad in [
            json!(null),
            json!(1),
            json!([]),
            json!({"a": 1}),
            json!({"a": large}),
        ] {
            assert_eq!(check(bad), Err(ErrorCode::EnvironmentConfigInvalid));
        }
    }

    #[test]
    fn a_lockfile_is_read_with_the_same_bounds() {
        assert_eq!(
            lockfile_path(CONFIG),
            ".devcontainer/devcontainer-lock.json"
        );
        assert_eq!(
            lockfile_path(".devcontainer.json"),
            ".devcontainer-lock.json"
        );
        for bad in [
            "",
            "[]",
            "{}",
            r#"{"features": {"a": {}}}"#,
            r#"{"features": {}, "features": {}}"#,
        ] {
            let code = Lockfile::read(bad.as_bytes()).unwrap_err().code;
            assert_eq!(code, ErrorCode::EnvironmentConfigInvalid, "{bad}");
        }
        let two = lock(&[("a", "", "", ""), ("b", "", "", "")]);
        assert_eq!(two.without(&["a"]).collect::<Vec<_>>(), ["b"]);
    }
}
