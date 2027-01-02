//! What names an image of a container: a reference to a registry, or the id
//! of an image that is in the storage already (CNTR-01).

use serde::{Deserialize, Serialize};

/// More than any registry takes.
const LONGEST: usize = 512;
/// The registries take a path of at most so many characters.
const LONGEST_NAME: usize = 255;

/// The reference of an image, or its id.
///
/// Every reference names its registry. A short name such as `ubuntu` means
/// what the search list of the host says, and that is not known here.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ImageRef(String);

pub(crate) fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `registry.example:5000`, `[::1]:5000` or `localhost`.
pub(crate) fn is_registry(text: &str) -> bool {
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let Some((address, rest)) = rest.split_once(']') else {
                return false;
            };
            if address.parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
            (
                None,
                rest.strip_prefix(':').or((!rest.is_empty()).then_some("")),
            )
        }
        None => match text.split_once(':') {
            Some((host, port)) => (Some(host), Some(port)),
            None => (Some(text), None),
        },
    };
    let label = |l: &str| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let named = host.is_none_or(|h| {
        h.split('.').all(label) && (h == "localhost" || h.contains('.') || port.is_some())
    });
    named && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
}

/// Lower-case words with `.`, `_`, `__` or hyphens between them.
pub(crate) fn is_component(text: &str) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = text.as_bytes();
    let good = |b: &u8| word(*b) || matches!(b, b'.' | b'_' | b'-');
    bytes.first().is_some_and(|b| word(*b))
        && bytes.last().is_some_and(|b| word(*b))
        && bytes.iter().all(good)
        && !["..", "___", "._", "_.", "-.", ".-", "-_", "_-"]
            .iter()
            .any(|pair| text.contains(pair))
}

pub(crate) fn is_tag(text: &str) -> bool {
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    (1..=128).contains(&text.len()) && text.bytes().all(good) && !text.starts_with(['.', '-'])
}

fn is_reference(text: &str) -> bool {
    let (name, digest) = match text.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (text, None),
    };
    let Some((registry, path)) = name.split_once('/') else {
        return false;
    };
    let (path, tag) = match path.split_once(':') {
        Some((path, tag)) => (path, Some(tag)),
        None => (path, None),
    };
    name.len() <= LONGEST_NAME + 129
        && registry.len() + path.len() < LONGEST_NAME
        && is_registry(registry)
        && path.split('/').all(is_component)
        && tag.is_none_or(is_tag)
        && digest.is_none_or(|d| d.strip_prefix("sha256:").is_some_and(is_hash))
}

impl ImageRef {
    /// Reads a reference or an id.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let id = text.strip_prefix("sha256:").is_some_and(is_hash);
        (text.len() <= LONGEST && (id || is_reference(text))).then(|| Self(text.to_owned()))
    }

    /// Whether this is the id of an image. Nothing is pulled for one.
    #[must_use]
    pub fn is_id(&self) -> bool {
        self.0.starts_with("sha256:")
    }

    /// Whether it is a reference that always means the same image.
    #[must_use]
    pub fn is_pinned(&self) -> bool {
        self.digest().is_some()
    }

    /// The digest that the reference pins, as `sha256:` and the hash.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.0.split_once('@').map(|(_, digest)| digest)
    }

    /// The reference without its tag and its digest.
    #[must_use]
    pub fn name(&self) -> &str {
        let name = self.0.split('@').next().unwrap_or_default();
        // A colon before the path belongs to the registry.
        let path = name.find('/').unwrap_or(0);
        name[path..]
            .find(':')
            .map_or(name, |tag| &name[..path + tag])
    }

    /// The registry of a reference.
    #[must_use]
    pub fn registry(&self) -> &str {
        self.0.split('/').next().unwrap_or_default()
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ImageRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ImageRef {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text).ok_or("no image reference")
    }
}

impl From<ImageRef> for String {
    fn from(image: ImageRef) -> Self {
        image.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// OPS-06: the name and the digest are what a mirror is asked for.
    #[test]
    fn a_reference_has_parts() {
        let hash = "0123456789abcdef".repeat(4);
        let digest = format!("sha256:{hash}");
        for (text, registry, name, pinned) in [
            (
                "registry.example:5000/a/b",
                "registry.example:5000",
                "registry.example:5000/a/b",
                false,
            ),
            (
                "registry.example:5000/a:1",
                "registry.example:5000",
                "registry.example:5000/a",
                false,
            ),
            ("[::1]:5000/a:1", "[::1]:5000", "[::1]:5000/a", false),
            (
                "registry.example/a",
                "registry.example",
                "registry.example/a",
                true,
            ),
            (
                "registry.example/a:1",
                "registry.example",
                "registry.example/a",
                true,
            ),
        ] {
            let text = if pinned {
                format!("{text}@{digest}")
            } else {
                text.to_owned()
            };
            let image = ImageRef::parse(&text).unwrap();
            assert_eq!((image.registry(), image.name()), (registry, name), "{text}");
            assert_eq!(image.digest(), pinned.then_some(&*digest), "{text}");
        }
    }

    #[test]
    fn a_reference_names_its_registry_and_is_no_option() {
        let hash = "0123456789abcdef".repeat(4);
        for good in [
            "registry.example/team/python:3.14",
            "registry.example:5000/a",
            "127.0.0.1:5000/base:1",
            "[::1]:5000/base",
            "localhost/base",
            "ghcr.io/a__b/c-d.e_f",
            &format!("registry.example/a@sha256:{hash}"),
            &format!("registry.example/a:1@sha256:{hash}"),
        ] {
            let image = ImageRef::parse(good).unwrap_or_else(|| panic!("{good}"));
            assert!(!image.is_id());
        }
        assert!(ImageRef::parse(&format!("sha256:{hash}")).unwrap().is_id());
        for bad in [
            "",
            "ubuntu",
            "ubuntu:24.04",
            "library/ubuntu",
            "--privileged",
            "-v.a/b",
            "registry.example/",
            "registry.example/A",
            "registry.example/a b",
            "registry.example/a\n",
            "registry.example/../a",
            "registry.example/a:",
            "registry.example/a:-x",
            "registry.example/a@sha256:12",
            "registry.example/a@md5:12",
            "registry.example:0/a",
            "registry.example:x/a",
            "[::1/a",
            "[x]:1/a",
            "[::1]x/a",
            "docker://registry.example/a",
            "sha256:12",
            &hash,
            &format!("registry.example/{}", "a/".repeat(200)),
        ] {
            assert_eq!(ImageRef::parse(bad), None, "{bad:?}");
        }
        assert!(serde_json::from_str::<ImageRef>("\"--rm\"").is_err());
    }
}
