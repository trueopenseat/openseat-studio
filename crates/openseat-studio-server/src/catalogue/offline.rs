//! What launches need from the mirrors of the operator, and what the operator
//! wrote down about their content (OPS-06).
//!
//! The Studio asks no mirror here. The operator who fills one names each
//! artefact with its digest in a file of the host. A launch that needs an
//! image that is not in it is refused before anything is fetched, and so it is
//! where the file is not there. No key of the configuration changes that.

use openseat_studio_types::config::{AllowedExtension, Config};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::names::ARTEFACTS_FILE;
use openseat_studio_types::offline::{Artefact, ArtefactKind, Present};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::{ErrorKind, Read};
use std::path::Path;

/// The largest file that is read.
const MAX_FILE: u64 = 4 * 1024 * 1024;

/// Registries of the public, each with the hosts below its name. Podman asks
/// them for an image that has their name, so none is a mirror of the operator.
/// The list cannot be whole.
const PUBLIC_REGISTRIES: [&str; 20] = [
    "docker.io",
    "docker.com",
    "ghcr.io",
    "quay.io",
    "gcr.io",
    "pkg.dev",
    "k8s.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "registry.gitlab.com",
    "nvcr.io",
    "registry.access.redhat.com",
    "registry.redhat.io",
    "registry.fedoraproject.org",
    "registry.opensuse.org",
    "registry.suse.com",
    "container-registry.oracle.com",
    "cgr.dev",
    "lscr.io",
    "codeberg.org",
];

/// What the operator wrote down about the mirrors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inventory {
    /// There is no file.
    Absent,
    /// There is one that cannot be used, and why.
    Unusable(String),
    /// What the mirrors have.
    Known(Vec<Entry>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    artefacts: Vec<Entry>,
}

/// One artefact in a mirror.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// What it is.
    pub kind: ArtefactKind,
    /// An image without tag and digest, or `publisher.name@version`.
    pub artefact: String,
    /// `sha256:` and the digest.
    pub digest: String,
    /// The platform of the file of an extension, in the words of the gallery,
    /// such as `linux-arm64`. Without one the file can be of any.
    #[serde(default)]
    pub platform: Option<String>,
    /// The tags that the mirror has for it too. No launch follows one.
    #[serde(default)]
    pub tags: Vec<String>,
}

impl Entry {
    fn check(&self) -> std::result::Result<(), String> {
        let name = &self.artefact;
        let hash = self.digest.strip_prefix("sha256:").unwrap_or_default();
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!(
                "the digest of {name:?} is not sha256: and 64 digits"
            ));
        }
        if let Some(platform) = &self.platform {
            let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
            if self.kind != ArtefactKind::Extension {
                return Err(format!("{name:?} is no extension and has a platform"));
            }
            if platform.is_empty() || !platform.bytes().all(word) {
                return Err(format!(
                    "the platform of {name:?} is not a word such as linux-x64"
                ));
            }
        }
        let form = match self.kind {
            ArtefactKind::Extension => extension(name).is_none().then_some("publisher.name@1.2.3"),
            // The digest and the tags stand beside it.
            _ => ImageRef::parse(name)
                .is_none_or(|i| i.name() != name)
                .then_some("registry.example.com/path/name"),
        };
        match form {
            Some(form) => Err(format!("{name:?} does not have the form {form}")),
            None => Ok(()),
        }
    }
}

fn extension(text: &str) -> Option<AllowedExtension> {
    AllowedExtension::parse(&format!("{text};licence_checked=true"))
}

/// Whether the registry of a reference is one of the public.
fn is_public(registry: &str) -> bool {
    let host = registry.split(':').next().unwrap_or_default();
    let host = host.to_ascii_lowercase();
    PUBLIC_REGISTRIES.iter().any(|public| {
        let below = host.strip_suffix(public);
        below.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

fn is_same(one: &AllowedExtension, other: &AllowedExtension) -> bool {
    one.id.eq_ignore_ascii_case(&other.id) && one.version == other.version
}

impl Inventory {
    /// Reads the file as it stands now. A mirror is filled while the server
    /// runs, so nothing is remembered.
    #[must_use]
    pub fn read(file: &Path) -> Self {
        let mut text = String::new();
        let read =
            std::fs::File::open(file).and_then(|f| f.take(MAX_FILE + 1).read_to_string(&mut text));
        match read {
            Ok(_) if text.len() as u64 > MAX_FILE => Self::Unusable("it is too long".into()),
            Ok(_) => Self::parse(&text).unwrap_or_else(Self::Unusable),
            Err(e) if e.kind() == ErrorKind::NotFound => match file.symlink_metadata() {
                Ok(_) => Self::Unusable("it is a link to something that is not there".into()),
                Err(_) => Self::Absent,
            },
            Err(e) => Self::Unusable(e.to_string()),
        }
    }

    pub(super) fn parse(text: &str) -> std::result::Result<Self, String> {
        let file: File = toml::from_str(text).map_err(|e| e.message().to_owned())?;
        let mut seen = BTreeSet::new();
        for entry in &file.artefacts {
            entry.check()?;
            let Entry { kind, artefact, .. } = entry;
            if !seen.insert((kind, artefact, &entry.digest, &entry.platform)) {
                return Err(format!("it names {:?} twice", entry.artefact));
            }
        }
        Ok(Self::Known(file.artefacts))
    }

    fn entries(&self) -> &[Entry] {
        match self {
            Self::Known(entries) => entries,
            _ => &[],
        }
    }

    /// What is said of an artefact that is not among the entries.
    const fn without(&self) -> Present {
        match self {
            Self::Known(_) => Present::False,
            _ => Present::Unknown,
        }
    }

    /// The entries that have a tag beside the digest.
    pub fn tagged(&self) -> impl Iterator<Item = &Entry> {
        self.entries().iter().filter(|e| !e.tags.is_empty())
    }

    /// Why nobody can tell what the mirrors have, where that is so.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        match self {
            Self::Known(_) => None,
            Self::Absent => Some(format!("{ARTEFACTS_FILE} is not there")),
            Self::Unusable(why) => Some(format!("{ARTEFACTS_FILE} cannot be used: {why}")),
        }
    }

    /// The files of an extension at its version. It has several where it is
    /// another one on each platform.
    #[must_use]
    pub fn files(&self, wanted: &AllowedExtension) -> Vec<&Entry> {
        self.entries()
            .iter()
            .filter(|e| e.kind == ArtefactKind::Extension)
            .filter(|e| extension(&e.artefact).is_some_and(|e| is_same(&e, wanted)))
            .collect()
    }

    fn image(&self, image: &ImageRef) -> Artefact {
        let listed = |digest: &str| {
            self.entries().iter().any(|e| {
                e.kind == ArtefactKind::Image && e.artefact == image.name() && e.digest == digest
            })
        };
        let is_public = is_public(image.registry());
        let present = match image.digest() {
            _ if is_public => Present::False,
            Some(digest) if listed(digest) => Present::True,
            // A tag alone can mean other bytes tomorrow.
            _ => self.without(),
        };
        Artefact {
            kind: ArtefactKind::Image,
            artefact: match image.digest() {
                Some(_) => image.name(),
                None => image.as_str(),
            }
            .to_owned(),
            digest: image.digest().map(str::to_owned),
            mirror: (!is_public).then(|| image.registry().to_owned()),
            present,
        }
    }

    /// Every artefact that a launch or an editor can need, each once.
    #[must_use]
    pub fn needed(&self, config: &Config) -> Vec<Artefact> {
        let mut needed: Vec<Artefact> = Vec::new();
        if config.backends.iter().any(|b| takes_images(b.kind)) {
            let bases = config.presets.iter();
            let bases = bases.filter_map(|p| ImageRef::parse(&p.base).filter(|i| !i.is_id()));
            let clusters = config.backends.iter().filter_map(|b| b.kubernetes.as_ref());
            for image in bases.chain(clusters.map(|c| c.agent_image.clone())) {
                let image = self.image(&image);
                if !needed.contains(&image) {
                    needed.push(image);
                }
            }
        }
        // Without a gallery nothing is installed.
        let Some(mirror) = &config.extensions.gallery_url else {
            return needed;
        };
        for wanted in &config.extensions.allow_list {
            let one = |digest: Option<&str>, present| Artefact {
                kind: ArtefactKind::Extension,
                artefact: format!("{}@{}", wanted.id, wanted.version),
                digest: digest.map(str::to_owned),
                mirror: Some(mirror.clone()),
                present,
            };
            let files = self.files(wanted);
            let digests: BTreeSet<&str> = files.iter().map(|f| f.digest.as_str()).collect();
            if digests.is_empty() {
                needed.push(one(None, self.without()));
            }
            needed.extend(digests.into_iter().map(|d| one(Some(d), Present::True)));
        }
        needed
    }

    /// Whether a launch may take an image: the base of its preset, and in a
    /// cluster that of the agent too.
    pub fn admit(&self, backend: BackendKind, base: &str) -> Result<()> {
        let image = ImageRef::parse(base).filter(|i| takes_images(backend) && !i.is_id());
        let Some(image) = image else {
            return Ok(());
        };
        if let Self::Unusable(why) = self {
            tracing::warn!("{ARTEFACTS_FILE} cannot be used: {why}");
        }
        let found = self.image(&image);
        // The launcher of a cluster refuses a tag by itself, and after the
        // question for an identity (KUBE-05, the steps 2 and 4).
        let is_left = backend == BackendKind::Kubernetes && found.digest.is_none();
        if found.present == Present::True || is_left {
            return Ok(());
        }
        let why = match self {
            _ if found.digest.is_none() => "is named by a tag and not by its digest".to_owned(),
            _ if found.mirror.is_none() => "is in a public registry and in no mirror".to_owned(),
            Self::Known(_) => format!("is not in the mirror, as {ARTEFACTS_FILE} says"),
            Self::Absent => format!("may not be in the mirror: {ARTEFACTS_FILE} is not there"),
            Self::Unusable(_) => {
                format!("may not be in the mirror: {ARTEFACTS_FILE} cannot be used")
            }
        };
        Err(Error::new(
            ErrorCode::OfflineArtefactMissing,
            format!(
                "The image {image} {why}, so the session is not started and nothing is fetched."
            ),
        )
        .with("kind", found.kind.as_str())
        .with("artefact", image.as_str())
        .with("mirror", found.mirror))
    }
}

/// Whether the sessions of a backend run in images that a registry has. What a
/// base is to a program of the operator only that program knows.
const fn takes_images(kind: BackendKind) -> bool {
    matches!(kind, BackendKind::Container | BackendKind::Kubernetes)
}

#[cfg(test)]
mod tests;
