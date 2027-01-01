//! What launches need from a mirror of the operator (OPS-06), as
//! `offline.status` tells it.

use crate::time::Timestamp;
use serde::{Deserialize, Serialize};

/// What an artefact is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ArtefactKind {
    Image,
    Extension,
    Feature,
    Builder,
}

impl ArtefactKind {
    /// The kind as the wire has it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Extension => "extension",
            Self::Feature => "feature",
            Self::Builder => "builder",
        }
    }
}

/// Whether the mirror has an artefact by its digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Present {
    True,
    False,
    /// Nobody wrote down what the mirror has.
    Unknown,
}

impl Present {
    /// The word as the wire has it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::Unknown => "unknown",
        }
    }
}

/// Something that a launch or an editor can need and that is not on the host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artefact {
    /// What it is.
    pub kind: ArtefactKind,
    /// The name of the image, or the extension at its version.
    pub artefact: String,
    /// `sha256:` and the digest. `None` where nobody named one.
    pub digest: Option<String>,
    /// Where it should be. `None` for an image under the name of a public
    /// registry, for which nobody named a mirror.
    pub mirror: Option<String>,
    /// Whether it is there.
    pub present: Present,
}

/// The answer of `offline.status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineStatus {
    /// Every artefact that can be needed.
    pub items: Vec<Artefact>,
    /// Why nobody can tell what the mirrors have, where that is so.
    pub problem: Option<String>,
    /// When the list was measured.
    pub checked_at: Timestamp,
}
