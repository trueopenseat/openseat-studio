//! The way of a `devcontainer.json` through the Studio: the file is read, its
//! Features are put in order, the parts are merged, and each property is judged
//! (DCFG-01 to DCFG-06).
//!
//! Everything here is data in and data out. A file of a repository, the
//! metadata of a Feature and the label of an image come from strangers: each
//! has bounds, nothing of them is run, and what cannot be judged is refused.
//!
//! The order of the steps is that of DCFG-01:
//!
//! 1. [`Config::read`] reads the file, and [`features::Policy::judge`] asks whether
//!    its Features may be used at all.
//! 2. The resolver job, which is not here, brings the metadata of each.
//! 3. [`order::install_order`] puts them in order.
//! 4. [`merge::merge`] merges the label, the Features and the file.
//! 5. [`judge::judge`] judges the result, and [`dockerfile::read`] the
//!    Dockerfile.
//!
//! The merge and the order are those of the reference tool (X-18), and
//! [`compare`] finds where they are not.

pub mod compare;
pub mod config;
pub mod dockerfile;
pub mod features;
pub mod json;
pub mod judge;
pub mod merge;
pub mod order;
pub mod variables;

pub use config::Config;

use crate::error::{Error, ErrorCode};
use crate::image::ImageRef;
use serde::Serialize;

/// Where a property comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// An entry of the label of the base image, by its place from 0.
    ImageLabel(usize),
    /// A Feature.
    Feature {
        /// Its digest.
        digest: String,
        /// Its reference, as it is written.
        reference: String,
    },
    /// The file of the repository.
    File,
}

impl Source {
    /// The word for it in an event and in the record of a build.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ImageLabel(_) => "image_label",
            Self::Feature { .. } => "feature",
            Self::File => "file",
        }
    }
}

/// A refusal that names the property and its source. The text never repeats
/// a value.
fn refusal(code: ErrorCode, property: &str, source: &Source, text: impl Into<String>) -> Error {
    let error = Error::new(code, text)
        .with("property", property)
        .with("property_source", source.as_str());
    match source {
        Source::Feature { reference, .. } => error.with("feature", reference.as_str()),
        _ => error,
    }
}

/// The whole name of an image as a file writes it. Where the registry is left
/// out it is `docker.io`, and there a single word is below `library/`.
#[must_use]
pub fn image_name(text: &str) -> Option<String> {
    let has_registry = |first: &str| first.contains(['.', ':']) || first == "localhost";
    let (registry, path) = match text.split_once('/') {
        Some((first, path)) if has_registry(first) => (first, path),
        _ => ("docker.io", text),
    };
    let library = registry == "docker.io" && !path.contains('/');
    let library = if library { "library/" } else { "" };
    let name = format!("{registry}/{library}{path}");
    ImageRef::parse(&name).map(|_| name)
}

/// The refusal of a text that cannot be read, with its place.
fn unreadable(file: &str, name: &str, problem: &json::Problem) -> Error {
    let text = format!("{name} {}.", problem.what);
    let mut error = Error::new(ErrorCode::EnvironmentConfigInvalid, text).with("file", file);
    if let Some(line) = problem.line {
        error = error.with("line", line);
    }
    if let Some(column) = problem.column {
        error = error.with("column", column);
    }
    error
}
