//! `openseat-studio check`: what stands in the way of a working Studio
//! (CFG-05, BKND-02, and the probe list of the reference).

use serde::Serialize;
use std::path::PathBuf;

/// What to check.
#[derive(Clone, Debug)]
pub struct Options {
    /// The configuration file.
    pub config: PathBuf,
    /// Whether the external probes run too, the canary among them.
    pub probe_external: bool,
}

/// What `check` found.
#[derive(Clone, Debug, Serialize)]
pub struct Report {}

impl Report {
    /// Whether nothing stands in the way.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        false
    }
    /// The report for a person.
    #[must_use]
    pub fn text(&self) -> String {
        "The command check is not finished yet.".into()
    }
}

/// Runs the probes in their order. It changes nothing but the evidence of a
/// canary.
pub async fn run(_options: Options) -> Report {
    Report {}
}
