//! `openseat-studio check`: what stands in the way of a working Studio
//! (CFG-05, BKND-02, and the probe list of the reference).

use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::launcher::ProbeResult;
use std::path::PathBuf;

/// What to check.
#[derive(Clone, Debug)]
pub struct Options {
    /// The configuration file.
    pub config: PathBuf,
    /// Whether the canary runs between the two accounts of a backend.
    pub canary: bool,
}

/// Runs the probes in their order. It changes nothing but the evidence of a
/// canary.
pub async fn run(options: Options) -> Result<Vec<ProbeResult>> {
    let _ = options;
    Err(Error::unfinished("The command check"))
}
