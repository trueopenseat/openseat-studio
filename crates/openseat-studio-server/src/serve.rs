//! `openseat-studio serve`: the start-up order, the listeners and the end.
//!
//! Every browser connection is read through
//! `openseat_studio_proxy::framing::Guarded`, below the HTTP library
//! (REQP-04, DL-321).

use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use std::path::Path;

/// Runs the server until it is asked to end. Every mistake of the
/// configuration is in the answer.
pub async fn run(config: &Path) -> Result<(), Vec<Error>> {
    let config = Config::load(config)?;
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }
    Err(vec![Error::unfinished("The command serve")])
}
