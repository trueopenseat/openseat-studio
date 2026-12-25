//! The agent itself (AGNT-05, AGNT-06): it dials the server, starts the
//! product from the plan, watches it and serves the streams.

use openseat_studio_types::agent::BootstrapFile;
use openseat_studio_types::error::{Error, Result};
use std::path::PathBuf;

/// What the agent was started with.
pub struct Start {
    /// The runtime directory of the generation.
    pub runtime_dir: PathBuf,
    /// The material that lay in it.
    pub bootstrap: BootstrapFile,
}

/// Runs until the session ends, and gives the exit status of the agent.
pub async fn run(start: Start) -> Result<u8> {
    let _ = start;
    Err(Error::unfinished("The session agent"))
}
