//! `probe`: answers the kubelet, from what the agent of the container notes.
//!
//! The note is a file in the runtime directory. Programs of the session can
//! write it too, as they can speak for the agent in any case (AGNT-02).

use crate::bootstrap::{Places, Source};
use crate::files;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::kubernetes::pod::Probe;
use std::path::Path;
use std::process::ExitCode;

const FILE: &str = "agent.state";
const RUNS: &str = "runs";
const CONNECTED: &str = "connected";

/// Notes that the agent of a pod runs, and whether it is connected. Nobody
/// asks on another backend.
pub(crate) fn note(places: &Places, connected: bool) {
    if places.source != Source::Secret {
        return;
    }
    let word = if connected { CONNECTED } else { RUNS };
    let path = places.runtime_dir.join(FILE);
    if let Err(error) = files::write(&path, 0o600, word.as_bytes()) {
        tracing::warn!(%error, "The state for the probes of the pod cannot be written.");
    }
}

/// Success where the agent of this container is as the probe asks.
pub(super) fn run(probe: Probe) -> Result<ExitCode> {
    let places = Places::from_env_as(Source::Secret)?;
    answer(&places.runtime_dir, probe).map(|()| ExitCode::SUCCESS)
}

fn answer(runtime_dir: &Path, probe: Probe) -> Result<()> {
    let word = std::fs::read_to_string(runtime_dir.join(FILE)).unwrap_or_default();
    match (probe, word.as_str()) {
        (Probe::Startup, RUNS) | (_, CONNECTED) => Ok(()),
        (Probe::Startup, _) => Err(no("does not run yet")),
        (Probe::Readiness, _) => Err(no("is not connected to the Studio")),
    }
}

fn no(what: &str) -> Error {
    Error::new(
        ErrorCode::AgentNotConnected,
        format!("The agent of this session {what}."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempDir;

    #[test]
    fn a_probe_says_what_the_agent_noted() {
        let dir = TempDir::new();
        let places = |source| Places {
            file: "/none".into(),
            source,
            runtime_dir: dir.path().to_owned(),
        };
        let says =
            || [Probe::Startup, Probe::Readiness].map(|probe| answer(dir.path(), probe).is_ok());
        note(&places(Source::Own), true);
        assert_eq!(says(), [false, false], "a host has no such file");
        for connected in [false, true, false] {
            note(&places(Source::Secret), connected);
            assert_eq!(says(), [true, connected]);
        }
    }
}
