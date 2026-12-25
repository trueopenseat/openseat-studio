//! The suite that every backend passes (LCON-06). A backend gives a
//! [`Subject`] and calls [`run`].
//!
//! The suite and its list of cases stand here. The cases themselves come with
//! the package that builds the suite; [`run`] fails for a case that is not
//! written, so that no backend can pass by its absence.

use crate::DynLauncher;
use openseat_studio_types::config::Backend;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::BoxFuture;
use std::sync::Arc;

/// The 24 cases in their order.
pub const CASES: [(&str, &str); 24] = [
    ("L01", "capabilities_known"),
    ("L02", "validate_refuses_missing"),
    ("L03", "start_labels"),
    ("L04", "start_idempotent"),
    ("L05", "status_sequence"),
    ("L06", "stop_ends_all"),
    ("L07", "stop_delete_idempotent"),
    ("L08", "delete_keeps_home"),
    ("L09", "resume_new_generation"),
    ("L10", "list_incomplete"),
    ("L11", "list_foreign"),
    ("L12", "adopts_after_restart"),
    ("L13", "bootstrap_private"),
    ("L14", "distinct_identity_attempt"),
    ("L15", "fs_isolation_attempt"),
    ("L16", "peer_isolation_attempt"),
    ("L17", "private_listener_attempt"),
    ("L18", "resource_limits_attempt"),
    ("L19", "survives_restart"),
    ("L20", "start_failure_log"),
    ("L21", "events_resume"),
    ("L22", "remove_home_scope"),
    ("L23", "report_honest"),
    ("L24", "deadline_clean"),
];

/// What a backend gives to the suite.
pub trait Subject: Send + Sync {
    /// A launcher of an installation. Two calls give two values over the
    /// same host, as a restart does.
    fn launcher(&self, installation: InstallationId) -> Arc<dyn DynLauncher>;
    /// Its entry in the configuration.
    fn backend(&self) -> Backend;
    /// The two accounts of the attempts.
    fn accounts(&self) -> [PosixIdentity; 2];
    /// The cases that this host cannot run, each with the reason. The report
    /// names them; they do not pass.
    fn cannot_run(&self) -> Vec<(&'static str, String)> {
        Vec::new()
    }
    /// Lets the next listing fail, for L10. `false` where it cannot.
    fn break_listing(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }
}

/// Runs one case.
pub async fn run(subject: &dyn Subject, case: &str) -> Result<()> {
    let _ = subject;
    Err(Error::unfinished(&format!("The conformance case {case}")))
}
