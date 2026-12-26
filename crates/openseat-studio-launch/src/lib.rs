//! Where sessions run.
//!
//! The contract, [`Launcher`] with its twin [`DynLauncher`], stands in the
//! types crate, because the helper and the lifecycle speak its types too.
//! This crate holds the backends: [`systemd`] and [`container`].

#![warn(missing_docs)]

pub mod container;
pub mod systemd;

#[cfg(any(test, feature = "test-support"))]
pub mod conformance;
#[cfg(any(test, feature = "test-support"))]
pub mod fake;

pub use openseat_studio_types::launcher::*;

use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstallationId;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// The configured backends by name.
#[derive(Clone, Default)]
pub struct Backends(BTreeMap<String, Arc<dyn DynLauncher>>);

impl Backends {
    /// The backends of the configuration.
    #[must_use]
    pub fn from_config(
        config: &Config,
        installation: InstallationId,
        helper_socket: PathBuf,
    ) -> Self {
        let mut backends = Self::default();
        for backend in &config.backends {
            let helper = systemd::HelperClient::new(helper_socket.clone());
            let units = systemd::SystemdLauncher::new(
                backend.clone(),
                installation,
                helper,
                config.agent.unix_socket.clone(),
            );
            let launcher: Arc<dyn DynLauncher> = match backend.kind {
                BackendKind::Container => Arc::new(container::ContainerLauncher::over(units)),
                _ => Arc::new(units),
            };
            backends.insert(&backend.name, launcher);
        }
        backends
    }

    /// Adds a backend.
    pub fn insert(&mut self, name: &str, launcher: Arc<dyn DynLauncher>) {
        self.0.insert(name.to_owned(), launcher);
    }

    /// The backend of a name. One that a stored session names and the
    /// configuration does not is not available.
    pub fn get(&self, name: &str) -> Result<Arc<dyn DynLauncher>> {
        self.0.get(name).cloned().ok_or_else(|| {
            Error::new(
                ErrorCode::LauncherUnavailable,
                format!("The backend {name} is not configured."),
            )
            .with("backend", name)
        })
    }

    /// Every backend in the order of the names.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Arc<dyn DynLauncher>)> {
        self.0
            .iter()
            .map(|(name, launcher)| (name.as_str(), launcher))
    }
}
