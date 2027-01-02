//! Where sessions run.
//!
//! The contract, [`Launcher`] with its twin [`DynLauncher`], stands in the
//! types crate, because the helper and the lifecycle speak its types too.
//! This crate holds the backends: [`systemd`], [`container`],
//! [`kubernetes`] and [`external`].

#![warn(missing_docs)]

pub mod container;
pub mod external;
pub mod kubernetes;
pub mod systemd;
pub mod trust;

#[cfg(any(test, feature = "test-support"))]
pub mod conformance;
#[cfg(any(test, feature = "test-support"))]
pub mod fake;

pub use openseat_studio_types::launcher::*;

use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::time::SystemClock;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};

/// The configured backends by name.
#[derive(Clone, Default)]
pub struct Backends {
    all: BTreeMap<String, Arc<dyn DynLauncher>>,
    /// Those of them that are programs of the operator.
    external: BTreeMap<String, Arc<external::ExternalLauncher>>,
    /// Those of them that are clusters.
    kubernetes: BTreeMap<String, Arc<kubernetes::KubernetesLauncher>>,
    restarts: Option<Arc<Mutex<mpsc::UnboundedReceiver<external::Restart>>>>,
}

impl Backends {
    /// The backends of the configuration. `evidence` is for those that are
    /// clusters.
    #[must_use]
    pub fn from_config(
        config: &Config,
        installation: InstallationId,
        helper_socket: PathBuf,
        evidence: Arc<dyn kubernetes::StoredEvidence>,
    ) -> Self {
        let mut backends = Self::default();
        let restarts = backends.hear_restarts();
        for backend in &config.backends {
            if let Some(cluster) = &backend.kubernetes {
                backends.insert_kubernetes(kubernetes::KubernetesLauncher::new(
                    kubernetes::Settings {
                        backend: backend.clone(),
                        kubernetes: cluster.clone(),
                        installation,
                        evidence: evidence.clone(),
                        clock: Arc::new(SystemClock),
                        endpoint: config.agent.endpoint.clone(),
                        allocated_uid_max: config.identity.allocated_uid_max,
                    },
                ));
                continue;
            }
            if let Some(program) = &backend.external {
                let (agent_address, agent_trust_anchor) = config.agent_address(backend);
                backends.insert_external(external::ExternalLauncher::new(external::Settings {
                    backend: backend.clone(),
                    program: program.clone(),
                    installation,
                    agent_address,
                    agent_trust_anchor,
                    trust: trust::Trust::of_root(),
                    times: external::Times::default(),
                    restarts: restarts.clone(),
                }));
                continue;
            }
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
        self.all.insert(name.to_owned(), launcher);
    }

    /// Where a program of the operator tells of its restarts, for
    /// [`Backends::restarted`].
    pub fn hear_restarts(&mut self) -> mpsc::UnboundedSender<external::Restart> {
        let (to, told) = mpsc::unbounded_channel();
        self.restarts = Some(Arc::new(Mutex::new(told)));
        to
    }

    /// Adds a program of the operator, under its own name.
    pub fn insert_external(&mut self, launcher: external::ExternalLauncher) {
        let (name, launcher) = (launcher.name().to_owned(), Arc::new(launcher));
        self.all.insert(name.clone(), launcher.clone());
        self.external.insert(name, launcher);
    }

    /// The programs of the operator, by the names of their backends.
    pub fn external(&self) -> impl Iterator<Item = (&str, &external::ExternalLauncher)> {
        let all = self.external.iter();
        all.map(|(name, launcher)| (name.as_str(), launcher.as_ref()))
    }

    /// Adds a cluster, under its own name.
    pub fn insert_kubernetes(&mut self, launcher: kubernetes::KubernetesLauncher) {
        let (name, launcher) = (launcher.name().to_owned(), Arc::new(launcher));
        self.all.insert(name.clone(), launcher.clone());
        self.kubernetes.insert(name, launcher);
    }

    /// The clusters, by the names of their backends.
    pub fn kubernetes(&self) -> impl Iterator<Item = (&str, &kubernetes::KubernetesLauncher)> {
        let all = self.kubernetes.iter();
        all.map(|(name, launcher)| (name.as_str(), launcher.as_ref()))
    }

    /// Waits for the next restart of one of them. `None`: there are none.
    pub async fn restarted(&self) -> Option<external::Restart> {
        self.restarts.as_ref()?.lock().await.recv().await
    }

    /// The backend of a name. One that a stored session names and the
    /// configuration does not is not available.
    pub fn get(&self, name: &str) -> Result<Arc<dyn DynLauncher>> {
        self.all.get(name).cloned().ok_or_else(|| {
            Error::new(
                ErrorCode::LauncherUnavailable,
                format!("The backend {name} is not configured."),
            )
            .with("backend", name)
        })
    }

    /// Every backend in the order of the names.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Arc<dyn DynLauncher>)> {
        self.all
            .iter()
            .map(|(name, launcher)| (name.as_str(), launcher))
    }
}
