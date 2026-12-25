//! Sessions as systemd units of the person's own account (part 31). The root
//! helper starts them; this side has no right that the server has not.
//!
//! The unit has `Type=exec`: the call that starts a unit only queues a job,
//! and a start is a start once the unit has left `activating`.

mod client;

pub use client::HelperClient;

use crate::*;
use openseat_studio_types::config::Backend;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::identity::PosixIdentity;
use std::time::{Duration, Instant};

/// The backend of the kind `systemd`.
pub struct SystemdLauncher {
    backend: Backend,
    #[allow(dead_code)] // The operations use both.
    installation: InstallationId,
    #[allow(dead_code)]
    helper: HelperClient,
}

impl SystemdLauncher {
    /// A backend that asks this helper.
    #[must_use]
    pub const fn new(backend: Backend, installation: InstallationId, helper: HelperClient) -> Self {
        Self {
            backend,
            installation,
            helper,
        }
    }

    fn unfinished(&self, operation: &str) -> Error {
        Error::unfinished(&format!(
            "The operation {operation} of the backend {}",
            self.backend.name
        ))
    }
}

impl Launcher for SystemdLauncher {
    fn kind(&self) -> BackendKind {
        BackendKind::Systemd
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        Err(self.unfinished("capabilities"))
    }

    async fn check(&self, _deadline: Instant) -> Result<CheckReport> {
        Err(self.unfinished("check"))
    }

    async fn validate(&self, _request: LaunchRequest) -> Result<Validation> {
        Err(self.unfinished("validate"))
    }

    async fn prepare_home(
        &self,
        _identity: PosixIdentity,
        _home: HomeSpec,
        _deadline: Instant,
    ) -> Result<HomeReady> {
        Err(self.unfinished("prepare_home"))
    }

    async fn agent_bootstrap(
        &self,
        _object: ObjectName,
        _material: BootstrapMaterial,
        _deadline: Instant,
    ) -> Result<Delivered> {
        Err(self.unfinished("agent_bootstrap"))
    }

    async fn start(
        &self,
        _request: LaunchRequest,
        _material: BootstrapMaterial,
        _deadline: Instant,
    ) -> Result<ObjectRef> {
        Err(self.unfinished("start"))
    }

    async fn stop(&self, _object: ObjectRef, _grace: Duration, _deadline: Instant) -> Result<()> {
        Err(self.unfinished("stop"))
    }

    async fn delete(&self, _object: ObjectRef, _deadline: Instant) -> Result<()> {
        Err(self.unfinished("delete"))
    }

    async fn list(&self, _scope: ListScope) -> Result<Listing> {
        Err(self.unfinished("list"))
    }

    async fn status(&self, _object: ObjectRef) -> Result<ObjectStatus> {
        Err(self.unfinished("status"))
    }

    async fn logs(
        &self,
        _object: ObjectRef,
        _query: LogQuery,
    ) -> Result<Box<dyn Source<LogChunk>>> {
        Err(self.unfinished("logs"))
    }

    async fn events(&self, _cursor: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>> {
        Err(self.unfinished("events"))
    }

    async fn remove_home(
        &self,
        _identity: PosixIdentity,
        _authority: HomeRemovalAuthority,
        _deadline: Instant,
    ) -> Result<()> {
        Err(self.unfinished("remove_home"))
    }
}
