//! A backend that several server processes share, as they share a cluster:
//! its objects are files. It starts nothing. The test starts an agent for
//! each object, so that a session outlives every server.

use openseat_studio_launch::*;
use openseat_studio_types::agent::BootstrapFile;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::{InstallationId, UserId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::names::BOOTSTRAP_FILE;
use openseat_studio_types::time::{Clock, SystemClock};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const BACKEND: &str = "host";

pub struct Shared {
    /// Who asks, for the list of what was done.
    pub server: String,
    pub root: PathBuf,
    pub installation: InstallationId,
}

#[derive(Serialize, Deserialize)]
struct Object {
    nonce: String,
    labels: Labels,
    start_mark: StartMark,
    status: ObjectStatus,
}

/// Gives a file or directory to the account of the sessions, where the test
/// may do that.
pub fn give(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    if rustix::process::geteuid().is_root() {
        std::os::unix::fs::chown(path, Some(super::PERSON), Some(super::PERSON)).unwrap();
    }
}

impl Shared {
    fn file(&self, name: &ObjectName) -> PathBuf {
        self.root.join("objects").join(name.as_str())
    }

    fn read(&self, name: &ObjectName) -> Option<Object> {
        let text = std::fs::read(self.file(name)).ok()?;
        Some(serde_json::from_slice(&text).unwrap())
    }

    fn write(&self, name: &ObjectName, object: &Object) {
        let new = self.root.join(format!("new-{}", self.server));
        std::fs::write(&new, serde_json::to_vec(object).unwrap()).unwrap();
        std::fs::rename(new, self.file(name)).unwrap();
    }

    /// One line for each change that a server asks for.
    fn did(&self, what: &str, name: &ObjectName) {
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("done"))
            .unwrap();
        let line = format!("{} {what} {}\n", self.server, name.as_str());
        log.write_all(line.as_bytes()).unwrap();
    }

    /// Places what the agent starts with, in one step.
    fn place(&self, name: &ObjectName, material: &BootstrapMaterial) {
        let dir = self.root.join("s").join(name.as_str());
        if !dir.exists() {
            std::fs::create_dir(&dir).unwrap();
            give(&dir, 0o700);
        }
        let new = dir.join("new");
        let file = serde_json::to_vec(&BootstrapFile::from(material)).unwrap();
        std::fs::write(&new, file).unwrap();
        give(&new, 0o600);
        std::fs::rename(new, dir.join(BOOTSTRAP_FILE)).unwrap();
    }

    fn reference(&self, name: &ObjectName, object: &Object) -> ObjectRef {
        ObjectRef {
            backend: BACKEND.into(),
            name: name.clone(),
            nonce: object.nonce.clone(),
        }
    }
}

struct Nothing;

impl<T: Send> Source<T> for Nothing {
    fn next(&mut self) -> BoxFuture<'_, Option<Result<T>>> {
        Box::pin(async { None })
    }
}

impl Launcher for Shared {
    fn kind(&self) -> BackendKind {
        BackendKind::Systemd
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        let shown = ProtectionState {
            established: Established::Tested,
            evidence: "said by a test".into(),
            detail: String::new(),
        };
        Ok(Capabilities {
            kind: BackendKind::Systemd,
            protections: Protection::ALL
                .iter()
                .map(|p| (*p, shown.clone()))
                .collect(),
            logs_follow: false,
            events: false,
            session_network: false,
        })
    }

    async fn check(&self, _: Instant) -> Result<CheckReport> {
        Ok(CheckReport {
            backend: BACKEND.into(),
            results: Vec::new(),
        })
    }

    async fn validate(&self, request: LaunchRequest) -> Result<Validation> {
        Ok(Validation {
            needs: request.needs(BACKEND)?,
            notes: Vec::new(),
        })
    }

    async fn prepare_home(
        &self,
        _: UserId,
        identity: PosixIdentity,
        _: HomeSpec,
        _: Instant,
    ) -> Result<HomeReady> {
        Ok(HomeReady {
            path: identity.home,
            created_by: HomeCreator::Existing,
        })
    }

    async fn agent_bootstrap(
        &self,
        name: ObjectName,
        material: BootstrapMaterial,
        _: Instant,
    ) -> Result<Delivered> {
        self.did("bootstrap", &name);
        self.place(&name, &material);
        Ok(Delivered {
            object_name: name,
            generation: material.generation,
            at: SystemClock.now(),
        })
    }

    async fn start(
        &self,
        request: LaunchRequest,
        material: BootstrapMaterial,
        _: Instant,
    ) -> Result<ObjectRef> {
        let name = request.object_name;
        if let Some(object) = self.read(&name) {
            if object.start_mark != request.start_mark {
                return Err(Error::of(ErrorCode::LauncherObjectConflict));
            }
            return Ok(self.reference(&name, &object));
        }
        self.did("start", &name);
        let object = Object {
            nonce: uuid::Uuid::new_v4().to_string(),
            labels: request.labels,
            start_mark: request.start_mark,
            status: ObjectStatus::Running {
                since: SystemClock.now(),
            },
        };
        self.place(&name, &material);
        self.write(&name, &object);
        Ok(self.reference(&name, &object))
    }

    async fn stop(&self, object: ObjectRef, _: Duration, _: Instant) -> Result<()> {
        self.did("stop", &object.name);
        if let Some(mut found) = self.read(&object.name)
            && found.nonce == object.nonce
        {
            found.status = ObjectStatus::Exited {
                at: SystemClock.now(),
                code: Some(0),
                signal: None,
            };
            self.write(&object.name, &found);
        }
        Ok(())
    }

    async fn delete(&self, object: ObjectRef, _: Instant) -> Result<()> {
        self.did("delete", &object.name);
        if self
            .read(&object.name)
            .is_some_and(|found| found.nonce == object.nonce)
        {
            std::fs::remove_file(self.file(&object.name)).unwrap();
        }
        Ok(())
    }

    async fn list(&self, scope: ListScope) -> Result<Listing> {
        let mut objects = Vec::new();
        for entry in std::fs::read_dir(self.root.join("objects")).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let name = ObjectName::parse(&name).unwrap();
            let Some(object) = self.read(&name) else {
                continue;
            };
            let session_id = object.labels.session_id;
            if matches!(scope, ListScope::Session { session_id: only } if only != session_id) {
                continue;
            }
            assert_eq!(object.labels.installation_id, self.installation);
            objects.push(ListedObject {
                reference: self.reference(&name, &object),
                session_id,
                generation: object.labels.generation,
                status: object.status,
                installation_id: self.installation,
                start_mark: Some(object.start_mark),
                created_at: None,
            });
        }
        Ok(Listing {
            objects,
            complete: true,
            foreign: 0,
            incomplete_for: Vec::new(),
        })
    }

    async fn status(&self, object: ObjectRef) -> Result<ObjectStatus> {
        Ok(self
            .read(&object.name)
            .filter(|found| object.nonce.is_empty() || found.nonce == object.nonce)
            .map_or(ObjectStatus::Absent, |found| found.status))
    }

    async fn logs(&self, _: ObjectRef, _: LogQuery) -> Result<Box<dyn Source<LogChunk>>> {
        Ok(Box::new(Nothing))
    }

    async fn events(&self, _: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>> {
        Ok(Box::new(Nothing))
    }

    async fn remove_home(
        &self,
        _: PosixIdentity,
        _: HomeRemovalAuthority,
        _: Instant,
    ) -> Result<()> {
        Err(Error::of(ErrorCode::LauncherUnavailable))
    }
}
