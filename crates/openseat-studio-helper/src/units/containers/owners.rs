//! Whose container an object is (CNTR-01). Root writes it down before the
//! unit is started, in a directory of its own that outlasts the helper and
//! the host.
//!
//! What Podman has about a container stands in the storage of a person, who
//! can write there what they like, with the id and the name of a container
//! of somebody else too. So nobody is asked who it belongs to.

use super::super::bus::Unit;
use super::super::host::blocking;
use super::super::{UnitSpec, template};
use super::command;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::{InstallationId, SessionId};
use openseat_studio_types::launcher::{ObjectRef, StartMark};
use serde::{Deserialize, Serialize};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// Two requests can write at once.
static WRITING: Mutex<()> = Mutex::new(());

/// One object and the account that it belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owned {
    pub object: ObjectName,
    pub backend: String,
    pub installation: InstallationId,
    pub session: SessionId,
    /// The start that made it. A unit from before the marks has none.
    pub start_mark: Option<StartMark>,
    pub uid: u32,
    pub user_name: String,
    /// The id of the container, from when it was seen to run.
    pub nonce: Option<String>,
}

impl Owned {
    pub fn of(spec: &UnitSpec, nonce: Option<String>) -> Self {
        Self {
            object: spec.object.clone(),
            backend: spec.backend.clone(),
            installation: spec.labels.installation_id,
            session: spec.labels.session_id,
            start_mark: Some(spec.start_mark.clone()),
            uid: spec.identity.uid,
            user_name: spec.identity.name.clone(),
            nonce,
        }
    }

    /// What a unit of ours says by itself. Root made its properties.
    pub fn from_unit(object: &ObjectName, unit: &Unit) -> Option<Self> {
        let marks = template::marks_of(unit, command::PODMAN)?;
        let mut environment = unit.texts("Environment").into_iter();
        Some(Self {
            object: object.clone(),
            backend: marks.backend,
            installation: marks.installation,
            session: marks.session,
            start_mark: marks.start,
            uid: unit.text("User").parse().ok()?,
            user_name: environment
                .find_map(|v| v.strip_prefix("USER="))?
                .to_owned(),
            nonce: None,
        })
    }

    /// Whether a request can mean this object. One that names another
    /// container means another incarnation, which is not here.
    pub fn is(&self, object: &ObjectRef) -> bool {
        self.backend == object.backend
            && (object.nonce.is_empty()
                || self.nonce.as_ref().is_none_or(|own| *own == object.nonce))
    }
}

/// The directory with one file for each object.
#[derive(Clone)]
pub struct Owners(PathBuf);

impl Owners {
    pub fn new(dir: &Path) -> Self {
        Self(dir.to_owned())
    }

    pub async fn read(&self, object: &ObjectName, code: ErrorCode) -> Result<Option<Owned>> {
        let (all, object) = (self.clone(), object.clone());
        self.work(code, move || all.look(&object)).await
    }

    /// Every object, whoever has it.
    pub async fn all(&self, code: ErrorCode) -> Result<Vec<Owned>> {
        let all = self.clone();
        self.work(code, move || all.look_at_all()).await
    }

    pub async fn write(&self, owned: &Owned, code: ErrorCode) -> Result<()> {
        let (all, owned) = (self.clone(), owned.clone());
        self.work(code, move || all.put(&owned)).await
    }

    /// Only for an object that was seen to be gone.
    pub async fn forget(&self, object: &ObjectName, code: ErrorCode) -> Result<()> {
        let (all, object) = (self.clone(), object.clone());
        self.work(code, move || all.remove(&object)).await
    }

    async fn work<T: Send + 'static>(
        &self,
        code: ErrorCode,
        work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
    ) -> Result<T> {
        let dir = self.0.clone();
        blocking(move || {
            work().map_err(|e| {
                tracing::error!(error = %e, dir = %dir.display(), "the owners of the containers");
                Error::new(
                    code,
                    "The helper cannot use its list of whose container is whose.",
                )
                .with("path", dir.display().to_string())
            })
        })
        .await
    }

    fn file(&self, object: &ObjectName) -> PathBuf {
        self.0.join(format!("{object}.json"))
    }

    /// Whether there is a directory, and that it is root's alone.
    fn is_there(&self) -> std::io::Result<bool> {
        let found = match std::fs::symlink_metadata(&self.0) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            found => found?,
        };
        let own = rustix::process::geteuid().as_raw();
        if !found.is_dir() || found.uid() != own || found.mode() & 0o022 != 0 {
            return Err(std::io::Error::other("the directory is not root's alone"));
        }
        Ok(true)
    }

    /// A file that cannot be read is an error and never "nobody": then the
    /// object would be taken as gone.
    fn look(&self, object: &ObjectName) -> std::io::Result<Option<Owned>> {
        if !self.is_there()? {
            return Ok(None);
        }
        let text = match std::fs::read(self.file(object)) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            text => text?,
        };
        let owned: Owned = serde_json::from_slice(&text)?;
        if owned.object != *object {
            return Err(std::io::Error::other("a file is of another object"));
        }
        Ok(Some(owned))
    }

    fn look_at_all(&self) -> std::io::Result<Vec<Owned>> {
        let mut all = Vec::new();
        if !self.is_there()? {
            return Ok(all);
        }
        for entry in std::fs::read_dir(&self.0)? {
            let name = entry?.file_name();
            // What is no object is a file that a write did not finish.
            let name = name.to_str().and_then(|n| n.strip_suffix(".json"));
            if let Some(object) = name.and_then(|n| ObjectName::parse(n).ok()) {
                // It can be gone since.
                all.extend(self.look(&object)?);
            }
        }
        all.sort_by(|a, b| a.object.as_str().cmp(b.object.as_str()));
        Ok(all)
    }

    fn put(&self, owned: &Owned) -> std::io::Result<()> {
        let _one = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.is_there()? {
            DirBuilder::new().mode(0o700).create(&self.0)?;
            if let Some(parent) = self.0.parent() {
                File::open(parent)?.sync_all()?;
            }
        }
        let fresh = self.0.join(format!(".{}.new", owned.object));
        let _ = std::fs::remove_file(&fresh);
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&fresh)?;
        out.write_all(&serde_json::to_vec(owned)?)?;
        out.sync_all()?;
        std::fs::rename(&fresh, self.file(&owned.object))?;
        File::open(&self.0)?.sync_all()
    }

    fn remove(&self, object: &ObjectName) -> std::io::Result<()> {
        match std::fs::remove_file(self.file(object)) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            done => done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::bus::tests::unit as read;
    use super::super::super::template::tests::spec;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn world(name: &str) -> Owners {
        let dir = std::env::temp_dir().join(format!("studio-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Owners(dir)
    }

    #[test]
    fn whose_an_object_is_outlasts_the_helper() {
        let owners = world("owners");
        let mut owned = Owned::of(&spec(), None);
        assert_eq!(owners.look(&owned.object).unwrap(), None);
        assert!(owners.look_at_all().unwrap().is_empty());
        owners.put(&owned).unwrap();
        owned.nonce = Some("aa".into());
        owners.put(&owned).unwrap();
        // Another helper, which knows the directory alone.
        let next = Owners::new(&owners.0);
        assert_eq!(next.look(&owned.object).unwrap(), Some(owned.clone()));
        assert_eq!(next.look_at_all().unwrap(), [owned.clone()]);
        let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
        assert_eq!(mode(&owners.0), 0o700);
        assert_eq!(mode(&owners.file(&owned.object)), 0o600);
        owners.remove(&owned.object).unwrap();
        owners.remove(&owned.object).unwrap();
        assert_eq!(owners.look(&owned.object).unwrap(), None);
        std::fs::remove_dir_all(&owners.0).unwrap();
    }

    /// Where it cannot be read, the object may be there.
    #[test]
    fn a_broken_file_is_not_the_absence_of_an_object() {
        let owners = world("broken-owners");
        let owned = Owned::of(&spec(), None);
        owners.put(&owned).unwrap();
        std::fs::write(owners.file(&owned.object), "{").unwrap();
        assert!(owners.look(&owned.object).is_err() && owners.look_at_all().is_err());
        owners.put(&owned).unwrap();
        // What a write left that did not end is no object.
        std::fs::write(owners.0.join(format!(".{}.new", owned.object)), "{").unwrap();
        assert_eq!(owners.look_at_all().unwrap(), std::slice::from_ref(&owned));
        let open = std::fs::Permissions::from_mode(0o777);
        std::fs::set_permissions(&owners.0, open).unwrap();
        assert!(owners.look(&owned.object).is_err() && owners.put(&owned).is_err());
        std::fs::remove_dir_all(&owners.0).unwrap();
    }

    #[test]
    fn another_container_is_another_incarnation() {
        let mut owned = Owned::of(&spec(), Some("aa".into()));
        let object = |backend: &str, nonce: &str| ObjectRef {
            backend: backend.into(),
            name: spec().object,
            nonce: nonce.into(),
        };
        let own = owned.backend.clone();
        assert!(owned.is(&object(&own, "aa")) && owned.is(&object(&own, "")));
        assert!(!owned.is(&object(&own, "bb")) && !owned.is(&object("other", "aa")));
        // Nobody saw which container it is, so nothing says it is another.
        owned.nonce = None;
        assert!(owned.is(&object(&own, "bb")));
    }

    #[test]
    fn a_unit_says_whose_it_is() {
        let spec = spec();
        let container = super::super::ContainerSpec {
            root: super::super::Root::Empty("/srv/none".into()),
            ids: None,
        };
        let unit = read(&command::launch(&spec, &container));
        let found = Owned::from_unit(&spec.object, &unit);
        assert_eq!(found, Some(Owned::of(&spec, None)));
    }
}
