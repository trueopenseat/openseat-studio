//! A backup of the state of the Studio: one directory (OPS-03).
//!
//! It holds the snapshot of the store, a copy of the configuration file, and
//! the manifest that says what both are. The snapshot has password hashes and
//! the rows of everybody, so only the account that makes it can read it.

pub(crate) mod tools;

use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstallationId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// The file that says what the others are.
pub const MANIFEST: &str = "manifest.json";
/// The copy of the configuration file.
pub const CONFIGURATION: &str = "studio.toml";

/// A manifest is small. Whatever is longer is none.
const MOST: u64 = 1024 * 1024;

/// Which engine a snapshot is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum StoreKind {
    Sqlite,
    Postgres,
}

impl StoreKind {
    /// The word of `store.kind`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }

    /// The name of the snapshot in the directory.
    #[must_use]
    pub const fn snapshot(self) -> &'static str {
        match self {
            Self::Sqlite => "store.db",
            Self::Postgres => "store.dump",
        }
    }
}

/// What a backup is of. Every checksum is `sha256:` and 64 digits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Manifest {
    pub installation_id: InstallationId,
    pub schema_version: i64,
    /// The oldest program that may serve this state.
    pub min_binary_version: String,
    /// The moment that the snapshot shows.
    pub created_at: Timestamp,
    pub store_kind: StoreKind,
    pub snapshot_checksum: String,
    pub configuration_checksum: String,
    /// The secret files that the configuration names. None is in the backup.
    pub secret_files: Vec<String>,
    /// The major version of the database server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postgres_major: Option<u32>,
    /// Always `false`, and only for Postgres: roles are not in a dump of one
    /// database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_globals_included: Option<bool>,
}

/// What a snapshot says of itself.
pub(crate) struct Snapshot {
    pub(crate) installation_id: InstallationId,
    pub(crate) schema_version: i64,
    pub(crate) min_binary_version: String,
    pub(crate) created_at: Timestamp,
    pub(crate) postgres_major: Option<u32>,
}

/// The one row of `backups`: the last backup that was made.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct BackupRecord {
    pub directory: PathBuf,
    pub created_at: Timestamp,
    pub store_kind: String,
    pub schema_version: i64,
    pub manifest_checksum: String,
}

/// How a recorded backup stands now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Its files are what the record says.
    Verified,
    /// They are not.
    Differs,
    /// This host cannot read the directory, as when it was moved away.
    Away,
}

fn invalid(what: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::BackupInvalid, format!("The backup {what}."))
}

/// A backup whose files are what its manifest says.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct Backup {
    pub directory: PathBuf,
    pub manifest: Manifest,
    /// The checksum of the manifest, which names this backup.
    pub checksum: String,
}

impl Manifest {
    /// Refuses a manifest that says something else than its snapshot: which
    /// backup may come into a store is judged by the manifest.
    pub(crate) fn is_of(&self, installation: &str, version: i64, oldest: &str) -> Result<()> {
        if self.installation_id.to_string() == installation
            && self.schema_version == version
            && self.min_binary_version == oldest
        {
            return Ok(());
        }
        Err(invalid("has a manifest that contradicts its snapshot"))
    }
}

impl Backup {
    /// Reads a backup and compares every checksum. It changes nothing.
    pub fn read(directory: &Path) -> Result<Self> {
        Self::read_unless(directory, &AtomicBool::new(false))
    }

    /// The same, until `stop` is set: a backup can take long to read.
    fn read_unless(directory: &Path, stop: &AtomicBool) -> Result<Self> {
        let text = std::fs::symlink_metadata(directory.join(MANIFEST))
            .and_then(|about| {
                if !about.is_file() || about.len() > MOST {
                    return Err(ErrorKind::InvalidData.into());
                }
                std::fs::read_to_string(directory.join(MANIFEST))
            })
            .map_err(|e| invalid(format!("has no {MANIFEST} that can be read: {}", e.kind())))?;
        let members: Value =
            serde_json::from_str(&text).map_err(|_| invalid("has a manifest that is not JSON"))?;
        let manifest: Manifest = serde_json::from_value(members.clone())
            .map_err(|e| invalid(format!("has a manifest that cannot be used: {e}")))?;
        let snapshot = manifest.store_kind.snapshot();
        let entries = std::fs::read_dir(directory)
            .and_then(Iterator::collect::<std::io::Result<Vec<_>>>)
            .map_err(|e| invalid(format!("cannot be listed: {}", e.kind())))?;
        for entry in entries {
            // Whatever else lies there was not made with it, and may be a key.
            if ![MANIFEST, CONFIGURATION, snapshot]
                .iter()
                .any(|name| entry.file_name() == *name)
            {
                return Err(invalid(format!(
                    "holds {}, which is no part of a backup",
                    entry.file_name().display()
                )));
            }
        }
        for (name, stated) in [
            (snapshot, &manifest.snapshot_checksum),
            (CONFIGURATION, &manifest.configuration_checksum),
        ] {
            let path = directory.join(name);
            let found = std::fs::symlink_metadata(&path)
                .and_then(|about| {
                    if about.is_file() {
                        digest_of(&path, stop, |_| Ok(()))
                    } else {
                        Err(ErrorKind::InvalidData.into())
                    }
                })
                .map_err(|e| invalid(format!("has no {name} that can be read: {}", e.kind())))?;
            if found != *stated {
                return Err(invalid(format!(
                    "has a file {name} that is not the one of its manifest"
                )));
            }
        }
        Ok(Self {
            directory: directory.to_owned(),
            checksum: canonical(&members)?,
            manifest,
        })
    }

    /// The snapshot of the store.
    #[must_use]
    pub fn snapshot(&self) -> PathBuf {
        self.directory.join(self.manifest.store_kind.snapshot())
    }

    /// Copies the snapshot into a new file that only this account reads. The
    /// copy is what was read: the files of a backup can change after it.
    pub(crate) fn copy_snapshot(&self, to: &Path) -> Result<()> {
        let copied = || {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(to)?;
            let go_on = AtomicBool::new(false);
            let found = digest_of(&self.snapshot(), &go_on, |part| file.write_all(part))?;
            file.sync_all()?;
            Ok(found)
        };
        let found = copied().map_err(|error: std::io::Error| {
            Error::new(
                ErrorCode::StoreUnavailable,
                format!(
                    "The snapshot could not be copied to {}: {error}.",
                    to.display()
                ),
            )
        })?;
        if found == self.manifest.snapshot_checksum {
            Ok(())
        } else {
            Err(invalid("has a snapshot that changed after it was checked"))
        }
    }

    /// The row that remembers it.
    #[must_use]
    pub fn record(&self) -> BackupRecord {
        BackupRecord {
            directory: self.directory.clone(),
            created_at: self.manifest.created_at,
            store_kind: self.manifest.store_kind.as_str().to_owned(),
            schema_version: self.manifest.schema_version,
            manifest_checksum: self.checksum.clone(),
        }
    }
}

impl BackupRecord {
    /// Looks whether the backup is still what was recorded.
    #[must_use]
    pub fn standing(&self) -> Standing {
        self.standing_unless(&AtomicBool::new(false))
    }

    /// The same, for somebody who sets `stop` when nobody waits for the answer
    /// any more. What it answers then says nothing.
    #[must_use]
    pub fn standing_unless(&self, stop: &AtomicBool) -> Standing {
        if std::fs::read_dir(&self.directory).is_err() {
            return Standing::Away;
        }
        match Backup::read_unless(&self.directory, stop) {
            Ok(backup) if backup.checksum == self.manifest_checksum => Standing::Verified,
            _ => Standing::Differs,
        }
    }
}

/// SHA-256 over the canonical JSON of some members.
fn canonical(members: &Value) -> Result<String> {
    // The members of a `Value` are sorted, and its text has no blanks.
    let text = serde_json::to_vec(members).map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
    Ok(written(Sha256::new().chain_update(text)))
}

fn written(digest: Sha256) -> String {
    let mut text = "sha256:".to_owned();
    for byte in digest.finalize() {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// SHA-256 over the bytes of a file.
fn checksum_of(path: &Path) -> std::io::Result<String> {
    digest_of(path, &AtomicBool::new(false), |_| Ok(()))
}

/// The same, which gives each part that it reads to `each`.
fn digest_of(
    path: &Path,
    stop: &AtomicBool,
    mut each: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut part = vec![0; 256 * 1024];
    while !stop.load(Ordering::Relaxed) {
        match file.read(&mut part)? {
            0 => return Ok(written(digest)),
            read => {
                digest.update(&part[..read]);
                each(&part[..read])?;
            }
        }
    }
    Err(ErrorKind::Interrupted.into())
}

/// An empty directory that becomes a backup. What was written into it goes
/// again where the backup is not finished.
#[derive(Debug)]
pub struct Target {
    directory: PathBuf,
    /// Whether this made the directory.
    made: bool,
    finished: bool,
}

impl Target {
    /// Makes the directory, or takes one that is empty. One that holds
    /// something is `DirectoryNotEmpty`.
    pub fn make(directory: &Path) -> std::io::Result<Self> {
        // The record of the backup has to mean the same place later.
        let directory = std::path::absolute(directory)?;
        let made = match DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if std::fs::read_dir(&directory)?.next().is_some() {
                    return Err(ErrorKind::DirectoryNotEmpty.into());
                }
                false
            }
            Err(e) => return Err(e),
        };
        let target = Self {
            directory,
            made,
            finished: false,
        };
        // Only its owner can say this, so nobody else holds the directory.
        std::fs::set_permissions(&target.directory, Permissions::from_mode(0o700))?;
        Ok(target)
    }

    /// Makes an empty file that only this account reads.
    fn file(&self, name: &str) -> std::io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.directory.join(name))
    }

    /// The place of the snapshot, as an empty file.
    pub(crate) fn snapshot(&self, kind: StoreKind) -> Result<PathBuf> {
        self.file(kind.snapshot()).map_err(not_written)?;
        Ok(self.directory.join(kind.snapshot()))
    }

    /// Copies the configuration, writes the manifest last, and reads
    /// everything back.
    pub(crate) fn finish(
        mut self,
        kind: StoreKind,
        snapshot: Snapshot,
        configuration: &Path,
        secret_files: Vec<String>,
    ) -> Result<Backup> {
        let done = || -> std::io::Result<()> {
            let text = std::fs::read(configuration)?;
            let mut copy = self.file(CONFIGURATION)?;
            copy.write_all(&text)?;
            copy.sync_all()?;
            let taken = self.directory.join(kind.snapshot());
            File::open(&taken)?.sync_all()?;
            let manifest = Manifest {
                installation_id: snapshot.installation_id,
                schema_version: snapshot.schema_version,
                min_binary_version: snapshot.min_binary_version,
                created_at: snapshot.created_at,
                store_kind: kind,
                snapshot_checksum: checksum_of(&taken)?,
                configuration_checksum: checksum_of(&self.directory.join(CONFIGURATION))?,
                secret_files,
                postgres_major: snapshot.postgres_major,
                cluster_globals_included: snapshot.postgres_major.map(|_| false),
            };
            let mut file = self.file(MANIFEST)?;
            serde_json::to_writer_pretty(&mut file, &manifest)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            sync_directory(&self.directory)?;
            sync_directory(self.directory.parent().unwrap_or(Path::new("/")))
        };
        done().map_err(not_written)?;
        let backup = Backup::read(&self.directory)?;
        self.finished = true;
        Ok(backup)
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // The names are the ones that this writes, in a directory that was
        // empty.
        for name in [
            MANIFEST,
            CONFIGURATION,
            StoreKind::Sqlite.snapshot(),
            StoreKind::Postgres.snapshot(),
        ] {
            let _ = std::fs::remove_file(self.directory.join(name));
        }
        if self.made {
            let _ = std::fs::remove_dir(&self.directory);
        }
    }
}

pub(crate) fn sync_directory(directory: &Path) -> std::io::Result<()> {
    File::open(directory)?.sync_all()
}

fn not_written(error: std::io::Error) -> Error {
    Error::new(
        ErrorCode::StoreUnavailable,
        format!("The backup could not be written: {error}."),
    )
}

/// Whether a file or a directory lies in another one, by their real places.
#[must_use]
pub fn is_inside(path: &Path, directory: &Path) -> bool {
    let Ok(directory) = directory.canonicalize() else {
        return false;
    };
    // A name alone is one of the directory of this process.
    let Ok(path) = std::path::absolute(path) else {
        return false;
    };
    // The end of the path may not be there yet.
    let mut at = Some(path.as_path());
    while let Some(part) = at {
        if let Ok(real) = part.canonicalize() {
            return real.starts_with(&directory);
        }
        at = part.parent();
    }
    false
}

#[cfg(test)]
mod tests;
