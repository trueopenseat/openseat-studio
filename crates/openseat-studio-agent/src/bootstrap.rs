//! The bootstrap file (AGNT-02).

use openseat_studio_types::agent::BootstrapFile;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::{BOOTSTRAP_ENV, RUNTIME_DIR_ENV};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX: u64 = 64 * 1024;

/// Where the agent finds its material, as its environment says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Places {
    /// The bootstrap file.
    pub file: PathBuf,
    /// The runtime directory of the generation.
    pub runtime_dir: PathBuf,
}

impl Places {
    /// Reads the two variables. Without the second one the directory is the
    /// one that holds the file.
    pub fn from_env() -> Result<Self> {
        let path = |name| std::env::var_os(name).map(PathBuf::from);
        Self::new(path(BOOTSTRAP_ENV), path(RUNTIME_DIR_ENV))
    }

    fn new(file: Option<PathBuf>, runtime_dir: Option<PathBuf>) -> Result<Self> {
        let file = file
            .filter(|p| p.is_absolute())
            .ok_or_else(|| refuse(&format!("{BOOTSTRAP_ENV} names no absolute path")))?;
        let runtime_dir = runtime_dir
            .or_else(|| file.parent().map(Path::to_owned))
            .filter(|p| p.is_absolute())
            .ok_or_else(|| refuse(&format!("{RUNTIME_DIR_ENV} names no absolute path")))?;
        Ok(Self { file, runtime_dir })
    }
}

fn refuse(what: &str) -> Error {
    Error::new(
        ErrorCode::AgentLaunchTokenInvalid,
        format!("The bootstrap material cannot be used: {what}."),
    )
}

/// Reads the material. A file that is a link, belongs to somebody else or
/// that others may read is refused.
pub fn read(path: &Path) -> Result<BootstrapFile> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .map_err(|e| refuse(&e.to_string()))?;
    let facts = file.metadata().map_err(|e| refuse(&e.to_string()))?;
    let me = rustix::process::geteuid().as_raw();
    if !facts.is_file() || facts.uid() != me || facts.mode() & 0o077 != 0 {
        return Err(refuse("its owner or its mode is wrong"));
    }
    let mut text = String::new();
    file.take(MAX)
        .read_to_string(&mut text)
        .map_err(|e| refuse(&e.to_string()))?;
    BootstrapFile::parse(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempDir;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn a_file_that_others_may_read_or_a_link_is_refused() {
        let dir = TempDir::new();
        let file = dir.path().join("bootstrap.json");
        std::fs::write(&file, "{}").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&file).err().unwrap().message.contains("mode"));
        std::fs::rename(&file, dir.path().join("other")).unwrap();
        symlink(dir.path().join("other"), &file).unwrap();
        assert!(read(&file).is_err());
    }

    #[test]
    fn the_places_come_from_two_variables() {
        let path = |p: &str| Some(PathBuf::from(p));
        let places = Places::new(path("/run/x/bootstrap.json"), None).unwrap();
        assert_eq!(places.runtime_dir, Path::new("/run/x"));
        let places = Places::new(path("/etc/b/bootstrap.json"), path("/run/x")).unwrap();
        assert_eq!(places.runtime_dir, Path::new("/run/x"));
        assert!(Places::new(None, path("/run/x")).is_err());
        assert!(Places::new(path("bootstrap.json"), None).is_err());
    }
}
