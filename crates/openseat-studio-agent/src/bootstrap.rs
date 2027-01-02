//! The bootstrap file (AGNT-02).

use openseat_studio_types::agent::{BootstrapFile, MAX_BOOTSTRAP};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::{BOOTSTRAP_ENV, RUNTIME_DIR_ENV};
use rustix::fs::{Access, OFlags};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Who wrote the bootstrap file. The launcher knows it and says it by an
/// argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The helper of the host: a file of the person, for nobody else.
    Own,
    /// The kubelet, from a Secret (DL-421): a file of root behind a link.
    Secret,
}

/// Where the agent finds its material, as its environment says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Places {
    /// The bootstrap file.
    pub file: PathBuf,
    /// The rule for it.
    pub source: Source,
    /// The runtime directory of the generation.
    pub runtime_dir: PathBuf,
}

impl Places {
    /// Reads the two variables. Without the second one the directory is the
    /// one that holds the file.
    pub fn from_env() -> Result<Self> {
        Self::from_env_as(Source::Own)
    }

    /// The same for a file of this source.
    pub fn from_env_as(source: Source) -> Result<Self> {
        let path = |name| std::env::var_os(name).map(PathBuf::from);
        Self::new(source, path(BOOTSTRAP_ENV), path(RUNTIME_DIR_ENV))
    }

    /// Reads the material as it is now.
    pub fn read(&self) -> Result<BootstrapFile> {
        match self.source {
            Source::Own => read(&self.file),
            Source::Secret => read_secret(&self.file),
        }
    }

    fn new(source: Source, file: Option<PathBuf>, runtime_dir: Option<PathBuf>) -> Result<Self> {
        let file = file
            .filter(|p| p.is_absolute())
            .ok_or_else(|| refuse(&format!("{BOOTSTRAP_ENV} names no absolute path")))?;
        let runtime_dir = runtime_dir
            .or_else(|| file.parent().map(Path::to_owned))
            .filter(|p| p.is_absolute())
            .ok_or_else(|| refuse(&format!("{RUNTIME_DIR_ENV} names no absolute path")))?;
        Ok(Self {
            file,
            source,
            runtime_dir,
        })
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
        .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .map_err(|e| refuse(&e.to_string()))?;
    let facts = file.metadata().map_err(|e| refuse(&e.to_string()))?;
    let me = rustix::process::geteuid().as_raw();
    if !facts.is_file() || facts.uid() != me || facts.mode() & 0o077 != 0 {
        return Err(refuse("its owner or its mode is wrong"));
    }
    parse(file)
}

fn parse(file: File) -> Result<BootstrapFile> {
    let mut text = String::new();
    file.take(MAX_BOOTSTRAP)
        .read_to_string(&mut text)
        .map_err(|e| refuse(&e.to_string()))?;
    BootstrapFile::parse(&text)
}

/// How often a file is looked for that the kubelet replaces just now.
const LOOKS: usize = 3;

/// Reads a file that the kubelet wrote (DL-421). The path leads over a link
/// to the version of the moment, so each call finds the newest.
fn read_secret(path: &Path) -> Result<BootstrapFile> {
    let mut found = find(path, 0);
    for _ in 1..LOOKS {
        match found {
            Err(ref e) if e.kind() == io::ErrorKind::NotFound => found = find(path, 0),
            _ => break,
        }
    }
    parse(found.map_err(|e| refuse(&e.to_string()))?)
}

/// Opens a file below the directory of the path that only this owner can
/// have written. The way there cannot change under the check, because the
/// agent, and so everybody in its container, can write in no part of it.
fn find(path: &Path, owner: u32) -> io::Result<File> {
    let no = |what: &str| Err(io::Error::other(what.to_owned()));
    let directory = path.parent().unwrap_or(path).canonicalize()?;
    let real = path.canonicalize()?;
    if !real.starts_with(&directory) {
        return no("its link leads out of its directory");
    }
    for part in real.ancestors().take_while(|p| p.starts_with(&directory)) {
        let facts = part.symlink_metadata()?;
        if facts.uid() != owner {
            return no("a part of its path belongs to somebody else");
        }
        // The mode does not say it: the directory of a Secret is open to all,
        // and what protects it is that the mount can only be read.
        if rustix::fs::access(part, Access::WRITE_OK).is_ok() {
            return no("the session can write in a part of its path");
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(&real)?;
    if !file.metadata()?.is_file() {
        return no("it is no file");
    }
    Ok(file)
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
        let places = Places::new(Source::Own, path("/run/x/bootstrap.json"), None).unwrap();
        assert_eq!(places.runtime_dir, Path::new("/run/x"));
        let places =
            Places::new(Source::Own, path("/etc/b/bootstrap.json"), path("/run/x")).unwrap();
        assert_eq!(places.runtime_dir, Path::new("/run/x"));
        assert!(Places::new(Source::Own, None, path("/run/x")).is_err());
        assert!(Places::new(Source::Own, path("bootstrap.json"), None).is_err());
    }

    /// DL-421: a link is followed inside its directory alone, and nothing on
    /// the way may be of another owner or open to the session.
    #[test]
    fn a_secret_is_read_where_nobody_in_the_session_can_write() {
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root can write everywhere");
            return;
        }
        let me = rustix::process::geteuid().as_raw();
        let temp = TempDir::new();
        let set = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let dir = temp.path().canonicalize().unwrap().join("secret");
        let version = dir.join("..1");
        std::fs::create_dir_all(&version).unwrap();
        let (path, real) = (dir.join("bootstrap.json"), version.join("bootstrap.json"));
        std::fs::write(&real, "{}").unwrap();
        std::fs::write(temp.path().join("outside"), "{}").unwrap();
        symlink("..1", dir.join("..data")).unwrap();
        symlink("..data/bootstrap.json", &path).unwrap();
        symlink("../outside", dir.join("out")).unwrap();
        symlink("..data", dir.join("directory")).unwrap();
        let says = |path: &Path, owner| match find(path, owner) {
            Ok(_) => String::new(),
            Err(error) => error.to_string(),
        };
        // From the file to the directory each part is open in its turn.
        for (part, open, shut) in [
            (&real, 0o644, 0o444),
            (&version, 0o755, 0o555),
            (&dir, 0o755, 0o555),
        ] {
            for other in [&real, &version, &dir] {
                set(other, if *other == real { 0o444 } else { 0o555 });
            }
            set(part, open);
            assert!(says(&path, me).contains("can write"), "{}", part.display());
            set(part, shut);
        }
        assert_eq!(says(&path, me), "");
        assert!(says(&path, me + 1).contains("somebody else"));
        assert!(says(&dir.join("out"), me).contains("out of its directory"));
        assert!(says(&dir.join("directory"), me).contains("no file"));
        assert!(read(&path).is_err(), "the rule of a host is as it was");
        assert!(read_secret(&path).is_err(), "it is not of root");
        for part in [&version, &dir] {
            set(part, 0o755);
        }
    }
}
