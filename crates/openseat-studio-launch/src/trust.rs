//! Whose files are trusted with the rights of the server: those that nobody
//! but root can change, at their own place and in every directory above it.

use std::fs::Metadata;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The rule, with the account that has to own the files.
#[derive(Clone, Debug)]
pub struct Trust {
    owner: u32,
    /// The part of the path that is looked at: everything below it. A test
    /// has no directory whose parents all belong to it.
    below: PathBuf,
}

impl Trust {
    /// The rule of a real host.
    #[must_use]
    pub fn of_root() -> Self {
        Self {
            owner: 0,
            below: "/".into(),
        }
    }

    /// The rule for files that a test has made below a directory.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn of_a_test(dir: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            owner: std::fs::metadata("/proc/self").map_or(0, |f| f.uid()),
            below: dir.canonicalize().unwrap_or_default(),
        }
    }

    /// Judges a directory without links in its path, and all above it.
    pub fn directories(&self, dir: &Path) -> Result<(), String> {
        for dir in dir.ancestors().filter(|d| d.starts_with(&self.below)) {
            let facts = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("{} cannot be read: {}", dir.display(), e.kind()))?;
            self.file(dir, &facts)?;
        }
        Ok(())
    }

    /// Judges one file or directory by its facts.
    pub fn file(&self, path: &Path, facts: &Metadata) -> Result<(), String> {
        if facts.uid() != self.owner {
            Err(format!("{} does not belong to root", path.display()))
        } else if facts.permissions().mode() & 0o022 != 0 {
            Err(format!(
                "{} can be written by its group or by others",
                path.display()
            ))
        } else {
            Ok(())
        }
    }

    /// Judges a program, and gives its path without links. The directories of
    /// a link count too, because who can write there chooses the program.
    pub fn program(&self, path: &Path) -> Result<PathBuf, String> {
        let no = |e: std::io::Error| format!("{} cannot be read: {}", path.display(), e.kind());
        let mut link = path.to_owned();
        // As many links as the system itself follows.
        for _ in 0..40 {
            let dir = link.parent().unwrap_or(Path::new("/"));
            let dir = dir.canonicalize().map_err(no)?;
            self.directories(&dir)?;
            let Some(name) = link.file_name() else {
                return Err(format!("{} is not a file", path.display()));
            };
            let here = dir.join(name);
            let facts = std::fs::symlink_metadata(&here).map_err(no)?;
            if facts.is_symlink() {
                link = dir.join(std::fs::read_link(&here).map_err(no)?);
                continue;
            }
            if !facts.is_file() {
                return Err(format!("{} is not a file", here.display()));
            }
            self.file(&here, &facts)?;
            if facts.permissions().mode() & 0o111 == 0 {
                return Err(format!("{} cannot be executed", here.display()));
            }
            return Ok(here);
        }
        Err(format!("{} has too many links", path.display()))
    }
}
