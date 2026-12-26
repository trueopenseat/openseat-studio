//! The session types that the operator defines (XTND-01): one file for each in
//! one directory, and beside it, where there is one, its script.
//!
//! Who can write there chooses the commands that run as other people, so
//! nothing is read that somebody else than root can change.

use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::session_type::{Author, Definition, is_defined, is_type_name};
use rustix::fs::{Mode, OFlags, open};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The most bytes of a definition file.
const MAX_DEFINITION: u64 = 256 * 1024;
/// The most bytes of a script (XTND-04).
pub const MAX_SCRIPT: u64 = 64 * 1024;

/// The directory, and whom its files have to belong to.
#[derive(Clone, Debug)]
pub struct Folder {
    dir: PathBuf,
    owner: u32,
    /// The part of the path that is looked at: everything below it. A test
    /// has no directory whose parents all belong to it.
    below: PathBuf,
}

/// What the directory holds.
#[derive(Clone, Debug, Default)]
pub struct Found {
    /// Why nothing in it was read.
    pub untrusted: Option<Error>,
    /// The types by the names of their files.
    pub types: BTreeMap<String, Own>,
    /// The scripts that have no definition beside them, by their files.
    pub alone: Vec<String>,
}

/// One definition file with its script.
#[derive(Clone, Debug)]
pub struct Own {
    /// The definition, or everything that is wrong with it.
    pub definition: Result<Definition, Vec<Error>>,
    /// The script.
    pub script: Option<Script>,
    /// The SHA-256 of both files, by which a refusal is told once. Nothing
    /// was read where it is that of nothing.
    pub digest: [u8; 32],
}

/// The script beside a definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Script {
    /// Its text.
    Text(String),
    /// It is over [`MAX_SCRIPT`], and is never run.
    TooLong,
}

impl Own {
    fn refused(error: Error) -> Self {
        Self {
            definition: Err(vec![error]),
            script: None,
            digest: Sha256::new().finalize().into(),
        }
    }

    fn add(&mut self, error: Error) {
        match &mut self.definition {
            Err(errors) => errors.push(error),
            Ok(_) => self.definition = Err(vec![error]),
        }
    }

    /// The definition, or the first refusal of it.
    pub fn usable(&self) -> Result<&Definition> {
        self.definition.as_ref().map_err(|errors| {
            let none = || Error::of(ErrorCode::SessionTypeDefinitionInvalid);
            errors.first().cloned().unwrap_or_else(none)
        })
    }
}

fn invalid(name: &str, what: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::SessionTypeDefinitionInvalid,
        format!("The definition of the session type {name} is not valid: {what}."),
    )
    .with("session_type", name)
}

impl Folder {
    /// The directory of the configuration, which has to belong to root.
    #[must_use]
    pub fn of_root(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            owner: 0,
            below: "/".into(),
        }
    }

    /// A directory of a test, whose own parents are not looked at.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn of_a_test(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            owner: rustix::process::geteuid().as_raw(),
            below: dir.canonicalize().unwrap_or_default(),
        }
    }

    /// Reads all of it. A directory that does not exist has nothing in it.
    #[must_use]
    pub fn read(&self) -> Found {
        let mut found = Found::default();
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return found,
            Err(e) => {
                found.untrusted = Some(self.unread(&format!("cannot be read: {}", e.kind())));
                return found;
            }
        };
        let mut scripts = BTreeSet::new();
        let mut names = BTreeSet::new();
        for entry in entries.flatten() {
            let file = PathBuf::from(entry.file_name());
            let Some(name) = file.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
                continue;
            };
            match file.extension().and_then(|e| e.to_str()) {
                Some("toml") => names.insert(name),
                Some("star") => scripts.insert(name),
                _ => false,
            };
        }
        let alone = scripts.difference(&names).map(|n| format!("{n}.star"));
        found.alone = alone.collect();
        let trusted = self.dir.canonicalize().map_err(|e| e.kind().to_string());
        if let Err(what) = trusted.and_then(|dir| self.trust_dirs(&dir)) {
            let error = self.unread(&what);
            for name in names {
                let refused = Own::refused(invalid(&name, "its directory is not read"));
                found.types.insert(name, refused);
            }
            found.untrusted = Some(error);
            return found;
        }
        // Two files can give one name only where one of them has another name
        // than its file. Then neither is taken.
        let mut said: BTreeMap<String, u32> = BTreeMap::new();
        for name in names {
            let (own, says) = self.definition(&name, scripts.contains(&name));
            if let Some(says) = says {
                *said.entry(says).or_default() += 1;
            }
            found.types.insert(name, own);
        }
        for (name, own) in &mut found.types {
            if said.get(name).is_some_and(|n| *n > 1) {
                own.add(invalid(name, "another file defines the same name"));
            }
        }
        found
    }

    fn unread(&self, what: &str) -> Error {
        Error::new(
            ErrorCode::SessionTypeDefinitionInvalid,
            format!(
                "The directory {} of the operator's session types is not read: {what}.",
                self.dir.display()
            ),
        )
    }

    /// One definition, and the name that it gives itself.
    fn definition(&self, name: &str, has_script: bool) -> (Own, Option<String>) {
        let text = match self.text(&format!("{name}.toml"), MAX_DEFINITION) {
            Ok(Some(text)) => text,
            Ok(None) => {
                let what = format!("it is over {MAX_DEFINITION} bytes");
                return (Own::refused(invalid(name, what)), None);
            }
            Err(what) => return (Own::refused(invalid(name, what)), None),
        };
        let says = toml::from_str::<toml::Table>(&text)
            .ok()
            .and_then(|t| Some(t.get("name")?.as_str()?.to_owned()));
        let mut own = Own {
            definition: if !is_type_name(name) {
                Err(vec![invalid(
                    name,
                    "the name of its file has other characters than a-z, 0-9 and hyphens, or too many",
                )])
            } else if is_defined(name) {
                Err(vec![invalid(name, "a type of the Studio has this name")])
            } else {
                Definition::examine(name, &text, Author::Operator)
            },
            script: None,
            digest: [0; 32],
        };
        let mut digest = Sha256::new();
        digest.update(&text);
        if has_script {
            match self.text(&format!("{name}.star"), MAX_SCRIPT) {
                Ok(Some(script)) => {
                    digest.update(&script);
                    own.script = Some(Script::Text(script));
                }
                Ok(None) => own.script = Some(Script::TooLong),
                Err(what) => own.add(invalid(name, what)),
            }
        }
        own.digest = digest.finalize().into();
        (own, says)
    }

    /// The text of a file, or `None` where it is longer than it may be. What
    /// is judged is the file that was opened, so nobody can exchange it.
    fn text(&self, file: &str, most: u64) -> Result<Option<String>, String> {
        let read = |e: std::io::Error| format!("{file} cannot be read: {}", e.kind());
        let path = self.dir.join(file).canonicalize().map_err(read)?;
        self.trust_dirs(path.parent().unwrap_or(Path::new("/")))?;
        // Without waiting for the other end of a pipe, and through no link
        // that was put there since.
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let opened = open(&path, flags, Mode::empty()).map_err(|e| read(e.into()))?;
        let opened = std::fs::File::from(opened);
        let facts = opened.metadata().map_err(read)?;
        if !facts.is_file() {
            return Err(format!("{} is not a file", path.display()));
        }
        self.trust(&path, &facts)?;
        let mut text = Vec::new();
        opened.take(most + 1).read_to_end(&mut text).map_err(read)?;
        if text.len() as u64 > most {
            return Ok(None);
        }
        String::from_utf8(text)
            .map(Some)
            .map_err(|_| format!("{file} is not UTF-8"))
    }

    /// Judges a directory without links in its path, and all above it.
    fn trust_dirs(&self, dir: &Path) -> Result<(), String> {
        for dir in dir.ancestors().filter(|d| d.starts_with(&self.below)) {
            let facts = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("{} cannot be read: {}", dir.display(), e.kind()))?;
            self.trust(dir, &facts)?;
        }
        Ok(())
    }

    fn trust(&self, path: &Path, facts: &std::fs::Metadata) -> Result<(), String> {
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
}
