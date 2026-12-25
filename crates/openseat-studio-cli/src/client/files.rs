//! The files of one person: the profiles with the addresses of servers, and
//! the held tokens (CLI-02).
//!
//! The way a private file is read and written is adapted from the Hub,
//! `crates/openseat-cli/src/config.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b. Here the tokens stand in a file
//! of their own, so that the configuration can be copied.

use crate::output::{Failure, Result};
use openseat_studio_types::names::{CONFIG_DIR_ENV, PROFILE_ENV, SERVER_ENV, TOKEN_ENV};
use openseat_studio_types::secret::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const DEFAULT_PROFILE: &str = "default";

/// `config.toml`. A key that is not known is refused, so that nobody
/// believes that a token in it is used.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default)]
    profiles: BTreeMap<String, Profile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    server: String,
}

/// `credentials`: the token of each server.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    #[serde(default)]
    servers: BTreeMap<String, Held>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Held {
    token: Secret,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn directory() -> Result<PathBuf> {
    if let Some(dir) = env(CONFIG_DIR_ENV) {
        return Ok(dir.into());
    }
    let home = env("HOME").ok_or_else(|| {
        Failure::usage(format!(
            "no home directory is set; set {CONFIG_DIR_ENV} to the directory for the files of this command"
        ))
    })?;
    Ok(Path::new(&home).join(".config/openseat-studio"))
}

/// The text of a file, or none where it does not exist.
fn read(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Failure::usage(format!(
            "{} cannot be read: {}",
            path.display(),
            e.kind()
        ))),
    }
}

/// The address of the server: the option, then the variable, then the
/// profile. No address is guessed.
pub fn server(option: Option<&str>, profile: Option<&str>) -> Result<String> {
    if let Some(server) = option {
        return origin(server);
    }
    // A profile on the command line is an option too, so it goes before the
    // variable that names a server.
    if profile.is_none()
        && let Some(server) = env(SERVER_ENV)
    {
        return origin(&server);
    }
    let named = profile.map(str::to_owned).or_else(|| env(PROFILE_ENV));
    let path = directory()?.join("config.toml");
    let file: ConfigFile = match read(&path)? {
        None => ConfigFile::default(),
        Some(text) => toml::from_str(&text).map_err(|e| {
            // The parser would quote the line, which may hold a token that
            // does not belong there.
            Failure::usage(format!(
                "{} is not valid: {}. It takes tables [profiles.<name>] with the one key server",
                path.display(),
                e.message()
            ))
        })?,
    };
    let name = named.as_deref().unwrap_or(DEFAULT_PROFILE);
    match file.profiles.get(name) {
        Some(profile) => origin(&profile.server),
        None if named.is_some() => Err(Failure::usage(format!(
            "there is no profile {name:?} in {}",
            path.display()
        ))),
        None => Err(Failure::usage(format!(
            "no server is named: use --server, set {SERVER_ENV}, or name one in [profiles.{DEFAULT_PROFILE}] of {}",
            path.display()
        ))),
    }
}

/// An address in one form: scheme and host, without a slash at the end.
fn origin(server: &str) -> Result<String> {
    let server = server.trim().trim_end_matches('/');
    let full = if server.contains("://") {
        server.to_owned()
    } else {
        format!("https://{server}")
    };
    let host = full
        .strip_prefix("https://")
        .or_else(|| full.strip_prefix("http://"));
    let good = host.is_some_and(|h| {
        !h.is_empty()
            && !h.contains(['/', '?', '#', '@', '\\'])
            && !h.contains(|c: char| c.is_whitespace() || c.is_control())
    });
    if good {
        // Hosts have no case, and the held token is found by this text.
        Ok(full.to_ascii_lowercase())
    } else {
        Err(Failure::usage(
            "the server address has to be a scheme and a host, such as https://studio.example.com:8490",
        ))
    }
}

/// The token of the variable.
pub fn token_of_env() -> Option<Secret> {
    env(TOKEN_ENV).map(|t| Secret::new(t.trim()))
}

impl Credentials {
    fn path() -> Result<PathBuf> {
        Ok(directory()?.join("credentials"))
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&Self::path()?)
    }

    fn load_from(path: &Path) -> Result<Self> {
        let Some(text) = read(path)? else {
            return Ok(Self::default());
        };
        let mode = std::fs::metadata(path).map_or(0, |m| m.permissions().mode() & 0o777);
        if mode & 0o077 != 0 {
            return Err(Failure::usage(format!(
                "{0} holds tokens and others can read it (mode {mode:04o}). Run chmod 600 {0}; if someone may have read it, revoke the token and sign in again",
                path.display()
            )));
        }
        toml::from_str(&text).map_err(|_| {
            Failure::usage(format!(
                "{} is not valid. Remove it and sign in again",
                path.display()
            ))
        })
    }

    /// The token of a server. It is never sent to another one.
    pub fn token(&self, server: &str) -> Option<Secret> {
        self.servers.get(server).map(|h| h.token.clone())
    }

    pub fn set(&mut self, server: &str, token: Secret) {
        self.servers.insert(server.to_owned(), Held { token });
    }

    pub fn remove(&mut self, server: &str) {
        self.servers.remove(server);
    }

    /// Fails where [`Self::save`] would, before anything is asked of a
    /// server.
    pub fn prepare() -> Result<()> {
        let path = Self::path()?;
        let probe = private_file(&path)?;
        let _ = std::fs::remove_file(probe.0);
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::path()?)
    }

    /// The new file is private from its first moment, and takes the place of
    /// the old one in one step.
    fn save_to(&self, path: &Path) -> Result<()> {
        let text = toml::to_string(self)
            .map_err(|_| Failure::usage("the credentials could not be written"))?;
        make_directory(path)
            .and_then(|()| replace(path, text.as_bytes()))
            .map_err(|e| cannot_write(path, &e))
    }
}

/// The file of the host keys of sessions. The block for the SSH client names
/// this place, so the variable for the directory of this command does not
/// move it.
pub fn known_hosts() -> Result<PathBuf> {
    let home = env("HOME").ok_or_else(|| Failure::usage("no home directory is set"))?;
    Ok(Path::new(&home).join(".config/openseat-studio/known_hosts"))
}

fn cannot_write(path: &Path, error: &std::io::Error) -> Failure {
    Failure::usage(format!(
        "{} cannot be written: {}",
        path.display(),
        error.kind()
    ))
}

/// Makes the directory of a file, for this person alone.
pub fn make_directory(path: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap_or(Path::new("/")))
}

/// Opens a file of mode 0600 that is made where it is absent.
pub fn private(path: &Path, how: &mut OpenOptions) -> std::io::Result<File> {
    how.create(true).mode(0o600).open(path)
}

/// Whether nobody else can read a file.
pub fn is_private(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 == 0)
}

/// A new empty file of mode 0600 beside `path`, in a directory that is made
/// where it is absent.
fn private_file(path: &Path) -> Result<(PathBuf, File)> {
    make_directory(path)
        .and_then(|()| beside(path))
        .map_err(|e| cannot_write(path, &e))
}

fn beside(path: &Path) -> std::io::Result<(PathBuf, File)> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let beside = path.with_file_name(format!(".{name}.{}", std::process::id()));
    // What a killed run of the same number left behind.
    let _ = std::fs::remove_file(&beside);
    let file = private(&beside, OpenOptions::new().write(true).create_new(true))?;
    Ok((beside, file))
}

/// Puts a private file with these bytes in the place of `path` in one step.
pub fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let (beside, mut file) = beside(path)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&beside, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_a_scheme_and_a_host() {
        assert_eq!(
            origin(" Studio.example.com:8490/ ").unwrap(),
            "https://studio.example.com:8490"
        );
        assert_eq!(origin("http://127.0.0.1:1").unwrap(), "http://127.0.0.1:1");
        for bad in [
            "",
            "ftp://x",
            "https://x/api",
            "https://u:p@x",
            "x?y",
            "a b",
        ] {
            let error = origin(bad).unwrap_err();
            assert_eq!(error.status(), 2, "{bad}");
        }
    }

    #[test]
    fn a_configuration_has_no_place_for_a_token() {
        let text = "[profiles.work]\nserver = \"https://x\"\ntoken = \"MARKER\"\n";
        let error = toml::from_str::<ConfigFile>(text).unwrap_err();
        assert!(!error.message().contains("MARKER"));
    }

    #[test]
    fn the_credentials_are_private_and_a_readable_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("studio-cli-{}", std::process::id()));
        let path = dir.join("deeper/credentials");
        let mut held = Credentials::default();
        held.set("https://a", Secret::new("one"));
        held.save_to(&path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&path), mode(path.parent().unwrap())), (0o600, 0o700));
        let read = Credentials::load_from(&path).unwrap();
        assert_eq!(read.token("https://a").unwrap().expose(), "one");
        assert!(read.token("https://b").is_none());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let Err(error) = Credentials::load_from(&path) else {
            panic!("a file that others can read was read");
        };
        assert_eq!(error.status(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
