// The way to a socket without following a link is adapted from the Hub,
// `crates/openseat-exec/src/connect.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! The files and sockets of the runtime directory.

use openseat_studio_types::launcher::{FileRule, PlanFile};
use rustix::fs::{FileType, Mode, OFlags};
use serde_json::{Map, Value};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::net::UnixStream;

/// Writes a whole file with exactly this mode. A reader sees the old file or
/// the new one and never a part, and a link at the path is replaced and not
/// followed.
pub fn write(path: &Path, mode: u32, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"))?;
    let mut temporary = name.to_owned();
    temporary.push(".new");
    let temporary = path.with_file_name(temporary);
    let _ = std::fs::remove_file(&temporary);
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode & 0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// The most of a settings file that is read.
const MAX_SETTINGS: u64 = 4 * 1024 * 1024;

/// Writes a file of the plan by its rule. A directory below the home that is
/// a link was made by the person.
pub fn put(file: &PlanFile, mode: u32, home: Option<&Path>) -> io::Result<()> {
    let path = &file.path;
    match file.rule {
        FileRule::Replace => {
            make_dirs(path)?;
            write(path, mode, file.content.as_bytes())
        }
        FileRule::IfMissing => {
            if linked(path, home) || path.symlink_metadata().is_ok() {
                return Ok(());
            }
            make_dirs(path)?;
            create(path, mode, file.content.as_bytes())
        }
        FileRule::Merge => {
            let ours = members(file.content.as_bytes())?;
            make_dirs(path)?;
            let mut all = match read_settings(path) {
                Ok(there) => there,
                Err(e) if e.kind() == io::ErrorKind::NotFound => Map::new(),
                // With comments, for example. The person finds it beside.
                Err(why) => {
                    let mut old = path.clone().into_os_string();
                    old.push(".old");
                    tracing::warn!(
                        "{} cannot be read ({why}). It is now {}.",
                        path.display(),
                        old.display()
                    );
                    std::fs::rename(path, old)?;
                    Map::new()
                }
            };
            all.extend(ours);
            write(path, mode, &pretty(&all)?)
        }
        FileRule::Unmerge => {
            let ours = members(file.content.as_bytes())?;
            // What cannot be read is not what `Merge` wrote.
            let Ok(mut all) = read_settings(path) else {
                return Ok(());
            };
            if !ours.iter().all(|(key, value)| all.get(key) == Some(value)) {
                return Ok(());
            }
            all.retain(|key, _| !ours.contains_key(key));
            if all.is_empty() {
                std::fs::remove_file(path)
            } else {
                write(path, mode, &pretty(&all)?)
            }
        }
    }
}

/// Makes the missing directories above a file, for this account alone.
fn make_dirs(file: &Path) -> io::Result<()> {
    let Some(directory) = file.parent() else {
        return Ok(());
    };
    let mut maker = std::fs::DirBuilder::new();
    maker.recursive(true).mode(0o700).create(directory)
}

/// Whether a directory between the home and the file is a link.
fn linked(file: &Path, home: Option<&Path>) -> bool {
    file.ancestors()
        .skip(1)
        .take_while(|p| Some(*p) != home)
        .any(Path::is_symlink)
}

/// Writes a whole file where nothing is. What comes first stays.
fn create(path: &Path, mode: u32, bytes: &[u8]) -> io::Result<()> {
    let mut whole = path.to_owned().into_os_string();
    whole.push(".first");
    let whole = PathBuf::from(whole);
    write(&whole, mode, bytes)?;
    let made = std::fs::hard_link(&whole, path);
    std::fs::remove_file(&whole)?;
    match made {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

fn members(json: &[u8]) -> io::Result<Map<String, Value>> {
    Ok(serde_json::from_slice(json)?)
}

fn pretty(all: &Map<String, Value>) -> io::Result<Vec<u8>> {
    Ok(serde_json::to_vec_pretty(all)?)
}

/// Reads the settings, if they are a file of a sensible size.
fn read_settings(path: &Path) -> io::Result<Map<String, Value>> {
    let facts = std::fs::metadata(path)?;
    if !facts.is_file() || facts.len() > MAX_SETTINGS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "it is not a file with settings",
        ));
    }
    members(&std::fs::read(path)?)
}

/// A socket of this account, held by a descriptor: a file that takes its
/// place later is not the one that is used.
pub struct OwnSocket(OwnedFd);

impl OwnSocket {
    /// Opens the file without following a link in the last place. An error
    /// other than [`io::ErrorKind::NotFound`] says why it is not a socket of
    /// this account.
    pub fn open(path: &Path) -> io::Result<Self> {
        let fd = rustix::fs::open(
            path,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let facts = rustix::fs::fstat(&fd)?;
        let refused = |what| Err(io::Error::new(io::ErrorKind::PermissionDenied, what));
        if FileType::from_raw_mode(facts.st_mode) != FileType::Socket {
            return refused("the file at the path of the socket is not a socket");
        }
        if facts.st_uid != rustix::process::geteuid().as_raw() {
            return refused("the socket belongs to another account");
        }
        Ok(Self(fd))
    }

    /// The name of the descriptor, which leads to this very file.
    fn name(&self) -> PathBuf {
        format!("/proc/self/fd/{}", self.0.as_raw_fd()).into()
    }

    /// Gives the socket the mode 0600 and reads it back.
    pub fn make_private(&self) -> io::Result<()> {
        std::fs::set_permissions(self.name(), std::fs::Permissions::from_mode(0o600))?;
        let facts = rustix::fs::fstat(&self.0)?;
        if facts.st_mode & 0o7777 == 0o600 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the socket did not take the mode 0600",
            ))
        }
    }

    /// Connects to it. The process that listens has to be of this account
    /// too: the owner of a file can be changed under a listener.
    pub async fn connect(&self) -> io::Result<UnixStream> {
        let stream = UnixStream::connect(self.name()).await?;
        if stream.peer_cred()?.uid() == rustix::process::geteuid().as_raw() {
            Ok(stream)
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "another account listens on the socket",
            ))
        }
    }
}

/// Makes room for a product that will bind the path. A socket on which
/// nobody listens is left from a product that crashed and goes. Everything
/// else stays, and the product must not start (SYSD-03).
pub async fn clear_stale_socket(path: &Path) -> io::Result<()> {
    let socket = match OwnSocket::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    match socket.connect().await {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "another product listens on the socket",
        )),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => std::fs::remove_file(path),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::os::unix::net::UnixListener;

    /// Writes by a rule, and says what the file holds and its mode then.
    fn put_at(path: &Path, rule: FileRule, content: &str, home: &Path) -> Option<(String, u32)> {
        let file = PlanFile {
            path: path.to_owned(),
            mode: String::new(),
            content: content.into(),
            rule,
        };
        put(&file, 0o400, Some(home)).unwrap();
        let mode = std::fs::metadata(path).ok()?.mode() & 0o777;
        Some((std::fs::read_to_string(path).unwrap(), mode))
    }

    /// PROD-02: the settings of the person are theirs from the first start on.
    #[test]
    fn a_first_file_changes_nothing_that_is_there() {
        let dir = TempDir::new();
        let home = dir.path().join("home");
        let path = home.join("a/User/settings.json");
        let first = |path: &Path| put_at(path, FileRule::IfMissing, "first", &home);
        assert_eq!(first(&path), Some(("first".into(), 0o400)));
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "mine").unwrap();
        assert_eq!(first(&path).unwrap().0, "mine");

        // A link of the person: to nowhere, and in the place of a directory.
        std::fs::remove_file(&path).unwrap();
        let elsewhere = dir.path().join("elsewhere");
        symlink(&elsewhere, &path).unwrap();
        assert_eq!(first(&path), None);
        assert!(!elsewhere.exists());
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::remove_dir_all(home.join("a/User")).unwrap();
        symlink(&elsewhere, home.join("a/User")).unwrap();
        assert_eq!(first(&path), None);
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        // The home itself may be reached by a link.
        let other = dir.path().join("other");
        symlink(&elsewhere, &other).unwrap();
        let path = other.join("b/settings.json");
        let made = put_at(&path, FileRule::IfMissing, "first", &other);
        assert_eq!(made.unwrap().0, "first");
    }

    /// PROD-02: the operator's settings come and go, and what the person set
    /// in the same file stays.
    #[test]
    fn settings_are_merged_and_taken_away_again() {
        let dir = TempDir::new();
        let path = dir.path().join("Machine/settings.json");
        let ours = r#"{"chat": false, "mark": "\u0000"}"#;
        let put = |rule| put_at(&path, rule, ours, dir.path());
        let json = |text: &str| serde_json::from_str::<Value>(text).unwrap();

        let (made, mode) = put(FileRule::Merge).unwrap();
        assert_eq!((json(&made), mode), (json(ours), 0o400));
        assert_eq!(put(FileRule::Unmerge), None);
        assert_eq!(put(FileRule::Unmerge), None);

        edit(&path, r#"{"theirs": [1], "chat": true}"#);
        let (both, _) = put(FileRule::Merge).unwrap();
        let expected = json(r#"{"theirs": [1], "chat": false, "mark": "\u0000"}"#);
        assert_eq!(json(&both), expected);
        let (left, _) = put(FileRule::Unmerge).unwrap();
        assert_eq!(json(&left), json(r#"{"theirs": [1]}"#));

        // What is not ours stays to the letter.
        for theirs in ["{\"chat\":false}", "// a word\n{}", ""] {
            edit(&path, theirs);
            assert_eq!(put(FileRule::Unmerge).unwrap().0, theirs);
        }
        // With comments it cannot be merged, and is kept beside.
        edit(&path, "// a word\n{}");
        assert_eq!(json(&put(FileRule::Merge).unwrap().0), json(ours));
        let old = std::fs::read_to_string(path.with_file_name("settings.json.old"));
        assert_eq!(old.unwrap(), "// a word\n{}");
    }

    /// What an editor does with a read-only file when a person overwrites it.
    fn edit(path: &Path, content: &str) {
        let _ = std::fs::remove_file(path);
        std::fs::write(path, content).unwrap();
    }

    /// A directory that goes with the test.
    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            let name = format!("osa-{}", openseat_studio_types::id::RequestId::new());
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_file_is_replaced_whole_and_has_its_mode() {
        let dir = TempDir::new();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "old").unwrap();
        let file = dir.path().join("f");
        symlink(&victim, &file).unwrap();
        write(&file, 0o644, b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"old");
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        let facts = std::fs::symlink_metadata(&file).unwrap();
        assert_eq!(facts.mode() & 0o7777, 0o644);
        assert!(write(&dir.path().join("no/f"), 0o600, b"").is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    /// AT-TYPE-04-3 (the agent's half) and SYSD-03: only a dead socket of
    /// this account goes.
    #[tokio::test]
    async fn only_a_dead_socket_is_removed() {
        let dir = TempDir::new();
        let path = dir.path().join("product.sock");
        clear_stale_socket(&path).await.unwrap();

        std::fs::write(&path, "file").unwrap();
        assert!(clear_stale_socket(&path).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"file");
        std::fs::remove_file(&path).unwrap();

        let real = dir.path().join("real.sock");
        let listener = UnixListener::bind(&real).unwrap();
        symlink(&real, &path).unwrap();
        assert!(clear_stale_socket(&path).await.is_err());
        std::fs::remove_file(&path).unwrap();
        drop(listener);

        let listener = UnixListener::bind(&path).unwrap();
        let error = clear_stale_socket(&path).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(path.exists());
        drop(listener);
        clear_stale_socket(&path).await.unwrap();
        assert!(!path.exists());
    }

    /// AT-TYPE-04-1 (the agent's half): the socket gets the mode 0600.
    #[tokio::test]
    async fn a_socket_becomes_private_and_is_reached_by_its_descriptor() {
        let dir = TempDir::new();
        let path = dir.path().join("product.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let socket = OwnSocket::open(&path).unwrap();
        socket.make_private().unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        socket.connect().await.unwrap();
    }

    #[test]
    fn a_socket_of_another_account_is_refused() {
        if !rustix::process::geteuid().is_root() {
            eprintln!("skipped: only root can give a file away");
            return;
        }
        let dir = TempDir::new();
        let path = dir.path().join("product.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        std::os::unix::fs::chown(&path, Some(1), None).unwrap();
        let error = OwnSocket::open(&path).err().unwrap();
        assert!(error.to_string().contains("another account"));
    }
}
