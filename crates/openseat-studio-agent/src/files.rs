// The way to a socket without following a link is adapted from the Hub,
// `crates/openseat-exec/src/connect.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! The files and sockets of the runtime directory.

use rustix::fs::{FileType, Mode, OFlags};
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

/// Makes the directories that are missing, for this account alone.
pub fn make_dirs(path: &Path) -> io::Result<()> {
    let mut maker = std::fs::DirBuilder::new();
    maker.recursive(true).mode(0o700).create(path)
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
