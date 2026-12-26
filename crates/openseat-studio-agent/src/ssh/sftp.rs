//! The SFTP subsystem over `russh-sftp`, with the answers of OpenSSH's own
//! server where the programs depend on them.
//!
//! Each subsystem has a thread of its own, as it would have a process of its
//! own under OpenSSH: a slow file server must not hold up the one thread of
//! the agent, which sends the heartbeats.

use russh_sftp::extensions::{
    ExpandPathExtension, FsyncExtension, HardlinkExtension, LimitsExtension, PosixRenameExtension,
    Statvfs, StatvfsExtension,
};
use russh_sftp::protocol::{
    Attrs, Data, ExtendedReply, File as Entry, FileAttributes, Handle, Name, OpenFlags, Packet,
    SftpHandle, SftpString, Status, StatusCode, Version,
};
use russh_sftp::server::StatusReply;
use rustix::fs::OFlags;
use std::collections::HashMap;
use std::fs::{self, File, FileTimes, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

const PACKET: u32 = 256 * 1024;
/// A packet less the room for its head.
const PART: u32 = PACKET - 1024;
const MAX_HANDLES: usize = 1000;
/// The most open files and directories over all subsystems of the session:
/// the agent has them all in its one process, and needs some for itself.
pub(crate) const MAX_FILES: usize = 2048;
const NAMES: usize = 100;
/// An open waits for nobody at the other end of a named pipe, and no terminal
/// becomes the one of the agent.
const AT_ONCE: i32 = OFlags::NONBLOCK.union(OFlags::NOCTTY).bits().cast_signed();

enum Open {
    File(File),
    Dir(fs::ReadDir, PathBuf),
}

struct Sftp {
    home: PathBuf,
    open: HashMap<Vec<u8>, (Open, OwnedSemaphorePermit)>,
    /// The places for open files that are left in the session.
    places: Arc<Semaphore>,
    next: u64,
}

/// The stream of a subsystem. Its drop tells that the server has ended: the
/// crate runs it in a task and says nothing at its end.
struct Held(DuplexStream, #[allow(dead_code)] oneshot::Sender<()>);

impl AsyncRead for Held {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Held {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Serves the files of the person until the other end of the stream closes.
pub(super) fn start(home: PathBuf, places: Arc<Semaphore>, stream: DuplexStream) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let serve = async {
        let (running, ended) = oneshot::channel();
        let config = russh_sftp::server::Config {
            max_client_packet_len: PACKET,
        };
        let stream = Held(stream, running);
        russh_sftp::server::run_with_config(stream, Sftp::new(home, places), config).await;
        let _ = ended.await;
    };
    std::thread::Builder::new()
        .name("sftp".into())
        .spawn(move || runtime.block_on(serve))
        .map(drop)
}

fn failed(error: io::Error) -> StatusReply {
    let code = match error.kind() {
        io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        io::ErrorKind::UnexpectedEof => StatusCode::Eof,
        _ => StatusCode::Failure,
    };
    StatusReply::new(code)
}

fn kernel(error: rustix::io::Errno) -> StatusReply {
    failed(error.into())
}

fn bad<E>(_: E) -> StatusReply {
    StatusCode::BadMessage.into()
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Success".into(),
        language_tag: String::new(),
    }
}

fn set_times(file: &File, attrs: &FileAttributes) -> io::Result<()> {
    if let (Some(atime), Some(mtime)) = (attrs.atime, attrs.mtime) {
        let at = |s: u32| UNIX_EPOCH + Duration::from_secs(s.into());
        file.set_times(
            FileTimes::new()
                .set_accessed(at(atime))
                .set_modified(at(mtime)),
        )?;
    }
    Ok(())
}

impl Sftp {
    fn new(home: PathBuf, places: Arc<Semaphore>) -> Self {
        Self {
            home,
            places,
            open: HashMap::new(),
            next: 0,
        }
    }

    /// A relative path starts in the home directory.
    fn path(&self, path: &SftpString) -> PathBuf {
        self.home.join(AsRef::<Path>::as_ref(path))
    }

    /// Takes a place for a file that is about to be opened. One that is
    /// refused must not be made or emptied first.
    fn place(&self) -> Result<OwnedSemaphorePermit, StatusReply> {
        (self.open.len() < MAX_HANDLES)
            .then(|| Arc::clone(&self.places))
            .and_then(|places| places.try_acquire_owned().ok())
            .ok_or_else(|| StatusCode::Failure.into())
    }

    fn keep(&mut self, id: u32, open: Open, place: OwnedSemaphorePermit) -> Handle {
        self.next += 1;
        let handle = self.next.to_be_bytes().to_vec();
        self.open.insert(handle.clone(), (open, place));
        Handle {
            id,
            handle: handle.into(),
        }
    }

    fn file(&self, handle: &SftpHandle) -> Result<&File, StatusReply> {
        match self.open.get(handle.as_bytes()) {
            Some((Open::File(file), _)) => Ok(file),
            _ => Err(StatusCode::Failure.into()),
        }
    }

    /// As `realpath`, but the last part need not exist.
    fn real(&self, path: &SftpString) -> io::Result<PathBuf> {
        let path = self.path(path);
        match path.canonicalize() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match (path.parent(), path.file_name()) {
                    (Some(parent), Some(name)) => Ok(parent.canonicalize()?.join(name)),
                    _ => Err(e),
                }
            }
            real => real,
        }
    }

    fn name(id: u32, path: PathBuf) -> Name {
        Name {
            id,
            files: vec![Entry {
                filename: path.clone().into(),
                longname: path.to_string_lossy().into_owned(),
                attrs: FileAttributes::empty(),
            }],
        }
    }

    fn statvfs(&self, path: &SftpString) -> Result<Statvfs, StatusReply> {
        let s = rustix::fs::statvfs(self.path(path)).map_err(kernel)?;
        Ok(Statvfs {
            block_size: s.f_bsize,
            fragment_size: s.f_frsize,
            blocks: s.f_blocks,
            blocks_free: s.f_bfree,
            blocks_avail: s.f_bavail,
            inodes: s.f_files,
            inodes_free: s.f_ffree,
            inodes_avail: s.f_favail,
            fs_id: s.f_fsid,
            flags: s.f_flag.bits(),
            name_max: s.f_namemax,
        })
    }
}

impl russh_sftp::server::Handler for Sftp {
    type Error = StatusReply;

    fn unimplemented(&self) -> StatusReply {
        StatusCode::OpUnsupported.into()
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, StatusReply> {
        let mut version = Version::new();
        version.extensions = [
            ("posix-rename@openssh.com", "1"),
            ("statvfs@openssh.com", "2"),
            ("hardlink@openssh.com", "1"),
            ("fsync@openssh.com", "1"),
            ("limits@openssh.com", "1"),
            ("expand-path@openssh.com", "1"),
        ]
        .map(|(name, version)| (name.to_owned(), version.to_owned()))
        .into();
        Ok(version)
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        flags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, StatusReply> {
        let place = self.place()?;
        let mode = attrs.permissions.unwrap_or(0o666) & 0o7777;
        let file = OpenOptions::from(flags)
            .mode(mode)
            .custom_flags(AT_ONCE)
            .open(self.path(&filename));
        Ok(self.keep(id, Open::File(file.map_err(failed)?), place))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, StatusReply> {
        match self.open.remove(handle.as_bytes()) {
            Some(_) => Ok(ok(id)),
            None => Err(StatusCode::Failure.into()),
        }
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, StatusReply> {
        let file = self.file(&handle)?;
        let mut data = vec![0; len.min(PART) as usize];
        let n = file.read_at(&mut data, offset).map_err(failed)?;
        if n == 0 {
            return Err(StatusCode::Eof.into());
        }
        data.truncate(n);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, StatusReply> {
        let file = self.file(&handle)?;
        file.write_all_at(&data, offset).map_err(failed)?;
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusReply> {
        let attrs = fs::symlink_metadata(self.path(&path)).map_err(failed)?;
        Ok(Attrs {
            id,
            attrs: (&attrs).into(),
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusReply> {
        let attrs = fs::metadata(self.path(&path)).map_err(failed)?;
        Ok(Attrs {
            id,
            attrs: (&attrs).into(),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, StatusReply> {
        let attrs = self.file(&handle)?.metadata().map_err(failed)?;
        Ok(Attrs {
            id,
            attrs: (&attrs).into(),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, StatusReply> {
        let path = self.path(&path);
        if let Some(size) = attrs.size {
            let file = OpenOptions::new()
                .write(true)
                .custom_flags(AT_ONCE)
                .open(&path);
            file.and_then(|f| f.set_len(size)).map_err(failed)?;
        }
        if attrs.uid.is_some() || attrs.gid.is_some() {
            chown(&path, attrs.uid, attrs.gid).map_err(failed)?;
        }
        if attrs.atime.is_some() {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(AT_ONCE)
                .open(&path)
                .map_err(failed)?;
            set_times(&file, &attrs).map_err(failed)?;
        }
        if let Some(mode) = attrs.permissions {
            fs::set_permissions(&path, Permissions::from_mode(mode & 0o7777)).map_err(failed)?;
        }
        Ok(ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, StatusReply> {
        let file = self.file(&handle)?;
        if let Some(size) = attrs.size {
            file.set_len(size).map_err(failed)?;
        }
        if let Some(mode) = attrs.permissions {
            let mode = Permissions::from_mode(mode & 0o7777);
            file.set_permissions(mode).map_err(failed)?;
        }
        set_times(file, &attrs).map_err(failed)?;
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, StatusReply> {
        let place = self.place()?;
        let path = self.path(&path);
        let entries = fs::read_dir(&path).map_err(failed)?;
        Ok(self.keep(id, Open::Dir(entries, path), place))
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, StatusReply> {
        let Some((Open::Dir(entries, path), _)) = self.open.get_mut(handle.as_bytes()) else {
            return Err(StatusCode::Failure.into());
        };
        let mut files = Vec::new();
        for entry in entries.take(NAMES) {
            let name = entry.map_err(failed)?.file_name();
            let attrs = fs::symlink_metadata(path.join(&name));
            let attrs = attrs.map_or_else(|_| FileAttributes::empty(), |m| (&m).into());
            files.push(Entry::new(SftpString::from(name), attrs));
        }
        if files.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, path: SftpString) -> Result<Status, StatusReply> {
        fs::remove_file(self.path(&path)).map_err(failed)?;
        Ok(ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, StatusReply> {
        use std::os::unix::fs::DirBuilderExt;
        let mode = attrs.permissions.unwrap_or(0o777) & 0o777;
        let made = fs::DirBuilder::new().mode(mode).create(self.path(&path));
        made.map_err(failed)?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, StatusReply> {
        fs::remove_dir(self.path(&path)).map_err(failed)?;
        Ok(ok(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, StatusReply> {
        Ok(Self::name(id, self.real(&path).map_err(failed)?))
    }

    async fn rename(
        &mut self,
        id: u32,
        old: SftpString,
        new: SftpString,
    ) -> Result<Status, StatusReply> {
        // This request must not replace a file; `posix-rename` does.
        let flags = rustix::fs::RenameFlags::NOREPLACE;
        let (old, new) = (self.path(&old), self.path(&new));
        let cwd = rustix::fs::CWD;
        rustix::fs::renameat_with(cwd, &old, cwd, &new, flags).map_err(kernel)?;
        Ok(ok(id))
    }

    async fn readlink(&mut self, id: u32, path: SftpString) -> Result<Name, StatusReply> {
        let target = fs::read_link(self.path(&path)).map_err(failed)?;
        Ok(Self::name(id, target))
    }

    /// OpenSSH sends the two paths in the other order than the draft, and the
    /// crate names them by the draft.
    async fn symlink(
        &mut self,
        id: u32,
        target: SftpString,
        link: SftpString,
    ) -> Result<Status, StatusReply> {
        symlink(AsRef::<Path>::as_ref(&target), self.path(&link)).map_err(failed)?;
        Ok(ok(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, StatusReply> {
        let mut data = data.into();
        let reply = |data: Vec<u8>| Packet::ExtendedReply(ExtendedReply { id, data });
        match request.as_str() {
            "limits@openssh.com" => {
                let limits = LimitsExtension {
                    max_packet_len: PACKET.into(),
                    max_read_len: PART.into(),
                    max_write_len: PART.into(),
                    max_open_handles: MAX_HANDLES as u64,
                };
                let bytes = russh_sftp::ser::to_bytes(&limits).map_err(bad)?;
                Ok(reply(bytes.to_vec()))
            }
            "posix-rename@openssh.com" => {
                let r: PosixRenameExtension = russh_sftp::de::from_bytes(&mut data).map_err(bad)?;
                fs::rename(self.path(&r.oldpath), self.path(&r.newpath)).map_err(failed)?;
                Ok(Packet::Status(ok(id)))
            }
            "hardlink@openssh.com" => {
                let r: HardlinkExtension = russh_sftp::de::from_bytes(&mut data).map_err(bad)?;
                fs::hard_link(self.path(&r.oldpath), self.path(&r.newpath)).map_err(failed)?;
                Ok(Packet::Status(ok(id)))
            }
            "fsync@openssh.com" => {
                let r: FsyncExtension = russh_sftp::de::from_bytes(&mut data).map_err(bad)?;
                self.file(&r.handle)?.sync_all().map_err(failed)?;
                Ok(Packet::Status(ok(id)))
            }
            "statvfs@openssh.com" => {
                let r: StatvfsExtension = russh_sftp::de::from_bytes(&mut data).map_err(bad)?;
                let bytes = russh_sftp::ser::to_bytes(&self.statvfs(&r.path)?).map_err(bad)?;
                Ok(reply(bytes.to_vec()))
            }
            "expand-path@openssh.com" => {
                let r: ExpandPathExtension = russh_sftp::de::from_bytes(&mut data).map_err(bad)?;
                let path = match r.path.as_bytes() {
                    b"~" => self.home.clone(),
                    [b'~', b'/', rest @ ..] => self.path(&SftpString::from(rest)),
                    // The home of another account is not this server's to know.
                    [b'~', ..] => return Err(StatusCode::NoSuchFile.into()),
                    _ => self.path(&r.path),
                };
                let real = self.real(&path.into()).map_err(failed)?;
                Ok(Packet::Name(Self::name(id, real)))
            }
            _ => Err(StatusCode::OpUnsupported.into()),
        }
    }
}
