//! The PAM broker (SIGN-04): the root program that checks the password of a
//! host account for the server, and does nothing else.
//!
//! One request runs in three processes. The parent ([`broker`]) holds the
//! socket, judges the peer and answers. It starts a [`supervisor`] for each
//! request, which starts the process that calls PAM ([`check`]) and ends
//! everything below itself when that process has ended, when the time is up,
//! or when the parent lets go. PAM runs code of modules, which may hang,
//! crash or leave programs behind, and none of that may reach the parent.
//!
//! No capability is needed: root reads the shadow file as its owner. The
//! broker keeps no state and no count of failures; the server throttles.

#![warn(missing_docs)]

pub mod broker;
pub mod check;
pub mod pam;
pub mod supervisor;

use openseat_studio_types::frame;
use rustix::fs::{FileType, Mode, OFlags};
use std::io::{Error, ErrorKind, Read};
use std::path::Path;
use zeroize::Zeroizing;

/// Reads the body of one frame. It may hold a password.
fn read_frame(from: &mut impl Read) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut head = [0; 4];
    from.read_exact(&mut head)?;
    let len = frame::body_len(head).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
    let mut body = Zeroizing::new(vec![0; len]);
    from.read_exact(&mut body)?;
    Ok(body)
}

/// Opens a file that decides who may sign in. It and its directory have to
/// belong to `owner`, which is root except in tests, nobody else may be able
/// to write them, and neither may be a link.
// From the Hub, crates/openseat-pam/src/{pam,config}.rs at 4689afc.
pub fn open_trusted(path: &Path, owner: u32) -> Result<std::fs::File, String> {
    let shown = path.display();
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(format!("{shown} names no file"));
    };
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = rustix::fs::open(dir, flags | OFlags::DIRECTORY, Mode::empty())
        .map_err(|e| format!("cannot open the directory of {shown}: {e}"))?;
    // Not blocking, so that a FIFO in its place cannot hold the program.
    let file = rustix::fs::openat(
        &dir,
        name,
        flags | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| format!("cannot open {shown}: {e}"))?;
    for (what, fd, kind) in [
        ("the directory of ", &dir, FileType::Directory),
        ("", &file, FileType::RegularFile),
    ] {
        let stat =
            rustix::fs::fstat(fd).map_err(|e| format!("cannot look at {what}{shown}: {e}"))?;
        if FileType::from_raw_mode(stat.st_mode) != kind {
            return Err(format!("{what}{shown} is of the wrong type"));
        }
        if stat.st_uid != owner || stat.st_mode & 0o022 != 0 {
            return Err(format!(
                "{what}{shown} has to belong to uid {owner}, and nobody else may write it"
            ));
        }
    }
    Ok(file.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn a_trusted_file_is_the_owners_and_nobody_else_writes_it() {
        let me = rustix::process::getuid().as_raw();
        let dir = std::env::temp_dir().join(format!("pamd-trusted-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&dir, 0o755);
        let file = dir.join("service");
        std::fs::write(&file, "text").unwrap();
        mode(&file, 0o644);
        let mut text = String::new();
        let mut open = open_trusted(&file, me).unwrap();
        open.read_to_string(&mut text).unwrap();
        assert_eq!(text, "text");

        assert!(open_trusted(&file, me.wrapping_add(1)).is_err());
        assert!(open_trusted(&dir.join("missing"), me).is_err());
        for writable in [0o664, 0o646] {
            mode(&file, writable);
            assert!(open_trusted(&file, me).is_err(), "{writable:o}");
        }
        mode(&file, 0o644);
        symlink(&file, dir.join("link")).unwrap();
        assert!(open_trusted(&dir.join("link"), me).is_err());
        let fifo = dir.join("fifo");
        rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, Mode::from(0o644)).unwrap();
        assert!(open_trusted(&fifo, me).is_err());
        mode(&dir, 0o777);
        assert!(open_trusted(&file, me).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_frame_is_read_whole_or_not_at_all() {
        assert_eq!(read_frame(&mut &b"\0\0\0\x02{}"[..]).unwrap()[..], *b"{}");
        for bad in [&b"\0\0\0\x03{}"[..], b"\0\0", b"\xff\xff\xff\xff"] {
            assert!(read_frame(&mut &*bad).is_err());
        }
    }
}
