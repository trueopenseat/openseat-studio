//! The removal of a directory that its owner may still be writing to.
//!
//! A person can put anything there, as fast as this removes it: so the
//! removal goes by open directories and never by a path, needs no more than
//! two of them whatever the depth, and ends at its deadline. What is left is
//! taken up by the next one.

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, fchmod, fchown, openat, renameat_with,
    unlinkat,
};
use rustix::io::Errno;
use rustix::process::{getegid, geteuid};
use std::ffi::CStr;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Instant;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Takes a directory away from its owner: another name, and the account of
/// this program, which is root, as the owner. This is quick, whatever is in
/// it. The parents are root's alone.
pub fn set_aside(dir: &Path, aside: &Path) -> std::io::Result<()> {
    std::fs::rename(dir, aside)?;
    let top = openat(rustix::fs::CWD, aside, DIRECTORY, Mode::empty())?;
    fchown(&top, Some(geteuid()), Some(getegid()))?;
    Ok(fchmod(&top, Mode::RWXU)?)
}

/// How far a directory was emptied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Left {
    Nothing,
    /// Something is in use, such as the place of a mount of the owner. The
    /// rest is gone.
    Stuck,
    /// The time was over.
    Late,
}

/// Removes a directory that was set aside.
pub fn remove(dir: &Path, limit: Instant) -> std::io::Result<Left> {
    let top = match openat(rustix::fs::CWD, dir, DIRECTORY, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(Left::Nothing),
        top => top?,
    };
    let mut lifted = 0_u64;
    // A process with a directory in it open can still add to that one, so
    // it is emptied again while there is time.
    loop {
        match empty(&top, None, &mut lifted, limit)? {
            Left::Nothing => {}
            left => return Ok(left),
        }
        match std::fs::remove_dir(dir) {
            Ok(()) => return Ok(Left::Nothing),
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
            Err(e) => return Err(e),
        }
        if Instant::now() >= limit {
            return Ok(Left::Late);
        }
    }
}

/// Empties the top, or a directory below it. A directory in that one moves
/// up to the top, so nothing here goes deeper.
fn empty(
    top: &OwnedFd,
    below: Option<&OwnedFd>,
    lifted: &mut u64,
    limit: Instant,
) -> std::io::Result<Left> {
    let of = below.unwrap_or(top);
    let mut left = Left::Nothing;
    for entry in Dir::read_from(of)? {
        if Instant::now() >= limit {
            return Ok(Left::Late);
        }
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        if entry.file_type() != FileType::Directory {
            match unlinkat(of, name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => continue,
                // The kind was not known, or it is another one now.
                Err(Errno::ISDIR | Errno::PERM) => {}
                Err(e) => {
                    left = stuck(e)?;
                    continue;
                }
            }
        }
        let next = if below.is_some() {
            lift(top, of, name, lifted)?
        } else {
            clear(top, name, lifted, limit)?
        };
        match next {
            Left::Nothing => {}
            Left::Stuck => left = Left::Stuck,
            Left::Late => return Ok(Left::Late),
        }
    }
    Ok(left)
}

/// Moves a directory up to the top.
fn lift(top: &OwnedFd, of: &OwnedFd, name: &CStr, lifted: &mut u64) -> std::io::Result<Left> {
    loop {
        *lifted += 1;
        let up = format!("up-{lifted}");
        match renameat_with(of, name, top, up, RenameFlags::NOREPLACE) {
            Ok(()) | Err(Errno::NOENT) => return Ok(Left::Nothing),
            // The owner had this name there before.
            Err(Errno::EXIST) => {}
            Err(e) => return stuck(e),
        }
    }
}

/// Empties a directory of the top and removes it.
fn clear(top: &OwnedFd, name: &CStr, lifted: &mut u64, limit: Instant) -> std::io::Result<Left> {
    let below = match openat(top, name, DIRECTORY, Mode::empty()) {
        Ok(below) => below,
        Err(Errno::NOENT) => return Ok(Left::Nothing),
        Err(e) => return stuck(e),
    };
    loop {
        match empty(top, Some(&below), lifted, limit)? {
            Left::Nothing => {}
            left => return Ok(left),
        }
        match unlinkat(top, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => return Ok(Left::Nothing),
            Err(Errno::NOTEMPTY) if Instant::now() < limit => {}
            Err(Errno::NOTEMPTY) => return Ok(Left::Late),
            Err(e) => return stuck(e),
        }
    }
}

/// An entry in use stays, and what is beside it goes all the same. The
/// owner can mount something of their own in the directory, and root may not
/// even look into it.
fn stuck(error: Errno) -> std::io::Result<Left> {
    match error {
        Errno::BUSY | Errno::ACCESS | Errno::XDEV | Errno::PERM | Errno::NOTCONN => Ok(Left::Stuck),
        e => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("studio-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn within(seconds: u64) -> Instant {
        Instant::now() + Duration::from_secs(seconds)
    }

    /// Deeper than a path or the open files of a process go.
    #[test]
    fn a_deep_tree_goes_and_a_link_is_not_followed() {
        let kept = dir("kept");
        std::fs::write(kept.join("file"), "mine").unwrap();
        let top = dir("deep");
        std::fs::write(top.join("up-1"), "in the way").unwrap();
        let mut at = openat(rustix::fs::CWD, &top, DIRECTORY, Mode::empty()).unwrap();
        for _ in 0..3000 {
            rustix::fs::mkdirat(&at, "a-directory-with-a-longer-name", Mode::RWXU).unwrap();
            rustix::fs::symlinkat(&kept, &at, "link").unwrap();
            at = openat(
                &at,
                "a-directory-with-a-longer-name",
                DIRECTORY,
                Mode::empty(),
            )
            .unwrap();
        }
        assert_eq!(remove(&top, within(60)).unwrap(), Left::Nothing);
        assert!(!top.exists());
        assert_eq!(std::fs::read(kept.join("file")).unwrap(), b"mine");
        assert_eq!(remove(&top, within(1)).unwrap(), Left::Nothing);
        std::fs::remove_dir_all(kept).unwrap();
    }

    /// The owner goes on writing into a directory that is still open: the
    /// removal ends in time all the same.
    #[test]
    fn a_directory_that_is_refilled_does_not_hold_the_removal() {
        let top = dir("refilled");
        let inner = top.join("inner");
        std::fs::create_dir(&inner).unwrap();
        let open = openat(rustix::fs::CWD, &top, DIRECTORY, Mode::empty()).unwrap();
        let ended = Arc::new(AtomicBool::new(false));
        let stop = ended.clone();
        let writer = std::thread::spawn(move || {
            let mut n = 0_u64;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                for _ in 0..50 {
                    let _ = rustix::fs::mkdirat(&open, format!("d{n}"), Mode::RWXU);
                    n += 1;
                }
            }
        });
        let begun = Instant::now();
        let _ = remove(&top, begun + Duration::from_millis(300)).unwrap();
        let took = begun.elapsed();
        ended.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        assert!(took < Duration::from_secs(3), "it took {took:?}");
        assert_eq!(remove(&top, within(30)).unwrap(), Left::Nothing);
    }

    #[test]
    fn a_directory_is_set_aside_with_one_step() {
        use std::os::unix::fs::PermissionsExt;
        let root = dir("aside");
        let (from, to) = (root.join("user"), root.join("aside"));
        std::fs::create_dir(&from).unwrap();
        std::fs::write(from.join("file"), "").unwrap();
        std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o777)).unwrap();
        set_aside(&from, &to).unwrap();
        assert!(!from.exists() && to.join("file").exists());
        assert_eq!(to.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        // A link in the place of the directory is not followed.
        std::os::unix::fs::symlink("/tmp", &from).unwrap();
        assert!(set_aside(&from, &root.join("link")).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nothing_is_removed_after_the_deadline() {
        let top = dir("late");
        std::fs::write(top.join("file"), "").unwrap();
        assert_eq!(remove(&top, Instant::now()).unwrap(), Left::Late);
        assert_eq!(remove(&top, within(5)).unwrap(), Left::Nothing);
    }
}
