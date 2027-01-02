//! The directories that a pod needs for one person. Where the person can
//! write the parent, a program of theirs may have put a link or anything else
//! in the place, or may do so at this very moment. So a directory is opened
//! once, no link is followed, and what is judged and changed is that handle.

use rustix::fs::{Access, AtFlags, Mode, OFlags};
use rustix::io::Errno;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Why a directory cannot be used.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Fault {
    /// It is not there.
    Missing,
    /// It is there and is not the person's alone.
    Refused(String),
    /// The parent does not let the person make it.
    NotWritable(String),
    /// The system failed.
    System(String),
}

type Step<T> = Result<T, Fault>;

/// Whom a directory has to belong to.
#[derive(Clone, Copy)]
pub(super) struct Owner {
    pub(super) uid: u32,
    /// The group whose rights a kubelet may have added to a home. `None`
    /// where the group is one that other people have too.
    pub(super) own_group: Option<u32>,
}

/// A directory in which others are looked for.
pub(super) struct Parent {
    path: PathBuf,
    handle: OwnedFd,
}

/// A handle that can look and not read, so that no mode of the directory and
/// no export hides who owns it.
const LOOK: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

impl Parent {
    pub(super) fn open(path: &Path) -> Step<Self> {
        let handle = rustix::fs::open(path, LOOK, Mode::empty())
            .map_err(|e| Fault::System(format!("{} cannot be opened: {e}", path.display())))?;
        Ok(Self {
            path: path.to_owned(),
            handle,
        })
    }

    /// Refuses a parent in which this process can make nothing.
    pub(super) fn writable(&self) -> Step<()> {
        let rights = Access::WRITE_OK | Access::EXEC_OK;
        match rustix::fs::accessat(&self.handle, ".", rights, AtFlags::EACCESS) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.not_made(e)),
        }
    }

    fn not_made(&self, e: Errno) -> Fault {
        let text = format!("{} cannot be written: {e}", self.path.display());
        match e {
            Errno::ACCESS | Errno::PERM | Errno::ROFS => Fault::NotWritable(text),
            _ => Fault::System(text),
        }
    }

    /// Makes the directory for its owner alone. One that is there, whatever
    /// it is, stays and is judged by [`Self::find`].
    pub(super) fn make(&self, name: &str) -> Step<()> {
        match rustix::fs::mkdirat(&self.handle, name, Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => Ok(()),
            Err(e) => Err(self.not_made(e)),
        }
    }

    /// Opens the directory of this name and makes sure that it is one, that
    /// it is the owner's, and that nobody else may write it.
    ///
    /// The text is there where the rights of the group were taken away
    /// (HOME-02). Nothing else is ever changed.
    pub(super) fn find(&self, name: &str, owner: Owner) -> Step<(Found, Option<String>)> {
        let path = self.path.join(name);
        let refused = |why: String| Fault::Refused(format!("{} {why}", path.display()));
        let system = |e: &dyn std::fmt::Display| {
            Fault::System(format!("{} cannot be used: {e}", path.display()))
        };
        let handle = match rustix::fs::openat(&self.handle, name, LOOK, Mode::empty()) {
            Ok(handle) => handle,
            Err(Errno::NOENT) => return Err(Fault::Missing),
            Err(Errno::NOTDIR | Errno::LOOP) => {
                return Err(refused("is a link or no directory".into()));
            }
            Err(e) => return Err(system(&e)),
        };
        let found = Found {
            path: path.clone(),
            handle,
        };
        let facts = rustix::fs::fstat(&found.handle).map_err(|e| system(&e))?;
        if facts.st_uid != owner.uid {
            let (is, wanted) = (facts.st_uid, owner.uid);
            return Err(refused(format!(
                "belongs to the uid {is} and not to {wanted}"
            )));
        }
        let mode = facts.st_mode & 0o7777;
        let too_wide = |mode: u32| {
            let text = format!("has the mode {mode:04o}, with which others can write it");
            refused(text)
        };
        match mode & 0o022 {
            0 => return Ok((found, None)),
            0o020 if owner.own_group == Some(facts.st_gid) => {}
            _ => return Err(too_wide(mode)),
        }
        // A kubelet that had to give the volume to the group opened this to
        // the group too, which is the person's own.
        found.set_mode(mode & !0o070)?;
        let now = found.mode()?;
        if now & 0o022 != 0 {
            return Err(too_wide(now));
        }
        let note = format!(
            "The rights of the group were taken from {}: the mode was {mode:04o} and is {now:04o}.",
            found.path.display()
        );
        Ok((found, Some(note)))
    }
}

/// A directory that was found to be the owner's.
pub(super) struct Found {
    path: PathBuf,
    handle: OwnedFd,
}

impl Found {
    fn mode(&self) -> Step<u32> {
        rustix::fs::fstat(&self.handle)
            .map(|facts| facts.st_mode & 0o7777)
            .map_err(|e| Fault::System(format!("{} cannot be read: {e}", self.path.display())))
    }

    /// Changes the mode of this very directory: the name leads to the handle
    /// and not to what may stand at the path now.
    fn set_mode(&self, mode: u32) -> Step<()> {
        let name = format!("/proc/self/fd/{}", self.handle.as_raw_fd());
        std::fs::set_permissions(name, std::fs::Permissions::from_mode(mode)).map_err(|e| {
            let path = self.path.display();
            Fault::System(format!("the mode of {path} cannot be changed: {e}"))
        })
    }

    /// Closes a directory that this program made to everybody else, whatever
    /// it took over from its parent.
    pub(super) fn close(&self) -> Step<()> {
        self.set_mode(0o700)
    }

    /// The same directory, to look for others in it.
    pub(super) fn into_parent(self) -> Parent {
        let Self { path, handle } = self;
        Parent { path, handle }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempDir;
    use std::os::unix::fs::{MetadataExt, symlink};

    fn me() -> Owner {
        let own_group = Some(rustix::process::getegid().as_raw());
        Owner {
            uid: rustix::process::geteuid().as_raw(),
            own_group,
        }
    }

    fn set(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn find(dir: &Path, owner: Owner) -> Step<Option<String>> {
        let found = Parent::open(dir)?.find("home", owner);
        found.map(|(_, note)| note)
    }

    #[test]
    fn a_directory_is_made_for_its_owner_alone() {
        let dir = TempDir::new();
        assert_eq!(find(dir.path(), me()), Err(Fault::Missing));
        let parent = Parent::open(dir.path()).unwrap();
        // The setgid bit of a claim goes over to what is made in it.
        set(dir.path(), 0o2770);
        parent.make("home").unwrap();
        assert_eq!(mode(&dir.path().join("home")) & 0o777, 0o700);
        assert_eq!(find(dir.path(), me()), Ok(None));
        // It stays as it is at the next start, with what is in it.
        std::fs::write(dir.path().join("home/file"), "x").unwrap();
        parent.make("home").unwrap();
        assert!(dir.path().join("home/file").exists());
    }

    /// AT-IDEN-06-8.
    #[test]
    fn the_rights_of_the_own_group_are_taken_away_once() {
        let dir = TempDir::new();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        std::fs::write(home.join("file"), "x").unwrap();
        set(&home.join("file"), 0o660);
        set(&home, 0o2770);
        let note = find(dir.path(), me()).unwrap().unwrap();
        assert!(note.contains(&home.display().to_string()), "{note}");
        assert!(note.contains("was 2770 and is 2700"), "{note}");
        assert_eq!(mode(&home), 0o2700);
        // Nothing in it is changed, and the next start has nothing to do.
        assert_eq!(mode(&home.join("file")), 0o660);
        assert_eq!(find(dir.path(), me()), Ok(None));
        // What nobody else can write is as the person wants it.
        for good in [0o755, 0o750, 0o2700, 0o500, 0] {
            set(&home, good);
            assert_eq!(find(dir.path(), me()), Ok(None), "{good:o}");
            assert_eq!(mode(&home), good);
        }
    }

    /// AT-IDEN-06-6, AT-STOR-02-3.
    #[test]
    fn a_directory_that_others_can_write_is_refused_unchanged() {
        let dir = TempDir::new();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let refused = |bad: u32, owner: Owner| {
            set(&home, bad);
            let Err(Fault::Refused(why)) = find(dir.path(), owner) else {
                panic!("{bad:o} was not refused");
            };
            assert!(why.contains(&format!("{bad:04o}")), "{why}");
            assert_eq!(mode(&home), bad);
        };
        for bad in [0o777, 0o702, 0o1777, 0o2772] {
            refused(bad, me());
        }
        // The group of a directory is shared, and so is any other group.
        for own_group in [None, me().own_group.map(|g| g + 1)] {
            refused(0o770, Owner { own_group, ..me() });
            refused(0o720, Owner { own_group, ..me() });
        }
    }

    #[test]
    fn a_directory_of_somebody_else_is_refused() {
        let dir = TempDir::new();
        std::fs::create_dir(dir.path().join("home")).unwrap();
        let uid = me().uid + 1;
        let Err(Fault::Refused(why)) = find(dir.path(), Owner { uid, ..me() }) else {
            panic!("it was not refused");
        };
        assert!(why.contains(&format!("not to {uid}")), "{why}");
    }

    /// What a program of the person can leave in the place of the home.
    #[test]
    fn a_link_or_a_file_is_refused_and_nothing_behind_it_changes() {
        let dir = TempDir::new();
        let (home, other) = (dir.path().join("home"), dir.path().join("other"));
        std::fs::create_dir(&other).unwrap();
        set(&other, 0o770);
        let refused = || {
            Parent::open(dir.path()).unwrap().make("home").unwrap();
            let Err(Fault::Refused(why)) = find(dir.path(), me()) else {
                panic!("it was not refused");
            };
            assert!(why.contains("link or no directory"), "{why}");
            std::fs::remove_file(&home).unwrap();
        };
        for target in ["other", "/", "absent", "home"] {
            symlink(target, &home).unwrap();
            refused();
        }
        assert_eq!(mode(&other), 0o770);
        assert!(!dir.path().join("absent").exists());
        std::fs::write(&home, "").unwrap();
        refused();
        drop(std::os::unix::net::UnixListener::bind(&home).unwrap());
        refused();
        // The mount itself is no link either.
        symlink(&other, &home).unwrap();
        assert!(matches!(Parent::open(&home), Err(Fault::System(_))));
    }

    /// A program of the person changes the place all the time. Each start
    /// ends with a home or a refusal, and the other directory stays closed
    /// or open as it was.
    #[test]
    fn a_race_for_the_place_never_changes_another_directory() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = TempDir::new();
        let (home, other) = (dir.path().join("home"), dir.path().join("other"));
        std::fs::create_dir(&other).unwrap();
        set(&other, 0o775);
        let done = AtomicBool::new(false);
        let (mut good, mut bad, mut changed) = (0, 0, 0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let _ = std::fs::remove_dir(&home);
                    let _ = symlink("other", &home);
                    let _ = std::fs::remove_file(&home);
                    if std::fs::create_dir(&home).is_ok() {
                        let _ =
                            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o770));
                    }
                }
            });
            let parent = Parent::open(dir.path()).unwrap();
            for _ in 0..5000 {
                let _ = parent.make("home");
                match parent.find("home", me()) {
                    Ok(_) => good += 1,
                    Err(_) => bad += 1,
                }
                // No panic here: the other thread would never be told to end.
                changed += u32::from(mode(&other) != 0o775);
            }
            done.store(true, Ordering::Relaxed);
        });
        assert_eq!(changed, 0);
        assert!(good > 0 && bad > 0, "{good} good, {bad} refused");
    }

    #[test]
    fn a_parent_that_cannot_be_written_is_named() {
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root can write everywhere");
            return;
        }
        let dir = TempDir::new();
        std::fs::create_dir(dir.path().join("home")).unwrap();
        set(dir.path(), 0o500);
        let parent = Parent::open(dir.path()).unwrap();
        for step in [parent.writable(), parent.make("state")] {
            let Err(Fault::NotWritable(why)) = step else {
                panic!("it was written");
            };
            assert!(why.contains(&dir.path().display().to_string()), "{why}");
        }
        // One that is there needs no right to write.
        parent.make("home").unwrap();
        assert_eq!(find(dir.path(), me()), Ok(None));
        set(dir.path(), 0o700);
        parent.writable().unwrap();
    }
}
