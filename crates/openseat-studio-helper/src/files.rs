//! Files and directories in places that a person can write (HLPR-04,
//! HLPR-05).
//!
//! No path is resolved twice. A directory is opened once, following no link,
//! and everything in it is reached through that descriptor, so what is
//! checked and what is changed is the same directory. The directories in
//! which the helper makes entries belong to root, and nobody else can write
//! them; that is checked at each call. In a directory of a person, where
//! anything can be planted at any time, names are only removed and new files
//! made.
//!
//! What goes is first moved to a directory that root alone can enter, and
//! loses its owner there, so that nobody can fill it again. What comes is
//! made there too and appears under its name when it is complete.
//!
//! The removal of a tree is adapted from the Hub,
//! `crates/openseat-helper/src/files.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

use crate::accounts::home_refused;
use openseat_studio_types::agent::BootstrapFile;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::{HomePrepared, HomeRemoved, Placement, Policy};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::deadline_passed;
use openseat_studio_types::names::BOOTSTRAP_FILE;
use rustix::fs::{AtFlags, Dir, FileType, Gid, Mode, OFlags, RenameFlags, ResolveFlags, Stat, Uid};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Why a step was not done, for the log alone: it can hold paths.
#[derive(Debug)]
enum Fault {
    /// What should be there is not.
    NotFound,
    /// What is on the disk forbids it.
    Refused(String),
    /// The system said no.
    Failed(String),
    /// Something in a directory that goes is in use, as the place of a mount
    /// is. The rest of it is gone. The path is for the operator.
    Held(String),
}

type Step<T> = std::result::Result<T, Fault>;

impl Fault {
    /// The error of the operation. The cause goes to the log.
    fn into_error(self, code: ErrorCode) -> Error {
        let why = match self {
            Self::NotFound => "something is not there".to_owned(),
            Self::Refused(why) | Self::Failed(why) => why,
            Self::Held(path) => {
                tracing::error!(
                    path,
                    code = code.as_str(),
                    "a directory cannot go while this is in use; if it is a mount, unmount it"
                );
                return Error::new(
                    code,
                    "Something in the directory is in use, such as a mount.",
                )
                .with("held", true);
            }
        };
        tracing::error!(why, code = code.as_str(), "a file operation was not done");
        Error::of(code)
    }
}

fn failed(what: &str, name: &OsStr, e: Errno) -> Fault {
    match e {
        Errno::NOENT => Fault::NotFound,
        Errno::LOOP | Errno::NOTDIR | Errno::XDEV | Errno::EXIST => refused(name, &e.to_string()),
        e => Fault::Failed(format!("cannot {what} `{}`: {e}", name.to_string_lossy())),
    }
}

fn refused(name: &OsStr, why: &str) -> Fault {
    Fault::Refused(format!("`{}`: {why}", name.to_string_lossy()))
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// Opens a directory in which a person can write, and no mount in its place.
fn open_theirs(parent: impl AsFd, name: &OsStr) -> Step<OwnedFd> {
    open_with(
        &parent,
        name,
        DIR_FLAGS,
        Mode::empty(),
        ResolveFlags::NO_XDEV,
    )
    .map_err(|e| match e {
        Errno::XDEV => held(&parent, name),
        e => failed("open", name, e),
    })
}

/// Opens something below an open directory, on a way without any link.
fn open_at(dir: impl AsFd, name: &OsStr, flags: OFlags, mode: Mode) -> Step<OwnedFd> {
    open_with(dir, name, flags, mode, ResolveFlags::empty()).map_err(|e| failed("open", name, e))
}

fn open_with(
    dir: impl AsFd,
    name: &OsStr,
    flags: OFlags,
    mode: Mode,
    more: ResolveFlags,
) -> rustix::io::Result<OwnedFd> {
    let resolve =
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | more;
    let mut tries = 0;
    loop {
        match rustix::fs::openat2(&dir, name, flags | OFlags::CLOEXEC, mode, resolve) {
            // A rename elsewhere on the host can disturb the walk.
            Err(Errno::AGAIN | Errno::INTR) if tries < 16 => tries += 1,
            other => return other,
        }
    }
}

fn stat_fd(fd: impl AsFd) -> Step<Stat> {
    rustix::fs::fstat(fd).map_err(|e| Fault::Failed(format!("cannot look at a file: {e}")))
}

/// What a name is. A link is looked at and not followed. A mount is not even
/// looked at and is `XDEV`: a filesystem of a person that does not answer
/// would hold the helper.
fn look(parent: impl AsFd, name: &OsStr) -> rustix::io::Result<Stat> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW;
    let file = open_with(parent, name, flags, Mode::empty(), ResolveFlags::NO_XDEV)?;
    rustix::fs::fstat(file)
}

/// [`look`], with `None` for a name that is not there.
fn stat_at(parent: impl AsFd, name: &OsStr) -> Step<Option<Stat>> {
    match look(&parent, name) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::XDEV) => Err(held(parent, name)),
        Err(e) => Err(failed("look at", name, e)),
    }
}

fn is_dir(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
}

/// Refuses a directory that anyone but root could change.
fn trusted(dir: OwnedFd, name: &OsStr) -> Step<OwnedFd> {
    let stat = stat_fd(&dir)?;
    if is_dir(&stat) && stat.st_uid == 0 && stat.st_mode & 0o022 == 0 {
        Ok(dir)
    } else {
        Err(refused(
            name,
            "is not a directory that root alone can write",
        ))
    }
}

/// Opens a directory step by step, each of them root's alone.
fn open_trusted(start: OwnedFd, way: &Path) -> Step<OwnedFd> {
    let mut dir = start;
    for part in way.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => {
                dir = trusted(open_at(&dir, name, DIR_FLAGS, Mode::empty())?, name)?;
            }
            _ => return Err(refused(way.as_os_str(), "is not a plain path")),
        }
    }
    Ok(dir)
}

/// Opens a path that the operator wrote. A link in it is theirs.
fn open_root(path: &Path) -> Step<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = rustix::fs::open(path, flags, Mode::empty())
        .map_err(|e| failed("open", path.as_os_str(), e))?;
    trusted(dir, path.as_os_str())
}

/// The directory in which `path` stands, open, and its last name.
fn parent_of(path: &Path) -> Step<(OwnedFd, &OsStr)> {
    let plain = || refused(path.as_os_str(), "is not a plain path");
    let (parent, name) = path.parent().zip(path.file_name()).ok_or_else(plain)?;
    Ok((open_trusted(open_root(Path::new("/"))?, parent)?, name))
}

fn give(fd: impl AsFd, name: &OsStr, (uid, gid): (u32, u32), mode: u32) -> Step<()> {
    // The mode first: after the change of the owner it is the person's.
    rustix::fs::fchmod(&fd, Mode::from_bits_truncate(mode))
        .and_then(|()| rustix::fs::fchown(&fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))))
        .map_err(|e| failed("give away", name, e))
}

/// The directory of root beside those of people, for what comes and goes. It
/// stays, because another request can be using it.
const STAGE: &str = ".openseat-studio";
/// The time for the removal of a runtime directory.
const REMOVAL: Duration = Duration::from_secs(10);

/// Opens the stage in a directory that is root's alone.
fn stage(parent: &OwnedFd) -> Step<OwnedFd> {
    let name = OsStr::new(STAGE);
    match rustix::fs::mkdirat(parent, name, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(failed("make", name, e)),
    }
    let dir = trusted(open_at(parent, name, DIR_FLAGS, Mode::empty())?, name)?;
    if stat_fd(&dir)?.st_mode & 0o077 == 0 {
        Ok(dir)
    } else {
        Err(refused(name, "is open to others"))
    }
}

/// Makes a directory of the mode 0700 for an account. A name that exists,
/// whatever it is, is refused and stays as it is. A helper that ends in
/// between leaves an empty directory on the stage and nothing at the name.
fn make_dir(parent: &OwnedFd, name: &OsStr, owner: &PosixIdentity) -> Step<()> {
    let stage = stage(parent)?;
    let fresh = OsString::from(format!("new-{}", uuid::Uuid::new_v4()));
    rustix::fs::mkdirat(&stage, &fresh, Mode::RWXU).map_err(|e| failed("make", name, e))?;
    let make = || {
        let dir = open_at(&stage, &fresh, DIR_FLAGS, Mode::empty())?;
        give(&dir, name, (owner.uid, owner.gid), 0o700)?;
        match rustix::fs::renameat_with(&stage, &fresh, parent, name, RenameFlags::NOREPLACE) {
            // NFS has no such rename. Only root makes names in the parent.
            Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => {
                if stat_at(parent, name)?.is_some() {
                    return Err(refused(name, "exists"));
                }
                rustix::fs::renameat(&stage, &fresh, parent, name)
            }
            other => other,
        }
        .map_err(|e| failed("make", name, e))
    };
    make().inspect_err(|_| {
        let _ = rustix::fs::unlinkat(&stage, &fresh, AtFlags::REMOVEDIR);
    })
}

/// Removes a directory out of a directory of root, or goes on with a removal
/// that stopped. Whether there was anything to remove is the answer.
fn remove_dir(parent: &OwnedFd, name: &OsStr, limit: Instant) -> Step<bool> {
    let there = match stat_at(parent, name) {
        Err(Fault::Held(_)) => true,
        found => found?.is_some(),
    };
    if !there && stat_at(parent, OsStr::new(STAGE))?.is_none() {
        return Ok(false);
    }
    let stage = stage(parent)?;
    let mut gone = OsString::from("gone-");
    gone.push(name);
    let late = || Instant::now() >= limit;
    let clear = || remove_tree(&stage, &gone, &late);
    let work = || {
        let left = clear()?.is_some();
        if there {
            // The rename moves mounts below the directory along. One on the
            // directory itself holds it at its name.
            match rustix::fs::renameat(parent, name, &stage, &gone) {
                Err(Errno::BUSY) => return Err(held(parent, name)),
                moved => moved.map_err(|e| failed("move away", name, e))?,
            }
            clear()?;
        }
        Ok(there || left)
    };
    // Something that vanished in between is no proof that all is gone.
    work().map_err(|fault| match fault {
        Fault::NotFound => Fault::Failed("a directory changed while it went".into()),
        fault => fault,
    })
}

fn held(dir: impl AsFd, name: &OsStr) -> Fault {
    let path = path_of(dir).unwrap_or_default().join(name);
    Fault::Held(path.display().to_string())
}

/// The path of an open directory.
fn path_of(dir: impl AsFd) -> Step<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", dir.as_fd().as_raw_fd()))
        .map_err(|e| Fault::Failed(format!("an open directory has no path: {e}")))
}

/// Whether the table has a mount at a path or below it. The names are bytes:
/// a person can choose one that is no text.
///
/// The helper never unmounts anything. Its unit has no right to, and the
/// filter of the unit would kill it for the mere attempt.
fn has_mount(table: &[u8], path: &Path) -> bool {
    table
        .split(|b| *b == b'\n')
        .filter_map(|line| line.split(|b| *b == b' ').nth(4))
        .any(|point| Path::new(OsStr::from_bytes(&unescape(point))).starts_with(path))
}

/// The kernel writes blanks, line ends and backslashes as octal numbers.
fn unescape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let number = (text[at] == b'\\')
            .then(|| text.get(at + 1..at + 4))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        out.push(number.unwrap_or(text[at]));
        at += if number.is_some() { 4 } else { 1 };
    }
    out
}

fn is_mounted(parent: &OwnedFd, name: &OsStr) -> Step<bool> {
    let table = std::fs::read("/proc/self/mountinfo")
        .map_err(|e| Fault::Failed(format!("the mounts cannot be read: {e}")))?;
    Ok(has_mount(&table, &path_of(parent)?.join(name)))
}

/// Makes the runtime directory of a generation, for the account alone.
///
/// Call it only when no object of the name exists: a directory that a past
/// one left goes, with everything in it.
pub fn make_runtime_dir(dir: &Path, owner: &PosixIdentity) -> Result<()> {
    let make = || {
        let (parent, name) = parent_of(dir)?;
        if remove_dir(&parent, name, Instant::now() + REMOVAL)? {
            tracing::warn!("a runtime directory without its session was removed");
        }
        make_dir(&parent, name, owner)
    };
    make().map_err(|e: Fault| e.into_error(ErrorCode::LauncherStartFailed))
}

/// Makes a directory in a fresh runtime directory, for the same account.
pub fn make_inner_dir(dir: &Path, name: &str, owner: &PosixIdentity) -> Result<()> {
    let make = || {
        let (open, _) = open_runtime_dir(dir)?;
        let name = OsStr::new(name);
        rustix::fs::mkdirat(&open, name, Mode::RWXU).map_err(|e| failed("make", name, e))?;
        let inner = open_theirs(&open, name)?;
        give(&inner, name, (owner.uid, owner.gid), 0o700)
    };
    make().map_err(|e: Fault| e.into_error(ErrorCode::LauncherStartFailed))
}

/// Whether an account can come to a directory: each directory above it has
/// to let the account through. One with an access list of its own is left to
/// the kernel, and one that cannot be looked at too.
pub fn check_way(to: &Path, who: &PosixIdentity) -> Result<()> {
    for dir in to.ancestors().skip(1) {
        let Ok(found) = std::fs::metadata(dir) else {
            continue;
        };
        if lets_through(&found, who) || has_access_list(dir) {
            continue;
        }
        let dir = dir.display().to_string();
        return Err(Error::new(
            ErrorCode::LauncherStartFailed,
            format!("The account {} cannot pass through {dir}.", who.name),
        )
        .with("path", dir));
    }
    Ok(())
}

fn lets_through(dir: &std::fs::Metadata, who: &PosixIdentity) -> bool {
    use std::os::unix::fs::MetadataExt;
    let bit = if dir.uid() == who.uid {
        0o100
    } else if dir.gid() == who.gid || who.groups.contains(&dir.gid()) {
        0o010
    } else {
        0o001
    };
    dir.mode() & bit != 0
}

fn has_access_list(dir: &Path) -> bool {
    let mut some = [0_u8; 0];
    rustix::fs::getxattr(dir, "system.posix_acl_access", &mut some).is_ok_and(|size| size > 0)
}

/// Writes the bootstrap file, or replaces it. The directory has to belong to
/// the account and nobody else. Without the directory it is
/// [`Placement::Absent`].
pub fn place_bootstrap(
    dir: &Path,
    owner: &PosixIdentity,
    material: &BootstrapFile,
) -> Result<Placement> {
    place(dir, Some((owner.uid, owner.gid)), material)
}

/// Replaces the bootstrap file for the account that owns the directory.
pub fn replace_bootstrap(dir: &Path, material: &BootstrapFile) -> Result<Placement> {
    place(dir, None, material)
}

fn place(dir: &Path, owner: Option<(u32, u32)>, material: &BootstrapFile) -> Result<Placement> {
    let there = match open_runtime_dir(dir) {
        Err(Fault::NotFound) => return Ok(Placement::Absent),
        there => there,
    };
    let place = || {
        let (open, stat) = there?;
        let has = (stat.st_uid, stat.st_gid);
        if owner.is_some_and(|owner| owner != has) {
            return Err(refused(dir.as_os_str(), "belongs to another account"));
        }
        write_bootstrap(&open, has, material)
    };
    place()
        .map(|()| Placement::Placed)
        .map_err(|fault| fault.into_error(ErrorCode::LauncherStartFailed))
}

/// Opens a runtime directory that a person has, and gives its facts.
fn open_runtime_dir(dir: &Path) -> Step<(OwnedFd, Stat)> {
    let (parent, name) = parent_of(dir)?;
    let open = open_theirs(&parent, name)?;
    let stat = stat_fd(&open)?;
    if stat.st_uid == 0 || stat.st_mode & 0o077 != 0 {
        return Err(refused(name, "is not the private directory of a person"));
    }
    Ok((open, stat))
}

fn write_bootstrap(dir: &OwnedFd, owner: (u32, u32), material: &BootstrapFile) -> Step<()> {
    let text = serde_json::to_vec(material)
        .map(Zeroizing::new)
        .map_err(|_| Fault::Failed("the bootstrap file has no text".into()))?;
    let target = OsStr::new(BOOTSTRAP_FILE);
    // A name that nobody can have taken, in a directory of the person.
    let fresh = OsString::from(format!(".bootstrap-{}", uuid::Uuid::new_v4()));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
    let file = open_at(dir, &fresh, flags, Mode::RUSR | Mode::WUSR)?;
    let mut file = std::fs::File::from(file);
    let mut write = || {
        // The file is root's until all of it is written.
        file.write_all(&text)
            .map_err(|e| Fault::Failed(format!("cannot write the bootstrap file: {e}")))?;
        give(&file, target, owner, 0o600)?;
        // A rename goes over a file or a link, and not over a directory or
        // a mount.
        let limit = Instant::now() + REMOVAL;
        if stat_at(dir, target)?.is_some_and(|s| is_dir(&s)) {
            remove_tree(dir, target, &|| Instant::now() >= limit)?;
        }
        match rustix::fs::renameat(dir, &fresh, dir, target) {
            Err(Errno::BUSY) => Err(held(dir, target)),
            done => done.map_err(|e| failed("replace", target, e)),
        }
    };
    write().inspect_err(|_| {
        let _ = rustix::fs::unlinkat(dir, &fresh, AtFlags::empty());
    })
}

/// Removes the runtime directory with what is in it. One that is gone is
/// removed.
pub fn remove_runtime_dir(dir: &Path) -> Result<()> {
    let removed = match parent_of(dir) {
        Ok((parent, name)) => remove_dir(&parent, name, Instant::now() + REMOVAL),
        Err(Fault::NotFound) => Ok(false),
        Err(fault) => Err(fault),
    };
    removed
        .map(drop)
        .map_err(|fault| fault.into_error(ErrorCode::LauncherStopFailed))
}

/// A home that passed its step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Home {
    /// It is there and it is the person's.
    Ready,
    /// It is not there, and the policy lets the helper make it.
    MayBeMade,
}

/// The step about the home in the order of refusals (HLPR-04). It changes
/// nothing.
///
/// What is judged is the directory that the path leads to, so a link to a
/// directory of the person is a home and a link to any other is not.
pub fn check_home(owner: &PosixIdentity, policy: &Policy) -> Result<Home> {
    let not_owned = || home_refused(ErrorCode::IdentityHomeNotOwned);
    if !owner.home.is_absolute() {
        return Err(home_missing(policy));
    }
    // A handle without the right to read: on an export with `root_squash`
    // the helper can look at a home and not into it.
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let stat = match rustix::fs::open(&owner.home, flags, Mode::empty()) {
        Ok(home) => stat_fd(&home).map_err(|e| e.into_error(ErrorCode::LauncherStartFailed))?,
        Err(Errno::NOENT) => {
            return if policy.create_missing_home && home_place(owner, &policy.home_roots).is_some()
            {
                Ok(Home::MayBeMade)
            } else {
                Err(home_missing(policy))
            };
        }
        Err(Errno::NOTDIR | Errno::LOOP) => return Err(not_owned()),
        Err(e) => {
            let fault = failed("open the home", owner.home.as_os_str(), e);
            return Err(fault.into_error(ErrorCode::LauncherStartFailed));
        }
    };
    // An access list that lets others write shows in the bits of the group.
    if stat.st_uid == owner.uid && stat.st_mode & 0o022 == 0 {
        Ok(Home::Ready)
    } else {
        Err(not_owned())
    }
}

fn home_missing(policy: &Policy) -> Error {
    let roots: Vec<_> = policy
        .home_roots
        .iter()
        .map(|r| r.to_string_lossy())
        .collect();
    home_refused(ErrorCode::IdentityHomeMissing)
        .with("create_missing_home", policy.create_missing_home)
        .with("home_roots", roots.join(", "))
}

/// The root that a home stands below, with the directories between them and
/// its own name.
fn home_place<'a>(
    owner: &'a PosixIdentity,
    roots: &'a [PathBuf],
) -> Option<(&'a Path, &'a Path, &'a OsStr)> {
    let (root, rest) = roots
        .iter()
        .filter_map(|root| Some((root.as_path(), owner.home.strip_prefix(root).ok()?)))
        .max_by_key(|(root, _)| root.components().count())?;
    let plain = rest.components().all(|c| matches!(c, Component::Normal(_)));
    let (between, name) = rest.parent().zip(rest.file_name())?;
    plain.then_some((root, between, name))
}

/// Finds the home, or makes it where the policy allows that.
pub fn prepare_home(owner: &PosixIdentity, policy: &Policy) -> Result<HomePrepared> {
    let mut created = false;
    if check_home(owner, policy)? == Home::MayBeMade {
        let make = || {
            let (root, between, name) = home_place(owner, &policy.home_roots)
                .ok_or_else(|| refused(owner.home.as_os_str(), "is below no home root"))?;
            make_dir(&open_trusted(open_root(root)?, between)?, name, owner)
        };
        match make() {
            Ok(()) => created = true,
            // It appeared meanwhile, or a link stands there: the check
            // after this decides, and nothing of it is changed.
            Err(Fault::Refused(why)) => tracing::warn!(why, "a home was not made"),
            Err(Fault::NotFound) => return Err(home_missing(policy)),
            Err(fault) => return Err(fault.into_error(ErrorCode::LauncherStartFailed)),
        }
        if check_home(owner, policy)? == Home::MayBeMade {
            return Err(home_missing(policy));
        }
    }
    Ok(HomePrepared {
        path: owner.home.clone(),
        created,
        account: owner.account(),
    })
}

/// Refuses what is not the directory of the account: a link would lead out,
/// and what another account owns is not the home of this one.
///
/// Root in a container can give the home to a subordinate id of its person.
/// That it is one is not guessed here. Who reads the log is told what to do.
fn is_home_of(owner: &PosixIdentity, name: &OsStr, stat: &Stat) -> Step<()> {
    if !is_dir(stat) {
        return Err(refused(name, "is not a directory"));
    }
    if stat.st_uid != owner.uid {
        let why = format!(
            "belongs to the uid {} and not to {}, the uid of the account. If it is one of the \
             subordinate ids of the account in /etc/subuid, a session gave the home away: run \
             `chown {}:{} {}` as root and remove it again",
            stat.st_uid,
            owner.uid,
            owner.uid,
            owner.gid,
            owner.home.display()
        );
        return Err(refused(name, &why));
    }
    Ok(())
}

/// Removes the home of a deleted user below one of the roots. It stops at
/// the limit, and a second call goes on from there.
pub fn remove_home(
    owner: &PosixIdentity,
    roots: &[PathBuf],
    limit: Instant,
) -> Result<HomeRemoved> {
    let denied = |why: String| {
        tracing::warn!(why, "a home was not removed");
        Error::of(ErrorCode::AccessDenied).with("refused", "home_removal")
    };
    let late = || Instant::now() >= limit;
    let Some((root, between, name)) = home_place(owner, roots) else {
        return Err(denied("it is below no home root".into()));
    };
    let remove = || {
        let parent = open_trusted(open_root(root)?, between)?;
        let there = stat_at(&parent, name).map_err(|fault| match fault {
            Fault::Held(_) => refused(name, "is a mount"),
            fault => fault,
        })?;
        if let Some(stat) = there {
            is_home_of(owner, name, &stat)?;
            // Said before anything goes. Unlike in a runtime directory it
            // can be the operator's mount, with data that others need.
            if is_mounted(&parent, name)? {
                return Err(refused(name, "is a mount or has one below it"));
            }
        }
        remove_dir(&parent, name, limit)
    };
    match remove() {
        Ok(removed) => Ok(HomeRemoved { removed }),
        Err(Fault::NotFound) => Ok(HomeRemoved { removed: false }),
        Err(Fault::Refused(why)) => Err(denied(why)),
        Err(_) if late() => Err(deadline_passed(ErrorCode::LauncherUnavailable)),
        Err(fault) => Err(fault.into_error(ErrorCode::LauncherUnavailable)),
    }
}

/// What `check` shows about a home root.
#[must_use]
pub fn root_facts(root: &Path) -> serde_json::Value {
    let state = match open_root(root) {
        Err(Fault::NotFound) => "missing",
        Err(Fault::Refused(_)) => "not_safe",
        Err(Fault::Failed(_) | Fault::Held(_)) => "unusable",
        Ok(dir) => {
            match rustix::fs::accessat(&dir, ".", rustix::fs::Access::WRITE_OK, AtFlags::empty()) {
                Ok(()) => "writable",
                Err(_) => "read_only",
            }
        }
    };
    serde_json::json!({"path": root.to_string_lossy(), "state": state})
}

/// How many open directories a removal holds at most. A deeper directory is
/// first moved up to the top of the tree.
const MAX_DEPTH: usize = 32;
/// How many names are read from a directory in one pass.
const BATCH: usize = 4096;

fn names(dir: BorrowedFd<'_>) -> Step<Vec<OsString>> {
    let read = |e: Errno| Fault::Failed(format!("cannot read a directory: {e}"));
    let mut out = Vec::new();
    for entry in Dir::read_from(dir).map_err(read)? {
        let entry = entry.map_err(read)?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            out.push(OsString::from_vec(name.to_vec()));
        }
        if out.len() >= BATCH {
            break;
        }
    }
    Ok(out)
}

/// Removes a name and everything beneath it, and gives the number of names
/// that went. `None` where there is no such name.
///
/// Only names are removed. No link is followed, no file is opened, and
/// nothing outside the tree is changed.
fn remove_tree(parent: impl AsFd, name: &OsStr, stop: &dyn Fn() -> bool) -> Step<Option<u64>> {
    let parent = parent.as_fd();
    let Some(stat) = stat_at(parent, name)? else {
        return Ok(None);
    };
    if !is_dir(&stat) {
        rustix::fs::unlinkat(parent, name, AtFlags::empty())
            .map_err(|e| failed("remove", name, e))?;
        return Ok(Some(1));
    }
    let top = open_theirs(parent, name)?;
    take(&top);
    let mut walk = Walk {
        top: top.as_fd(),
        device: stat_fd(&top)?.st_dev,
        removed: 0,
        moved: 0,
        held: None,
        stop,
    };
    walk.empty(top.as_fd(), 0)?;
    if let Some(fault) = walk.held {
        return Err(fault);
    }
    rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR)
        .map_err(|e| failed("remove the directory", name, e))?;
    Ok(Some(walk.removed + 1))
}

/// Takes a directory that goes from its owner. A process that still has it
/// open can then make no more names in it. Where the filesystem does not
/// allow it, the time limit of the removal is the bound.
fn take(dir: &OwnedFd) {
    let _ = rustix::fs::fchown(dir, Some(Uid::ROOT), Some(Gid::ROOT));
    let _ = rustix::fs::fchmod(dir, Mode::RWXU);
}

struct Walk<'a> {
    top: BorrowedFd<'a>,
    device: u64,
    removed: u64,
    moved: u64,
    /// The first thing that is in use. What is beside it goes all the same.
    held: Option<Fault>,
    stop: &'a dyn Fn() -> bool,
}

impl Walk<'_> {
    /// Removes everything inside `dir`.
    fn empty(&mut self, dir: BorrowedFd<'_>, depth: usize) -> Step<()> {
        // Passes in a row that removed nothing. A name can be swapped
        // between looking and removing, which is tried again; a tree that
        // something keeps filling is given up on.
        let mut stalled = 0;
        loop {
            let batch = names(dir)?;
            if batch.is_empty() {
                return Ok(());
            }
            let before = (self.removed, self.moved);
            for name in &batch {
                if (self.stop)() {
                    return Err(Fault::Failed("the removal reached its time limit".into()));
                }
                self.one(dir, name, depth)?;
            }
            if (self.removed, self.moved) != before {
                stalled = 0;
            } else if self.held.is_some() {
                // Only what is in use is left here.
                return Ok(());
            } else {
                stalled += 1;
                if stalled > 8 {
                    return Err(Fault::Failed(
                        "a tree does not get empty: something still writes to it".into(),
                    ));
                }
            }
        }
    }

    fn one(&mut self, dir: BorrowedFd<'_>, name: &OsStr, depth: usize) -> Step<()> {
        let stat = match look(dir, name) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(()),
            Err(Errno::XDEV) => return self.keep(dir, name),
            Err(e) => return Err(failed("look at", name, e)),
        };
        if !is_dir(&stat) {
            return match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
                Ok(()) => {
                    self.removed += 1;
                    Ok(())
                }
                // Gone, or swapped for a directory: the next pass.
                Err(Errno::NOENT | Errno::ISDIR) => Ok(()),
                Err(Errno::BUSY) => self.keep(dir, name),
                Err(e) => Err(failed("remove", name, e)),
            };
        }
        if stat.st_dev != self.device {
            return self.keep(dir, name);
        }
        if self.remove_empty(dir, name)? {
            return Ok(());
        }
        if depth >= MAX_DEPTH {
            return self.lift(dir, name);
        }
        // A mount of the same device is seen by the kernel alone.
        let stay = ResolveFlags::NO_XDEV;
        let child = match open_with(dir, name, DIR_FLAGS, Mode::empty(), stay) {
            Ok(child) => child,
            Err(Errno::XDEV) => return self.keep(dir, name),
            Err(e) => match failed("open", name, e) {
                // Swapped for a link or a file: the next pass removes it.
                Fault::NotFound | Fault::Refused(_) => return Ok(()),
                fault => return Err(fault),
            },
        };
        if stat_fd(&child)?.st_dev != self.device {
            return self.keep(dir, name);
        }
        take(&child);
        self.empty(child.as_fd(), depth + 1)?;
        // Moved away meanwhile, or filled again: the next pass.
        self.remove_empty(dir, name).map(drop)
    }

    /// Whether the directory was empty and went, or is no directory now.
    fn remove_empty(&mut self, dir: BorrowedFd<'_>, name: &OsStr) -> Step<bool> {
        match rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
            Ok(()) => {
                self.removed += 1;
                Ok(true)
            }
            Err(Errno::NOENT | Errno::NOTDIR) => Ok(true),
            Err(Errno::NOTEMPTY | Errno::EXIST) => Ok(false),
            Err(Errno::BUSY) => self.keep(dir, name).map(|()| true),
            Err(e) => Err(failed("remove the directory", name, e)),
        }
    }

    /// Leaves what is in use where it is, and remembers it.
    #[allow(clippy::unnecessary_wraps)] // It ends the step that calls it.
    fn keep(&mut self, dir: BorrowedFd<'_>, name: &OsStr) -> Step<()> {
        if self.held.is_none() {
            self.held = Some(held(dir, name));
        }
        Ok(())
    }

    /// Moves a directory that lies too deep to the top of the tree, where a
    /// later pass finds it. Both ends are open descriptors in the tree.
    fn lift(&mut self, dir: BorrowedFd<'_>, name: &OsStr) -> Step<()> {
        // Nobody can know the name and take it before.
        let fresh = OsString::from(format!(".removing-{}", uuid::Uuid::new_v4()));
        match rustix::fs::renameat(dir, name, self.top, &fresh) {
            Ok(()) => {
                self.moved += 1;
                Ok(())
            }
            Err(Errno::NOENT) => Ok(()),
            Err(Errno::BUSY | Errno::XDEV) => self.keep(dir, name),
            Err(e) => Err(failed("move the directory", name, e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(home: &str) -> PosixIdentity {
        PosixIdentity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
            name: "ada".into(),
            home: home.into(),
            shell: "/bin/bash".into(),
        }
    }

    #[test]
    fn a_home_stands_below_a_root_or_nowhere() {
        let roots = [PathBuf::from("/home"), PathBuf::from("/home/dept")];
        let place = |home: &str| {
            home_place(&at(home), &roots)
                .map(|(root, between, name)| (root.to_owned(), between.to_owned(), name.to_owned()))
        };
        assert_eq!(
            place("/home/ada"),
            Some(("/home".into(), "".into(), "ada".into()))
        );
        assert_eq!(
            place("/home/dept/x/ada"),
            Some(("/home/dept".into(), "x".into(), "ada".into()))
        );
        for bad in [
            "/home",
            "/homes/ada",
            "/home/../etc",
            "/",
            "/home/dept",
            "home/ada",
            "",
        ] {
            assert_eq!(place(bad), None, "{bad}");
        }
    }

    /// Root in a container can give the home of its person to a subordinate
    /// id. The administrator has to learn how the home can go all the same.
    #[test]
    fn a_home_of_another_uid_is_refused_with_what_to_do() {
        let dir = std::env::temp_dir();
        let stat = |path: &str| rustix::fs::lstat(path).unwrap();
        let mut owner = at("/home/ada");
        let refusal =
            |owner: &PosixIdentity, stat: &Stat| match is_home_of(owner, OsStr::new("ada"), stat) {
                Err(Fault::Refused(why)) => why,
                other => panic!("{other:?}"),
            };
        let theirs = stat(dir.to_str().unwrap());
        owner.uid = theirs.st_uid;
        is_home_of(&owner, OsStr::new("ada"), &theirs).unwrap();
        owner.uid = theirs.st_uid + 1;
        let why = refusal(&owner, &theirs);
        for word in [
            &*format!("belongs to the uid {}", theirs.st_uid),
            "/etc/subuid",
            &*format!("`chown {}:1000 /home/ada`", owner.uid),
        ] {
            assert!(why.contains(word), "{why}");
        }
        let link = stat("/proc/self");
        owner.uid = link.st_uid;
        assert!(refusal(&owner, &link).contains("not a directory"));
    }

    #[test]
    fn a_mount_at_a_path_or_below_it_is_found() {
        let table = b"\
            30 1 0:26 / /run rw - tmpfs tmpfs rw\n\
            51 30 0:49 / /run/s/a-g1/two\\040words\\134x rw - fuse x rw\n\
            53 30 0:51 / /run/s/b-g10 rw - fuse x rw\n\
            54 30 0:52 / /run/s/c-g1/no\xfftext/x/y rw - fuse x rw\n\
            broken\n";
        for (path, there) in [
            (&b"/run/s/a-g1"[..], true),
            (b"/run/s/a-g1/two words\\x", true),
            (b"/run/s/a-g1/two", false),
            (b"/run/s/b-g1", false),
            (b"/run/s/b-g10", true),
            (b"/run/s/c-g1", true),
            (b"/run/s/c-g1/no\xfftext", true),
        ] {
            assert_eq!(has_mount(table, Path::new(OsStr::from_bytes(path))), there);
        }
        assert_eq!(unescape(b"\\04"), b"\\04");
    }

    /// The owner takes the names that a removal could count up to.
    #[test]
    fn a_deep_tree_goes_whatever_names_are_at_its_top() {
        // As root it runs only on a machine that is thrown away.
        let said = std::env::var("OPENSEAT_STUDIO_CHANGE_THIS_HOST");
        if rustix::process::geteuid().is_root() && said.as_deref() != Ok("yes") {
            eprintln!("left out: root, and no OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes");
            return;
        }
        let top = std::env::temp_dir().join(format!("studio-lift-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&top).unwrap();
        for n in 1..=1500 {
            let taken = top.join(format!(".openseat-studio-removing-{n}"));
            std::fs::create_dir(&taken).unwrap();
            std::fs::write(taken.join("file"), "").unwrap();
        }
        let deep: PathBuf = std::iter::repeat_n("deep", 200).collect();
        std::fs::create_dir_all(top.join(deep)).unwrap();
        let parent = std::fs::File::open(top.parent().unwrap()).unwrap();
        match remove_tree(&parent, top.file_name().unwrap(), &|| false) {
            Ok(n) => assert_eq!(n, Some(1500 * 2 + 200 + 1)),
            Err(fault) => panic!("{fault:?}"),
        }
        assert!(!top.exists());
    }

    #[test]
    fn a_directory_that_others_can_write_is_not_trusted() {
        assert!(open_root(Path::new("/usr")).is_ok());
        assert!(matches!(
            open_root(Path::new("/tmp")),
            Err(Fault::Refused(_))
        ));
        assert!(matches!(
            parent_of(Path::new("/usr/../etc/x")),
            Err(Fault::Refused(_))
        ));
    }
}
