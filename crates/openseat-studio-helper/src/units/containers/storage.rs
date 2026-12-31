//! The container storage of a person (CNTR-03). The operator makes it, and
//! the helper only looks.

use super::super::remove::{open_from_parent, step};
use super::ranges::{Range, Ranges};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::names;
use rustix::fs::{CWD, Dir, Mode, OFlags, ResolveFlags, openat, openat2};
use rustix::io::Errno;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The file systems on which Podman loses or corrupts layers, or which hold
/// owners back. A server is behind the most of them.
const REFUSED: [(i64, &str); 13] = [
    (0x6969, "NFS"),
    (0x517B, "SMB"),
    (0xFF53_4D42, "SMB"),
    (0xFE53_4D42, "SMB"),
    (0x00C3_6400, "CephFS"),
    (0x0102_1997, "9p"),
    (0x5346_414F, "AFS"),
    (0x0BD0_0BD0, "Lustre"),
    (0x0116_1970, "GFS2"),
    (0x7461_636F, "OCFS2"),
    (0x6573_5546, "FUSE"),
    (0x0102_1994, "tmpfs"),
    (0x794C_7630, "overlay"),
];
const TRIED: [i64; 2] = [0xEF53, 0x5846_5342];
/// Less than this is no room to start anything.
const ROOM: u64 = 32 << 20;
/// How many layers are looked at.
const LAYERS: usize = 64;

/// Where the storage of an account is.
pub fn place(name: &str) -> PathBuf {
    Path::new(names::CONTAINER_STORAGE_ROOT).join(name)
}

/// The directory for the rest of what Podman writes.
pub fn data_dir(name: &str) -> PathBuf {
    place(name).join(names::PODMAN_DATA_DIR)
}

/// The beginning of a file that a person can write, below a directory of
/// theirs. No link and no mount is followed on the way, and what is no file
/// is not read.
pub fn read_theirs(dir: &Path, file: &str, most: u64) -> std::io::Result<String> {
    let dir = open_from_parent(dir, OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW)?;
    let how = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = std::fs::File::from(openat2(&dir, file, flags, Mode::empty(), how)?);
    if !file.metadata()?.is_file() {
        return Err(Errno::INVAL.into());
    }
    let mut text = Vec::new();
    file.take(most).read_to_end(&mut text)?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// What is wrong with a storage, in words that name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub path: String,
    pub why: String,
}

impl Fault {
    pub fn into_error(self, code: ErrorCode) -> Error {
        let Self { path, why } = self;
        Error::new(code, format!("The container storage {path} {why}."))
            .with("path", path)
            .with("why", why)
    }
}

const LOOK: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The kind of the mount that an open file is on, by the table of the
/// kernel. The file system itself is not asked.
fn mount_of(open: &OwnedFd) -> std::io::Result<String> {
    let about = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", open.as_raw_fd()))?;
    let id = about.lines().find_map(|l| l.strip_prefix("mnt_id:"));
    let table = std::fs::read("/proc/self/mountinfo")?;
    id.and_then(|id| kind_in(&String::from_utf8_lossy(&table), id.trim()))
        .ok_or_else(|| std::io::Error::other("its mount is not known"))
}

fn kind_in(table: &str, id: &str) -> Option<String> {
    let line = table.lines().find(|l| l.split(' ').next() == Some(id))?;
    // A name has no blank in the table, so this is the mark.
    let kind = line.split(' ').skip_while(|field| *field != "-").nth(1)?;
    Some(kind.to_owned())
}

/// Opens the storage of a person. A disk of its own can be mounted there by
/// the operator. What a person mounts is a file system that they serve,
/// which may never answer: it is known by the table of the kernel, and is
/// asked nothing.
fn open(dir: &Path) -> std::io::Result<OwnedFd> {
    let open = match open_from_parent(dir, LOOK) {
        Err(Errno::XDEV) => openat(CWD, dir, LOOK, Mode::empty())?,
        open => return Ok(open?),
    };
    if mount_of(&open)?.starts_with("fuse") {
        return Err(std::io::Error::other(SERVED));
    }
    Ok(open)
}

/// Why the storage of somebody who mounted something there is not opened.
const SERVED: &str = "is on a file system that containers cannot use (FUSE)";

fn not_opened(dir: &Path, error: &std::io::Error) -> Fault {
    let why = match error.kind() {
        std::io::ErrorKind::NotFound => "is not there".into(),
        std::io::ErrorKind::Other => error.to_string(),
        _ => format!("cannot be looked at: {error}"),
    };
    Fault {
        path: dir.display().to_string(),
        why,
    }
}

/// Whether there is no storage of the name at all.
pub fn is_missing(dir: &Path) -> bool {
    matches!(open(dir), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Whether the kind of a file system was tried, or is refused by name.
pub fn judge_kind(magic: i64) -> Result<bool, &'static str> {
    // The number is an int of the C library, so a large one can be negative.
    let magic = magic & 0xFFFF_FFFF;
    match REFUSED.iter().find(|(number, _)| *number == magic) {
        Some((_, name)) => Err(name),
        None => Ok(TRIED.contains(&magic)),
    }
}

/// The kind of the file system of a directory, by its name or its number.
pub fn kind_of(dir: &Path) -> Option<String> {
    let open = match open(dir) {
        Err(e) if e.to_string() == SERVED => return Some("FUSE".into()),
        open => open.ok()?,
    };
    let about = rustix::fs::fstatfs(&open).ok()?;
    #[allow(clippy::unnecessary_cast, reason = "its width differs by processor")]
    let magic = about.f_type as i64 & 0xFFFF_FFFF;
    let refused = REFUSED.iter().find(|(number, _)| *number == magic);
    Some(match (refused, magic) {
        (Some((_, name)), _) => (*name).to_owned(),
        (None, 0xEF53) => "ext4".into(),
        (None, 0x5846_5342) => "xfs".into(),
        _ => format!("{magic:#x}"),
    })
}

/// Looks at the storage of an account below `root`. The answer says whether
/// the file system is one of those that were tried.
pub fn check(dir: &Path, who: &PosixIdentity) -> Result<bool, Fault> {
    let fault = |why: String| Fault {
        path: dir.display().to_string(),
        why,
    };
    let system = |e: rustix::io::Errno| fault(format!("cannot be looked at: {e}"));
    let open = open(dir).map_err(|e| not_opened(dir, &e))?;
    let found = rustix::fs::fstat(&open).map_err(system)?;
    if found.st_uid != who.uid || found.st_mode & 0o7777 != 0o700 {
        return Err(fault(format!(
            "does not belong to {} alone (mode 0700)",
            who.name
        )));
    }
    let about = rustix::fs::fstatfs(&open).map_err(system)?;
    #[allow(clippy::unnecessary_cast, reason = "its width differs by processor")]
    let tried = judge_kind(about.f_type as i64).map_err(|name| {
        fault(format!(
            "is on a file system that containers cannot use ({name})"
        ))
    })?;
    #[allow(clippy::unnecessary_cast, reason = "its width differs by processor")]
    let free = about.f_bavail.saturating_mul(about.f_bsize as u64);
    if free < ROOM {
        return Err(fault("is full".into()));
    }
    Ok(tried)
}

/// Whether the account can go to its storage, as far as the modes tell.
pub fn check_way(dir: &Path, who: &PosixIdentity) -> Result<(), Fault> {
    for parent in dir.ancestors().skip(1) {
        let found = std::fs::metadata(parent).map_err(|e| Fault {
            path: parent.display().to_string(),
            why: format!("cannot be looked at: {e}"),
        })?;
        let bit = if found.uid() == who.uid {
            0o100
        } else if found.gid() == who.gid || who.groups.contains(&found.gid()) {
            0o010
        } else {
            0o001
        };
        if found.mode() & bit == 0 {
            return Err(Fault {
                path: parent.display().to_string(),
                why: format!("does not let {} through", who.name),
            });
        }
    }
    Ok(())
}

/// The persons who have a storage here: the name, the uid and the gid of each.
#[derive(Debug, Default)]
pub struct People {
    pub known: Vec<(String, u32, u32)>,
    /// The ones whose storage cannot be looked at. That one of them has
    /// something mounted there says nothing about the others.
    pub faults: Vec<(String, Fault)>,
}

/// Looks at every storage. What is no directory of a person is not one.
pub fn people(root: &Path) -> std::io::Result<People> {
    let mut people = People::default();
    let entries = match std::fs::read_dir(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(people),
        entries => entries?,
    };
    for entry in entries {
        let Ok(name) = entry?.file_name().into_string() else {
            continue;
        };
        let dir = root.join(&name);
        let found = open(&dir).and_then(|open| Ok(rustix::fs::fstat(&open)?));
        match found {
            Ok(found) if found.st_uid == 0 => {}
            Ok(found) => people.known.push((name, found.st_uid, found.st_gid)),
            Err(e) if is_no_directory(&e) => {}
            Err(e) => people.faults.push((name, not_opened(&dir, &e))),
        }
    }
    Ok(people)
}

fn is_no_directory(error: &std::io::Error) -> bool {
    [Errno::NOTDIR, Errno::LOOP, Errno::NOENT]
        .iter()
        .any(|e| error.raw_os_error() == Some(e.raw_os_error()))
}

/// Whether the layers in a storage belong to the person and to their ranges.
/// After a change of the ranges the layers have the old owners, and what the
/// image holds then belongs to nobody in the container.
///
/// The person can put a link or a mount at every place in it. Neither is
/// followed, and nothing is told of what is behind one.
pub fn check_owners(dir: &Path, who: &PosixIdentity, ranges: &Ranges) -> Result<(), Fault> {
    let known = |id: u32, own: u32, ranges: &[Range]| id == own || ranges.iter().any(|r| r.has(id));
    let fault = |path: &Path, why: String| Fault {
        path: path.display().to_string(),
        why,
    };
    let bent = |path: &Path| fault(path, "is a link or a mount, and not a directory".into());
    let layers = dir.join("overlay");
    let storage = match open(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        open => open.map_err(|e| not_opened(dir, &e))?,
    };
    // A step follows no link in any case. Without `NOFOLLOW` it also says
    // that there is one.
    let look = LOOK.difference(OFlags::NOFOLLOW);
    let read = OFlags::RDONLY | OFlags::DIRECTORY;
    let open = match step(&storage, "overlay", read) {
        Ok(open) => open,
        // There is none before the first image.
        Err(Errno::NOENT) => return Ok(()),
        Err(Errno::LOOP | Errno::XDEV | Errno::NOTDIR) => return Err(bent(&layers)),
        Err(e) => return Err(not_opened(&layers, &e.into())),
    };
    let entries = Dir::read_from(&open).map_err(|e| not_opened(&layers, &e.into()))?;
    let names = entries.flatten().map(|e| e.file_name().to_owned());
    let layers_of = names.filter(|n| !matches!(n.to_bytes(), b"." | b".." | b"l"));
    for name in layers_of.take(LAYERS) {
        let path = layers.join(name.to_string_lossy().as_ref());
        let layer = match step(&open, name.as_c_str(), look) {
            Ok(layer) => layer,
            Err(Errno::LOOP | Errno::XDEV) => return Err(bent(&path)),
            // A file of Podman, or a layer that was removed just now.
            Err(_) => continue,
        };
        // The directory of a layer is the person's; the root of its files is
        // of the mapping under which it was made.
        let files = match step(&layer, "diff", look) {
            Err(Errno::LOOP | Errno::XDEV) => return Err(bent(&path.join("diff"))),
            files => files.ok(),
        };
        for (open, path) in [(Some(layer), path.clone()), (files, path.join("diff"))] {
            let Some(Ok(found)) = open.map(rustix::fs::fstat) else {
                continue;
            };
            if !known(found.st_uid, who.uid, &ranges.uids)
                || !known(found.st_gid, who.gid, &ranges.gids)
            {
                return Err(fault(
                    &path,
                    format!(
                        "belongs to {}:{}, which is outside the subordinate ids of {}; after a \
                         change of the ids the storage has to be emptied with `podman system \
                         reset` or its owners changed",
                        found.st_uid, found.st_gid, who.name
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::template::tests::spec;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn world(name: &str) -> (PathBuf, PosixIdentity) {
        let root = std::env::temp_dir().join(format!("studio-{name}-{}", std::process::id()));
        std::fs::create_dir_all(root.join("ana")).unwrap();
        let mut who = spec().identity;
        let found = std::fs::metadata(&root).unwrap();
        (who.uid, who.gid) = (found.uid(), found.gid());
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(root.join("ana"), mode).unwrap();
        (root, who)
    }

    /// AT-LNCH-04-4: a storage on a file server is refused by its name.
    #[test]
    fn at_lnch_04_4_a_file_system_is_refused_by_name() {
        for (magic, name) in [(0x6969, "NFS"), (0x6573_5546, "FUSE"), (0xFF53_4D42, "SMB")] {
            assert_eq!(judge_kind(magic), Err(name));
        }
        // As a C library with 32 bits gives it.
        assert_eq!(
            judge_kind(i64::from(0xFF53_4D42_u32.cast_signed())),
            Err("SMB")
        );
        assert_eq!(judge_kind(0xEF53), Ok(true));
        assert_eq!(judge_kind(0x9123_683E), Ok(false));
    }

    #[test]
    fn a_storage_belongs_to_its_person_alone() {
        let (root, mut who) = world("storage");
        let dir = root.join("ana");
        // The directory of the test can be on a file system that is refused.
        if let Err(fault) = check(&dir, &who) {
            assert!(fault.why.contains("file system"), "{}", fault.why);
        }
        let why = |dir: &Path, who: &PosixIdentity| check(dir, who).unwrap_err().why;
        assert!(why(&root.join("ben"), &who).contains("not there"));
        assert_eq!(check_way(&dir, &who), Ok(()));
        let shut = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&root, shut).unwrap();
        assert!(check_way(&dir, &who).is_err());
        let open = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(&root, open).unwrap();
        std::os::unix::fs::symlink(&dir, root.join("link")).unwrap();
        assert!(why(&root.join("link"), &who).contains("cannot be looked at"));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(why(&dir, &who).contains("alone"));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        who.uid += 1;
        assert!(why(&dir, &who).contains("alone"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn layers_of_an_old_range_are_found() {
        let (root, mut who) = world("layers");
        std::fs::create_dir_all(root.join("ana/overlay/x/diff")).unwrap();
        let ranges = |first| Ranges {
            uids: vec![Range { first, count: 10 }],
            gids: vec![Range { first, count: 10 }],
        };
        let storage = root.join("ana");
        assert_eq!(check_owners(&storage, &who, &ranges(500_000)), Ok(()));
        assert_eq!(check_owners(&root.join("none"), &who, &ranges(1)), Ok(()));
        std::fs::create_dir(root.join("empty")).unwrap();
        assert_eq!(check_owners(&root.join("empty"), &who, &ranges(1)), Ok(()));
        let own = who.uid;
        who.uid += 20;
        assert!(check_owners(&storage, &who, &ranges(500_000)).is_err());
        who.gid += 20;
        let both = Ranges {
            uids: vec![Range {
                first: own,
                count: 1,
            }],
            gids: vec![Range {
                first: who.gid - 20,
                count: 1,
            }],
        };
        assert_eq!(check_owners(&storage, &who, &both), Ok(()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Behind a link of the person there can be a directory of somebody
    /// else, whose names and owners are nobody's business.
    #[test]
    fn a_link_in_a_storage_is_not_followed() {
        let (root, mut who) = world("links");
        let theirs = root.join("theirs/secret-name/diff");
        std::fs::create_dir_all(theirs).unwrap();
        let ranges = Ranges {
            uids: Vec::new(),
            gids: Vec::new(),
        };
        // Everything of the test is of another account than this one.
        who.uid += 20;
        let storage = root.join("ana");
        let link = |to: &str, at: &str| std::os::unix::fs::symlink(root.join(to), root.join(at));
        link("theirs", "ana/overlay").unwrap();
        let why = check_owners(&storage, &who, &ranges).unwrap_err();
        assert!(why.why.contains("link") && !why.path.contains("secret"));
        std::fs::remove_file(root.join("ana/overlay")).unwrap();
        std::fs::create_dir(root.join("ana/overlay")).unwrap();
        link("theirs/secret-name", "ana/overlay/x").unwrap();
        let why = check_owners(&storage, &who, &ranges).unwrap_err();
        assert!(why.why.contains("link"), "{why:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn one_storage_says_nothing_about_the_others() {
        let (root, who) = world("people");
        std::fs::write(root.join("file"), "").unwrap();
        std::os::unix::fs::symlink("/", root.join("link")).unwrap();
        let people = people(&root).unwrap();
        // For root the directories of the test are nobody's storage.
        let known = [("ana".to_owned(), who.uid, who.gid)];
        assert_eq!(people.known, known[usize::from(who.uid == 0)..]);
        assert!(people.faults.is_empty(), "{people:?}");
        assert!(super::people(&root.join("none")).unwrap().known.is_empty());
        assert!(is_missing(&root.join("ben")) && !is_missing(&root.join("ana")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_mount_is_known_by_the_table_of_the_kernel() {
        let table = "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     40 36 0:50 / /srv/a\\040b rw,nosuid shared:7 - fuse.sshfs x rw\n";
        assert_eq!(kind_in(table, "36").as_deref(), Some("ext4"));
        assert_eq!(kind_in(table, "40").as_deref(), Some("fuse.sshfs"));
        assert_eq!(kind_in(table, "4"), None);
        let here = OwnedFd::from(std::fs::File::open("/").unwrap());
        assert!(!mount_of(&here).unwrap().is_empty());
    }
}
