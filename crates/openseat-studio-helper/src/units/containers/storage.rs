//! The container storage of a person (CNTR-03). The operator makes it, and
//! the helper only looks.

use super::super::remove::open_from_parent;
use super::ranges::{Range, Ranges};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::names;
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
use rustix::io::Errno;
use std::io::Read;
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

/// Whether a storage can hold a container, by the lists that Podman keeps in
/// it. In doubt it can. It spares a question to Podman for everybody who has
/// a storage and no session.
pub fn may_have_containers(dir: &Path) -> bool {
    ["containers.json", "volatile-containers.json"]
        .iter()
        .any(
            |list| match read_theirs(dir, &format!("overlay-containers/{list}"), 16) {
                Ok(text) => !matches!(text.trim(), "" | "[]" | "null"),
                Err(e) => e.kind() != std::io::ErrorKind::NotFound,
            },
        )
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
    let about = rustix::fs::statfs(dir).ok()?;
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
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let open = match open_from_parent(dir, flags) {
        Ok(open) => open,
        // Its own disk can be mounted there.
        Err(rustix::io::Errno::XDEV) => std::fs::File::open(dir)
            .map(Into::into)
            .map_err(|e| fault(format!("cannot be looked at: {e}")))?,
        Err(rustix::io::Errno::NOENT) => return Err(fault("is not there".into())),
        Err(e) => return Err(system(e)),
    };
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

/// The persons who have a storage here: the name and the owner. What is no
/// directory of a person is not one of them.
pub fn people(root: &Path) -> std::io::Result<Vec<(String, u32, u32)>> {
    let entries = match std::fs::read_dir(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut people = Vec::new();
    for entry in entries {
        let entry = entry?;
        let found = entry.metadata()?;
        if let Ok(name) = entry.file_name().into_string()
            && found.is_dir()
            && found.uid() != 0
        {
            people.push((name, found.uid(), found.gid()));
        }
    }
    Ok(people)
}

/// Whether the layers belong to the person and to their ranges. After a
/// change of the ranges the layers have the old owners, and what the image
/// holds then belongs to nobody in the container.
pub fn check_owners(layers: &Path, who: &PosixIdentity, ranges: &Ranges) -> Result<(), Fault> {
    let known = |id: u32, own: u32, ranges: &[Range]| id == own || ranges.iter().any(|r| r.has(id));
    let Ok(entries) = std::fs::read_dir(layers) else {
        // There is none before the first image.
        return Ok(());
    };
    let layers_of = entries.flatten().filter(|e| e.file_name() != "l");
    for entry in layers_of.take(LAYERS) {
        // The directory of a layer is the person's; the root of its files is
        // of the mapping under which it was made.
        for dir in [entry.path(), entry.path().join("diff")] {
            let Ok(found) = std::fs::symlink_metadata(&dir) else {
                continue;
            };
            if !known(found.uid(), who.uid, &ranges.uids)
                || !known(found.gid(), who.gid, &ranges.gids)
            {
                return Err(Fault {
                    path: dir.display().to_string(),
                    why: format!(
                        "belongs to {}:{}, which is outside the subordinate ids of {}; after a \
                         change of the ids the storage has to be emptied with `podman system \
                         reset` or its owners changed",
                        found.uid(),
                        found.gid(),
                        who.name
                    ),
                });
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
    /// In doubt Podman is asked.
    #[test]
    fn a_storage_without_a_container_is_known_by_its_lists() {
        let root = std::env::temp_dir().join(format!("studio-lists-{}", std::process::id()));
        let lists = root.join("overlay-containers");
        std::fs::create_dir_all(&lists).unwrap();
        assert!(!may_have_containers(&root));
        std::fs::write(lists.join("volatile-containers.json"), "[]").unwrap();
        std::fs::write(lists.join("containers.json"), "[]\n").unwrap();
        assert!(!may_have_containers(&root));
        for text in ["[{\"id\": \"aa\"}]", "?"] {
            std::fs::write(lists.join("volatile-containers.json"), text).unwrap();
            assert!(may_have_containers(&root), "{text}");
        }
        std::fs::remove_file(lists.join("volatile-containers.json")).unwrap();
        std::fs::remove_file(lists.join("containers.json")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", lists.join("containers.json")).unwrap();
        assert!(may_have_containers(&root));
        std::fs::remove_dir_all(&root).unwrap();
    }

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
        std::fs::create_dir_all(root.join("ana/x/diff")).unwrap();
        let ranges = |first| Ranges {
            uids: vec![Range { first, count: 10 }],
            gids: vec![Range { first, count: 10 }],
        };
        let layers = root.join("ana");
        assert_eq!(check_owners(&layers, &who, &ranges(500_000)), Ok(()));
        assert_eq!(check_owners(&root.join("none"), &who, &ranges(1)), Ok(()));
        let own = who.uid;
        who.uid += 20;
        assert!(check_owners(&layers, &who, &ranges(500_000)).is_err());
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
        assert_eq!(check_owners(&layers, &who, &both), Ok(()));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
