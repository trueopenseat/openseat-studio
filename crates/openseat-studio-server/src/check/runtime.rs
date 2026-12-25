//! The file system of the directories of the sessions. It is part of
//! CHK-CFG-06, for the catalogue has no probe of its own for it.

use rustix::fs::{FallocateFlags, Mode, OFlags};
use rustix::io::Errno;
use std::path::{Path, PathBuf};

/// What one account may at most be able to take. More than the package gives,
/// so that an operator can give more, and little enough to be tried.
const TRIED: u64 = 64 * 1024 * 1024;

pub(super) struct Runtime {
    /// The directory with all of them.
    pub root: PathBuf,
    /// The mounts that this process sees.
    pub mounts: PathBuf,
    /// Whether one account is kept from taking [`TRIED`] bytes there. `None`
    /// where that cannot be tried.
    pub limited: fn(&Path) -> Option<bool>,
}

impl Runtime {
    pub fn of_this_host() -> Self {
        Self {
            root: "/run/openseat-studio".into(),
            mounts: "/proc/self/mountinfo".into(),
            limited,
        }
    }

    /// One line, or the line and the fix of a problem.
    pub fn look(&self) -> Result<String, (String, &'static str)> {
        let shown = format!("directory {}", self.root.display());
        if !self.root.exists() {
            return Ok(format!("{shown}: not there yet"));
        }
        let mounts = std::fs::read_to_string(&self.mounts).unwrap_or_default();
        let Some(options) = options(&mounts, &self.root) else {
            return Err((
                format!(
                    "{shown}: is not on a file system of its own, so a person can fill /run \
                     and stop this host"
                ),
                "end the sessions and install the package again, or restart the host; if that \
                 does not help, \
                 `systemctl status 'run-openseat\\x2dstudio.mount'` says why it is not mounted",
            ));
        };
        for option in ["nosuid", "nodev"] {
            if !options.split(',').any(|o| o == option) {
                return Err((
                    format!("{shown}: is mounted without {option}"),
                    "mount it with the options of the unit in the package",
                ));
            }
        }
        // The kernel shows the options of a quota nowhere, so it is tried.
        Ok(match (self.limited)(&self.root) {
            Some(true) => {
                format!("{shown}: a file system of its own, with a limit for each account")
            }
            Some(false) => format!(
                "{shown}: a file system of its own without a limit for each account, so one \
                 person can take the space of all sessions"
            ),
            None => format!(
                "{shown}: a file system of its own; the limit for each account was not tried"
            ),
        })
    }
}

/// The options of the last mount on `root` in a mountinfo.
fn options<'m>(mounts: &'m str, root: &Path) -> Option<&'m str> {
    let of = |line: &'m str| {
        let mut fields = line.split(' ').skip(4);
        (Path::new(fields.next()?) == root).then(|| fields.next())?
    };
    mounts.lines().filter_map(of).next_back()
}

/// Takes the space in a file without a name, in the directory of the server,
/// and gives it back at once.
fn limited(root: &Path) -> Option<bool> {
    let dir = root.join("agent");
    let flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
    let file = match rustix::fs::open(&dir, flags, Mode::RUSR | Mode::WUSR) {
        Ok(file) => file,
        Err(Errno::DQUOT) => return Some(true),
        Err(_) => return None,
    };
    let space = rustix::fs::statvfs(&dir).ok()?;
    // Never all that is there: sessions want some meanwhile.
    let free = space.f_bavail.saturating_mul(space.f_frsize) / 2;
    if free < TRIED / 2 {
        return None;
    }
    match rustix::fs::fallocate(&file, FallocateFlags::empty(), 0, TRIED.min(free)) {
        Ok(()) => Some(false),
        Err(Errno::DQUOT) => Some(true),
        Err(_) => None,
    }
}
