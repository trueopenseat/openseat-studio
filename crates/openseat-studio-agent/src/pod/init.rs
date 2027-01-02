//! `init-pod`: checks who the pod runs as and that the home is theirs, and
//! writes the two files with the account (KUBE-01, KUBE-03, HOME-02).
//!
//! It stands in the image of the person, beside a home that their programs
//! wrote. So it starts nothing of either: the rules of the network can come later
//! (DL-428). It opens no connection.

mod accounts;
mod directory;

use super::message;
use crate::{canary, files};
use accounts::Account;
use directory::{Fault, Owner, Parent};
use openseat_studio_types::error::Result;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::pod::{
    ALLOCATED_STATE, HOME_MOUNT, IDENTITY_VOLUME, InitExit, InitPod,
};
use openseat_studio_types::names::{RUNTIME_DIR_ENV, SESSION_RUNTIME_ROOT};
use rustix::fs::{Access, OFlags};
use rustix::process::{Pid, Signal, kill_process};
use std::io::{self, Read as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// The shells, the better one first.
const SHELLS: [&str; 2] = ["/bin/bash", "/bin/sh"];
/// The most of `passwd` or `group` that is read. The volume for both has
/// 16 MiB.
const MAX_ACCOUNTS: u64 = 4 * 1024 * 1024;
/// How long a process may take to end by a signal.
const SIGNAL_WAIT: Duration = Duration::from_secs(5);

/// Why the pod is not ready, and the exit code that says so.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    code: u8,
    text: String,
}

/// What has no code of its own: the system failed, or the pod was not built
/// as the Studio builds it.
const FAILED: u8 = 1;

impl Refusal {
    const fn of(exit: InitExit, text: String) -> Self {
        let code = exit as u8;
        Self { code, text }
    }

    const fn failed(text: String) -> Self {
        Self { code: FAILED, text }
    }
}

type Step<T> = std::result::Result<T, Refusal>;

/// Makes the pod ready. What is wrong ends with a code of
/// [`openseat_studio_types::kubernetes::pod::InitExit`].
pub(super) fn run(asked: &InitPod) -> Result<ExitCode> {
    let done = prepare(asked, &Places::of_pod(), &mut message::say);
    Ok(match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            message::say(&refusal.text);
            ExitCode::from(refusal.code)
        }
    })
}

/// Where things stand. A test has its own places.
struct Places {
    /// The root of the image.
    image: PathBuf,
    /// The mount of the claim.
    claim: PathBuf,
    /// The volume for the two files.
    identity: PathBuf,
    /// The directory with the runtime directories. Its parent is a volume.
    runtime_root: PathBuf,
    /// Where the session keeps its runtime files, by the word of the pod.
    runtime_dir: Option<PathBuf>,
}

impl Places {
    fn of_pod() -> Self {
        Self {
            image: "/".into(),
            claim: HOME_MOUNT.into(),
            identity: IDENTITY_VOLUME.path.into(),
            runtime_root: SESSION_RUNTIME_ROOT.into(),
            runtime_dir: std::env::var_os(RUNTIME_DIR_ENV).map(PathBuf::from),
        }
    }
}

/// Every step. Those that change nothing come first.
fn prepare(asked: &InitPod, places: &Places, note: &mut dyn FnMut(&str)) -> Step<()> {
    is_expected(asked, &Ids::of_this_process()?)?;
    let shell = shell(&places.image);
    if shell.is_none() && asked.needs_shell {
        let text = format!(
            "The image has no {} that can be run.",
            SHELLS.join(" and no ")
        );
        return Err(Refusal::of(InitExit::NoShell, text));
    }
    signal_passes()?;
    home(asked, &places.claim, note)?;
    runtime_dir(asked, places)?;
    write_accounts(asked, places, shell.unwrap_or(SHELLS[1]))
}

/// The ids of a process.
struct Ids {
    uids: [u32; 2],
    gids: [u32; 2],
    groups: Vec<u32>,
}

impl Ids {
    fn of_this_process() -> Step<Self> {
        use rustix::process::{getegid, geteuid, getgid, getgroups, getuid};
        let groups =
            getgroups().map_err(|e| Refusal::failed(format!("The groups cannot be read: {e}.")))?;
        Ok(Self {
            uids: [getuid().as_raw(), geteuid().as_raw()],
            gids: [getgid().as_raw(), getegid().as_raw()],
            groups: groups.into_iter().map(|g| g.as_raw()).collect(),
        })
    }
}

/// Compares what this process is with what the session is to be. The two
/// containers have the same ids, so what the image adds shows here.
fn is_expected(asked: &InitPod, now: &Ids) -> Step<()> {
    let differs = |text: String| Err(Refusal::of(InitExit::IdentityDiffers, text));
    for (what, is, wanted) in [("uid", now.uids, asked.uid), ("gid", now.gids, asked.gid)] {
        if let Some(other) = is.into_iter().find(|id| *id != wanted) {
            return differs(format!(
                "The pod runs with the {what} {other} and not {wanted}."
            ));
        }
    }
    // Whether the gid stands among the groups depends on the runtime.
    let beside = |all: &[u32]| {
        let mut all: Vec<u32> = all.iter().copied().filter(|g| *g != asked.gid).collect();
        all.sort_unstable();
        all.dedup();
        all
    };
    let (is, wanted) = (beside(&now.groups), beside(&asked.groups));
    let not_in = |these: &[u32], those: &[u32]| {
        let left = these.iter().filter(|g| !those.contains(g));
        left.map(u32::to_string).collect::<Vec<_>>().join(", ")
    };
    let (extra, missing) = (not_in(&is, &wanted), not_in(&wanted, &is));
    if !extra.is_empty() {
        return differs(format!(
            "The pod has groups that the session is not to have: {extra}. The image can add \
             them by its file /etc/group."
        ));
    }
    if !missing.is_empty() {
        return differs(format!("The pod lacks groups of the session: {missing}."));
    }
    Ok(())
}

/// The shell of the image. It is looked at and not run.
fn shell(image: &Path) -> Option<&'static str> {
    SHELLS.into_iter().find(|shell| {
        let path = image.join(shell.trim_start_matches('/'));
        path.metadata().is_ok_and(|m| m.is_file())
            && rustix::fs::access(&path, Access::EXEC_OK).is_ok()
    })
}

/// Tries whether one process of the container can end another. Without that
/// no session could be stopped (DL-327).
fn signal_passes() -> Step<()> {
    let system = |e: io::Error| Refusal::failed(format!("A second process failed: {e}."));
    let refused = |why: &str| {
        let text = format!(
            "The node does not let one process of the pod signal another: {why}. Its AppArmor \
             profile may forbid it."
        );
        Refusal::of(InitExit::SignalRefused, text)
    };
    // This very program, which then only waits.
    let mut child = canary::child(&["sleep"]).map_err(system)?;
    if let Err(e) = kill_process(Pid::from_child(&child), Signal::TERM) {
        // It ends with this process, the first one of the container.
        return Err(refused(&e.to_string()));
    }
    let deadline = Instant::now() + SIGNAL_WAIT;
    while child.try_wait().map_err(system)?.is_none() {
        if Instant::now() > deadline {
            return Err(refused("the signal had no effect"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Finds the home, and in allocated mode makes it and the directory for
/// state beside it.
fn home(asked: &InitPod, claim: &Path, note: &mut dyn FnMut(&str)) -> Step<()> {
    let is_allocated = asked.mode == IdentityMode::Allocated;
    let owner = Owner {
        uid: asked.uid,
        own_group: is_allocated.then_some(asked.gid),
    };
    let home = asked.home();
    let mut names = vec![name_of(&home)];
    if is_allocated {
        names.push(name_of(Path::new(ALLOCATED_STATE)));
    }
    let parent = Parent::open(claim).map_err(|fault| refusal(fault, claim))?;
    if is_allocated {
        // Asked at every start: where the driver gave the claim to nobody,
        // that is to be seen and not the first thing that fails by it.
        parent.writable().map_err(|fault| refusal(fault, claim))?;
    }
    for name in names {
        let path = claim.join(&name);
        if is_allocated {
            parent.make(&name).map_err(|fault| refusal(fault, &path))?;
        }
        let owned = parent.find(&name, owner);
        let (_, repaired) = owned.map_err(|fault| refusal(fault, &path))?;
        if let Some(repaired) = repaired {
            note(&repaired);
        }
    }
    Ok(())
}

fn name_of(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// What a fault in the claim means for the start.
fn refusal(fault: Fault, path: &Path) -> Refusal {
    match fault {
        Fault::Missing => {
            let text = format!("{} does not exist.", path.display());
            Refusal::of(InitExit::HomeMissing, text)
        }
        Fault::Refused(why) | Fault::NotWritable(why) => {
            Refusal::of(InitExit::HomeNotOwned, format!("{why}."))
        }
        Fault::System(why) => Refusal::failed(format!("{why}.")),
    }
}

/// Makes the runtime directory, in a volume that no other pod sees. Its path
/// is the one that the server puts into the plan.
fn runtime_dir(asked: &InitPod, places: &Places) -> Step<()> {
    let root = &places.runtime_root;
    let named = places.runtime_dir.as_deref().and_then(|dir| {
        let name = dir.strip_prefix(root).ok()?.to_str()?;
        // The form of `names::session_runtime_dir`.
        let object = ObjectName::parse(&format!("s-{name}"));
        object.is_ok().then(|| name.to_owned())
    });
    let Some(name) = named else {
        let text = format!("{RUNTIME_DIR_ENV} names no directory of a session in the pod.");
        return Err(Refusal::failed(text));
    };
    let owner = Owner {
        uid: asked.uid,
        own_group: None,
    };
    let volume = root.parent().unwrap_or(root);
    let make = || {
        let mut parent = Parent::open(volume)?;
        for name in [name_of(root), name] {
            parent.make(&name)?;
            let (made, _) = parent.find(&name, owner)?;
            made.close()?;
            parent = made.into_parent();
        }
        Ok(())
    };
    make().map_err(|fault| match fault {
        Fault::Missing => Refusal::failed("The runtime directory went away.".into()),
        Fault::Refused(why) | Fault::NotWritable(why) | Fault::System(why) => {
            Refusal::failed(format!("{why}."))
        }
    })
}

/// Writes the two files that the session container has over those of the
/// image. The volume is new in every pod, so none is ever of an earlier one.
fn write_accounts(asked: &InitPod, places: &Places, shell: &str) -> Step<()> {
    let home = asked.home();
    let who = Account {
        name: &asked.name,
        uid: asked.uid,
        gid: asked.gid,
        groups: &asked.groups,
        home: &home,
        shell,
    };
    let of_image = |name: &str| {
        let path = places.image.join("etc").join(name);
        read_small(&path).map_err(|e| {
            let text = format!("The file /etc/{name} of the image cannot be used: {e}.");
            Refusal::failed(text)
        })
    };
    let write = |name: &str, bytes: &[u8]| {
        let path = places.identity.join(name);
        files::write(&path, 0o444, bytes).map_err(|e| {
            let text = format!("{} cannot be written: {e}.", path.display());
            Refusal::failed(text)
        })
    };
    write("passwd", &accounts::passwd(&of_image("passwd")?, &who))?;
    write("group", &accounts::group(&of_image("group")?, &who))
}

/// Reads a file of the image, which can be anything there: a pipe would
/// never end. An image without the file has no accounts.
fn read_small(path: &Path) -> io::Result<Vec<u8>> {
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
        .open(path);
    let file = match opened {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        file => file?,
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("it is no file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_ACCOUNTS + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ACCOUNTS {
        return Err(io::Error::other("it is longer than 4 MiB"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
