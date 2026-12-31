//! What is done with session units: start, stop, listing and status
//! (SYSD-01, SYSD-02 fallback A, SYSD-05, SYSD-06).

use super::bus::{Answer, Bus, Phase, Property, Refusal, Unit, setup_failure};
use super::remove::Left;
use super::{UnitSpec, journal, remove, template};
use crate::files;
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::helper::{Ended, Lines, fact};
use openseat_studio_types::id::{InstallationId, RequestId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{
    ListedObject, Listing, LogQuery, ObjectRef, ObjectStatus, deadline_passed,
};
use openseat_studio_types::names;
use rustix::fs::OFlags;
use rustix::io::Errno;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Mutex;

pub const GROUPS: &str = "/sys/fs/cgroup";
/// The time at the end of a start that is kept for its cleaning up.
const CLEAN_UP: Duration = Duration::from_secs(5);
/// How long a unit that is found starting may take to become judgeable.
const SETTLE: Duration = Duration::from_secs(5);
pub const POLL: Duration = Duration::from_millis(50);

/// The units of this host.
#[derive(Default)]
pub struct Host {
    pub bus: Bus,
    /// How many starts of each account hold its runtime directory without
    /// a unit that shows it. The lock is held while directories change.
    starting: Mutex<BTreeMap<u32, usize>>,
    /// Held by the one removal that runs.
    pub removing: Arc<Mutex<()>>,
}

/// A file operation, away from the threads that serve.
pub async fn blocking<T: Send + 'static>(
    act: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(act)
        .await
        .unwrap_or_else(|_| Err(Error::of(ErrorCode::InternalUnexpected)))
}

pub fn conflict(object: &ObjectName) -> Error {
    Error::new(
        ErrorCode::LauncherObjectConflict,
        format!("Another object has the name {object}. It was left as it is."),
    )
    .with("object_name", object.to_string())
}

pub fn failed(why: impl Into<String>) -> Error {
    Error::new(ErrorCode::LauncherStartFailed, why)
}

/// The control group of a unit, as a directory.
pub fn group_of(unit: &Unit) -> Option<PathBuf> {
    let group = unit.text("ControlGroup");
    // The text comes from systemd; an empty one would be the whole host.
    (group.len() > 1 && group.starts_with('/')).then(|| PathBuf::from(format!("{GROUPS}{group}")))
}

/// The processes in a control group. A group that is gone has none.
pub fn processes(group: &Path) -> Vec<u32> {
    let text = std::fs::read_to_string(group.join("cgroup.procs")).unwrap_or_default();
    text.lines().filter_map(|l| l.parse().ok()).collect()
}

/// Whether a unit has ended and left nothing behind. systemd gives a unit up
/// whose processes no signal ends, and calls it failed while they are there.
pub fn ended(unit: &Unit) -> bool {
    unit.phase() == Phase::Ended && group_of(unit).is_none_or(|g| processes(&g).is_empty())
}

/// The status of a unit. One that systemd gave up runs until its group is
/// empty: a home or a port that its processes use is not free.
fn status_of(unit: &Unit) -> ObjectStatus {
    if unit.phase() == Phase::Ended && !ended(unit) {
        return ObjectStatus::Running {
            since: unit
                .time("ActiveEnterTimestamp")
                .unwrap_or(Timestamp::from_millis(0)),
        };
    }
    unit.status()
}

impl Host {
    /// Refuses a host on which the template was not tried.
    pub async fn supported(&self) -> Result<String> {
        let unavailable = |e: Refusal| e.into_error(ErrorCode::LauncherUnavailable);
        let version = self.bus.version().await.map_err(unavailable)?;
        if fact::is_supported_systemd(&version) {
            return Ok(version);
        }
        Err(Error::new(
            ErrorCode::LauncherUnavailable,
            format!("The host has systemd {version}. The backend needs 255.4 or later."),
        )
        .with("systemd_version", version))
    }

    pub async fn find(&self, spec: &UnitSpec) -> Result<Option<ObjectRef>> {
        let unit = names::session_unit(&spec.object);
        let start_failed = |e: Refusal| e.into_error(ErrorCode::LauncherStartFailed);
        let settled = Instant::now() + SETTLE;
        let found = loop {
            match self.bus.unit(&unit).await.map_err(start_failed)? {
                None => return Ok(None),
                // A start that a past helper did not see through.
                Some(found) if found.phase() == Phase::Starting && Instant::now() < settled => {
                    tokio::time::sleep(POLL).await;
                }
                Some(found) => break found,
            }
        };
        let ours = template::marks(&found).is_some_and(|m| m.are_of(spec));
        match found.invocation() {
            Some(nonce) if ours => Ok(Some(ObjectRef {
                backend: spec.backend.clone(),
                name: spec.object.clone(),
                nonce,
            })),
            _ => Err(conflict(&spec.object)),
        }
    }

    pub async fn start(&self, spec: &UnitSpec, deadline: Instant) -> Result<ObjectRef> {
        // The account was judged before; nothing starts here for one that
        // was not.
        spec.identity.check()?;
        self.supported().await?;
        if let Some(object) = self.find(spec).await? {
            return Ok(object);
        }
        let limit = deadline
            .checked_sub(CLEAN_UP)
            .filter(|l| *l > Instant::now())
            .ok_or_else(|| deadline_passed(ErrorCode::LauncherStartFailed))?;
        self.hold_user_dir(&spec.identity).await?;
        let unit = names::session_unit(&spec.object);
        let mut made = false;
        let started = self.start_held(spec, &unit, limit, &mut made).await;
        self.release_user_dir(spec.identity.uid).await;
        if started.is_err() {
            if made {
                self.discard(&unit, deadline).await;
            }
            self.sweep_user_dirs().await;
        }
        started
    }

    async fn start_held(
        &self,
        spec: &UnitSpec,
        unit: &str,
        limit: Instant,
        made: &mut bool,
    ) -> Result<ObjectRef> {
        match self.bus.start(unit, &template::session(spec)).await {
            Ok(()) => *made = true,
            Err(Refusal::Exists) => return Err(conflict(&spec.object)),
            Err(e) => {
                // Without an answer the unit can be there all the same.
                *made = matches!(e, Refusal::Unreachable(_));
                return Err(e.into_error(ErrorCode::LauncherStartFailed));
            }
        }
        let running = self.executed(unit, limit).await?;
        template::check_properties(&running, spec)?;
        if let Some(pid) = running.main_pid() {
            let status = PathBuf::from(format!("/proc/{pid}/status"));
            template::check_process(&status, &spec.identity)?;
        }
        if let Some(group) = group_of(&running) {
            template::check_group(&group, &spec.resources)?;
        }
        let nonce = running
            .invocation()
            .ok_or_else(|| failed("The unit of the session has no invocation id."))?;
        Ok(ObjectRef {
            backend: spec.backend.clone(),
            name: spec.object.clone(),
            nonce,
        })
    }

    /// Waits until the program of a unit runs or has run, and names the step
    /// that failed where it never did.
    pub async fn executed(&self, unit: &str, limit: Instant) -> Result<Unit> {
        loop {
            let found = self.bus.unit(unit).await;
            let found = found
                .map_err(|e| e.into_error(ErrorCode::LauncherStartFailed))?
                .ok_or_else(|| failed("The agent of the session ended at once."))?;
            match found.phase() {
                Phase::Starting => {}
                Phase::Ended if found.ended().0.and_then(setup_failure).is_some() => {
                    let status = found.ended().0.unwrap_or_default();
                    let step = setup_failure(status).unwrap_or_default();
                    return Err(failed(format!("The session did not start: {step}."))
                        .with("exit_status", status));
                }
                _ => return Ok(found),
            }
            if Instant::now() >= limit {
                return Err(deadline_passed(ErrorCode::LauncherStartFailed));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// The last lines that a unit wrote.
    pub async fn last_words(&self, name: &str, unit: &Unit) -> Vec<String> {
        let Some(nonce) = unit.invocation() else {
            return Vec::new();
        };
        journal::settle().await;
        let of = journal::Incarnation {
            unit: name.to_owned(),
            nonce,
            since: unit
                .time("InactiveExitTimestamp")
                .unwrap_or(Timestamp::from_millis(i64::MAX)),
        };
        let query = LogQuery {
            since: None,
            tail: Some(20),
            follow: false,
        };
        let lines = journal::read(&of, &query, None).await;
        let said = lines.map_or_else(|_| Vec::new(), |l| l.lines);
        let own = said
            .into_iter()
            .filter(|l| l.stream != openseat_studio_types::launcher::LogStream::System)
            .map(|l| l.text.chars().take(500).collect::<String>());
        let own: Vec<String> = own.collect();
        own[own.len().saturating_sub(5)..].to_vec()
    }

    /// Takes away the units of old questions. Each one keeps its status until
    /// somebody has read it, which a helper that was killed never did.
    pub async fn forget_questions(&self) {
        const AT_ONCE: usize = 20;
        let now = SystemTime::now();
        let names = self.bus.names("openseat-studio-q-*").await;
        let old = names.unwrap_or_default().into_iter();
        for name in old.filter(|n| is_old_question(n, now)).take(AT_ONCE) {
            let _ = self.bus.stop(&name).await;
            let _ = self.bus.reset(&name).await;
        }
    }

    /// Ends a unit of which nothing is wanted any more, as far as the time
    /// goes. What stays is in the listing.
    pub async fn discard(&self, unit: &str, deadline: Instant) {
        let _ = self.bus.stop(unit).await;
        let _ = self.bus.kill(unit).await;
        while Instant::now() < deadline {
            match self.bus.unit(unit).await {
                Ok(None) => return,
                Ok(Some(left)) if ended(&left) => {
                    let _ = self.bus.reset(unit).await;
                }
                _ => {}
            }
            tokio::time::sleep(POLL).await;
        }
        tracing::warn!(unit, "a unit that failed to start could not be removed");
    }

    /// The unit of an object, or `None` where that incarnation is gone.
    pub async fn incarnation(&self, object: &ObjectRef) -> Answer<Option<Unit>> {
        let unit = self.bus.unit(&names::session_unit(&object.name)).await?;
        Ok(unit.filter(|u| {
            template::marks(u).is_some_and(|m| m.backend == object.backend)
                && (object.nonce.is_empty()
                    || u.invocation().as_deref() == Some(object.nonce.as_str()))
        }))
    }

    pub async fn stop(
        &self,
        object: &ObjectRef,
        grace: Duration,
        deadline: Instant,
    ) -> Result<Ended> {
        object.require_nonce()?;
        let stop_failed = |e: Refusal| e.into_error(ErrorCode::LauncherStopFailed);
        let name = names::session_unit(&object.name);
        let nothing = Ended {
            code: None,
            signal: None,
        };
        let Some(first) = self.incarnation(object).await.map_err(stop_failed)? else {
            return Ok(nothing);
        };
        // The unit forgets its group with its last process.
        let group = group_of(&first);
        let mut end = first.ended();
        if !ended(&first) {
            match self.bus.stop(&name).await {
                Ok(()) | Err(Refusal::NoUnit) => {}
                Err(e) => return Err(stop_failed(e)),
            }
        }
        let forced = Instant::now() + grace;
        let mut kill_at = Some(forced);
        loop {
            match self.incarnation(object).await.map_err(stop_failed)? {
                None => break,
                Some(now) => {
                    if now.ended() != (None, None) {
                        end = now.ended();
                    }
                    if ended(&now) {
                        break;
                    }
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(self.left_behind(object, group.as_deref()));
            }
            if kill_at.is_some_and(|at| now >= at) {
                kill_at = None;
                match self.bus.kill(&name).await {
                    Ok(()) | Err(Refusal::NoUnit) => {}
                    Err(e) => return Err(stop_failed(e)),
                }
            }
            tokio::time::sleep(POLL).await;
        }
        // A unit that is forgotten tells nothing of its group.
        if group.as_deref().is_some_and(|g| !processes(g).is_empty()) {
            return Err(self.left_behind(object, group.as_deref()));
        }
        Ok(Ended {
            code: end.0,
            signal: end.1,
        })
    }

    fn left_behind(&self, object: &ObjectRef, group: Option<&Path>) -> Error {
        let left = group.map(processes).unwrap_or_default();
        tracing::warn!(object = %object.name, ?left, "processes did not end at a stop");
        let error = Error::new(
            ErrorCode::LauncherStopFailed,
            "Processes of the session did not end in time.",
        );
        error.with("processes", left).with("deadline", true)
    }

    pub async fn delete(&self, object: &ObjectRef, deadline: Instant) -> Result<Ended> {
        let ended = self.stop(object, Duration::ZERO, deadline).await?;
        let name = names::session_unit(&object.name);
        let stop_failed = |e: Refusal| e.into_error(ErrorCode::LauncherStopFailed);
        // A failed unit stays known until it is reset, and any other one a
        // moment longer than it runs.
        while self
            .incarnation(object)
            .await
            .map_err(stop_failed)?
            .is_some()
        {
            match self.bus.reset(&name).await {
                Ok(()) | Err(Refusal::NoUnit) => {}
                Err(e) => return Err(stop_failed(e)),
            }
            if Instant::now() >= deadline {
                return Err(deadline_passed(ErrorCode::LauncherStopFailed));
            }
            tokio::time::sleep(POLL).await;
        }
        self.sweep_user_dirs().await;
        Ok(ended)
    }

    pub async fn list(&self, backend: &str, installation: InstallationId) -> Result<Listing> {
        self.forget_questions().await;
        let mut listing = self.list_once(backend, installation).await?;
        if !listing.complete {
            // A unit changed under the first try.
            listing = self.list_once(backend, installation).await?;
        }
        Ok(listing)
    }

    async fn list_once(&self, backend: &str, installation: InstallationId) -> Result<Listing> {
        let unavailable = |e: Refusal| e.into_error(ErrorCode::LauncherUnavailable);
        let mut listing = Listing {
            objects: Vec::new(),
            complete: true,
            foreign: 0,
            incomplete_for: Vec::new(),
        };
        for name in self.bus.names(SESSIONS).await.map_err(unavailable)? {
            let unit = match self.bus.unit(&name).await {
                Ok(Some(unit)) => unit,
                Ok(None) => {
                    listing.complete = false;
                    continue;
                }
                Err(e) => return Err(unavailable(e)),
            };
            let object = names::object_of_unit(&name);
            let Some((object, marks)) = object.zip(template::marks(&unit)) else {
                listing.foreign += 1;
                continue;
            };
            if marks.installation != installation {
                listing.foreign += 1;
                continue;
            }
            // Another entry of the configuration lists it.
            if marks.backend != backend {
                continue;
            }
            let Some(nonce) = unit.invocation() else {
                // It is queued and has not begun.
                listing.complete = false;
                continue;
            };
            listing.objects.push(ListedObject {
                session_id: marks.session,
                generation: object.generation(),
                status: status_of(&unit),
                installation_id: marks.installation,
                start_mark: marks.start,
                created_at: unit.time("ActiveEnterTimestamp"),
                reference: ObjectRef {
                    backend: backend.to_owned(),
                    name: object,
                    nonce,
                },
            });
        }
        Ok(listing)
    }

    pub async fn status(&self, object: &ObjectRef) -> ObjectStatus {
        match self.incarnation(object).await {
            Ok(None) => ObjectStatus::Absent,
            Ok(Some(unit)) => status_of(&unit),
            Err(e) => {
                tracing::warn!(error = ?e, "the status of a unit is not known");
                ObjectStatus::Unknown {
                    why: "The service manager of the host does not answer.".into(),
                }
            }
        }
    }

    pub async fn logs(
        &self,
        object: &ObjectRef,
        query: &LogQuery,
        cursor: Option<String>,
    ) -> Result<Lines> {
        let unavailable = |e: Refusal| e.into_error(ErrorCode::LauncherUnavailable);
        let found = self.incarnation(object).await.map_err(unavailable)?;
        let Some((unit, nonce)) = found.and_then(|u| u.invocation().map(|n| (u, n))) else {
            return Ok(Lines {
                lines: Vec::new(),
                cursor,
            });
        };
        if unit.phase() == Phase::Ended {
            journal::settle().await;
        }
        let of = journal::Incarnation {
            unit: names::session_unit(&object.name),
            nonce,
            // Without a time only what names the incarnation is given.
            since: unit
                .time("InactiveExitTimestamp")
                .unwrap_or(Timestamp::from_millis(i64::MAX)),
        };
        journal::read(&of, query, cursor.as_deref()).await
    }

    /// Makes the runtime directory of an account, or takes the one that its
    /// other sessions use, and keeps it from a removal.
    async fn hold_user_dir(&self, owner: &PosixIdentity) -> Result<()> {
        let mut starting = self.starting.lock().await;
        let owner = owner.clone();
        let uid = owner.uid;
        blocking(move || ensure_user_dir(&names::user_runtime_dir(owner.uid), &owner)).await?;
        *starting.entry(uid).or_default() += 1;
        Ok(())
    }

    async fn release_user_dir(&self, uid: u32) {
        let mut starting = self.starting.lock().await;
        if let Some(count) = starting.get_mut(&uid) {
            *count -= 1;
            if *count == 0 {
                starting.remove(&uid);
            }
        }
    }

    /// Removes the runtime directories of accounts without a session. The
    /// units are the count, so a restarted helper counts right.
    async fn sweep_user_dirs(&self) {
        let starting = self.starting.lock().await;
        let mut used: Vec<String> = starting
            .keys()
            .map(|uid| names::user_runtime_dir(*uid).display().to_string())
            .collect();
        let Ok(units) = self.bus.names(SESSIONS).await else {
            return;
        };
        for name in units {
            match self.bus.unit(&name).await {
                Ok(Some(unit)) => used.extend(template::user_dir(&unit)),
                Ok(None) => {}
                // An unread unit can be the one that uses a directory.
                Err(_) => return,
            }
        }
        // Only a new name under the lock: a person can keep a removal busy,
        // and every start waits for this lock.
        let aside = blocking(move || {
            for dir in user_dirs(Path::new(RUN_ROOT)) {
                if !used.iter().any(|u| Path::new(u) == dir) {
                    // One that a person keeps in use, by a mount on it, is
                    // no reason to keep those of others.
                    let _ = set_aside(&dir);
                }
            }
            Ok(())
        });
        let _ = aside.await;
        drop(starting);
        let removing = self.removing.clone();
        tokio::spawn(async move { clear_aside(RUN_ROOT.into(), &removing).await });
    }
}

/// The directory of root alone in which everything here lies.
pub const RUN_ROOT: &str = "/run/openseat-studio";
const ASIDE: &str = "aside-";
/// The time for the removal of one directory. What is left stays aside for
/// the next removal and is in nobody's way.
const REMOVAL: Duration = Duration::from_secs(5);

/// Takes a directory below the root away from its owner, at once.
pub fn set_aside(dir: &Path) -> Result<()> {
    let name = format!("{ASIDE}{}", RequestId::new());
    match remove::set_aside(dir, &Path::new(RUN_ROOT).join(name)) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            tracing::error!(
                error = %e,
                directory = %dir.display(),
                mounts = ?remove::mounts_in(dir),
                "a directory cannot be set aside; nothing in it was touched"
            );
            Err(Error::of(ErrorCode::InternalUnexpected))
        }
        _ => Ok(()),
    }
}

/// Removes what was set aside. One removal runs at a time, so that a person
/// who keeps one busy takes no more than one thread.
pub async fn clear_aside(root: PathBuf, removing: &Mutex<()>) {
    let Ok(_turn) = removing.try_lock() else {
        return;
    };
    let cleared = blocking(move || {
        let mut tried = BTreeSet::new();
        // Again for what was set aside in the meantime.
        while let Some(dir) = aside_in(&root).find(|d| !tried.contains(d)) {
            match remove::remove(&dir, Instant::now() + REMOVAL) {
                Ok(Left::Nothing) => {}
                Ok(Left::Stuck) => tracing::warn!(
                    directory = %dir.display(),
                    mounts = ?remove::mounts_in(&dir),
                    "a directory stays, because its owner mounted something in it or uses it; \
                     nothing behind a mount was touched"
                ),
                Ok(Left::Late) => tracing::warn!(
                    directory = %dir.display(),
                    "a directory was not removed in time"
                ),
                Err(e) => tracing::error!(error = %e, "a directory was not removed"),
            }
            tried.insert(dir);
        }
        Ok(())
    });
    let _ = cleared.await;
}

fn aside_in(root: &Path) -> impl Iterator<Item = PathBuf> {
    let entries = std::fs::read_dir(root).into_iter().flatten().flatten();
    entries
        .filter(|e| e.file_name().to_string_lossy().starts_with(ASIDE))
        .map(|e| e.path())
}

/// The glob of session units. Never a wider one: it would take in the units
/// of the Studio itself.
pub const SESSIONS: &str = "openseat-studio-s-*";

fn user_dirs(root: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(root).into_iter().flatten().flatten();
    let named = entries.filter(|e| {
        let name = e.file_name();
        let uid = name.to_str().and_then(|n| n.strip_prefix("user-"));
        uid.is_some_and(|u| u.parse::<u32>().is_ok())
    });
    named.map(|e| e.path()).collect()
}

/// A directory that exists is used only as the helper made it, and is never
/// repaired. Its parent is root's alone, so what was looked at is what the
/// session gets.
pub fn ensure_user_dir(dir: &Path, owner: &PosixIdentity) -> Result<()> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let found = remove::open_from_parent(dir, flags).and_then(rustix::fs::fstat);
    match found {
        Ok(found) if found.st_uid == owner.uid && found.st_mode & 0o7777 == 0o700 => Ok(()),
        Ok(_) => Err(failed(
            "The runtime directory of the account is not as the helper makes it.",
        )),
        Err(Errno::NOENT) => files::make_runtime_dir(dir, owner),
        Err(e) => {
            tracing::error!(
                error = %e,
                directory = %dir.display(),
                mounts = ?remove::mounts_in(dir),
                "a runtime directory cannot be looked at"
            );
            Err(failed(
                "The runtime directory of the account cannot be used.",
            ))
        }
    }
}

/// Whether the request that a question is named after is long over. Its id
/// begins with its time.
fn is_old_question(unit: &str, now: SystemTime) -> bool {
    const AGE: Duration = Duration::from_secs(600);
    let id = unit
        .strip_prefix("openseat-studio-q-")
        .and_then(|r| r.get(..36));
    let id = id.and_then(|id| uuid::Uuid::parse_str(id).ok());
    id.and_then(|id| id.get_timestamp()).is_some_and(|at| {
        let made = Duration::from_secs(at.to_unix().0);
        now.duration_since(SystemTime::UNIX_EPOCH)
            .is_ok_and(|now| now > made + AGE)
    })
}

/// What a short unit runs as an account. Its exit status is the answer.
pub struct Query<'a> {
    pub name: String,
    pub who: &'a PosixIdentity,
    pub argv: Vec<String>,
}

impl Query<'_> {
    pub fn properties(&self, limit: Duration) -> Vec<Property> {
        let who = self.who;
        let groups: Vec<String> = who.groups.iter().map(u32::to_string).collect();
        vec![
            ("Description", self.name.clone().into()),
            ("User", who.uid.to_string().into()),
            ("Group", who.gid.to_string().into()),
            ("SupplementaryGroups", groups.into()),
            ("ExecStart", template::command(&self.argv)),
            ("WorkingDirectory", "/".into()),
            ("Type", "exec".into()),
            ("KillMode", "control-group".into()),
            ("PrivateNetwork", true.into()),
            ("NoNewPrivileges", true.into()),
            ("TasksMax", 16_u64.into()),
            ("MemoryMax", (64_u64 << 20).into()),
            ("RuntimeMaxUSec", micros(limit).into()),
            ("TimeoutStopUSec", 5_000_000_u64.into()),
            // The exit status stays readable until the unit is stopped.
            ("RemainAfterExit", true.into()),
            ("CollectMode", "inactive".into()),
            ("Slice", names::SESSION_SLICE.into()),
            ("StandardOutput", "null".into()),
            ("StandardError", "null".into()),
        ]
    }
}

fn micros(span: Duration) -> u64 {
    u64::try_from(span.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
pub mod tests {
    use super::super::template::tests::spec;
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn a_question_is_old_by_the_time_in_its_name() {
        let now = SystemTime::now();
        let name = format!("openseat-studio-q-{}-3.service", RequestId::new());
        assert!(!is_old_question(&name, now));
        assert!(is_old_question(&name, now + Duration::from_secs(660)));
        assert!(!is_old_question(
            "openseat-studio-q-x-3.service",
            now + Duration::from_secs(660)
        ));
    }

    #[test]
    fn a_runtime_directory_that_is_not_ours_is_refused_and_not_repaired() {
        let root = std::env::temp_dir().join(format!("studio-user-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut owner = spec().identity;
        owner.uid = std::fs::metadata(&root).unwrap().uid();
        let dir = root.join("user-1000");
        std::fs::create_dir(&dir).unwrap();
        let mode = |bits: u32| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        mode(0o700);
        assert!(ensure_user_dir(&dir, &owner).is_ok());
        mode(0o755);
        let refused = ensure_user_dir(&dir, &owner).unwrap_err();
        assert_eq!(refused.code, ErrorCode::LauncherStartFailed);
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o755);
        mode(0o700);
        owner.uid += 1;
        assert!(ensure_user_dir(&dir, &owner).is_err());
        owner.uid -= 1;
        let link = root.join("user-1001");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(ensure_user_dir(&link, &owner).is_err());
        std::fs::create_dir(root.join("s")).unwrap();
        std::fs::create_dir(root.join("user-x")).unwrap();
        let mut found = user_dirs(&root);
        found.sort();
        assert_eq!(found, [dir, link]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A person fills the directory that is being removed, without an end.
    /// The removal gives up in time, and one that follows does not wait.
    #[tokio::test]
    async fn a_removal_that_is_kept_busy_holds_nobody() {
        let root = std::env::temp_dir().join(format!("studio-aside-{}", std::process::id()));
        let busy = root.join(format!("{ASIDE}a"));
        std::fs::create_dir_all(busy.join("inner")).unwrap();
        std::fs::create_dir(root.join("user-1000")).unwrap();
        let removing = Arc::new(Mutex::new(()));
        let turn = removing.lock().await;
        // The turn is never given back here, so to wait for it would be to
        // wait without an end.
        let passes = clear_aside(root.clone(), &removing);
        let passed = tokio::time::timeout(Duration::from_secs(60), passes).await;
        assert!(passed.is_ok());
        assert!(busy.exists());
        drop(turn);
        clear_aside(root.clone(), &removing).await;
        assert!(!busy.exists());
        assert!(root.join("user-1000").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A control group of this host with a process, as systemd names it.
    pub fn a_group_with_a_process() -> Option<String> {
        let mut groups = vec![PathBuf::from(GROUPS)];
        while let Some(group) = groups.pop() {
            if group != Path::new(GROUPS) && !processes(&group).is_empty() {
                let name = group.to_str()?.strip_prefix(GROUPS)?;
                return Some(name.to_owned());
            }
            let below = std::fs::read_dir(&group).into_iter().flatten().flatten();
            groups.extend(below.map(|e| e.path()).filter(|p| p.is_dir()));
        }
        // Without the unified groups there is nothing to look at.
        eprintln!("no control group with a process here");
        None
    }

    /// X-01: a unit read `failed` while its process waited in the kernel. The
    /// group of another process stands for that of such a unit.
    #[test]
    fn a_unit_has_not_ended_while_a_process_is_left() {
        use super::super::bus::tests::unit;
        let Some(group) = a_group_with_a_process() else {
            return;
        };
        let failed = |group: &str| {
            unit(&[
                ("ActiveState", "failed".into()),
                ("ControlGroup", group.to_owned().into()),
                ("ActiveEnterTimestamp", 5_000_000_u64.into()),
            ])
        };
        let since = Timestamp::from_millis(5000);
        assert_eq!(status_of(&failed(&group)), ObjectStatus::Running { since });
        assert!(!ended(&failed(&group)));
        for empty in ["", "/no-such.slice/a.service"] {
            assert!(ended(&failed(empty)));
            let status = status_of(&failed(empty));
            assert!(matches!(status, ObjectStatus::Exited { .. }));
        }
    }

    #[test]
    fn the_group_of_a_unit_is_never_the_whole_host() {
        use super::super::bus::tests::unit;
        for text in ["", "/", "x"] {
            assert_eq!(group_of(&unit(&[("ControlGroup", text.into())])), None);
        }
        assert!(group_of(&unit(&[("ControlGroup", "/a.slice/b".into())])).is_some());
    }
}
