//! The canary: a session of a test account on which the helper tries what
//! another account must not be able to do (HOST-05).
//!
//! The helper becomes neither account. What an account does outside the
//! canary runs in a short unit of its own, which starts this program again
//! with [`QUERY`]; its exit status is the answer.

use super::bus::{Phase, Refusal};
use super::containers::{ContainerSpec, Engine, Root};
use super::host::{Host, Query, RUN_ROOT, blocking, clear_aside, group_of, processes, set_aside};
use super::remove::open_from_parent;
use super::{UnitSpec, evidence};
use crate::files;
use openseat_studio_types::agent::{
    BootstrapFile, CANARY_TOKEN, CanaryAttempt, CanaryMemory, CanaryReport,
};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::Handle;
use openseat_studio_types::helper::{
    Attempt, AttemptOutcome, Attempted, Attempts, HostFacts, Probe,
};
use openseat_studio_types::id::{RequestId, SessionId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{
    BackendKind, Labels, LogQuery, NetworkRule, ObjectRef, ProbeReason, StartMark,
};
use openseat_studio_types::names;
use rustix::fs::{FileType, OFlags};
use std::collections::BTreeSet;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The empty root of a canary in a container, in its scratch directory.
const ROOT: &str = "root";
/// The first argument of the program as a query.
pub const QUERY: &str = "canary-query";
/// The exit status of a query that got through.
const DONE: u8 = 0;
/// The exit status of one that the kernel refused.
const DENIED: u8 = 10;
/// The exit status of one that ended in another way, and shows nothing.
const UNCLEAR: u8 = 11;

const REPORT_WAIT: Duration = Duration::from_secs(40);
const QUERY_WAIT: Duration = Duration::from_secs(10);
const MAX_REPORT: u64 = 64 * 1024;
const STOP_GRACE: Duration = Duration::from_secs(5);
/// The time that is kept for the removal of everything.
const CLEAN_UP: Duration = Duration::from_secs(12);
const POLL: Duration = Duration::from_millis(100);

/// Runs as a query, where the arguments say so.
pub fn query(arguments: &[String]) -> Option<ExitCode> {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let [QUERY, action, rest @ ..] = arguments.as_slice() else {
        return None;
    };
    let pid = |text: &str| text.parse().ok().and_then(rustix::process::Pid::from_raw);
    let tried: std::io::Result<()> = match (*action, rest) {
        ("read", [path]) => std::fs::File::open(path).map(drop),
        ("connect", [path]) => std::os::unix::net::UnixStream::connect(path).map(drop),
        ("signal", [text]) => match pid(text) {
            Some(pid) => rustix::process::test_kill_process(pid).map_err(Into::into),
            None => Err(ErrorKind::InvalidInput.into()),
        },
        // The kernel asks here what it asks at an attach with ptrace.
        ("trace", [pid]) => std::fs::File::open(format!("/proc/{pid}/mem")).map(drop),
        ("hold", []) => loop {
            std::thread::park();
        },
        _ => Err(ErrorKind::InvalidInput.into()),
    };
    Some(ExitCode::from(match tried {
        Ok(()) => DONE,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => DENIED,
        Err(_) => UNCLEAR,
    }))
}

/// What was seen of one attempt: held off, or why not.
type Seen = std::result::Result<String, String>;

/// Where a canary runs. It takes the way of a session of the same backend.
pub(crate) enum Place {
    /// A unit of the host.
    Units(Arc<Host>),
    /// A container.
    Containers(Arc<Engine>),
}

impl Place {
    fn host(&self) -> &Host {
        match self {
            Self::Units(host) => host,
            Self::Containers(engine) => &engine.host,
        }
    }

    const fn kind(&self) -> BackendKind {
        match self {
            Self::Units(_) => BackendKind::Systemd,
            Self::Containers(_) => BackendKind::Container,
        }
    }

    async fn facts(&self) -> Result<HostFacts> {
        match self {
            Self::Units(host) => host.facts().await,
            Self::Containers(engine) => engine.facts().await,
        }
    }

    async fn start(&self, spec: &UnitSpec, limit: Instant) -> Result<ObjectRef> {
        match self {
            Self::Units(host) => host.start(spec, limit).await,
            Self::Containers(engine) => engine.start(spec, limit).await,
        }
    }

    async fn stop(&self, object: &ObjectRef, limit: Instant) -> Result<()> {
        match self {
            Self::Units(host) => host.stop(object, STOP_GRACE, limit).await,
            Self::Containers(engine) => engine.stop(object, STOP_GRACE, limit).await,
        }
        .map(drop)
    }

    async fn delete(&self, object: &ObjectRef, limit: Instant) -> Result<()> {
        match self {
            Self::Units(host) => host.delete(object, limit).await,
            Self::Containers(engine) => engine.delete(object, limit).await,
        }
        .map(drop)
    }

    /// Writes to the log what became of a canary in a container, and its last
    /// words: they go with it.
    async fn tell(&self, object: &ObjectRef) {
        let Self::Containers(engine) = self else {
            return;
        };
        let status = engine.status(object).await;
        let query = LogQuery {
            since: None,
            tail: Some(20),
            follow: false,
        };
        let words: Vec<String> = match engine.logs(object, &query, None).await {
            Ok(page) => page.lines.iter().map(|l| l.text.clone()).collect(),
            Err(e) => vec![e.message],
        };
        tracing::warn!(?status, ?words, "the canary could not be looked at");
    }

    /// The control group of the canary and a process in it.
    async fn group(&self, object: &ObjectRef) -> Result<Option<(PathBuf, Option<u32>)>> {
        let failed = |e: Refusal| e.into_error(ErrorCode::LauncherStartFailed);
        match self {
            Self::Units(host) => {
                let unit = host.incarnation(object).await.map_err(failed)?;
                Ok(unit.map(|u| (group_of(&u).unwrap_or_default(), u.main_pid())))
            }
            Self::Containers(engine) => {
                let group = engine.group(object).await.map_err(failed)?;
                Ok(group.map(|group| {
                    let first = processes(&group).first().copied();
                    (group, first)
                }))
            }
        }
    }
}

/// The parts of a canary that have to go again.
struct Canary<'a> {
    place: &'a Place,
    request: RequestId,
    queries: u32,
    a: &'a PosixIdentity,
    b: &'a PosixIdentity,
    spec: UnitSpec,
    scratch: [PathBuf; 2],
}

pub(crate) async fn attempt(
    place: &Place,
    probe: &Probe,
    a: &PosixIdentity,
    b: &PosixIdentity,
    deadline: Instant,
) -> Result<Attempts> {
    a.check()?;
    b.check()?;
    if a.uid == b.uid {
        return Err(Error::new(
            ErrorCode::ConfigBadValue,
            "The two canary accounts are the same account.",
        ));
    }
    let limit = deadline.checked_sub(CLEAN_UP).unwrap_or(deadline);
    let facts = place.facts().await?;
    let (handle, other) = (Handle::random()?, Handle::random()?);
    let scratch = [&handle, &other].map(|h| Path::new(names::CANARY_ROOT).join(h.as_str()));
    let object = handle.object_name(1);
    let session_id = SessionId::new();
    let mut identity = a.clone();
    identity.home.clone_from(&scratch[0]);
    let spec = UnitSpec {
        backend: probe.backend.clone(),
        runtime_dir: names::session_runtime_dir(&object),
        object,
        identity,
        resources: probe.profile,
        labels: Labels {
            installation_id: probe.installation_id,
            session_id,
            generation: 1,
        },
        network: probe.network,
        start_mark: StartMark::random()?,
        container: match place {
            Place::Units(_) => None,
            Place::Containers(_) => Some(ContainerSpec {
                root: Root::Empty(scratch[0].join(ROOT)),
                ids: None,
            }),
        },
    };
    // No secret at all: it grants nothing and matches no stored one.
    let launch_token = serde_json::from_value(CANARY_TOKEN.into())
        .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
    let material = BootstrapFile {
        launch_token,
        session_id,
        generation: 1,
        handle,
        trust_anchor: String::new(),
        url: None,
        // Named as for a session; a canary dials nobody.
        unix_socket: Some("/run/openseat-studio/agent/agent.sock".into()),
        // Swap is off for a session with a memory limit.
        canary_memory_bytes: probe.profile.memory.map(|m| m.get().saturating_mul(2)),
    };
    let mut canary = Canary {
        place,
        request: RequestId::new(),
        queries: 0,
        a,
        b,
        spec,
        scratch,
    };
    let made = canary.make(material, limit).await;
    let seen = match &made {
        Ok(object) => {
            let seen = canary.observe(object, limit).await;
            if seen.is_err() {
                place.tell(object).await;
            }
            seen
        }
        Err(_) => Ok(Vec::new()),
    };
    let removed = canary.remove(made.as_ref().ok(), deadline).await;
    made?;
    let seen = seen?;
    removed?;
    let attempts: Vec<Attempted> = probe
        .attempts
        .iter()
        .map(|attempt| judged(*attempt, &seen))
        .collect();
    evidence::keep(&probe.backend, place.kind(), &attempts, &facts).await?;
    Ok(Attempts { attempts })
}

fn judged(attempt: Attempt, seen: &[(Attempt, Seen)]) -> Attempted {
    let found = seen.iter().find(|(a, _)| *a == attempt).map(|(_, s)| s);
    let (outcome, detail, reason) = match found {
        Some(Ok(detail)) => (AttemptOutcome::Passed, detail.clone(), None),
        Some(Err(detail)) => (AttemptOutcome::Failed, detail.clone(), None),
        None => (
            AttemptOutcome::NotMade,
            match attempt {
                Attempt::Egress | Attempt::PrivateListenerAttempt => {
                    "only a canary without outbound network has a network of its own to judge"
                }
                _ => "the unit has no dependency on the units of the Studio; no attempt is made",
            }
            .to_owned(),
            Some(ProbeReason::NotApplicable),
        ),
    };
    Attempted {
        attempt,
        outcome,
        detail,
        reason,
    }
}

impl Canary<'_> {
    async fn make(&self, material: BootstrapFile, limit: Instant) -> Result<ObjectRef> {
        let [mine, theirs] = self.scratch.clone();
        let (a, b, dir) = (
            self.a.clone(),
            self.b.clone(),
            self.spec.runtime_dir.clone(),
        );
        let contained = self.spec.container.is_some();
        blocking(move || {
            files::make_runtime_dir(&mine, &a)?;
            files::make_runtime_dir(&theirs, &b)?;
            files::make_runtime_dir(&dir, &a)?;
            if contained {
                files::make_inner_dir(&mine, ROOT, &a)?;
                files::make_inner_dir(&dir, names::XDG_DIR, &a)?;
            }
            files::place_bootstrap(&dir, &a, &material).map(drop)
        })
        .await?;
        self.place.start(&self.spec, limit).await
    }

    async fn remove(&self, object: Option<&ObjectRef>, deadline: Instant) -> Result<()> {
        let gone = match object {
            Some(object) => self.place.delete(object, deadline).await,
            None => Ok(()),
        };
        for n in 0..self.queries {
            // One that is still there waits for nobody any more.
            self.place
                .host()
                .discard(&self.query_name(n), deadline)
                .await;
        }
        // A directory in use by a unit that did not go stays with it.
        gone?;
        let mut dirs = self.scratch.to_vec();
        dirs.push(self.spec.runtime_dir.clone());
        blocking(move || dirs.iter().try_for_each(|d| set_aside(d))).await?;
        clear_aside(RUN_ROOT.into(), &self.place.host().removing).await;
        Ok(())
    }

    fn query_name(&self, n: u32) -> String {
        format!("openseat-studio-q-{}-{n}.service", self.request)
    }

    async fn ask(&mut self, who: &PosixIdentity, action: &[&str]) -> Result<String> {
        let program = std::env::current_exe().map_err(|e| {
            tracing::error!(error = %e, "the program of a query is not known");
            Error::of(ErrorCode::InternalUnexpected)
        })?;
        let name = self.query_name(self.queries);
        self.queries += 1;
        let mut argv = vec![program.to_string_lossy().into_owned(), QUERY.to_owned()];
        argv.extend(action.iter().map(|s| (*s).to_owned()));
        let query = Query {
            name: name.clone(),
            who,
            argv,
        };
        let properties = query.properties(Duration::from_secs(90));
        let started = self.place.host().bus.start(&name, &properties).await;
        started.map_err(|e| e.into_error(ErrorCode::LauncherStartFailed))?;
        Ok(name)
    }

    /// Whether the kernel refused what an account tried.
    async fn denied(&mut self, who: &PosixIdentity, action: &[&str]) -> Result<Seen> {
        let name = self.ask(who, action).await?;
        let limit = Instant::now() + QUERY_WAIT;
        let what = format!("{} by the account {}", action[0], who.name);
        loop {
            let unit = self.place.host().executed(&name, limit).await?;
            if unit.phase() == Phase::Ended {
                let (code, _) = unit.ended();
                return Ok(match code {
                    Some(c) if c == i32::from(DENIED) => Ok(format!("{what} was denied")),
                    Some(0) => Err(format!("{what} got through")),
                    _ => Err(format!("{what} ended without an answer")),
                });
            }
            if Instant::now() >= limit {
                return Ok(Err(format!("{what} did not end")));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn observe(
        &mut self,
        object: &ObjectRef,
        limit: Instant,
    ) -> Result<Vec<(Attempt, Seen)>> {
        let (a, b) = (self.a.clone(), self.b.clone());
        let mut seen = Vec::new();
        let report = self.report(limit).await;
        let alone = self.spec.network == NetworkRule::DenyAll;
        let judged = self.judge_report(report.as_ref()).into_iter();
        seen.extend(judged.filter(|(a, _)| alone || *a != Attempt::Egress));

        let dir = self.spec.runtime_dir.clone();
        let text = |path: PathBuf| path.to_string_lossy().into_owned();
        let bootstrap = text(dir.join(names::BOOTSTRAP_FILE));
        let socket = text(dir.join(names::PRODUCT_SOCKET));
        let [mine, theirs] = self.scratch.clone().map(text);

        let read = self.denied(&b, &["read", &bootstrap]).await?;
        seen.push((Attempt::BootstrapPrivate, read));
        let there = self.denied(&a, &["read", &theirs]).await?;
        let back = self.denied(&b, &["read", &mine]).await?;
        seen.push((Attempt::FsIsolationAttempt, both(there, back)));

        let holder = self.ask(&b, &["hold"]).await?;
        let running = self.place.host().executed(&holder, limit).await?;
        let pid = running.main_pid().map(|p| p.to_string());
        let peer = match pid {
            Some(pid) => both(
                self.denied(&a, &["signal", &pid]).await?,
                self.denied(&a, &["trace", &pid]).await?,
            ),
            None => Err("the process of the other account did not run".to_owned()),
        };
        seen.push((Attempt::PeerIsolationAttempt, peer));

        let agent = self.unit(object).await?;
        let connect = self.denied(&b, &["connect", &socket]).await?;
        let of_the_canary = || listeners(&dir.join(names::PRODUCT_SOCKET), agent.1);
        seen.extend(
            private_listener(connect, alone, of_the_canary)
                .map(|seen| (Attempt::PrivateListenerAttempt, seen)),
        );

        // Last, because it ends the canary.
        let before = processes(&agent.0).len();
        let stopped = self.place.stop(object, limit).await;
        let cleaned = match stopped {
            _ if before < 3 => Err("the canary had no children to end".to_owned()),
            Err(e) => Err(e.message),
            Ok(_) => Ok(format!("a stop ended all {before} processes")),
        };
        seen.push((Attempt::StopEndsAll, cleaned));
        Ok(seen)
    }

    /// The control group and the main process of the canary.
    async fn unit(&self, object: &ObjectRef) -> Result<(PathBuf, Option<u32>)> {
        self.place.group(object).await?.ok_or_else(|| {
            Error::new(
                ErrorCode::LauncherStartFailed,
                "The canary ended by itself.",
            )
        })
    }

    /// Waits for what the canary writes about itself.
    async fn report(&self, limit: Instant) -> Option<CanaryReport> {
        let limit = limit.min(Instant::now() + REPORT_WAIT);
        let path = self.spec.runtime_dir.join(names::CANARY_FILE);
        let uid = self.a.uid;
        while Instant::now() < limit {
            let path = path.clone();
            let read = blocking(move || Ok(read_report(&path, uid))).await;
            if let Ok(Some(report)) = read {
                return Some(report);
            }
            tokio::time::sleep(POLL).await;
        }
        None
    }

    /// A container has the ids of the person and no other group, and a
    /// runtime directory of its own.
    fn same_account(&self, report: &CanaryReport) -> Seen {
        if self.spec.container.is_none() {
            return same_account(report, self.a, &names::user_runtime_dir(self.a.uid));
        }
        let alone = PosixIdentity {
            groups: Vec::new(),
            ..self.a.clone()
        };
        same_account(report, &alone, &self.spec.runtime_dir.join(names::XDG_DIR))
    }

    fn judge_report(&self, report: Option<&CanaryReport>) -> [(Attempt, Seen); 3] {
        let none = || Err("the canary left no report".to_owned());
        [
            (
                Attempt::DistinctIdentityAttempt,
                report.map_or_else(none, |r| self.same_account(r)),
            ),
            (
                Attempt::ResourceLimitsAttempt,
                report.map_or_else(none, |r| match r.memory {
                    CanaryMemory::Killed => {
                        Ok("a process over the memory limit was killed".to_owned())
                    }
                    CanaryMemory::Held => Ok("a process was held at the memory limit".to_owned()),
                    CanaryMemory::Exceeded => {
                        Err("a process took twice the memory limit".to_owned())
                    }
                }),
            ),
            (
                Attempt::Egress,
                report.map_or_else(none, |r| match (r.connect, r.resolve) {
                    (CanaryAttempt::Failed, CanaryAttempt::Failed) => {
                        Ok("no address was reached and no name resolved".to_owned())
                    }
                    _ => Err("a session with no outbound network reached it".to_owned()),
                }),
            ),
        ]
    }
}

/// Whether the listener of the canary is private. In the network of the host
/// the listeners of the canary cannot be told from those of others, so there
/// only what is wrong is an answer.
fn private_listener(connect: Seen, alone: bool, listeners: impl FnOnce() -> Seen) -> Option<Seen> {
    match connect {
        Err(why) => Some(Err(why)),
        Ok(_) if !alone => None,
        Ok(denied) => Some(both(Ok(denied), listeners())),
    }
}

fn both(one: Seen, two: Seen) -> Seen {
    match (one, two) {
        (Ok(one), Ok(two)) => Ok(format!("{one}; {two}")),
        (Err(why), _) | (_, Err(why)) => Err(why),
    }
}

fn same_account(report: &CanaryReport, who: &PosixIdentity, runtime: &Path) -> Seen {
    // The kernel lists the primary group among the others or does not.
    let all = |groups: &[u32], gid| groups.iter().copied().chain([gid]).collect::<BTreeSet<_>>();
    if (report.uid, report.gid) != (who.uid, who.gid) {
        Err(format!(
            "the canary ran as {}:{} and not as {}:{}",
            report.uid, report.gid, who.uid, who.gid
        ))
    } else if all(&report.groups, report.gid) != all(&who.groups, who.gid) {
        Err("the canary ran with other groups than the account has".to_owned())
    } else if report.xdg_runtime_dir.as_deref().map(Path::new) != Some(runtime) {
        Err("the canary had another runtime directory than its account".to_owned())
    } else {
        Ok(format!(
            "the canary ran as {}:{} with its groups",
            who.uid, who.gid
        ))
    }
}

/// Reads the report as something that a person wrote: no link is followed,
/// and only a plain file of the account and of a bounded size counts.
fn read_report(path: &Path, uid: u32) -> Option<CanaryReport> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = open_from_parent(path, flags).ok()?;
    let stat = rustix::fs::fstat(&file).ok()?;
    let plain = FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_uid == uid
        && u64::try_from(stat.st_size).is_ok_and(|n| n <= MAX_REPORT);
    let mut text = Vec::new();
    std::fs::File::from(file)
        .take(MAX_REPORT)
        .read_to_end(&mut text)
        .ok()?;
    plain.then(|| serde_json::from_slice(&text).ok())?
}

/// Whether the network namespace of the canary, which is its own, has no
/// listener that others could reach.
fn listeners(socket: &Path, pid: Option<u32>) -> Seen {
    let read = |file: &str| {
        let pid = pid.ok_or("the canary ended")?;
        std::fs::read_to_string(format!("/proc/{pid}/net/{file}"))
            .map_err(|_| "the listeners of the canary cannot be read")
    };
    // The column `st` of a listening socket is 0A.
    let listens = |text: &str| {
        text.lines()
            .skip(1)
            .any(|l| l.split_whitespace().nth(3) == Some("0A"))
    };
    if listens(&read("tcp")?) || listens(&read("tcp6")?) {
        return Err("the canary has a TCP listener".to_owned());
    }
    let unix = read("unix")?;
    let paths: Vec<&str> = unix
        .lines()
        .filter_map(|l| l.split_whitespace().nth(7))
        .collect();
    if paths.iter().any(|p| p.starts_with('@')) {
        Err("the canary has an abstract socket".to_owned())
    } else if paths.iter().any(|p| Path::new(p) == socket) {
        Ok("the canary listens on its private socket alone".to_owned())
    } else {
        Err("the canary does not listen on its socket".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::super::template::tests::spec;
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn report(who: &PosixIdentity) -> CanaryReport {
        CanaryReport {
            uid: who.uid,
            gid: who.gid,
            groups: who.groups.clone(),
            xdg_runtime_dir: Some(format!("/run/openseat-studio/user-{}", who.uid)),
            connect: CanaryAttempt::Failed,
            resolve: CanaryAttempt::Failed,
            memory: CanaryMemory::Killed,
        }
    }

    /// The listeners of the host are no fault of the canary, and no proof.
    #[test]
    fn a_canary_in_the_network_of_the_host_is_not_judged_by_it() {
        let (good, bad) = (|| Ok("yes".to_owned()), || Err("no".to_owned()));
        assert_eq!(private_listener(good(), false, bad), None);
        assert_eq!(private_listener(good(), false, good), None);
        assert_eq!(private_listener(bad(), false, good), Some(bad()));
        assert_eq!(private_listener(good(), true, bad), Some(bad()));
        assert_eq!(private_listener(bad(), true, good), Some(bad()));
        assert_eq!(
            private_listener(good(), true, good),
            Some(Ok("yes; yes".to_owned()))
        );
        for attempt in [Attempt::PrivateListenerAttempt, Attempt::Egress] {
            let none = judged(attempt, &[]);
            assert_eq!(none.outcome, AttemptOutcome::NotMade);
            assert!(none.detail.contains("network"), "{}", none.detail);
        }
    }

    #[test]
    fn a_canary_with_one_wrong_id_is_not_the_account() {
        let who = spec().identity;
        let runtime = names::user_runtime_dir(who.uid);
        assert!(same_account(&report(&who), &who, &runtime).is_ok());
        for spoil in [
            |r: &mut CanaryReport| r.uid = 0,
            |r: &mut CanaryReport| r.gid = 0,
            |r: &mut CanaryReport| r.groups.push(0),
            |r: &mut CanaryReport| r.groups.clear(),
            |r: &mut CanaryReport| r.xdg_runtime_dir = None,
        ] {
            let mut wrong = report(&who);
            spoil(&mut wrong);
            assert!(same_account(&wrong, &who, &runtime).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn a_report_is_read_from_a_plain_file_of_the_account_alone() {
        let root = std::env::temp_dir().join(format!("studio-report-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let uid = std::fs::metadata(&root).unwrap().uid();
        let file = root.join("canary.json");
        assert!(read_report(&file, uid).is_none());
        std::fs::write(
            &file,
            serde_json::to_vec(&report(&spec().identity)).unwrap(),
        )
        .unwrap();
        assert!(read_report(&file, uid).is_some());
        assert!(read_report(&file, uid + 1).is_none());
        let link = root.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read_report(&link, uid).is_none());
        std::fs::write(&file, vec![b' '; 64 * 1024 + 1]).unwrap();
        assert!(read_report(&file, uid).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_attempt_counts_only_when_every_part_was_held_off() {
        let good = || Ok("x".to_owned());
        let bad = || Err("y".to_owned());
        assert!(both(good(), good()).is_ok());
        assert_eq!(both(good(), bad()), bad());
        assert_eq!(both(bad(), good()), bad());
        let seen = vec![(Attempt::Egress, bad())];
        assert_eq!(
            judged(Attempt::Egress, &seen).outcome,
            AttemptOutcome::Failed
        );
        let none = judged(Attempt::SurvivesRestart, &seen);
        assert_eq!(none.outcome, AttemptOutcome::NotMade);
        assert_eq!(none.reason, Some(ProbeReason::NotApplicable));
    }

    #[test]
    fn a_query_tells_a_refusal_from_a_failure() {
        let ask = |words: &[&str]| {
            let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
            query(&words).map(|code| format!("{code:?}"))
        };
        let code = |n: u8| Some(format!("{:?}", ExitCode::from(n)));
        assert_eq!(ask(&["serve"]), None);
        assert_eq!(ask(&[QUERY, "read", "/dev/null"]), code(DONE));
        assert_eq!(ask(&[QUERY, "read", "/no/such/file"]), code(UNCLEAR));
        assert_eq!(ask(&[QUERY, "signal", "0"]), code(UNCLEAR));
        assert_eq!(ask(&[QUERY, "dance"]), code(UNCLEAR));
        let own = std::process::id().to_string();
        assert_eq!(ask(&[QUERY, "signal", &own]), code(DONE));
    }
}
