//! Session units on a real systemd. They need root, systemd 255.4 or later
//! as the service manager and a test account, and they put a program in the
//! place of the agent: `scripts/host-tests.sh` runs them.
//!
//! The program in the place of the agent reads what to do from its runtime
//! directory. The files are made here and not by the helper's file
//! operations, which have tests of their own.

use openseat_studio_helper::units::{Systemd, UnitSpec, Units};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::helper::{Resources, fact};
use openseat_studio_types::id::{InstallationId, SessionId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{
    Labels, ListedObject, LogQuery, NetworkRule, ObjectRef, ObjectStatus, StartMark,
};
use openseat_studio_types::names;
use openseat_studio_types::units::{Cpu, Size};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const AGENT: &str =
    "#!/bin/bash\n# stand-in of host_units.rs\n. \"$OPENSEAT_STUDIO_RUNTIME_DIR/act\"\n";

/// These tests start and kill units, mount and change accounts' directories.
/// So `--ignored` alone does not start them: whoever runs them says that the
/// machine may be changed.
fn asked_for() {
    let said = std::env::var("OPENSEAT_STUDIO_CHANGE_THIS_HOST");
    assert!(
        said.as_deref() == Ok("yes"),
        "refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one \
         that is thrown away."
    );
}

fn out(program: &str, arguments: &[&str]) -> String {
    let done = Command::new(program).args(arguments).output().unwrap();
    String::from_utf8(done.stdout).unwrap().trim().to_owned()
}

fn account() -> PosixIdentity {
    let name = std::env::var("OPENSEAT_STUDIO_TEST_ACCOUNT").unwrap_or("studio-test-1".into());
    let entry = out("getent", &["passwd", &name]);
    let parts: Vec<&str> = entry.split(':').collect();
    assert_eq!(parts.len(), 7, "there is no account {name}");
    let groups = out("id", &["-G", &name]);
    PosixIdentity {
        uid: parts[2].parse().unwrap(),
        gid: parts[3].parse().unwrap(),
        groups: groups.split(' ').map(|g| g.parse().unwrap()).collect(),
        home: parts[5].into(),
        shell: parts[6].into(),
        name,
    }
}

/// The directory of the account, which goes with its last session.
fn user_dir(identity: &PosixIdentity) -> PathBuf {
    let dir = names::user_runtime_dir(identity.uid);
    std::fs::create_dir_all(&dir).unwrap();
    own(&dir, identity, 0o700);
    dir
}

/// One launch of the stand-in. What is left of it goes with this value.
struct Case {
    units: Systemd,
    spec: UnitSpec,
}

fn own(path: &Path, owner: &PosixIdentity, mode: u32) {
    chown(path, Some(owner.uid), Some(owner.gid)).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Case {
    fn new(act: &str) -> Self {
        let agent = Path::new(names::AGENT_PROGRAM);
        match std::fs::read_to_string(agent) {
            Ok(text) if text == AGENT => {}
            Ok(_) => panic!("{} is not the stand-in", agent.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Tests run at the same time: it appears whole or not at all.
                std::fs::create_dir_all(agent.parent().unwrap()).unwrap();
                let new = agent.with_extension(SessionId::new().to_string());
                std::fs::write(&new, AGENT).unwrap();
                std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
                std::fs::rename(&new, agent).unwrap();
            }
            Err(e) => panic!("{e}"),
        }
        let identity = account();
        user_dir(&identity);
        let object = Handle::random().unwrap().object_name(1);
        let runtime_dir = names::session_runtime_dir(&object);
        std::fs::create_dir_all(&runtime_dir).unwrap();
        std::fs::write(runtime_dir.join("act"), act).unwrap();
        own(&runtime_dir, &identity, 0o700);
        let spec = UnitSpec {
            backend: "host".into(),
            identity,
            resources: Resources {
                cpu: Cpu::parse("0.5"),
                // Not a number of whole pages.
                memory: Some(Size::bytes((64 << 20) + 1001)),
                processes: Some(32),
            },
            labels: Labels {
                installation_id: InstallationId::new(),
                session_id: SessionId::new(),
                generation: 1,
            },
            network: NetworkRule::Default,
            runtime_dir,
            start_mark: StartMark::random().unwrap(),
            object,
            container: None,
        };
        Self {
            units: Systemd::default(),
            spec,
        }
    }

    async fn start(&self) -> ObjectRef {
        let started = self.units.start(self.spec.clone(), soon()).await;
        started.expect("the unit starts")
    }

    fn unit(&self) -> String {
        names::session_unit(&self.spec.object)
    }

    /// As systemd itself tells it, past the code under test.
    fn show(&self, property: &str) -> String {
        out("systemctl", &["show", "-P", property, &self.unit()])
    }

    fn group(&self) -> PathBuf {
        PathBuf::from(format!("/sys/fs/cgroup{}", self.show("ControlGroup")))
    }

    fn processes(&self) -> Vec<u32> {
        let text = std::fs::read_to_string(self.group().join("cgroup.procs")).unwrap_or_default();
        text.lines().map(|l| l.parse().unwrap()).collect()
    }

    /// What the stand-in wrote, once it is there.
    async fn written(&self, name: &str) -> String {
        let path = self.spec.runtime_dir.join(name);
        until("the stand-in writes", || path.exists()).await;
        std::fs::read_to_string(path).unwrap()
    }

    async fn listed(&self, backend: &str) -> Vec<ListedObject> {
        let installation = self.spec.labels.installation_id;
        let listing = self.units.list(backend.into(), installation).await.unwrap();
        assert!(listing.complete);
        listing.objects
    }

    async fn status(&self, object: &ObjectRef) -> ObjectStatus {
        self.units.status(object.clone()).await.unwrap()
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let unit = self.unit();
        out("systemctl", &["kill", "-s", "KILL", &unit]);
        out("systemctl", &["stop", &unit]);
        out("systemctl", &["reset-failed", &unit]);
        let _ = std::fs::remove_dir_all(&self.spec.runtime_dir);
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(40)
}

async fn until(what: &str, holds: impl FnMut() -> bool) {
    // Long, for a host that has other work. Nothing here measures speed.
    until_for(Duration::from_secs(90), what, holds).await;
}

async fn until_for(time: Duration, what: &str, mut holds: impl FnMut() -> bool) {
    let end = Instant::now() + time;
    while !holds() {
        assert!(Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn alive(pid: &str) -> bool {
    Path::new("/proc").join(pid.trim()).exists()
}

/// The stand-in tells its processes and ignores the request to end.
const STUBBORN: &str = "\
    trap '' TERM HUP INT\n\
    cd \"$OPENSEAT_STUDIO_RUNTIME_DIR\"\n\
    setsid bash -c 'trap \"\" TERM HUP INT; (sleep 1000 & echo $! > child.new; mv child.new child); while :; do sleep 1; done' &\n\
    while :; do sleep 1; done\n";

/// AT-LNCH-03-1, L04, L14: the unit runs as the account, with its
/// groups and nothing else, and a second start gives the same incarnation.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn at_lnch_03_1_a_session_runs_as_the_account() {
    asked_for();
    let case = Case::new(
        "cat /proc/self/status > \"$OPENSEAT_STUDIO_RUNTIME_DIR/status.new\"\n\
         env > \"$OPENSEAT_STUDIO_RUNTIME_DIR/env\"\n\
         mv \"$OPENSEAT_STUDIO_RUNTIME_DIR/status.new\" \"$OPENSEAT_STUDIO_RUNTIME_DIR/status\"\n\
         exec sleep 1000\n",
    );
    let who = &case.spec.identity;
    assert_eq!(case.units.find(&case.spec).await.unwrap(), None);
    let object = case.start().await;
    let status = case.written("status").await;
    let line = |name: &str| -> Vec<u64> {
        let line = status.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.split_whitespace()
            .map(|n| u64::from_str_radix(n, if name.starts_with("Cap") { 16 } else { 10 }).unwrap())
            .collect()
    };
    assert_eq!(line("Uid:"), [u64::from(who.uid); 4]);
    assert_eq!(line("Gid:"), [u64::from(who.gid); 4]);
    let mut groups = line("Groups:");
    let mut wanted: Vec<u64> = who.groups.iter().copied().map(u64::from).collect();
    groups.sort_unstable();
    wanted.sort_unstable();
    assert_eq!(groups, wanted);
    for set in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        assert_eq!(line(set), [0], "{set}");
    }
    let env = case.written("env").await;
    let user_dir = names::user_runtime_dir(who.uid);
    for wanted in [
        format!("HOME={}", who.home.display()),
        format!("OPENSEAT_STUDIO_HOME={}", who.home.display()),
        format!("USER={}", who.name),
        format!("XDG_RUNTIME_DIR={}", user_dir.display()),
    ] {
        assert!(env.lines().any(|l| l == wanted), "{wanted}");
    }
    // A dash in the name of a slice makes a level.
    let group = format!("/openseat.slice/openseat-studio.slice/{}", case.unit());
    assert_eq!(case.show("ControlGroup"), group);
    // The same launch again, by the same helper and by a new one.
    assert_eq!(case.start().await, object);
    let mut again = Case {
        units: Systemd::default(),
        spec: case.spec.clone(),
    };
    assert_eq!(again.start().await, object);
    assert!(matches!(
        again.status(&object).await,
        ObjectStatus::Running { .. }
    ));
    again.spec.object = Handle::random().unwrap().object_name(1);
}

/// L04: an object of another launch is a conflict and stays.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn l04_an_object_of_another_start_or_session_is_a_conflict() {
    asked_for();
    let case = Case::new("exec sleep 1000\n");
    let object = case.start().await;
    let processes = case.processes();
    let mut later = case.spec.clone();
    later.start_mark = StartMark::random().unwrap();
    let mut other = case.spec.clone();
    other.labels.session_id = SessionId::new();
    let mut elsewhere = case.spec.clone();
    elsewhere.backend = "other".into();
    for spec in [later, other, elsewhere] {
        for error in [
            case.units.find(&spec).await.unwrap_err(),
            case.units.start(spec, soon()).await.unwrap_err(),
        ] {
            assert_eq!(error.code, ErrorCode::LauncherObjectConflict);
        }
    }
    assert_eq!(case.processes(), processes);
    assert!(matches!(
        case.status(&object).await,
        ObjectStatus::Running { .. }
    ));
}

/// A start that fails names its step and leaves nothing.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn a_failed_start_leaves_no_unit() {
    asked_for();
    let mut case = Case::new("exec sleep 1000\n");
    case.spec.identity.home = "/nonexistent".into();
    let error = case
        .units
        .start(case.spec.clone(), soon())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    assert!(error.message.contains("did not start"), "{}", error.message);
    assert_eq!(case.show("LoadState"), "not-found");
    // The time is over before the program can run.
    user_dir(&case.spec.identity);
    case.spec.identity.home = account().home;
    let late = Instant::now() + Duration::from_secs(1);
    let error = case.units.start(case.spec.clone(), late).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    assert_eq!(case.show("LoadState"), "not-found");
}

/// L24: a caller that goes away leaves a whole unit or none.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn l24_a_start_that_nobody_waits_for_is_seen_through() {
    asked_for();
    let case = Case::new("exec sleep 1000\n");
    let start = case.units.start(case.spec.clone(), soon());
    let _ = tokio::time::timeout(Duration::from_millis(5), start).await;
    until("the unit runs", || case.show("ActiveState") == "active").await;
    let found = case.units.find(&case.spec).await.unwrap().unwrap();
    assert_eq!(case.start().await, found);
}

/// AT-LNCH-03-5, L06: a stop ends processes that ignore it, those in a
/// session of their own too, and only of the incarnation that was meant.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn at_lnch_03_5_a_stop_ends_every_process() {
    asked_for();
    let case = Case::new(STUBBORN);
    let object = case.start().await;
    let child = case.written("child").await;
    assert!(alive(&child));
    let other = ObjectRef {
        nonce: "0".repeat(32),
        ..object.clone()
    };
    let grace = Duration::from_secs(2);
    case.units.stop(other.clone(), grace, soon()).await.unwrap();
    case.units.delete(other, soon()).await.unwrap();
    assert!(alive(&child), "another incarnation was meant");
    let group = case.group();
    let begun = Instant::now();
    let ended = case
        .units
        .stop(object.clone(), grace, soon())
        .await
        .unwrap();
    let took = begun.elapsed();
    assert!(
        took >= grace && took < Duration::from_secs(10),
        "it took {took:?}"
    );
    assert_eq!((ended.code, ended.signal), (None, Some(9)));
    assert!(!alive(&child));
    assert!(
        !group.exists()
            || std::fs::read_to_string(group.join("cgroup.procs"))
                .unwrap()
                .is_empty()
    );
    case.units
        .stop(object.clone(), grace, soon())
        .await
        .unwrap();
    case.units.delete(object.clone(), soon()).await.unwrap();
    case.units.delete(object.clone(), soon()).await.unwrap();
    assert_eq!(case.status(&object).await, ObjectStatus::Absent);
    assert_eq!(case.show("LoadState"), "not-found");
}

/// L05, L11, L20: the listing names what runs and what ended, with its end,
/// until the delete; what is not ours is counted.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn l11_the_listing_has_units_that_ended() {
    asked_for();
    let mut case = Case::new("echo to be read; echo and this >&2; exit 7\n");
    let object = case.start().await;
    until("the unit ends", || case.show("SubState") == "failed").await;
    let listed = case.listed("host").await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].reference, object);
    assert_eq!(listed[0].session_id, case.spec.labels.session_id);
    assert_eq!(listed[0].start_mark.as_ref(), Some(&case.spec.start_mark));
    assert!(listed[0].created_at.is_some());
    let ObjectStatus::Exited { code, signal, .. } = listed[0].status else {
        panic!("{:?}", listed[0].status)
    };
    assert_eq!((code, signal), (Some(7), None));
    assert!(case.listed("other").await.is_empty());
    // Its output is there after its end, once and in order.
    let query = LogQuery {
        since: None,
        tail: None,
        follow: false,
    };
    let first = case.units.logs(object.clone(), query, None).await.unwrap();
    let mut text: Vec<&str> = first.lines.iter().map(|l| l.text.as_str()).collect();
    // The service manager writes about the unit too.
    assert!(text.iter().any(|l| l.contains("status=7")), "{text:?}");
    text.retain(|l| !l.contains(&case.unit()));
    text.sort_unstable();
    assert_eq!(text, ["and this", "to be read"]);
    let rest = case.units.logs(object.clone(), query, first.cursor).await;
    assert!(rest.unwrap().lines.is_empty());
    let installation =
        std::mem::replace(&mut case.spec.labels.installation_id, InstallationId::new());
    let foreign = case
        .units
        .list("host".into(), case.spec.labels.installation_id)
        .await
        .unwrap();
    assert!(foreign.objects.is_empty() && foreign.foreign >= 1);
    case.spec.labels.installation_id = installation;
    case.units.delete(object, soon()).await.unwrap();
    assert!(case.listed("host").await.is_empty());
}

/// AT-LNCH-07-1, L18: systemd and the kernel hold the limits. What goes over
/// the limit of memory ends, and the agent stays.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn at_lnch_07_1_the_limits_are_those_of_the_kernel() {
    asked_for();
    let case = Case::new(&format!(
        // It grows bit by bit, as a program with a leak does. The score is the
        // one that the agent gives to what it starts. Without it the kernel
        // ended the main process too in one of five runs on Linux 7.0, so it
        // is done more than once. The leak is one process and no pipeline: the
        // memory of a killed process still counts for a moment, and what asks
        // for more beside it then takes the rest of the unit along, at last
        // the main process, whatever the scores are. `ulimit` ends it on a
        // host that does not hold the limit.
        "cd \"$OPENSEAT_STUDIO_RUNTIME_DIR\"\n\
         for i in 1 2 3 4 5; do (\n\
             echo {} > /proc/self/oom_score_adj\n\
             ulimit -v 400000\n\
             exec tail -n 1 /dev/zero > /dev/null\n\
         ); echo $? >> ended.new; done\n\
         mv ended.new ended\n\
         for i in $(seq 60); do sleep 1000 & done 2>/dev/null\n\
         while :; do :; done\n",
        names::PRODUCT_OOM_SCORE
    ));
    let object = case.start().await;
    let read = |file: &str| {
        let text = std::fs::read_to_string(case.group().join(file)).unwrap();
        text.trim().to_owned()
    };
    assert_eq!(read("memory.max"), (64 << 20).to_string(), "a whole page");
    assert_eq!(read("memory.swap.max"), "0");
    assert_eq!(read("pids.max"), "32");
    let cpu = read("cpu.max");
    let (quota, period) = cpu.split_once(' ').unwrap();
    let share = quota.parse::<f64>().unwrap() / period.parse::<f64>().unwrap();
    assert!((share - 0.5).abs() < 0.01, "{cpu}");
    assert_eq!(case.written("ended").await, "137\n".repeat(5));
    assert!(read("memory.peak").parse::<u64>().unwrap() <= 64 << 20);
    let events = read("memory.events");
    let kills = events.lines().find_map(|l| l.strip_prefix("oom_kill "));
    assert_ne!(kills, Some("0"));
    // The person reads the reason in the log of the session.
    let query = LogQuery {
        since: None,
        tail: None,
        follow: false,
    };
    let log = case.units.logs(object.clone(), query, None).await.unwrap();
    let mut lines = log.lines.iter().map(|l| &l.text);
    assert!(lines.any(|l| l.contains("killed by the OOM killer")));
    // The fork that is refused is counted, and the agent runs on.
    until("a process is refused", || {
        !read("pids.events").ends_with(" 0")
    })
    .await;
    assert!(case.processes().len() <= 32);
    until("the time is cut", || {
        let stat = read("cpu.stat");
        let cut = stat.lines().find_map(|l| l.strip_prefix("nr_throttled "));
        cut.is_some_and(|n| n != "0")
    })
    .await;
    assert!(matches!(
        case.status(&object).await,
        ObjectStatus::Running { .. }
    ));
}

/// A profile without limits starts, and the controllers are on all the same.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn a_session_without_limits_starts() {
    asked_for();
    let mut case = Case::new("exec sleep 1000\n");
    case.spec.resources = Resources {
        cpu: None,
        memory: None,
        processes: None,
    };
    case.start().await;
    let read = |file: &str| std::fs::read_to_string(case.group().join(file)).unwrap();
    assert!(read("cpu.max").starts_with("max "));
    assert_eq!(read("cpu.weight").trim(), "100");
    assert_eq!(read("memory.max").trim(), "max");
}

/// AT-LNCH-07-4, NT-LNCH-05a: without outbound network there is no way out,
/// and only then has a session a network of its own.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn at_lnch_07_4_deny_all_has_no_way_out() {
    asked_for();
    let act = "cd \"$OPENSEAT_STUDIO_RUNTIME_DIR\"\n\
               readlink /proc/self/ns/net > ns\n\
               (exec 3<>/dev/tcp/127.0.0.1/PORT) 2>/dev/null && echo open > port || echo closed > port\n\
               cat /proc/net/route > routes.new; mv routes.new routes\n\
               exec sleep 1000\n";
    // Somebody listens on the host, and only a session with its network
    // comes there.
    let host = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let act = act.replace("PORT", &host.local_addr().unwrap().port().to_string());
    let mut spaces = Vec::new();
    for (network, own) in [(NetworkRule::Default, false), (NetworkRule::DenyAll, true)] {
        let mut case = Case::new(&act);
        case.spec.network = network;
        case.start().await;
        let routes = case.written("routes").await;
        let port = case.written("port").await;
        assert_eq!(port.trim() == "closed", own);
        spaces.push(case.written("ns").await);
        assert_eq!(routes.lines().count() == 1, own, "{routes}");
    }
    assert_ne!(spaces[0], spaces[1]);
}

/// SYSD-07: what the evidence rests on can be read on this host.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn the_facts_of_the_host_are_there() {
    asked_for();
    let facts = Systemd::default().facts().await.unwrap().facts;
    let version = facts[fact::SYSTEMD_VERSION].as_str().unwrap();
    assert!(fact::is_supported_systemd(version), "{version}");
    assert_eq!(facts[fact::CGROUP_VERSION], 2);
    let controllers = facts[fact::CONTROLLERS].as_array().unwrap();
    for wanted in ["cpu", "memory", "pids"] {
        assert!(controllers.iter().any(|c| c == wanted), "{wanted}");
    }
}

/// AT-LNCH-07-2, NT-LNCH-04a: a limit that the kernel does not hold fails the
/// start, and nothing runs without it. It changes the slice of all sessions,
/// so it runs alone.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn alone_at_lnch_07_2_a_limit_that_does_not_hold_fails_the_start() {
    asked_for();
    struct Dropin(PathBuf);
    impl Drop for Dropin {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
            out("systemctl", &["stop", names::SESSION_SLICE]);
            out("systemctl", &["daemon-reload"]);
        }
    }
    let dir = Dropin(format!("/run/systemd/system/{}.d", names::SESSION_SLICE).into());
    std::fs::create_dir_all(&dir.0).unwrap();
    std::fs::write(
        dir.0.join("test.conf"),
        "[Slice]\nDisableControllers=cpu cpuset\n",
    )
    .unwrap();
    out("systemctl", &["stop", names::SESSION_SLICE]);
    out("systemctl", &["daemon-reload"]);
    let mut case = Case::new("exec sleep 1000\n");
    let error = case
        .units
        .start(case.spec.clone(), soon())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    assert!(error.message.contains("cpu"), "{}", error.message);
    assert_eq!(case.show("LoadState"), "not-found");
    // The facts say so before a start does (AT-LNCH-07-3).
    let facts = case.units.facts().await.unwrap().facts;
    let controllers = facts[fact::CONTROLLERS].as_array().unwrap();
    assert!(!controllers.iter().any(|c| c == "cpu"), "{controllers:?}");
    // The other limits hold.
    user_dir(&case.spec.identity);
    case.spec.resources.cpu = None;
    case.start().await;
}

/// AT-LNCH-03-1, the variants: an agent that cannot be run is a failed start
/// with its exit status; a session does not reach the metadata address, and
/// does reach the host.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn alone_at_lnch_03_1_the_variants() {
    asked_for();
    const ADDRESS: &str = "169.254.169.254";
    struct Added;
    impl Drop for Added {
        fn drop(&mut self) {
            out("ip", &["address", "del", "169.254.169.254/32", "dev", "lo"]);
        }
    }
    let case = Case::new("exec sleep 1000\n");
    let mode = |bits| {
        let bits = std::fs::Permissions::from_mode(bits);
        std::fs::set_permissions(names::AGENT_PROGRAM, bits).unwrap();
    };
    mode(0o644);
    let failed = case.units.start(case.spec.clone(), soon()).await;
    mode(0o755);
    let error = failed.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    assert_eq!(error.detail["exit_status"], 203);
    assert_eq!(case.show("LoadState"), "not-found");

    out("ip", &["address", "add", "169.254.169.254/32", "dev", "lo"]);
    let _added = Added;
    let near = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = near.local_addr().unwrap().port();
    let denied = std::net::TcpListener::bind((ADDRESS, port)).unwrap();
    // Outside a session the address answers, so the refusal is the unit's.
    std::net::TcpStream::connect((ADDRESS, port)).unwrap();
    let act = format!(
        "cd \"$OPENSEAT_STUDIO_RUNTIME_DIR\"\n\
         try() {{ timeout 3 bash -c \"exec 3<>/dev/tcp/$1/{port}\" 2>/dev/null && echo yes || echo no; }}\n\
         {{ try {ADDRESS}; try 127.0.0.1; try localhost; }} > new; mv new reached\n\
         exec sleep 1000\n"
    );
    let case = Case::new(&act);
    case.start().await;
    assert_eq!(case.written("reached").await, "no\nyes\nyes\n");
    drop(denied);
}

/// A person keeps the directory of the account full while the last session
/// goes: nobody else waits for its removal, and it is gone when they stop.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn alone_a_directory_that_is_kept_full_holds_nobody() {
    asked_for();
    struct Filler(String);
    impl Drop for Filler {
        fn drop(&mut self) {
            out("systemctl", &["kill", "-s", "KILL", &self.0]);
            out("systemctl", &["reset-failed", &self.0]);
        }
    }
    let case = Case::new("exec sleep 1000\n");
    let who = case.spec.identity.clone();
    let dir = user_dir(&who);
    let object = case.start().await;
    // Not in the unit of the session, as a job of cron would be.
    let filler = Filler(format!("studio-filler-{}", SessionId::new()));
    let script = "cd \"$1\" && mkdir in && cd in && echo > ../ready\n\
                  while :; do mkdir -p a/b/$((n++)) 2>/dev/null; : > f$n; done";
    let user = format!("User={}", who.uid);
    let at = dir.display().to_string();
    out(
        "systemd-run",
        &[
            "--quiet", "--unit", &filler.0, "-p", &user, "bash", "-c", script, "bash", &at,
        ],
    );
    until("the directory fills", || dir.join("ready").exists()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    case.units.delete(object, soon()).await.unwrap();
    assert!(!dir.exists(), "it is taken away at once");
    // The same helper goes on, for this account and for all others.
    let next = Case {
        units: case.units.clone(),
        spec: Case::new("exec sleep 1000\n").spec.clone(),
    };
    std::fs::create_dir_all(&next.spec.runtime_dir).unwrap();
    std::fs::write(next.spec.runtime_dir.join("act"), "exec sleep 1000\n").unwrap();
    own(&next.spec.runtime_dir, &who, 0o700);
    let begun = Instant::now();
    let object = next.start().await;
    next.units.delete(object, soon()).await.unwrap();
    let took = begun.elapsed();
    assert!(took < Duration::from_secs(20), "it took {took:?}");
    drop(filler);
    let aside = || {
        let entries = std::fs::read_dir("/run/openseat-studio").unwrap().flatten();
        entries
            .filter(|e| e.file_name().to_string_lossy().starts_with("aside-"))
            .count()
    };
    // What a removal left is taken by the next one.
    let mut last = Instant::now();
    let end = last + Duration::from_secs(60);
    while aside() > 0 {
        assert!(Instant::now() < end, "it stays");
        if last.elapsed() > Duration::from_secs(6) {
            last = Instant::now();
            let nobody = ObjectRef {
                backend: "host".into(),
                name: next.spec.object.clone(),
                nonce: "0".repeat(32),
            };
            next.units.delete(nobody, soon()).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// AT-LNCH-03-5: a process that waits in the kernel ends by no signal. The
/// stop says so, and the session has not ended before the process has, also
/// when systemd has given the unit up.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn alone_at_lnch_03_5_a_process_in_the_kernel_is_not_an_end() {
    asked_for();
    /// A file system that can be frozen.
    struct Frozen(PathBuf);
    impl Frozen {
        fn at(&self) -> String {
            self.0.join("mnt").display().to_string()
        }
    }
    impl Drop for Frozen {
        fn drop(&mut self) {
            out("fsfreeze", &["--unfreeze", &self.at()]);
            // The process that hung may need a moment to go.
            for _ in 0..50 {
                out("umount", &[&self.at()]);
                if out("findmnt", &["-n", &self.at()]).is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = std::fs::remove_file(self.0.join("image"));
            let _ = std::fs::remove_dir(self.0.join("mnt"));
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    let disk = Frozen(PathBuf::from(format!(
        "/var/tmp/studio-{}",
        SessionId::new()
    )));
    std::fs::create_dir_all(disk.0.join("mnt")).unwrap();
    let image = disk.0.join("image").display().to_string();
    out("truncate", &["-s", "32M", &image]);
    out("mkfs.ext4", &["-q", "-F", &image]);
    out("mount", &["-o", "loop", &image, &disk.at()]);
    assert!(!out("findmnt", &["-n", &disk.at()]).is_empty());
    let case = Case::new(&format!(
        "cd \"$OPENSEAT_STUDIO_RUNTIME_DIR\"; echo > ready\n\
         until [ -e go ]; do sleep 0.1; done; echo > going; echo > {}/file\nexec sleep 1000\n",
        disk.at()
    ));
    own(Path::new(&disk.at()), &case.spec.identity, 0o755);
    let object = case.start().await;
    case.written("ready").await;
    out("fsfreeze", &["--freeze", &disk.at()]);
    std::fs::write(case.spec.runtime_dir.join("go"), "").unwrap();
    case.written("going").await;
    let [pid] = case.processes()[..] else {
        panic!("{:?}", case.processes())
    };
    until("it waits in the kernel", || {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat.contains(") D ")
    })
    .await;
    let grace = Duration::from_secs(1);
    let limit = Instant::now() + Duration::from_secs(5);
    let error = case
        .units
        .stop(object.clone(), grace, limit)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStopFailed);
    assert_eq!(error.detail["processes"], serde_json::json!([pid]));
    // systemd can wait for `TimeoutStopSec` up to four times.
    let four = Duration::from_secs(4 * 35 + 60);
    until_for(four, "systemd gives up", || {
        case.show("ActiveState") == "failed"
    })
    .await;
    assert!(alive(&pid.to_string()));
    let runs = |status: &ObjectStatus| matches!(status, ObjectStatus::Running { .. });
    assert!(runs(&case.status(&object).await));
    assert!(runs(&case.listed("host").await[0].status));
    let limit = Instant::now() + Duration::from_secs(2);
    let error = case.units.delete(object.clone(), limit).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStopFailed);
    assert!(runs(&case.status(&object).await), "it is not forgotten");
    out("fsfreeze", &["--unfreeze", &disk.at()]);
    case.units.delete(object.clone(), soon()).await.unwrap();
    assert!(!alive(&pid.to_string()));
    assert_eq!(case.status(&object).await, ObjectStatus::Absent);
}

/// A person mounts something in the directory of the account and on it. What
/// is behind a mount is not the helper's to remove, whatever happens.
#[tokio::test]
#[ignore = "needs root, systemd and a test account: scripts/host-tests.sh"]
async fn alone_a_mount_of_a_person_is_never_entered() {
    /// Files elsewhere, and the mounts that lead to them.
    struct Elsewhere(PathBuf);
    impl Elsewhere {
        fn mounts(&self) -> Vec<String> {
            let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
            let at = table.lines().filter_map(|l| l.split(' ').nth(4));
            let ours = at.filter(|p| {
                p.starts_with("/run/openseat-studio/aside-")
                    || p.starts_with("/run/openseat-studio/user-")
            });
            ours.map(str::to_owned).collect()
        }
        fn unmount(&self) {
            for at in self.mounts().iter().rev() {
                out("umount", &["--lazy", at]);
            }
        }
    }
    impl Drop for Elsewhere {
        fn drop(&mut self) {
            self.unmount();
            if self.mounts().is_empty() {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }
    asked_for();
    let case = Case::new("exec sleep 1000\n");
    let who = case.spec.identity.clone();
    let dir = user_dir(&who);
    let object = case.start().await;
    let away = Elsewhere(PathBuf::from(format!(
        "/var/tmp/studio-{}",
        SessionId::new()
    )));
    let kept = away.0.join("in/kept");
    std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
    std::fs::write(&kept, "mine").unwrap();
    own(&kept, &who, 0o600);
    own(kept.parent().unwrap(), &who, 0o750);
    own(&away.0, &who, 0o700);
    let source = away.0.display().to_string();
    let intact = || {
        assert_eq!(std::fs::read(&kept).unwrap(), b"mine");
        let top = std::fs::metadata(&away.0).unwrap();
        assert_eq!((top.uid(), top.mode() & 0o777), (who.uid, 0o700));
    };
    // One deep in it, one of another kind, and one file.
    let [deep, memory, file] = ["deep/er/mnt", "memory", "file"].map(|n| dir.join(n));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::create_dir(&memory).unwrap();
    std::fs::write(&file, "").unwrap();
    std::fs::write(dir.join("deep/plain"), "").unwrap();
    std::fs::write(dir.join("plain"), "").unwrap();
    let text = |p: &Path| p.display().to_string();
    out("mount", &["--bind", &source, &text(&deep)]);
    out("mount", &["-t", "tmpfs", "tmpfs", &text(&memory)]);
    out("mount", &["--bind", &text(&kept), &text(&file)]);
    assert_eq!(away.mounts().len(), 3);
    std::fs::write(memory.join("kept"), "too").unwrap();
    case.units.delete(object.clone(), soon()).await.unwrap();
    assert!(!dir.exists(), "the account has a free place again");
    let aside = || -> Vec<PathBuf> {
        let entries = std::fs::read_dir("/run/openseat-studio").unwrap().flatten();
        let named = entries.filter(|e| e.file_name().to_string_lossy().starts_with("aside-"));
        named.map(|e| e.path()).collect()
    };
    let [left] = &aside()[..] else {
        panic!("{:?}", aside())
    };
    until("what is beside the mounts goes", || {
        !left.join("plain").exists() && !left.join("deep").exists()
    })
    .await;
    // And once more over what is left.
    tokio::time::sleep(Duration::from_secs(1)).await;
    case.units.delete(object.clone(), soon()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    intact();
    let mounts = away.mounts();
    assert_eq!(mounts.len(), 3, "none is taken off: {mounts:?}");
    assert_eq!(std::fs::read(left.join("memory/kept")).unwrap(), b"too");
    away.unmount();
    case.units.delete(object.clone(), soon()).await.unwrap();
    until("the rest goes without the mounts", || aside().is_empty()).await;
    intact();

    // On the directory itself: it stays, and no session gets it.
    let dir = user_dir(&who);
    out("mount", &["--bind", &source, &text(&dir)]);
    assert_eq!(away.mounts().len(), 1);
    let error = case.units.start(case.spec.clone(), soon()).await;
    assert_eq!(error.unwrap_err().code, ErrorCode::LauncherStartFailed);
    case.units.delete(object.clone(), soon()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    intact();
    assert_eq!(away.mounts().len(), 1);
    away.unmount();
    case.units.delete(object, soon()).await.unwrap();
    until("it goes without the mount", || {
        !dir.exists() && aside().is_empty()
    })
    .await;
    intact();
}
