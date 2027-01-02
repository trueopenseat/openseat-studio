//! What the root helper tells about this host: CHK-HOST (HOST-04).

mod containers;

use super::Surroundings;
use super::report::{Area, Probe, with_code};
use super::settings::number;
use openseat_studio_store::Store;
use openseat_studio_store::model::{Page, SessionFilter};
use openseat_studio_types::config::{Backend, Config};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::{CheckHost, HostFacts, Ping, fact};
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::names::{AGENT_PROGRAM, PRODUCT};
use openseat_studio_types::session::{Session, SessionState};
use serde_json::Value;
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// The oldest systemd that has what a session unit needs.
const SYSTEMD: (u64, u64, u64) = (255, 4, 0);
const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
/// Every probe that reads the facts of `check_host`, but the one of the canary
/// accounts, which is asked for each backend.
const OF_FACTS: [&str; 6] = [
    "CHK-HOST-02",
    "CHK-HOST-03",
    "CHK-HOST-04",
    "CHK-HOST-10",
    "CHK-HOST-12",
    "CHK-HOST-13",
];
const CANARY: &str = "CHK-HOST-14";
const LINGER: &str = "CHK-HOST-15";

pub(super) async fn probes(config: &Config, around: &Surroundings, out: &mut Vec<Probe>) {
    // A server in a cluster has no helper, and its host is a pod (KINS-07).
    let mut backends = config.backends.iter();
    if backends.all(|b| b.kind == BackendKind::Kubernetes) {
        let ids = ["CHK-HOST-01"].into_iter().chain(OF_FACTS);
        out.extend(ids.chain([CANARY, LINGER]).map(|id| {
            let line = "host: every session runs in a cluster, so there is no host helper";
            Probe::not_applicable(id, Area::Host, line)
        }));
        return;
    }
    let is_server = around.server.as_ref().is_some_and(|s| s.uid == around.uid);
    if !is_server {
        let with_containers = config
            .backends
            .iter()
            .any(|b| b.kind == BackendKind::Container);
        let of_containers = containers::PROBES.into_iter().filter(|_| with_containers);
        let ids = ["CHK-HOST-01"]
            .into_iter()
            .chain(OF_FACTS)
            .chain(of_containers)
            .chain([CANARY, LINGER]);
        out.extend(ids.map(|id| {
            Probe::not_run(
                id,
                Area::Host,
                "the helper answers the account of the server and nobody else",
                format!("run check as root or as the account {PRODUCT}"),
            )
        }));
        return;
    }
    let ping = around.helper.call(
        Ping {},
        Instant::now() + Duration::from_secs(2),
        ErrorCode::LauncherUnavailable,
    );
    out.push(helper(ping.await.err(), around));

    let mut linger = None;
    for (index, backend) in config.backends.iter().enumerate() {
        let (a, b) = backend.canary_users.clone().unzip();
        let call = CheckHost {
            backend: backend.name.clone(),
            canary_user_a: a,
            canary_user_b: b,
            container_mode: backend.container_mode(),
        };
        let facts = around
            .helper
            .call(
                call,
                Instant::now() + Duration::from_secs(10),
                ErrorCode::LauncherUnavailable,
            )
            .await;
        // The host is the same for every backend.
        if index == 0 {
            match &facts {
                Ok(facts) => out.extend(of_facts(facts)),
                Err(error) => out.extend(OF_FACTS.map(|id| no_answer(id, error))),
            }
        }
        if backend.kind == BackendKind::Container {
            match &facts {
                Ok(facts) => out.extend(containers::probes(backend, facts)),
                Err(error) => out.extend(containers::PROBES.map(|id| no_answer(id, error))),
            }
        }
        // The host is the same here too, but it takes an account to ask with.
        let has_answer = |f: &HostFacts| {
            f.facts
                .get(fact::LINGER)
                .is_some_and(|l| l["may"].is_boolean())
        };
        if linger.is_none() || facts.as_ref().is_ok_and(has_answer) {
            linger = Some(match &facts {
                Ok(facts) => lingering(facts),
                Err(error) => no_answer(LINGER, error),
            });
        }
        out.push(match facts {
            // It asks its accounts itself, and where its sessions run is not
            // known here.
            _ if backend.kind == BackendKind::External => Probe::not_applicable(
                CANARY,
                Area::Host,
                format!(
                    "backend {}: a program of the operator has no canary accounts",
                    backend.name
                ),
            ),
            _ if backend.kind == BackendKind::Kubernetes => Probe::not_applicable(
                CANARY,
                Area::Host,
                format!(
                    "backend {}: a cluster has no canary accounts of this host",
                    backend.name
                ),
            ),
            Ok(facts) => canary(backend, &facts, around).await,
            Err(error) => no_answer(CANARY, &error),
        });
    }
    out.extend(linger);
}

fn no_answer(id: &str, error: &Error) -> Probe {
    Probe::not_run(
        id,
        Area::Host,
        format!("the host helper gave no facts: {}", with_code(error)),
        "start openseat-studio-helper.socket and run the command again",
    )
}

fn helper(failure: Option<Error>, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-HOST-01";
    const FIX: &str = "start openseat-studio-helper.socket; the socket has the mode 0600 and the owner openseat-studio, and its directory the mode 0750, the owner root and the group openseat-studio";
    if let Some(error) = failure {
        return Probe::refused(ID, Area::Host, &error, FIX);
    }
    let gid = around.server.as_ref().map_or(0, |s| s.gid);
    let wrong = |what: &str| {
        Probe::problem(
            ID,
            Area::Host,
            format!("host helper: {what} ({})", ErrorCode::LauncherUnavailable),
            FIX,
        )
    };
    let is = |path: &Path, uid: u32, group: Option<u32>, mode: u32| {
        std::fs::metadata(path).is_ok_and(|m| {
            m.uid() == uid && group.is_none_or(|g| m.gid() == g) && m.mode() & 0o777 == mode
        })
    };
    if !is(&around.helper_socket, around.uid, None, 0o600) {
        return wrong("its socket has another owner or mode");
    }
    let directory = around.helper_socket.parent().unwrap_or(Path::new("/"));
    if !is(directory, around.helper_owner, Some(gid), 0o750) {
        return wrong("the directory of its socket has another owner or mode");
    }
    let line = match around.wrong_peer {
        Some(WrongPeer::Refused) => "host helper: reachable, and it refused root",
        Some(WrongPeer::Answered) => {
            return Probe::problem(
                ID,
                Area::Host,
                format!(
                    "host helper: it answered a caller that is not the server ({})",
                    ErrorCode::AccessDenied
                ),
                "install the package openseat-studio again, and restart openseat-studio-helper.socket",
            );
        }
        None => "host helper: reachable; wrong-peer refusal not tried: run check as root",
    };
    Probe::ok(ID, Area::Host, line)
}

/// How the helper treated a caller that is not the server. Only root can try.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrongPeer {
    /// As it should.
    Refused,
    /// It answered, which it must not.
    Answered,
}

/// A fact that could not be read is null or not there.
fn known<'f>(facts: &'f HostFacts, name: &str) -> Option<&'f Value> {
    facts.facts.get(name).filter(|v| !v.is_null())
}

fn texts(value: &Value) -> Vec<&str> {
    let list = value.as_array().map(Vec::as_slice).unwrap_or_default();
    list.iter().filter_map(Value::as_str).collect()
}

fn of_facts(facts: &HostFacts) -> Vec<Probe> {
    vec![
        systemd(facts),
        pam_file(facts),
        controllers(facts),
        homes(facts),
        agent(facts),
        uid_ranges(facts),
    ]
}

fn not_known(id: &str, what: &str) -> Probe {
    Probe::not_run(
        id,
        Area::Host,
        format!("the host helper could not read {what}"),
        "look at the log of openseat-studio-helper, and run the command again",
    )
}

fn systemd(facts: &HostFacts) -> Probe {
    const ID: &str = "CHK-HOST-02";
    let Some(version) = known(facts, fact::SYSTEMD_VERSION).and_then(Value::as_str) else {
        return not_known(ID, "the version of systemd");
    };
    if number(version) < SYSTEMD {
        return Probe::problem(
            ID,
            Area::Host,
            format!(
                "host systemd: version {version}, and 255.4 is the oldest that will do ({})",
                ErrorCode::LauncherUnavailable
            ),
            "upgrade systemd to 255.4 or later from the distribution",
        );
    }
    // A list of the properties that this systemd lacks.
    let Some(lacking) = known(facts, "transient_properties") else {
        return not_known(ID, "which properties a transient unit can have");
    };
    let lacking = texts(lacking);
    if lacking.is_empty() {
        Probe::ok(ID, Area::Host, format!("host systemd: version {version}"))
    } else {
        Probe::problem(
            ID,
            Area::Host,
            format!(
                "host systemd: version {version} lacks {} ({})",
                lacking.join(", "),
                ErrorCode::LauncherUnavailable
            ),
            "upgrade systemd to 255.4 or later from the distribution",
        )
    }
}

fn pam_file(facts: &HostFacts) -> Probe {
    const ID: &str = "CHK-HOST-03";
    // Without a PAM session nothing reads the file, and nobody is sent to
    // repair it.
    match known(facts, fact::BRANCH).and_then(Value::as_str) {
        Some("no_pam_session") => Probe::ok(
            ID,
            Area::Host,
            "host PAM session file: not needed, sessions open no PAM session on this host",
        ),
        Some(other) => not_known(ID, &format!("the PAM session file for the branch {other}")),
        None => not_known(ID, "how sessions are started"),
    }
}

fn controllers(facts: &HostFacts) -> Probe {
    const ID: &str = "CHK-HOST-04";
    if known(facts, fact::CGROUP_VERSION).and_then(Value::as_u64) == Some(1) {
        return Probe::problem(
            ID,
            Area::Host,
            format!(
                "host controllers: this host has control groups of version 1 ({})",
                ErrorCode::LauncherProtectionMissing
            ),
            "start the host with control groups of version 2, which is the default of the distribution",
        );
    }
    let Some(found) = known(facts, fact::CONTROLLERS) else {
        return not_known(ID, "the controllers of the control groups");
    };
    let found = texts(found);
    let missing: Vec<&str> = CONTROLLERS
        .into_iter()
        .filter(|c| !found.contains(c))
        .collect();
    if missing.is_empty() {
        return Probe::ok(
            ID,
            Area::Host,
            "host controllers: cpu, memory, pids delegated",
        );
    }
    Probe::problem(
        ID,
        Area::Host,
        format!(
            "host controllers: {} not delegated to the units of sessions ({})",
            missing.join(", "),
            ErrorCode::LauncherProtectionMissing
        ),
        "delegate the cpu, memory and pids controllers to openseat-studio.slice, and remove a DisableControllers= above it",
    )
}

fn homes(facts: &HostFacts) -> Probe {
    const ID: &str = "CHK-HOST-10";
    let flag = |name: &str| known(facts, name).and_then(Value::as_bool);
    let (Some(roots), Some(create), Some(remove)) = (
        known(facts, "home_roots").and_then(Value::as_array),
        flag("create_missing_home"),
        flag("allow_home_removal"),
    ) else {
        return not_known(ID, "the home roots of its policy");
    };
    let mut missing = Vec::new();
    let mut fixed = Vec::new();
    for root in roots {
        let path = root["path"].as_str().unwrap_or("?");
        match root["state"].as_str() {
            Some("writable") => {}
            // It is written only where homes are made or removed.
            Some("read_only") if !create && !remove => {}
            Some("read_only") => fixed.push(path),
            Some("missing") => missing.push(format!("{path} is missing")),
            Some("not_safe") => {
                missing.push(format!("{path} can be changed by others than root"));
            }
            _ => missing.push(format!("{path} cannot be used")),
        }
    }
    let on = |flag: bool| if flag { "on" } else { "off" };
    let state = format!(
        "create_missing_home {}, allow_home_removal {}",
        on(create),
        on(remove)
    );
    if !missing.is_empty() {
        return Probe::problem(
            ID,
            Area::Host,
            format!(
                "host homes: {}; {state} ({})",
                missing.join(", "),
                ErrorCode::IdentityHomeMissing
            ),
            "make each home root as a directory of root, or correct home_roots in /etc/openseat-studio/helper.toml",
        );
    }
    if !fixed.is_empty() {
        return Probe::problem(
            ID,
            Area::Host,
            format!(
                "host homes: the helper may not write to {}; {state} ({})",
                fixed.join(", "),
                ErrorCode::IdentityHomeMissing
            ),
            "add each of them to ReadWritePaths= of openseat-studio-helper.service in a drop-in, and restart the unit",
        );
    }
    if create {
        // The operator sees that this host makes homes by itself.
        return Probe::warning(
            ID,
            Area::Host,
            format!(
                "host homes: {state}: the helper makes a home for an account that has none; set create_missing_home = false in /etc/openseat-studio/helper.toml where that is not meant"
            ),
        );
    }
    Probe::ok(
        ID,
        Area::Host,
        format!("host homes: roots as configured, {state}"),
    )
}

fn agent(facts: &HostFacts) -> Probe {
    const ID: &str = "CHK-HOST-12";
    const OWN: &str = env!("CARGO_PKG_VERSION");
    let fix = format!(
        "install the package {PRODUCT}, so that {AGENT_PROGRAM} has the version of the server"
    );
    // The fact is there and null where the program is not.
    if facts.facts.get("agent_file").is_some_and(Value::is_null) {
        return Probe::problem(
            ID,
            Area::Host,
            format!(
                "host agent: {AGENT_PROGRAM} is missing ({})",
                ErrorCode::AgentVersionUnsupported
            ),
            fix,
        );
    }
    let Some(version) = known(facts, fact::AGENT_VERSION).and_then(Value::as_str) else {
        return Probe::not_run(
            ID,
            Area::Host,
            "host agent: its version is not known, because no package has installed it",
            fix,
        );
    };
    match number(version).cmp(&number(OWN)) {
        std::cmp::Ordering::Equal => {
            Probe::ok(ID, Area::Host, format!("host agent: version {version}"))
        }
        std::cmp::Ordering::Less => Probe::warning(
            ID,
            Area::Host,
            format!("host agent: version {version} is older than this program, {OWN}; {fix}"),
        ),
        std::cmp::Ordering::Greater => Probe::problem(
            ID,
            Area::Host,
            format!(
                "host agent: version {version} is newer than this program, {OWN} ({})",
                ErrorCode::AgentVersionUnsupported
            ),
            fix,
        ),
    }
}

/// What a session leaves in the home can run on the host by itself where the
/// account has a user manager without a sign-in (CNTR-01).
fn lingering(facts: &HostFacts) -> Probe {
    const ID: &str = LINGER;
    const RULE: &str = "/usr/share/polkit-1/rules.d/10-openseat-studio-linger.rules";
    let Some(linger) = known(facts, fact::LINGER) else {
        return not_known(ID, "who has lingering");
    };
    let mut lines: Vec<String> = texts(&linger["accounts"])
        .into_iter()
        .map(|name| {
            format!(
                "host lingering of {name}: on, so a program that a session leaves in the home can \
                 run at each boot; switch it off with loginctl disable-linger {name} where nobody \
                 needs it"
            )
        })
        .collect();
    match linger["may"].as_bool() {
        Some(false) => {}
        Some(true) => lines.push(format!(
            "host lingering: a program of a person can switch it on without a password, as was \
             asked for the first account of the canary; the rule of the package against it, \
             {RULE}, is missing, or another rule comes before it"
        )),
        None => {
            let has_account = |key| known(facts, key).is_some_and(|a| a["account"].is_object());
            let why = if has_account("canary_user_a") || has_account("canary_user_b") {
                "polkit did not answer: start polkit where it does not run"
            } else {
                "there is no account to ask with: set backends[].canary_user_a and \
                 backends[].canary_user_b to two accounts that a session could have"
            };
            lines.push(format!(
                "host lingering: whether a person can switch it on is not known, because {why}, \
                 and run the command again"
            ));
        }
    }
    let mut lines = lines.into_iter();
    let Some(first) = lines.next() else {
        let good = "host lingering: off, and refused to the persons";
        return Probe::ok(ID, Area::Host, good);
    };
    let mut probe = Probe::warning(ID, Area::Host, first);
    probe.lines.extend(lines);
    probe
}

fn uid_ranges(facts: &HostFacts) -> Probe {
    const ID: &str = "CHK-HOST-13";
    let uid = |name: &str| known(facts, name).and_then(Value::as_u64);
    // A policy that cannot be read leaves its names out. One that is not there
    // gives null.
    // Without a `max_uid` the helper has no upper limit.
    let max = match known(facts, "max_uid") {
        None if facts.facts.contains_key("max_uid") => Some(None),
        max => max.and_then(Value::as_u64).map(Some),
    };
    let (Some(min), Some(max)) = (uid("min_uid"), max) else {
        return not_known(ID, "the uid range of /etc/openseat-studio/helper.toml");
    };
    let range = match max {
        Some(max) => format!("{min} to {max}"),
        None => format!("{min} and above"),
    };
    if min == 0 || max.is_some_and(|max| min >= max) {
        return Probe::problem(
            ID,
            Area::Host,
            format!(
                "host uid ranges: the helper has {range} ({})",
                ErrorCode::ConfigBadValue
            ),
            "correct min_uid and max_uid in /etc/openseat-studio/helper.toml",
        );
    }
    if !facts.facts.contains_key("pamd_min_uid") {
        return not_known(ID, "the uid range of /etc/openseat-studio/pamd.toml");
    }
    let broker = openseat_studio_types::pamd::Config::default();
    match (uid("pamd_min_uid"), uid("pamd_max_uid")) {
        (Some(a), Some(b)) if (a, Some(b)) == (min, max) => Probe::ok(
            ID,
            Area::Host,
            "host uid ranges: helper and PAM broker agree",
        ),
        // Both files as they are shipped. The two defaults differ on purpose
        // (SIGN-04), so there is nothing that an operator forgot.
        (Some(a), Some(b)) if a == min && max.is_none() && b == u64::from(broker.max_uid) => {
            Probe::ok(
                ID,
                Area::Host,
                format!(
                    "host uid ranges: helper and PAM broker agree from {min}; by default a sign-in through PAM ends at {b} and a session has no upper limit"
                ),
            )
        }
        (Some(a), Some(b)) => Probe::warning(
            ID,
            Area::Host,
            format!(
                "host uid ranges: the helper has {range} and the PAM broker {a} to {b}; set the same min_uid and max_uid in /etc/openseat-studio/helper.toml and /etc/openseat-studio/pamd.toml where the difference is not meant"
            ),
        ),
        _ => Probe::ok(
            ID,
            Area::Host,
            format!("host uid ranges: the helper has {range}, and there is no PAM broker"),
        ),
    }
}

/// The accounts of the canary: two that a session could have, and that no
/// session has.
async fn canary(backend: &Backend, facts: &HostFacts, around: &Surroundings) -> Probe {
    let name = &backend.name;
    let keys = "backends[].canary_user_a and backends[].canary_user_b";
    if backend.canary_users.is_none() {
        return Probe::not_run(
            CANARY,
            Area::Host,
            format!("host canary accounts: none configured for the backend {name}"),
            format!("name two accounts that no person has in {keys}"),
        );
    }
    let mut uids = Vec::new();
    for key in ["canary_user_a", "canary_user_b"] {
        let Some(answer) = known(facts, key) else {
            return not_known(CANARY, "the canary accounts");
        };
        if let Some(uid) = answer["account"]["uid"].as_u64() {
            uids.push(uid);
            continue;
        }
        let why = answer["refused"].as_str().unwrap_or("no reason given");
        return Probe::problem(
            CANARY,
            Area::Host,
            format!(
                "host canary accounts: the account of backends[].{key} of the backend {name} is refused ({why})"
            ),
            format!("set {keys} to two accounts that resolve and that a session could have"),
        );
    }
    if uids.first() == uids.get(1) {
        return Probe::problem(
            CANARY,
            Area::Host,
            format!(
                "host canary accounts: the two of the backend {name} have one uid ({})",
                ErrorCode::ConfigBadValue
            ),
            format!("set {keys} to two accounts with different uids"),
        );
    }
    let live = match &around.store {
        Ok(Some(store)) => live_uids(store.as_ref(), name).await,
        Ok(None) => Ok(BTreeSet::new()),
        Err(error) => Err(error.clone()),
    };
    match live {
        Ok(live) if uids.iter().any(|u| live.contains(u)) => Probe::problem(
            CANARY,
            Area::Host,
            format!(
                "host canary accounts: one of the backend {name} has a session that is neither stopped nor deleted ({})",
                ErrorCode::LauncherProtectionMissing
            ),
            format!("end that session, and set {keys} to accounts that no person has"),
        ),
        Ok(_) => Probe::ok(
            CANARY,
            Area::Host,
            "host canary accounts: configured as a pair",
        ),
        Err(error) => Probe::not_run(
            CANARY,
            Area::Host,
            format!(
                "host canary accounts: the sessions cannot be read: {}",
                with_code(&error)
            ),
            "see CHK-CFG-07",
        ),
    }
}

/// The live sessions of a backend.
pub(super) async fn live_sessions(
    store: &dyn Store,
    backend: Option<&str>,
) -> Result<Vec<Session>> {
    const PAGE: u32 = 200;
    let filter = SessionFilter {
        owner: None,
        states: SessionState::ALL
            .iter()
            .copied()
            .filter(|s| s.counts_towards_cap())
            .collect(),
        backend: backend.map(str::to_owned),
        session_type: None,
    };
    let mut all: Vec<Session> = Vec::new();
    loop {
        let page = Page {
            after: all.last().map(|s| s.id),
            limit: PAGE,
        };
        let next = store.sessions(filter.clone(), page).await?;
        let last = next.len() < PAGE as usize;
        all.extend(next);
        if last {
            return Ok(all);
        }
    }
}

/// The uids that the live sessions of a backend have.
async fn live_uids(store: &dyn Store, backend: &str) -> Result<BTreeSet<u64>> {
    let owners: BTreeSet<_> = live_sessions(store, Some(backend))
        .await?
        .iter()
        .map(|s| s.spec.owner)
        .collect();
    let mut uids = BTreeSet::new();
    for owner in owners {
        let pin = store.pin(owner, backend.to_owned()).await?;
        uids.extend(pin.map(|p| u64::from(p.account.uid)));
    }
    Ok(uids)
}
