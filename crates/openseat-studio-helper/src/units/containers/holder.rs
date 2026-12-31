//! What a person's Podman stands on beside its storage: a runtime directory
//! of the Studio and the process that holds the user namespace, in a unit of
//! its own. No user manager and no lingering is needed, so what a session
//! writes into the home has nothing that would run it.
//!
//! Everything about these is here: how Podman is told of them, how the unit
//! is made, and what is done when the process was lost.

use super::super::bus::{Phase, Property, Refusal, Unit};
use super::super::host::{
    POLL, RUN_ROOT, blocking, clear_aside, ensure_user_dir, group_of, processes, set_aside,
};
use super::super::template::{self, Limits, SECOND, strings};
use super::ask::{Asking, Output};
use super::engine::{is_over, ready};
use super::{command, storage};
use crate::Turns;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::helper::Resources;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::names;
use openseat_studio_types::units::{Cpu, Size};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Podman finds the bus of a person who is signed in by itself, and would
/// move the process to their user manager. An address that leads nowhere
/// keeps it from that; leaving the variable out does not.
const NO_BUS: &str = "unix:path=/nonexistent";
/// The file with the number of the process, below the runtime directory.
const PID_FILE: &str = "libpod/tmp/pause.pid";
/// How long a person for whom it cannot be held is left alone by what only
/// reads.
const REST: Duration = Duration::from_secs(300);
/// The most starts of the unit in one request.
const STARTS: usize = 2;
/// How long the first command of Podman may take to leave its unit.
const ALONE: Duration = Duration::from_secs(2);
/// How long a repair waits for a question of another request to end.
const QUESTIONS: Duration = Duration::from_secs(5);

/// What the helper remembers about the units that hold a namespace.
#[derive(Default)]
pub struct Holders {
    /// From the first question of a launch to its end nobody else starts for
    /// the person, and only one request makes or repairs what holds them.
    pub turns: Turns<u32>,
    tries: Mutex<HashMap<u32, Tries>>,
}

#[derive(Default)]
struct Tries {
    /// The last starts of the unit, and the last migration.
    starts: Vec<Instant>,
    migrated: Option<Instant>,
    /// Why it could not be held, until it is.
    failed: Option<(Instant, String)>,
}

impl Holders {
    fn tries(&self) -> MutexGuard<'_, HashMap<u32, Tries>> {
        self.tries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a start of the unit, unless the request had all of its own.
    fn may_start(&self, uid: u32, since: Instant) -> bool {
        let mut tries = self.tries();
        let starts = &mut tries.entry(uid).or_default().starts;
        if starts.iter().filter(|at| **at >= since).count() >= STARTS {
            return false;
        }
        if starts.len() == STARTS {
            starts.remove(0);
        }
        starts.push(Instant::now());
        true
    }

    fn may_migrate(&self, uid: u32, since: Instant) -> bool {
        let mut tries = self.tries();
        let last = &mut tries.entry(uid).or_default().migrated;
        if last.is_some_and(|at| at >= since) {
            return false;
        }
        *last = Some(Instant::now());
        true
    }

    /// Why the request makes no try: an earlier one failed, and it is of
    /// this request or a short time ago.
    fn failure(&self, uid: u32, since: Instant, reads: bool) -> Option<String> {
        let tries = self.tries();
        let (at, why) = tries.get(&uid)?.failed.as_ref()?;
        (*at >= since || reads && at.elapsed() < REST).then(|| why.clone())
    }

    fn set_failed(&self, uid: u32, why: Option<String>) {
        let mut tries = self.tries();
        match why {
            Some(why) => tries.entry(uid).or_default().failed = Some((Instant::now(), why)),
            None => {
                if let Some(of) = tries.get_mut(&uid) {
                    of.failed = None;
                }
            }
        }
    }
}

pub fn unit_name(uid: u32) -> String {
    format!("openseat-studio-podman-{uid}.service")
}

pub fn runtime_dir(uid: u32) -> PathBuf {
    Path::new(names::RUNTIME_ROOT).join(format!("podman-{uid}"))
}

/// Where Podman keeps what does not outlive the host.
pub fn run_root(uid: u32) -> PathBuf {
    runtime_dir(uid).join("containers")
}

fn pid_file(uid: u32) -> String {
    let file = runtime_dir(uid).join(PID_FILE);
    file.to_string_lossy().into_owned()
}

/// What every Podman command of the account is told.
pub fn environment(uid: u32) -> [String; 2] {
    [
        format!("XDG_RUNTIME_DIR={}", runtime_dir(uid).display()),
        format!("DBUS_SESSION_BUS_ADDRESS={NO_BUS}"),
    ]
}

/// The options of every Podman command: a storage of the Studio, apart from
/// that of the person's own Podman.
pub fn options(who: &PosixIdentity) -> [String; 4] {
    names::podman_options(&storage::place(&who.name), &run_root(who.uid))
}

/// Whether the answer of a command says that the process that holds the user
/// namespace is gone. Podman has no other sign of it than its words.
fn is_lost(status: Option<i32>, said: &str) -> bool {
    match status {
        // Records of containers are left.
        Some(1) => said.contains("podman system migrate"),
        // Only the file with its number is left.
        Some(125) => said.contains("cannot re-exec process to join the existing user namespace"),
        _ => false,
    }
}

/// The unit. The first command of Podman makes the process and ends, and
/// systemd finds the process by itself, for it is the only one left. It is
/// not told the file with the number, `PIDFile=`: PID 1 would open that file
/// itself, and a pipe of the person in its place would hold it for ever.
/// Every command of the person joins the namespaces of this unit, the one of
/// the mounts too, so no option may stand here that changes them or takes a
/// privilege away.
fn unit(who: &PosixIdentity) -> Vec<Property> {
    let file = pid_file(who.uid);
    // One of an earlier process would lead Podman into another unit.
    let forget = ["/usr/bin/rm", "-f", "--", &file].map(String::from);
    let first = ["ps", "--all", "--external", "--quiet"].map(String::from);
    let limits = Resources {
        cpu: None,
        memory: Some(Size::mib(256)),
        // Podman starts threads by the processors of the host, and crashes
        // where it may not. At rest there is a limit.
        processes: None,
    };
    let mut properties: Vec<Property> = vec![
        ("Description", unit_name(who.uid).into()),
        ("User", who.uid.to_string().into()),
        ("Group", who.gid.to_string().into()),
        (
            "SupplementaryGroups",
            strings(who.groups.iter().map(u32::to_string)),
        ),
        ("Environment", strings(command::environment(who))),
        ("WorkingDirectory", "/".into()),
        ("Type", "forking".into()),
        ("ExecStartPre", template::command(&forget)),
        ("ExecStart", template::command(&command::asked(who, &first))),
        ("TimeoutStartUSec", (30 * SECOND).into()),
        ("TimeoutStopUSec", (5 * SECOND).into()),
        ("KillMode", "control-group".into()),
        ("Slice", names::SESSION_SLICE.into()),
        // For its words, until the next try.
        ("CollectMode", "inactive".into()),
        ("StandardOutput", "null".into()),
        ("StandardError", "journal".into()),
    ];
    let limits = Limits::from(&limits).properties();
    properties.extend(limits.into_iter().map(|(_, name, n)| (name, n.into())));
    properties
}

/// The limits of the unit once the process is there. The person owns that
/// process and can have it run a program of theirs, which no session and no
/// stop of one would end. So it has room for itself alone. Before that they
/// would be too small: the first command has a thread for each processor.
fn resting() -> Resources {
    Resources {
        cpu: Cpu::parse("0.01"),
        memory: Some(Size::mib(16)),
        processes: Some(1),
    }
}

fn at_rest() -> Vec<Property> {
    let limits = Limits::from(&resting()).properties();
    limits
        .into_iter()
        .map(|(_, name, n)| (name, n.into()))
        .collect()
}

fn is_at_rest(unit: &Unit) -> bool {
    template::check_limits(unit, &resting()).is_ok()
}

/// Whether root made the unit for this account as it is now. A number can go
/// to another account while the unit lives, and what the earlier one mounted
/// in its namespace would be there for every command of the next. A unit of
/// an older helper is another one too.
fn is_built_for(unit: &Unit, who: &PosixIdentity) -> bool {
    let groups: BTreeSet<String> = who.groups.iter().map(u32::to_string).collect();
    let environment = command::environment(who);
    unit.text("User") == who.uid.to_string()
        && unit.text("Group") == who.gid.to_string()
        && unit
            .texts("SupplementaryGroups")
            .into_iter()
            .collect::<BTreeSet<_>>()
            == groups.iter().map(String::as_str).collect()
        && unit
            .texts("Environment")
            .into_iter()
            .collect::<BTreeSet<_>>()
            == environment.iter().map(String::as_str).collect()
        && unit.program() == command::PODMAN
        && unit.text("PIDFile").is_empty()
}

/// Whether the unit was made for an earlier account with the same number.
fn is_of_another(unit: &Unit, who: &PosixIdentity) -> bool {
    let mut names = unit.texts("Environment").into_iter();
    names.find_map(|e| e.strip_prefix("USER=")) != Some(&who.name)
}

/// Whether a unit of Podman is of this number and not over. One that systemd
/// calls failed can have processes, which are in the namespace still.
fn uses_podman(unit: &Unit, uid: u32) -> bool {
    unit.text("User") == uid.to_string() && !is_over(unit)
}

/// The process that Podman would join. The person can write what it says, so
/// it is only compared.
fn named(dir: &Path) -> Option<u32> {
    let text = storage::read_theirs(dir, PID_FILE, 32).ok()?;
    text.trim().parse().ok()
}

impl Asking<'_> {
    /// Sees to it that the namespace of the person is held. Every command of
    /// Podman comes after this.
    pub async fn hold(&self, who: &PosixIdentity) -> Result<()> {
        if self.is_held(who).await? {
            return Ok(());
        }
        let _turn = self.turn(who).await?;
        // Another request can have done it in the meantime.
        if self.is_held(who).await? {
            return Ok(());
        }
        let (uid, call) = (who.uid, self.call);
        if let Some(why) = self.holders.failure(uid, call.since, call.reads) {
            return Err(self.lost(who, why));
        }
        // Nothing is made for somebody who cannot have containers.
        ready(self.host, who, call.code).await?;
        let held = self.hold_anew(who).await;
        let why = held.as_ref().err().map(|e| {
            let said = e.detail.get("podman").and_then(|v| v.as_str());
            said.unwrap_or(&e.message).to_owned()
        });
        self.holders.set_failed(uid, why);
        held
    }

    async fn is_held(&self, who: &PosixIdentity) -> Result<bool> {
        let unit = self.host.bus.unit(&unit_name(who.uid)).await;
        match unit.map_err(|e| e.into_error(self.call.code))? {
            Some(unit) => self.stands(who, &unit).await,
            None => Ok(false),
        }
    }

    /// Whether a unit is the holder of this account, with nothing in it but
    /// the process that Podman would join. All of it but the file with the
    /// number is what root made or the kernel says.
    async fn stands(&self, who: &PosixIdentity, unit: &Unit) -> Result<bool> {
        if unit.phase() != Phase::Live || !is_built_for(unit, who) || !is_at_rest(unit) {
            return Ok(false);
        }
        let (dir, group) = (runtime_dir(who.uid), group_of(unit));
        blocking(move || {
            let inside = group.as_deref().map(processes).unwrap_or_default();
            Ok(matches!(inside[..], [one] if named(&dir) == Some(one)))
        })
        .await
    }

    /// Why the unit of a person does not run. One that nobody needed yet is
    /// no fault. Nothing is started.
    pub async fn fault_of_holder(&self, who: &PosixIdentity) -> Result<Option<String>> {
        let name = unit_name(who.uid);
        let unit = self.host.bus.unit(&name).await;
        let unit = unit.map_err(|e| e.into_error(self.call.code))?;
        if !unit.is_some_and(|u| u.phase() == Phase::Ended) {
            return Ok(None);
        }
        let tries = self.holders.tries();
        let why = tries.get(&who.uid).and_then(|t| t.failed.as_ref());
        Ok(Some(match why {
            Some((_, why)) => format!("{name} failed: {why}"),
            None => format!("{name} failed"),
        }))
    }

    /// Runs one Podman command as a person. Its exit status is a part of the
    /// answer.
    pub async fn podman(&self, who: &PosixIdentity, args: &[String]) -> Result<Output> {
        let argv = command::asked(who, args);
        self.hold(who).await?;
        let answer = self.once(who, &argv).await?;
        if !is_lost(answer.status, &answer.said()) {
            return Ok(answer);
        }
        // The process ended just now.
        self.hold(who).await?;
        self.once(who, &argv).await
    }

    fn lost(&self, who: &PosixIdentity, said: String) -> Error {
        Error::new(
            self.call.code,
            format!(
                "The user namespace of the account {} for containers cannot be held.",
                who.name
            ),
        )
        .with("account", who.name.clone())
        .with("unit", unit_name(who.uid))
        .with("podman", said)
    }

    /// Starts the unit, also where sessions run: they go on. The caller has
    /// the turn of the person.
    async fn hold_anew(&self, who: &PosixIdentity) -> Result<()> {
        self.part_from_another(who).await?;
        let (dir, owner) = (runtime_dir(who.uid), who.clone());
        blocking(move || ensure_user_dir(&dir, &owner))
            .await
            .map_err(|e| self.lost(who, e.message))?;
        let Some(said) = self.start_holder(who).await? else {
            return Ok(());
        };
        // Podman has a repair where records are left and no process is. It
        // ends every container, so it is only for a person who has none.
        if self.is_busy(who).await? || !self.holders.may_migrate(who.uid, self.call.since) {
            return Err(self.lost(who, said));
        }
        tracing::warn!(
            uid = who.uid,
            said,
            "the containers of a person are migrated"
        );
        let migrate = command::asked(who, &["system", "migrate"].map(String::from));
        let done = self.once(who, &migrate).await?;
        if done.status != Some(0) {
            tracing::error!(said = done.said(), "podman could not be repaired");
        }
        match self.start_holder(who).await? {
            None => self.clear_unfinished(who).await,
            Some(said) => Err(self.lost(who, said)),
        }
    }

    /// Ends the unit of an earlier account with the same number, and takes
    /// its directory away. While something of that account runs nothing is
    /// made: Podman would join its namespace again, by its containers.
    async fn part_from_another(&self, who: &PosixIdentity) -> Result<()> {
        let name = unit_name(who.uid);
        let unit = self.host.bus.unit(&name).await;
        let unit = unit.map_err(|e| e.into_error(self.call.code))?;
        if !unit.is_some_and(|u| is_of_another(&u, who)) {
            return Ok(());
        }
        if self.is_busy(who).await? {
            let why = "containers of an earlier account with the same number still run";
            return Err(self.lost(who, why.into()));
        }
        tracing::warn!(uid = who.uid, "the holder of an earlier account is ended");
        self.host.discard(&name, self.call.deadline).await;
        let dir = runtime_dir(who.uid);
        blocking(move || set_aside(&dir))
            .await
            .map_err(|e| self.lost(who, e.message))?;
        clear_aside(RUN_ROOT.into(), &self.host.removing).await;
        Ok(())
    }

    /// Starts the unit once. The answer is what a unit that failed said. It
    /// stays, so that an administrator finds it.
    async fn start_holder(&self, who: &PosixIdentity) -> Result<Option<String>> {
        let name = unit_name(who.uid);
        let failed = |e: Refusal| e.into_error(self.call.code);
        let old = self.host.bus.unit(&name).await.map_err(failed)?;
        // One that starts now is of a request that was over before it.
        if old.as_ref().is_none_or(|u| u.phase() != Phase::Starting) {
            if !self.holders.may_start(who.uid, self.call.since) {
                return Ok(Some("its process ended again and again".into()));
            }
            let cause = match old {
                None => "there is none",
                Some(_) => "its process ended",
            };
            tracing::info!(uid = who.uid, cause, "a user namespace is held");
            self.host.discard(&name, self.call.deadline).await;
            match self.host.bus.start(&name, &unit(who)).await {
                Ok(()) | Err(Refusal::Exists) => {}
                Err(e) => return Err(failed(e)),
            }
        }
        let mut limited: Option<Instant> = None;
        loop {
            let Some(unit) = self.host.bus.unit(&name).await.map_err(failed)? else {
                return Ok(Some("the unit is gone".into()));
            };
            match unit.phase() {
                Phase::Live => match limited {
                    None => {
                        match self.host.bus.set(&name, &at_rest()).await {
                            Ok(()) | Err(Refusal::NoUnit) => {}
                            Err(e) => return Err(failed(e)),
                        }
                        limited = Some(Instant::now());
                        continue;
                    }
                    Some(_) if self.stands(who, &unit).await? => return Ok(None),
                    Some(at) if at.elapsed() >= ALONE => {
                        return Ok(Some("its process is not alone in the unit".into()));
                    }
                    Some(_) => {}
                },
                Phase::Ended => {
                    let said = self.host.last_words(&name, &unit).await.join("\n");
                    tracing::error!(uid = who.uid, said, "a user namespace is not held");
                    return Ok(Some(said));
                }
                Phase::Starting => {}
            }
            // It goes on without this request, and the next one finds it.
            if Instant::now() >= self.call.deadline {
                return Err(self.late());
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Records of the Studio that a repair could not finish. No process of
    /// them is left.
    async fn clear_unfinished(&self, who: &PosixIdentity) -> Result<()> {
        let all = Box::pin(self.records(who)).await?;
        for left in all.iter().filter(|r| r.is_ours() && r.state == "stopping") {
            tracing::warn!(container = left.id, "an unfinished container is removed");
            let args = ["rm", "--force", "--time=0", &left.id].map(String::from);
            self.once(who, &command::asked(who, &args)).await?;
        }
        Ok(())
    }

    /// Whether a unit of the Studio uses Podman as the person now. A
    /// question of another request is over soon, so its end is waited for.
    async fn is_busy(&self, who: &PosixIdentity) -> Result<bool> {
        if self
            .has_unit(who, &["openseat-studio-c-*", "openseat-studio-j-*"])
            .await?
        {
            return Ok(true);
        }
        let limit = self.call.deadline.min(Instant::now() + QUESTIONS);
        while self.has_unit(who, &["openseat-studio-q-*"]).await? {
            if Instant::now() >= limit {
                return Ok(true);
            }
            tokio::time::sleep(POLL).await;
        }
        Ok(false)
    }

    async fn has_unit(&self, who: &PosixIdentity, patterns: &[&str]) -> Result<bool> {
        let failed = |e: Refusal| e.into_error(self.call.code);
        for pattern in patterns {
            for name in self.host.bus.names(pattern).await.map_err(failed)? {
                let unit = self.host.bus.unit(&name).await.map_err(failed)?;
                if unit.is_some_and(|u| uses_podman(&u, who.uid)) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::bus::tests::unit as read;
    use super::super::super::template::tests::spec;
    use super::*;

    #[test]
    fn the_unit_takes_nothing_away_while_podman_starts() {
        let who = spec().identity;
        let unit = read(&unit(&who));
        assert_eq!(unit.text("Type"), "forking");
        assert_eq!(unit.text("User"), "1000");
        assert_eq!(unit.text("Slice"), names::SESSION_SLICE);
        assert_eq!(unit.number("MemorySwapMax"), Some(0));
        let environment = unit.texts("Environment");
        assert!(environment.contains(&"XDG_RUNTIME_DIR=/run/openseat-studio/podman-1000"));
        assert!(environment.contains(&"DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent"));
        for name in [
            "Restart",
            "TasksMax",
            "Delegate",
            "PAMName",
            "NoNewPrivileges",
            "ProtectHome",
            "ProtectSystem",
            "PrivateTmp",
            "PrivateNetwork",
            "PrivateUsers",
            "RestrictNamespaces",
            "CapabilityBoundingSet",
        ] {
            let open = unit.number(name) == Some(u64::MAX);
            assert!(open || !unit.0.contains_key(name), "{name}");
        }
    }

    /// PID 1 opens the file of `PIDFile=` itself, at the start and whenever
    /// the main process ends. A pipe of the person in its place would hold
    /// the whole host.
    #[test]
    fn systemd_is_given_no_file_of_the_person_to_open() {
        let who = spec().identity;
        let theirs = runtime_dir(who.uid).to_string_lossy().into_owned();
        for (name, value) in unit(&who) {
            // The words of a program that runs as the person, and what it
            // finds in its environment.
            if !matches!(name, "ExecStartPre" | "ExecStart" | "Environment") {
                assert!(!format!("{value:?}").contains(&theirs), "{name}");
            }
        }
    }

    /// A unit that is not the one of this account now holds the namespaces of
    /// somebody else, or was made by an older helper.
    #[test]
    fn only_the_unit_of_the_account_as_it_is_now_is_trusted() {
        let who = spec().identity;
        let of = |who: &PosixIdentity| read(&unit(who));
        assert!(is_built_for(&of(&who), &who));
        // The order of the groups says nothing.
        let mut same = who.clone();
        same.groups.reverse();
        assert!(is_built_for(&of(&same), &who));
        for change in [
            |w: &mut PosixIdentity| w.name = "ben".into(),
            |w: &mut PosixIdentity| w.gid += 1,
            |w: &mut PosixIdentity| w.groups.push(7),
            |w: &mut PosixIdentity| w.uid += 1,
        ] {
            let mut other = who.clone();
            change(&mut other);
            assert!(!is_built_for(&of(&other), &who), "{other:?}");
        }
        let mut old = unit(&who);
        old.push(("PIDFile", "/run/a".into()));
        assert!(!is_built_for(&read(&old), &who));
        let mut other = who.clone();
        other.name = "ben".into();
        assert!(is_of_another(&of(&other), &who));
        other.name = who.name.clone();
        other.groups.push(7);
        assert!(!is_of_another(&of(&other), &who));
    }

    /// What a person puts into the unit has room for nothing: one process of
    /// one thread, a hundredth of a processor and a little memory.
    #[test]
    fn the_unit_at_rest_is_worth_nothing_to_stay_in() {
        let who = spec().identity;
        let mut properties = unit(&who);
        assert!(!is_at_rest(&read(&properties)));
        properties.extend(at_rest());
        let unit = read(&properties);
        assert!(is_at_rest(&unit));
        assert_eq!(unit.number("TasksMax"), Some(1));
        assert_eq!(unit.number("MemoryMax"), Some(16 << 20));
        assert_eq!(unit.number("MemorySwapMax"), Some(0));
        assert_eq!(unit.number("CPUQuotaPerSecUSec"), Some(10_000));
    }

    /// What is left of a unit is in the old namespace still. A holder of a
    /// new account would join it, and a migration would end it.
    #[test]
    fn a_unit_is_in_use_until_its_last_process_is_gone() {
        let Some(group) = crate::units::host::tests::a_group_with_a_process() else {
            return;
        };
        let of = |state: &str, group: &str| {
            crate::units::bus::tests::unit(&[
                ("ActiveState", state.to_owned().into()),
                ("ControlGroup", group.to_owned().into()),
                ("User", "1000".into()),
            ])
        };
        assert!(uses_podman(&of("active", ""), 1000));
        assert!(!uses_podman(&of("active", ""), 1001));
        assert!(uses_podman(&of("failed", &group), 1000));
        assert!(!uses_podman(
            &of("failed", "/no-such.slice/a.service"),
            1000
        ));
    }

    #[test]
    fn a_lost_namespace_is_known_by_the_words_of_podman_alone() {
        let said = "Error: invalid internal status, try resetting the pause process with \
                    \"podman system migrate\": could not find any running process";
        assert!(is_lost(Some(1), said));
        assert!(!is_lost(Some(0), said));
        assert!(!is_lost(None, said));
        assert!(!is_lost(Some(1), "Error: cannot open the storage"));
        let said = "Error: cannot re-exec process to join the existing user namespace";
        assert!(is_lost(Some(125), said));
        assert!(!is_lost(Some(0), said));
    }

    /// AT-LNCH-04-11: a request has two starts and one migration, and what
    /// only reads leaves the person alone after a failure.
    #[test]
    fn the_tries_of_a_request_have_an_end() {
        let holders = Holders::default();
        let first = Instant::now();
        assert!(holders.may_start(7, first) && holders.may_start(7, first));
        assert!(!holders.may_start(7, first) && holders.may_start(8, first));
        assert!(holders.may_migrate(7, first) && !holders.may_migrate(7, first));
        assert_eq!(holders.failure(7, first, true), None);
        holders.set_failed(7, Some("no".into()));
        // A later step of the same request, and a listing after it.
        assert_eq!(holders.failure(7, first, false).as_deref(), Some("no"));
        let next = Instant::now() + Duration::from_millis(1);
        assert_eq!(holders.failure(7, next, true).as_deref(), Some("no"));
        assert_eq!(holders.failure(8, next, true), None);
        // The next start of the person tries again.
        assert_eq!(holders.failure(7, next, false), None);
        assert!(holders.may_start(7, next) && holders.may_migrate(7, next));
        holders.set_failed(7, None);
        assert_eq!(holders.failure(7, first, true), None);
    }

    /// What the person puts in the place of the file leads nowhere.
    #[test]
    fn the_file_with_the_process_is_only_read_where_it_is_a_file() {
        let root = std::env::temp_dir().join(format!("studio-pause-{}", std::process::id()));
        let tmp = root.join("libpod/tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        assert_eq!(named(&root), None);
        let file = tmp.join("pause.pid");
        for (text, wanted) in [
            ("41", Some(41)),
            ("41\n", Some(41)),
            ("x", None),
            ("", None),
        ] {
            std::fs::write(&file, text).unwrap();
            assert_eq!(named(&root), wanted, "{text}");
        }
        std::fs::write(&file, " ".repeat(40) + "41").unwrap();
        assert_eq!(named(&root), None);
        std::fs::write(root.join("other"), "41").unwrap();
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(root.join("other"), &file).unwrap();
        assert_eq!(named(&root), None);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
