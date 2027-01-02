//! The property list of a session unit, and the proof that systemd and the
//! kernel took its limits over (SYSD-01, SYSD-04, SYSD-05).

use super::bus::{Property, Unit};
use super::{DENIED_ADDRESSES, UnitSpec};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::Resources;
use openseat_studio_types::id::{InstallationId, SessionId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{NetworkRule, StartMark};
use openseat_studio_types::names;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use zbus::zvariant::Value;

/// What systemd and D-Bus say for "no limit".
pub const INFINITY: u64 = u64::MAX;
pub const SECOND: u64 = 1_000_000;
/// The largest page of memory that a kernel is built with.
const LARGEST_PAGE: u64 = 64 * 1024;

/// The journal fields that say whose unit it is. Only root sets the
/// properties of a unit, and a session cannot change them.
const INSTALLATION: &str = "OPENSEAT_STUDIO_INSTALLATION_ID=";
const SESSION: &str = "OPENSEAT_STUDIO_SESSION_ID=";
const START_MARK: &str = "OPENSEAT_STUDIO_START_MARK=";
const BACKEND: &str = "OPENSEAT_STUDIO_BACKEND=";

pub fn strings(items: impl IntoIterator<Item = String>) -> Value<'static> {
    Value::from(items.into_iter().collect::<Vec<_>>())
}

/// `(path, arguments, whether a failure is ignored)`.
pub fn command(argv: &[String]) -> Value<'static> {
    Value::from(vec![(argv[0].clone(), argv.to_vec(), false)])
}

/// The limits as systemd takes them, each of them stated, so that a limit
/// that is not wanted differs from one that was forgotten.
pub struct Limits {
    cpu_quota: u64,
    cpu_weight: u64,
    memory_max: u64,
    swap_max: Option<u64>,
    tasks_max: u64,
}

impl From<&Resources> for Limits {
    fn from(r: &Resources) -> Self {
        Self {
            cpu_quota: r.cpu.map_or(INFINITY, |c| c.quota_usec_per_sec()),
            // Always, because it is what makes systemd switch the controller
            // on. This is the weight that the kernel gives by itself.
            cpu_weight: r.cpu.map_or(100, |c| c.weight()),
            memory_max: r.memory.map_or(INFINITY, |m| m.get()),
            swap_max: r.memory.map(|_| 0),
            tasks_max: r.processes.map_or(INFINITY, u64::from),
        }
    }
}

impl Limits {
    /// The properties under the names by which they are read back.
    pub fn properties(&self) -> Vec<(&'static str, &'static str, u64)> {
        let mut all = vec![
            ("cpu", "CPUQuotaPerSecUSec", self.cpu_quota),
            ("memory", "MemoryMax", self.memory_max),
            ("processes", "TasksMax", self.tasks_max),
            ("cpu", "CPUWeight", self.cpu_weight),
        ];
        all.extend(self.swap_max.map(|n| ("memory", "MemorySwapMax", n)));
        all
    }
}

/// `(family, address, prefix)`, as D-Bus takes the address lists.
pub fn address(text: &str) -> Option<(i32, Vec<u8>, u32)> {
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 10;
    let (address, prefix) = text.split_once('/')?;
    let (family, bytes) = match address.parse().ok()? {
        IpAddr::V4(a) => (AF_INET, a.octets().to_vec()),
        IpAddr::V6(a) => (AF_INET6, a.octets().to_vec()),
    };
    Some((family, bytes, prefix.parse().ok()?))
}

/// The name without `.service`, which is also what the journal shows.
fn identifier(spec: &UnitSpec) -> String {
    format!("openseat-studio-{}", spec.object)
}

/// Every property of a session unit. Nothing in it comes from a person, a
/// session type or a product.
pub fn session(spec: &UnitSpec) -> Vec<Property> {
    let who = &spec.identity;
    let name = &who.name;
    let home = who.home.to_string_lossy();
    let runtime = spec.runtime_dir.to_string_lossy();
    let environment = [
        format!("HOME={home}"),
        format!("{}={home}", names::HOME_ENV),
        format!("USER={name}"),
        format!("LOGNAME={name}"),
        format!("SHELL={}", who.shell.to_string_lossy()),
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        "LANG=C.UTF-8".into(),
        format!(
            "XDG_RUNTIME_DIR={}",
            names::user_runtime_dir(who.uid).display()
        ),
        format!(
            "OPENSEAT_STUDIO_AGENT_BOOTSTRAP={runtime}/{}",
            names::BOOTSTRAP_FILE
        ),
        format!("OPENSEAT_STUDIO_RUNTIME_DIR={runtime}"),
        format!("OPENSEAT_STUDIO_SESSION_ID={}", spec.labels.session_id),
        format!("OPENSEAT_STUDIO_GENERATION={}", spec.labels.generation),
    ];
    let mut properties: Vec<Property> = vec![
        ("Description", identifier(spec).into()),
        // By number: systemd reads a name of digits as the number of another
        // account. HOME and the like are stated above for the same account.
        ("User", who.uid.to_string().into()),
        ("Group", who.gid.to_string().into()),
        (
            "SupplementaryGroups",
            strings(who.groups.iter().map(u32::to_string)),
        ),
        ("ExecStart", command(&[names::AGENT_PROGRAM.to_owned()])),
        ("WorkingDirectory", home.clone().into_owned().into()),
        ("Environment", strings(environment)),
        ("UMask", 0o022_u32.into()),
        ("LimitNOFILE", 65536_u64.into()),
        ("LimitNOFILESoft", 8192_u64.into()),
        ("AmbientCapabilities", 0_u64.into()),
        ("NoNewPrivileges", false.into()),
        ("Delegate", false.into()),
        // Reported as started only once the program runs.
        ("Type", "exec".into()),
        ("KillMode", "control-group".into()),
        // After the longest grace, inside the deadline of a stop.
        ("TimeoutStopUSec", (35 * SECOND).into()),
        ("SendSIGKILL", true.into()),
        // A failed unit stays until it is deleted.
        ("CollectMode", "inactive".into()),
        ("RemainAfterExit", false.into()),
        ("Restart", "no".into()),
        // The agent lives on where the kernel kills the product.
        ("OOMPolicy", "continue".into()),
        (
            "IPAddressDeny",
            Value::from(
                DENIED_ADDRESSES
                    .iter()
                    .filter_map(|a| address(a))
                    .collect::<Vec<_>>(),
            ),
        ),
        (
            "PrivateNetwork",
            (spec.network == NetworkRule::DenyAll).into(),
        ),
        ("Slice", names::SESSION_SLICE.into()),
        ("StandardOutput", "journal".into()),
        ("StandardError", "journal".into()),
        ("SyslogIdentifier", identifier(spec).into()),
        ("LogExtraFields", log_fields(spec)),
    ];
    let limits = Limits::from(&spec.resources).properties();
    properties.extend(limits.into_iter().map(|(_, name, n)| (name, n.into())));
    properties
}

/// The fields by which the unit of a session is known as ours.
pub fn log_fields(spec: &UnitSpec) -> Value<'static> {
    Value::from(vec![
        format!("{INSTALLATION}{}", spec.labels.installation_id).into_bytes(),
        format!("{SESSION}{}", spec.labels.session_id).into_bytes(),
        format!("{BACKEND}{}", spec.backend).into_bytes(),
        format!("{START_MARK}{}", spec.start_mark.as_str()).into_bytes(),
    ])
}

/// Whose unit it is, and which start made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marks {
    pub installation: InstallationId,
    pub session: SessionId,
    pub backend: String,
    /// A unit from before the marks has none, and is ours all the same.
    pub start: Option<StartMark>,
}

impl Marks {
    /// Whether the start of a spec made the unit.
    pub fn are_of(&self, spec: &UnitSpec) -> bool {
        self.installation == spec.labels.installation_id
            && self.session == spec.labels.session_id
            && self.backend == spec.backend
            // One without a mark was not made by this start either.
            && self.start.as_ref() == Some(&spec.start_mark)
    }
}

/// The marks of a unit that this helper made, and `None` for a foreign one,
/// whatever its name is.
pub fn marks(unit: &Unit) -> Option<Marks> {
    marks_of(unit, names::AGENT_PROGRAM)
}

/// The same of a unit that runs this program.
pub fn marks_of(unit: &Unit, program: &str) -> Option<Marks> {
    if unit.program() != program || unit.text("Slice") != names::SESSION_SLICE {
        return None;
    }
    let fields = unit.byte_texts("LogExtraFields");
    let field = |name: &str| fields.iter().find_map(|f| f.strip_prefix(name));
    Some(Marks {
        installation: field(INSTALLATION)?.parse().ok()?,
        session: field(SESSION)?.parse().ok()?,
        backend: field(BACKEND)?.to_owned(),
        start: field(START_MARK).and_then(|m| StartMark::parse(m).ok()),
    })
}

/// The runtime directory that the sessions of one account share, as the
/// unit was given it.
pub fn user_dir(unit: &Unit) -> Option<String> {
    let of = |text: &str| text.strip_prefix("XDG_RUNTIME_DIR=").map(str::to_owned);
    unit.texts("Environment").into_iter().find_map(of)
}

fn mismatch(resource: &str, what: &str) -> Error {
    Error::new(
        ErrorCode::LauncherStartFailed,
        format!(
            "The limit of the resource {resource} is not enforced, so the session was not started."
        ),
    )
    .with("resource", resource)
    .with("readback", what)
}

/// Compares the properties of a started unit with the request.
pub fn check_properties(unit: &Unit, spec: &UnitSpec) -> Result<()> {
    check_limits(unit, &spec.resources)?;
    if unit.flag("PrivateNetwork") != Some(spec.network == NetworkRule::DenyAll) {
        return Err(Error::new(
            ErrorCode::LauncherStartFailed,
            "The outbound rule is not enforced, so the session was not started.",
        )
        .with("readback", "PrivateNetwork"));
    }
    Ok(())
}

/// Compares the limits of a started unit with those of the request.
pub fn check_limits(unit: &Unit, resources: &Resources) -> Result<()> {
    for (resource, name, wanted) in Limits::from(resources).properties() {
        if unit.number(name) != Some(wanted) {
            return Err(mismatch(resource, name));
        }
    }
    Ok(())
}

/// Compares the main process with the account: systemd looks the number up
/// again, and adds the groups that it finds. `None` where the process has
/// ended.
pub fn check_process(status: &Path, who: &PosixIdentity) -> Result<Option<()>> {
    let Ok(text) = std::fs::read_to_string(status) else {
        return Ok(None);
    };
    let ids = |name: &str| -> BTreeSet<u32> {
        let line = text.lines().find_map(|l| l.strip_prefix(name));
        let words = line.unwrap_or_default().split_whitespace();
        // What is no number is no id of the account either.
        words.map(|w| w.parse().unwrap_or(0)).collect()
    };
    let mut groups: BTreeSet<u32> = who.groups.iter().copied().collect();
    let mut found = ids("Groups:");
    groups.insert(who.gid);
    found.insert(who.gid);
    let is = |name: &str, id: u32| ids(name) == BTreeSet::from([id]);
    if is("Uid:", who.uid) && is("Gid:", who.gid) && found == groups {
        return Ok(Some(()));
    }
    tracing::error!(uid = who.uid, "a unit runs as another account");
    Err(Error::new(
        ErrorCode::LauncherStartFailed,
        "The session did not get the ids of the account, so it was not started.",
    )
    .with("readback", "ids"))
}

/// Compares the files of the control group with the request: what the kernel
/// enforces. `None` where the group is gone, because the unit has ended.
///
/// The controllers of a group are those that its parent passes on, so the
/// file of the unit alone tells of a controller that is off anywhere above.
/// A tighter cap above the unit is no fault.
pub fn check_group(group: &Path, resources: &Resources) -> Result<Option<()>> {
    let read = |file: &str| std::fs::read_to_string(group.join(file)).ok();
    let Some(controllers) = read("cgroup.controllers") else {
        return Ok(None);
    };
    let has = |name: &str| controllers.split_whitespace().any(|c| c == name);
    let limits = Limits::from(resources);
    let number = |file: &str| read(file)?.trim().parse::<u64>().ok();
    // The kernel rounds memory down to a page.
    let to_a_page = |file: &str, wanted: u64| {
        number(file).is_some_and(|n| n <= wanted && wanted - n < LARGEST_PAGE)
    };
    let mut wrong = Vec::new();
    if resources.cpu.is_some() {
        let quota = read("cpu.max").and_then(|text| per_second(&text));
        if !has("cpu") || quota.is_none_or(|q| q > limits.cpu_quota) {
            wrong.push(("cpu", "cpu.max"));
        }
        if number("cpu.weight") != Some(limits.cpu_weight) {
            wrong.push(("cpu", "cpu.weight"));
        }
    }
    if resources.memory.is_some() {
        if !has("memory") || !to_a_page("memory.max", limits.memory_max) {
            wrong.push(("memory", "memory.max"));
        }
        // Below its limit a session is not slowed down: the kernel would hold
        // it there without an end and never kill what is too large.
        if read("memory.high").is_none_or(|text| text.trim() != "max") {
            wrong.push(("memory", "memory.high"));
        }
        if number("memory.swap.max") != Some(0) {
            wrong.push(("memory", "memory.swap.max"));
        }
    }
    if resources.processes.is_some()
        && !(has("pids") && number("pids.max") == Some(limits.tasks_max))
    {
        wrong.push(("processes", "pids.max"));
    }
    match wrong.first() {
        Some((resource, file)) if group.exists() => Err(mismatch(resource, file)),
        // It ended while it was read.
        Some(_) => Ok(None),
        None => Ok(Some(())),
    }
}

/// `cpu.max` as processor time for each second.
fn per_second(text: &str) -> Option<u64> {
    let (quota, period) = text.trim().split_once(' ')?;
    let period = period.parse::<u64>().ok().filter(|p| *p > 0)?;
    quota
        .parse::<u64>()
        .ok()?
        .checked_mul(SECOND)?
        .checked_div(period)
}

#[cfg(test)]
pub mod tests {
    use super::super::bus::tests::unit;
    use super::*;
    use openseat_studio_types::handle::Handle;
    use openseat_studio_types::identity::PosixIdentity;
    use openseat_studio_types::launcher::Labels;
    use openseat_studio_types::units::{Cpu, Size};

    pub fn spec() -> UnitSpec {
        let object = Handle::parse("abcdefghijklmnop").unwrap().object_name(2);
        UnitSpec {
            backend: "host".into(),
            identity: PosixIdentity {
                uid: 1000,
                gid: 1000,
                groups: vec![1000, 2001],
                name: "ana".into(),
                home: "/home/ana".into(),
                shell: "/bin/bash".into(),
            },
            resources: Resources {
                cpu: Cpu::parse("0.5"),
                memory: Some(Size::mib(100)),
                processes: Some(64),
            },
            labels: Labels {
                installation_id: InstallationId::new(),
                session_id: SessionId::new(),
                generation: 2,
            },
            network: NetworkRule::Default,
            runtime_dir: names::session_runtime_dir(&object),
            start_mark: StartMark::random().unwrap(),
            object,
            container: None,
        }
    }

    #[test]
    fn the_template_has_what_a_session_needs_and_nothing_that_binds_it() {
        let spec = spec();
        let unit = unit(&session(&spec));
        assert_eq!(unit.program(), names::AGENT_PROGRAM);
        assert_eq!(unit.text("User"), "1000");
        assert_eq!(unit.texts("SupplementaryGroups"), ["1000", "2001"]);
        assert_eq!(unit.text("Type"), "exec");
        assert_eq!(unit.text("KillMode"), "control-group");
        assert_eq!(unit.flag("PrivateNetwork"), Some(false));
        assert_eq!(unit.flag("NoNewPrivileges"), Some(false));
        let environment = unit.texts("Environment");
        assert_eq!(environment.len(), 12);
        let home = environment.iter().find_map(|l| l.strip_prefix("HOME="));
        let named = format!("OPENSEAT_STUDIO_HOME={}", home.unwrap());
        for line in [
            &*named,
            "XDG_RUNTIME_DIR=/run/openseat-studio/user-1000",
            "OPENSEAT_STUDIO_AGENT_BOOTSTRAP=/run/openseat-studio/s/abcdefghijklmnop-g2/bootstrap.json",
            "OPENSEAT_STUDIO_GENERATION=2",
        ] {
            assert!(environment.contains(&line), "{line}");
        }
        // An edge to another unit would end the session with that unit, and
        // a bounding set would break sudo inside the session.
        for name in [
            "PAMName",
            "BindsTo",
            "PartOf",
            "Wants",
            "Requires",
            "CapabilityBoundingSet",
            "DynamicUser",
            "PrivateUsers",
            "ProtectHome",
            "ProtectSystem",
            "PrivateTmp",
        ] {
            assert!(!unit.0.contains_key(name), "{name}");
        }
    }

    #[test]
    fn a_limit_that_is_not_wanted_is_stated_as_none() {
        let mut spec = spec();
        let limited = unit(&session(&spec));
        assert_eq!(limited.number("CPUQuotaPerSecUSec"), Some(500_000));
        assert_eq!(limited.number("CPUWeight"), Some(50));
        assert_eq!(limited.number("MemoryMax"), Some(100 << 20));
        assert_eq!(limited.number("MemoryHigh"), None);
        assert_eq!(limited.number("MemorySwapMax"), Some(0));
        assert_eq!(limited.number("TasksMax"), Some(64));
        spec.resources = Resources {
            cpu: None,
            memory: None,
            processes: None,
        };
        let open = unit(&session(&spec));
        for name in ["CPUQuotaPerSecUSec", "MemoryMax", "TasksMax"] {
            assert_eq!(open.number(name), Some(INFINITY), "{name}");
        }
        assert_eq!(open.number("MemorySwapMax"), None);
        // Only a weight switches the controller on.
        assert_eq!(open.number("CPUWeight"), Some(100));
    }

    #[test]
    fn marks_name_the_owner_and_a_foreign_unit_has_none() {
        let spec = spec();
        let mut ours = unit(&session(&spec));
        let marks_of = marks(&ours).unwrap();
        assert_eq!(marks_of.installation, spec.labels.installation_id);
        assert_eq!(marks_of.session, spec.labels.session_id);
        assert_eq!(marks_of.backend, "host");
        assert_eq!(marks_of.start, Some(spec.start_mark.clone()));
        assert_eq!(
            user_dir(&ours).as_deref(),
            Some("/run/openseat-studio/user-1000")
        );
        let slice = unit(&[("Slice", "system.slice".into())]);
        ours.0.extend(slice.0);
        assert_eq!(marks(&ours), None);
        // One that an older helper made is ours and has no start mark.
        let mut old = session(&spec);
        for (name, value) in &mut old {
            if *name == "LogExtraFields" {
                *value = Value::from(vec![
                    format!("{INSTALLATION}{}", spec.labels.installation_id).into_bytes(),
                    format!("{SESSION}{}", spec.labels.session_id).into_bytes(),
                    format!("{BACKEND}host").into_bytes(),
                ]);
            }
        }
        assert_eq!(marks(&unit(&old)).unwrap().start, None);
        assert_eq!(marks(&unit(&[])), None);
    }

    #[test]
    fn every_denied_address_reaches_systemd() {
        assert_eq!(
            DENIED_ADDRESSES.iter().filter_map(|a| address(a)).count(),
            DENIED_ADDRESSES.len()
        );
        assert_eq!(
            address("169.254.0.0/16"),
            Some((2, vec![169, 254, 0, 0], 16))
        );
    }

    /// NT-LNCH-04a: a property that systemd did not take over is seen.
    #[test]
    fn nt_lnch_04a_a_weaker_property_is_a_mismatch_that_names_its_resource() {
        let spec = spec();
        assert!(check_properties(&unit(&session(&spec)), &spec).is_ok());
        for (name, resource) in [
            ("CPUQuotaPerSecUSec", "cpu"),
            ("CPUWeight", "cpu"),
            ("MemoryMax", "memory"),
            ("MemorySwapMax", "memory"),
            ("TasksMax", "processes"),
        ] {
            let mut read = unit(&session(&spec));
            read.0.extend(unit(&[(name, INFINITY.into())]).0);
            let error = check_properties(&read, &spec).unwrap_err();
            assert_eq!(error.code, ErrorCode::LauncherStartFailed);
            assert_eq!(error.detail["resource"], resource);
        }
        let mut read = unit(&session(&spec));
        read.0.extend(unit(&[("PrivateNetwork", true.into())]).0);
        assert!(check_properties(&read, &spec).is_err());
    }

    /// An account can be called `1234` and have another number; systemd
    /// would take the name for the number.
    #[test]
    fn a_unit_runs_as_the_number_and_never_as_a_name() {
        let mut spec = spec();
        spec.identity.name = "1234".into();
        spec.identity.uid = 50001;
        let unit = unit(&session(&spec));
        assert_eq!(unit.text("User"), "50001");
        assert_eq!(unit.text("Group"), spec.identity.gid.to_string());
        assert!(spec.identity.check().is_err());
    }

    #[test]
    fn a_process_with_an_id_that_is_not_of_the_account_is_found() {
        let who = spec().identity;
        let path = std::env::temp_dir().join(format!("studio-status-{}", std::process::id()));
        let judge = |uid: &str, gid: &str, groups: &str| {
            let text = format!("Name:\tx\nUid:\t{uid}\nGid:\t{gid}\nGroups:\t{groups} \n");
            std::fs::write(&path, text).unwrap();
            check_process(&path, &who)
        };
        let (uid, gid) = ("1000\t1000\t1000\t1000", "1000\t1000\t1000\t1000");
        assert!(judge(uid, gid, "1000 2001").unwrap().is_some());
        assert!(judge(uid, gid, "2001").unwrap().is_some());
        for (uid, gid, groups) in [
            ("1234\t1234\t1234\t1234", gid, "1000 2001"),
            ("1000\t0\t1000\t1000", gid, "1000 2001"),
            (uid, "0\t0\t0\t0", "1000 2001"),
            (uid, gid, "1000 2001 27"),
            (uid, gid, "1000"),
            ("", gid, "1000 2001"),
        ] {
            let error = judge(uid, gid, groups).unwrap_err();
            assert_eq!(error.code, ErrorCode::LauncherStartFailed);
        }
        std::fs::remove_file(&path).unwrap();
        assert!(check_process(&path, &who).unwrap().is_none());
    }

    /// NT-LNCH-04a, on the files of the kernel.
    #[test]
    fn nt_lnch_04a_a_weaker_file_or_a_missing_controller_is_a_mismatch() {
        let resources = spec().resources;
        let dir = std::env::temp_dir().join(format!("studio-group-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |file: &str, text: &str| std::fs::write(dir.join(file), text).unwrap();
        let good = [
            ("cgroup.controllers", "cpuset cpu io memory pids\n"),
            ("cpu.max", "50000 100000\n"),
            ("cpu.weight", "50\n"),
            ("memory.high", "max\n"),
            // A page less than was asked for.
            ("memory.max", "104853504\n"),
            ("memory.swap.max", "0\n"),
            ("pids.max", "64\n"),
        ];
        let reset = || good.iter().for_each(|(file, text)| write(file, text));
        reset();
        assert!(check_group(&dir, &resources).unwrap().is_some());
        for (file, text, resource) in [
            ("cpu.max", "max 100000\n", "cpu"),
            ("cpu.max", "50001 100000\n", "cpu"),
            ("cpu.weight", "100\n", "cpu"),
            ("memory.high", "94371840\n", "memory"),
            ("memory.max", "104857601\n", "memory"),
            // Another limit, and no rounding.
            ("memory.max", "52428800\n", "memory"),
            ("pids.max", "63\n", "processes"),
            ("memory.swap.max", "max\n", "memory"),
            ("pids.max", "max\n", "processes"),
            ("cgroup.controllers", "cpu pids\n", "memory"),
            ("cgroup.controllers", "memory pids\n", "cpu"),
            ("cgroup.controllers", "cpu memory\n", "processes"),
        ] {
            reset();
            write(file, text);
            let error = check_group(&dir, &resources).unwrap_err();
            assert_eq!(error.detail["resource"], resource, "{file} {text}");
        }
        // Without a processor limit there is no such file to miss.
        reset();
        for file in ["cpu.max", "cpu.weight"] {
            std::fs::remove_file(dir.join(file)).unwrap();
        }
        write("cgroup.controllers", "memory pids\n");
        let no_cpu = Resources {
            cpu: None,
            ..resources
        };
        assert!(check_group(&dir, &no_cpu).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(check_group(&dir, &resources).unwrap().is_none());
    }
}
