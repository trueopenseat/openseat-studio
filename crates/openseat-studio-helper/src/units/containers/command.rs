//! The units that run Podman as a person, and every argument that it gets
//! (CNTR-01, CNTR-05). All of it is made from typed fields.

use super::super::bus::Property;
use super::super::host::failed;
use super::super::template::{self, Limits, SECOND, address, strings};
use super::super::{DENIED_ADDRESSES, UnitSpec};
use super::{ContainerSpec, Root, holder, storage};
use openseat_studio_types::error::Result;
use openseat_studio_types::helper::Resources;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::launcher::NetworkRule;
use openseat_studio_types::names;
use openseat_studio_types::units::Size;
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use zbus::zvariant::Value;

pub const PODMAN: &str = "/usr/bin/podman";
pub const PASTA: &str = "/usr/bin/pasta";
/// The address at which a container asks for names. pasta passes a question
/// there on to the resolver of the host, and everything else to the network
/// of the host as it is. So it is an address of the documentation (RFC 5737),
/// which nobody has, and none of those that a unit denies: to let one of
/// these through for names would let through whatever the host has there.
const RESOLVER: &str = "192.0.2.1";

/// The environment of every Podman command. Its home is a directory of root,
/// so that no file of the person changes what runs on the host.
pub fn environment(who: &PosixIdentity) -> Vec<String> {
    let home = names::PODMAN_HOME;
    let data = storage::data_dir(&who.name);
    let (name, data) = (&who.name, data.display());
    let mut all = vec![
        format!("HOME={home}"),
        format!("XDG_CONFIG_HOME={home}"),
        format!("REGISTRY_AUTH_FILE={home}/auth.json"),
        format!("XDG_DATA_HOME={data}"),
        format!("XDG_CACHE_HOME={data}"),
        format!("TMPDIR={data}"),
        format!("USER={name}"),
        format!("LOGNAME={name}"),
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin".into(),
    ];
    all.extend(holder::environment(who.uid));
    all
}

/// The limits of a question. They keep a broken storage from taking the
/// memory of the host.
pub const fn asking() -> Resources {
    Resources {
        cpu: None,
        memory: Some(Size::gib(1)),
        processes: Some(512),
    }
}

/// The limits of a pull, which unpacks an image.
pub const fn pulling() -> Resources {
    Resources {
        cpu: None,
        memory: Some(Size::gib(2)),
        processes: Some(512),
    }
}

/// The memory of what runs beside a container in its unit: `pasta` holds 28 MiB
/// from its start and the client 9 MiB, and the kernel counts some more.
const BESIDE: u64 = 64 << 20;

/// The limits of the container itself. They are a little lower than those of
/// its unit, which has the profile and also holds the client, `conmon` and
/// `pasta`. With the same number twice a container at its limit leaves these
/// nothing: `conmon` notes that a process was killed, that needs memory too,
/// and the kernel then kills the client, with which the session ends. The
/// same goes for a thread that the client cannot start.
fn inside(profile: &Resources) -> Resources {
    let memory = profile.memory.map(|m| m.get());
    Resources {
        cpu: profile.cpu,
        memory: memory.map(|m| Size::bytes(m - (m / 4 * 3).min(BESIDE))),
        processes: profile.processes.map(|n| n - (n / 4).min(16)),
    }
}

/// What all units with Podman have in common. A directive that takes a
/// privilege away for good is not among them: the set-user-ID programs that
/// make the user namespace would fail.
fn common(who: &PosixIdentity, name: &str, limits: &Resources) -> Vec<Property> {
    let mut denied: Vec<_> = Vec::new();
    denied.extend(DENIED_ADDRESSES.iter().filter_map(|a| address(a)));
    let mut properties: Vec<Property> = vec![
        ("Description", name.to_owned().into()),
        // By number, as in the unit of a session on the host.
        ("User", who.uid.to_string().into()),
        ("Group", who.gid.to_string().into()),
        (
            "SupplementaryGroups",
            strings(who.groups.iter().map(u32::to_string)),
        ),
        ("Environment", strings(environment(who))),
        ("UMask", 0o022_u32.into()),
        ("LimitNOFILE", 524_288_u64.into()),
        ("LimitNOFILESoft", 1024_u64.into()),
        ("Type", "exec".into()),
        ("KillMode", "control-group".into()),
        ("SendSIGKILL", true.into()),
        ("TimeoutStopUSec", (35 * SECOND).into()),
        ("OOMPolicy", "continue".into()),
        ("Slice", names::SESSION_SLICE.into()),
        // Podman puts a container in a control group below the unit, under
        // its limits. Every unit that runs Podman is given it, so a query
        // reads the same cgroup facts a launch does (HLPR-05).
        ("Delegate", true.into()),
        (
            "DelegateControllers",
            strings(["cpu", "memory", "pids"].map(String::from)),
        ),
        ("IPAddressDeny", Value::from(denied)),
        ("CollectMode", "inactive".into()),
        (
            "SyslogIdentifier",
            name.trim_end_matches(".service").to_owned().into(),
        ),
    ];
    let limits = Limits::from(limits).properties();
    properties.extend(limits.into_iter().map(|(_, name, n)| (name, n.into())));
    properties
}

/// The most control groups below a unit that is handed to a person. A
/// container has a few.
const MOST_GROUPS: u32 = 1000;

/// Limits the groups that the person can make below their unit. When it ends
/// PID 1 walks through each of them and does nothing else: 80,000 took it 20
/// seconds. systemd has no property for it. The file stays root's.
pub fn bound_groups(group: &Path) -> Result<()> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(group.join("cgroup.max.descendants"));
    match file.and_then(|mut f| f.write_all(MOST_GROUPS.to_string().as_bytes())) {
        Err(e) if group.exists() => {
            tracing::error!(error = %e, "the control groups of a unit have no limit");
            Err(failed("The control groups of the unit cannot be limited."))
        }
        // Without its group the unit has ended.
        _ => Ok(()),
    }
}

/// A question to Podman.
pub fn asked(who: &PosixIdentity, args: &[String]) -> Vec<String> {
    let mut argv = vec![PODMAN.to_owned(), "--log-level=error".into()];
    argv.extend(holder::options(who));
    argv.extend_from_slice(args);
    argv
}

/// The unit of a question. Its status is readable until it is stopped.
pub fn query(who: &PosixIdentity, name: &str, argv: &[String], limit: Duration) -> Vec<Property> {
    let mut properties = common(who, name, &asking());
    let data = storage::data_dir(&who.name).display().to_string();
    let make = ["/usr/bin/install", "-d", "-m", "0700", &data].map(String::from);
    properties.extend([
        // In the home a command of Podman can leave a directory behind.
        ("WorkingDirectory", "/".into()),
        // Podman does not make the directory for its temporary files.
        ("ExecStartPre", template::command(&make)),
        ("ExecStart", template::command(argv)),
        ("RuntimeMaxUSec", micros(limit).into()),
        ("RemainAfterExit", true.into()),
    ]);
    properties
}

/// The unit that brings an image.
pub fn job(who: &PosixIdentity, name: &str, argv: &[String]) -> Vec<Property> {
    let mut properties = common(who, name, &pulling());
    properties.extend([
        ("WorkingDirectory", "/".into()),
        ("ExecStart", template::command(argv)),
        ("RuntimeMaxUSec", (3600 * SECOND).into()),
        ("StandardOutput", "journal".into()),
        ("StandardError", "journal".into()),
    ]);
    properties
}

/// The arguments of the job that brings an image: what, the name that it
/// gets when it is ready, and whom the session will have.
pub fn pull(
    who: &PosixIdentity,
    image: &ImageRef,
    ready: &str,
    ids: Option<(u32, u32)>,
) -> Vec<String> {
    vec![
        names::AGENT_PROGRAM.to_owned(),
        "pull-image".into(),
        image.to_string(),
        ready.to_owned(),
        user_namespace(ids),
        user(who, ids),
        storage::place(&who.name).display().to_string(),
        holder::run_root(who.uid).display().to_string(),
    ]
}

/// The person is the same number inside, or the one that the image wants.
fn user_namespace(ids: Option<(u32, u32)>) -> String {
    ids.map_or_else(
        || "keep-id".into(),
        |(uid, gid)| format!("keep-id:uid={uid},gid={gid}"),
    )
}

fn user(who: &PosixIdentity, ids: Option<(u32, u32)>) -> String {
    let (uid, gid) = ids.unwrap_or((who.uid, who.gid));
    format!("{uid}:{gid}")
}

/// The unit that runs the client of a session.
pub fn launch(spec: &UnitSpec, container: &ContainerSpec) -> Vec<Property> {
    let who = &spec.identity;
    let mut properties = common(who, &names::container_unit(&spec.object), &spec.resources);
    let home = who.home.to_string_lossy().into_owned();
    properties.extend([
        ("WorkingDirectory", home.into()),
        ("ExecStart", template::command(&run(spec, container))),
        // The container has a log of its own. What the client itself says
        // is the reason of a failed start.
        ("StandardOutput", "null".into()),
        ("StandardError", "journal".into()),
        ("LogExtraFields", template::log_fields(spec)),
    ]);
    properties
}

/// The labels of a container. They are how it is found again, by the start
/// that made it and by a listing.
pub fn labels(spec: &UnitSpec) -> [(&'static str, String); 6] {
    [
        (names::LABEL_MANAGED_BY, "openseat-studio".to_owned()),
        (
            names::LABEL_INSTALLATION,
            spec.labels.installation_id.to_string(),
        ),
        (names::LABEL_SESSION, spec.labels.session_id.to_string()),
        (names::LABEL_GENERATION, spec.labels.generation.to_string()),
        (names::LABEL_START_MARK, spec.start_mark.as_str().to_owned()),
        (names::LABEL_BACKEND, spec.backend.clone()),
    ]
}

/// The command that runs a session: attached, so that the container lives in
/// the control group of the unit and ends with it.
fn run(spec: &UnitSpec, container: &ContainerSpec) -> Vec<String> {
    let who = &spec.identity;
    let ids = container.ids;
    let home = who.home.to_string_lossy();
    let runtime = spec.runtime_dir.to_string_lossy();
    let mut argv: Vec<String> = vec![PODMAN.into()];
    argv.extend(holder::options(who));
    argv.extend([
        // Its events would stand in the journal among the words that tell
        // why a start failed.
        "--events-backend=none".into(),
        "run".into(),
        // The image was brought before, or the start says that it is not here.
        "--pull=never".into(),
        format!("--name={}", names::session_container(&spec.object)),
        format!("--userns={}", user_namespace(ids)),
        format!("--user={}", user(who, ids)),
        "--cgroups=split".into(),
        "--log-driver=k8s-file".into(),
    ]);
    match spec.network {
        NetworkRule::Default => {
            // Nothing is forwarded in either direction, and the gateway is
            // not the host.
            argv.push(format!(
                "--network=pasta:-t,none,-u,none,-T,none,-U,none,--no-map-gw,--dns-forward,{RESOLVER}"
            ));
            argv.push(format!("--dns={RESOLVER}"));
        }
        // Another rule was refused before.
        NetworkRule::DenyAll | NetworkRule::AllowList => argv.push("--network=none".into()),
    }
    // What an image brings beside its files has no part in a session: a
    // volume would stay behind, and a health check is a timer of the person.
    argv.extend(
        [
            "--image-volume=ignore",
            "--no-healthcheck",
            "--systemd=false",
            "--stop-signal=SIGTERM",
        ]
        .map(String::from),
    );
    let limits = inside(&spec.resources);
    if let Some(cpu) = limits.cpu {
        argv.push(format!("--cpus={cpu}"));
    }
    if let Some(memory) = limits.memory {
        // The two together are memory and swap, so there is no swap.
        argv.push(format!("--memory={}b", memory.get()));
        argv.push(format!("--memory-swap={}b", memory.get()));
    }
    argv.push(format!(
        "--pids-limit={}",
        limits.processes.map_or(-1, i64::from)
    ));
    argv.extend(labels(spec).map(|(name, value)| format!("--label={name}={value}")));
    let variables = [
        format!("HOME={home}"),
        format!("{}={home}", names::HOME_ENV),
        format!("USER={}", who.name),
        format!("LOGNAME={}", who.name),
        format!("SHELL={}", who.shell.to_string_lossy()),
        "LANG=C.UTF-8".into(),
        format!("XDG_RUNTIME_DIR={runtime}/{}", names::XDG_DIR),
        format!(
            "OPENSEAT_STUDIO_AGENT_BOOTSTRAP={runtime}/{}",
            names::BOOTSTRAP_FILE
        ),
        format!("OPENSEAT_STUDIO_RUNTIME_DIR={runtime}"),
        format!("OPENSEAT_STUDIO_SESSION_ID={}", spec.labels.session_id),
        format!("OPENSEAT_STUDIO_GENERATION={}", spec.labels.generation),
    ];
    argv.extend(variables.map(|v| format!("--env={v}")));
    let agent = names::AGENT_PROGRAM;
    // The directory of the socket and not the socket: after a restart of the
    // server the name in it is another socket.
    let socket = names::AGENT_SOCKET_DIR;
    argv.extend([
        bind(&home, ",bind-propagation=rprivate"),
        bind(&runtime, ""),
        bind(socket, ",ro"),
        bind(agent, ",ro"),
        format!("--workdir={home}"),
        format!("--entrypoint={agent}"),
    ]);
    match &container.root {
        Root::Image(image) => argv.push(image.to_string()),
        Root::Empty(dir) => {
            argv.push("--rootfs".into());
            argv.push(dir.to_string_lossy().into_owned());
        }
    }
    argv
}

/// A mount of the same path. The option is a line of comma-separated values,
/// so a path with such a sign is quoted.
fn bind(path: &str, more: &str) -> String {
    let field = |key: &str| {
        let plain = !path.contains([',', '"', '\n', '\r']);
        if plain {
            format!("{key}={path}")
        } else {
            format!("\"{key}={}\"", path.replace('"', "\"\""))
        }
    };
    format!("--mount=type=bind,{},{}{more}", field("src"), field("dst"))
}

pub fn micros(span: Duration) -> u64 {
    u64::try_from(span.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
pub mod tests {
    use super::super::super::bus::tests::unit;
    use super::super::super::template::tests::spec as session;
    use super::*;

    pub fn spec() -> (UnitSpec, ContainerSpec) {
        let container = ContainerSpec {
            root: Root::Image(ImageRef::parse("registry.example/team/python:3.14").unwrap()),
            ids: None,
        };
        let mut spec = session();
        spec.container = Some(container.clone());
        (spec, container)
    }

    /// AT-LNCH-04-1, AT-LNCH-04-9, AT-IDEN-05-2: whose container it is, and
    /// what it must not have.
    #[test]
    fn at_lnch_04_1_the_client_maps_the_person_to_themselves() {
        let (mut spec, mut container) = spec();
        let argv = run(&spec, &container);
        for word in [
            "--cgroup-manager=cgroupfs",
            "--root=/var/lib/openseat-studio-storage/ana",
            "--runroot=/run/openseat-studio/podman-1000/containers",
            "--pull=never",
            "--name=openseat-studio-s-abcdefghijklmnop-g2",
            "--userns=keep-id",
            "--user=1000:1000",
            "--cgroups=split",
            "--cpus=0.5",
            "--memory=37748736b",
            "--memory-swap=37748736b",
            "--pids-limit=48",
            "--mount=type=bind,src=/home/ana,dst=/home/ana,bind-propagation=rprivate",
            "--mount=type=bind,src=/run/openseat-studio/agent,dst=/run/openseat-studio/agent,ro",
            "--entrypoint=/usr/lib/openseat-studio/openseat-studio-agent",
            "--workdir=/home/ana",
            "--env=HOME=/home/ana",
            "--env=OPENSEAT_STUDIO_HOME=/home/ana",
        ] {
            assert!(argv.iter().any(|a| a == word), "{word}");
        }
        // The image is last, so nothing after it is an argument of the agent.
        assert_eq!(argv.last().unwrap(), "registry.example/team/python:3.14");
        for bad in [
            "--privileged",
            "--publish",
            "keep-groups",
            "no-new-privileges",
            "--detach",
            ":Z",
            ":z",
            "--rm",
        ] {
            assert!(!argv.iter().any(|a| a.contains(bad)), "{bad}");
        }
        assert!(argv.iter().any(|a| a.starts_with("--network=pasta:")));
        spec.network = NetworkRule::DenyAll;
        container.ids = Some((33, 34));
        let argv = run(&spec, &container);
        assert!(argv.contains(&"--network=none".to_owned()));
        assert!(!argv.iter().any(|a| a.starts_with("--dns")));
        assert!(argv.contains(&"--userns=keep-id:uid=33,gid=34".to_owned()));
        assert!(argv.contains(&"--user=33:34".to_owned()));
    }

    /// A home is a path of a directory service, and can hold any sign.
    #[test]
    fn a_path_cannot_add_an_option_to_its_mount() {
        assert_eq!(
            bind("/home/a,ro=x", ""),
            "--mount=type=bind,\"src=/home/a,ro=x\",\"dst=/home/a,ro=x\""
        );
        assert_eq!(
            bind("/a\"b", ",ro"),
            "--mount=type=bind,\"src=/a\"\"b\",\"dst=/a\"\"b\",ro"
        );
    }

    #[test]
    fn every_unit_runs_as_the_person_and_takes_no_file_of_the_home() {
        let (spec, container) = spec();
        let who = &spec.identity;
        let limit = Duration::from_secs(10);
        for properties in [
            launch(&spec, &container),
            query(
                who,
                "openseat-studio-q-x-1.service",
                &asked(who, &["ps".into()]),
                limit,
            ),
            job(who, "openseat-studio-j-pull-1000-x.service", &["/a".into()]),
        ] {
            let unit = unit(&properties);
            assert_eq!(unit.text("User"), "1000");
            assert_eq!(unit.text("Slice"), names::SESSION_SLICE);
            assert_eq!(unit.number("MemorySwapMax"), Some(0));
            let environment = unit.texts("Environment");
            assert!(environment.contains(&"HOME=/usr/lib/openseat-studio/podman"));
            assert!(environment.contains(&"XDG_RUNTIME_DIR=/run/openseat-studio/podman-1000"));
            assert_eq!(environment.len(), 11);
            assert!(!environment.iter().any(|e| e.contains("CONTAINERS_")));
            // Each of these breaks the programs that make the namespace.
            for name in [
                "NoNewPrivileges",
                "PrivateUsers",
                "RestrictNamespaces",
                "ProtectHome",
                "CapabilityBoundingSet",
                "AmbientCapabilities",
                "PAMName",
                "MemoryHigh",
                "Restart",
                "PrivateNetwork",
                "PIDFile",
                // An address that is let through is let through to the host.
                "IPAddressAllow",
            ] {
                assert!(!unit.0.contains_key(name), "{name}");
            }
        }
    }

    /// PID 1 walks through every group below a unit when it ends, and a
    /// person can make them, for each unit of Podman is handed to them.
    #[test]
    fn the_groups_below_a_unit_have_a_limit() {
        let (spec, container) = spec();
        let who = &spec.identity;
        let limit = Duration::from_secs(10);
        for properties in [
            launch(&spec, &container),
            job(who, "openseat-studio-j-pull-1000-x.service", &["/a".into()]),
            query(
                who,
                "openseat-studio-q-x-1.service",
                &[PODMAN.into()],
                limit,
            ),
        ] {
            let unit = unit(&properties);
            assert_eq!(unit.flag("Delegate"), Some(true));
            assert_eq!(unit.texts("DelegateControllers"), ["cpu", "memory", "pids"]);
        }

        let group = std::env::temp_dir().join(format!("studio-groups-{}", std::process::id()));
        std::fs::create_dir_all(&group).unwrap();
        // The file is the kernel's and is never made.
        assert!(bound_groups(&group).is_err());
        let file = group.join("cgroup.max.descendants");
        assert!(!file.exists());
        std::fs::write(&file, "max\n").unwrap();
        bound_groups(&group).unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().starts_with("1000"));
        std::fs::remove_dir_all(&group).unwrap();
        // The unit has ended.
        bound_groups(&group).unwrap();
    }

    /// The address of the resolver is none that the unit denies, or no name
    /// would be found, and none that a host has.
    #[test]
    fn the_resolver_needs_no_hole_in_the_denied_addresses() {
        let resolver: std::net::Ipv4Addr = RESOLVER.parse().unwrap();
        assert!(resolver.is_documentation());
        for denied in DENIED_ADDRESSES {
            let (net, prefix) = denied.split_once('/').unwrap();
            if let Ok(net) = net.parse::<std::net::Ipv4Addr>() {
                let shift = 32 - prefix.parse::<u32>().unwrap();
                assert_ne!(
                    u32::from(net) >> shift,
                    u32::from(resolver) >> shift,
                    "{denied}"
                );
            }
        }
    }

    #[test]
    fn a_pull_is_told_the_mapping_of_the_session() {
        let (spec, container) = spec();
        let Root::Image(image) = &container.root else {
            panic!()
        };
        let argv = pull(&spec.identity, image, "localhost/r:1", None);
        assert_eq!(argv[4..6], ["keep-id", "1000:1000"]);
        assert_eq!(argv[6], "/var/lib/openseat-studio-storage/ana");
        let argv = pull(&spec.identity, image, "localhost/r:1", Some((33, 33)));
        assert_eq!(argv[4..6], ["keep-id:uid=33,gid=33", "33:33"]);
    }
}
