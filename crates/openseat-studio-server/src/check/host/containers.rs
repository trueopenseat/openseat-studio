//! The probes of a backend with containers, over the facts that the helper
//! read for it (CNTR-01 to CNTR-04).

use super::super::report::{Area, Probe};
use super::super::settings::number;
use super::{known, not_known};
use openseat_studio_types::config::Backend;
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::helper::{Containing, HostFacts, fact};
use openseat_studio_types::launcher::{ContainerMode, ProbeOutcome};
use openseat_studio_types::names;
use serde_json::Value;

/// The oldest Podman with which the containers were tried.
const PODMAN: (u64, u64, u64) = (4, 9, 3);

pub(super) const PROBES: [&str; 6] = [
    "CHK-HOST-05",
    "CHK-HOST-06",
    "CHK-HOST-07",
    "CHK-HOST-08",
    "CHK-HOST-09",
    "CHK-HOST-11",
];

pub(super) fn probes(backend: &Backend, facts: &HostFacts) -> Vec<Probe> {
    let people = known(facts, fact::CONTAINER_PEOPLE)
        .and_then(|p| serde_json::from_value::<Vec<Containing>>(p.clone()).ok());
    let people = people.as_deref();
    let mode = backend.container_mode().unwrap_or_default();
    [
        podman(facts, people),
        id_tools(facts),
        ranges(facts, people),
        storage(facts, people),
        holders(people),
        same_mode(facts, people, mode),
    ]
    .map(|probe| probe.about(&backend.name))
    .into()
}

/// Everything that is wrong, as one probe with a line for each.
struct Findings {
    id: &'static str,
    wrong: Vec<String>,
    fixes: Vec<String>,
    notes: Vec<String>,
}

impl Findings {
    const fn new(id: &'static str) -> Self {
        Self {
            id,
            wrong: Vec::new(),
            fixes: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn wrong(&mut self, code: ErrorCode, what: impl std::fmt::Display, fix: impl Into<String>) {
        self.wrong.push(format!("{what} ({code})"));
        let fix = fix.into();
        if !self.fixes.contains(&fix) {
            self.fixes.push(fix);
        }
    }

    fn probe(self, good: String) -> Probe {
        let mut wrong = self.wrong.into_iter();
        let mut notes = self.notes.into_iter();
        let mut probe = if let Some(first) = wrong.next() {
            Probe::problem(self.id, Area::Host, first, self.fixes.join("; "))
        } else if let Some(first) = notes.next() {
            Probe::warning(self.id, Area::Host, first)
        } else {
            return Probe::ok(self.id, Area::Host, good);
        };
        probe.lines.extend(wrong.chain(notes));
        probe
    }
}

fn no_people(id: &str) -> Probe {
    Probe::not_run(
        id,
        Area::Host,
        "the host helper told nothing about the accounts that can have containers",
        "name two accounts in backends[].canary_user_a and backends[].canary_user_b that a \
         session could have, and run the command again",
    )
}

fn podman(facts: &HostFacts, people: Option<&[Containing]>) -> Probe {
    const ID: &str = "CHK-HOST-05";
    const NETWORK: &str = "install the package netavark and set network_backend = \"netavark\" below [network] in /etc/containers/containers.conf";
    let Some(tools) = known(facts, fact::CONTAINER_TOOLS) else {
        return not_known(ID, "what the host has for containers");
    };
    let has = |name: &str| tools[name].as_bool() == Some(true);
    let mut found = Findings::new(ID);
    let version = known(facts, fact::PODMAN_VERSION).and_then(Value::as_str);
    if !has("podman") {
        found.wrong(
            ErrorCode::LauncherUnavailable,
            "host Podman: /usr/bin/podman is missing",
            "install the package podman of the distribution",
        );
    }
    match version {
        // A program without a package has no version that is known.
        None if has("podman") => return not_known(ID, "the version of Podman"),
        Some(v) if number(v) < PODMAN => found.wrong(
            ErrorCode::LauncherUnavailable,
            format!("host Podman: version {v}, and 4.9.3 is the oldest that will do"),
            "install the newest Podman of the distribution",
        ),
        _ => {}
    }
    if !has("pasta") {
        found.wrong(
            ErrorCode::LauncherUnavailable,
            "host Podman: the program pasta is missing, so a container has no network",
            "install the package passt",
        );
    }
    if !has("netavark") {
        found.wrong(
            ErrorCode::LauncherUnavailable,
            "host Podman: the package netavark is missing",
            NETWORK,
        );
    }
    let network = known(facts, fact::NETWORK_BACKEND).and_then(Value::as_str);
    if network != Some("netavark") {
        found.wrong(
            ErrorCode::ConfigBadValue,
            "host Podman: its files do not choose the network backend netavark, and the first \
             command of a person can choose another for good",
            NETWORK,
        );
    }
    let restricted = known(facts, fact::USERNS_RESTRICTED).and_then(Value::as_u64);
    let profile = known(facts, fact::PODMAN_PROFILE).and_then(Value::as_bool);
    match (restricted, profile) {
        (Some(1..), Some(false)) => found.wrong(
            ErrorCode::LauncherUnavailable,
            "host Podman: AppArmor has no profile for /usr/bin/podman, and this kernel gives a \
             user namespace to programs with a profile only",
            "load the profile of the distribution: apparmor_parser -r /etc/apparmor.d/podman",
        ),
        (Some(1..), None) => found
            .notes
            .push("host Podman: whether AppArmor has its profile cannot be seen".into()),
        _ => {}
    }
    for person in people.into_iter().flatten() {
        if let Some(fault) = &person.podman_fault {
            found.wrong(
                ErrorCode::LauncherUnavailable,
                format!("host Podman of {}: {fault}", person.name),
                "do what the lines name, and run the command again",
            );
        }
    }
    let setting = match restricted {
        Some(value) => format!("apparmor_restrict_unprivileged_userns {value}"),
        None => "no restriction of user namespaces".to_owned(),
    };
    found.probe(format!(
        "host Podman: version {}, {setting}",
        version.unwrap_or("not known")
    ))
}

fn id_tools(facts: &HostFacts) -> Probe {
    const ID: &str = "CHK-HOST-06";
    let Some(tools) = known(facts, fact::CONTAINER_TOOLS) else {
        return not_known(ID, "what the host has for containers");
    };
    let mut found = Findings::new(ID);
    for name in ["newuidmap", "newgidmap"] {
        if tools[name].as_bool() != Some(true) {
            found.wrong(
                ErrorCode::IdentitySubidMissing,
                format!("host uidmap helpers: /usr/bin/{name} is missing or has no rights"),
                "install the package uidmap again, so that both programs have their rights",
            );
        }
    }
    found.probe("host uidmap helpers: present".into())
}

fn ranges(facts: &HostFacts, people: Option<&[Containing]>) -> Probe {
    const ID: &str = "CHK-HOST-07";
    let (Some(people), Some(source)) = (
        people,
        known(facts, fact::SUBID_SOURCE).and_then(Value::as_str),
    ) else {
        return no_people(ID);
    };
    let mut found = Findings::new(ID);
    let mut good = Vec::new();
    for person in people {
        let who = &person.name;
        if let Some(why) = person.refused.as_ref().or(person.ranges_fault.as_ref()) {
            found.wrong(
                ErrorCode::IdentitySubidMissing,
                format!("host subordinate ranges of {who} (source {source}): {why}"),
                "give each named account one entry UID:START:65536 in /etc/subuid and in \
                 /etc/subgid, with no overlap and above every real uid and gid",
            );
        } else if let Some([uids, gids]) = &person.ranges {
            let text = |all: &[(u32, u32)]| {
                let all: Vec<_> = all.iter().map(|(at, n)| format!("{n} from {at}")).collect();
                all.join(" and ")
            };
            good.push(format!("{who} uid {}, gid {}", text(uids), text(gids)));
        }
    }
    if source != "files" {
        found.notes.push(format!(
            "host subordinate ranges: they come from {source}, where an overlap with another \
             account cannot be seen from here"
        ));
    }
    let mut probe = found.probe(format!(
        "host subordinate ranges: present, no overlap (source {source})"
    ));
    // Each line of a problem reads as one.
    if probe.outcome != ProbeOutcome::Problem {
        probe.lines.extend(good);
    }
    probe
}

fn storage(facts: &HostFacts, people: Option<&[Containing]>) -> Probe {
    const ID: &str = "CHK-HOST-08";
    let Some(people) = people else {
        return no_people(ID);
    };
    let mut found = Findings::new(ID);
    let config = known(facts, fact::STORAGE_CONFIG);
    let own = config.and_then(|c| c["path"].as_str());
    let root = names::CONTAINER_STORAGE_ROOT;
    if own.is_some_and(|path| std::path::Path::new(path).starts_with(root)) {
        found.wrong(
            ErrorCode::ConfigBadValue,
            format!(
                "host container storage: /etc/containers/storage.conf leads the Podman of each \
                 person to {root} too, where it can end the sessions of the Studio"
            ),
            "take rootless_storage_path out of /etc/containers/storage.conf, or set another \
             directory",
        );
    }
    let more = config.and_then(|c| c["more"].as_array());
    if more.is_some_and(|m| !m.is_empty()) {
        found.notes.push(
            "host container storage: additionalimagestores is set, which was not tried with the \
             ids of a person"
                .into(),
        );
    }
    let mut kinds = Vec::new();
    for person in people {
        // Who is no account any more is told of with the ranges.
        if person.refused.is_some() {
            continue;
        }
        let kind = person.filesystem.as_deref().unwrap_or("not known");
        if let Some(fault) = &person.storage_fault {
            found.wrong(
                ErrorCode::ConfigBadValue,
                format!("host container storage of {}: {fault}", person.name),
                format!(
                    "make each named directory on a local file system, for its account alone: \
                     install -d -m 0700 -o <name> -g <group> {root}/<name>; to limit its size \
                     give it a file system or a project quota, because a quota for the account \
                     does not count its subordinate ids"
                ),
            );
        } else if !person.tried {
            found.notes.push(format!(
                "host container storage of {}: its file system {kind} was not tried",
                person.name
            ));
        }
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    found.probe(format!(
        "host container storage: local graphroot on {}",
        kinds.join(", ")
    ))
}

/// Without the process that holds the user namespace nothing starts.
fn holders(people: Option<&[Containing]>) -> Probe {
    const ID: &str = "CHK-HOST-09";
    let Some(people) = people else {
        return no_people(ID);
    };
    let mut found = Findings::new(ID);
    for person in people {
        let Some(fault) = &person.holder_fault else {
            continue;
        };
        let what = format!("host podman holder of {}: {fault}", person.name);
        if person.canary {
            found.wrong(
                ErrorCode::LauncherUnavailable,
                what,
                format!(
                    "read journalctl -u openseat-studio-podman-{} , repair what Podman names, and \
                     run the command again",
                    person.uid
                ),
            );
        } else {
            found.notes.push(what);
        }
    }
    found.probe("host podman holder: runs".into())
}

/// Podman itself is asked, as each account of the canary.
fn same_mode(facts: &HostFacts, people: Option<&[Containing]>, wanted: ContainerMode) -> Probe {
    const ID: &str = "CHK-HOST-11";
    let Some(mode) = known(facts, fact::CONTAINER_MODE).and_then(Value::as_str) else {
        return not_known(ID, "the mode of the containers");
    };
    let asked: Vec<&Containing> = people.into_iter().flatten().filter(|p| p.canary).collect();
    if asked.is_empty() {
        return no_people(ID);
    }
    let mut found = Findings::new(ID);
    if mode != wanted.as_str() {
        found.wrong(
            ErrorCode::LauncherUnavailable,
            format!(
                "host container mode: the helper has {mode}, and the server {}",
                wanted.as_str()
            ),
            "install the package openseat-studio again, and restart openseat-studio-helper.socket",
        );
    }
    for person in asked.iter().filter(|p| p.rootless == Some(false)) {
        let who = &person.name;
        found.wrong(
            ErrorCode::LauncherUnavailable,
            format!("host container mode of {who}: its Podman does not run rootless"),
            format!("run podman info as {who}, and correct what makes Podman run there as root"),
        );
    }
    let silent = asked.iter().find(|p| p.rootless.is_none());
    if let (true, Some(person)) = (found.wrong.is_empty(), silent) {
        return Probe::not_run(
            ID,
            Area::Host,
            format!(
                "host container mode of {}: its Podman gave no answer",
                person.name
            ),
            "repair what the other lines about this backend name, and run the command again",
        );
    }
    found.probe(format!("host container mode: {mode}, as configured"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::launcher::ProbeOutcome;
    use serde_json::json;

    fn person(name: &str) -> Containing {
        Containing {
            name: name.into(),
            uid: 2001,
            canary: true,
            ranges: Some([vec![(100_000, 65_536)], vec![(100_000, 65_536)]]),
            storage: format!("{}/{name}", names::CONTAINER_STORAGE_ROOT),
            filesystem: Some("ext4".into()),
            tried: true,
            rootless: Some(true),
            ..Containing::default()
        }
    }

    fn good() -> HostFacts {
        let facts = json!({
            fact::CONTAINER_MODE: "rootless",
            fact::PODMAN_VERSION: "4.9.3+ds1-1ubuntu0.2",
            fact::SUBID_SOURCE: "files",
            fact::CONTAINER_TOOLS: {
                "podman": true, "pasta": true, "netavark": true,
                "newuidmap": true, "newgidmap": true,
            },
            fact::PODMAN_PROFILE: true,
            fact::USERNS_RESTRICTED: 1,
            fact::NETWORK_BACKEND: "netavark",
            fact::STORAGE_CONFIG: { "path": null, "more": null },
            fact::CONTAINER_PEOPLE: [person("a"), person("b")],
        });
        HostFacts {
            facts: serde_json::from_value(facts).unwrap(),
        }
    }

    fn backend() -> Backend {
        use openseat_studio_types::launcher::BackendKind;
        Backend {
            name: "boxes".into(),
            kind: BackendKind::Container,
            identity_mode: openseat_studio_types::kubernetes::identity::IdentityMode::Directory,
            external: None,
            kubernetes: None,
            default: true,
            allow_users: vec![],
            allow_groups: vec![],
            allow_roles: vec![],
            start_timeout: None,
            canary_users: None,
            canary_evidence_max_age: None,
        }
    }

    fn outcomes(facts: &HostFacts) -> Vec<ProbeOutcome> {
        let probes = probes(&backend(), facts);
        assert_eq!(probes.iter().map(|p| &*p.id).collect::<Vec<_>>(), PROBES);
        assert!(probes.iter().all(|p| p.backend.as_deref() == Some("boxes")));
        assert!(
            probes
                .iter()
                .all(|p| p.fix.is_some() == p.counts_as_problem())
        );
        // Nobody is told to weaken the kernel.
        assert!(probes.iter().all(|p| {
            let all = format!("{:?} {:?}", p.lines, p.fix);
            !all.contains("userns=0") && !all.contains("userns = 0")
        }));
        probes.into_iter().map(|p| p.outcome).collect()
    }

    #[test]
    fn a_host_that_has_everything_is_good() {
        assert_eq!(outcomes(&good()), [ProbeOutcome::Ok; 6]);
    }

    /// AT-LNCH-04-2, AT-LNCH-04-4, AT-LNCH-04-9, AT-LNCH-04-10: what is
    /// missing for a person is seen before a session is.
    #[test]
    fn each_thing_that_is_missing_is_the_problem_of_its_probe() {
        fn of(change: impl Fn(&mut Containing)) -> Value {
            let mut one = person("ana");
            change(&mut one);
            json!([one])
        }
        let tools = |without: &str| {
            let mut tools = good().facts[fact::CONTAINER_TOOLS].clone();
            tools[without] = false.into();
            tools
        };
        let cases = [
            (0, fact::CONTAINER_TOOLS, tools("podman")),
            (0, fact::CONTAINER_TOOLS, tools("pasta")),
            (0, fact::CONTAINER_TOOLS, tools("netavark")),
            (0, fact::PODMAN_VERSION, json!("4.9.2")),
            (0, fact::NETWORK_BACKEND, Value::Null),
            (0, fact::PODMAN_PROFILE, json!(false)),
            (
                0,
                fact::CONTAINER_PEOPLE,
                of(|p| p.podman_fault = Some("its run root is /tmp".into())),
            ),
            (1, fact::CONTAINER_TOOLS, tools("newgidmap")),
            (
                2,
                fact::CONTAINER_PEOPLE,
                of(|p| p.ranges_fault = Some("the account has none".into())),
            ),
            (
                3,
                fact::STORAGE_CONFIG,
                json!({"path": "/var/lib/openseat-studio-storage/$USER", "more": null}),
            ),
            (
                3,
                fact::CONTAINER_PEOPLE,
                of(|p| p.storage_fault = Some("is on NFS".into())),
            ),
            (
                4,
                fact::CONTAINER_PEOPLE,
                of(|p| p.holder_fault = Some("the unit failed".into())),
            ),
            (5, fact::CONTAINER_MODE, json!("other")),
            (5, fact::CONTAINER_PEOPLE, of(|p| p.rootless = Some(false))),
        ];
        for (probe, name, value) in cases {
            let mut facts = good();
            facts.facts.insert(name.into(), value.clone());
            let mut expected = [ProbeOutcome::Ok; 6];
            expected[probe] = ProbeOutcome::Problem;
            assert_eq!(outcomes(&facts), expected, "{name} {value}");
        }
    }

    /// CHK-HOST-11: what Podman itself says counts, and the fix can be
    /// followed: the key of the mode has one value.
    #[test]
    fn the_mode_is_what_the_podman_of_each_canary_account_says() {
        let of = |people: Value| {
            let mut facts = good();
            facts.facts.insert(fact::CONTAINER_PEOPLE.into(), people);
            let probe = probes(&backend(), &facts).pop().unwrap();
            assert_eq!(probe.id, "CHK-HOST-11");
            let fix = probe.fix.clone().unwrap_or_default();
            assert!(!fix.contains("container_mode"), "{fix}");
            (probe.outcome, probe.lines.join("\n"), fix)
        };
        let mut root = person("ben");
        root.rootless = Some(false);
        let mut silent = person("ben");
        silent.rootless = None;
        let mut other = root.clone();
        other.canary = false;

        let (outcome, lines, fix) = of(json!([person("ana"), root]));
        assert_eq!(outcome, ProbeOutcome::Problem);
        assert!(
            lines.contains("launcher.unavailable") && lines.contains("ben"),
            "{lines}"
        );
        assert!(
            fix.contains("podman info") && fix.contains("ben") && !fix.contains("ana"),
            "{fix}"
        );

        let (outcome, lines, _) = of(json!([person("ana"), silent]));
        assert_eq!(outcome, ProbeOutcome::NotAttempted);
        assert!(lines.contains("ben"), "{lines}");

        // Without canary accounts nobody was asked, and nothing is known.
        for people in [Value::Null, json!([]), json!([other])] {
            let (outcome, _, fix) = of(people);
            assert_eq!(outcome, ProbeOutcome::NotAttempted);
            assert!(
                fix.contains("canary_user_a") && fix.contains("canary_user_b"),
                "{fix}"
            );
        }
    }

    #[test]
    fn what_is_allowed_and_not_tried_is_a_warning() {
        let mut other = person("a");
        other.tried = false;
        let more = json!({"path": "/data/$USER", "more": ["/x"]});
        let mut failed = person("ben");
        failed.canary = false;
        failed.holder_fault = Some("the unit failed".into());
        for (probe, name, value) in [
            (2, fact::SUBID_SOURCE, json!("sss")),
            (4, fact::CONTAINER_PEOPLE, json!([person("a"), failed])),
            (3, fact::STORAGE_CONFIG, more),
            (3, fact::CONTAINER_PEOPLE, json!([other])),
        ] {
            let mut facts = good();
            facts.facts.insert(name.into(), value);
            let mut expected = [ProbeOutcome::Ok; 6];
            expected[probe] = ProbeOutcome::Warning;
            assert_eq!(outcomes(&facts), expected, "{name}");
        }
    }

    #[test]
    fn a_fact_that_was_not_read_is_never_good() {
        let empty = HostFacts {
            facts: Default::default(),
        };
        assert_eq!(outcomes(&empty), [ProbeOutcome::NotAttempted; 6]);
    }
}
