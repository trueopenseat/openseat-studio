//! The files of `packaging/` agree with the programs and with the catalogue
//! of protections. Nothing here installs or starts anything; `tests/e2e/`
//! does.
// The pattern is from the Hub, crates/openseat-pam/tests/packaging.rs at
// 4689afc.

use openseat_studio_types::config::Config;
use openseat_studio_types::{helper, names, pamd};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn packaged(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A file with every key and every table header in use.
fn activated(text: &str) -> String {
    let in_use = |line: &str| {
        let key = line.split(" = ").next().unwrap_or_default();
        line.starts_with('[')
            || (key != line
                && key
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || "_0123".contains(c)))
    };
    text.lines()
        .filter_map(|l| l.strip_prefix('#').filter(|l| in_use(l)))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// AT-DEPL-01-1: the shipped file says nothing, so the server asks for the
/// two keys that it needs.
#[test]
fn the_shipped_configuration_sets_nothing() {
    for file in ["studio.toml", "helper.toml", "pamd.toml"] {
        let text = packaged(&format!("etc/{file}"));
        for line in text.lines() {
            assert!(line.is_empty() || line.starts_with('#'), "{file}: {line}");
        }
    }
    let errors = Config::parse(&packaged("etc/studio.toml")).unwrap_err();
    let all: String = errors.iter().map(|e| e.message.as_str()).collect();
    assert!(
        all.contains("server.host") && all.contains("content.domain"),
        "{all}"
    );
}

/// Where a comment says that it shows the default, it does.
#[test]
fn the_shown_values_are_the_defaults() {
    let whole = activated(&packaged("etc/studio.toml"));
    let of = |text: &str| Config::parse(text).unwrap_or_else(|e| panic!("{e:?}"));
    // Without the tables that show nothing but defaults, nothing changes.
    let mut table = String::new();
    let less: String = (whole.lines())
        .filter(|line| {
            if line.starts_with('[') {
                table = (*line).to_owned();
            }
            // The backends in a cluster need these two, which have no default.
            if table == "[agent]"
                && ["[agent]", "url = ", "trust_anchor = "]
                    .iter()
                    .any(|own| line.starts_with(own))
            {
                return true;
            }
            ![
                "auth",
                "auth.local",
                // Nothing reads the table of a method that is not listed.
                "auth.oidc",
                "[auth.oidc.group_map]",
                "auth.pam",
                "[auth.pam.group_map]",
                "auth.header",
                "auth.ldap",
                "[auth.ldap.group_map]",
                "identity",
                "lifecycle",
                "agent",
                "store",
                "retention",
                "log",
            ]
            .iter()
            .any(|t| table == format!("[{t}]"))
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let left_out = whole.lines().count() - less.lines().count();
    assert!(left_out > 80, "{left_out}");
    let mut shown = of(&whole);
    // The file shows the keys of both kinds of store, and SQLite uses its own.
    assert_eq!(
        shown.store.unused,
        ["store.url_file", "store.max_connections"]
    );
    shown.store.unused.clear();
    assert_eq!(shown, of(&less));

    for (method, own) in [("oidc", 3), ("header", 1), ("pam", 0), ("ldap", 6)] {
        let table = whole.split(&format!("[auth.{method}]\n")).nth(1).unwrap();
        let keys: Vec<_> = table.lines().take_while(|l| !l.starts_with('[')).collect();
        let listed = |keys: &[&str]| {
            of(&format!(
                "[server]\nhost = \"studio.example.org\"\ntrusted_proxies = [\"10.0.0.5\"]\n\
                 [content]\ndomain = \"sessions.example.net\"\n\
                 [auth]\nmethods = [\"{method}\"]\n[auth.{method}]\n{}\n",
                keys.join("\n")
            ))
        };
        assert!(keys.len() > own);
        // The first keys are the operator's own.
        assert_eq!(listed(&keys), listed(&keys[..own]), "{method}");
    }

    let shown = pamd::Config::parse(&activated(&packaged("etc/pamd.toml"))).unwrap();
    assert_eq!(shown, pamd::Config::default());

    let shown = helper::Policy::parse(&activated(&packaged("etc/helper.toml"))).unwrap();
    let default = helper::Policy::parse("").unwrap();
    assert!(shown.max_uid.is_some() && shown.profile_max_processes.is_some());
    let shown = helper::Policy {
        max_uid: default.max_uid,
        profile_max_cpu: default.profile_max_cpu,
        profile_max_memory: default.profile_max_memory,
        profile_max_processes: default.profile_max_processes,
        ..shown
    };
    assert_eq!(shown, default);
}

/// The directives of a unit file, those of one name joined.
fn directives(unit: &str) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    for line in packaged(&format!("systemd/{unit}")).lines() {
        if let Some((key, value)) = line.split_once('=')
            && !key.starts_with('#')
        {
            assert!(
                found.insert(key.to_owned(), value.to_owned()).is_none(),
                "{unit}: {key} twice"
            );
        }
    }
    found
}

/// Protections of the catalogue that are the same in the three services.
const COMMON: &[(&str, &str)] = &[
    ("Type", "exec"),
    ("NoNewPrivileges", "yes"),
    ("ProtectSystem", "strict"),
    ("PrivateTmp", "yes"),
    ("RestrictNamespaces", "yes"),
    ("SystemCallFilter", "@system-service"),
    ("UMask", "0077"),
    ("LimitCORE", "1"),
];

/// What a service has besides, with nothing left out: a protection that the
/// catalogue does not list is one that nobody has tested.
fn is_service(unit: &str, own: &[(&str, &str)]) {
    let mut found = directives(unit);
    for (key, value) in COMMON.iter().chain(own) {
        assert_eq!(found.remove(*key).as_deref(), Some(*value), "{unit}: {key}");
    }
    let free = [
        "Description",
        "Documentation",
        "TimeoutStopSec",
        "LimitNOFILE",
        "Environment",
    ];
    for key in free {
        assert!(found.remove(key).is_some(), "{unit}: {key}");
    }
    assert!(found.is_empty(), "{unit}: {found:?}");
}

#[test]
fn the_server_has_one_right_and_writes_three_places() {
    let defaults = Config::parse("[server]\nhost='a.example'\n[content]\ndomain='b.example'\n");
    let server = defaults.unwrap().server;
    let writes = format!(
        "{} {} /run/openseat-studio/agent",
        server.data_dir.display(),
        server.keys_dir.display()
    );
    is_service(
        "openseat-studio.service",
        &[
            (
                "Wants",
                "network-online.target openseat-studio-helper.socket",
            ),
            (
                "After",
                "network-online.target openseat-studio-helper.socket openseat-studio-pamd.socket",
            ),
            ("StartLimitIntervalSec", "60s"),
            ("StartLimitBurst", "5"),
            ("User", names::PRODUCT),
            ("Group", names::PRODUCT),
            ("ExecStart", "/usr/bin/openseat-studio serve"),
            ("Restart", "on-failure"),
            ("RestartSec", "2s"),
            ("WorkingDirectory", "/var/lib/openseat-studio"),
            ("AmbientCapabilities", "CAP_NET_BIND_SERVICE"),
            ("CapabilityBoundingSet", "CAP_NET_BIND_SERVICE"),
            ("ReadWritePaths", &writes),
            ("ProtectHome", "yes"),
            ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"),
            ("WantedBy", "multi-user.target"),
        ],
    );
}

#[test]
fn the_helper_has_three_capabilities_and_no_network() {
    is_service(
        "openseat-studio-helper.service",
        &[
            ("Requires", "openseat-studio-helper.socket"),
            // A program that crashes comes back by itself, and not in a loop.
            ("StartLimitIntervalSec", "0"),
            ("Restart", "always"),
            ("RestartSec", "3s"),
            ("After", "openseat-studio-helper.socket dbus.socket"),
            (
                "ExecStart",
                "/usr/lib/openseat-studio/openseat-studio-helper",
            ),
            ("WorkingDirectory", "/var/lib/openseat-studio"),
            (
                "CapabilityBoundingSet",
                "CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE",
            ),
            ("AmbientCapabilities", ""),
            (
                "ReadWritePaths",
                "/run/openseat-studio /var/lib/openseat-studio-helper -/home",
            ),
            ("PrivateNetwork", "yes"),
            ("IPAddressDeny", "any"),
            ("RestrictAddressFamilies", "AF_UNIX"),
        ],
    );
}

/// AT-AUTH-03-10, what the unit says of it.
#[test]
fn the_broker_has_no_capability_and_no_network() {
    is_service(
        "openseat-studio-pamd.service",
        &[
            ("Requires", "openseat-studio-pamd.socket"),
            // A program that crashes comes back by itself, and not in a loop.
            ("StartLimitIntervalSec", "0"),
            ("Restart", "always"),
            ("RestartSec", "3s"),
            ("After", "openseat-studio-pamd.socket"),
            ("ExecStart", "/usr/lib/openseat-studio/openseat-studio-pamd"),
            ("WorkingDirectory", "/"),
            ("CapabilityBoundingSet", ""),
            ("AmbientCapabilities", ""),
            ("ReadWritePaths", "/run/faillock"),
            ("ProtectHome", "yes"),
            ("PrivateNetwork", "yes"),
            ("IPAddressDeny", "any"),
            ("RestrictAddressFamilies", "AF_UNIX"),
        ],
    );
}

/// The lines of the tmpfiles, by path: type, mode, owner, group.
fn tmpfiles() -> BTreeMap<String, [String; 4]> {
    let text = packaged("debian/openseat-studio.tmpfiles");
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| {
            let [kind, path, mode, user, group, "-"] =
                line.split_whitespace().collect::<Vec<_>>()[..]
            else {
                panic!("{line}");
            };
            (path.into(), [kind, mode, user, group].map(str::to_owned))
        })
        .collect()
}

#[test]
fn only_the_server_can_reach_the_two_sockets() {
    let made = tmpfiles();
    for (unit, path) in [
        ("openseat-studio-helper.socket", names::HELPER_SOCKET),
        ("openseat-studio-pamd.socket", names::PAMD_SOCKET),
    ] {
        let mut socket = directives(unit);
        for (key, value) in [
            ("ListenStream", path),
            ("SocketUser", names::PRODUCT),
            ("SocketGroup", names::PRODUCT),
            ("SocketMode", "0600"),
            ("DirectoryMode", "0750"),
            ("Accept", "no"),
            ("RemoveOnStop", "yes"),
            ("WantedBy", "sockets.target"),
        ] {
            assert_eq!(socket.remove(key).as_deref(), Some(value), "{unit}: {key}");
        }
        // No MaxConnections= and no Backlog=.
        assert_eq!(socket.len(), 2, "{unit}: {socket:?}");
        let (dir, _) = path.rsplit_once('/').unwrap();
        assert_eq!(made[dir], ["d", "0750", "root", names::PRODUCT]);
    }
}

#[test]
fn the_directories_belong_to_whom_they_should() {
    let studio = names::PRODUCT;
    let made = tmpfiles();
    for (path, mode, owner, group) in [
        ("/etc/openseat-studio", ":0755", "root", "root"),
        ("/etc/openseat-studio/keys", ":0700", studio, studio),
        ("/var/lib/openseat-studio", ":0700", studio, studio),
        ("/var/lib/openseat-studio-helper", "0755", "root", "root"),
        (names::EVIDENCE_DIR, "0755", "root", "root"),
        ("/var/lib/openseat-studio-storage", "0711", "root", "root"),
        ("/run/openseat-studio", "0711", "root", "root"),
        (names::SESSION_RUNTIME_ROOT, "0711", "root", "root"),
        (names::CANARY_ROOT, "0711", "root", "root"),
        ("/run/openseat-studio/agent", "0711", studio, studio),
        ("/run/faillock", "0755", "root", "root"),
    ] {
        assert_eq!(made[path], ["d", mode, owner, group], "{path}");
    }
    assert_eq!(made[names::CONFIG_FILE], ["z", "-", "-", studio]);
    assert_eq!(made.len(), 14);
}

/// The sessions write to a file system of their own, which nothing requires
/// and which never covers what a live session uses.
#[test]
fn the_sessions_cannot_fill_run() {
    let unit = packaged("systemd/openseat-studio-run.mount");
    let lines: Vec<&str> = (unit.lines())
        .filter(|l| l.contains('=') && !l.starts_with('#'))
        .collect();
    assert_eq!(
        lines[2..],
        [
            &format!("ConditionPathExistsGlob=!{}/*", names::SESSION_RUNTIME_ROOT),
            "ConditionPathExistsGlob=!/run/openseat-studio/user-*",
            "RefuseManualStop=yes",
            "What=tmpfs",
            "Where=/run/openseat-studio",
            "Type=tmpfs",
            "Options=mode=0711,nosuid,nodev,size=20%%,nr_inodes=262144,\
             usrquota,usrquota_block_hardlimit=16m,usrquota_inode_hardlimit=4096",
        ]
    );
    let below = |path: &std::path::Path| path.starts_with("/run/openseat-studio");
    assert!(below(&names::user_runtime_dir(1000)) && below(names::CANARY_ROOT.as_ref()));
    let services =
        ["", "-helper", "-pamd"].map(|n| directives(&format!("openseat-studio{n}.service")));
    for service in services {
        for key in ["Requires", "BindsTo", "RequiresMountsFor"] {
            let on = service.get(key).map(String::as_str).unwrap_or_default();
            assert!(!on.contains("run-openseat"), "{key}={on}");
        }
    }
}

/// The slice puts no limit on a person, and no unit of a session is named
/// after or bound to one of the package.
#[test]
fn the_slice_has_no_limit() {
    let slice = directives(names::SESSION_SLICE);
    assert_eq!(
        slice.keys().collect::<Vec<_>>(),
        ["Description", "Documentation"]
    );
}

/// The module lines of a PAM file.
fn stack(name: &str) -> Vec<String> {
    packaged(&format!("etc/pam.d/{name}"))
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

#[test]
fn the_stacks_neither_lock_accounts_nor_make_homes() {
    let sign_in = stack(names::PRODUCT);
    let session = stack(names::SESSION_PAM_SERVICE);
    for line in sign_in.iter().chain(&session) {
        for module in ["pam_faillock", "pam_mkhomedir", "nullok"] {
            assert!(!line.contains(module), "{line}");
        }
    }
    let kinds = |line: &String| line.starts_with("auth ") || line.starts_with("-auth ");
    // Whatever the modules before it say, nobody passes this line.
    let auth: Vec<&String> = sign_in.iter().filter(|l| kinds(l)).collect();
    assert_eq!(*auth[auth.len() - 2], "auth requisite pam_deny.so");
    assert!(
        !sign_in
            .iter()
            .any(|l| l.contains("session") || l.contains("password "))
    );
    assert_eq!(
        session,
        [
            "@include common-account",
            "-session optional pam_systemd.so"
        ]
    );
}

/// INST-01: what the package asks for, and what it must not.
#[test]
fn the_packages_ask_for_no_runtime_and_no_other_product() {
    let control = packaged("debian/control");
    let fields = |name: &str| {
        let prefix = format!("{name}: ");
        let values = control
            .lines()
            .filter_map(|l| l.strip_prefix(prefix.as_str()));
        values.map(str::to_owned).collect::<Vec<_>>()
    };
    let depends = fields("Depends");
    assert_eq!(depends.len(), 2);
    assert!(depends[0].contains("systemd (>= 255)"));
    for name in ["podman", "docker", "uidmap", "passt", "openseat"] {
        assert!(depends.iter().all(|d| !d.contains(name)), "{name}");
    }
    assert_eq!(fields("Recommends"), ["podman, uidmap, passt, netavark"]);
    assert_eq!(fields("Conflicts"), ["openseat-studio"]);
}
