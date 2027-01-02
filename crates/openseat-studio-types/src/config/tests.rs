use super::*;
use crate::identity::SignInMethod;
use std::path::Path;

const SMALL: &str =
    "[server]\nhost = \"studio.example.com\"\n[content]\ndomain = \"content.example.org\"\n";

/// What the file of a full installation of stage 1 may say.
const FULL: &str = r#"
[server]
host = "studio.example.com"
[content]
domain = "content.example.org"
[[backends]]
name = "host"
kind = "systemd"
default = true
canary_user_a = "studio-a"
canary_user_b = "studio-b"
[session_types]
enabled = ["code-server", "terminal"]
[[profiles]]
name = "small"
cpu = "0.5"
memory = "2GiB"
processes = 256
[limits]
max_memory = "4GiB"
[[presets]]
name = "python"
base = "host"
session_types = ["code-server", "terminal"]
resource_profiles = ["small"]
principals = ["role:user"]
default_session_type = "code-server"
[[identity.mapping]]
method = "local"
subject = "ada@example.org"
account = "ada"
"#;

fn errors(text: &str) -> Vec<(ErrorCode, String)> {
    let errors = Config::parse(text).expect_err("the file is accepted");
    errors.into_iter().map(|e| (e.code, e.message)).collect()
}

/// The one error of a small file with some more text.
fn only(more: &str) -> (ErrorCode, String) {
    let found = errors(&format!("{SMALL}{more}"));
    assert_eq!(found.len(), 1, "{more}: {found:?}");
    found.into_iter().next().unwrap()
}

/// AT-LNCH-06-3, the part of the file.
#[test]
fn an_unknown_role_is_an_error_that_names_its_key() {
    let (code, text) = only(
        "[[backends]]\nname = \"host\"\nkind = \"systemd\"\ndefault = true\nallow_roles = [\"operator\"]",
    );
    assert_eq!(code, ErrorCode::ConfigBadValue);
    assert!(text.contains("allow_roles"), "{text}");
}

#[test]
fn a_small_file_gives_every_default() {
    let c = Config::parse(SMALL).unwrap();
    assert_eq!(c.server.listen.to_string(), "0.0.0.0:8490");
    assert_eq!(c.studio_origin(), "https://studio.example.com:8490");
    assert_eq!(
        (c.backends.len(), c.default_backend().name.as_str()),
        (1, "host")
    );
    assert_eq!(c.lifecycle.max_active_per_user, Some(3));
    assert_eq!(c.auth.session_idle, Duration::hours(12));
    // DL-152: without a word of the operator nothing is stopped.
    assert_eq!((c.idle.idle_timeout, c.idle.max_lifetime), (None, None));
    assert_eq!(c.idle.warning_lead, Duration::mins(5));
    assert_eq!(c.idle.keep_alive_step, Duration::hours(1));
    assert_eq!(
        (c.idle.keep_alive_max_steps, c.idle.cpu_busy_percent),
        (3, 5)
    );
    assert_eq!(c.agent.max_message, Size::mib(4));
    assert!(c.auth.device_flow && c.presets.is_empty() && c.warnings().is_empty());
}

#[test]
fn a_full_file_is_read() {
    let c = Config::parse(FULL).unwrap();
    assert_eq!(c.presets[0].title, "python");
    assert_eq!(c.profiles[0].processes, Some(256));
    assert_eq!(c.identity.mapping[0].account, "ada");
    assert_eq!(
        c.backends[0].canary_users,
        Some(("studio-a".into(), "studio-b".into()))
    );
}

/// AT-ADMN-04-1.
#[test]
fn an_unknown_key_is_named_with_its_line_and_a_neighbour() {
    let text = "[server]\nhost = \"studio.example.com\"\nhots = \"x\"\n[content]\ndomain = \"c.example.org\"\n";
    assert_eq!(
        errors(text),
        [(
            ErrorCode::ConfigUnknownKey,
            "line 3: server.hots is not a key of [server]; did you mean server.host?".to_owned()
        )]
    );
}

/// AT-ADMN-04-2: the defaults of every stage may be written out.
#[test]
fn a_file_with_every_default_is_valid() {
    let mut text = String::new();
    let mut table = "";
    for key in keys::KEYS.iter().filter(|k| !k.path.contains("[]")) {
        let (section, name) = key.path.rsplit_once('.').unwrap();
        let value = match (key.path, key.default) {
            ("server.host", _) => "\"studio.example.com\"",
            ("content.domain", _) => "\"content.example.org\"",
            (_, keys::Absent::Is(value)) => value,
            _ => continue,
        };
        if section != table {
            text += &format!("[{section}]\n");
            table = section;
        }
        text += &format!("{name} = {value}\n");
    }
    // Keys of one section stand together in the table, but for a few.
    let mut sections: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut current = String::new();
    for line in text.lines() {
        if line.starts_with('[') {
            current = line.to_owned();
        } else {
            sections
                .entry(current.clone())
                .or_default()
                .push_str(&format!("{line}\n"));
        }
    }
    let text: String = sections.iter().map(|(s, k)| format!("{s}\n{k}")).collect();
    let mut whole = Config::parse(&text).unwrap();
    // Setting it has no effect with SQLite, and `check` says so.
    assert_eq!(whole.store.unused, ["store.max_connections"]);
    whole.store.unused.clear();
    assert_eq!(whole, Config::parse(SMALL).unwrap());
}

#[test]
fn every_error_is_reported_in_line_order() {
    let found = errors(
        "[server]\nlisten = 5\n[store]\nkind = \"postgres\"\n[nothing]\nx = 1\n[lifecycle]\nstop_grace = \"40s\"\n",
    );
    let codes: Vec<_> = found.iter().map(|(c, _)| *c).collect();
    use ErrorCode::*;
    assert_eq!(
        codes,
        [
            ConfigMissingKey,
            ConfigMissingKey,
            ConfigBadValue,
            ConfigMissingKey,
            ConfigUnknownKey,
            ConfigBadValue
        ]
        .into_iter()
        .collect::<Vec<_>>(),
        "{found:?}"
    );
}

#[test]
fn text_that_is_not_toml_is_one_error() {
    let found = errors("[server]\nhost = \n");
    assert_eq!((found.len(), found[0].0), (1, ErrorCode::ConfigParseError));
    assert!(found[0].1.starts_with("line 2: "), "{found:?}");
}

/// Nothing of a later stage is accepted and then ignored.
#[test]
fn a_part_of_a_later_stage_is_refused_by_name() {
    let (more, stage) = ("[repositories]\nenabled = true", 5);
    let (code, text) = only(more);
    assert_eq!(code, ErrorCode::ConfigBadValue, "{more}");
    assert!(text.contains(&format!("stage {stage}")), "{more}: {text}");
}

#[test]
fn the_ssh_section_is_read_and_has_ranges() {
    let read = |more: &str| Config::parse(&format!("{SMALL}{more}")).unwrap();
    let ssh = read("").ssh;
    assert!(ssh.enabled && ssh.allow_direct_tcpip && !ssh.agent_forwarding);
    assert_eq!(ssh.max_connections_per_session, 8);
    assert_eq!(ssh.max_channels_per_connection, 32);
    assert_eq!(ssh.auth_timeout.millis(), 30_000);
    assert_eq!(ssh.idle_timeout, None);
    assert!(!read("[ssh]\nenabled = false").offers_ssh());
    for more in [
        "max_connections_per_session = 0",
        "max_connections_per_session = 257",
        "max_channels_per_connection = 1025",
        "auth_timeout = \"500ms\"",
        "auth_timeout = \"11m\"",
    ] {
        assert_eq!(only(&format!("[ssh]\n{more}")).0, ErrorCode::ConfigBadValue);
    }
}

/// OPS-05: without the key nothing is exported, and a wrong address or word is
/// refused before the start.
#[test]
fn the_telemetry_section_is_read() {
    let read = |more: &str| Config::parse(&format!("{SMALL}{more}")).unwrap();
    let telemetry = read("").telemetry;
    assert_eq!(telemetry.otlp_endpoint, None);
    assert_eq!(telemetry.protocol, OtlpProtocol::Grpc);
    let telemetry = read(
        "[telemetry]\notlp_endpoint = \"http://collector.example.net:4318\"\nprotocol = \"http\"",
    )
    .telemetry;
    let endpoint = telemetry.otlp_endpoint.as_deref();
    assert_eq!(endpoint, Some("http://collector.example.net:4318"));
    assert_eq!(telemetry.protocol, OtlpProtocol::Http);
    for endpoint in [
        "http://[::1]:4317",
        "https://[2001:db8::1]",
        "http://127.0.0.1:65535/x?key=a:b",
        "http://otel_collector/",
        "https://Collector-1.example.net:4318/a/b",
    ] {
        let telemetry = read(&format!("[telemetry]\notlp_endpoint = \"{endpoint}\"")).telemetry;
        assert_eq!(telemetry.otlp_endpoint.as_deref(), Some(endpoint));
    }
    for more in [
        "protocol = \"http/json\"",
        "otlp_endpoint = \"collector:4317\"",
        "otlp_endpoint = \"http://name:word@collector.example.net\"",
        "otlp_endpoint = \"http://[::1\"",
        "otlp_endpoint = \"http://[::1]x:4317\"",
        "otlp_endpoint = \"http://[host]:4317\"",
        "otlp_endpoint = \"http://ho_st%zz\"",
        "otlp_endpoint = \"http://ho\\\\st\"",
        "otlp_endpoint = \"http://ho|st\"",
        "otlp_endpoint = \"http://:4317\"",
        "otlp_endpoint = \"http://host:\"",
        "otlp_endpoint = \"http://host:0\"",
        "otlp_endpoint = \"http://host:+80\"",
        "otlp_endpoint = \"http://host:99999\"",
        "otlp_endpoint = \"http://host:1:2\"",
    ] {
        let (code, text) = only(&format!("[telemetry]\n{more}"));
        assert_eq!(code, ErrorCode::ConfigBadValue, "{more}");
        assert!(!text.contains("word@"), "{text}");
    }
}

/// AT-SSHX-01-8: there is one SSH server, so no key chooses another.
#[test]
fn no_key_chooses_another_ssh_server() {
    for value in ["agent", "anything"] {
        let (code, _) = only(&format!("[ssh]\nserver_form = \"{value}\""));
        assert_eq!(code, ErrorCode::ConfigUnknownKey);
    }
}

#[test]
fn a_key_of_another_kind_of_backend_is_unknown() {
    let (code, text) = only(
        "[[backends]]\nname = \"h\"\nkind = \"systemd\"\ndefault = true\nruntime = \"podman\"",
    );
    assert_eq!(code, ErrorCode::ConfigUnknownKey);
    assert_eq!(
        text,
        "line 9: backends[1].runtime is not a key of a backend of the kind systemd"
    );
}

/// AT-EXTN-03-1: what a backend that is a program of the operator needs, and
/// what belongs to it alone.
#[test]
fn an_external_backend_names_its_program() {
    use ErrorCode::*;
    const ENTRY: &str = "[[backends]]\nname = \"batch\"\nkind = \"external\"\ndefault = true\n";
    let more = "executable = \"/opt/batch/backend\"\nexternal_args = [\"--file\", \"a b\"]\nagent_carrier = \"unix_socket\"\nallow_users = [\"ana\"]\n[lifecycle]\nstop_grace = \"40s\"\nstop_timeout = \"60s\"\n";
    let config = Config::parse(&format!("{SMALL}{ENTRY}{more}")).unwrap();
    let backend = &config.backends[0];
    assert_eq!(backend.kind, BackendKind::External);
    assert_eq!(backend.allow_users, ["ana"]);
    let program = backend.external.as_ref().unwrap();
    assert_eq!(program.executable, PathBuf::from("/opt/batch/backend"));
    assert_eq!(program.args, ["--file", "a b"]);

    let good = "executable = \"/opt/b\"\n";
    for (more, code, key) in [
        ("", ConfigMissingKey, "executable"),
        ("executable = \"opt/b\"", ConfigBadValue, "executable"),
        ("executable = 5", ConfigBadValue, "executable"),
        (
            "executable = \"/b\"\nagent_carrier = \"url\"",
            ConfigMissingKey,
            "agent.url",
        ),
        (
            "executable = \"/b\"\nagent_carrier = \"tcp\"",
            ConfigBadValue,
            "agent_carrier",
        ),
        (
            "executable = \"/b\"\nruntime = \"podman\"",
            ConfigUnknownKey,
            "runtime",
        ),
        (
            "executable = \"/b\"\ncanary_user_a = \"a\"\ncanary_user_b = \"b\"",
            ConfigUnknownKey,
            "canary_user_a",
        ),
        (
            "executable = \"/b\"\nplugin = \"/x.so\"",
            ConfigUnknownKey,
            "plugin",
        ),
    ] {
        let found = Config::parse(&format!("{SMALL}{ENTRY}{more}")).unwrap_err();
        assert_eq!(found[0].code, code, "{more}: {found:?}");
        assert!(found[0].message.contains(key), "{more}: {found:?}");
    }
    for more in [
        good,
        "external_args = []",
        "agent_carrier = \"unix_socket\"",
    ] {
        let entry = ENTRY.replace("external", "systemd");
        let (code, _) = only(&format!("{entry}{more}"));
        assert_eq!(code, ConfigUnknownKey, "{more}");
    }
}

#[test]
fn a_backend_with_containers_has_the_one_runtime_and_mode() {
    const ENTRY: &str = "[[backends]]\nname = \"c\"\nkind = \"container\"\ndefault = true\n";
    for more in ["", "runtime = \"podman\"\ncontainer_mode = \"rootless\"\n"] {
        let config = Config::parse(&format!("{SMALL}{ENTRY}{more}")).unwrap();
        assert_eq!(config.backends[0].kind, BackendKind::Container);
    }
    for more in [
        "runtime = \"docker\"",
        "container_mode = \"rootful\"",
        "container_mode = \"rootful_uid\"",
    ] {
        let (code, text) = only(&format!("{ENTRY}{more}"));
        assert_eq!(code, ErrorCode::ConfigBadValue, "{more}: {text}");
    }
    let (code, _) = only(&format!("{ENTRY}storage_class = \"x\""));
    assert_eq!(code, ErrorCode::ConfigUnknownKey);
}

#[test]
fn values_and_pairs_are_checked() {
    use ErrorCode::*;
    for (more, code) in [
        (
            "[[backends]]\nname = \"a b\"\nkind = \"systemd\"\ndefault = true",
            ConfigBackendName,
        ),
        (
            "[[backends]]\nname = \"a\"\nkind = \"systemd\"",
            ConfigDefaultBackend,
        ),
        (
            "[[backends]]\nname = \"a\"\nkind = \"systemd\"\ndefault = true\ncanary_user_a = \"x\"",
            ConfigBadValue,
        ),
        ("[store]\nurl = \"postgres://x\"", ConfigUnknownKey),
        ("[auth.local]\ngroup_map = []", ConfigUnknownKey),
        ("[lifecycle]\nstop_timeout = \"30s\"", ConfigBadValue),
        (
            "[lifecycle]\norphan_action = \"remove\"\norphan_grace = \"1m\"",
            ConfigBadValue,
        ),
        ("[lifecycle]\nstart_timeout = \"1.5m\"", ConfigBadValue),
        ("[agent]\nmax_message = \"4MB\"", ConfigBadValue),
        ("[agent]\nunix_socket = \"agent.sock\"", ConfigBadValue),
        ("[auth]\nsession_idle = \"8d\"", ConfigBadValue),
        ("[idle]\nidle_timeout = \"0s\"", ConfigBadValue),
        ("[idle]\nmax_lifetime = \"0h\"", ConfigBadValue),
        ("[idle]\nwarning_lead = \"0m\"", ConfigBadValue),
        ("[idle]\nkeep_alive_step = \"0s\"", ConfigBadValue),
        ("[idle]\nkeep_alive_max_steps = 0", ConfigBadValue),
        ("[idle]\ncpu_busy_percent = 0", ConfigBadValue),
        ("[identity]\nallocated_uid_min = 1000000", ConfigBadValue),
        (
            "[identity]\nallocated_uid_min = 99999\nallocated_uid_max = 65536",
            ConfigBadValue,
        ),
        (
            "[[identity.mapping]]\nmethod = \"pam\"\nsubject = \"a\"\naccount = \"a\"",
            ConfigBadValue,
        ),
        // AT-IDEN-03-3.
        (
            "[[identity.mapping]]\nmethod = \"local\"\nsubject = \"a\"\naccount = \"a\"\n\
             [[identity.mapping]]\nmethod = \"local\"\nsubject = \"a\"\naccount = \"b\"",
            IdentityMappingConflict,
        ),
        (
            "[[identity.mapping]]\nmethod = \"local\"\nsubject = \"a\"",
            ConfigMissingKey,
        ),
        (
            "[extensions]\ngallery_url = \"https://open-vsx.org\"",
            SessionTypeForbiddenGallery,
        ),
        (
            "[extensions]\ngallery_url = \"https://x.gallery.vsassets.io/\"",
            SessionTypeForbiddenGallery,
        ),
        (
            "[extensions]\nallow_list = [\"ms-python.python@1.0\"]",
            ConfigBadValue,
        ),
        (
            "[[profiles]]\nname = \"p\"\nmemory = \"8GiB\"\n[limits]\nmax_memory = \"4GiB\"",
            ConfigBadValue,
        ),
        (
            "[[profiles]]\nname = \"p\"\n[limits]\nmax_processes = 100",
            ConfigBadValue,
        ),
        (
            "[[presets]]\nname = \"p\"\nbase = \"host\"\nsession_types = [\"terminal\"]\nresource_profiles = [\"x\"]",
            ConfigBadValue,
        ),
    ] {
        assert_eq!(only(more).0, code, "{more}");
    }
    assert!(
        Config::parse(&format!(
            "{SMALL}[extensions]\ngallery_url = \"https://notopen-vsx.org\""
        ))
        .is_ok()
    );
}

/// ORIG-02: the file of the package, or another one that the operator names.
/// Whether it can be read is for `serve` and `check` to say.
#[test]
fn the_public_suffix_list_has_a_place_and_can_have_another() {
    let list = |line: &str| Config::parse(&format!("{SMALL}{line}"));
    assert_eq!(
        list("").unwrap().content.public_suffix_list,
        Path::new("/usr/share/publicsuffix/public_suffix_list.dat")
    );
    let named = list("public_suffix_list = \"/srv/list.dat\"\n").unwrap();
    assert_eq!(named.content.public_suffix_list, Path::new("/srv/list.dat"));
    for wrong in ["\"list.dat\"", "\"\"", "5"] {
        let text = format!("{SMALL}public_suffix_list = {wrong}\n");
        let codes: Vec<_> = errors(&text).into_iter().map(|(c, _)| c).collect();
        assert_eq!(codes, [ErrorCode::ConfigBadValue], "{wrong}");
    }
}

/// The content part of AT-PRXY-01.
#[test]
fn the_path_level_needs_its_flag_and_no_domain() {
    let file = |rest: &str| format!("[server]\nhost = \"s.example.com\"\n[content]\n{rest}");
    let code = |rest: &str| {
        errors(&file(rest))
            .into_iter()
            .map(|(c, _)| c)
            .collect::<Vec<_>>()
    };
    assert_eq!(code(""), [ErrorCode::ConfigMissingKey]);
    assert_eq!(
        code("domain = \"s.example.com\""),
        [ErrorCode::ConfigBadValue]
    );
    assert_eq!(code("level = \"path\""), [ErrorCode::ConfigUnsafeNeedsFlag]);
    assert_eq!(
        code("domain = \"c.example.org\"\nallow_insecure_same_origin = true"),
        [ErrorCode::ConfigBadValue]
    );
    let path = "level = \"path\"\nallow_insecure_same_origin = true\n";
    assert_eq!(
        code(&format!("{path}domain = \"c.example.org\"")),
        [ErrorCode::ConfigBadValue]
    );
    // The first line of `check` and a line of the log of `serve`, word by word.
    assert_eq!(
        Config::parse(&file(path)).unwrap().warnings(),
        [
            "content.allow_insecure_same_origin is true: session content is served same-origin on the Studio host with no origin isolation, for development only"
        ]
    );
    assert_eq!(
        code("domain = \"c.example.org\"\ntls_cert = \"/c.pem\""),
        [ErrorCode::ConfigBadValue]
    );
    let per_name = "domain = \"c.example.org\"\nlevel = \"per-name\"\ntls_cert = \"/c\"\ntls_key_file = \"/k\"";
    assert_eq!(code(per_name).len(), 2);
}

/// AT-ADMN-04-3, with a key file, because this build has no PostgreSQL.
#[test]
fn a_secret_file_is_private_and_never_quoted() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("studio-secret-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("key.pem");
    std::fs::write(&file, "MARKER-4f1c9a").unwrap();
    let uid = std::fs::metadata(&file).unwrap().uid();
    let mode = |m| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m)).unwrap();
    let check = || check_secret_file("server.tls_key_file", &file, uid);
    mode(0o644);
    let error = check().unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigSecretFileMode);
    assert!(!format!("{error:?}").contains("MARKER"));
    mode(0o600);
    assert!(check().is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        check().unwrap_err().code,
        ErrorCode::ConfigSecretFileMissing
    );
}

#[test]
fn a_wrong_value_is_not_quoted() {
    for error in errors(&format!(
        "{SMALL}[store]\npath = \"MARKER\"\nurl_file = \"MARKER\"\n"
    )) {
        assert!(!error.1.contains("MARKER"), "{error:?}");
    }
}

/// DATA-01: the address of a database is a secret, so it is in a file, and
/// only the keys of the chosen kind count.
#[test]
fn a_store_is_a_file_or_a_database() {
    let store = |more: &str| Config::parse(&format!("{SMALL}{more}")).unwrap().store;
    let sqlite = store("[store]\nmax_connections = 5\n");
    assert_eq!((sqlite.kind(), sqlite.url_file), ("sqlite", None));
    assert_eq!(sqlite.unused, ["store.max_connections"]);
    let config = Config::parse(&format!(
        "{SMALL}[store]\nkind = \"postgres\"\nurl_file = \"/etc/x/url\"\nbusy_timeout = \"1s\"\n"
    ))
    .unwrap();
    assert_eq!(config.store.kind(), "postgres");
    assert_eq!(config.store.unused, ["store.busy_timeout"]);
    let files: Vec<_> = config
        .secret_files()
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    assert_eq!(files, ["store.url_file"]);

    // One connection is for the lease, one for changes and one for reads.
    let most = |most: u32| format!("[store]\nmax_connections = {most}\n");
    assert_eq!(store(&most(3)).max_connections, 3);
    assert_eq!(store(&most(100)).max_connections, 100);
    for wrong in [0, 1, 2, 101] {
        assert_eq!(only(&most(wrong)).0, ErrorCode::ConfigBadValue, "{wrong}");
    }

    let (code, message) = only("[store]\nkind = \"postgres\"\n");
    assert_eq!(code, ErrorCode::ConfigMissingKey);
    assert!(message.contains("store.url_file"), "{message}");
    let (code, _) = only("[store]\nkind = \"mysql\"\n");
    assert_eq!(code, ErrorCode::ConfigBadValue);
}

/// The ranges that the sections of the lifecycle, the agent, the
/// reconciliation and the retention state: both ends are taken, and one step
/// beyond either is refused with the range in the text.
#[test]
fn a_duration_stays_in_the_range_of_its_section() {
    for (key, low, below, high, above) in [
        ("agent.heartbeat_interval", "1s", "999ms", "3650d", "3651d"),
        ("agent.activity_interval", "1s", "0s", "3650d", "3651d"),
        ("agent.ports_interval", "1s", "999ms", "3650d", "3651d"),
        ("lifecycle.reconcile_interval", "5s", "4999ms", "1h", "61m"),
        ("lifecycle.adopt_wait", "5s", "4s", "1h", "61m"),
        ("lifecycle.lease_ttl", "6s", "5s", "10m", "11m"),
        ("lifecycle.stop_grace", "1ms", "0s", "30s", "31s"),
        ("retention.audit", "30d", "29d", "3650d", "3651d"),
        (
            "retention.deleted_user_name",
            "30d",
            "29d",
            "3650d",
            "3651d",
        ),
        (
            "retention.sign_in_session_tombstone",
            "7d",
            "6d",
            "365d",
            "366d",
        ),
        ("retention.token_tombstone", "7d", "6d", "365d", "366d"),
        ("content.websocket_ping_interval", "5s", "4s", "59s", "60s"),
    ] {
        let (section, name) = key.split_once('.').unwrap();
        // The small file ends inside [content].
        let header = match section {
            "content" => String::new(),
            _ => format!("[{section}]\n"),
        };
        let file = |value: &str| format!("{SMALL}{header}{name} = \"{value}\"\n");
        for good in [low, high] {
            assert!(Config::parse(&file(good)).is_ok(), "{key} = {good}");
        }
        for bad in [below, above] {
            let found = errors(&file(bad));
            assert_eq!(found.len(), 1, "{key} = {bad}: {found:?}");
            assert_eq!(found[0].0, ErrorCode::ConfigBadValue);
            assert!(found[0].1.contains(key), "{found:?}");
        }
    }
    for zero in ["gc_grace", "orphan_grace", "capabilities_ttl"] {
        let file = format!("{SMALL}[lifecycle]\n{zero} = \"0s\"\n");
        assert!(Config::parse(&file).is_ok(), "{zero}");
    }
    let (_, text) = only("[lifecycle]\nadopt_wait = \"4s\"");
    assert!(text.ends_with("from \"5s\" to \"1h\""), "{text}");
    let (_, text) = only("[lifecycle]\nlost_grace = \"0s\"");
    assert!(text.ends_with("above zero and up to \"3650d\""), "{text}");
    for key in ["max_message", "log_ring_bytes"] {
        let file = |v: &str| format!("[agent]\n{key} = \"{v}\"");
        assert!(Config::parse(&format!("{SMALL}{}", file("64KiB"))).is_ok());
        let (_, text) = only(&file("65535B"));
        assert!(text.contains("at least \"64KiB\""), "{text}");
    }
}

const OIDC: &str = "[auth]\nmethods = [\"local\", \"oidc\"]\n[auth.oidc]\n\
    issuer = \"https://id.example.com\"\nclient_id = \"studio\"\nclient_secret_file = \"/etc/s\"\n";
const HEADER: &str =
    "[auth]\nmethods = [\"header\"]\n[auth.header]\nproxy_secret_file = \"/etc/p\"\n";
/// A small file whose reverse proxy is trusted.
const PROXIED: &str = "[server]\nhost = \"studio.example.com\"\ntrusted_proxies = [\"10.0.0.5\"]\n\
    [content]\ndomain = \"content.example.org\"\n";

#[test]
fn a_provider_is_read_with_its_rules() {
    let c = Config::parse(&format!(
        "{SMALL}{OIDC}allow_groups = [\"staff\"]\nprovision = \"preregistered\"\n\
         posix_name_from = \"attribute\"\nposix_name_claim = \"uid\"\n\
         [[auth.oidc.group_map]]\ngroup = \"Admins \"\nrole = \"administrator\"\n\
         [[identity.mapping]]\nmethod = \"oidc\"\nsubject = \"https://id.example.com|1\"\naccount = \"ada\"\n"
    ))
    .unwrap();
    let oidc = c.auth.oidc.as_ref().unwrap();
    assert_eq!(
        oidc.people,
        External {
            preregistered: true,
            allow_groups: vec!["staff".into()],
            administrator_groups: vec!["Admins ".into()],
            posix_name_from: NameFrom::Attribute("uid".into()),
        }
    );
    assert_eq!(oidc.scopes, ["openid", "profile"]);
    assert_eq!(oidc.http_timeout, Duration::secs(10));
    assert!(c.auth.maps_administrators() && c.auth.header.is_none());
    assert_eq!(c.identity.mapping[0].method, SignInMethod::Oidc);
    assert_eq!(
        c.secret_files(),
        [("auth.oidc.client_secret_file", Path::new("/etc/s"))]
    );
}

/// The keys of `[auth.pam]`. The time for an answer of the broker holds for
/// the starts too, so it is read whether the method is listed or not.
#[test]
fn pam_is_read_with_its_rules() {
    let c = Config::parse(&format!(
        "{SMALL}[auth]\nmethods = [\"local\", \"pam\"]\n[auth.pam]\nbroker_timeout = \"30s\"\n\
         allow_groups = [\"staff\"]\nprovision = \"preregistered\"\n\
         [[auth.pam.group_map]]\ngroup = \"wheel\"\nrole = \"administrator\"\n"
    ))
    .unwrap();
    let people = c.auth.external(SignInMethod::Pam).unwrap();
    assert_eq!(
        *people,
        External {
            preregistered: true,
            allow_groups: vec!["staff".into()],
            administrator_groups: vec!["wheel".into()],
            posix_name_from: NameFrom::Mapping,
        }
    );
    assert_eq!(c.auth.broker_timeout, Duration::secs(30));
    assert!(c.auth.maps_administrators());

    let off = |more: &str| Config::parse(&format!("{SMALL}[auth.pam]\n{more}\n"));
    let c = off("broker_timeout = \"5s\"\nprovision = \"never\"").unwrap();
    assert_eq!(
        (c.auth.broker_timeout, &c.auth.pam),
        (Duration::secs(5), &None)
    );
    assert_eq!(
        Config::parse(SMALL).unwrap().auth.broker_timeout,
        Duration::secs(20)
    );
    let (code, text) = only("[auth.pam]\nbroker_timeout = \"0s\"");
    assert_eq!(code, ErrorCode::ConfigBadValue);
    assert!(text.contains("auth.pam.broker_timeout"), "{text}");
    let (code, _) = only("[auth]\nmethods = [\"pam\"]\n[auth.pam]\nposix_name_from = \"mapping\"");
    assert_eq!(code, ErrorCode::ConfigUnknownKey);
}

/// X-25 failed, so its fallback holds: the method is refused, and the message
/// says what to use instead. The keys below it add nothing to that.
#[test]
fn saml_is_refused_and_the_message_names_the_way_out() {
    for methods in ["\"saml\"", "\"local\", \"saml\"", "\"oidc\", \"saml\""] {
        let oidc = if methods.contains("oidc") {
            OIDC.split_once("[auth.oidc]").unwrap().1
        } else {
            ""
        };
        let (code, text) = only(&format!(
            "[auth]\nmethods = [{methods}]\n[auth.saml]\nidp_metadata = \"/etc/idp.xml\"\n[auth.oidc]{oidc}"
        ));
        assert_eq!(code, ErrorCode::ConfigBadValue, "{methods}");
        for word in ["auth.methods", "\"saml\"", "\"oidc\""] {
            assert!(text.contains(word), "{methods}: {text}");
        }
        assert!(!text.contains("stage"), "{methods}: {text}");
    }
}

/// No message sends anybody to a method that is then refused.
#[test]
fn no_message_offers_saml() {
    for word in ["Saml", "nope"] {
        let (_, text) = only(&format!("[auth]\nmethods = [\"{word}\"]"));
        assert!(text.contains("\"oidc\""), "{text}");
        assert!(!text.contains("\"saml\""), "{text}");
    }
    let (code, text) = only(
        "[[identity.mapping]]\nmethod = \"saml\"\nsubject = \"https://idp.example.com|1\"\naccount = \"ada\"",
    );
    assert_eq!(code, ErrorCode::ConfigBadValue);
    for word in [
        "identity.mapping[1].method",
        "\"saml\"",
        "broker",
        "\"oidc\"",
    ] {
        assert!(text.contains(word), "{text}");
    }
    assert!(!text.contains("does not list"), "{text}");
}

/// DL-074: the table of a method that is off keeps the names of its keys, and
/// nothing else of it counts.
#[test]
fn the_table_of_a_method_that_is_off_gives_nothing() {
    let c = Config::parse(&format!(
        "{SMALL}[auth.oidc]\nissuer = \"http://id\"\n[[auth.oidc.group_map]]\nrole = \"x\"\n\
         [auth.saml]\nidp_metadata = \"x\"\n[[auth.pam.group_map]]\ngroup = \"x\"\n"
    ))
    .unwrap();
    assert_eq!((&c.auth.oidc, c.auth.maps_administrators()), (&None, false));
    let (code, text) = only("[auth.oidc]\nisuer = \"https://id.example.com\"");
    assert_eq!(code, ErrorCode::ConfigUnknownKey);
    assert!(text.contains("auth.oidc.issuer"), "{text}");
}

/// AT-IDEN-04-1, and the other rules for a listed provider.
#[test]
fn a_provider_with_a_wrong_key_is_refused_at_its_line() {
    use ErrorCode::{ConfigBadValue, ConfigMissingKey};
    let last = |more: &str, code: ErrorCode, key: &str| {
        let found = errors(&format!("{SMALL}{OIDC}{more}"));
        assert_eq!(found.len(), 1, "{more}: {found:?}");
        assert_eq!(found[0].0, code, "{more}");
        assert!(found[0].1.contains(key), "{more}: {found:?}");
    };
    for claim in ["Email", "MAIL", "preferred_username", "sn", "Display_Name"] {
        last(
            &format!("posix_name_from = \"attribute\"\nposix_name_claim = \"{claim}\""),
            ConfigBadValue,
            "line 12: auth.oidc.posix_name_claim",
        );
    }
    last(
        "posix_name_from = \"attribute\"",
        ConfigMissingKey,
        "posix_name_claim",
    );
    last(
        "posix_name_from = \"login_name\"",
        ConfigBadValue,
        "posix_name_from",
    );
    for role in ["user", "auditor", "Administrator", ""] {
        last(
            &format!("[[auth.oidc.group_map]]\ngroup = \"a\"\nrole = \"{role}\""),
            ConfigBadValue,
            "line 13: auth.oidc.group_map[1].role",
        );
    }
    last(
        "[[auth.oidc.group_map]]\ngroup = \"\"\nrole = \"administrator\"",
        ConfigBadValue,
        "auth.oidc.group_map[1].group",
    );
    last(
        "[[auth.oidc.group_map]]\ngroup = \"a\"",
        ConfigMissingKey,
        "auth.oidc.group_map[1].role",
    );
    for subject in ["1", "|1", "https://id.example.com|"] {
        last(
            &format!(
                "[[identity.mapping]]\nmethod = \"oidc\"\nsubject = \"{subject}\"\naccount = \"a\""
            ),
            ConfigBadValue,
            "identity.mapping[1].subject",
        );
    }
    last(
        "[[identity.mapping]]\nmethod = \"header\"\nsubject = \"a\"\naccount = \"a\"",
        ConfigBadValue,
        "identity.mapping[1].method",
    );
    let missing: Vec<_> = errors(&format!(
        "{SMALL}[auth]\nmethods = [\"oidc\"]\n[auth.oidc]\nmode = \"oauth2\""
    ))
    .into_iter()
    .map(|(code, text)| {
        assert_eq!(code, ConfigMissingKey);
        text
    })
    .collect();
    for key in [
        "authorization_url",
        "token_url",
        "userinfo_url",
        "client_id",
        "client_secret_file",
    ] {
        assert!(
            missing.iter().any(|t| t.contains(key)),
            "{key}: {missing:?}"
        );
    }
    assert_eq!(missing.len(), 5);
    let http = format!("{SMALL}{}", OIDC.replace("https://id", "http://id"));
    assert!(
        errors(&http)[0]
            .1
            .contains("auth.oidc.issuer has to be a URL with https")
    );
}

/// The part of AT-AUTH-05-3 that is the file's.
#[test]
fn the_header_method_stands_alone_behind_a_trusted_proxy() {
    let c = Config::parse(&format!("{PROXIED}{HEADER}")).unwrap();
    let header = c.auth.header.unwrap();
    assert_eq!(header.user_header, "X-OpenSeat-Studio-User");
    for (text, key) in [
        (format!("{SMALL}{HEADER}"), "server.trusted_proxies"),
        (
            format!(
                "{PROXIED}{}",
                HEADER.replace("[\"header\"]", "[\"header\", \"local\"]")
            ),
            "auth.methods",
        ),
        (
            format!("{PROXIED}{HEADER}user_header = \"X User\""),
            "user_header",
        ),
        (
            format!("{PROXIED}{HEADER}groups_header = \"x-openseat-studio-user\""),
            "groups_header",
        ),
        (
            format!("{PROXIED}{HEADER}user_header = \"X-OpenSeat-Studio-Proxy-Secret\""),
            "user_header",
        ),
        (
            format!("{PROXIED}{HEADER}groups_separator = \"é\""),
            "groups_separator",
        ),
        (
            format!(
                "{PROXIED}{HEADER}posix_name_from = \"attribute\"\nposix_name_header = \"MAIL\""
            ),
            "posix_name_header",
        ),
    ] {
        let found = errors(&text);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, ErrorCode::ConfigBadValue);
        assert!(found[0].1.contains(key), "{key}: {found:?}");
    }
}

/// AT-PORT-06-6: a ceiling is read whole or refused, and never guessed.
#[test]
fn the_ceilings_of_sharing_are_checked() {
    let config = Config::parse(&format!(
        "{SMALL}[sharing]\ngroup_ceilings = [\"dev=public_link\", \"a=b=off\"]"
    ))
    .unwrap();
    let sharing = config.sharing;
    assert_eq!(sharing.default_ceiling, Ceiling::Owner);
    assert_eq!(
        sharing.group_ceilings,
        [
            ("dev".to_owned(), Ceiling::PublicLink),
            ("a=b".to_owned(), Ceiling::Off)
        ]
    );
    for (more, part) in [
        ("default_ceiling = \"public\"", "one of \"off\""),
        ("group_ceilings = [\"dev\"]", "\"dev\""),
        ("group_ceilings = [\"=named\"]", "GROUP=CEILING"),
        ("group_ceilings = [\"dev =named\"]", "GROUP=CEILING"),
        ("group_ceilings = [\"dev=Named\"]", "GROUP=CEILING"),
        ("group_ceilings = [\"dev=named\", \"dev=named\"]", "twice"),
        ("max_grants_per_session = 0", "from 1 to 1024"),
        ("public_link_default_expiry = \"8d\"", "cannot be above"),
        ("public_link_max_expiry = \"0s\"", "a duration"),
        ("public_link_requests_per_minute_per_link = 0", "from 1"),
        (
            "public_link_requests_per_minute_per_source = 100001",
            "to 100000",
        ),
    ] {
        let (code, text) = only(&format!("[sharing]\n{more}"));
        assert_eq!(code, ErrorCode::ConfigBadValue, "{more}");
        assert!(text.contains(part), "{more}: {text}");
    }
}

/// AT-EXTN-04-2 and the example of POLC-04.
#[test]
fn a_policy_is_read_with_its_rules() {
    use crate::policy::{Effect, Fact, ReasonCode};
    let rules = r#"[policy]
policy_version = 1
[[policy.rules]]
id = "no-pluto"
effect = "forbid"
session_type = "pluto"
reason = "pluto is not offered"
[[policy.rules]]
id = "team"
effect = "permit"
groups = ["team", "lab"]
backend = "host"
"profile.memory" = "4GiB"
profile.processes = [16, 256]
reason = "the team"
"#;
    let policy = Config::parse(&format!("{SMALL}{rules}"))
        .unwrap()
        .policy
        .unwrap();
    assert!(policy.is_supported());
    assert_eq!(policy.rules[0].effect, Effect::Forbid);
    let team = &policy.rules[1];
    assert_eq!(team.matches[&Fact::Groups], ["team", "lab"]);
    assert_eq!(team.matches[&Fact::ProfileProcesses], ["16", "256"]);
    assert_eq!(team.stated["profile.memory"], "4GiB");
    assert_eq!(team.stated["profile.processes"][1], 256);
    let again = Config::parse(&format!("{SMALL}{}", rules.replace("the team", "a team")));
    assert_ne!(again.unwrap().policy.unwrap().digest, policy.digest);

    // Absent is not the same as empty, and a version from the future denies.
    assert_eq!(Config::parse(SMALL).unwrap().policy, None);
    let none = |text: &str| {
        let policy = Config::parse(&format!("{SMALL}[policy]\n{text}"))
            .unwrap()
            .policy;
        policy.unwrap().decide(Some(&Default::default())).reason
    };
    assert_eq!(none("policy_version = 1"), ReasonCode::NoPermit);
    assert_eq!(none("policy_version = 7"), ReasonCode::Error);
}

/// AT-EXTN-04-4: a rule that says something else than was meant refuses the
/// file, and names the key.
#[test]
fn a_faulty_policy_refuses_the_file() {
    let with = |rule: &str| format!("[policy]\npolicy_version = 1\n[[policy.rules]]\n{rule}\n");
    let good = "id = \"a\"\neffect = \"permit\"\nreason = \"r\"\n";
    assert!(Config::parse(&format!("{SMALL}{}", with(good))).is_ok());
    for (text, named) in [
        (
            with(good).replace("policy_version = 1", ""),
            "policy.policy_version",
        ),
        (with("effect = \"permit\"\nreason = \"r\""), "rules[1].id"),
        (with("id = \"a\"\nreason = \"r\""), "rules[1].effect"),
        (with("id = \"a\"\neffect = \"permit\""), "rules[1].reason"),
        (with(&good.replace("permit", "allow")), "rules[1].effect"),
        (with(&format!("{good}usr = \"ada\"")), "rules[1].usr"),
        (with(&format!("{good}profile.disk = \"1GiB\"")), "disk"),
        (with(&format!("{good}user = []")), "rules[1].user"),
        (with(&format!("{good}user = \"\"")), "rules[1].user"),
        (with(&format!("{good}user = true")), "rules[1].user"),
        (
            with(&format!("{good}roles = \"operator\"")),
            "rules[1].roles",
        ),
        (
            with(&format!("{good}session_type = \"rstudio\"")),
            "rstudio",
        ),
        (with(&format!("{good}session_type = \"../x\"")), "../x"),
        (with(&format!("{good}backend = \"other\"")), "other"),
        (with(&format!("{good}backend_kind = \"vm\"")), "vm"),
        (
            with(&format!("{good}environment_kind = \"image\"")),
            "image",
        ),
        (with(&format!("{good}profile = \"huge\"")), "huge"),
        (with(&format!("{good}profile.cpu = \"many\"")), "many"),
        (
            with(&format!("{good}[[policy.rules]]\n{good}")),
            "rules[2].id",
        ),
    ] {
        let (code, message) = only(&text);
        assert_eq!(code, ErrorCode::ConfigBadValue, "{text}");
        assert!(message.contains(named), "{message}");
    }
}

const HOOK: &str =
    "[hooks]\nhooks_version = 1\n[[hooks.start]]\ncommand = [\"true\"]\ncwd = \"home\"\n";

/// AT-EXTN-05-1, the part of the file.
#[test]
fn hooks_are_read_with_their_defaults() {
    use crate::hooks::OnFailure;
    let stop = "[[hooks.stop]]\ncommand = [\"sync\", \"--all\"]\ncwd = \"workspace\"\ntimeout = \"5m\"\n[hooks.stop.env]\nA_1 = \"b\"\n";
    let hooks = Config::parse(&format!("{SMALL}{HOOK}{stop}"))
        .unwrap()
        .hooks;
    assert_eq!(hooks.start[0].timeout, Duration::secs(30));
    assert_eq!(hooks.start[0].on_failure, OnFailure::Fail);
    assert_eq!(hooks.stop[0].on_failure, OnFailure::Warn);
    assert_eq!(hooks.stop[0].env["A_1"], "b");
    assert!(Config::parse(SMALL).unwrap().hooks.is_empty());
}

/// AT-EXTN-05-4: no shell line, no name of its own, no other point and no
/// variable of the Studio.
#[test]
fn a_faulty_hook_refuses_the_file() {
    let secret = format!("oss_agl_{}", "a".repeat(43));
    let change = |from: &str, to: &str| HOOK.replacen(from, to, 1);
    let cwd = "cwd = \"home\"";
    for (text, named) in [
        (change("[\"true\"]", "\"true\""), "command"),
        (change("[\"true\"]", "[]"), "command"),
        (change("[\"true\"]", "[\"\"]"), "command"),
        (change("[\"true\"]", &format!("[\"{secret}\"]")), "command"),
        (change("command = [\"true\"]\n", ""), "command"),
        (change(cwd, ""), "cwd"),
        (change(cwd, "cwd = \"/tmp\""), "cwd"),
        (change(cwd, &format!("{cwd}\nname = \"x\"")), "name"),
        (change(cwd, &format!("{cwd}\nuser = \"root\"")), "user"),
        (
            change(cwd, &format!("{cwd}\ntimeout = \"999ms\"")),
            "timeout",
        ),
        (
            change(cwd, &format!("{cwd}\ntimeout = \"301s\"")),
            "timeout",
        ),
        (
            change(cwd, &format!("{cwd}\non_failure = \"ignore\"")),
            "on_failure",
        ),
        (
            change(
                cwd,
                &format!("{cwd}\nenv.OPENSEAT_STUDIO_AGENT_BOOTSTRAP = \"x\""),
            ),
            "env",
        ),
        (change(cwd, &format!("{cwd}\nenv.\"A B\" = \"x\"")), "env"),
        (change(cwd, &format!("{cwd}\nenv.A = 1")), "env"),
        (change(cwd, &format!("{cwd}\nenv.A = \"{secret}\"")), "env"),
        (change("hooks_version = 1\n", ""), "hooks_version"),
        (change("hooks.start", "hooks.attach"), "attach"),
    ] {
        let (code, message) = only(&text);
        assert_eq!(code, ErrorCode::ConfigBadValue, "{text}");
        assert!(
            message.contains(named) && !message.contains(&secret),
            "{message}"
        );
    }
    let (code, _) = only(&change("hooks_version = 1", "hooks_version = 2"));
    assert_eq!(code, ErrorCode::ExtensionVersionUnsupported);
}

/// HOOK-04: the hooks of a stop need time beside its grace.
#[test]
fn a_stop_hook_needs_a_longer_stop() {
    let stop = HOOK.replace("hooks.start", "hooks.stop");
    let limits = |grace: &str, stop: &str, delete: &str| {
        format!(
            "[lifecycle]\nstop_grace = \"{grace}\"\nstop_timeout = \"{stop}\"\ndelete_timeout = \"{delete}\"\n"
        )
    };
    let text = |l: String, hooks: &str| format!("{SMALL}{l}{hooks}");
    assert!(Config::parse(&text(limits("10s", "70s", "70s"), &stop)).is_ok());
    assert!(Config::parse(&text(limits("10s", "69s", "70s"), HOOK)).is_ok());
    for (l, named) in [
        (limits("10s", "69s", "70s"), "stop_timeout"),
        (limits("10s", "70s", "69s"), "delete_timeout"),
    ] {
        let found = errors(&text(l, &stop));
        assert!(found.len() == 1 && found[0].1.contains(named), "{found:?}");
    }
}

/// XTND-01: a type is known by its file, whether that is good or not.
#[test]
fn a_type_of_the_operator_is_known_by_its_file() {
    let dir = std::env::temp_dir().join(format!("types-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("theia.toml"), "not a definition").unwrap();
    std::fs::write(dir.join("lone.star"), "").unwrap();
    let types = |names: &str| {
        let dir = dir.display();
        format!(
            "{SMALL}[session_types]\noperator_definitions_dir = \"{dir}\"\nenabled = [{names}]\n"
        )
    };
    assert!(Config::parse(&types("\"theia\", \"terminal\"")).is_ok());
    for name in ["lone", "nothing", "../theia"] {
        assert_eq!(
            errors(&types(&format!("\"{name}\"")))[0].0,
            ErrorCode::ConfigBadValue
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

const ANCHORED: &str = "[agent]\nurl = \"https://studio.example.com:8490/api/v1/agent/connect\"\n\
     trust_anchor = \"/etc/openseat-studio/ca.pem\"\n";
/// The keys that a backend of each mode cannot do without.
const ALLOCATED: &str = "[[backends]]\nname = \"cluster\"\nkind = \"kubernetes\"\ndefault = true\n\
     session_namespace = \"sessions\"\nstorage_class = \"fast\"\n\
     agent_image = \"registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n";
const DIRECTORY: &str = "[[backends]]\nname = \"campus\"\nkind = \"kubernetes\"\ndefault = true\n\
     identity_mode = \"directory\"\nsession_namespace = \"campus\"\n\
     shared_home_claim = \"homes\"\nshared_home_servers = [\"10.20.0.5\", \"2001:db8::5\"]\n\
     agent_image = \"registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n";

/// NT-KUBE-06 and AT-DEPL-02, the defaults.
#[test]
fn a_kubernetes_backend_is_read_in_both_modes() {
    let read = |entry: &str| {
        let config = Config::parse(&format!("{SMALL}{ANCHORED}{entry}")).unwrap();
        let backend = config.backends[0].clone();
        assert_eq!(backend.kind, BackendKind::Kubernetes);
        assert!(backend.external.is_none());
        (config, backend.kubernetes.unwrap(), backend.identity_mode)
    };
    let (config, kube, mode) = read(ALLOCATED);
    assert_eq!(mode, IdentityMode::Allocated);
    assert_eq!(kube.session_namespace, "sessions");
    assert_eq!(
        kube.session_service_account,
        "openseat-studio-session-account"
    );
    assert_eq!(kube.ephemeral_storage_limit.as_str(), "10Gi");
    assert_eq!(kube.home_cleanup_grace_period, Duration::days(30));
    assert!(kube.kubeconfig_file.is_none() && kube.apparmor_profile.is_none());
    assert!(kube.egress_destinations.is_empty() && kube.cluster_cidrs.is_empty());
    assert!(!kube.skip_tls_verify && !kube.unverified_network_policy);
    match &kube.homes {
        Homes::Allocated {
            storage_class,
            claim_size,
        } => assert_eq!(
            (storage_class.as_str(), claim_size.as_str()),
            ("fast", "10Gi")
        ),
        other => panic!("{other:?}"),
    }
    assert!(kube.storage_servers().is_empty());
    let endpoint = config.agent.endpoint.unwrap();
    assert_eq!(
        (endpoint.url.host(), endpoint.url.port()),
        ("studio.example.com", 8490)
    );
    assert_eq!(
        endpoint.trust_anchor_file,
        Path::new("/etc/openseat-studio/ca.pem")
    );

    let more =
        "operator_subjects = [\"serviceaccount:tools/syncer\"]\ndirectory_user_namespaces = true\n";
    let (_, kube, mode) = read(&format!("{DIRECTORY}{more}"));
    assert_eq!(mode, IdentityMode::Directory);
    match &kube.homes {
        Homes::Directory {
            claim,
            operator_subjects,
            user_namespaces,
            ..
        } => {
            assert_eq!(claim, "homes");
            assert_eq!(
                operator_subjects[0].to_string(),
                "serviceaccount:tools/syncer"
            );
            assert!(user_namespaces);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(kube.storage_servers().len(), 2);
}

/// NT-KUBE-06, NT-HOME-01, NT-DEPL-02: each wrong value names its key.
#[test]
fn a_faulty_kubernetes_backend_refuses_the_file() {
    use ErrorCode::*;
    let one = |entry: &str, code, key: &str| {
        let found = errors(&format!("{SMALL}{ANCHORED}{entry}"));
        assert_eq!(found.len(), 1, "{entry}: {found:?}");
        assert_eq!(found[0].0, code, "{entry}: {found:?}");
        assert!(
            found[0].1.contains(&format!("backends[1].{key}")),
            "{found:?}"
        );
    };
    for (entry, key) in [
        (ALLOCATED, "session_namespace"),
        (ALLOCATED, "storage_class"),
        (ALLOCATED, "agent_image"),
        (DIRECTORY, "shared_home_claim"),
        (DIRECTORY, "shared_home_servers"),
    ] {
        let without: String = entry
            .lines()
            .filter(|l| !l.starts_with(&format!("{key} =")))
            .map(|l| format!("{l}\n"))
            .collect();
        one(&without, ConfigMissingKey, key);
    }
    for (more, key) in [
        (
            "session_service_account = \"A_b\"",
            "session_service_account",
        ),
        ("kube_context = \"other\"", "kube_context"),
        ("kubeconfig_file = \"kube.conf\"", "kubeconfig_file"),
        (
            "egress_destinations = [\"example.com\"]",
            "egress_destinations",
        ),
        (
            "egress_destinations = [\"10.0.0.1/8\"]",
            "egress_destinations",
        ),
        (
            "egress_destinations = [\"169.254.169.254/32\"]",
            "egress_destinations",
        ),
        (
            "egress_destinations = [\"fd00::/8\"]",
            "egress_destinations",
        ),
        ("cluster_cidrs = [\"10.0.0.0\"]", "cluster_cidrs"),
        ("operator_subjects = [\"user:ops\"]", "operator_subjects"),
        (
            "directory_user_namespaces = true",
            "directory_user_namespaces",
        ),
        (
            "ephemeral_storage_limit = \"10GiB\"",
            "ephemeral_storage_limit",
        ),
        ("home_claim_size = \"0\"", "home_claim_size"),
        ("shared_home_claim = \"homes\"", "shared_home_claim"),
        (
            "shared_home_servers = [\"10.0.0.5\"]",
            "shared_home_servers",
        ),
        ("apparmor_profile = \"\"", "apparmor_profile"),
        ("apparmor_profile = \"unconfined\"", "apparmor_profile"),
        // The name is a part of the label of the nodes that have the profile.
        ("apparmor_profile = \"studio/session\"", "apparmor_profile"),
        ("apparmor_profile = \"studio-\"", "apparmor_profile"),
        ("identity_mode = \"host\"", "identity_mode"),
        (
            "home_cleanup_grace_period = \"0s\"",
            "home_cleanup_grace_period",
        ),
    ] {
        one(&format!("{ALLOCATED}{more}"), ConfigBadValue, key);
    }
    one(
        &ALLOCATED.replace(
            "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ":1.0",
        ),
        ConfigBadValue,
        "agent_image",
    );
    one(
        &ALLOCATED.replace("\"sessions\"", "\"Sessions\""),
        ConfigBadValue,
        "session_namespace",
    );
    for (more, key) in [
        ("storage_class = \"fast\"", "storage_class"),
        ("home_claim_size = \"10Gi\"", "home_claim_size"),
        ("operator_subjects = [\"ops\"]", "operator_subjects"),
        (
            "egress_destinations = [\"10.20.0.0/16\"]",
            "egress_destinations",
        ),
        (
            "allow_insecure_unverified_network_policy = true",
            "allow_insecure_unverified_network_policy",
        ),
    ] {
        one(&format!("{DIRECTORY}{more}"), ConfigBadValue, key);
    }
    let servers = |list: &str| DIRECTORY.replace("[\"10.20.0.5\", \"2001:db8::5\"]", list);
    let many: Vec<_> = (1..=33).map(|n| format!("\"10.0.0.{n}\"")).collect();
    let many = format!("[{}]", many.join(", "));
    for list in ["[]", "[\"nas.example.com\"]", "[\"10.0.0.0/8\"]", &many] {
        one(&servers(list), ConfigBadValue, "shared_home_servers");
    }
    for key in [
        "runtime = \"podman\"",
        "canary_user_a = \"a\"",
        "executable = \"/x\"",
    ] {
        let name = key.split(' ').next().unwrap();
        one(&format!("{ALLOCATED}{key}"), ConfigUnknownKey, name);
    }
    for more in [
        "identity_mode = \"allocated\"",
        "cluster_cidrs = []",
        "storage_class = \"\"",
    ] {
        for kind in ["systemd", "container"] {
            let entry = format!("[[backends]]\nname = \"h\"\nkind = \"{kind}\"\ndefault = true\n");
            assert_eq!(
                only(&format!("{entry}{more}")).0,
                ConfigUnknownKey,
                "{more}"
            );
        }
    }
}

#[test]
fn the_default_route_and_one_directory_for_two_are_good() {
    let entry = format!("{ALLOCATED}egress_destinations = [\"0.0.0.0/0\", \"::/0\"]\n");
    assert!(Config::parse(&format!("{SMALL}{ANCHORED}{entry}")).is_ok());

    // Two that hold the claims of one user in one namespace are not.
    let second = ALLOCATED
        .replace("\"cluster\"", "\"other\"")
        .replace("default = true\n", "");
    let found = errors(&format!("{SMALL}{ANCHORED}{ALLOCATED}{second}"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].1.contains("backends[2].session_namespace"),
        "{found:?}"
    );
    let apart = second.replace("\"sessions\"", "\"others\"");
    assert!(Config::parse(&format!("{SMALL}{ANCHORED}{ALLOCATED}{apart}")).is_ok());
}

/// AT-SESS-02, the part of the file.
#[test]
fn the_url_of_the_agents_comes_with_its_trust_anchor() {
    use ErrorCode::*;
    let found = errors(&format!("{SMALL}{ALLOCATED}"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, ConfigMissingKey);
    assert!(found[0].1.contains("agent.url"), "{found:?}");

    let url = |url: &str| format!("[agent]\ntrust_anchor = \"/ca.pem\"\nurl = \"{url}\"");
    let path = "/api/v1/agent/connect";
    // Without a backend that needs it, it is good too.
    let good = url(&format!("https://studio.example.com{path}"));
    assert!(Config::parse(&format!("{SMALL}{good}")).is_ok());
    for bad in [
        "https://studio.example.com".to_owned(),
        "https://studio.example.com/other".to_owned(),
        format!("http://studio.example.com{path}"),
        format!("wss://studio.example.com{path}"),
        format!("https://ada@studio.example.com{path}"),
        format!("https://studio.example.com{path}?a=1"),
        format!("https://studio.example.com{path}#a"),
    ] {
        let (code, text) = only(&url(&bad));
        assert_eq!(code, ConfigBadValue, "{bad}");
        assert!(
            text.contains("agent.url") && !text.contains("ada"),
            "{text}"
        );
    }
    let (code, text) = only(&format!(
        "[agent]\nurl = \"https://studio.example.com{path}\""
    ));
    assert_eq!(code, ConfigMissingKey);
    assert!(text.contains("agent.trust_anchor"), "{text}");
    let (code, _) = only("[agent]\ntrust_anchor = \"ca.pem\"");
    assert_eq!(code, ConfigBadValue);
}

#[test]
fn an_agent_gets_the_address_of_its_backend() {
    let external = "[[backends]]\nname = \"batch\"\nkind = \"external\"\n\
         executable = \"/opt/b\"\nagent_carrier = \"url\"\nidentity_mode = \"allocated\"\n\
         [[backends]]\nname = \"slurm\"\nkind = \"external\"\nexecutable = \"/opt/s\"\n";
    let text = format!("{SMALL}{ANCHORED}{ALLOCATED}{external}");
    let mut config = Config::parse(&text).unwrap();
    config.agent.endpoint.as_mut().unwrap().trust_anchor = "the root".into();
    let address = |n: usize| config.agent_address(&config.backends[n]);
    let url = "https://studio.example.com:8490/api/v1/agent/connect";
    let far = (url.to_owned(), "the root".to_owned());
    let near = (
        "/run/openseat-studio/agent/agent.sock".to_owned(),
        String::new(),
    );
    assert_eq!(
        [address(0), address(1), address(2)],
        [far.clone(), far, near]
    );
    let modes: Vec<_> = config.backends.iter().map(|b| b.identity_mode).collect();
    use IdentityMode::*;
    assert_eq!(modes, [Allocated, Allocated, Directory]);
}

/// The files that the reading of the text does not open.
#[test]
fn a_file_is_loaded_with_its_trust_anchor() {
    let dir = std::env::temp_dir().join(format!("studio-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (file, anchor) = (dir.join("studio.toml"), dir.join("ca.pem"));
    let text = format!("{SMALL}{ANCHORED}{ALLOCATED}")
        .replace("/etc/openseat-studio/ca.pem", anchor.to_str().unwrap());
    std::fs::write(&file, text).unwrap();
    let found = Config::load(&file).unwrap_err();
    assert_eq!(found[0].code, ErrorCode::ConfigBadValue);
    assert!(found[0].message.contains("agent.trust_anchor"), "{found:?}");
    let pem = "-----BEGIN CERTIFICATE-----\nMAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\n\
         BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\n-----END CERTIFICATE-----\n";
    std::fs::write(&anchor, format!("the root\n{pem}")).unwrap();
    let config = Config::load(&file).unwrap();
    assert_eq!(config.agent.endpoint.unwrap().trust_anchor, pem);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// AT-DEPL-02: sessions do not stand beside the Studio.
#[test]
fn the_sessions_have_a_namespace_of_their_own() {
    let config = Config::parse(&format!("{SMALL}{ANCHORED}{ALLOCATED}")).unwrap();
    assert!(config.check_own_namespace("openseat-studio").is_ok());
    let error = config.check_own_namespace("sessions").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigBadValue);
    assert!(error.message.contains("backends[1].session_namespace"));
}

#[test]
fn the_flags_of_a_cluster_are_warned_of() {
    let warnings = |more: &str| {
        let config = Config::parse(&format!("{SMALL}{ANCHORED}{ALLOCATED}{more}")).unwrap();
        config.warnings().join("\n")
    };
    assert_eq!(warnings(""), "");
    let text = warnings(
        "allow_insecure_skip_tls_verify = true\nallow_insecure_unverified_network_policy = true\n",
    );
    assert!(
        text.contains("allow_insecure_skip_tls_verify is true"),
        "{text}"
    );
    assert!(
        text.contains("allow_insecure_unverified_network_policy is true"),
        "{text}"
    );
    let open = "egress_destinations = [\"0.0.0.0/0\"]\n";
    assert!(warnings(open).contains("cluster_cidrs"));
    assert_eq!(
        warnings(&format!("{open}cluster_cidrs = [\"203.0.113.0/24\"]")),
        ""
    );
}

#[test]
fn a_kubeconfig_is_a_secret_file() {
    let entry = format!(
        "{ALLOCATED}kubeconfig_file = \"/etc/openseat-studio/kube\"\nkube_context = \"prod\"\n"
    );
    let config = Config::parse(&format!("{SMALL}{ANCHORED}{entry}")).unwrap();
    let files = config.secret_files();
    assert!(files.contains(&(
        "backends[].kubeconfig_file",
        Path::new("/etc/openseat-studio/kube")
    )));
    let kube = config.backends[0].kubernetes.as_ref().unwrap();
    assert_eq!(kube.kube_context.as_deref(), Some("prod"));
}

/// The grace is as long as the operator wants where no host manager ends
/// the sessions.
#[test]
fn a_long_grace_goes_with_a_cluster() {
    let slow = "[lifecycle]\nstop_grace = \"40s\"\nstop_timeout = \"60s\"\n";
    assert!(Config::parse(&format!("{SMALL}{ANCHORED}{ALLOCATED}{slow}")).is_ok());
}

/// SIGN-13.
#[test]
fn a_key_of_a_host_account_begins_with_its_number() {
    for (key, good) in [
        ("1500|ana", true),
        ("0|root", true),
        ("ana|1500", false),
        ("01500|ana", false),
        ("+1500|ana", false),
        ("4294967296|ana", false),
        ("1500|", false),
        ("|ana", false),
    ] {
        assert_eq!(SignInMethod::Pam.is_account_key(key), good, "{key}");
    }
}
