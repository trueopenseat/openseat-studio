//! The probes against a host that a test has made: a directory, a helper that
//! answers what the test says, and a fake backend.

use super::*;
use crate::catalogue::offline::Inventory;
use crate::catalogue::products::Products;
use openseat_studio_launch::fake::FakeHost;
use openseat_studio_launch::{Established, ProbeOutcome, ProbeReason, ProbeResult, Protection};
use openseat_studio_store::SqliteStore;
use openseat_studio_store::repo::Sessions;
use openseat_studio_types::helper::{HostFacts, Operation, Pong, Request, encode_reply};
use openseat_studio_types::id::{SessionId, UserId};
use openseat_studio_types::identity::{LookupAnswer, Resolution};
use openseat_studio_types::launcher::{BackendKind, BoxFuture};
use openseat_studio_types::time::FakeClock;
use openseat_studio_types::time::Timestamp;
use serde_json::{Value, json};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIST: &str = "com\norg\nexample-listed.org\n";
const OPEN_CONTENT: &str = "domain = \"content.example.org\"\n";

/// The names that the name service of the test knows.
struct Names;

impl Lookup for Names {
    fn lookup(&self, name: String) -> BoxFuture<'_, Result<Resolution>> {
        Box::pin(async move {
            let answer = match name.as_str() {
                "ana" | "bob" => LookupAnswer::Found(account(&name, 1001)),
                // No account that runs the tests has this uid.
                "eve" => LookupAnswer::Found(account(&name, 4_000_001)),
                "silent" => LookupAnswer::Failed,
                _ => LookupAnswer::NotFound,
            };
            Ok(Resolution {
                answer,
                local: true,
            })
        })
    }
}

/// The DNS of the test: the Studio host, a content domain that leads to it,
/// one that leads elsewhere, and one that nobody answers for.
fn resolved(name: String) -> BoxFuture<'static, content::Resolved> {
    use content::Resolved;
    let to = |address: [u8; 4]| Resolved::To([std::net::IpAddr::from(address)].into());
    let answer = match name.split_once('.').map(|(_, domain)| domain) {
        _ if name == "studio.example.com" => to([192, 0, 2, 1]),
        Some("content.example.org") => to([192, 0, 2, 1]),
        Some("elsewhere.example.org") => to([192, 0, 2, 9]),
        Some("silent.example.org") => Resolved::NoAnswer,
        _ => Resolved::Nowhere,
    };
    Box::pin(std::future::ready(answer))
}

fn account(name: &str, uid: u32) -> PosixIdentity {
    PosixIdentity {
        uid,
        gid: rustix::process::getegid().as_raw(),
        groups: Vec::new(),
        name: name.to_owned(),
        home: format!("/home/{name}").into(),
        shell: "/bin/bash".into(),
    }
}

struct Host {
    dir: PathBuf,
    fake: FakeHost,
    around: Surroundings,
}

fn facts() -> Value {
    json!({
        "systemd_version": "255.4", "transient_properties": [], "branch": "no_pam_session",
        "controllers": ["cpu", "io", "memory", "pids"],
        "home_roots": [{"path": "/home", "state": "read_only"}],
        "create_missing_home": false, "allow_home_removal": false,
        "agent_version": env!("CARGO_PKG_VERSION"), "agent_file": "1:2",
        "min_uid": 1000, "max_uid": 59999, "pamd_min_uid": 1000, "pamd_max_uid": 59999,
        "canary_user_a": {"account": {"uid": 2001, "gid": 2001, "name": "studio-a"}},
        "canary_user_b": {"account": {"uid": 2002, "gid": 2002, "name": "studio-b"}},
        "linger": {"accounts": [], "may": false},
    })
}

/// A helper that gives these facts.
fn helper(socket: &Path, facts: Value) {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    std::fs::set_permissions(socket, PermissionsExt::from_mode(0o600)).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let len = stream.read_u32().await.unwrap();
            let mut body = vec![0; len as usize];
            stream.read_exact(&mut body).await.unwrap();
            let request = Request::decode(&body).unwrap();
            let id = Some(request.id);
            let reply = if let Operation::CheckHost(_) = request.operation {
                let facts = serde_json::from_value(facts.clone()).unwrap();
                encode_reply(id, &Ok(HostFacts { facts }))
            } else {
                let helper_version = "1".to_owned();
                encode_reply(id, &Ok(Pong { helper_version }))
            };
            stream.write_all(&reply.unwrap()).await.unwrap();
        }
    });
}

/// A broker that is there, with the files of the package.
fn pam_of(dir: &Path, owner: u32) -> pam::Pam {
    let (socket, policy) = (dir.join("pamd.sock"), dir.join("pamd.toml"));
    let service = dir.join("service");
    std::fs::write(&policy, include_str!("../../../../packaging/etc/pamd.toml")).unwrap();
    let stack = include_str!("../../../../packaging/etc/pam.d/openseat-studio");
    std::fs::write(&service, stack).unwrap();
    std::fs::set_permissions(&service, PermissionsExt::from_mode(0o644)).unwrap();
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut body = vec![0; stream.read_u32().await.unwrap() as usize];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(body, br#"{"op":"ping"}"#);
            stream
                .write_all(b"\0\0\0\x0f{\"result\":\"ok\"}")
                .await
                .unwrap();
        }
    });
    pam::Pam {
        broker: openseat_studio_auth::Broker::new(socket.clone(), Duration::from_secs(5)),
        socket,
        policy,
        service,
        owner,
        unit: || Box::pin(std::future::ready(Some(CLOSED.to_owned()))),
    }
}

/// What systemd 255 says of the unit of the package.
const CLOSED: &str = "PrivateNetwork=yes\nIPAddressDeny=::/0 0.0.0.0/0\n\
                      RestrictAddressFamilies=AF_UNIX\nDropInPaths=\n";

impl Host {
    async fn new() -> Self {
        Self::with(facts()).await
    }

    async fn with(facts: Value) -> Self {
        let dir = std::env::temp_dir().join(format!("studio-check-{}", uuid::Uuid::new_v4()));
        let make = |name: &str, mode: u32| {
            let path = dir.join(name);
            std::fs::DirBuilder::new().mode(mode).create(&path).unwrap();
            std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        };
        std::fs::create_dir(&dir).unwrap();
        make("data", 0o700);
        make("keys", 0o700);
        make("helper", 0o750);
        let socket = dir.join("helper/helper.sock");
        helper(&socket, facts);
        let now = Timestamp::parse("2026-06-01T00:00:00.000Z").unwrap();
        let fake = FakeHost::new(Arc::new(FakeClock::at(now)));
        let uid = rustix::process::geteuid().as_raw();
        let config = Arc::new(config_in(&dir, OPEN_CONTENT, ""));
        let mut backends = Backends::default();
        backends.insert(
            "local",
            Arc::new(fake.launcher("local", InstallationId::new())),
        );
        let catalogue = Catalogue::over(config, dir.join("types"), Products::of_this_host());
        catalogue.assume_installed();
        let around = Surroundings {
            helper: HelperClient::new(socket.clone()),
            helper_socket: socket,
            helper_owner: uid,
            wrong_peer: None,
            server: Some(account(PRODUCT, uid)),
            backends,
            catalogue,
            suffixes: Ok(SuffixList::parse(LIST).unwrap()),
            lookup: Arc::new(Names),
            resolve: resolved,
            clock: fake.clock(),
            store: Ok(None),
            uid,
            pam: pam_of(&dir, uid),
            runtime: runtime::Runtime {
                root: dir.join("run"),
                mounts: dir.join("mountinfo"),
                limited: |_| Some(true),
            },
        };
        Self { dir, fake, around }
    }

    fn config(&self, content: &str, more: &str) -> Arc<Config> {
        Arc::new(config_in(&self.dir, content, more))
    }

    async fn report(&self, content: &str, more: &str) -> Report {
        examine(&self.config(content, more), &self.around, false).await
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn config_in(dir: &Path, content: &str, more: &str) -> Config {
    config_text(dir, "", content, more)
}

fn config_text(dir: &Path, server: &str, content: &str, more: &str) -> Config {
    let dir = dir.display();
    let text = format!(
        "[server]\nhost = \"studio.example.com\"\nlisten = \"127.0.0.1:0\"\nhealth_listen = \"127.0.0.1:0\"\n\
         data_dir = \"{dir}/data\"\nkeys_dir = \"{dir}/keys\"\n{server}\n\
         [store]\npath = \"{dir}/data/studio.db\"\n[content]\n{content}\n\
         [session_types]\nenabled = [\"terminal\"]\n[[backends]]\nname = \"local\"\nkind = \"systemd\"\ndefault = true\n\
         canary_user_a = \"studio-a\"\ncanary_user_b = \"studio-b\"\n{more}"
    );
    Config::parse(&text).unwrap()
}

impl Report {
    fn probe(&self, id: &str) -> &Probe {
        let mut found = self.probes.iter().filter(|p| p.id == id);
        let probe = found.next().unwrap_or_else(|| panic!("no result of {id}"));
        assert!(found.next().is_none(), "two results of {id}");
        probe
    }

    fn message(&self, id: &str) -> String {
        self.probe(id).lines.join("; ")
    }

    fn outcome(&self, id: &str) -> ProbeOutcome {
        self.probe(id).outcome
    }

    /// The ids of what is not good.
    fn to_fix(&self) -> Vec<&str> {
        let bad = self.probes.iter().filter(|p| p.counts_as_problem());
        bad.map(|p| p.id.as_str()).collect()
    }
}

/// AT-TYPE-02-1, AT-TYPE-05-1: the types whose listener is private only in
/// part are warned about, each with its reason, and nothing has to be fixed.
#[tokio::test]
async fn a_partial_listener_is_a_warning() {
    let host = Host::new().await;
    let mut config = config_in(&host.dir, OPEN_CONTENT, "");
    config.session_types = ["terminal", "jupyterlab", "pluto"].map(Into::into).into();
    let report = examine(&Arc::new(config), &host.around, false).await;
    assert_eq!(report.outcome("CHK-STYP-02"), ProbeOutcome::Warning);
    assert_eq!(report.to_fix(), [""; 0]);
    let lines = &report.probe("CHK-STYP-02").lines;
    assert_eq!(lines.len(), 2, "{lines:?}");
    for (line, name, why) in [
        (
            &lines[0],
            "jupyterlab",
            "a Python kernel keeps one TCP port",
        ),
        (&lines[1], "pluto", "listens on a TCP port of loopback"),
    ] {
        let start =
            format!("session type {name}: private_listener is partial on the backend local: ");
        assert!(line.starts_with(&start) && line.contains(why), "{line}");
    }
}

/// AT-ADMN-04-2, AT-DEPL-06-1: a good host has nothing to fix, also before the
/// first start, and what was not run is named.
#[tokio::test]
async fn a_good_host_has_nothing_to_fix() {
    let host = Host::new().await;
    let report = host.report(OPEN_CONTENT, "").await;
    let text = report.text();
    assert_eq!(report.to_fix(), [""; 0], "{text}");
    // A new Studio has no backup, and that is all it is warned of.
    let warned = "warning: backup: none is recorded; run `openseat-studio backup create \
                  <directory>` on this host\nconfiguration: valid\n";
    assert!(text.starts_with(warned), "{text}");
    for line in [
        "content level: full, content.example.org separate from studio.example.com",
        "not applicable: CHK-ORIG-03",
        "external probes not run: CHK-LIFE-03, CHK-LIFE-04, CHK-ORIG-02 (add --probe-external to run them)",
        "store sqlite: will be created at first start",
        "backend local (systemd, default)",
        "backend local: 9 tested, 0 derived, no baseline protection missing",
        "backend access: open to users and administrators",
        "agent route: not checked (CHK-LIFE-03 needs --probe-external)",
        "websocket intervals: ping 25s, recheck 60s",
        "host systemd: version 255.4",
        "directory ",
        "backend local: reconcile dry run: 0 adopt, 0 mark lost, 0 garbage-collect, 0 orphan, 0 foreign",
        "surfaces: operation rows, OpenAPI description and error entries agree",
        "offline: no artefact would need the network",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    assert_eq!(
        report.probe("CHK-ORIG-03").reason,
        Some(ProbeReason::NotApplicable)
    );
    // It made nothing.
    assert_eq!(std::fs::read_dir(host.dir.join("data")).unwrap().count(), 0);
    assert!(!host.fake.operations().contains(&"check"));
}

/// AT-LNCH-08-1: every backend with nine protections, and the same ids in both
/// forms.
#[tokio::test]
async fn both_forms_tell_the_same_about_a_backend() {
    let host = Host::new().await;
    let result = |id: &str, outcome, text: &str| ProbeResult {
        chk: id.to_owned(),
        outcome,
        reason: None,
        text: text.to_owned(),
        fix: String::new(),
    };
    host.fake.check_gives(vec![
        result(
            "CHK-LIFE-04",
            ProbeOutcome::Ok,
            "backend local: canary created and removed",
        ),
        result(
            "CHK-LIFE-03",
            ProbeOutcome::Ok,
            "backend local: agent 0.1.0, route ok",
        ),
    ]);
    // The level `path` asks no DNS.
    let content = "level = \"path\"\nallow_insecure_same_origin = true\n";
    let report = examine(&host.config(content, ""), &host.around, true).await;
    let (text, json) = (report.text(), serde_json::to_value(&report).unwrap());
    assert_eq!(report.to_fix(), [""; 0], "{text}");
    assert_eq!(json["external_not_run"], json!([]));
    let backend = &json["backends"][0];
    assert_eq!(
        (&backend["name"], &backend["kind"], &backend["default"]),
        (&json!("local"), &json!("systemd"), &json!(true))
    );
    assert_eq!(
        backend["agent_route"],
        "backend local: agent 0.1.0, route ok"
    );
    let protections = backend["protections"].as_array().unwrap();
    assert_eq!(protections.len(), 9);
    for (row, name) in protections.iter().zip(Protection::ALL) {
        assert_eq!(row["name"], name.as_str());
        assert_eq!(row["state"], "tested");
        assert_eq!(row["evidence"], "fake attempt");
        assert!(text.contains(&format!("{:<24}tested     fake attempt", name.as_str())));
    }
    for n in 1..=6 {
        let id = format!("CHK-LIFE-0{n}");
        let message = report.message(&id);
        assert!(text.contains(&message), "{id}: {text}");
        let probes = json["probes"].as_array().unwrap();
        let probe = probes.iter().find(|p| p["id"] == id.as_str()).unwrap();
        assert_eq!(probe["message"], message);
        assert_eq!(probe.get("backend").is_some(), n != 6, "{id}");
    }
}

/// AT-LNCH-08-2: what only the canary shows is a problem without the canary.
#[tokio::test]
async fn a_protection_that_is_not_shown_is_no_pass() {
    let host = Host::new().await;
    host.fake.claim(
        Protection::PeerIsolation,
        Established::Missing,
        "",
        "not shown: only the canary can show it",
    );
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix(), ["CHK-LIFE-02"]);
    assert!(!report.is_ready());
    let probe = report.probe("CHK-LIFE-02");
    assert_eq!(probe.reason, Some(ProbeReason::NotRun));
    let fix = probe.fix.as_deref().unwrap();
    for word in ["peer_isolation", "--probe-external", "CHK-LIFE-04"] {
        assert!(fix.contains(word), "{fix}");
    }
    assert!(report.external_not_run.contains(&"CHK-LIFE-04"));
    let json = serde_json::to_value(&report).unwrap();
    let rows = json["backends"][0]["protections"].as_array().unwrap();
    let row = rows.iter().find(|r| r["name"] == "peer_isolation").unwrap();
    assert_eq!(row["state"], Value::Null);
    assert!(
        report
            .text()
            .contains("peer_isolation          not shown  ")
    );

    // One that does not hold is worse, and an optional one is a remark.
    host.fake.claim(
        Protection::FsIsolation,
        Established::Missing,
        "",
        "the attempt succeeded",
    );
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.outcome("CHK-LIFE-02"), ProbeOutcome::Problem);
    let host = Host::new().await;
    host.fake.claim(
        Protection::NetworkPolicy,
        Established::Partial,
        "",
        "only deny-all",
    );
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.outcome("CHK-LIFE-02"), ProbeOutcome::Warning);
    assert_eq!(report.to_fix(), [""; 0]);
}

/// OPS-02: what holds only in part is said beside the evidence.
#[tokio::test]
async fn a_protection_tells_its_evidence_and_what_it_leaves_open() {
    let host = Host::new().await;
    host.fake.claim(
        Protection::NetworkPolicy,
        Established::Derived,
        "the unit has no network",
        "an allow-list is missing",
    );
    let text = host.report(OPEN_CONTENT, "").await.text();
    let line = "derived    the unit has no network; an allow-list is missing\n";
    assert!(text.contains(line), "{text}");
}

/// A backend that gives no answer or half of one is never reported as good.
#[tokio::test]
async fn silence_of_a_backend_is_a_problem() {
    let host = Host::new().await;
    let report = examine(&host.config(OPEN_CONTENT, ""), &host.around, true).await;
    assert_eq!(report.outcome("CHK-LIFE-04"), ProbeOutcome::NotAttempted);
    assert!(report.to_fix().contains(&"CHK-LIFE-03"));
    host.fake
        .fail("capabilities", ErrorCode::LauncherUnavailable, None);
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix(), ["CHK-LIFE-01", "CHK-LIFE-02"]);
    assert!(report.text().contains("protections: unknown"));
}

/// AT-PRXY-05-1, AT-PRXY-05-4: every level by its name with what it costs, and
/// a claim that does not hold is a problem.
#[tokio::test]
async fn each_level_is_named_with_what_it_costs() {
    let host = Host::new().await;
    let level = |level: &str, domain: &str| format!("domain = \"{domain}\"\nlevel = \"{level}\"\n");
    let own = "sessions.example.com";
    for (content, outcome, words) in [
        (
            level("subdomain", own),
            ProbeOutcome::Warning,
            &["level: subdomain", "same site", "__Host-"][..],
        ),
        (
            level("per-name", own),
            ProbeOutcome::Warning,
            &[
                "level: per-name",
                "Certificate Transparency",
                "DNS record",
                "one site",
            ],
        ),
        (
            "level = \"path\"\nallow_insecure_same_origin = true\n".into(),
            ProbeOutcome::Warning,
            &["level: path", "no origin isolation at all"],
        ),
        (
            level("full", own),
            ProbeOutcome::Problem,
            &["level: full is claimed", "proxy.ladder_refused"],
        ),
    ] {
        let report = host.report(&content, "").await;
        assert_eq!(report.outcome("CHK-ORIG-01"), outcome, "{content}");
        let message = report.message("CHK-ORIG-01");
        for word in words {
            assert!(message.contains(word), "{word}: {message}");
        }
        if outcome == ProbeOutcome::Problem {
            let fix = report.probe("CHK-ORIG-01").fix.as_deref().unwrap();
            assert!(fix.contains("separate registrable domain"));
            assert!(fix.contains("\"subdomain\""));
        } else {
            assert!(!message.contains("full"), "{message}");
            assert_eq!(report.to_fix(), [""; 0]);
        }
    }
}

/// AT-PRXY-05-6: a listing is told and decides nothing. Without the list
/// nothing is claimed.
#[tokio::test]
async fn the_public_suffix_list_is_reported() {
    let mut host = Host::new().await;
    let content = "domain = \"example-listed.org\"\n";
    let report = host.report(content, "").await;
    assert_eq!(report.outcome("CHK-ORIG-01"), ProbeOutcome::Ok);
    let message = report.message("CHK-ORIG-01");
    assert!(message.contains("the Public Suffix List has example-listed.org"));
    host.around.suffixes = Ok(SuffixList::parse("com\norg\n").unwrap());
    let report = host.report(content, "").await;
    assert_eq!(report.outcome("CHK-ORIG-01"), ProbeOutcome::Ok);
    assert!(!report.message("CHK-ORIG-01").contains("Public Suffix"));
}

/// AT-PRXY-01-5, the variant without a list: a problem that names the key,
/// the file and the package, at each level that has a content domain.
#[tokio::test]
async fn a_public_suffix_list_that_cannot_be_read_is_a_problem() {
    let mut host = Host::new().await;
    let default = "/usr/share/publicsuffix/public_suffix_list.dat";
    let damaged = host.dir.join("damaged.dat");
    std::fs::write(&damaged, "com\norg\n").unwrap();
    let damaged = damaged.to_str().unwrap();
    for (key, file, wrong) in [
        (String::new(), default, "cannot be read"),
        (
            "public_suffix_list = \"/nonexistent/list\"\n".into(),
            "/nonexistent/list",
            "cannot be read",
        ),
        (
            format!("public_suffix_list = {damaged:?}\n"),
            damaged,
            "is not the Public Suffix List",
        ),
    ] {
        host.around.suffixes = if file == default {
            // This host may have the package.
            Err("cannot be read".into())
        } else {
            SuffixList::load(Path::new(file))
        };
        for level in ["full", "subdomain", "per-name"] {
            let content = format!("domain = \"example-sessions.org\"\nlevel = \"{level}\"\n{key}");
            let report = host.report(&content, "").await;
            assert_eq!(report.outcome("CHK-ORIG-01"), ProbeOutcome::Problem);
            let message = report.message("CHK-ORIG-01");
            for word in ["content.public_suffix_list", file, wrong] {
                assert!(message.contains(word), "{word}: {message}");
            }
            let fix = report.probe("CHK-ORIG-01").fix.as_deref().unwrap();
            for word in [
                "the package publicsuffix",
                "content.public_suffix_list",
                file,
            ] {
                assert!(fix.contains(word), "{word}: {fix}");
            }
        }
        let content = format!("level = \"path\"\nallow_insecure_same_origin = true\n{key}");
        let report = host.report(&content, "").await;
        assert_eq!(report.outcome("CHK-ORIG-01"), ProbeOutcome::Warning);
    }
}

/// AT-PRXY-05-3, AT-PRXY-05-7: a setting that is not safe is told first and
/// does not make `check` fail.
#[tokio::test]
async fn what_is_not_safe_stands_first() {
    let host = Host::new().await;
    let same_origin = "warning: content.allow_insecure_same_origin is true: session content is served same-origin on the Studio host with no origin isolation, for development only";
    let cookies = "warning: server.allow_insecure_cookies is true: cookies are set over plain HTTP, for development only";
    let path = "level = \"path\"\nallow_insecure_same_origin = true\n";
    let insecure = "allow_insecure_cookies = true\n";
    let config = Arc::new(config_text(&host.dir, insecure, path, ""));
    let report = examine(&config, &host.around, false).await;
    let text = report.text();
    let lines: Vec<&str> = text.lines().take(2).collect();
    assert_eq!(lines, [same_origin, cookies]);
    assert_eq!(report.to_fix(), [""; 0]);

    let config = Arc::new(config_text(&host.dir, insecure, OPEN_CONTENT, ""));
    let report = examine(&config, &host.around, false).await;
    assert_eq!(report.text().lines().next(), Some(cookies));
    assert_eq!(report.to_fix(), [""; 0]);
}

/// Writes a certificate and its key, and gives the two keys of a section.
fn pair(dir: &Path, names: &[&str], from: (i32, u8, u8), to: (i32, u8, u8)) -> String {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
    params.not_after = rcgen::date_time_ymd(to.0, to.1, to.2);
    let key = rcgen::KeyPair::generate().unwrap();
    let id = uuid::Uuid::new_v4();
    let (cert, file) = (dir.join(format!("{id}.pem")), dir.join(format!("{id}.key")));
    std::fs::write(&cert, params.self_signed(&key).unwrap().pem()).unwrap();
    std::fs::write(&file, key.serialize_pem()).unwrap();
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
    format!("tls_cert = {cert:?}\ntls_key_file = {file:?}\n")
}

/// AT-PRXY-05-5, and the same for the certificate of the Studio host.
#[tokio::test]
async fn a_certificate_is_judged_by_its_names_and_dates() {
    use ProbeOutcome::{Ok as Good, Problem, Warning};
    let host = Host::new().await;
    let old = (2026, 1, 1);
    for (names, to, outcome, word) in [
        (["*.content.example.org"], (2027, 1, 1), Good, "2027-01-01"),
        (
            ["*.content.example.org"],
            (2026, 6, 20),
            Warning,
            "2026-06-20",
        ),
        (["*.content.example.org"], (2026, 5, 1), Problem, "expired"),
        (["content.example.org"], (2027, 1, 1), Problem, "*.content"),
    ] {
        let content = format!("{OPEN_CONTENT}{}", pair(&host.dir, &names, old, to));
        let report = host.report(&content, "").await;
        assert_eq!(report.outcome("CHK-ORIG-03"), outcome, "{names:?} {to:?}");
        assert!(report.message("CHK-ORIG-03").contains(word));
        // The level stays named, and no other one is taken.
        assert!(report.message("CHK-ORIG-01").contains("level: full"));
    }

    let good = pair(&host.dir, &["studio.example.com"], old, (2027, 1, 1));
    let port = "public_port = 443\n";
    for (server, outcome, word) in [
        (good.clone(), Warning, "server.public_port is 8490"),
        (
            pair(&host.dir, &["other.example.com"], old, (2027, 1, 1)),
            Problem,
            "studio.example.com",
        ),
        (
            pair(&host.dir, &["studio.example.com"], old, (2026, 5, 1)),
            Problem,
            "expired",
        ),
    ] {
        let config = Arc::new(config_text(&host.dir, &server, OPEN_CONTENT, ""));
        let report = examine(&config, &host.around, false).await;
        assert_eq!(report.outcome("CHK-CFG-05"), outcome);
        assert!(report.message("CHK-CFG-05").contains(word), "{word}");
    }

    // The key of another certificate.
    let other = pair(&host.dir, &["studio.example.com"], old, (2027, 1, 1));
    let (cert, key) = (good.lines().next().unwrap(), other.lines().nth(1).unwrap());
    let server = format!("{port}{cert}\n{key}\n");
    let config = Arc::new(config_text(&host.dir, &server, OPEN_CONTENT, ""));
    let report = examine(&config, &host.around, false).await;
    assert_eq!(report.to_fix(), ["CHK-CFG-05"]);
    assert!(report.message("CHK-CFG-05").contains("does not belong"));
}

/// AT-ADMN-04-3: a secret that others can read is told by its key, never with
/// its content.
#[tokio::test]
async fn a_secret_that_others_can_read_is_a_problem() {
    let host = Host::new().await;
    let server = pair(
        &host.dir,
        &["studio.example.com"],
        (2026, 1, 1),
        (2027, 1, 1),
    );
    let file = std::fs::read_dir(&host.dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "key"))
        .unwrap();
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o644)).unwrap();
    let config = Arc::new(config_text(&host.dir, &server, OPEN_CONTENT, ""));
    let report = examine(&config, &host.around, false).await;
    assert_eq!(report.to_fix(), ["CHK-CFG-02"]);
    let text = report.text() + &serde_json::to_string(&report).unwrap();
    assert!(text.contains("PROBLEM: CHK-CFG-02 secret server.tls_key_file"));
    assert!(text.contains("config.secret_file_mode"));
    let secret = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains(secret.lines().nth(1).unwrap()));
    std::fs::remove_file(&file).unwrap();
    let report = examine(&config, &host.around, false).await;
    assert!(
        report
            .message("CHK-CFG-02")
            .contains("config.secret_file_missing")
    );
}

/// CFG-09: the address of the running Studio is good, that of another program
/// is not.
#[tokio::test]
async fn an_address_in_use_is_told_apart() {
    let host = Host::new().await;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap();
    let mut config = config_in(&host.dir, OPEN_CONTENT, "");
    config.server.listen = address;
    let config = Arc::new(config);
    let check = || examine(&config, &host.around, false);

    let report = check().await;
    assert_eq!(report.to_fix(), ["CHK-CFG-04"]);
    assert!(
        report
            .message("CHK-CFG-04")
            .contains("listener.address_in_use")
    );

    // A file that a server has left behind says nothing.
    let lock = host.dir.join("data/serve.lock");
    std::fs::write(&lock, format!("{address}\n")).unwrap();
    assert_eq!(check().await.to_fix(), ["CHK-CFG-04"]);

    let file = std::fs::File::open(&lock).unwrap();
    file.try_lock().unwrap();
    // AT-ADMN-04-4: two at once, and neither is in the way of the server.
    let (one, two) = tokio::join!(check(), check());
    for report in [one, two] {
        let expected = format!("{address}: held by the running Studio");
        assert_eq!(report.message("CHK-CFG-04"), expected);
        assert_eq!(report.to_fix(), [""; 0]);
    }
    // The lock is held, but for another address.
    std::fs::write(&lock, "127.0.0.1:1\n").unwrap();
    assert_eq!(check().await.to_fix(), ["CHK-CFG-04"]);

    let mut foreign = config_in(&host.dir, OPEN_CONTENT, "");
    foreign.server.listen = "192.0.2.77:8490".parse().unwrap();
    let report = examine(&Arc::new(foreign), &host.around, false).await;
    assert!(report.message("CHK-CFG-04").contains("config.bad_value"));
}

/// CFG-09: the store of a running server is read and not touched.
#[tokio::test]
async fn a_store_is_read_beside_its_server() {
    let mut host = Host::new().await;
    let config = host.config(OPEN_CONTENT, "");
    crate::keys::open(&config, false).unwrap();
    let wait = std::time::Duration::from_secs(1);
    let server = SqliteStore::open(&config.store.path, wait, host.around.clock.now())
        .await
        .unwrap();
    let files = || {
        let list = std::fs::read_dir(host.dir.join("data")).unwrap();
        let mut names: Vec<_> = list.map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
    };
    let before = files();
    let opened = open_store(&config).await.unwrap().unwrap();
    host.around.store = Ok(Some(opened.shared()));
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix(), [""; 0], "{}", report.text());
    assert_eq!(
        report.message("CHK-CFG-07"),
        "store sqlite: reachable and writable"
    );
    let message = report.message("CHK-OPS-01");
    assert!(message.contains("no pending migrations"), "{message}");
    assert!(!message.contains("unused"), "{message}");
    // CFG-16: a key of the other kind of store has no effect, and that is said.
    let mut other = (*config).clone();
    other.store.unused = vec!["store.max_connections"];
    let message = examine(&Arc::new(other), &host.around, false)
        .await
        .message("CHK-OPS-01");
    let unused = "store.max_connections unused with store.kind = \"sqlite\"";
    assert!(message.contains(unused), "{message}");
    opened.close().await;
    let files = || {
        let list = std::fs::read_dir(host.dir.join("data")).unwrap();
        let mut names: Vec<_> = list.map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
    };
    assert_eq!(files(), before);
    server.close().await;

    // A file that is no database.
    std::fs::write(&config.store.path, "no database at all").unwrap();
    host.around.store = open_store(&config).await.map(|_| None);
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.outcome("CHK-CFG-07"), ProbeOutcome::Problem);
    assert_eq!(report.outcome("CHK-OPS-01"), ProbeOutcome::NotAttempted);
}

#[tokio::test]
async fn a_directory_is_private_to_the_server() {
    let host = Host::new().await;
    std::fs::set_permissions(host.dir.join("keys"), PermissionsExt::from_mode(0o750)).unwrap();
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix(), ["CHK-CFG-06"]);
    let message = report.message("CHK-CFG-06");
    assert!(message.contains("keys") && !message.contains("/data"));
    std::fs::remove_dir(host.dir.join("keys")).unwrap();
    let report = host.report(OPEN_CONTENT, "").await;
    let message = report.message("CHK-CFG-06");
    assert!(message.contains("keys: will be created at first start"));
}

/// A person must not be able to fill `/run` for the whole host.
#[tokio::test]
async fn the_sessions_have_a_file_system_of_their_own() {
    let mut host = Host::new().await;
    let message = host.report(OPEN_CONTENT, "").await.message("CHK-CFG-06");
    assert!(message.contains("run: not there yet"), "{message}");

    let run = host.dir.join("run");
    std::fs::create_dir(&run).unwrap();
    let mounted = |at: &str, options: &str| {
        let line = format!("59 24 0:43 / {at} {options} shared:2 - tmpfs tmpfs rw,size=1024k\n");
        std::fs::write(host.dir.join("mountinfo"), line).unwrap();
    };
    let own = run.display().to_string();
    for (at, options, word) in [
        (
            "/run",
            "rw,nosuid,nodev",
            "is not on a file system of its own",
        ),
        (&own, "rw,nodev,relatime", "is mounted without nosuid"),
        (&own, "rw,nosuid,relatime", "is mounted without nodev"),
    ] {
        mounted(at, options);
        let report = host.report(OPEN_CONTENT, "").await;
        assert_eq!(report.to_fix(), ["CHK-CFG-06"]);
        let message = report.message("CHK-CFG-06");
        assert!(message.contains(word), "{message}");
    }
    mounted(&own, "rw,nosuid,nodev,relatime");
    for (limited, word) in [
        (Some(true), "with a limit for each account"),
        (Some(false), "without a limit for each account"),
        (None, "was not tried"),
    ] {
        host.around.runtime.limited = match limited {
            Some(true) => |_| Some(true),
            Some(false) => |_| Some(false),
            None => |_| None,
        };
        let report = host.report(OPEN_CONTENT, "").await;
        assert_eq!(report.outcome("CHK-CFG-06"), ProbeOutcome::Ok);
        let message = report.message("CHK-CFG-06");
        assert!(message.contains(word), "{message}");
    }
}

/// A start would refuse it, so `check` says it.
#[tokio::test]
async fn a_store_without_its_keys_is_told() {
    let host = Host::new().await;
    std::fs::write(host.dir.join("data/studio.db"), "").unwrap();
    let report = host.report(OPEN_CONTENT, "").await;
    assert!(report.to_fix().contains(&"CHK-CFG-06"), "{}", report.text());
    let message = report.message("CHK-CFG-06");
    assert!(message.contains("config.secret_file_missing"), "{message}");
    let made = std::fs::read_dir(host.dir.join("keys")).unwrap().count();
    assert_eq!(made, 0);
}

#[tokio::test]
async fn the_accounts_of_a_mapping_have_to_be_there() {
    let host = Host::new().await;
    let entry = |subject: &str, account: &str| {
        format!(
            "[[identity.mapping]]\nmethod = \"local\"\nsubject = \"{subject}\"\naccount = \"{account}\"\n"
        )
    };
    for (entries, outcome, word) in [
        (entry("a", "ana"), ProbeOutcome::Ok, "1 entries ok"),
        (
            entry("a", "ana") + &entry("b", "ana"),
            ProbeOutcome::Warning,
            "a and b",
        ),
        (
            entry("a", "ana") + &entry("b", "gone"),
            ProbeOutcome::Problem,
            "identity.no_account",
        ),
        (
            entry("a", "silent"),
            ProbeOutcome::NotAttempted,
            "identity.directory_unavailable",
        ),
    ] {
        let report = host.report(OPEN_CONTENT, &entries).await;
        assert_eq!(report.outcome("CHK-SIGN-11"), outcome, "{word}");
        assert!(report.message("CHK-SIGN-11").contains(word), "{word}");
    }
}

/// Writes a file as a secret has to be.
fn secret(host: &Host, name: &str, content: &str) -> String {
    let path = host.dir.join(name);
    std::fs::write(&path, content).unwrap();
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
    path.display().to_string()
}

/// The probes of the methods that a provider or a proxy answers for. Nothing
/// listens at the issuer.
#[tokio::test]
async fn the_methods_of_others_have_their_probes() {
    let host = Host::new().await;
    let good = secret(&host, "good", "0123456789abcdef0123456789abcdef");
    let short = secret(&host, "short", "short");
    let provider = |file: &str, more: &str| {
        format!(
            "[auth]\nmethods = [\"oidc\"]\n[auth.oidc]\nissuer = \"https://localhost:1\"\n\
             client_id = \"studio\"\nclient_secret_file = \"{file}\"\n{more}"
        )
    };
    let config = host.config(OPEN_CONTENT, &provider(&good, ""));
    let report = examine(&config, &host.around, false).await;
    assert_eq!(report.message("CHK-SIGN-01"), "sign-in methods: oidc");
    assert_eq!(
        report.message("CHK-SIGN-02"),
        "OIDC: issuer https://localhost:1 ok"
    );
    assert!(report.external_not_run.contains(&"CHK-SIGN-02"));
    assert_eq!(report.outcome("CHK-SIGN-12"), ProbeOutcome::Warning);
    let told = report.message("CHK-SIGN-12");
    assert!(told.contains("openseat-studio user add --admin"), "{told}");

    let report = examine(&config, &host.around, true).await;
    assert_eq!(report.outcome("CHK-SIGN-02"), ProbeOutcome::NotAttempted);
    let told = report.message("CHK-SIGN-02");
    assert!(told.contains("identity.directory_unavailable"), "{told}");
    assert!(!report.external_not_run.contains(&"CHK-SIGN-02"));

    let map = "[[auth.oidc.group_map]]\ngroup = \"admins\"\nrole = \"administrator\"\n";
    let missing = host.dir.join("missing").display().to_string();
    let report = host.report(OPEN_CONTENT, &provider(&missing, map)).await;
    assert_eq!(report.outcome("CHK-SIGN-02"), ProbeOutcome::Problem);
    assert_eq!(
        report.message("CHK-SIGN-12"),
        "group maps: 1 entries ok; first administrator: group map"
    );

    let proxy = |file: &str| {
        format!("[auth]\nmethods = [\"header\"]\n[auth.header]\nproxy_secret_file = \"{file}\"\n")
    };
    for (file, outcome, word) in [
        (&good, ProbeOutcome::Ok, "1 trusted proxies, secret file ok"),
        (&short, ProbeOutcome::Problem, "config.bad_value"),
    ] {
        let server = "trusted_proxies = [\"127.0.0.1\"]";
        let config = config_text(&host.dir, server, OPEN_CONTENT, &proxy(file));
        let report = examine(&Arc::new(config), &host.around, false).await;
        assert_eq!(report.outcome("CHK-SIGN-06"), outcome, "{word}");
        let told = report.message("CHK-SIGN-06");
        assert!(told.contains(word), "{told}");
    }
}

/// CHK-SIGN-07, and the warning of CHK-CFG-03. Nothing listens there.
#[tokio::test]
async fn a_directory_has_its_probe() {
    const ID: &str = "CHK-SIGN-07";
    let host = Host::new().await;
    let password = secret(&host, "bind", "a test password");
    let empty = secret(&host, "empty", "");
    let keys = |file: &str, more: &str| {
        format!(
            "[auth]\nmethods = [\"ldap\"]\n[auth.ldap]\nurl = \"ldap://localhost:1\"\n\
             bind_dn = \"cn=studio,dc=test\"\nbind_password_file = \"{file}\"\n\
             user_base = \"dc=test\"\nuser_filter = \"(uid={{username}})\"\n{more}"
        )
    };
    let config = host.config(
        OPEN_CONTENT,
        &keys(&password, "allow_insecure_ldap = true\n"),
    );
    let report = examine(&config, &host.around, false).await;
    assert_eq!(report.message(ID), "LDAP: localhost ok");
    assert!(report.external_not_run.contains(&ID));
    assert_eq!(report.outcome("CHK-CFG-03"), ProbeOutcome::Warning);
    let told = report.message("CHK-CFG-03");
    assert!(told.contains("auth.ldap.allow_insecure_ldap"), "{told}");
    // AT-ACCS-01-7: nobody could become administrator.
    assert_eq!(report.outcome("CHK-SIGN-12"), ProbeOutcome::Warning);

    let report = examine(&config, &host.around, true).await;
    assert_eq!(report.outcome(ID), ProbeOutcome::NotAttempted);
    let told = report.message(ID);
    assert!(told.contains("identity.directory_unavailable"), "{told}");

    let map = "[[auth.ldap.group_map]]\ngroup = \"admins\"\nrole = \"administrator\"\n";
    let report = host.report(OPEN_CONTENT, &keys(&empty, map)).await;
    assert_eq!(report.outcome(ID), ProbeOutcome::Problem);
    assert!(report.message(ID).contains("config.bad_value"));
    assert_eq!(report.outcome("CHK-SIGN-12"), ProbeOutcome::Ok);
}

/// Every fact of the helper that is not good, and every one that is not there,
/// ends the probe that reads it, and no other.
#[tokio::test]
async fn each_fact_of_the_host_has_its_probe() {
    use ProbeOutcome::{NotAttempted, Problem, Warning};
    let roots = |state: &str| json!([{"path": "/home", "state": state}]);
    for (fact, value, id, outcome) in [
        ("systemd_version", json!("254.9"), "CHK-HOST-02", Problem),
        ("systemd_version", json!("255.3"), "CHK-HOST-02", Problem),
        (
            "transient_properties",
            Value::Null,
            "CHK-HOST-02",
            NotAttempted,
        ),
        (
            "transient_properties",
            json!(["X="]),
            "CHK-HOST-02",
            Problem,
        ),
        ("branch", Value::Null, "CHK-HOST-03", NotAttempted),
        (
            "controllers",
            json!(["cpu", "pids"]),
            "CHK-HOST-04",
            Problem,
        ),
        ("controllers", Value::Null, "CHK-HOST-04", NotAttempted),
        ("home_roots", roots("missing"), "CHK-HOST-10", Problem),
        (
            "home_roots",
            roots("of a later release"),
            "CHK-HOST-10",
            Problem,
        ),
        ("allow_home_removal", json!(true), "CHK-HOST-10", Problem),
        ("agent_file", Value::Null, "CHK-HOST-12", Problem),
        ("agent_version", Value::Null, "CHK-HOST-12", NotAttempted),
        ("agent_version", json!("0.0.1"), "CHK-HOST-12", Warning),
        ("agent_version", json!("99.0.0"), "CHK-HOST-12", Problem),
        ("min_uid", json!(0), "CHK-HOST-13", Problem),
        ("max_uid", json!(2000), "CHK-HOST-13", Warning),
        ("pamd_max_uid", json!(2_000_199_999), "CHK-HOST-13", Warning),
        ("linger", Value::Null, "CHK-HOST-15", NotAttempted),
        // AT-LNCH-03-8: never a problem.
        (
            "linger",
            json!({"accounts": ["ana"], "may": false}),
            "CHK-HOST-15",
            Warning,
        ),
        (
            "linger",
            json!({"accounts": [], "may": true}),
            "CHK-HOST-15",
            Warning,
        ),
        (
            "linger",
            json!({"accounts": [], "may": null}),
            "CHK-HOST-15",
            Warning,
        ),
        (
            "canary_user_b",
            json!({"refused": "identity.no_account", "detail": ""}),
            "CHK-HOST-14",
            Problem,
        ),
        (
            "canary_user_b",
            json!({"account": {"uid": 2001, "gid": 1, "name": "x"}}),
            "CHK-HOST-14",
            Problem,
        ),
    ] {
        let mut facts = facts();
        facts[fact] = value;
        let host = Host::with(facts).await;
        let report = host.report(OPEN_CONTENT, "").await;
        assert_eq!(report.outcome(id), outcome, "{fact} {id}");
        let expected = if outcome == Warning { vec![] } else { vec![id] };
        assert_eq!(report.to_fix(), expected, "{fact}");
    }
    // As the package ships the two files: the helper has no upper limit.
    for (raised, outcome) in [(None, ProbeOutcome::Ok), (Some(2_000_199_999), Warning)] {
        let mut facts = facts();
        facts["max_uid"] = Value::Null;
        if let Some(max) = raised {
            facts["pamd_max_uid"] = json!(max);
        }
        let host = Host::with(facts).await;
        let report = host.report(OPEN_CONTENT, "").await;
        assert_eq!(report.outcome("CHK-HOST-13"), outcome, "{raised:?}");
    }
    // CHK-HOST-15: who could not be asked is told what to do for it.
    for (canary, words) in [
        (
            json!({"account": {"uid": 2001, "gid": 1, "name": "a"}}),
            "start polkit",
        ),
        (Value::Null, "set backends[].canary_user_a"),
    ] {
        let mut facts = facts();
        facts["linger"] = json!({"accounts": [], "may": null});
        facts["canary_user_a"] = canary.clone();
        facts["canary_user_b"] = canary;
        let host = Host::with(facts).await;
        let report = host.report(OPEN_CONTENT, "").await;
        let message = report.message("CHK-HOST-15");
        assert!(message.contains(words), "{message}");
        assert!(message.contains("run the command again"), "{message}");
    }
    let mut facts = facts();
    facts.as_object_mut().unwrap().remove("pamd_min_uid");
    let host = Host::with(facts).await;
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix(), ["CHK-HOST-13"]);
}

/// HOST-04: only the server can ask the helper, and no other caller is told
/// that all is well.
#[tokio::test]
async fn another_account_learns_that_it_may_not_ask() {
    let mut host = Host::new().await;
    host.around.server = Some(account(PRODUCT, 4_000_000));
    let report = host.report(OPEN_CONTENT, "").await;
    let mut bad = report.to_fix();
    // The PAM broker answers root as well.
    let sign_in = bad.extract_if(.., |id| *id == "CHK-SIGN-03").count();
    assert_eq!(sign_in, usize::from(host.around.uid != 0));
    assert_eq!(bad.len(), 9, "{bad:?}");
    assert!(bad.iter().all(|id| id.starts_with("CHK-HOST-")));
    let fix = report.probe("CHK-HOST-02").fix.as_deref().unwrap();
    assert!(fix.contains("root") && fix.contains(PRODUCT));
}

#[tokio::test]
async fn the_socket_of_the_helper_is_private() {
    let mut host = Host::new().await;
    host.around.wrong_peer = Some(WrongPeer::Answered);
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix(), ["CHK-HOST-01"]);
    host.around.wrong_peer = Some(WrongPeer::Refused);
    assert_eq!(host.report(OPEN_CONTENT, "").await.to_fix(), [""; 0]);
    let socket = host.around.helper_socket.clone();
    std::fs::set_permissions(&socket, PermissionsExt::from_mode(0o666)).unwrap();
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix(), ["CHK-HOST-01"]);
    std::fs::remove_file(&socket).unwrap();
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix().len(), 9);
}

#[test]
fn the_account_of_the_server_is_read_from_the_files_of_the_host() {
    let passwd = "root:x:0:0::/root:/bin/sh\nopenseat-studio-x:x:1:1::/:/x\nopenseat-studio:x:990:980::/var/lib/x:/usr/sbin/nologin\n";
    let group =
        "openseat-studio:x:980:\nvideo:x:44:ana,openseat-studio\nadm:x:4:openseat-studio-x\n";
    let account = account_in(passwd, group).unwrap();
    assert_eq!((account.uid, account.gid), (990, 980));
    assert_eq!(account.groups, [44]);
    for broken in ["", "openseat-studio:x:a:980::/:/x", "openseat-studio:x:990"] {
        assert_eq!(account_in(broken, group), None);
    }
}

/// CHK-OPS-06: a row without a route and a route without a row are named.
#[test]
fn the_surfaces_are_held_against_each_other() {
    let document = crate::api::description::document();
    assert_eq!(settings::surfaces(&document).outcome, ProbeOutcome::Ok);
    let mut wrong = document;
    let paths = wrong["paths"].as_object_mut().unwrap();
    paths.remove("/api/v1/sessions").unwrap();
    paths.insert("/api/v1/other".into(), json!({"get": {"operationId": "x"}}));
    let probe = settings::surfaces(&wrong);
    assert_eq!(probe.outcome, ProbeOutcome::Problem);
    for word in ["session.start", "session.list", "get /api/v1/other"] {
        assert!(probe.lines[0].contains(word), "{:?}", probe.lines);
    }
}

/// CHK-LIFE-05: what the next pass finds is told, and a backend that cannot
/// list is no clean one.
#[tokio::test]
async fn the_dry_run_is_part_of_the_report() {
    let mut host = Host::new().await;
    let config = host.config(OPEN_CONTENT, "");
    crate::keys::open(&config, false).unwrap();
    let wait = std::time::Duration::from_secs(1);
    let store = SqliteStore::open(&config.store.path, wait, host.around.clock.now())
        .await
        .unwrap();
    host.around.store = Ok(Some(Arc::new(store.clone())));
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.outcome("CHK-LIFE-05"), ProbeOutcome::Ok);
    host.fake.fail("list", ErrorCode::LauncherUnavailable, None);
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.to_fix(), ["CHK-LIFE-05"]);
    assert!(
        store.findings().await.unwrap().is_empty(),
        "it writes nothing"
    );
    store.close().await;
}

/// AT-PRXY-05-5: the names of sessions have to lead where the Studio host
/// leads, and the level stays named.
#[tokio::test]
async fn the_dns_of_sessions_is_asked() {
    let host = Host::new().await;
    for (domain, outcome, word) in [
        ("content.example.org", ProbeOutcome::Ok, "wildcard resolves"),
        (
            "elsewhere.example.org",
            ProbeOutcome::Problem,
            "another address",
        ),
        (
            "missing.example.org",
            ProbeOutcome::Problem,
            "does not resolve",
        ),
        (
            "silent.example.org",
            ProbeOutcome::NotAttempted,
            "no answer",
        ),
    ] {
        let config = host.config(&format!("domain = \"{domain}\"\n"), "");
        let report = examine(&config, &host.around, true).await;
        assert_eq!(report.outcome("CHK-ORIG-02"), outcome, "{domain}");
        let message = report.message("CHK-ORIG-02");
        assert!(message.contains(word), "{message}");
        if outcome == ProbeOutcome::Problem {
            assert!(message.contains("proxy.ladder_refused"), "{message}");
        }
        assert!(report.message("CHK-ORIG-01").contains("level: full"));
    }
}

/// CHK-STYP-05: AT-SESS-10-5, AT-SESS-10-6 and AT-SESS-09-5.
#[test]
fn the_idle_policy_is_told_as_it_stands() {
    use openseat_studio_types::units::Duration as Span;
    let told = |tells: bool, change: &dyn Fn(&mut Config)| {
        let text = "[server]\nhost = \"studio.example.org\"\n[content]\ndomain = \"content.example.org\"\n\
                    [session_types]\nenabled = [\"terminal\", \"code-server\"]\n\
                    [[presets]]\nname = \"team\"\nbase = \"team-host\"\n\
                    session_types = [\"terminal\", \"code-server\"]\nresource_profiles = [\"small\"]\n\
                    [[profiles]]\nname = \"small\"\ncpu = \"0.5\"\nmemory = \"2GiB\"\n";
        let mut config = Config::parse(text).unwrap();
        change(&mut config);
        let catalogue = Catalogue::new(Arc::new(config.clone()));
        let probe = super::settings::idle_policy(&config, &catalogue, tells);
        (probe.outcome == ProbeOutcome::Ok, probe.lines)
    };
    let (ok, lines) = told(true, &|_| {});
    assert_eq!((ok, &*lines), (true, &["idle policy: off".to_owned()][..]));
    let (ok, lines) = told(true, &|c| c.idle.max_lifetime = Some(Span::hours(12)));
    assert!(ok);
    assert_eq!(
        lines,
        ["idle policy: idle off, lifetime 12h, warning 5m before"]
    );

    let two_hours = |c: &mut Config| c.idle.idle_timeout = Some(Span::hours(2));
    let (ok, lines) = told(true, &two_hours);
    assert!(!ok);
    assert_eq!(
        lines,
        [
            "idle policy: idle 2h, lifetime off, warning 5m before",
            "session type code-server: an open editor counts as activity, so its idle time starts when the page is closed",
        ]
    );
    let (_, lines) = told(false, &two_hours);
    for name in ["terminal", "code-server"] {
        let line = format!("session type {name}: warned only");
        assert!(lines.iter().any(|l| l.starts_with(&line)), "{lines:?}");
    }

    let (ok, lines) = told(true, &|c| {
        c.idle.max_lifetime = Some(Span::mins(5));
        c.session_types.retain(|t| t == "terminal");
        c.presets[0].session_types = vec!["terminal".to_owned()];
        c.presets[0].idle_timeout = Some(Span::mins(4));
    });
    assert!(!ok);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[1].contains("not below idle.max_lifetime, 5m"));
    assert!(lines[2].contains("the idle_timeout of the preset"));
}

const WITH_PAM: &str = "[auth]\nmethods = [\"local\", \"pam\"]\n";

/// CHK-SIGN-03 (AT-AUTH-03-4, AT-AUTH-03-10, AT-IDEN-08-3): the broker is
/// needed for the sign-in, and for the starts of a directory's accounts.
#[tokio::test]
async fn the_pam_broker_is_asked() {
    use ProbeOutcome::{NotAttempted, Ok, Problem, Warning};
    const ID: &str = "CHK-SIGN-03";
    let mut host = Host::new().await;
    for more in ["", WITH_PAM] {
        let report = host.report(OPEN_CONTENT, more).await;
        assert_eq!(
            report.message(ID),
            "PAM broker: answers, uid range 1000 to 59999"
        );
        assert_eq!((report.outcome(ID), report.to_fix().len()), (Ok, 0));
    }

    let policy = host.around.pam.policy.clone();
    let shipped = std::fs::read(&policy).unwrap();
    for (text, outcome, says) in [
        ("min_uuid = 5", Problem, "min_uuid"),
        ("min_uid = 0", Problem, "min_uid"),
        (
            "deadline = \"19s\"",
            Problem,
            "is not below auth.pam.broker_timeout",
        ),
        (
            "peer_user = \"eve\"",
            Warning,
            "peer_user eve is not the owner",
        ),
        ("max_uid = 70000", Ok, "1000 to 70000"),
    ] {
        std::fs::write(&policy, text).unwrap();
        let more = "[auth.pam]\nbroker_timeout = \"18s\"";
        let report = host.report(OPEN_CONTENT, more).await;
        assert_eq!(report.outcome(ID), outcome, "{text}");
        assert!(report.message(ID).contains(says), "{}", report.message(ID));
        assert!(outcome != Problem || report.message(ID).contains("config.bad_value"));
    }
    std::fs::write(&policy, shipped).unwrap();

    std::fs::remove_file(&host.around.pam.socket).unwrap();
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!((report.outcome(ID), report.to_fix().len()), (Warning, 0));
    assert!(
        report
            .message(ID)
            .contains("accounts of a directory cannot start")
    );
    let report = host.report(OPEN_CONTENT, WITH_PAM).await;
    assert_eq!(report.outcome(ID), Problem);
    assert!(report.message(ID).contains("auth.broker_unavailable"));

    host.around.uid += 1;
    let report = host.report(OPEN_CONTENT, WITH_PAM).await;
    assert_eq!(report.outcome(ID), NotAttempted);
    assert!(report.to_fix().contains(&ID));
    assert!(
        report
            .message(ID)
            .contains("root and the account openseat-studio")
    );
    assert!(!report.message(ID).contains("auth.broker_unavailable"));
}

/// AT-AUTH-03-12, the part of `check`: the file that opens the network is
/// named, and what does not is not.
#[tokio::test]
async fn an_opened_network_of_the_broker_is_a_warning() {
    use std::sync::Mutex;
    static SHOWN: Mutex<Option<String>> = Mutex::new(None);
    let mut host = Host::new().await;
    let (opens, other) = (host.dir.join("network.conf"), host.dir.join("other.conf"));
    std::fs::write(&opens, "[Service]\nPrivateNetwork=no\n").unwrap();
    std::fs::write(&other, "[Service]\nNice=5\n").unwrap();
    let files = format!("{} {}", other.display(), opens.display());
    let open = "IPAddressDeny=\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n";
    let open = format!("PrivateNetwork=no\n{open}DropInPaths={files}\n");
    host.around.pam.unit = || Box::pin(std::future::ready(SHOWN.lock().unwrap().clone()));
    for (shown, says) in [
        (
            Some(CLOSED.replace("Paths=", &format!("Paths={files}"))),
            None,
        ),
        (Some(open), Some(opens.display().to_string())),
        (
            Some(CLOSED.replace("::/0 ", "")),
            Some(format!("the unit {}", "openseat")),
        ),
        (None, Some("systemd did not say".to_owned())),
    ] {
        *SHOWN.lock().unwrap() = shown;
        let report = host.report(OPEN_CONTENT, "").await;
        let message = report.message("CHK-SIGN-03");
        let warned = report.outcome("CHK-SIGN-03") == ProbeOutcome::Warning;
        assert_eq!(warned, says.is_some(), "{message}");
        assert!(message.contains(&says.unwrap_or_default()), "{message}");
        assert!(!message.contains("other.conf") && report.to_fix().is_empty());
    }
}

/// CHK-SIGN-04, and the part of CHK-SIGN-10 about the range of the broker.
#[tokio::test]
async fn the_pam_service_file_is_looked_at() {
    use ProbeOutcome::{Ok, Problem, Warning};
    const ID: &str = "CHK-SIGN-04";
    let host = Host::new().await;
    let file = host.around.pam.service.clone();
    let report = host.report(OPEN_CONTENT, WITH_PAM).await;
    let good = format!("PAM service file: {} ok", file.display());
    assert_eq!((report.outcome(ID), report.message(ID)), (Ok, good));
    for (text, says) in [
        ("@include common-auth\n", "common-auth"),
        ("auth substack sshd\n", "sshd"),
        ("auth required pam_faillock.so preauth\n", "pam_faillock"),
    ] {
        std::fs::write(&file, text).unwrap();
        let report = host.report(OPEN_CONTENT, WITH_PAM).await;
        assert_eq!(report.outcome(ID), Warning, "{text}");
        assert!(report.message(ID).contains(says), "{}", report.message(ID));
    }
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o666)).unwrap();
    let report = host.report(OPEN_CONTENT, WITH_PAM).await;
    assert_eq!(report.to_fix(), [ID]);
    std::fs::remove_file(&file).unwrap();
    let report = host.report(OPEN_CONTENT, WITH_PAM).await;
    assert_eq!(report.outcome(ID), Problem);
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.message(ID), "PAM service file: not configured");

    let more =
        format!("{WITH_PAM}[identity]\nallocated_uid_min = 65536\nallocated_uid_max = 99999");
    std::fs::write(&host.around.pam.policy, "max_uid = 70000").unwrap();
    let report = host.report(OPEN_CONTENT, &more).await;
    assert_eq!(report.outcome("CHK-SIGN-10"), Problem);
    assert!(report.message("CHK-SIGN-10").contains("config.bad_value"));
    let report = host
        .report(OPEN_CONTENT, &more.replace(", \"pam\"", ""))
        .await;
    assert_eq!(report.outcome("CHK-SIGN-10"), Ok);
}

/// AT-PORT-06-6: how far sharing goes is told in words, and a problem of the
/// file has its probe.
#[tokio::test]
async fn at_port_06_6_the_ceiling_is_told_as_it_stands() {
    let host = Host::new().await;
    for (more, line) in [
        ("", "default owner, 0 group ceilings, public links off"),
        (
            "default_ceiling = \"off\"\ngroup_ceilings = [\"lab=off\"]",
            "off for everybody, sharing is switched off",
        ),
        (
            "group_ceilings = [\"dev=public_link\", \"lab=off\"]",
            "default owner, 2 group ceilings, public links for dev, sharing off for lab",
        ),
        (
            "default_ceiling = \"public_link\"",
            "default public_link, 0 group ceilings, public links for everybody",
        ),
    ] {
        let report = host
            .report(OPEN_CONTENT, &format!("[sharing]\n{more}"))
            .await;
        let told = report.message("CHK-SHAR-01");
        assert!(told.contains(line), "{told}");
        assert_eq!(
            report.message("CHK-SHAR-02"),
            "public links: default expiry 24h, maximum 7d, rate 600 per link and 300 per source each minute"
        );
        // Before the first start there is no store and no grant.
        let probe = report.probe("CHK-SHAR-06");
        assert_eq!(probe.outcome, ProbeOutcome::NotAttempted);
        assert!(!probe.counts_as_problem());
    }
    let long = "[sharing]\npublic_link_max_expiry = \"31d\"";
    let report = host.report(OPEN_CONTENT, long).await;
    assert_eq!(report.outcome("CHK-SHAR-02"), ProbeOutcome::Warning);
    assert!(report.message("CHK-SHAR-02").contains("maximum 31d"));

    let file = host.dir.join("studio.toml");
    std::fs::write(
        &file,
        "[sharing]\ngroup_ceilings = [\"dev=named\", \"dev=off\"]\npublic_link_default_expiry = \"8d\"\n",
    )
    .unwrap();
    let report = run(Options {
        config: file,
        probe_external: false,
        wrong_peer: None,
    })
    .await;
    for (id, part) in [("CHK-SHAR-01", "\"dev\" twice"), ("CHK-SHAR-02", "above")] {
        assert_eq!(report.outcome(id), ProbeOutcome::Problem);
        let told = report.message(id);
        assert!(
            told.contains(part) && told.contains("config.bad_value"),
            "{told}"
        );
    }
}

/// AT-PORT-06-6: a share above a ceiling that came down is named, and a store
/// that cannot be read is no pass.
#[tokio::test]
async fn at_port_06_6_the_standing_shares_are_held_against_the_ceiling() {
    let mut host = Host::new().await;
    let config = host.config(OPEN_CONTENT, "");
    crate::keys::open(&config, false).unwrap();
    let now = host.around.clock.now();
    let wait = std::time::Duration::from_secs(1);
    let store = SqliteStore::open(&config.store.path, wait, now).await;
    let store = store.unwrap();
    host.around.store = Ok(Some(Arc::new(store.clone())));
    let (user, session) = (UserId::new(), SessionId::new());
    let spec = json!({
        "owner": user, "session_type": "terminal",
        "environment": {"kind": "preset", "name": "host-python"}, "resource_profile": "small",
        "backend": "local", "identity_source": "host", "home": {"kind": "user"},
    });
    let (at, soon) = (now.millis(), now.millis() + 5000);
    let grant = |port: u16, audience: &str, end: String| {
        format!(
            "INSERT INTO port_grants (id, session_id, generation, port, audience, principals,
                 expires_at, state, created_at, credential_hash)
             VALUES ('{}', '{session}', 1, {port}, '{audience}', '[]', {end}, 'live', {at}, {});",
            openseat_studio_types::id::PortGrantId::new(),
            if audience == "public_link" {
                format!("'{}'", "0".repeat(64))
            } else {
                "NULL".to_owned()
            },
        )
    };
    let sql = format!(
        "INSERT INTO users (id, name, external_groups, created_at, row_version)
         VALUES ('{user}', 'ana', '[\"dev\"]', {at}, 1);
         INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
             generation, intent, intent_attempts, created_at, state_changed_at, row_version)
         VALUES ('{session}', '{user}', '{spec}', 'local', 'abcdefgh234567ab', 'running',
             '{{\"code\":\"ready\",\"detail\":\"\"}}', 1, 'none', 0, {at}, {at}, 1); {} {} {}",
        grant(8080, "signed_in", "NULL".to_owned()),
        grant(9090, "signed_in", soon.to_string()),
        grant(9091, "public_link", soon.to_string()),
    );
    store.seed(Box::leak(sql.into())).await.unwrap();
    let all = "[sharing]\ndefault_ceiling = \"public_link\"";
    let report = host.report(OPEN_CONTENT, all).await;
    assert_eq!(
        report.outcome("CHK-SHAR-06"),
        ProbeOutcome::Ok,
        "{}",
        report.message("CHK-SHAR-06")
    );
    assert_eq!(
        report.message("CHK-SHAR-06"),
        "sharing grants: 3 live, all within the ceiling"
    );
    // The group of the owner counts.
    let less = format!("{all}\ngroup_ceilings = [\"dev=named\"]");
    let report = host.report(OPEN_CONTENT, &less).await;
    assert_eq!(report.outcome("CHK-SHAR-06"), ProbeOutcome::Warning);
    let told = report.message("CHK-SHAR-06");
    let place = format!("port 8080 of the session {session} is above the ceiling named");
    assert!(told.contains(&place), "{told}");
    host.around.clock = Arc::new(FakeClock::at(now.plus(Duration::from_secs(9))));
    let report = host.report(OPEN_CONTENT, all).await;
    let told = report.message("CHK-SHAR-06");
    assert!(told.contains("1 live, 1 of no use"), "{told}");
    let place = format!("the public link to port 9091 of the session {session} has expired");
    assert!(told.contains(&place), "{told}");

    store.close().await;
    host.around.store = Err(Error::of(ErrorCode::StoreUnavailable));
    let report = host.report(OPEN_CONTENT, all).await;
    let probe = report.probe("CHK-SHAR-06");
    assert_eq!(probe.outcome, ProbeOutcome::NotAttempted);
    assert!(probe.counts_as_problem(), "never a pass");
}
/// AT-SSHX-01-8 and AT-SSHX-01-11: whether there is SSH, by its name.
#[tokio::test]
async fn sharing_and_ssh_are_told_with_the_level() {
    let host = Host::new().await;
    let path = "level = \"path\"\nallow_insecure_same_origin = true\n";
    let public = "[sharing]\ndefault_ceiling = \"public_link\"\n";
    let group = "[sharing]\ngroup_ceilings = [\"lab=named\"]\n";
    let off = "[ssh]\nenabled = false\n";
    let forward = "[ssh]\nagent_forwarding = true\n";
    let ok = ProbeOutcome::Ok;
    let warning = ProbeOutcome::Warning;
    for (content, more, outcome, line, ssh) in [
        (
            OPEN_CONTENT,
            "",
            ok,
            "sharing at ladder level full: audiences owner, ssh on",
            (ok, "ssh: enabled, agent forwarding off"),
        ),
        (
            OPEN_CONTENT,
            group,
            ok,
            "sharing at ladder level full: audiences owner, named, ssh on",
            (ok, "ssh: enabled, agent forwarding off"),
        ),
        (
            OPEN_CONTENT,
            off,
            ok,
            "sharing at ladder level full: audiences owner, ssh off",
            (ok, "ssh: disabled"),
        ),
        (
            OPEN_CONTENT,
            forward,
            ok,
            "sharing at ladder level full: audiences owner, ssh on",
            (warning, "ssh.agent_forwarding is true"),
        ),
        (
            path,
            "",
            ok,
            "sharing at ladder level path: audiences none (proxy.ladder_refused), ssh off (ssh.ladder_refused)",
            (ok, "ssh: enabled"),
        ),
        (
            path,
            public,
            warning,
            "[sharing] allows public_link, which content.level \"path\" refuses",
            (ok, "ssh: enabled"),
        ),
    ] {
        let report = host.report(content, more).await;
        assert_eq!(report.outcome("CHK-SHAR-03"), outcome, "{content}{more}");
        let told = report.message("CHK-SHAR-03");
        assert!(told.contains(line), "{told}");
        assert_eq!(report.outcome("CHK-SHAR-04"), ssh.0, "{more}");
        let told = report.message("CHK-SHAR-04");
        assert!(told.contains(ssh.1), "{told}");
    }
}

/// AT-SSHX-02-4 and AT-SSHX-02-7: a definition that brings the server of a
/// desktop editor is a problem, and none of the package does.
#[tokio::test]
async fn no_session_type_brings_the_server_of_an_editor() {
    let host = Host::new().await;
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.outcome("CHK-SHAR-05"), ProbeOutcome::Ok);
    assert_eq!(
        report.message("CHK-SHAR-05"),
        "editor components: none provided by a session type"
    );
    let good = include_str!("../../../openseat-studio-types/definitions/terminal.toml");
    let types = host.dir.join("types");
    std::fs::create_dir_all(&types).unwrap();
    for (from, to) in [
        ("product = \"", "product = \"JetBrains "),
        ("product = \"", "product = \"VS Code Server "),
    ] {
        let text = good.replacen(from, to, 1);
        assert_ne!(text, good);
        std::fs::write(types.join("terminal.toml"), text).unwrap();
        let mut around = Host::new().await;
        around.around.catalogue = Catalogue::over(
            around.config(OPEN_CONTENT, ""),
            types.clone(),
            Products::of_this_host(),
        );
        let report = around.report(OPEN_CONTENT, "").await;
        assert_eq!(report.outcome("CHK-SHAR-05"), ProbeOutcome::Problem, "{to}");
        let told = report.message("CHK-SHAR-05");
        assert!(
            told.contains("terminal") && told.contains("session_type.forbidden_product"),
            "{told}"
        );
        assert!(!report.is_ready());
    }
}

/// A host whose operator has these files. The types `shell` and `theia` are
/// enabled where they are there.
async fn with_files(files: &[(&str, &str)], more: &str) -> (Host, Report) {
    use crate::catalogue::operator::Folder;
    let mut host = Host::new().await;
    let own = host.dir.join("own");
    std::fs::create_dir(&own).unwrap();
    std::fs::set_permissions(&own, PermissionsExt::from_mode(0o755)).unwrap();
    for (name, text) in files {
        std::fs::write(own.join(name), text).unwrap();
        std::fs::set_permissions(own.join(name), PermissionsExt::from_mode(0o644)).unwrap();
    }
    let mut config = config_in(&host.dir, OPEN_CONTENT, more);
    config.definitions_dir.clone_from(&own);
    for name in ["shell", "theia"] {
        if files.iter().any(|(f, _)| *f == format!("{name}.toml")) {
            config.session_types.push(name.into());
        }
    }
    config.scripts_enabled = more.contains("# scripts");
    let config = Arc::new(config);
    host.around.catalogue = Catalogue::with_operator(
        config.clone(),
        host.dir.join("types"),
        Products::of_this_host(),
        Folder::of_a_test(&own),
        Arc::new(crate::script::Workers::new(PathBuf::new())),
    );
    host.around.catalogue.assume_installed();
    let report = examine(&config, &host.around, false).await;
    (host, report)
}

const THEIA: &str = include_str!("../../../openseat-studio-types/tests/theia.toml");

/// A type of the operator in the version before, as the package has them.
fn shell() -> String {
    let own = include_str!("../../../openseat-studio-types/definitions/terminal.toml");
    own.replace("name = \"terminal\"", "name = \"shell\"")
}

/// AT-EXTN-01-1, AT-EXTN-01-2, AT-EXTN-06-1: without anything of the operator
/// each probe says so, and with it what is weaker is a warning.
/// Adds a program of the operator that says these words first and no more. It
/// gives the path.
fn add_external(host: &mut Host, name: &str, first: &serde_json::Value, mode: u32) -> String {
    use openseat_studio_launch::external::{ExternalLauncher, Settings, Times};
    use openseat_studio_launch::{BackendKind, conformance::test_backend, trust::Trust};
    let dir = host.dir.join("programs");
    let _ = std::fs::create_dir(&dir);
    std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o755)).unwrap();
    let (hello, program) = (dir.join(format!("{name}.hello")), dir.join(name));
    std::fs::write(&hello, openseat_studio_types::frame::encode(first).unwrap()).unwrap();
    let script = format!("#!/bin/sh\ncat {}\nexec cat >/dev/null\n", hello.display());
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, PermissionsExt::from_mode(mode)).unwrap();
    let launcher = ExternalLauncher::new(Settings {
        backend: test_backend(name, BackendKind::External),
        program: openseat_studio_types::config::Program {
            executable: program.clone(),
            args: Vec::new(),
            agent_by_url: false,
        },
        installation: InstallationId::new(),
        agent_address: "/run/agent.sock".into(),
        agent_trust_anchor: String::new(),
        trust: Trust::of_a_test(&dir),
        times: Times::default(),
        restarts: host.around.backends.hear_restarts(),
    });
    host.around.backends.insert_external(launcher);
    program.display().to_string()
}

/// AT-EXTN-03-1, AT-EXTN-06: each program of the operator is named with its
/// version and with what it means to have it.
#[tokio::test]
async fn at_extn_03_1_external_backends_are_named() {
    let speaks = |version: serde_json::Value| serde_json::json!({ "contract_version": version, "features": [] });
    let (id, versions) = ("CHK-XTND-05", "CHK-XTND-06");
    let mut host = Host::new().await;
    let good = add_external(&mut host, "good", &speaks(1.into()), 0o755);
    let report = host.report(OPEN_CONTENT, "").await;
    let line = format!(
        "external backend good: {good}, contract_version 1; installing it is trusting that code with the rights of the server"
    );
    assert_eq!(report.message(id), line);
    assert_eq!(report.outcome(id), ProbeOutcome::Ok);

    add_external(&mut host, "odd", &speaks("1".into()), 0o755);
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.outcome(id), ProbeOutcome::NotAttempted);
    assert!(report.message(id).contains("contract_version not known"));
    assert!(report.message(id).contains(&line));
    assert_eq!(report.outcome(versions), ProbeOutcome::Ok);

    let open = add_external(&mut host, "open", &speaks(1.into()), 0o777);
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.outcome(id), ProbeOutcome::Problem);
    assert!(
        report
            .message(id)
            .contains(&format!("{open} is not started"))
    );

    add_external(&mut host, "new", &speaks(2.into()), 0o755);
    let report = host.report(OPEN_CONTENT, "").await;
    for id in [id, versions] {
        assert_eq!(report.outcome(id), ProbeOutcome::Problem);
        let message = report.message(id);
        assert!(message.contains("contract_version 2"), "{message}");
        assert!(message.contains("extension.version_unsupported"));
    }
}

#[tokio::test]
async fn what_the_operator_adds_is_told() {
    use ProbeOutcome::{Ok, Warning};
    let (_host, report) = with_files(&[], "").await;
    for (id, line) in [
        ("CHK-XTND-01", "operator session types: none"),
        (
            "CHK-XTND-02",
            "scripted definitions: scripts disabled, TOML-only definitions, 0 sidecars not evaluated",
        ),
        (
            "CHK-XTND-03",
            "launch policy: none, today's behaviour exactly",
        ),
        ("CHK-XTND-04", "hooks: none configured"),
        ("CHK-XTND-05", "external backends: none configured"),
        (
            "CHK-XTND-06",
            "extension contract versions: all in the current-and-previous window",
        ),
    ] {
        assert_eq!(report.message(id), line);
        assert_eq!(report.outcome(id), Ok);
    }

    let attested = shell()
        .replace("definition_version = 1", "definition_version = 2")
        .replacen("licence_row = \"LIC-05\"\n", "licence.spdx = \"MIT\"\nlicence.source = \"its LICENSE\"\nlicence.checked_date = 2026-05-01\n", 1);
    let policy = "[policy]\npolicy_version = 1\n[[policy.rules]]\nid = \"no\"\neffect = \"forbid\"\nreason = \"r\"\n";
    let files = [
        ("shell.toml", &*attested),
        ("theia.toml", THEIA),
        ("shell.star", "x = 1"),
    ];
    let (_host, report) = with_files(&files, policy).await;
    assert_eq!(report.to_fix(), [""; 0]);
    for (id, lines) in [
        (
            "CHK-XTND-01",
            &[
                "operator session types: 2 definitions valid",
                "session type shell: its licence MIT was last checked by the operator on 2026-05-01",
                "session type theia: private_listener is partial",
            ][..],
        ),
        (
            "CHK-XTND-02",
            &[
                "1 sidecars not evaluated",
                "session type shell: not available",
            ],
        ),
        (
            "CHK-XTND-03",
            &[
                "launch policy: 1 rules, digest sha256:",
                "every launch is denied",
            ],
        ),
    ] {
        assert_eq!(report.outcome(id), Warning, "{id}");
        for line in lines {
            assert!(report.message(id).contains(line), "{}", report.message(id));
        }
    }
    let (_host, report) = with_files(&[("shell.toml", &shell())], "# scripts\n").await;
    assert_eq!(report.outcome("CHK-XTND-01"), Ok);
    assert!(
        report
            .message("CHK-XTND-02")
            .contains("scripts enabled, 0 sidecars")
    );
    assert_eq!(report.outcome("CHK-XTND-02"), Warning);
    assert_eq!(report.outcome("CHK-XTND-06"), Warning);
    let told = report.message("CHK-XTND-06");
    assert!(
        told.contains("shell: definition_version 1 is the previous"),
        "{told}"
    );
}

/// AT-EXTN-01-3, AT-EXTN-01-4, AT-EXTN-06-2: every mistake of every file is
/// told at once, each with its code.
#[tokio::test]
async fn every_mistake_of_the_operator_is_told_at_once() {
    let long = format!("#{}", "x".repeat(64 * 1024));
    let two = shell()
        .replace(
            "needs_shell = true",
            "needs_shell = true\ngallery_env = \"X\"",
        )
        .replace("html_origin = \"none\"", "html_origin = \"may_request\"");
    let files = [
        ("shell.toml", &*two),
        (
            "theia.toml",
            &THEIA.replace("definition_version = 2", "definition_version = 7"),
        ),
        ("terminal.toml", &shell()),
        ("theia.star", &long),
        ("lone.star", ""),
    ];
    let policy = "[policy]\npolicy_version = 5\n";
    let (host, report) = with_files(&files, policy).await;
    let own = &report.probe("CHK-XTND-01").lines;
    for part in [
        "gallery_env",
        "html",
        "definition_version 7",
        "a type of the Studio has this name",
        "session type shell is enabled and cannot start",
        "session type theia is enabled and cannot start",
    ] {
        assert!(own.iter().any(|l| l.contains(part)), "{part}: {own:#?}");
    }
    let scripts = report.message("CHK-XTND-02");
    assert!(
        scripts.contains("lone.star") && scripts.contains("theia is over"),
        "{scripts}"
    );
    assert!(
        report
            .message("CHK-XTND-03")
            .contains("extension.version_unsupported")
    );
    assert_eq!(report.probe("CHK-XTND-06").lines.len(), 2);
    for id in ["CHK-XTND-01", "CHK-XTND-02", "CHK-XTND-03", "CHK-XTND-06"] {
        assert_eq!(report.outcome(id), ProbeOutcome::Problem, "{id}");
    }

    let folder = crate::catalogue::operator::Folder::of_root(&host.dir.join("own"));
    let mut host = host;
    host.around.catalogue = Catalogue::with_operator(
        host.config(OPEN_CONTENT, ""),
        host.dir.join("types"),
        Products::of_this_host(),
        folder,
        Arc::new(crate::script::Workers::new(PathBuf::new())),
    );
    host.around.catalogue.assume_installed();
    let report = host.report(OPEN_CONTENT, "").await;
    let told = report.message("CHK-XTND-01");
    assert!(told.contains("is not read"), "{told}");
}

/// Each probe of a cluster has its line or its place in the list of those
/// that did not run, and none that asks the cluster is good before that.
#[tokio::test]
async fn a_cluster_is_never_good_without_a_look() {
    const CLUSTER: &str = r#"
[agent]
url = "https://studio.example.com/api/v1/agent/connect"
trust_anchor = "/ca.pem"
[[backends]]
name = "cluster"
kind = "kubernetes"
session_namespace = "sessions"
storage_class = "fast"
agent_image = "registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;
    let host = Host::new().await;
    let report = host.report(OPEN_CONTENT, CLUSTER).await;
    // These two read the file and the store alone.
    assert_eq!(
        report.probe("CHK-KUBE-07").backend.as_deref(),
        Some("cluster")
    );
    for id in ["CHK-KUBE-07", "CHK-KUBE-08"] {
        assert_eq!(report.outcome(id), ProbeOutcome::Ok, "{id}");
        let count = report.probes.iter().filter(|p| p.id == id).count();
        assert_eq!(count, 1, "{id}");
    }
    // The other entry of the file is this host.
    let canary = |p: &&Probe| p.id == "CHK-HOST-14" && p.lines[0].contains("backend cluster");
    let canary = report
        .probes
        .iter()
        .find(canary)
        .expect("a line of its own");
    assert_eq!(canary.outcome, ProbeOutcome::NotAttempted);
    let open = &report.external_not_run;
    assert!((1..=6).all(|n| open.contains(&&*format!("CHK-KUBE-0{n}"))));
    let without = host.report(OPEN_CONTENT, "").await;
    assert!(
        !without
            .external_not_run
            .iter()
            .any(|id| id.contains("KUBE"))
    );
}

/// A server whose sessions are all in clusters.
fn of_clusters(host: &Host) -> Arc<Config> {
    let mut config = (*host.config(OPEN_CONTENT, "")).clone();
    for backend in &mut config.backends {
        backend.kind = BackendKind::Kubernetes;
    }
    Arc::new(config)
}

/// KINS-07: in a pod of the cluster there is no helper of a host, and nobody
/// is sent to start one.
#[tokio::test]
async fn a_server_of_clusters_alone_asks_no_helper() {
    let host = Host::new().await;
    let config = of_clusters(&host);
    let report = examine(&config, &host.around, false).await;
    let of_host: Vec<_> = (report.probes.iter())
        .filter(|p| p.id.starts_with("CHK-HOST"))
        .collect();
    assert!(!of_host.is_empty());
    for probe in of_host {
        assert_eq!(probe.reason, Some(ProbeReason::NotApplicable), "{probe:?}");
    }
}

/// KINS-07: the directories of the sessions are on a host. In a pod only the
/// socket of the agents has a mount there.
#[tokio::test]
async fn a_server_of_clusters_alone_has_no_directories_of_sessions() {
    let host = Host::new().await;
    std::fs::create_dir(host.dir.join("run")).unwrap();
    std::fs::write(host.dir.join("mountinfo"), "").unwrap();
    let report = examine(&of_clusters(&host), &host.around, false).await;
    assert_eq!(report.outcome("CHK-CFG-06"), ProbeOutcome::Ok);
    assert!(!report.message("CHK-CFG-06").contains("/run"));
    // Beside a backend of this host it counts.
    let report = host.report(OPEN_CONTENT, "").await;
    assert_eq!(report.outcome("CHK-CFG-06"), ProbeOutcome::Problem);
}

/// AT-DEPL-07-3, CHK-OPS-03: what would need the network is told by its name,
/// its digest and its mirror, and nothing is a pass that nobody measured.
#[tokio::test]
async fn at_depl_07_3_what_a_mirror_lacks_is_told() {
    let one = format!("sha256:{}", "1".repeat(64));
    let two = format!("sha256:{}", "2".repeat(64));
    let preset = |name: &str, base: &str| {
        format!(
            "[[presets]]\nname = \"{name}\"\nbase = \"{base}\"\n\
             session_types = [\"terminal\"]\nresource_profiles = [\"small\"]\n"
        )
    };
    let more = [
        "[[backends]]\nname = \"boxes\"\nkind = \"container\"\n".to_owned(),
        "[[profiles]]\nname = \"small\"\ncpu = \"0.5\"\nmemory = \"2GiB\"\n".to_owned(),
        "[extensions]\ngallery_url = \"https://gallery.example.org\"\n".to_owned(),
        "allow_list = [\"redhat.yaml@2.0.0;licence_checked=true\"]\n".to_owned(),
        preset("one", &format!("registry.example/ide@{one}")),
        preset("two", &format!("registry.example/ide@{two}")),
    ]
    .concat();
    let mut host = Host::new().await;
    let config = host.config(OPEN_CONTENT, &more);
    let file = host.dir.join("artefacts.toml");
    let products = Products::of_this_host();
    host.around.catalogue = Catalogue::over(config.clone(), host.dir.join("types"), products)
        .with_artefacts(file.clone());
    let probe = || offline::probe(&config, &host.around.catalogue.inventory());

    // Nobody measured: no pass, and every name of what is needed.
    let found = probe();
    assert_eq!(found.reason, Some(ProbeReason::NotRun));
    let text = found.lines.join("\n");
    // OPS-06: the repair needs no document: the form stands here.
    let fix = found.fix.unwrap();
    for word in ["[[artefacts]]", "kind = ", "artefact = ", "digest = "] {
        assert!(fix.contains(word), "{word}: {fix}");
    }
    let from = "from registry.example";
    for word in [&one, &two, "redhat.yaml@2.0.0", from, "gallery.example.org"] {
        assert!(text.contains(word), "{word}: {text}");
    }
    std::fs::write(&file, "artefacts = 1").unwrap();
    let found = probe();
    assert_eq!(found.reason, Some(ProbeReason::NotRun));
    assert!(found.lines[0].contains("config.bad_value"), "{found:?}");

    let entry = |kind: &str, artefact: &str, digest: &str| {
        format!(
            "[[artefacts]]\nkind = \"{kind}\"\nartefact = \"{artefact}\"\ndigest = \"{digest}\"\n"
        )
    };
    let image = "registry.example/ide";
    let first = entry("image", image, &one) + "tags = [\"latest\"]\n";
    std::fs::write(&file, &first).unwrap();
    let found = probe();
    assert_eq!(found.outcome, ProbeOutcome::Problem);
    let text = found.lines.join("\n");
    assert_eq!(
        text.matches("offline.artefact_missing").count(),
        2,
        "{text}"
    );
    for word in [&*two, "redhat.yaml@2.0.0", from, "the tag latest beside"] {
        assert!(text.contains(word), "{word}: {text}");
    }
    let rest = entry("image", image, &two) + &entry("extension", "redhat.yaml@2.0.0", &one);
    std::fs::write(&file, format!("{first}{rest}")).unwrap();
    let found = probe();
    assert_eq!(found.outcome, ProbeOutcome::Warning);
    assert_eq!(found.lines.len(), 1, "{found:?}");
    std::fs::write(&file, entry("image", image, &one) + &rest).unwrap();
    let found = probe();
    assert_eq!(found.outcome, ProbeOutcome::Ok);
    assert!(found.lines[0].contains("none would need the network"));
    let status = || host.around.catalogue.offline(host.around.clock.now());
    assert_eq!(status().items.len(), 3);
    assert_eq!(
        serde_json::to_value(status()).unwrap()["problem"],
        Value::Null
    );
    // Why nobody can tell, where the administrator looks.
    std::fs::write(&file, "artefacts = 1").unwrap();
    let told = serde_json::to_value(status()).unwrap();
    let problem = told["problem"].as_str().unwrap_or_default();
    assert!(problem.contains("artefacts.toml cannot be used"), "{told}");
    std::fs::remove_file(&file).unwrap();
    let told = serde_json::to_value(status()).unwrap();
    let problem = told["problem"].as_str().unwrap_or_default();
    assert!(problem.contains("artefacts.toml is not there"), "{told}");
}

/// AT-DEPL-07-3: an image under the name of a public registry would come from
/// there, so no mirror is claimed for it. And the one question that a product
/// asks by itself is told.
#[tokio::test]
async fn what_goes_outside_is_told_by_check() {
    let one = format!("sha256:{}", "1".repeat(64));
    let more = format!(
        "[[backends]]\nname = \"boxes\"\nkind = \"container\"\n\
         [[presets]]\nname = \"one\"\nbase = \"docker.io/library/debian@{one}\"\n\
         session_types = [\"terminal\"]\nresource_profiles = [\"small\"]\n\
         [[profiles]]\nname = \"small\"\ncpu = \"0.5\"\nmemory = \"2GiB\"\n"
    );
    let mut host = Host::new().await;
    let config = host.config(OPEN_CONTENT, &more);
    let file = host.dir.join("artefacts.toml");
    let products = Products::of_this_host();
    host.around.catalogue = Catalogue::over(config.clone(), host.dir.join("types"), products)
        .with_artefacts(file.clone());
    let list = format!(
        "[[artefacts]]\nkind = \"image\"\nartefact = \"docker.io/library/debian\"\ndigest = \"{one}\"\n"
    );
    std::fs::write(&file, list).unwrap();
    let found = offline::probe(&config, &host.around.catalogue.inventory());
    assert_eq!(found.outcome, ProbeOutcome::Problem);
    assert!(
        found.lines[0].contains("public registry docker.io"),
        "{found:?}"
    );
    let status = host.around.catalogue.offline(host.around.clock.now());
    let status = serde_json::to_value(status).unwrap();
    assert_eq!(status["items"][0]["present"], "false");
    assert_eq!(status["items"][0]["mirror"], Value::Null);

    let mut config = Config::clone(&host.config(OPEN_CONTENT, ""));
    for (name, asks) in [("terminal", false), ("pluto", true)] {
        config.session_types = vec![name.into()];
        let found = offline::probe(&config, &Inventory::Absent);
        assert_eq!(found.outcome, ProbeOutcome::Ok);
        let told = |l: &String| l.contains("pkg.julialang.org");
        assert_eq!(found.lines.iter().any(told), asks, "{name}");
    }
}

/// AT-ADMN-03-1, AT-ADMN-03-3: `check` names the choice and the versions, and
/// only the external probe reaches the collector, whose address is not shown.
#[tokio::test]
async fn at_admn_03_check_names_the_telemetry_and_not_its_address() {
    let host = Host::new().await;
    for protocol in ["grpc", "http"] {
        let section = format!("[telemetry]\nprotocol = \"{protocol}\"");
        let config = host.config(OPEN_CONTENT, &section);
        let report = examine(&config, &host.around, true).await;
        assert_eq!(
            report.message("CHK-CFG-08"),
            "telemetry: no collector configured"
        );
        assert_eq!(
            report.message("CHK-OPS-04"),
            "telemetry: no collector configured, nothing exported"
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let section =
            format!("{section}\notlp_endpoint = \"http://127.0.0.1:{port}/hidden?key=hidden\"");
        let config = host.config(OPEN_CONTENT, &section);
        let report = examine(&config, &host.around, false).await;
        assert!(report.external_not_run.contains(&"CHK-CFG-08"));
        // What was not run has no outcome, least of all a good one.
        assert!(!report.text().contains("a collector is configured"));
        assert!(!report.probes.iter().any(|p| p.id == "CHK-CFG-08"));
        assert!(listener.accept().is_err(), "nobody asked for a connection");
        assert_eq!(
            report.message("CHK-OPS-04"),
            format!("telemetry: endpoint set, protocol {protocol}, semantic conventions 1.42.0")
        );
        let report = examine(&config, &host.around, true).await;
        assert_eq!(
            report.message("CHK-CFG-08"),
            "telemetry: collector accepts a connection"
        );
        listener.accept().unwrap();
        drop(listener);
        let report = examine(&config, &host.around, true).await;
        assert_eq!(report.outcome("CHK-CFG-08"), ProbeOutcome::NotAttempted);
        let text = report.text();
        assert!(
            !text.contains("hidden") && !text.contains(&port.to_string()),
            "{text}"
        );
    }
}
