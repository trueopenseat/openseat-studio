//! `backup create`, `restore` and `upgrade prepare` of the built program, on
//! a store of either kind.

use super::postgres::database::Database;
use super::*;
use openseat_studio_store::model::{AuditFilter, Page};

fn stop(host: &mut Host) {
    if let Some(mut server) = host.server.take() {
        let pid = rustix::process::Pid::from_child(&server);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        assert!(server.wait().unwrap().success());
    }
}

/// A command that is refused: its status and what it says.
fn refused(host: &Host, args: &[&str]) -> (i32, String) {
    let output = host.run(args);
    assert!(!output.status.success(), "{args:?}: {output:?}");
    (status(&output), text(&output.stderr))
}

async fn opened(host: &Host) -> AnyStore {
    let config = Config::load(&host.file()).unwrap();
    AnyStore::open_beside(&config.store).await.unwrap()
}

async fn users(host: &Host) -> Vec<String> {
    let store = opened(host).await;
    let page = Page {
        after: None,
        limit: 50,
    };
    let users = store.shared().users(None, None, page).await.unwrap();
    store.close().await;
    let mut names: Vec<_> = users.into_iter().map(|u| u.name).collect();
    names.sort();
    names
}

/// The events of one kind: outcome, reason and detail.
async fn events(host: &Host, kind: &str) -> Vec<Value> {
    let store = opened(host).await;
    let page = Page {
        after: None,
        limit: 500,
    };
    let shared = store.shared();
    let all = shared.audit_events(AuditFilter::default(), page);
    let all = all.await.unwrap();
    store.close().await;
    all.into_iter()
        .map(|e| serde_json::to_value(e).unwrap())
        .filter(|e| e["kind"] == kind)
        .collect()
}

async fn seed(host: &Host, sql: &'static str) {
    match opened(host).await {
        AnyStore::Sqlite(store) => {
            store.seed(sql).await.unwrap();
            store.close().await;
        }
        AnyStore::Postgres(store) => {
            store.seed(sql).await.unwrap();
            store.close().await;
        }
    }
}

fn add(host: &Host, args: &[&str]) -> String {
    let made = host.json(&[&["user", "add", "--json"], args].concat());
    made["one_time_password"].as_str().unwrap().to_owned()
}

fn asked(host: &Host, server: &str, token: &str, args: &[&str]) -> (i32, Value, String) {
    let output = host
        .command(args)
        .args(["--server", server, "--json"])
        .env("OPENSEAT_STUDIO_TOKEN", token)
        .output()
        .unwrap();
    let body = serde_json::from_slice(&output.stdout).unwrap_or_default();
    (status(&output), body, text(&output.stderr))
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// AT-DEPL-04-1: a backup beside the server that works, what is told of it,
/// and what `check` says when it changes or goes away.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_1_a_backup_is_made_and_told_of() {
    let mut host = Host::new();
    let (code, said) = refused(&host, &["backup", "create", "/nowhere"]);
    assert_eq!(code, 1);
    assert!(said.contains("Start the server first"), "{said}");
    let server = named(host.serve());
    let password = add(&host, &["ana", "--admin"]);
    let token = host
        .token("ana", &password, &[Scope::Read, Scope::Admin])
        .await;
    let status_of = || asked(&host, &server, &token, &["backup", "status"]);
    let (code, none, error) = status_of();
    assert_eq!((code, &none), (0, &json!({ "backup": null })), "{error}");
    let told = |id: &str| {
        let report: Value = serde_json::from_slice(&host.run(&["check", "--json"]).stdout).unwrap();
        let probe = probe(&report, id);
        let word = |name: &str| probe[name].as_str().unwrap().to_owned();
        (word("outcome"), word("message"))
    };
    let (outcome, message) = told("CHK-OPS-05");
    assert_eq!(outcome, "warning", "{message}");
    assert!(message.contains("none is recorded"), "{message}");

    let place = host.dir.join("backup");
    let directory = place.to_str().unwrap();
    let made = host.json(&["backup", "create", directory, "--json"]);
    let checksum = made["manifest_checksum"].as_str().unwrap();
    assert!(checksum.starts_with("sha256:") && checksum.len() == 71);
    assert_eq!(made["store_kind"], "sqlite");
    let mut names: Vec<_> = std::fs::read_dir(&place)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["manifest.json", "store.db", "studio.toml"]);
    assert_eq!(mode(&place), 0o700);
    for name in &names {
        assert_eq!(mode(&place.join(name)), 0o600, "{name}");
    }
    assert_eq!(
        std::fs::read(place.join("studio.toml")).unwrap(),
        std::fs::read(host.file()).unwrap()
    );
    let key = std::fs::read(host.dir.join("keys/signing.key")).unwrap();
    for name in &names {
        let file = std::fs::read(place.join(name)).unwrap();
        assert!(!file.windows(key.len()).any(|w| w == key), "{name}");
    }

    // It is not written over, not beside the keys, and not where nothing can
    // be written.
    let (code, said) = refused(&host, &["backup", "create", directory]);
    assert_eq!(code, 1);
    assert!(said.contains("backup.invalid"), "{said}");
    for bad in ["keys/backup", "no/such/directory"] {
        let bad = host.dir.join(bad);
        let (code, said) = refused(&host, &["backup", "create", bad.to_str().unwrap()]);
        assert_eq!(code, 2, "{said}");
        assert!(!bad.exists());
    }
    let mut relative = host.command(&["backup", "create", "mine"]);
    let output = relative.current_dir(host.dir.join("keys")).output();
    assert_eq!(status(&output.unwrap()), 2);
    assert!(!host.dir.join("keys/mine").exists());
    let events = events(&host, "backup.created").await;
    assert_eq!(events.len(), 5, "{events:?}");
    let good = events.iter().find(|e| e["outcome"] == "success").unwrap();
    let schema = &made["schema_version"];
    assert_eq!(
        good["detail"],
        json!({"via": "command", "store_kind": "sqlite", "schema_version": schema, "manifest_checksum": checksum})
    );
    let of = |outcome: &str| {
        let found = events.iter().filter(|e| e["outcome"] == outcome);
        found.map(|e| e["reason"].clone()).collect::<Vec<_>>()
    };
    assert_eq!(of("denied"), ["backup.invalid"; 3]);
    assert_eq!(of("failed"), ["store.unavailable"]);

    let (code, status, error) = status_of();
    assert_eq!(code, 0, "{error}");
    let last = &status["backup"];
    assert_eq!(last["manifest_checksum"], checksum);
    assert_eq!(last["verified"], true);
    assert_eq!(last["created_at"], made["created_at"]);
    assert!(last["age_seconds"].as_u64().unwrap() < 60);
    assert_eq!(last.as_object().unwrap().len(), 6);
    assert!(!status.to_string().contains(directory));
    let (outcome, message) = told("CHK-OPS-05");
    assert_eq!(outcome, "ok");
    assert_eq!(
        message,
        "backup: last manifest verified, age 0m, secret files listed by name and present"
    );

    let copy = place.join("studio.toml");
    let whole = std::fs::read(&copy).unwrap();
    std::fs::write(&copy, "[server]\n").unwrap();
    assert_eq!(status_of().1["backup"]["verified"], false);
    let (outcome, message) = told("CHK-OPS-05");
    assert_eq!(outcome, "problem");
    assert!(message.contains("backup.invalid"), "{message}");
    std::fs::write(&copy, whole).unwrap();
    std::fs::rename(&place, host.dir.join("moved")).unwrap();
    assert_eq!(status_of().1["backup"]["verified"], false);
    let (outcome, message) = told("CHK-OPS-05");
    assert_eq!(outcome, "ok");
    let line = "not verified again: directory not on this host";
    assert!(message.contains(line), "{message}");
}

/// The restores of a store that a server has served, with what is refused
/// before anything changes, a cut at each step, and what is ended.
async fn restores(mut host: Host, cuts: [&[&str]; 2], marked: &[&str]) {
    host.serve();
    let password = add(&host, &["ana", "--admin"]);
    let token = host
        .token("ana", &password, &[Scope::Read, Scope::Admin])
        .await;
    add(&host, &["bob"]);
    let directory = host.dir.join("backup");
    let directory = directory.to_str().unwrap();
    host.json(&["backup", "create", directory, "--json"]);
    assert_eq!(status(&host.run(&["user", "delete", "bob", "--yes"])), 0);
    add(&host, &["carol"]);

    // A dry run beside the server says everything and changes nothing.
    let before = events(&host, "restore.completed").await;
    let report = host.json(&["restore", "--dry-run", directory, "--json"]);
    assert_eq!(before, events(&host, "restore.completed").await);
    assert_eq!(report["mode"], "dry_run");
    assert_eq!(report["replaced_store"], "readable");
    assert_eq!(report["ended"]["tokens"], 1);
    assert_eq!(report["ended"]["sign_in_sessions"], 1);
    let names = report["accounts"].as_array().unwrap().iter();
    let names: Vec<_> = names.map(|a| a["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["ana", "bob"]);
    let warnings = report["warnings"].to_string();
    assert!(warnings.contains("A server uses the store"), "{warnings}");
    let sum = report["manifest_checksum"].as_str().unwrap().to_owned();
    let shown = host.run(&["restore", "--dry-run", directory]);
    assert!(text(&shown.stdout).contains(&sum));

    let apply = ["restore", directory, "--confirm", &sum];
    let (code, said) = refused(&host, &apply);
    assert_eq!(code, 1);
    assert!(said.contains("store.lease_held"), "{said}");
    stop(&mut host);
    for args in [
        &["restore", directory][..],
        &["restore", directory, "--confirm"],
        &["restore", directory, "--confirm", "sha256:0"],
    ] {
        let (code, said) = refused(&host, args);
        assert_eq!(code, 1);
        assert!(said.contains("restore.refused"), "{said}");
    }
    let reasons = events(&host, "restore.completed").await;
    let reasons: Vec<_> = reasons.iter().map(|e| e["reason"].clone()).collect();
    assert_eq!(reasons.len(), 4, "{reasons:?}");

    let cut = |step: &str| {
        let mut command = host.command(&apply);
        let ended = command.env("OPENSEAT_TEST_CUT_RESTORE", step).output();
        let ended = ended.unwrap();
        assert!(ended.status.code().is_none(), "{step}: {ended:?}");
    };
    for step in cuts[0] {
        cut(step);
        if marked.contains(step) {
            // The next restore brings the old one back, also when it is refused.
            for args in [&["serve"][..], &["user", "add", "dora"]] {
                let (_, said) = refused(&host, args);
                assert!(said.contains("store.unavailable"), "{said}");
                assert!(said.contains("openseat_studio_restoring_"), "{said}");
            }
            let args = ["restore", directory, "--confirm", "sha256:0"];
            // The lock of the one that was cut ends a moment after it.
            let end = Instant::now() + Duration::from_secs(10);
            while !refused(&host, &args).1.contains("restore.refused") {
                assert!(Instant::now() < end, "{step}");
            }
        }
        assert_eq!(users(&host).await, ["ana", "carol"], "{step}");
    }

    let done = host.json(&[&apply[..], &["--json"]].concat());
    assert_eq!(done["set_back"], json!(["bob: deleted again"]));
    assert_eq!(done["ended"]["tokens"], 1);
    assert_eq!(done["replaced_was_read"], true);
    assert_eq!(done["administrator_left"], true);
    assert!(!done["kept"]["names"].as_array().unwrap().is_empty());
    assert_eq!(users(&host).await, ["ana"]);
    let written = events(&host, "restore.completed").await;
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(written[0]["outcome"], "success");
    assert_eq!(written[0]["detail"]["accounts_set_back"], 1);

    for step in cuts[1] {
        cut(step);
        assert_eq!(users(&host).await, ["ana"], "{step}");
        assert_eq!(events(&host, "restore.completed").await.len(), 1, "{step}");
    }
    let server = named(host.serve());
    let (code, _, error) = asked(&host, &server, &token, &["whoami"]);
    assert_eq!(code, 3, "{error}");
    let token = host
        .token("ana", &reset(&host, "ana"), &[Scope::Read])
        .await;
    assert_eq!(asked(&host, &server, &token, &["whoami"]).0, 0);
}

fn reset(host: &Host, name: &str) -> String {
    let made = host.json(&["user", "reset-password", name, "--json"]);
    made["one_time_password"].as_str().unwrap().to_owned()
}

/// AT-DEPL-04-3 and AT-DEPL-04-5 on SQLite.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_3_a_restore_is_whole_or_did_not_happen_sqlite() {
    let old = [
        "copied", "migrated", "old-read", "applied", "closed", "linked",
    ];
    restores(Host::new(), [&old, &["renamed"]], &[]).await;
}

/// The same on Postgres.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_3_a_restore_is_whole_or_did_not_happen_postgres() {
    let Some(database) = Database::new().await else {
        return;
    };
    let old = ["marked", "filled", "migrated"];
    restores(database.host(""), [&old, &["applied"]], &old).await;
}

/// Moves an installation to a new host: its place is empty, and the keys are
/// brought by the operator.
async fn moves(mut from: Host, mut to: Host) {
    from.serve();
    add(&from, &["ana"]);
    let directory = from.dir.join("backup");
    let directory = directory.to_str().unwrap();
    let made = from.json(&["backup", "create", directory, "--json"]);
    let sum = made["manifest_checksum"].as_str().unwrap();
    stop(&mut from);
    let done = to.json(&["restore", directory, "--confirm", sum, "--json"]);
    assert_eq!(done["kept"], Value::Null);
    let warnings = done["warnings"].to_string();
    assert!(warnings.contains("The keys are missing"), "{warnings}");
    assert!(warnings.contains("--add administrator"), "{warnings}");
    let (code, said) = refused(&to, &["serve"]);
    assert_eq!(code, 1);
    assert!(said.contains("config.secret_file_missing"), "{said}");
    for key in ["signing.key", "secret-1.key"] {
        assert!(!to.dir.join("keys").join(key).exists(), "no key is made");
        std::fs::copy(
            from.dir.join("keys").join(key),
            to.dir.join("keys").join(key),
        )
        .unwrap();
    }
    to.serve();
    assert_eq!(users(&to).await, ["ana"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_3_a_backup_moves_to_a_new_host() {
    moves(Host::new(), Host::new()).await;
}

/// AT-DEPL-04-5: a SQLite installation grows into Postgres.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_5_a_sqlite_backup_moves_into_postgres() {
    let Some(database) = Database::new().await else {
        return;
    };
    moves(Host::new(), database.host("")).await;
}

/// AT-DEPL-04-5: with the store lost, nothing says what people lost after
/// the backup, so the command names everybody and what to do again. The dry
/// run says so too, and prints the whole command.
async fn lost(mut host: Host, lose: impl AsyncFnOnce(&Host)) {
    host.serve();
    add(&host, &["ana", "--admin"]);
    add(&host, &["bob"]);
    let directory = host.dir.join("it's a backup");
    let directory = directory.to_str().unwrap();
    host.json(&["backup", "create", directory, "--json"]);
    assert_eq!(status(&host.run(&["user", "delete", "bob", "--yes"])), 0);
    stop(&mut host);
    lose(&host).await;

    let again = "has to be done again";
    // The configuration is named by a relative path, from its own directory.
    let asked = |command: &mut Command| {
        command
            .env_remove("OPENSEAT_STUDIO_CONFIG")
            .current_dir(&host.dir);
        let output = command.output().unwrap();
        assert_eq!(status(&output), 0, "{}", text(&output.stderr));
        text(&output.stdout)
    };
    let floor = ["--allocated-uid-floor", "7"];
    let dry = ["restore", "--dry-run", directory, "--config", "studio.toml"];
    let shown = asked(&mut host.command(&[&dry[..], &floor].concat()));
    assert!(shown.contains(again), "{shown}");
    assert!(shown.contains("session revoke-agent"), "{shown}");

    let bin = host.dir.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let program = env!("CARGO_BIN_EXE_openseat-studio");
    std::os::unix::fs::symlink(program, bin.join("openseat-studio")).unwrap();
    let command = shown.lines().last().unwrap();
    assert!(command.contains("--allocated-uid-floor 7"), "{command}");
    let mut shell = Command::new("/bin/sh");
    let path = format!("{}:/usr/bin:/bin", bin.display());
    shell.args(["-c", command]).env_clear().env("PATH", path);
    let done = asked(&mut shell);
    assert!(done.contains(again), "{done}");
    for name in ["ana", "bob"] {
        assert!(done.contains(&format!("\n{name} ")), "{done}");
    }
    assert_eq!(users(&host).await, ["ana", "bob"]);

    // A store that can be read needs none of it.
    let shown = asked(&mut host.command(&dry));
    assert!(!shown.contains(again), "{shown}");
}

#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_5_a_lost_store_is_told_of_sqlite() {
    let lose = async |host: &Host| {
        let data = host.dir.join("data");
        for entry in std::fs::read_dir(data).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_str().unwrap().starts_with("studio.db") {
                std::fs::remove_file(entry.path()).unwrap();
            }
        }
    };
    lost(Host::new(), lose).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_5_a_lost_store_is_told_of_postgres() {
    let Some(database) = Database::new().await else {
        return;
    };
    let host = database.host("");
    lost(host, async |host: &Host| {
        seed(host, "DROP SCHEMA openseat_studio CASCADE").await;
    })
    .await;
}

/// The session of [`prepares`].
const SESSION: &str = "0199aa00-0000-7000-8000-0000000000f1";

/// AT-DEPL-04-4: the steps of an upgrade where nothing is claimed for the
/// sessions of a backend, here one that does not exist on this host.
async fn prepares(mut host: Host) {
    host.serve();
    add(&host, &["ana"]);
    let directory = host.dir.join("backup");
    let directory = directory.to_str().unwrap();
    seed(
        &host,
        r#"INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
             generation, intent, intent_attempts, created_at, state_changed_at, row_version)
         SELECT '0199aa00-0000-7000-8000-0000000000f1', id,
             '{"owner":"' || id || '","session_type":"terminal",
               "environment":{"kind":"preset","name":"plain"},"resource_profile":"small",
               "backend":"host","identity_source":"host","home":{"kind":"user"}}',
             'host', 'anasession222222', 'running', '{"code":"ready","detail":"x"}', 1, 'none',
             0, 1, 1, 1 FROM users"#,
    )
    .await;
    let prepare = |more: &[&str]| {
        let output = host.run(&[&["upgrade", "prepare", "--json"], more].concat());
        let body = serde_json::from_slice::<Value>(&output.stdout).unwrap_or_default();
        (status(&output), body, text(&output.stderr))
    };
    // The first run opens the window, also with a flag, and makes no backup.
    let (code, first, error) = prepare(&["--backup", directory]);
    assert_eq!(code, 0, "{error}");
    assert_eq!(first["step"], "drain_opened");
    assert_eq!(first["session_survival"], "drain_and_stop");
    assert_eq!(first["rollback"], "previous_binary");
    assert_eq!(first["sessions"][0]["session"], SESSION);
    assert_eq!(first["sessions"][0]["owner"], "ana");
    assert!(!host.dir.join("backup").exists());
    let shown = host.run(&["upgrade", "prepare", "--no-backup"]);
    assert_eq!(status(&shown), 1);
    let shown = text(&shown.stdout);
    assert!(shown.contains("[NOT TRIED X-01]") && shown.contains(SESSION));
    let (code, second, _) = prepare(&["--backup", directory]);
    assert_eq!((code, &second["step"]), (1, &json!("not_drained")));
    assert!(!host.dir.join("backup").exists());

    seed(&host, "UPDATE sessions SET state = 'stopped'").await;
    assert_eq!(prepare(&[]).0, 2);
    assert_eq!(prepare(&["--backup", directory, "--no-backup"]).0, 2);
    assert_eq!(prepare(&["--backup", "/nowhere/at/all"]).0, 2);
    let full = host.dir.to_str().unwrap();
    assert_eq!(prepare(&["--backup", full]).0, 1);
    let (code, third, error) = prepare(&["--backup", directory]);
    assert_eq!(code, 0, "{error}");
    assert_eq!(third["step"], "prepared");
    let made = &third["backup"];
    assert_eq!(
        host.json(&["restore", "--dry-run", directory, "--json"])["manifest_checksum"],
        made["manifest_checksum"]
    );
    // The program of the same version leaves the window open.
    stop(&mut host);
    host.serve();
    let prepare = |more: &[&str]| {
        host.json(&[&["upgrade", "prepare", "--json"], more].concat())["step"].clone()
    };
    assert_eq!(prepare(&["--no-backup"]), "prepared");
    assert_eq!(prepare(&["--end-drain"]), "drain_closed");
    assert_eq!(prepare(&["--end-drain"]), "no_drain");
    let events = events(&host, "upgrade.prepared").await;
    let mut events: Vec<_> = events
        .iter()
        .map(|e| {
            assert_eq!(e["detail"]["session_survival"], "drain_and_stop");
            let taken = &e["detail"]["backup_taken"];
            json!([e["outcome"], e["reason"], taken])
        })
        .collect();
    events.sort_by_key(ToString::to_string);
    assert_eq!(
        json!(events),
        json!([
            ["denied", "backup.invalid", null],
            ["denied", "session.draining", false],
            ["denied", "session.draining", null],
            ["failed", "store.unavailable", null],
            ["success", "drain_closed", null],
            ["success", "drain_opened", null],
            ["success", null, false],
            ["success", null, true],
        ])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_4_an_upgrade_is_prepared_sqlite() {
    prepares(Host::new()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn at_depl_04_4_an_upgrade_is_prepared_postgres() {
    let Some(database) = Database::new().await else {
        return;
    };
    prepares(database.host("")).await;
}
