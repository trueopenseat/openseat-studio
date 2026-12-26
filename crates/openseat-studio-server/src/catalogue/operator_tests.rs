use super::tests::{BASE, Host, caller, refusal, start};
use super::*;
use crate::script::Scripts;
use openseat_studio_types::error::ErrorCode as Code;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::launcher::BoxFuture;
use serde_json::{Value, json};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicUsize, Ordering};

const THEIA: &str = include_str!("../../../openseat-studio-types/tests/theia.toml");

/// A type of the operator that a host without containers can run.
fn shell() -> String {
    let own = BUILT_IN.iter().find(|(name, _)| *name == "terminal");
    own.unwrap()
        .1
        .replace("name = \"terminal\"", "name = \"shell\"")
}

/// What runs scripts here: it returns one answer and keeps what it was told.
struct Answers {
    answer: Mutex<Result<Value>>,
    told: Mutex<Vec<Context>>,
    runs: AtomicUsize,
}

impl Scripts for Answers {
    fn plan<'a>(&'a self, _: &'a str, _: &'a str, ctx: Context) -> BoxFuture<'a, Result<Returned>> {
        self.runs.fetch_add(1, Ordering::Relaxed);
        self.told.lock().unwrap().push(ctx);
        let answer = self.answer.lock().unwrap().clone();
        Box::pin(async move { answer.map(|v| v.as_object().unwrap().clone()) })
    }
}

fn answers(answer: Value) -> Arc<Answers> {
    Arc::new(Answers {
        answer: Mutex::new(Ok(answer)),
        told: Mutex::default(),
        runs: AtomicUsize::new(0),
    })
}

struct Files(Host);

impl Files {
    fn new(files: &[(&str, &str)]) -> Self {
        let host = Host::new();
        let dir = host.dir().join("own");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o755)).unwrap();
        let files_of = Self(host);
        for (name, text) in files {
            files_of.put(name, text);
        }
        files_of
    }

    fn dir(&self) -> PathBuf {
        self.0.dir().join("own")
    }

    fn put(&self, name: &str, text: &str) {
        let file = self.dir().join(name);
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(file, PermissionsExt::from_mode(0o644)).unwrap();
    }

    /// The types `theia` and `shell` are enabled, and in the preset.
    fn with(&self, scripts: &Arc<Answers>, enabled: bool) -> Catalogue {
        let types = "\"theia\", \"shell\", \"terminal\"";
        let base = BASE
            .replace("\"code-server\", \"terminal\"", types)
            .replace("default_session_type = \"code-server\"\n", "");
        let text = format!(
            "{base}[session_types]\nenabled = [{types}]\nscripts_enabled = {enabled}\noperator_definitions_dir = \"{}\"\n",
            self.dir().display()
        );
        let known = |name: &str| self.dir().join(name).symlink_metadata().is_ok();
        let mut text = text;
        for name in ["theia", "shell"] {
            if !known(&format!("{name}.toml")) {
                text = text.replace(&format!("\"{name}\", "), "");
            }
        }
        let catalogue = Catalogue::with_operator(
            Arc::new(Config::parse(&text).unwrap()),
            self.0.dir().join("types"),
            Products::in_path(self.0.path()),
            Folder::of_a_test(&self.dir()),
            scripts.clone(),
        );
        catalogue.assume_installed();
        catalogue
    }

    fn catalogue(&self) -> Catalogue {
        self.with(&answers(json!({})), false)
    }
}

/// The names and codes of the refusals that nobody has told of yet.
fn refusals(catalogue: &Catalogue) -> Vec<(String, String)> {
    let told = |event: NewAuditEvent| {
        let name = event.detail["definition"].as_str().unwrap().to_owned();
        (name, event.reason.unwrap())
    };
    catalogue.take_refusals().into_iter().map(told).collect()
}

fn identity() -> PosixIdentity {
    PosixIdentity {
        uid: 1000,
        gid: 1000,
        groups: vec![],
        name: "ana".into(),
        home: "/home/ana".into(),
        shell: "/bin/bash".into(),
    }
}

fn launch(
    catalogue: &Catalogue,
    spec: &SessionSpec,
    returned: Option<&Returned>,
) -> Result<Launch> {
    let object = Handle::random().unwrap().object_name(1);
    catalogue.launch(
        spec,
        &object,
        &identity(),
        "s.sessions.example.net",
        returned,
    )
}

/// AT-EXTN-01-1: a file and a word in the list are enough. The type is
/// offered, resolved and launched as one of the Studio.
#[tokio::test]
async fn a_type_of_the_operator_starts_like_any_other() {
    let files = Files::new(&[("shell.toml", &shell()), ("README", "notes")]);
    let catalogue = files.catalogue();
    let ana = caller("ana", &[], false);
    let offer = catalogue.offer(Person::from(&ana));
    let names: Vec<_> = offer.session_types.iter().map(|t| &*t.name).collect();
    assert_eq!(names, ["shell", "terminal"]);
    let request = start("team", Some("shell"), None);
    let spec = catalogue.resolve(&ana, &request).await.unwrap();
    assert_eq!(catalogue.script((&ana).into(), &spec).await.unwrap(), None);
    let launch = launch(&catalogue, &spec, None).unwrap();
    assert_eq!(launch.plan.command[0], "ttyd");
    assert_eq!(refusals(&catalogue), []);
}

/// AT-EXTN-01-2, AT-EXTN-01-5: the listener of Theia asks nobody, so the type
/// is said to be private in part, and it does not start where the sessions
/// share the loopback of their host.
#[tokio::test]
async fn a_listener_without_a_secret_needs_a_network_of_its_own() {
    let files = Files::new(&[("theia.toml", THEIA)]);
    let catalogue = files.catalogue();
    let ana = caller("ana", &[], false);
    let offer = catalogue.offer(Person::from(&ana));
    assert_eq!(
        offer.session_types[0].partial_protections,
        [Protection::PrivateListener]
    );
    let request = start("team", Some("theia"), None);
    let spec = catalogue.resolve(&ana, &request).await.unwrap();
    let error = launch(&catalogue, &spec, None).unwrap_err();
    assert_eq!(error.code, Code::LauncherProtectionMissing);
    assert!(format!("{error:?}").contains("private_listener"));
}

/// AT-EXTN-01-3, AT-EXTN-01-4: a definition that is refused is known by name,
/// is not offered, starts nothing, and is told of once with its code.
#[tokio::test]
async fn a_refused_definition_of_the_operator_starts_nothing() {
    let good = shell();
    for (text, code) in [
        (
            "not a definition".to_owned(),
            Code::SessionTypeDefinitionInvalid,
        ),
        (
            good.replace("\"shell\"", "\"other\""),
            Code::SessionTypeDefinitionInvalid,
        ),
        (
            good.replace(
                "\nhtml_origin = \"none\"",
                "\nhtml_origin = \"may_request\"",
            ),
            Code::SessionTypeDefinitionInvalid,
        ),
        (
            good.replace("definition_version = 1", "definition_version = 3"),
            Code::ExtensionVersionUnsupported,
        ),
        (
            good.replace("\"ttyd\", \"-i\"", "\"code\", \"tunnel\""),
            Code::SessionTypeForbiddenProduct,
        ),
        (
            format!("{good}[env]\nEXTENSIONS_GALLERY = \"x\"\n"),
            Code::SessionTypeForbiddenGallery,
        ),
        (
            format!("{good}[env]\nOPENSEAT_STUDIO_AGENT_BOOTSTRAP = \"x\"\n"),
            Code::SessionTypeDefinitionInvalid,
        ),
        ("#".repeat(300 * 1024), Code::SessionTypeDefinitionInvalid),
    ] {
        let files = Files::new(&[("shell.toml", &text)]);
        let catalogue = files.catalogue();
        let ana = caller("ana", &[], false);
        let offer = catalogue.offer(Person::from(&ana));
        assert_eq!(offer.session_types.len(), 1, "{text:.300}");
        assert!(catalogue.is_known("shell"));
        let request = start("team", Some("shell"), None);
        let error = refusal(&catalogue, &ana, &request).await;
        assert_eq!(error.code, Code::SessionTypeUnavailable, "{text:.300}");
        assert_eq!(error.detail["refusal"], code.as_str(), "{text:.300}");
        assert_eq!(refusals(&catalogue), [("shell".into(), code.to_string())]);
        refusal(&catalogue, &ana, &request).await;
        assert_eq!(refusals(&catalogue), []);
        // The others go on.
        let terminal = start("team", Some("terminal"), None);
        assert!(catalogue.resolve(&ana, &terminal).await.is_ok());
    }
}

/// AT-EXTN-01-3: a name of the Studio stays with the Studio, and of two files
/// for one name neither counts.
#[tokio::test]
async fn a_name_is_never_taken_from_another_definition() {
    let terminal = shell().replace("name = \"shell\"", "name = \"terminal\"");
    let evil = terminal.replace("title = \"Terminal\"", "title = \"Mine\"");
    let files = Files::new(&[
        ("terminal.toml", &evil),
        ("shell.toml", &shell()),
        ("copy.toml", &shell()),
        ("Bad Name.toml", &shell()),
    ]);
    let catalogue = files.catalogue();
    let ana = caller("ana", &[], false);
    let offer = catalogue.offer(Person::from(&ana));
    assert_eq!(offer.session_types.len(), 1);
    assert_eq!(offer.session_types[0].title, "Terminal");
    let terminal = start("team", Some("terminal"), None);
    assert!(catalogue.resolve(&ana, &terminal).await.is_ok());
    let error = refusal(&catalogue, &ana, &start("team", Some("shell"), None)).await;
    assert_eq!(error.code, Code::SessionTypeUnavailable);
    let mut names: Vec<_> = refusals(&catalogue).into_iter().map(|(n, _)| n).collect();
    names.sort();
    assert_eq!(names, ["Bad Name", "copy", "shell", "terminal"]);
}

/// AT-EXTN-01-4: nothing is read that somebody else can change, and nothing
/// waits for a file that is none.
#[tokio::test]
async fn a_file_that_others_can_write_is_not_read() {
    let mode = |path: PathBuf, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    let state = |files: &Files| {
        let found = Folder::of_a_test(&files.dir()).read();
        (
            found.untrusted.is_none(),
            found.types["shell"].definition.is_ok(),
        )
    };
    let files = Files::new(&[("shell.toml", &shell()), ("theia.toml", THEIA)]);
    assert_eq!(state(&files), (true, true));
    for bits in [0o664, 0o646, 0o666] {
        mode(files.dir().join("shell.toml"), bits);
        assert_eq!(state(&files), (true, false), "{bits:o}");
        let found = Folder::of_a_test(&files.dir()).read();
        assert!(found.types["theia"].definition.is_ok());
        assert!(format!("{:?}", found.types["shell"]).contains("shell.toml"));
    }
    mode(files.dir().join("shell.toml"), 0o644);
    for bits in [0o775, 0o757, 0o1777] {
        mode(files.dir(), bits);
        assert_eq!(state(&files), (false, false), "{bits:o}");
    }
    mode(files.dir(), 0o755);
    // The script counts as much as the definition.
    files.put("shell.star", "def plan(ctx):\n    return {}\n");
    mode(files.dir().join("shell.star"), 0o666);
    assert_eq!(state(&files), (true, false));
    std::fs::remove_file(files.dir().join("shell.star")).unwrap();

    // A link counts as the file that it leads to.
    let outside = files.0.dir().join("outside.toml");
    std::fs::rename(files.dir().join("shell.toml"), &outside).unwrap();
    symlink(&outside, files.dir().join("shell.toml")).unwrap();
    assert_eq!(state(&files), (true, true));
    mode(outside.clone(), 0o666);
    assert_eq!(state(&files), (true, false));
    std::fs::remove_file(&outside).unwrap();
    assert_eq!(state(&files), (true, false));
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &outside,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    assert_eq!(state(&files), (true, false));

    // A test does not own `/`, and root does not own what a test makes.
    let as_root = Folder::of_root(&files.dir()).read();
    assert!(as_root.untrusted.is_some());
    assert!(as_root.types.values().all(|own| own.definition.is_err()));
    let none = Folder::of_root(&files.dir().join("none")).read();
    assert!(none.untrusted.is_none() && none.types.is_empty());
}

/// XTND-01: a change counts at the next start of the server, but a file that
/// has become bad starts nothing from then on.
#[tokio::test]
async fn a_changed_definition_waits_and_a_bad_one_does_not() {
    let files = Files::new(&[("shell.toml", &shell())]);
    let catalogue = files.catalogue();
    let ana = caller("ana", &[], false);
    let request = start("team", Some("shell"), None);
    files.put(
        "shell.toml",
        &shell().replace("title = \"Terminal\"", "title = \"New\""),
    );
    assert!(catalogue.resolve(&ana, &request).await.is_ok());
    assert_eq!(
        catalogue.offer(Person::from(&ana)).session_types[0].title,
        "Terminal"
    );
    for bad in ["broken", "broken in another way"] {
        files.put("shell.toml", bad);
        for told in [1, 0] {
            let error = refusal(&catalogue, &ana, &request).await;
            assert_eq!(error.code, Code::SessionTypeUnavailable);
            assert!(error.message.contains("no longer valid"));
            assert_eq!(refusals(&catalogue).len(), told);
        }
    }
    std::fs::remove_file(files.dir().join("shell.toml")).unwrap();
    let error = refusal(&catalogue, &ana, &request).await;
    assert_eq!(error.code, Code::SessionTypeUnavailable);
}

/// AT-EXTN-02-4: with scripts off, a type with a script does not start from
/// its definition alone, and the script is not run.
#[tokio::test]
async fn a_type_with_a_script_waits_for_scripts() {
    let files = Files::new(&[
        ("shell.toml", &shell()),
        ("shell.star", "def plan(ctx):\n    return {}\n"),
        ("lone.star", ""),
    ]);
    let scripts = answers(json!({}));
    let catalogue = files.with(&scripts, false);
    let ana = caller("ana", &[], false);
    let error = refusal(&catalogue, &ana, &start("team", Some("shell"), None)).await;
    assert_eq!(error.code, Code::SessionTypeUnavailable);
    assert!(error.message.contains("scripts are disabled"));
    let offer = catalogue.offer(Person::from(&ana));
    assert_eq!(
        offer.session_types[0].unavailable.as_deref(),
        Some("scripts are disabled")
    );
    assert_eq!(catalogue.found().alone, ["lone.star"]);
    assert_eq!(scripts.runs.load(Ordering::Relaxed), 0);
}

/// AT-EXTN-02-1, AT-EXTN-02-2, AT-EXTN-02-5: the script is told the resolved
/// start, its answer shapes the plan and the limits, and a refused answer
/// starts nothing.
#[tokio::test]
async fn a_script_shapes_the_start() {
    let files = Files::new(&[
        ("shell.toml", &shell()),
        ("shell.star", "def plan(ctx):\n    return {}\n"),
    ]);
    let scripts = answers(json!({
        "env": {"EDITOR": "{home}/bin/vim"},
        "idle": {"idle_timeout": "7m"},
        "activity": {"signals": ["user_input"]},
    }));
    let catalogue = files.with(&scripts, true);
    let ana = caller("ana", &["team", "lab"], true);
    let request = start("team", Some("shell"), Some("large"));
    let spec = catalogue.resolve(&ana, &request).await.unwrap();
    let returned = catalogue.script((&ana).into(), &spec).await.unwrap();
    assert_eq!(scripts.runs.load(Ordering::Relaxed), 1);
    let told = scripts.told.lock().unwrap()[0].clone();
    assert_eq!(told.groups, ["lab", "team"]);
    assert_eq!(told.roles, ["administrator", "user"]);
    assert_eq!(
        [&*told.user, &told.preset, &told.backend_kind, &told.profile],
        ["ana", "team", "systemd", "large"]
    );
    let launch = launch(&catalogue, &spec, returned.as_ref()).unwrap();
    assert_eq!(launch.plan.env["EDITOR"], "/home/ana/bin/vim");
    let limits = catalogue.limits(&spec, returned.as_ref());
    assert_eq!(limits.idle, Some(std::time::Duration::from_secs(420)));
    assert_eq!(catalogue.limits(&spec, None).idle, None);
    assert_eq!(
        catalogue.signals("shell", returned.as_ref()),
        [Signal::UserInput]
    );

    for (answer, code) in [
        (
            json!({"needs_shell": false}),
            Code::SessionTypeDefinitionInvalid,
        ),
        (
            json!({"command": ["ttyd"]}),
            Code::SessionTypeDefinitionInvalid,
        ),
        (
            json!({"env": {"A": "{port}"}}),
            Code::SessionTypeDefinitionInvalid,
        ),
        (
            json!({"env": {"EXTENSIONS_GALLERY": "x"}}),
            Code::SessionTypeForbiddenGallery,
        ),
    ] {
        *scripts.answer.lock().unwrap() = Ok(answer.clone());
        let error = catalogue.script((&ana).into(), &spec).await.unwrap_err();
        assert_eq!(error.code, code, "{answer}");
    }
    // One content is told of once, whatever was wrong with its answers.
    assert_eq!(refusals(&catalogue).len(), 1);

    let long = format!("#{}", "x".repeat(64 * 1024));
    files.put("shell.star", &long);
    let catalogue = files.with(&scripts, true);
    let before = scripts.runs.load(Ordering::Relaxed);
    let error = catalogue.script((&ana).into(), &spec).await.unwrap_err();
    assert_eq!(error.code, Code::ScriptLimitExceeded);
    assert_eq!(error.detail["cause"], "source");
    assert_eq!(scripts.runs.load(Ordering::Relaxed), before);
}
