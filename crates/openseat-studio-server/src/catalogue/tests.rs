use super::*;
use openseat_studio_types::authz::Credential;
use openseat_studio_types::error::ErrorCode as Code;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::launcher::Listen;
use openseat_studio_types::time::{Clock, SystemClock};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// A directory with programs, which stands for a host.
pub(crate) struct Host(PathBuf);

impl Host {
    pub(crate) fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("studio-host-{}", RequestId::new()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.0
    }

    pub(crate) fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }

    /// Installs a shell script, as a package does: a new file in place of
    /// the old one. A shell writes it: a file that this process had open for
    /// writing can be open in a child that another test starts at the same
    /// moment, and the kernel does not run such a file.
    pub(crate) fn program(&self, name: &str, script: &str) {
        let new = self.0.join(format!(".{name}"));
        let written = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$2\"",
                "sh",
                script,
            ])
            .arg(&new)
            .status();
        assert!(written.unwrap().success());
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(new, self.0.join(name)).unwrap();
    }

    fn with_everything() -> Self {
        let host = Self::new();
        host.program("code-server", "echo 4.150.0 abc with Code 1.150.0");
        host.program("ttyd", "echo ttyd version 1.7.7-40e79c7");
        host.program("tmux", "echo tmux 3.4");
        host
    }

    pub(crate) fn catalogue(&self, more: &str) -> Catalogue {
        let products = Products::in_path(self.path());
        Catalogue::over(config(more), self.0.join("types"), products)
    }

    fn definition(&self, name: &str, text: &str) {
        let dir = self.0.join("types");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.toml")), text).unwrap();
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) const BASE: &str = r#"
[server]
host = "studio.example.org"
[content]
domain = "sessions.example.net"
[[backends]]
name = "local"
kind = "systemd"
default = true
[[profiles]]
name = "small"
cpu = "0.5"
memory = "2GiB"
[[profiles]]
name = "large"
[[presets]]
name = "team"
title = "The team"
base = "team-host"
session_types = ["code-server", "terminal"]
resource_profiles = ["small", "large"]
default_session_type = "code-server"
default_resource_profile = "small"
"#;
const ENABLED: &str = "[session_types]\nenabled = [\"code-server\", \"terminal\"]\n";

fn config(more: &str) -> Arc<Config> {
    Arc::new(Config::parse(&format!("{BASE}{more}")).unwrap())
}

fn preset(name: &str, more: &str) -> String {
    format!(
        "[[presets]]\nname = \"{name}\"\nbase = \"team-host\"\nresource_profiles = [\"small\"]\n{more}\n"
    )
}

pub(super) fn caller(name: &str, groups: &[&str], administrator: bool) -> Caller {
    Caller {
        user: UserId::new(),
        name: name.into(),
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        administrator,
        credential: Credential::Browser {
            auth_time: SystemClock.now(),
        },
    }
}

pub(super) fn start(
    preset: &str,
    session_type: Option<&str>,
    profile: Option<&str>,
) -> StartSession {
    let mut body = json!({"environment": {"kind": "preset", "name": preset}});
    if let Some(name) = session_type {
        body["session_type"] = name.into();
    }
    if let Some(name) = profile {
        body["resource_profile"] = name.into();
    }
    serde_json::from_value(body).unwrap()
}

pub(super) async fn refusal(catalogue: &Catalogue, who: &Caller, request: &StartSession) -> Error {
    catalogue.resolve(who, request).await.unwrap_err()
}

/// AT-ENVR-02-1: the defaults of the preset are resolved, and the launch has
/// its base and the limits of the profile.
#[tokio::test]
async fn a_start_takes_the_defaults_of_its_preset() {
    let host = Host::with_everything();
    let catalogue = host.catalogue(ENABLED);
    let ana = caller("ana", &[], false);
    let request = start("team", None, None);
    let spec = catalogue.resolve(&ana, &request).await.unwrap();
    assert_eq!(spec.owner, ana.user);
    assert_eq!(
        (&*spec.session_type, &*spec.resource_profile, &*spec.backend),
        ("code-server", "small", "local")
    );
    let named = catalogue.named(&request);
    assert_eq!(named.session_type.as_deref(), Some("code-server"));
    assert_eq!(named.resource_profile.as_deref(), Some("small"));

    let object = Handle::random().unwrap().object_name(1);
    let identity = PosixIdentity {
        uid: 1000,
        gid: 1000,
        groups: vec![],
        name: "ana".into(),
        home: "/home/ana".into(),
        shell: "/bin/bash".into(),
    };
    let launch = catalogue
        .launch(&spec, &object, &identity, "s.sessions.example.net", None)
        .unwrap();
    assert_eq!(launch.base, "team-host");
    assert!(launch.needs_shell && launch.profile.memory.is_some());
    assert_eq!(launch.profile.processes, None);
    let socket = names::session_runtime_dir(&object).join(names::PRODUCT_SOCKET);
    assert_eq!(launch.plan.listen, Listen::Socket(socket));
    assert_eq!(launch.plan.cwd, Path::new("/home/ana"));
    assert_eq!(
        launch.plan.env["OPENSEAT_STUDIO_LOCAL_STATE"],
        "/home/ana/.local/share"
    );
}

/// AT-ENVR-02-2: the first entry of a list is no default, and a preset that
/// does not exist is not hidden behind a missing choice.
#[tokio::test]
async fn a_choice_that_cannot_be_made_is_refused_first() {
    let host = Host::with_everything();
    let open = "[[presets]]\nname = \"open\"\nbase = \"team-host\"\nsession_types = [\"code-server\", \"terminal\"]\nresource_profiles = [\"small\", \"large\"]\n";
    let catalogue = host.catalogue(&format!("{ENABLED}{open}"));
    let ana = caller("ana", &[], false);
    let error = refusal(&catalogue, &ana, &start("open", None, None)).await;
    assert_eq!(error.code, Code::RequestInvalid);
    assert_eq!(error.detail["member"], "session_type");
    let error = refusal(&catalogue, &ana, &start("open", Some("terminal"), None)).await;
    assert_eq!(error.code, Code::RequestInvalid);
    assert_eq!(error.detail["member"], "resource_profile");
    assert!(error.message.contains("open"));
    let error = refusal(&catalogue, &ana, &start("gone", None, None)).await;
    assert_eq!(error.code, Code::PresetUnknown);
}

/// AT-ENVR-02-3: the earliest refusal of the fixed order is the answer.
#[tokio::test]
async fn step_four_refuses_in_its_order() {
    let host = Host::with_everything();
    let more = format!(
        "[session_types]\nenabled = [\"terminal\"]\n{}{}",
        preset(
            "closed",
            "session_types = [\"terminal\"]\nprincipals = [\"group:data\"]"
        ),
        preset("one", "session_types = [\"code-server\"]"),
    );
    let catalogue = host.catalogue(&more);
    let ana = caller("ana", &["other"], false);
    for (preset, session_type, profile, code) in [
        ("gone", "nothing", "small", Code::SessionTypeUnknown),
        ("team", "jupyterlab", "small", Code::SessionTypeDisabled),
        ("closed", "code-server", "small", Code::SessionTypeDisabled),
        ("gone", "terminal", "small", Code::PresetUnknown),
        ("closed", "terminal", "gone", Code::PresetNotOffered),
        ("one", "terminal", "gone", Code::PresetTypeNotOffered),
        ("team", "terminal", "gone", Code::ProfileUnknown),
        ("closed", "terminal", "large", Code::PresetNotOffered),
    ] {
        let request = start(preset, Some(session_type), Some(profile));
        let error = refusal(&catalogue, &ana, &request).await;
        assert_eq!(error.code, code, "{preset} {session_type} {profile}");
        assert!(!error.message.contains("data"), "{}", error.message);
        assert!(!is_undecided(&error));
    }
    let member = caller("bob", &["data"], false);
    let request = start("closed", Some("terminal"), Some("large"));
    let error = refusal(&catalogue, &member, &request).await;
    assert_eq!(error.code, Code::PresetProfileNotOffered);
}

/// AT-TYPE-06-1, AT-TYPE-06-2, AT-ENVR-02-4: a type whose product is not
/// there in range is not available, and the answer names the facts.
#[tokio::test]
async fn a_product_that_is_not_there_makes_the_type_unavailable() {
    let host = Host::new();
    let more = format!(
        "{ENABLED}{}",
        preset("image", "session_types = [\"terminal\"]")
    )
    .replace(
        "name = \"image\"\nbase = \"team-host\"",
        "name = \"image\"\nbase = \"example.org/r:1\"",
    );
    let catalogue = host.catalogue(&more);
    let ana = caller("ana", &[], false);
    let request = start("team", None, None);
    let error = refusal(&catalogue, &ana, &request).await;
    assert_eq!(error.code, Code::SessionTypeUnavailable);
    for fact in ["code-server", "team", "team-host", "4.150.x"] {
        assert!(error.message.contains(fact), "{fact}: {}", error.message);
    }
    host.program("code-server", "echo 4.117.0");
    let error = refusal(&catalogue, &ana, &request).await;
    assert_eq!(error.detail["found"], "4.117.0");
    assert_eq!(error.detail["range"], "4.150.x");
    assert!(!is_undecided(&error));
    // Another product that is there takes the place of nothing.
    host.program("ttyd", "echo ttyd version 1.7.7");
    host.program("tmux", "echo tmux 3.4");
    assert!(
        refusal(&catalogue, &ana, &request)
            .await
            .message
            .contains("4.117.0")
    );

    let error = refusal(&catalogue, &ana, &start("image", None, None)).await;
    assert_eq!(error.code, Code::SessionTypeUnavailable);
    assert!(error.message.contains("cannot serve its base"));

    host.program("code-server", "echo 4.150.9");
    assert!(catalogue.resolve(&ana, &request).await.is_ok());
}

/// AT-ENVR-02-4: what the Studio could not decide is marked for the audit.
#[tokio::test(start_paused = true)]
async fn a_product_that_does_not_answer_is_undecided() {
    let host = Host::new();
    host.program("code-server", "/bin/sleep 300");
    let catalogue = host.catalogue(ENABLED);
    let ana = caller("ana", &[], false);
    let error = refusal(&catalogue, &ana, &start("team", None, None)).await;
    assert_eq!(error.code, Code::SessionTypeUnavailable);
    assert!(is_undecided(&error) && error.message.contains("still being read"));
}

/// AT-ENVR-02-5 and AT-TYPE-06-3: a resume is judged by what is offered now.
#[tokio::test]
async fn what_was_withdrawn_refuses_a_resume() {
    let host = Host::with_everything();
    let ana = caller("ana", &["data"], false);
    let request = start("team", None, None);
    let spec = host
        .catalogue(ENABLED)
        .resolve(&ana, &request)
        .await
        .unwrap();
    let whole = format!("{BASE}{ENABLED}");
    for (from, to, code) in [
        ("", "", None),
        (
            "enabled = [\"code-server\", ",
            "enabled = [",
            Some(Code::SessionTypeDisabled),
        ),
        (
            "base = \"team-host\"",
            "base = \"team-host\"\nprincipals = [\"group:lab\"]",
            Some(Code::PresetNotOffered),
        ),
        (
            "session_types = [\"code-server\", \"terminal\"]\nresource_profiles = [\"small\", \"large\"]\ndefault_session_type = \"code-server\"",
            "session_types = [\"terminal\"]\nresource_profiles = [\"small\", \"large\"]",
            Some(Code::PresetTypeNotOffered),
        ),
        (
            "resource_profiles = [\"small\", \"large\"]\ndefault_session_type = \"code-server\"\ndefault_resource_profile = \"small\"",
            "resource_profiles = [\"large\"]",
            Some(Code::PresetProfileNotOffered),
        ),
        (
            "name = \"team\"",
            "name = \"crew\"",
            Some(Code::PresetUnknown),
        ),
        (
            "base = \"team-host\"",
            "base = \"an/image:1\"",
            Some(Code::SessionTypeUnavailable),
        ),
        (
            "name = \"local\"",
            "name = \"other\"",
            Some(Code::LauncherBackendNotAllowed),
        ),
        // A changed default moves no session.
        (
            "default_session_type = \"code-server\"",
            "default_session_type = \"terminal\"",
            None,
        ),
    ] {
        assert!(whole.contains(from), "{from}");
        let config = Arc::new(Config::parse(&whole.replacen(from, to, 1)).unwrap());
        let now = Catalogue::over(
            config,
            host.dir().join("types"),
            Products::in_path(host.path()),
        );
        let answer = now.recheck(Person::from(&ana), &spec).await;
        assert_eq!(answer.err().map(|e| e.code), code, "{to}");
    }
}

/// AT-ENVR-01-1, AT-ENVR-01-3: the list holds what the principals admit,
/// and an administrator is no exception.
#[tokio::test]
async fn a_person_is_offered_what_the_principals_admit() {
    let host = Host::with_everything();
    let one = "session_types = [\"terminal\"]";
    let more = [
        ENABLED.to_owned(),
        preset("empty", &format!("{one}\nprincipals = []")),
        preset("everyone", &format!("{one}\nprincipals = [\"role:user\"]")),
        preset("data", &format!("{one}\nprincipals = [\"group:data\"]")),
        preset("bob", &format!("{one}\nprincipals = [\"user:bob\"]")),
        preset(
            "adm",
            &format!("{one}\nprincipals = [\"role:administrator\"]"),
        ),
    ]
    .concat();
    let catalogue = host.catalogue(&more);
    for (who, also) in [
        (caller("ana", &["data"], false), "data"),
        (caller("bob", &[], false), "bob"),
        (caller("adm", &["Data"], true), "adm"),
    ] {
        let offer = catalogue.offer(Person::from(&who));
        let names: Vec<_> = offer.presets.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["team", "empty", "everyone", also]);
        for name in ["empty", "data", "bob", "adm"] {
            let answer = catalogue.resolve(&who, &start(name, None, None)).await;
            assert_eq!(answer.is_ok(), names.contains(&name), "{} {name}", who.name);
        }
    }
    let ana = caller("ana", &[], false);
    let offer = catalogue.offer(Person::from(&ana));
    let team = &offer.presets[0];
    assert_eq!(team.title, "The team");
    assert_eq!(team.default_session_type.as_deref(), Some("code-server"));
    assert_eq!(team.resource_profiles, ["small", "large"]);
    let types: Vec<_> = offer
        .session_types
        .iter()
        .map(|t| (&*t.name, &*t.licence))
        .collect();
    assert_eq!(types, [("code-server", "MIT"), ("terminal", "MIT")]);
    assert_eq!(offer.profiles.len(), 2);
}

/// AT-TYPE-06-4: nothing is offered by accident. A missing product stays in
/// the list with its reason.
#[tokio::test]
async fn an_empty_list_offers_no_type() {
    let host = Host::with_everything();
    let ana = caller("ana", &[], false);
    let catalogue = host.catalogue("");
    let offer = catalogue.offer(Person::from(&ana));
    assert!(offer.session_types.is_empty());
    assert!(offer.presets[0].session_types.is_empty());
    assert_eq!(offer.presets[0].default_session_type, None);
    let error = refusal(&catalogue, &ana, &start("team", None, None)).await;
    assert_eq!(error.code, Code::SessionTypeDisabled);

    let bare = Host::new();
    let offer = bare.catalogue(ENABLED).offer(Person::from(&ana));
    let why = offer.session_types[0].unavailable.as_deref().unwrap();
    assert!(why.contains("not installed"), "{why}");
}

/// AT-TYPE-07-2, AT-TYPE-07-3, AT-TYPE-08-2, AT-TYPE-08-3, AT-TYPE-08-5: a
/// refused definition is not offered and starts nothing.
#[tokio::test]
async fn a_refused_definition_starts_nothing() {
    let good = BUILT_IN[0].1;
    let ana = caller("ana", &[], false);
    let request = start("team", None, None);
    for (from, to, at_load, at_start) in [
        (
            "title =",
            "colour =",
            Code::SessionTypeDefinitionInvalid,
            Code::SessionTypeUnavailable,
        ),
        (
            "LIC-01",
            "LIC-18",
            Code::SessionTypeDefinitionInvalid,
            Code::SessionTypeUnavailable,
        ),
        (
            "name = \"code-server\"",
            "name = \"terminal\"",
            Code::SessionTypeDefinitionInvalid,
            Code::SessionTypeUnavailable,
        ),
        (
            "    \"code-server\",\n",
            "    \"code\", \"tunnel\",\n",
            Code::SessionTypeForbiddenProduct,
            Code::SessionTypeForbiddenProduct,
        ),
        (
            "cwd =",
            "env = { EXTENSIONS_GALLERY = \"{}\" }\ncwd =",
            Code::SessionTypeForbiddenGallery,
            Code::SessionTypeForbiddenGallery,
        ),
    ] {
        assert!(good.contains(from), "{from}");
        let host = Host::with_everything();
        host.definition("code-server", good);
        let before = host.catalogue(ENABLED);
        before.resolve(&ana, &request).await.unwrap();
        host.definition("code-server", &good.replacen(from, to, 1));

        // It became invalid after it was read.
        let error = refusal(&before, &ana, &request).await;
        assert_eq!(error.code, at_start, "{to}");
        // And it is refused when it is read.
        let after = host.catalogue(ENABLED);
        let read = after.definitions().find(|(n, _)| *n == "code-server");
        assert_eq!(read.unwrap().1.unwrap_err().code, at_load, "{to}");
        assert_eq!(refusal(&after, &ana, &request).await.code, at_start, "{to}");
        let offer = after.offer(Person::from(&ana));
        assert_eq!(offer.session_types.len(), 1);
        assert_eq!(offer.presets[0].session_types, ["terminal"]);
    }
}

/// AT-TYPE-07-4: a type that has not shipped can be named and not started.
#[tokio::test]
async fn the_contract_only_type_is_not_available() {
    let host = Host::with_everything();
    let more = format!(
        "[session_types]\nenabled = [\"openseat-ide\"]\n{}",
        preset("ide", "session_types = [\"openseat-ide\"]")
    );
    let catalogue = host.catalogue(&more);
    let ana = caller("ana", &[], false);
    let error = refusal(&catalogue, &ana, &start("ide", None, None)).await;
    assert_eq!(error.code, Code::SessionTypeUnavailable);
    assert!(error.message.contains("not shipped"));
    assert!(catalogue.offer(Person::from(&ana)).session_types.is_empty());
}

/// BKND-01: the lists of a backend are one union, and a name that nothing
/// has gets the answer of a backend that is closed to the person.
#[tokio::test]
async fn a_person_starts_only_on_a_backend_that_admits_them() {
    let host = Host::with_everything();
    let more = format!(
        "{ENABLED}[[backends]]\nname = \"b\"\nkind = \"systemd\"\nallow_users = [\"bob\"]\nallow_groups = [\"data\"]\n[[backends]]\nname = \"c\"\nkind = \"systemd\"\nallow_roles = [\"user\"]\n"
    );
    let text = format!("{BASE}{more}").replacen(
        "default = true",
        "default = true\nallow_roles = [\"administrator\"]",
        1,
    );
    let Ok(config) = Config::parse(&text) else {
        panic!("{:?}", Config::parse(&text));
    };
    let catalogue = Catalogue::over(
        Arc::new(config),
        host.dir().join("types"),
        Products::in_path(host.path()),
    );
    for (who, usable) in [
        (caller("ana", &[], false), vec!["c"]),
        (caller("bob", &[], false), vec!["b", "c"]),
        (caller("eve", &["data"], true), vec!["local", "b", "c"]),
    ] {
        let person = Person::from(&who);
        assert_eq!(catalogue.backend(person, None).unwrap().name, usable[0]);
        let offer = catalogue.offer(person);
        let offered: Vec<_> = offer.backends.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(offered, usable);
        assert!(offer.backends[0].default);
        for name in ["local", "b", "c", "gone"] {
            let answer = catalogue.backend(person, Some(name));
            if usable.contains(&name) {
                assert_eq!(answer.unwrap().name, name);
            } else {
                let error = answer.unwrap_err();
                assert_eq!(error, Error::of(Code::LauncherBackendNotAllowed));
            }
        }
    }
}

/// SOPS-01: the home is judged after the preset.
#[tokio::test]
async fn an_unsupported_home_is_refused_last() {
    let host = Host::with_everything();
    let catalogue = host.catalogue(ENABLED);
    let ana = caller("ana", &[], false);
    let mut request = start("team", None, Some("gone"));
    request.home = Some(json!({"kind": "shared"}));
    assert_eq!(
        refusal(&catalogue, &ana, &request).await.code,
        Code::ProfileUnknown
    );
    request.resource_profile = None;
    assert_eq!(
        refusal(&catalogue, &ana, &request).await.code,
        Code::SessionHomeUnsupported
    );
}

/// AT-TYPE-02-1, AT-TYPE-05-1: the person learns of the listener, and a
/// product without a socket gets another port for each plan.
#[tokio::test]
async fn a_partial_listener_is_offered_openly() {
    let host = Host::with_everything();
    let types = "[\"jupyterlab\", \"pluto\", \"terminal\"]";
    let more = format!(
        "[session_types]\nenabled = {types}\n{}",
        preset("notes", &format!("session_types = {types}"))
    );
    let catalogue = host.catalogue(&more);
    let ana = caller("ana", &[], false);
    for offered in catalogue.offer(Person::from(&ana)).session_types {
        let expected = match offered.name.as_str() {
            "terminal" => vec![],
            _ => vec![Protection::PrivateListener],
        };
        assert_eq!(offered.partial_protections, expected, "{}", offered.name);
    }
    let identity = PosixIdentity {
        uid: 1000,
        gid: 1000,
        groups: vec![],
        name: "ana".into(),
        home: "/home/ana".into(),
        shell: "/bin/bash".into(),
    };
    let object = Handle::random().unwrap().object_name(1);
    let ports: std::collections::HashSet<u16> = (0..8)
        .map(|_| {
            let plan = catalogue.plan(
                "pluto",
                "local",
                &object,
                &identity,
                "s.sessions.example.net",
                None,
            );
            match plan.unwrap().listen {
                Listen::Port(port) => port,
                Listen::Socket(_) => panic!("Pluto.jl has no socket"),
            }
        })
        .collect();
    assert!(ports.len() > 1 && !ports.contains(&1234), "{ports:?}");
}

/// AT-TYPE-03-3: both products of a Jupyter type are read from one output,
/// and one that is not there or is too old makes the type unavailable.
#[tokio::test]
async fn both_products_of_jupyter_have_to_be_in_range() {
    let host = Host::new();
    let all = Definition::built_in().unwrap();
    let notebook = all.iter().find(|d| d.name == "jupyter-notebook").unwrap();
    for (server, frontend, good) in [
        ("2.21.2", "7.7.0", true),
        ("2.21.2", "6.5.7", false),
        ("2.21.2", "not installed", false),
        ("2.20.0", "7.7.0", false),
    ] {
        host.program(
            "jupyter",
            &format!("echo 'jupyter_server : {server}'; echo 'notebook : {frontend}'"),
        );
        let products = Products::in_path(host.path());
        let verdict = products.ask(notebook).await.verdict(notebook);
        assert_eq!(verdict.is_ok(), good, "{server} {frontend}: {verdict:?}");
    }
}

/// AT-TYPE-06-4, AT-ENVR-02-4 (the bases): a type is there for a base. A
/// product that the host lacks can stand in an image, and neither kind of
/// backend takes the base of the other.
#[tokio::test]
async fn an_image_has_its_own_products() {
    let host = Host::new();
    let boxes = "[[backends]]\nname = \"boxes\"\nkind = \"container\"\n";
    let image = "[[presets]]\nname = \"image\"\nbase = \"registry.example/team/ide@DIGEST\"\nresource_profiles = [\"small\"]\nsession_types = [\"code-server\"]\n";
    let digest = format!("sha256:{}", "1".repeat(64));
    let image = image.replace("DIGEST", &digest);
    let list = host.dir().join("artefacts.toml");
    let entry = "[[artefacts]]\nkind = \"image\"\nartefact = \"registry.example/team/ide\"\n";
    std::fs::write(&list, format!("{entry}digest = \"{digest}\"\n")).unwrap();
    let catalogue = host.catalogue(&format!("{ENABLED}{boxes}{image}"));
    let catalogue = catalogue.with_artefacts(list);
    let ana = caller("ana", &[], false);
    let on = |preset: &str, backend: &str| {
        let mut request = start(preset, Some("code-server"), Some("small"));
        request.backend = Some(backend.into());
        request
    };
    let spec = catalogue.resolve(&ana, &on("image", "boxes")).await;
    assert_eq!(spec.unwrap().backend, "boxes");
    for (preset, backend, why) in [
        ("team", "local", "code-server"),
        ("team", "boxes", "cannot serve its base"),
        ("image", "local", "cannot serve its base"),
    ] {
        let error = refusal(&catalogue, &ana, &on(preset, backend)).await;
        assert_eq!(
            error.code,
            Code::SessionTypeUnavailable,
            "{preset} {backend}"
        );
        assert!(error.message.contains(why), "{}", error.message);
    }
    // Both kinds of preset have the type, and only one has the terminal.
    assert!(catalogue.is_of_host("code-server") && catalogue.is_of_host("terminal"));
    assert!(catalogue.is_served("code-server", "boxes"));
    assert!(!catalogue.is_served("terminal", "boxes"));
}

/// AT-EXTN-03-1: what a base is to a program of the operator, and which
/// products are there, only that program knows. Who may use it is asked here.
#[tokio::test]
async fn an_external_backend_takes_every_base() {
    let host = Host::new();
    let batch = "[[backends]]\nname = \"batch\"\nkind = \"external\"\nexecutable = \"/opt/batch/backend\"\nallow_users = [\"ana\"]\n";
    let catalogue = host.catalogue(&format!("{ENABLED}{batch}"));
    let mut request = start("team", Some("code-server"), Some("small"));
    request.backend = Some("batch".into());
    let spec = catalogue
        .resolve(&caller("ana", &[], false), &request)
        .await;
    assert_eq!(spec.unwrap().backend, "batch");
    let error = refusal(&catalogue, &caller("bob", &[], false), &request).await;
    assert_eq!(error.code, Code::LauncherBackendNotAllowed);
}
