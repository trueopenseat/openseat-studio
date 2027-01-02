use super::*;
use crate::catalogue::tests::{BASE, Host, caller, start};
use openseat_studio_types::api::StartSession;
use openseat_studio_types::offline::ArtefactKind as Kind;

/// The members of an artefact in their order.
type Told = (Kind, String, Option<String>, Option<String>, Present);
type Breaks = fn(&Path);

const ONE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const TWO: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn entry(kind: &str, artefact: &str, digest: &str) -> String {
    format!("[[artefacts]]\nkind = \"{kind}\"\nartefact = \"{artefact}\"\ndigest = \"{digest}\"\n")
}

/// A site with images and extensions.
fn site() -> String {
    let preset = |name: &str, base: &str| {
        format!(
            "[[presets]]\nname = \"{name}\"\nbase = \"{base}\"\n\
             session_types = [\"terminal\"]\nresource_profiles = [\"small\"]\n"
        )
    };
    [
        "[session_types]\nenabled = [\"terminal\"]\n",
        "[[backends]]\nname = \"boxes\"\nkind = \"container\"\n",
        "[extensions]\ngallery_url = \"https://gallery.example.org\"\n",
        "allow_list = [\"redhat.Yaml@2.0.0;licence_checked=true\"]\n",
        &preset("pinned", &format!("registry.example/ide@{ONE}")),
        &preset("same", &format!("registry.example/ide@{ONE}")),
        &preset("other", &format!("registry.example/ide@{TWO}")),
        &preset("tag", "registry.example/ide:1"),
    ]
    .concat()
}

/// AT-DEPL-07-3: the whole list, each with its digest and its mirror, once.
#[test]
fn at_depl_07_3_the_list_is_whole() {
    let config = Config::parse(&format!("{BASE}{}", site())).unwrap();
    let told = |inventory: &Inventory| -> Vec<Told> {
        let all = inventory.needed(&config).into_iter();
        all.map(|a| (a.kind, a.artefact, a.digest, a.mirror, a.present))
            .collect()
    };
    let all = |images: [Present; 3], extension: Option<&str>, last| {
        let image = |name: &str, digest: Option<&str>, present| {
            let digest = digest.map(str::to_owned);
            let registry = Some("registry.example".to_owned());
            (Kind::Image, name.to_owned(), digest, registry, present)
        };
        vec![
            image("registry.example/ide", Some(ONE), images[0]),
            image("registry.example/ide", Some(TWO), images[1]),
            image("registry.example/ide:1", None, images[2]),
            (
                Kind::Extension,
                "redhat.Yaml@2.0.0".to_owned(),
                extension.map(str::to_owned),
                Some("https://gallery.example.org".to_owned()),
                last,
            ),
        ]
    };
    use Present::{False, True, Unknown};
    let unknown = all([Unknown; 3], None, Unknown);
    assert_eq!(told(&Inventory::Absent), unknown);
    assert_eq!(told(&Inventory::Unusable("x".into())), unknown);
    let none = Inventory::parse("").unwrap();
    assert_eq!(told(&none), all([False; 3], None, False));
    let some = [
        entry("image", "registry.example/ide", ONE),
        "tags = [\"1\"]\n".to_owned(),
        entry("extension", "RedHat.yaml@2.0.0", TWO),
    ];
    let some = Inventory::parse(&some.concat()).unwrap();
    // The tag stands in the mirror and is still no digest.
    assert_eq!(told(&some), all([True, False, False], Some(TWO), True));
    assert_eq!(some.tagged().count(), 1);

    // A host without containers and without a gallery needs nothing.
    let bare = Config::parse(BASE).unwrap();
    assert_eq!(Inventory::Absent.needed(&bare), []);
}

/// A list that says something else than it seems to say is not used.
#[test]
fn a_list_is_whole_or_not_used() {
    let good = entry("image", "registry.example:5000/a", ONE);
    assert!(Inventory::parse(&good).is_ok());
    for bad in [
        "[[artefacts]]\nkind = \"image\"\n".to_owned(),
        "colour = 1\n".to_owned(),
        format!("{good}{good}"),
        format!("{good}colour = 1\n"),
        entry("picture", "registry.example/a", ONE),
        entry("image", "registry.example/a:1", ONE),
        entry("image", &format!("registry.example/a@{ONE}"), ONE),
        entry("image", "a", ONE),
        entry("image", "registry.example/a", "latest"),
        entry("image", "registry.example/a", &ONE.to_uppercase()),
        entry("extension", "redhat.yaml", ONE),
        entry("extension", "redhat.yaml@latest", ONE),
        format!("{good}platform = \"linux-x64\"\n"),
        entry("extension", "redhat.yaml@1.0.0", ONE) + "platform = \"Linux\"\n",
    ] {
        assert!(Inventory::parse(&bad).is_err(), "{bad}");
    }
}

fn request(preset: &str) -> StartSession {
    let mut request = start(preset, None, None);
    request.backend = Some("boxes".into());
    request
}

/// AT-DEPL-07-4: the list is no switch. Without one, or with a link to a place
/// that is not mounted, nobody said that a mirror has the image.
#[tokio::test]
async fn at_depl_07_4_no_list_opens_no_way() {
    let host = Host::new();
    let file = host.dir().join("artefacts.toml");
    let catalogue = host.catalogue(&site()).with_artefacts(file.clone());
    let ana = caller("ana", &[], false);
    let image = format!("registry.example/ide@{ONE}");
    let broken: [(&str, Breaks); 3] = [
        ("is not there", |_| ()),
        ("cannot be used", |file| {
            std::os::unix::fs::symlink("/nowhere/artefacts.toml", file).unwrap();
        }),
        ("cannot be used", |file| {
            std::fs::remove_file(file).unwrap();
            std::fs::write(file, "artefacts = 1").unwrap();
        }),
    ];
    for (why, make) in broken {
        make(&file);
        let error = catalogue.resolve(&ana, &request("pinned")).await;
        let error = error.unwrap_err();
        assert_eq!(error.code, ErrorCode::OfflineArtefactMissing);
        // What is missing, and where it is to be written down.
        for word in [&*image, "/etc/openseat-studio/artefacts.toml", why] {
            assert!(error.message.contains(word), "{word}: {}", error.message);
        }
    }
}

/// OPS-06: a registry of the public is no mirror of the operator, whatever the
/// list says. Podman would ask it.
#[test]
fn a_public_registry_is_no_mirror() {
    let list = |name: &str| Inventory::parse(&entry("image", name, ONE)).unwrap();
    for name in [
        "docker.io/library/debian",
        "registry-1.docker.io/library/debian",
        "Docker.IO/library/debian",
        "docker.io:443/library/debian",
        "ghcr.io/a/b",
        "quay.io/a/b",
    ] {
        let base = format!("{name}@{ONE}");
        let error = list(name).admit(BackendKind::Container, &base);
        let error = error.expect_err(name);
        assert_eq!(error.code, ErrorCode::OfflineArtefactMissing);
        assert!(
            error.message.contains("public registry"),
            "{}",
            error.message
        );
    }
    for name in ["registry.example/docker.io/debian", "notdocker.io/a"] {
        let base = format!("{name}@{ONE}");
        assert!(list(name).admit(BackendKind::Container, &base).is_ok());
    }
}

/// AT-DEPL-07-2, AT-DEPL-07-4: a launch and a resume that need what the mirror
/// has not are refused by its name before anything is asked for, and neither a
/// tag nor another image takes its place.
#[tokio::test]
async fn at_depl_07_2_what_is_not_in_the_mirror_starts_nothing() {
    let host = Host::new();
    let file = host.dir().join("artefacts.toml");
    let catalogue = host.catalogue(&site()).with_artefacts(file.clone());
    let ana = caller("ana", &[], false);
    let specs = ["pinned", "other", "tag"].map(|p| {
        catalogue
            .choose((&ana).into(), ana.user, &request(p))
            .unwrap()
    });
    let list = [
        entry("image", "registry.example/ide", ONE),
        "tags = [\"1\", \"latest\"]\n".to_owned(),
    ];
    std::fs::write(&file, list.concat()).unwrap();
    assert!(catalogue.resolve(&ana, &request("pinned")).await.is_ok());
    assert!(catalogue.recheck((&ana).into(), &specs[0]).await.is_ok());
    for (preset, spec, name) in [
        ("other", &specs[1], format!("registry.example/ide@{TWO}")),
        ("tag", &specs[2], "registry.example/ide:1".to_owned()),
    ] {
        for error in [
            catalogue.resolve(&ana, &request(preset)).await.unwrap_err(),
            catalogue.recheck((&ana).into(), spec).await.unwrap_err(),
        ] {
            assert_eq!(error.code, ErrorCode::OfflineArtefactMissing);
            assert_eq!(error.detail["artefact"], *name);
            assert_eq!(error.detail["mirror"], "registry.example");
            assert!(error.message.contains(&name), "{}", error.message);
        }
    }
    // The mirror was filled while the server runs.
    std::fs::write(&file, entry("image", "registry.example/ide", TWO)).unwrap();
    assert!(catalogue.resolve(&ana, &request("other")).await.is_ok());
    // A list that nobody can read does not open the way.
    std::fs::write(&file, "artefacts = 1").unwrap();
    let error = catalogue.resolve(&ana, &request("other")).await;
    assert_eq!(error.unwrap_err().code, ErrorCode::OfflineArtefactMissing);
    // The software of a host is no artefact.
    let team = start("team", Some("terminal"), None);
    let code = catalogue.resolve(&ana, &team).await.map_err(|e| e.code);
    assert_ne!(code.unwrap_err(), ErrorCode::OfflineArtefactMissing);
}

/// AT-DEPL-07-4: there is no switch.
#[test]
fn at_depl_07_4_no_key_switches_it() {
    for key in [
        "[offline]\nenabled = true\n",
        "[extensions]\nallow_fetch = true\n",
        "[extensions]\naccept_tags = true\n",
        "[extensions]\nsubstitute = true\n",
    ] {
        let errors = Config::parse(&format!("{BASE}{key}")).unwrap_err();
        let unknown = |e: &Error| e.code == ErrorCode::ConfigUnknownKey;
        assert!(errors.iter().any(unknown), "{key}: {errors:?}");
    }
}

/// A site whose sessions are pods.
fn cluster() -> String {
    let more = site().replace(
        "kind = \"container\"\n",
        &format!(
            "kind = \"kubernetes\"\nsession_namespace = \"sessions\"\n\
             storage_class = \"fast\"\nagent_image = \"registry.example/agent@{ONE}\"\n"
        ),
    );
    format!(
        "[agent]\nurl = \"https://studio.example.net/api/v1/agent/connect\"\n\
         trust_anchor = \"/ca.pem\"\n{more}"
    )
}

/// AT-DEPL-07-2, AT-DEPL-07-3 on a cluster: a node pulls the image of the
/// agent before that of the session, so the list has both. A base by a tag
/// alone is refused too, by the launcher in its own order (KUBE-05, step 4).
#[tokio::test]
async fn a_pod_needs_the_image_of_the_agent_too() {
    let config = Config::parse(&format!("{BASE}{}", cluster())).unwrap();
    let agent = |i: &Inventory| {
        i.needed(&config)
            .into_iter()
            .find(|a| a.artefact.ends_with("/agent"))
    };
    let found = agent(&Inventory::parse("").unwrap()).expect("the agent is needed");
    assert_eq!(
        (found.digest.as_deref(), found.present),
        (Some(ONE), Present::False)
    );

    let host = Host::new();
    let file = host.dir().join("artefacts.toml");
    let catalogue = host.catalogue(&cluster()).with_artefacts(file.clone());
    let ana = caller("ana", &[], false);
    let (ide, agent) = (
        entry("image", "registry.example/ide", ONE),
        entry("image", "registry.example/agent", ONE),
    );
    for (list, missing) in [
        (None, format!("registry.example/ide@{ONE}")),
        (Some(agent.clone()), format!("registry.example/ide@{ONE}")),
        (Some(ide.clone()), format!("registry.example/agent@{ONE}")),
    ] {
        if let Some(list) = list {
            std::fs::write(&file, list).unwrap();
        }
        let error = catalogue
            .resolve(&ana, &request("pinned"))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::OfflineArtefactMissing);
        assert_eq!(error.detail["artefact"], *missing);
    }
    std::fs::write(&file, ide + &agent).unwrap();
    for preset in ["pinned", "tag"] {
        assert!(
            catalogue.resolve(&ana, &request(preset)).await.is_ok(),
            "{preset}"
        );
    }
    let list = Inventory::read(&file);
    let tag = list
        .needed(&config)
        .into_iter()
        .find(|a| a.digest.is_none() && a.kind == Kind::Image);
    assert_eq!(tag.unwrap().present, Present::False);
}
