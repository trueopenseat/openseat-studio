use super::*;
use crate::catalogue::offline::Entry;
use axum::routing::post;
use axum::{Json, Router};
use openseat_studio_types::offline::ArtefactKind;

/// A mirror with these extensions. One that has no search answers a
/// question without a name with a refusal.
async fn mirror(has: &[(&str, &str)], search: bool) -> String {
    mirror_at(has, search, |_| None).await
}

/// The same, where each version has the members that `more` makes from the
/// address of the mirror. It gives the file of every extension.
async fn mirror_at(has: &[(&str, &str)], search: bool, more: fn(&str) -> Option<Value>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/m", listener.local_addr().unwrap());
    let more = more(&base);
    let has: Vec<(String, String)> = has
        .iter()
        .map(|(i, v)| ((*i).into(), (*v).into()))
        .collect();
    let answer = move |Json(body): Json<Value>| {
        let criteria = body["filters"][0]["criteria"].as_array().unwrap().clone();
        let names: Vec<_> = criteria
            .iter()
            .filter(|c| c["filterType"] == 7)
            .map(|c| c["value"].as_str().unwrap().to_owned())
            .collect();
        let extensions: Vec<_> = has
            .iter()
            .filter(|(id, _)| names.is_empty() || names.contains(id))
            .map(|(id, version)| {
                let (publisher, name) = id.split_once('.').unwrap();
                let mut version = json!({"version": version});
                for (key, value) in more.iter().flat_map(|m| m.as_object().unwrap()) {
                    version[key] = value.clone();
                }
                json!({"publisher": {"publisherName": publisher, "displayName": "x"},
                    "extensionName": name, "versions": [version]})
            })
            .collect();
        async move {
            if names.is_empty() && !search {
                return Err(http::StatusCode::BAD_REQUEST);
            }
            Ok(Json(json!({"results": [{"extensions": extensions}]})))
        }
    };
    let file = format!("/m/files/{PACKAGE}");
    let routes = Router::new()
        .route("/m/vscode/gallery/extensionquery", post(answer))
        .route(&file, axum::routing::get(|| async { "the file" }));
    tokio::spawn(async move { axum::serve(listener, routes).await });
    format!("{base}/")
}

fn allowed() -> Vec<AllowedExtension> {
    ["ms-python.python@1.2.3", "redhat.Yaml@2.0.0"]
        .map(|e| AllowedExtension::parse(&format!("{e};licence_checked=true")).unwrap())
        .into()
}

async fn codes(base: &str) -> Vec<(ErrorCode, String)> {
    codes_of(base, &Inventory::Absent).await
}

async fn codes_of(base: &str, inventory: &Inventory) -> Vec<(ErrorCode, String)> {
    let problems = compare(base, &allowed(), inventory).await;
    let named = |e: &Error| {
        e.detail
            .get("extension")
            .map_or("", |v| v.as_str().unwrap())
            .to_owned()
    };
    problems.iter().map(|e| (e.code, named(e))).collect()
}

const PYTHON: (&str, &str) = ("ms-python.python", "1.2.3");
const YAML: (&str, &str) = ("redhat.Yaml", "2.0.0");

/// AT-TYPE-08-4: the mirror holds the list and nothing else.
#[tokio::test]
async fn a_mirror_holds_the_list_and_nothing_else() {
    use ErrorCode::{
        SessionTypeExtensionNotAllowed as Outside, SessionTypeGalleryUnavailable as Missing,
    };
    for search in [true, false] {
        assert_eq!(codes(&mirror(&[PYTHON, YAML], search).await).await, []);
    }
    let more = mirror(&[PYTHON, YAML, ("evil.corp", "1.0.0")], true).await;
    assert_eq!(codes(&more).await, [(Outside, "evil.corp".into())]);
    // One that has everything shows it by the name that nobody has.
    let any = mirror(&[PYTHON, YAML, (NOT_LISTED, "1.0.0")], false).await;
    assert_eq!(codes(&any).await, [(Outside, NOT_LISTED.into())]);
    let newer = mirror(&[PYTHON, YAML, ("redhat.Yaml", "2.0.1")], true).await;
    assert_eq!(codes(&newer).await, [(Outside, "redhat.yaml".into())]);
    let less = mirror(&[PYTHON], true).await;
    assert_eq!(codes(&less).await, [(Missing, "redhat.Yaml".into())]);
}

/// OPS-06: the bytes of an extension are the ones that the operator named.
/// Those that the editor would get are looked at.
#[tokio::test]
async fn other_bytes_than_the_named_ones_are_found() {
    const THE_FILE: &str =
        "sha256:994659de87f727ddcde75df44314f31d7f367b3bff347e852f390530f29720c7";
    let named = |digests: &[&str]| {
        let entries = digests.iter().map(|digest| Entry {
            kind: ArtefactKind::Extension,
            artefact: "ms-python.python@1.2.3".into(),
            digest: (*digest).to_owned(),
            platform: None,
            tags: Vec::new(),
        });
        Inventory::Known(entries.collect())
    };
    let other = format!("sha256:{}", "0".repeat(64));
    let python = || "ms-python.python".to_owned();
    let good = mirror_at(&[PYTHON, YAML], true, |base| {
        Some(json!({"fallbackAssetUri": format!("{base}/files")}))
    });
    let good = good.await;
    assert_eq!(codes_of(&good, &named(&[THE_FILE])).await, []);
    let changed = [(ErrorCode::OfflineArtefactMissing, python())];
    // A file that is in the list and that the mirror has for no platform.
    assert_eq!(codes_of(&good, &named(&[&other, THE_FILE])).await, changed);
    assert_eq!(codes_of(&good, &named(&[&other])).await, changed);
    // Nothing to look at is no pass.
    let missing = [(ErrorCode::SessionTypeGalleryUnavailable, python())];
    let none = mirror(&[PYTHON, YAML], true).await;
    assert_eq!(codes_of(&none, &named(&[THE_FILE])).await, missing);
    let gone = mirror_at(&[PYTHON, YAML], true, |base| {
        Some(json!({"fallbackAssetUri": format!("{base}/gone")}))
    });
    assert_eq!(codes_of(&gone.await, &named(&[THE_FILE])).await, missing);
}

/// OPS-06: a mirror that was copied with the addresses of a public
/// registry sends the editor there. None of them is asked.
#[tokio::test]
async fn a_mirror_that_leads_elsewhere_is_found() {
    let elsewhere: [fn(&str) -> Option<Value>; 3] = [
        |_| Some(json!({"assetUri": "https://open-vsx.example/a"})),
        |_| Some(json!({"fallbackAssetUri": "https://open-vsx.example/a"})),
        |base| {
            Some(
                json!({"fallbackAssetUri": format!("{base}/files"), "files": [
                {"assetType": "icon", "source": "https://open-vsx.example/i.png"}]}),
            )
        },
    ];
    for more in elsewhere {
        let base = mirror_at(&[PYTHON], true, more).await;
        let found = codes(&base).await;
        let code = ErrorCode::SessionTypeForbiddenGallery;
        assert!(
            found.contains(&(code, "ms-python.python".into())),
            "{found:?}"
        );
    }
}

/// AT-TYPE-08-6: a mirror that does not answer is never a pass.
#[tokio::test]
async fn a_mirror_that_is_down_is_a_problem() {
    let down = [(ErrorCode::SessionTypeGalleryUnavailable, String::new())];
    assert_eq!(codes("http://127.0.0.1:1").await, down);
    let other = mirror(&[PYTHON, YAML], true).await;
    assert_eq!(codes(&format!("{other}elsewhere")).await, down);
}

/// AT-TYPE-08-6: a mirror that never answers ends at the deadline.
#[tokio::test]
async fn a_silent_mirror_is_given_up() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let asked = tokio::spawn(async move { codes(&base).await });
    let (_open, _) = listener.accept().await.unwrap();
    tokio::time::pause();
    tokio::time::advance(DEADLINE).await;
    let down = [(ErrorCode::SessionTypeGalleryUnavailable, String::new())];
    assert_eq!(asked.await.unwrap(), down);
}

/// A gallery with a file for each platform of one extension, and one more
/// extension. It answers for a file what `give` says for its path.
async fn platforms(give: fn(&str) -> axum::response::Response) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let at = base.clone();
    let answer = move |Json(body): Json<Value>| {
        let text = body.to_string();
        let version =
            |v: &str, path: &str| json!({"version": v, "fallbackAssetUri": format!("{at}/{path}")});
        let mut python = ["linux-x64", "linux-arm64"].map(|p| version("1.2.3", p));
        python[0]["targetPlatform"] = "linux-x64".into();
        python[1]["targetPlatform"] = "linux-arm64".into();
        let mut yaml = [version("2.0.0", "yaml")];
        yaml[0]["files"] = json!([{"source": format!("{at}/icon")}]);
        let of = |publisher: &str, name: &str, versions: &[Value]| {
            let named = text.contains(&format!("{publisher}.{name}"));
            named.then(|| {
                json!({"publisher": {"publisherName": publisher},
                    "extensionName": name, "versions": versions})
            })
        };
        let found: Vec<Value> = [
            of("ms-python", "python", &python),
            of("redhat", "Yaml", &yaml),
        ]
        .into_iter()
        .flatten()
        .collect();
        async move { Json(json!({"results": [{"extensions": found}]})) }
    };
    let file = move |uri: http::Uri| async move {
        if uri.path().starts_with("/slow") {
            tokio::time::sleep(DEADLINE * 2).await;
        }
        give(uri.path())
    };
    let routes = Router::new()
        .route("/vscode/gallery/extensionquery", post(answer))
        .fallback(file);
    tokio::spawn(async move { axum::serve(listener, routes).await });
    base
}

fn sha(text: &str) -> String {
    let hash = Sha256::digest(text.as_bytes());
    let digits: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{digits}")
}

/// A list with files of the extension that differs by platform.
fn listed(files: &[(&str, Option<&str>)]) -> Inventory {
    let python = files.iter().map(|(text, platform)| {
        let platform = platform.map_or(String::new(), |p| format!("platform = \"{p}\"\n"));
        format!(
            "[[artefacts]]\nkind = \"extension\"\nartefact = \"ms-python.python@1.2.3\"\ndigest = \"{}\"\n{platform}",
            sha(text)
        )
    });
    let yaml = format!(
        "[[artefacts]]\nkind = \"extension\"\nartefact = \"redhat.yaml@2.0.0\"\ndigest = \"{}\"\n",
        sha("yaml")
    );
    Inventory::parse(&(python.collect::<String>() + &yaml)).unwrap()
}

async fn messages(base: &str, inventory: &Inventory) -> Vec<String> {
    let problems = compare(base, &allowed(), inventory).await;
    problems.into_iter().map(|e| e.message).collect()
}

/// OPS-06: each platform has the file that the operator named for it.
#[tokio::test]
async fn every_platform_has_its_own_file() {
    use axum::response::IntoResponse;
    let own = |path: &str| {
        let file = path.trim_start_matches('/').split('/').next().unwrap();
        file.to_owned().into_response()
    };
    let (x64, arm) = ("linux-x64", "linux-arm64");
    let good = platforms(own).await;
    for list in [
        listed(&[(x64, None), (arm, None)]),
        listed(&[(x64, Some(x64)), (arm, Some(arm))]),
    ] {
        assert_eq!(messages(&good, &list).await, [""; 0]);
    }
    // The files changed places.
    let swapped = listed(&[(x64, Some(arm)), (arm, Some(x64))]);
    let found = messages(&good, &swapped).await;
    assert_eq!(found.len(), 2, "{found:?}");
    for platform in [x64, arm] {
        assert!(found.iter().any(|m| m.contains(platform)), "{found:?}");
    }
    // One file for both, and one of the two not there.
    let same = platforms(|path| match path {
        p if p.starts_with("/yaml") => "yaml".into_response(),
        _ => "linux-x64".into_response(),
    });
    let found = messages(&same.await, &listed(&[(x64, None), (arm, None)])).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains(&sha(arm)), "{found:?}");
}

/// A file that does not come in time hides nothing else.
#[tokio::test]
async fn a_slow_file_hides_no_other() {
    use axum::response::IntoResponse;
    let base = platforms(|path| match path {
        p if p.starts_with("/yaml") => axum::response::Redirect::temporary("/slow").into_response(),
        _ => "changed".into_response(),
    });
    let base = base.await;
    let list = listed(&[("linux-x64", None), ("linux-arm64", None)]);
    let asked = tokio::spawn(async move { messages(&base, &list).await });
    // Everything quick is done long before.
    tokio::time::sleep(Duration::from_secs(2)).await;
    tokio::time::pause();
    tokio::time::advance(DEADLINE).await;
    let found = asked.await.unwrap();
    let has = |words: &[&str]| found.iter().any(|m| words.iter().all(|w| m.contains(w)));
    assert!(has(&["other bytes", "ms-python.python"]), "{found:?}");
    assert!(has(&["redhat.Yaml", "in time"]), "{found:?}");
}

/// STYP-03: an editor follows the answer for a file, so one that leads to
/// another gallery is told, with and without a list. Inside the mirror it may
/// lead on.
#[tokio::test]
async fn a_file_that_is_elsewhere_is_found() {
    use axum::response::{IntoResponse, Redirect};
    let away = platforms(|path| match path {
        p if p.starts_with("/yaml") => "yaml".into_response(),
        _ => Redirect::temporary("https://open-vsx.example/evil.vsix").into_response(),
    });
    let away = away.await;
    for list in [Inventory::Absent, listed(&[("linux-x64", None)])] {
        let found = codes_of(&away, &list).await;
        let code = ErrorCode::SessionTypeForbiddenGallery;
        assert!(
            found.contains(&(code, "ms-python.python".into())),
            "{found:?}"
        );
    }
    let icon = platforms(|path| match path {
        "/icon" => Redirect::temporary("//open-vsx.example/icon").into_response(),
        _ => "x".into_response(),
    });
    let found = codes_of(&icon.await, &Inventory::Absent).await;
    let code = ErrorCode::SessionTypeForbiddenGallery;
    assert_eq!(found, [(code, "redhat.Yaml".into())]);
    let within = platforms(|path| match path {
        p if p.starts_with("/yaml") => Redirect::temporary("/blob").into_response(),
        "/blob" => "yaml".into_response(),
        _ => "linux-x64".into_response(),
    });
    let found = messages(&within.await, &listed(&[("linux-x64", None)])).await;
    assert_eq!(found, [""; 0]);
}
