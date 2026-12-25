//! Compares the extension mirror of the operator with the allow-list
//! (STYP-03). Only `check --probe-external` asks it; an editor speaks to the
//! mirror itself, and no part of the Studio stands between them.

use openseat_studio_types::config::AllowedExtension;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// An extension that no list names and no mirror has.
const NOT_LISTED: &str = "openseat-studio.not-listed";
/// The time for the whole list.
const DEADLINE: Duration = Duration::from_secs(30);
/// The largest answer that is read.
const MAX_ANSWER: usize = 16 * 1024 * 1024;
/// How many extensions one question names.
const PAGE: usize = 50;

// The numbers of the gallery interface, as the editor sends them.
const BY_NAME: u8 = 7;
const BY_TARGET: u8 = 8;
const INCLUDE_VERSIONS: u32 = 1;

/// The versions that a mirror has, by extension in lower case.
type Found = BTreeMap<String, BTreeSet<String>>;

/// The problems of a mirror, none where it holds the list and nothing else.
pub async fn compare(base: &str, allowed: &[AllowedExtension]) -> Vec<Error> {
    tokio::time::timeout(DEADLINE, ask(base, allowed))
        .await
        .unwrap_or_else(|_| Err(unavailable("does not answer in time")))
        .unwrap_or_else(|error| vec![error])
}

fn unavailable(what: &str) -> Error {
    Error::new(
        ErrorCode::SessionTypeGalleryUnavailable,
        format!("The extension mirror {what}."),
    )
}

// The stack has ring as its one provider (STK-04).
#[allow(deprecated)]
async fn ask(base: &str, allowed: &[AllowedExtension]) -> Result<Vec<Error>> {
    // It fails where a provider is installed already, which is as good.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| unavailable("cannot be asked, because the HTTP client does not start"))?;
    let url = format!(
        "{}/vscode/gallery/extensionquery",
        base.trim_end_matches('/')
    );
    let pins: BTreeMap<String, &str> = allowed
        .iter()
        .map(|a| (a.id.to_ascii_lowercase(), a.version.as_str()))
        .collect();

    let mut found = Found::new();
    let mut names: Vec<&str> = allowed.iter().map(|a| a.id.as_str()).collect();
    names.push(NOT_LISTED);
    for names in names.chunks(PAGE) {
        let answer = query(&client, &url, names).await?;
        merge(&mut found, answer);
    }
    // Everything that the mirror shows without a name. An answer that is no
    // success is one of a mirror that has no search.
    if let Ok(answer) = query(&client, &url, &[]).await {
        merge(&mut found, answer);
    }

    let mut problems = Vec::new();
    for extension in allowed {
        let versions = found.get(&extension.id.to_ascii_lowercase());
        if !versions.is_some_and(|v| v.contains(&extension.version)) {
            let what = format!("does not serve {} at {}", extension.id, extension.version);
            problems.push(unavailable(&what).with("extension", extension.id.as_str()));
        }
    }
    let mut outside = found.iter().flat_map(|(id, versions)| {
        let pin = pins.get(id).copied();
        let versions = versions.iter().map(String::as_str);
        versions
            .filter(move |v| Some(*v) != pin)
            .map(move |v| (id, v))
    });
    if let Some((id, version)) = outside.next() {
        problems.push(
            Error::new(
                ErrorCode::SessionTypeExtensionNotAllowed,
                format!("The extension mirror serves {id} at {version}, which is not on the list."),
            )
            .with("extension", id.as_str())
            .with("version", version),
        );
    }
    Ok(problems)
}

fn merge(found: &mut Found, answer: Found) {
    for (id, versions) in answer {
        found.entry(id).or_default().extend(versions);
    }
}

#[derive(Deserialize)]
struct Answer {
    results: Vec<Page>,
}

#[derive(Deserialize)]
struct Page {
    extensions: Vec<Extension>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Extension {
    publisher: Publisher,
    extension_name: String,
    versions: Vec<Version>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Publisher {
    publisher_name: String,
}

#[derive(Deserialize)]
struct Version {
    version: String,
}

/// One question in the form of the editor. No name asks for everything.
async fn query(client: &reqwest::Client, url: &str, names: &[&str]) -> Result<Found> {
    let mut criteria: Vec<Value> = names
        .iter()
        .map(|name| json!({"filterType": BY_NAME, "value": name}))
        .collect();
    criteria.push(json!({"filterType": BY_TARGET, "value": "Microsoft.VisualStudio.Code"}));
    let body = json!({
        "filters": [{"criteria": criteria, "pageNumber": 1, "pageSize": PAGE}],
        "assetTypes": [],
        "flags": INCLUDE_VERSIONS,
    });
    let mut response = client
        .post(url)
        .header("accept", "application/json;api-version=3.0-preview.1")
        .json(&body)
        .send()
        .await
        .map_err(|_| unavailable("does not answer"))?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        return Err(unavailable(&format!("answers with the status {status}")));
    }
    let mut text = Vec::new();
    while let Some(part) = response
        .chunk()
        .await
        .map_err(|_| unavailable("breaks its answer off"))?
    {
        text.extend_from_slice(&part);
        if text.len() > MAX_ANSWER {
            return Err(unavailable("gives an answer that is too long"));
        }
    }
    let answer: Answer = serde_json::from_slice(&text)
        .map_err(|_| unavailable("does not answer as an extension gallery"))?;
    let mut found = Found::new();
    for extension in answer.results.into_iter().flat_map(|page| page.extensions) {
        let id = format!(
            "{}.{}",
            extension.publisher.publisher_name, extension.extension_name
        );
        let versions = extension.versions.into_iter().map(|v| v.version);
        found
            .entry(id.to_ascii_lowercase())
            .or_default()
            .extend(versions);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::{Json, Router};

    /// A mirror with these extensions. One that has no search answers a
    /// question without a name with a refusal.
    async fn mirror(has: &[(&str, &str)], search: bool) -> String {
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
                    json!({"publisher": {"publisherName": publisher, "displayName": "x"},
                        "extensionName": name, "versions": [{"version": version}]})
                })
                .collect();
            async move {
                if names.is_empty() && !search {
                    return Err(http::StatusCode::BAD_REQUEST);
                }
                Ok(Json(json!({"results": [{"extensions": extensions}]})))
            }
        };
        let routes = Router::new().route("/m/vscode/gallery/extensionquery", post(answer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, routes).await });
        format!("http://{address}/m/")
    }

    fn allowed() -> Vec<AllowedExtension> {
        ["ms-python.python@1.2.3", "redhat.Yaml@2.0.0"]
            .map(|e| AllowedExtension::parse(&format!("{e};licence_checked=true")).unwrap())
            .into()
    }

    async fn codes(base: &str) -> Vec<(ErrorCode, String)> {
        let problems = compare(base, &allowed()).await;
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
}
