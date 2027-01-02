//! Compares the extension mirror of the operator with the allow-list
//! (STYP-03). Only `check --probe-external` asks it; an editor speaks to the
//! mirror itself, and no part of the Studio stands between them.

use super::offline::Inventory;
use futures_util::future::{join, join_all, join3};
use openseat_studio_types::config::AllowedExtension;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tokio::time::Instant;

/// An extension that no list names and no mirror has.
const NOT_LISTED: &str = "openseat-studio.not-listed";
/// The time for the whole list.
const DEADLINE: Duration = Duration::from_secs(30);
/// The largest answer that is read.
const MAX_ANSWER: usize = 16 * 1024 * 1024;
/// How many extensions one question names.
const PAGE: usize = 50;
/// How often a file may lead on to another address, as in the editor.
const HOPS: usize = 5;
const LATE: &str = "does not answer in time";

// The numbers of the gallery interface, as the editor sends them.
const BY_NAME: u8 = 7;
const BY_TARGET: u8 = 8;
const INCLUDE_VERSIONS: u32 = 1;
const INCLUDE_FILES: u32 = 2;
const INCLUDE_ASSET_URI: u32 = 128;
/// The kind of the file that is the extension itself.
const PACKAGE: &str = "Microsoft.VisualStudio.Services.VSIXPackage";

/// The versions that a mirror has, by extension in lower case.
type Found = BTreeMap<String, Vec<Version>>;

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

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Version {
    version: String,
    target_platform: Option<String>,
    asset_uri: Option<String>,
    fallback_asset_uri: Option<String>,
    #[serde(default)]
    files: Vec<Asset>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
struct Asset {
    source: String,
}

impl Version {
    /// An address in the answer that is not one of the mirror.
    fn leads_away(&self, base: &str) -> Option<&str> {
        let origin = |text: &str| Url::parse(text).ok().map(|url| url.origin());
        let mirror = origin(base);
        let files = self.files.iter().map(|f| &f.source);
        let all = [&self.asset_uri, &self.fallback_asset_uri];
        all.into_iter()
            .flatten()
            .chain(files)
            .map(String::as_str)
            .find(|address| origin(address) != mirror)
    }
}

/// The problems of a mirror, none where it holds the list and nothing else,
/// sends nobody to another address, and gives the bytes that the operator
/// named, where digests are named.
///
/// All questions go at once and each ends by itself, so that what is slow
/// hides nothing else.
pub async fn compare(
    base: &str,
    allowed: &[AllowedExtension],
    inventory: &Inventory,
) -> Vec<Error> {
    let gallery = match Gallery::new(base, inventory) {
        Ok(gallery) => gallery,
        Err(error) => return vec![error],
    };
    let parts = join_all(allowed.chunks(PAGE).map(|part| gallery.part(part)));
    let other = gallery.in_time(gallery.query(&[NOT_LISTED]));
    // Everything that the mirror shows without a name.
    let all = gallery.in_time(gallery.query(&[]));
    let (parts, other, all) = join3(parts, other, all).await;

    let (mut found, mut problems) = (Found::new(), Vec::new());
    for (part, more) in parts {
        merge(&mut found, part);
        problems.extend(more);
    }
    match other.unwrap_or_else(|| Err(unavailable(LATE))) {
        Ok(other) => merge(&mut found, other),
        Err(error) => problems.push(error),
    }
    match all {
        Some(Ok(all)) => {
            // Another answer than to the name leads an editor too.
            let new = allowed.iter().map(|extension| {
                let known = pinned(&found, extension);
                let mut new = pinned(&all, extension);
                new.retain(|v| !known.contains(v));
                gallery.versions(extension, new, false)
            });
            problems.extend(join_all(new).await.into_iter().flatten());
            merge(&mut found, all);
        }
        // An answer that is no success is one of a mirror that has no search.
        Some(Err(_)) => {}
        None => problems.push(unavailable(LATE)),
    }
    problems.extend(outside(&found, allowed));
    // Several questions can have met the same.
    let mut told = BTreeSet::new();
    problems.retain(|e| told.insert(e.message.clone()));
    problems
}

fn unavailable(what: &str) -> Error {
    Error::new(
        ErrorCode::SessionTypeGalleryUnavailable,
        format!("The extension mirror {what}."),
    )
}

/// The start of a text of the mirror, which can have any length.
fn short(text: &str) -> String {
    text.chars().take(200).collect()
}

/// The first version that the mirror has and the list does not.
fn outside(found: &Found, allowed: &[AllowedExtension]) -> Option<Error> {
    let pins: BTreeMap<String, &str> = allowed
        .iter()
        .map(|a| (a.id.to_ascii_lowercase(), a.version.as_str()))
        .collect();
    let mut all = found
        .iter()
        .flat_map(|(id, versions)| versions.iter().map(move |v| (id, v.version.as_str())));
    let (id, version) = all.find(|(id, v)| pins.get(*id) != Some(v))?;
    let (id, version) = (short(id), short(version));
    let what = format!("The extension mirror serves {id} at {version}, which is not on the list.");
    let error = Error::new(ErrorCode::SessionTypeExtensionNotAllowed, what);
    Some(error.with("extension", id).with("version", version))
}

/// What was found of an extension at the version of the list.
fn pinned<'f>(found: &'f Found, extension: &AllowedExtension) -> Vec<&'f Version> {
    let versions = found.get(&extension.id.to_ascii_lowercase());
    let versions = versions.into_iter().flatten();
    versions
        .filter(|v| v.version == extension.version)
        .collect()
}

fn merge(found: &mut Found, answer: Found) {
    for (id, versions) in answer {
        let known = found.entry(id).or_default();
        for version in versions {
            if !known.contains(&version) {
                known.push(version);
            }
        }
    }
}

/// Why a file was not had.
enum No {
    Broken,
    /// The mirror sends whoever asks to this address, which is not its own.
    Away(String),
}

/// The mirror, and when the time for all questions is over.
struct Gallery<'a> {
    client: reqwest::Client,
    base: &'a str,
    inventory: &'a Inventory,
    ends: Instant,
}

impl<'a> Gallery<'a> {
    // The stack has ring as its one provider (STK-04).
    #[allow(deprecated)]
    fn new(base: &'a str, inventory: &'a Inventory) -> Result<Self> {
        // It fails where a provider is installed already, which is as good.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| unavailable("cannot be asked, because the HTTP client does not start"))?;
        Ok(Self {
            client,
            base,
            inventory,
            ends: Instant::now() + DEADLINE,
        })
    }

    /// `None` where the answer is not there when the time is over.
    async fn in_time<T>(&self, answer: impl Future<Output = T>) -> Option<T> {
        tokio::time::timeout_at(self.ends, answer).await.ok()
    }

    /// Asks for some of the list by name, and looks at what comes.
    async fn part(&self, part: &[AllowedExtension]) -> (Found, Vec<Error>) {
        let names: Vec<&str> = part.iter().map(|a| a.id.as_str()).collect();
        let answer = self.in_time(self.query(&names)).await;
        let found = match answer.unwrap_or_else(|| Err(unavailable(LATE))) {
            Ok(found) => found,
            Err(error) => return (Found::new(), vec![error]),
        };
        let each = part.iter().map(|extension| async {
            let versions = pinned(&found, extension);
            if versions.is_empty() {
                let what = format!("does not serve {} at {}", extension.id, extension.version);
                return vec![unavailable(&what).with("extension", extension.id.as_str())];
            }
            self.versions(extension, versions, true).await
        });
        let problems = join_all(each).await.into_iter().flatten().collect();
        (found, problems)
    }

    /// Looks at the files of an extension at the version of the list, one for
    /// each platform. `all` says that the mirror has no more of them.
    async fn versions(
        &self,
        extension: &AllowedExtension,
        versions: Vec<&Version>,
        all: bool,
    ) -> Vec<Error> {
        let listed = self.inventory.files(extension);
        let (id, pin) = (&extension.id, &extension.version);
        let away = |address: &str| {
            let address = short(address);
            let what = format!(
                "The extension mirror sends an editor that wants {id} to {address}, which is not the mirror."
            );
            Error::new(ErrorCode::SessionTypeForbiddenGallery, what)
        };
        let missing = |what: String| Error::new(ErrorCode::OfflineArtefactMissing, what);
        let each = versions.iter().map(|version| async {
            let file = self.in_time(self.file(version, !listed.is_empty()));
            join(file, self.leads_on(version)).await
        });
        let answers = join_all(each).await;

        let mut problems = Vec::new();
        let (mut right, mut wrong) = (BTreeSet::<usize>::new(), 0);
        for (version, (file, others)) in versions.iter().zip(answers) {
            let platform = version.target_platform.as_deref();
            let on = platform.map_or(String::new(), |p| format!(" on {}", short(p)));
            let error = match file {
                Some(Ok(None)) => None,
                Some(Ok(Some(found))) => {
                    let fits = |i: &usize| {
                        let of = listed[*i].platform.as_deref();
                        let is = platform.unwrap_or("universal");
                        listed[*i].digest == found && of.is_none_or(|of| of == is)
                    };
                    let fitting: Vec<usize> = (0..listed.len()).filter(fits).collect();
                    right.extend(&fitting);
                    fitting.is_empty().then(|| {
                        let what = format!(
                            "The extension mirror gives other bytes for {id} at {pin}{on} than the list of artefacts names."
                        );
                        missing(what).with("digest", found)
                    })
                }
                Some(Err(No::Away(address))) => Some(away(&address)),
                Some(Err(No::Broken)) => {
                    let what = format!("does not give the file of {id} at {pin}{on}");
                    Some(unavailable(&what))
                }
                None => {
                    let what = format!("does not give the file of {id} at {pin}{on} in time");
                    Some(unavailable(&what))
                }
            };
            wrong += usize::from(error.is_some());
            problems.extend(error);
            match others {
                Ok(()) => {}
                Err(Some(address)) => problems.push(away(&address)),
                Err(None) => {
                    let what = format!("does not give what belongs to {id} at {pin}{on} in time");
                    problems.push(unavailable(&what));
                }
            }
        }
        // A file that is wrong stands for one that is listed and not there.
        let absent = (0..listed.len()).filter(|i| !right.contains(i));
        let absent: Vec<&str> = absent.map(|i| listed[i].digest.as_str()).collect();
        if all && absent.len() > wrong {
            let what = format!(
                "The extension mirror has no file of {id} at {pin} for these digests of the list of artefacts: {}.",
                absent.join(", ")
            );
            problems.push(missing(what));
        }
        let about = |e: Error| e.with("extension", id.as_str());
        problems.into_iter().map(about).collect()
    }

    /// The digest of the file that an editor would get, from the address where
    /// it would get it. Without `whole` only where that leads is looked at.
    async fn file(&self, version: &Version, whole: bool) -> Result<Option<String>, No> {
        // An editor would follow such an address, so it is not asked here.
        if let Some(address) = version.leads_away(self.base) {
            return Err(No::Away(address.to_owned()));
        }
        let Some(from) = &version.fallback_asset_uri else {
            return if whole { Err(No::Broken) } else { Ok(None) };
        };
        let mut address = format!("{from}/{PACKAGE}?redirect=true");
        if let Some(platform) = &version.target_platform {
            address.push_str(&format!("&targetPlatform={platform}"));
        }
        let mut answer = match self.follow(&address).await {
            Ok(answer) if whole && answer.status().is_success() => answer,
            Err(No::Away(address)) => return Err(No::Away(address)),
            _ if !whole => return Ok(None),
            _ => return Err(No::Broken),
        };
        let mut hash = Sha256::new();
        while let Some(part) = answer.chunk().await.map_err(|_| No::Broken)? {
            hash.update(&part);
        }
        let digits: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Ok(Some(format!("sha256:{digits}")))
    }

    /// Where the other files of a version lead, if that is not the mirror:
    /// its icon, its description and the like. One that is missing harms
    /// nobody. Without an address one of them did not come in time.
    async fn leads_on(&self, version: &Version) -> Result<(), Option<String>> {
        if version.leads_away(self.base).is_some() {
            return Ok(());
        }
        let files = version.files.iter();
        let each = files.map(|f| self.in_time(self.follow(&f.source)));
        let mut is_late = false;
        for answer in join_all(each).await {
            match answer {
                Some(Err(No::Away(address))) => return Err(Some(address)),
                Some(_) => {}
                None => is_late = true,
            }
        }
        if is_late { Err(None) } else { Ok(()) }
    }

    /// Asks for a file as an editor does, which follows the mirror where it
    /// leads on. Another host is not asked.
    async fn follow(&self, address: &str) -> Result<reqwest::Response, No> {
        let own = Url::parse(self.base).map_err(|_| No::Broken)?.origin();
        let mut at = Url::parse(address).map_err(|_| No::Broken)?;
        for _ in 0..=HOPS {
            let answer = self.client.get(at.clone()).send().await;
            let answer = answer.map_err(|_| No::Broken)?;
            if !answer.status().is_redirection() {
                return Ok(answer);
            }
            let to = answer.headers().get(reqwest::header::LOCATION);
            let to = to.and_then(|to| at.join(to.to_str().ok()?).ok());
            at = to.ok_or(No::Broken)?;
            if at.origin() != own {
                return Err(No::Away(at.into()));
            }
        }
        Err(No::Broken)
    }

    /// One question in the form of the editor. No name asks for everything.
    async fn query(&self, names: &[&str]) -> Result<Found> {
        let mut criteria: Vec<Value> = names
            .iter()
            .map(|name| json!({"filterType": BY_NAME, "value": name}))
            .collect();
        criteria.push(json!({"filterType": BY_TARGET, "value": "Microsoft.VisualStudio.Code"}));
        let body = json!({
            "filters": [{"criteria": criteria, "pageNumber": 1, "pageSize": PAGE}],
            "assetTypes": [],
            "flags": INCLUDE_VERSIONS | INCLUDE_FILES | INCLUDE_ASSET_URI,
        });
        let url = format!(
            "{}/vscode/gallery/extensionquery",
            self.base.trim_end_matches('/')
        );
        let mut response = self
            .client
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
            let one = Found::from([(id.to_ascii_lowercase(), extension.versions)]);
            merge(&mut found, one);
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests;
