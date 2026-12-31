//! The facts of the host on which containers rest (HOST-02).

use super::super::facts::{PACKAGES, package_version};
use super::super::host::blocking;
use super::ask::Call;
use super::engine::{Engine, judge};
use super::ranges::Ranges;
use super::{command, ranges, storage};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::{Containing, HostFacts, fact};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::ContainerMode;
use openseat_studio_types::names;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// Where a package puts the programs that Podman runs.
const PROGRAMS: &str = "/usr/bin";
const PROFILES: &str = "/sys/kernel/security/apparmor/policy/profiles";
const USERNS: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
/// The files of root about containers, the later ones over the earlier.
const FILES: [&str; 2] = ["/usr/share/containers", "/etc/containers"];
/// People who are looked at at once, and at most.
const PERSONS: usize = 8;
const MOST: usize = 1000;
/// Kept for the way of the answer.
const SPARE: Duration = Duration::from_millis(1500);
/// How long the end of a question can take.
const TO_STOP: Duration = Duration::from_millis(2500);

impl Engine {
    /// What a launch rests on. It asks Podman nothing, for every launch
    /// reads it.
    pub async fn facts(&self) -> Result<HostFacts> {
        let mut facts = self.host.facts().await?;
        let more = blocking(|| {
            let root = Path::new(names::CONTAINER_STORAGE_ROOT);
            Ok([
                (
                    fact::CONTAINER_MODE,
                    json!(ContainerMode::Rootless.as_str()),
                ),
                (
                    fact::PODMAN_VERSION,
                    json!(package_version(PACKAGES, "podman")),
                ),
                (fact::SUBID_SOURCE, json!(ranges::source_here())),
                (fact::STORAGE_FILESYSTEM, json!(storage::kind_of(root))),
            ])
        });
        for (name, value) in more.await? {
            facts.facts.insert(name.to_owned(), value);
        }
        Ok(facts)
    }

    /// What `check` tells beside them (HOST-04).
    pub async fn details(
        self: Arc<Self>,
        canary: Vec<PosixIdentity>,
        deadline: Instant,
    ) -> Result<HostFacts> {
        let limit = deadline.checked_sub(SPARE).unwrap_or(deadline);
        let mut facts = blocking(|| Ok(of_files())).await?;
        let people = self.people(canary, limit).await?;
        facts.insert(fact::CONTAINER_PEOPLE.to_owned(), json!(people));
        Ok(HostFacts { facts })
    }

    async fn people(
        self: &Arc<Self>,
        canary: Vec<PosixIdentity>,
        limit: Instant,
    ) -> Result<Option<Vec<Containing>>> {
        let owners = blocking(|| {
            let owners = storage::people(Path::new(names::CONTAINER_STORAGE_ROOT));
            Ok(owners
                .inspect_err(|e| tracing::error!(error = %e, "the storages cannot be listed"))
                .ok())
        });
        let Some(storage::People {
            known: owners,
            faults,
        }) = owners.await?
        else {
            return Ok(None);
        };
        if owners.len() > MOST {
            tracing::warn!(all = owners.len(), looked_at = MOST, "too many storages");
        }
        let owners = Arc::new(owners);
        let mut asked = JoinSet::new();
        let places = Arc::new(tokio::sync::Semaphore::new(PERSONS));
        let others = owners
            .iter()
            .filter(|(name, uid, _)| !canary.iter().any(|c| c.uid == *uid && c.name == *name))
            .take(MOST)
            .map(|(name, uid, _)| Err((name.clone(), *uid)));
        let all: Vec<_> = canary.iter().cloned().map(Ok).chain(others).collect();
        for one in all {
            let (engine, owners, places) = (self.clone(), owners.clone(), places.clone());
            asked.spawn(async move {
                let _place = places.acquire_owned().await;
                let (name, uid) = match &one {
                    Ok(who) => (who.name.clone(), who.uid),
                    Err((name, uid)) => (name.clone(), *uid),
                };
                let mut found = Containing {
                    storage: storage::place(&name).display().to_string(),
                    name,
                    uid,
                    canary: one.is_ok(),
                    ..Containing::default()
                };
                let who = match one {
                    Ok(who) => Ok(who),
                    Err((name, uid)) => {
                        let code = ErrorCode::LauncherUnavailable;
                        engine.account(&name, uid, code).await
                    }
                };
                match who {
                    Err(error) => found.refused = Some(error.message),
                    Ok(who) => {
                        let look = engine.look_at(&mut found, &who, &owners, limit);
                        if tokio::time::timeout_at(limit.into(), look).await.is_err() {
                            found.refused =
                                Some("the time was over before it was looked at".into());
                        }
                    }
                }
                found
            });
        }
        let mut people = Vec::new();
        for (name, fault) in faults {
            // The canary is looked at in any case.
            if canary.iter().any(|c| c.name == name) {
                continue;
            }
            let account = self.accounts.lookup(&name, limit).await;
            let account = account.ok().flatten().map(|a| a.identity);
            people.push(Containing {
                storage: fault.path,
                uid: account.map_or(0, |a| a.uid),
                name,
                refused: Some(format!("its storage {}", fault.why)),
                ..Containing::default()
            });
        }
        while let Some(found) = asked.join_next().await {
            people.push(found.map_err(|_| Error::of(ErrorCode::InternalUnexpected))?);
        }
        people.sort_by(|a, b| (!a.canary, &a.name).cmp(&(!b.canary, &b.name)));
        Ok(Some(people))
    }

    /// Looks at everything that a launch would refuse one by one.
    async fn look_at(
        &self,
        found: &mut Containing,
        who: &PosixIdentity,
        owners: &[(String, u32, u32)],
        limit: Instant,
    ) {
        let ranges = match ranges::of(who, owners).await {
            Ok(ranges) => {
                let pairs =
                    |all: &[ranges::Range]| all.iter().map(|r| (r.first, r.count)).collect();
                found.ranges = Some([pairs(&ranges.uids), pairs(&ranges.gids)]);
                Some(ranges)
            }
            Err(error) => {
                let part = |name| error.detail.get(name).and_then(Value::as_str);
                let why = part("why").unwrap_or(error.message.as_str());
                found.ranges_fault = Some(match part("ids") {
                    Some(kind) => format!("subordinate {kind}: {why}"),
                    None => why.to_owned(),
                });
                None
            }
        };
        let owner = who.clone();
        let storage = blocking(move || {
            let dir = storage::place(&owner.name);
            let checked = storage::check(&dir, &owner).and_then(|tried| {
                storage::check_way(&dir, &owner)?;
                Ok(tried)
            });
            Ok((storage::kind_of(&dir), checked))
        });
        match storage.await {
            Ok((kind, checked)) => {
                found.filesystem = kind;
                match checked {
                    Ok(tried) => found.tried = tried,
                    Err(fault) => {
                        found.storage_fault = Some(format!("{} {}", fault.path, fault.why))
                    }
                }
            }
            Err(error) => found.storage_fault = Some(error.message),
        }
        // A first command of Podman where something is missing would write
        // what is wrong into the storage for good.
        if let Some(ranges) = ranges
            && found.canary
            && found.storage_fault.is_none()
            && Path::new(command::PODMAN).exists()
        {
            self.ask_podman(found, who, &ranges, limit).await;
        } else if !found.canary {
            let ask = self.ask(Call::reading(limit));
            let fault = ask.fault_of_holder(who).await;
            found.holder_fault = fault.unwrap_or_else(|e| Some(e.message));
        }
    }

    async fn ask_podman(
        &self,
        found: &mut Containing,
        who: &PosixIdentity,
        ranges: &Ranges,
        limit: Instant,
    ) {
        // Podman is asked last. Late, it must not cost what is known.
        let limit = limit.checked_sub(TO_STOP).unwrap_or(limit);
        let ask = self.ask(Call::reading(limit));
        let words = |error: Error| match error.detail.get("podman").and_then(Value::as_str) {
            Some(said) => format!("{} {said}", error.message),
            None => error.message,
        };
        if let Err(error) = ask.hold(who).await {
            found.holder_fault = Some(words(error));
            return;
        }
        let answer = match ask.info(who).await {
            Ok(info) => {
                found.rootless = Some(info.host.security.rootless);
                judge(&info, who, ranges).await
            }
            Err(error) => Err(error),
        };
        found.podman_fault = answer.err().map(words);
    }
}

fn of_files() -> BTreeMap<String, Value> {
    let runs = |name: &str| {
        let found = std::fs::metadata(Path::new(PROGRAMS).join(name));
        found.is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
    };
    // One of the two is enough: the bit of the owner root, or capabilities.
    let has_rights = |name: &str| {
        let path = Path::new(PROGRAMS).join(name);
        let marked = std::fs::metadata(&path).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o4000 != 0);
        let caps = || rustix::fs::getxattr(&path, "security.capability", &mut [0_u8; 64]).is_ok();
        runs(name) && (marked || caps())
    };
    let tools = json!({
        "podman": runs("podman"),
        "pasta": runs("pasta"),
        "netavark": package_version(PACKAGES, "netavark").is_some(),
        "newuidmap": has_rights("newuidmap"),
        "newgidmap": has_rights("newgidmap"),
    });
    let containers = settings("containers.conf");
    let storage = settings("storage.conf");
    let restricted = std::fs::read_to_string(USERNS).ok();
    let options = |of: &toml::Table| {
        let options = of.get("storage")?.get("options")?;
        options.get("additionalimagestores").cloned()
    };
    // The value of the last file that has one, as Podman reads them.
    let last = |table: &str, key: &str, files: &[toml::Table]| {
        let value = files.iter().rev().find_map(|f| f.get(table)?.get(key));
        value.and_then(toml::Value::as_str).map(str::to_owned)
    };
    let facts = [
        (fact::CONTAINER_TOOLS, tools),
        (
            fact::PODMAN_PROFILE,
            json!(has_profile(Path::new(PROFILES))),
        ),
        (
            fact::USERNS_RESTRICTED,
            json!(restricted.and_then(|t| t.trim().parse::<u32>().ok())),
        ),
        (
            fact::NETWORK_BACKEND,
            json!(last("network", "network_backend", &containers)),
        ),
        (
            fact::STORAGE_CONFIG,
            json!({
                "path": last("storage", "rootless_storage_path", &storage),
                "more": storage.iter().rev().find_map(options),
            }),
        ),
    ];
    facts.map(|(name, value)| (name.to_owned(), value)).into()
}

/// Whether the kernel has a profile for Podman at the path of the
/// distribution. The list of all profiles needs a right that the helper does
/// not have; their directory can be read.
fn has_profile(profiles: &Path) -> Option<bool> {
    let entries = std::fs::read_dir(profiles).ok()?;
    Some(entries.flatten().any(|entry| {
        let read = |file| std::fs::read_to_string(entry.path().join(file)).unwrap_or_default();
        match read("attach").trim() {
            // Not every parser gives the kernel the path. Then the name is
            // that of the distribution.
            "<unknown>" => ["podman", command::PODMAN].contains(&read("name").trim()),
            path => path == command::PODMAN,
        }
    }))
}

/// The files of one name with the parts beside each. One that cannot be read
/// says nothing.
fn settings(name: &str) -> Vec<toml::Table> {
    let mut files = Vec::new();
    for dir in FILES {
        let file = Path::new(dir).join(name);
        let parts = std::fs::read_dir(file.with_extension("conf.d"));
        let mut parts: Vec<PathBuf> = parts
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "conf"))
            .collect();
        parts.sort();
        files.push(file);
        files.extend(parts);
    }
    let read = |path: PathBuf| std::fs::read_to_string(path).ok()?.parse().ok();
    files.into_iter().filter_map(read).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_of_podman_is_known_by_its_path() {
        let dir = std::env::temp_dir().join(format!("studio-profiles-{}", std::process::id()));
        assert_eq!(has_profile(&dir.join("none")), None);
        std::fs::create_dir_all(dir.join("podman.48")).unwrap();
        assert_eq!(has_profile(&dir), Some(false));
        std::fs::write(dir.join("podman.48/attach"), "/opt/bin/podman").unwrap();
        assert_eq!(has_profile(&dir), Some(false));
        std::fs::write(dir.join("podman.48/attach"), "/usr/bin/podman\n").unwrap();
        assert_eq!(has_profile(&dir), Some(true));
        std::fs::write(dir.join("podman.48/attach"), "<unknown>\n").unwrap();
        assert_eq!(has_profile(&dir), Some(false));
        std::fs::write(dir.join("podman.48/name"), "podman\n").unwrap();
        assert_eq!(has_profile(&dir), Some(true));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
