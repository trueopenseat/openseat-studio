//! The facts of the host on which the units rest (HOST-02).

use super::host::Host;
use openseat_studio_types::error::Result;
use openseat_studio_types::helper::{HostFacts, fact};
use openseat_studio_types::names;
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// A session has no PAM session: `pam_systemd` would move its processes out
/// of the unit, and the limits and the stop with them.
const NO_PAM_SESSION: &str = "no_pam_session";
/// The slices above a session. An operator can take a controller from one.
const SLICES: [&str; 3] = ["-.slice", "openseat.slice", names::SESSION_SLICE];
pub const PACKAGES: &str = "/var/lib/dpkg/status";
/// Longer than the status of any host.
const MAX_LINES: usize = 4_000_000;

impl Host {
    pub async fn facts(&self) -> Result<HostFacts> {
        let version = self.bus.version().await.ok();
        // The template was tried on the oldest supported version with every
        // property that it has, and later ones keep them.
        let lacking = version
            .as_deref()
            .filter(|v| fact::is_supported_systemd(v))
            .map(|_| Vec::<String>::new());
        let mut disabled = Some(Vec::new());
        for slice in SLICES {
            match self.bus.disabled_controllers(slice).await {
                Ok(names) => disabled.iter_mut().for_each(|d| d.extend(names.clone())),
                Err(e) => {
                    tracing::warn!(slice, error = ?e, "the controllers of a slice are not known");
                    disabled = None;
                }
            }
        }
        let files = super::host::blocking(move || Ok(of_files(disabled.as_deref())));
        let mut facts = files.await?;
        for (name, value) in [
            (fact::SYSTEMD_VERSION, json!(version)),
            (fact::TRANSIENT_PROPERTIES, json!(lacking)),
        ] {
            facts.facts.insert(name.to_owned(), value);
        }
        Ok(facts)
    }
}

/// Without the answer about the slices no controller counts as there.
fn of_files(disabled: Option<&[String]>) -> HostFacts {
    let unified = std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").ok();
    let controllers = unified.as_ref().zip(disabled).map(|(text, disabled)| {
        let limits = ["cpu", "memory", "pids"];
        let found = text.split_whitespace();
        let found = found.filter(|c| limits.contains(c) && !disabled.iter().any(|d| d == c));
        found.collect::<Vec<_>>()
    });
    let pam = std::fs::read_to_string(format!("/etc/pam.d/{}", names::SESSION_PAM_SERVICE));
    let agent = Path::new(names::AGENT_PROGRAM);
    let facts = [
        (
            fact::CGROUP_VERSION,
            json!(if unified.is_some() { 2 } else { 1 }),
        ),
        (fact::CONTROLLERS, json!(controllers)),
        (fact::BRANCH, json!(NO_PAM_SESSION)),
        (
            fact::PAM_SESSION_MODULES,
            json!(pam.ok().map(|text| session_modules(&text))),
        ),
        (
            fact::AGENT_VERSION,
            json!(package_version(PACKAGES, names::PRODUCT)),
        ),
        (fact::AGENT_FILE, json!(file_mark(agent))),
    ];
    HostFacts {
        facts: facts.map(|(k, v)| (k.to_owned(), v)).into(),
    }
}

/// The modules of the session lines of a PAM file, in their order.
fn session_modules(text: &str) -> Vec<String> {
    let modules = text.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        let kind = words.next()?.trim_start_matches('-');
        if kind != "session" {
            return None;
        }
        // The control can be a list in brackets with blanks in it.
        let mut control = words.next()?;
        if control.starts_with('[') {
            while !control.ends_with(']') {
                control = words.next()?;
            }
        }
        words.next().map(str::to_owned)
    });
    modules.collect()
}

/// The version of an installed package, as of our own. Root never runs the agent to learn
/// it, so without a package it is not known.
pub fn package_version(file: &str, package: &str) -> Option<String> {
    let lines = BufReader::new(std::fs::File::open(file).ok()?).lines();
    let mut ours = false;
    for line in lines.take(MAX_LINES) {
        let line = line.ok()?;
        if let Some(name) = line.strip_prefix("Package: ") {
            ours = name == package;
        } else if line.is_empty() {
            ours = false;
        } else if let Some(version) = line.strip_prefix("Version: ").filter(|_| ours) {
            return Some(version.to_owned());
        }
    }
    None
}

/// The size, the inode and the time of a file: another one is another file.
fn file_mark(path: &Path) -> Option<String> {
    let found = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    Some(format!(
        "{}-{}-{}.{:09}",
        found.size(),
        found.ino(),
        found.mtime(),
        found.mtime_nsec()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_session_lines_of_a_pam_file_are_read() {
        let text = "# session x\naccount required pam_unix.so\nsession required pam_env.so\n\
                    -session optional pam_systemd.so\n\
                    session [success=1 default=ignore] pam_succeed_if.so quiet\n";
        assert_eq!(
            session_modules(text),
            ["pam_env.so", "pam_systemd.so", "pam_succeed_if.so"]
        );
    }

    #[test]
    fn the_version_is_that_of_our_package() {
        let file = std::env::temp_dir().join(format!("studio-dpkg-{}", std::process::id()));
        let text = "Package: openseat-studio-client\nVersion: 9\n\n\
                    Package: openseat-studio\nStatus: install ok installed\nVersion: 0.1.0-1\n\n\
                    Package: zsh\nVersion: 5\n";
        std::fs::write(&file, text).unwrap();
        assert_eq!(
            package_version(file.to_str().unwrap(), names::PRODUCT).as_deref(),
            Some("0.1.0-1")
        );
        std::fs::write(&file, "Package: zsh\nVersion: 5\n").unwrap();
        assert_eq!(
            package_version(file.to_str().unwrap(), names::PRODUCT),
            None
        );
        std::fs::remove_file(&file).unwrap();
    }
}
