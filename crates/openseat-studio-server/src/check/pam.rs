//! The PAM broker and what it reads: CHK-SIGN-03 and CHK-SIGN-04, and the part
//! of CHK-SIGN-10 that needs its file (SIGN-04).

use super::Surroundings;
use super::report::{Area, Probe, with_code};
use openseat_studio_auth::Broker;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::identity::{LookupAnswer, SignInMethod};
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::launcher::ProbeOutcome;
use openseat_studio_types::names::{PAMD_CONFIG_FILE, PAMD_SOCKET, PRODUCT};
use openseat_studio_types::pamd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const BROKER: &str = "CHK-SIGN-03";
const SERVICE: &str = "CHK-SIGN-04";
const UNIT: &str = "openseat-studio-pamd.service";
/// What of the unit keeps the broker off the network.
const NETWORK: [&str; 3] = ["PrivateNetwork", "IPAddressDeny", "RestrictAddressFamilies"];

/// Where this host has the parts of the broker.
pub(super) struct Pam {
    pub broker: Broker,
    pub socket: PathBuf,
    pub policy: PathBuf,
    pub service: PathBuf,
    /// Who owns the service file: root.
    pub owner: u32,
    /// What systemd says of the unit, as `systemctl show` prints it.
    pub unit: fn() -> BoxFuture<'static, Option<String>>,
}

impl Pam {
    pub fn of_this_host(config: &Config) -> Self {
        Self {
            broker: Broker::of_this_host(config),
            socket: PAMD_SOCKET.into(),
            policy: PAMD_CONFIG_FILE.into(),
            service: Path::new("/etc/pam.d").join(PRODUCT),
            owner: 0,
            unit: || Box::pin(shown()),
        }
    }

    /// The policy file, or what is wrong with it.
    fn policy(&self) -> Result<pamd::Config, Error> {
        let text = std::fs::read_to_string(&self.policy).map_err(|e| {
            Error::new(
                ErrorCode::ConfigBadValue,
                format!("{} cannot be read: {e}.", self.policy.display()),
            )
        })?;
        pamd::Config::parse(&text)
    }
}

async fn shown() -> Option<String> {
    let mut command = tokio::process::Command::new("systemctl");
    command.args(["show", UNIT, "--property=DropInPaths"]);
    for name in NETWORK {
        command.arg(format!("--property={name}"));
    }
    let run = command.kill_on_drop(true).output();
    let output = tokio::time::timeout(Duration::from_secs(5), run).await;
    let output = output.ok()?.ok()?;
    let text = output.status.success().then_some(output.stdout)?;
    String::from_utf8(text).ok()
}

fn is_listed(config: &Config) -> bool {
    config.auth.lists(SignInMethod::Pam)
}

/// Whether a start asks the broker about the accounts of a directory.
fn has_starts(config: &Config) -> bool {
    let on_this_host = |kind| matches!(kind, BackendKind::Systemd | BackendKind::Container);
    config.backends.iter().any(|b| on_this_host(b.kind))
}

/// CHK-SIGN-03.
pub(super) async fn broker(config: &Config, around: &Surroundings) -> Probe {
    if !is_listed(config) && !has_starts(config) {
        return Probe::ok(BROKER, Area::SignIn, "PAM broker: not needed");
    }
    let is_server = around.server.as_ref().is_some_and(|s| s.uid == around.uid);
    if !is_server && around.uid != 0 {
        return Probe::not_run(
            BROKER,
            Area::SignIn,
            format!("PAM broker: it answers root and the account {PRODUCT} and nobody else"),
            format!("run check as root or as the account {PRODUCT}"),
        );
    }
    let pam = &around.pam;
    let answer = pam.broker.ping().await;
    // On a host without it nothing is said of its file.
    if answer.is_ok() || is_listed(config) || pam.policy.exists() {
        match pam.policy() {
            Ok(policy) if policy.deadline.std() >= config.auth.broker_timeout.std() => {
                return Probe::problem(
                    BROKER,
                    Area::SignIn,
                    format!(
                        "PAM broker: its deadline {} is not below auth.pam.broker_timeout {} ({})",
                        policy.deadline,
                        config.auth.broker_timeout,
                        ErrorCode::ConfigBadValue
                    ),
                    format!(
                        "lower deadline in {}, or raise auth.pam.broker_timeout",
                        pam.policy.display()
                    ),
                );
            }
            Ok(_) => {}
            Err(error) => {
                return Probe::problem(
                    BROKER,
                    Area::SignIn,
                    format!("PAM broker: {}", with_code(&error)),
                    format!("correct {} and restart {UNIT}", pam.policy.display()),
                );
            }
        }
    }
    let mut warnings = peer(around).await;
    let mut probe = match answer {
        Ok(()) => {
            let policy = pam.policy().unwrap_or_default();
            warnings.extend(network(&(pam.unit)().await));
            Probe::ok(
                BROKER,
                Area::SignIn,
                format!(
                    "PAM broker: answers, uid range {} to {}",
                    policy.min_uid, policy.max_uid
                ),
            )
        }
        Err(_) => {
            let line = format!(
                "PAM broker: does not answer on {} ({})",
                pam.socket.display(),
                ErrorCode::AuthBrokerUnavailable
            );
            if is_listed(config) {
                Probe::problem(
                    BROKER,
                    Area::SignIn,
                    line,
                    "start openseat-studio-pamd.socket, and see why with `journalctl -u openseat-studio-pamd`",
                )
            } else {
                Probe::warning(BROKER, Area::SignIn, line).and(
                    "PAM broker: accounts of a directory cannot start a session until it answers; those in /etc/passwd can",
                )
            }
        }
    };
    if !warnings.is_empty() && probe.outcome == ProbeOutcome::Ok {
        probe.outcome = ProbeOutcome::Warning;
    }
    probe.lines.extend(warnings);
    probe
}

/// Whether the account that the broker serves can reach its socket.
async fn peer(around: &Surroundings) -> Vec<String> {
    let pam = &around.pam;
    let (Ok(policy), Ok(socket)) = (pam.policy(), std::fs::metadata(&pam.socket)) else {
        return Vec::new();
    };
    let server = around
        .server
        .as_ref()
        .filter(|s| s.name == policy.peer_user);
    let uid = match server {
        Some(server) => Some(server.uid),
        None => match around.lookup.lookup(policy.peer_user.clone()).await {
            Ok(found) => match found.answer {
                LookupAnswer::Found(account) => Some(account.uid),
                _ => None,
            },
            Err(_) => None,
        },
    };
    if uid == Some(socket.uid()) {
        return Vec::new();
    }
    vec![format!(
        "PAM broker: peer_user {} is not the owner of {}, so the broker serves an account that cannot reach it",
        policy.peer_user,
        pam.socket.display()
    )]
}

/// What opens the network of the broker, by what systemd says of the unit.
fn network(shown: &Option<String>) -> Option<String> {
    let Some(shown) = shown else {
        return Some("PAM broker: systemd did not say whether it is kept off the network".into());
    };
    let value = |name: &str| {
        let mut lines = shown.lines().filter_map(|l| l.split_once('='));
        lines.find(|(key, _)| *key == name).map_or("", |(_, v)| v)
    };
    let denied: Vec<_> = value(NETWORK[1]).split(' ').collect();
    let everybody = ["0.0.0.0/0", "::/0"];
    let closed = [
        value(NETWORK[0]) == "yes",
        everybody.iter().all(|net| denied.contains(net)),
        value(NETWORK[2]) == "AF_UNIX",
    ];
    let open: Vec<_> = (NETWORK.iter().zip(closed))
        .filter_map(|(name, closed)| (!closed).then_some(*name))
        .collect();
    if open.is_empty() {
        return None;
    }
    // A file of the operator that says something of it is the one.
    let files: Vec<_> = value("DropInPaths")
        .split(' ')
        .filter(|file| {
            let text = std::fs::read_to_string(file).unwrap_or_default();
            text.lines()
                .any(|line| open.iter().any(|n| line.trim_start().starts_with(n)))
        })
        .collect();
    let by = if files.is_empty() {
        format!("the unit {UNIT}")
    } else {
        files.join(" and ")
    };
    Some(format!(
        "PAM broker: {by} opens its network ({}), which only a PAM module that asks a server itself needs",
        open.join(", ")
    ))
}

/// CHK-SIGN-04.
pub(super) fn service_file(config: &Config, around: &Surroundings) -> Probe {
    if !is_listed(config) {
        return Probe::ok(SERVICE, Area::SignIn, "PAM service file: not configured");
    }
    let file = &around.pam.service;
    let shown = format!("PAM service file: {}", file.display());
    let problem = |what: &str, fix: &str| {
        Probe::problem(SERVICE, Area::SignIn, format!("{shown} {what}"), fix)
    };
    let text = match (std::fs::metadata(file), std::fs::read_to_string(file)) {
        (Ok(about), Ok(_)) if about.uid() != around.pam.owner || about.mode() & 0o022 != 0 => {
            return problem(
                "can be changed by others than root, so the broker does not use it",
                "give it the owner root and the mode 0644",
            );
        }
        (_, Ok(text)) => text,
        (_, Err(error)) => {
            return problem(
                &format!("cannot be read: {error}"),
                "install the file of the package again",
            );
        }
    };
    let (mut shared, mut locks) = (Vec::new(), false);
    for line in text.lines().map(str::trim_start) {
        let mut words = line.split_ascii_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some(first), _, _) if first.starts_with('#') => {}
            (Some("@include"), Some(name), _)
            | (Some(_), Some("include" | "substack"), Some(name)) => shared.push(name),
            _ => {}
        }
        locks |= !line.starts_with('#') && line.contains("pam_faillock");
    }
    let mut warnings = Vec::new();
    if !shared.is_empty() {
        warnings.push(format!(
            "{shown} includes the stack of another service ({}), whose changes and lock-outs then hold for the sign-in page",
            shared.join(", ")
        ));
    }
    if locks {
        warnings.push(format!(
            "{shown} uses pam_faillock, so everybody who reaches the sign-in page can lock the account of another person"
        ));
    }
    if warnings.is_empty() {
        return Probe::ok(SERVICE, Area::SignIn, format!("{shown} ok"));
    }
    let mut probe = Probe::warning(SERVICE, Area::SignIn, "");
    probe.lines = warnings;
    probe
}

/// The uids that the Studio gives out and those that sign in through PAM have
/// to be different (CHK-SIGN-10). A policy that cannot be read is the matter
/// of CHK-SIGN-03.
pub(super) fn overlap(config: &Config, around: &Surroundings) -> Option<Probe> {
    let policy = around.pam.policy().ok().filter(|_| is_listed(config))?;
    let identity = &config.identity;
    let apart =
        policy.max_uid < identity.allocated_uid_min || policy.min_uid > identity.allocated_uid_max;
    (!apart).then(|| {
        Probe::problem(
            "CHK-SIGN-10",
            Area::SignIn,
            format!(
                "identity names: the allocated uids {} to {} overlap {} to {} of the PAM broker ({})",
                identity.allocated_uid_min,
                identity.allocated_uid_max,
                policy.min_uid,
                policy.max_uid,
                ErrorCode::ConfigBadValue
            ),
            format!(
                "give identity.allocated_uid_min and identity.allocated_uid_max a range outside that of {}",
                around.pam.policy.display()
            ),
        )
    })
}
