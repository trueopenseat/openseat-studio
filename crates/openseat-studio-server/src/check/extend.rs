//! What the operator adds: session types, scripts, the launch policy and the
//! hooks (CHK-XTND-01 to CHK-XTND-06). No script is run here.

use super::Surroundings;
use super::report::{Area, Probe, with_code};
use crate::catalogue::operator::{Own, Script};
use crate::script::MAX_SOURCE;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::hooks::{HookPoint, OnFailure};
use openseat_studio_types::policy::{Effect, POLICY_VERSION};
use openseat_studio_types::session_type::DEFINITION_VERSION;
use openseat_studio_types::time::Timestamp;
use std::collections::BTreeMap;
use std::time::Duration;

/// After this an operator's word about a licence is old (DL-226).
const ATTESTED: Duration = Duration::from_secs(24 * 60 * 60);

pub(super) async fn probes(config: &Config, around: &Surroundings, probes: &mut Vec<Probe>) {
    let now = around.clock.now();
    probes.push(definitions(config, around, now));
    probes.push(scripts(config, around));
    probes.push(policy(config));
    probes.push(hooks(config));
    let (external, refused) = external(around).await;
    probes.push(external);
    probes.push(versions(config, around, refused));
}

/// Every program that the operator gave as a backend, with what it means to
/// have it. Each is started for its version. The second value is what is said
/// of the versions that this Studio does not speak.
async fn external(around: &Surroundings) -> (Probe, Vec<String>) {
    const ID: &str = "CHK-XTND-05";
    const AREA: Area = Area::Backends;
    let (mut lines, mut wrong, mut open) = (Vec::new(), Vec::new(), Vec::new());
    let mut versions = Vec::new();
    for (name, launcher) in around.backends.external() {
        let program = launcher.executable().display();
        let trust = "installing it is trusting that code with the rights of the server";
        if let Err(why) = launcher.trusted() {
            wrong.push(format!(
                "external backend {name}: {program} is not started, because {why}"
            ));
            continue;
        }
        match launcher.contract_version().await {
            Ok(version) => lines.push(format!(
                "external backend {name}: {program}, contract_version {version}; {trust}"
            )),
            Err(error) if error.code == ErrorCode::ExtensionVersionUnsupported => {
                versions.push(with_code(&error));
                wrong.push(with_code(&error));
            }
            Err(error) => open.push(format!(
                "external backend {name}: {program}, contract_version not known: {}; {trust}",
                error.message
            )),
        }
    }
    let fix = "give the program and every directory above it to root, writable by nobody else, or install one that speaks this version";
    let probe = if !wrong.is_empty() {
        wrong.extend(open);
        wrong.extend(lines);
        listed(Probe::problem(ID, AREA, "", fix), wrong)
    } else if !open.is_empty() {
        open.extend(lines);
        let fix = "look at what the program writes about itself, and run the command again";
        listed(Probe::not_run(ID, AREA, "", fix), open)
    } else if lines.is_empty() {
        Probe::ok(ID, AREA, "external backends: none configured")
    } else {
        listed(Probe::ok(ID, AREA, ""), lines)
    };
    (probe, versions)
}

/// A probe with a line for each thing, of which the first is the summary.
fn told(mut probe: Probe, lines: Vec<String>) -> Probe {
    probe.lines.extend(lines);
    probe
}

fn listed(mut probe: Probe, lines: Vec<String>) -> Probe {
    probe.lines = lines;
    probe
}

fn definitions(config: &Config, around: &Surroundings, now: Timestamp) -> Probe {
    const ID: &str = "CHK-XTND-01";
    const AREA: Area = Area::SessionTypes;
    let found = around.catalogue.found();
    let mut wrong: Vec<String> = found.untrusted.iter().map(with_code).collect();
    let mut notes = Vec::new();
    let mut good = 0;
    for (name, own) in &found.types {
        let enabled = around.catalogue.is_enabled(name);
        let definition = match &own.definition {
            Ok(definition) => definition,
            Err(errors) => {
                // Why the directory is not read stands there once.
                if found.untrusted.is_none() {
                    wrong.extend(errors.iter().map(with_code));
                }
                if enabled {
                    wrong.push(format!(
                        "session type {name} is enabled and cannot start, because its definition was refused"
                    ));
                }
                continue;
            }
        };
        good += 1;
        if let Some(claim) = &definition.attested {
            let checked = Timestamp::parse(&format!("{}T00:00:00.000Z", claim.checked_date));
            if checked.is_ok_and(|at| now.since(at) > ATTESTED) {
                notes.push(format!(
                    "session type {name}: its licence {} was last checked by the operator on {}",
                    claim.spdx, claim.checked_date
                ));
            }
        }
        if enabled && definition.listener.partial {
            notes.push(format!(
                "session type {name}: private_listener is partial, because the product asks nobody who they are; it starts only where a session has a network of its own"
            ));
        }
    }
    if !wrong.is_empty() {
        let dir = config.definitions_dir.display();
        let fix = format!(
            "have {dir}, its files and all above it belong to root and writable by nobody else, correct the named definition, or take the type out of session_types.enabled"
        );
        return listed(Probe::problem(ID, AREA, "", fix), wrong);
    }
    let line = match good {
        0 => "operator session types: none".to_owned(),
        n => format!("operator session types: {n} definitions valid"),
    };
    if notes.is_empty() {
        Probe::ok(ID, AREA, line)
    } else {
        told(Probe::warning(ID, AREA, line), notes)
    }
}

fn scripts(config: &Config, around: &Surroundings) -> Probe {
    const ID: &str = "CHK-XTND-02";
    const AREA: Area = Area::SessionTypes;
    let found = around.catalogue.found();
    let scripted: Vec<(&String, &Own)> = found
        .types
        .iter()
        .filter(|(_, own)| own.script.is_some())
        .collect();
    let mut wrong: Vec<String> = found
        .alone
        .iter()
        .map(|file| format!("{file} has no definition beside it and is not read"))
        .collect();
    for (name, own) in &scripted {
        if own.script == Some(Script::TooLong) {
            wrong.push(format!(
                "the script of the session type {name} is over {MAX_SOURCE} bytes ({})",
                ErrorCode::ScriptLimitExceeded
            ));
        }
    }
    if !wrong.is_empty() {
        let fix = "shorten or remove the named script, or put its definition beside it";
        return listed(Probe::problem(ID, AREA, "", fix), wrong);
    }
    let n = scripted.len();
    if config.scripts_enabled {
        let line =
            format!("scripted definitions: scripts enabled, {n} sidecars within the source bound");
        let note = "session_types.scripts_enabled is true: each start of a type with a script runs it on this server, in a process with limits of its own";
        return Probe::warning(ID, AREA, line).and(note);
    }
    let line = format!(
        "scripted definitions: scripts disabled, TOML-only definitions, {n} sidecars not evaluated"
    );
    if scripted.is_empty() {
        return Probe::ok(ID, AREA, line);
    }
    let lines = scripted
        .iter()
        .map(|(name, _)| {
            format!("session type {name}: not available, because it has a script and scripts are disabled")
        })
        .collect();
    told(Probe::warning(ID, AREA, line), lines)
}

fn policy(config: &Config) -> Probe {
    const ID: &str = "CHK-XTND-03";
    let Some(policy) = &config.policy else {
        let line = "launch policy: none, today's behaviour exactly";
        return Probe::ok(ID, Area::Operations, line);
    };
    if !policy.is_supported() {
        let error = unsupported("policy.policy_version", policy.version);
        let fix = format!(
            "write the policy for the version {POLICY_VERSION}; until then it denies every launch"
        );
        return Probe::refused(ID, Area::Operations, &error, fix);
    }
    let line = format!(
        "launch policy: {} rules, digest {}",
        policy.rules.len(),
        policy.digest
    );
    if policy.rules.iter().any(|r| r.effect == Effect::Permit) {
        return Probe::ok(ID, Area::Operations, line);
    }
    Probe::warning(ID, Area::Operations, line)
        .and("launch policy: no rule permits anything, so every launch is denied")
}

fn hooks(config: &Config) -> Probe {
    const ID: &str = "CHK-XTND-04";
    let hooks = &config.hooks;
    if hooks.is_empty() {
        return Probe::ok(ID, Area::Operations, "hooks: none configured");
    }
    let line = format!(
        "hooks: {} start, {} stop",
        hooks.start.len(),
        hooks.stop.len()
    );
    let failing: Vec<String> = hooks
        .start
        .iter()
        .enumerate()
        .filter(|(_, hook)| hook.on_failure == OnFailure::Fail)
        .map(|(n, hook)| {
            format!(
                "hook {}: on_failure is fail, so no session starts while it fails",
                hook.identity(HookPoint::Start, n)
            )
        })
        .collect();
    if failing.is_empty() {
        Probe::ok(ID, Area::Operations, line)
    } else {
        told(Probe::warning(ID, Area::Operations, line), failing)
    }
}

fn unsupported(contract: &str, version: i64) -> Error {
    Error::new(
        ErrorCode::ExtensionVersionUnsupported,
        format!("{contract} {version} is not a version that this Studio reads."),
    )
}

/// Every version in use (EXTN-06). One from before the current one is a
/// warning, and that is all the difference.
fn versions(config: &Config, around: &Surroundings, refused: Vec<String>) -> Probe {
    const ID: &str = "CHK-XTND-06";
    const FIX: &str = "bring the named file or section to a version that this Studio reads";
    let (mut wrong, mut notes) = (refused, Vec::new());
    for (name, own) in &around.catalogue.found().types {
        match &own.definition {
            Ok(d) if d.definition_version < DEFINITION_VERSION => notes.push(format!(
                "session type {name}: definition_version {} is the previous version, {DEFINITION_VERSION} is the current one",
                d.definition_version
            )),
            Ok(_) => {}
            Err(errors) => wrong.extend(
                errors
                    .iter()
                    .filter(|e| e.code == ErrorCode::ExtensionVersionUnsupported)
                    .map(with_code),
            ),
        }
    }
    if let Some(policy) = config.policy.as_ref().filter(|p| !p.is_supported()) {
        wrong.push(with_code(&unsupported(
            "policy.policy_version",
            policy.version,
        )));
    }
    if !wrong.is_empty() {
        return listed(Probe::problem(ID, Area::Operations, "", FIX), wrong);
    }
    let line = "extension contract versions: all in the current-and-previous window";
    if notes.is_empty() {
        Probe::ok(ID, Area::Operations, line)
    } else {
        told(Probe::warning(ID, Area::Operations, line), notes)
    }
}

/// The probes that problems of the file belong to.
pub(super) fn problems(errors: &[Error]) -> Vec<Probe> {
    let mut found: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for error in errors {
        let key = error.detail.get("key").and_then(|key| key.as_str());
        let id = match key {
            Some(key) if key.starts_with("policy.") => "CHK-XTND-03",
            Some(key) if key.starts_with("hooks.") => "CHK-XTND-04",
            _ => continue,
        };
        found.entry(id).or_default().push(with_code(error));
        if error.code == ErrorCode::ExtensionVersionUnsupported {
            found
                .entry("CHK-XTND-06")
                .or_default()
                .push(with_code(error));
        }
    }
    let probe = |(id, lines): (&str, Vec<String>)| {
        let fix = "correct the key at that line";
        listed(Probe::problem(id, Area::Operations, "", fix), lines)
    };
    found.into_iter().map(probe).collect()
}
