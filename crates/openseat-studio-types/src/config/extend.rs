//! `[policy]` and `[hooks]` (POLC-04, HOOK-06): what the operator adds to the
//! decisions and to the sessions of the Studio.

use super::reader::Document;
use super::{backend_names, is_known_type, profile_names};
use crate::error::ErrorCode;
use crate::hooks::{HOOKS_VERSION, Hook, HookPoint, Hooks, OnFailure};
use crate::names;
use crate::policy::{Effect, Fact, Policy, Rule};
use crate::secret::holds_agent_secret;
use crate::session_type::Cwd;
use std::collections::{BTreeMap, HashSet};

/// The policy, or `None` where the file has none. A version that this build
/// does not know is kept: it denies every launch.
pub(super) fn policy(d: &mut Document<'_>) -> Option<Policy> {
    let version = d.opt_number("policy.policy_version");
    let count = d.count("policy.rules");
    if count > 0 && !d.is_set("policy.policy_version") {
        d.wrong(
            "policy.policy_version",
            "is missing: rules need the version that they are written for",
        );
    }
    let mut seen = HashSet::new();
    let mut rules = Vec::new();
    for n in 1..=count {
        let entry = format!("policy.rules[{n}]");
        let at = |key: &str| format!("{entry}.{key}");
        for key in ["id", "effect", "reason"] {
            if !d.is_set(&at(key)) {
                d.wrong(&at(key), "is missing");
            }
        }
        let id = d.text(&at("id"));
        if !id.is_empty() && !seen.insert(id.clone()) {
            d.wrong(&at("id"), "is the id of another rule too");
        }
        let mut matches = BTreeMap::new();
        for fact in Fact::ALL.iter().copied() {
            let path = at(fact.as_str());
            let Some(values) = d.values(&path) else {
                continue;
            };
            if values.is_empty() {
                d.wrong(&path, "is an empty list, which nothing can match");
            }
            for value in &values {
                if let Some(what) = unusable(d, fact, value) {
                    d.wrong(&path, &format!("has the value \"{value}\", {what}"));
                }
            }
            matches.insert(fact, values);
        }
        rules.push(Rule {
            id,
            effect: Effect::from_word(&d.text(&at("effect"))).unwrap_or(Effect::Forbid),
            reason: d.text(&at("reason")),
            matches,
            stated: d.stated(&entry),
        });
    }
    let version = match version {
        Some(version) => i64::from(version),
        None if rules.is_empty() => return None,
        None => 0,
    };
    Some(Policy::new(version, rules))
}

/// Why no launch can have this value of a fact, where the Studio can tell.
fn unusable(d: &Document<'_>, fact: Fact, value: &str) -> Option<&'static str> {
    if fact.normal(value).is_none() {
        return Some("which this fact cannot have");
    }
    let known = match fact {
        Fact::SessionType => is_known_type(d, value),
        Fact::Backend => backend_names(d).contains(value),
        Fact::Profile => profile_names(d).contains(value),
        _ => true,
    };
    (!known).then_some("which the configuration does not have")
}

pub(super) fn hooks(d: &mut Document<'_>) -> Hooks {
    let version = d.opt_number("hooks.hooks_version");
    let hooks = Hooks {
        version,
        start: point(d, HookPoint::Start),
        stop: point(d, HookPoint::Stop),
    };
    if !hooks.is_empty() && !d.is_set("hooks.hooks_version") {
        d.wrong(
            "hooks.hooks_version",
            "is missing: hooks need the version that they are written for",
        );
    }
    if version.is_some_and(|v| v != HOOKS_VERSION) {
        d.refuse(
            ErrorCode::ExtensionVersionUnsupported,
            "hooks.hooks_version",
            &format!("is not a version that this Studio reads, which is {HOOKS_VERSION}"),
        );
    }
    hooks
}

fn point(d: &mut Document<'_>, point: HookPoint) -> Vec<Hook> {
    let table = format!("hooks.{point}");
    let mut out = Vec::new();
    for n in 1..=d.count(&table) {
        let entry = format!("{table}[{n}]");
        let at = |key: &str| format!("{entry}.{key}");
        for key in ["command", "cwd"] {
            if !d.is_set(&at(key)) {
                d.wrong(&at(key), "is missing");
            }
        }
        let command = d.texts(&at("command"));
        if d.values(&at("command")).is_some_and(|c| c.is_empty()) {
            d.wrong(&at("command"), "has to be a list with a program");
        }
        if command.iter().any(|w| w.contains('\0')) {
            d.wrong(&at("command"), "holds a zero character");
        }
        if command.iter().any(|w| holds_agent_secret(w)) {
            d.wrong(&at("command"), "holds a secret of the Studio");
        }
        let env = d.variables(&at("env"));
        for (name, value) in &env {
            // The value may be the secret of somebody, so it is not repeated.
            let what = if !names::is_variable(name) {
                "which is no name of a variable"
            } else if names::is_own_variable(name) {
                "which belongs to the Studio"
            } else if holds_agent_secret(value) {
                "whose value is a secret of the Studio"
            } else if value.contains('\0') {
                "whose value holds a zero character"
            } else {
                continue;
            };
            d.wrong(&at("env"), &format!("has the variable {name:?}, {what}"));
        }
        let usual = match point {
            HookPoint::Start => OnFailure::Fail,
            HookPoint::Stop => OnFailure::Warn,
        };
        out.push(Hook {
            command,
            env,
            cwd: if d.text(&at("cwd")) == "workspace" {
                Cwd::Workspace
            } else {
                Cwd::Home
            },
            timeout: d.span(&at("timeout")),
            on_failure: OnFailure::from_word(&d.text(&at("on_failure"))).unwrap_or(usual),
        });
    }
    out
}
