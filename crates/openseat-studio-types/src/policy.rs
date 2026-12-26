//! The launch policy: rules of the operator that decide, after every other
//! check, whether a person may launch what they ask for (POLC-01 to POLC-03).
//!
//! A policy only narrows. Where one stands, a launch needs a `permit` that
//! matches and no `forbid` that does, and what cannot be decided is denied.

use crate::catalogue::ResourceProfile;
use crate::launcher::BackendKind;
use crate::session::words;
use crate::units::{Cpu, Size};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The version of the policy that this build decides by.
pub const POLICY_VERSION: i64 = 1;

words! {
    /// A fact of a launch that a rule can name. There is no other.
    Fact {
        /// The sign-in name.
        User => "user",
        /// The groups of the last sign-in.
        Groups => "groups",
        /// The roles.
        Roles => "roles",
        /// The session type.
        SessionType => "session_type",
        /// `preset` or `repository`.
        EnvironmentKind => "environment_kind",
        /// The preset.
        Preset => "preset",
        /// The repository, for an environment of that kind.
        Repository => "repository",
        /// The backend.
        Backend => "backend",
        /// Its kind.
        BackendKind => "backend_kind",
        /// The resource profile.
        Profile => "profile",
        /// Its processor time. Absent where it is unlimited.
        ProfileCpu => "profile.cpu",
        /// Its memory. Absent where it is unlimited.
        ProfileMemory => "profile.memory",
        /// Its processes. Absent where they are unlimited.
        ProfileProcesses => "profile.processes",
    }
}

words! {
    /// What a rule does where it matches.
    Effect {
        /// Allows, unless a rule forbids.
        Permit => "permit",
        /// Refuses, whatever else allows.
        Forbid => "forbid",
    }
}

words! {
    /// Why a launch was decided as it was.
    ReasonCode {
        /// A rule permits and none forbids.
        Permitted => "policy.permitted",
        /// A rule forbids.
        Forbidden => "policy.forbidden",
        /// No rule permits.
        NoPermit => "policy.no_permit",
        /// The policy could not be applied.
        Error => "policy.error",
    }
}

impl Fact {
    /// The form in which two values are compared, so that `1GiB` is
    /// `1024MiB`. `None` for a text that the fact cannot have.
    #[must_use]
    pub fn normal(self, text: &str) -> Option<String> {
        let known = |words: &[&str]| words.contains(&text).then(|| text.to_owned());
        match self {
            Self::ProfileCpu => Cpu::parse(text).map(|c| c.to_string()),
            Self::ProfileMemory => Size::parse(text).map(|s| s.get().to_string()),
            Self::ProfileProcesses => text.parse::<u32>().ok().map(|n| n.to_string()),
            Self::Roles => known(&["administrator", "user"]),
            Self::EnvironmentKind => known(&["preset", "repository"]),
            Self::BackendKind => BackendKind::from_word(text).map(|k| k.to_string()),
            _ => (!text.is_empty()).then(|| text.to_owned()),
        }
    }
}

/// The facts of one launch. A fact that it does not have is absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts(BTreeMap<Fact, Vec<String>>);

impl Facts {
    /// Adds a fact with one value.
    #[must_use]
    pub fn with(mut self, fact: Fact, value: impl Into<String>) -> Self {
        self.0.insert(fact, vec![value.into()]);
        self
    }

    /// Adds a fact that is a set, which may be empty.
    #[must_use]
    pub fn with_all(mut self, fact: Fact, mut values: Vec<String>) -> Self {
        values.sort();
        values.dedup();
        self.0.insert(fact, values);
        self
    }

    /// Adds the resource profile and the limits that it states.
    #[must_use]
    pub fn with_profile(self, profile: &ResourceProfile) -> Self {
        let mut facts = self.with(Fact::Profile, profile.name.as_str());
        let limits = [
            (Fact::ProfileCpu, profile.cpu.map(|c| c.to_string())),
            (Fact::ProfileMemory, profile.memory.map(|m| m.to_string())),
            (
                Fact::ProfileProcesses,
                profile.processes.map(|n| n.to_string()),
            ),
        ];
        for (fact, value) in limits {
            if let Some(value) = value {
                facts = facts.with(fact, value);
            }
        }
        facts
    }

    /// As an administrator reads them.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let one = |(fact, values): (&Fact, &Vec<String>)| {
            let value = match (fact, values.as_slice()) {
                (Fact::Groups | Fact::Roles, all) => json!(all),
                (Fact::ProfileProcesses, [n]) => json!(n.parse::<u32>().unwrap_or_default()),
                (_, values) => json!(values.first()),
            };
            (fact.to_string(), value)
        };
        Value::Object(self.0.iter().map(one).collect())
    }
}

/// One entry of `[[policy.rules]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Its name.
    pub id: String,
    /// What it does.
    pub effect: Effect,
    /// The text of the operator, for administrators only.
    pub reason: String,
    /// What it asks for, each with at least one value.
    pub matches: BTreeMap<Fact, Vec<String>>,
    /// As it stands in the file.
    pub stated: Value,
}

impl Rule {
    /// Every fact that the rule states has one of its values. An absent fact
    /// has none.
    fn covers(&self, facts: &Facts) -> bool {
        self.matches.iter().all(|(fact, wanted)| {
            let held = facts.0.get(fact).into_iter().flatten();
            let mut held = held.filter_map(|v| fact.normal(v));
            held.any(|have| {
                wanted
                    .iter()
                    .any(|w| fact.normal(w).as_ref() == Some(&have))
            })
        })
    }
}

/// The policy as it was loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// `policy.policy_version`.
    pub version: i64,
    /// The rules, in the order of the file.
    pub rules: Vec<Rule>,
    /// What tells this policy from every other.
    pub digest: String,
}

/// What a policy says about one launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// Why. It says whether the launch may go on.
    pub reason: ReasonCode,
    /// The rules that decided, in the order of the file.
    pub rules: Vec<String>,
    /// The digest of the policy.
    pub digest: String,
}

impl Decision {
    /// Whether the launch may go on.
    #[must_use]
    pub fn permits(&self) -> bool {
        self.reason == ReasonCode::Permitted
    }

    /// `permit` or `deny`.
    #[must_use]
    pub fn effect(&self) -> &'static str {
        if self.permits() { "permit" } else { "deny" }
    }
}

impl Policy {
    /// A policy with the digest of its version and rules.
    #[must_use]
    pub fn new(version: i64, rules: Vec<Rule>) -> Self {
        let stated: Vec<&Value> = rules.iter().map(|r| &r.stated).collect();
        let text = canonical(&json!({ "policy_version": version, "rules": stated }));
        let hash = Sha256::digest(text.as_bytes());
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        Self {
            version,
            rules,
            digest: format!("sha256:{hex}"),
        }
    }

    /// Whether this build knows the version.
    #[must_use]
    pub fn is_supported(&self) -> bool {
        self.version == POLICY_VERSION
    }

    /// Decides a launch. `None` stands for facts that could not be told.
    #[must_use]
    pub fn decide(&self, facts: Option<&Facts>) -> Decision {
        let decided = |reason, rules: Vec<&Rule>| Decision {
            reason,
            rules: rules.iter().map(|r| r.id.clone()).collect(),
            digest: self.digest.clone(),
        };
        let Some(facts) = facts.filter(|_| self.is_supported()) else {
            return decided(ReasonCode::Error, vec![]);
        };
        let matching = |effect| -> Vec<&Rule> {
            let rules = self.rules.iter().filter(|r| r.effect == effect);
            rules.filter(|r| r.covers(facts)).collect()
        };
        let forbids = matching(Effect::Forbid);
        if !forbids.is_empty() {
            return decided(ReasonCode::Forbidden, forbids);
        }
        let permits = matching(Effect::Permit);
        if permits.is_empty() {
            decided(ReasonCode::NoPermit, vec![])
        } else {
            decided(ReasonCode::Permitted, permits)
        }
    }
}

/// JSON with its keys in order and nothing between its tokens. The order of a
/// map of `serde_json` depends on the features of the build.
fn canonical(value: &Value) -> String {
    let object = |map: &Map<String, Value>| {
        let sorted: BTreeMap<&String, &Value> = map.iter().collect();
        let members: Vec<String> = sorted
            .into_iter()
            .map(|(k, v)| format!("{}:{}", json!(k), canonical(v)))
            .collect();
        format!("{{{}}}", members.join(","))
    };
    match value {
        Value::Object(map) => object(map),
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", items.join(","))
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, effect: Effect, matches: &[(Fact, &[&str])]) -> Rule {
        let matches: BTreeMap<_, Vec<String>> = matches
            .iter()
            .map(|(f, v)| (*f, v.iter().map(|t| (*t).to_owned()).collect()))
            .collect();
        Rule {
            id: id.into(),
            effect,
            reason: "because".into(),
            stated: json!({"id": id, "effect": effect, "reason": "because"}),
            matches,
        }
    }

    fn ada() -> Facts {
        Facts::default()
            .with(Fact::User, "ada")
            .with_all(Fact::Groups, vec!["team".into(), "lab".into()])
            .with_all(Fact::Roles, vec!["user".into()])
            .with(Fact::SessionType, "terminal")
            .with(Fact::EnvironmentKind, "preset")
            .with(Fact::Backend, "host")
            .with_profile(&ResourceProfile {
                name: "small".into(),
                memory: Size::parse("1GiB"),
                ..Default::default()
            })
    }

    fn decide(rules: &[Rule]) -> (ReasonCode, Vec<String>) {
        let decision = Policy::new(1, rules.to_vec()).decide(Some(&ada()));
        (decision.reason, decision.rules)
    }

    /// AT-EXTN-04-1: a permit is needed, one forbid is enough, and the order
    /// of the rules decides nothing.
    #[test]
    fn a_forbid_overrides_every_permit_in_any_order() {
        use Effect::{Forbid, Permit};
        let yes = rule("yes", Permit, &[(Fact::Groups, &["team"])]);
        let all = rule("all", Permit, &[]);
        let no = rule("no", Forbid, &[(Fact::SessionType, &["pluto", "terminal"])]);
        let other = rule("other", Forbid, &[(Fact::User, &["bob"])]);
        assert_eq!(decide(&[]), (ReasonCode::NoPermit, vec![]));
        assert_eq!(
            decide(std::slice::from_ref(&other)),
            (ReasonCode::NoPermit, vec![])
        );
        assert_eq!(
            decide(&[yes.clone(), other, all.clone()]),
            (ReasonCode::Permitted, vec!["yes".into(), "all".into()])
        );
        for rules in [[yes.clone(), no.clone(), all.clone()], [no, all, yes]] {
            assert_eq!(decide(&rules), (ReasonCode::Forbidden, vec!["no".into()]));
        }
    }

    /// Every field of a rule has to match, a set by one member, and a field
    /// over an absent fact matches nothing.
    #[test]
    fn a_rule_matches_with_all_that_it_states() {
        let matches = |m: &[(Fact, &[&str])]| {
            decide(&[rule("r", Effect::Permit, m)]).0 == ReasonCode::Permitted
        };
        assert!(matches(&[
            (Fact::Groups, &["none", "lab"]),
            (Fact::Backend, &["host"])
        ]));
        assert!(!matches(&[
            (Fact::Groups, &["lab"]),
            (Fact::Backend, &["other"])
        ]));
        assert!(matches(&[(Fact::ProfileMemory, &["1024MiB"])]));
        assert!(!matches(&[(Fact::ProfileCpu, &["1"])]));
        assert!(!matches(&[(Fact::Repository, &["x"])]));
        assert!(!matches(&[(Fact::User, &["ad*"])]) && !matches(&[(Fact::User, &["Ada"])]));
        assert!(!matches(&[(Fact::User, &["team"])]));
    }

    /// AT-EXTN-04-3: what cannot be decided is denied.
    #[test]
    fn an_error_denies() {
        let all = rule("all", Effect::Permit, &[]);
        let unknown = Policy::new(2, vec![all.clone()]).decide(Some(&ada()));
        let unread = Policy::new(1, vec![all]).decide(None);
        for decision in [unknown, unread] {
            assert_eq!(decision.reason, ReasonCode::Error);
            assert!(!decision.permits() && decision.rules.is_empty());
            assert_eq!(decision.effect(), "deny");
        }
    }

    #[test]
    fn the_digest_is_of_the_whole_policy() {
        // sha256 of {"policy_version":1,"rules":[]}
        assert_eq!(
            Policy::new(1, vec![]).digest,
            "sha256:1ca3e896a8ad6b8a79f64fb5e721b7b8b7aa060e1083e4fe06557c26e36efc2d"
        );
        let a = rule("a", Effect::Permit, &[]);
        let b = rule("b", Effect::Permit, &[]);
        let one = Policy::new(1, vec![a.clone(), b.clone()]).digest;
        assert_ne!(one, Policy::new(1, vec![b, a]).digest);
        assert_eq!(
            canonical(&json!({"b": [1, "x y"], "a": {"d": null, "c": "\u{e9}\""}})),
            "{\"a\":{\"c\":\"\u{e9}\\\"\",\"d\":null},\"b\":[1,\"x y\"]}"
        );
    }

    #[test]
    fn the_facts_are_shown_without_what_is_absent() {
        let facts = ada().to_json();
        assert_eq!(facts["groups"], json!(["lab", "team"]));
        assert_eq!(facts["profile.memory"], "1GiB");
        assert!(facts.get("profile.cpu").is_none() && facts.get("repository").is_none());
    }
}
