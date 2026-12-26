//! What the backend provides on this host now, from the facts that the
//! helper reads and from what the canary showed (HOST-02, HOST-03).

use crate::*;
use openseat_studio_types::helper::{Attempt, Evidence, EvidenceEntry, HostFacts, fact};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units;
use serde_json::Value;
use std::collections::BTreeMap;

/// The answer about the protections, and which limits the host can hold.
pub struct Judged {
    pub capabilities: Capabilities,
    controllers: Vec<String>,
}

/// The limits of a profile and the controller that holds each.
const LIMITS: [(&str, &str); 3] = [("cpu", "cpu"), ("memory", "memory"), ("processes", "pids")];

/// What a backend of a kind says about itself where nothing was tried.
struct Words {
    identity: &'static str,
    survives: &'static str,
    network: &'static str,
}

const UNITS: Words = Words {
    identity: "systemd runs the unit as the account that the helper resolved",
    survives: "the unit depends on no unit of the Studio",
    network: "a unit has a network namespace of its own where all outbound network is denied",
};

const CONTAINERS: Words = Words {
    identity: "rootless Podman runs as the account of the person, and keeps its uid and gid inside",
    survives: "the container is in a unit of its own, which depends on no unit of the Studio",
    network: "a container has no network where all outbound network is denied",
};

/// A host without a supported systemd has no backend at all, and one without
/// Podman none with containers.
pub fn judge(
    backend: &str,
    kind: BackendKind,
    facts: &HostFacts,
    evidence: Option<&Evidence>,
    max_age: Option<units::Duration>,
    now: Timestamp,
) -> Result<Judged> {
    let version = text(facts, fact::SYSTEMD_VERSION).unwrap_or("of an unknown version");
    let unified = facts.facts.get(fact::CGROUP_VERSION) == Some(&2.into());
    if !fact::is_supported_systemd(version) || !unified {
        return Err(Error::new(
            ErrorCode::LauncherUnavailable,
            format!(
                "The backend {backend} needs systemd 255.4 or later with the unified control \
                 groups. This host has systemd {version}."
            ),
        )
        .with("backend", backend));
    }
    let words = match kind {
        BackendKind::Container => {
            podman(backend, facts)?;
            CONTAINERS
        }
        _ => UNITS,
    };
    let controllers: Vec<String> = facts
        .facts
        .get(fact::CONTROLLERS)
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let shown = |attempt: Attempt| {
        evidence
            .filter(|e| e.backend == backend && e.kind == kind)?
            .entries
            .iter()
            .find(|e| e.attempt == attempt)
            .filter(|e| counts(e, kind, facts, max_age, now))
    };
    let attempts = Attempt::ALL.into_iter();
    let protections: BTreeMap<Protection, ProtectionState> = attempts
        .map(|attempt| {
            let protection = attempt.protection();
            let state = match protection {
                Protection::DistinctIdentity => derived(shown(attempt), words.identity),
                Protection::SurvivesStudioRestart => derived(shown(attempt), words.survives),
                Protection::NetworkPolicy => network(shown(attempt), words.network),
                Protection::ResourceLimits => limits(shown(attempt), &controllers),
                _ => tested(shown(attempt)),
            };
            (protection, state)
        })
        .collect();
    let capabilities = Capabilities {
        kind,
        protections,
        logs_follow: true,
        events: false,
        // A container has a loopback of its own.
        session_network: kind == BackendKind::Container,
    };
    Ok(Judged {
        capabilities,
        controllers,
    })
}

/// The version of Podman below which nothing was tried.
const PODMAN: [u32; 3] = [4, 9, 3];

fn podman(backend: &str, facts: &HostFacts) -> Result<()> {
    let version = text(facts, fact::PODMAN_VERSION);
    let numbers: Vec<u32> = version
        .unwrap_or_default()
        .split(|c: char| !c.is_ascii_digit())
        .map_while(|n| n.parse().ok())
        .take(3)
        .collect();
    if numbers.as_slice() >= PODMAN.as_slice() {
        return Ok(());
    }
    let found = version.map_or_else(
        || "This host has no package podman.".to_owned(),
        |v| format!("This host has {v}."),
    );
    Err(Error::new(
        ErrorCode::LauncherUnavailable,
        format!("The backend {backend} needs Podman 4.9.3 or later. {found}"),
    )
    .with("backend", backend))
}

impl Judged {
    /// Refuses what this launch needs and the host does not provide. Limits
    /// and the network are judged by what the launch asks of them.
    pub fn admit(&self, backend: &str, request: &LaunchRequest) -> Result<Validation> {
        let needs = request.needs(backend)?;
        let mut judged = needs.clone();
        let limits = &self.capabilities.protections[&Protection::ResourceLimits];
        if limits.established == Established::Partial
            && self.lacking(request).is_empty()
            && !request
                .requirements
                .iter()
                .any(|r| r == Protection::ResourceLimits.as_str())
        {
            judged.retain(|p| *p != Protection::ResourceLimits);
        }
        self.capabilities.admit(backend, &judged)?;
        if request.network == NetworkRule::AllowList {
            return Err(protection_missing(
                backend,
                Protection::NetworkPolicy.as_str(),
            ));
        }
        Ok(Validation {
            needs,
            notes: Vec::new(),
        })
    }

    /// The limits that the profile sets and the host does not hold.
    fn lacking(&self, request: &LaunchRequest) -> Vec<&'static str> {
        let p = &request.profile;
        let set = [p.cpu.is_some(), p.memory.is_some(), p.processes.is_some()];
        let lacking = LIMITS
            .iter()
            .zip(set)
            .filter(|((_, c), set)| *set && !self.controllers.iter().any(|have| have == c));
        lacking.map(|((name, _), _)| *name).collect()
    }
}

fn text<'a>(facts: &'a HostFacts, name: &str) -> Option<&'a str> {
    facts.facts.get(name).and_then(Value::as_str)
}

/// Evidence counts on the host on which it was made, and as long as the
/// operator lets it.
fn counts(
    entry: &EvidenceEntry,
    kind: BackendKind,
    facts: &HostFacts,
    max_age: Option<units::Duration>,
    now: Timestamp,
) -> bool {
    let same = fact::judged(kind).iter().all(|name| {
        let now = facts.facts.get(*name).unwrap_or(&Value::Null);
        entry.facts.get(*name).unwrap_or(&Value::Null) == now
    });
    // One from the future was written before the clock was set back.
    let young = max_age.is_none_or(|age| now.since(entry.at) <= age.std());
    same && young && entry.at <= now
}

fn state(established: Established, evidence: String, detail: &str) -> ProtectionState {
    ProtectionState {
        established,
        evidence,
        detail: detail.to_owned(),
    }
}

/// A protection that only an attempt can show.
fn tested(entry: Option<&EvidenceEntry>) -> ProtectionState {
    match entry {
        None => ProtectionState::not_shown("run `openseat-studio check --probe-external`"),
        Some(e) if e.passed => state(
            Established::Tested,
            format!("the canary at {}: {}", e.at, e.detail),
            "",
        ),
        Some(e) => state(
            Established::Missing,
            String::new(),
            &format!("the attempt of the canary at {} failed: {}", e.at, e.detail),
        ),
    }
}

/// A protection that follows from the facts, unless an attempt says no.
fn derived(entry: Option<&EvidenceEntry>, why: &str) -> ProtectionState {
    match entry {
        None => state(Established::Derived, why.to_owned(), ""),
        entry => tested(entry),
    }
}

fn network(entry: Option<&EvidenceEntry>, why: &str) -> ProtectionState {
    const DETAIL: &str = "a launch without any outbound network only; an allow-list is missing";
    match entry {
        Some(e) if !e.passed => tested(entry),
        // No attempt raises the state of this protection.
        _ => state(Established::Derived, why.to_owned(), DETAIL),
    }
}

fn limits(entry: Option<&EvidenceEntry>, controllers: &[String]) -> ProtectionState {
    let off: Vec<&str> = LIMITS
        .iter()
        .filter(|(_, c)| !controllers.iter().any(|have| have == c))
        .map(|(name, _)| *name)
        .collect();
    if off.is_empty() {
        return tested(entry);
    }
    let established = if off.len() == LIMITS.len() {
        Established::Missing
    } else {
        Established::Partial
    };
    let detail = format!("the host does not enforce a limit of: {}", off.join(", "));
    state(established, String::new(), &detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: Timestamp = Timestamp::from_millis(1_000_000);

    fn host(changes: Value) -> HostFacts {
        let mut facts = json!({
            fact::SYSTEMD_VERSION: "255.4-1ubuntu8", fact::CGROUP_VERSION: 2,
            fact::BRANCH: "no_pam_session", fact::CONTROLLERS: ["cpu", "memory", "pids"],
            fact::AGENT_VERSION: null, fact::AGENT_FILE: "1-2-3",
        });
        for (name, value) in changes.as_object().unwrap() {
            facts[name] = value.clone();
        }
        HostFacts {
            facts: serde_json::from_value(facts).unwrap(),
        }
    }

    fn evidence(facts: &HostFacts, passed: bool) -> Evidence {
        let entries = Attempt::ALL.map(|attempt| EvidenceEntry {
            protection: attempt.protection(),
            attempt,
            passed,
            detail: "seen".into(),
            at: Timestamp::from_millis(400_000),
            facts: facts.facts.clone(),
        });
        Evidence {
            backend: "host".into(),
            kind: BackendKind::Systemd,
            entries: entries.into(),
        }
    }

    fn states(judged: &Judged) -> Vec<Established> {
        judged.capabilities.check().unwrap();
        let states = judged.capabilities.protections.values();
        states.map(|p| p.established).collect()
    }

    use Established::{Derived, Missing, Partial, Tested};

    /// AT-LNCH-07-6: without the canary nothing is claimed that only the
    /// canary shows.
    #[test]
    fn without_evidence_only_the_facts_speak() {
        let judged = judge(
            "host",
            BackendKind::Systemd,
            &host(json!({})),
            None,
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(
            states(&judged),
            [
                Derived, Missing, Missing, Missing, Missing, Missing, Derived, Missing, Derived
            ]
        );
        for (name, p) in &judged.capabilities.protections {
            let shown = p.established != Missing || p.detail.starts_with("not shown");
            assert!(shown, "{name}: {}", p.detail);
        }
    }

    /// AT-LNCH-07-7.
    #[test]
    fn evidence_counts_for_its_backend_and_its_host_and_its_age() {
        let facts = host(json!({}));
        let passed = evidence(&facts, true);
        let of = |facts: &HostFacts, name: &str, age: Option<u64>| {
            let age = age.map(units::Duration::secs);
            states(&judge(name, BackendKind::Systemd, facts, Some(&passed), age, NOW).unwrap())
        };
        let good = [
            Tested, Tested, Tested, Tested, Tested, Tested, Tested, Tested, Derived,
        ];
        assert_eq!(of(&facts, "host", None), good);
        assert_eq!(of(&facts, "host", Some(600)), good);
        let none = of(&facts, "other", None);
        assert_eq!(none[1], Missing);
        assert_eq!(of(&facts, "host", Some(599)), none);
        for change in [
            json!({fact::SYSTEMD_VERSION: "255.4-1ubuntu9"}),
            json!({fact::AGENT_FILE: "1-2-4"}),
            json!({fact::AGENT_VERSION: "0.2"}),
            json!({fact::BRANCH: "pam_session"}),
        ] {
            assert_eq!(of(&host(change.clone()), "host", None), none, "{change}");
        }
    }

    #[test]
    fn a_failed_attempt_is_missing_and_not_unseen() {
        let facts = host(json!({}));
        let failed = evidence(&facts, false);
        let judged = judge(
            "host",
            BackendKind::Systemd,
            &facts,
            Some(&failed),
            None,
            NOW,
        )
        .unwrap();
        for (name, p) in &judged.capabilities.protections {
            assert_eq!(p.established, Missing, "{name}");
            assert!(!p.detail.starts_with("not shown"), "{name}");
        }
    }

    /// AT-LNCH-03-2.
    #[test]
    fn an_old_systemd_and_old_control_groups_make_no_backend() {
        for change in [
            json!({fact::SYSTEMD_VERSION: "252.1"}),
            json!({fact::SYSTEMD_VERSION: null}),
            json!({fact::CGROUP_VERSION: 1}),
        ] {
            let error = judge("host", BackendKind::Systemd, &host(change), None, None, NOW)
                .err()
                .unwrap();
            assert_eq!(error.code, ErrorCode::LauncherUnavailable);
        }
    }

    /// AT-LNCH-07-3, NT-LNCH-04a: a limit that the host does not hold
    /// refuses the profiles that set it, and no others.
    #[test]
    fn nt_lnch_04a_a_limit_is_judged_by_what_the_profile_sets() {
        use openseat_studio_types::units::{Cpu, Size};
        let subject = crate::fake::tests::FakeSubject::new();
        let mut request = crate::conformance::request(&subject, InstallationId::new()).unwrap();
        let facts = host(json!({fact::CONTROLLERS: ["memory", "pids"]}));
        let judged = judge(
            "host",
            BackendKind::Systemd,
            &facts,
            Some(&evidence(&facts, true)),
            None,
            NOW,
        )
        .unwrap();
        let state = &judged.capabilities.protections[&Protection::ResourceLimits];
        assert_eq!(state.established, Partial);
        assert!(state.detail.contains("cpu") && !state.detail.contains("memory"));
        assert!(judged.admit("host", &request).is_ok());
        request.profile.memory = Some(Size::mib(64));
        assert!(judged.admit("host", &request).is_ok());
        request.profile.cpu = Cpu::parse("1");
        let refused = judged.admit("host", &request).unwrap_err();
        assert!(refused.message.contains("resource_limits"));
        request.profile.cpu = None;
        request.requirements = vec!["resource_limits".into()];
        assert!(judged.admit("host", &request).is_err());
    }

    /// AT-LNCH-07-5.
    #[test]
    fn nt_lnch_05a_an_allow_list_is_refused_and_no_network_is_not() {
        let subject = crate::fake::tests::FakeSubject::new();
        let mut request = crate::conformance::request(&subject, InstallationId::new()).unwrap();
        let facts = host(json!({}));
        let judged = judge(
            "host",
            BackendKind::Systemd,
            &facts,
            Some(&evidence(&facts, true)),
            None,
            NOW,
        )
        .unwrap();
        request.network = NetworkRule::DenyAll;
        assert!(judged.admit("host", &request).is_ok());
        request.network = NetworkRule::AllowList;
        let refused = judged.admit("host", &request).unwrap_err();
        assert_eq!(refused.code, ErrorCode::LauncherProtectionMissing);
        assert!(refused.message.contains("network_policy"));
    }

    /// AT-LNCH-07-2, AT-LNCH-04-6: the facts of containers count for them,
    /// and evidence of the other kind does not.
    #[test]
    fn containers_are_judged_by_their_own_facts() {
        const KIND: BackendKind = BackendKind::Container;
        let facts = |changes: Value| {
            let mut all = json!({
                fact::CONTAINER_MODE: "rootless", fact::PODMAN_VERSION: "4.9.3+ds1-1ubuntu0.2",
                fact::SUBID_SOURCE: "files", fact::STORAGE_FILESYSTEM: "ext4",
            });
            for (name, value) in changes.as_object().unwrap() {
                all[name] = value.clone();
            }
            host(all)
        };
        let good = facts(json!({}));
        let units = evidence(&good, true);
        let own = Evidence {
            kind: KIND,
            ..units.clone()
        };
        let of = |facts: &HostFacts, evidence| {
            judge("host", KIND, facts, Some(evidence), None, NOW).unwrap()
        };
        let judged = of(&good, &own);
        assert!(judged.capabilities.session_network);
        assert_eq!(states(&judged).iter().filter(|s| **s == Tested).count(), 8);
        let none = states(&of(&good, &units));
        assert_eq!(none[1], Missing);
        for change in [
            json!({fact::PODMAN_VERSION: "4.9.4"}),
            json!({fact::SUBID_SOURCE: "sss"}),
            json!({fact::STORAGE_FILESYSTEM: "xfs"}),
            json!({fact::CONTAINER_MODE: "other"}),
        ] {
            assert_eq!(states(&of(&facts(change.clone()), &own)), none, "{change}");
        }
        for version in [json!("4.9.2"), json!("4.9"), json!("3.4.4"), json!(null)] {
            let facts = facts(json!({fact::PODMAN_VERSION: version}));
            let error = judge("host", KIND, &facts, Some(&own), None, NOW).err();
            assert_eq!(
                error.unwrap().code,
                ErrorCode::LauncherUnavailable,
                "{version}"
            );
        }
        for version in ["4.9.3", "4.10.0", "5.4.2-1"] {
            let facts = facts(json!({fact::PODMAN_VERSION: version}));
            assert!(
                judge("host", KIND, &facts, None, None, NOW).is_ok(),
                "{version}"
            );
        }
    }
}
