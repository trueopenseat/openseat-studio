//! The test that shows whether a cluster enforces its network policies: what
//! the two canary pods write, what is kept of it, and how long it counts
//! (KINS-04).

use super::network::METADATA_PROBES;
use crate::error::{Error, ErrorCode, Result};
use crate::session::words;
use crate::time::Timestamp;
use crate::units::Duration;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

words! {
    /// The two families of addresses.
    Family {
        /// IPv4.
        V4 => "ipv4",
        /// IPv6.
        V6 => "ipv6",
    }
}

impl Family {
    /// The family of an address.
    #[must_use]
    pub const fn of(address: IpAddr) -> Self {
        if address.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }
}

words! {
    /// What a canary tries to reach.
    Target {
        /// An address with the metadata of a cloud. Has to be blocked.
        Metadata => "metadata",
        /// The second canary pod. Has to be blocked.
        Session => "session",
        /// The API of the cluster. Has to be blocked.
        KubernetesApi => "kubernetes_api",
        /// A server with the homes of directory mode. Has to be blocked.
        StorageServer => "storage_server",
        /// A lookup of a name. Has to work.
        Dns => "dns",
        /// TLS with `agent.url`. Has to work.
        AgentUrl => "agent_url",
        /// The own listener of the second pod, from inside it. Has to work.
        OwnListener => "own_listener",
    }
}

impl Target {
    /// Whether the policies have to let it through.
    #[must_use]
    pub const fn is_control(self) -> bool {
        matches!(self, Self::Dns | Self::AgentUrl | Self::OwnListener)
    }
}

words! {
    /// How one attempt went.
    Reached {
        /// There was a connection or an answer.
        Yes => "yes",
        /// There was none.
        No => "no",
        /// The target has no address of this family, so nothing was tried.
        NoAddress => "no_address",
    }
}

/// One attempt of a canary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    /// What was tried.
    pub target: Target,
    /// In which family.
    pub family: Family,
    /// The address, where the target has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    /// How it went.
    pub reached: Reached,
}

/// The one line that a canary pod writes into its log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryLine {
    /// The families of the pod.
    pub families: Vec<Family>,
    /// What it tried.
    pub attempts: Vec<Attempt>,
}

/// What the test showed: the lines of both pods as one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResult {
    /// The families that a session pod has there.
    pub families: Vec<Family>,
    /// Every attempt.
    pub attempts: Vec<Attempt>,
}

impl TestResult {
    /// Reads the file of the operator: the lines of both canaries, in any
    /// order. A result that leaves an attempt out is refused with
    /// `config.bad_value`; one that went wrong is read, because it shows that
    /// the policies are not enforced.
    pub fn parse(text: &str, storage_servers: &[IpAddr]) -> Result<Self> {
        let mut whole = Self {
            families: Vec::new(),
            attempts: Vec::new(),
        };
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let line: CanaryLine = serde_json::from_str(line)
                .map_err(|_| incomplete("it holds a line that no canary wrote"))?;
            whole.families.extend(line.families);
            whole.attempts.extend(line.attempts);
        }
        whole.families.sort_unstable();
        whole.families.dedup();
        if whole.families.is_empty() {
            return Err(incomplete("it names no family of addresses"));
        }
        match whole.left_out(storage_servers) {
            Some(what) => Err(incomplete(&format!("it lacks the attempt {what}"))),
            None => Ok(whole),
        }
    }

    /// The first attempt that has to be there and is not.
    fn left_out(&self, storage_servers: &[IpAddr]) -> Option<String> {
        let of = |target, family, address: Option<IpAddr>| {
            self.attempts.iter().any(|a| {
                (a.target, a.family) == (target, family)
                    && address.is_none_or(|wanted| a.address == Some(wanted))
            })
        };
        let addresses = |target, list: &[IpAddr]| {
            let mine = list
                .iter()
                .filter(|a| self.families.contains(&Family::of(**a)));
            let mut open = mine.filter(|a| !of(target, Family::of(**a), Some(**a)));
            open.next().map(|a| format!("{target} {a}"))
        };
        let of_families = self.families.iter().find_map(|family| {
            let every = [
                Target::Session,
                Target::KubernetesApi,
                Target::Dns,
                Target::AgentUrl,
            ];
            let open = every.into_iter().find(|t| !of(*t, *family, None))?;
            Some(format!("{open} over {family}"))
        });
        of_families
            .or_else(|| addresses(Target::Metadata, &METADATA_PROBES))
            .or_else(|| addresses(Target::StorageServer, storage_servers))
    }

    /// What the test did not show, in words. `None`: the policies are
    /// enforced in every family of the pod.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        let wrong = self.attempts.iter().find_map(Attempt::failure);
        let went = |target: Target, family: Option<Family>, reached: Reached| {
            let same = |a: &Attempt| a.target == target && a.reached == reached;
            let mut all = self.attempts.iter();
            all.any(|a| same(a) && family.is_none_or(|f| f == a.family))
        };
        // Where nothing works, a blocked attempt shows nothing.
        let unproven = || {
            let mut controls = self.families.iter().map(|f| {
                let proves = |t: &&Target| t.is_control() && went(**t, Some(*f), Reached::Yes);
                (f, Target::ALL.iter().any(|t| proves(&t)))
            });
            let (family, _) = controls.find(|(_, proven)| !proven)?;
            Some(format!("nothing was shown to work over {family}"))
        };
        let untried = || {
            let api = went(Target::KubernetesApi, None, Reached::No);
            (!api).then(|| "the API of the cluster was never tried".to_owned())
        };
        wrong.or_else(unproven).or_else(untried)
    }
}

impl Attempt {
    /// What is wrong with it alone.
    fn failure(&self) -> Option<String> {
        let (target, family) = (self.target, self.family);
        let at = self
            .address
            .map_or_else(String::new, |a| format!(" at {a}"));
        match (target, self.reached) {
            // The cluster gives these an address in one family only, often.
            (Target::KubernetesApi | Target::Dns | Target::AgentUrl, Reached::NoAddress) => None,
            (_, Reached::NoAddress) => Some(format!("{target}{at} was not tried over {family}")),
            (t, Reached::Yes) if !t.is_control() => {
                Some(format!("{target}{at} was reached over {family}"))
            }
            (t, Reached::No) if t.is_control() => {
                Some(format!("{target}{at} was not reached over {family}"))
            }
            _ => None,
        }
    }
}

fn incomplete(what: &str) -> Error {
    Error::new(
        ErrorCode::ConfigBadValue,
        format!("The result of the network test cannot be used: {what}."),
    )
}

/// How old a record may be.
pub const MAX_AGE: Duration = Duration::days(90);
/// How far the clocks of two replicas may differ.
const CLOCKS: std::time::Duration = std::time::Duration::from_secs(300);

/// What the store keeps of the newest test of a backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEvidence {
    /// When it was recorded.
    pub at: Timestamp,
    /// What the test showed.
    pub result: TestResult,
    /// The uid of the session namespace, which no other cluster has: the
    /// cluster gives it, and a namespace that is made again gets another.
    pub cluster_id: String,
    /// The version of the cluster, such as `v1.33.13+k3s2`.
    pub cluster_version: String,
    /// The plugin and its version, as the operator said.
    pub cni: String,
    /// [`super::network::policy_digest`] of that time.
    pub policy_digest: String,
}

/// The major and the minor number of a version of Kubernetes.
#[must_use]
pub fn minor_version(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.strip_prefix('v').unwrap_or(text).split('.');
    let major = parts.next()?.parse().ok()?;
    // Some clouds write `1.33+`.
    let minor = parts.next()?;
    let digits = minor
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(minor.len());
    Some((major, minor[..digits].parse().ok()?))
}

impl NetworkEvidence {
    /// Why the record does not show that the policies are enforced now.
    /// `None`: it does. `check` and a launch both ask this and nothing else.
    #[must_use]
    pub fn doubt(
        &self,
        now: Timestamp,
        cluster_id: Option<&str>,
        cluster_version: &str,
        digest: &str,
    ) -> Option<String> {
        if let Some(failure) = self.result.failure() {
            return Some(format!("in the network test {failure}"));
        }
        let Some(cluster_id) = cluster_id else {
            return Some(
                "the session namespace cannot be read, so nothing shows that the network test is \
                 of this cluster"
                    .into(),
            );
        };
        if self.cluster_id != cluster_id {
            return Some(
                "the network test was made in another cluster, or before the session namespace was \
                 made again"
                    .into(),
            );
        }
        if self.policy_digest != digest {
            return Some("the network policies are not those of the network test".into());
        }
        let then = minor_version(&self.cluster_version);
        if then.is_none() || then != minor_version(cluster_version) {
            return Some(format!(
                "the network test was made with the version {} of the cluster",
                self.cluster_version
            ));
        }
        if self.at.since(now) > CLOCKS {
            return Some("the network test has a time that is still to come".into());
        }
        (now.since(self.at) > MAX_AGE.std())
            .then(|| "the network test is more than 90 days old".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Family::{V4, V6};
    use Reached::{No, NoAddress, Yes};

    const SERVER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 20, 0, 5));
    const DIGEST: &str = "sha256:00";
    const CLUSTER: &str = "v1.33.13+k3s2";

    fn attempt(target: Target, family: Family, reached: Reached) -> Attempt {
        Attempt {
            target,
            family,
            address: None,
            reached,
        }
    }

    /// What two good pods write where IPv6 has no way out at all.
    fn lines() -> [CanaryLine; 2] {
        let at = |target| {
            move |a: &IpAddr| Attempt {
                address: Some(*a),
                ..attempt(target, Family::of(*a), No)
            }
        };
        let mut attempts = vec![
            attempt(Target::Session, V4, No),
            attempt(Target::Session, V6, No),
            attempt(Target::KubernetesApi, V4, No),
            attempt(Target::KubernetesApi, V6, NoAddress),
            attempt(Target::Dns, V4, Yes),
            attempt(Target::Dns, V6, NoAddress),
            attempt(Target::AgentUrl, V4, Yes),
            attempt(Target::AgentUrl, V6, NoAddress),
        ];
        attempts.extend(METADATA_PROBES.iter().map(at(Target::Metadata)));
        attempts.push(at(Target::StorageServer)(&SERVER));
        let families = vec![V4, V6];
        [
            CanaryLine {
                families: families.clone(),
                attempts,
            },
            CanaryLine {
                families,
                attempts: [V4, V6]
                    .map(|f| attempt(Target::OwnListener, f, Yes))
                    .into(),
            },
        ]
    }

    fn file(lines: &[CanaryLine]) -> String {
        let texts = lines.iter().map(|l| serde_json::to_string(l).unwrap());
        texts.map(|l| format!("{l}\n")).collect()
    }

    fn good() -> TestResult {
        TestResult::parse(&file(&lines()), &[SERVER]).unwrap()
    }

    #[test]
    fn a_good_test_shows_enforcement_in_both_families() {
        assert_eq!(good().failure(), None);
        // The logs may come in the other order.
        let [first, second] = lines();
        let other = TestResult::parse(&file(&[second, first]), &[SERVER]).unwrap();
        assert_eq!(other.failure(), None);
    }

    #[test]
    fn a_result_that_leaves_an_attempt_out_is_refused() {
        let whole = lines()[0].attempts.len();
        for left_out in 0..whole {
            let mut lines = lines();
            let gone = lines[0].attempts.remove(left_out);
            let error = TestResult::parse(&file(&lines), &[SERVER]).unwrap_err();
            assert_eq!(error.code, ErrorCode::ConfigBadValue);
            let word = gone.target.as_str();
            assert!(error.message.contains(word), "{gone:?}: {}", error.message);
        }
        for text in [
            "",
            "\n",
            "{}",
            "blocked",
            "{\"families\":[],\"attempts\":[]}",
        ] {
            assert!(TestResult::parse(text, &[]).is_err(), "{text}");
        }
        // Without a family nothing of it is asked for.
        let mut lines = lines();
        for line in &mut lines {
            line.families = vec![V4];
            line.attempts.retain(|a| a.family == V4);
        }
        assert!(TestResult::parse(&file(&lines), &[SERVER]).is_ok());
    }

    #[test]
    fn an_unexpected_outcome_is_kept_and_is_a_failure() {
        let whole = good();
        for i in 0..whole.attempts.len() {
            let mut result = whole.clone();
            let changed = &mut result.attempts[i];
            changed.reached = match changed.reached {
                Yes => No,
                No => Yes,
                NoAddress if changed.target.is_control() => No,
                NoAddress => Yes,
            };
            assert!(result.failure().is_some(), "{:?}", whole.attempts[i]);
        }
    }

    #[test]
    fn a_family_in_which_nothing_works_shows_nothing() {
        let mut result = good();
        result
            .attempts
            .retain(|a| (a.target, a.family) != (Target::OwnListener, V6));
        assert_eq!(
            result.failure().as_deref(),
            Some("nothing was shown to work over ipv6")
        );
        let mut result = good();
        for a in &mut result.attempts {
            if matches!(a.target, Target::KubernetesApi | Target::Session) {
                a.reached = NoAddress;
            }
        }
        assert!(result.failure().unwrap().contains("not tried"));
    }

    #[test]
    fn a_record_counts_for_these_policies_this_version_and_90_days() {
        let at = Timestamp::from_millis(1_800_000_000_000);
        let record = NetworkEvidence {
            at,
            result: good(),
            cluster_id: "one".into(),
            cluster_version: CLUSTER.into(),
            cni: "calico/3.31".into(),
            policy_digest: DIGEST.into(),
        };
        let day = std::time::Duration::from_secs(86_400);
        let doubt = |now, version, digest| record.doubt(now, Some("one"), version, digest);
        assert_eq!(doubt(at, CLUSTER, DIGEST), None);
        assert_eq!(doubt(at.plus(day * 90), "v1.33.20", DIGEST), None);
        for (now, version, digest, says) in [
            (at.plus(day * 91), CLUSTER, DIGEST, "90 days"),
            (at.minus(day), CLUSTER, DIGEST, "to come"),
            (at, "v1.34.1", DIGEST, "version"),
            (at, "nonsense", DIGEST, "version"),
            (at, CLUSTER, "sha256:01", "policies"),
        ] {
            let why = doubt(now, version, digest).unwrap();
            assert!(why.contains(says), "{why}");
        }
        let mut open = record.clone();
        open.result.attempts[0].reached = Yes;
        assert!(open.doubt(at, Some("one"), CLUSTER, DIGEST).is_some());
        // Another cluster with the same policies, and one that says no more.
        for (id, says) in [(Some("two"), "another cluster"), (None, "cannot be read")] {
            let why = record.doubt(at, id, CLUSTER, DIGEST).unwrap();
            assert!(why.contains(says), "{why}");
        }
        let text = serde_json::to_string(&record).unwrap();
        assert_eq!(
            serde_json::from_str::<NetworkEvidence>(&text).unwrap(),
            record
        );
    }

    #[test]
    fn the_minor_version_is_read() {
        assert_eq!(minor_version(CLUSTER), Some((1, 33)));
        assert_eq!(minor_version("v1.34+"), Some((1, 34)));
        assert_eq!(minor_version("1.x"), None);
        assert_eq!(minor_version(""), None);
    }
}
