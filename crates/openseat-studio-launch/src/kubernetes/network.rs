//! The network policies of the session namespace, and whether the cluster was
//! shown to enforce them (KINS-04).
//!
//! Policies only ever add: one more that selects a session pod can open what
//! the four of the Studio close. So each one that selects a session pod has
//! to be one of the four, word for word but for the peers that only the
//! operator knows.

use super::directory::evidence::untried;
use super::{KubernetesLauncher, NetworkFacts, client};
use crate::{Established, Protection, ProtectionState, protection_missing};
use k8s_openapi::api::core::v1::Namespace;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube::api::{Api, ApiResource, DynamicObject, ListParams};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::kubernetes::evidence::{NetworkEvidence, minor_version};
use openseat_studio_types::kubernetes::names::{
    LABEL_OWNER, OLDEST_CLUSTER, POLICY_AGENT, POLICY_DENY, POLICY_DNS, POLICY_EGRESS,
};
use openseat_studio_types::kubernetes::network::{Cidr, METADATA, egress_blocks, policy_digest};
use openseat_studio_types::names::{
    LABEL_GENERATION, LABEL_INSTALLATION, LABEL_MANAGED_BY, LABEL_SESSION, PRODUCT,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Instant;

/// The key that lets an operator go on without the test.
const UNVERIFIED: &str = "backends[].allow_insecure_unverified_network_policy";
/// More policies than any namespace has. Past it nobody looks further.
const PAGES: usize = 20;

/// What was read, and what it means.
pub(super) struct Network {
    pub facts: NetworkFacts,
    /// The policies of the Studio that should be there and are not.
    absent: Vec<&'static str>,
    /// Those that are there, and where the operator lets them lead.
    pub owned: Vec<Owned>,
    /// The newest network test.
    pub record: Option<NetworkEvidence>,
    /// Why nothing shows that the policies are enforced.
    pub doubt: Option<String>,
}

/// A policy of the Studio as it was read.
pub(super) struct Owned {
    pub name: String,
    /// The peers and the ports that only the operator knows, as JSON. Nothing
    /// for a policy that has none.
    pub way: Option<Value>,
}

/// Reads the version of the cluster and every policy that selects session
/// pods.
pub(super) async fn facts(
    launcher: &KubernetesLauncher,
    deadline: Instant,
) -> Result<NetworkFacts> {
    Ok(policies(launcher, deadline).await?.facts)
}

/// Everything about the network that a launch is judged by. A cluster that is
/// too old is refused here, before anything is made in it (KINS-01).
pub(super) async fn read(launcher: &KubernetesLauncher, deadline: Instant) -> Result<Network> {
    let Policies {
        facts,
        absent,
        owned,
    } = policies(launcher, deadline).await?;
    is_supported(launcher, &facts.cluster_version)?;
    let now = launcher.settings.clock.now();
    let record = launcher.settings.evidence.newest(launcher.name()).await?;
    let doubt = match &record {
        None => Some("no network test was recorded".to_owned()),
        Some(record) => {
            let id = facts.cluster_id.as_deref();
            let servers = launcher.config().storage_servers();
            record
                .doubt(now, id, &facts.cluster_version, &facts.policy_digest)
                .or_else(|| untried(record, servers))
        }
    };
    Ok(Network {
        facts,
        absent,
        owned,
        record,
        doubt,
    })
}

fn is_supported(launcher: &KubernetesLauncher, version: &str) -> Result<()> {
    if minor_version(version).is_some_and(|v| v >= OLDEST_CLUSTER) {
        return Ok(());
    }
    let (name, (major, minor)) = (launcher.name(), OLDEST_CLUSTER);
    let shown = if version.is_empty() {
        "unknown"
    } else {
        version
    };
    // The code of the finding answers no request, so it stands in the detail.
    Err(Error::new(
        ErrorCode::LauncherUnavailable,
        format!(
            "The cluster of the backend {name} has the version {shown}, and the Studio needs \
             {major}.{minor} or later."
        ),
    )
    .with("backend", name)
    .with("reason", ErrorCode::KubernetesClusterTooOld.as_str())
    .with("version", shown))
}

struct Policies {
    facts: NetworkFacts,
    absent: Vec<&'static str>,
    owned: Vec<Owned>,
}

async fn policies(launcher: &KubernetesLauncher, deadline: Instant) -> Result<Policies> {
    let late = ErrorCode::LauncherUnavailable;
    let failed = |e: kube::Error| client::unavailable(launcher.name(), &e, late);
    let connected = client::connect(launcher, deadline).await?;
    let version = connected.apiserver_version().await.map_err(failed)?;
    let cluster_id = cluster_id(launcher, &connected).await?;
    // As they came: a type of this build would drop a field that it does not
    // know, and the digest and the comparison would not see it.
    let kind = ApiResource::erase::<NetworkPolicy>(&());
    let api: Api<DynamicObject> = Api::default_namespaced_with(connected, &kind);
    let mut selecting = Vec::new();
    let mut page = ListParams::default().limit(100);
    for turn in 0.. {
        let list = api.list(&page).await.map_err(failed)?;
        for mut policy in list.items {
            let name = policy.metadata.name.take().unwrap_or_default();
            let spec = policy.data["spec"].take();
            if can_select(&spec["podSelector"], launcher.settings.installation) {
                selecting.push((name, spec));
            }
        }
        page.continue_token = list.metadata.continue_.filter(|token| !token.is_empty());
        if page.continue_token.is_none() {
            break;
        }
        if turn == PAGES {
            return Err(Error::new(
                late,
                "The namespace has too many network policies.",
            ));
        }
    }
    let of_studio = |(name, spec): &&(String, Value)| is_owned(launcher, name, spec);
    let known: BTreeSet<&str> = selecting
        .iter()
        .filter(of_studio)
        .map(|(name, _)| name.as_str())
        .collect();
    let mut wanted = vec![POLICY_DENY, POLICY_DNS, POLICY_AGENT];
    if !launcher.config().egress_destinations.is_empty() {
        wanted.push(POLICY_EGRESS);
    }
    wanted.retain(|name| !known.contains(name));
    let names = selecting.iter().map(|(name, _)| name.clone());
    let foreign = names.filter(|name| !known.contains(name.as_str()));
    let version = match version.git_version {
        whole if whole.is_empty() => format!("{}.{}", version.major, version.minor),
        whole => whole,
    };
    let facts = NetworkFacts {
        cluster_id,
        cluster_version: crate::external::clean(&version),
        policy_digest: policy_digest(&selecting),
        foreign_policies: foreign.collect(),
    };
    let owned = selecting.iter().filter(of_studio);
    let owned = owned.map(|(name, spec)| Owned {
        name: name.clone(),
        way: matches!(name.as_str(), POLICY_DNS | POLICY_AGENT).then(|| spec["egress"][0].clone()),
    });
    Ok(Policies {
        owned: owned.collect(),
        facts,
        absent: wanted,
    })
}

/// The uid of the session namespace. Nothing else that the Studio may read is
/// different in every cluster.
async fn cluster_id(
    launcher: &KubernetesLauncher,
    connected: &kube::Client,
) -> Result<Option<String>> {
    let api: Api<Namespace> = Api::all(connected.clone());
    match api.get(&launcher.config().session_namespace).await {
        Ok(namespace) => Ok(namespace.metadata.uid),
        Err(kube::Error::Api(status)) if matches!(status.code, 403 | 404) => Ok(None),
        Err(e) => {
            let late = ErrorCode::LauncherUnavailable;
            Err(client::unavailable(launcher.name(), &e, late))
        }
    }
}

/// Whether a selector takes a session pod, whichever session it is of. What
/// cannot be told counts as yes.
fn can_select(selector: &Value, installation: InstallationId) -> bool {
    /// What a session pod has at a label.
    enum Label {
        Is(String),
        Some,
        None,
    }
    let label = |name: &str| match name {
        LABEL_MANAGED_BY => Label::Is(PRODUCT.to_owned()),
        LABEL_INSTALLATION => Label::Is(installation.to_string()),
        LABEL_SESSION | LABEL_GENERATION | LABEL_OWNER => Label::Some,
        _ => Label::None,
    };
    let labels = selector["matchLabels"].as_object();
    let labels = labels
        .into_iter()
        .flatten()
        .all(|(name, value)| match label(name) {
            Label::Is(own) => value.as_str() == Some(own.as_str()),
            Label::Some => true,
            Label::None => false,
        });
    let expressions = selector["matchExpressions"].as_array();
    labels
        && expressions.into_iter().flatten().all(|e| {
            let values = e["values"].as_array();
            let names = |own: &str| values.is_some_and(|v| v.iter().any(|v| v == own));
            let own = label(e["key"].as_str().unwrap_or(""));
            match (e["operator"].as_str(), own) {
                (Some("In"), Label::Is(own)) => names(&own),
                (Some("NotIn"), Label::Is(own)) => !names(&own),
                (Some("In" | "Exists"), Label::None) => false,
                (Some("DoesNotExist"), Label::Is(_) | Label::Some) => false,
                _ => true,
            }
        })
}

/// Without what says nothing: `null` and empty lists. An empty object stays,
/// for as a rule or a peer it means everything.
fn plain(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let kept = map.iter().map(|(k, v)| (k.clone(), plain(v)));
            let is_said = |v: &Value| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty());
            kept.filter(|(_, v)| is_said(v)).collect()
        }
        Value::Array(list) => list.iter().map(plain).collect(),
        other => other.clone(),
    }
}

/// Whether a policy is what its name says (DL-301).
fn is_owned(launcher: &KubernetesLauncher, name: &str, spec: &Value) -> bool {
    let Value::Object(mut spec) = plain(spec) else {
        return false;
    };
    let selects = spec.remove("podSelector");
    if selects != Some(json!({"matchLabels": {LABEL_MANAGED_BY: PRODUCT}})) {
        return false;
    }
    let types: Option<Vec<Value>> = spec
        .remove("policyTypes")
        .and_then(|t| t.as_array().cloned());
    let mut types = types.unwrap_or_default();
    types.sort_by_key(ToString::to_string);
    let egress = spec.remove("egress");
    let rules = egress.as_ref().and_then(Value::as_array);
    if !spec.is_empty() {
        return false;
    }
    if name == POLICY_DENY {
        return types == ["Egress", "Ingress"] && egress.is_none();
    }
    let Some(rules) = rules.filter(|_| types == ["Egress"]) else {
        return false;
    };
    match name {
        POLICY_DNS => is_way(launcher, rules, |ports| {
            let mut ports: Vec<_> = ports.iter().filter_map(port).collect();
            ports.sort_unstable();
            ports == [("TCP", 53), ("UDP", 53)]
        }),
        POLICY_AGENT => is_way(
            launcher,
            rules,
            |ports| matches!(ports, [one] if matches!(port(one), Some(("TCP", 1..)))),
        ),
        POLICY_EGRESS => is_egress(launcher, rules),
        _ => false,
    }
}

/// One port by its number. A range or a name is none.
fn port(value: &Value) -> Option<(&str, i64)> {
    let fields = value.as_object()?;
    let mut known = fields.keys().map(String::as_str);
    if !known.all(|k| k == "protocol" || k == "port") {
        return None;
    }
    let protocol = match fields.get("protocol") {
        None => "TCP",
        Some(protocol) => protocol.as_str()?,
    };
    Some((protocol, fields.get("port")?.as_i64()?))
}

/// One rule with peers that the operator chose and ports that are fixed.
fn is_way(
    launcher: &KubernetesLauncher,
    rules: &[Value],
    are_the_ports: impl Fn(&[Value]) -> bool,
) -> bool {
    let [rule] = rules else { return false };
    let Some(rule) = rule.as_object().filter(|r| r.len() == 2) else {
        return false;
    };
    let list = |name: &str| rule.get(name).and_then(Value::as_array);
    let (Some(peers), Some(ports)) = (list("to"), list("ports")) else {
        return false;
    };
    // A port that cannot be read is one more than there should be.
    ports.iter().all(|p| port(p).is_some())
        && are_the_ports(ports)
        && peers.iter().all(|peer| is_narrow(launcher, peer))
}

/// Pods with a label, or one address that no session may be kept from
/// (`METADATA`) or shut out of (the servers with the homes).
fn is_narrow(launcher: &KubernetesLauncher, peer: &Value) -> bool {
    let Some(peer) = peer.as_object() else {
        return false;
    };
    if let Some(block) = peer.get("ipBlock") {
        let Some(cidr) = block["cidr"].as_str().and_then(Cidr::parse) else {
            return false;
        };
        let servers = launcher.config().storage_servers().iter().copied();
        let is_server = servers.map(Cidr::single).any(|s| s.meets(&cidr));
        let is_metadata = METADATA.iter().any(|m| m.meets(&cidr));
        return peer.len() == 1
            && block.as_object().is_some_and(|b| b.len() == 1)
            && cidr.is_single()
            && !is_server
            && !is_metadata;
    }
    let of_pods = peer.get("podSelector");
    let has_label = of_pods.is_some_and(|s| {
        let labels = s["matchLabels"].as_object().map_or(0, serde_json::Map::len);
        let more = s["matchExpressions"].as_array().map_or(0, Vec::len);
        labels > 0 || more > 0
    });
    let mut known = peer.keys();
    has_label && known.all(|k| k == "podSelector" || k == "namespaceSelector")
}

/// The blocks of the configuration, with every exception, and no port.
fn is_egress(launcher: &KubernetesLauncher, rules: &[Value]) -> bool {
    type Open = BTreeSet<(String, BTreeSet<String>)>;
    let keys = launcher.config();
    let servers: &[IpAddr] = keys.storage_servers();
    let blocks = egress_blocks(&keys.egress_destinations, &keys.cluster_cidrs, servers);
    let wanted: Open = blocks
        .iter()
        .map(|b| {
            let except = b.except.iter().map(Cidr::to_string).collect();
            (b.cidr.to_string(), except)
        })
        .collect();
    let read = |peer: &Value| -> Option<(String, BTreeSet<String>)> {
        let peer = peer.as_object().filter(|p| p.len() == 1)?;
        let block = peer.get("ipBlock")?.as_object()?;
        let mut known = block.keys();
        if !known.all(|k| k == "cidr" || k == "except") {
            return None;
        }
        let except = block.get("except").and_then(Value::as_array);
        let except = except.into_iter().flatten();
        Some((
            block.get("cidr")?.as_str()?.to_owned(),
            except
                .map(|e| e.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
        ))
    };
    let mut open = Open::new();
    for rule in rules {
        // A rule without peers opens everything.
        let peers = rule.as_object().filter(|r| r.len() == 1);
        let Some(peers) = peers.and_then(|r| r.get("to")?.as_array()) else {
            return false;
        };
        for peer in peers {
            let Some(block) = read(peer) else {
                return false;
            };
            open.insert(block);
        }
    }
    !wanted.is_empty() && open == wanted
}

impl Network {
    /// What is wrong with the policies themselves, whatever the cluster
    /// enforces.
    pub(super) fn fault(&self) -> Option<String> {
        self.is_open().or_else(|| {
            let absent = self.absent.join(", ");
            (!absent.is_empty())
                .then(|| format!("the policy {absent} is not there as the Studio needs it"))
        })
    }

    /// The protection `network_policy`.
    pub(super) fn protection(&self) -> ProtectionState {
        let state = |established, detail: String| ProtectionState {
            established,
            evidence: String::new(),
            detail,
        };
        if let Some(why) = self.is_open() {
            return state(Established::Missing, why);
        }
        if let Some(why) = self.fault() {
            return state(Established::Partial, why);
        }
        if let Some(doubt) = &self.doubt {
            return state(Established::Partial, format!("not verified: {doubt}"));
        }
        ProtectionState {
            established: Established::Derived,
            evidence: "the policies of the Studio alone select session pods, and the recorded \
                       network test showed that they are enforced"
                .into(),
            detail: String::new(),
        }
    }

    /// Why the policies do not close what they should, whatever the cluster
    /// enforces.
    fn is_open(&self) -> Option<String> {
        if !self.facts.foreign_policies.is_empty() {
            let names = self.facts.foreign_policies.join(", ");
            let names = crate::external::clean(&names);
            return Some(format!(
                "a network policy that is not the Studio's, or not as it has to be, selects \
                 session pods: {names}"
            ));
        }
        let is_absent = self.absent.contains(&POLICY_DENY);
        is_absent.then(|| format!("the network policy {POLICY_DENY} is not there"))
    }
}

/// Whether the operator accepts a network that nobody has tested (KINS-04).
pub(super) fn is_accepted(launcher: &KubernetesLauncher) -> bool {
    let config = launcher.config();
    let mut open = config.egress_destinations.iter();
    config.unverified_network_policy && !open.any(Cidr::is_default_route)
}

/// Step 5 of the refusal order: `launcher.protection_missing` where the
/// policies are not shown to be enforced and the operator requires it.
/// Where the key accepts it the reason comes back, for a warning. The key
/// accepts no way to the Internet: what keeps a session from the metadata of a
/// cloud is then the very thing that nobody has shown.
pub(super) fn require(launcher: &KubernetesLauncher, network: &Network) -> Result<Option<String>> {
    let state = network.protection();
    if state.is_met() {
        return Ok(None);
    }
    if is_accepted(launcher) {
        return Ok(Some(state.detail));
    }
    let name = Protection::NetworkPolicy.as_str();
    let mut refusal = protection_missing(launcher.name(), name);
    refusal.message = format!("{} Here {}.", refusal.message, state.detail);
    Err(refusal.with("reason", state.detail).with("key", UNVERIFIED))
}
