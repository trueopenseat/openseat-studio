//! What the cluster made of a pod that the Studio wrote (KUBE-01). The pod
//! that the API gives back is a fact, and the one that was sent a promise.
//!
//! What the cluster adds is a difference unless [`may_be_added`] lists it, so
//! a field that nobody thought of is one. The admitted pod is compared as the
//! API wrote it: a type of this build would drop a field that it does not
//! know.
//!
//! The list is adapted from the Hub, `crates/openseat-exec/src/kubernetes/compare.rs`
//! at 489131b37549fe6f0b7360abc048ff3f370f41a9 (Apache-2.0, see NOTICE).

use k8s_openapi::api::core::v1::Pod;
use openseat_studio_types::kubernetes::quantity::Quantity;
use openseat_studio_types::launcher::Protection;
use serde_json::{Map, Value};

/// Lists of objects with names. What is added to one is named.
const NAMED: [&str; 6] = [
    "containers",
    "initContainers",
    "ephemeralContainers",
    "volumes",
    "env",
    "volumeMounts",
];

/// The domain of the labels and annotations of the Studio.
const OWN_DOMAIN: &str = "studio.openseat.eu/";
/// The older place for the profile of a container, by its name.
const APPARMOR: &str = "container.apparmor.security.beta.kubernetes.io/";

/// The place of a difference, such as `spec.containers[session].image`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Difference(pub String);

/// Everything that the template sets and the admitted pod has not, and what
/// was added and is not listed.
pub(super) fn differences(template: &Pod, admitted: &Value) -> Vec<Difference> {
    let template = serde_json::to_value(template).unwrap_or_default();
    let mut walk = Walk {
        template: &template,
        found: Vec::new(),
    };
    walk.compare("", &template, admitted);
    walk.found
}

fn at(path: &str, name: &str) -> String {
    match path {
        "" => name.to_owned(),
        path => format!("{path}.{name}"),
    }
}

/// An empty list or object says no more than none. A `false` can.
fn is_nothing(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(list) => list.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

/// Whether the key of a label or an annotation is one of the Studio, which
/// nobody else adds.
fn is_own(key: &str) -> bool {
    key.starts_with(OWN_DOMAIN) || key.contains(&format!(".{OWN_DOMAIN}"))
}

/// The field of a container, for a place in one.
fn of_container(path: &str) -> Option<&str> {
    let lists = ["spec.containers[", "spec.initContainers["];
    let inside = lists.iter().find_map(|list| path.strip_prefix(list))?;
    Some(inside.split_once("].")?.1)
}

/// Whether the cluster may set a field that the template leaves out: its own
/// book-keeping, its defaults, where the pod runs, and what others note on it.
fn may_be_added(path: &str, value: &Value, template: &Value) -> bool {
    if let Some(key) = path.strip_prefix("metadata.annotations.") {
        return match key.strip_prefix(APPARMOR) {
            Some(container) => is_profile_of(template, container, value),
            None => !is_own(key),
        };
    }
    if let Some(key) = path.strip_prefix("metadata.labels.") {
        return !is_own(key);
    }
    if path.starts_with("spec.nodeSelector.") {
        return true;
    }
    if let Some(field) = of_container(path) {
        return match field {
            "terminationMessagePath" | "terminationMessagePolicy" => true,
            "startupProbe.successThreshold" | "readinessProbe.successThreshold" => *value == 1,
            _ => false,
        };
    }
    match path {
        "status"
        | "metadata.creationTimestamp"
        | "metadata.deletionGracePeriodSeconds"
        | "metadata.deletionTimestamp"
        | "metadata.generation"
        | "metadata.managedFields"
        | "metadata.resourceVersion"
        | "metadata.selfLink"
        | "metadata.uid"
        // Those that the account of the sessions names.
        | "spec.imagePullSecrets"
        | "spec.nodeName"
        | "spec.nodeSelector"
        | "spec.preemptionPolicy"
        | "spec.priority"
        | "spec.priorityClassName"
        | "spec.schedulerName"
        | "spec.tolerations" => true,
        "spec.dnsPolicy" => *value == "ClusterFirst",
        // An older name of the same field.
        "spec.serviceAccount" => *value == template["spec"]["serviceAccountName"],
        _ => false,
    }
}

/// The API server copies the profile of a container into the annotation of the
/// older kind. Any other one there would take its place.
fn is_profile_of(template: &Value, container: &str, value: &Value) -> bool {
    let lists = ["containers", "initContainers"].map(|l| template["spec"][l].as_array());
    let mut all = lists.into_iter().flatten().flatten();
    let found = all.find(|c| c["name"] == container);
    let profile = found.map(|c| &c["securityContext"]["appArmorProfile"]["localhostProfile"]);
    let profile = profile.and_then(Value::as_str);
    profile.is_some_and(|name| *value == format!("localhost/{name}"))
}

struct Walk<'a> {
    template: &'a Value,
    found: Vec<Difference>,
}

impl Walk<'_> {
    fn compare(&mut self, path: &str, want: &Value, have: &Value) {
        match (want, have) {
            (Value::Object(want), Value::Object(have)) => self.objects(path, want, have),
            (Value::Array(want), Value::Array(have)) => self.lists(path, want, have),
            (want, have) if want == have || is_same_amount(path, want, have) => {}
            _ => self.found.push(Difference(path.to_owned())),
        }
    }

    fn objects(&mut self, path: &str, want: &Map<String, Value>, have: &Map<String, Value>) {
        for (name, want) in want {
            let place = at(path, name);
            // Three fields of the pod are no pointers in the API: it leaves a
            // `false` out. Of every other field the absence says something else.
            let is_plain = matches!(name.as_str(), "hostNetwork" | "hostPID" | "hostIPC");
            match have.get(name) {
                Some(have) => self.compare(&place, want, have),
                None if is_plain && *want == Value::Bool(false) => {}
                None => self.found.push(Difference(place)),
            }
        }
        let added = have.iter().filter(|(name, _)| !want.contains_key(*name));
        for (name, value) in added {
            let place = at(path, name);
            if !is_nothing(value) && !may_be_added(&place, value, self.template) {
                self.found.push(Difference(place));
            }
        }
    }

    fn lists(&mut self, path: &str, want: &[Value], have: &[Value]) {
        let last = path.rsplit('.').next().unwrap_or(path);
        let name = |v: &Value| {
            // Two mounts can be of one volume.
            let key = if last == "volumeMounts" {
                "mountPath"
            } else {
                "name"
            };
            v.get(key).and_then(Value::as_str).unwrap_or("").to_owned()
        };
        if !NAMED.contains(&last) {
            if want.len() == have.len() {
                for (want, have) in want.iter().zip(have) {
                    self.compare(path, want, have);
                }
            } else {
                self.found.push(Difference(path.to_owned()));
            }
            return;
        }
        let (wanted, there): (Vec<_>, Vec<_>) = (
            want.iter().map(&name).collect(),
            have.iter().map(&name).collect(),
        );
        let odd = |a: &[String], b: &[String]| {
            let only = a.iter().filter(|n| !b.contains(n));
            only.map(|n| Difference(format!("{path}[{n}]")))
                .collect::<Vec<_>>()
        };
        let differ = [odd(&wanted, &there), odd(&there, &wanted)].concat();
        if differ.is_empty() && wanted != there {
            // The same names in another order, or one of them twice.
            self.found.push(Difference(path.to_owned()));
        }
        self.found.extend(differ);
        for (want, name) in want.iter().zip(&wanted) {
            if let Some(at) = there.iter().position(|n| n == name) {
                self.compare(&format!("{path}[{name}]"), want, &have[at]);
            }
        }
    }
}

/// The cluster may write an amount in another way: `1024Mi` as `1Gi`, and
/// `1000m` as `1`.
fn is_same_amount(path: &str, want: &Value, have: &Value) -> bool {
    let is_amount = [".resources.limits.", ".resources.requests."]
        .iter()
        .any(|part| path.contains(part))
        || path.ends_with(".sizeLimit");
    let (want, have) = (want.as_str(), have.as_str());
    is_amount
        && want
            .zip(have)
            .is_some_and(|(want, have)| Quantity::is_same(want, have))
}

/// What a protection rests on. A difference at a place that is named nowhere
/// breaks every one, because nobody has said what it does.
const RESTS_ON: [(Protection, &[&str]); 8] = [
    (
        Protection::DistinctIdentity,
        &[
            "runAsUser",
            "runAsGroup",
            "runAsNonRoot",
            "supplementalGroups",
            "supplementalGroupsPolicy",
            "fsGroup",
            "fsGroupChangePolicy",
            "hostUsers",
            "containers[]",
            "initContainers[]",
            "ephemeralContainers",
        ],
    ),
    (
        Protection::FsIsolation,
        &[
            "volumes",
            "volumeMounts",
            "volumeDevices",
            "readOnlyRootFilesystem",
            "capabilities",
            "add",
            "drop",
            "privileged",
            "allowPrivilegeEscalation",
            "seccompProfile",
            "appArmorProfile",
            "procMount",
            "containers[]",
            "initContainers[]",
            "ephemeralContainers",
        ],
    ),
    (
        Protection::PeerIsolation,
        &[
            "hostPID",
            "hostIPC",
            "shareProcessNamespace",
            "containers[]",
            "initContainers[]",
            "ephemeralContainers",
        ],
    ),
    (Protection::PrivateListener, &["hostNetwork", "ports"]),
    (
        Protection::CredentialPrivacy,
        &[
            "volumes",
            "volumeMounts",
            "envFrom",
            "automountServiceAccountToken",
            "serviceAccountName",
            "containers[]",
            "initContainers[]",
            "ephemeralContainers",
        ],
    ),
    (
        Protection::ProcessCleanup,
        &["terminationGracePeriodSeconds", "shareProcessNamespace"],
    ),
    (Protection::SurvivesStudioRestart, &["ownerReferences"]),
    (Protection::ResourceLimits, &["resources"]),
];

/// The steps of a place, with `[]` behind the name of a list where the
/// difference is a whole entry of it.
fn steps(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = path;
    while let Some(end) = rest.find(['.', '[']) {
        out.push(rest[..end].to_owned());
        rest = if rest[end..].starts_with('[') {
            let close = rest.find(']').map_or(rest.len(), |i| i + 1);
            if close == rest.len() {
                let whole = out.pop().unwrap_or_default();
                out.push(format!("{whole}[]"));
            }
            rest[close..].trim_start_matches('.')
        } else {
            &rest[end + 1..]
        };
    }
    out.push(rest.to_owned());
    out
}

/// The first difference that breaks a protection.
pub(super) fn breaks(protection: Protection, found: &[Difference]) -> Option<&Difference> {
    let rests = |of: &[&str], steps: &[String]| {
        let name = |s: &String| s.trim_end_matches("[]").to_owned();
        steps
            .iter()
            .any(|s| of.contains(&s.as_str()) || of.contains(&name(s).as_str()))
    };
    found.iter().find(|difference| {
        let steps = steps(&difference.0);
        let mut known = RESTS_ON
            .iter()
            .filter(|(_, of)| rests(of, &steps))
            .peekable();
        known.peek().is_none() || known.any(|(name, _)| *name == protection)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(places: &[&str]) -> Vec<Difference> {
        places.iter().map(|p| Difference((*p).to_owned())).collect()
    }

    /// A cluster may give a namespace nodes of its own. That says where the pod
    /// runs, whether or not the template says something of it too.
    #[test]
    fn a_cluster_may_choose_the_nodes_and_not_undo_a_choice() {
        let pod = |selector: serde_json::Value| -> Value {
            serde_json::json!({"apiVersion": "v1", "kind": "Pod", "metadata": {},
                "spec": {"containers": [], "nodeSelector": selector}})
        };
        let template = pod(serde_json::json!({"ours": "yes"}));
        let template: Pod = serde_json::from_value(template).unwrap();
        let more = pod(serde_json::json!({"ours": "yes", "pool": "one"}));
        assert_eq!(differences(&template, &more), []);
        for selector in [
            serde_json::json!({"ours": "no"}),
            serde_json::json!({"pool": "one"}),
        ] {
            let found = differences(&template, &pod(selector));
            assert_eq!(found, [Difference("spec.nodeSelector.ours".into())]);
        }
    }

    #[test]
    fn a_difference_breaks_what_rests_on_it() {
        use Protection::*;
        let broken = |place: &str| -> Vec<Protection> {
            let found = found(&[place]);
            let all = Protection::ALL.iter().copied();
            all.filter(|p| breaks(*p, &found).is_some()).collect()
        };
        assert_eq!(broken("spec.hostNetwork"), [PrivateListener]);
        assert_eq!(
            broken("spec.containers[session].securityContext.runAsUser"),
            [DistinctIdentity]
        );
        assert_eq!(
            broken("spec.containers[sidecar]"),
            [
                DistinctIdentity,
                FsIsolation,
                PeerIsolation,
                CredentialPrivacy
            ]
        );
        assert_eq!(
            broken("spec.volumes[token]"),
            [FsIsolation, CredentialPrivacy]
        );
        assert_eq!(
            broken("spec.initContainers[init-pod].resources.limits.cpu"),
            [ResourceLimits]
        );
        assert_eq!(broken("metadata.ownerReferences"), [SurvivesStudioRestart]);
        // Another program in the container can do anything.
        assert_eq!(broken("spec.containers[session].command"), Protection::ALL);
        assert_eq!(breaks(PeerIsolation, &[]), None);
    }
}
