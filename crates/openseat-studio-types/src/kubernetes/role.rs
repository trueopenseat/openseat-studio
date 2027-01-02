//! What the server may do in the cluster (KINS-02), as one table. The Role
//! of the manifests, the questions of the operator (KINS-03) and the reading
//! back by `check` are all held against it.

use super::identity::IdentityMode;
use super::names::OWNER_MAPPING;

/// Which objects of a kind a rule is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// All of the namespace.
    All,
    /// The one with this name.
    Named(&'static str),
    /// The namespace object itself.
    ItsNamespace,
}

/// The rights over one kind of object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The API group, empty for the oldest one.
    pub group: &'static str,
    /// The kind, or a part of it, in the plural.
    pub resource: &'static str,
    /// What may be done.
    pub verbs: &'static [&'static str],
    /// To which objects.
    pub which: Which,
}

const fn rule(
    group: &'static str,
    resource: &'static str,
    verbs: &'static [&'static str],
    which: Which,
) -> Rule {
    Rule {
        group,
        resource,
        verbs,
        which,
    }
}

const READ: &[&str] = &["get", "list", "watch"];

/// The Role in a session namespace, whatever the mode.
const ROLE: [Rule; 7] = [
    rule(
        "",
        "pods",
        &["create", "get", "list", "watch", "delete"],
        Which::All,
    ),
    rule("", "pods/log", &["get"], Which::All),
    rule(
        "",
        "persistentvolumeclaims",
        &["create", "get", "list", "watch", "patch", "delete"],
        Which::All,
    ),
    rule("networking.k8s.io", "networkpolicies", READ, Which::All),
    rule("", "events", READ, Which::All),
    rule("", "secrets", &["create", "update", "delete"], Which::All),
    rule("", "namespaces", &["get"], Which::ItsNamespace),
];

/// What directory mode adds to it.
const OF_DIRECTORY: Rule = rule("", "configmaps", &["get"], Which::Named(OWNER_MAPPING));

/// The whole Role in a session namespace of a backend of this mode.
#[must_use]
pub fn role(mode: IdentityMode) -> Vec<Rule> {
    let more = (mode == IdentityMode::Directory).then_some(OF_DIRECTORY);
    ROLE.into_iter().chain(more).collect()
}

/// The ClusterRole [`super::names::READBACK_ROLE`].
pub const READBACK: [Rule; 6] = [
    rule(
        "admissionregistration.k8s.io",
        "validatingadmissionpolicies",
        &["get"],
        Which::All,
    ),
    rule(
        "admissionregistration.k8s.io",
        "validatingadmissionpolicybindings",
        &["get"],
        Which::All,
    ),
    rule(RBAC, "roles", &["get", "list"], Which::All),
    rule(RBAC, "rolebindings", &["get", "list"], Which::All),
    rule(RBAC, "clusterroles", &["get", "list"], Which::All),
    rule(RBAC, "clusterrolebindings", &["get", "list"], Which::All),
];

/// The ClusterRole [`super::names::STORAGE_READBACK_ROLE`], which an operator
/// may add: how the class of the homes keeps them, and whether a volume that
/// a cleanup left is gone.
pub const STORAGE_READBACK: [Rule; 2] = [
    rule("storage.k8s.io", "storageclasses", READ, Which::All),
    rule("", "persistentvolumes", &["get"], Which::All),
];

const RBAC: &str = "rbac.authorization.k8s.io";

/// The kinds over which the Role gives no right at all.
pub const REFUSED: [(&str, &str); 16] = [
    ("", "pods/exec"),
    ("", "pods/attach"),
    ("", "pods/portforward"),
    ("", "pods/ephemeralcontainers"),
    ("", "persistentvolumes"),
    ("storage.k8s.io", "storageclasses"),
    ("", "serviceaccounts"),
    ("", "serviceaccounts/token"),
    (RBAC, "roles"),
    (RBAC, "rolebindings"),
    (RBAC, "clusterroles"),
    (RBAC, "clusterrolebindings"),
    (
        "admissionregistration.k8s.io",
        "validatingadmissionpolicies",
    ),
    (
        "admissionregistration.k8s.io",
        "validatingadmissionpolicybindings",
    ),
    ("coordination.k8s.io", "leases"),
    ("authorization.k8s.io", "selfsubjectaccessreviews"),
];

/// Verbs that the Studio must not have in a session namespace, each of them a
/// question of `packaging/kubernetes/can-i.sh`. A list of names is no proof
/// that there is nothing else.
pub const REFUSED_HERE: [Rule; 20] = [
    rule(
        "",
        "pods",
        &["update", "patch", "deletecollection"],
        Which::All,
    ),
    rule("", "pods/status", &["update", "patch"], Which::All),
    rule("", "pods/eviction", &["create"], Which::All),
    // A web socket asks with `get`, the older protocol with `create`.
    rule("", "pods/exec", &["create", "get"], Which::All),
    rule("", "pods/attach", &["create", "get"], Which::All),
    rule("", "pods/portforward", &["create", "get"], Which::All),
    rule(
        "",
        "pods/ephemeralcontainers",
        &["update", "patch"],
        Which::All,
    ),
    rule(
        "",
        "persistentvolumeclaims",
        &["update", "deletecollection"],
        Which::All,
    ),
    rule(
        "",
        "secrets",
        &["get", "list", "watch", "patch", "deletecollection"],
        Which::All,
    ),
    rule("", "events", CHANGE, Which::All),
    rule("", "configmaps", CHANGE, Which::All),
    rule("", "configmaps", &["list", "watch"], Which::All),
    rule("", "serviceaccounts", CHANGE, Which::All),
    rule("", "serviceaccounts/token", &["create"], Which::All),
    rule(RBAC, "roles", CHANGE, Which::All),
    rule(RBAC, "roles", &["bind", "escalate"], Which::All),
    rule(RBAC, "rolebindings", CHANGE, Which::All),
    rule("networking.k8s.io", "networkpolicies", CHANGE, Which::All),
    rule("coordination.k8s.io", "leases", &["create"], Which::All),
    rule(
        "",
        "namespaces",
        &["update", "patch", "delete"],
        Which::ItsNamespace,
    ),
];

/// The same for the whole cluster. What [`STORAGE_READBACK`] can give is not
/// among them.
pub const REFUSED_EVERYWHERE: [Rule; 12] = [
    rule("", "pods", &["create"], Which::All),
    rule("", "secrets", &["get", "list"], Which::All),
    rule(RBAC, "clusterroles", CHANGE, Which::All),
    rule(RBAC, "clusterroles", &["bind", "escalate"], Which::All),
    rule(RBAC, "clusterrolebindings", CHANGE, Which::All),
    rule(ADMISSION, "validatingadmissionpolicies", CHANGE, Which::All),
    rule(
        ADMISSION,
        "validatingadmissionpolicybindings",
        CHANGE,
        Which::All,
    ),
    rule("", "persistentvolumes", &["list", "delete"], Which::All),
    rule("", "nodes", &["get", "list"], Which::All),
    rule("", "nodes/proxy", &["get", "create"], Which::All),
    rule("", "namespaces", &["list", "create"], Which::All),
    rule("*", "*", &["*"], Which::All),
];

const CHANGE: &[&str] = &["create", "update", "patch", "delete"];
const ADMISSION: &str = "admissionregistration.k8s.io";

#[cfg(test)]
mod tests {
    use super::*;

    /// NT-KUBE-04a to NT-KUBE-04c, the part of the table.
    #[test]
    fn the_role_gives_nothing_that_is_refused() {
        for mode in [IdentityMode::Allocated, IdentityMode::Directory] {
            let role = role(mode);
            for rule in &role {
                assert!(!REFUSED.contains(&(rule.group, rule.resource)), "{rule:?}");
                assert!(!rule.verbs.contains(&"*") && !rule.resource.contains('*'));
            }
            let verbs = |resource: &str| {
                let of = role.iter().find(|r| r.resource == resource);
                of.map_or(&[][..], |r| r.verbs)
            };
            let here = REFUSED_HERE.iter().filter(|r| r.which == Which::All);
            for refused in here {
                let same = |r: &&Rule| {
                    (r.group, r.resource, r.which)
                        == (refused.group, refused.resource, refused.which)
                };
                let given = role.iter().filter(same).flat_map(|r| r.verbs);
                for verb in given {
                    assert!(!refused.verbs.contains(verb), "{verb} {refused:?}");
                }
            }
            // A pod is never changed and a Secret never read.
            assert!(
                !verbs("pods")
                    .iter()
                    .any(|v| ["update", "patch"].contains(v))
            );
            assert!(!verbs("secrets").iter().any(|v| READ.contains(v)));
            assert_eq!(
                verbs("configmaps").is_empty(),
                mode == IdentityMode::Allocated
            );
        }
    }

    #[test]
    fn the_cluster_role_only_reads() {
        let reads = |r: &Rule| r.verbs.iter().all(|v| READ.contains(v));
        assert!(READBACK.iter().chain(&STORAGE_READBACK).all(reads));
    }
}
