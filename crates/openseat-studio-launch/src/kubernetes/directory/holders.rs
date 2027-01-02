//! Whose rights reach to a pod beside the sessions or to the mapping of the
//! owners. The roles of the cluster say it (KUBE-04). A second holder is
//! a way round the admission policy, not a detail.

use k8s_openapi::api::authentication::v1::UserInfo;
use k8s_openapi::api::rbac::v1::{
    ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef, Subject as RbacSubject,
};
use openseat_studio_types::kubernetes::identity::Subject;
use openseat_studio_types::kubernetes::names::OWNER_MAPPING;
use std::collections::{BTreeMap, BTreeSet};

/// The kinds of which the cluster itself makes pods, with their API groups.
const WORKLOADS: [(&str, &str); 7] = [
    ("", "replicationcontrollers"),
    ("apps", "deployments"),
    ("apps", "statefulsets"),
    ("apps", "daemonsets"),
    ("apps", "replicasets"),
    ("batch", "jobs"),
    ("batch", "cronjobs"),
];
/// As whom somebody can act.
const PEOPLE: [&str; 3] = ["users", "groups", "serviceaccounts"];
const RBAC: &str = "rbac.authorization.k8s.io";
const RBAC_KINDS: [&str; 4] = [
    "roles",
    "rolebindings",
    "clusterroles",
    "clusterrolebindings",
];
const ADMISSION: &str = "admissionregistration.k8s.io";
/// Its kinds are all such objects.
const ANY: &str = "*";
const WRITE: [&str; 3] = ["create", "update", "patch"];
const REMOVE: [&str; 2] = ["delete", "deletecollection"];

/// A way to a pod of one's choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::kubernetes) enum Right {
    CreatePods,
    CreateWorkloads,
    WriteMapping,
    Impersonate,
    CreateTokens,
    WriteRoles,
    WriteAdmission,
}

impl Right {
    const fn text(self) -> &'static str {
        match self {
            Self::CreatePods => "creates pods",
            Self::CreateWorkloads => "creates workloads, which make pods",
            Self::WriteMapping => "writes the owner mapping",
            Self::Impersonate => "acts as others",
            Self::CreateTokens => "makes tokens of accounts",
            Self::WriteRoles => "writes roles or bindings",
            Self::WriteAdmission => "writes admission objects",
        }
    }
}

/// The roles and bindings that count in the session namespace.
#[derive(Clone, Debug, Default)]
pub(in crate::kubernetes) struct Grants {
    pub roles: Vec<Role>,
    pub bindings: Vec<RoleBinding>,
    pub cluster_roles: Vec<ClusterRole>,
    pub cluster_bindings: Vec<ClusterRoleBinding>,
}

/// Who the server is for the cluster.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::kubernetes) struct Myself {
    name: String,
    groups: Vec<String>,
}

/// What came out, in words for `check`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::kubernetes) struct Holders {
    /// Whoever has such a right and may not. With any the boundary is broken.
    pub others: Vec<String>,
    /// Those that the operator named, and behind them those that no cluster
    /// is without: `check` cuts a long text.
    pub exempt: Vec<String>,
}

fn has(list: Option<&Vec<String>>, wanted: &str) -> bool {
    list.is_some_and(|l| l.iter().any(|i| i == wanted || i == ANY))
}

/// Whether a rule reaches a kind. `pods/*` and `*/token` are written too.
fn reaches(rule: &PolicyRule, group: &str, resource: &str) -> bool {
    let kinds = rule.resources.as_ref();
    let part = resource.split_once('/').is_some_and(|(kind, part)| {
        has(kinds, &format!("{kind}/*")) || has(kinds, &format!("*/{part}"))
    });
    has(rule.api_groups.as_ref(), group) && (part || has(kinds, resource))
}

fn rights(rule: &PolicyRule) -> BTreeSet<Right> {
    let may = |verbs: &[&str]| verbs.iter().any(|v| has(Some(&rule.verbs), v));
    let change = || may(&WRITE) || may(&REMOVE);
    // A rule for other objects by their names does not reach the mapping.
    let names = rule.resource_names.as_deref().unwrap_or_default();
    let mapping = names.is_empty() || names.iter().any(|n| n == OWNER_MAPPING);
    let workload = || WORKLOADS.iter().any(|(g, r)| reaches(rule, g, r));
    let roles = || RBAC_KINDS.iter().any(|r| reaches(rule, RBAC, r));
    let admission = has(rule.api_groups.as_ref(), ADMISSION);
    [
        (
            Right::CreatePods,
            may(&["create"]) && reaches(rule, "", "pods"),
        ),
        (Right::CreateWorkloads, may(&["create"]) && workload()),
        (
            Right::WriteMapping,
            mapping && change() && reaches(rule, "", "configmaps"),
        ),
        // Many roles have every verb on a kind of their own, which nobody can
        // act as.
        (
            Right::Impersonate,
            may(&["impersonate"]) && PEOPLE.iter().any(|r| reaches(rule, "", r)),
        ),
        (
            Right::CreateTokens,
            may(&["create"]) && reaches(rule, "", "serviceaccounts/token"),
        ),
        (
            Right::WriteRoles,
            roles() && (may(&WRITE) || may(&["bind", "escalate"])),
        ),
        (Right::WriteAdmission, admission && change()),
    ]
    .into_iter()
    .filter_map(|(right, is_given)| is_given.then_some(right))
    .collect()
}

/// A subject of a binding as the configuration would name it. A service
/// account can be written as the user that it is, too.
fn subject(of: &RbacSubject) -> Subject {
    match of.kind.as_str() {
        "ServiceAccount" => Subject::ServiceAccount {
            namespace: of.namespace.clone().unwrap_or_default(),
            name: of.name.clone(),
        },
        "Group" => Subject::Group(of.name.clone()),
        _ => user(&of.name),
    }
}

fn user(name: &str) -> Subject {
    let account = name.strip_prefix("system:serviceaccount:");
    match account.and_then(|a| a.split_once(':')) {
        Some((namespace, name)) => Subject::ServiceAccount {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        },
        None => Subject::User(name.to_owned()),
    }
}

/// The holders that every cluster has (DL-432). The two names at the end are
/// compared whole: a pattern would exempt users of other names. The binding of
/// k3s has a namespace beside its user, which is no part of the name.
fn is_of_the_cluster(who: &Subject) -> bool {
    match who {
        Subject::Group(name) => {
            name == "system:masters" || name == "system:serviceaccounts:kube-system"
        }
        Subject::ServiceAccount { namespace, .. } => namespace == "kube-system",
        Subject::User(name) => {
            name.starts_with("system:kube-")
                || name == "kube-apiserver"
                || name == "k3s-cloud-controller-manager"
        }
    }
}

impl Myself {
    pub fn of(info: UserInfo) -> Self {
        Self {
            name: info.username.unwrap_or_default(),
            groups: info.groups.unwrap_or_default(),
        }
    }

    /// Whether it is known who the server is at all.
    pub fn is_known(&self) -> bool {
        !self.name.is_empty()
    }

    fn is_alone(&self, who: &Subject) -> bool {
        *who == user(&self.name)
    }

    fn is_in(&self, who: &Subject) -> bool {
        self.is_alone(who) || matches!(who, Subject::Group(g) if self.groups.contains(g))
    }
}

impl Grants {
    fn rules(&self, reference: &RoleRef) -> &[PolicyRule] {
        let named = |m: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta| {
            m.name.as_deref() == Some(reference.name.as_str())
        };
        let rules = if reference.kind == "Role" {
            let role = self.roles.iter().find(|r| named(&r.metadata));
            role.and_then(|r| r.rules.as_deref())
        } else {
            let role = self.cluster_roles.iter().find(|r| named(&r.metadata));
            role.and_then(|r| r.rules.as_deref())
        };
        rules.unwrap_or_default()
    }

    /// Every subject with one of the rights, and which it has.
    fn holders(&self) -> BTreeMap<Subject, BTreeSet<Right>> {
        let here = self.bindings.iter().map(|b| (&b.role_ref, &b.subjects));
        let everywhere = self.cluster_bindings.iter();
        let everywhere = everywhere.map(|b| (&b.role_ref, &b.subjects));
        let mut out: BTreeMap<Subject, BTreeSet<Right>> = BTreeMap::new();
        for (role, subjects) in here.chain(everywhere) {
            let given: BTreeSet<_> = self.rules(role).iter().flat_map(rights).collect();
            if given.is_empty() {
                continue;
            }
            for of in subjects.iter().flatten() {
                out.entry(subject(of)).or_default().extend(&given);
            }
        }
        out
    }

    /// Judges every holder. `operators` are the subjects that the
    /// configuration names.
    pub fn judge(&self, myself: &Myself, operators: &[Subject]) -> Holders {
        let mut out = Holders::default();
        let mut of_the_cluster = Vec::new();
        if myself.groups.iter().any(|g| g == "system:masters") {
            // No role limits this group, whatever the bindings say.
            out.others.push(format!(
                "the Studio itself ({}): is in the group system:masters",
                myself.name
            ));
        }
        for (who, rights) in self.holders() {
            // The one right of the Studio, and by a grant to it alone.
            let is_own = |r: &Right| *r == Right::CreatePods && myself.is_alone(&who);
            let is_named = operators.contains(&who);
            let is_mine = myself.is_in(&who);
            let left: Vec<_> = rights
                .iter()
                .filter(|r| !is_own(r))
                .map(|r| r.text())
                .collect();
            if left.is_empty() {
                continue;
            }
            let itself = if is_mine { "the Studio itself, " } else { "" };
            let line = format!("{itself}{who}: {}", left.join(", "));
            // An exemption never covers the Studio.
            if is_named && !is_mine {
                out.exempt.push(line);
            } else if is_of_the_cluster(&who) && !is_mine {
                of_the_cluster.push(line);
            } else {
                out.others.push(line);
            }
        }
        out.exempt.extend(of_the_cluster);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{grants, myself};
    use super::*;
    use serde_json::{Value, json};

    /// A cluster with one more grant.
    fn with(who: Value, rule: Value) -> Grants {
        let mut grants = grants();
        let role = json!({"metadata": {"name": "more"}, "rules": [rule]});
        grants
            .cluster_roles
            .push(serde_json::from_value(role).unwrap());
        let binding = json!({
            "metadata": {"name": "more"},
            "roleRef": {"apiGroup": RBAC, "kind": "ClusterRole", "name": "more"},
            "subjects": [who],
        });
        let binding = serde_json::from_value(binding).unwrap();
        grants.cluster_bindings.push(binding);
        grants
    }

    fn builder() -> Value {
        json!({"kind": "ServiceAccount", "namespace": "tools", "name": "builder"})
    }

    #[test]
    fn a_cluster_as_it_is_installed_has_no_other_holder() {
        let found = grants().judge(&myself(), &[]);
        assert_eq!(found.others, [""; 0]);
        let masters = "group:system:masters";
        assert!(found.exempt.iter().any(|e| e.starts_with(masters)));
    }

    /// AT-IDEN-07-5: a second holder is named, and is exempt only where the
    /// operator says so.
    #[test]
    fn at_iden_07_5_each_way_to_a_pod_makes_a_holder() {
        let ways = [
            ("", "pods", "create", "creates pods"),
            ("*", "*", "*", "creates pods"),
            ("apps", "deployments", "create", "workloads"),
            ("batch", "cronjobs", "create", "workloads"),
            ("", "replicationcontrollers", "create", "workloads"),
            ("", "configmaps", "patch", "owner mapping"),
            ("", "configmaps", "delete", "owner mapping"),
            ("", "serviceaccounts", "impersonate", "acts as others"),
            ("", "users", "*", "acts as others"),
            ("", "serviceaccounts/token", "create", "tokens"),
            ("", "*/token", "create", "tokens"),
            (RBAC, "rolebindings", "create", "roles"),
            (RBAC, "clusterroles", "escalate", "roles"),
            (
                ADMISSION,
                "validatingadmissionpolicybindings",
                "delete",
                "admission",
            ),
            (
                ADMISSION,
                "mutatingwebhookconfigurations",
                "patch",
                "admission",
            ),
        ];
        for (group, resource, verb, says) in ways {
            let rule = json!({"apiGroups": [group], "resources": [resource], "verbs": [verb]});
            let grants = with(builder(), rule);
            let found = grants.judge(&myself(), &[]).others;
            assert_eq!(found.len(), 1, "{resource} {verb}");
            assert!(found[0].starts_with("serviceaccount:tools/builder: "));
            assert!(found[0].contains(says), "{}", found[0]);
            let named = Subject::parse("serviceaccount:tools/builder").unwrap();
            let found = grants.judge(&myself(), &[named]);
            assert!(found.others.is_empty());
            // A long list is cut, so the one that somebody chose stands first.
            assert!(
                found.exempt[0].contains("tools/builder"),
                "{:?}",
                found.exempt
            );
        }
    }

    #[test]
    fn a_right_that_leads_nowhere_makes_nobody_a_holder() {
        for (group, resource, verb) in [
            ("", "pods", "get"),
            ("", "pods/log", "create"),
            ("apps", "pods", "create"),
            ("apps", "deployments", "patch"),
            ("", "configmaps", "get"),
            ("", "nodes", "*"),
            ("cert-manager.io", "certificates", "*"),
            (RBAC, "roles", "list"),
            (ADMISSION, "validatingadmissionpolicies", "watch"),
        ] {
            let rule = json!({"apiGroups": [group], "resources": [resource], "verbs": [verb]});
            let found = with(builder(), rule).judge(&myself(), &[]);
            assert!(found.others.is_empty(), "{resource} {verb}");
        }
        let elsewhere = json!({
            "apiGroups": [""], "resources": ["configmaps"], "verbs": ["update"],
            "resourceNames": ["leader"],
        });
        assert!(
            with(builder(), elsewhere)
                .judge(&myself(), &[])
                .others
                .is_empty()
        );
    }

    /// DL-432: the two last names count whole.
    #[test]
    fn the_holders_of_every_cluster_are_exempt_by_their_whole_name() {
        let rule = json!({"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]});
        for (kind, name, is_exempt) in [
            ("User", "kube-apiserver", true),
            ("User", "k3s-cloud-controller-manager", true),
            ("User", "kube-system/k3s-cloud-controller-manager", false),
            ("User", "system:kube-scheduler", true),
            ("User", "system:serviceaccount:kube-system:x", true),
            ("Group", "system:serviceaccounts:kube-system", true),
            ("User", "kube-apiserver2", false),
            ("User", "kube-system/other", false),
            ("User", "system:serviceaccount:tools:x", false),
            ("Group", "kube-apiserver", false),
            ("Group", "system:serviceaccounts", false),
            ("Group", "system:authenticated", false),
        ] {
            let found = with(json!({"kind": kind, "name": name}), rule.clone());
            let found = found.judge(&myself(), &[]);
            assert_eq!(found.others.is_empty(), is_exempt, "{kind} {name}");
        }
    }

    /// NT-KUBE-03c: the Studio must not write the mapping, by whatever grant,
    /// and no exemption helps it.
    #[test]
    fn nt_kube_03c_a_mapping_that_the_studio_writes_is_found() {
        let write = json!({"apiGroups": [""], "resources": ["configmaps"], "verbs": ["update"]});
        for who in [
            json!({"kind": "ServiceAccount", "namespace": "studio", "name": "openseat-studio-control"}),
            json!({"kind": "User", "name": "system:serviceaccount:studio:openseat-studio-control"}),
            json!({"kind": "Group", "name": "system:serviceaccounts:studio"}),
            json!({"kind": "Group", "name": "system:authenticated"}),
        ] {
            let operators: Vec<_> = [
                "serviceaccount:studio/openseat-studio-control",
                "group:system:authenticated",
                "group:system:serviceaccounts:studio",
            ]
            .iter()
            .filter_map(|t| Subject::parse(t))
            .collect();
            let found = with(who.clone(), write.clone()).judge(&myself(), &operators);
            assert_eq!(found.others.len(), 1, "{who}");
            assert!(found.others[0].starts_with("the Studio itself, "));
            assert!(found.others[0].contains("owner mapping"));
        }
        // Pods are its own right, but not that of a whole group.
        let pods = json!({"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]});
        let group = json!({"kind": "Group", "name": "system:serviceaccounts:studio"});
        assert_eq!(with(group, pods).judge(&myself(), &[]).others.len(), 1);
    }

    #[test]
    fn a_server_that_is_an_administrator_is_found() {
        let root = Myself {
            name: "system:admin".into(),
            groups: vec!["system:masters".into(), "system:authenticated".into()],
        };
        let found = Grants::default().judge(&root, &[]);
        assert!(found.others[0].contains("system:masters"));
        assert!(root.is_known() && !Myself::default().is_known());
    }
}
