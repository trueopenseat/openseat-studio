//! Whose a binding is: that of the sessions, or that of the Studio itself.

use k8s_openapi::api::rbac::v1::{ClusterRoleBinding, RoleBinding, RoleRef, Subject};

/// The groups of which every service account is one.
const EVERY_ACCOUNT: [&str; 3] = [
    "system:serviceaccounts",
    "system:authenticated",
    "system:unauthenticated",
];

/// How a binding reaches an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Reach {
    /// By a group that every account of the cluster is in.
    Everybody,
    /// By its own name, or as one of the accounts of its namespace.
    Itself,
}

/// One binding, whatever its kind.
pub(super) struct Bound {
    /// `binding NAME` or `cluster binding NAME`.
    pub name: String,
    pub role: RoleRef,
    subjects: Vec<Subject>,
}

impl Bound {
    /// How it reaches the user of this name in these groups.
    pub fn reaches(&self, user: &str, groups: &[String]) -> Option<Reach> {
        let of = |s: &Subject| match s.kind.as_str() {
            "ServiceAccount" => {
                let namespace = s.namespace.as_deref().unwrap_or_default();
                (user == account(namespace, &s.name)).then_some(Reach::Itself)
            }
            "Group" if EVERY_ACCOUNT.contains(&s.name.as_str()) => Some(Reach::Everybody),
            "Group" => groups.contains(&s.name).then_some(Reach::Itself),
            _ => (s.name == user).then_some(Reach::Itself),
        };
        self.subjects.iter().filter_map(of).max()
    }

    /// Whether the cluster itself brings it. Every account has these, and they
    /// open nothing but the discovery of the API.
    pub fn is_of_the_cluster(&self) -> bool {
        self.role.name.starts_with("system:")
    }
}

impl From<RoleBinding> for Bound {
    fn from(of: RoleBinding) -> Self {
        let (name, space) = (of.metadata.name, of.metadata.namespace);
        let (name, space) = (name.unwrap_or_default(), space.unwrap_or_default());
        Self {
            name: format!("the RoleBinding {space}/{name}"),
            role: of.role_ref,
            subjects: of.subjects.unwrap_or_default(),
        }
    }
}

impl From<ClusterRoleBinding> for Bound {
    fn from(of: ClusterRoleBinding) -> Self {
        Self {
            name: format!(
                "the ClusterRoleBinding {}",
                of.metadata.name.unwrap_or_default()
            ),
            role: of.role_ref,
            subjects: of.subjects.unwrap_or_default(),
        }
    }
}

/// The user that a service account is.
pub(super) fn account(namespace: &str, name: &str) -> String {
    format!("system:serviceaccount:{namespace}:{name}")
}

/// The group of the accounts of a namespace.
pub(super) fn accounts_of(namespace: &str) -> String {
    format!("system:serviceaccounts:{namespace}")
}
