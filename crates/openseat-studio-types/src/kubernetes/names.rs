//! Names in the cluster.

use crate::id::UserId;

/// The oldest version of Kubernetes that is supported (KINS-01).
pub const OLDEST_CLUSTER: (u32, u32) = (1, 33);

/// The label with the user that a pod belongs to, which the admission policy
/// reads (KUBE-04). A label proves nothing by itself.
pub const LABEL_OWNER: &str = "studio.openseat.eu/owner";
/// The label with the user that a home claim belongs to (HOME-02).
pub const LABEL_USER: &str = "studio.openseat.eu/user-id";

/// The service account of the server.
pub const CONTROL_ACCOUNT: &str = "openseat-studio-control";
/// The Role of the server in a session namespace, and its RoleBinding.
pub const CONTROL_ROLE: &str = CONTROL_ACCOUNT;
/// The service account that a session pod names, unless the operator has
/// another one. It has no rights.
pub const SESSION_ACCOUNT: &str = "openseat-studio-session-account";
/// The ClusterRole with which directory mode reads the cluster (KINS-05).
pub const READBACK_ROLE: &str = "openseat-studio-directory-readback";
/// The read-only ClusterRole that an operator may add (KINS-02).
pub const STORAGE_READBACK_ROLE: &str = "openseat-studio-storage-readback";

/// The policy that lets nothing in or out.
pub const POLICY_DENY: &str = "openseat-studio-default-deny";
/// The policy that opens the way to the resolver of the cluster.
pub const POLICY_DNS: &str = "openseat-studio-allow-dns";
/// The policy that opens the way to `agent.url`.
pub const POLICY_AGENT: &str = "openseat-studio-allow-agent";
/// The policy that opens `egress_destinations`. It is there only where that
/// list has an entry.
pub const POLICY_EGRESS: &str = "openseat-studio-allow-egress";
/// Every network policy of the Studio (KINS-04).
pub const POLICIES: [&str; 4] = [POLICY_DENY, POLICY_DNS, POLICY_AGENT, POLICY_EGRESS];

/// The admission policy of directory mode (KUBE-04).
pub const ADMISSION_POLICY: &str = "openseat-studio-directory-identity";
/// The ConfigMap that says which ids a user has.
pub const OWNER_MAPPING: &str = "openseat-studio-owner-mapping";
/// The key of that ConfigMap that is no user: it holds the name of the claim
/// with everybody's homes.
pub const SHARED_HOME_KEY: &str = "shared-home-claim";

/// The labels of the namespace that make the cluster judge each pod.
pub const POD_SECURITY_LABELS: [&str; 3] = [
    "pod-security.kubernetes.io/enforce",
    "pod-security.kubernetes.io/audit",
    "pod-security.kubernetes.io/warn",
];
/// Their value.
pub const POD_SECURITY_LEVEL: &str = "restricted";

/// The label of the nodes that have this AppArmor profile, which
/// `packaging/kubernetes/apparmor/load.sh` sets with the value
/// [`APPARMOR_LOADED`].
#[must_use]
pub fn apparmor_label(profile: &str) -> String {
    format!("{APPARMOR_PREFIX}{profile}")
}
/// How the name of that label begins.
pub const APPARMOR_PREFIX: &str = "apparmor.studio.openseat.eu/";
/// Its value.
pub const APPARMOR_LOADED: &str = "loaded";

/// The variable by which the manifests tell the server how many replicas
/// there are (TOPO-02).
pub const REPLICAS_ENV: &str = "OPENSEAT_STUDIO_REPLICAS";

/// How the name of a pod begins that is submitted as a dry run only.
pub const PROBE_POD_PREFIX: &str = "openseat-studio-probe-";

/// What binds the admission policy to a namespace of sessions.
#[must_use]
pub fn admission_binding(namespace: &str) -> String {
    format!("{ADMISSION_POLICY}-{namespace}")
}

/// The Secret with the bootstrap material of one generation. The pod has the
/// name of the object, and that of a dry run has another one.
#[must_use]
pub fn bootstrap_secret(pod: &impl std::fmt::Display) -> String {
    format!("{pod}-bootstrap")
}

/// The claim with the home of one user in allocated mode. Whose it is, its
/// labels and the store say, and never this name alone.
#[must_use]
pub fn home_claim(user: UserId) -> String {
    format!("openseat-studio-home-{}", user.to_string().replace('-', ""))
}

/// Whether the text can name a namespace: a label of DNS.
#[must_use]
pub fn is_namespace(text: &str) -> bool {
    let good = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
    (1..=63).contains(&text.len())
        && text.bytes().all(good)
        && !text.starts_with('-')
        && !text.ends_with('-')
}

/// Whether the text can be the name of a label, behind its prefix.
#[must_use]
pub fn is_label_name(text: &str) -> bool {
    let inner = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
    let is_end = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
    let bytes = text.as_bytes();
    bytes.len() <= 63
        && bytes.iter().copied().all(inner)
        && is_end(bytes.first())
        && is_end(bytes.last())
}

/// Whether the text can name an account, a claim or a storage class: labels
/// of DNS with dots between them.
#[must_use]
pub fn is_object_name(text: &str) -> bool {
    text.len() <= 253 && text.split('.').all(is_namespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_objects_are_derived() {
        let object = crate::Handle::random().unwrap().object_name(3);
        let secret = bootstrap_secret(&object);
        assert!(secret.starts_with("s-") && secret.ends_with("-g3-bootstrap"));
        let user = UserId::new();
        let claim = home_claim(user);
        assert_eq!(claim.len(), "openseat-studio-home-".len() + 32);
        assert!(is_namespace(&claim), "{claim}");
        assert_eq!(
            admission_binding("sessions"),
            "openseat-studio-directory-identity-sessions"
        );
    }

    #[test]
    fn a_profile_has_a_label() {
        assert_eq!(
            apparmor_label("studio-1"),
            "apparmor.studio.openseat.eu/studio-1"
        );
        let longest = "a".repeat(63);
        for good in ["a", "openseat-studio-session-1", "A_b.c", &longest] {
            assert!(is_label_name(good), "{good}");
        }
        for bad in [
            "",
            "-a",
            "a-",
            "a/b",
            "a b",
            "//&unconfined",
            &"a".repeat(64),
        ] {
            assert!(!is_label_name(bad), "{bad}");
        }
    }

    #[test]
    fn a_name_has_the_form_that_the_cluster_takes() {
        assert!(is_namespace("a") && is_namespace("openseat-studio-sessions"));
        assert!(is_object_name("fast.example.com") && !is_namespace("fast.example.com"));
        for bad in [
            "",
            "-a",
            "a-",
            "A",
            "a_b",
            "a/b",
            "a..b",
            ".a",
            &"a".repeat(64),
        ] {
            assert!(!is_namespace(bad) && !is_object_name(bad), "{bad}");
        }
    }
}
