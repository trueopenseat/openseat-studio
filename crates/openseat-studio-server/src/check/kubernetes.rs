//! The report about the clusters: CHK-KUBE (KINS-06, TOPO-02). The launcher
//! asks the cluster, and the two probes that read the configuration and the
//! store are here.

use super::Surroundings;
use super::report::{Area, Probe, with_code};
use openseat_studio_store::model::Lease;
use openseat_studio_types::config::{Config, Homes, Kubernetes};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::kubernetes::names::REPLICAS_ENV;
use openseat_studio_types::time::Timestamp;
use std::fmt::Display;
use std::time::Duration;

/// The probes that contact the cluster, so they run only when they are asked
/// for.
pub(super) const OF_THE_CLUSTER: [&str; 6] = [
    "CHK-KUBE-01",
    "CHK-KUBE-02",
    "CHK-KUBE-03",
    "CHK-KUBE-04",
    "CHK-KUBE-05",
    "CHK-KUBE-06",
];
const SETTINGS: &str = "CHK-KUBE-07";
const REPLICAS: &str = "CHK-KUBE-08";

/// How long the store may take to say who holds its lease.
const STORE: Duration = Duration::from_secs(10);
/// The variable that every pod has.
const IN_A_CLUSTER: &str = "KUBERNETES_SERVICE_HOST";

pub(super) async fn probes(
    config: &Config,
    around: &Surroundings,
    external: bool,
    out: &mut Vec<Probe>,
) {
    let mut is_there = false;
    for backend in &config.backends {
        let Some(kube) = &backend.kubernetes else {
            continue;
        };
        is_there = true;
        let name = &backend.name;
        if external {
            let mut all = around.backends.kubernetes();
            if let Some((_, launcher)) = all.find(|(n, _)| n == name) {
                let results = launcher.probe_cluster().await;
                out.extend(results.into_iter().map(|r| Probe::of_backend(name, r)));
            }
        }
        out.push(settings(name, kube));
    }
    if is_there {
        let seen = Seen {
            count: std::env::var(REPLICAS_ENV).ok(),
            in_a_cluster: std::env::var_os(IN_A_CLUSTER).is_some(),
            lease: lease(around).await,
        };
        out.push(replicas(config, seen, around.clock.now()));
    }
}

fn list<T: Display>(all: &[T]) -> String {
    if all.is_empty() {
        return "empty".to_owned();
    }
    let all: Vec<String> = all.iter().map(ToString::to_string).collect();
    all.join(", ")
}

/// CHK-KUBE-07: the keys of one backend as they stand. What is wrong in them
/// never gets here, for the configuration is refused (CHK-CFG-01).
fn settings(name: &str, kube: &Kubernetes) -> Probe {
    let on = |is: bool| if is { "true" } else { "false" };
    let mut warnings = Vec::new();
    if kube.may_reach_the_cluster() {
        warnings.push(
            "egress_destinations has a default route and cluster_cidrs is empty: where pods, \
             services, nodes or the API have public addresses, sessions reach them",
        );
    }
    if kube.skip_tls_verify {
        warnings.push(
            "allow_insecure_skip_tls_verify is true: the certificate of the Kubernetes API is not \
             checked, for development only",
        );
    }
    if kube.unverified_network_policy {
        warnings.push(
            "allow_insecure_unverified_network_policy is true: sessions start in a cluster that was \
             not shown to keep them apart",
        );
    }
    let mut facts = vec![format!("identity_mode {}", kube.identity_mode().as_str())];
    let mut user_namespaces = false;
    match &kube.homes {
        Homes::Allocated {
            storage_class,
            claim_size,
        } => facts.push(format!(
            "storage_class {storage_class}, home_claim_size {claim_size}"
        )),
        Homes::Directory {
            claim,
            servers,
            operator_subjects,
            user_namespaces: is_on,
        } => {
            user_namespaces = *is_on;
            facts.push(format!(
                "shared_home_claim {claim}, shared_home_servers {}, operator_subjects {}",
                list(servers),
                list(operator_subjects)
            ));
        }
    }
    facts.push(format!(
        "egress_destinations {}, cluster_cidrs {}, none of which reaches the metadata of a cloud",
        list(&kube.egress_destinations),
        list(&kube.cluster_cidrs)
    ));
    facts.push(format!(
        "require_supplemental_groups_policy {}, directory_user_namespaces {}, apparmor_profile {}",
        on(kube.require_supplemental_groups_policy),
        on(user_namespaces),
        kube.apparmor_profile
            .as_deref()
            .unwrap_or("that of the runtime")
    ));
    let facts = format!("backend {name}: {}", facts.join("; "));
    let mut warnings = warnings.into_iter();
    let probe = match warnings.next() {
        None => Probe::ok(SETTINGS, Area::Backends, facts),
        Some(first) => {
            let first =
                Probe::warning(SETTINGS, Area::Backends, format!("backend {name}: {first}"));
            let all = warnings.fold(first, |p, w| p.and(format!("backend {name}: {w}")));
            all.and(facts)
        }
    };
    probe.about(name)
}

/// What the store says of its lease.
enum Held {
    /// There is no store yet, or nobody has served with it.
    Nobody,
    By(Lease),
    Unknown(Error),
    Late,
}

/// What CHK-KUBE-08 looks at beside the configuration.
struct Seen {
    count: Option<String>,
    in_a_cluster: bool,
    lease: Held,
}

async fn lease(around: &Surroundings) -> Held {
    let store = match &around.store {
        Ok(Some(store)) => store,
        Ok(None) => return Held::Nobody,
        Err(error) => return Held::Unknown(error.clone()),
    };
    match tokio::time::timeout(STORE, store.facts()).await {
        Err(_) => Held::Late,
        Ok(Err(error)) => Held::Unknown(error),
        Ok(Ok(facts)) => facts.lease.map_or(Held::Nobody, Held::By),
    }
}

/// CHK-KUBE-08: whether the store takes as many replicas as there are. Only
/// the manifests know the number, and they tell it in a variable.
fn replicas(config: &Config, seen: Seen, now: Timestamp) -> Probe {
    let kind = config.store.kind();
    let is_shared = config.store.url_file.is_some();
    let count = seen.count.as_deref().map(str::trim);
    let number = count.and_then(|c| c.parse::<u32>().ok());
    if let Some(number) = number.filter(|n| *n > 1 && !is_shared) {
        return Probe::problem(
            REPLICAS,
            Area::Backends,
            format!(
                "there are {number} replicas, and store.kind is {kind}, a file that one server alone \
                 can use ({})",
                ErrorCode::ConfigBadValue
            ),
            "set store.kind to \"postgres\" with store.url_file, or the number of replicas to 1",
        );
    }
    let holder = match seen.lease {
        Held::Nobody => "none".to_owned(),
        Held::By(lease) if lease.expires_at > now => {
            format!("{}, until {}", lease.holder, lease.expires_at)
        }
        Held::By(lease) => format!(
            "none, the last one was {} until {}",
            lease.holder, lease.expires_at
        ),
        Held::Unknown(error) => {
            return Probe::not_run(
                REPLICAS,
                Area::Backends,
                format!(
                    "which replica holds the lease of the store is not known: {}",
                    with_code(&error)
                ),
                "see CHK-CFG-07",
            );
        }
        Held::Late => {
            return Probe::not_run(
                REPLICAS,
                Area::Backends,
                format!(
                    "the store did not say within {} seconds which replica holds its lease",
                    STORE.as_secs()
                ),
                "look at the database, and run the command again",
            );
        }
    };
    let rest = format!("store.kind is {kind}; holder of the lease: {holder}");
    match (count, number) {
        (_, Some(number)) => Probe::ok(
            REPLICAS,
            Area::Backends,
            format!("replicas: {number}; {rest}"),
        ),
        (Some(_), None) => Probe::warning(
            REPLICAS,
            Area::Backends,
            format!("replica count not given: {REPLICAS_ENV} holds no number; {rest}"),
        ),
        (None, _) if seen.in_a_cluster => Probe::warning(
            REPLICAS,
            Area::Backends,
            format!(
                "replica count not given: the manifests set {REPLICAS_ENV}, and it is not there; {rest}"
            ),
        ),
        (None, _) => Probe::ok(
            REPLICAS,
            Area::Backends,
            format!("the Studio runs outside of a cluster, so no manifest counts it; {rest}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::id::InstanceId;
    use openseat_studio_types::launcher::ProbeOutcome::{
        self, NotAttempted, Ok as Good, Problem, Warning,
    };

    const FILE: &str = r#"
[server]
host = "studio.example.com"
[content]
domain = "content.example.org"
[agent]
url = "https://studio.example.com/api/v1/agent/connect"
trust_anchor = "/ca.pem"
"#;
    const ALLOCATED: &str = r#"
[[backends]]
name = "cluster"
kind = "kubernetes"
default = true
session_namespace = "sessions"
storage_class = "fast"
agent_image = "registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;
    const DIRECTORY: &str = r#"
[[backends]]
name = "campus"
kind = "kubernetes"
default = true
identity_mode = "directory"
session_namespace = "campus"
shared_home_claim = "homes"
shared_home_servers = ["10.20.0.5"]
operator_subjects = ["user:backup"]
agent_image = "registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;

    fn of(backend: &str, more: &str) -> (ProbeOutcome, String) {
        let config = Config::parse(&format!("{FILE}{backend}{more}")).unwrap();
        let entry = &config.backends[0];
        let probe = settings(&entry.name, entry.kubernetes.as_ref().unwrap());
        assert_eq!(probe.backend.as_ref(), Some(&entry.name));
        (probe.outcome, probe.lines.join("; "))
    }

    #[test]
    fn the_settings_of_a_cluster_are_told_as_they_stand() {
        let (outcome, text) = of(ALLOCATED, "");
        assert_eq!(outcome, Good);
        for word in [
            "identity_mode allocated",
            "storage_class fast",
            "egress_destinations empty",
            "require_supplemental_groups_policy false",
            "directory_user_namespaces false",
            "apparmor_profile that of the runtime",
        ] {
            assert!(text.contains(word), "{word}: {text}");
        }
        let (outcome, text) = of(
            DIRECTORY,
            "directory_user_namespaces = true\napparmor_profile = \"studio\"\n",
        );
        assert_eq!(outcome, Good);
        for word in [
            "shared_home_claim homes",
            "10.20.0.5",
            "backup",
            "directory_user_namespaces true",
            "apparmor_profile studio",
        ] {
            assert!(text.contains(word), "{word}: {text}");
        }
    }

    #[test]
    fn a_weak_setting_is_a_warning_that_names_it() {
        for (more, word) in [
            (
                "egress_destinations = [\"0.0.0.0/0\"]\n",
                "cluster_cidrs is empty",
            ),
            (
                "allow_insecure_skip_tls_verify = true\n",
                "allow_insecure_skip_tls_verify is true",
            ),
            (
                "allow_insecure_unverified_network_policy = true\n",
                "allow_insecure_unverified_network_policy is true",
            ),
        ] {
            let (outcome, text) = of(ALLOCATED, more);
            assert_eq!(outcome, Warning, "{text}");
            assert!(text.contains(word), "{text}");
        }
        let named =
            "egress_destinations = [\"0.0.0.0/0\"]\ncluster_cidrs = [\"198.51.100.0/24\"]\n";
        assert_eq!(of(ALLOCATED, named).0, Good);
    }

    const SQLITE: &str = "";
    const POSTGRES: &str = "[store]\nkind = \"postgres\"\nurl_file = \"/run/store-url\"\n";

    fn counted(store: &str, count: Option<&str>, in_a_cluster: bool, lease: Held) -> Probe {
        let config = Config::parse(&format!("{FILE}{store}{ALLOCATED}")).unwrap();
        let seen = Seen {
            count: count.map(str::to_owned),
            in_a_cluster,
            lease,
        };
        let probe = replicas(&config, seen, Timestamp::from_millis(1_000));
        assert_eq!(probe.backend, None);
        probe
    }

    /// AT-DEPL-05-6.
    #[test]
    fn several_replicas_need_the_database() {
        let found = counted(SQLITE, Some("2"), true, Held::Nobody);
        assert_eq!(found.outcome, Problem);
        assert!(found.lines[0].contains("config.bad_value"), "{found:?}");
        let found = counted(SQLITE, Some("1"), true, Held::Nobody);
        assert_eq!(found.outcome, Good);
        assert!(found.lines[0].contains("lease: none"), "{found:?}");
        let lease = |end| {
            Held::By(Lease {
                holder: InstanceId::new(),
                epoch: 3,
                acquired_at: Timestamp::from_millis(0),
                expires_at: Timestamp::from_millis(end),
            })
        };
        let found = counted(POSTGRES, Some("3"), true, lease(2_000));
        assert_eq!(found.outcome, Good);
        assert!(found.lines[0].contains("replicas: 3"), "{found:?}");
        assert!(!found.lines[0].contains("none"), "{found:?}");
        let found = counted(POSTGRES, Some("3"), true, lease(500));
        assert!(
            found.lines[0].contains("lease: none, the last"),
            "{found:?}"
        );
    }

    #[test]
    fn a_number_that_nobody_gave_is_told() {
        for count in [None, Some("many"), Some("")] {
            let found = counted(POSTGRES, count, true, Held::Nobody);
            assert_eq!(found.outcome, Warning, "{count:?}");
            assert!(
                found.lines[0].contains("replica count not given"),
                "{found:?}"
            );
        }
        assert_eq!(counted(SQLITE, None, false, Held::Nobody).outcome, Good);
    }

    /// AT-DEPL-05-6.
    #[test]
    fn a_store_that_says_nothing_is_not_taken_for_good() {
        let silent = Error::of(ErrorCode::StoreUnavailable);
        let found = counted(POSTGRES, Some("3"), true, Held::Unknown(silent));
        assert_eq!(found.outcome, NotAttempted);
        assert!(found.counts_as_problem());
        let found = counted(POSTGRES, Some("3"), true, Held::Late);
        assert_eq!(found.outcome, NotAttempted);
        assert!(found.counts_as_problem());
        assert!(found.lines[0].contains("10 seconds"), "{found:?}");
    }
}
