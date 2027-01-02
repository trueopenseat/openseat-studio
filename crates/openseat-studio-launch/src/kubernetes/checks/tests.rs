//! The probes against a cluster in memory: what each says of a good one, of
//! each fault, and of what it may not see.

use super::super::directory::tests as campus;
use super::super::fake_api::Fault;
use super::super::tests::{CONFIG, Cluster, cluster_of, good_of, policy, request, soon};
use super::*;
use ProbeOutcome::{NotAttempted, Ok as Good, Problem, Warning};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::id::UserId;
use openseat_studio_types::kubernetes::evidence::{
    Attempt, Family, NetworkEvidence, Reached, Target,
};
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::names::{
    CONTROL_ROLE, LABEL_USER, POLICY_DENY, POLICY_DNS, home_claim,
};
use openseat_studio_types::kubernetes::role::{READBACK, Rule, STORAGE_READBACK, Which, role};
use openseat_studio_types::names::LABEL_INSTALLATION;
use serde_json::{Value, json};
use std::time::Duration;

const FORBIDDEN: Fault = Fault::Refused(403, "Forbidden", "the account may not");
const RBAC: &str = "/apis/rbac.authorization.k8s.io/v1";
const MYSELF: &str = "system:serviceaccount:openseat-studio:openseat-studio-control";

fn rules(table: &[Rule]) -> Value {
    let of = |r: &Rule| {
        let mut out = json!({"apiGroups": [r.group], "resources": [r.resource], "verbs": r.verbs});
        match r.which {
            Which::All => {}
            Which::Named(name) => out["resourceNames"] = json!([name]),
            Which::ItsNamespace => out["resourceNames"] = json!(["sessions"]),
        }
        out
    };
    table.iter().map(of).collect()
}

fn binding(name: &str, kind: &str, role: &str, subject: &Value) -> Value {
    json!({"metadata": {"name": name}, "subjects": [subject],
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": role}})
}

fn studio() -> Value {
    json!({"kind": "ServiceAccount", "name": "openseat-studio-control", "namespace": "openseat-studio"})
}

fn in_sessions(mut object: Value) -> Value {
    object["metadata"]["namespace"] = json!("sessions");
    object
}

/// A cluster whose Studio may read everything, and in which all is well.
async fn open() -> Cluster {
    open_of(CONFIG).await
}

async fn open_of(config: &str) -> Cluster {
    let cluster = good_of(config).await;
    let api = &cluster.api;
    api.myself(MYSELF, &["system:serviceaccounts", "system:authenticated"]);
    let account = json!({"metadata": {"name": "openseat-studio-session-account"}});
    api.put("serviceaccounts", in_sessions(account));
    let own =
        json!({"metadata": {"name": CONTROL_ROLE}, "rules": rules(&role(IdentityMode::Allocated))});
    api.put("roles", in_sessions(own));
    let bound = binding(CONTROL_ROLE, "Role", CONTROL_ROLE, &studio());
    api.put("rolebindings", in_sessions(bound));
    let everybody = json!({"kind": "Group", "name": "system:authenticated"});
    let basic = binding(
        "system:basic-user",
        "ClusterRole",
        "system:basic-user",
        &everybody,
    );
    api.put("clusterrolebindings", basic);
    api.put("storageclasses", class("fast", "Retain"));
    cluster
}

fn class(name: &str, reclaim: &str) -> Value {
    json!({"metadata": {"name": name}, "provisioner": "example.org/disk",
        "reclaimPolicy": reclaim, "volumeBindingMode": "WaitForFirstConsumer",
        "allowVolumeExpansion": false})
}

async fn probes(cluster: &Cluster) -> Vec<ProbeResult> {
    let all = Box::pin(cluster.launcher.probe_cluster()).await;
    let ids: Vec<&str> = all.iter().map(|p| p.chk.as_str()).collect();
    let wanted = (1..=6).map(|n| format!("CHK-KUBE-0{n}"));
    assert_eq!(ids, wanted.collect::<Vec<_>>());
    for probe in &all {
        // What the report does with the two goes by these rules (CFG-08).
        assert_eq!(
            probe.reason.is_some(),
            probe.outcome == NotAttempted,
            "{probe:?}"
        );
        let has_fix = matches!(probe.outcome, Problem | NotAttempted);
        assert_eq!(!probe.fix.is_empty(), has_fix, "{probe:?}");
        assert!(probe.text.starts_with("backend cluster: "), "{probe:?}");
    }
    all
}

/// The result of one probe, which has to hold these words.
async fn says(cluster: &Cluster, n: usize, outcome: ProbeOutcome, words: &[&str]) -> ProbeResult {
    let found = probes(cluster).await.remove(n - 1);
    assert_eq!(found.outcome, outcome, "{found:?}");
    for word in words {
        assert!(found.text.contains(word), "{word}: {found:?}");
    }
    found
}

#[tokio::test]
async fn a_good_cluster_that_can_be_read_has_no_finding() {
    let cluster = open().await;
    for probe in probes(&cluster).await {
        assert_eq!(probe.outcome, Good, "{probe:?}");
    }
    // Nothing is changed for it.
    assert!(
        cluster.api.changes().is_empty()
            || cluster
                .api
                .changes()
                .iter()
                .all(|c| c.contains("selfsubjectreviews"))
    );
}

/// AT-DEPL-02-1, AT-DEPL-02-3: the rights of the default installation. What
/// cannot be read is never told as good, and none of it is a problem.
#[tokio::test]
async fn what_the_default_role_hides_is_told_as_not_verified() {
    let cluster = open().await;
    for path in [
        "/api/v1/namespaces/sessions/serviceaccounts",
        RBAC,
        "/apis/storage.k8s.io",
    ] {
        cluster.api.fail("GET", path, FORBIDDEN, 99);
    }
    says(&cluster, 1, Good, &["v1.33.13+k3s1", "clocks agree"]).await;
    let words = [
        "enforces the profile restricted",
        "unverified",
        "has role bindings",
        "can-i.sh",
    ];
    says(&cluster, 2, Warning, &words).await;
    // It may ask what it may do itself, as every account may.
    let words = [
        "every right that it needs",
        "none of the",
        "no proof",
        "can-i.sh sessions",
    ];
    says(&cluster, 3, Good, &words).await;
    says(&cluster, 4, Good, &[]).await;
    says(&cluster, 5, Good, &["identity_mode is allocated"]).await;
    let words = [
        "unverified",
        "class fast",
        "ClusterRole",
        "get storageclasses",
    ];
    says(&cluster, 6, Warning, &words).await;
}

#[tokio::test]
async fn a_cluster_that_gives_no_answer_is_one_problem() {
    for fault in [
        Fault::Unreachable,
        Fault::Proxy(502),
        Fault::Refused(401, "Unauthorized", "who are you"),
    ] {
        let cluster = open().await;
        cluster.api.fail("GET", "/", fault, 999);
        for probe in probes(&cluster).await {
            match probe.chk.as_str() {
                "CHK-KUBE-01" => assert_eq!(probe.outcome, Problem, "{probe:?}"),
                // It asks nothing in this mode.
                "CHK-KUBE-05" => assert_eq!(probe.outcome, Good),
                _ => {
                    assert_eq!(probe.reason, Some(ProbeReason::NotRun), "{probe:?}");
                    assert!(probe.fix.contains("CHK-KUBE-01"), "{probe:?}");
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_cluster_that_says_nothing_ends_each_probe_after_ten_seconds() {
    let cluster = open().await;
    cluster.api.fail("GET", "/", Fault::Silent, 999);
    for probe in probes(&cluster).await {
        if probe.chk != "CHK-KUBE-05" {
            assert_eq!(probe.outcome, Problem, "{probe:?}");
            assert!(probe.text.contains("10 seconds"), "{probe:?}");
        }
    }
}

/// AT-DEPL-02-8.
#[tokio::test]
async fn the_version_and_the_clock_of_the_cluster_are_judged() {
    let cluster = open().await;
    let old = ["kubernetes.cluster_too_old", "v1.32.9", "1.33"];
    cluster.api.version("1", "32", "v1.32.9");
    says(&cluster, 1, Problem, &old).await;
    cluster.api.version("", "", "");
    says(
        &cluster,
        1,
        Problem,
        &["kubernetes.cluster_too_old", "1.33"],
    )
    .await;
    cluster.api.version("1", "34+", "");
    says(&cluster, 1, Good, &["1.34+"]).await;
    cluster.api.clock(-60);
    says(&cluster, 1, Warning, &["ahead of"]).await;
    cluster.api.clock(60);
    says(&cluster, 1, Warning, &["behind"]).await;
}

#[tokio::test]
async fn the_namespace_and_the_account_of_the_sessions_are_judged() {
    let cluster = open().await;
    let enforce = "pod-security.kubernetes.io/enforce";
    cluster.api.edit("namespaces", "sessions", |n| {
        n["metadata"]["labels"][enforce] = json!("baseline");
    });
    says(&cluster, 2, Warning, &["does not enforce", "is baseline"]).await;
    cluster
        .api
        .fail("GET", "/api/v1/namespaces/sessions", FORBIDDEN, 99);
    // The Role goes with its namespace, so a cluster without it says the same.
    let words = [
        "unverified",
        "cannot be read",
        "not there",
        "kubernetes.role_insufficient",
    ];
    let found = says(&cluster, 2, Warning, &words).await;
    cluster.api.mend();
    assert!(!found.text.contains("it enforces"), "{found:?}");

    let cluster = open().await;
    let account = json!({"kind": "ServiceAccount", "namespace": "sessions",
        "name": "openseat-studio-session-account"});
    let group = json!({"kind": "Group", "name": "system:serviceaccounts:sessions"});
    for who in [account, group] {
        cluster.api.put(
            "clusterrolebindings",
            binding("more", "ClusterRole", "view", &who),
        );
        says(
            &cluster,
            2,
            Problem,
            &["ClusterRoleBinding more gives view"],
        )
        .await;
        cluster.api.remove("clusterrolebindings", "more");
    }
    let everybody = json!({"kind": "Group", "name": "system:serviceaccounts"});
    cluster.api.put(
        "clusterrolebindings",
        binding("more", "ClusterRole", "view", &everybody),
    );
    says(&cluster, 2, Warning, &["every account of the cluster"]).await;
    cluster.api.remove("clusterrolebindings", "more");

    cluster
        .api
        .remove("serviceaccounts", "openseat-studio-session-account");
    says(
        &cluster,
        2,
        Problem,
        &["openseat-studio-session-account is not in"],
    )
    .await;
    cluster.api.remove("namespaces", "sessions");
    says(&cluster, 2, Problem, &["sessions is not there"]).await;
}

#[tokio::test]
async fn a_role_with_a_right_more_or_less_is_insufficient() {
    let code = "kubernetes.role_insufficient";
    let cluster = open().await;
    let edit = |change: fn(&mut Value)| cluster.api.edit("roles", CONTROL_ROLE, change);
    edit(|r| r["rules"][0]["verbs"] = json!(["create", "get", "list", "watch", "delete", "patch"]));
    says(
        &cluster,
        3,
        Problem,
        &[code, "more than it should: patch pods"],
    )
    .await;
    edit(|r| r["rules"][0]["verbs"] = json!(["create", "get", "list", "delete"]));
    says(&cluster, 3, Problem, &[code, "lacks watch pods"]).await;
    edit(|r| r["rules"][0]["verbs"] = json!(["*"]));
    says(&cluster, 3, Problem, &[code, "* pods"]).await;
    cluster.api.remove("roles", CONTROL_ROLE);
    says(&cluster, 3, Problem, &[code, "is not in the namespace"]).await;

    let cluster = open().await;
    cluster.api.remove("rolebindings", CONTROL_ROLE);
    says(&cluster, 3, Problem, &[code, "is not bound to the Studio"]).await;
}

/// The Studio may not read its Role, and asks the cluster for each right.
#[tokio::test]
async fn a_role_that_cannot_be_read_is_asked_for() {
    let code = "kubernetes.role_insufficient";
    let hidden = async || {
        let cluster = open().await;
        cluster.api.fail("GET", RBAC, FORBIDDEN, 999);
        cluster
    };
    let cluster = hidden().await;
    let verbs = |list: Value| {
        cluster
            .api
            .edit("roles", CONTROL_ROLE, |r| r["rules"][0]["verbs"] = list);
    };
    verbs(json!(["create", "get", "list", "delete"]));
    says(&cluster, 3, Problem, &[code, "lacks watch pods"]).await;
    verbs(json!(["create", "get", "list", "watch", "delete", "patch"]));
    let found = says(&cluster, 3, Problem, &[code, "should: patch pods"]).await;
    assert!(found.fix.contains("take these rights away"), "{found:?}");

    // A right for the whole cluster is one here as well.
    for (rule, words) in [
        (
            json!({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}),
            &["get secrets", "get secrets in every namespace"][..],
        ),
        (
            json!({"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}),
            &["create configmaps", " more ("],
        ),
    ] {
        let cluster = hidden().await;
        let role = json!({"metadata": {"name": "more"}, "rules": [rule]});
        cluster.api.put("clusterroles", role);
        let all = [&[code], words].concat();
        says(&cluster, 3, Problem, &all).await;
    }

    // Where the cluster does not say it, the operator has to ask.
    let cluster = hidden().await;
    let path = "/selfsubjectaccessreviews";
    cluster.api.fail("POST", path, FORBIDDEN, 999);
    let found = says(&cluster, 3, NotAttempted, &["not verified", "can-i"]).await;
    assert_eq!(found.reason, Some(ProbeReason::NotPermitted));
    assert!(found.fix.contains("can-i.sh sessions"), "{found:?}");
}

/// What a mesh adds to a pod the comparison finds. A mesh that takes the
/// traffic without touching the pod shows in the namespace alone. The cases
/// are those of the Hub, `crates/openseat-exec/tests/kubernetes_protect.rs`
/// at 489131b37549fe6f0b7360abc048ff3f370f41a9.
#[tokio::test]
async fn a_namespace_that_a_mesh_takes_is_a_problem() {
    let cluster = open().await;
    let set = |part: &str, key: &str, value: Value| {
        cluster.api.edit("namespaces", "sessions", |n| {
            n["metadata"][part][key] = value;
        });
    };
    for (part, key, value, fix) in [
        (
            "labels",
            "istio-injection",
            "enabled",
            "istio-injection=disabled",
        ),
        ("labels", "istio.io/rev", "stable", "istio.io/rev-"),
        (
            "labels",
            "istio.io/dataplane-mode",
            "ambient",
            "istio.io/dataplane-mode=none",
        ),
        (
            "annotations",
            "linkerd.io/inject",
            "enabled",
            "linkerd.io/inject=disabled",
        ),
        (
            "labels",
            "kuma.io/sidecar-injection",
            "enabled",
            "kuma.io/sidecar-injection=disabled",
        ),
        (
            "labels",
            "consul.hashicorp.com/connect-inject",
            "true",
            "consul.hashicorp.com/connect-inject=false",
        ),
    ] {
        set(part, key, json!(value));
        let found = says(&cluster, 2, Problem, &[&format!("{key}: {value}")]).await;
        let verb = if part == "labels" {
            "label"
        } else {
            "annotate"
        };
        let fix = format!("kubectl {verb} namespace sessions {fix}");
        assert!(found.fix.contains(&fix), "{found:?}");
        cluster.api.edit("namespaces", "sessions", |n| {
            n["metadata"][part].as_object_mut().unwrap().remove(key);
        });
    }
    for (part, key, value) in [
        ("labels", "istio-injection", "disabled"),
        ("labels", "istio.io/dataplane-mode", "none"),
        ("labels", "kuma.io/sidecar-injection", "disabled"),
        ("annotations", "linkerd.io/inject", "disabled"),
    ] {
        set(part, key, json!(value));
    }
    says(&cluster, 2, Good, &[]).await;
}

/// What is bound to the Studio beside its Role counts as well: the right to
/// read the class may be there, and the role of directory mode.
#[tokio::test]
async fn nothing_else_may_give_the_studio_a_right() {
    let cluster = open().await;
    let role = |name: &str, rules: Value| json!({"metadata": {"name": name}, "rules": rules});
    let classes = json!([{"apiGroups": ["storage.k8s.io"], "resources": ["storageclasses"], "verbs": ["get"]}]);
    let readback = "openseat-studio-directory-readback";
    for (name, rules) in [
        ("classes", classes),
        ("the option of the manifests", rules(&STORAGE_READBACK)),
        (readback, rules(&READBACK)),
    ] {
        cluster.api.put("clusterroles", role(name, rules));
        cluster.api.put(
            "clusterrolebindings",
            binding(name, "ClusterRole", name, &studio()),
        );
    }
    says(&cluster, 3, Good, &["bound to the Studio", readback]).await;
    let secrets = json!([{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]);
    cluster.api.put("clusterroles", role("secrets", secrets));
    cluster.api.put(
        "clusterrolebindings",
        binding("secrets", "ClusterRole", "secrets", &studio()),
    );
    says(
        &cluster,
        3,
        Problem,
        &["kubernetes.role_insufficient", "get secrets"],
    )
    .await;
    cluster.api.remove("clusterrolebindings", "secrets");

    // The Role alone does not show what else is held.
    let path = format!("{RBAC}/clusterrolebindings");
    cluster.api.fail("GET", &path, FORBIDDEN, 99);
    let found = says(
        &cluster,
        3,
        NotAttempted,
        &["holds exactly", "not verified"],
    )
    .await;
    assert_eq!(found.reason, Some(ProbeReason::NotPermitted));
    cluster.api.mend();
    cluster.api.myself("admin", &["system:masters"]);
    says(&cluster, 3, Problem, &["system:masters"]).await;
}

/// AT-DEPL-02-5, AT-DEPL-02-6, AT-DEPL-02-7.
#[tokio::test]
async fn the_network_is_verified_by_its_policies_and_a_record_together() {
    let code = "kubernetes.network_policy_unverified";
    let cluster = open().await;
    let words = [
        "a plugin",
        "recorded 0 days ago",
        "over ipv4 it reached agent_url, dns",
        "no address of ipv6",
        "kube-dns",
    ];
    let found = says(&cluster, 4, Good, &words).await;
    assert!(found.text.contains(POLICY_DENY), "{found:?}");

    let foreign = policy(
        "of-another-team",
        &json!({"policyTypes": ["Egress"], "egress": [{}]}),
    );
    cluster.api.put("networkpolicies", foreign);
    says(&cluster, 4, Problem, &[code, "of-another-team"]).await;
    cluster.api.remove("networkpolicies", "of-another-team");
    cluster.api.edit("networkpolicies", POLICY_DNS, |p| {
        p["spec"]["egress"] = json!([{}])
    });
    says(&cluster, 4, Problem, &[code, POLICY_DNS]).await;
    cluster.api.remove("networkpolicies", POLICY_DNS);
    says(&cluster, 4, Problem, &[code, "is not there"]).await;
}

#[tokio::test]
async fn a_record_of_another_cluster_policy_time_or_family_does_not_count() {
    let code = "kubernetes.network_policy_unverified";
    let change = async |edit: fn(&mut NetworkEvidence), words: &[&str]| {
        let cluster = Box::pin(open()).await;
        edit(cluster.evidence.0.lock().unwrap().as_mut().unwrap());
        says(&cluster, 4, Problem, &[words, &[code]].concat()).await;
        // A launch is judged by the same rule.
        let refused = cluster
            .start(&request(&cluster.launcher))
            .await
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::LauncherProtectionMissing);
    };
    change(|r| r.cluster_id = "another".into(), &["another cluster"]).await;
    change(
        |r| r.policy_digest = "sha256:00".into(),
        &["policies are not those"],
    )
    .await;
    change(|r| r.cluster_version = "v1.34.0".into(), &["v1.34.0"]).await;
    change(
        |r| r.at = r.at.minus(Duration::from_secs(91 * 86_400)),
        &["90 days", "recorded 91 days ago"],
    )
    .await;
    change(
        |r| r.result.attempts[1].reached = Reached::Yes,
        &["kubernetes_api was reached over ipv4"],
    )
    .await;
    change(
        |r| {
            r.result.families.push(Family::V6);
            r.result.attempts.push(Attempt {
                target: Target::Metadata,
                family: Family::V6,
                address: None,
                reached: Reached::Yes,
            });
        },
        &["metadata was reached over ipv6"],
    )
    .await;

    let cluster = open().await;
    *cluster.evidence.0.lock().unwrap() = None;
    let found = says(
        &cluster,
        4,
        Problem,
        &[code, "no network test was recorded"],
    )
    .await;
    assert!(
        found.fix.contains("network-test.sh cluster PLUGIN"),
        "{found:?}"
    );

    // The namespace tells one cluster from another.
    let cluster = open().await;
    cluster.api.remove("namespaces", "sessions");
    let facts = cluster.launcher.network_facts(soon()).await.unwrap();
    assert_eq!(facts.cluster_id, None);
    says(&cluster, 4, Problem, &["cannot be read", code]).await;
}

/// A cluster that got a second family after the test.
#[tokio::test]
async fn pods_with_addresses_of_a_new_family_make_the_record_too_little() {
    let cluster = open().await;
    let (_, object) = cluster.started().await;
    let name = object.name.as_str().to_owned();
    let both = json!([{"ip": "10.42.0.7"}, {"ip": "fd00::7"}]);
    cluster.api.edit("pods", &name, |p| {
        p["status"]["podIPs"] = json!([{"ip": "10.42.0.7"}])
    });
    says(&cluster, 4, Good, &[]).await;
    cluster
        .api
        .edit("pods", &name, |p| p["status"]["podIPs"] = both);
    says(&cluster, 4, Problem, &["addresses of ipv6"]).await;
}

/// AT-LNCH-05-8: the key accepts a network that nobody has tested, and no
/// wrong policy and no way to the Internet.
#[tokio::test]
async fn the_key_accepts_an_untested_network_and_nothing_else() {
    let code = "kubernetes.network_policy_unverified";
    let key = format!("{CONFIG}allow_insecure_unverified_network_policy = true\n");
    let cluster = open_of(&key).await;
    *cluster.evidence.0.lock().unwrap() = None;
    says(
        &cluster,
        4,
        Warning,
        &[code, "allow_insecure_unverified_network_policy"],
    )
    .await;
    cluster.start(&request(&cluster.launcher)).await.unwrap();
    cluster.api.remove("networkpolicies", POLICY_DENY);
    says(&cluster, 4, Problem, &[code, POLICY_DENY]).await;

    let cluster = open_of(&format!("{key}egress_destinations = [\"0.0.0.0/0\"]\n")).await;
    *cluster.evidence.0.lock().unwrap() = None;
    says(&cluster, 4, Problem, &[code]).await;
    let refused = cluster
        .start(&request(&cluster.launcher))
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::LauncherProtectionMissing);
}

fn claim(name: &str, labels: &Value, size: &str) -> Value {
    json!({"metadata": {"name": name, "namespace": "sessions", "labels": labels},
        "spec": {"storageClassName": "fast", "resources": {"requests": {"storage": size}}},
        "status": {"phase": "Bound"}})
}

/// AT-STOR-02-2.
#[tokio::test]
async fn the_class_and_the_claims_of_the_homes_are_judged() {
    let cluster = open().await;
    let words = [
        "class fast",
        "example.org/disk",
        "WaitForFirstConsumer",
        "Retain",
        "cannot grow",
    ];
    says(&cluster, 6, Good, &words).await;
    cluster.api.put("storageclasses", class("fast", "Delete"));
    says(
        &cluster,
        6,
        Problem,
        &["class fast", "Delete", "config.bad_value"],
    )
    .await;
    cluster.api.remove("storageclasses", "fast");
    says(
        &cluster,
        6,
        Problem,
        &["class fast is not there", "config.bad_value"],
    )
    .await;
    cluster.api.put("storageclasses", class("fast", "Retain"));

    let own = cluster.launcher.settings.installation.to_string();
    let user = UserId::new();
    let name = home_claim(user);
    let labels = json!({LABEL_INSTALLATION: own, LABEL_USER: user.to_string()});
    cluster
        .api
        .put("persistentvolumeclaims", claim(&name, &labels, "10Gi"));
    cluster.api.put(
        "persistentvolumeclaims",
        claim("data-of-a-chart", &json!({}), "1Gi"),
    );
    let other = json!({LABEL_INSTALLATION: "other", LABEL_USER: user.to_string()});
    cluster.api.put(
        "persistentvolumeclaims",
        claim("openseat-studio-home-other", &other, "1Gi"),
    );
    says(
        &cluster,
        6,
        Good,
        &[
            "OPENSEAT_STUDIO_LOCAL_STATE, /home/openseat-studio/state",
            "1 home claims have",
            "1 claims belong",
        ],
    )
    .await;
    cluster
        .api
        .put("persistentvolumeclaims", claim(&name, &labels, "1Gi"));
    says(
        &cluster,
        6,
        Warning,
        &["smaller than home_claim_size", &name],
    )
    .await;
    cluster
        .api
        .put("persistentvolumeclaims", claim(&name, &json!({}), "10Gi"));
    says(&cluster, 6, Warning, &["by its labels", &name]).await;
}

/// A server of the homes that is down looks to the network test like one that
/// a rule closes. Only one that answers the Studio shows a rule.
#[tokio::test]
async fn a_server_of_the_homes_that_answers_nobody_shows_no_rule() {
    let listen = async || tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (up, down) = (listen().await, listen().await);
    let (there, gone) = (up.local_addr().unwrap(), down.local_addr().unwrap());
    drop(down);
    let mut out = Findings::default();
    networks::control(&[there], &mut out).await;
    assert!(out.seen.is_empty(), "{out:?}");
    networks::control(&[there, gone], &mut out).await;
    let found = out.result("CHK-KUBE-04", "campus");
    assert_eq!(found.outcome, Warning);
    assert!(found.text.contains(&gone.to_string()), "{found:?}");
    assert!(!found.text.contains(&there.to_string()), "{found:?}");
    // The guide closes the server to all pods, and the Studio is one.
    assert!(found.text.contains("a firewall"), "{found:?}");
}

/// CHK-LIFE-04 has nothing to try here, and no canary of another kind stands
/// in for it.
#[tokio::test]
async fn the_canary_is_not_applicable_and_the_route_is_tried() {
    let cluster = open().await;
    let report = Launcher::check(&cluster.launcher, soon()).await.unwrap();
    let [route, canary] = report.results.as_slice() else {
        panic!("{report:?}")
    };
    assert_eq!(
        (route.chk.as_str(), canary.chk.as_str()),
        ("CHK-LIFE-03", "CHK-LIFE-04")
    );
    assert_eq!(canary.reason, Some(ProbeReason::NotApplicable));
    // The name of this test leads nowhere.
    assert_eq!(route.outcome, Problem, "{route:?}");
    assert!(route.text.contains("sha256:0123"), "{route:?}");
    assert!(route.fix.contains("agent.trust_anchor"), "{route:?}");
}

/// Directory mode has one claim for everybody, which the operator makes.
#[test]
fn the_shared_claim_is_there_with_its_volume() {
    let of = |found: Value| {
        let mut out = Findings::default();
        let found = if found.is_null() {
            Seen::Absent
        } else {
            Seen::Here(serde_json::from_value(found).unwrap())
        };
        storage::of_shared(found, "homes", &mut out);
        out.result("CHK-KUBE-06", "campus")
    };
    let good = of(claim("homes", &json!({}), "1Ti"));
    assert_eq!(good.outcome, Good);
    assert!(good.text.contains("fsGroup is unset"), "{good:?}");
    // AT-STOR-02-5: where the state lies that no NFS holds.
    let place = "OPENSEAT_STUDIO_LOCAL_STATE, /run/openseat-studio-state";
    assert!(good.text.contains(place), "{good:?}");
    let absent = of(Value::Null);
    assert_eq!(absent.outcome, Problem);
    assert!(absent.text.contains("identity.home_missing"), "{absent:?}");
    let phase = |phase: &str| {
        let mut claim = claim("homes", &json!({}), "1Ti");
        claim["status"]["phase"] = json!(phase);
        of(claim).outcome
    };
    assert_eq!((phase("Lost"), phase("Pending")), (Problem, Warning));
    let mut going = claim("homes", &json!({}), "1Ti");
    going["metadata"]["deletionTimestamp"] = json!("2027-01-01T10:00:00Z");
    assert_eq!(of(going).outcome, Problem);
}

/// Directory mode leans on the profile, so there it has to be enforced.
#[tokio::test]
async fn a_campus_without_the_profile_has_a_broken_boundary() {
    let cluster = cluster_of(campus::CONFIG);
    let of = async || {
        let found = namespace::probe(&cluster.launcher, soon()).await.unwrap();
        found.result("CHK-KUBE-02", "campus")
    };
    let account = json!({"name": "openseat-studio-session-account", "namespace": "campus"});
    cluster
        .api
        .put("serviceaccounts", json!({"metadata": account}));
    assert_eq!(of().await.outcome, Good);
    cluster.api.edit("namespaces", "campus", |n| {
        n["metadata"]["labels"] = json!({});
    });
    let found = of().await;
    assert_eq!(found.outcome, Problem);
    let code = "kubernetes.admission_boundary_broken";
    assert!(found.text.contains(code), "{found:?}");
    assert!(found.fix.contains("kubectl label namespace campus"));
}

/// AT-IDEN-07-2, AT-IDEN-07-5: the boundary of directory mode as it is
/// shipped, with its limit, and with a part that is not there.
#[tokio::test]
async fn the_boundary_of_a_campus_is_read_and_tried() {
    let there = campus::Cluster::good();
    let mut launcher = cluster_of(campus::CONFIG).launcher;
    launcher.door = client::Door::to(there.client());
    let of = async || {
        let found = boundary::probe(&launcher).await.unwrap();
        found.result("CHK-KUBE-05", "campus")
    };
    let good = of().await;
    assert_eq!(good.outcome, Good, "{good:?}");
    for words in [
        "each wrong one was denied",
        "system:masters",
        "does not show that an owner was authenticated",
    ] {
        assert!(good.text.contains(words), "{words}: {good:?}");
    }
    there.fail(
        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/openseat-studio-directory-identity",
        404,
    );
    let broken = of().await;
    assert_eq!(broken.outcome, Problem);
    let code = "kubernetes.admission_boundary_broken";
    assert!(broken.text.contains(code), "{broken:?}");
    assert!(!broken.text.contains("was denied"), "{broken:?}");
    assert!(!broken.fix.is_empty());
}
