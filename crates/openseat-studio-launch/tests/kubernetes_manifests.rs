//! `packaging/kubernetes` says what the programs say. The names, rights and
//! addresses that both need stand in `openseat_studio_types::kubernetes`, and
//! here each manifest is held against them.
//!
//! `allocated/` and `directory/` have the objects of a session namespace, one
//! directory for each identity mode. `server/` has the Studio itself, and
//! `kustomization.yaml` is the one file that an administrator sets.

use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{Namespace, PersistentVolumeClaim, PodSpec, ServiceAccount};
use k8s_openapi::api::networking::v1::{IPBlock, NetworkPolicy};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding};
use openseat_studio_types::config::Config;
use openseat_studio_types::kubernetes::evidence::TestResult;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::names::{
    ADMISSION_POLICY, APPARMOR_LOADED, APPARMOR_PREFIX, CONTROL_ACCOUNT, CONTROL_ROLE, LABEL_OWNER,
    OWNER_MAPPING, POD_SECURITY_LABELS, POLICIES, READBACK_ROLE, REPLICAS_ENV, SESSION_ACCOUNT,
    SHARED_HOME_KEY, STORAGE_READBACK_ROLE, admission_binding,
};
use openseat_studio_types::kubernetes::network::{Cidr, egress_blocks};
use openseat_studio_types::kubernetes::pod::{
    AGENT_IN_IMAGE, CANARY_ANCHOR_ENV, NetworkCanary, PodCommand,
};
use openseat_studio_types::kubernetes::role::{
    READBACK, REFUSED, REFUSED_EVERYWHERE, REFUSED_HERE, Rule, STORAGE_READBACK, Which, role,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

const MODES: [IdentityMode; 2] = [IdentityMode::Allocated, IdentityMode::Directory];

/// The namespace of the Studio.
const HOME: &str = "openseat-studio";

fn place(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/kubernetes")
        .join(path)
}

fn text(path: &str) -> String {
    std::fs::read_to_string(place(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn objects(mode: IdentityMode) -> Vec<(String, Value)> {
    within(mode.as_str())
}

/// Every object of a directory, with the file that it stands in.
fn within(directory: &str) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(place(directory)).expect("the manifests") {
        let path = entry.unwrap().path();
        // The list of the files is not an object of the cluster.
        if path.extension().is_none_or(|e| e != "yaml") || path.ends_with("kustomization.yaml") {
            continue;
        }
        let file = path.display().to_string();
        let text = std::fs::read_to_string(&path).unwrap();
        let all: Vec<Value> =
            serde_saphyr::from_multiple(&text).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(!all.is_empty(), "{file} is empty");
        out.extend(all.into_iter().map(|object| (file.clone(), object)));
    }
    out
}

/// The one object of a kind and a name.
fn the<T: DeserializeOwned>(mode: IdentityMode, kind: &str, name: &str) -> T {
    one(mode.as_str(), kind, name)
}

fn one<T: DeserializeOwned>(directory: &str, kind: &str, name: &str) -> T {
    let is_it = |o: &Value| o["kind"] == kind && o["metadata"]["name"] == name;
    let mut found = within(directory);
    found.retain(|(_, o)| is_it(o));
    assert_eq!(found.len(), 1, "{directory}: {kind} {name}");
    serde_json::from_value(found.remove(0).1).unwrap()
}

/// A rule of the table as a manifest writes it.
fn written(rule: &Rule, namespace: &str) -> PolicyRule {
    let list = |items: &[&str]| items.iter().map(|i| (*i).to_owned()).collect::<Vec<_>>();
    PolicyRule {
        api_groups: Some(list(&[rule.group])),
        resources: Some(list(&[rule.resource])),
        verbs: list(rule.verbs),
        resource_names: match rule.which {
            Which::All => None,
            Which::Named(name) => Some(list(&[name])),
            Which::ItsNamespace => Some(list(&[namespace])),
        },
        ..PolicyRule::default()
    }
}

/// AT-DEPL-03, the part of the files: no right more, and none less.
#[test]
fn the_role_is_the_one_of_the_table() {
    for mode in MODES {
        let found: Role = the(mode, "Role", CONTROL_ROLE);
        let namespace = found.metadata.namespace.expect("a namespace");
        let table: Vec<_> = role(mode).iter().map(|r| written(r, &namespace)).collect();
        assert_eq!(found.rules.unwrap_or_default(), table, "{mode}");
    }
}

/// KINS-02: what an operator may add, so that the Studio sees how a class
/// keeps its volumes. It reads, and it is no part of what stands there first.
#[test]
fn the_reading_of_the_storage_is_a_choice_of_its_own() {
    let directory = "storage-readback";
    let found: ClusterRole = one(directory, "ClusterRole", STORAGE_READBACK_ROLE);
    let table: Vec<_> = STORAGE_READBACK.iter().map(|r| written(r, "")).collect();
    assert_eq!(found.rules.unwrap_or_default(), table);
    let bound: ClusterRoleBinding = one(directory, "ClusterRoleBinding", STORAGE_READBACK_ROLE);
    assert_eq!(bound.role_ref.name, STORAGE_READBACK_ROLE);
    let subjects = bound.subjects.unwrap();
    let [who] = &*subjects else {
        panic!("{subjects:?}")
    };
    assert_eq!(
        (&*who.name, who.namespace.as_deref()),
        (CONTROL_ACCOUNT, Some(HOME))
    );
    assert_eq!(within(directory).len(), 2);
    let chosen = |all: bool| {
        let site = site(all);
        let list = site["resources"].as_array().unwrap();
        list.iter().any(|r| r == directory)
    };
    assert!(!chosen(false) && chosen(true));
}

/// An object that the programs do not know by its name is one that nobody
/// reads back.
#[test]
fn every_object_has_a_name_that_the_programs_know() {
    for mode in MODES {
        for (file, object) in objects(mode) {
            let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            let metadata = &object["metadata"];
            let (kind, name) = (text(&object["kind"]), text(&metadata["name"]));
            let known: Vec<String> = match kind.as_str() {
                "Role" | "RoleBinding" => vec![CONTROL_ROLE.into()],
                "ServiceAccount" => vec![CONTROL_ACCOUNT.into(), SESSION_ACCOUNT.into()],
                "NetworkPolicy" => POLICIES.map(str::to_owned).into(),
                "ClusterRole" | "ClusterRoleBinding" => vec![READBACK_ROLE.into()],
                "ConfigMap" => vec![OWNER_MAPPING.into()],
                "ValidatingAdmissionPolicy" => vec![ADMISSION_POLICY.into()],
                "ValidatingAdmissionPolicyBinding" => {
                    let policy = &object["spec"]["matchResources"]["namespaceSelector"];
                    let label = &policy["matchLabels"]["kubernetes.io/metadata.name"];
                    vec![admission_binding(&text(label))]
                }
                // Its name is the operator's.
                "Namespace" => continue,
                other => panic!("{file}: the kind {other} is not expected here"),
            };
            assert!(known.contains(&name), "{file}: {kind} {name}");
        }
    }
}

/// The namespace of the sessions of a mode, as its Role says it.
fn sessions(mode: IdentityMode) -> String {
    let role: Role = the(mode, "Role", CONTROL_ROLE);
    role.metadata.namespace.expect("a namespace")
}

/// KINS-01, KINS-05: the rights go to one account, and the reading of the
/// whole cluster exists in directory mode only.
#[test]
fn only_the_account_of_the_server_has_rights() {
    let mut namespaces = vec![HOME.to_owned()];
    for mode in MODES {
        let namespace = sessions(mode);
        let bound: RoleBinding = the(mode, "RoleBinding", CONTROL_ROLE);
        assert_eq!(bound.metadata.namespace.as_ref(), Some(&namespace));
        assert_eq!(
            (&*bound.role_ref.kind, &*bound.role_ref.name),
            ("Role", CONTROL_ROLE)
        );
        let mut subjects = bound.subjects.unwrap();
        if mode == IdentityMode::Directory {
            let found: ClusterRole = the(mode, "ClusterRole", READBACK_ROLE);
            let table: Vec<_> = READBACK.iter().map(|r| written(r, &namespace)).collect();
            assert_eq!(found.rules.unwrap_or_default(), table);
            let bound: ClusterRoleBinding = the(mode, "ClusterRoleBinding", READBACK_ROLE);
            assert_eq!(bound.role_ref.name, READBACK_ROLE);
            subjects.extend(bound.subjects.unwrap());
        } else {
            let whole = |o: &Value| o["kind"].as_str().unwrap().starts_with("Cluster");
            assert!(!objects(mode).iter().any(|(_, o)| whole(o)));
        }
        for subject in subjects {
            assert_eq!(
                (&*subject.kind, &*subject.name, subject.namespace.as_deref()),
                ("ServiceAccount", CONTROL_ACCOUNT, Some(HOME))
            );
        }
        let account: ServiceAccount = the(mode, "ServiceAccount", SESSION_ACCOUNT);
        assert_eq!(account.automount_service_account_token, Some(false));
        assert_eq!(account.metadata.namespace.as_ref(), Some(&namespace));
        namespaces.push(namespace);
    }
    // The Studio and each kind of session have a namespace of their own.
    namespaces.sort();
    namespaces.dedup();
    assert_eq!(namespaces.len(), 3);
}

#[test]
fn every_namespace_has_the_restricted_profile() {
    for (directory, name) in [
        ("account", HOME.to_owned()),
        ("allocated", sessions(IdentityMode::Allocated)),
        ("directory", sessions(IdentityMode::Directory)),
    ] {
        let found: Namespace = one(directory, "Namespace", &name);
        let labels = found.metadata.labels.unwrap_or_default();
        for label in POD_SECURITY_LABELS {
            assert_eq!(
                labels.get(label).map(String::as_str),
                Some("restricted"),
                "{name}"
            );
        }
    }
}

/// A mesh that puts a container into every pod would end every start: the pod
/// is not the one that was sent. These are the words of the usual ones, and
/// the one of the kind that adds no container, which nothing in a pod shows.
/// From the chart of the Hub, `templates/namespace.yaml` at the revision
/// 489131b37549fe6f0b7360abc048ff3f370f41a9.
#[test]
fn no_service_mesh_takes_the_pods_of_the_sessions() {
    for mode in MODES {
        let found: Namespace = one(mode.as_str(), "Namespace", &sessions(mode));
        let labels = found.metadata.labels.unwrap_or_default();
        for (label, value) in [
            ("istio-injection", "disabled"),
            ("istio.io/dataplane-mode", "none"),
            ("kuma.io/sidecar-injection", "disabled"),
        ] {
            let has = labels.get(label).map(String::as_str);
            assert_eq!(has, Some(value), "{mode}: {label}");
        }
        let notes = found.metadata.annotations.unwrap_or_default();
        let has = notes.get("linkerd.io/inject").map(String::as_str);
        assert_eq!(has, Some("disabled"), "{mode}");
    }
}

/// The server is reached by the ingress controller and by the agents, on the
/// one port, and by nobody else. The probes of the node need no rule.
#[test]
fn the_server_lets_in_the_ingress_controller_and_the_sessions() {
    let found: NetworkPolicy = one("server", "NetworkPolicy", HOME);
    assert_eq!(found.metadata.namespace.as_deref(), Some(HOME));
    let spec = serde_json::to_value(found.spec.unwrap()).unwrap();
    let server: Deployment = one("server", "Deployment", HOME);
    let labels = server.spec.unwrap().template.metadata.unwrap().labels;
    assert_eq!(
        spec["podSelector"]["matchLabels"],
        serde_json::to_value(labels).unwrap()
    );
    assert_eq!(spec["policyTypes"], serde_json::json!(["Ingress"]));
    let rules = spec["ingress"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(
        rules[0]["ports"],
        serde_json::json!([{"protocol": "TCP", "port": 8490}])
    );
    let of = |namespace: &str| serde_json::json!({"matchLabels": {"kubernetes.io/metadata.name": namespace}});
    let mut wanted = vec![serde_json::json!({"namespaceSelector": of("ingress-nginx")})];
    for mode in MODES {
        wanted.push(serde_json::json!({
            "namespaceSelector": of(&sessions(mode)),
            "podSelector": {"matchLabels": {"studio.openseat.eu/managed-by": "openseat-studio"}},
        }));
    }
    assert_eq!(rules[0]["from"], Value::Array(wanted));
    // The one file sets the first of them.
    let site = site(false);
    let patch = the_patch(&site, "NetworkPolicy", HOME);
    let place = "/spec/ingress/0/from/0/namespaceSelector/matchLabels/kubernetes.io~1metadata.name";
    assert!(patch.contains(place), "{patch}");
}

/// The text of the patch for this object in the one file.
fn the_patch(site: &Value, kind: &str, name: &str) -> String {
    let all = site["patches"].as_array().unwrap();
    let is_it = |p: &&Value| p["target"]["kind"] == kind && p["target"]["name"] == name;
    let found = all.iter().find(is_it);
    let found = found.unwrap_or_else(|| panic!("no patch for {kind} {name}"));
    found["patch"].as_str().unwrap().to_owned()
}

/// The rule for the whole cluster is a choice, and both of its policies deny.
/// What it refuses is tried in a cluster: tests/e2e/kubernetes/directory.py.
#[test]
fn the_guard_of_the_homes_is_a_choice_and_denies() {
    let directory = "directory/nfs-guard";
    let has = |all: bool| {
        let site = site(all);
        let list = site["resources"].as_array().unwrap();
        list.iter().any(|r| r == directory)
    };
    assert!(!has(false) && has(true));
    let patch = the_patch(
        &site(true),
        "ValidatingAdmissionPolicy",
        "openseat-studio-nfs-guard-.*",
    );
    assert_eq!(within(directory).len(), 4);
    for (name, resource, operations) in [
        ("pods", "pods", &["CREATE"][..]),
        ("volumes", "persistentvolumes", &["CREATE", "UPDATE"]),
    ] {
        let name = format!("openseat-studio-nfs-guard-{name}");
        let policy: Value = one(directory, "ValidatingAdmissionPolicy", &name);
        let spec = &policy["spec"];
        assert_eq!(spec["failurePolicy"], "Fail");
        // It needs no object beside it, so an API server cannot go on with an
        // old one.
        assert!(spec["paramKind"].is_null() && spec["matchConditions"].is_null());
        let rule = &spec["matchConstraints"]["resourceRules"][0];
        assert_eq!(rule["resources"], serde_json::json!([resource]));
        assert_eq!(rule["operations"], serde_json::json!(operations));
        // The patch in the one file counts on this order.
        let variables = spec["variables"].as_array().unwrap();
        for (n, list) in ["homes", "others", "volumes", "drivers"].iter().enumerate() {
            assert_eq!(variables[n]["name"], *list, "{name}");
            let place = format!("path: /spec/variables/{n}/expression");
            assert_eq!(patch.contains(&place), *list != "drivers", "{patch}");
        }
        assert_eq!(variables[0]["expression"], "[]", "{name}: nobody's server");
        let binding: Value = one(directory, "ValidatingAdmissionPolicyBinding", &name);
        let spec = &binding["spec"];
        assert_eq!(spec["policyName"], *name);
        assert_eq!(spec["validationActions"], serde_json::json!(["Deny"]));
        assert!(
            spec["matchResources"].is_null(),
            "it is for the whole cluster"
        );
    }
    let volumes = text("directory/nfs-guard/admission.yaml");
    assert!(volumes.contains(&format!("'{}'", sessions(IdentityMode::Directory))));
}

/// The profile that the manifests bring, which `load.sh` loads.
const PROFILE: &str = "openseat-studio-session-1";

/// containerd's default profile as `contrib/apparmor/template.go` of
/// containerd 2.0.4 renders it for this name, where the daemon is not
/// confined. Empty lines and comments are not compared. This and the test
/// below are copied and changed from the Hub,
/// `crates/openseat-shim/tests/host_launcher_apparmor.rs` at the revision
/// 489131b37549fe6f0b7360abc048ff3f370f41a9.
const CONTAINERD: &str = r#"
#include <tunables/global>
profile openseat-studio-session-1 flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>
  network,
  capability,
  file,
  umount,
  signal (receive) peer=unconfined,
  signal (receive) peer=runc,
  signal (receive) peer=crun,
  signal (receive) peer=unconfined,
  signal (send,receive) peer=openseat-studio-session-1,
  deny @{PROC}/* w,
  deny @{PROC}/{[^1-9],[^1-9][^0-9],[^1-9s][^0-9y][^0-9s],[^1-9][^0-9][^0-9][^0-9]*}/** w,
  deny @{PROC}/sys/[^k]** w,
  deny @{PROC}/sys/kernel/{?,??,[^s][^h][^m]**} w,
  deny @{PROC}/sysrq-trigger rwklx,
  deny @{PROC}/mem rwklx,
  deny @{PROC}/kmem rwklx,
  deny @{PROC}/kcore rwklx,
  deny mount,
  deny /sys/[^f]*/** wklx,
  deny /sys/f[^s]*/** wklx,
  deny /sys/fs/[^c]*/** wklx,
  deny /sys/fs/c[^g]*/** wklx,
  deny /sys/fs/cg[^r]*/** wklx,
  deny /sys/firmware/** rwklx,
  deny /sys/devices/virtual/powercap/** rwklx,
  deny /sys/kernel/security/** rwklx,
  ptrace (trace,tracedby,read,readby) peer=openseat-studio-session-1,
}
"#;

/// The text is that of containerd with three lines more, and everybody who
/// names it has the same name.
/// A pod with the disk of its node reads every home, whatever the guard of the
/// homes and the firewall say. So a namespace that names no level has one.
#[test]
fn a_namespace_without_a_level_has_the_baseline() {
    let file: Value =
        serde_saphyr::from_str(&text("pod-security/admission-configuration.yaml")).unwrap();
    assert_eq!(file["kind"], "AdmissionConfiguration");
    let plugin = &file["plugins"][0];
    assert_eq!(plugin["name"], "PodSecurity");
    let level = &plugin["configuration"];
    assert_eq!(level["kind"], "PodSecurityConfiguration");
    assert_eq!(level["defaults"]["enforce"], "baseline");
    let exemptions = serde_json::json!({
        "usernames": [], "runtimeClasses": [], "namespaces": ["kube-system"],
    });
    assert_eq!(level["exemptions"], exemptions);

    let script = place("pod-security/check.sh");
    let mut read = std::process::Command::new("sh");
    assert!(read.arg("-n").arg(script).status().unwrap().success());
    // The guide makes it a step of its own, before the two about the homes.
    let guide = std::fs::read_to_string(place("../../docs/kubernetes.md")).unwrap();
    let steps = [
        "### Keep other pods off the nodes",
        "pod-security/check.sh",
        "**No volume for others.**",
    ];
    let steps = steps.map(|step| guide.find(step).unwrap_or_else(|| panic!("{step}")));
    assert!(steps.is_sorted(), "{steps:?}");
}

#[test]
fn the_profile_of_apparmor_allows_two_things_more_than_that_of_containerd() {
    let rules = |text: &str| -> Vec<String> {
        text.lines()
            .map(|l| l.split(" # ").next().unwrap_or(l).trim().to_owned())
            .filter(|l| !l.is_empty() && (!l.starts_with('#') || l.starts_with("#include")))
            .collect()
    };
    let mut found = rules(&text(&format!("apparmor/{PROFILE}.apparmor")));
    for added in [
        "abi <abi/3.0>,".to_owned(),
        format!("signal (send,receive) peer={PROFILE}//&unconfined,"),
        format!("ptrace (trace,tracedby,read,readby) peer={PROFILE}//&unconfined,"),
    ] {
        let before = found.len();
        found.retain(|rule| *rule != added);
        assert_eq!(before - found.len(), 1, "{added}");
    }
    assert_eq!(found, rules(CONTAINERD));

    let script = text("apparmor/load.sh");
    assert!(script.contains(&format!("\nname={PROFILE}\n")));
    let (prefix, name) = (APPARMOR_PREFIX, "$name");
    assert!(script.contains(&format!("\nlabel={prefix}{name}\n")));
    assert!(script.contains(&format!("$label={APPARMOR_LOADED}\"")));
    let example = std::fs::read_to_string(place("../etc/studio.toml")).unwrap();
    let line = format!("apparmor_profile = \"{PROFILE}\"");
    assert!(example.contains(&line));
    assert!(text("kustomization.yaml").contains(&line));
}

/// KINS-04: what each network rule opens, and no more.
#[test]
fn the_network_rules_open_the_name_service_and_the_studio() {
    let selector = |labels: &Option<
        k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector,
    >| { serde_json::to_value(labels).unwrap()["matchLabels"].clone() };
    for mode in MODES {
        let namespace = sessions(mode);
        let all = within(mode.as_str());
        let policies = all.iter().filter(|(_, o)| o["kind"] == "NetworkPolicy");
        assert_eq!(policies.count(), 3, "{mode}: the Internet is a choice");
        for name in POLICIES {
            let internet = name.ends_with("allow-egress");
            let directory = format!("{mode}{}", if internet { "/internet" } else { "" });
            let found: NetworkPolicy = one(&directory, "NetworkPolicy", name);
            assert_eq!(found.metadata.namespace.as_ref(), Some(&namespace));
            let spec = found.spec.unwrap();
            assert_eq!(
                selector(&spec.pod_selector),
                serde_json::json!({"studio.openseat.eu/managed-by": "openseat-studio"})
            );
            assert!(spec.ingress.is_none(), "{name}: nobody dials a session");
            let types = spec.policy_types.unwrap();
            if name.ends_with("default-deny") {
                assert_eq!(types, ["Ingress", "Egress"]);
                assert!(spec.egress.is_none());
                continue;
            }
            assert_eq!(types, ["Egress"]);
            let mut rules = spec.egress.unwrap();
            assert_eq!(rules.len(), 1, "{name}");
            let rule = rules.remove(0);
            let ports: Vec<_> = rule
                .ports
                .unwrap_or_default()
                .iter()
                .map(|p| {
                    (
                        p.protocol.clone().unwrap(),
                        serde_json::to_value(&p.port).unwrap(),
                    )
                })
                .collect();
            let to = rule.to.unwrap();
            if internet {
                let routes = ["0.0.0.0/0", "::/0"].map(|r| Cidr::parse(r).unwrap());
                let wanted: Vec<_> = egress_blocks(&routes, &[], &[])
                    .into_iter()
                    .map(|b| IPBlock {
                        cidr: b.cidr.to_string(),
                        except: (!b.except.is_empty())
                            .then(|| b.except.iter().map(ToString::to_string).collect()),
                    })
                    .collect();
                let found: Vec<_> = to.into_iter().map(|p| p.ip_block.unwrap()).collect();
                assert_eq!(found, wanted);
                assert!(ports.is_empty());
                continue;
            }
            assert_eq!(to.len(), 1, "{name}");
            let (place, pods) = (
                selector(&to[0].namespace_selector),
                selector(&to[0].pod_selector),
            );
            if name.ends_with("allow-dns") {
                assert_eq!(place["kubernetes.io/metadata.name"], "kube-system");
                assert_eq!(pods["k8s-app"], "kube-dns");
                assert_eq!(
                    ports,
                    [("UDP".into(), 53.into()), ("TCP".into(), 53.into())]
                );
            } else {
                assert_eq!(place["kubernetes.io/metadata.name"], HOME);
                // Exactly the pods of the Deployment, and none of a Job.
                let server: Deployment = one("server", "Deployment", HOME);
                let labels = server.spec.unwrap().template.metadata.unwrap().labels;
                assert_eq!(pods, serde_json::to_value(labels).unwrap());
                assert_eq!(ports, [("TCP".into(), 8490.into())]);
            }
        }
    }
}

/// KUBE-04: the parts of the policy that a reading back judges, and the name
/// under which the mapping holds the claim.
#[test]
fn the_admission_rule_denies_and_never_lets_an_error_pass() {
    let mode = IdentityMode::Directory;
    let namespace = sessions(mode);
    let policy: Value = the(mode, "ValidatingAdmissionPolicy", ADMISSION_POLICY);
    let spec = &policy["spec"];
    assert_eq!(spec["failurePolicy"], "Fail");
    assert_eq!(
        spec["paramKind"],
        serde_json::json!({"apiVersion": "v1", "kind": "ConfigMap"})
    );
    let rule = &spec["matchConstraints"]["resourceRules"][0];
    assert_eq!(rule["operations"], serde_json::json!(["CREATE", "UPDATE"]));
    assert_eq!(
        rule["resources"],
        serde_json::json!(["pods", "pods/ephemeralcontainers"])
    );
    assert!(spec["matchConditions"].is_null(), "no pod is left out");
    let whole = spec.to_string();
    for word in [LABEL_OWNER, SHARED_HOME_KEY, SESSION_ACCOUNT] {
        assert!(whole.contains(word), "{word}");
    }
    // The server reads the version of the mapping behind these words.
    let last = spec["validations"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|v| v["messageExpression"].as_str())
        .unwrap();
    assert!(
        last.contains("the mapping of the version '")
            && last
                .trim_end()
                .ends_with("+ params.metadata.resourceVersion"),
        "{last}"
    );

    let binding: Value = the(
        mode,
        "ValidatingAdmissionPolicyBinding",
        &admission_binding(&namespace),
    );
    let spec = &binding["spec"];
    assert_eq!(spec["policyName"], ADMISSION_POLICY);
    assert_eq!(spec["validationActions"], serde_json::json!(["Deny"]));
    assert_eq!(
        spec["paramRef"],
        serde_json::json!({
            "name": OWNER_MAPPING,
            "namespace": namespace,
            "parameterNotFoundAction": "Deny",
        })
    );
    let mapping: Value = the(mode, "ConfigMap", OWNER_MAPPING);
    assert_eq!(mapping["metadata"]["namespace"], *namespace);
    assert!(mapping["data"][SHARED_HOME_KEY].is_string());
}

/// One file of kustomize with the choices that it offers. In "all" of them
/// are taken, by the rule that its head states.
fn site(all: bool) -> Value {
    let mut whole = String::new();
    for line in text("kustomization.yaml").lines() {
        let bare = line.trim_start();
        let indent = &line[..line.len() - bare.len()];
        match bare
            .strip_prefix('#')
            .filter(|l| all && !l.is_empty() && !l.starts_with(' '))
        {
            Some(choice) => whole.push_str(&format!("{indent}{choice}\n")),
            None => whole.push_str(&format!("{line}\n")),
        }
    }
    serde_saphyr::from_str(&whole).unwrap_or_else(|e| panic!("{e}\n{whole}"))
}

/// The images of a list of artefacts, as a preset names them.
fn listed(toml: &str) -> BTreeSet<String> {
    let list: Value = toml::from_str(toml).unwrap_or_else(|e| panic!("{e}\n{toml}"));
    let of = |entry: &Value| {
        assert_eq!(entry["kind"], "image");
        let text = |name: &str| entry[name].as_str().unwrap().to_owned();
        format!("{}@{}", text("artefact"), text("digest"))
    };
    let entries = list["artefacts"].as_array().unwrap();
    entries.iter().map(of).collect()
}

/// The configuration in the one file is one, as it comes and with every
/// choice taken, and it fits the other manifests.
#[test]
fn the_one_file_to_set_is_a_configuration() {
    for all in [false, true] {
        let site = site(all);
        let literals = site["configMapGenerator"][0]["literals"]
            .as_array()
            .unwrap();
        let file = |name: &str| {
            let all = literals.iter().map(|l| l.as_str().unwrap());
            all.filter_map(|l| l.strip_prefix(&format!("{name}=")))
                .next()
                .unwrap_or_else(|| panic!("no {name}"))
        };
        let toml = file("studio.toml");
        let config = Config::parse(toml).unwrap_or_else(|e| panic!("{e:?}\n{toml}"));
        // OPS-06: every image that a pod needs is in the list beside it, and
        // nothing else is.
        let listed = listed(file("artefacts.toml"));
        let bases = config.presets.iter().map(|p| p.base.clone());
        let clusters = config.backends.iter().filter_map(|b| b.kubernetes.as_ref());
        let agents = clusters.map(|c| c.agent_image.as_str().to_owned());
        let needed: BTreeSet<String> = bases.chain(agents).collect();
        assert_eq!(listed, needed);
        assert_eq!(config.backends.len(), if all { 2 } else { 1 });
        for preset in &config.presets {
            let on = |t: &String| config.session_types.contains(t);
            assert!(
                preset.session_types.iter().all(on),
                "nobody could start one"
            );
        }
        for backend in &config.backends {
            let kube = backend.kubernetes.as_ref().unwrap();
            let internet = !kube.egress_destinations.is_empty();
            let mode = MODES
                .into_iter()
                .find(|m| sessions(*m) == kube.session_namespace)
                .unwrap();
            let taken = |what: &str| {
                site["resources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == what)
            };
            assert!(taken(mode.as_str()));
            assert_eq!(taken(&format!("{mode}/internet")), internet);
            assert_eq!(
                config.agent_address(backend).0,
                "https://openseat-studio.openseat-studio.svc:8490/api/v1/agent/connect"
            );
        }
        // A probe comes from outside the pod.
        assert!(!config.server.health_listen.ip().is_loopback());
        let hosts: Vec<_> = site["patches"][0]["patch"]
            .as_str()
            .unwrap()
            .lines()
            .filter(|l| !l.contains("ingressClassName"))
            .map(|l| l.split('"').nth(1).unwrap().to_owned())
            .collect();
        let content = format!("*.{}", config.content.domain.as_deref().unwrap());
        assert_eq!(
            hosts,
            [
                &*config.server.host,
                &config.server.host,
                &content,
                &content
            ]
        );
        // Whatever is chosen is there.
        for list in ["resources", "components"] {
            for path in site[list].as_array().into_iter().flatten() {
                let path = path.as_str().unwrap();
                assert!(place(path).join("kustomization.yaml").is_file(), "{path}");
            }
        }
    }
}

fn count_said(pod: &PodSpec) -> Option<String> {
    let env = pod.containers[0].env.as_ref()?;
    env.iter().find(|e| e.name == REPLICAS_ENV)?.value.clone()
}

/// AT-DEPL-05-6, the part of the manifests.
#[test]
fn both_forms_of_the_server_say_how_many_there_are() {
    let single: Deployment = one("server", "Deployment", HOME);
    let spec = single.spec.unwrap();
    assert_eq!(spec.replicas, Some(1));
    assert_eq!(spec.strategy.unwrap().type_.as_deref(), Some("Recreate"));
    let pod = spec.template.spec.unwrap();
    assert_eq!(count_said(&pod).as_deref(), Some("1"));
    assert_eq!(pod.service_account_name.as_deref(), Some(CONTROL_ACCOUNT));
    let server = &pod.containers[0];
    let asked = |p: &Option<k8s_openapi::api::core::v1::Probe>| {
        p.as_ref()
            .unwrap()
            .http_get
            .as_ref()
            .unwrap()
            .path
            .clone()
            .unwrap()
    };
    assert_eq!(asked(&server.readiness_probe), "/health/ready");
    assert_eq!(asked(&server.liveness_probe), "/health/live");
    // A change of the lease is seen within 5 s.
    let ready = server.readiness_probe.as_ref().unwrap();
    let most = ready.period_seconds.unwrap() * ready.failure_threshold.unwrap()
        + ready.timeout_seconds.unwrap();
    assert!(most <= 5, "{most}");

    let several: Value =
        serde_saphyr::from_str(&text("server/several/kustomization.yaml")).unwrap();
    // The first is for the Deployment alone, the second for every pod.
    let patch = |n: usize| -> Value {
        serde_saphyr::from_str(several["patches"][n]["patch"].as_str().unwrap()).unwrap()
    };
    assert_eq!(several["patches"][1]["target"]["kind"], "Deployment|Job");
    let (deployment, pods) = (patch(0), patch(1));
    let spec = &deployment["spec"];
    let count = spec["replicas"].as_u64().unwrap();
    assert!(count > 1);
    let said = &pods["spec"]["template"]["spec"]["containers"][0]["env"][0];
    assert_eq!(
        (&said["name"], &said["value"]),
        (&REPLICAS_ENV.into(), &count.to_string().into())
    );
    assert_eq!(spec["strategy"]["rollingUpdate"]["maxUnavailable"], "100%");
    for path in [
        "server/deployment.yaml",
        "server/several/kustomization.yaml",
        "kustomization.yaml",
    ] {
        for kind in ["kind: Lease", "kind: PodDisruptionBudget"] {
            assert!(!text(path).contains(kind), "{path}");
        }
    }
}

/// IDEN-07: the server finds the people of a directory where its C library
/// looks, beside the accounts of its image.
#[test]
fn the_accounts_of_a_directory_come_into_the_pod_of_the_server() {
    let whole: Value = serde_saphyr::from_str(&text("server/accounts/kustomization.yaml")).unwrap();
    let patch: Deployment =
        serde_saphyr::from_str(whole["patches"][0]["patch"].as_str().unwrap()).unwrap();
    assert_eq!(patch.metadata.name.as_deref(), Some(HOME));
    let pod = patch.spec.unwrap().template.spec.unwrap();
    let places: Vec<_> = pod.containers[0]
        .volume_mounts
        .as_ref()
        .unwrap()
        .iter()
        .collect();
    for file in ["passwd", "group"] {
        let at = format!("/etc/{file}");
        let mount = places.iter().find(|m| m.mount_path == at).expect("a mount");
        assert_eq!(
            (mount.sub_path.as_deref(), mount.read_only),
            (Some(file), Some(true))
        );
    }
    assert_eq!(places.len(), 2);
    // Those of the image come first, so nobody takes the place of the server.
    let first = &pod.init_containers.as_ref().unwrap()[0];
    let command = first.command.as_ref().unwrap().last().unwrap();
    assert!(
        command.contains("cat /etc/$file /accounts/$file"),
        "{command}"
    );
    let server: Deployment = one("server", "Deployment", HOME);
    let locked = &server.spec.unwrap().template.spec.unwrap().containers[0].security_context;
    assert_eq!(&first.security_context, locked);
}

/// AT-DEPL-04-6, the part of the manifests: a command that needs its own pod
/// has everything that the server has, and is not repeated.
#[test]
fn a_job_has_the_pod_of_the_server() {
    let server: Deployment = one("server", "Deployment", HOME);
    let template = server.spec.unwrap().template;
    let serving = template.metadata.unwrap().labels.unwrap();
    let server = template.spec.unwrap();
    for name in ["restore", "upgrade"] {
        let job: Job = one(&format!("server/{name}"), "Job", &format!("{HOME}-{name}"));
        assert_eq!(job.metadata.namespace.as_deref(), Some(HOME));
        let spec = job.spec.unwrap();
        assert_eq!(spec.backoff_limit, Some(0), "{name}");
        let labels = spec.template.metadata.unwrap().labels.unwrap_or_default();
        assert!(
            serving.iter().any(|(k, v)| labels.get(k) != Some(v)),
            "{name}: the Service would send browsers to it"
        );
        let pod = spec.template.spec.unwrap();
        assert_eq!(pod.restart_policy.as_deref(), Some("Never"));
        assert_eq!(pod.service_account_name, server.service_account_name);
        assert_eq!(pod.security_context, server.security_context, "{name}");
        assert_eq!(pod.volumes, server.volumes, "{name}");
        let (own, its) = (&pod.containers[0], &server.containers[0]);
        assert_eq!(own.volume_mounts, its.volume_mounts, "{name}");
        assert_eq!(own.security_context, its.security_context, "{name}");
        assert_eq!(count_said(&pod), count_said(&server), "{name}");
        let near = pod
            .affinity
            .and_then(|a| a.pod_affinity)
            .and_then(|a| a.required_during_scheduling_ignored_during_execution);
        assert_eq!(near.is_some(), name == "upgrade", "{name}");
    }

    // The root of the container is read-only, and a restore on Postgres
    // unpacks the backup for a moment: there has to be a place as large.
    let locked = server.containers[0].security_context.as_ref().unwrap();
    assert_eq!(locked.read_only_root_filesystem, Some(true));
    let mounts = server.containers[0].volume_mounts.as_ref().unwrap();
    let mount = mounts.iter().find(|m| m.mount_path == "/tmp").unwrap();
    let volumes = server.volumes.as_ref().unwrap();
    let volume = volumes.iter().find(|v| v.name == mount.name).unwrap();
    let size = volume.empty_dir.as_ref().unwrap().size_limit.as_ref();
    let claim: PersistentVolumeClaim =
        one("server", "PersistentVolumeClaim", "openseat-studio-backups");
    let asked = claim.spec.unwrap().resources.unwrap().requests.unwrap();
    assert_eq!(size, asked.get("storage"));
}

/// A line of the table in `can-i.sh`: the answer, where, the verbs and what.
type Question = (bool, String, String, String);

fn questions() -> Vec<Question> {
    let script = text("can-i.sh");
    let lines = script.lines().filter_map(|l| {
        let words: Vec<_> = l.split_whitespace().collect();
        let [answer @ ("yes" | "no"), place, what, verbs @ ..] = words.as_slice() else {
            return None;
        };
        Some((
            *answer == "yes",
            place.to_string(),
            what.to_string(),
            verbs.to_vec().join(" "),
        ))
    });
    lines
        .flat_map(|(answer, place, what, verbs)| {
            let one = |v: &str| (answer, place.clone(), what.clone(), v.to_owned());
            verbs.split(' ').map(one).collect::<Vec<_>>()
        })
        .collect()
}

/// KINS-03: the questions are those of the table, each right and each of the
/// refusals.
#[test]
fn the_questions_about_the_rights_are_the_table() {
    let asked = questions();
    let mut yes: Vec<_> = asked
        .iter()
        .filter(|q| q.0)
        .map(|(_, p, w, v)| (p.clone(), w.clone(), v.clone()))
        .collect();
    let mut wanted = Vec::new();
    let mut add = |place: &str, rule: &Rule| {
        let group = if rule.group.is_empty() {
            String::new()
        } else {
            format!(".{}", rule.group)
        };
        let name = match rule.which {
            Which::All => String::new(),
            Which::Named(name) => format!("/{name}"),
            Which::ItsNamespace => "/SESSIONS".to_owned(),
        };
        for verb in rule.verbs {
            let what = format!("{}{group}{name}", rule.resource);
            wanted.push((place.to_owned(), what, (*verb).to_owned()));
        }
    };
    role(IdentityMode::Allocated)
        .iter()
        .for_each(|r| add("sessions", r));
    role(IdentityMode::Directory)
        .iter()
        .filter(|r| r.resource == "configmaps")
        .for_each(|r| add("directory", r));
    READBACK.iter().for_each(|r| add("directory-cluster", r));
    STORAGE_READBACK
        .iter()
        .for_each(|r| add("storage-readback", r));
    yes.sort();
    wanted.sort();
    assert_eq!(yes, wanted);

    // Nobody can be refused the question itself.
    for (group, resource) in REFUSED
        .into_iter()
        .filter(|r| r.1 != "selfsubjectaccessreviews")
    {
        let what = if group.is_empty() {
            resource.into()
        } else {
            format!("{resource}.{group}")
        };
        assert!(asked.iter().any(|q| !q.0 && q.2 == what), "{what}");
    }
    for (place, what, verbs) in [
        ("sessions", "pods", &["update", "patch"][..]),
        ("sessions", "secrets", &["get", "list", "watch"]),
        (
            "sessions",
            "configmaps",
            &["create", "update", "patch", "delete", "list"],
        ),
        (
            "sessions",
            "networkpolicies.networking.k8s.io",
            &["create", "update", "patch", "delete"],
        ),
        ("cluster", "persistentvolumes", &["list", "delete"]),
        // Each is asked, with the one answer or the other.
        ("no-storage-readback", "persistentvolumes", &["get"]),
        (
            "no-storage-readback",
            "storageclasses.storage.k8s.io",
            &["get", "list"],
        ),
        // The homes are claims, so whoever may delete all of them at once, or
        // change one, has them.
        (
            "sessions",
            "persistentvolumeclaims",
            &["update", "deletecollection"],
        ),
        ("sessions", "pods", &["deletecollection"]),
        ("sessions", "pods/status", &["update", "patch"]),
        ("sessions", "pods/eviction", &["create"]),
        ("sessions", "secrets", &["deletecollection"]),
        ("sessions", "events", &["create", "patch"]),
        ("cluster", "namespaces", &["list", "create"]),
        ("cluster", "nodes/proxy", &["get", "create"]),
        ("cluster", "*", &["*"]),
        ("system", "pods", &["create"]),
        ("system", "secrets", &["get", "list"]),
        ("studio", "pods", &["create"]),
        ("other", "pods", &["create"]),
    ] {
        for verb in verbs {
            let question = (false, place.to_owned(), what.to_owned(), (*verb).to_owned());
            assert!(asked.contains(&question), "{question:?}");
        }
    }
}

/// The Studio asks for itself what the operator asks for it. Instead of the
/// two other namespaces of the script it asks for all at once.
#[test]
fn the_studio_asks_for_every_right_that_it_must_not_have() {
    let asks = |table: &[Rule], what: &str, verb: &str| {
        table.iter().any(|r| {
            let group = match r.group {
                "" | "*" => String::new(),
                group => format!(".{group}"),
            };
            let name = match r.which {
                Which::ItsNamespace => "/SESSIONS",
                _ => "",
            };
            what == format!("{}{group}{name}", r.resource) && r.verbs.contains(&verb)
        })
    };
    for (_, place, what, verb) in questions().into_iter().filter(|q| !q.0) {
        let table = match place.as_str() {
            "sessions" => &REFUSED_HERE[..],
            // The operator may have given these.
            "no-storage-readback" => continue,
            _ => &REFUSED_EVERYWHERE[..],
        };
        assert!(asks(table, &what, &verb), "{verb} {what} ({place})");
    }
}

/// The two pods of the network test say to the agent what it reads.
#[test]
fn the_network_test_starts_the_agent_as_it_wants_to_be_started() {
    let url = "https://openseat-studio.openseat-studio.svc:8490/api/v1/agent/connect";
    for (storage, count) in [("", 0), ("10.20.0.5", 1)] {
        let filled = text("network-test.yaml")
            .replace("@URL@", url)
            .replace("@PEERS@", "10.42.0.9,fd42::9");
        let pods: Vec<Value> = serde_saphyr::from_multiple(&filled).unwrap();
        assert_eq!(pods.len(), 2);
        for (pod, wanted) in pods.iter().zip(["listen", "try"]) {
            assert_eq!(
                pod["metadata"]["labels"]["studio.openseat.eu/managed-by"],
                "openseat-studio"
            );
            let spec = &pod["spec"];
            assert_eq!(spec["automountServiceAccountToken"], false);
            assert_eq!(spec["serviceAccountName"], SESSION_ACCOUNT);
            assert!(spec["initContainers"].is_null());
            let mut command: Vec<String> =
                serde_json::from_value(spec["containers"][0]["command"].clone()).unwrap();
            assert_eq!(command.remove(0), AGENT_IN_IMAGE);
            if wanted == "try" && count > 0 {
                command.extend(["--storage-servers".into(), storage.into()]);
            }
            match PodCommand::parse(&command) {
                Some(PodCommand::NetworkCanary(NetworkCanary::Listen)) => {
                    assert_eq!(wanted, "listen")
                }
                Some(PodCommand::NetworkCanary(NetworkCanary::Try {
                    peers,
                    storage_servers,
                    ..
                })) => {
                    assert_eq!(
                        (wanted, peers.len(), storage_servers.len()),
                        ("try", 2, count)
                    );
                    assert_eq!(spec["containers"][0]["env"][0]["name"], CANARY_ANCHOR_ENV);
                }
                other => panic!("{command:?} is {other:?}"),
            }
        }
    }
    // The log of a pod alone is no result.
    assert!(TestResult::parse("", &[]).is_err());
}
