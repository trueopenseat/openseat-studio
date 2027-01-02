//! A cluster in memory with the boundary as it is shipped, for the tests of
//! this module.

use super::holders::{Grants, Myself};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::client::Body;
use openseat_studio_types::catalogue::ResourceProfile;
use openseat_studio_types::config::{Config, Kubernetes};
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::{InstallationId, SessionId, UserId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::kubernetes::admission::MAPPING_VERSION;
use openseat_studio_types::kubernetes::names::ADMISSION_POLICY;
use openseat_studio_types::launcher::*;
use openseat_studio_types::units;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(in crate::kubernetes) const NAMESPACE: &str = "campus";
/// The policy that the operator installs, and its binding.
const POLICY: &str = include_str!("../../../../../packaging/kubernetes/directory/admission.yaml");
/// The namespace in that file.
const PACKAGED: &str = "openseat-studio-campus";

/// A configuration with one backend in directory mode.
pub(in crate::kubernetes) const CONFIG: &str = r#"
[server]
host = "studio.example.com"
[content]
domain = "content.example.org"
[agent]
url = "https://studio.example.com/api/v1/agent/connect"
trust_anchor = "/ca.pem"
[[backends]]
name = "k8s-dir"
kind = "kubernetes"
default = true
identity_mode = "directory"
session_namespace = "campus"
shared_home_claim = "homes"
shared_home_servers = ["10.20.0.5"]
ephemeral_storage_limit = "2Gi"
agent_image = "registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;

pub(in crate::kubernetes) fn config() -> Kubernetes {
    let config = Config::parse(CONFIG).unwrap();
    config.backends[0].kubernetes.clone().unwrap()
}

pub(in crate::kubernetes) fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// The users of the mapping: 1 is ana and 2 is ben.
pub(in crate::kubernetes) fn user(n: u8) -> UserId {
    UserId::parse(&format!("0198f000-0000-7000-8000-0000000000{n:02}")).unwrap()
}

/// Ana as her directory describes her, with the home of its hosts.
pub(in crate::kubernetes) fn ada() -> PosixIdentity {
    PosixIdentity {
        uid: 1001,
        gid: 1001,
        groups: vec![100, 27, 1001],
        name: "ana".into(),
        home: "/net/home/ana".into(),
        shell: "/bin/zsh".into(),
    }
}

pub(in crate::kubernetes) fn mapping(version: &str) -> ConfigMap {
    serde_json::from_value(json!({
        "metadata": {"name": "openseat-studio-owner-mapping", "resourceVersion": version},
        "data": {
            "shared-home-claim": "homes",
            user(1).to_string():
                r#"{"uid":1001,"gid":1001,"fs_group":null,"supplementary_groups":[27,100]}"#,
            user(2).to_string():
                r#"{"uid":1002,"gid":1002,"fs_group":null,"supplementary_groups":[]}"#,
        },
    }))
    .unwrap()
}

pub(in crate::kubernetes) fn request() -> LaunchRequest {
    let handle = Handle::random().unwrap();
    let session_id = SessionId::new();
    LaunchRequest {
        session_id,
        generation: 1,
        object_name: handle.object_name(1),
        handle,
        start_mark: StartMark::random().unwrap(),
        owner: user(1),
        identity: ada(),
        base: format!("registry.example.com/python@sha256:{}", "a".repeat(64)),
        plan: Plan {
            command: vec!["/usr/bin/ttyd".into()],
            env: BTreeMap::new(),
            cwd: "/home/openseat-studio/ana".into(),
            listen: Listen::Socket("/run/openseat-studio/s/x/product.sock".into()),
            base_path: String::new(),
            readiness: Readiness {
                kind: ReadinessKind::Http,
                target: Listen::Socket("/run/openseat-studio/s/x/product.sock".into()),
                path: "/".into(),
                interval: units::Duration::secs(1),
                timeout: units::Duration::secs(30),
            },
            files: Vec::new(),
            stop_signal: "SIGTERM".into(),
            stop_grace: units::Duration::secs(10),
            bridge: None,
            busy_probe: None,
            session_host: "s.example.com".into(),
            start_hooks: Vec::new(),
        },
        profile: ResourceProfile {
            name: "small".into(),
            cpu: units::Cpu::parse("1"),
            memory: units::Size::parse("1GiB"),
            processes: Some(512),
        },
        home: HomeSpec::User,
        labels: Labels {
            installation_id: InstallationId::new(),
            session_id,
            generation: 1,
        },
        network: NetworkRule::Default,
        needs_shell: true,
        container_ids: None,
        requirements: Vec::new(),
    }
}

const RBAC: &str = "/apis/rbac.authorization.k8s.io/v1";
const ADMISSION: &str = "/apis/admissionregistration.k8s.io/v1";

/// What the operator installed, and what k3s has by itself.
fn rights() -> [(String, Value); 4] {
    let reference = |kind: &str, name: &str| json!({"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": name});
    let control =
        json!({"kind": "ServiceAccount", "namespace": "studio", "name": "openseat-studio-control"});
    let rule = |group: &str, resource: &str, verbs: &[&str]| json!({"apiGroups": [group], "resources": [resource], "verbs": verbs});
    let of_role = |kind: &str, name: &str, who: Value| json!({"metadata": {"name": name}, "roleRef": reference(kind, name), "subjects": [who]});
    let list = |items: Value| json!({"metadata": {}, "items": items});
    [
        (
            format!("{RBAC}/namespaces/{NAMESPACE}/roles"),
            list(json!([{
                "metadata": {"name": "openseat-studio-control"},
                "rules": [
                    rule("", "pods", &["create", "get", "list", "watch", "delete"]),
                    rule("", "secrets", &["create", "update", "delete"]),
                    {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"],
                     "resourceNames": ["openseat-studio-owner-mapping"]},
                ],
            }])),
        ),
        (
            format!("{RBAC}/namespaces/{NAMESPACE}/rolebindings"),
            list(json!([of_role("Role", "openseat-studio-control", control)])),
        ),
        (
            format!("{RBAC}/clusterroles"),
            list(json!([
                {"metadata": {"name": "cluster-admin"}, "rules": [rule("*", "*", &["*"])]},
                {"metadata": {"name": "view"}, "rules": [rule("", "pods", &["get", "list"])]},
                {"metadata": {"name": "k3s"}, "rules": [rule("apps", "daemonsets", &["*"]), rule("", "nodes", &["*"])]},
                {"metadata": {"name": "nobody-has-it"}, "rules": [rule("*", "*", &["*"])]},
            ])),
        ),
        (
            format!("{RBAC}/clusterrolebindings"),
            list(json!([
                of_role(
                    "ClusterRole",
                    "cluster-admin",
                    json!({"kind": "Group", "name": "system:masters"})
                ),
                of_role(
                    "ClusterRole",
                    "view",
                    json!({"kind": "Group", "name": "system:authenticated"})
                ),
                of_role(
                    "ClusterRole",
                    "k3s",
                    json!({"kind": "User", "name": "k3s-cloud-controller-manager", "namespace": "kube-system"})
                ),
            ])),
        ),
    ]
}

pub(in crate::kubernetes) fn grants() -> Grants {
    let [roles, bindings, cluster_roles, cluster_bindings] =
        rights().map(|(_, mut list)| list["items"].take());
    Grants {
        roles: serde_json::from_value(roles).unwrap(),
        bindings: serde_json::from_value(bindings).unwrap(),
        cluster_roles: serde_json::from_value(cluster_roles).unwrap(),
        cluster_bindings: serde_json::from_value(cluster_bindings).unwrap(),
    }
}

fn user_info() -> Value {
    json!({
        "username": "system:serviceaccount:studio:openseat-studio-control",
        "groups": ["system:serviceaccounts", "system:serviceaccounts:studio", "system:authenticated"],
    })
}

pub(in crate::kubernetes) fn myself() -> Myself {
    Myself::of(serde_json::from_value(user_info()).unwrap())
}

/// The policy and the binding of the file, for the namespace of the tests.
fn shipped() -> [Value; 2] {
    let text = POLICY.replace(PACKAGED, NAMESPACE);
    let all: Vec<Value> = serde_saphyr::from_multiple(&text).unwrap();
    all.try_into().unwrap()
}

/// The policy says by which mapping it judged, in the words that the Studio
/// looks for.
#[test]
fn the_shipped_policy_names_the_version_of_the_mapping() {
    let [policy, _] = shipped();
    let rules = policy["spec"]["validations"].as_array().unwrap();
    let mut said = rules.iter().filter_map(|r| r["messageExpression"].as_str());
    let said = said.find(|m| m.contains(MAPPING_VERSION)).unwrap();
    let (_, end) = said.split_once(MAPPING_VERSION).unwrap();
    let end = end.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(end, "' + params.metadata.resourceVersion");
}

/// What the admission says of a pod.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::kubernetes) enum Judge {
    Admit,
    /// The policy, with these words.
    Policy(&'static str),
    /// The policy, because of the ids, by the mapping of this version. Empty
    /// is the one that the cluster has.
    Identity(&'static str),
    /// Something else.
    Other(&'static str),
    /// No judgement: the request ends with this status.
    Fail(u16),
}

impl Judge {
    /// The rules of the policy, one for each probe.
    pub const RULES: [&str; 10] = [
        "uid",
        "containers",
        "groups",
        "claim",
        "token",
        "projected",
        "nfs",
        "label",
        "strict",
        "environment",
    ];

    pub fn shipped(pod: &Value) -> Self {
        Self::without("", pod)
    }

    /// What the policy and Pod Security say of a pod where a rule is missing.
    pub fn without(rule: &str, pod: &Value) -> Self {
        let spec = &pod["spec"];
        let labels = &pod["metadata"]["labels"];
        let is_first = labels["studio.openseat.eu/owner"] == user(1).to_string();
        let (uid, groups) = if is_first {
            (json!(1001), json!([27, 100]))
        } else {
            (json!(1002), Value::Null)
        };
        let context = &spec["securityContext"];
        if context["runAsUser"] == 0 {
            return Self::Other("violates PodSecurity \"restricted:latest\"");
        }
        let lists = [&spec["initContainers"], &spec["containers"]];
        let containers = || lists.iter().flat_map(|l| l.as_array().unwrap());
        let volumes = spec["volumes"].as_array().unwrap();
        let has = |kind: &str| volumes.iter().any(|v| v.get(kind).is_some());
        let claims = volumes
            .iter()
            .filter_map(|v| v.get("persistentVolumeClaim"));
        let faults = [
            ("uid", context["runAsUser"] != uid),
            (
                "containers",
                containers().any(|c| c["securityContext"]["runAsUser"].is_null()),
            ),
            ("groups", context["supplementalGroups"] != groups),
            ("claim", claims.clone().any(|c| c["claimName"] != "homes")),
            ("token", spec["automountServiceAccountToken"] != false),
            ("projected", has("projected")),
            ("nfs", has("nfs")),
            (
                "label",
                labels["studio.openseat.eu/managed-by"] != "openseat-studio",
            ),
            ("strict", context["supplementalGroupsPolicy"] != "Strict"),
            (
                "environment",
                containers().any(|c| c["env"].to_string().contains("valueFrom")),
            ),
        ];
        let found = faults
            .iter()
            .find(|(name, is_wrong)| *is_wrong && *name != rule);
        match found {
            None => Self::Admit,
            Some(("uid", _)) => Self::Identity(""),
            Some(("nfs", _)) => Self::Other("violates PodSecurity \"restricted:latest\""),
            Some(_) => Self::Policy("a rule"),
        }
    }
}

type Judging = Box<dyn Fn(usize, &Value) -> Judge + Send>;

struct State {
    objects: HashMap<String, Value>,
    failures: HashMap<String, u16>,
    judge: Judging,
    frozen: Option<&'static str>,
    submitted: Vec<Value>,
}

/// The way to a cluster that never answers.
pub(in crate::kubernetes) fn silent() -> kube::Client {
    let service = tower::service_fn(|_: http::Request<Body>| {
        std::future::pending::<Result<http::Response<Body>, kube::Error>>()
    });
    kube::Client::new(service, NAMESPACE)
}

/// The API server of the tests.
#[derive(Clone)]
pub(in crate::kubernetes) struct Cluster(Arc<Mutex<State>>);

impl Cluster {
    /// With everything in place.
    pub fn good() -> Self {
        let space = format!("/api/v1/namespaces/{NAMESPACE}");
        let mapping_path = format!("{space}/configmaps/openseat-studio-owner-mapping");
        let [policy, binding] = shipped();
        let mut objects = HashMap::from([
            (
                space,
                json!({"metadata": {
                    "name": NAMESPACE,
                    "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                }}),
            ),
            (mapping_path, serde_json::to_value(mapping("7")).unwrap()),
            (
                format!("{ADMISSION}/validatingadmissionpolicies/{ADMISSION_POLICY}"),
                policy,
            ),
            (
                format!(
                    "{ADMISSION}/validatingadmissionpolicybindings/{ADMISSION_POLICY}-{NAMESPACE}"
                ),
                binding,
            ),
            (
                "/apis/authentication.k8s.io/v1/selfsubjectreviews".into(),
                json!({"metadata": {}, "status": {"userInfo": user_info()}}),
            ),
        ]);
        objects.extend(rights());
        Self(Arc::new(Mutex::new(State {
            objects,
            failures: HashMap::new(),
            judge: Box::new(|_, pod| Judge::shipped(pod)),
            frozen: None,
            submitted: Vec::new(),
        })))
    }

    /// Changes one member of an object. `null` takes it away.
    pub fn change(&self, path: &str, pointer: &str, value: Value) {
        let mut state = self.0.lock().unwrap();
        let object = state.objects.get_mut(path).expect("an object there");
        let (parent, name) = pointer.rsplit_once('/').unwrap();
        let parent = object.pointer_mut(parent).expect("a member there");
        let parent = parent.as_object_mut().unwrap();
        if value.is_null() {
            parent.remove(name);
        } else {
            parent.insert(name.to_owned(), value);
        }
    }

    /// Puts an answer at a path.
    pub fn put(&self, path: &str, value: Value) {
        self.0.lock().unwrap().objects.insert(path.into(), value);
    }

    /// Answers every question for a path with this status.
    pub fn fail(&self, path: &str, code: u16) {
        self.0.lock().unwrap().failures.insert(path.into(), code);
    }

    /// Puts another admission there. It is told how many pods came before.
    pub fn judge(&self, judge: impl Fn(usize, &Value) -> Judge + Send + 'static) {
        self.0.lock().unwrap().judge = Box::new(judge);
    }

    /// Lets the policy go on with the mapping of this version.
    pub fn freeze(&self, version: &'static str) {
        self.0.lock().unwrap().frozen = Some(version);
    }

    /// Every pod that was submitted, always as a dry run.
    pub fn submitted(&self) -> Vec<Value> {
        self.0.lock().unwrap().submitted.clone()
    }

    pub fn client(&self) -> kube::Client {
        let cluster = self.clone();
        let service = tower::service_fn(move |request: http::Request<Body>| {
            let cluster = cluster.clone();
            async move {
                let (head, body) = request.into_parts();
                let body = body.collect_bytes().await?;
                let (code, answer) = cluster.answer(&head, &body);
                let answer = http::Response::builder()
                    .status(code)
                    .header("content-type", "application/json")
                    .body(Body::from(answer.to_string().into_bytes()));
                Ok::<_, kube::Error>(answer.unwrap())
            }
        });
        kube::Client::new(service, NAMESPACE)
    }

    fn answer(&self, head: &http::request::Parts, body: &[u8]) -> (u16, Value) {
        let mut state = self.0.lock().unwrap();
        let path = head.uri.path().to_owned();
        let failed = |code: u16, message: String| {
            let status = json!({
                "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
                "code": code, "message": message, "reason": "x",
            });
            (code, status)
        };
        if let Some(code) = state.failures.get(&path) {
            return failed(*code, "no".into());
        }
        if head.method == http::Method::POST && path.ends_with("/pods") {
            // Nothing here ever makes a pod.
            let query = head.uri.query().unwrap_or_default();
            assert!(query.contains("dryRun=All"), "{query}");
            let pod: Value = serde_json::from_slice(body).unwrap();
            let judged = (state.judge)(state.submitted.len(), &pod);
            state.submitted.push(pod.clone());
            let policy = |text: String| {
                let head = format!(
                    "pods \"x\" is forbidden: ValidatingAdmissionPolicy '{ADMISSION_POLICY}' with binding '{ADMISSION_POLICY}-{NAMESPACE}' denied request: "
                );
                failed(422, head + &text)
            };
            let mapping =
                format!("/api/v1/namespaces/{NAMESPACE}/configmaps/openseat-studio-owner-mapping");
            let current = state.objects[&mapping]["metadata"]["resourceVersion"].as_str();
            return match judged {
                Judge::Admit => (201, pod),
                Judge::Policy(text) => policy(text.into()),
                Judge::Identity(version) => {
                    let known = state.frozen.or(current).unwrap();
                    let version = if version.is_empty() { known } else { version };
                    policy(format!(
                        "not those of the owner in {MAPPING_VERSION}{version}"
                    ))
                }
                Judge::Other(text) => failed(403, text.into()),
                Judge::Fail(code) => failed(code, "no".into()),
            };
        }
        match state.objects.get(&path) {
            Some(object) => (200, object.clone()),
            None => failed(404, format!("{path} not found")),
        }
    }
}
