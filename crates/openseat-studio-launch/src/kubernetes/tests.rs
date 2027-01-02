//! What holds of the backend as a whole.

mod client;
mod directory;
mod logs;
mod network;
mod recorded;
mod start;
mod status;
mod stop;
mod suite;
mod template;

use super::fake_api::{FakeApi, running};
use super::*;
use crate::conformance::material;
use openseat_studio_types::catalogue::ResourceProfile;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::kubernetes::evidence::{Attempt, Family, Reached, Target, TestResult};
use openseat_studio_types::kubernetes::names::{POLICY_AGENT, POLICY_DENY, POLICY_DNS};
use openseat_studio_types::names::{LABEL_INSTALLATION, LABEL_SESSION, PRODUCT};
use openseat_studio_types::time::SystemClock;
use openseat_studio_types::units::{Cpu, Duration as Span, Size};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Mutex;

pub(super) const CONFIG: &str = r#"
[server]
host = "studio.example.com"
[content]
domain = "content.example.org"
[agent]
url = "https://studio.example.com/api/v1/agent/connect"
trust_anchor = "/ca.pem"
[[backends]]
name = "cluster"
kind = "kubernetes"
default = true
session_namespace = "sessions"
storage_class = "fast"
agent_image = "registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;

fn settings(config: &str) -> Settings {
    let config = Config::parse(config).unwrap();
    let backend = config.backends[0].clone();
    Settings {
        kubernetes: backend.kubernetes.clone().unwrap(),
        backend,
        installation: InstallationId::new(),
        evidence: Arc::new(NoEvidence),
        clock: Arc::new(SystemClock),
        endpoint: config.agent.endpoint.clone(),
        allocated_uid_max: config.identity.allocated_uid_max,
    }
}

/// The record that the server would keep.
#[derive(Default)]
pub(super) struct Kept(pub(super) Mutex<Option<NetworkEvidence>>);

impl StoredEvidence for Kept {
    fn newest<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<NetworkEvidence>>> {
        Box::pin(async { Ok(self.0.lock().unwrap().clone()) })
    }

    fn home<'a>(&'a self, _: &'a str, _: UserId) -> BoxFuture<'a, Result<Option<KeptHome>>> {
        Box::pin(async { Ok(None) })
    }

    fn keep_home<'a>(&'a self, _: &'a str, _: UserId, _: KeptHome) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// A cluster in memory with a backend over it.
pub(super) struct Cluster {
    pub(super) api: FakeApi,
    pub(super) launcher: KubernetesLauncher,
    pub(super) evidence: Arc<Kept>,
}

pub(super) fn cluster_of(config: &str) -> Cluster {
    let api = FakeApi::new();
    let evidence = Arc::new(Kept::default());
    let mut launcher = KubernetesLauncher::new(Settings {
        evidence: evidence.clone(),
        ..settings(config)
    });
    let namespace = launcher.config().session_namespace.clone();
    launcher.door = super::client::Door::to(api.client(&namespace));
    let labels = ["enforce", "audit", "warn"].map(|l| {
        (
            format!("pod-security.kubernetes.io/{l}"),
            json!("restricted"),
        )
    });
    let labels: serde_json::Map<_, _> = labels.into_iter().collect();
    api.put(
        "namespaces",
        json!({"metadata": {"name": namespace, "labels": labels}}),
    );
    Cluster {
        api,
        launcher,
        evidence,
    }
}

fn cluster() -> Cluster {
    cluster_of(CONFIG)
}

/// A policy of the namespace that selects every session pod.
pub(super) fn policy(name: &str, spec: &Value) -> Value {
    let mut spec = spec.clone();
    spec["podSelector"] = json!({"matchLabels": {"studio.openseat.eu/managed-by": PRODUCT}});
    json!({"metadata": {"name": name, "namespace": "sessions"}, "spec": spec})
}

/// The policies that the operator installs where sessions have no way out.
fn policies() -> [Value; 3] {
    let way = |to: &Value, ports: &Value| json!({"policyTypes": ["Egress"], "egress": [{"to": [to], "ports": ports}]});
    let dns = json!({"podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}});
    let ports = json!([{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]);
    let studio = json!({"podSelector": {"matchLabels": {"app.kubernetes.io/name": PRODUCT}},
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": PRODUCT}}});
    let port = json!([{"protocol": "TCP", "port": 8490}]);
    [
        policy(POLICY_DENY, &json!({"policyTypes": ["Ingress", "Egress"]})),
        policy(POLICY_DNS, &way(&dns, &ports)),
        policy(POLICY_AGENT, &way(&studio, &port)),
    ]
}

/// What a network test shows where the policies are enforced.
fn passed() -> TestResult {
    let attempt = |target, reached| Attempt {
        target,
        family: Family::V4,
        address: None,
        reached,
    };
    TestResult {
        families: vec![Family::V4],
        attempts: vec![
            attempt(Target::Session, Reached::No),
            attempt(Target::KubernetesApi, Reached::No),
            attempt(Target::Dns, Reached::Yes),
            attempt(Target::AgentUrl, Reached::Yes),
        ],
    }
}

pub(super) fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

impl Cluster {
    /// Records a network test that went well with the policies that are there.
    async fn record(&self) {
        let facts = self.launcher.network_facts(soon()).await.unwrap();
        *self.evidence.0.lock().unwrap() = Some(NetworkEvidence {
            at: SystemClock.now(),
            result: passed(),
            cluster_id: facts.cluster_id.unwrap(),
            cluster_version: facts.cluster_version,
            cni: "a plugin".into(),
            policy_digest: facts.policy_digest,
        });
    }

    /// A pod of a start that went well.
    pub(super) async fn started(&self) -> (LaunchRequest, ObjectRef) {
        let request = request(&self.launcher);
        let object = self.start(&request).await.unwrap();
        (request, object)
    }

    pub(super) async fn start(&self, request: &LaunchRequest) -> Result<ObjectRef> {
        let material = material(request).unwrap();
        Launcher::start(&self.launcher, request.clone(), material, soon()).await
    }

    async fn status(&self, object: &ObjectRef) -> ObjectStatus {
        let status = Launcher::status(&self.launcher, object.clone()).await;
        status.unwrap()
    }
}

/// A cluster in which everything is as the operator should make it, and in
/// which pods run at once.
async fn good() -> Cluster {
    good_of(CONFIG).await
}

pub(super) async fn good_of(config: &str) -> Cluster {
    let cluster = cluster_of(config);
    for policy in policies() {
        cluster.api.put("networkpolicies", policy);
    }
    cluster.record().await;
    cluster.api.kubelet(|pod| {
        pod["status"] = running();
        pod["spec"]["nodeName"] = json!("node");
    });
    cluster
}

/// A launch that this backend can do.
pub(super) fn request(launcher: &KubernetesLauncher) -> LaunchRequest {
    let handle = Handle::random().unwrap();
    let session_id = SessionId::new();
    let object_name = handle.object_name(1);
    let runtime = openseat_studio_types::names::session_runtime_dir(&object_name);
    let target = Listen::Socket(runtime.join(openseat_studio_types::names::PRODUCT_SOCKET));
    LaunchRequest {
        session_id,
        generation: 1,
        object_name,
        start_mark: StartMark::random().unwrap(),
        owner: UserId::new(),
        identity: PosixIdentity {
            uid: 200_001,
            gid: 200_001,
            groups: Vec::new(),
            name: "someone".into(),
            home: "/home/openseat-studio/home".into(),
            shell: "/bin/sh".into(),
        },
        base: format!("registry.example.com/base@sha256:{}", "ab".repeat(32)),
        plan: Plan {
            command: vec!["/bin/sleep".into(), "infinity".into()],
            env: BTreeMap::new(),
            cwd: "/home/openseat-studio/home".into(),
            listen: target.clone(),
            base_path: String::new(),
            readiness: Readiness {
                kind: ReadinessKind::Http,
                target,
                path: "/".into(),
                interval: Span::secs(1),
                timeout: Span::secs(30),
            },
            files: Vec::new(),
            stop_signal: "SIGTERM".into(),
            stop_grace: Span::secs(10),
            bridge: None,
            busy_probe: None,
            session_host: format!("{handle}.studio.example.com"),
            start_hooks: Vec::new(),
        },
        profile: ResourceProfile {
            name: "small".into(),
            cpu: Cpu::parse("1.5"),
            memory: Some(Size::mib(512)),
            processes: Some(100),
        },
        home: HomeSpec::User,
        labels: Labels {
            installation_id: launcher.settings.installation,
            session_id,
            generation: 1,
        },
        network: NetworkRule::Default,
        needs_shell: false,
        container_ids: None,
        requirements: Vec::new(),
        handle,
    }
}

/// Everything that a source gives.
async fn all<T>(mut source: Box<dyn Source<T>>) -> Result<Vec<T>> {
    let mut out = Vec::new();
    while let Some(next) = source.next().await {
        out.push(next?);
    }
    Ok(out)
}

fn backends() -> Backends {
    let config = Config::parse(CONFIG).unwrap();
    let evidence = Arc::new(NoEvidence);
    Backends::from_config(&config, InstallationId::new(), "/nowhere".into(), evidence)
}

/// No other backend takes the sessions of a cluster.
#[tokio::test]
async fn the_kind_of_the_entry_is_the_kind_of_the_backend() {
    let backends = backends();
    let named = backends.get("cluster").unwrap();
    assert_eq!(named.kind(), BackendKind::Kubernetes);
    let all: Vec<_> = backends.kubernetes().map(|(name, _)| name).collect();
    assert_eq!(all, ["cluster"]);
    assert_eq!(backends.external().count(), 0);
}
