//! The record against a small cluster on this host and a store of its own.

use super::*;
use axum::Json;
use axum::http::{StatusCode, Uri};
use openseat_studio_launch::Backends;
use openseat_studio_store::SqliteStore;
use openseat_studio_store::model::{AuditFilter, Page};
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::config::Config;
use openseat_studio_types::id::InstanceId;
use openseat_studio_types::time::SystemClock;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Mutex;

/// What the cluster answers.
struct Api {
    uid: &'static str,
    version: &'static str,
    egress: Value,
    is_up: bool,
}

type Shared = Arc<Mutex<Api>>;

fn answer(api: &Api, path: &str) -> (StatusCode, Json<Value>) {
    if !api.is_up {
        return (StatusCode::BAD_GATEWAY, Json(Value::Null));
    }
    let body = match path {
        "/version" => {
            json!({"major": "1", "minor": "33", "gitVersion": api.version, "gitCommit": "",
            "gitTreeState": "", "buildDate": "", "goVersion": "", "compiler": "", "platform": ""})
        }
        "/api/v1/namespaces/sessions" => json!({"metadata": {"name": "sessions", "uid": api.uid}}),
        _ => {
            json!({"metadata": {}, "items": [{"metadata": {"name": "openseat-studio-default-deny"},
            "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": api.egress}}]})
        }
    };
    (StatusCode::OK, Json(body))
}

struct World {
    dir: PathBuf,
    api: Shared,
    opened: SqliteStore,
    store: Arc<dyn Store>,
    backends: Backends,
}

impl World {
    async fn new() -> Self {
        let api = Arc::new(Mutex::new(Api {
            uid: "one",
            version: "v1.33.13+k3s2",
            egress: json!([]),
            is_up: true,
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let shared = api.clone();
        let app = axum::Router::new().fallback(move |uri: Uri| {
            let shared = shared.clone();
            async move { answer(&shared.lock().unwrap(), uri.path()) }
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        let dir = std::env::temp_dir().join(format!("studio-evidence-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let kubeconfig = json!({"apiVersion": "v1", "kind": "Config", "current-context": "one",
            "clusters": [{"name": "one", "cluster": {"server": format!("http://{address}")}}],
            "users": [{"name": "one", "user": {}}],
            "contexts": [{"name": "one", "context": {"cluster": "one", "user": "one"}}]});
        std::fs::write(dir.join("kubeconfig"), kubeconfig.to_string()).unwrap();
        let config = Config::parse(&format!(
            r#"
[server]
host = "studio.example.com"
[store]
path = "{dir}/studio.db"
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
kubeconfig_file = "{dir}/kubeconfig"
agent_image = "registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#,
            dir = dir.display()
        ))
        .unwrap();
        let now = SystemClock.now();
        let ttl = Duration::from_secs(60);
        let opened = SqliteStore::open(&config.store.path, ttl, now).await;
        let opened = opened.unwrap();
        let store: Arc<dyn Store> = Arc::new(opened.clone());
        store.take_lease(InstanceId::new(), ttl, now).await.unwrap();
        store.prepare(now).await.unwrap();
        let installation = store.installation_id().await.unwrap();
        let evidence = of(Some(store.clone()));
        let backends = Backends::from_config(&config, installation, "/nowhere".into(), evidence);
        Self {
            dir,
            api,
            opened,
            store,
            backends,
        }
    }

    fn launcher(&self) -> &KubernetesLauncher {
        self.backends.kubernetes().next().unwrap().1
    }

    async fn record(&self, file: &str, cni: &str) -> Result<Recorded> {
        record(
            self.store.as_ref(),
            &SystemClock,
            self.launcher(),
            file,
            cni,
        )
        .await
    }

    async fn kept(&self) -> Option<NetworkEvidence> {
        self.store.network_evidence("cluster".into()).await.unwrap()
    }

    /// Why the record does not count now.
    async fn doubt(&self) -> Option<String> {
        let facts = self.launcher().network_facts(Instant::now() + QUESTION);
        let facts = facts.await.unwrap();
        let id = facts.cluster_id.as_deref();
        let now = SystemClock.now();
        let kept = self.kept().await.unwrap();
        kept.doubt(now, id, &facts.cluster_version, &facts.policy_digest)
    }

    /// The newest event of the kind.
    async fn event(&self) -> AuditEvent {
        let page = Page {
            after: None,
            limit: 100,
        };
        let all = self.store.audit_events(AuditFilter::default(), page).await;
        let mut all = all.unwrap();
        all.retain(|e| e.kind == AuditKind::BackendNetworkEvidenceRecorded);
        all.sort_by_key(|e| e.seq);
        all.pop().unwrap()
    }

    async fn end(self) {
        self.opened.close().await;
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

/// The two lines of the pods of a cluster with IPv4. `metadata` says whether
/// the address of a cloud was reached.
fn lines(metadata: &str) -> String {
    let attempt = |target: &str, reached: &str| json!({"target": target, "family": "ipv4", "reached": reached});
    let mut first = vec![
        attempt("session", "no"),
        attempt("kubernetes_api", "no"),
        attempt("dns", "yes"),
        attempt("agent_url", "yes"),
    ];
    for address in openseat_studio_types::kubernetes::network::METADATA_PROBES {
        if address.is_ipv4() {
            let mut one = attempt("metadata", metadata);
            one["address"] = json!(address);
            first.push(one);
        }
    }
    let second = [attempt("own_listener", "yes")];
    let line = |attempts: &[Value]| json!({"families": ["ipv4"], "attempts": attempts});
    format!("{}\n{}\n", line(&second), line(&first))
}

/// AT-DEPL-02-6, AT-DEPL-02-7.
#[tokio::test]
async fn a_record_counts_as_long_as_the_cluster_is_the_same() {
    let world = World::new().await;
    let kept = world.record(&lines("no"), "calico/3.31").await.unwrap();
    assert_eq!(kept.failure, None);
    assert_eq!(world.kept().await, Some(kept.evidence.clone()));
    assert_eq!(kept.evidence.cluster_id, "one");
    assert_eq!(kept.evidence.cni, "calico/3.31");
    assert_eq!(world.doubt().await, None);
    let event = world.event().await;
    assert_eq!(event.outcome, Outcome::Success);
    assert_eq!(event.detail["backend"], "cluster");
    assert_eq!(event.detail["enforcement"], "passed");
    assert_eq!(
        event.detail["network_policy_digest"],
        json!(kept.evidence.policy_digest)
    );

    let change = async |edit: fn(&mut Api), says: &str| {
        edit(&mut world.api.lock().unwrap());
        let doubt = world.doubt().await.unwrap();
        assert!(doubt.contains(says), "{doubt}");
        world.record(&lines("no"), "calico/3.31").await.unwrap();
        assert_eq!(world.doubt().await, None);
    };
    change(|a| a.uid = "two", "another cluster").await;
    change(|a| a.version = "v1.34.1", "version").await;
    change(|a| a.egress = json!([{}]), "policies").await;
    world.end().await;
}

#[tokio::test]
async fn a_test_that_went_wrong_is_kept_and_a_part_of_one_is_not() {
    let world = World::new().await;
    world.record(&lines("no"), "calico/3.31").await.unwrap();
    let before = world.kept().await;
    let whole = lines("no");
    for (file, cni) in [
        ("", "calico/3.31"),
        (whole.lines().next().unwrap(), "calico/3.31"),
        (whole.as_str(), "calico"),
    ] {
        let error = world.record(file, cni).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigBadValue);
        assert_eq!(world.kept().await, before);
        let event = world.event().await;
        assert_eq!(event.outcome, Outcome::Denied);
        assert_eq!(event.reason.as_deref(), Some("config.bad_value"));
    }
    let kept = world.record(&lines("yes"), "calico/3.31").await.unwrap();
    assert!(kept.failure.unwrap().contains("metadata"));
    assert!(world.doubt().await.unwrap().contains("metadata"));
    assert_eq!(world.event().await.detail["enforcement"], "failed");
    world.end().await;
}

/// Without an answer of the cluster nobody knows what the test was made for.
#[tokio::test]
async fn nothing_is_kept_of_a_cluster_that_says_nothing() {
    let world = World::new().await;
    world.api.lock().unwrap().is_up = false;
    let error = world.record(&lines("no"), "calico/3.31").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    assert_eq!(world.kept().await, None);
    assert_eq!(world.event().await.outcome, Outcome::Failed);
    world.end().await;
}

#[test]
fn a_plugin_has_a_name_and_a_version() {
    for good in ["calico/3.31", "kube-router/v2.6.1+k3s1", "a/b/c"] {
        assert_eq!(plugin(good).unwrap(), good);
    }
    for bad in [
        "",
        "calico",
        "/3.31",
        "calico/",
        "calico 3/1",
        "a/\u{1b}[1m",
    ] {
        let error = plugin(bad).unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigBadValue, "{bad:?}");
    }
}
