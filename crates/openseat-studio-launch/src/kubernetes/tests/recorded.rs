//! Pods of both modes as a real API server admitted them, beside what was
//! sent. They hold the comparison to what a server really adds and rewrites,
//! which a cluster in memory can only guess.

use super::super::compare::differences;
use super::super::directory::tests as campus;
use super::super::status::create;
use super::super::template::session_pod;
use super::*;
use k8s_openapi::api::core::v1::Pod;

const ALLOCATED: &str = include_str!("../../../tests/fixtures/kubernetes/allocated.json");
const DIRECTORY: &str = include_str!("../../../tests/fixtures/kubernetes/directory.json");

#[test]
fn a_pod_that_a_real_cluster_admitted_is_the_pod_that_was_sent() {
    for record in [ALLOCATED, DIRECTORY] {
        let mut record: Value = serde_json::from_str(record).unwrap();
        let sent: Pod = serde_json::from_value(record["sent"].take()).unwrap();
        let mut admitted = record["admitted"].take();
        // The record is worth something: the server did add and rewrite.
        let cpu = "/spec/containers/0/resources/limits/cpu";
        assert_eq!(admitted.pointer(cpu), Some(&json!("1")));
        for added in ["imagePullSecrets", "tolerations", "priority"] {
            assert!(!admitted["spec"][added].is_null(), "{added}");
        }
        assert_eq!(differences(&sent, &admitted), []);
        admitted["spec"]["runtimeClassName"] = json!("other");
        assert_eq!(differences(&sent, &admitted).len(), 1);
    }
}

/// Writes the two records anew, from a dry run.
///
/// - `OPENSEAT_STUDIO_TEST_KUBECONFIG`: a file of an account that may create
///   pods in the namespace;
/// - `OPENSEAT_STUDIO_TEST_NAMESPACE`: a namespace with the account
///   `openseat-studio-session-account`, which names a Secret for a
///   registry;
/// - `OPENSEAT_STUDIO_TEST_RECORDS`: the directory for the files.
#[tokio::test]
#[ignore = "needs a cluster"]
async fn the_pods_of_a_real_cluster_are_recorded() {
    use kube::config::{Config as Cluster, KubeConfigOptions, Kubeconfig};
    let var = |name: &str| std::env::var(format!("OPENSEAT_STUDIO_TEST_{name}")).unwrap();
    let namespace = var("NAMESPACE");
    let file = Kubeconfig::read_from(var("KUBECONFIG")).unwrap();
    let cluster = Cluster::from_custom_kubeconfig(file, &KubeConfigOptions::default()).await;
    let mut cluster = cluster.unwrap();
    cluster.default_namespace.clone_from(&namespace);
    let client = kube::Client::try_from(cluster).unwrap();

    // The profile of AppArmor has a second place in the API, so one has it.
    let profile = "default = true\napparmor_profile = \"studio\"";
    let config = CONFIG.replace("default = true", profile);
    let allocated = KubernetesLauncher::new(settings(&config));
    let mut of_allocated = request(&allocated);
    of_allocated.profile.cpu = Cpu::parse("1");
    of_allocated.profile.memory = Some(Size::mib(1024));
    let pairs = [
        ("allocated", allocated.config().clone(), of_allocated),
        ("directory", campus::config(), campus::request()),
    ];
    for (name, mut config, request) in pairs {
        config.session_namespace.clone_from(&namespace);
        let sent = session_pod(&config, &request).unwrap();
        let mut admitted = create(&client, &sent, true).await.unwrap().raw;
        assert_eq!(differences(&sent, &admitted), [], "{admitted:#}");
        // Long, and nothing that anybody compares.
        let meta = admitted["metadata"].as_object_mut().unwrap();
        meta.remove("managedFields");
        let pair = json!({"sent": sent, "admitted": admitted});
        let text = serde_json::to_string_pretty(&pair).unwrap() + "\n";
        let text = text.replace(&namespace, "sessions");
        let path = std::path::Path::new(&var("RECORDS")).join(format!("{name}.json"));
        std::fs::write(path, text).unwrap();
    }
}
