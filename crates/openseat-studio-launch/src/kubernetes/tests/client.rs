//! The deadline and the size of each request, and what an error means.

use super::super::client::{MOST, connect, is_absent, is_late, refusal, unavailable};
use super::super::fake_api::Fault;
use super::*;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, ListParams};

async fn get(cluster: &Cluster, within: Duration) -> std::result::Result<Pod, kube::Error> {
    let client = connect(&cluster.launcher, Instant::now() + within).await;
    Api::default_namespaced(client.unwrap()).get("one").await
}

#[tokio::test]
async fn a_request_ends_at_the_deadline_whether_or_not_an_answer_began() {
    let cluster = cluster();
    cluster.api.fail("GET", "/pods", Fault::Silent, 1);
    let began = Instant::now();
    let error = get(&cluster, Duration::from_millis(100)).await.unwrap_err();
    assert!(began.elapsed() < Duration::from_secs(5));
    let error = unavailable("cluster", &error, ErrorCode::LauncherStopFailed);
    assert_eq!(error.code, ErrorCode::LauncherStopFailed);
    assert_eq!(error.detail["deadline"], true);

    // After the deadline nothing is sent any more that could still be done.
    let before = cluster.api.asked().len();
    let error = get(&cluster, Duration::ZERO).await.unwrap_err();
    assert_eq!(cluster.api.asked().len(), before);
    let error = unavailable("cluster", &error, ErrorCode::LauncherStopFailed);
    assert_eq!(error.detail["deadline"], true);
}

/// An answer that gets lost costs a part of the time and not the operation.
#[tokio::test]
async fn a_read_and_a_deletion_without_an_answer_are_sent_again() {
    let cluster = cluster();
    let pod = serde_json::json!({"metadata": {"name": "one", "namespace": "sessions"}});
    cluster.api.put("pods", pod);
    let pods = async || {
        let client = connect(&cluster.launcher, Instant::now() + Duration::from_secs(4)).await;
        Api::<Pod>::default_namespaced(client.unwrap())
    };
    let count = |method: &str| {
        let asked = cluster.api.asked();
        asked.iter().filter(|a| a.method == method).count()
    };
    cluster.api.fail("GET", "/pods", Fault::Silent, 1);
    assert!(pods().await.get("one").await.is_ok());
    assert_eq!(count("GET"), 2);
    cluster.api.fail("DELETE", "/pods", Fault::Silent, 1);
    let how = kube::api::DeleteParams::default();
    assert!(pods().await.delete("one", &how).await.is_ok());
    let deletions = cluster.api.asked();
    let mut deletions = deletions.iter().filter(|a| a.method == "DELETE");
    let (first, second) = (deletions.next().unwrap(), deletions.next().unwrap());
    assert_eq!(first.body, second.body);
    // Nobody knows what became of one that writes.
    cluster.api.fail("POST", "/pods", Fault::Silent, 2);
    let pod: Pod = serde_json::from_value(serde_json::json!({
        "metadata": {"name": "two"}, "spec": {"containers": []},
    }))
    .unwrap();
    let error = pods().await.create(&Default::default(), &pod).await;
    assert!(is_late(&error.unwrap_err()));
    assert_eq!(count("POST"), 1);
    // A dry run writes nothing.
    let dry = kube::api::PostParams {
        dry_run: true,
        ..Default::default()
    };
    pods().await.create(&dry, &pod).await.unwrap();
    assert_eq!(count("POST"), 3);
}

/// Two objects that meet at a quota: the second is as good as the first.
#[tokio::test]
async fn a_change_that_met_another_one_is_no_refusal() {
    let cluster = cluster();
    let text = "Operation cannot be fulfilled on resourcequotas \"q\": the object has been \
        modified; please apply your changes to the latest version and try again";
    let fault = Fault::Refused(409, "Conflict", text);
    cluster.api.fail("GET", "/pods", fault, 1);
    let error = get(&cluster, Duration::from_secs(5)).await.unwrap_err();
    assert_eq!(refusal(&error), None);
}

#[tokio::test]
async fn only_the_api_itself_can_say_that_something_is_not_there() {
    let cluster = cluster();
    let soon = Duration::from_secs(5);
    assert!(is_absent(&get(&cluster, soon).await.unwrap_err(), "one"));
    let faults = [
        Fault::Proxy(404),
        Fault::Proxy(502),
        Fault::Unreachable,
        Fault::Cut,
        Fault::Refused(403, "Forbidden", "pods is forbidden"),
        Fault::Refused(500, "InternalError", "etcd is away"),
        Fault::Refused(429, "TooManyRequests", "later"),
    ];
    for fault in faults {
        cluster.api.fail("GET", "/pods", fault.clone(), 1);
        let error = get(&cluster, soon).await.unwrap_err();
        assert!(!is_absent(&error, "one"), "{fault:?}");
        let error = unavailable("cluster", &error, ErrorCode::LauncherStartFailed);
        assert_eq!(error.code, ErrorCode::LauncherUnavailable, "{fault:?}");
        assert!(!error.detail.contains_key("deadline"), "{fault:?}");
    }
}

#[tokio::test]
async fn an_answer_without_an_end_is_not_read_to_the_end() {
    let cluster = cluster();
    let big = "x".repeat(MOST);
    let pod = serde_json::json!({"metadata": {"name": "one", "namespace": "sessions",
        "annotations": {"big": big}}});
    cluster.api.put("pods", pod);
    let client = connect(&cluster.launcher, Instant::now() + Duration::from_secs(20)).await;
    let pods: Api<Pod> = Api::default_namespaced(client.unwrap());
    assert!(pods.list(&ListParams::default()).await.is_err());
}

/// A backend with a file that is not there says which, and the server lives.
#[tokio::test]
async fn a_kubeconfig_that_cannot_be_read_is_named() {
    let config = CONFIG.replace(
        "default = true",
        "default = true\nkubeconfig_file = \"/nowhere/kube\"",
    );
    let launcher = KubernetesLauncher::new(settings(&config));
    let error = connect(&launcher, Instant::now()).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    assert!(error.message.contains("/nowhere/kube"), "{}", error.message);
}

/// The API refuses for three reasons with the same number. Only one of them
/// is a word about the object. The texts are those of a real cluster.
#[tokio::test]
async fn a_missing_right_is_no_word_about_the_object() {
    let cluster = cluster();
    let right = "pods is forbidden: User \"system:serviceaccount:studio:control\" cannot create \
        resource \"pods\" in API group \"\" in the namespace \"sessions\"";
    let level = "pods \"one\" is forbidden: violates PodSecurity \"restricted:latest\": privileged";
    let quota = "pods \"one\" is forbidden: exceeded quota: q, requested: pods=1, used: pods=0, \
        limited: pods=0";
    for (text, is_right) in [(right, true), (level, false), (quota, false)] {
        cluster
            .api
            .fail("GET", "/pods", Fault::Refused(403, "Forbidden", text), 1);
        let error = get(&cluster, Duration::from_secs(5)).await.unwrap_err();
        assert_eq!(refusal(&error).is_none(), is_right, "{text}");
        let error = unavailable("cluster", &error, ErrorCode::LauncherStartFailed);
        assert_eq!(error.code, ErrorCode::LauncherUnavailable);
        let reason = error.detail.get("reason").and_then(Value::as_str);
        let wanted = is_right.then_some("kubernetes.role_insufficient");
        assert_eq!(reason, wanted, "{text}");
        assert_eq!(error.message.contains("can-i.sh"), is_right, "{text}");
    }
}
