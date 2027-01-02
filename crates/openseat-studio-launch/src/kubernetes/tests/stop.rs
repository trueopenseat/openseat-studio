//! The end of a pod: one incarnation, and only when it is gone.

use super::super::fake_api::Fault;
use super::*;

const LONG: Duration = Duration::from_secs(5);

fn deletes(cluster: &Cluster) -> Vec<Value> {
    let all = cluster.api.asked().into_iter();
    let pods = all.filter(|a| a.method == "DELETE" && a.path.contains("/pods/"));
    pods.map(|a| a.body).collect()
}

#[tokio::test]
async fn a_stop_names_the_incarnation_and_the_grace() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let grace = Duration::from_millis(9_500);
    let stop = |object: ObjectRef| Launcher::stop(&cluster.launcher, object, grace, deadline);
    stop(object.clone()).await.unwrap();
    let asked = deletes(&cluster);
    assert_eq!(asked[0]["preconditions"]["uid"], object.nonce);
    // The agent has five seconds more than the product.
    assert_eq!(asked[0]["gracePeriodSeconds"], 15);
    assert_eq!(cluster.status(&object).await, ObjectStatus::Absent);
    // What is gone already is stopped.
    stop(object).await.unwrap();
}

#[tokio::test]
async fn a_stop_never_forces_and_leaves_time_before_its_deadline() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let deadline = Instant::now() + Duration::from_secs(4);
    let stop = Launcher::stop(&cluster.launcher, object, Duration::ZERO, deadline);
    stop.await.unwrap();
    assert_eq!(deletes(&cluster)[0]["gracePeriodSeconds"], 1);
}

/// While the object is there its processes may run.
#[tokio::test]
async fn a_pod_that_does_not_go_was_not_stopped() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    cluster.api.hold_pods(true);
    let deadline = Instant::now() + Duration::from_millis(700);
    let stop = Launcher::stop(&cluster.launcher, object.clone(), LONG, deadline);
    let error = stop.await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStopFailed);
    assert_eq!(error.detail["deadline"], true);
    // It goes later, and a second stop sees it.
    let (stop, ()) = tokio::join!(
        Launcher::stop(&cluster.launcher, object.clone(), LONG, soon()),
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            cluster.api.remove("pods", object.name.as_str());
        }
    );
    stop.unwrap();
}

/// No error is ever taken for the end of a pod.
#[tokio::test]
async fn an_error_is_no_absence() {
    let faults = [
        Fault::Proxy(404),
        Fault::Refused(403, "Forbidden", "pods is forbidden"),
        Fault::Unreachable,
        Fault::Cut,
    ];
    for fault in faults {
        let cluster = good().await;
        let (_, object) = cluster.started().await;
        cluster.api.fail("GET", "/pods/", fault.clone(), usize::MAX);
        cluster
            .api
            .fail("DELETE", "/pods/", fault.clone(), usize::MAX);
        let stop = Launcher::stop(&cluster.launcher, object.clone(), LONG, soon()).await;
        assert_eq!(stop.unwrap_err().code, ErrorCode::LauncherUnavailable);
        let delete = Launcher::delete(&cluster.launcher, object.clone(), soon()).await;
        assert_eq!(delete.unwrap_err().code, ErrorCode::LauncherUnavailable);
        assert!(cluster.api.get("pods", object.name.as_str()).is_some());
        assert_eq!(cluster.api.names("secrets").len(), 1);
    }
}

/// The answers to the looks get lost, and the pod goes all the same.
#[tokio::test]
async fn a_look_that_fails_does_not_end_the_wait() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    cluster
        .api
        .fail_after(1, "GET", "/pods/", Fault::Proxy(502), 1);
    let stop = Launcher::stop(&cluster.launcher, object, LONG, soon());
    stop.await.unwrap();
}

#[tokio::test]
async fn another_incarnation_is_not_touched() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let before = ObjectRef {
        nonce: "00000000-0000-4000-8000-0000000000ff".into(),
        ..object.clone()
    };
    let stop = Launcher::stop(&cluster.launcher, before.clone(), LONG, soon());
    stop.await.unwrap();
    Launcher::delete(&cluster.launcher, before, soon())
        .await
        .unwrap();
    assert!(matches!(
        cluster.status(&object).await,
        ObjectStatus::Running { .. }
    ));
    // The Secret has the name of the pod, and it is the pod's.
    assert_eq!(cluster.api.names("secrets").len(), 1);
}

#[tokio::test]
async fn a_removal_takes_the_secret_and_never_a_claim() {
    let cluster = good().await;
    let (request, object) = cluster.started().await;
    let claim = openseat_studio_types::kubernetes::names::home_claim(request.owner);
    let claim = json!({"metadata": {"name": claim, "namespace": "sessions"}});
    cluster.api.put("persistentvolumeclaims", claim);
    let delete = || Launcher::delete(&cluster.launcher, object.clone(), soon());
    delete().await.unwrap();
    assert!(cluster.api.names("pods").is_empty());
    assert!(cluster.api.names("secrets").is_empty());
    assert_eq!(cluster.api.names("persistentvolumeclaims").len(), 1);
    delete().await.unwrap();

    // A stop left the Secret, or a removal broke off before it.
    let (_, object) = cluster.started().await;
    cluster.api.remove("pods", object.name.as_str());
    let delete = Launcher::delete(&cluster.launcher, object, soon());
    delete.await.unwrap();
    assert!(cluster.api.names("secrets").is_empty());
}
