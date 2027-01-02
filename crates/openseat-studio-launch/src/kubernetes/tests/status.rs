//! What is said of a pod, of all pods and of the backend.

use super::super::fake_api::Fault;
use super::*;

impl Cluster {
    /// Gives a pod another status, or a part of it.
    fn set(&self, object: &ObjectRef, status: Value) {
        self.api
            .edit("pods", object.name.as_str(), |p| p["status"] = status);
    }

    fn event(&self, name: &str, object: &ObjectRef, reason: &str, message: &str, from: &str) {
        let event = json!({
            "metadata": {"name": name, "namespace": "sessions"},
            "involvedObject": {"kind": "Pod", "name": object.name.as_str(),
                "uid": object.nonce},
            "type": "Warning", "reason": reason, "message": message,
            "source": {"component": from}, "lastTimestamp": "2026-12-30T10:00:00Z",
        });
        self.api.put("events", event);
    }

    async fn list(&self) -> Result<Listing> {
        Launcher::list(&self.launcher, ListScope::Studio).await
    }

    async fn missing(&self) -> Vec<(Protection, String)> {
        let answer = Launcher::capabilities(&self.launcher).await.unwrap();
        answer.check().unwrap();
        let unmet = answer.protections.into_iter().filter(|(_, p)| !p.is_met());
        unmet.map(|(name, p)| (name, p.detail)).collect()
    }
}

fn session(state: &Value) -> Value {
    json!([{"name": "session", "ready": false, "restartCount": 0, "image": "", "imageID": "",
        "state": state}])
}

#[tokio::test]
async fn the_status_of_a_pod_is_that_of_its_session() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let status = async |phase: &str, state: Value| {
        let status = json!({"phase": phase, "containerStatuses": session(&state)});
        cluster.set(&object, status);
        cluster.status(&object).await
    };
    let waiting = json!({"waiting": {"reason": "PodInitializing"}});
    let creating = ObjectStatus::Creating;
    assert_eq!(status("Pending", waiting.clone()).await, creating);
    // The init containers run.
    assert_eq!(status("Running", waiting).await, creating);
    let at = "2026-12-30T10:00:00Z";
    let since = super::super::fake_api::time(at);
    let running = json!({"running": {"startedAt": at}});
    let running = status("Running", running).await;
    assert_eq!(running, ObjectStatus::Running { since });
    let end = |code: i32| json!({"terminated": {"exitCode": code, "finishedAt": at}});
    let exited = |code: i32| ObjectStatus::Exited {
        at: since,
        code: Some(code),
        signal: None,
    };
    assert_eq!(status("Running", end(7)).await, exited(7));
    assert_eq!(status("Failed", end(137)).await, exited(137));
    assert_eq!(status("Succeeded", end(0)).await, exited(0));
    let unknown = status("Unknown", json!({})).await;
    assert!(matches!(unknown, ObjectStatus::Unknown { .. }));
}

/// Only the API can say that a pod is gone.
#[tokio::test]
async fn an_answer_that_is_none_makes_no_absence() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let faults = [
        Fault::Proxy(404),
        Fault::Proxy(503),
        Fault::Refused(403, "Forbidden", "pods is forbidden"),
        Fault::Refused(401, "Unauthorized", "Unauthorized"),
        Fault::Unreachable,
        Fault::Cut,
    ];
    for fault in faults {
        cluster.api.fail("GET", "/pods/", fault.clone(), 1);
        let status = cluster.status(&object).await;
        assert!(matches!(status, ObjectStatus::Unknown { .. }), "{fault:?}");
    }
    let other = ObjectRef {
        nonce: "another".into(),
        ..object.clone()
    };
    assert_eq!(cluster.status(&other).await, ObjectStatus::Absent);
    let by_name = ObjectRef {
        nonce: String::new(),
        ..object.clone()
    };
    assert!(matches!(
        cluster.status(&by_name).await,
        ObjectStatus::Running { .. }
    ));
    cluster.api.remove("pods", object.name.as_str());
    assert_eq!(cluster.status(&object).await, ObjectStatus::Absent);
}

/// Such a pod waits for ever, and only the events say so.
#[tokio::test]
async fn a_pod_that_can_never_start_has_ended() {
    let hopeless = [
        (
            "Failed",
            "Error: apparmor profile not found openseat-studio",
        ),
        (
            "Failed",
            "failed to set MOUNT_ATTR_IDMAP on /home: invalid argument",
        ),
        (
            "FailedCreatePodSandBox",
            "cannot run setgroups in the user namespace",
        ),
    ];
    for (reason, message) in hopeless {
        let cluster = good().await;
        let (_, object) = cluster.started().await;
        cluster.set(
            &object,
            json!({"phase": "Pending", "conditions": [{"type": "PodScheduled",
                "status": "True"}]}),
        );
        cluster.event("one", &object, "BackOff", "pulling the image", "kubelet");
        assert_eq!(cluster.status(&object).await, ObjectStatus::Creating);
        // Somebody else can write events too, but not as the kubelet.
        cluster.event("two", &object, reason, message, "somebody");
        assert_eq!(cluster.status(&object).await, ObjectStatus::Creating);
        // A pod of the same name before this one.
        let before = ObjectRef {
            nonce: "before".into(),
            ..object.clone()
        };
        cluster.event("three", &before, reason, message, "kubelet");
        assert_eq!(cluster.status(&object).await, ObjectStatus::Creating);
        cluster.event("four", &object, reason, message, "kubelet");
        let status = cluster.status(&object).await;
        assert!(matches!(status, ObjectStatus::Exited { .. }), "{message}");
    }
}

#[tokio::test]
async fn a_list_has_every_page_and_counts_what_is_not_ours() {
    let cluster = good().await;
    let (request, object) = cluster.started().await;
    let pod = cluster.api.get("pods", object.name.as_str()).unwrap();
    for n in 0..230 {
        let mut other = pod.clone();
        let handle = Handle::random().unwrap();
        other["metadata"]["name"] = json!(handle.object_name(1).as_str());
        other["metadata"]["uid"] = json!(format!("uid-{n}"));
        let id = SessionId::new().to_string();
        other["metadata"]["labels"][LABEL_SESSION] = json!(id);
        if n >= 228 {
            // One of another installation, and one with labels of nobody.
            let odd = if n == 228 {
                InstallationId::new().to_string()
            } else {
                "x".into()
            };
            other["metadata"]["labels"][LABEL_INSTALLATION] = json!(odd);
        }
        cluster.api.put("pods", other);
    }
    // A pod without the mark of the Studio is not even asked for.
    let alone = json!({"metadata": {"name": "db", "namespace": "sessions", "labels": {}}});
    cluster.api.put("pods", alone);

    let listing = cluster.list().await.unwrap();
    assert!(listing.complete);
    assert_eq!(listing.objects.len(), 229);
    assert_eq!(listing.foreign, 2);
    let ours = listing.objects.iter().find(|o| o.reference == object);
    let ours = ours.unwrap();
    assert_eq!(ours.start_mark.as_ref(), Some(&request.start_mark));
    assert_eq!(ours.generation, 1);
    assert!(ours.created_at.is_some());
    let session_id = request.session_id;
    let scope = ListScope::Session { session_id };
    let one = Launcher::list(&cluster.launcher, scope).await.unwrap();
    assert_eq!(one.objects.len(), 1);

    // The second page is lost: what came is not everything.
    for fault in [Fault::Cut, Fault::Proxy(502), Fault::Unreachable] {
        cluster.api.fail_after(1, "GET", "/pods", fault, 1);
        let listing = cluster.list().await.unwrap();
        assert!(!listing.complete);
        assert_eq!(listing.objects.len() + listing.foreign as usize, 100);
        cluster.api.mend();
    }
    // The cluster forgot the place, and the listing begins again.
    let expired = Fault::Refused(410, "Expired", "the continue token expired");
    cluster.api.fail_after(1, "GET", "/pods", expired, 1);
    let listing = cluster.list().await.unwrap();
    assert!(listing.complete);
    assert_eq!(listing.objects.len(), 229);
    // Nothing came at all.
    cluster.api.fail("GET", "/pods", Fault::Cut, 1);
    let error = cluster.list().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
}

#[tokio::test]
async fn the_protections_are_what_the_cluster_keeps_of_the_pod() {
    let cluster = good().await;
    assert!(cluster.missing().await.is_empty());
    assert!(cluster.api.names("pods").is_empty());
    let dry = cluster.api.asked().into_iter().find(|a| a.method == "POST");
    let dry = dry.unwrap();
    assert!(dry.query.contains("dryRun=All"), "{}", dry.query);
    let spec = &dry.body["spec"];
    assert_eq!(
        spec["securityContext"]["runAsUser"],
        cluster.launcher.settings.allocated_uid_max
    );

    // A webhook of the cluster puts a container of its own into each pod.
    cluster.api.admission(|pod| {
        if let Some(all) = pod["spec"]["containers"].as_array_mut() {
            all.push(json!({"name": "proxy", "image": "mesh"}));
        }
    });
    let missing = cluster.missing().await;
    let names: Vec<_> = missing.iter().map(|(name, _)| *name).collect();
    assert!(names.contains(&Protection::CredentialPrivacy), "{names:?}");
    assert!(
        missing[0].1.contains("spec.containers[proxy]"),
        "{missing:?}"
    );
    let error = cluster
        .start(&request(&cluster.launcher))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
    assert!(error.message.contains("proxy"), "{}", error.message);

    // It takes no such pod at all.
    cluster.api.admission(|pod| {
        if pod["spec"]["containers"].is_array() {
            pod["refused"] = json!("violates PodSecurity");
        }
    });
    let missing = cluster.missing().await;
    assert_eq!(missing.len(), 8);
    assert!(missing[0].1.contains("violates PodSecurity"), "{missing:?}");

    // No answer is no word about a protection.
    cluster.api.fail("POST", "/pods", Fault::Unreachable, 1);
    let error = Launcher::capabilities(&cluster.launcher).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
}
