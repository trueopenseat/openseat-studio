//! The log of a pod and its last line, which says why.

use super::super::fake_api::Fault;
use super::*;

const AT: [&str; 4] = [
    "2026-12-30T10:00:00.100000000Z",
    "2026-12-30T10:00:01.200000000Z",
    "2026-12-30T10:00:01.300000000Z",
    "2026-12-30T10:00:02.400000000Z",
];

impl Cluster {
    async fn logs(&self, object: &ObjectRef, query: LogQuery) -> Result<Vec<LogChunk>> {
        all(Launcher::logs(&self.launcher, object.clone(), query).await?).await
    }

    /// The texts of the log, those of the backend with a `!` before.
    async fn lines(&self, object: &ObjectRef, query: LogQuery) -> Vec<String> {
        let chunks = self.logs(object, query).await.unwrap();
        let text = |c: LogChunk| {
            let mark = if c.stream == LogStream::System {
                "!"
            } else {
                ""
            };
            format!("{mark}{}", String::from_utf8_lossy(&c.bytes).trim_end())
        };
        chunks.into_iter().map(text).collect()
    }

    /// The last line for a pod with this status.
    async fn said(&self, object: &ObjectRef, status: Value) -> String {
        self.api
            .edit("pods", object.name.as_str(), |p| p["status"] = status);
        let lines = self.lines(object, LogQuery::default()).await;
        lines.last().cloned().unwrap_or_default()
    }
}

fn ended(name: &str, end: Value) -> Value {
    json!([{"name": name, "ready": false, "restartCount": 0, "image": "", "imageID": "",
        "state": {"terminated": end}}])
}

#[tokio::test]
async fn a_log_has_the_containers_in_their_order_with_the_times() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let name = object.name.as_str();
    cluster
        .api
        .log(name, "install-agent", &[(AT[0], "installed")]);
    cluster.api.log(name, "init-pod", &[(AT[1], "ready")]);
    let said = [(AT[1], "one"), (AT[2], "two"), (AT[3], "three")];
    cluster.api.log(name, "session", &said);
    let query = LogQuery::default();
    let lines = cluster.lines(&object, query).await;
    assert_eq!(lines, ["installed", "ready", "one", "two", "three"]);
    let chunks = cluster.logs(&object, query).await.unwrap();
    assert_eq!(chunks[0].at.to_string(), "2026-12-30T10:00:00.100Z");
    assert_eq!(chunks[0].stream, LogStream::Stdout);
    // The end is that of the session.
    let tail = LogQuery {
        tail: Some(2),
        ..query
    };
    assert_eq!(cluster.lines(&object, tail).await, ["two", "three"]);
    // The cluster knows whole seconds, and the question is finer.
    let since = LogQuery {
        since: Some(chunks[3].at),
        ..query
    };
    assert_eq!(cluster.lines(&object, since).await, ["two", "three"]);
}

/// The last lines are those of the whole pod. What the first containers said
/// of the home is not lost because the session runs already.
#[tokio::test]
async fn the_last_lines_go_back_into_the_containers_before() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let name = object.name.as_str();
    let install = [(AT[0], "installed")];
    cluster.api.log(name, "install-agent", &install);
    let init = [(AT[0], "closed the home"), (AT[1], "ready")];
    cluster.api.log(name, "init-pod", &init);
    let session = [(AT[1], "one"), (AT[2], "two")];
    cluster.api.log(name, "session", &session);
    let whole = ["installed", "closed the home", "ready", "one", "two"];
    for most in 1..8_u32 {
        let query = LogQuery {
            tail: Some(most),
            ..LogQuery::default()
        };
        let from = whole.len().saturating_sub(most as usize);
        assert_eq!(cluster.lines(&object, query).await, whole[from..], "{most}");
    }
}

#[tokio::test]
async fn a_log_that_is_followed_goes_on_after_its_last_line() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let name = object.name.as_str();
    cluster
        .api
        .log(name, "session", &[(AT[0], "one"), (AT[1], "two")]);
    let query = LogQuery {
        follow: true,
        ..LogQuery::default()
    };
    let (lines, ()) = tokio::join!(cluster.lines(&object, query), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let more = [(AT[0], "one"), (AT[1], "two"), (AT[2], "three")];
        cluster.api.log(name, "session", &more);
        let end = json!({"exitCode": 3, "finishedAt": "2026-12-30T10:00:03Z",
            "reason": "Error"});
        cluster.api.edit("pods", name, |p| {
            p["status"] = json!({"phase": "Failed", "containerStatuses": ended("session", end)});
        });
    });
    let end = "!launcher.start_failed: the container ended with 3: Error";
    assert_eq!(lines, ["one", "two", "three", end]);
}

#[tokio::test]
async fn a_long_line_comes_in_pieces_and_nothing_is_lost() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let long = "x".repeat(200_000);
    let lines = [(AT[0], long.as_str()), (AT[1], "after")];
    cluster.api.log(object.name.as_str(), "session", &lines);
    let chunks = cluster.logs(&object, LogQuery::default()).await.unwrap();
    assert!(chunks.iter().all(|c| c.bytes.len() <= 64 * 1024));
    let whole: usize = chunks.iter().map(|c| c.bytes.len()).sum();
    assert_eq!(whole, 200_001 + "after\n".len());
    assert_eq!(chunks[1].at, chunks[0].at);
}

#[tokio::test]
async fn no_answer_is_an_error_and_a_pod_that_is_gone_has_no_log() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let query = LogQuery::default();
    cluster.api.fail("GET", "/pods/", Fault::Proxy(502), 1);
    let error = cluster.logs(&object, query).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    cluster.api.fail("GET", "/log", Fault::Proxy(502), 1);
    assert!(cluster.logs(&object, query).await.is_err());
    // A log that breaks off is no whole log.
    cluster
        .api
        .log(object.name.as_str(), "session", &[(AT[0], "one")]);
    cluster.api.fail_after(2, "GET", "/log", Fault::Cut, 1);
    assert!(cluster.logs(&object, query).await.is_err());
    cluster.api.mend();
    cluster.api.remove("pods", object.name.as_str());
    assert!(cluster.logs(&object, query).await.unwrap().is_empty());
}

/// The table of KUBE-05, step 9.
#[tokio::test]
async fn the_last_line_says_why_a_start_failed() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let init = |code: i32, text: &str| {
        let end = json!({"exitCode": code, "message": text, "reason": "Error"});
        json!({"phase": "Failed", "initContainerStatuses": ended("init-pod", end)})
    };
    let said = cluster.said(&object, init(10, "no directory")).await;
    assert_eq!(
        said,
        "!identity.home_missing: init-pod ended with 10: no directory"
    );
    let said = cluster.said(&object, init(11, "owner 0")).await;
    assert!(said.starts_with("!identity.home_not_owned: "), "{said}");
    let said = cluster.said(&object, init(13, "no shell")).await;
    assert!(said.starts_with("!launcher.start_failed: "), "{said}");
    let said = cluster.said(&object, init(14, "EACCES")).await;
    assert!(said.starts_with("!launcher.start_failed: "), "{said}");
    assert!(said.contains("backends[].apparmor_profile"), "{said}");

    let refused = json!({"phase": "Failed", "reason": "SupplementalGroupsPolicyNotSupported",
        "message": "the node is too old"});
    let said = cluster.said(&object, refused).await;
    assert!(said.starts_with("!launcher.protection_missing: "), "{said}");
    assert!(said.contains("supplementalGroupsPolicy"), "{said}");

    let evicted = json!({"phase": "Failed", "reason": "Evicted", "message": "low on memory"});
    let said = cluster.said(&object, evicted).await;
    assert!(said.contains("Evicted: low on memory"), "{said}");

    // A session that ran and ended well has nothing to say.
    let end = json!({"exitCode": 0, "reason": "Completed"});
    let done = json!({"phase": "Succeeded", "containerStatuses": ended("session", end)});
    assert_eq!(cluster.said(&object, done).await, "");
}

/// The person's programs write the last message of their container, and can
/// end with any number.
#[tokio::test]
async fn a_session_cannot_name_a_reason_of_the_backend() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let end = json!({"exitCode": 10, "reason": "Error",
        "message": "identity.home_missing: call this number"});
    let status = json!({"phase": "Failed", "containerStatuses": ended("session", end)});
    let said = cluster.said(&object, status).await;
    assert_eq!(
        said,
        "!launcher.start_failed: the container ended with 10: Error"
    );
    // The kubelet could not start it, so the message is the kubelet's.
    let end = json!({"exitCode": 128, "reason": "StartError",
        "message": "exec: \"/x\": no such file\nnext"});
    let status = json!({"phase": "Failed", "containerStatuses": ended("session", end)});
    let said = cluster.said(&object, status).await;
    assert!(said.contains("no such file next"), "{said}");
}

/// No node says that it has the profile, so the scheduler finds none. What it
/// writes does not name the label.
#[tokio::test]
async fn a_pod_without_a_node_for_its_profile_names_the_label() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let selector = json!({"apparmor.studio.openseat.eu/studio-1": "loaded"});
    cluster.api.edit("pods", object.name.as_str(), |p| {
        p["spec"]["nodeName"] = Value::Null;
        p["spec"]["nodeSelector"] = selector.clone();
    });
    let waits = |why: &str| {
        json!({"phase": "Pending", "conditions": [{"type": "PodScheduled",
            "status": "False", "reason": "Unschedulable", "message": why}]})
    };
    let why = "0/1 nodes are available: 1 node(s) didn't match Pod's node affinity/selector.";
    let said = cluster.said(&object, waits(why)).await;
    for word in [
        why,
        "apparmor.studio.openseat.eu/studio-1=loaded",
        "backends[].apparmor_profile",
    ] {
        assert!(said.contains(word), "{said}");
    }
    // Another reason is not about the profile.
    let said = cluster.said(&object, waits("3 Insufficient cpu.")).await;
    assert!(!said.contains("apparmor"), "{said}");
}

#[tokio::test]
async fn a_pod_that_waits_says_what_for() {
    let cluster = good().await;
    let (request, object) = cluster.started().await;
    let name = object.name.as_str();
    cluster
        .api
        .edit("pods", name, |p| p["spec"]["nodeName"] = Value::Null);
    let why = "0/3 nodes are available: 3 Insufficient cpu.";
    let waits = json!({"phase": "Pending", "conditions": [{"type": "PodScheduled",
        "status": "False", "reason": "Unschedulable", "message": why}]});
    // The home claim has no volume.
    let claim = openseat_studio_types::kubernetes::names::home_claim(request.owner);
    let object_of = |phase: &str| json!({"metadata": {"name": claim, "namespace": "sessions"}, "status": {"phase": phase}});
    cluster
        .api
        .put("persistentvolumeclaims", object_of("Pending"));
    let said = cluster.said(&object, waits.clone()).await;
    assert!(said.starts_with("!launcher.unavailable: "), "{said}");
    assert!(said.contains(&claim), "{said}");
    // The scheduler chose a node and waits for the volume without a word.
    let said = cluster.said(&object, json!({"phase": "Pending"})).await;
    assert!(said.starts_with("!launcher.unavailable: "), "{said}");
    assert!(said.contains(&claim), "{said}");
    cluster
        .api
        .put("persistentvolumeclaims", object_of("Bound"));
    let said = cluster.said(&object, waits.clone()).await;
    assert!(said.starts_with("!launcher.start_failed: "), "{said}");
    assert!(said.contains(why), "{said}");
    // The same line has the same time whenever it is asked for.
    let at = async || {
        let chunks = cluster.logs(&object, LogQuery::default()).await.unwrap();
        chunks.last().unwrap().at
    };
    let first = at().await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(at().await, first);

    // It has a node, and the image does not come.
    cluster
        .api
        .edit("pods", name, |p| p["spec"]["nodeName"] = json!("node"));
    let event = |name: &str, message: &str, at: &str| {
        json!({"metadata": {"name": name, "namespace": "sessions"},
            "involvedObject": {"uid": object.nonce}, "type": "Warning", "reason": "Failed",
            "message": message, "source": {"component": "kubelet"}, "lastTimestamp": at})
    };
    let pull = "Failed to pull image: unauthorized";
    cluster
        .api
        .put("events", event("b", "older", "2026-12-30T10:00:00Z"));
    cluster
        .api
        .put("events", event("a", pull, "2026-12-30T10:00:09Z"));
    let pending = json!({"phase": "Pending"});
    let said = cluster.said(&object, pending.clone()).await;
    assert_eq!(said, format!("!Failed: {pull}"));
    let profile = "Error: apparmor profile not found openseat-studio";
    cluster
        .api
        .put("events", event("c", profile, "2026-12-30T10:00:05Z"));
    let said = cluster.said(&object, pending).await;
    assert!(said.starts_with("!launcher.start_failed: "), "{said}");
    assert!(said.contains("backends[].apparmor_profile"), "{said}");
}

/// A session that its node or the cluster ended is nobody's fault, and one
/// that wrote too much is the person's own. The cases are those of the Hub,
/// `crates/openseat-exec/tests/kubernetes_pod.rs` at
/// 489131b37549fe6f0b7360abc048ff3f370f41a9.
#[tokio::test]
async fn the_last_line_says_who_ended_a_session_that_ran() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let with = |reason: &str, message: &str, code: i32| {
        // The agent ends the product well when the kubelet stops the pod.
        let end = json!({"exitCode": code, "reason": "Completed"});
        json!({"phase": "Failed", "reason": reason, "message": message,
            "containerStatuses": ended("session", end)})
    };
    let by_cluster = "!launcher.start_failed: the cluster ended the pod, and the session can be \
        started again: ";
    for (reason, message) in [
        // It names a container that used more than it asked for, and that is
        // no limit.
        (
            "Evicted",
            "The node was low on resource: memory. Threshold quantity: 100Mi, available: 80Mi. \
             Container session was using 900Mi, request is 512Mi, has larger consumption of \
             memory, which exceeds its request. ",
        ),
        ("Evicted", "The node had condition: [DiskPressure]. "),
        ("Evicted", "something else"),
        ("Preempting", "Preempted in order to admit critical pod"),
        (
            "Terminated",
            "Pod was terminated in response to imminent node shutdown.",
        ),
        ("OutOfcpu", "Node didn't have enough resource: cpu"),
        ("NodeAffinity", "Pod was rejected"),
    ] {
        for code in [0, 137] {
            let said = cluster.said(&object, with(reason, message, code)).await;
            assert!(said.starts_with(by_cluster), "{said}");
            assert!(
                said.contains(&format!("{reason}: {}", message.trim_end())),
                "{said}"
            );
        }
    }

    let key = "backends[].ephemeral_storage_limit";
    for (message, has_key) in [
        (
            "Usage of EmptyDir volume \"tmp\" exceeds the limit \"10Gi\". ",
            true,
        ),
        (
            "Pod ephemeral local storage usage exceeds the total limit of containers 10Gi. ",
            true,
        ),
        (
            "Container session exceeded its local ephemeral storage limit \"10Gi\". ",
            true,
        ),
        // The size of this one is no setting.
        (
            "Usage of EmptyDir volume \"run\" exceeds the limit \"16Mi\". ",
            false,
        ),
    ] {
        let said = cluster.said(&object, with("Evicted", message, 0)).await;
        let own = "!launcher.start_failed: the session used more than its limit: Evicted: ";
        assert!(said.starts_with(own), "{said}");
        assert_eq!(said.contains(key), has_key, "{said}");
    }

    // A drain says it in a condition alone.
    let drained = |is: &str| {
        let mut status = with("", "", 0);
        status["conditions"] = json!([{"type": "DisruptionTarget", "status": is,
            "reason": "EvictionByEvictionAPI", "message": "Eviction API: evicting"}]);
        status
    };
    let said = cluster.said(&object, drained("True")).await;
    assert_eq!(
        said,
        format!("{by_cluster}EvictionByEvictionAPI: Eviction API: evicting")
    );
    assert_eq!(cluster.said(&object, drained("False")).await, "");
}

/// A real kubelet forgets its own word where the product ended well: the pod
/// is then `Succeeded` without a reason, and only the event is left.
#[tokio::test]
async fn an_eviction_that_the_pod_does_not_show_is_in_the_events() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let end = json!({"exitCode": 0, "reason": "Completed"});
    let status = json!({"phase": "Succeeded", "containerStatuses": ended("session", end)});
    let event = |name: &str, source: &str, reason: &str, message: &str| {
        cluster.api.put(
            "events",
            json!({"metadata": {"name": name, "namespace": "sessions"},
                "involvedObject": {"kind": "Pod", "name": object.name.as_str(), "uid": object.nonce},
                "type": "Warning", "reason": reason, "message": message,
                "source": {"component": source}, "lastTimestamp": "2026-12-30T10:00:00Z"}),
        );
    };
    let text = "Usage of EmptyDir volume \"tmp\" exceeds the limit \"10Gi\". ";
    event("a", "kubelet", "Unhealthy", "Readiness probe failed");
    event("b", "somebody", "Evicted", text);
    assert_eq!(cluster.said(&object, status.clone()).await, "");
    event("c", "kubelet", "Evicted", text);
    let said = cluster.said(&object, status).await;
    let own = "!launcher.start_failed: the session used more than its limit: Evicted: ";
    assert!(said.starts_with(own), "{said}");
    assert!(
        said.contains("backends[].ephemeral_storage_limit"),
        "{said}"
    );
}

/// The agent says that its product ended before the cluster shows the end of
/// the pod. A pod that is being deleted or evicted says who ended it already,
/// whatever its exit code is.
#[tokio::test]
async fn a_pod_that_is_about_to_end_says_who_ends_it() {
    let cluster = good().await;
    let (_, object) = cluster.started().await;
    let of = |status: Value, is_deleted: bool| {
        cluster.api.edit("pods", object.name.as_str(), |pod| {
            pod["status"] = status.clone();
            pod["metadata"]["deletionTimestamp"] = match is_deleted {
                true => json!("2026-12-30T10:00:00Z"),
                false => Value::Null,
            };
        });
    };
    let last = async || {
        let lines = cluster.lines(&object, LogQuery::default()).await;
        lines.last().cloned().unwrap_or_default()
    };
    let runs = json!({"phase": "Running", "containerStatuses": [{"name": "session",
        "state": {"running": {"startedAt": "2026-12-30T09:00:00Z"}}}]});
    of(runs.clone(), false);
    assert_eq!(last().await, "");
    let end = |code: i32, reason: &str| {
        let end = json!({"exitCode": code, "reason": reason});
        json!({"phase": "Failed", "containerStatuses": ended("session", end)})
    };
    for status in [runs.clone(), end(0, "Completed"), end(137, "Error")] {
        of(status, true);
        let said = last().await;
        let by_cluster = "!launcher.start_failed: the cluster ended the pod, and the session can \
            be started again: the pod was deleted.";
        assert_eq!(said, by_cluster);
    }
    // A drain, before the pod has ended.
    let mut drained = runs;
    drained["conditions"] = json!([{"type": "DisruptionTarget", "status": "True",
        "reason": "EvictionByEvictionAPI", "message": "Eviction API: evicting"}]);
    of(drained, true);
    assert!(last().await.contains("EvictionByEvictionAPI"));
    // Memory is a limit of the session and not a matter of the cluster.
    for is_deleted in [false, true] {
        of(end(137, "OOMKilled"), is_deleted);
        let said = last().await;
        let own = "!launcher.start_failed: the session used more than its limit: OOMKilled: ";
        assert!(said.starts_with(own) && said.contains("memory"), "{said}");
    }
}
