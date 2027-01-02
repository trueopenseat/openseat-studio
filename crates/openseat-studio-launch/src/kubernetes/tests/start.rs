//! Starts: the order of the refusals, one object for one start, and what a
//! start that breaks off leaves.

use super::super::fake_api::Fault;
use super::*;

const POD: &str = "POST /api/v1/namespaces/sessions/pods";

fn secret(object: &ObjectName) -> String {
    openseat_studio_types::kubernetes::names::bootstrap_secret(object)
}

impl Cluster {
    fn has_nothing(&self) -> bool {
        self.api.names("pods").is_empty() && self.api.names("secrets").is_empty()
    }

    /// The launch token in the Secret of a pod.
    pub(super) fn token(&self, object: &ObjectName) -> Option<String> {
        use base64::Engine as _;
        let secret = self.api.get("secrets", &secret(object))?;
        let data = secret["data"].as_object()?.values().next()?.as_str()?;
        let text = base64::engine::general_purpose::STANDARD
            .decode(data)
            .unwrap();
        let file: Value = serde_json::from_slice(&text).unwrap();
        Some(file["launch_token"].as_str().unwrap().to_owned())
    }
}

#[tokio::test]
async fn a_start_makes_the_secret_and_then_the_pod() {
    let cluster = good().await;
    let (request, object) = cluster.started().await;
    assert_eq!(object.name, request.object_name);
    assert_eq!(object.backend, "cluster");
    let pod = cluster.api.get("pods", object.name.as_str()).unwrap();
    assert_eq!(pod["metadata"]["uid"], object.nonce);
    let secrets = "POST /api/v1/namespaces/sessions/secrets";
    assert_eq!(cluster.api.changes(), [secrets, POD]);
    assert!(cluster.token(&object.name).is_some());
    assert!(matches!(
        cluster.status(&object).await,
        ObjectStatus::Running { .. }
    ));
}

/// Each step refuses before the next one is looked at, and nothing is made.
#[tokio::test]
async fn the_refusals_come_in_their_order() {
    let cluster = cluster();
    let refused = async |request: &LaunchRequest| {
        let validated = Launcher::validate(&cluster.launcher, request.clone()).await;
        let started = cluster.start(request).await.unwrap_err();
        assert_eq!(started.code, validated.unwrap_err().code);
        assert!(cluster.has_nothing());
        started
    };
    let good = request(&cluster.launcher);
    let mut bad = good.clone();
    bad.profile.cpu = None;
    cluster.api.version("1", "32", "v1.32.4");

    // Step 4, although the cluster is too old.
    let error = refused(&bad).await;
    assert_eq!(error.code, ErrorCode::EnvironmentForbiddenProperty);
    assert_eq!(error.detail["property"], "cpu");
    // The version, although there are no policies.
    let error = refused(&good).await;
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    assert_eq!(error.detail["reason"], "kubernetes.cluster_too_old");
    assert!(error.message.contains("v1.32.4"), "{}", error.message);
    assert!(error.message.contains("1.33"), "{}", error.message);
    // Step 5.
    cluster.api.version("1", "33+", "v1.33.1");
    let error = refused(&good).await;
    assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
    assert!(
        error.message.contains("network_policy"),
        "{}",
        error.message
    );
    assert_eq!(
        error.detail["key"],
        "backends[].allow_insecure_unverified_network_policy"
    );
    for policy in policies() {
        cluster.api.put("networkpolicies", policy);
    }
    // The policies are there, and nothing shows that they are enforced.
    let error = refused(&good).await;
    assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
    cluster.record().await;
    let validated = Launcher::validate(&cluster.launcher, good.clone()).await;
    assert!(validated.unwrap().notes.is_empty());
    cluster.start(&good).await.unwrap();
}

#[tokio::test]
async fn an_operator_can_go_on_without_the_network_test_and_is_warned() {
    let cluster = cluster_of(&CONFIG.replace(
        "default = true",
        "default = true\nallow_insecure_unverified_network_policy = true",
    ));
    for policy in policies() {
        cluster.api.put("networkpolicies", policy);
    }
    let request = request(&cluster.launcher);
    let answer = Launcher::validate(&cluster.launcher, request.clone()).await;
    let notes = answer.unwrap().notes;
    assert!(
        notes[0].contains("no network test was recorded"),
        "{notes:?}"
    );
    cluster.start(&request).await.unwrap();
}

#[tokio::test]
async fn a_cluster_that_does_not_answer_is_no_refusal_of_the_launch() {
    for path in ["/version", "/networkpolicies"] {
        let cluster = good().await;
        cluster.api.fail("GET", path, Fault::Proxy(502), 1);
        let error = cluster
            .start(&request(&cluster.launcher))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherUnavailable, "{path}");
        assert!(cluster.has_nothing());
    }
}

/// A cluster that does not answer does not hold the worker up until the end
/// of the start. The next attempt finds what this one made.
#[tokio::test]
async fn a_step_of_a_start_ends_before_the_start_does() {
    let mut cluster = good().await;
    cluster.launcher.step = Duration::from_millis(300);
    let request = request(&cluster.launcher);
    // The first one is the dry run.
    cluster.api.fail_after(1, "POST", "/pods", Fault::Silent, 1);
    let began = Instant::now();
    let error = cluster.start(&request).await.unwrap_err();
    assert!(began.elapsed() < Duration::from_secs(5));
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    assert!(!error.detail.contains_key("deadline"));
    cluster.start(&request).await.unwrap();

    // The end of the start itself is told as what it is.
    cluster.launcher.step = Duration::from_secs(60);
    let end = Instant::now() + Duration::from_millis(50);
    let late = async |end: Instant| {
        tokio::time::sleep_until(end.into()).await;
        Err::<(), _>(deadline_passed(ErrorCode::LauncherStartFailed))
    };
    let error = cluster.launcher.step(end, late).await.unwrap_err();
    assert_eq!(error.detail["deadline"], true);
}

#[tokio::test]
async fn two_starts_at_once_give_one_pod() {
    let cluster = good().await;
    let request = request(&cluster.launcher);
    let (one, two) = tokio::join!(cluster.start(&request), cluster.start(&request));
    assert_eq!(one.unwrap(), two.unwrap());
    assert_eq!(cluster.api.names("pods").len(), 1);
    assert_eq!(cluster.api.names("secrets").len(), 1);

    // The other one made the pod between the look and the creation.
    let again = good().await;
    let request = super::request(&again.launcher);
    let first = again.start(&request).await.unwrap();
    let missing = Fault::Refused(404, "NotFound", "pods not found");
    again.api.fail("GET", "/pods/", missing, 1);
    assert_eq!(again.start(&request).await.unwrap(), first);
    assert_eq!(again.api.names("pods").len(), 1);
}

#[tokio::test]
async fn a_repeated_start_takes_its_pod_and_brings_the_new_token() {
    let cluster = good().await;
    let (request, object) = cluster.started().await;
    let first = cluster.token(&object.name).unwrap();
    assert_eq!(cluster.start(&request).await.unwrap(), object);
    assert_ne!(cluster.token(&object.name).unwrap(), first);
    let pods = cluster.api.changes().iter().filter(|c| *c == POD).count();
    assert_eq!(pods, 1);
}

/// A pod of the name that this start did not make is left as it is, and it
/// gets no token.
#[tokio::test]
async fn a_pod_of_somebody_else_is_a_conflict() {
    let change = |name: &'static str, value: &'static str| {
        move |pod: &mut Value| pod["metadata"]["labels"][name] = json!(value)
    };
    type Edit = Box<dyn Fn(&mut Value)>;
    let edits: Vec<Edit> = vec![
        Box::new(|pod| pod["metadata"]["labels"] = json!({})),
        Box::new(change(
            openseat_studio_types::names::LABEL_INSTALLATION,
            "01900000-0000-7000-8000-000000000001",
        )),
        Box::new(change(openseat_studio_types::names::LABEL_GENERATION, "2")),
        Box::new(change(
            openseat_studio_types::names::LABEL_MANAGED_BY,
            "somebody",
        )),
        Box::new(|pod| pod["metadata"]["annotations"] = json!({})),
        Box::new(|pod| {
            let mark = StartMark::random().unwrap();
            pod["metadata"]["annotations"][openseat_studio_types::names::LABEL_START_MARK] =
                json!(mark.as_str());
        }),
    ];
    for (at, edit) in edits.into_iter().enumerate() {
        let cluster = good().await;
        let (request, object) = cluster.started().await;
        cluster.api.edit("pods", object.name.as_str(), edit);
        let before = cluster.api.get("pods", object.name.as_str());
        let error = cluster.start(&request).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherObjectConflict, "{at}");
        assert_eq!(cluster.api.get("pods", object.name.as_str()), before);
        assert_eq!(cluster.token(&object.name), None, "{at}");
        // It is no session of anybody here either.
        assert!(
            !cluster
                .api
                .changes()
                .iter()
                .any(|c| c.starts_with("DELETE") && c.contains("/pods/"))
        );
    }
}

/// The server ended between two steps. The same start goes on, whatever is
/// there, and until then the listing has what there is.
#[tokio::test]
async fn a_start_goes_on_where_another_one_broke_off() {
    // After the Secret.
    let cluster = good().await;
    let request = request(&cluster.launcher);
    cluster
        .api
        .fail_after(1, "POST", "/pods", Fault::Unreachable, 1);
    let error = cluster.start(&request).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    assert_eq!(cluster.api.names("secrets").len(), 1);
    assert!(cluster.api.names("pods").is_empty());
    let first = cluster.start(&request).await.unwrap();
    assert_eq!(cluster.api.names("secrets").len(), 1);

    // After the pod, whose answer never came.
    let request = super::request(&cluster.launcher);
    cluster.api.fail_after(1, "POST", "/pods", Fault::Lost, 1);
    let error = cluster.start(&request).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    // The pod may run, so it keeps its token and everybody can find it.
    assert!(cluster.token(&request.object_name).is_some());
    let listed = Launcher::list(&cluster.launcher, ListScope::Studio).await;
    assert_eq!(listed.unwrap().objects.len(), 2);
    let second = cluster.start(&request).await.unwrap();
    assert_ne!(first, second);
    assert_eq!(cluster.api.names("pods").len(), 2);
}

#[tokio::test]
async fn a_pod_that_the_cluster_refuses_leaves_nothing() {
    let cluster = good().await;
    let quota = "pods is forbidden: exceeded quota: limits";
    // The dry run is over by then.
    let refused = Fault::Refused(403, "Forbidden", quota);
    cluster.api.fail_after(1, "POST", "/pods", refused, 1);
    let error = cluster
        .start(&request(&cluster.launcher))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    assert!(error.message.contains(quota), "{}", error.message);
    assert!(cluster.has_nothing());
}

/// A quota refuses a pod before the cluster looks at its name.
#[tokio::test]
async fn a_repeated_start_finds_its_pod_behind_a_full_quota() {
    let cluster = good().await;
    let (request, object) = cluster.started().await;
    let missing = Fault::Refused(404, "NotFound", "pods not found");
    cluster.api.fail("GET", "/pods/", missing, 1);
    let quota = Fault::Refused(403, "Forbidden", "exceeded quota");
    cluster.api.fail_after(1, "POST", "/pods", quota, 1);
    assert_eq!(cluster.start(&request).await.unwrap(), object);
    assert!(cluster.token(&object.name).is_some());
}

/// Another webhook of the cluster made the pod weaker, and only the real one:
/// the dry run did not show it.
#[tokio::test]
async fn a_pod_that_the_cluster_weakens_never_runs_a_session() {
    let cluster = good().await;
    cluster.api.admission(|pod| {
        let name = pod["metadata"]["name"].as_str().unwrap().to_owned();
        if pod["spec"].is_object() && !name.starts_with("openseat-studio-probe-") {
            let session = &mut pod["spec"]["containers"][0];
            session["securityContext"]["privileged"] = json!(true);
        }
    });
    let error = cluster
        .start(&request(&cluster.launcher))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    let place = "spec.containers[session].securityContext.privileged";
    assert_eq!(error.detail["field"], place);
    assert!(cluster.has_nothing());
}

/// It is there, but what the start is about is no longer that.
#[tokio::test]
async fn a_secret_of_the_name_is_written_over_and_can_come_and_go() {
    let cluster = good().await;
    let request = request(&cluster.launcher);
    let name = secret(&request.object_name);
    let old = json!({"metadata": {"name": name, "namespace": "sessions"}, "data": {"x": "eA=="}});
    cluster.api.put("secrets", old);
    // It goes away between the two requests.
    let missing = Fault::Refused(404, "NotFound", "secrets not found");
    let taken = Fault::Refused(409, "AlreadyExists", "secrets already exists");
    cluster.api.fail("PUT", "/secrets/", missing, 1);
    cluster.api.fail("POST", "/secrets", taken, 1);
    cluster.start(&request).await.unwrap();
    assert!(cluster.token(&request.object_name).is_some());
    let kept = cluster.api.get("secrets", &name).unwrap();
    assert_eq!(kept["data"].as_object().unwrap().len(), 1);
    assert!(kept["data"]["x"].is_null());
}

#[tokio::test]
async fn new_material_goes_into_a_secret_that_is_there_and_makes_none() {
    let cluster = good().await;
    let request = request(&cluster.launcher);
    let deliver = async || {
        let material = material(&request).unwrap();
        let name = request.object_name.clone();
        let answer = Launcher::agent_bootstrap(&cluster.launcher, name, material, soon());
        assert_eq!(answer.await.unwrap().object_name, request.object_name);
    };
    deliver().await;
    assert!(cluster.has_nothing());
    cluster.start(&request).await.unwrap();
    let first = cluster.token(&request.object_name).unwrap();
    let labels = |api: &FakeApi| {
        let secret = api.get("secrets", &secret(&request.object_name));
        secret.unwrap()["metadata"]["labels"].clone()
    };
    let before = labels(&cluster.api);
    deliver().await;
    assert_ne!(cluster.token(&request.object_name).unwrap(), first);
    assert_eq!(labels(&cluster.api), before);
}

#[tokio::test]
async fn a_start_ends_at_its_deadline_and_can_be_repeated() {
    let cluster = good().await;
    let request = request(&cluster.launcher);
    let start = async |deadline| {
        let material = material(&request).unwrap();
        let start = Launcher::start(&cluster.launcher, request.clone(), material, deadline);
        start.await.unwrap_err()
    };
    let is_late = |error: &Error| {
        error.code == ErrorCode::LauncherStartFailed && error.detail["deadline"] == true
    };
    assert!(is_late(&start(Instant::now()).await));
    assert!(cluster.has_nothing());
    // In the reads, and in the creation of the pod.
    let short = || Instant::now() + Duration::from_millis(150);
    cluster.api.fail("GET", "/version", Fault::Silent, 1);
    assert!(is_late(&start(short()).await));
    assert!(cluster.has_nothing());
    cluster.api.fail_after(1, "POST", "/pods", Fault::Silent, 1);
    assert!(is_late(&start(short()).await));
    cluster.api.mend();
    cluster.start(&request).await.unwrap();
}

/// Nobody's fault but the one person's: another launch goes on.
#[tokio::test]
async fn the_fault_of_one_person_stops_nobody_else() {
    let cluster = good().await;
    let bad = request(&cluster.launcher);
    let name = bad.object_name.clone();
    cluster.api.fail("GET", "/pods/", Fault::Silent, 1);
    let late = Instant::now() + Duration::from_millis(500);
    let stuck = Launcher::start(
        &cluster.launcher,
        bad.clone(),
        material(&bad).unwrap(),
        late,
    );
    let (stuck, other) = tokio::join!(stuck, async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        cluster.start(&request(&cluster.launcher)).await
    });
    assert!(stuck.is_err());
    other.unwrap();
    assert!(cluster.api.get("pods", name.as_str()).is_none());
}

/// The API writes an amount in its own way: `1000m` comes back as `1`, `1000`
/// as `1k` and `1.5Gi` as `1536Mi`. None of that is a change of the pod.
#[tokio::test]
async fn an_amount_that_the_cluster_writes_in_another_way_is_the_same() {
    use super::super::fake_api::canonical;
    for (sent, back) in [
        ("1000m", "1"),
        ("1500m", "1500m"),
        ("1000", "1k"),
        ("1.5Gi", "1536Mi"),
        ("1024Mi", "1Gi"),
        ("1073741824", "1073741824"),
    ] {
        assert_eq!(canonical(sent), back);
    }
    let config = CONFIG.replace(
        "default = true",
        "default = true\nephemeral_storage_limit = \"1.5Gi\"",
    );
    for cpu in ["0.1", "1", "1.5", "1000"] {
        let cluster = good_of(&config).await;
        let mut request = request(&cluster.launcher);
        request.profile.cpu = Cpu::parse(cpu);
        request.profile.memory = Some(Size::mib(1024));
        let started = cluster.start(&request).await;
        assert!(started.is_ok(), "{cpu}: {started:?}");
    }
}

type Edit = fn(&mut Value);

/// Lets the cluster change every pod but that of the dry run, which would show
/// it before the start.
fn changes_pods(cluster: &Cluster, edit: Edit) {
    cluster.api.admission(move |object| {
        let name = object["metadata"]["name"].as_str().unwrap_or_default();
        if object["spec"]["containers"].is_array() && !name.starts_with("openseat-studio-probe-") {
            edit(object);
        }
    });
}

fn push(list: &mut Value, item: Value) {
    list.as_array_mut().unwrap().push(item);
}

/// What the cluster adds is a change unless it is known and harmless, so a
/// field that nobody thought of is one. Most cases are those of the Hub,
/// `crates/openseat-exec/tests/kubernetes_pod.rs` at
/// 489131b37549fe6f0b7360abc048ff3f370f41a9.
#[tokio::test]
async fn what_the_cluster_adds_to_a_pod_is_a_change_unless_it_is_listed() {
    let added: &[(&str, Edit)] = &[
        ("spec.runtimeClassName", |p| {
            p["spec"]["runtimeClassName"] = json!("other")
        }),
        ("spec.activeDeadlineSeconds", |p| {
            p["spec"]["activeDeadlineSeconds"] = json!(3600)
        }),
        ("spec.overhead", |p| {
            p["spec"]["overhead"] = json!({"cpu": "250m"})
        }),
        ("spec.dnsPolicy", |p| {
            p["spec"]["dnsPolicy"] = json!("Default")
        }),
        ("spec.dnsConfig", |p| {
            p["spec"]["dnsConfig"] = json!({"nameservers": ["192.0.2.1"]})
        }),
        ("spec.hostAliases", |p| {
            p["spec"]["hostAliases"] = json!([{"ip": "192.0.2.1", "hostnames": ["studio"]}]);
        }),
        ("spec.shareProcessNamespace", |p| {
            p["spec"]["shareProcessNamespace"] = json!(false)
        }),
        ("spec.hostUsers", |p| p["spec"]["hostUsers"] = json!(false)),
        ("spec.serviceAccount", |p| {
            p["spec"]["serviceAccount"] = json!("admin")
        }),
        ("spec.securityContext.seLinuxOptions", |p| {
            p["spec"]["securityContext"]["seLinuxOptions"] = json!({"level": "s0"});
        }),
        ("spec.securityContext.appArmorProfile", |p| {
            p["spec"]["securityContext"]["appArmorProfile"] = json!({"type": "Unconfined"});
        }),
        (
            "spec.containers[session].securityContext.seLinuxOptions",
            |p| {
                p["spec"]["containers"][0]["securityContext"]["seLinuxOptions"] =
                    json!({"level": "s0"});
            },
        ),
        ("spec.containers[session].volumeMounts[/tmp].subPath", |p| {
            let mounts = p["spec"]["containers"][0]["volumeMounts"]
                .as_array_mut()
                .unwrap();
            let tmp = mounts
                .iter_mut()
                .find(|m| m["mountPath"] == "/tmp")
                .unwrap();
            tmp["subPath"] = json!("other");
        }),
        (
            "spec.containers[session].volumeMounts[/tmp].mountPropagation",
            |p| {
                let mounts = p["spec"]["containers"][0]["volumeMounts"]
                    .as_array_mut()
                    .unwrap();
                let tmp = mounts
                    .iter_mut()
                    .find(|m| m["mountPath"] == "/tmp")
                    .unwrap();
                tmp["mountPropagation"] = json!("HostToContainer");
            },
        ),
        ("spec.containers[session].volumeMounts[/all]", |p| {
            let mounts = &mut p["spec"]["containers"][0]["volumeMounts"];
            push(mounts, json!({"name": "home", "mountPath": "/all"}));
        }),
        ("spec.containers[session].stdin", |p| {
            p["spec"]["containers"][0]["stdin"] = json!(true)
        }),
        (
            "spec.containers[session].startupProbe.initialDelaySeconds",
            |p| {
                p["spec"]["containers"][0]["startupProbe"]["initialDelaySeconds"] = json!(500);
            },
        ),
        ("spec.initContainers[init-pod].restartPolicy", |p| {
            p["spec"]["initContainers"][1]["restartPolicy"] = json!("Always");
        }),
        (
            "spec.containers[session].resources.limits.hugepages-2Mi",
            |p| {
                p["spec"]["containers"][0]["resources"]["limits"]["hugepages-2Mi"] = json!("2Mi");
            },
        ),
        ("spec.containers[injected]", |p| {
            push(
                &mut p["spec"]["containers"],
                json!({"name": "injected", "image": "x"}),
            );
        }),
        ("spec.ephemeralContainers", |p| {
            p["spec"]["ephemeralContainers"] = json!([{"name": "debugger", "image": "x"}]);
        }),
        ("metadata.finalizers", |p| {
            p["metadata"]["finalizers"] = json!(["example.com/hold"])
        }),
        ("metadata.labels.studio.openseat.eu/added", |p| {
            p["metadata"]["labels"]["studio.openseat.eu/added"] = json!("x");
        }),
        ("metadata.annotations.more.studio.openseat.eu/added", |p| {
            p["metadata"]["annotations"]["more.studio.openseat.eu/added"] = json!("x");
        }),
        (
            "metadata.annotations.container.apparmor.security.beta.kubernetes.io/session",
            |p| {
                let key = "container.apparmor.security.beta.kubernetes.io/session";
                p["metadata"]["annotations"][key] = json!("unconfined");
            },
        ),
        // Fields that no build of this program knows.
        ("spec.fieldOfTomorrow", |p| {
            p["spec"]["fieldOfTomorrow"] = json!(true)
        }),
        ("metadata.fieldOfTomorrow", |p| {
            p["metadata"]["fieldOfTomorrow"] = json!({"a": 1})
        }),
        (
            "spec.volumes[home].persistentVolumeClaim.fieldOfTomorrow",
            |p| {
                let volumes = p["spec"]["volumes"].as_array_mut().unwrap();
                let home = volumes.iter_mut().find(|v| v["name"] == "home").unwrap();
                home["persistentVolumeClaim"]["fieldOfTomorrow"] = json!("x");
            },
        ),
        ("fieldOfTomorrow", |p| p["fieldOfTomorrow"] = json!("x")),
    ];
    let mut passed = Vec::new();
    for (place, edit) in added {
        let cluster = good().await;
        changes_pods(&cluster, *edit);
        match cluster.start(&request(&cluster.launcher)).await {
            Ok(_) => passed.push(*place),
            Err(error) => {
                assert_eq!(error.code, ErrorCode::LauncherStartFailed, "{place}");
                assert_eq!(error.detail["field"], *place);
                assert!(cluster.has_nothing(), "{place}");
            }
        }
    }
    assert!(passed.is_empty(), "nobody saw {passed:#?}");
}

/// What a good cluster adds: its defaults, where the pod runs, and the Secrets
/// for the registry that the account of the sessions names.
#[tokio::test]
async fn what_a_good_cluster_adds_is_no_change() {
    let cluster = good().await;
    changes_pods(&cluster, |p| {
        let spec = &mut p["spec"];
        spec["serviceAccount"] = spec["serviceAccountName"].clone();
        spec["imagePullSecrets"] = json!([{"name": "registry"}]);
        spec["preemptionPolicy"] = json!("PreemptLowerPriority");
        spec["priorityClassName"] = json!("standard");
        spec["priority"] = json!(1000);
        spec["nodeSelector"] = json!({"example.com/pool": "sessions"});
        spec["nodeName"] = json!("node");
        push(
            &mut spec["tolerations"],
            json!({"key": "example.com/pool", "operator": "Exists"}),
        );
        let meta = &mut p["metadata"];
        meta["generation"] = json!(1);
        meta["managedFields"] = json!([{"manager": "x"}]);
        meta["labels"]["example.com/team"] = json!("data");
        meta["annotations"]["example.com/seen"] = json!("yes");
        meta["annotations"]["kubernetes.io/limit-ranger"] =
            json!("LimitRanger plugin set: nothing");
    });
    cluster.start(&request(&cluster.launcher)).await.unwrap();
}

/// The API server writes the profile of a container into an annotation of the
/// old kind as well. It is no change where it says what the pod says.
#[tokio::test]
async fn the_old_annotation_of_apparmor_has_to_name_the_profile_of_the_pod() {
    let config = CONFIG.replace(
        "default = true",
        "default = true\napparmor_profile = \"studio\"",
    );
    let other: Edit = |p| {
        let key = "container.apparmor.security.beta.kubernetes.io/init-pod";
        p["metadata"]["annotations"][key] = json!("localhost/other");
    };
    let same: Edit = |p| {
        let key = "container.apparmor.security.beta.kubernetes.io/init-pod";
        p["metadata"]["annotations"][key] = json!("localhost/studio");
    };
    for (edit, is_good) in [(same, true), (other, false)] {
        let cluster = good_of(&config).await;
        changes_pods(&cluster, edit);
        let started = cluster.start(&request(&cluster.launcher)).await;
        assert_eq!(started.is_ok(), is_good, "{started:?}");
    }
}

/// The dry run sees a field that this build does not know, so the backend says
/// before any start that the cluster changes its pods.
#[tokio::test]
async fn a_field_that_this_build_does_not_know_takes_the_protections() {
    let cluster = good().await;
    cluster
        .api
        .admission(|p| p["spec"]["fieldOfTomorrow"] = json!("x"));
    let has = Launcher::capabilities(&cluster.launcher).await.unwrap();
    let state = &has.protections[&Protection::FsIsolation];
    assert!(!state.is_met());
    assert!(state.detail.contains("spec.fieldOfTomorrow"), "{state:?}");
}

/// What the API says of an account without the right.
const NO_RIGHT: &str = "pods is forbidden: User \"system:serviceaccount:studio:control\" cannot \
    create resource \"pods\" in API group \"\" in the namespace \"sessions\"";
const NO_ROOM: &str = "pods \"one\" is forbidden: exceeded quota: q, requested: pods=1, used: \
    pods=9, limited: pods=9";

/// The pod is good, and the Studio may not make it. No protection is missing,
/// and nobody has to look at the pod.
#[tokio::test]
async fn a_dry_run_without_the_right_says_so_and_takes_no_protection() {
    let cluster = good().await;
    let refused = Fault::Refused(403, "Forbidden", NO_RIGHT);
    cluster.api.fail("POST", "/pods", refused, 2);
    let asked = Launcher::capabilities(&cluster.launcher).await;
    let started = cluster.start(&request(&cluster.launcher)).await;
    for error in [asked.unwrap_err(), started.unwrap_err()] {
        assert_eq!(error.code, ErrorCode::LauncherUnavailable, "{error:?}");
        assert_eq!(error.detail["reason"], "kubernetes.role_insufficient");
        assert!(error.message.contains("can-i.sh"), "{error:?}");
    }
    assert!(cluster.has_nothing());
}

/// KUBE-01 counts a full quota as a refusal of the pod. The text says that it
/// is the quota.
#[tokio::test]
async fn a_full_quota_is_named_as_one() {
    let cluster = good().await;
    let refused = Fault::Refused(403, "Forbidden", NO_ROOM);
    cluster.api.fail("POST", "/pods", refused, 1);
    let started = cluster.start(&request(&cluster.launcher)).await;
    let error = started.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
    for words in ["a quota of the session namespace has no room", NO_ROOM] {
        assert!(error.message.contains(words), "{error:?}");
    }
    assert!(cluster.has_nothing());
}

/// The right went away between the dry run and the start. No pod was made, so
/// no Secret stays.
#[tokio::test]
async fn a_start_without_the_right_leaves_nothing() {
    let cluster = good().await;
    let refused = Fault::Refused(403, "Forbidden", NO_RIGHT);
    cluster.api.fail_after(1, "POST", "/pods", refused, 1);
    let started = cluster.start(&request(&cluster.launcher)).await;
    let error = started.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    assert_eq!(error.detail["reason"], "kubernetes.role_insufficient");
    assert!(cluster.has_nothing());
}
