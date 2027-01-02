//! The pod of a session, field by field, without a cluster.

use super::super::template::{is_feasible, session_pod};
use super::*;

fn launcher(config: &str) -> KubernetesLauncher {
    KubernetesLauncher::new(settings(config))
}

fn pod_of(launcher: &KubernetesLauncher, request: &LaunchRequest) -> Value {
    serde_json::to_value(session_pod(launcher.config(), request).unwrap()).unwrap()
}

fn containers(pod: &Value) -> Vec<&Value> {
    let lists = ["initContainers", "containers"].map(|l| pod["spec"][l].as_array().unwrap());
    lists.into_iter().flatten().collect()
}

/// AT-LNCH-05-1: what every pod has, whoever it is for.
#[test]
fn every_container_has_the_ids_of_the_person_and_no_right_more() {
    let launcher = launcher(CONFIG);
    let request = request(&launcher);
    let pod = pod_of(&launcher, &request);
    let spec = &pod["spec"];
    for name in [
        "hostNetwork",
        "hostPID",
        "hostIPC",
        "automountServiceAccountToken",
    ] {
        assert_eq!(spec[name], false, "{name}");
    }
    assert_eq!(spec["enableServiceLinks"], false);
    assert_eq!(spec["restartPolicy"], "Never");
    // The product has ten seconds, and the agent five more.
    assert_eq!(spec["terminationGracePeriodSeconds"], 15);
    assert!(pod["metadata"]["ownerReferences"].is_null());
    let security = &spec["securityContext"];
    assert_eq!(security["fsGroup"], 200_001);
    assert_eq!(security["fsGroupChangePolicy"], "OnRootMismatch");
    assert!(security["supplementalGroups"].is_null());

    let all = containers(&pod);
    let names: Vec<_> = all.iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["install-agent", "init-pod", "session"]);
    for container in all {
        let own = &container["securityContext"];
        assert_eq!(own["runAsUser"], 200_001);
        assert_eq!(own["runAsGroup"], 200_001);
        assert_eq!(own["runAsNonRoot"], true);
        assert_eq!(own["allowPrivilegeEscalation"], false);
        assert_eq!(own["privileged"], false);
        assert_eq!(own["readOnlyRootFilesystem"], true);
        assert_eq!(own["capabilities"], json!({"drop": ["ALL"]}));
        assert_eq!(own["seccompProfile"], json!({"type": "RuntimeDefault"}));
        let limits = &container["resources"]["limits"];
        assert_eq!(limits["cpu"], "1500m");
        assert_eq!(limits["memory"], (512 * 1024 * 1024).to_string());
        assert!(limits["ephemeral-storage"].is_string());
        assert_eq!(&container["resources"]["requests"], limits);
        assert!(container["image"].as_str().unwrap().contains("@sha256:"));
        assert!(container["ports"].is_null());
        assert!(container["livenessProbe"].is_null());
    }
}

/// One template serves both modes, so the init program gets what it asks for
/// in both: arguments that it reads, and the name of a directory that it
/// makes (`openseat-studio-agent`, `pod/init.rs`).
#[test]
fn the_init_program_is_told_all_that_it_needs_in_both_modes() {
    use super::super::directory::tests as campus;
    use openseat_studio_types::kubernetes::identity::IdentityMode;
    use openseat_studio_types::kubernetes::pod::{InitPod, PodCommand};
    use openseat_studio_types::names::{RUNTIME_DIR_ENV, SESSION_RUNTIME_ROOT};
    let allocated = launcher(CONFIG);
    let of_allocated = request(&allocated);
    let directory = launcher(campus::CONFIG);
    for (launcher, request, mode) in [
        (allocated, of_allocated, IdentityMode::Allocated),
        (directory, campus::request(), IdentityMode::Directory),
    ] {
        let pod = pod_of(&launcher, &request);
        let init = &pod["spec"]["initContainers"][1];
        let command: Vec<String> = serde_json::from_value(init["command"].clone()).unwrap();
        let wanted = InitPod::of(mode, &request.identity, request.needs_shell);
        assert_eq!(
            PodCommand::parse(&command[1..]),
            Some(PodCommand::InitPod(wanted))
        );
        let named = |container: &Value| {
            let mut env = container["env"].as_array().unwrap().iter();
            let found = env.find(|e| e["name"] == RUNTIME_DIR_ENV);
            found.unwrap()["value"].as_str().unwrap().to_owned()
        };
        let runtime = named(init);
        // The init program takes a directory of a session and no other.
        let root = format!("{SESSION_RUNTIME_ROOT}/");
        let name = runtime.strip_prefix(&root).unwrap();
        assert_eq!(format!("s-{name}"), request.object_name.as_str());
        assert_eq!(named(&pod["spec"]["containers"][0]), runtime);
    }
}

/// The token is where the agent of the session reads it, and nowhere else.
#[test]
fn the_secret_is_in_the_session_container_alone() {
    let launcher = launcher(CONFIG);
    let request = request(&launcher);
    let pod = pod_of(&launcher, &request);
    let volumes = pod["spec"]["volumes"].as_array().unwrap();
    let secrets: Vec<_> = volumes.iter().filter(|v| v["secret"].is_object()).collect();
    assert_eq!(secrets.len(), 1);
    let claims = volumes
        .iter()
        .filter(|v| v["persistentVolumeClaim"].is_object());
    assert_eq!(claims.count(), 1);
    // Nothing of the node, and no token of an account.
    let is_known = |v: &&Value| {
        ["secret", "persistentVolumeClaim", "emptyDir"]
            .iter()
            .any(|kind| v[kind].is_object())
    };
    assert!(volumes.iter().all(|v| is_known(&v)));
    for container in containers(&pod) {
        let mounts = container["volumeMounts"].as_array().unwrap();
        let has = mounts.iter().any(|m| m["name"] == secrets[0]["name"]);
        assert_eq!(has, container["name"] == "session");
    }
    let session = &pod["spec"]["containers"][0];
    let text = session["env"].to_string();
    assert!(!text.contains("valueFrom"), "{text}");
}

#[test]
fn a_launch_that_the_template_cannot_meet_is_refused() {
    let closed = launcher(CONFIG);
    let good = request(&closed);
    is_feasible(&closed, &good).unwrap();
    let refused = |launcher: &KubernetesLauncher, edit: &dyn Fn(&mut LaunchRequest)| {
        let mut request = good.clone();
        edit(&mut request);
        is_feasible(launcher, &request).unwrap_err()
    };
    let property = ErrorCode::EnvironmentForbiddenProperty;
    let error = refused(&closed, &|r| r.profile.memory = None);
    assert_eq!(
        (error.code, &error.detail["property"]),
        (property, &json!("memory"))
    );
    let error = refused(&closed, &|r| {
        r.base = "registry.example.com/base:latest".into()
    });
    assert_eq!(
        (error.code, &error.detail["property"]),
        (property, &json!("image"))
    );
    let error = refused(&closed, &|r| {
        r.container_ids = Some(ContainerIds {
            uid: Some(1000),
            gid: None,
        });
    });
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    assert!(error.message.contains("1000"), "{}", error.message);
    assert!(error.message.contains("200001"), "{}", error.message);

    // What the policies open, no launch can close.
    for rule in [NetworkRule::DenyAll, NetworkRule::AllowList] {
        let mut request = good.clone();
        request.network = rule;
        is_feasible(&closed, &request).unwrap();
        let open = launcher(&CONFIG.replace(
            "default = true",
            "default = true\negress_destinations = [\"0.0.0.0/0\"]",
        ));
        let error = is_feasible(&open, &request).unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
        assert_eq!(error.detail["key"], "backends[].egress_destinations");
    }
}

/// The dry run and the start judge what comes back. The defaults of the API
/// are no change, and an amount can be written in another way.
#[test]
fn the_defaults_of_the_cluster_are_no_difference() {
    use super::super::compare::differences;
    let launcher = launcher(CONFIG);
    let request = request(&launcher);
    let sent = session_pod(launcher.config(), &request).unwrap();
    let differ = |edit: &dyn Fn(&mut Value)| {
        let mut admitted = serde_json::to_value(&sent).unwrap();
        edit(&mut admitted);
        let found = differences(&sent, &admitted).into_iter();
        found.map(|d| d.0).collect::<Vec<_>>()
    };
    let none: Vec<String> = Vec::new();
    assert_eq!(differ(&|_| {}), none);
    assert_eq!(
        differ(&|p| {
            for name in ["hostNetwork", "hostPID", "hostIPC"] {
                p["spec"].as_object_mut().unwrap().remove(name);
            }
            p["spec"]["tolerations"] = json!([{"operator": "Exists"}]);
            p["spec"]["priority"] = json!(0);
            p["spec"]["containers"][0]["resources"]["limits"]["memory"] = json!("512Mi");
            p["spec"]["containers"][0]["terminationMessagePath"] = json!("/dev/termination-log");
            p["metadata"]["labels"]["more"] = json!("x");
            p["metadata"]["uid"] = json!("1");
        }),
        none
    );
    type Edit = fn(&mut Value);
    let weaker: [(&str, Edit); 12] = [
        ("spec.hostNetwork", |p| {
            p["spec"]["hostNetwork"] = json!(true)
        }),
        ("spec.hostUsers", |p| p["spec"]["hostUsers"] = json!(true)),
        ("spec.shareProcessNamespace", |p| {
            p["spec"]["shareProcessNamespace"] = json!(true);
        }),
        ("spec.securityContext.supplementalGroups", |p| {
            p["spec"]["securityContext"]["supplementalGroups"] = json!([0]);
        }),
        ("spec.volumes[token]", |p| {
            let volumes = p["spec"]["volumes"].as_array_mut().unwrap();
            volumes.push(json!({"name": "token", "hostPath": {"path": "/"}}));
        }),
        ("spec.containers[session].env[LD_PRELOAD]", |p| {
            let env = p["spec"]["containers"][0]["env"].as_array_mut().unwrap();
            env.push(json!({"name": "LD_PRELOAD", "value": "/x"}));
        }),
        (
            "spec.containers[session].securityContext.capabilities.add",
            |p| {
                p["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = json!(["X"]);
            },
        ),
        ("spec.containers[session].command", |p| {
            p["spec"]["containers"][0]["command"] = json!(["/bin/sh"]);
        }),
        ("spec.containers[session].args", |p| {
            p["spec"]["containers"][0]["args"] = json!(["x"]);
        }),
        ("spec.containers[session].resources.limits.memory", |p| {
            p["spec"]["containers"][0]["resources"]["limits"]["memory"] = json!("1Gi");
        }),
        ("spec.initContainers", |p| {
            p["spec"]["initContainers"]
                .as_array_mut()
                .unwrap()
                .reverse();
        }),
        ("metadata.ownerReferences", |p| {
            p["metadata"]["ownerReferences"] = json!([{"apiVersion": "v1", "kind": "Pod",
                "name": "x", "uid": "x"}]);
        }),
    ];
    for (place, edit) in weaker {
        assert_eq!(differ(&edit), [place]);
    }
}
