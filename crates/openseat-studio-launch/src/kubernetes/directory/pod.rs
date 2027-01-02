//! The pod that a dry run submits for a user of the mapping (KUBE-04). The
//! template is that of every session, [`super::super::template`]; the tests
//! here hold it to what the admission policy judges.

use super::mapping::Mapped;
use crate::kubernetes::template;
use k8s_openapi::api::core::v1::Pod;
use openseat_studio_types::config::Kubernetes;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::identity::PosixIdentity;

/// The correct pod of this user.
pub(in crate::kubernetes) fn probe(
    config: &Kubernetes,
    installation: InstallationId,
    who: &Mapped,
) -> Result<Pod> {
    let identity = PosixIdentity {
        uid: who.uid,
        gid: who.gid,
        groups: who.groups.clone(),
        name: "probe".into(),
        home: "/".into(),
        shell: "/bin/sh".into(),
    };
    template::probe(config, installation, who.owner, &identity)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ada, config, request};
    use super::*;
    use crate::kubernetes::template::session_pod;
    use openseat_studio_types::config::Homes;
    use openseat_studio_types::error::ErrorCode;
    use openseat_studio_types::kubernetes::identity::IdentityMode;
    use openseat_studio_types::kubernetes::names::{LABEL_OWNER, bootstrap_secret};
    use openseat_studio_types::kubernetes::pod::{InitPod, PodCommand};
    use openseat_studio_types::launcher::LaunchRequest;
    use openseat_studio_types::names::LABEL_START_MARK;
    use serde_json::{Value, json};

    fn spec(pod: &Pod) -> Value {
        serde_json::to_value(pod.spec.as_ref().unwrap()).unwrap()
    }

    fn containers(spec: &Value) -> Vec<&Value> {
        let of = |key: &str| spec[key].as_array().unwrap().iter();
        of("initContainers").chain(of("containers")).collect()
    }

    /// AT-IDEN-07-1, the part of the pod.
    #[test]
    fn at_iden_07_1_the_pod_has_the_ids_of_the_person_and_the_shared_home() {
        let request = request();
        let pod = session_pod(&config(), &request).unwrap();
        let spec = spec(&pod);
        assert_eq!(
            spec["securityContext"],
            json!({
                "runAsNonRoot": true, "runAsUser": 1001, "runAsGroup": 1001,
                "supplementalGroups": [27, 100], "supplementalGroupsPolicy": "Strict",
                "seccompProfile": {"type": "RuntimeDefault"},
            })
        );
        let names: Vec<_> = containers(&spec).iter().map(|c| &c["name"]).collect();
        assert_eq!(names, ["install-agent", "init-pod", "session"]);
        for c in containers(&spec) {
            assert_eq!(
                c["securityContext"],
                json!({
                    "runAsNonRoot": true, "runAsUser": 1001, "runAsGroup": 1001,
                    "allowPrivilegeEscalation": false, "privileged": false,
                    "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]},
                    "seccompProfile": {"type": "RuntimeDefault"},
                })
            );
            assert_eq!(c["imagePullPolicy"], "IfNotPresent");
            let gib = (1_u64 << 30).to_string();
            let limits = json!({"cpu": "1", "memory": gib, "ephemeral-storage": "2Gi"});
            assert_eq!(
                c["resources"],
                json!({"limits": limits, "requests": limits})
            );
            assert!(c.get("envFrom").is_none());
        }
        let env = &spec["containers"][0]["env"];
        let value = |name: &str| {
            let mut all = env.as_array().unwrap().iter();
            all.find(|e| e["name"] == name).unwrap()["value"].clone()
        };
        // Not the home that the directory names.
        assert_eq!(value("HOME"), "/home/openseat-studio/ana");
        assert_eq!(value("OPENSEAT_STUDIO_HOME"), value("HOME"));
        assert_eq!(value("USER"), "ana");
        assert_eq!(
            value("OPENSEAT_STUDIO_LOCAL_STATE"),
            "/run/openseat-studio-state"
        );
        assert_eq!(
            value("OPENSEAT_STUDIO_AGENT_BOOTSTRAP"),
            "/run/openseat-studio-bootstrap/bootstrap.json"
        );
        let command = &spec["initContainers"][1]["command"];
        let command: Vec<String> = serde_json::from_value(command.clone()).unwrap();
        let wanted = InitPod::of(IdentityMode::Directory, &ada(), true);
        assert_eq!(
            PodCommand::parse(&command[1..]),
            Some(PodCommand::InitPod(wanted))
        );
        let labels = pod.metadata.labels.unwrap();
        assert_eq!(labels[LABEL_OWNER], request.owner.to_string());
        assert_eq!(labels.len(), 5);
        let marks = pod.metadata.annotations.unwrap();
        assert_eq!(marks[LABEL_START_MARK], request.start_mark.as_str());
    }

    /// The volumes of the template and no other, and the Secret in the
    /// session container alone.
    #[test]
    fn the_volumes_are_a_closed_list() {
        let request = request();
        let spec = spec(&session_pod(&config(), &request).unwrap());
        assert_eq!(
            spec["volumes"],
            json!([
                {"name": "agent", "emptyDir": {"sizeLimit": "128Mi"}},
                {"name": "identity", "emptyDir": {"sizeLimit": "16Mi"}},
                {"name": "run", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}},
                {"name": "tmp", "emptyDir": {"sizeLimit": "2Gi"}},
                {"name": "state", "emptyDir": {"sizeLimit": "2Gi"}},
                {"name": "home", "persistentVolumeClaim": {"claimName": "homes"}},
                {"name": "bootstrap", "secret": {
                    "secretName": bootstrap_secret(&request.object_name), "defaultMode": 0o444,
                }},
            ])
        );
        let with_secret: Vec<_> = containers(&spec)
            .into_iter()
            .filter(|c| c["volumeMounts"].to_string().contains("bootstrap"))
            .map(|c| c["name"].clone())
            .collect();
        assert_eq!(with_secret, ["session"]);
        let main = &spec["containers"][0]["volumeMounts"];
        for file in ["passwd", "group"] {
            let wanted = json!({
                "name": "identity", "mountPath": format!("/etc/{file}"), "subPath": file,
                "readOnly": true,
            });
            assert!(main.as_array().unwrap().contains(&wanted));
        }
    }

    #[test]
    fn nothing_of_the_host_and_no_token_is_in_the_pod() {
        let spec = spec(&session_pod(&config(), &request()).unwrap());
        assert_eq!(
            spec["serviceAccountName"],
            "openseat-studio-session-account"
        );
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["restartPolicy"], "Never");
        for closed in ["hostNetwork", "hostPID", "hostIPC"] {
            assert_eq!(spec[closed], false, "{closed}");
        }
        for absent in ["hostUsers", "shareProcessNamespace", "nodeSelector"] {
            assert_eq!(spec.get(absent), None, "{absent}");
        }
        let main = &spec["containers"][0];
        assert!(main.get("livenessProbe").is_none() && main.get("ports").is_none());
        assert!(
            main["startupProbe"]
                .get("terminationGracePeriodSeconds")
                .is_none()
        );
        assert!(spec["terminationGracePeriodSeconds"].is_i64());
    }

    /// AT-LNCH-05-6: the field stands in one case only.
    #[test]
    fn at_lnch_05_6_a_user_namespace_needs_the_key_and_low_ids() {
        let of = |is_on: bool, uid: u32, groups: Vec<u32>| {
            let mut config = config();
            if let Homes::Directory {
                user_namespaces, ..
            } = &mut config.homes
            {
                *user_namespaces = is_on;
            }
            let mut request = request();
            request.identity.uid = uid;
            request.identity.groups = groups;
            session_pod(&config, &request)
                .unwrap()
                .spec
                .unwrap()
                .host_users
        };
        assert_eq!(of(true, 1001, vec![27]), Some(false));
        assert_eq!(of(true, 65_535, vec![65_535]), Some(false));
        assert_eq!(of(true, 200_001, vec![]), None);
        assert_eq!(of(true, 1002, vec![70_002]), None);
        assert_eq!(of(false, 1001, vec![27]), None);
    }

    #[test]
    fn the_profile_of_apparmor_is_that_of_the_operator() {
        let mut config = config();
        config.apparmor_profile = Some("studio".into());
        let spec = spec(&session_pod(&config, &request()).unwrap());
        let wanted = json!({"type": "Localhost", "localhostProfile": "studio"});
        assert_eq!(spec["securityContext"]["appArmorProfile"], wanted);
        for c in containers(&spec) {
            assert_eq!(c["securityContext"]["appArmorProfile"], wanted);
        }
        // Only a node that says that it has the profile gets the pod.
        assert_eq!(
            spec["nodeSelector"],
            json!({"apparmor.studio.openseat.eu/studio": "loaded"})
        );
    }

    /// NT-KUBE-01b, NT-KUBE-01c.
    #[test]
    fn what_the_template_cannot_give_is_refused() {
        type Change = fn(&mut LaunchRequest);
        let changes: [(Change, &str); 4] = [
            (|r| r.profile.cpu = None, "cpu"),
            (|r| r.profile.memory = None, "memory"),
            (
                |r| r.base = "registry.example.com/python:3.14".into(),
                "image",
            ),
            (|r| r.base = "host".into(), "image"),
        ];
        for (change, property) in changes {
            let mut request = request();
            change(&mut request);
            let error = session_pod(&config(), &request).unwrap_err();
            assert_eq!(error.code, ErrorCode::EnvironmentForbiddenProperty);
            assert_eq!(error.detail["property"], property);
        }
    }

    /// The dry run shows something of the sessions only where it is the same
    /// pod.
    #[test]
    fn the_pod_of_a_probe_is_that_of_a_session() {
        let request = request();
        let real = session_pod(&config(), &request).unwrap();
        let who = Mapped {
            owner: request.owner,
            uid: 1001,
            gid: 1001,
            groups: vec![27, 100],
        };
        let installation = request.labels.installation_id;
        let probe = probe(&config(), installation, &who).unwrap();
        // The Secret is that of the very pod, and the time to end that of the
        // product.
        let own = |pod: &Pod| {
            let mut spec = spec(pod);
            let secret = bootstrap_secret(pod.metadata.name.as_ref().unwrap());
            let volume = spec["volumes"].as_array_mut().unwrap().last_mut().unwrap();
            assert_eq!(volume["secret"]["secretName"].take(), secret);
            assert!(spec["terminationGracePeriodSeconds"].take().is_i64());
            spec
        };
        let (mut real, mut probe) = (own(&real), own(&probe));
        for spec in [&mut real, &mut probe] {
            for list in ["initContainers", "containers"] {
                for c in spec[list].as_array_mut().unwrap() {
                    for key in ["image", "command", "resources", "env"] {
                        c.as_object_mut().unwrap().remove(key);
                    }
                }
            }
        }
        assert_eq!(real, probe);
    }
}
