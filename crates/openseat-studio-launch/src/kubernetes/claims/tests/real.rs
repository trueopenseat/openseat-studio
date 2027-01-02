//! The claims against a real cluster: what its own controllers do with them.
//!
//! It needs an empty namespace, two kubeconfig files (one with all rights and
//! one of the account of the server, which has the Role of the manifests
//! alone), and two storage classes with the reclaim policy `Retain`: one that
//! lets a claim grow and one that does not. See the variables below.

use super::*;
use k8s_openapi::api::core::v1::ResourceQuota;
use kube::config::{KubeConfigOptions, Kubeconfig};
use serde::de::DeserializeOwned;

fn variable(name: &str) -> String {
    let name = format!("OPENSEAT_STUDIO_TEST_{name}");
    std::env::var(&name).unwrap_or_else(|_| panic!("{name} is not set"))
}

async fn client(kubeconfig: &str) -> kube::Client {
    let file = Kubeconfig::read_from(variable(kubeconfig)).unwrap();
    let options = KubeConfigOptions::default();
    let config = kube::Config::from_custom_kubeconfig(file, &options)
        .await
        .unwrap();
    kube::Client::try_from(config).unwrap()
}

fn read<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).unwrap()
}

/// The namespace with all rights, which the operator and the kubelet have.
struct Real {
    all: kube::Client,
    control: kube::Client,
    namespace: String,
    installation: InstallationId,
    kept: Arc<Homes>,
}

impl Real {
    fn claims(&self, seconds: u64) -> Claims {
        Claims {
            client: self.control.clone(),
            namespace: self.namespace.clone(),
            installation: self.installation,
            deadline: Instant::now() + Duration::from_secs(seconds),
            backend: "cluster".to_owned(),
            kept: self.kept.clone(),
        }
    }

    fn api<K>(&self) -> Api<K>
    where
        K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope, DynamicType = ()>,
    {
        Api::namespaced(self.all.clone(), &self.namespace)
    }

    /// Runs a command on a claim and waits until the pod is in the phase.
    async fn run(&self, name: &str, claim: &str, script: &str, phase: &str) {
        let pod: Pod = read(json!({
            "metadata": { "name": name },
            "spec": {
                "restartPolicy": "Never",
                "automountServiceAccountToken": false,
                "terminationGracePeriodSeconds": 1,
                "securityContext": {
                    "runAsNonRoot": true, "runAsUser": 2_100_000_001, "runAsGroup": 2_100_000_001,
                    "fsGroup": 2_100_000_001, "fsGroupChangePolicy": "OnRootMismatch",
                    "seccompProfile": { "type": "RuntimeDefault" },
                },
                "containers": [{
                    "name": "main", "image": variable("IMAGE"), "command": ["sh", "-c", script],
                    "securityContext": {
                        "allowPrivilegeEscalation": false, "capabilities": { "drop": ["ALL"] },
                    },
                    "volumeMounts": [{ "name": "home", "mountPath": "/home/openseat-studio" }],
                }],
                "volumes": [{ "name": "home", "persistentVolumeClaim": { "claimName": claim } }],
            },
        }));
        let api: Api<Pod> = self.api();
        api.create(&PostParams::default(), &pod).await.unwrap();
        for _ in 0..240 {
            let status = api.get(name).await.unwrap().status;
            if status.and_then(|s| s.phase).as_deref() == Some(phase) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("the pod {name} did not come to {phase}");
    }

    async fn end(&self, name: &str) {
        let api: Api<Pod> = self.api();
        api.delete(name, &DeleteParams::default()).await.unwrap();
        while api.get_opt(name).await.unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}

#[tokio::test]
#[ignore = "needs a cluster"]
async fn the_claims_of_a_real_cluster() {
    let real = Real {
        all: client("KUBECONFIG").await,
        control: client("CONTROL_KUBECONFIG").await,
        namespace: variable("NAMESPACE"),
        installation: InstallationId::new(),
        kept: Arc::default(),
    };
    let (fixed, grows) = (variable("CLASS"), variable("GROWING_CLASS"));
    let (ada, bob) = (UserId::new(), UserId::new());
    let name = home_claim(ada);

    // The first start makes the claim, which waits for its first pod.
    let made = real.claims(30).prepare(ada, &fixed, &gi(1)).await.unwrap();
    assert_eq!(made, HomeCreator::Launcher);
    let listed = real.claims(30).list().await.unwrap();
    assert_eq!((&listed[0].volume, &listed[0].capacity), (&None, &None));

    // The files outlive the pod, and the next start takes the same claim.
    let write =
        "mkdir -m 700 /home/openseat-studio/home && echo mine > /home/openseat-studio/home/f";
    real.run("first", &name, write, "Succeeded").await;
    real.end("first").await;
    let again = real.claims(30).prepare(ada, &fixed, &gi(1)).await.unwrap();
    assert_eq!(again, HomeCreator::Existing);
    let look = "grep -qx mine /home/openseat-studio/home/f && exec sleep 600";
    real.run("second", &name, look, "Running").await;

    // The class of this one refuses it more, and the start goes on.
    let again = real.claims(30).prepare(ada, &fixed, &gi(2)).await.unwrap();
    assert_eq!(again, HomeCreator::Existing);
    let listed = real.claims(30).list().await.unwrap();
    let [home] = &listed[..] else {
        panic!("{listed:?}")
    };
    assert_eq!((home.user, &home.capacity), (ada, &Some(gi(1))));
    assert_eq!(home.pods, ["second"]);
    let volume = home.volume.clone().unwrap();

    // The class of the other lets it grow.
    let of_bob = home_claim(bob);
    let claims = real.claims(30);
    claims.prepare(bob, &grows, &gi(1)).await.unwrap();
    real.run("bob", &of_bob, "true", "Succeeded").await;
    claims.prepare(bob, &grows, &gi(2)).await.unwrap();
    let grown = claims.get(&of_bob).await.unwrap().unwrap();
    let requests = grown.spec.unwrap().resources.unwrap().requests;
    assert_eq!(amount(requests.as_ref()), Some(gi(2)));

    // In use, by a pod that runs and by one that has ended.
    for (user, pod) in [(ada, "second"), (bob, "bob")] {
        let error = real.claims(30).remove(user).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StorageCleanupRefused);
        assert!(error.message.contains(pod), "{error}");
    }

    // A deletion that is cut: the cluster holds the claim for the pod.
    let claims: Api<PersistentVolumeClaim> = real.api();
    claims
        .delete(&name, &DeleteParams::default())
        .await
        .unwrap();
    let error = real
        .claims(30)
        .prepare(ada, &fixed, &gi(1))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityHomeMissing);
    let error = real.claims(3).remove(ada).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCleanupFailed);
    assert!(error.message.contains("second"), "{error}");
    let claims = real.claims(60);
    let (removed, ()) = tokio::join!(claims.remove(ada), real.end("second"));
    removed.unwrap();
    real.claims(30).remove(ada).await.unwrap();
    real.end("bob").await;
    real.claims(30).remove(bob).await.unwrap();
    assert_eq!(real.claims(30).list().await.unwrap(), []);

    // The volume stays, and the server may not look at it.
    let state = real.claims(30).volume(&volume).await.unwrap();
    assert_eq!(state, VolumeState::NotPermitted);
    let all = Claims {
        client: real.all.clone(),
        ..real.claims(30)
    };
    assert_eq!(all.volume(&volume).await, Ok(VolumeState::Present));
    assert_eq!(all.volume("pvc-of-nobody").await, Ok(VolumeState::Gone));

    // Somebody who is not deleted does not get an empty home instead.
    let gone = real.claims(30).prepare(ada, &fixed, &gi(1)).await;
    let gone = gone.unwrap_err();
    assert_eq!(gone.code, ErrorCode::IdentityHomeMissing);
    assert_eq!(gone.detail["volume"], volume);

    // Somebody new gets none where there is no room for another claim.
    let quota: ResourceQuota = read(json!({
        "metadata": { "name": "full" }, "spec": { "hard": { "persistentvolumeclaims": "0" } },
    }));
    let quotas: Api<ResourceQuota> = real.api();
    quotas.create(&PostParams::default(), &quota).await.unwrap();
    while quotas
        .get("full")
        .await
        .unwrap()
        .status
        .and_then(|s| s.hard)
        .is_none()
    {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let error = real
        .claims(30)
        .prepare(UserId::new(), &fixed, &gi(1))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherStartFailed);
    assert!(error.message.contains("exceeded quota"), "{error}");
}
