//! The whole backend in directory mode, over a cluster with the boundary as
//! it is shipped. The dry-run pod, the protections and the refusals of a
//! launch come from parts that are tested alone elsewhere.

use super::super::client::Door;
use super::super::directory::tests as campus;
use super::*;
use std::net::IpAddr;

const SPACE: &str = "/api/v1/namespaces/campus";
const MAPPING: &str = "/api/v1/namespaces/campus/configmaps/openseat-studio-owner-mapping";
const ADMISSION_POLICY_PATH: &str = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/openseat-studio-directory-identity";

struct Campus {
    there: campus::Cluster,
    launcher: KubernetesLauncher,
    evidence: Arc<Kept>,
}

/// With the network rules and a record of a test that tried the server of the
/// homes too, and before any dry run.
async fn campus() -> Campus {
    let there = campus::Cluster::good();
    let version = json!({
        "major": "1", "minor": "33", "gitVersion": "v1.33.13+k3s1", "gitCommit": "",
        "gitTreeState": "clean", "buildDate": "", "goVersion": "", "compiler": "", "platform": "",
    });
    there.put("/version", version);
    there.change(SPACE, "/metadata/uid", json!("the-namespace"));
    let rules = json!({"metadata": {}, "items": policies()});
    there.put(
        "/apis/networking.k8s.io/v1/namespaces/campus/networkpolicies",
        rules,
    );
    let evidence = Arc::new(Kept::default());
    let mut launcher = KubernetesLauncher::new(Settings {
        evidence: evidence.clone(),
        ..settings(campus::CONFIG)
    });
    launcher.door = Door::to(there.client());
    let campus = Campus {
        there,
        launcher,
        evidence,
    };
    campus.record().await;
    campus
}

impl Campus {
    async fn record(&self) {
        let facts = self.launcher.network_facts(soon()).await.unwrap();
        let mut result = passed();
        let server: IpAddr = "10.20.0.5".parse().unwrap();
        result.attempts.push(Attempt {
            target: Target::StorageServer,
            family: Family::V4,
            address: Some(server),
            reached: Reached::No,
        });
        *self.evidence.0.lock().unwrap() = Some(NetworkEvidence {
            at: SystemClock.now(),
            result,
            cluster_id: facts.cluster_id.unwrap(),
            cluster_version: facts.cluster_version,
            cni: "a plugin".into(),
            policy_digest: facts.policy_digest,
        });
    }

    /// The protections that are missing, with the reason.
    async fn missing(&self) -> Vec<(Protection, String)> {
        let answer = Launcher::capabilities(&self.launcher).await.unwrap();
        answer.check().unwrap();
        let unmet = answer.protections.into_iter().filter(|(_, p)| !p.is_met());
        unmet.map(|(name, p)| (name, p.detail)).collect()
    }

    async fn validate(&self, change: impl FnOnce(&mut LaunchRequest)) -> Result<Validation> {
        let mut request = campus::request();
        change(&mut request);
        Launcher::validate(&self.launcher, request).await
    }

    async fn refused(&self, change: impl FnOnce(&mut LaunchRequest)) -> Error {
        self.validate(change).await.unwrap_err()
    }
}

/// KUBE-01: the pod of the dry run is the correct pod of the first user, and
/// the same one as that of KUBE-04.
#[tokio::test]
async fn the_protections_rest_on_the_correct_pod_of_a_user() {
    let campus = campus().await;
    campus.launcher.probe_admission(soon()).await.unwrap();
    let before = campus.there.submitted().len();
    assert_eq!(campus.missing().await, []);
    let pods = campus.there.submitted();
    let [pod] = &pods[before..] else {
        panic!("one pod, for the boundary was tried already")
    };
    assert_eq!(pod["spec"]["securityContext"]["runAsUser"], 1001);
    let owner = &pod["metadata"]["labels"]["studio.openseat.eu/owner"];
    assert_eq!(owner, &json!(campus::user(1).to_string()));
    // The policy takes the Secret of this very pod alone.
    let name = pod["metadata"]["name"].as_str().unwrap();
    let volumes = pod["spec"]["volumes"].as_array().unwrap();
    let secret = volumes.iter().find_map(|v| v.get("secret")).unwrap();
    assert_eq!(secret["secretName"], format!("{name}-bootstrap"));
}

/// The command `check` is a program of its own, so it has no newest dry runs
/// and makes them.
#[tokio::test]
async fn without_an_outcome_the_boundary_is_tried_at_once() {
    let campus = campus().await;
    assert_eq!(campus.missing().await, []);
    assert!(campus.there.submitted().len() > 10);
    campus
        .there
        .judge(|_, pod| match campus::Judge::shipped(pod) {
            campus::Judge::Identity(_) => campus::Judge::Admit,
            other => other,
        });
    let missing = campus.missing().await;
    let names: Vec<_> = missing.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [Protection::DistinctIdentity, Protection::FsIsolation]
    );
}

/// On the shared claim the uid is what keeps people apart, so two protections
/// go with the boundary, and the reason names no holder of rights.
#[tokio::test]
async fn a_broken_boundary_takes_two_protections_with_it() {
    let campus = campus().await;
    campus.launcher.probe_admission(soon()).await.unwrap();
    campus.there.fail(ADMISSION_POLICY_PATH, 404);
    let missing = campus.missing().await;
    let names: Vec<_> = missing.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [Protection::DistinctIdentity, Protection::FsIsolation]
    );
    for (_, why) in missing {
        assert!(why.contains("admission boundary"), "{why}");
        assert!(!why.contains("openseat-studio-directory"), "{why}");
    }
    let error = campus.refused(|_| {}).await;
    assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
    assert_eq!(error.detail["protection"], "admission_boundary");
}

/// AT-IDEN-07-1, AT-IDEN-07-4: a launch passes where everything holds, and
/// none does before the first dry runs.
#[tokio::test]
async fn at_iden_07_4_a_launch_needs_the_dry_runs_of_the_server() {
    let campus = campus().await;
    let error = campus.refused(|_| {}).await;
    assert_eq!(error.detail["protection"], "admission_boundary");
    campus.launcher.probe_admission(soon()).await.unwrap();
    campus.validate(|_| {}).await.unwrap();
}

/// AT-IDEN-07-6, also where nobody else is in the mapping of whom a pod could
/// be tried.
#[tokio::test]
async fn at_iden_07_6_somebody_who_is_not_in_the_mapping_is_told_so() {
    let campus = campus().await;
    campus.launcher.probe_admission(soon()).await.unwrap();
    let error = campus.refused(|r| r.owner = campus::user(3)).await;
    assert_eq!(error.code, ErrorCode::IdentityMappingConflict);
    for n in [1, 2] {
        let entry = format!("/data/{}", campus::user(n));
        campus.there.change(MAPPING, &entry, Value::Null);
    }
    let error = campus.refused(|_| {}).await;
    assert_eq!(error.code, ErrorCode::IdentityMappingConflict);
    // What a pod would show is then not known.
    let missing = campus.missing().await;
    assert_eq!(missing.len(), Protection::ALL.len() - 1, "{missing:?}");
    assert!(missing[0].1.contains("owner mapping"), "{missing:?}");
}

/// AT-IDEN-07-9: no record, and one that does not know the server of the
/// homes, close the backend, with the key that would open it in allocated
/// mode out of reach.
#[tokio::test]
async fn at_iden_07_9_a_launch_needs_a_record_with_the_server_of_the_homes() {
    let campus = campus().await;
    campus.launcher.probe_admission(soon()).await.unwrap();
    let is_network = |error: Error| {
        assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
        assert_eq!(error.detail["protection"], "network_policy");
        error
    };
    let kept = campus.evidence.0.lock().unwrap().clone().unwrap();
    let mut without = kept.clone();
    without.result.attempts.pop();
    *campus.evidence.0.lock().unwrap() = Some(without);
    let error = is_network(campus.refused(|_| {}).await);
    assert!(error.message.contains("10.20.0.5"), "{}", error.message);
    *campus.evidence.0.lock().unwrap() = None;
    is_network(campus.refused(|_| {}).await);
    *campus.evidence.0.lock().unwrap() = Some(kept);
    campus.validate(|_| {}).await.unwrap();
}
