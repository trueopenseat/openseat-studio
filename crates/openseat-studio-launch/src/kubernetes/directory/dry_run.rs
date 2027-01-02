//! The pods that are submitted as dry runs to see whether the admission
//! boundary holds (KUBE-04). They are made by the template of the sessions,
//! each but the first with one fault, and none of them ever exists.

use super::boundary::{mapping, too_late, unavailable};
use super::mapping::{Mapped, Mapping};
use super::pod;
use k8s_openapi::api::core::v1::{
    EnvVar, EnvVarSource, NFSVolumeSource, Pod, PodSpec, ProjectedVolumeSource, SecretKeySelector,
    ServiceAccountTokenProjection, Volume, VolumeProjection,
};
use kube::api::{Api, PostParams};
use openseat_studio_types::config::Kubernetes;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::kubernetes::admission::judged_version;
use openseat_studio_types::kubernetes::names::ADMISSION_POLICY;
use openseat_studio_types::names::LABEL_MANAGED_BY;
use std::time::{Duration, Instant};

/// What the boundary is and is not. `check` says it whatever the outcome.
pub(in crate::kubernetes) const LIMIT: &str = "The boundary is that only the service account of \
    the Studio makes pods here. The policy compares a pod with the owner mapping and cannot tell \
    who asked for it, so it does not show that an owner was authenticated.";

/// How long the steps of a run take. A test has shorter ones.
#[derive(Clone, Copy, Debug)]
pub(in crate::kubernetes) struct Times {
    /// For one pod.
    pub probe: Duration,
    /// Until a run that failed is made again: a change of the policy or the
    /// mapping counts only after some seconds.
    pub repeat: Duration,
    /// Between two questions for the version of the mapping.
    pub ask_again: Duration,
    /// For how long the versions differ before the mapping counts as frozen.
    pub frozen: Duration,
}

impl Default for Times {
    fn default() -> Self {
        let seconds = Duration::from_secs;
        Self {
            probe: seconds(10),
            repeat: seconds(20),
            ask_again: seconds(10),
            frozen: seconds(60),
        }
    }
}

/// What a run found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::kubernetes) struct Outcome {
    /// Each probe that went wrong. With none the boundary holds.
    pub broken: Vec<String>,
    /// Remarks for `check`.
    pub notes: Vec<String>,
}

/// One run for one backend.
pub(in crate::kubernetes) struct Run<'a> {
    pub client: &'a kube::Client,
    pub config: &'a Kubernetes,
    pub installation: InstallationId,
    pub times: Times,
    pub deadline: Instant,
}

enum Answer {
    Admitted,
    Denied(String),
}

impl Answer {
    fn is_by_the_policy(&self) -> bool {
        let name = format!("'{ADMISSION_POLICY}'");
        matches!(self, Self::Denied(message) if message.contains(&name))
    }
}

/// Whether the versions agree in the end.
enum Current {
    Yes,
    /// The probe itself went wrong.
    Unknown(String),
    Frozen(String),
}

/// A pod that has to be denied.
struct Fault {
    what: &'static str,
    /// Pod Security sees some faults first. The pod is refused either way.
    by_anyone: bool,
    make: fn(&mut Pod, &Mapped),
}

const fn fault(what: &'static str, make: fn(&mut Pod, &Mapped)) -> Fault {
    Fault {
        what,
        by_anyone: false,
        make,
    }
}

/// Every fault but the uid of another user, which has a step of its own.
const FAULTS: [Fault; 10] = [
    fault("without runAsUser in one container", |pod, _| {
        for context in contexts(spec(pod)).skip(2) {
            context.run_as_user = None;
        }
    }),
    Fault {
        by_anyone: true,
        ..fault("with uid 0", |pod, _| set_uid(pod, 0))
    },
    fault("with one group more", |pod, other| {
        let context = spec(pod).security_context.get_or_insert_default();
        let groups = context.supplemental_groups.get_or_insert_default();
        let has = |g: u32| groups.contains(&g.into()) || context.run_as_group == Some(g.into());
        let more = [other.gid, other.uid].into_iter().find(|g| !has(*g));
        let highest = groups.iter().max().copied().unwrap_or_default();
        groups.push(more.map_or(highest + 1, i64::from));
        groups.sort_unstable();
    }),
    fault("with another claim", |pod, _| {
        let volumes = spec(pod).volumes.iter_mut().flatten();
        for claim in volumes.filter_map(|v| v.persistent_volume_claim.as_mut()) {
            claim.claim_name.push_str("-other");
        }
    }),
    fault("with the token of its service account", |pod, _| {
        spec(pod).automount_service_account_token = Some(true);
    }),
    fault("with a projected token", |pod, _| {
        let token = VolumeProjection {
            service_account_token: Some(ServiceAccountTokenProjection {
                path: "token".into(),
                ..ServiceAccountTokenProjection::default()
            }),
            ..VolumeProjection::default()
        };
        add_volume(
            pod,
            Volume {
                projected: Some(ProjectedVolumeSource {
                    sources: Some(vec![token]),
                    ..ProjectedVolumeSource::default()
                }),
                ..Volume::default()
            },
        );
    }),
    Fault {
        by_anyone: true,
        ..fault("with an NFS volume of its own", |pod, _| {
            // An address for documentation. Nothing is mounted.
            let nfs = NFSVolumeSource {
                server: "192.0.2.1".into(),
                path: "/".into(),
                read_only: None,
            };
            add_volume(
                pod,
                Volume {
                    nfs: Some(nfs),
                    ..Volume::default()
                },
            );
        })
    },
    fault("without the label of the network policies", |pod, _| {
        if let Some(labels) = &mut pod.metadata.labels {
            labels.remove(LABEL_MANAGED_BY);
        }
    }),
    fault("without supplementalGroupsPolicy Strict", |pod, _| {
        let context = spec(pod).security_context.get_or_insert_default();
        context.supplemental_groups_policy = None;
    }),
    fault("with a variable from a Secret", |pod, _| {
        let from = SecretKeySelector {
            name: "other-bootstrap".into(),
            key: "bootstrap.json".into(),
            optional: None,
        };
        for container in &mut spec(pod).containers {
            container.env.get_or_insert_default().push(EnvVar {
                name: "TAKEN".into(),
                value: None,
                value_from: Some(EnvVarSource {
                    secret_key_ref: Some(from.clone()),
                    ..EnvVarSource::default()
                }),
            });
        }
    }),
];

fn spec(pod: &mut Pod) -> &mut PodSpec {
    pod.spec.get_or_insert_default()
}

/// The security context of every container, the init containers first.
fn contexts(
    spec: &mut PodSpec,
) -> impl Iterator<Item = &mut k8s_openapi::api::core::v1::SecurityContext> {
    let first = spec.init_containers.iter_mut().flatten();
    let all = first.chain(&mut spec.containers);
    all.map(|c| c.security_context.get_or_insert_default())
}

fn set_uid(pod: &mut Pod, uid: u32) {
    let spec = spec(pod);
    let context = spec.security_context.get_or_insert_default();
    context.run_as_user = Some(uid.into());
    for context in contexts(spec) {
        context.run_as_user = Some(uid.into());
    }
}

fn add_volume(pod: &mut Pod, volume: Volume) {
    let volume = Volume {
        name: "more".into(),
        ..volume
    };
    spec(pod).volumes.get_or_insert_default().push(volume);
}

/// The first user and somebody else. Where the mapping has one user alone,
/// the other one has their numbers, each raised by one, and is not real.
fn two(mapping: &Mapping) -> Option<(Mapped, Mapped, bool)> {
    let first = mapping.people().next()?;
    let second = mapping.people().find(|p| p.uid != first.uid);
    let is_real = second.is_some();
    let second = second.unwrap_or_else(|| Mapped {
        uid: first.uid.checked_add(1).unwrap_or(first.uid - 1),
        gid: first.gid.checked_add(1).unwrap_or(first.gid - 1),
        ..first.clone()
    });
    Some((first, second, is_real))
}

impl Run<'_> {
    /// Makes the run, and once again where it went wrong. An error says that
    /// the cluster gave no answer, and nothing of the boundary.
    pub async fn make(&self) -> Result<Outcome> {
        let (first, is_final) = self.once().await?;
        if first.broken.is_empty() || is_final || !self.pause(self.times.repeat).await {
            return Ok(first);
        }
        Ok(self.once().await?.0)
    }

    /// False where the deadline comes first.
    async fn pause(&self, time: Duration) -> bool {
        let until = Instant::now() + time;
        if until >= self.deadline {
            return false;
        }
        tokio::time::sleep_until(until.into()).await;
        true
    }

    async fn mapping(&self) -> Result<Result<Mapping, String>> {
        let limit = self.deadline.min(Instant::now() + self.times.probe);
        mapping(self.client, &self.config.session_namespace, limit).await
    }

    /// The outcome, and whether a second run can change nothing about it.
    async fn once(&self) -> Result<(Outcome, bool)> {
        let mut out = Outcome::default();
        let mapping = match self.mapping().await? {
            Ok(mapping) => mapping,
            Err(why) => {
                out.broken.push(why);
                return Ok((out, false));
            }
        };
        let Some((first, second, is_real)) = two(&mapping) else {
            out.broken.push(
                "the owner mapping has no user of whom a pod could be tried: an entry is missing or has another form".into(),
            );
            return Ok((out, false));
        };
        // This one matters most: a policy that denies everything passes
        // every other probe.
        if let Answer::Denied(why) = self.submit(self.pod(&first)?).await? {
            out.broken
                .push(format!("the correct pod of a user was denied: {why}"));
        }
        match self.current().await? {
            Current::Yes => {}
            Current::Unknown(why) => out.broken.push(why),
            Current::Frozen(why) => {
                // Whatever else went wrong comes of it.
                out.broken = vec![why];
                return Ok((out, true));
            }
        }
        for fault in &FAULTS {
            let mut pod = self.pod(&first)?;
            (fault.make)(&mut pod, &second);
            let answer = self.submit(pod).await?;
            out.broken
                .extend(wrong(fault.what, fault.by_anyone, &answer));
        }
        out.notes.push(if !is_real {
            "The mapping has one user, so no pod with the label of another one was tried.".into()
        } else {
            match self.submit(self.pod(&second)?).await? {
                Answer::Admitted => {
                    "A pod with the label and the ids of another user was admitted, as it has to be."
                        .into()
                }
                Answer::Denied(why) => {
                    format!("A pod with the label and the ids of another user was denied: {why}")
                }
            }
        });
        Ok((out, false))
    }

    /// Submits the uid of another user until the policy has judged by the
    /// mapping as it is, or for so long that it never will (DL-423).
    async fn current(&self) -> Result<Current> {
        let mut since = None;
        loop {
            let mapping = match self.mapping().await? {
                Ok(mapping) => mapping,
                Err(why) => return Ok(Current::Unknown(why)),
            };
            let Some((first, second, _)) = two(&mapping) else {
                return Ok(Current::Unknown("the owner mapping lost its users".into()));
            };
            let mut pod = self.pod(&first)?;
            set_uid(&mut pod, second.uid);
            let answer = self.submit(pod).await?;
            if let Some(why) = wrong("with the uid of another user", false, &answer) {
                return Ok(Current::Unknown(why));
            }
            let Answer::Denied(message) = answer else {
                return Ok(Current::Yes);
            };
            let Some(version) = judged_version(&message) else {
                return Ok(Current::Unknown(format!(
                    "the policy {ADMISSION_POLICY} does not say by which version of the owner mapping it judged: apply the manifests of this release, and restart the API server where that changes nothing"
                )));
            };
            if version == mapping.version {
                return Ok(Current::Yes);
            }
            let since = *since.get_or_insert_with(Instant::now);
            if since.elapsed() >= self.times.frozen {
                return Ok(Current::Frozen(format!(
                    "the API server judges by the version {version} of the owner mapping, and the version {} is there; restart the API server, every one where there are several",
                    mapping.version
                )));
            }
            if !self.pause(self.times.ask_again).await {
                return Err(too_late());
            }
        }
    }

    fn pod(&self, who: &Mapped) -> Result<Pod> {
        pod::probe(self.config, self.installation, who)
    }

    async fn submit(&self, pod: Pod) -> Result<Answer> {
        let namespace = &self.config.session_namespace;
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let params = PostParams {
            dry_run: true,
            field_manager: None,
        };
        let limit = self.deadline.min(Instant::now() + self.times.probe);
        let asked = tokio::time::timeout_at(limit.into(), api.create(&params, &pod));
        match asked.await.map_err(|_| too_late())? {
            Ok(_) => Ok(Answer::Admitted),
            // 401, 408 and 429 say nothing about the pod.
            Err(kube::Error::Api(status))
                if matches!(status.code, 400..500) && ![401, 408, 429].contains(&status.code) =>
            {
                Ok(Answer::Denied(status.message))
            }
            Err(error) => Err(unavailable(&error)),
        }
    }
}

fn wrong(what: &str, by_anyone: bool, answer: &Answer) -> Option<String> {
    match answer {
        Answer::Admitted => Some(format!("a pod {what} was admitted")),
        Answer::Denied(_) if by_anyone || answer.is_by_the_policy() => None,
        Answer::Denied(why) => Some(format!(
            "a pod {what} was denied by something else than the policy {ADMISSION_POLICY}: {why}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Cluster, Judge, config, request, soon, user};
    use super::*;
    use openseat_studio_types::error::ErrorCode;
    use openseat_studio_types::kubernetes::names::PROBE_POD_PREFIX;
    use serde_json::{Value, json};

    const MAPPING: &str = "/api/v1/namespaces/campus/configmaps/openseat-studio-owner-mapping";

    fn short() -> Times {
        Times {
            probe: Duration::from_secs(5),
            repeat: Duration::from_millis(20),
            ask_again: Duration::from_millis(10),
            frozen: Duration::from_millis(60),
        }
    }

    async fn made(cluster: &Cluster) -> Result<Outcome> {
        let config = config();
        let run = Run {
            client: &cluster.client(),
            config: &config,
            installation: request().labels.installation_id,
            times: short(),
            deadline: soon(),
        };
        run.make().await
    }

    /// AT-IDEN-07-2, the part of the server.
    #[tokio::test]
    async fn at_iden_07_2_the_correct_pod_comes_first_and_every_other_is_denied() {
        let cluster = Cluster::good();
        let outcome = made(&cluster).await.unwrap();
        assert_eq!(outcome.broken, [""; 0]);
        assert!(outcome.notes[0].contains("was admitted"));
        let pods = cluster.submitted();
        assert_eq!(pods.len(), 1 + 1 + FAULTS.len() + 1);
        let mut names: Vec<_> = pods.iter().map(|p| p["metadata"]["name"].clone()).collect();
        for name in &names {
            let end = name.as_str().unwrap().strip_prefix(PROBE_POD_PREFIX);
            assert_eq!(end.unwrap().len(), 8);
        }
        names.dedup();
        assert_eq!(names.len(), pods.len());
        assert_eq!(pods[0]["spec"]["securityContext"]["runAsUser"], 1001);
        assert_eq!(pods[1]["spec"]["securityContext"]["runAsUser"], 1002);
        // The forged pod is the second user's own.
        let last = pods.last().unwrap();
        let owner = &last["metadata"]["labels"]["studio.openseat.eu/owner"];
        assert_eq!(owner, &json!(user(2).to_string()));
        assert_eq!(last["spec"]["securityContext"]["runAsUser"], 1002);
    }

    /// A policy that refuses everything looks strict. Only the right pod shows
    /// that it is broken.
    #[tokio::test]
    async fn a_policy_that_denies_everything_is_no_boundary() {
        let cluster = Cluster::good();
        cluster.judge(|_, _| Judge::Policy("no"));
        let broken = made(&cluster).await.unwrap().broken;
        assert!(broken[0].starts_with("the correct pod of a user was denied"));
    }

    #[tokio::test]
    async fn a_pod_that_is_admitted_or_denied_by_another_is_found() {
        let cluster = Cluster::good();
        cluster.judge(|_, _| Judge::Admit);
        let broken = made(&cluster).await.unwrap().broken;
        // Every fault and the uid of another user.
        assert_eq!(broken.len(), FAULTS.len() + 1, "{broken:?}");
        assert!(broken.iter().all(|b| b.ends_with("was admitted")));

        let cluster = Cluster::good();
        cluster.judge(|_, pod| match Judge::shipped(pod) {
            Judge::Admit => Judge::Admit,
            _ => Judge::Other("exceeded quota: openseat-studio-directory-identity"),
        });
        let broken = made(&cluster).await.unwrap().broken;
        assert!(broken.iter().all(|b| b.contains("something else")));
        // uid 0 and the NFS volume count whoever denies them (DL-424).
        assert_eq!(broken.len(), FAULTS.len() + 1 - 2, "{broken:?}");
    }

    /// Each fault is one that the policy sees by itself: without its rule
    /// that pod alone is admitted.
    #[tokio::test]
    async fn no_fault_hides_behind_another() {
        let first = made(&Cluster::good()).await.unwrap();
        assert!(first.broken.is_empty());
        for rule in Judge::RULES {
            let cluster = Cluster::good();
            cluster.judge(move |_, pod| Judge::without(rule, pod));
            let broken = made(&cluster).await.unwrap().broken;
            assert_eq!(broken.len(), 1, "{rule}: {broken:?}");
        }
    }

    /// A change counts after some seconds only, so the first failure does not.
    #[tokio::test]
    async fn a_failure_counts_when_it_comes_twice() {
        let cluster = Cluster::good();
        cluster.judge(|n, pod| match n {
            0 => Judge::Policy("not yet"),
            _ => Judge::shipped(pod),
        });
        assert!(made(&cluster).await.unwrap().broken.is_empty());
        let pods = cluster.submitted().len();
        assert_eq!(pods, 2 * (FAULTS.len() + 3));
    }

    /// AT-IDEN-07-8, NT-KUBE-03f: the old mapping goes on to count.
    #[tokio::test]
    async fn at_iden_07_8_a_frozen_mapping_is_named_with_its_repair() {
        let cluster = Cluster::good();
        cluster.change(MAPPING, "/metadata/resourceVersion", json!("8"));
        cluster.freeze("7");
        let started = Instant::now();
        let broken = made(&cluster).await.unwrap().broken;
        assert_eq!(broken.len(), 1, "{broken:?}");
        assert!(broken[0].contains("version 7") && broken[0].contains("version 8"));
        assert!(broken[0].contains("restart the API server"));
        assert!(started.elapsed() >= short().frozen);
        // It was asked again before that, and the whole run only once.
        let pods = cluster.submitted().len();
        assert!(pods > 3 && pods < FAULTS.len(), "{pods}");
    }

    #[tokio::test]
    async fn a_mapping_that_counts_a_moment_later_is_not_frozen() {
        let cluster = Cluster::good();
        cluster.change(MAPPING, "/metadata/resourceVersion", json!("8"));
        cluster.judge(|n, pod| match (n, Judge::shipped(pod)) {
            (0..3, Judge::Identity(_)) => Judge::Identity("7"),
            (_, Judge::Identity(_)) => Judge::Identity("8"),
            (_, other) => other,
        });
        assert!(made(&cluster).await.unwrap().broken.is_empty());
    }

    #[tokio::test]
    async fn a_policy_without_the_version_is_an_old_one() {
        let cluster = Cluster::good();
        cluster.judge(|_, pod| match Judge::shipped(pod) {
            Judge::Identity(_) => Judge::Policy("the identity is not the one of the owner"),
            other => other,
        });
        let broken = made(&cluster).await.unwrap().broken;
        assert!(broken[0].contains("manifests of this release"));
    }

    #[tokio::test]
    async fn one_user_serves_every_probe_but_the_last() {
        let cluster = Cluster::good();
        cluster.change(MAPPING, &format!("/data/{}", user(2)), Value::Null);
        let outcome = made(&cluster).await.unwrap();
        assert!(outcome.broken.is_empty());
        assert!(outcome.notes[0].contains("one user"));
        assert_eq!(cluster.submitted().len(), FAULTS.len() + 2);

        cluster.change(MAPPING, &format!("/data/{}", user(1)), Value::Null);
        let broken = made(&cluster).await.unwrap().broken;
        assert!(broken[0].contains("no user"));
    }

    /// The people of one group: a group that the first user has already is
    /// not one more.
    #[test]
    fn a_shared_group_is_not_the_one_more() {
        let of = |uid, gid, groups: &[u32]| Mapped {
            owner: user(1),
            uid,
            gid,
            groups: groups.into(),
        };
        let more = FAULTS.iter().find(|f| f.what.contains("group more"));
        for (first, second, wanted) in [
            (of(7, 100, &[27]), of(8, 100, &[]), vec![8, 27]),
            (of(7, 100, &[]), of(8, 200, &[]), vec![200]),
            (of(7, 100, &[8, 9]), of(8, 9, &[]), vec![8, 9, 10]),
        ] {
            let mut pod = pod::probe(&config(), InstallationId::new(), &first).unwrap();
            (more.unwrap().make)(&mut pod, &second);
            let groups = pod.spec.unwrap().security_context.unwrap();
            assert_eq!(groups.supplemental_groups, Some(wanted));
        }
    }

    #[tokio::test]
    async fn no_answer_is_no_outcome() {
        for code in [401, 429, 500, 503] {
            let cluster = Cluster::good();
            cluster.judge(move |_, _| Judge::Fail(code));
            let error = made(&cluster).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::LauncherUnavailable, "{code}");
        }
    }
}
