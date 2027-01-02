//! What the pods of this installation are doing, and what the backend can.

use super::client::{self, Way, is_absent, unavailable};
use super::network::Network;
use super::{KubernetesLauncher, admission, compare, fate, network, template};
use crate::external::clean;
use crate::*;
use k8s_openapi::api::core::v1::{Event, Pod};
use kube::Resource as _;
use kube::api::{Api, GetParams, ListParams, PostParams};
use kube::core::Request;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::names::{
    LABEL_GENERATION, LABEL_INSTALLATION, LABEL_MANAGED_BY, LABEL_SESSION, LABEL_START_MARK,
    PRODUCT,
};
use serde::Deserialize as _;
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How long a question may take that has no deadline of its own.
pub(super) const QUESTION: Duration = Duration::from_secs(10);
/// The pods of one page of a listing.
const PAGE: u32 = 100;
/// The most pages. With full pages that is a hundred thousand pods.
const PAGES: usize = 1000;
/// How often a listing begins again whose place the cluster forgot.
const AGAIN: usize = 3;

/// The protections with what they rest on: the pod as the cluster would admit
/// it, the network policies, and in directory mode the admission boundary.
/// The dry run makes nothing.
pub(super) async fn capabilities(launcher: &KubernetesLauncher) -> Result<Capabilities> {
    let deadline = Instant::now() + QUESTION;
    let network = network::read(launcher, deadline).await?;
    let pod = probe_pod(launcher, deadline).await?;
    let mut found = protections(launcher, &network, pod, deadline).await?;
    if !admission::holds(launcher, deadline).await? {
        // On the shared claim the uid is what keeps the homes apart.
        for name in [Protection::DistinctIdentity, Protection::FsIsolation] {
            let why = "the admission boundary of directory mode is not shown to hold";
            found.protections.insert(name, missing(why.into()));
        }
    }
    Ok(found)
}

/// The same with a network that was read already, and without the boundary,
/// which a launch has a step of its own for.
pub(super) async fn protections(
    launcher: &KubernetesLauncher,
    network: &Network,
    pod: ProbePod,
    deadline: Instant,
) -> Result<Capabilities> {
    let admitted = match pod {
        Ok(pod) => admit(launcher, &pod, deadline).await?,
        Err(why) => Err(why),
    };
    let mut protections: BTreeMap<_, _> = Protection::ALL
        .iter()
        .map(|name| (*name, protection(*name, &admitted)))
        .collect();
    protections.insert(Protection::NetworkPolicy, network.protection());
    Ok(Capabilities {
        kind: BackendKind::Kubernetes,
        protections,
        logs_follow: true,
        // Nothing of the Studio reads them, and the worker looks by itself.
        events: false,
        session_network: true,
    })
}

/// What the cluster would make of the pod.
async fn admit(launcher: &KubernetesLauncher, template: &Pod, deadline: Instant) -> Result<Judged> {
    let way = client::way(launcher).await?;
    match create(&way.within(deadline), template, true).await {
        Ok(pod) => Ok(Ok(compare::differences(template, &pod.raw))),
        // KUBE-01 counts it as a refusal. The pod itself may be a good one, so
        // the text says where to look.
        Err(error) if client::has_no_room(&error) => Ok(Err(format!(
            "a quota of the session namespace has no room for the pod of a session, and has to grow \
             or a session has to end: {}",
            client::told(&error)
        ))),
        Err(error) => match client::refusal(&error) {
            Some(why) => Ok(Err(format!(
                "the cluster refuses the pod of a session: {why}"
            ))),
            None => {
                let late = ErrorCode::LauncherUnavailable;
                Err(unavailable(&way.backend, &error, late))
            }
        },
    }
}

/// A pod as the API wrote it, and what this build knows of it. A type drops a
/// field that it does not know, and nobody would see that the cluster set it.
pub(super) struct Admitted {
    pub raw: Value,
    pod: Pod,
}

impl std::ops::Deref for Admitted {
    type Target = Pod;

    fn deref(&self) -> &Pod {
        &self.pod
    }
}

async fn asked(
    client: &kube::Client,
    request: std::result::Result<http::Request<Vec<u8>>, kube::core::request::Error>,
) -> std::result::Result<Admitted, kube::Error> {
    let request = request.map_err(kube::Error::BuildRequest)?;
    let raw: Value = client.request(request).await?;
    let pod = Pod::deserialize(&raw).map_err(kube::Error::SerdeError)?;
    Ok(Admitted { raw, pod })
}

fn pods(client: &kube::Client) -> Request {
    Request::new(Pod::url_path(&(), Some(client.default_namespace())))
}

/// Creates a pod, or asks what it would be.
pub(super) async fn create(
    client: &kube::Client,
    pod: &Pod,
    dry_run: bool,
) -> std::result::Result<Admitted, kube::Error> {
    let how = PostParams {
        dry_run,
        ..PostParams::default()
    };
    let text = serde_json::to_vec(pod).map_err(kube::Error::SerdeError)?;
    asked(client, pods(client).create(&how, text)).await
}

/// How the admitted pod differs, or why there is none.
type Judged = std::result::Result<Vec<compare::Difference>, String>;
/// The pod of a dry run, or why none can be made.
pub(super) type ProbePod = std::result::Result<Pod, String>;

fn missing(detail: String) -> ProtectionState {
    ProtectionState {
        established: Established::Missing,
        evidence: String::new(),
        detail,
    }
}

fn protection(name: Protection, admitted: &Judged) -> ProtectionState {
    match admitted {
        Err(why) => missing(why.clone()),
        Ok(found) => match compare::breaks(name, found) {
            Some(place) => missing(format!("the cluster changes {}", clean(&place.0))),
            None => ProtectionState {
                established: Established::Derived,
                evidence: format!("in a dry run the cluster kept {}", rests_on(name)),
                detail: String::new(),
            },
        },
    }
}

const fn rests_on(name: Protection) -> &'static str {
    match name {
        Protection::DistinctIdentity => "the ids of the person on the pod and every container",
        Protection::FsIsolation => {
            "the volumes of the template, one claim, a read-only root and no capability"
        }
        Protection::PeerIsolation => "the process namespaces of the pod apart from the node",
        Protection::PrivateListener => "a network namespace of the pod without a port of the node",
        Protection::CredentialPrivacy => {
            "the bootstrap Secret in the session container alone and no token of an account"
        }
        Protection::ProcessCleanup => "the time that a pod has for its end",
        Protection::SurvivesStudioRestart => "a pod that nothing owns",
        Protection::ResourceLimits => "the limits of every container",
        Protection::NetworkPolicy => "",
    }
}

/// The pod of nobody's session. In directory mode it is a right one of a
/// user of the mapping, because the cluster admits no other.
pub(super) async fn probe_pod(
    launcher: &KubernetesLauncher,
    deadline: Instant,
) -> Result<ProbePod> {
    let config = launcher.config();
    let installation = launcher.settings.installation;
    if config.identity_mode() == IdentityMode::Directory {
        return admission::correct_pod(launcher, deadline).await;
    }
    let id = launcher.settings.allocated_uid_max;
    let identity = PosixIdentity {
        uid: id,
        gid: id,
        groups: Vec::new(),
        name: "probe".into(),
        home: "/".into(),
        shell: "/bin/sh".into(),
    };
    template::probe(config, installation, UserId::new(), &identity).map(Ok)
}

fn label<'a>(pod: &'a Pod, name: &str) -> &'a str {
    let labels = pod.metadata.labels.as_ref();
    labels.and_then(|l| l.get(name)).map_or("", String::as_str)
}

/// The labels of a pod, where all four can be read.
pub(super) fn labels(pod: &Pod) -> Option<Labels> {
    (label(pod, LABEL_MANAGED_BY) == PRODUCT).then_some(())?;
    Some(Labels {
        installation_id: label(pod, LABEL_INSTALLATION).parse().ok()?,
        session_id: label(pod, LABEL_SESSION).parse().ok()?,
        generation: label(pod, LABEL_GENERATION).parse().ok()?,
    })
}

/// The mark of the start that made the pod.
pub(super) fn start_mark(pod: &Pod) -> Option<StartMark> {
    let all = pod.metadata.annotations.as_ref()?;
    StartMark::parse(all.get(LABEL_START_MARK)?).ok()
}

/// The reference to a pod that is there.
pub(super) fn reference(backend: &str, name: &ObjectName, pod: &Pod) -> Option<ObjectRef> {
    Some(ObjectRef {
        backend: backend.to_owned(),
        name: name.clone(),
        nonce: pod.metadata.uid.clone().filter(|uid| !uid.is_empty())?,
    })
}

fn listed(backend: &str, pod: &Pod) -> Option<ListedObject> {
    let name = ObjectName::parse(pod.metadata.name.as_deref()?).ok()?;
    let labels = labels(pod)?;
    Some(ListedObject {
        reference: reference(backend, &name, pod)?,
        session_id: labels.session_id,
        generation: labels.generation,
        status: fate::state(pod),
        installation_id: labels.installation_id,
        start_mark: start_mark(pod),
        created_at: pod.metadata.creation_timestamp.as_ref().map(fate::time),
    })
}

/// The pods with the labels of this installation. A listing that did not
/// come to its end is not complete, and the pods that it lacks may be there.
pub(super) async fn list(launcher: &KubernetesLauncher, scope: ListScope) -> Result<Listing> {
    let deadline = Instant::now() + QUESTION;
    let way = client::way(launcher).await?;
    let pods: Api<Pod> = Api::default_namespaced(way.within(deadline));
    let mut selector = format!("{LABEL_MANAGED_BY}={PRODUCT}");
    if let ListScope::Session { session_id } = scope {
        selector = format!("{selector},{LABEL_SESSION}={session_id}");
    }
    let first = ListParams::default().labels(&selector).limit(PAGE);
    let own = launcher.settings.installation;
    let mut again = AGAIN;
    loop {
        let mut listing = Listing {
            objects: Vec::new(),
            complete: false,
            foreign: 0,
            incomplete_for: Vec::new(),
        };
        let mut page = first.clone();
        let mut failed = None;
        for _ in 0..PAGES {
            let list = match pods.list(&page).await {
                Ok(list) => list,
                Err(error) => {
                    failed = Some(error);
                    break;
                }
            };
            for pod in &list.items {
                match listed(&way.backend, pod) {
                    Some(object) if object.installation_id == own => listing.objects.push(object),
                    Some(_) => listing.foreign += 1,
                    // A pod of the network test, or one whose labels somebody
                    // changed. It is nobody's session, and it keeps nobody
                    // else from being listed.
                    None => {
                        let name = pod.metadata.name.as_deref().unwrap_or("");
                        tracing::debug!(name, "a pod with the mark of the Studio is no session");
                        listing.foreign += 1;
                    }
                }
            }
            page.continue_token = list.metadata.continue_.filter(|token| !token.is_empty());
            if page.continue_token.is_none() {
                listing.complete = true;
                break;
            }
        }
        match failed {
            // The cluster forgot where the listing was. It begins again,
            // because the rest would be of another moment.
            Some(kube::Error::Api(status)) if status.code == 410 && again > 0 => again -= 1,
            Some(error) if listing.objects.is_empty() && listing.foreign == 0 => {
                let late = ErrorCode::LauncherUnavailable;
                return Err(unavailable(&way.backend, &error, late));
            }
            Some(error) => {
                let backend = way.backend.as_str();
                tracing::warn!(backend, %error, "the list of the pods is not complete");
                return Ok(listing);
            }
            None => return Ok(listing),
        }
    }
}

/// What the cluster has at a name.
pub(super) enum Found {
    /// Nothing, and the API itself says so, or the pod of another
    /// incarnation.
    Absent,
    Pod(Box<Admitted>),
}

/// One pod, by its name and its uid.
pub(super) async fn find(
    way: &Way,
    object: &ObjectRef,
    deadline: Instant,
) -> std::result::Result<Found, kube::Error> {
    let client = way.within(deadline);
    let question = pods(&client).get(object.name.as_str(), &GetParams::default());
    match asked(&client, question).await {
        Err(error) if is_absent(&error, object.name.as_str()) => Ok(Found::Absent),
        Err(error) => Err(error),
        Ok(pod) => {
            let is_other = |uid: &String| !object.nonce.is_empty() && *uid != object.nonce;
            if pod.metadata.uid.as_ref().is_some_and(is_other) {
                return Ok(Found::Absent);
            }
            Ok(Found::Pod(Box::new(pod)))
        }
    }
}

/// The events of a pod. They are gone after an hour, and they can come late.
pub(super) async fn events(
    way: &Way,
    pod: &Pod,
    deadline: Instant,
) -> std::result::Result<Vec<Event>, kube::Error> {
    let uid = pod.metadata.uid.as_deref().unwrap_or("");
    let events: Api<Event> = Api::default_namespaced(way.within(deadline));
    let page = ListParams::default()
        .fields(&format!("involvedObject.uid={uid}"))
        .limit(PAGE);
    Ok(events.list(&page).await?.items)
}

/// The status of one pod. A pod that waits for something that never comes
/// ended, as far as a start is concerned (DL-425).
pub(super) async fn status(
    launcher: &KubernetesLauncher,
    object: &ObjectRef,
) -> Result<ObjectStatus> {
    let deadline = Instant::now() + QUESTION;
    let late = ErrorCode::LauncherUnavailable;
    let unknown = |error: Error| ObjectStatus::Unknown { why: error.message };
    let way = match client::way(launcher).await {
        Ok(way) => way,
        Err(error) => return Ok(unknown(error)),
    };
    let pod = match find(&way, object, deadline).await {
        Ok(Found::Absent) => return Ok(ObjectStatus::Absent),
        Ok(Found::Pod(pod)) => pod,
        Err(error) => return Ok(unknown(unavailable(&way.backend, &error, late))),
    };
    let state = fate::state(&pod);
    if state == ObjectStatus::Creating && fate::is_scheduled(&pod) {
        // Without the events the pod is still on its way.
        let events = events(&way, &pod, deadline).await.unwrap_or_default();
        if let Some(at) = fate::is_hopeless(&events) {
            return Ok(ObjectStatus::Exited {
                at,
                code: None,
                signal: None,
            });
        }
    }
    Ok(state)
}
