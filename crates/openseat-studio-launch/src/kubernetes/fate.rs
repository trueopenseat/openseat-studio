//! What became of a pod, and why: the state of its containers, the word of
//! the kubelet and the events of the cluster (KUBE-05, step 9).
//!
//! The person's programs run in the session container. What that container
//! leaves behind as its last message can be theirs, so it never says why a
//! start failed. The two init containers run programs of the Studio alone.

use crate::external::clean;
use crate::*;
use k8s_openapi::api::core::v1::{ContainerState, ContainerStateTerminated, Event, Pod, PodStatus};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use openseat_studio_types::kubernetes::names::{APPARMOR_LOADED, APPARMOR_PREFIX};
use openseat_studio_types::kubernetes::pod::{
    AGENT_VOLUME, ENDED_BY_CLUSTER, ENDED_BY_LIMIT, IDENTITY_VOLUME, INIT_CONTAINER, InitExit,
    RUN_VOLUME, SESSION_CONTAINER, Scratch,
};
use openseat_studio_types::time::Timestamp;

const APPARMOR: &str = "backends[].apparmor_profile";
const STORAGE: &str = "backends[].ephemeral_storage_limit";
const USER_NAMESPACES: &str = "backends[].directory_user_namespaces";

/// A time of the cluster.
pub(super) fn time(time: &Time) -> Timestamp {
    Timestamp::from_millis(time.0.as_millisecond())
}

/// Why a start failed, or why a pod waits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Fate {
    /// The code of the table. Without one the pod may still start.
    pub code: Option<ErrorCode>,
    pub text: String,
}

impl Fate {
    fn of(code: ErrorCode, text: impl Into<String>) -> Self {
        Self {
            code: Some(code),
            text: text.into(),
        }
    }

    /// The last line of a log: the code first.
    pub(super) fn line(&self) -> String {
        match self.code {
            Some(code) => format!("{}: {}\n", code.as_str(), clean(&self.text)),
            None => format!("{}\n", clean(&self.text)),
        }
    }
}

fn phase(pod: &Pod) -> &str {
    let status = pod.status.as_ref();
    status.and_then(|s| s.phase.as_deref()).unwrap_or("Pending")
}

/// The state of a container, where the kubelet said anything of it.
pub(super) fn container<'a>(pod: &'a Pod, name: &str) -> Option<&'a ContainerState> {
    let status = pod.status.as_ref()?;
    let all = [&status.init_container_statuses, &status.container_statuses];
    let mut all = all.into_iter().flatten().flatten();
    all.find(|c| c.name == name)?.state.as_ref()
}

/// The end of the container that ended the pod: the session, or the init
/// container that failed.
fn end(pod: &Pod) -> Option<&ContainerStateTerminated> {
    let session = container(pod, SESSION_CONTAINER).and_then(|s| s.terminated.as_ref());
    let failed = || failed_init(pod).map(|(_, end)| end);
    session.or_else(failed)
}

fn failed_init(pod: &Pod) -> Option<(&str, &ContainerStateTerminated)> {
    let all = pod
        .status
        .as_ref()?
        .init_container_statuses
        .iter()
        .flatten();
    let mut ends = all.filter_map(|c| {
        let end = c.state.as_ref()?.terminated.as_ref()?;
        Some((c.name.as_str(), end))
    });
    ends.find(|(_, end)| end.exit_code != 0)
}

/// Whether the pod came to an end.
pub(super) fn has_ended(pod: &Pod) -> bool {
    matches!(state(pod), ObjectStatus::Exited { .. })
}

/// What the pod is doing, as its status alone says it.
pub(super) fn state(pod: &Pod) -> ObjectStatus {
    let session = container(pod, SESSION_CONTAINER);
    let made = pod.metadata.creation_timestamp.as_ref().map(time);
    let ended = || {
        let end = end(pod);
        let at = end.and_then(|e| e.finished_at.as_ref()).map(time);
        let signal = end.and_then(|e| e.signal);
        ObjectStatus::Exited {
            at: at.or(made).unwrap_or(Timestamp::from_millis(0)),
            code: end.filter(|_| signal.is_none()).map(|e| e.exit_code),
            signal,
        }
    };
    let status = pod.status.as_ref();
    if status.and_then(|s| s.reason.as_deref()) == Some("NodeLost") {
        return ObjectStatus::Unknown {
            why: "the node of the pod does not answer".into(),
        };
    }
    match phase(pod) {
        "Pending" => ObjectStatus::Creating,
        // The phase follows the container a moment later.
        "Running" if session.is_some_and(|s| s.terminated.is_some()) => ended(),
        "Running" => match session.and_then(|s| s.running.as_ref()) {
            Some(running) => ObjectStatus::Running {
                since: running
                    .started_at
                    .as_ref()
                    .map(time)
                    .or(made)
                    .unwrap_or(Timestamp::from_millis(0)),
            },
            None => ObjectStatus::Creating,
        },
        "Succeeded" | "Failed" => ended(),
        other => ObjectStatus::Unknown {
            why: format!("the phase of the pod is {}", clean(other)),
        },
    }
}

/// Whether a node was found for the pod.
pub(super) fn is_scheduled(pod: &Pod) -> bool {
    let spec = pod.spec.as_ref();
    spec.is_some_and(|s| s.node_name.as_ref().is_some_and(|n| !n.is_empty()))
        || condition(pod.status.as_ref(), "PodScheduled").is_some_and(|c| c.0 == "True")
}

fn condition<'a>(status: Option<&'a PodStatus>, name: &str) -> Option<(&'a str, &'a str)> {
    let mut all = status?.conditions.iter().flatten();
    let found = all.rfind(|c| c.type_ == name)?;
    Some((&found.status, found.message.as_deref().unwrap_or("")))
}

fn is_of_kubelet(event: &Event) -> bool {
    let source = event.source.as_ref().and_then(|s| s.component.as_deref());
    source == Some("kubelet") || event.reporting_component.as_deref() == Some("kubelet")
}

fn when(event: &Event) -> i128 {
    let series = event
        .series
        .as_ref()
        .and_then(|s| s.last_observed_time.as_ref());
    let exact = series.or(event.event_time.as_ref());
    let whole = event.last_timestamp.as_ref();
    let exact = exact.map(|t| t.0.as_nanosecond());
    exact.max(whole.map(|t| t.0.as_nanosecond())).unwrap_or(0)
}

/// The event that says that the pod can never start on this node, with the
/// key that has to do with it (DL-425).
fn hopeless(events: &[Event]) -> Option<(&Event, &'static str)> {
    events
        .iter()
        .filter(|e| is_of_kubelet(e))
        .find_map(|event| {
            let text = event.message.as_deref()?.to_lowercase();
            let reason = event.reason.as_deref()?;
            let is_sandbox = reason == "FailedCreatePodSandBox";
            let key = if reason == "Failed" && text.contains("apparmor profile not found") {
                APPARMOR
            } else if (reason == "Failed" && text.contains("mount_attr_idmap"))
                || ((reason == "Failed" || is_sandbox) && text.contains("setgroups"))
            {
                USER_NAMESPACES
            } else {
                return None;
            };
            Some((event, key))
        })
}

/// The label that the node of this pod needs for its AppArmor profile.
fn profile_label(pod: &Pod) -> Option<&str> {
    let selector = pod.spec.as_ref()?.node_selector.as_ref()?;
    let mut names = selector.keys().map(String::as_str);
    names.find(|name| name.starts_with(APPARMOR_PREFIX))
}

/// When the cluster said that the pod can never start, although it still
/// waits. Nothing but the limit of the start would end it.
pub(super) fn is_hopeless(events: &[Event]) -> Option<Timestamp> {
    let (event, _) = hopeless(events)?;
    let nanoseconds = when(event);
    Some(Timestamp::from_millis(
        i64::try_from(nanoseconds / 1_000_000).unwrap_or(0),
    ))
}

fn said(event: &Event) -> String {
    let text = |t: &Option<String>| t.clone().unwrap_or_default();
    format!("{}: {}", text(&event.reason), text(&event.message))
}

/// When what [`fate`] says came about. It stays the same from one question
/// to the next, so that nobody takes the same word for a new one.
pub(super) fn moment(pod: &Pod, events: &[Event]) -> Timestamp {
    if let ObjectStatus::Exited { at, .. } = state(pod) {
        return at;
    }
    let last = events.iter().map(when).max().unwrap_or(0);
    let last = Timestamp::from_millis(i64::try_from(last / 1_000_000).unwrap_or(0));
    let made = pod.metadata.creation_timestamp.as_ref().map(time);
    made.map_or(last, |made| made.max(last))
}

/// Why the cluster ended the pod as a whole, where it did. The exit code says
/// nothing then: the agent ends the product well when the kubelet stops it.
///
/// Adapted from the Hub, `failure_of` in `crates/openseat-exec/src/kubernetes/mapping.rs`
/// at 489131b37549fe6f0b7360abc048ff3f370f41a9 (Apache-2.0, see NOTICE).
fn taken(pod: &Pod, events: &[Event]) -> Option<Fate> {
    let status = pod.status.as_ref()?;
    let evicted = events
        .iter()
        .find(|e| is_of_kubelet(e) && e.reason.as_deref() == Some("Evicted"));
    // Where the product ended well the pod is `Succeeded`, and the kubelet
    // leaves its word out of the status: seen on k3s v1.33.13.
    let (reason, message) = match (status.reason.as_deref(), evicted) {
        (None | Some(""), Some(event)) => ("Evicted", event.message.as_deref()),
        (reason, _) => (reason.unwrap_or(""), status.message.as_deref()),
    };
    let message = message.unwrap_or("").trim_end();
    // The kubelet evicts for the node's sake ("The node was low on resource:
    // ...") and for the pod's own excess ("... exceeds the limit"). The node's
    // case is looked for first: its text goes on to name a container and what
    // it used, and may say that this "exceeds its request", which is no excess
    // over a limit.
    let is_of_node = ["The node was low on resource", "The node had condition"]
        .iter()
        .any(|text| message.contains(text));
    if reason == "Evicted" && !is_of_node && message.contains("exceed") {
        let fixed = [AGENT_VOLUME, IDENTITY_VOLUME, RUN_VOLUME];
        let is_fixed = |v: &Scratch| message.contains(&format!("volume \"{}\"", v.name));
        let key = match fixed.iter().any(is_fixed) {
            true => String::new(),
            false => format!(" The key is {STORAGE}."),
        };
        let text = format!("{ENDED_BY_LIMIT}{reason}: {message}{key}");
        return Some(Fate::of(ErrorCode::LauncherStartFailed, text));
    }
    let is_taken = matches!(
        reason,
        "Evicted" | "Preempting" | "Shutdown" | "Terminated" | "NodeAffinity"
    ) || reason.starts_with("OutOf");
    let why = if is_taken {
        format!("{reason}: {message}")
    } else {
        // A drain and a preemption give no reason of the pod.
        let mut all = status.conditions.iter().flatten();
        let found = all.find(|c| c.type_ == "DisruptionTarget" && c.status == "True")?;
        let text = |t: &Option<String>| t.clone().unwrap_or_default();
        format!("{}: {}", text(&found.reason), text(&found.message))
    };
    Some(Fate::of(
        ErrorCode::LauncherStartFailed,
        format!("{ENDED_BY_CLUSTER}{why}"),
    ))
}

/// Why the pod ended or waits, in the order of the table of KUBE-05.
/// `claim` is the home claim where it has no volume yet. A session that ran
/// and ended well has no fate.
pub(super) fn fate(pod: &Pod, events: &[Event], claim: Option<&str>) -> Option<Fate> {
    let status = pod.status.as_ref();
    let reason = status.and_then(|s| s.reason.as_deref()).unwrap_or("");
    let message = status.and_then(|s| s.message.as_deref()).unwrap_or("");
    let never = hopeless(events);
    let named = |text: String| match never {
        Some((event, key)) => format!("{text} {} The key is {key}.", said(event)),
        None => text,
    };
    // Also of a pod that is about to end: its agent tells of the end before
    // the cluster does.
    if let Some(fate) = taken(pod, events) {
        return Some(fate);
    }
    if let Some((name, end)) = failed_init(pod) {
        let known = InitExit::from_code(end.exit_code).filter(|_| name == INIT_CONTAINER);
        let why = end.message.as_deref().or(end.reason.as_deref());
        let why = why.unwrap_or("").trim();
        let text = format!("{name} ended with {}: {why}", end.exit_code);
        return Some(match known {
            Some(InitExit::HomeMissing) => Fate::of(ErrorCode::IdentityHomeMissing, text),
            Some(InitExit::HomeNotOwned) => Fate::of(ErrorCode::IdentityHomeNotOwned, text),
            Some(InitExit::SignalRefused) => Fate::of(
                ErrorCode::LauncherStartFailed,
                format!("{text} A profile for {APPARMOR} can allow it."),
            ),
            _ => Fate::of(ErrorCode::LauncherStartFailed, named(text)),
        });
    }
    if reason == "SupplementalGroupsPolicyNotSupported" {
        let node = pod.spec.as_ref().and_then(|s| s.node_name.as_deref());
        let node = node.unwrap_or("of the pod");
        let text = format!("supplementalGroupsPolicy: the node {node} refused it: {message}");
        return Some(Fate::of(ErrorCode::LauncherProtectionMissing, text));
    }
    if let Some((event, key)) = never {
        let text = format!("{key}: {}", said(event));
        return Some(Fate::of(ErrorCode::LauncherStartFailed, text));
    }
    if reason == "AppArmor" {
        let text = format!("{APPARMOR}: {message}");
        return Some(Fate::of(ErrorCode::LauncherStartFailed, text));
    }
    if end(pod).is_some_and(|e| e.reason.as_deref() == Some("OOMKilled")) {
        let text = "OOMKilled: it needed more memory than its resource profile gives.";
        let text = format!("{ENDED_BY_LIMIT}{text}");
        return Some(Fate::of(ErrorCode::LauncherStartFailed, text));
    }
    // The Studio has ended the session before it deletes a pod, and asks for
    // no reason any more.
    if pod.metadata.deletion_timestamp.is_some() {
        let text = format!("{ENDED_BY_CLUSTER}the pod was deleted.");
        return Some(Fate::of(ErrorCode::LauncherStartFailed, text));
    }
    let last = events
        .iter()
        .filter(|e| e.type_.as_deref() == Some("Warning"));
    let last = last.max_by_key(|e| when(e)).map(said);
    match state(pod) {
        ObjectStatus::Exited { code, .. } => {
            // Only the kubelet writes a reason. The message is the person's
            // own where the container ran.
            let end = end(pod);
            let of_end = end.and_then(|e| e.reason.as_deref()).unwrap_or("");
            let more = end.and_then(|e| e.message.as_deref());
            let more = more.filter(|_| matches!(of_end, "StartError" | "ContainerCannotRun"));
            if code == Some(0) {
                return None;
            }
            let code = code.map(|c| format!("the container ended with {c}"));
            let parts = [
                code.unwrap_or_else(|| "the pod ended".into()),
                of_end.to_owned(),
                more.unwrap_or("").to_owned(),
                reason.to_owned(),
                message.to_owned(),
            ];
            let parts: Vec<_> = parts.into_iter().filter(|p| !p.is_empty()).collect();
            Some(Fate::of(ErrorCode::LauncherStartFailed, parts.join(": ")))
        }
        ObjectStatus::Creating if !is_scheduled(pod) => {
            let why = condition(status, "PodScheduled").map(|c| c.1.to_owned());
            let why = why.filter(|w| !w.is_empty()).or(last);
            let why = why.map(|why| match profile_label(pod) {
                Some(label) if why.contains("selector") => format!(
                    "{why} A node for sessions needs the label {label}={APPARMOR_LOADED}, because of {APPARMOR}."
                ),
                _ => why,
            });
            let (code, text) = match (claim, why) {
                (Some(claim), Some(why)) => (
                    ErrorCode::LauncherUnavailable,
                    format!("the claim {claim} is not bound, and no node was found: {why}"),
                ),
                // The scheduler chose a node and waits for the volume there.
                // It writes nothing into the pod for the first ten minutes.
                (Some(claim), None) => (
                    ErrorCode::LauncherUnavailable,
                    format!("the claim {claim} is not bound, and the pod waits for its volume"),
                ),
                (None, Some(why)) => (
                    ErrorCode::LauncherStartFailed,
                    format!("no node was found for the pod: {why}"),
                ),
                // The scheduler has not looked at it yet.
                (None, None) => return None,
            };
            Some(Fate::of(code, text))
        }
        ObjectStatus::Creating => last.map(|text| Fate { code: None, text }),
        _ => None,
    }
}
