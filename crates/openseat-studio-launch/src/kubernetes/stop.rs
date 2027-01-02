//! The end of a pod, with the precondition of its uid, and of its Secret.

use super::client::{self, Way, is_absent, is_conflict, unavailable};
use super::status::{Found, find};
use super::{KubernetesLauncher, template};
use crate::*;
use k8s_openapi::api::core::v1::{Pod, Secret};
use kube::api::{Api, DeleteParams, Preconditions};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::kubernetes::names::bootstrap_secret;
use std::time::{Duration, Instant};

/// The time between two looks at a pod that is about to end.
const LOOK: Duration = Duration::from_millis(500);
/// What a removal gives a pod that still runs. Zero would take the object
/// away while its processes may go on.
const SHORT: i64 = 1;
/// What the kubelet needs after the last process.
const KUBELET: i64 = 5;

/// Ends the pod with a grace. Only the kubelet takes the object away, after
/// every process ended, so its absence is the proof.
pub(super) async fn stop(
    launcher: &KubernetesLauncher,
    object: &ObjectRef,
    grace: Duration,
    deadline: Instant,
) -> Result<()> {
    let way = client::way(launcher).await?;
    // The agent ends by itself after its product. A pod that is not gone by
    // the deadline was not stopped, so the grace leaves time for that.
    let left = deadline.saturating_duration_since(Instant::now());
    let left = i64::try_from(left.as_secs()).unwrap_or(i64::MAX) - KUBELET;
    let grace = (template::seconds(grace) + template::AGENT_ENDS).min(left);
    end(&way, object, grace.max(SHORT), deadline).await
}

/// Removes the pod and its Secret, and never a claim.
pub(super) async fn delete(
    launcher: &KubernetesLauncher,
    object: &ObjectRef,
    deadline: Instant,
) -> Result<()> {
    let late = ErrorCode::LauncherStopFailed;
    let way = client::way(launcher).await?;
    end(&way, object, SHORT, deadline).await?;
    // The Secret has the name of the pod. Where another pod has that name
    // now, it is the Secret of that one.
    let by_name = ObjectRef {
        nonce: String::new(),
        ..object.clone()
    };
    match find(&way, &by_name, deadline).await {
        Ok(Found::Absent) => remove_secret(&way, &object.name, deadline, late).await,
        Ok(Found::Pod(_)) => Ok(()),
        Err(error) => Err(unavailable(&way.backend, &error, late)),
    }
}

/// Deletes the Secret by its name. That it is not there is as good.
pub(super) async fn remove_secret(
    way: &Way,
    object: &ObjectName,
    deadline: Instant,
    late: ErrorCode,
) -> Result<()> {
    let name = bootstrap_secret(object);
    let secrets: Api<Secret> = Api::default_namespaced(way.within(deadline));
    match secrets.delete(&name, &DeleteParams::default()).await {
        Ok(_) => Ok(()),
        Err(error) if is_absent(&error, &name) => Ok(()),
        Err(error) => Err(unavailable(&way.backend, &error, late)),
    }
}

/// Asks for the end of this one incarnation and waits until it is gone.
pub(super) async fn end(
    way: &Way,
    object: &ObjectRef,
    grace: i64,
    deadline: Instant,
) -> Result<()> {
    let late = ErrorCode::LauncherStopFailed;
    let pods: Api<Pod> = Api::default_namespaced(way.within(deadline));
    let how = DeleteParams {
        grace_period_seconds: Some(u32::try_from(grace).unwrap_or(u32::MAX)),
        preconditions: Some(Preconditions {
            uid: Some(object.nonce.clone()),
            resource_version: None,
        }),
        ..DeleteParams::default()
    };
    let failed = |e: kube::Error| Err(unavailable(&way.backend, &e, late));
    // Whether the API took the request. Until then an error is the answer.
    let mut is_asked = false;
    loop {
        match find(way, object, deadline).await {
            // Another incarnation can have the name. This one is gone.
            Ok(Found::Absent) => return Ok(()),
            // Asked once more where the first time was lost on the way.
            Ok(Found::Pod(pod)) if !is_asked || pod.metadata.deletion_timestamp.is_none() => {
                match pods.delete(object.name.as_str(), &how).await {
                    Ok(_) => is_asked = true,
                    // It changed since the look. The next one tells how.
                    Err(e) if is_absent(&e, object.name.as_str()) || is_conflict(&e) => {}
                    Err(e) if !is_asked => return failed(e),
                    Err(_) => {}
                }
            }
            Ok(Found::Pod(_)) => {}
            Err(e) if !is_asked => return failed(e),
            // A look that failed says nothing. The next one may.
            Err(_) => {}
        }
        let next = Instant::now() + LOOK;
        if next >= deadline {
            return Err(deadline_passed(late).with("backend", way.backend.as_str()));
        }
        tokio::time::sleep_until(next.into()).await;
    }
}
