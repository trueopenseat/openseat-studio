//! The way to the cluster: the kubeconfig or the account of the own pod, the
//! deadline of each request, and what an error of the API means here.

use super::KubernetesLauncher;
use crate::external::clean;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Limited};
use kube::client::Body;
use kube::config::{Config, KubeConfigOptions, Kubeconfig};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::launcher::deadline_passed;
use std::error::Error as StdError;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;
use tokio::time::Sleep;

/// The most bytes of one answer. A page of a list holds far less.
pub(super) const MOST: usize = 16 * 1024 * 1024;
/// How long the way to the API may take to open.
const CONNECT: Duration = Duration::from_secs(5);

/// The shortest and the longest time that one attempt of a request gets, where
/// another one can follow.
const ATTEMPT: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(10));

/// The one client of a backend. The kubeconfig is read when the first request
/// is made, and a new one after a restart (CFG-09).
#[derive(Default)]
pub(super) struct Door(OnceCell<kube::Client>);

impl Door {
    /// The way to a cluster of a test.
    #[cfg(test)]
    pub(super) fn to(client: kube::Client) -> Self {
        Self(OnceCell::new_with(Some(client)))
    }
}

/// The way to the cluster of one backend, for what outlives a call.
#[derive(Clone)]
pub(super) struct Way {
    client: kube::Client,
    pub backend: String,
}

impl Way {
    /// A client whose requests end by the deadline, with answers of a bounded
    /// size.
    pub(super) fn within(&self, deadline: Instant) -> kube::Client {
        bounded(&self.client, deadline, MOST)
    }

    /// The same for a log, which is read piece by piece and has no size.
    pub(super) fn stream(&self, deadline: Instant) -> kube::Client {
        flowing(&self.client, deadline)
    }
}

/// A client for the session namespace whose requests end by the deadline,
/// with answers of a bounded size.
pub(super) async fn connect(
    launcher: &KubernetesLauncher,
    deadline: Instant,
) -> Result<kube::Client> {
    Ok(way(launcher).await?.within(deadline))
}

/// Opens the way, where it is not open yet.
pub(super) async fn way(launcher: &KubernetesLauncher) -> Result<Way> {
    let name = launcher.name();
    let made = launcher.door.0.get_or_try_init(|| build(launcher)).await;
    match made {
        Ok(client) => Ok(Way {
            client: client.clone(),
            backend: name.to_owned(),
        }),
        Err(why) => Err(Error::new(
            ErrorCode::LauncherUnavailable,
            format!("The backend {name} has no way to its cluster: {why}"),
        )
        .with("backend", name)),
    }
}

async fn build(launcher: &KubernetesLauncher) -> std::result::Result<kube::Client, String> {
    let keys = launcher.config();
    let mut config = match &keys.kubeconfig_file {
        None => Config::incluster().map_err(|e| told(&e))?,
        Some(file) => {
            let named = |e: &dyn StdError| {
                let file = file.display();
                format!("backends[].kubeconfig_file {file}: {}", told(e))
            };
            let read = Kubeconfig::read_from(file).map_err(|e| named(&e))?;
            let options = KubeConfigOptions {
                context: keys.kube_context.clone(),
                ..KubeConfigOptions::default()
            };
            let clusters = read.clusters.iter().filter_map(|c| c.cluster.as_ref());
            let has_proxy = clusters.filter_map(|c| c.proxy_url.as_ref()).count() > 0;
            let made = Config::from_custom_kubeconfig(read, &options).await;
            let mut made = made.map_err(|e| named(&e))?;
            if !has_proxy {
                // The variables of the server are for what it asks of the
                // Internet. This client knows no proxy and would not start.
                made.proxy_url = None;
            }
            made
        }
    };
    keys.session_namespace
        .clone_into(&mut config.default_namespace);
    // What the file says of it does not count: the key is the one place where
    // the operator gives the check up, and where the Studio warns of it.
    config.accept_invalid_certs = keys.skip_tls_verify;
    config.connect_timeout = Some(CONNECT);
    // It would wait for minutes, whatever the deadline of the operation.
    config.default_retry = false;
    kube::Client::try_from(config).map_err(|e| told(&e))
}

/// The time of a request is over.
#[derive(Debug)]
struct Late;

impl std::fmt::Display for Late {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the deadline of the operation passed")
    }
}

impl StdError for Late {}

type BoxError = Box<dyn StdError + Send + Sync>;

/// The same way with a deadline and a size for every request. Each answer is
/// read to its end here.
///
/// An answer can get lost on a way that works again a moment later. So a read,
/// a deletion and a dry run do not wait for one answer alone: after a part of
/// the time they are sent again, which changes nothing more. What is written
/// goes out once.
pub(super) fn bounded(client: &kube::Client, deadline: Instant, most: usize) -> kube::Client {
    let namespace = client.default_namespace().to_owned();
    let client = client.clone();
    let service = tower::service_fn(move |request: http::Request<Body>| {
        let client = client.clone();
        async move {
            let (head, body) = request.into_parts();
            let body = body.collect().await?.to_bytes();
            let deadline = tokio::time::Instant::from(deadline);
            let is_dry = |query: &str| query.split('&').any(|part| part == "dryRun=All");
            let can_repeat = matches!(head.method, http::Method::GET | http::Method::DELETE)
                || head.uri.query().is_some_and(is_dry);
            loop {
                // A timer alone would let a request out that is late by less
                // than its step.
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    return Err(Late.into());
                }
                let end = match can_repeat {
                    true if left > ATTEMPT.0 => {
                        deadline - left + (left / 2).clamp(ATTEMPT.0, ATTEMPT.1)
                    }
                    _ => deadline,
                };
                let request = http::Request::from_parts(head.clone(), Body::from(body.clone()));
                let client = client.clone();
                let answer = tokio::time::timeout_at(end, async move {
                    let (head, body) = client.send(request).await?.into_parts();
                    let body = Limited::new(body, most).collect().await?.to_bytes();
                    Ok::<_, BoxError>(http::Response::from_parts(head, Body::from(body)))
                });
                match answer.await {
                    Ok(answer) => return answer,
                    Err(_) => tracing::warn!(
                        method = %head.method,
                        path = head.uri.path(),
                        "the cluster did not answer a request"
                    ),
                }
            }
        }
    });
    kube::Client::new(service, namespace)
}

/// The same way for an answer without an end, which is read piece by piece
/// and only until the deadline.
fn flowing(client: &kube::Client, deadline: Instant) -> kube::Client {
    let namespace = client.default_namespace().to_owned();
    let client = client.clone();
    let service = tower::service_fn(move |request: http::Request<Body>| {
        let client = client.clone();
        async move {
            if Instant::now() >= deadline {
                return Err(Late.into());
            }
            let answer = tokio::time::timeout_at(deadline.into(), client.send(request)).await;
            let answer = answer.map_err(|_| BoxError::from(Late))??;
            Ok::<_, BoxError>(answer.map(|body| Ending {
                body,
                end: Box::pin(tokio::time::sleep_until(deadline.into())),
            }))
        }
    });
    kube::Client::new(service, namespace)
}

/// A body that ends with an error at the deadline.
struct Ending {
    body: Body,
    end: Pin<Box<Sleep>>,
}

impl http_body::Body for Ending {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Bytes>, BoxError>>> {
        if self.end.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(Late.into())));
        }
        Pin::new(&mut self.body).poll_frame(cx).map_err(Into::into)
    }
}

/// An error with its causes, as one short text.
pub(super) fn told(error: &dyn StdError) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        let more = next.to_string();
        if !text.contains(&more) {
            text = format!("{text}: {more}");
        }
        cause = next.source();
    }
    clean(&text)
}

/// The error of a question whose time is over.
pub(super) fn late() -> kube::Error {
    kube::Error::Service(Late.into())
}

pub(super) fn is_late(error: &kube::Error) -> bool {
    let mut next: Option<&dyn StdError> = Some(error);
    while let Some(error) = next {
        if error.is::<Late>() {
            return true;
        }
        next = error.source();
    }
    false
}

/// Whether the API itself says that an object of this name is not there. A
/// proxy that knows no such page says something else (KUBE-05).
pub(super) fn is_absent(error: &kube::Error, name: &str) -> bool {
    matches!(error, kube::Error::Api(s) if s.code == 404
        && s.reason == "NotFound"
        && s.details.as_ref().is_none_or(|d| d.name.is_empty() || d.name == name))
}

/// Whether the API says that the name is taken.
pub(super) fn is_taken(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(s) if s.code == 409 && s.reason == "AlreadyExists")
}

/// Whether a precondition did not hold, or two changes met. The quota of a
/// namespace answers a good object so where others come at the same time.
pub(super) fn is_conflict(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(s) if s.code == 409 && s.reason == "Conflict")
}

/// Whether the API says that the account of the Studio lacks a right. It
/// answers so before it looks at any object, in the words of its authorizer:
/// `pods is forbidden: User "NAME" cannot create resource "pods" ...`. What
/// an admission rule or a quota refuses has the same number.
pub(super) fn lacks_right(error: &kube::Error) -> bool {
    let kube::Error::Api(s) = error else {
        return false;
    };
    let said = s.message.split_once(" is forbidden: ");
    s.code == 403
        && said.is_some_and(|(_, why)| why.starts_with("User \"") && why.contains("\" cannot "))
}

/// Whether the namespace has no room for an object, which may be a good one.
/// The words are those that the Hub looks for, `crates/openseat-exec/src/kubernetes/client.rs`
/// at 489131b37549fe6f0b7360abc048ff3f370f41a9.
pub(super) fn has_no_room(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(s) if s.code == 403 && s.message.contains("exceeded quota"))
}

/// What the cluster says where it refuses an object for good. An answer that
/// can be another one in a moment, or that is about the Studio's own account,
/// is no such word.
pub(super) fn refusal(error: &kube::Error) -> Option<String> {
    match error {
        kube::Error::Api(s)
            if (400..500).contains(&s.code)
                && !matches!(s.code, 401 | 404 | 408 | 429)
                && !is_conflict(error)
                && !lacks_right(error) =>
        {
            Some(clean(&s.message))
        }
        _ => None,
    }
}

/// An answer of the cluster of a backend that did not come, or that is no
/// answer to the question. `late` is the code of the operation for a deadline
/// that passed.
pub(super) fn unavailable(name: &str, error: &kube::Error, late: ErrorCode) -> Error {
    if is_late(error) {
        return deadline_passed(late).with("backend", name);
    }
    let why = match error {
        kube::Error::Api(s) => clean(&s.message),
        other => told(other),
    };
    tracing::warn!(backend = name, why, "the cluster gave no usable answer");
    if lacks_right(error) {
        let text = format!(
            "The Studio has too few rights in the cluster of the backend {name}: {why}. \
             packaging/kubernetes/can-i.sh shows which one is missing."
        );
        // The code of the finding answers no request, so it stands in the detail.
        return Error::new(ErrorCode::LauncherUnavailable, text)
            .with("backend", name)
            .with("reason", ErrorCode::KubernetesRoleInsufficient.as_str());
    }
    Error::new(
        ErrorCode::LauncherUnavailable,
        format!("The cluster of the backend {name} gave no usable answer: {why}"),
    )
    .with("backend", name)
}
