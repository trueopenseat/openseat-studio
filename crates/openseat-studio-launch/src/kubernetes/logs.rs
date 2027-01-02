//! The output of a pod, and what the cluster says of it.
//!
//! The containers of a pod write both of their streams into one, so every
//! line comes as standard output. What the backend adds is a line of its own
//! stream, which no program of a person can write into.

use super::client::{self, Way, is_absent, unavailable};
use super::status::{Admitted, Found, QUESTION, events as events_of, find};
use super::{KubernetesLauncher, fate};
use crate::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use k8s_openapi::jiff;
use kube::Resource;
use kube::api::{Api, LogParams, Request};
use kube::client::Body;
use openseat_studio_types::kubernetes::pod::{
    INIT_CONTAINER, INSTALL_CONTAINER, SESSION_CONTAINER,
};
use openseat_studio_types::time::Timestamp;
use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long the reading of the log of one container may take.
const READ: Duration = Duration::from_secs(60);
/// The time between two questions about a log that has no more for now.
const WAIT: Duration = Duration::from_secs(1);
/// The most bytes of one chunk.
const CHUNK: usize = 64 * 1024;
/// The most bytes of an answer that says why there is no log.
const REFUSAL: usize = 64 * 1024;

/// The output of the containers, first that of the first one, and then
/// why the pod ended or waits.
pub(super) async fn logs(
    launcher: &KubernetesLauncher,
    object: &ObjectRef,
    query: &LogQuery,
) -> Result<Box<dyn Source<LogChunk>>> {
    let mut log = Log {
        way: client::way(launcher).await?,
        object: object.clone(),
        query: *query,
        place: 0,
        seen: None,
        reading: None,
        ready: VecDeque::new(),
        saw_the_end: false,
        is_over: false,
    };
    // Asked now, so that a cluster that does not answer is an error and no
    // empty log.
    match log.pod().await? {
        None => log.is_over = true,
        Some(pod) => {
            if let Some(most) = query.tail {
                log.read_back(&started(&pod), most).await?;
            }
        }
    }
    Ok(Box::new(log))
}

const CONTAINERS: [&str; 3] = [INSTALL_CONTAINER, INIT_CONTAINER, SESSION_CONTAINER];

/// The places in [`CONTAINERS`] of those that ran or run.
fn started(pod: &Pod) -> Vec<usize> {
    let has = |place: &usize| {
        let state = fate::container(pod, CONTAINERS[*place]);
        state.is_some_and(|s| s.running.is_some() || s.terminated.is_some())
    };
    (0..CONTAINERS.len()).filter(has).collect()
}

struct Log {
    way: Way,
    object: ObjectRef,
    query: LogQuery,
    /// The container that is read, or read next.
    place: usize,
    /// The time of the last line of that container. A log is followed by
    /// asking for what came after it.
    seen: Option<jiff::Timestamp>,
    reading: Option<Reading>,
    ready: VecDeque<LogChunk>,
    /// The pod had ended before the last question.
    saw_the_end: bool,
    is_over: bool,
}

impl Log {
    async fn pod(&self) -> Result<Option<Box<Admitted>>> {
        let deadline = Instant::now() + QUESTION;
        match find(&self.way, &self.object, deadline).await {
            Ok(Found::Pod(pod)) => Ok(Some(pod)),
            Ok(Found::Absent) => Ok(None),
            Err(error) => Err(self.failed(&error)),
        }
    }

    fn failed(&self, error: &kube::Error) -> Error {
        unavailable(&self.way.backend, error, ErrorCode::LauncherUnavailable)
    }

    /// Reads the last lines of the whole pod: those of the container that
    /// started last, and where they are fewer, those of the ones before it.
    /// The rest goes on behind them.
    async fn read_back(&mut self, started: &[usize], most: u32) -> Result<()> {
        let mut left = most;
        let mut last = None;
        for place in started.iter().rev() {
            if left == 0 {
                break;
            }
            (self.place, self.seen) = (*place, None);
            self.query.tail = Some(left);
            let mut lines = VecDeque::new();
            match self.open().await {
                Ok(Some(mut reading)) => {
                    while reading
                        .read(&mut lines)
                        .await
                        .map_err(|error| self.failed(&error))?
                    {}
                    self.seen = reading.seen;
                }
                Ok(None) => {}
                Err(error) if is_absent(&error, self.object.name.as_str()) => {}
                Err(error) => return Err(self.failed(&error)),
            }
            // A long line comes in pieces, and the last one ends it.
            let ends = lines.iter().filter(|c| c.bytes.ends_with(b"\n")).count();
            left = left.saturating_sub(u32::try_from(ends).unwrap_or(u32::MAX));
            lines.append(&mut self.ready);
            self.ready = lines;
            last = last.or(Some((self.place, self.seen)));
        }
        (self.place, self.seen) = last.unwrap_or_default();
        self.query.tail = Some(most);
        Ok(())
    }

    /// Asks for the log of the container at the place.
    async fn open(&self) -> std::result::Result<Option<Reading>, kube::Error> {
        let since = self.query.since.map(Timestamp::millis);
        let since = since.and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok());
        let how = LogParams {
            container: Some(CONTAINERS[self.place].to_owned()),
            since_time: self.seen.or(since),
            tail_lines: self
                .query
                .tail
                .filter(|_| self.seen.is_none())
                .map(i64::from),
            timestamps: true,
            ..LogParams::default()
        };
        let client = self.way.stream(Instant::now() + READ);
        let url = Pod::url_path(&(), Some(client.default_namespace()));
        let request = Request::new(url).logs(self.object.name.as_str(), &how);
        let request = request.map_err(kube::Error::BuildRequest)?.map(Body::from);
        let answer = client.send(request).await?;
        let code = answer.status();
        if code.is_success() {
            return Ok(Some(Reading::new(answer.into_body(), self.seen, since)));
        }
        // It has not started, or it is gone from the node with its log.
        if code == http::StatusCode::BAD_REQUEST {
            return Ok(None);
        }
        let text = Limited::new(answer.into_body(), REFUSAL).collect().await;
        let text = text
            .map(http_body_util::Collected::to_bytes)
            .unwrap_or_default();
        let status = serde_json::from_slice(&text).unwrap_or_else(|_| {
            let what = format!("the answer to a question for a log was {code}");
            kube::core::Status::failure(&what, "").with_code(code.as_u16())
        });
        Err(kube::Error::Api(status.boxed()))
    }

    /// Why the pod ended or waits, once more than its status is needed.
    async fn last(&self, pod: &Pod) -> Option<LogChunk> {
        let deadline = Instant::now() + QUESTION;
        // Without them the status of the pod still says something.
        let events = events_of(&self.way, pod, deadline)
            .await
            .unwrap_or_default();
        let claim = if fate::is_scheduled(pod) {
            None
        } else {
            self.unbound(pod, deadline).await
        };
        let fate = fate::fate(pod, &events, claim.as_deref())?;
        let at = fate::moment(pod, &events);
        if self.query.since.is_some_and(|since| at < since) {
            return None;
        }
        Some(LogChunk {
            at,
            stream: LogStream::System,
            bytes: fate.line().into_bytes(),
        })
    }

    /// The home claim of the pod, where it has no volume yet.
    async fn unbound(&self, pod: &Pod, deadline: Instant) -> Option<String> {
        let volumes = pod.spec.as_ref()?.volumes.iter().flatten();
        let mut claims = volumes.filter_map(|v| v.persistent_volume_claim.as_ref());
        let name = claims.next()?.claim_name.clone();
        let all: Api<PersistentVolumeClaim> = Api::default_namespaced(self.way.within(deadline));
        let is_bound = match all.get(&name).await {
            Ok(claim) => claim
                .status
                .is_some_and(|s| s.phase.as_deref() == Some("Bound")),
            Err(error) => !is_absent(&error, &name),
        };
        (!is_bound).then_some(name)
    }

    /// Reads one piece, or finds out what comes after what was read.
    async fn step(&mut self) -> Result<()> {
        if let Some(reading) = &mut self.reading {
            let more = reading.read(&mut self.ready).await;
            if more.map_err(|error| self.failed(&error))? {
                return Ok(());
            }
            self.seen = self.reading.take().and_then(|r| r.seen);
        } else {
            match self.open().await {
                Ok(Some(reading)) => {
                    self.reading = Some(reading);
                    return Ok(());
                }
                Ok(None) => {}
                Err(error) if is_absent(&error, self.object.name.as_str()) => {}
                Err(error) => return Err(self.failed(&error)),
            }
        }
        let Some(pod) = self.pod().await? else {
            self.is_over = true;
            return Ok(());
        };
        let has_ended = fate::has_ended(&pod);
        if started(&pod).iter().any(|place| *place > self.place) {
            self.place += 1;
            self.seen = None;
        } else if !self.query.follow || self.saw_the_end {
            self.is_over = true;
            self.ready.extend(self.last(&pod).await);
        } else if has_ended {
            // Once more, for what was written between the two questions.
            self.saw_the_end = true;
        } else {
            tokio::time::sleep(WAIT).await;
        }
        Ok(())
    }
}

impl Source<LogChunk> for Log {
    fn next(&mut self) -> BoxFuture<'_, Option<Result<LogChunk>>> {
        Box::pin(async move {
            loop {
                if let Some(chunk) = self.ready.pop_front() {
                    return Some(Ok(chunk));
                }
                if self.is_over {
                    return None;
                }
                if let Err(error) = self.step().await {
                    self.is_over = true;
                    return Some(Err(error));
                }
            }
        })
    }
}

/// One answer with a log. Before each line stands its time.
struct Reading {
    /// Nothing locks it. Alone it could not be shared, and so neither could
    /// the log that holds it.
    body: Mutex<Body>,
    /// What came and is no whole line yet.
    held: Vec<u8>,
    /// The time of the line that is read.
    at: Option<jiff::Timestamp>,
    /// Whether a part of the line went out already.
    is_within: bool,
    /// Lines up to this time went out before. The cluster knows only whole
    /// seconds, so it gives some of them again.
    after: Option<jiff::Timestamp>,
    since: Option<jiff::Timestamp>,
    seen: Option<jiff::Timestamp>,
}

impl Reading {
    const fn new(
        body: Body,
        after: Option<jiff::Timestamp>,
        since: Option<jiff::Timestamp>,
    ) -> Self {
        Self {
            body: Mutex::new(body),
            held: Vec::new(),
            at: after,
            is_within: false,
            after,
            since,
            seen: after,
        }
    }

    /// Reads the next piece. `false` is the end of the answer.
    async fn read(
        &mut self,
        out: &mut VecDeque<LogChunk>,
    ) -> std::result::Result<bool, kube::Error> {
        let body = self.body.get_mut().unwrap_or_else(PoisonError::into_inner);
        let Some(frame) = body.frame().await else {
            let rest = std::mem::take(&mut self.held);
            if !rest.is_empty() {
                self.piece(&rest, out);
            }
            return Ok(false);
        };
        let data: Bytes = frame?.into_data().unwrap_or_default();
        self.held.extend_from_slice(&data);
        let held = std::mem::take(&mut self.held);
        let mut rest = held.as_slice();
        while let Some(end) = rest.iter().position(|b| *b == b'\n') {
            let (line, more) = rest.split_at(end + 1);
            self.piece(line, out);
            self.is_within = false;
            rest = more;
        }
        if rest.len() >= CHUNK {
            self.piece(rest, out);
            self.is_within = true;
            rest = &[];
        }
        self.held = rest.to_vec();
        Ok(true)
    }

    /// A line, or a part of one that is too long to wait for its end.
    fn piece(&mut self, bytes: &[u8], out: &mut VecDeque<LogChunk>) {
        let mut text = bytes;
        if !self.is_within
            && let Some(end) = bytes.iter().take(64).position(|b| *b == b' ')
            && let Some(at) = moment(&bytes[..end])
        {
            self.at = Some(at);
            text = &bytes[end + 1..];
        }
        if self.at <= self.after && self.after.is_some() || self.at < self.since {
            return;
        }
        self.seen = self.at;
        let at = self.at.map_or(0, jiff::Timestamp::as_millisecond);
        out.extend(text.chunks(CHUNK).map(|part| LogChunk {
            at: Timestamp::from_millis(at),
            stream: LogStream::Stdout,
            bytes: part.to_vec(),
        }));
    }
}

fn moment(text: &[u8]) -> Option<jiff::Timestamp> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// What happens to the pods of this installation. Nothing in the Studio reads
/// it: the worker asks for the status, and a watch would be a second truth
/// that can break off. [`Capabilities::events`] says so.
pub(super) fn events() -> Box<dyn Source<LauncherEvent>> {
    struct Nothing;
    impl Source<LauncherEvent> for Nothing {
        fn next(&mut self) -> BoxFuture<'_, Option<Result<LauncherEvent>>> {
            Box::pin(async { None })
        }
    }
    Box::new(Nothing)
}
