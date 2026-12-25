//! Answers that go on after the request was judged: a log that is followed
//! and an export. The right to one is judged again like that of an open
//! connection to a session (WSOK-03): as soon as somebody's rights change,
//! and at the same interval.

use super::{Call, holder};
use crate::App;
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, header};
use openseat_studio_auth::Origin;
use openseat_studio_types::authz::{self, Access, Target};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::time::Timestamp;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tokio_stream::Stream;

/// How long the store may take for one judgement.
const STORE_DEADLINE: Duration = Duration::from_secs(5);
/// The pause before a judgement without an answer is tried once more.
const RETRY: Duration = Duration::from_secs(5);

/// The right to an answer, with what it was found by.
pub struct Standing {
    app: App,
    headers: HeaderMap,
    origin: Origin,
    access: Access,
    target: Target,
    since: Timestamp,
    changed: watch::Receiver<()>,
    endless: bool,
}

impl Standing {
    /// Judges a call that was admitted once more, now that a change is
    /// noticed. One that came between would be missed otherwise.
    pub async fn of(app: &App, call: &Call, access: Access, target: Target) -> Result<Self> {
        let standing = Self {
            changed: app.rights.subscribe(),
            app: app.clone(),
            headers: call.head.headers.clone(),
            origin: call.origin()?,
            access,
            target,
            since: app.clock.now(),
            endless: false,
        };
        standing.judge().await?;
        Ok(standing)
    }

    /// For an answer without an end of its own. It ends when the server is
    /// asked to stop, which waits for every other one.
    #[must_use]
    pub const fn endless(mut self) -> Self {
        self.endless = true;
        self
    }

    async fn judge(&self) -> Result<()> {
        let found = holder(&self.app, &self.headers, self.origin, false);
        let who = timeout(STORE_DEADLINE, found)
            .await
            .unwrap_or_else(|_| Err(Error::of(ErrorCode::StoreUnavailable)))?;
        // The time of the request, because a sign-in that was fresh enough
        // for it need not stay so.
        authz::authorize(&who.caller, self.access, self.target, self.since)
    }

    /// Whether the right still stands. A store that does not answer is asked
    /// once more, and then it is a no.
    pub(super) async fn stands(&self) -> bool {
        for pause in [None, Some(RETRY)] {
            if let Some(pause) = pause {
                sleep(pause).await;
            }
            match self.judge().await {
                Ok(()) => return true,
                Err(e) if e.code == ErrorCode::StoreUnavailable => {
                    tracing::warn!("the right to a long answer could not be judged: {e}");
                }
                Err(_) => return false,
            }
        }
        false
    }

    /// Waits until a right may have ended, at most so long.
    pub(super) async fn may_have_changed(&mut self, at_most: Duration) {
        tokio::select! {
            () = sleep(at_most) => {}
            _ = self.changed.changed() => {}
        }
    }

    /// Waits until the answer must end before its last line.
    async fn cut(self, judging: Arc<AtomicBool>) {
        let endless = self.endless;
        let mut stopping = self.app.stopping.subscribe();
        tokio::select! {
            () = self.ended(judging) => {}
            _ = stopping.wait_for(|stopping| *stopping), if endless => {}
        }
    }

    /// Waits until the right has ended. `judging` is true while that is not
    /// known.
    async fn ended(mut self, judging: Arc<AtomicBool>) {
        let interval = self.app.config.content.websocket_recheck_interval.std();
        loop {
            self.may_have_changed(interval).await;
            judging.store(true, Ordering::Relaxed);
            if !self.stands().await {
                return;
            }
            judging.store(false, Ordering::Relaxed);
        }
    }

    /// Sends JSON lines until they end or have to. Then the connection is cut,
    /// and what was not sent yet stays here.
    pub fn answer(self, lines: mpsc::Receiver<io::Result<Bytes>>) -> Response {
        let judging = Arc::new(AtomicBool::new(false));
        let mut response = Response::new(Body::from_stream(Lines {
            cut: Box::pin(self.cut(judging.clone())),
            judging,
            lines,
        }));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-ndjson"),
        );
        response
    }
}

struct Lines {
    cut: Pin<Box<dyn Future<Output = ()> + Send>>,
    judging: Arc<AtomicBool>,
    lines: mpsc::Receiver<io::Result<Bytes>>,
}

impl Stream for Lines {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // First, so that no line follows the end. An error of the
        // body ends the connection, and the stream is not asked again.
        if self.cut.as_mut().poll(cx).is_ready() {
            tracing::debug!("a long answer was cut");
            return Poll::Ready(Some(Err(io::Error::other("cut"))));
        }
        // What was read ahead waits for the judgement, which wakes this.
        if self.judging.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        self.lines.poll_recv(cx)
    }
}
