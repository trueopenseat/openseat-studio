//! The log of a session in pages. One connection to the helper carries one
//! answer, so a log is followed by asking again after the last line.

use super::{HelperClient, soon};
use crate::*;
use openseat_studio_types::helper::{Lines, LogLine, SessionLogs, SessionStatus};
use std::collections::VecDeque;
use std::time::Duration;

/// The time between two questions about a log that has no more for now.
const WAIT: Duration = Duration::from_secs(1);

pub struct Pages {
    helper: HelperClient,
    object: ObjectRef,
    query: LogQuery,
    lines: VecDeque<LogLine>,
    cursor: Option<String>,
    /// The object is gone, or nothing more is wanted.
    ended: bool,
    /// Without `follow` the log ends at the first page that adds nothing.
    /// A session that writes without a pause would never let it end, so the
    /// lines from after the question are left out.
    until: openseat_studio_types::Timestamp,
}

impl Pages {
    /// Asks for the first page, so that a helper that is not there is an
    /// error and no empty log.
    pub async fn open(helper: HelperClient, object: ObjectRef, query: LogQuery) -> Result<Self> {
        use openseat_studio_types::time::{Clock, SystemClock};
        let mut pages = Self {
            helper,
            object,
            query,
            lines: VecDeque::new(),
            cursor: None,
            ended: false,
            until: SystemClock.now(),
        };
        pages.fetch().await?;
        Ok(pages)
    }

    async fn fetch(&mut self) -> Result<()> {
        let first = self.cursor.is_none();
        let ask = SessionLogs {
            backend: self.object.backend.clone(),
            object_name: self.object.name.clone(),
            nonce: self.object.nonce.clone(),
            since: self.query.since.filter(|_| first),
            tail: self.query.tail.filter(|_| first),
            cursor: self.cursor.clone(),
        };
        let code = ErrorCode::LauncherUnavailable;
        let Lines { lines, cursor } = self.helper.call(ask, soon(), code).await?;
        let more = !lines.is_empty() && cursor.is_some() && cursor != self.cursor;
        if cursor.is_some() {
            self.cursor = cursor;
        }
        self.lines = lines.into();
        if !self.query.follow {
            let late = self.lines.back().is_some_and(|l| l.at > self.until);
            self.ended = !more || late;
        }
        Ok(())
    }

    /// Whether nothing can be added to the log any more.
    async fn gone(&self) -> bool {
        let ask = SessionStatus {
            backend: self.object.backend.clone(),
            object_name: self.object.name.clone(),
            nonce: self.object.nonce.clone(),
        };
        let answer = self
            .helper
            .call(ask, soon(), ErrorCode::LauncherUnavailable)
            .await;
        matches!(answer, Ok(a) if a.status == ObjectStatus::Absent)
    }
}

impl Source<LogChunk> for Pages {
    fn next(&mut self) -> BoxFuture<'_, Option<Result<LogChunk>>> {
        Box::pin(async move {
            loop {
                if let Some(line) = self.lines.pop_front() {
                    return Some(Ok(LogChunk {
                        at: line.at,
                        stream: line.stream,
                        bytes: format!("{}\n", line.text).into_bytes(),
                    }));
                }
                if self.ended {
                    return None;
                }
                if let Err(e) = self.fetch().await {
                    self.ended = true;
                    return Some(Err(e));
                }
                if self.lines.is_empty() && self.query.follow {
                    if self.gone().await {
                        return None;
                    }
                    tokio::time::sleep(WAIT).await;
                }
            }
        })
    }
}
