//! The start-up log of a generation (BKND-03): what the backend printed, its
//! events and the agent's own lines until the product is ready. It is kept
//! in the store, so a session that failed to start still says why when its
//! object is gone.

use super::worker::reference;
use super::{Lifecycle, ask, lock};
use openseat_studio_launch::{LogQuery, LogStream};
use openseat_studio_store::model::{SessionObject, StartupLog};
use openseat_studio_types::api::LogLineView;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::kubernetes::pod::{ENDED_BY_CLUSTER, ENDED_BY_LIMIT};
use openseat_studio_types::launcher::{ObjectRef, ObjectStatus};
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::time::Timestamp;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

/// The most lines that one copy asks of a backend.
const COPY_LINES: u32 = 10_000;

/// How long the end of a session may wait for the word of the cluster.
const WORD: Duration = Duration::from_secs(10);

pub(super) type Tails = HashMap<(SessionId, u32), Arc<tokio::sync::Mutex<Tail>>>;

/// The log of one generation that is starting.
#[derive(Default)]
pub(super) struct Tail {
    /// The backend's own log, as the last copy found it. Each copy is whole
    /// and takes the place of the one before.
    copied: Vec<LogLineView>,
    /// Everything else, in the order of arrival.
    others: Vec<LogLineView>,
    truncated: bool,
    /// Whether what the store has was read.
    read: bool,
    stored: Vec<LogLineView>,
}

/// What a line counts as: its text and a line feed.
fn size(line: &LogLineView) -> u64 {
    line.text.len() as u64 + 1
}

/// Drops the oldest lines until the rest fits. One line that alone is too
/// long keeps its end.
fn cut(lines: &mut Vec<LogLineView>, limit: u64) -> bool {
    let mut left = limit;
    let mut keep = 0;
    for line in lines.iter().rev() {
        let Some(rest) = left.checked_sub(size(line)) else {
            break;
        };
        left = rest;
        keep += 1;
    }
    if keep == lines.len() {
        return false;
    }
    if keep == 0
        && let Some(line) = lines.last_mut()
    {
        let room = usize::try_from(limit.saturating_sub(1)).unwrap_or(usize::MAX);
        let mut from = line.text.len().saturating_sub(room);
        while !line.text.is_char_boundary(from) {
            from += 1;
        }
        line.text.drain(..from);
        keep = 1;
    }
    lines.drain(..lines.len() - keep);
    true
}

impl Tail {
    fn add(&mut self, lines: impl Iterator<Item = LogLineView>, limit: u64) {
        self.others.extend(lines);
        self.truncated |= cut(&mut self.others, limit);
    }

    /// Takes a new copy of the backend's log.
    fn copy(&mut self, lines: Vec<LogLineView>, cut_already: bool) {
        // The object may be gone, and then the last copy is the one that
        // counts.
        if lines.is_empty() {
            return;
        }
        if self.copied.is_empty() {
            // What the store had before a restart holds the lines of an
            // earlier copy. They come again now, perhaps with another time.
            let mut again: HashMap<(String, String), usize> = HashMap::new();
            for line in &lines {
                *again
                    .entry((line.stream.clone(), line.text.clone()))
                    .or_default() += 1;
            }
            let (others, stored) = (&mut self.others, &self.stored);
            others.retain(|line| {
                let old = stored.contains(line);
                match again.get_mut(&(line.stream.clone(), line.text.clone())) {
                    Some(count) if old && *count > 0 => {
                        *count -= 1;
                        false
                    }
                    _ => true,
                }
            });
        }
        self.copied = lines;
        self.truncated |= cut_already;
    }

    /// The lines as they are stored: by time, and otherwise as they came.
    fn whole(&mut self, limit: u64) -> Vec<LogLineView> {
        let mut lines: Vec<_> = self.copied.iter().chain(&self.others).cloned().collect();
        lines.sort_by_key(|line| line.at);
        self.truncated |= cut(&mut lines, limit);
        lines
    }
}

/// Puts `[masked]` in the place of each text with the form of an agent
/// secret. No agent logs one; this is the second line of defence.
fn masked(text: &str) -> String {
    const SECRET: usize = 43;
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = ["oss_agl_", "oss_agc_"]
        .iter()
        .filter_map(|prefix| rest.find(prefix))
        .min()
    {
        let (before, found) = rest.split_at(at);
        out.push_str(before);
        let end = "oss_agl_".len() + SECRET;
        let whole = found
            .as_bytes()
            .get("oss_agl_".len()..end)
            .is_some_and(|s| {
                s.iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            });
        let taken = if whole { end } else { "oss_agl_".len() };
        out.push_str(if whole { "[masked]" } else { &found[..taken] });
        rest = &found[taken..];
    }
    out.push_str(rest);
    out
}

pub(super) fn line(at: Timestamp, stream: &str, text: &str) -> LogLineView {
    LogLineView {
        at,
        stream: stream.to_owned(),
        text: masked(text),
    }
}

impl Lifecycle {
    fn log_limit(&self) -> u64 {
        self.parts.config.lifecycle.startup_log_bytes.get()
    }

    /// Works on the log of a generation that is still starting, and stores
    /// what changed. After the start nothing is added.
    async fn on_tail(
        &self,
        session: SessionId,
        generation: u32,
        work: impl FnOnce(&mut Tail),
    ) -> Result<()> {
        let key = (session, generation);
        let tail = self.memory().tails.entry(key).or_default().clone();
        let mut tail = tail.lock().await;
        let store = &self.parts.store;
        let open = store.session(session).await?.is_some_and(|s| {
            s.generation == generation
                && matches!(
                    s.state,
                    SessionState::Pending
                        | SessionState::Starting
                        | SessionState::Stopping
                        | SessionState::Deleting
                )
        });
        if !open {
            self.memory().tails.remove(&key);
            return Ok(());
        }
        if !tail.read {
            if let Some(log) = store.startup_log(session, generation).await? {
                tail.others = serde_json::from_value(log.tail).map_err(|error| {
                    tracing::error!(%error, %session, "a stored start-up log cannot be read");
                    Error::of(ErrorCode::StoreUnavailable)
                })?;
                tail.truncated = log.truncated;
                tail.stored = tail.others.clone();
            }
            tail.read = true;
        }
        work(&mut tail);
        let lines = tail.whole(self.log_limit());
        if lines == tail.stored {
            return Ok(());
        }
        let log = StartupLog {
            session_id: session,
            generation,
            tail: serde_json::to_value(&lines)
                .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?,
            truncated: tail.truncated,
            updated_at: self.now(),
        };
        self.watched(store.put_startup_log(log).await)?;
        tail.stored = lines;
        Ok(())
    }

    /// Adds lines that came at one time.
    pub(super) async fn log_lines(
        &self,
        session: SessionId,
        generation: u32,
        at: Timestamp,
        stream: &str,
        lines: &[String],
    ) -> Result<()> {
        let limit = self.log_limit();
        self.on_tail(session, generation, |tail| {
            tail.add(lines.iter().map(|text| line(at, stream, text)), limit);
        })
        .await
    }

    /// Adds a line of the Studio itself. A log that cannot be written stops
    /// nothing.
    pub(super) async fn log_note(&self, session: &Session, text: String) {
        let (id, generation, now) = (session.id, session.generation, self.now());
        let added = self.log_lines(id, generation, now, "system", &[text]).await;
        if let Err(error) = added {
            tracing::warn!(%error, session = %id, "a line was not added to the start-up log");
        }
    }

    /// Copies what the backend printed for the object. A backend that does
    /// not answer keeps nothing from going on.
    pub(super) async fn copy_log(&self, session: &Session, row: &SessionObject) {
        let copied = async {
            let Some(nonce) = row.nonce.clone() else {
                return Ok(());
            };
            let object = ObjectRef {
                backend: row.backend.clone(),
                name: row.object_name.clone(),
                nonce,
            };
            let (lines, truncated) = self.backend_lines(object, COPY_LINES, None).await?;
            self.on_tail(session.id, session.generation, |tail| {
                tail.copy(lines, truncated);
            })
            .await
        };
        if let Err(error) = copied.await {
            tracing::warn!(%error, session = %session.id, "the log of an object was not copied");
        }
    }

    /// The last lines of the backend's log of an object, and whether older
    /// ones were dropped for their size.
    pub(super) async fn backend_lines(
        &self,
        object: ObjectRef,
        most: u32,
        since: Option<Timestamp>,
    ) -> Result<(Vec<LogLineView>, bool)> {
        let launcher = self.parts.backends.get(&object.backend)?;
        let query = LogQuery {
            since,
            tail: Some(most),
            follow: false,
        };
        // A reader may see more of a log than is stored, but not without end.
        let limit = self.log_limit().max(1 << 20);
        ask(async {
            let mut source = launcher.logs(object, query).await?;
            let mut lines: VecDeque<LogLineView> = VecDeque::new();
            let (mut held, mut truncated) = (0, false);
            while let Some(chunk) = source.next().await {
                let chunk = chunk?;
                let stream = match chunk.stream {
                    LogStream::Stdout => "stdout",
                    LogStream::Stderr => "stderr",
                    LogStream::System => "system",
                };
                let text = chunk.bytes.strip_suffix(b"\n").unwrap_or(&chunk.bytes);
                for part in text.split(|b| *b == b'\n') {
                    let line = line(chunk.at, stream, &String::from_utf8_lossy(part));
                    held += size(&line);
                    lines.push_back(line);
                }
                while held > limit
                    && lines.len() > 1
                    && let Some(oldest) = lines.pop_front()
                {
                    held -= size(&oldest);
                    truncated = true;
                }
            }
            Ok((lines.into(), truncated))
        })
        .await
    }

    /// What the backend itself said last in the newest copy of its log, where
    /// that begins with a code of the Studio (LCON-05).
    pub(super) async fn verdict_of_backend(&self, session: &Session) -> Option<String> {
        let key = (session.id, session.generation);
        let tail = self.memory().tails.get(&key).cloned()?;
        let tail = tail.lock().await;
        let last = tail.copied.iter().rev().find(|l| l.stream == "system")?;
        let (code, _) = last.text.split_once(": ")?;
        code.parse::<ErrorCode>().ok().map(|_| last.text.clone())
    }

    /// Why the cluster ended the pod of a session that ran, or a limit of the
    /// session did. Nothing where its program ended by itself, and where the
    /// cluster does not say.
    pub(super) async fn ended_by_cluster(&self, row: &SessionObject) -> Option<String> {
        if !self.runs_pods(&row.backend) {
            return None;
        }
        let object = reference(row, row.nonce.clone()?);
        let asked = async {
            let (lines, _) = self.backend_lines(object.clone(), 1, None).await.ok()?;
            if let Some(line) = lines.iter().rev().find(|l| l.stream == "system") {
                let (_, why) = line.text.split_once(": ")?;
                let own = [ENDED_BY_CLUSTER, ENDED_BY_LIMIT];
                return own
                    .iter()
                    .any(|o| why.starts_with(o))
                    .then(|| why.to_owned());
            }
            let is_gone = self.status_at(object).await == Ok(ObjectStatus::Absent);
            is_gone.then(|| format!("{ENDED_BY_CLUSTER}the pod is not there any more."))
        };
        tokio::time::timeout(WORD, asked).await.ok().flatten()
    }

    /// Ends the log of a generation. What is stored stays.
    pub(super) fn close_log(&self, session: SessionId, generation: u32) {
        lock(&self.memory).tails.remove(&(session, generation));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: i64, text: &str) -> LogLineView {
        line(Timestamp::from_millis(ms), "stderr", text)
    }

    fn texts(lines: &[LogLineView]) -> Vec<&str> {
        lines.iter().map(|l| l.text.as_str()).collect()
    }

    #[test]
    fn the_oldest_whole_lines_go_first() {
        let mut lines = vec![at(1, "aaaa"), at(2, "bb"), at(3, "cc")];
        assert!(!cut(&mut lines.clone(), 11));
        assert!(cut(&mut lines, 10));
        assert_eq!(texts(&lines), ["bb", "cc"]);
        let mut long = vec![at(1, "x"), at(2, "ab\u{e9}cd")];
        assert!(cut(&mut long, 4));
        assert_eq!(texts(&long), ["cd"], "at the boundary of a character");
    }

    #[test]
    fn a_copy_after_a_restart_brings_no_line_twice() {
        let stored = vec![at(1, "one"), at(1, "one"), at(2, "note")];
        let mut tail = Tail {
            others: stored.clone(),
            stored,
            ..Tail::default()
        };
        tail.copy(vec![at(9, "one"), at(9, "one"), at(9, "two")], false);
        assert_eq!(texts(&tail.whole(99)), ["note", "one", "one", "two"]);
        // An object that is gone has no log, and the last copy stands.
        tail.copy(Vec::new(), false);
        assert_eq!(tail.whole(99).len(), 4);
    }

    #[test]
    fn a_secret_is_masked_wherever_it_stands() {
        let secret = "k".repeat(43);
        let text = format!("a oss_agl_{secret} b oss_agc_{secret}. oss_agl_short");
        assert_eq!(masked(&text), "a [masked] b [masked]. oss_agl_short");
    }
}
