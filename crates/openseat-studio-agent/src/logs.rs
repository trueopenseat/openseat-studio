//! The two log rings of the agent: its own lines and the output of the
//! product. They never mix (AGNT-06).

use openseat_studio_types::agent::AgentLogStream;
use openseat_studio_types::api::LogLineView;
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::watch;

/// The size of a ring until the server names one.
const FIRST_SIZE: usize = 4 * 1024 * 1024;
/// A longer line is cut into several.
const MAX_LINE: usize = 16 * 1024;

/// One line.
#[derive(Clone, Debug)]
pub struct Line {
    at: Timestamp,
    /// Where it comes from.
    pub stream: AgentLogStream,
    /// The line without its end.
    pub text: String,
}

impl Line {
    /// The bytes that it counts as in a tail.
    fn len(&self) -> usize {
        self.text.len() + 1
    }

    /// The line as a stream of the kind `log` carries it: the JSON of a
    /// [`LogLineView`] and a line feed.
    pub fn encode(&self, into: &mut Vec<u8>) {
        let stream = match self.stream {
            AgentLogStream::Stdout => "stdout",
            AgentLogStream::Stderr => "stderr",
            AgentLogStream::Log => "log",
        };
        let view = LogLineView {
            at: self.at,
            stream: stream.to_owned(),
            text: self.text.clone(),
        };
        // A struct of texts always has a JSON form.
        if serde_json::to_writer(&mut *into, &view).is_ok() {
            into.push(b'\n');
        }
    }
}

struct Inner {
    lines: VecDeque<Line>,
    /// The number of the first line in the ring.
    first: u64,
    /// The memory of the lines.
    size: usize,
    max: usize,
    /// A text that is never kept.
    masked: Option<String>,
}

/// A bounded log in memory. The oldest lines go first.
#[derive(Clone)]
pub struct Ring {
    inner: Arc<Mutex<Inner>>,
    next: watch::Sender<u64>,
}

impl Default for Ring {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                lines: VecDeque::new(),
                first: 0,
                size: 0,
                max: FIRST_SIZE,
                masked: None,
            })),
            next: watch::Sender::new(0),
        }
    }
}

const fn memory(line: &Line) -> usize {
    line.text.len() + size_of::<Line>()
}

impl Inner {
    fn trim(&mut self) {
        while self.size > self.max
            && let Some(line) = self.lines.pop_front()
        {
            self.size -= memory(&line);
            self.first += 1;
        }
    }
}

impl Ring {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the ring the size that the server chose.
    pub fn resize(&self, bytes: u64) {
        let mut inner = self.lock();
        inner.max = usize::try_from(bytes).unwrap_or(usize::MAX);
        inner.trim();
    }

    /// Never keeps this text in a line that comes from now on.
    pub fn mask(&self, secret: String) {
        self.lock().masked = Some(secret);
    }

    /// Adds one line.
    pub fn push(&self, stream: AgentLogStream, text: &str) {
        let next = {
            let mut inner = self.lock();
            let text = match &inner.masked {
                Some(secret) if text.contains(secret) => text.replace(secret, "[masked]"),
                _ => text.to_owned(),
            };
            let line = Line {
                at: SystemClock.now(),
                stream,
                text,
            };
            inner.size += memory(&line);
            inner.lines.push_back(line);
            inner.trim();
            inner.first + inner.lines.len() as u64
        };
        self.next.send_replace(next);
    }

    /// The number of the first line of the last `bytes` bytes.
    pub fn tail(&self, bytes: u64) -> u64 {
        let inner = self.lock();
        let mut left = bytes;
        let mut number = inner.first + inner.lines.len() as u64;
        for line in inner.lines.iter().rev() {
            let Some(rest) = left.checked_sub(line.len() as u64) else {
                break;
            };
            left = rest;
            number -= 1;
        }
        number
    }

    /// Lines from a number on, about `bytes` of them, and the number to go
    /// on with. Lines that the ring dropped are passed over.
    pub fn read(&self, from: u64, bytes: usize) -> (Vec<Line>, u64) {
        let inner = self.lock();
        let from = from.max(inner.first);
        let skip = usize::try_from(from - inner.first).unwrap_or(usize::MAX);
        let mut taken = 0;
        let lines: Vec<Line> = inner
            .lines
            .iter()
            .skip(skip)
            .take_while(|line| {
                let fits = taken == 0 || taken + line.len() <= bytes;
                taken += line.len();
                fits
            })
            .cloned()
            .collect();
        let next = from + lines.len() as u64;
        (lines, next)
    }

    /// The number of the next line, as it grows.
    pub fn follow(&self) -> watch::Receiver<u64> {
        self.next.subscribe()
    }

    /// Reads the output of the product into the ring until it ends.
    pub async fn capture<R: AsyncRead + Unpin>(&self, stream: AgentLogStream, output: R) {
        let mut output = BufReader::with_capacity(MAX_LINE, output);
        let mut line = Vec::new();
        // Whether the last push was a part of a line and not its end.
        let mut cut = false;
        loop {
            let (used, ended) = match output.fill_buf().await {
                Ok([]) | Err(_) => break,
                Ok(bytes) => {
                    let room = MAX_LINE - line.len();
                    let end = bytes.iter().take(room).position(|b| *b == b'\n');
                    let used = end.map_or(bytes.len().min(room), |at| at + 1);
                    line.extend_from_slice(&bytes[..used]);
                    (used, end.is_some())
                }
            };
            output.consume(used);
            if ended {
                line.pop();
            }
            if ended || line.len() >= MAX_LINE {
                if !(ended && cut && line.is_empty()) {
                    self.push(stream, &String::from_utf8_lossy(&line));
                }
                cut = !ended;
                line.clear();
            }
        }
        if !line.is_empty() {
            self.push(stream, &String::from_utf8_lossy(&line));
        }
    }
}

/// Where the lines of the agent go: its standard error, which the backend
/// keeps, and its own ring.
pub struct Tee(pub Ring);

impl Write for Tee {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for line in String::from_utf8_lossy(bytes).lines() {
            self.0.push(AgentLogStream::Log, line);
        }
        // Nobody can be told that the standard error is gone.
        let _ = io::stderr().write_all(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(ring: &Ring, from: u64) -> Vec<String> {
        let (lines, _) = ring.read(from, usize::MAX);
        lines.into_iter().map(|l| l.text).collect()
    }

    #[tokio::test]
    async fn output_becomes_lines_and_the_oldest_go() {
        let ring = Ring::default();
        let long = "x".repeat(MAX_LINE + 5);
        let full = "y".repeat(MAX_LINE);
        let output = format!("one\n\ntwo\n{long}\n{full}\nlast");
        ring.capture(AgentLogStream::Stdout, output.as_bytes())
            .await;
        let lines = texts(&ring, 0);
        assert_eq!(lines[..3], ["one", "", "two"]);
        assert_eq!(lines[3].len(), MAX_LINE);
        assert_eq!(lines[4..], ["xxxxx", &full, "last"]);

        assert_eq!(texts(&ring, ring.tail(5)), ["last"]);
        assert_eq!(texts(&ring, ring.tail(4)).len(), 0);
        assert_eq!(ring.tail(u64::MAX), 0);

        let line = size_of::<Line>() as u64;
        ring.resize(2 * line + 4);
        assert_eq!(texts(&ring, 0), ["last"], "older ones went");
        assert_eq!(*ring.follow().borrow(), 7);
    }

    #[test]
    fn a_read_goes_on_where_the_last_one_ended() {
        let ring = Ring::default();
        for n in 0..4 {
            ring.push(AgentLogStream::Log, &format!("l{n}"));
        }
        let (lines, next) = ring.read(0, 6);
        assert_eq!((lines.len(), next), (2, 2));
        let (lines, next) = ring.read(next, 1);
        assert_eq!((lines.len(), next), (1, 3), "one line always fits");
        assert_eq!(ring.read(4, 100).1, 4);
    }

    #[test]
    fn a_masked_text_is_not_kept() {
        let ring = Ring::default();
        ring.mask("5ecret".into());
        ring.push(AgentLogStream::Stderr, "token=5ecret&x");
        assert_eq!(texts(&ring, 0), ["token=[masked]&x"]);
        let mut bytes = Vec::new();
        ring.read(0, 100).0[0].encode(&mut bytes);
        let view: LogLineView = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            (view.stream.as_str(), bytes.last()),
            ("stderr", Some(&b'\n'))
        );
    }
}
