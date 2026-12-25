//! The lines of one incarnation of a unit in the journal (SYSD-06).

use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::{Lines, LogLine};
use openseat_studio_types::launcher::{LogQuery, LogStream};
use serde_json::Value;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;

const JOURNALCTL: &str = "/usr/bin/journalctl";
/// The most text in one answer, as it stands in the frame of the reply.
const MAX_ANSWER: usize = 512 * 1024;
/// The most that is read of the journal for one answer.
const MAX_READ: u64 = 8 * 1024 * 1024;
const MAX_CURSOR: usize = 512;

fn unavailable() -> Error {
    Error::new(
        ErrorCode::LauncherUnavailable,
        "The journal of the host cannot be read.",
    )
}

/// The unit whose lines are read.
pub struct Incarnation {
    pub unit: String,
    pub nonce: String,
    pub since: Timestamp,
}

impl Incarnation {
    /// The journal can lose the invocation of a process that has ended
    /// before its line was looked at, but not its unit. Such a line belongs
    /// to this incarnation unless it is from before it.
    fn has(&self, entry: &Value, line: &LogLine) -> bool {
        let of = ["_SYSTEMD_INVOCATION_ID", "INVOCATION_ID"];
        match of.iter().find_map(|name| entry[*name].as_str()) {
            Some(id) => id == self.nonce,
            None => line.at >= self.since,
        }
    }
}

/// The question to `journalctl`: what the processes of the unit wrote, and
/// what systemd wrote about it.
fn arguments(unit: &str, query: &LogQuery, cursor: Option<&str>) -> Result<Vec<String>> {
    let mut arguments: Vec<String> = ["--no-pager", "--quiet", "--all", "--output=json"]
        .map(String::from)
        .into();
    if let Some(cursor) = cursor {
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'=' | b';' | b'-');
        if cursor.is_empty() || cursor.len() > MAX_CURSOR || !cursor.bytes().all(plain) {
            return Err(unavailable());
        }
        arguments.push(format!("--after-cursor={cursor}"));
    }
    if let Some(since) = query.since {
        let ms = since.millis().max(0);
        arguments.push(format!("--since=@{}.{:03}", ms / 1000, ms % 1000));
    }
    if let Some(tail) = query.tail {
        arguments.push(format!("--lines={tail}"));
    }
    arguments.extend([
        format!("_SYSTEMD_UNIT={unit}"),
        "+".into(),
        format!("UNIT={unit}"),
        "_PID=1".into(),
    ]);
    Ok(arguments)
}

/// Reads the lines, the oldest first, up to the size of an answer. The
/// cursor in the answer goes on after its last line.
pub async fn read(of: &Incarnation, query: &LogQuery, cursor: Option<&str>) -> Result<Lines> {
    let arguments = arguments(&of.unit, query, cursor)?;
    let mut child = Command::new(JOURNALCTL)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            tracing::error!(error = %e, "journalctl cannot be run");
            unavailable()
        })?;
    let output = child.stdout.take().ok_or_else(unavailable)?;
    let mut reader = BufReader::new(output.take(MAX_READ));
    let mut answer = Lines {
        lines: Vec::new(),
        cursor: cursor.map(str::to_owned),
    };
    let mut size = 0;
    let mut entry = Vec::new();
    loop {
        entry.clear();
        let read = reader.read_until(b'\n', &mut entry).await;
        if read.map_err(|_| unavailable())? == 0 {
            break;
        }
        // The last entry of a journal that is longer than one answer can be
        // cut; the next question starts with it.
        let Some((line, at)) = entry
            .strip_suffix(b"\n")
            .and_then(|e| serde_json::from_slice::<Value>(e).ok())
            .and_then(|e| line(&e).map(|(line, at)| (of.has(&e, &line).then_some(line), at)))
        else {
            continue;
        };
        let Some(line) = line else {
            answer.cursor = Some(at);
            continue;
        };
        size += serde_json::to_string(&line).map_or(0, |t| t.len());
        if size > MAX_ANSWER {
            if answer.lines.is_empty() {
                // One entry that fits in no answer: its place is kept.
                answer.lines.push(LogLine {
                    text: "(a line that is too long)".into(),
                    ..line
                });
                answer.cursor = Some(at);
            }
            return Ok(answer);
        }
        answer.lines.push(line);
        answer.cursor = Some(at);
    }
    let status = child.wait().await.map_err(|_| unavailable())?;
    // A journal without any entry of the unit is an empty answer.
    if status.success() || !answer.lines.is_empty() || status.code() == Some(1) {
        Ok(answer)
    } else {
        Err(unavailable())
    }
}

/// Lets the journal write down what it has received, so that the last words
/// of a unit that has just ended are found.
pub async fn settle() {
    let sync = Command::new(JOURNALCTL)
        .arg("--sync")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), sync).await;
}

/// One entry of `--output=json` with its cursor.
fn line(entry: &Value) -> Option<(LogLine, String)> {
    let micros: i64 = entry["__REALTIME_TIMESTAMP"].as_str()?.parse().ok()?;
    let text = match &entry["MESSAGE"] {
        Value::String(text) => text.clone(),
        // Bytes that are no text.
        Value::Array(bytes) => {
            let bytes = bytes
                .iter()
                .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()));
            String::from_utf8_lossy(&bytes.collect::<Option<Vec<_>>>()?).into_owned()
        }
        _ => String::new(),
    };
    let by_systemd = entry["_PID"] == "1";
    let line = LogLine {
        at: Timestamp::from_millis(micros / 1000),
        // The journal does not keep apart what came by the two outputs.
        stream: if by_systemd {
            LogStream::System
        } else {
            LogStream::Stdout
        },
        text,
    };
    Some((line, entry["__CURSOR"].as_str()?.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_question_names_one_unit_and_takes_no_foreign_text() {
        let query = LogQuery {
            since: Some(Timestamp::from_millis(12_034)),
            tail: Some(10),
            follow: false,
        };
        let asked = arguments("a.service", &query, Some("s=ab;i=1f")).unwrap();
        for word in ["--after-cursor=s=ab;i=1f", "--since=@12.034", "--lines=10"] {
            assert!(asked.iter().any(|a| a == word), "{word}");
        }
        for bad in ["", "a b", "a\n", &"a".repeat(513)] {
            assert!(
                arguments("a.service", &query, Some(bad)).is_err(),
                "{bad:?}"
            );
        }
    }

    /// Seen on a busy host: the lines of a short program had their unit and
    /// no invocation.
    #[test]
    fn a_line_without_an_invocation_is_judged_by_its_time() {
        let of = Incarnation {
            unit: "a.service".into(),
            nonce: "aa".into(),
            since: Timestamp::from_millis(5000),
        };
        let has = |id: Option<(&str, &str)>, micros: &str| {
            let mut entry = json!({"__REALTIME_TIMESTAMP": micros, "__CURSOR": "s=1"});
            if let Some((name, id)) = id {
                entry[name] = id.into();
            }
            of.has(&entry, &line(&entry).unwrap().0)
        };
        assert!(has(Some(("_SYSTEMD_INVOCATION_ID", "aa")), "5000000"));
        assert!(has(Some(("INVOCATION_ID", "aa")), "4000000"));
        assert!(!has(Some(("_SYSTEMD_INVOCATION_ID", "bb")), "5000000"));
        assert!(has(None, "5000000"));
        assert!(!has(None, "4999000"));
    }

    #[test]
    fn an_entry_becomes_a_line() {
        let entry = |message: Value, pid: &str| {
            json!({
                "__REALTIME_TIMESTAMP": "5000999", "__CURSOR": "s=1", "_PID": pid,
                "MESSAGE": message,
            })
        };
        let (said, cursor) = line(&entry("hello".into(), "77")).unwrap();
        assert_eq!(cursor, "s=1");
        assert_eq!(said.at, Timestamp::from_millis(5000));
        assert_eq!(
            (said.stream, said.text.as_str()),
            (LogStream::Stdout, "hello")
        );
        let (bytes, _) = line(&entry(json!([104, 255]), "1")).unwrap();
        assert_eq!(bytes.stream, LogStream::System);
        assert_eq!(bytes.text, "h\u{fffd}");
        assert!(line(&json!({"MESSAGE": "x"})).is_none());
    }
}
