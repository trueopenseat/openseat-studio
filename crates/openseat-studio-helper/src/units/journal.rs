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

/// The question to `journalctl`: what the processes of this incarnation
/// wrote, and what systemd wrote about it.
fn arguments(nonce: &str, query: &LogQuery, cursor: Option<&str>) -> Result<Vec<String>> {
    if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(unavailable());
    }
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
        format!("_SYSTEMD_INVOCATION_ID={nonce}"),
        "+".into(),
        format!("INVOCATION_ID={nonce}"),
        "_PID=1".into(),
    ]);
    Ok(arguments)
}

/// Reads the lines, the oldest first, up to the size of an answer. The
/// cursor in the answer goes on after its last line.
pub async fn read(nonce: &str, query: &LogQuery, cursor: Option<&str>) -> Result<Lines> {
    let arguments = arguments(nonce, query, cursor)?;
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
            .and_then(|e| serde_json::from_slice(e).ok())
            .and_then(|e| line(&e))
        else {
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
    fn a_question_names_one_incarnation_and_takes_no_foreign_text() {
        let nonce = "0123456789abcdef".repeat(2);
        let query = LogQuery {
            since: Some(Timestamp::from_millis(12_034)),
            tail: Some(10),
            follow: false,
        };
        let asked = arguments(&nonce, &query, Some("s=ab;i=1f")).unwrap();
        for word in ["--after-cursor=s=ab;i=1f", "--since=@12.034", "--lines=10"] {
            assert!(asked.iter().any(|a| a == word), "{word}");
        }
        assert!(arguments("", &query, None).is_err());
        assert!(arguments(&"--help  ".repeat(4), &query, None).is_err());
        for bad in ["", "a b", "a\n", &"a".repeat(513)] {
            assert!(arguments(&nonce, &query, Some(bad)).is_err(), "{bad:?}");
        }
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
