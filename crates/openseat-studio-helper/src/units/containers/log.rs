//! The lines of a container (CNTR-06). Podman keeps them with a time each,
//! and the two outputs apart.

use super::ask::Call;
use super::ask::Output;
use super::engine::Engine;
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::{Lines, LogLine};
use openseat_studio_types::launcher::{LogQuery, LogStream, ObjectRef};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The most text in one answer, as it stands in the frame of the reply.
const MAX_ANSWER: usize = 512 * 1024;

/// A place in a log: a time as Podman writes it, and how many lines of that
/// time were given already.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Place {
    at: String,
    given: usize,
}

impl Place {
    fn parse(text: &str) -> Option<Self> {
        let (at, given) = text.split_once('/')?;
        stamp(at)?;
        Some(Self {
            at: at.to_owned(),
            given: given.parse().ok()?,
        })
    }
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.at, self.given)
    }
}

/// `2026-01-02T03:04:05.000000000+00:00`, cut to milliseconds.
fn stamp(text: &str) -> Option<Timestamp> {
    let zone = text
        .strip_suffix("+00:00")
        .or_else(|| text.strip_suffix('Z'))?;
    let (seconds, part) = zone.split_once('.').unwrap_or((zone, "0"));
    if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Timestamp::parse(&format!("{seconds}.{:0<3.3}Z", part)).ok()
}

/// The lines of one output, each with the text of its time.
fn lines(text: &[u8], stream: LogStream, cut: bool) -> Vec<(String, LogLine)> {
    let text = String::from_utf8_lossy(text);
    let mut all: Vec<&str> = text.split_inclusive('\n').collect();
    if cut {
        // The last one is not whole.
        all.pop();
    }
    let read = all.into_iter().filter_map(|line| {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let (at, text) = line.split_once(' ').unwrap_or((line, ""));
        Some((
            at.to_owned(),
            LogLine {
                at: stamp(at)?,
                stream,
                text: text.to_owned(),
            },
        ))
    });
    read.collect()
}

/// One page of the log in the order of time. A place in the page goes on
/// after its last line.
///
/// Where an output was cut, the page ends with the last whole line of it:
/// what the other one says after that comes later.
fn page(answer: &Output, tail: Option<u32>, from: Option<Place>) -> Lines {
    let mut all = lines(&answer.text, LogStream::Stdout, answer.cut);
    let other = lines(&answer.words, LogStream::Stderr, answer.words_cut);
    let ends = [(&all, answer.cut), (&other, answer.words_cut)].map(|(lines, cut)| {
        let last = lines.last().filter(|_| cut);
        last.map(|l| l.0.clone())
    });
    all.extend(other);
    for end in ends.into_iter().flatten() {
        all.retain(|l| l.0 <= end);
    }
    all.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(from) = &from {
        let before = all.iter().take_while(|l| l.0 < from.at).count();
        let same = all[before..].iter().take_while(|l| l.0 == from.at).count();
        all.drain(..before + same.min(from.given));
    }
    if let Some(tail) = tail {
        let skip = all.len().saturating_sub(tail as usize);
        all.drain(..skip);
    }
    let mut size = 0;
    let mut place = from;
    let mut lines = Vec::new();
    for (at, line) in all {
        size += serde_json::to_string(&line).map_or(0, |t| t.len());
        if size > MAX_ANSWER && !lines.is_empty() {
            break;
        }
        place = Some(match place.take() {
            Some(last) if last.at == at => Place {
                given: last.given + 1,
                ..last
            },
            _ => Place { at, given: 1 },
        });
        lines.push(line);
    }
    Lines {
        lines,
        cursor: place.map(|p| p.to_string()),
    }
}

impl Engine {
    pub async fn logs(
        self: &Arc<Self>,
        object: &ObjectRef,
        query: &LogQuery,
        cursor: Option<&str>,
    ) -> Result<Lines> {
        let code = ErrorCode::LauncherUnavailable;
        let from = match cursor {
            Some(text) => Some(
                Place::parse(text)
                    .ok_or_else(|| Error::new(code, "The place in the log cannot be read."))?,
            ),
            None => None,
        };
        let limit = Instant::now() + Duration::from_secs(9);
        let call = Call::reading(limit);
        let Some((who, id, _place)) = self.container_of(object, call).await? else {
            return Ok(Lines {
                lines: Vec::new(),
                cursor: cursor.map(str::to_owned),
            });
        };
        let mut args = vec!["logs".to_owned(), "--timestamps".into()];
        // The place is the later one, for it was given by the same question.
        if let Some(from) = &from {
            args.push(format!("--since={}", from.at));
        } else if let Some(since) = query.since {
            args.push(format!("--since={since}"));
        }
        if let Some(tail) = query.tail {
            args.push(format!("--tail={tail}"));
        }
        args.push(id);
        let ask = self.ask(call).with_both_outputs();
        let answer = ask.podman(&who, &args).await?;
        if answer.status != Some(0) && !answer.cut && !answer.words_cut {
            return Err(ask.refused("logs", &answer));
        }
        Ok(page(&answer, query.tail, from))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(text: &str, words: &str, cut: bool) -> Output {
        Output {
            status: Some(0),
            text: text.into(),
            words: words.into(),
            cut,
            words_cut: false,
        }
    }

    fn at(n: u32) -> String {
        format!("2026-01-02T03:04:05.{n:09}+00:00")
    }

    fn texts(lines: &Lines) -> Vec<&str> {
        lines.lines.iter().map(|l| l.text.as_str()).collect()
    }

    #[test]
    fn two_outputs_become_one_log_in_the_order_of_time() {
        let out = format!("{} a\n{} c\n", at(1), at(3));
        let err = format!("{} b\n{} \n", at(2), at(4));
        let all = page(&output(&out, &err, false), None, None);
        assert_eq!(texts(&all), ["a", "b", "c", ""]);
        assert_eq!(all.lines[1].stream, LogStream::Stderr);
        assert_eq!(all.lines[0].at.to_string(), "2026-01-02T03:04:05.000Z");
        assert_eq!(all.cursor.unwrap(), format!("{}/1", at(4)));
        let last = page(&output(&out, &err, false), Some(2), None);
        assert_eq!(texts(&last), ["c", ""]);
    }

    /// Lines can have the same time, and the question gives them again.
    #[test]
    fn a_page_goes_on_after_the_last_line_that_was_given() {
        let first = format!("{0} a\n{0} b\n", at(1));
        let one = page(&output(&first, "", false), None, None);
        let place = Place::parse(one.cursor.as_deref().unwrap());
        assert_eq!(place.as_ref().unwrap().given, 2);
        let more = format!("{first}{0} c\n{1} d\n", at(1), at(2));
        let two = page(&output(&more, "", false), None, place.clone());
        assert_eq!(texts(&two), ["c", "d"]);
        let none = page(&output(&first, "", false), None, place.clone());
        assert!(none.lines.is_empty());
        assert_eq!(none.cursor, place.map(|p| p.to_string()));
    }

    #[test]
    fn a_log_that_was_cut_loses_nothing() {
        let out = format!("{} a\n{} half", at(1), at(2));
        let err = format!("{} x\n{} y\n", at(1), at(3));
        let one = page(&output(&out, &err, true), None, None);
        assert_eq!(texts(&one), ["a", "x"]);
        for bad in ["", "x/1", "2026-01-02T03:04:05Z/x", "--all/1"] {
            assert_eq!(Place::parse(bad), None, "{bad}");
        }
        assert!(Place::parse("2026-01-02T03:04:05Z/1").is_some());
    }

    /// The other output is as long as it likes, and is cut like the first.
    #[test]
    fn a_page_ends_where_either_output_was_cut() {
        let out = format!("{} a\n{} c\n", at(1), at(4));
        let err = format!("{} b\n{} half", at(2), at(3));
        let cut = Output {
            words_cut: true,
            ..output(&out, &err, false)
        };
        let one = page(&cut, None, None);
        assert_eq!(texts(&one), ["a", "b"]);
        // The next question begins at the last line that was given.
        let place = Place::parse(one.cursor.as_deref().unwrap());
        let rest = format!("{} b\n{} half and more\n", at(2), at(3));
        let two = page(
            &output(&format!("{} c\n", at(4)), &rest, false),
            None,
            place,
        );
        assert_eq!(texts(&two), ["half and more", "c"]);
        let both = Output {
            words_cut: true,
            ..output(&format!("{} a\n{} x", at(1), at(9)), &err, true)
        };
        assert_eq!(texts(&page(&both, None, None)), ["a"]);
    }
}
