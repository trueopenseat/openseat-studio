//! JSON with comments and trailing commas, for the files of strangers: a
//! configuration, its lockfile, the metadata of a Feature and the label of
//! an image (DCFG-01, step 4).
//!
//! It is written here because `serde_json` takes the last of two equal keys
//! without a word, and neither says how deep a file is nor in which order its
//! members stand.

use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;

/// The largest file.
pub const LARGEST: usize = 1 << 20;
/// How deep objects and arrays may be nested.
pub const DEEPEST: usize = 64;

/// Why a text is refused, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// What is wrong, as the end of a sentence.
    pub what: String,
    /// The line, from 1. Without it the problem is about the whole text.
    pub line: Option<usize>,
    /// The column in characters, from 1.
    pub column: Option<usize>,
}

impl Problem {
    fn whole(what: &str) -> Self {
        Self {
            what: what.into(),
            line: None,
            column: None,
        }
    }
}

/// A text that was read.
#[derive(Clone, Debug, PartialEq)]
pub struct Read {
    /// The value.
    pub value: Value,
    /// The names of the members of each object that is a member of the
    /// outermost one, as they stand in the file. The order of `features` and
    /// of `dependsOn` can matter for the order of installation.
    pub order: BTreeMap<String, Vec<String>>,
}

/// Reads a text.
pub fn read(text: &[u8]) -> Result<Read, Problem> {
    if text.len() > LARGEST {
        return Err(Problem::whole("is larger than 1 MiB"));
    }
    let text = std::str::from_utf8(text).map_err(|_| Problem::whole("is not UTF-8"))?;
    let mut reader = Reader {
        text,
        at: if text.starts_with('\u{feff}') { 3 } else { 0 },
        path: Vec::new(),
        order: BTreeMap::new(),
    };
    let value = reader.value(0)?;
    reader.space()?;
    if reader.at < text.len() {
        return Err(reader.problem("has something after its end"));
    }
    Ok(Read {
        value,
        order: reader.order,
    })
}

/// A number as an integer or as a float, for a crate beside this one can make
/// `serde_json` keep numbers as texts of any size (`arbitrary_precision`).
fn plain(number: &Number) -> Option<Value> {
    let whole = number.as_u64().map(Value::from);
    whole
        .or_else(|| number.as_i64().map(Value::from))
        .or_else(|| number.as_f64().map(Value::from))
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    /// The names of the members that lead to the present place, two at most.
    path: Vec<String>,
    order: BTreeMap<String, Vec<String>>,
}

impl Reader<'_> {
    fn problem_at(&self, at: usize, what: &str) -> Problem {
        let before = &self.text[..at];
        let start = before.rfind('\n').map_or(0, |n| n + 1);
        Problem {
            what: what.into(),
            line: Some(before.matches('\n').count() + 1),
            column: Some(before[start..].chars().count() + 1),
        }
    }

    fn problem(&self, what: &str) -> Problem {
        self.problem_at(self.at, what)
    }

    fn next(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    /// Goes over white space and comments.
    fn space(&mut self) -> Result<(), Problem> {
        loop {
            let rest = &self.text[self.at..];
            if rest.starts_with([' ', '\t', '\r', '\n']) {
                self.at += 1;
            } else if rest.starts_with("//") {
                self.at += rest.find('\n').unwrap_or(rest.len());
            } else if let Some(comment) = rest.strip_prefix("/*") {
                let Some(end) = comment.find("*/") else {
                    return Err(self.problem("has a comment without an end"));
                };
                self.at += end + 4;
            } else {
                return Ok(());
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Problem> {
        self.space()?;
        match self.next() {
            Some(b'{' | b'[') if depth == DEEPEST => {
                Err(self.problem("is nested more than 64 levels deep"))
            }
            Some(b'{') => self.object(depth).map(Value::Object),
            Some(b'[') => self.array(depth).map(Value::Array),
            Some(b'"') => self.string().map(Value::String),
            _ => self.word(),
        }
    }

    /// A number, `true`, `false` or `null`.
    fn word(&mut self) -> Result<Value, Problem> {
        let rest = &self.text[self.at..];
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
        let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
        let value = match serde_json::from_str(&rest[..end]) {
            Ok(Value::Number(number)) => plain(&number),
            read => read.ok(),
        };
        let value = value.ok_or_else(|| self.problem("has no value where one is needed"))?;
        self.at += end;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, Problem> {
        let rest = &self.text[self.at..];
        let mut escaped = false;
        let end = rest.bytes().skip(1).position(|b| {
            let ends = b == b'"' && !escaped;
            escaped = b == b'\\' && !escaped;
            ends
        });
        // The text ends in a quote here, so both cuts are between characters.
        let text = end.and_then(|end| serde_json::from_str(&rest[..end + 2]).ok());
        let text = text.ok_or_else(|| self.problem("has a text that is not valid"))?;
        self.at += end.unwrap_or(0) + 2;
        Ok(text)
    }

    /// Whether another entry follows, up to `end`, with the comma before it.
    fn more(&mut self, first: bool, end: u8) -> Result<bool, Problem> {
        self.space()?;
        if !first && self.next() == Some(b',') {
            self.at += 1;
            self.space()?;
        } else if !first && self.next() != Some(end) {
            return Err(self.problem("has no comma where one is needed"));
        }
        if self.next() == Some(end) {
            self.at += 1;
            return Ok(false);
        }
        Ok(true)
    }

    fn array(&mut self, depth: usize) -> Result<Vec<Value>, Problem> {
        self.at += 1;
        let mut list = Vec::new();
        while self.more(list.is_empty(), b']')? {
            list.push(self.value(depth + 1)?);
        }
        Ok(list)
    }

    fn object(&mut self, depth: usize) -> Result<Map<String, Value>, Problem> {
        self.at += 1;
        let mut map = Map::new();
        while self.more(map.is_empty(), b'}')? {
            let start = self.at;
            if self.next() != Some(b'"') {
                return Err(self.problem("has a member without a name in quotes"));
            }
            let name = self.string()?;
            self.space()?;
            if self.next() != Some(b':') {
                return Err(self.problem("has no colon after the name of a member"));
            }
            self.at += 1;
            if map.contains_key(&name) {
                return Err(self.problem_at(start, "has the same key twice in one object"));
            }
            // An object inside an array is no member of the outermost one.
            if depth == 1
                && let [parent] = &self.path[..]
            {
                let names = self.order.entry(parent.clone()).or_default();
                names.push(name.clone());
            }
            self.path.push(name.clone());
            let value = self.value(depth + 1);
            self.path.pop();
            map.insert(name, value?);
        }
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn value(text: &str) -> Value {
        read(text.as_bytes()).unwrap().value
    }

    fn refused(text: &str) -> (String, Option<usize>, Option<usize>) {
        let problem = read(text.as_bytes()).unwrap_err();
        (problem.what, problem.line, problem.column)
    }

    #[test]
    fn comments_and_trailing_commas_are_read() {
        let text = "\u{feff}// a \" quote\n{ /* { */ \"a//b\": [1, -2.5e1, true, null,], // }\r\n \"\\u00e9\\\"\": \"/* no */\", } /**/ //";
        assert_eq!(
            value(text),
            json!({"a//b": [1, -25.0, true, null], "é\"": "/* no */"})
        );
        assert_eq!(value("{}"), json!({}));
        assert_eq!(value(" [ ] "), json!([]));
    }

    #[test]
    fn a_problem_names_its_line_and_its_column() {
        let at = |text: &str| {
            let (_, line, column) = refused(text);
            (line.unwrap(), column.unwrap())
        };
        assert_eq!(at("{\n  \"é\": x\n}"), (2, 8));
        assert_eq!(at("{\"a\": 1\n \"b\": 2}"), (2, 2));
        assert_eq!(at("{\"a\": 1} 2"), (1, 10));
        assert_eq!(
            refused("{\"a\": 1,\n \"b\": {\"a\": 1, \"\\u0061\": 2}}"),
            (
                "has the same key twice in one object".into(),
                Some(2),
                Some(16)
            )
        );
    }

    #[test]
    fn what_is_no_json_is_refused() {
        for bad in [
            "",
            "{",
            "[",
            "{\"a\"}",
            "{\"a\":}",
            "{a: 1}",
            "{'a': 1}",
            "[,]",
            "[1,,]",
            "[1 2]",
            "\"a",
            "\"a\\\"",
            "\"\n\"",
            "\"\\ud800\"",
            "/* a",
            "tru",
            "01",
            "1e999",
            "NaN",
            "-",
            "{\"a\": 1}}",
            "\"é",
            "é",
        ] {
            assert!(read(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert_eq!(read(b"\"\xff\"").unwrap_err().what, "is not UTF-8");
    }

    #[test]
    fn size_and_depth_have_bounds() {
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(read(deep(64).as_bytes()).is_ok());
        assert_eq!(refused(&deep(65)).2, Some(65));
        assert!(read(&b"[".repeat(1 << 20)).is_err());
        let long = |n: usize| format!("\"{}\"", "a".repeat(n - 2));
        assert!(read(long(1 << 20).as_bytes()).is_ok());
        assert_eq!(refused(&long((1 << 20) + 1)).1, None);
    }

    #[test]
    fn the_order_of_the_members_is_kept() {
        let text = r#"{"features": {"z": {"y": 1, "b": 2}, "a": {}}, "list": [{"q": 1}], "x": 1}"#;
        let order = read(text.as_bytes()).unwrap().order;
        assert_eq!(
            order,
            BTreeMap::from([("features".into(), vec!["z".into(), "a".into()])])
        );
    }
}
