//! From TOML text to checked values. The walk goes over the file once,
//! judges every key against the table and keeps all errors in line order.

use super::keys::{self, Absent, Kind};
use crate::endpoint::AgentUrl;
use crate::error::{Error, ErrorCode};
use crate::image::ImageRef;
use crate::kubernetes::identity::Subject;
use crate::kubernetes::names::{is_namespace, is_object_name};
use crate::kubernetes::network::Cidr;
use crate::kubernetes::quantity::Quantity;
use crate::names;
use crate::units::{Cpu, Duration, Size};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;
use std::path::PathBuf;
use toml::Value;
use toml::de::{DeTable, DeValue};

/// A file with its values by path, and what is wrong with it.
pub(super) struct Document<'t> {
    text: &'t str,
    values: BTreeMap<String, Value>,
    lines: BTreeMap<String, usize>,
    problems: Vec<(usize, Error)>,
    /// How many entries each array of tables has.
    counts: BTreeMap<String, usize>,
}

impl<'t> Document<'t> {
    pub(super) fn read(text: &'t str) -> Result<Self, Error> {
        let table = DeTable::parse(text).map_err(|e| {
            let line = line_of(text, e.span().map_or(0, |s| s.start));
            // The message of the parser quotes no line of the file.
            Error::new(
                ErrorCode::ConfigParseError,
                format!("line {line}: {}", e.message()),
            )
            .with("line", line)
        })?;
        let mut document = Self {
            text,
            values: BTreeMap::new(),
            lines: BTreeMap::new(),
            problems: Vec::new(),
            counts: BTreeMap::new(),
        };
        document.table(table.get_ref(), "", "");
        Ok(document)
    }

    /// `pattern` is the path as the table of keys writes it, and `path` the
    /// one with positions that a message names.
    fn table(&mut self, table: &DeTable<'_>, pattern: &str, path: &str) {
        for (name, value) in table {
            let line = line_of(self.text, name.span().start);
            let join = |base: &str| {
                if base.is_empty() {
                    name.get_ref().to_string()
                } else {
                    format!("{base}.{}", name.get_ref())
                }
            };
            let (pattern_here, path_here) = (join(pattern), join(path));
            self.lines.insert(path_here.clone(), line);
            // `profile` is a key, and so is `profile.cpu`.
            let inside =
                matches!(value.get_ref(), DeValue::Table(_)) && keys::is_table(&pattern_here);
            if let Some(key) = keys::find(&pattern_here).filter(|_| !inside) {
                self.value(key, &path_here, line, value.get_ref());
                continue;
            }
            let entries = format!("{pattern_here}[]");
            // The default of every list of tables.
            if matches!(value.get_ref(), DeValue::Array(items) if items.is_empty())
                && keys::is_table(&entries)
            {
                continue;
            }
            match value.get_ref() {
                DeValue::Table(inner) if keys::is_table(&pattern_here) => {
                    self.table(inner, &pattern_here, &path_here);
                }
                DeValue::Array(items) if keys::is_table(&entries) => {
                    self.counts.insert(path_here.clone(), items.len());
                    for (i, item) in items.iter().enumerate() {
                        let entry = format!("{path_here}[{}]", i + 1);
                        if let DeValue::Table(inner) = item.get_ref() {
                            // The header of an entry begins before its first key.
                            self.lines
                                .insert(entry.clone(), line_of(self.text, item.span().start));
                            self.table(inner, &entries, &entry);
                        } else {
                            self.bad(&entry, line, "is not a table");
                        }
                    }
                }
                _ if keys::is_table(&pattern_here) => {
                    self.bad(&path_here, line, "has to be a table")
                }
                _ if keys::is_table(&entries) => {
                    self.bad(&path_here, line, "has to be an array of tables");
                }
                _ => self.unknown(name.get_ref(), pattern, path, line),
            }
        }
    }

    fn unknown(&mut self, name: &str, pattern: &str, path: &str, line: usize) {
        let full = if path.is_empty() {
            name.to_owned()
        } else {
            format!("{path}.{name}")
        };
        let place = if path.is_empty() {
            "a section of the file".into()
        } else {
            format!("a key of [{path}]")
        };
        let near = keys::names_in(pattern)
            .map(|known| (distance(name, known), known))
            .min()
            .filter(|(d, known)| *d <= 2 && *d < known.len());
        let hint = near.map_or_else(String::new, |(_, known)| {
            let meant = if path.is_empty() {
                known.to_owned()
            } else {
                format!("{path}.{known}")
            };
            format!("; did you mean {meant}?")
        });
        // A rule or a hook that is read in part is another one (POLC-02,
        // HOOK-01).
        let code = if ["policy", "hooks"].iter().any(|s| pattern.starts_with(s)) {
            ErrorCode::ConfigBadValue
        } else {
            ErrorCode::ConfigUnknownKey
        };
        self.push(code, &full, line, format!("{full} is not {place}{hint}"));
    }

    fn value(&mut self, key: &'static keys::Key, path: &str, line: usize, value: &DeValue<'_>) {
        let value = plain(value);
        if matches!(key.kind, Kind::Later) {
            let same =
                matches!(key.default, Absent::Is(text) if literal(text).as_ref() == value.as_ref());
            if !same {
                self.later(path, key.stage);
            }
            return;
        }
        match value.filter(|v| fits(key.kind, v)) {
            Some(value) => {
                self.values.insert(path.to_owned(), value);
            }
            None => self.bad(path, line, &format!("has to be {}", key.kind.needs())),
        }
    }

    fn push(&mut self, code: ErrorCode, path: &str, line: usize, text: String) {
        let error = Error::new(code, format!("line {line}: {text}"))
            .with("key", path)
            .with("line", line);
        self.problems.push((line, error));
    }

    fn bad(&mut self, path: &str, line: usize, what: &str) {
        self.push(
            ErrorCode::ConfigBadValue,
            path,
            line,
            format!("{path} {what}"),
        );
    }

    /// The value turns on a part that this build does not have.
    pub(super) fn later(&mut self, path: &str, stage: u8) {
        self.wrong(
            path,
            &format!(
                "turns on a part that this version does not have yet; it comes with stage {stage}"
            ),
        );
    }

    /// Records a wrong value at the line of a key, or of the table that would
    /// hold it.
    pub(super) fn wrong(&mut self, path: &str, what: &str) {
        let line = self.line(path);
        self.bad(path, line, what);
    }

    pub(super) fn refuse(&mut self, code: ErrorCode, path: &str, what: &str) {
        let line = self.line(path);
        self.push(code, path, line, format!("{path} {what}"));
    }

    fn line(&self, path: &str) -> usize {
        let mut path = path;
        loop {
            if let Some(line) = self.lines.get(path) {
                return *line;
            }
            match path.rfind(['.', '[']) {
                Some(at) => path = &path[..at],
                None => return 1,
            }
        }
    }

    pub(super) fn is_set(&self, path: &str) -> bool {
        self.lines.contains_key(path)
    }

    pub(super) fn count(&self, table: &str) -> usize {
        self.counts.get(table).copied().unwrap_or(0)
    }

    /// Records every required key that a section or an entry lacks.
    pub(super) fn require(&mut self, table_pattern: &str, table_path: &str) {
        for key in keys::KEYS {
            let Some(name) = key
                .path
                .strip_prefix(table_pattern)
                .and_then(|r| r.strip_prefix('.'))
            else {
                continue;
            };
            let path = format!("{table_path}.{name}");
            if matches!(key.default, Absent::Required) && !name.contains('.') && !self.is_set(&path)
            {
                self.refuse(ErrorCode::ConfigMissingKey, &path, "is missing");
            }
        }
    }

    /// The set paths of an entry whose keys came with one stage.
    pub(super) fn keys_of_stage(&self, pattern: &str, entry: &str, stage: u8) -> Vec<String> {
        self.lines
            .keys()
            .filter(|path| {
                path.strip_prefix(entry)
                    .and_then(|rest| rest.strip_prefix('.'))
                    .and_then(|name| keys::find(&format!("{pattern}.{name}")))
                    .is_some_and(|key| key.stage == stage)
            })
            .cloned()
            .collect()
    }

    /// Replaces what was said about a key.
    pub(super) fn unknown_on_kind(&mut self, path: &str, kind: &str) {
        self.problems
            .retain(|(_, e)| e.detail.get("key").and_then(|k| k.as_str()) != Some(path));
        self.refuse(
            ErrorCode::ConfigUnknownKey,
            path,
            &format!("is not a key of a backend of the kind {kind}"),
        );
    }

    /// Takes back what was said about the values below a table. An unknown key
    /// stays wrong.
    pub(super) fn ignore_values(&mut self, prefix: &str, but: &[&str]) {
        self.problems.retain(|(_, e)| {
            let key = e.detail.get("key").and_then(|k| k.as_str());
            e.code != ErrorCode::ConfigBadValue
                || !key.is_some_and(|k| k.starts_with(prefix) && !but.contains(&k))
        });
    }

    pub(super) fn finish(mut self) -> Vec<Error> {
        self.problems.sort_by_key(|(line, _)| *line);
        self.problems.into_iter().map(|(_, e)| e).collect()
    }

    /// The value of a key or its default. A wrong value was reported by the
    /// walk; the caller gets a harmless one and no configuration comes of it.
    fn get(&self, path: &str) -> Option<Value> {
        if let Some(value) = self.values.get(path) {
            return Some(value.clone());
        }
        match keys::find(&pattern_of(path)).map(|k| k.default) {
            Some(Absent::Is(text)) => literal(text),
            _ => None,
        }
    }

    pub(super) fn opt_text(&self, path: &str) -> Option<String> {
        self.get(path).and_then(|v| v.as_str().map(str::to_owned))
    }

    pub(super) fn text(&self, path: &str) -> String {
        self.opt_text(path).unwrap_or_default()
    }

    pub(super) fn texts(&self, path: &str) -> Vec<String> {
        let list = self.get(path);
        let items = list
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        items
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    }

    /// One value or a list of them, as texts. `None` where the key is not set
    /// or was refused.
    pub(super) fn values(&self, path: &str) -> Option<Vec<String>> {
        let one = |v: &Value| match v {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        match self.values.get(path)? {
            Value::Array(items) => Some(items.iter().map(one).collect()),
            value => Some(vec![one(value)]),
        }
    }

    /// The table of a key.
    pub(super) fn variables(&self, path: &str) -> BTreeMap<String, String> {
        let table = self.values.get(path).and_then(Value::as_table);
        let entries = table.into_iter().flatten();
        entries
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
            .collect()
    }

    /// Every value below a table as it was written, under its own path.
    pub(super) fn stated(&self, table: &str) -> serde_json::Value {
        let own = |(path, value): (&String, &Value)| {
            let name = path.strip_prefix(table)?.strip_prefix('.')?;
            Some((name.to_owned(), serde_json::to_value(value).ok()?))
        };
        serde_json::Value::Object(self.values.iter().filter_map(own).collect())
    }

    pub(super) fn opt_path(&self, path: &str) -> Option<PathBuf> {
        self.opt_text(path).map(PathBuf::from)
    }

    pub(super) fn path(&self, path: &str) -> PathBuf {
        self.text(path).into()
    }

    pub(super) fn flag(&self, path: &str) -> bool {
        self.get(path).and_then(|v| v.as_bool()).unwrap_or(false)
    }

    pub(super) fn opt_number(&self, path: &str) -> Option<u32> {
        self.get(path)
            .and_then(|v| v.as_integer())
            .and_then(|n| u32::try_from(n).ok())
    }

    pub(super) fn number(&self, path: &str) -> u32 {
        self.opt_number(path).unwrap_or_default()
    }

    pub(super) fn opt_span(&self, path: &str) -> Option<Duration> {
        self.opt_text(path).and_then(|t| Duration::parse(&t))
    }

    pub(super) fn span(&self, path: &str) -> Duration {
        self.opt_span(path).unwrap_or_else(|| Duration::secs(0))
    }

    pub(super) fn opt_size(&self, path: &str) -> Option<Size> {
        self.opt_text(path).and_then(|t| Size::parse(&t))
    }

    pub(super) fn size(&self, path: &str) -> Size {
        self.opt_size(path).unwrap_or_else(|| Size::bytes(0))
    }

    pub(super) fn opt_cpu(&self, path: &str) -> Option<Cpu> {
        self.opt_text(path).and_then(|t| Cpu::parse(&t))
    }

    /// A value whose form the walk checked.
    pub(super) fn parsed<T: std::str::FromStr>(&self, path: &str) -> Option<T> {
        self.opt_text(path).and_then(|t| t.parse().ok())
    }
}

fn fits(kind: Kind, value: &Value) -> bool {
    let text = value.as_str();
    let texts = || {
        value
            .as_array()
            .map(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
    };
    match kind {
        Kind::Addresses => texts()
            .flatten()
            .is_some_and(|l| l.iter().all(|t| t.parse::<IpAddr>().is_ok())),
        Kind::Bool => value.is_bool(),
        Kind::Bytes(min) => text.and_then(Size::parse).is_some_and(|s| s.get() >= min),
        Kind::Cidrs => texts()
            .flatten()
            .is_some_and(|l| l.iter().all(|t| Cidr::parse(t).is_some())),
        Kind::CpuShare => text.and_then(Cpu::parse).is_some(),
        // The server answers agents at this path alone.
        Kind::Dial => text
            .and_then(AgentUrl::parse)
            .is_some_and(|url| url.path() == names::AGENT_PATH),
        Kind::File => text.is_some_and(|t| t.starts_with('/') && !t.contains('\0')),
        Kind::Host => text.is_some_and(names::is_host_name),
        Kind::Int(min, max) => value.as_integer().is_some_and(|n| (min..=max).contains(&n)),
        Kind::Later => true,
        Kind::Listen => text.is_some_and(|t| t.parse::<SocketAddr>().is_ok()),
        Kind::Namespace => text.is_some_and(is_namespace),
        Kind::ObjectName => text.is_some_and(is_object_name),
        Kind::OneOf(values) => text.is_some_and(|t| values.contains(&t)),
        Kind::PinnedImage => text
            .and_then(ImageRef::parse)
            .is_some_and(|image| image.is_pinned()),
        Kind::Quantity => text.and_then(Quantity::parse).is_some(),
        Kind::Servers => texts().flatten().is_some_and(|l| {
            (1..=32).contains(&l.len()) && l.iter().all(|t| t.parse::<IpAddr>().is_ok())
        }),
        Kind::Span(min, max) => text
            .and_then(Duration::parse)
            .is_some_and(|d| (min..=max).contains(&d.millis())),
        Kind::Subjects => texts()
            .flatten()
            .is_some_and(|l| l.iter().all(|t| Subject::parse(t).is_some())),
        Kind::Text => text.is_some_and(|t| !t.is_empty() && !t.contains(char::is_control)),
        Kind::Texts => texts()
            .flatten()
            .is_some_and(|l| l.iter().all(|t| !t.is_empty())),
        Kind::Values => {
            let one = |v: &Value| v.is_integer() || v.as_str().is_some_and(|t| !t.is_empty());
            one(value) || value.as_array().is_some_and(|items| items.iter().all(one))
        }
        Kind::Variables => value
            .as_table()
            .is_some_and(|table| table.values().all(Value::is_str)),
        Kind::Https => text.is_some_and(|t| is_url(t, &["https://"])),
        Kind::Url => text.is_some_and(|t| is_url(t, &["https://", "http://"])),
    }
}

fn is_url(text: &str, schemes: &[&str]) -> bool {
    let rest = schemes.iter().find_map(|s| text.strip_prefix(s));
    rest.is_some_and(|rest| {
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        is_authority(host) && !text.contains(|c: char| c.is_whitespace() || c.is_control())
    })
}

/// Whether a program can connect to it: a name or an address, and perhaps a
/// port. A name and a password have no place in it.
fn is_authority(text: &str) -> bool {
    let of_name = |c: char| !c.is_ascii() || c.is_ascii_alphanumeric() || "-._".contains(c);
    // An IPv6 address has colons of its own, and so it has brackets.
    let bracketed = text.strip_prefix('[').and_then(|t| t.split_once(']'));
    let (host_is_good, port) = if let Some((address, port)) = bracketed {
        (address.parse::<Ipv6Addr>().is_ok(), port)
    } else {
        let (host, port) = text.split_at(text.find(':').unwrap_or(text.len()));
        (!host.is_empty() && host.chars().all(of_name), port)
    };
    // To the parser of numbers "+80" is one.
    let is_port = |p: &str| !p.starts_with('+') && p.parse::<NonZeroU16>().is_ok();
    host_is_good && (port.is_empty() || port.strip_prefix(':').is_some_and(is_port))
}

/// A value without its places. A number that TOML allows and 64 bits do not
/// hold is none, and so is a date, which no key takes.
fn plain(value: &DeValue<'_>) -> Option<Value> {
    Some(match value {
        DeValue::String(s) => Value::String(s.to_string()),
        DeValue::Integer(i) => Value::Integer(i64::from_str_radix(i.as_str(), i.radix()).ok()?),
        DeValue::Float(f) => Value::Float(f.as_str().parse().ok()?),
        DeValue::Boolean(b) => Value::Boolean(*b),
        DeValue::Datetime(_) => return None,
        DeValue::Array(items) => Value::Array(
            items
                .iter()
                .map(|i| plain(i.get_ref()))
                .collect::<Option<_>>()?,
        ),
        DeValue::Table(table) => Value::Table(
            table
                .iter()
                .map(|(k, v)| Some((k.get_ref().to_string(), plain(v.get_ref())?)))
                .collect::<Option<_>>()?,
        ),
    })
}

/// A default of the table of keys as a value.
fn literal(text: &str) -> Option<Value> {
    let table: toml::Table = toml::from_str(&format!("v = {text}")).ok()?;
    table.get("v").cloned()
}

/// `backends[2].kind` as `backends[].kind`.
fn pattern_of(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut inside = false;
    for c in path.chars() {
        inside = (inside || c == '[') && c != ']';
        if !inside || c == '[' {
            out.push(c);
        }
    }
    out
}

fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()
        .iter()
        .take(at)
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

/// How many insertions, removals, replacements and swaps of neighbours lead
/// from one word to the other.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut d = vec![vec![0; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            d[i][j] = if i == 0 || j == 0 {
                i + j
            } else {
                let swap = i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1];
                let change = d[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]);
                let best = change.min(d[i - 1][j] + 1).min(d[i][j - 1] + 1);
                if swap {
                    best.min(d[i - 2][j - 2] + 1)
                } else {
                    best
                }
            };
        }
    }
    d[a.len()][b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_default_fits_its_key() {
        for key in keys::KEYS {
            if let Absent::Is(text) = key.default {
                let value = literal(text).unwrap_or_else(|| panic!("{}", key.path));
                assert!(fits(key.kind, &value), "{}", key.path);
            }
        }
    }

    #[test]
    fn positions_become_patterns() {
        assert_eq!(pattern_of("backends[12].kind"), "backends[].kind");
        assert_eq!(pattern_of("server.host"), "server.host");
    }

    #[test]
    fn a_swap_is_one_step() {
        assert_eq!(distance("hots", "host"), 1);
        assert_eq!(distance("", "abc"), 3);
    }
}
