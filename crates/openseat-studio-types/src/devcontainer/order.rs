//! The order in which Features are installed: that of the reference tool,
//! whose result the Studio compares with its own (DCFG-01, X-18).
//!
//! Features are taken in rounds. In a round are those whose dependencies are
//! all installed. `overrideFeatureInstallOrder` keeps the ones that it does
//! not name for a later round, and a round is sorted by name.

use super::features::{Found, Reference, check_options, not_allowed};
use super::{Source, json, unreadable};
use crate::error::{Error, ErrorCode, Result};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// The most Features of one configuration, dependencies included.
pub const MOST: usize = 128;
/// The most names that are followed to find them. Each Feature can name many
/// others again.
const MOST_NAMES: usize = 4096;
/// The most earlier names of one Feature.
const MOST_EARLIER_NAMES: usize = 64;
/// The most bytes of the metadata of all Features together.
const LARGEST_METADATA: usize = 4 << 20;

/// A Feature that will be installed.
#[derive(Clone, Debug, PartialEq)]
pub struct Feature {
    /// Its reference, as the file or another Feature writes it.
    pub reference: String,
    /// Its digest.
    pub digest: String,
    /// The options that it is given.
    pub options: Value,
    /// The members of its `devcontainer-feature.json`.
    pub metadata: Map<String, Value>,
}

impl Feature {
    /// The Feature as the source of a property.
    #[must_use]
    pub fn source(&self) -> Source {
        Source::Feature {
            digest: self.digest.clone(),
            reference: self.reference.clone(),
        }
    }
}

/// The place of a character of ASCII in the order of the reference tool, which
/// sorts as people do: punctuation, digits, letters. `None` is not looked at.
fn weight(c: char) -> Option<u32> {
    const FIRST: &str = "\t\n\u{b}\u{c}\r _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789";
    match c {
        'a'..='z' | 'A'..='Z' => Some(100 + u32::from(c.to_ascii_lowercase())),
        _ if c.is_ascii() => FIRST.find(c).and_then(|n| u32::try_from(n).ok()),
        // Names of Features have none of these. In an option they would have
        // to decide between two copies of one Feature.
        _ => Some(1000 + u32::from(c)),
    }
}

/// Compares two texts as the reference tool does: the letters first, and
/// small before capital where they are the same.
fn collate(a: &str, b: &str) -> Ordering {
    fn seen(text: &str) -> impl Iterator<Item = char> {
        text.chars().filter(|c| weight(*c).is_some())
    }
    let capitals = |text| seen(text).map(|c| c.is_ascii_uppercase());
    let letters = seen(a).map(weight).cmp(seen(b).map(weight));
    letters.then_with(|| capitals(a).cmp(capitals(b)))
}

fn compare_options(a: &Value, b: &Value) -> Ordering {
    let kind = |v: &Value| match v {
        Value::Bool(_) => 0,
        Value::Object(_) => 1,
        _ => 2,
    };
    match (a, b) {
        (Value::String(a), Value::String(b)) => collate(a, b),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::Object(a), Value::Object(b)) => {
            let by_length = a.len().cmp(&b.len());
            a.iter().zip(b).fold(by_length, |so_far, (a, b)| {
                so_far.then_with(|| {
                    // Names that differ in nothing the order looks at differ
                    // all the same.
                    let names = collate(a.0, b.0).then_with(|| a.0.cmp(b.0));
                    // A text and a switch are not compared.
                    let same_kind = a.1.is_string() == b.1.is_string();
                    names.then_with(|| match same_kind {
                        true => compare_options(a.1, b.1),
                        false => Ordering::Equal,
                    })
                })
            })
        }
        _ => kind(a).cmp(&kind(b)),
    }
}

/// A Feature, or the name of one, on the way to the order.
struct Node {
    reference: String,
    feature: Reference,
    options: Value,
    digest: String,
    /// The present name and the earlier ones, once the metadata was read.
    names: Option<Vec<String>>,
    metadata: Map<String, Value>,
    /// Which must be installed before, by their place in the list.
    depends: Vec<usize>,
    /// Which come before where they are installed at all.
    after: Vec<Node>,
    priority: usize,
}

impl Node {
    /// Without a tag and a digest a reference means `latest`.
    fn tag(&self) -> Option<&str> {
        match &self.feature {
            Reference::Registry { tag, digest, .. } => {
                tag.as_deref().or(digest.is_none().then_some("latest"))
            }
            _ => None,
        }
    }

    fn compare<'a>(&'a self, other: &'a Self) -> Ordering {
        let (a, b) = (self, other);
        let options = || compare_options(&a.options, &b.options);
        match (&a.feature, &b.feature) {
            (
                Reference::Registry { place, name, .. },
                Reference::Registry {
                    place: other_place,
                    name: other_name,
                    ..
                },
            ) => {
                if a.digest == b.digest && options().is_eq() {
                    return Ordering::Equal;
                }
                let own = |node: &'a Self, name| match &node.names {
                    Some(names) => names.as_slice(),
                    None => std::slice::from_ref(name),
                };
                let others = own(b, other_name);
                let same_name = own(a, name).iter().any(|n| others.contains(n));
                let by_name = || match same_name {
                    true => Ordering::Equal,
                    false => collate(name, other_name),
                };
                let by_tag = || match (a.tag(), b.tag()) {
                    (Some(a), Some(b)) => collate(a, b),
                    _ => Ordering::Equal,
                };
                collate(place, other_place)
                    .then_with(by_name)
                    .then_with(by_tag)
                    .then_with(options)
                    .then_with(|| collate(&a.digest, &b.digest))
            }
            (Reference::Local(a), Reference::Local(b))
            | (Reference::Address(a), Reference::Address(b)) => collate(a, b).then_with(options),
            _ => collate(&a.reference, &b.reference),
        }
    }

    fn is_same(&self, other: &Self) -> bool {
        std::mem::discriminant(&self.feature) == std::mem::discriminant(&other.feature)
            && self.compare(other).is_eq()
    }

    /// Whether an installed Feature is the one that `after` names, by its
    /// present name or by an earlier one.
    fn is_named_by(&self, after: &Self) -> bool {
        if self.feature.is_same_feature(&after.feature) {
            return true;
        }
        match (&self.feature, &after.feature, &after.names) {
            (
                Reference::Registry { place, name, .. },
                Reference::Registry { place: p, .. },
                Some(names),
            ) => place == p && names.contains(name),
            _ => false,
        }
    }
}

struct Resolver<'a> {
    config_path: &'a str,
    found: &'a BTreeMap<String, Found>,
}

/// The members of a list of texts, or of nothing.
fn list(metadata: &Map<String, Value>, member: &str) -> Option<Vec<String>> {
    match metadata.get(member) {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(list)) => {
            let text = |v: &Value| v.as_str().map(str::to_owned);
            list.iter().map(text).collect()
        }
        Some(_) => None,
    }
}

impl Resolver<'_> {
    fn node(&self, reference: &str, options: Value) -> Result<Node> {
        let feature = Reference::parse(reference, self.config_path)
            .ok_or_else(|| not_allowed(reference, "has a name in none of the known forms."))?;
        let found = self.found.get(reference);
        Ok(Node {
            reference: reference.to_owned(),
            feature,
            options,
            digest: found.map(|f| f.digest.clone()).unwrap_or_default(),
            names: None,
            metadata: Map::new(),
            depends: Vec::new(),
            after: Vec::new(),
            priority: 0,
        })
    }

    /// The metadata of a Feature, and the names in `dependsOn` as they stand.
    fn metadata(&self, reference: &str) -> Result<(Map<String, Value>, Vec<String>)> {
        let found = self
            .found
            .get(reference)
            .ok_or_else(|| not_allowed(reference, "was not found by the resolver."))?;
        let mut read = json::read(found.metadata.as_bytes())
            .map_err(|p| unreadable("feature", "The metadata of a Feature", &p))
            .map_err(|e| e.with("feature", reference))?;
        let order = read.order.remove("dependsOn").unwrap_or_default();
        match read.value {
            Value::Object(metadata) => Ok((metadata, order)),
            _ => Err(malformed(reference, "is no object.")),
        }
    }
}

fn malformed(reference: &str, why: &str) -> Error {
    Error::new(
        ErrorCode::EnvironmentConfigInvalid,
        format!("The metadata of a Feature {why}"),
    )
    .with("feature", reference)
}

/// The present name of a Feature and its earlier ones.
fn names(reference: &str, metadata: &Map<String, Value>) -> Result<Vec<String>> {
    let text = |member| metadata.get(member).and_then(Value::as_str);
    let present = text("currentId").or(text("id"));
    let present = present.ok_or_else(|| malformed(reference, "has no `id`."))?;
    let earlier = list(metadata, "legacyIds").filter(|names| names.len() <= MOST_EARLIER_NAMES);
    let earlier = earlier.ok_or_else(|| {
        malformed(
            reference,
            "has a `legacyIds` that is no short list of texts.",
        )
    })?;
    Ok(std::iter::once(present.to_owned()).chain(earlier).collect())
}

/// Puts the Features of a file and all that they depend on in the order of
/// installation.
///
/// `wanted` has the Features of the file with their options, in the order of
/// the file, and `first` its `overrideFeatureInstallOrder`. `found` is what the
/// resolver brought, by the reference as it is written: every Feature, and
/// what `installsAfter` names, because only the metadata there says how such
/// a Feature was called before.
pub fn install_order(
    wanted: &[(String, Value)],
    first: &[String],
    config_path: &str,
    found: &BTreeMap<String, Found>,
) -> Result<Vec<Feature>> {
    let resolver = Resolver { config_path, found };
    let too_many = |reference: &str| not_allowed(reference, "is one of too many.");
    let mut nodes = Vec::new();
    for (reference, options) in wanted {
        nodes.push(resolver.node(reference, options.clone())?);
    }
    // Every node is looked at once; each can add more at the end. A Feature
    // that is there already is left out, which also ends a circle.
    let mut kept: Vec<usize> = Vec::new();
    let mut seen = nodes.len();
    let mut names_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut bytes = 0;
    let mut at = 0;
    while at < nodes.len() {
        let reference = nodes[at].reference.clone();
        check_options(&reference, &nodes[at].options)?;
        if kept.iter().any(|k| nodes[*k].is_same(&nodes[at])) {
            at += 1;
            continue;
        }
        let (metadata, depends) = resolver.metadata(&reference)?;
        let after = list(&metadata, "installsAfter").ok_or_else(|| {
            malformed(
                &reference,
                "has an `installsAfter` that is no list of texts.",
            )
        })?;
        if metadata.get("dependsOn").is_some_and(|d| !d.is_object()) {
            return Err(malformed(
                &reference,
                "has a `dependsOn` that is no object.",
            ));
        }
        seen += after.len() + depends.len();
        bytes += found.get(&reference).map_or(0, |f| f.metadata.len());
        if seen > MOST_NAMES || kept.len() == MOST || bytes > LARGEST_METADATA {
            return Err(too_many(&reference));
        }
        nodes[at].names = Some(names(&reference, &metadata)?);
        for name in after {
            // It orders and admits nothing, so an unknown name orders nothing.
            let Ok(mut node) = resolver.node(&name, Value::Object(Map::new())) else {
                continue;
            };
            if matches!(node.feature, Reference::Registry { .. }) && found.contains_key(&name) {
                if !names_of.contains_key(&name) {
                    names_of.insert(name.clone(), names(&name, &resolver.metadata(&name)?.0)?);
                }
                node.names = names_of.get(&name).cloned();
            }
            nodes[at].after.push(node);
        }
        for name in depends {
            let options = metadata["dependsOn"][&name].clone();
            let place = nodes.len();
            nodes.push(resolver.node(&name, options)?);
            nodes[at].depends.push(place);
        }
        nodes[at].metadata = metadata;
        kept.push(at);
        at += 1;
    }
    for (place, name) in first.iter().enumerate() {
        let named = resolver.node(name, Value::Null)?;
        for k in &kept {
            if nodes[*k].feature.is_same_feature(&named.feature) {
                nodes[*k].priority = nodes[*k].priority.max(first.len() - place);
            }
        }
    }
    for k in &kept {
        let mut after = std::mem::take(&mut nodes[*k].after);
        after.retain(|a| kept.iter().any(|k| nodes[*k].is_named_by(a)));
        nodes[*k].after = after;
    }
    let mut order: Vec<usize> = Vec::new();
    while !kept.is_empty() {
        let is_free = |k: &usize| {
            let node = &nodes[*k];
            let depends = |d: &usize| order.iter().any(|o| nodes[*o].is_same(&nodes[*d]));
            let after = |a: &Node| order.iter().any(|o| nodes[*o].is_named_by(a));
            node.depends.iter().all(depends) && node.after.iter().all(after)
        };
        let mut round: Vec<usize> = kept.iter().copied().filter(is_free).collect();
        let Some(highest) = round.iter().map(|k| nodes[*k].priority).max() else {
            return Err(not_allowed(
                &nodes[kept[0]].reference,
                "is part of a circle: each waits for another.",
            ));
        };
        round.retain(|k| nodes[*k].priority == highest);
        kept.retain(|k| !round.iter().any(|r| nodes[*r].is_same(&nodes[*k])));
        // By insertion: with earlier names two can be the same as a third and
        // not as each other, and the sort of the library may not bear that.
        let mut sorted: Vec<usize> = Vec::new();
        for k in round {
            let later = |s: &usize| nodes[*s].compare(&nodes[k]).is_gt();
            sorted.insert(sorted.iter().position(later).unwrap_or(sorted.len()), k);
        }
        order.extend(sorted);
    }
    let feature = |k: usize| {
        let node = &mut nodes[k];
        Feature {
            reference: std::mem::take(&mut node.reference),
            digest: std::mem::take(&mut node.digest),
            options: std::mem::take(&mut node.options),
            metadata: std::mem::take(&mut node.metadata),
        }
    };
    Ok(order.into_iter().map(feature).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CONFIG: &str = ".devcontainer/devcontainer.json";

    /// The order as the reference tool gives it is held by the cases in
    /// `reference.jsonl`. Here is what it has no word for.
    fn order(wanted: &[&str], found: &[(&str, Value)]) -> Result<Vec<String>> {
        let wanted: Vec<_> = wanted.iter().map(|w| ((*w).into(), json!({}))).collect();
        let found = found.iter().map(|(reference, metadata)| {
            let found = Found {
                digest: format!("sha256:{reference}"),
                metadata: metadata.to_string(),
            };
            ((*reference).to_owned(), found)
        });
        let order = install_order(&wanted, &[], CONFIG, &found.collect())?;
        Ok(order.into_iter().map(|f| f.reference).collect())
    }

    #[test]
    fn a_circle_is_refused_and_named() {
        let one = |id: &str, needs: &str| json!({"id": id, "dependsOn": {needs: {}}});
        let found = [("./a", one("a", "./b")), ("./b", one("b", "./a"))];
        let error = order(&["./a"], &found).unwrap_err();
        assert_eq!(error.code, ErrorCode::EnvironmentFeatureNotAllowed);
        assert_eq!(error.detail["feature"], "./a");
        assert!(order(&["./a"], &[("./a", one("a", "./a"))]).is_err());
        let after = |id: &str, name: &str| json!({"id": id, "installsAfter": [name]});
        let found = [("./a", after("a", "./b")), ("./b", after("b", "./a"))];
        assert!(order(&["./a", "./b"], &found).is_err());
        assert_eq!(order(&["./a"], &found[..1]).unwrap(), ["./a"]);
    }

    #[test]
    fn metadata_of_another_form_is_refused_by_name() {
        for (bad, code) in [
            (json!([]), ErrorCode::EnvironmentConfigInvalid),
            (json!({}), ErrorCode::EnvironmentConfigInvalid),
            (
                json!({"id": "a", "installsAfter": "x"}),
                ErrorCode::EnvironmentConfigInvalid,
            ),
            (
                json!({"id": "a", "installsAfter": [1]}),
                ErrorCode::EnvironmentConfigInvalid,
            ),
            (
                json!({"id": "a", "legacyIds": vec!["x"; 65]}),
                ErrorCode::EnvironmentConfigInvalid,
            ),
            (
                json!({"id": "a", "legacyIds": 1}),
                ErrorCode::EnvironmentConfigInvalid,
            ),
            (
                json!({"id": "a", "dependsOn": ["x"]}),
                ErrorCode::EnvironmentConfigInvalid,
            ),
            (
                json!({"id": "a", "dependsOn": {"./b": {"x": 1}}}),
                ErrorCode::EnvironmentConfigInvalid,
            ),
            (
                json!({"id": "a", "dependsOn": {"./b": {}}}),
                ErrorCode::EnvironmentFeatureNotAllowed,
            ),
            (
                json!({"id": "a", "dependsOn": {"b": {}}}),
                ErrorCode::EnvironmentFeatureNotAllowed,
            ),
        ] {
            let error = order(&["./a"], &[("./a", bad.clone())]).unwrap_err();
            assert_eq!(error.code, code, "{bad}");
            assert!(error.detail.contains_key("feature"), "{bad}");
        }
        // It orders and admits nothing.
        let odd = json!({"id": "a", "installsAfter": ["b", "ghcr.io/x/y"]});
        assert_eq!(order(&["./a"], &[("./a", odd)]).unwrap(), ["./a"]);
    }

    /// Each of 200 Features names all others.
    #[test]
    fn a_web_of_names_has_an_end() {
        let start = std::time::Instant::now();
        let names: Vec<_> = (0..200).map(|n| format!("./f{n}")).collect();
        for member in ["dependsOn", "installsAfter"] {
            let web = match member {
                "dependsOn" => json!(
                    names
                        .iter()
                        .map(|n| (n.clone(), json!({})))
                        .collect::<Map<_, _>>()
                ),
                _ => json!(names),
            };
            let found: Vec<_> = names
                .iter()
                .map(|n| (n.as_str(), json!({"id": "x", member: web})))
                .collect();
            let wanted: Vec<_> = names.iter().map(String::as_str).collect();
            let error = order(&wanted, &found).unwrap_err();
            assert_eq!(error.code, ErrorCode::EnvironmentFeatureNotAllowed);
            // As many as are taken, each after all before it.
            let found: Vec<_> = (0..88)
                .map(|n| {
                    let before = json!(names[..n]);
                    let needs = before.as_array().into_iter().flatten();
                    let needs =
                        needs.map(|b| (b.as_str().unwrap_or_default().to_owned(), json!({})));
                    let needs: Map<_, _> = needs.collect();
                    let value = if member == "dependsOn" {
                        needs.into()
                    } else {
                        before
                    };
                    (names[n].as_str(), json!({"id": "x", member: value}))
                })
                .collect();
            let wanted: Vec<_> = names[..88].iter().rev().map(String::as_str).collect();
            assert_eq!(order(&wanted, &found).unwrap(), names[..88]);
        }
        let large = json!({"id": "x", "description": "x".repeat(900 << 10)});
        let found: Vec<_> = names[..5]
            .iter()
            .map(|n| (n.as_str(), large.clone()))
            .collect();
        let wanted: Vec<_> = found.iter().map(|(name, _)| *name).collect();
        assert!(order(&wanted[..4], &found).is_ok());
        assert!(order(&wanted, &found).is_err());
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    /// What `localeCompare` of the reference tool answers for each character of
    /// ASCII, asked on Node.js 22.
    #[test]
    fn texts_are_compared_as_people_sort_them() {
        let sorted = "\t\n\u{b}\u{c}\r _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ";
        let all: Vec<_> = sorted.chars().map(String::from).collect();
        for pair in all.windows(2) {
            assert!(collate(&pair[0], &pair[1]).is_lt(), "{pair:?}");
        }
        for (a, b, expected) in [
            ("a-b", "ab", Ordering::Less),
            ("aB", "Ab", Ordering::Less),
            ("a", "A b", Ordering::Less),
            ("a10", "a9", Ordering::Less),
            ("A", "a", Ordering::Greater),
            ("a\u{1}b", "ab", Ordering::Equal),
        ] {
            assert_eq!(collate(a, b), expected, "{a} {b}");
        }
    }
}
