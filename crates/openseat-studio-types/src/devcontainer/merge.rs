//! The parts of a configuration and their merge (DCFG-01, step 6).

use super::order::Feature;
use super::variables::{self, Variables};
use super::{Source, json, refusal, unreadable};
use crate::error::{Error, ErrorCode, Result};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The commands of the lifecycle, in their order.
pub const STAGES: [&str; 6] = [
    "initializeCommand",
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
];

/// What a Feature can say about itself that asks for nothing in a session.
/// `containerEnv` is written into the image by the build.
const ABOUT_A_FEATURE: [&str; 15] = [
    "id",
    "version",
    "name",
    "description",
    "documentationURL",
    "licenseURL",
    "keywords",
    "options",
    "dependsOn",
    "installsAfter",
    "legacyIds",
    "currentId",
    "deprecated",
    "containerEnv",
    "$schema",
];
/// What the merge takes from a Feature.
const OF_A_FEATURE: [&str; 13] = [
    "init",
    "privileged",
    "capAdd",
    "securityOpt",
    "mounts",
    "entrypoint",
    "customizations",
    STAGES[0],
    STAGES[1],
    STAGES[2],
    STAGES[3],
    STAGES[4],
    STAGES[5],
];
/// What it takes from an entry of the label besides.
const OF_A_LABEL: [&str; 13] = [
    "forwardPorts",
    "portsAttributes",
    "otherPortsAttributes",
    "containerEnv",
    "remoteEnv",
    "remoteUser",
    "containerUser",
    "waitFor",
    "userEnvProbe",
    "overrideCommand",
    "shutdownAction",
    "updateRemoteUserUID",
    "hostRequirements",
];
/// What is taken from the file alone. The reference tool leaves it in a label
/// or a Feature unread.
const OF_THE_FILE: [&str; 15] = [
    "$schema",
    "name",
    "image",
    "build",
    "dockerFile",
    "context",
    "dockerComposeFile",
    "service",
    "runServices",
    "features",
    "overrideFeatureInstallOrder",
    "appPort",
    "workspaceMount",
    "workspaceFolder",
    "runArgs",
];

/// One part: an entry of the label, a Feature, or the file.
#[derive(Clone, Debug, PartialEq)]
pub struct Part {
    /// Whose it is.
    pub source: Source,
    /// Its members.
    pub properties: Map<String, Value>,
}

/// How a merged value is found again among those of its property.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Item {
    /// The variable, the port, the namespace or the member, for a property
    /// that has several by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Where it comes from.
    pub source: Source,
    /// The value.
    pub value: Value,
}

/// The merged configuration: for each property the values that hold, each
/// with its source. A property that nothing asks for is not there.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Merged(pub BTreeMap<String, Vec<Item>>);

/// The parts that the base image brings in its label `devcontainer.metadata`.
pub fn label(text: &str) -> Result<Vec<Part>> {
    let read = json::read(text.as_bytes())
        .map_err(|p| unreadable("image_label", "The label of the base image", &p))?;
    let entries = match read.value {
        Value::Array(entries) => entries,
        one => vec![one],
    };
    let part = |(place, entry)| match entry {
        Value::Object(properties) => Ok(Part {
            source: Source::ImageLabel(place),
            properties,
        }),
        _ => Err(Error::new(
            ErrorCode::EnvironmentConfigInvalid,
            "The label of the base image has an entry that is no object.",
        )
        .with("file", "image_label")),
    };
    entries.into_iter().enumerate().map(part).collect()
}

impl From<&Feature> for Part {
    fn from(feature: &Feature) -> Self {
        Self {
            source: feature.source(),
            properties: feature.metadata.clone(),
        }
    }
}

/// `source=a,target=/b,type=volume`, or the same as an object. The names are
/// brought to one spelling. As in the reference tool the last of two equal
/// names counts, and what follows a second `=` is not looked at.
pub(super) fn mount(value: &Value) -> Option<BTreeMap<String, String>> {
    let known = |name: &str| match name {
        "src" => "source".to_owned(),
        "dst" | "destination" => "target".to_owned(),
        _ => name.to_owned(),
    };
    let members: BTreeMap<String, String> = match value {
        Value::String(text) => {
            let part = |part: &str| {
                let mut words = part.split('=');
                let name = known(words.next().unwrap_or_default());
                (name, words.next().unwrap_or_default().to_owned())
            };
            text.split(',').map(part).collect()
        }
        Value::Object(members) => {
            let part = |(name, value): (&String, &Value)| {
                let value = match value {
                    Value::Bool(b) => b.to_string(),
                    value => value.as_str()?.to_owned(),
                };
                Some((known(name), value))
            };
            members.iter().map(part).collect::<Option<_>>()?
        }
        _ => return None,
    };
    members
        .get("target")
        .is_some_and(|t| !t.is_empty())
        .then_some(members)
}

/// The number of bytes of `8gb`, as the reference tool reads it.
pub(super) fn bytes(text: &str) -> Option<u64> {
    let at = text.find(|c: char| !c.is_ascii_digit());
    let (number, unit) = text.split_at(at.unwrap_or(text.len()));
    let shift = match unit {
        "" => 0,
        "kb" => 10,
        "mb" => 20,
        "gb" => 30,
        "tb" => 40,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(1 << shift)
}

fn is_command(value: &Value) -> bool {
    let line = |v: &Value| {
        v.is_string()
            || v.as_array()
                .is_some_and(|words| words.iter().all(Value::is_string))
    };
    line(value) || value.as_object().is_some_and(|o| o.values().all(line))
}

/// Whether a value has the form that its property needs. A wrong one is
/// refused: a list of capabilities that is a text would pass every check
/// that looks for a list.
fn has_form(property: &str, value: &Value) -> bool {
    let texts = |v: &Value| {
        v.as_array()
            .is_some_and(|list| list.iter().all(Value::is_string))
    };
    let all = |test: fn(&Value) -> bool| value.as_object().is_some_and(|o| o.values().all(test));
    let one_of = |words: &[&str]| value.as_str().is_some_and(|v| words.contains(&v));
    let number = |v: &Value| v.as_u64().is_some_and(|n| (1..=65535).contains(&n));
    match property {
        "init" | "privileged" | "overrideCommand" | "updateRemoteUserUID" => value.is_boolean(),
        "capAdd" | "securityOpt" | "runArgs" | "overrideFeatureInstallOrder" => texts(value),
        "name" | "image" | "dockerFile" | "context" | "remoteUser" | "containerUser"
        | "workspaceFolder" | "workspaceMount" => value.is_string(),
        "mounts" => value
            .as_array()
            .is_some_and(|list| list.iter().all(|m| mount(m).is_some())),
        "containerEnv" => all(Value::is_string),
        "remoteEnv" => all(|v| v.is_string() || v.is_null()),
        "portsAttributes" => all(Value::is_object),
        "features" | "build" | "customizations" | "otherPortsAttributes" => value.is_object(),
        "forwardPorts" => value
            .as_array()
            .is_some_and(|list| list.iter().all(|p| number(p) || p.is_string())),
        "shutdownAction" => one_of(&["none", "stopContainer", "stopCompose"]),
        "userEnvProbe" => one_of(&[
            "none",
            "loginShell",
            "interactiveShell",
            "loginInteractiveShell",
        ]),
        // The five that can be waited for.
        "waitFor" => one_of(&STAGES[..5]),
        "hostRequirements" => value.as_object().is_some_and(|needs| {
            needs.iter().all(|(member, value)| match member.as_str() {
                "cpus" => value.as_f64().is_some_and(|n| n >= 0.0),
                "memory" | "storage" => value.as_str().is_some_and(|v| bytes(v).is_some()),
                "gpu" => value.is_boolean() || value.is_object() || value == "optional",
                _ => true,
            })
        }),
        _ if STAGES.contains(&property) => is_command(value),
        _ => true,
    }
}

/// Takes out what stands for nothing, checks the variables and the forms, and
/// puts the values in.
fn prepare(part: &Part, variables: &Variables) -> Result<Part> {
    variables::check(&part.properties, &part.source)?;
    let mut properties = Map::new();
    for (property, value) in &part.properties {
        if value.is_null() {
            continue;
        }
        if !has_form(property, value) {
            let text = format!("The value of `{property}` does not have the form that it needs.");
            let code = ErrorCode::EnvironmentConfigInvalid;
            return Err(refusal(code, property, &part.source, text));
        }
        let mut value = value.clone();
        variables.replace_all(&mut value);
        properties.insert(property.clone(), value);
    }
    Ok(Part {
        source: part.source.clone(),
        properties,
    })
}

/// `3000` and `localhost:3000` are one port.
fn port(value: &Value) -> Value {
    let number = value.as_str().and_then(|v| v.strip_prefix("localhost:"));
    match number.and_then(|n| n.parse::<u16>().ok()) {
        Some(number) => number.into(),
        None => value.clone(),
    }
}

/// Merges the parts, which come in this order: the entries of the label, the
/// Features as they are installed, the file.
///
/// It is what the reference tool does. In two places that is not what the
/// specification says: an entry of the label that stands there twice counts
/// twice, and `workspaceFolder` and `workspaceMount` come from the file alone.
pub fn merge(parts: &[Part], variables: &Variables) -> Result<Merged> {
    let mut merged = Merged::default();
    for part in parts {
        let part = prepare(part, variables)?;
        for (property, value) in &part.properties {
            merged.add(&part.source, property, value);
        }
    }
    for (property, items) in &mut merged.0 {
        match property.as_str() {
            "capAdd" | "securityOpt" | "forwardPorts" => keep_first(items, |i| i.value.to_string()),
            "containerEnv" | "remoteEnv" | "portsAttributes" => {
                keep_last(items, |i| i.key.clone().unwrap_or_default());
            }
            "mounts" => keep_last(items, |i| {
                mount(&i.value)
                    .and_then(|mut m| m.remove("target"))
                    .unwrap_or_default()
            }),
            "hostRequirements" => keep_most(items),
            _ => {}
        }
    }
    merged.0.retain(|_, items| !items.is_empty());
    Ok(merged)
}

impl Merged {
    /// The values of a property.
    #[must_use]
    pub fn items(&self, property: &str) -> &[Item] {
        self.0.get(property).map_or(&[], Vec::as_slice)
    }

    /// The value of a property that has one.
    #[must_use]
    pub fn one(&self, property: &str) -> Option<&Item> {
        self.items(property).last()
    }

    /// SHA-256 over compact JSON whose keys are sorted. The source of each value
    /// counts too.
    #[must_use]
    pub fn digest(&self) -> String {
        // The keys of a `Value` are sorted, those of a struct need not be.
        let text = json!(self).to_string();
        let digest = Sha256::digest(text.as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn add(&mut self, source: &Source, property: &str, value: &Value) {
        let known = match source {
            Source::File => true,
            Source::Feature { .. } if ABOUT_A_FEATURE.contains(&property) => return,
            Source::Feature { .. } => OF_A_FEATURE.contains(&property),
            Source::ImageLabel(_) if property == "id" => return,
            Source::ImageLabel(_) => {
                OF_A_LABEL.contains(&property) || OF_A_FEATURE.contains(&property)
            }
        };
        let item = |key: Option<&str>, value: Value| Item {
            key: key.map(str::to_owned),
            source: source.clone(),
            value,
        };
        if !known {
            // It asks for something in a place where nobody grants it. The
            // judgement says what becomes of that.
            let elsewhere = self.0.entry(ELSEWHERE.into()).or_default();
            elsewhere.push(item(Some(property), value.clone()));
            return;
        }
        let items = self.0.entry(property.to_owned()).or_default();
        match property {
            "init" | "privileged" => {
                if items.is_empty() && value == &Value::Bool(true) {
                    items.push(item(None, true.into()));
                }
            }
            "capAdd" | "securityOpt" | "forwardPorts" => {
                let values = value.as_array().into_iter().flatten();
                items.extend(values.map(|v| item(None, port(v))));
            }
            "mounts" => {
                let mounts = value.as_array().into_iter().flatten();
                items.extend(mounts.map(|m| item(None, m.clone())));
            }
            "containerEnv" | "remoteEnv" | "portsAttributes" | "customizations"
            | "hostRequirements" => {
                let members = value.as_object().into_iter().flatten();
                items.extend(members.map(|(key, value)| item(Some(key), value.clone())));
            }
            // An empty text is no user and no command.
            _ if value == "" && !OF_THE_FILE.contains(&property) => {}
            "entrypoint" => items.push(item(None, value.clone())),
            _ if STAGES.contains(&property) => items.push(item(None, value.clone())),
            _ => *items = vec![item(None, value.clone())],
        }
    }
}

/// Where the merged configuration keeps what a label or a Feature has no say
/// in. No property has this name, for it has a space.
pub(super) const ELSEWHERE: &str = "not merged";

/// Of the items with one key only the first stays. It is asked for all at
/// once, because a list of a stranger can have a hundred thousand.
fn keep_first(items: &mut Vec<Item>, key: impl Fn(&Item) -> String) {
    let mut seen = BTreeSet::new();
    items.retain(|item| seen.insert(key(item)));
}

/// Of the items with one key only the last stays, in its place.
fn keep_last(items: &mut Vec<Item>, key: impl Fn(&Item) -> String) {
    items.reverse();
    keep_first(items, key);
    items.reverse();
}

/// Of each requirement the highest stays.
fn keep_most(items: &mut Vec<Item>) {
    let mut most: BTreeMap<String, Item> = BTreeMap::new();
    for item in items.drain(..) {
        let key = item.key.clone().unwrap_or_default();
        match most.get(&key) {
            Some(old) if !is_more(&key, &item.value, &old.value) => {}
            _ => drop(most.insert(key, item)),
        }
    }
    items.extend(most.into_values());
}

fn is_more(member: &str, new: &Value, old: &Value) -> bool {
    match member {
        "cpus" => new.as_f64() > old.as_f64(),
        "memory" | "storage" => new.as_str().and_then(bytes) > old.as_str().and_then(bytes),
        // Required, optional, not at all.
        _ => {
            let rank = |v: &Value| match v {
                Value::Bool(false) => 0,
                Value::String(_) => 1,
                _ => 2,
            };
            rank(new) > rank(old)
        }
    }
}

/// Every property that the merge knows, for the test of the table.
#[cfg(test)]
pub(super) fn known_properties() -> impl Iterator<Item = &'static str> {
    let all = OF_A_FEATURE
        .into_iter()
        .chain(OF_A_LABEL)
        .chain(OF_THE_FILE);
    all.chain(STAGES)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VARIABLES: Variables = Variables {
        local: "/w",
        container: "/w",
        id: None,
    };

    fn part(source: Source, properties: Value) -> Part {
        let properties = properties.as_object().unwrap().clone();
        Part { source, properties }
    }

    // What is merged how is held by the cases of the reference tool, in
    // tests/devcontainer_reference.rs. Here is what that does not say.

    #[test]
    fn each_value_keeps_its_source() {
        let parts = [
            part(
                Source::ImageLabel(0),
                json!({"capAdd": ["A"], "containerEnv": {"A": "1", "B": "1"}}),
            ),
            part(
                Source::File,
                json!({"capAdd": ["A", "B"], "containerEnv": {"A": "2"}}),
            ),
        ];
        let merged = merge(&parts, &VARIABLES).unwrap();
        let of = |property| {
            let items = merged.items(property).iter();
            items.map(|i| i.source.as_str()).collect::<Vec<_>>()
        };
        assert_eq!(of("capAdd"), ["image_label", "file"]);
        assert_eq!(of("containerEnv"), ["image_label", "file"]);
        assert_eq!(merged.one("containerEnv").unwrap().value, "2");
    }

    #[test]
    fn the_digest_is_that_of_the_values_and_their_sources() {
        let digest = |source, value| {
            let parts = [part(source, value)];
            merge(&parts, &VARIABLES).unwrap().digest()
        };
        let one = digest(Source::File, json!({"init": true}));
        // sha256 of {"init":[{"source":"file","value":true}]}
        assert_eq!(
            one,
            "687d5c79e68e401dea53a9b00ff01856459e5f83276ea10b2f2a0ac072106e9f"
        );
        assert_ne!(one, digest(Source::ImageLabel(0), json!({"init": true})));
        assert_eq!(
            one,
            digest(Source::File, json!({"init": true, "capAdd": null}))
        );
    }

    #[test]
    fn a_label_is_a_list_of_objects_or_one() {
        assert_eq!(label("[{}, {\"id\": \"a\"}]").unwrap().len(), 2);
        assert_eq!(label("{}").unwrap().len(), 1);
        for bad in ["", "[1]", "\"a\"", "[{]", "[{\"a\": 1, \"a\": 2}]"] {
            let error = label(bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::EnvironmentConfigInvalid, "{bad}");
        }
    }

    /// A file has at most 1 MiB, and each of its values is looked at once.
    #[test]
    fn long_lists_are_merged_in_their_time() {
        let start = std::time::Instant::now();
        let many = 0..60_000;
        let texts: Vec<_> = many.clone().map(|n| n.to_string()).collect();
        let mounts: Vec<_> = many.clone().map(|n| format!("target=/{n}")).collect();
        let members: Map<_, _> = many.map(|n| (format!("A{n}"), json!("x"))).collect();
        for value in [
            json!({"capAdd": texts}),
            json!({"mounts": mounts}),
            json!({"containerEnv": members}),
            json!({"hostRequirements": members}),
        ] {
            let parts = [
                part(Source::ImageLabel(0), value.clone()),
                part(Source::File, value),
            ];
            let merged = merge(&parts, &VARIABLES).unwrap();
            assert_eq!(merged.0.values().next().unwrap().len(), 60_000);
        }
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn a_value_of_another_form_is_refused_with_its_source() {
        let parts = [part(Source::ImageLabel(3), json!({"mounts": [1]}))];
        let error = merge(&parts, &VARIABLES).unwrap_err();
        assert_eq!(error.detail["property"], "mounts");
        assert_eq!(error.detail["property_source"], "image_label");
    }
}
