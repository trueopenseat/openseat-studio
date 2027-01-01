//! Finds where the merge and the order of the Studio are not those of the
//! reference tool (DCFG-01). A start with a difference is refused.

use super::Source;
use super::merge::{ELSEWHERE, Merged, STAGES, bytes};
use super::order::Feature;
use serde_json::{Map, Value, json};

/// Members of the file that the reference tool moves into `customizations`.
/// Nothing uses either.
const OLD_NAMES: [&str; 3] = ["extensions", "settings", "devPort"];

/// The names of the properties in which the two differ, and
/// `features` where the order does.
///
/// `ours` must be merged with the folders that the tool was given, because
/// its answer has them in place of the variables. `order` is, for each Feature
/// that the tool installs, its reference and its options.
#[must_use]
pub fn differences(
    ours: &Merged,
    features: &[Feature],
    merged: &Value,
    order: &Value,
) -> Vec<String> {
    let mut found = Vec::new();
    let own: Vec<_> = features
        .iter()
        .map(|f| json!([f.reference, f.options]))
        .collect();
    if !same(&Value::Array(own), order) {
        found.push("features".to_owned());
    }
    let own = as_the_tool_says_it(ours);
    let Some(theirs) = merged.as_object() else {
        found.push("mergedConfiguration".to_owned());
        return found;
    };
    // The tool moves these also where they are in a Feature.
    let elsewhere = ours.items(ELSEWHERE).iter().filter_map(|i| i.key.as_ref());
    let old = ours.0.keys().chain(elsewhere);
    let old = old
        .into_iter()
        .any(|name| OLD_NAMES.contains(&name.as_str()));
    let mut names: Vec<_> = own.keys().chain(theirs.keys()).collect();
    names.sort_unstable();
    names.dedup();
    let null = Value::Null;
    let differs = |name: &&String| {
        let skipped = *name == "configFilePath"
            || old && (*name == "customizations" || OLD_NAMES.contains(&name.as_str()));
        let (a, b) = (own.get(*name), theirs.get(*name));
        // What it says where no part has a member of the merge.
        let b = b.filter(|b| *name != "hostRequirements" || !b["cpus"].is_null());
        !skipped && !same(a.unwrap_or(&null), b.unwrap_or(&null))
    };
    found.extend(names.into_iter().filter(differs).cloned());
    found
}

/// Whether two values are the same, 1 and 1.0 included.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            let there = |(name, a): (&String, &Value)| b.get(name).is_some_and(|b| same(a, b));
            a.len() == b.len() && a.iter().all(there)
        }
        _ => a == b,
    }
}

/// The merged configuration in the form of `mergedConfiguration`.
fn as_the_tool_says_it(ours: &Merged) -> Map<String, Value> {
    let mut out = Map::new();
    for (name, items) in &ours.0 {
        let values = || items.iter().map(|i| i.value.clone()).collect::<Vec<_>>();
        let by_key = || {
            let pair = |i: &super::merge::Item| Some((i.key.clone()?, i.value.clone()));
            items.iter().filter_map(pair).collect::<Map<_, _>>()
        };
        let (name, value) = match name.as_str() {
            ELSEWHERE => continue,
            // It knows this one from the file only.
            "initializeCommand" => {
                let own = items.iter().find(|i| i.source == Source::File);
                (name.clone(), own.map_or(Value::Null, |i| i.value.clone()))
            }
            "entrypoint" => ("entrypoints".to_owned(), values().into()),
            _ if STAGES.contains(&name.as_str()) => (format!("{name}s"), values().into()),
            "capAdd" | "securityOpt" | "forwardPorts" | "mounts" => (name.clone(), values().into()),
            "containerEnv" | "remoteEnv" | "portsAttributes" => (name.clone(), by_key().into()),
            "hostRequirements" => {
                let needs = needs(&by_key());
                (name.clone(), needs)
            }
            "customizations" => {
                let mut spaces: Map<String, Value> = Map::new();
                for item in items {
                    let key = item.key.clone().unwrap_or_default();
                    let list = spaces.entry(key).or_insert_with(|| json!([]));
                    if let Value::Array(list) = list {
                        list.push(item.value.clone());
                    }
                }
                (name.clone(), spaces.into())
            }
            _ => (name.clone(), items[items.len() - 1].value.clone()),
        };
        out.insert(name, value);
    }
    // These it always names.
    for name in ["init", "privileged"] {
        out.entry(name).or_insert(Value::Bool(false));
    }
    for stage in &STAGES[1..] {
        out.entry(format!("{stage}s")).or_insert_with(|| json!([]));
    }
    for name in ["containerEnv", "remoteEnv", "portsAttributes"] {
        out.entry(name).or_insert_with(|| json!({}));
    }
    out
}

/// It counts sizes in bytes, and leaves the whole out where nothing is needed.
fn needs(own: &Map<String, Value>) -> Value {
    let size = |name: &str| own.get(name)?.as_str().and_then(bytes).filter(|n| *n > 0);
    let cpus = own.get("cpus").cloned().filter(|n| n.as_f64() > Some(0.0));
    let gpu = own.get("gpu").cloned().filter(|g| g != &Value::Bool(false));
    let (memory, storage) = (size("memory"), size("storage"));
    if cpus.is_none() && gpu.is_none() && memory.is_none() && storage.is_none() {
        return Value::Null;
    }
    let mut out = Map::from_iter([("cpus".to_owned(), cpus.unwrap_or_else(|| 0.into()))]);
    for (name, size) in [("memory", memory), ("storage", storage)] {
        if let Some(size) = size {
            out.insert(name.into(), size.to_string().into());
        }
    }
    if let Some(gpu) = gpu {
        out.insert("gpu".into(), gpu);
    }
    out.into()
}
