//! Holds the merge and the order of the Features against what the reference
//! tool said to the same input (X-18). The cases in
//! `devcontainer_reference.jsonl` are of `experiments/X-18/own.py` (all by hand and 60 of those by chance), and the
//! answers were recorded with `@devcontainers/cli` 0.93.0.

use openseat_studio_types::devcontainer::Config;
use openseat_studio_types::devcontainer::compare::differences;
use openseat_studio_types::devcontainer::features::Found;
use openseat_studio_types::devcontainer::merge::{self, Merged, Part};
use openseat_studio_types::devcontainer::order::{Feature, install_order};
use openseat_studio_types::devcontainer::variables::Variables;
use openseat_studio_types::{ErrorCode, Result};
use serde_json::{Value, json};

fn studio(case: &Value) -> Result<(Merged, Vec<Feature>)> {
    let text = |name: &str| case[name].as_str().unwrap_or_default();
    let config = Config::read(text("config_path"), text("config").as_bytes())?;
    let variables = Variables {
        local: text("workspace"),
        container: text("container_folder"),
        id: None,
    };
    let found = case["found"].as_object().into_iter().flatten();
    let found = found.map(|(reference, f)| {
        let text = |name: &str| f[name].as_str().unwrap_or_default().to_owned();
        let found = Found {
            digest: text("digest"),
            metadata: text("metadata"),
        };
        (reference.clone(), found)
    });
    let found = found.collect();
    let wanted = config.features(&variables);
    let features = install_order(&wanted, &config.first_features(), &config.path, &found)?;
    let mut parts = match case["label"].as_str() {
        Some(label) => merge::label(label)?,
        None => Vec::new(),
    };
    parts.extend(features.iter().map(Part::from));
    parts.push(config.part());
    Ok((merge::merge(&parts, &variables)?, features))
}

fn cases() -> impl Iterator<Item = Value> {
    let cases = include_str!("devcontainer_reference.jsonl").lines();
    cases.map(|line| serde_json::from_str(line).unwrap())
}

#[test]
fn the_merge_and_the_order_are_those_of_the_reference_tool() {
    let (mut same, mut circles) = (0, 0);
    for case in cases() {
        let name = &case["name"];
        let reference = &case["reference"];
        if reference.is_null() {
            // The one reason in these cases.
            assert!(case["error"].as_str().unwrap().contains("Circular"));
            let error = studio(&case).expect_err("a circle was accepted");
            assert_eq!(
                error.code,
                ErrorCode::EnvironmentFeatureNotAllowed,
                "{name}"
            );
            circles += 1;
            continue;
        }
        let (merged, features) = studio(&case).unwrap_or_else(|e| panic!("{name}: {e}"));
        let found = differences(
            &merged,
            &features,
            &reference["merged"],
            &reference["order"],
        );
        assert_eq!(found, [""; 0], "{name}");
        same += 1;
    }
    assert!(same > 50 && circles > 10, "{same} and {circles}");
}

/// A comparison that finds nothing would pass every case above.
#[test]
fn a_difference_is_found() {
    let case = cases().find(|c| c["name"] == "every property").unwrap();
    let (merged, features) = studio(&case).unwrap();
    let reference = &case["reference"];
    for name in reference["merged"].as_object().unwrap().keys() {
        let mut other = reference["merged"].clone();
        other[name] = json!("another");
        let found = differences(&merged, &features, &other, &reference["order"]);
        assert_eq!(found, [name.as_str()]);
        other.as_object_mut().unwrap().remove(name);
        let found = differences(&merged, &features, &other, &reference["order"]);
        assert_eq!(found, [name.as_str()]);
    }
    let found = differences(&merged, &features, &reference["merged"], &json!([]));
    assert_eq!(found, ["features"]);
}
