//! compare FILE...: reads the cases of `cases.py` and says for each whether the
//! Studio merges and orders as the reference tool does, and what it would then
//! say to a start.
//!
//! compare plan FILE NAME: what a build of that case needs, as JSON.
//!
//! compare dockerfile FILE [IMAGE=DIGEST]...: the images of a Dockerfile, or
//! with their digests the file that the builder gets.

use openseat_studio_types::Result;
use openseat_studio_types::devcontainer::compare::differences;
use openseat_studio_types::devcontainer::features::Found;
use openseat_studio_types::devcontainer::judge::{Backend, Environment, Session, judge};
use openseat_studio_types::devcontainer::merge::{self, Merged, Part};
use openseat_studio_types::devcontainer::order::{Feature, install_order};
use openseat_studio_types::devcontainer::variables::Variables;
use openseat_studio_types::devcontainer::{Config, dockerfile};
use openseat_studio_types::helper::Resources;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::BufRead;

fn studio(case: &Value) -> Result<(Merged, Vec<Feature>)> {
    let text = |name: &str| case[name].as_str().unwrap_or_default();
    let config = Config::read(text("config_path"), text("config").as_bytes())?;
    let variables = Variables {
        local: text("workspace"),
        container: text("container_folder"),
        id: None,
    };
    let found = case["found"].as_object().into_iter().flatten();
    let found: BTreeMap<_, _> = found
        .map(|(reference, f)| {
            let text = |name: &str| f[name].as_str().unwrap_or_default().to_owned();
            let found = Found {
                digest: text("digest"),
                metadata: text("metadata"),
            };
            (reference.clone(), found)
        })
        .collect();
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

/// With what the tool had for the folders the paths of the session differ, so
/// the merge is made anew.
fn start(case: &Value) -> Result<(Vec<Feature>, Environment)> {
    let mut case = case.clone();
    let workspace = "/home/ana/workspaces/a-1";
    case["container_folder"] = workspace.into();
    let path = case["config_path"].as_str().unwrap_or_default().to_owned();
    case["workspace"] = workspace.into();
    let (merged, features) = studio(&case)?;
    let resources = Resources {
        cpu: None,
        memory: None,
        processes: None,
    };
    let session = Session {
        backend: Backend::Container,
        builds: true,
        workspace,
        resources: &resources,
        credential: None,
        taken: &[],
    };
    let environment = judge(&merged, &features, &path, &session)?;
    Ok((features, environment))
}

fn cases(file: &str) -> impl Iterator<Item = Value> {
    let file = std::io::BufReader::new(std::fs::File::open(file).unwrap());
    file.lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
}

fn plan(file: &str, name: &str) {
    let case = cases(file).find(|c| c["name"] == name).unwrap();
    let (features, environment) = start(&case).unwrap();
    let feature = |f: &Feature| json!({"reference": f.reference, "digest": f.digest, "options": f.options, "metadata": f.metadata});
    let build = environment.build.map(|b| {
        json!({"dockerfile": b.dockerfile, "context": b.context, "target": b.target, "args": b.args})
    });
    let features: Vec<_> = features.iter().map(feature).collect();
    let plan = json!({"image": environment.image, "build": build, "user": environment.user, "features": features});
    println!("{plan}");
}

fn write_dockerfile(file: &str, digests: &[String]) -> Result<()> {
    let text = std::fs::read(file).unwrap();
    let args = std::env::var("ARGS").map_or(BTreeMap::new(), |a| serde_json::from_str(&a).unwrap());
    let parsed = dockerfile::read(&text, &args, "linux/amd64")?;
    if digests.is_empty() {
        println!(
            "{}",
            json!({"images": parsed.images(), "base": parsed.base(None)?, "warnings": parsed.warnings})
        );
        return Ok(());
    }
    let pair = |d: &String| {
        d.rsplit_once('=')
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
    };
    print!(
        "{}",
        parsed.write(&digests.iter().filter_map(pair).collect())?
    );
    Ok(())
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    match words[0].as_str() {
        "plan" => return plan(&words[1], &words[2]),
        "dockerfile" => {
            if let Err(e) = write_dockerfile(&words[1], &words[2..]) {
                println!("refused: {e} {}", Value::Object(e.detail.clone()));
            }
            return;
        }
        _ => {}
    }
    let mut answers: BTreeMap<String, usize> = BTreeMap::new();
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    let mut several = 0;
    for case in words.iter().flat_map(|file| cases(file)) {
        let reference = &case["reference"];
        let mut comparable = case.clone();
        let compose = reference["merged"].is_null() && !reference.is_null();
        if compose {
            // The Studio refuses it. What is left has the same Features.
            let text = case["config"].as_str().unwrap();
            let config = Config::read(".devcontainer.json", text.as_bytes());
            assert_eq!(
                config.unwrap_err().code.as_str(),
                "environment.compose_unsupported"
            );
            let read = openseat_studio_types::devcontainer::json::read(text.as_bytes());
            let read = read.ok().unwrap();
            // The order of the members is kept, as the order rests on it.
            let of = &read.value["features"];
            let names = read.order.get("features").cloned().unwrap_or_default();
            let features = names.iter().map(|n| format!("{}: {}", json!(n), of[n]));
            let features: Vec<_> = features.collect();
            let first = read.value.get("overrideFeatureInstallOrder").cloned();
            comparable["config"] = format!(
                "{{\"image\": \"x\", \"features\": {{{}}}, \"overrideFeatureInstallOrder\": {}}}",
                features.join(", "),
                first.unwrap_or(json!([]))
            )
            .into();
        }
        let (outcome, about) = match (studio(&comparable), reference.is_null()) {
            (Ok((merged, features)), false) => {
                let order = &reference["order"];
                let mut found = differences(&merged, &features, &reference["merged"], order);
                if compose {
                    found.retain(|name| name == "features");
                }
                several += usize::from(found.is_empty() && features.len() > 1);
                match (found.is_empty(), compose) {
                    (true, false) => ("same", String::new()),
                    (true, true) => ("same order, with Compose", String::new()),
                    _ => ("DIFFERENT", found.join(", ")),
                }
            }
            (Err(e), false) => {
                let detail = Value::Object(e.detail.clone());
                ("refused by the Studio", format!("{e} {detail}"))
            }
            (Ok(_), true) => ("refused by the tool", case["error"].to_string()),
            (Err(e), true) => ("refused by both", format!("{e} | {}", case["error"])),
        };
        let answer = match start(&case) {
            Ok(_) => "a session".to_owned(),
            Err(e) => {
                let get = |name: &str| e.detail.get(name).and_then(Value::as_str);
                let what = get("variable").map(|v| format!("${{{v}}}"));
                let what = what.or(get("property").map(str::to_owned));
                let what = what.or(get("feature").map(|_| "a Feature".to_owned()));
                format!("{} {}", e.code.as_str(), what.unwrap_or_default())
            }
        };
        *count.entry(outcome).or_default() += 1;
        println!(
            "{outcome}\t{}\t{about}\t{answer}",
            case["name"].as_str().unwrap()
        );
        *answers.entry(answer).or_default() += 1;
    }
    println!("\n{count:?}, several Features in the same order: {several}");
    println!("What a start of each would get: {answers:#?}");
}
