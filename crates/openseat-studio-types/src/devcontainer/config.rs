//! The file of the repository (DCFG-01, steps 3 and 4).

use super::merge::Part;
use super::order::MOST;
use super::variables::{self, Variables};
use super::{Source, json, refusal, unreadable};
use crate::error::{Error, ErrorCode, Result};
use serde_json::{Map, Value};

/// The label of an image that holds parts of a configuration.
pub const LABEL: &str = "devcontainer.metadata";

const COMPOSE: [&str; 3] = ["dockerComposeFile", "service", "runServices"];

/// A configuration as it stands in the file.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Its path in the repository.
    pub path: String,
    /// Its members.
    pub properties: Map<String, Value>,
    /// The names of its Features in the order of the file.
    features: Vec<String>,
}

/// Whether a path is one where a configuration is looked for.
#[must_use]
pub fn is_config_path(path: &str) -> bool {
    match path.split('/').collect::<Vec<_>>()[..] {
        [".devcontainer.json"] | [".devcontainer", "devcontainer.json"] => true,
        [".devcontainer", folder, "devcontainer.json"] => {
            !matches!(folder, "" | "." | "..") && !folder.contains(['\0', '\\'])
        }
        _ => false,
    }
}

/// Chooses a configuration from the paths that exist, or says why none is
/// chosen. `asked` is the `config_path` of the start.
pub fn choose<'a>(paths: &[&'a str], asked: Option<&str>) -> Result<&'a str> {
    let refuse = |text: &str, found: &[&str]| {
        let error = Error::new(ErrorCode::EnvironmentConfigNotFound, text);
        Err(match found {
            [] => error,
            found => error.with("found", found.to_vec()),
        })
    };
    let mut all: Vec<&str> = paths
        .iter()
        .copied()
        .filter(|p| is_config_path(p))
        .collect();
    all.sort_unstable();
    if let Some(asked) = asked {
        return match all.iter().find(|p| **p == asked) {
            Some(path) => Ok(path),
            None => refuse(
                "There is no configuration at the path that was asked for.",
                &all,
            ),
        };
    }
    let first = [".devcontainer/devcontainer.json", ".devcontainer.json"];
    if let Some(path) = first.iter().find_map(|f| all.iter().find(|p| *p == f)) {
        return Ok(path);
    }
    match all[..] {
        [] => refuse("The repository has no `devcontainer.json`.", &[]),
        [one] => Ok(one),
        _ => refuse(
            "Several folders have a configuration, and none is named.",
            &all,
        ),
    }
}

impl Config {
    /// Reads the file at a path of the repository.
    pub fn read(path: &str, text: &[u8]) -> Result<Self> {
        let mut read = json::read(text).map_err(|p| unreadable(path, "The configuration", &p))?;
        let invalid =
            |text: &str| Error::new(ErrorCode::EnvironmentConfigInvalid, text).with("file", path);
        let Value::Object(properties) = read.value else {
            return Err(invalid("The configuration is no object."));
        };
        let has = |name: &str| properties.get(name).is_some_and(|v| !v.is_null());
        if let Some(name) = COMPOSE.into_iter().find(|name| has(name)) {
            return Err(refusal(
                ErrorCode::EnvironmentComposeUnsupported,
                name,
                &Source::File,
                "The configuration uses Compose, which is not offered.",
            )
            .with("file", path));
        }
        match ["image", "build", "dockerFile"]
            .into_iter()
            .filter(|name| has(name))
            .count()
        {
            1 => {}
            0 => {
                return Err(invalid(
                    "The configuration names no `image` and no `build`.",
                ));
            }
            _ => {
                return Err(invalid(
                    "The configuration names more than one of `image`, `build` and `dockerFile`.",
                ));
            }
        }
        variables::check(&properties, &Source::File)?;
        let features = match properties.get("features") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Object(_)) => read.order.remove("features").unwrap_or_default(),
            Some(_) => return Err(invalid("The value of `features` is no object.")),
        };
        if features.len() > MOST {
            return Err(invalid("The configuration names too many Features."));
        }
        Ok(Self {
            path: path.to_owned(),
            properties,
            features,
        })
    }

    /// The Features of the file with their options, in the order of the file.
    #[must_use]
    pub fn features(&self, variables: &Variables) -> Vec<(String, Value)> {
        let options = |name: &String| {
            let mut options = self.properties["features"][name].clone();
            variables.replace_all(&mut options);
            (name.clone(), options)
        };
        self.features.iter().map(options).collect()
    }

    /// The names in `overrideFeatureInstallOrder`.
    #[must_use]
    pub fn first_features(&self) -> Vec<String> {
        let names = self.properties.get("overrideFeatureInstallOrder");
        let names = names.and_then(Value::as_array).into_iter().flatten();
        names.filter_map(Value::as_str).map(str::to_owned).collect()
    }

    /// The file as the last part of the merge.
    #[must_use]
    pub fn part(&self) -> Part {
        Part {
            source: Source::File,
            properties: self.properties.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configuration_is_chosen_and_never_silently() {
        let main = ".devcontainer/devcontainer.json";
        let (one, two) = (
            ".devcontainer/a/devcontainer.json",
            ".devcontainer/b/devcontainer.json",
        );
        let choose = |paths: &[&'static str], asked| {
            choose(paths, asked).map_err(|e| {
                assert_eq!(e.code, ErrorCode::EnvironmentConfigNotFound);
                e.detail
                    .get("found")
                    .map_or(0, |f| f.as_array().unwrap().len())
            })
        };
        assert_eq!(choose(&[one, ".devcontainer.json", main], None), Ok(main));
        assert_eq!(
            choose(&[one, ".devcontainer.json"], None),
            Ok(".devcontainer.json")
        );
        assert_eq!(choose(&[one], None), Ok(one));
        assert_eq!(choose(&[one, two], None), Err(2));
        assert_eq!(choose(&[one, two], Some(two)), Ok(two));
        assert_eq!(choose(&[main], Some(one)), Err(1));
        assert_eq!(choose(&[], None), Err(0));
        // Deeper ones and other names are no configuration.
        assert_eq!(
            choose(
                &[
                    ".devcontainer/a/b/devcontainer.json",
                    "devcontainer.json",
                    ".devcontainer/../devcontainer.json"
                ],
                None
            ),
            Err(0)
        );
        assert_eq!(
            choose(&["../devcontainer.json"], Some("../devcontainer.json")),
            Err(0)
        );
    }

    #[test]
    fn a_file_has_one_source_and_no_compose() {
        let read = |text: &str| Config::read(".devcontainer.json", text.as_bytes());
        let code = |text: &str| read(text).unwrap_err().code;
        assert!(read("{\"image\": \"a\", \"build\": null} // x").is_ok());
        assert!(read("{\"dockerFile\": \"a\"}").is_ok());
        for bad in [
            "{}",
            "[]",
            "{",
            "{\"image\": \"a\", \"build\": {}}",
            "{\"dockerFile\": \"a\", \"build\": {}}",
            "{\"image\": \"a\", \"features\": []}",
            "{\"image\": \"a\", \"x\": \"${y}\"}",
        ] {
            assert_eq!(code(bad), ErrorCode::EnvironmentConfigInvalid, "{bad}");
        }
        for name in COMPOSE {
            let error = read(&format!("{{\"image\": \"a\", \"{name}\": []}}")).unwrap_err();
            assert_eq!(error.code, ErrorCode::EnvironmentComposeUnsupported);
            assert_eq!(error.detail["property"], name);
        }
        let error = read("{\n \"image\": a}").unwrap_err();
        assert_eq!(
            (&error.detail["line"], &error.detail["column"]),
            (&2.into(), &11.into())
        );
        assert_eq!(error.detail["file"], ".devcontainer.json");
    }
}
