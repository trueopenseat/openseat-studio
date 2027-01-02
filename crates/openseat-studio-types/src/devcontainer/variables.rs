//! The variables of a configuration (DCFG-04).

use super::{Source, refusal};
use crate::error::{ErrorCode, Result};
use serde_json::{Map, Value};

/// What the variables stand for.
#[derive(Clone, Copy, Debug)]
pub struct Variables<'a> {
    /// The value of `${localWorkspaceFolder}`.
    pub local: &'a str,
    /// The value of `${containerWorkspaceFolder}`.
    pub container: &'a str,
    /// The value of `${devcontainerId}`. Without one it stays as it is.
    pub id: Option<&'a str>,
}

/// Each `${…}` of a text: where it starts, where it ends, and what is in it.
/// As in the reference tool it ends at the first brace and in the same line.
fn each(text: &str) -> impl Iterator<Item = (usize, usize, &str)> {
    let mut from = 0;
    std::iter::from_fn(move || {
        loop {
            let start = from + text[from..].find("${")?;
            let inner = &text[start + 2..];
            // What has no end on its line is no variable.
            match inner.find(['}', '\n', '\r', '\u{2028}', '\u{2029}']) {
                Some(end) if inner.as_bytes()[end] == b'}' => {
                    from = start + end + 3;
                    return Some((start, from, &inner[..end]));
                }
                _ => from = start + 2,
            }
        }
    })
}

/// Goes through every text of a value, the names of members included.
fn texts<'a>(value: &'a Value, see: &mut impl FnMut(&'a str) -> Result<()>) -> Result<()> {
    match value {
        Value::String(text) => see(text),
        Value::Array(list) => list.iter().try_for_each(|v| texts(v, see)),
        Value::Object(map) => map.iter().try_for_each(|(name, v)| {
            see(name)?;
            texts(v, see)
        }),
        _ => Ok(()),
    }
}

/// Refuses the variables that are never replaced, wherever they stand, and
/// even in what the Studio leaves out later. It is asked before anything is replaced.
///
/// The `containerEnv` of a Feature is written into the Dockerfile, where
/// `${PATH}` is the variable of the image.
pub fn check(properties: &Map<String, Value>, source: &Source) -> Result<()> {
    let of_a_feature = matches!(source, Source::Feature { .. });
    for (property, value) in properties {
        let in_dockerfile = of_a_feature && property == "containerEnv";
        texts(value, &mut |text| {
            for (_, _, inner) in each(text) {
                let name = inner.split(':').next().unwrap_or_default();
                let refuse = |code, why: &str| {
                    let text = format!("The variable ${{{name}}} {why}");
                    Err(refusal(code, property, source, text).with("variable", name))
                };
                match name {
                    "localEnv" | "env" => refuse(
                        ErrorCode::EnvironmentForbiddenProperty,
                        "would read the environment of a local machine, and there is none.",
                    )?,
                    _ if in_dockerfile => {}
                    "containerEnv" if property != "remoteEnv" => refuse(
                        ErrorCode::EnvironmentConfigInvalid,
                        "is known in `remoteEnv` only.",
                    )?,
                    "containerEnv" if !inner.contains(':') => refuse(
                        ErrorCode::EnvironmentConfigInvalid,
                        "has no name of a variable after a colon.",
                    )?,
                    "containerEnv"
                    | "localWorkspaceFolder"
                    | "localWorkspaceFolderBasename"
                    | "containerWorkspaceFolder"
                    | "containerWorkspaceFolderBasename"
                    | "devcontainerId" => {}
                    _ => refuse(ErrorCode::EnvironmentConfigInvalid, "is not known.")?,
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

impl Variables<'_> {
    /// Replaces the variables of a text. `${containerEnv:…}` stays: the agent
    /// reads it in the session. A value that was put in is not looked at again.
    #[must_use]
    pub fn replace(&self, text: &str) -> String {
        let base = |path: &str| {
            let path = path.trim_end_matches('/');
            path.rsplit('/').next().unwrap_or_default().to_owned()
        };
        let mut out = String::with_capacity(text.len());
        let mut done = 0;
        for (start, end, inner) in each(text) {
            out.push_str(&text[done..start]);
            done = end;
            match (inner.split(':').next().unwrap_or_default(), self.id) {
                ("localWorkspaceFolder", _) => out.push_str(self.local),
                ("containerWorkspaceFolder", _) => out.push_str(self.container),
                ("localWorkspaceFolderBasename", _) => out.push_str(&base(self.local)),
                ("containerWorkspaceFolderBasename", _) => out.push_str(&base(self.container)),
                ("devcontainerId", Some(id)) => out.push_str(id),
                _ => out.push_str(&text[start..end]),
            }
        }
        out.push_str(&text[done..]);
        out
    }

    /// Replaces the variables of every text of a value, the names of members
    /// left out, as the reference tool does.
    pub fn replace_all(&self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.replace(text),
            Value::Array(list) => list.iter_mut().for_each(|v| self.replace_all(v)),
            Value::Object(map) => map.values_mut().for_each(|v| self.replace_all(v)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const OURS: Variables = Variables {
        local: "/home/ana/workspaces/a-1",
        container: "/home/ana/workspaces/a-1/sub/",
        id: Some("0123"),
    };

    #[test]
    fn known_variables_are_replaced_once() {
        assert_eq!(
            OURS.replace("${localWorkspaceFolder}:${localWorkspaceFolderBasename}/${containerWorkspaceFolderBasename}-${devcontainerId}$"),
            "/home/ana/workspaces/a-1:a-1/sub-0123$"
        );
        let twice = Variables {
            local: "${devcontainerId}",
            ..OURS
        };
        assert_eq!(
            twice.replace("${localWorkspaceFolder}"),
            "${devcontainerId}"
        );
        assert_eq!(OURS.replace("${containerEnv:PATH}"), "${containerEnv:PATH}");
        assert_eq!(OURS.replace("é${ ${é\n} $${x"), "é${ ${é\n} $${x");
        let mut value = json!({"${devcontainerId}": ["${devcontainerId}", 1]});
        OURS.replace_all(&mut value);
        assert_eq!(value, json!({"${devcontainerId}": ["0123", 1]}));
    }

    #[test]
    fn a_refused_variable_is_found_wherever_it_stands() {
        let code = |value: Value| {
            check(value.as_object().unwrap(), &Source::File).map_err(|e| {
                (
                    e.code.as_str(),
                    e.detail["property"].as_str().unwrap().to_owned(),
                )
            })
        };
        let forbidden = |p: &str| Err(("environment.forbidden_property", p.to_owned()));
        let invalid = |p: &str| Err(("environment.config_invalid", p.to_owned()));
        assert_eq!(
            code(json!({"customizations": {"x": [{"y": "a${localEnv:HOME:x}"}]}})),
            forbidden("customizations")
        );
        assert_eq!(code(json!({"name": "${env:HOME}"})), forbidden("name"));
        assert_eq!(code(json!({"name": "${localEnv}"})), forbidden("name"));
        assert_eq!(
            code(json!({"containerEnv": {"A": "${containerEnv:PATH}"}})),
            invalid("containerEnv")
        );
        assert_eq!(
            code(json!({"remoteEnv": {"A": "${containerEnv}"}})),
            invalid("remoteEnv")
        );
        let feature = Source::Feature {
            digest: String::new(),
            reference: String::new(),
        };
        let path = json!({"containerEnv": {"PATH": "/a:${PATH}"}});
        assert!(check(path.as_object().unwrap(), &feature).is_ok());
        assert!(check(path.as_object().unwrap(), &Source::File).is_err());
        let local = json!({"containerEnv": {"PATH": "${localEnv:PATH}"}});
        assert!(check(local.as_object().unwrap(), &feature).is_err());
        assert_eq!(code(json!({"x": {"${HOME}": 1}})), invalid("x"));
        assert_eq!(code(json!({"x": "${}"})), invalid("x"));
        assert_eq!(code(json!({"x": "${a\n}${b"})), Ok(()));
        assert_eq!(
            code(json!({"remoteEnv": {"A": "${containerEnv:PATH:b}:${localWorkspaceFolder}"}})),
            Ok(())
        );
    }
}
