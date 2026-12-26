//! The part of an operator's definition that a script decides at each start
//! (XTND-03): what it is told and what it may change.

use crate::error::{Error, ErrorCode, Result};
use crate::session_type::Definition;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// What `plan(ctx)` is told: these six facts and no other. None is a secret,
/// a path or a time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    /// The sign-in name.
    pub user: String,
    /// The groups of the last sign-in, sorted.
    pub groups: Vec<String>,
    /// The roles, sorted.
    pub roles: Vec<String>,
    /// The preset.
    pub preset: String,
    /// The kind of the backend.
    pub backend_kind: String,
    /// The resource profile.
    pub profile: String,
}

/// What `plan(ctx)` returned.
pub type Returned = Map<String, Value>;

/// The variables through which a product is told its gallery.
const GALLERY_VARIABLES: [&str; 2] = ["EXTENSIONS_GALLERY", "VSX_REGISTRY_URL"];

impl Definition {
    /// The definition with what its script returned, checked as if the
    /// operator had written it so.
    pub fn scripted(&self, returned: &Returned) -> Result<Self> {
        let mut out = self.clone();
        for (field, value) in returned {
            match field.as_str() {
                "command" => {
                    let command: Vec<String> = self.read(field, value)?;
                    self.keeps_the_listener(&command)?;
                    out.command = command;
                }
                "cwd" => out.cwd = self.read(field, value)?,
                "env" => {
                    for (name, value) in self.table(field, value)? {
                        if self.gallery_env.as_ref() == Some(name)
                            || GALLERY_VARIABLES.contains(&name.as_str())
                        {
                            return Err(Error::of(ErrorCode::SessionTypeForbiddenGallery)
                                .with("field", format!("env.{name}")));
                        }
                        let value = self.read(&format!("env.{name}"), value)?;
                        out.env.insert(name.clone(), value);
                    }
                }
                "readiness" => {
                    for (name, value) in self.table(field, value)? {
                        let field = format!("readiness.{name}");
                        match name.as_str() {
                            "path" => out.readiness.path = self.read(&field, value)?,
                            "interval" => out.readiness.interval = self.read(&field, value)?,
                            "timeout" => out.readiness.timeout = self.read(&field, value)?,
                            _ => return Err(self.not_its_field(&field)),
                        }
                    }
                }
                "idle" => {
                    for (name, value) in self.table(field, value)? {
                        let field = format!("idle.{name}");
                        match name.as_str() {
                            "idle_timeout" => {
                                out.idle.idle_timeout = Some(self.read(&field, value)?);
                            }
                            "max_lifetime" => {
                                out.idle.max_lifetime = Some(self.read(&field, value)?);
                            }
                            _ => return Err(self.not_its_field(&field)),
                        }
                    }
                }
                "activity" => {
                    for (name, value) in self.table(field, value)? {
                        let field = format!("activity.{name}");
                        if name != "signals" {
                            return Err(self.not_its_field(&field));
                        }
                        out.activity.signals = self.read(&field, value)?;
                    }
                }
                _ => return Err(self.not_its_field(field)),
            }
        }
        out.check()?;
        Ok(out)
    }

    fn refuse(&self, field: &str, what: &str) -> Error {
        Error::new(
            ErrorCode::SessionTypeDefinitionInvalid,
            format!(
                "The script of the session type {} is not valid: {field} {what}.",
                self.name
            ),
        )
        .with("session_type", self.name.as_str())
        .with("field", field)
    }

    fn not_its_field(&self, field: &str) -> Error {
        self.refuse(field, "is no field that a script may return")
    }

    fn read<T: serde::de::DeserializeOwned>(&self, field: &str, value: &Value) -> Result<T> {
        T::deserialize(value)
            .map_err(|_| self.refuse(field, "has a value that the field cannot have"))
    }

    fn table<'v>(&self, field: &str, value: &'v Value) -> Result<&'v Map<String, Value>> {
        value
            .as_object()
            .ok_or_else(|| self.refuse(field, "has to be a dict"))
    }

    /// Whether a new command still starts the product and leaves its listener
    /// where it was: the program and every word that says where to listen
    /// stay, in their order.
    fn keeps_the_listener(&self, command: &[String]) -> Result<()> {
        let mut rest = command.iter();
        let mut kept = self
            .command
            .iter()
            .enumerate()
            .filter(|(n, word)| *n > 0 && places_the_listener(word));
        if self.command.first() == rest.next() && kept.all(|(_, word)| rest.any(|w| w == word)) {
            Ok(())
        } else {
            Err(self.refuse(
                "command",
                "has to keep the program and every word with {socket}, {port}, {runtime_dir} or a loopback address, in their order",
            ))
        }
    }
}

fn places_the_listener(word: &str) -> bool {
    [
        "{socket}",
        "{port}",
        "{runtime_dir}",
        "127.",
        "localhost",
        "::1",
    ]
    .iter()
    .any(|part| word.contains(part))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_type::tests::THEIA;
    use serde_json::json;

    fn theia() -> Definition {
        Definition::parse_operator("theia", THEIA).unwrap()
    }

    fn scripted(returned: Value) -> Result<Definition> {
        theia().scripted(returned.as_object().unwrap())
    }

    /// AT-EXTN-02-1 and -2: what is returned replaces or joins, and the rest
    /// stays.
    #[test]
    fn a_script_changes_its_six_fields() {
        let out = scripted(json!({
            "command": ["theia", "start", "--log=1", "--hostname=127.0.0.1", "--port={port}", "{workspace}"],
            "cwd": "home",
            "env": {"EDITOR_PROFILE": "cluster"},
            "readiness": {"timeout": "90s"},
            "idle": {"idle_timeout": "1h"},
            "activity": {"signals": ["user_input"]},
        }))
        .unwrap();
        assert_eq!(out.command[2], "--log=1");
        assert_eq!(out.env["VSX_REGISTRY_URL"], "http://127.0.0.1:9/");
        assert_eq!(out.env["EDITOR_PROFILE"], "cluster");
        assert_eq!(out.readiness.timeout.millis(), 90_000);
        assert_eq!(out.readiness.interval, theia().readiness.interval);
        assert_eq!(out.idle.idle_timeout.unwrap().millis(), 3_600_000);
        assert_eq!(out.activity.signals.len(), 1);
        assert_eq!(scripted(json!({})).unwrap(), theia());
    }

    /// AT-EXTN-02-3, NT-EXTN-01a: identity, licence, listener, rights and the
    /// gallery stay with the file.
    #[test]
    fn a_script_changes_nothing_else() {
        use ErrorCode::{SessionTypeDefinitionInvalid as Invalid, SessionTypeForbiddenGallery};
        for (returned, code, named) in [
            (json!({"name": "x"}), Invalid, "name"),
            (json!({"licence_row": "LIC-01"}), Invalid, "licence_row"),
            (
                json!({"listener": {"auth": "bridge_secret"}}),
                Invalid,
                "listener",
            ),
            (json!({"needs_shell": false}), Invalid, "needs_shell"),
            (
                json!({"html_origin": "may_request"}),
                Invalid,
                "html_origin",
            ),
            (json!({"uid": 0}), Invalid, "uid"),
            (
                json!({"readiness": {"kind": "http_get"}}),
                Invalid,
                "readiness.kind",
            ),
            (
                json!({"activity": {"busy_probe": {}}}),
                Invalid,
                "activity.busy_probe",
            ),
            (json!({"cwd": "/etc"}), Invalid, "cwd"),
            (json!({"env": {"A": 1}}), Invalid, "env.A"),
            (json!({"env": ["A"]}), Invalid, "env"),
            (json!({"command": "theia"}), Invalid, "command"),
            (
                json!({"env": {"VSX_REGISTRY_URL": "http://127.0.0.1:9/"}}),
                SessionTypeForbiddenGallery,
                "env.VSX_REGISTRY_URL",
            ),
            (
                json!({"env": {"EXTENSIONS_GALLERY": "x"}}),
                SessionTypeForbiddenGallery,
                "env.EXTENSIONS_GALLERY",
            ),
        ] {
            let error = scripted(returned.clone()).unwrap_err();
            assert_eq!(error.code, code, "{returned}");
            assert_eq!(error.detail["field"], named, "{returned}");
        }
    }

    /// The merged definition is judged as one that the operator wrote.
    #[test]
    fn what_is_returned_is_checked_as_a_definition() {
        for returned in [
            json!({"env": {"OPENSEAT_STUDIO_AGENT_BOOTSTRAP": "/tmp/x"}}),
            json!({"env": {"OPENSEAT_STUDIO_LOCAL_STATE": "/tmp/x"}}),
            json!({"env": {"A=B": "x"}}),
            json!({"env": {"A": "{socket}"}}),
            json!({"env": {"A": format!("oss_agc_{}", "a".repeat(43))}}),
            json!({"readiness": {"timeout": "1ms"}}),
            json!({"readiness": {"path": "x"}}),
            json!({"idle": {"idle_timeout": "0s"}}),
        ] {
            let error = scripted(returned.clone()).unwrap_err();
            assert_eq!(
                error.code,
                ErrorCode::SessionTypeDefinitionInvalid,
                "{returned}"
            );
        }
        let error = scripted(json!({"env": {"A": "https://open-vsx.org"}})).unwrap_err();
        assert_eq!(error.code, ErrorCode::SessionTypeForbiddenGallery);
        let editor = json!({"command": ["theia", "start", "--hostname=127.0.0.1", "--port={port}", "&& code tunnel"]});
        let error = scripted(editor).unwrap_err();
        assert_eq!(error.code, ErrorCode::SessionTypeForbiddenProduct);
    }

    /// AT-EXTN-02-3: a script never moves the listener and never starts
    /// another product.
    #[test]
    fn a_returned_command_keeps_program_and_listener() {
        for command in [
            json!([]),
            json!(["other", "start", "--hostname=127.0.0.1", "--port={port}"]),
            json!(["theia", "start", "--hostname=127.0.0.1"]),
            json!(["theia", "start", "--port={port}", "--hostname=127.0.0.1"]),
            json!(["theia", "start", "--hostname=127.0.0.1", "--port=80"]),
            json!([
                "theia",
                "start",
                "--hostname=127.0.0.1",
                "--port={port}",
                "--hostname=0.0.0.0"
            ]),
        ] {
            let error = scripted(json!({ "command": command })).unwrap_err();
            assert_eq!(
                error.code,
                ErrorCode::SessionTypeDefinitionInvalid,
                "{command}"
            );
        }
    }
}
