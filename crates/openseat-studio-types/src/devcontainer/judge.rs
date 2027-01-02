//! What becomes of each property of the merged configuration (DCFG-02 and
//! DCFG-05).
//!
//! The rows of the table are gone through from the top, and the first one that
//! refuses decides. What no row accepts is refused or left out with a warning;
//! nothing passes in silence.

use super::features::{directory, join};
use super::merge::{ELSEWHERE, Item, Merged, STAGES, bytes, mount};
use super::order::Feature;
use super::{Source, image_name, refusal};
use crate::error::{Error, ErrorCode, Result};
use crate::helper::Resources;
use crate::names::{is_own_variable, is_variable};
use crate::secret::holds_studio_secret;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// The most bytes that the commands and the variables of a session have as
/// JSON. They travel in the plan.
pub const LARGEST_LIFECYCLE: usize = 512 << 10;

/// The most ports that are listed.
const MOST_PORTS: usize = 1024;
/// The most warnings that are kept. One more says that there were others.
const MOST_WARNINGS: usize = 200;

/// Every property that has a row, in the order of the rows.
const TABLE: [&str; 44] = [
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
    "forwardPorts",
    "portsAttributes",
    "otherPortsAttributes",
    "appPort",
    "containerEnv",
    "remoteEnv",
    "remoteUser",
    "containerUser",
    "updateRemoteUserUID",
    "userEnvProbe",
    "overrideCommand",
    "shutdownAction",
    "init",
    "privileged",
    "capAdd",
    "securityOpt",
    "mounts",
    "workspaceMount",
    "workspaceFolder",
    "runArgs",
    "customizations",
    "hostRequirements",
    STAGES[0],
    STAGES[1],
    STAGES[2],
    STAGES[3],
    STAGES[4],
    STAGES[5],
    "waitFor",
    // Rows of a Feature.
    "entrypoint",
    // What the reference tool moves into `customizations`.
    "extensions",
    "settings",
    "devPort",
];

/// The kind of backend that the session starts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// Containers of the host.
    Container,
    /// A cluster.
    Kubernetes,
    /// Processes of the host. It has no environments of this kind.
    Process,
}

/// What the judgement needs to know besides the configuration.
#[derive(Clone, Copy, Debug)]
pub struct Session<'a> {
    /// The backend.
    pub backend: Backend,
    /// `builds.enabled`.
    pub builds: bool,
    /// The path of the workspace in the session. The merge had the same.
    pub workspace: &'a str,
    /// The limits of the resource profile.
    pub resources: &'a Resources,
    /// The credential of the clone, where there is one.
    pub credential: Option<&'a str>,
    /// Names of variables that the session type or the person sets.
    pub taken: &'a [&'a str],
}

/// Something that is not honoured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    /// The property.
    pub property: String,
    /// Whose it is.
    pub source: Source,
    /// A sentence for the owner of the session.
    pub text: String,
}

/// The build of the Dockerfile of the repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Build {
    /// The path of the Dockerfile in the repository.
    pub dockerfile: String,
    /// The directory of the context in the repository.
    pub context: String,
    /// The stage to stop at.
    pub target: Option<String>,
    /// The arguments.
    pub args: BTreeMap<String, String>,
}

/// A command of the lifecycle.
#[derive(Clone, Debug, PartialEq)]
pub struct Command {
    /// Its stage.
    pub stage: &'static str,
    /// Whose it is.
    pub source: Source,
    /// A line for a shell, a list of words, or several of these by name.
    pub command: Value,
}

/// What a configuration comes to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Environment {
    /// The name to show.
    pub name: Option<String>,
    /// The image, with its registry. Without one there is a `build`.
    pub image: Option<String>,
    /// The build of a Dockerfile.
    pub build: Option<Build>,
    /// The ports to list, with their labels.
    pub ports: Vec<(u16, Option<String>)>,
    /// Variables of the session.
    pub container_env: BTreeMap<String, String>,
    /// Variables that are applied after those. `None` takes one away.
    pub remote_env: BTreeMap<String, Option<String>>,
    /// The user of the image that the person takes the place of.
    pub user: Option<String>,
    /// How the variables of the shell are found.
    pub user_env_probe: Option<String>,
    /// The directory in which the session starts.
    pub workspace_folder: String,
    /// The commands, by stage and then in the order of the merge.
    pub commands: Vec<Command>,
    /// The stage that the session waits for.
    pub wait_for: String,
    /// What is not honoured.
    pub warnings: Vec<Warning>,
}

/// Judges a merged configuration and the options of its Features.
/// `config_path` is where the file is.
pub fn judge(
    merged: &Merged,
    features: &[Feature],
    config_path: &str,
    session: &Session,
) -> Result<Environment> {
    if session.backend == Backend::Process {
        return Err(Error::new(
            ErrorCode::EnvironmentProcessBackendRefused,
            "A repository environment needs containers, and this backend starts processes.",
        ));
    }
    let mut judge = Judge {
        merged,
        features,
        config_path,
        session,
        mount_target: None,
        out: Environment {
            workspace_folder: session.workspace.to_owned(),
            wait_for: STAGES[2].to_owned(),
            ..Environment::default()
        },
    };
    for property in TABLE {
        let own = merged.items(property);
        let elsewhere = merged.items(ELSEWHERE).iter();
        let elsewhere = elsewhere.filter(|i| i.key.as_deref() == Some(property));
        judge.elsewhere(property, elsewhere)?;
        if !own.is_empty() {
            judge.row(property, own)?;
        }
    }
    let unknown = |name: &str| name != ELSEWHERE && !TABLE.contains(&name);
    for (name, items) in merged.0.iter().filter(|(name, _)| unknown(name)) {
        judge.warn(name, &items[0], "The property is not known.");
    }
    for item in merged.items(ELSEWHERE) {
        let name = item.key.as_deref().unwrap_or_default();
        if unknown(name) {
            judge.warn(name, item, "The property is not known.");
        }
    }
    judge.out.has_bounds()?;
    Ok(judge.out)
}

struct Judge<'a> {
    merged: &'a Merged,
    features: &'a [Feature],
    config_path: &'a str,
    session: &'a Session<'a>,
    /// The target of the accepted `workspaceMount`.
    mount_target: Option<String>,
    out: Environment,
}

fn forbidden(property: &str, item: &Item, text: &str) -> Error {
    let code = ErrorCode::EnvironmentForbiddenProperty;
    refusal(code, property, &item.source, text)
}

fn invalid(property: &str, item: &Item, text: &str) -> Error {
    let code = ErrorCode::EnvironmentConfigInvalid;
    refusal(code, property, &item.source, text)
}

fn text(item: &Item) -> &str {
    item.value.as_str().unwrap_or_default()
}

impl Judge<'_> {
    fn warn(&mut self, property: &str, item: &Item, text: impl Into<String>) {
        let text = match self.out.warnings.len() {
            ..MOST_WARNINGS => text.into(),
            MOST_WARNINGS => "There are more warnings, which are not listed.".to_owned(),
            _ => return,
        };
        self.out.warnings.push(Warning {
            property: property.to_owned(),
            source: item.source.clone(),
            text,
        });
    }

    /// What a label or a Feature says and the merge does not take. A request
    /// for more rights is refused all the same.
    fn elsewhere<'i>(
        &mut self,
        property: &str,
        items: impl Iterator<Item = &'i Item>,
    ) -> Result<()> {
        for item in items {
            match property {
                "runArgs" if !is_empty(&item.value) => {
                    self.row(property, std::slice::from_ref(item))?
                }
                "dockerComposeFile" | "service" | "runServices" => {
                    self.row(property, std::slice::from_ref(item))?;
                }
                "build" if item.value.get("options").is_some_and(|o| !is_empty(o)) => {
                    return Err(options_refused(item));
                }
                "workspaceMount" if !self.is_workspace(item) => return Err(foreign_mount(item)),
                _ => self.warn(
                    property,
                    item,
                    "The property counts in the file of the repository only.",
                ),
            }
        }
        Ok(())
    }

    fn is_workspace(&self, item: &Item) -> bool {
        let mount = mount(&item.value).unwrap_or_default();
        let has = |name: &str, value: &str| mount.get(name).is_some_and(|v| v == value);
        has("type", "bind") && has("source", self.session.workspace)
    }

    fn holds_credential(&self, text: &str) -> bool {
        holds_studio_secret(text) || self.session.credential.is_some_and(|c| holds(text, c))
    }

    fn row(&mut self, property: &str, items: &[Item]) -> Result<()> {
        let last = &items[items.len() - 1];
        match property {
            "name" => self.out.name = Some(text(last).chars().take(100).collect()),
            "image" => self.image(last)?,
            "build" | "dockerFile" | "context" => self.build(property, last)?,
            "dockerComposeFile" | "service" | "runServices" => {
                return Err(refusal(
                    ErrorCode::EnvironmentComposeUnsupported,
                    property,
                    &last.source,
                    "The configuration uses Compose, which is not offered.",
                ));
            }
            "features" | "overrideFeatureInstallOrder" if is_empty(&last.value) => {}
            "features" => self.features(last)?,
            "overrideFeatureInstallOrder" => self.needs_a_build(property, last)?,
            "forwardPorts" => self.ports(items)?,
            "portsAttributes" => {
                let label = |i: &&Item| {
                    i.value
                        .as_object()
                        .is_some_and(|a| a.keys().any(|k| k != "label"))
                };
                if let Some(item) = items.iter().find(label) {
                    self.warn(property, item, "Only the `label` of a port is used.");
                }
            }
            "appPort" => {
                let ports = last.value.to_string();
                let ports: String = ports.chars().take(200).collect();
                self.warn(
                    property,
                    last,
                    format!("The ports {ports} are not published. `forwardPorts` lists a port."),
                );
            }
            "containerEnv" | "remoteEnv" => self.env(property, items)?,
            "remoteUser" | "containerUser" => self.user(property, last)?,
            "userEnvProbe" => self.out.user_env_probe = Some(text(last).to_owned()),
            "waitFor" => text(last).clone_into(&mut self.out.wait_for),
            // The agent does what it asks for anyway.
            "init" => {}
            "privileged" => {
                return Err(forbidden(
                    property,
                    last,
                    "A privileged container is never made.",
                ));
            }
            "capAdd" => {
                return Err(forbidden(
                    property,
                    last,
                    "No capability is added to a session.",
                ));
            }
            "securityOpt" => {
                let harmless = [
                    "no-new-privileges",
                    "no-new-privileges:true",
                    "no-new-privileges=true",
                ];
                if let Some(item) = items.iter().find(|i| !harmless.contains(&text(i))) {
                    return Err(forbidden(
                        property,
                        item,
                        "The protection of a session is not changed.",
                    ));
                }
            }
            "mounts" => self.mounts(items)?,
            "workspaceMount" => {
                if !self.is_workspace(last) {
                    return Err(foreign_mount(last));
                }
                self.mount_target = mount(&last.value).and_then(|mut m| m.remove("target"));
            }
            "workspaceFolder" => self.workspace_folder(last)?,
            "runArgs" if is_empty(&last.value) => {}
            "runArgs" => {
                return Err(forbidden(
                    property,
                    last,
                    "Arguments for the container program are not accepted.",
                ));
            }
            "customizations" => {
                for item in items {
                    let space = item.key.as_deref().unwrap_or_default();
                    self.warn(
                        property,
                        item,
                        format!("The settings for `{space}` are not used."),
                    );
                }
            }
            "hostRequirements" => self.needs(items)?,
            "initializeCommand" => {
                for item in items {
                    let command = item.value.to_string();
                    let command: String = command.chars().take(200).collect();
                    self.warn(
                        property,
                        item,
                        format!("The command {command} is not run anywhere."),
                    );
                }
            }
            "entrypoint" => {
                for item in items {
                    self.warn(property, item, "The program is not run.");
                }
            }
            _ => match STAGES.into_iter().find(|s| *s == property) {
                Some(stage) => self.out.commands.extend(items.iter().map(|item| Command {
                    stage,
                    source: item.source.clone(),
                    command: item.value.clone(),
                })),
                // The rows that say so, and any row that has no arm here.
                None => self.warn(property, last, "The property is not used."),
            },
        }
        Ok(())
    }

    /// Where nothing is built, only a finished image will do.
    fn needs_a_build(&self, property: &str, item: &Item) -> Result<()> {
        if self.session.backend == Backend::Container && self.session.builds {
            return Ok(());
        }
        Err(refusal(
            ErrorCode::EnvironmentImageNotAvailable,
            property,
            &item.source,
            "Nothing is built here. Build the image elsewhere, and name it by its digest in `image`.",
        ))
    }

    fn image(&mut self, item: &Item) -> Result<()> {
        let refuse = || {
            invalid(
                "image",
                item,
                "The value of `image` is no name of an image.",
            )
        };
        let image = image_name(text(item)).ok_or_else(refuse)?;
        // A tag beside the digest is no exact name either.
        let name = image.rsplit('/').next().unwrap_or_default();
        let exact = name
            .split_once('@')
            .is_some_and(|(name, _)| !name.contains(':'));
        if !exact {
            self.needs_a_build("image", item)?;
        }
        self.out.image = Some(image);
        Ok(())
    }

    fn build(&mut self, property: &str, item: &Item) -> Result<()> {
        self.needs_a_build(property, item)?;
        let path = |property: &str, value: &Value| {
            value
                .as_str()
                .filter(|p| !p.is_empty())
                .and_then(|p| join(directory(self.config_path), p))
                .ok_or_else(|| {
                    invalid(property, item, "The path is not one inside the repository.")
                })
        };
        if property == "context" {
            let context = path(property, &item.value)?;
            match &mut self.out.build {
                Some(build) if self.merged.one("dockerFile").is_some() => build.context = context,
                _ => {
                    return Err(invalid(
                        property,
                        item,
                        "`context` belongs to `dockerFile`.",
                    ));
                }
            }
            self.warn(property, item, "This is the old name of `build.context`.");
            return Ok(());
        }
        let mut build = Build {
            dockerfile: String::new(),
            context: directory(self.config_path).to_owned(),
            target: None,
            args: BTreeMap::new(),
        };
        if property == "dockerFile" {
            build.dockerfile = path(property, &item.value)?;
            self.warn(
                property,
                item,
                "This is the old name of `build.dockerfile`.",
            );
            self.out.build = Some(build);
            return Ok(());
        }
        let none = Map::new();
        let members = item.value.as_object().unwrap_or(&none);
        let get = |name: &str| members.get(name).filter(|v| !v.is_null());
        let dockerfile = get("dockerfile").unwrap_or(&Value::Null);
        build.dockerfile = path("build.dockerfile", dockerfile)?;
        if let Some(context) = get("context") {
            build.context = path("build.context", context)?;
        }
        if let Some(args) = get("args") {
            let refuse = || invalid("build.args", item, "Each argument is a text.");
            for (name, value) in args.as_object().ok_or_else(refuse)? {
                let value = value.as_str().ok_or_else(refuse)?;
                if !is_variable(name) {
                    return Err(invalid(
                        "build.args",
                        item,
                        "An argument has no valid name.",
                    ));
                }
                if self.holds_credential(value) {
                    return Err(forbidden(
                        "build.args",
                        item,
                        "An argument holds a credential.",
                    ));
                }
                build.args.insert(name.clone(), value.to_owned());
            }
        }
        if get("options").is_some_and(|o| !is_empty(o)) {
            return Err(options_refused(item));
        }
        if let Some(target) = get("target") {
            let target = target.as_str().filter(|t| !t.is_empty());
            let refuse = || invalid("build.target", item, "The target is no name of a stage.");
            build.target = Some(target.ok_or_else(refuse)?.to_owned());
        }
        if get("cacheFrom").is_some() {
            self.warn(
                "build.cacheFrom",
                item,
                "No cache of another place is read.",
            );
        }
        let known = [
            "dockerfile",
            "context",
            "args",
            "options",
            "target",
            "cacheFrom",
        ];
        for name in members
            .keys()
            .filter(|name| !known.contains(&name.as_str()))
        {
            self.warn(&format!("build.{name}"), item, "The property is not known.");
        }
        self.out.build = Some(build);
        Ok(())
    }

    fn features(&mut self, item: &Item) -> Result<()> {
        self.needs_a_build("features", item)?;
        for feature in self.features {
            let variables = feature
                .metadata
                .get("containerEnv")
                .and_then(Value::as_object);
            for (property, values) in [("features", Some(&feature.options)), ("containerEnv", None)]
            {
                let whole = values.and_then(Value::as_str);
                let options = values.and_then(Value::as_object);
                let several = options.or(variables.filter(|_| property == "containerEnv"));
                let several = several
                    .into_iter()
                    .flat_map(Map::values)
                    .filter_map(Value::as_str);
                if whole
                    .into_iter()
                    .chain(several)
                    .any(|v| self.holds_credential(v))
                {
                    let code = ErrorCode::EnvironmentForbiddenProperty;
                    let text = "A value for a Feature holds a credential.";
                    return Err(refusal(code, property, &feature.source(), text));
                }
            }
        }
        Ok(())
    }

    fn ports(&mut self, items: &[Item]) -> Result<()> {
        if items.len() > MOST_PORTS {
            return Err(invalid(
                "forwardPorts",
                &items[MOST_PORTS],
                "The list has too many ports.",
            ));
        }
        // `3000`, `localhost:3000` or `40000-55000`.
        let range = |i: &Item| {
            let key = i.key.as_deref()?;
            let key = key.strip_prefix("localhost:").unwrap_or(key);
            let (from, to) = key.split_once('-').unwrap_or((key, key));
            let ports = from.parse::<u16>().ok()?..=to.parse::<u16>().ok()?;
            Some((
                ports,
                i.value
                    .get("label")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            ))
        };
        let attributes = self.merged.items("portsAttributes").iter();
        let attributes: Vec<_> = attributes.filter_map(range).collect();
        for item in items {
            if let Some(host) = text(item).rsplit_once(':').map(|(host, _)| host)
                && host != "localhost"
            {
                let why = "Only a port of the session itself is listed.";
                return Err(forbidden("forwardPorts", item, why));
            }
            let port = item.value.as_u64().and_then(|p| u16::try_from(p).ok());
            let port = port.filter(|p| *p > 0);
            let refuse = || invalid("forwardPorts", item, "A port is a number from 1 to 65535.");
            let port = port.ok_or_else(refuse)?;
            let own = attributes.iter().find(|(ports, _)| ports.contains(&port));
            self.out
                .ports
                .push((port, own.and_then(|(_, label)| label.clone())));
        }
        Ok(())
    }

    fn env(&mut self, property: &str, items: &[Item]) -> Result<()> {
        for item in items {
            let name = item.key.as_deref().unwrap_or_default();
            if !is_variable(name) {
                return Err(invalid(property, item, "A variable has no valid name."));
            }
            if is_own_variable(name) {
                return Err(
                    forbidden(property, item, "A variable has a name of the Studio.")
                        .with("variable", name),
                );
            }
            if self.holds_credential(text(item)) {
                return Err(forbidden(property, item, "A variable holds a credential.")
                    .with("variable", name));
            }
            let taken = ["HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR"];
            if taken.contains(&name) || self.session.taken.contains(&name) {
                self.warn(
                    property,
                    item,
                    format!("The variable `{name}` is set by the session itself."),
                );
                continue;
            }
            let value = item.value.as_str().map(str::to_owned);
            if property == "remoteEnv" {
                self.out.remote_env.insert(name.to_owned(), value);
            } else {
                self.out
                    .container_env
                    .insert(name.to_owned(), value.unwrap_or_default());
            }
        }
        Ok(())
    }

    fn user(&mut self, property: &str, item: &Item) -> Result<()> {
        if property == "containerUser" && self.merged.one("remoteUser").is_some() {
            return Ok(());
        }
        let user = text(item);
        let name = user.split(':').next().unwrap_or_default();
        if name == "root" || name.parse::<u64>() == Ok(0) {
            return Err(refusal(
                ErrorCode::EnvironmentSessionUserRefused,
                property,
                &item.source,
                "The user of a session is never root.",
            ));
        }
        if name.is_empty() || user.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(invalid(property, item, "The value is no name of a user."));
        }
        match self.session.backend {
            Backend::Container => self.out.user = Some(user.to_owned()),
            _ => self.warn(property, item, "The user of the image is not used here."),
        }
        Ok(())
    }

    fn mounts(&mut self, items: &[Item]) -> Result<()> {
        for item in items {
            let refuse = || {
                forbidden(
                    "mounts",
                    item,
                    "Only a mount of the type `volume` or `tmpfs` is let through.",
                )
            };
            let mount = mount(&item.value).ok_or_else(refuse)?;
            let get = |name: &str| mount.get(name).map(String::as_str);
            // Any other member could name a directory of the host, as
            // `volume-opt` does.
            let known = [
                "type",
                "source",
                "target",
                "readonly",
                "ro",
                "consistency",
                "external",
                "volume-nocopy",
                "tmpfs-size",
                "tmpfs-mode",
            ];
            let is_name = |s: &str| {
                s.starts_with(|c: char| c.is_ascii_alphanumeric())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            };
            // Without a type it is a volume.
            if !matches!(get("type"), None | Some("volume" | "tmpfs"))
                || !mount.keys().all(|k| known.contains(&k.as_str()))
                || get("source").is_some_and(|s| !s.is_empty() && !is_name(s))
            {
                return Err(refuse());
            }
            let target = get("target").unwrap_or_default();
            self.warn("mounts", item, format!("`{target}` is an ordinary directory, and what is in it is kept only under the home."));
        }
        Ok(())
    }

    fn workspace_folder(&mut self, item: &Item) -> Result<()> {
        let refuse = || {
            invalid(
                "workspaceFolder",
                item,
                "The folder is not the workspace and not in it.",
            )
        };
        let below = |root: &str| {
            let rest = text(item).strip_prefix(root.trim_end_matches('/'))?;
            // What is not below it can still have its name at the start.
            let rest = match rest {
                "" => "",
                rest => rest.strip_prefix('/')?,
            };
            join("", rest)
        };
        let target = self
            .mount_target
            .as_deref()
            .filter(|t| !t.trim_end_matches('/').is_empty());
        let rest = below(self.session.workspace)
            .or_else(|| below(target?))
            .ok_or_else(refuse)?;
        if !rest.is_empty() {
            let workspace = self.session.workspace.trim_end_matches('/');
            self.out.workspace_folder = format!("{workspace}/{rest}");
        }
        Ok(())
    }

    fn needs(&mut self, items: &[Item]) -> Result<()> {
        for item in items {
            let member = item.key.as_deref().unwrap_or_default();
            let property = format!("hostRequirements.{member}");
            let wanted = item
                .value
                .as_str()
                .map_or_else(|| item.value.to_string(), str::to_owned);
            let has = match member {
                "cpus" => {
                    let has = self.session.resources.cpu;
                    has.filter(|c| item.value.as_f64() > Some(f64::from(c.millicores()) / 1000.0))
                        .map(|c| c.to_string())
                }
                "memory" => {
                    let has = self.session.resources.memory;
                    has.filter(|m| bytes(&wanted) > Some(m.get()))
                        .map(|m| m.to_string())
                }
                "storage" => Some("no figure for it".to_owned()),
                "gpu" if matches!(item.value, Value::Bool(true) | Value::Object(_)) => {
                    return Err(forbidden(
                        &property,
                        item,
                        "A session has no graphics processor to require.",
                    ));
                }
                "gpu" => None,
                _ => {
                    self.warn(&property, item, "The property is not known.");
                    None
                }
            };
            if let Some(has) = has {
                self.warn(
                    &property,
                    item,
                    format!("{wanted} is asked for, and the resource profile has {has}."),
                );
            }
        }
        Ok(())
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(list) => list.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

fn options_refused(item: &Item) -> Error {
    forbidden(
        "build.options",
        item,
        "Options for the builder are not accepted.",
    )
}

fn foreign_mount(item: &Item) -> Error {
    forbidden(
        "workspaceMount",
        item,
        "Only the workspace itself is mounted: `source=${localWorkspaceFolder},type=bind`.",
    )
}

/// Whether the text has the credential in it: as it is, URL-encoded in any
/// way, or in Base64 with whatever stands around it.
fn holds(text: &str, credential: &str) -> bool {
    if credential.is_empty() {
        return false;
    }
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        let hex = |b: &u8| char::from(*b).to_digit(16);
        let byte = match tail {
            [a, b, ..] if *first == b'%' => hex(a).zip(hex(b)),
            _ => None,
        };
        match byte {
            Some((a, b)) => {
                decoded.push(u8::try_from(a * 16 + b).unwrap_or_default());
                rest = &tail[2..];
            }
            None => {
                decoded.push(*first);
                rest = tail;
            }
        }
    }
    let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    let in_base64 = |before: usize| {
        let mut bytes = vec![0; before];
        bytes.extend_from_slice(credential.as_bytes());
        // The characters that a neighbour has a part in are left out.
        let whole = bytes.len() * 8 / 6;
        let from = (before * 8).div_ceil(6);
        [
            STANDARD_NO_PAD.encode(&bytes),
            URL_SAFE_NO_PAD.encode(&bytes),
        ]
        .iter()
        .any(|code| whole > from && has(&decoded, &code.as_bytes()[from..whole]))
    };
    has(text.as_bytes(), credential.as_bytes())
        || has(&decoded, credential.as_bytes())
        || (0..3).any(in_base64)
}

/// Refuses an object that is larger than `most` bytes of JSON, and names its
/// largest member.
pub fn check_size(object: &Value, most: usize) -> Result<()> {
    if object.to_string().len() <= most {
        return Ok(());
    }
    let members = object.as_object().into_iter().flatten();
    let largest = members.max_by_key(|(_, value)| value.to_string().len());
    let largest = largest.map_or("", |(name, _)| name);
    let text = format!("The configuration is too large. The largest part of it is `{largest}`.");
    Err(Error::new(ErrorCode::EnvironmentConfigInvalid, text).with("property", largest))
}

impl Environment {
    fn has_bounds(&self) -> Result<()> {
        let mut parts = Map::new();
        parts.insert("containerEnv".into(), json!(self.container_env));
        parts.insert("remoteEnv".into(), json!(self.remote_env));
        for stage in &STAGES[1..] {
            let own = self.commands.iter().filter(|c| c.stage == *stage);
            let own: Vec<_> = own.map(|c| json!([c.source, c.command])).collect();
            parts.insert((*stage).into(), own.into());
        }
        check_size(&parts.into(), LARGEST_LIFECYCLE)
    }
}

#[cfg(test)]
mod tests {
    use super::super::merge::{self, Part, merge};
    use super::super::variables::Variables;
    use super::*;
    use crate::units::{Cpu, Size};

    const WORK: &str = "/home/ana/workspaces/a-1";
    const CLONE: &str = "git-user:s3cr?t/w+rd";

    fn parts(label: Value, feature: Value, file: Value) -> Vec<Part> {
        let object = |v: &Value| v.as_object().cloned().unwrap_or_default();
        let mut parts = merge::label(&label.to_string()).unwrap();
        parts.push(Part {
            source: a_feature(),
            properties: object(&feature),
        });
        parts.push(Part {
            source: Source::File,
            properties: object(&file),
        });
        parts
    }

    fn a_feature() -> Source {
        Source::Feature {
            digest: "sha256:1".into(),
            reference: "ghcr.io/a/b:1".into(),
        }
    }

    fn all(parts: &[Part], backend: Backend, builds: bool) -> Result<Environment> {
        let variables = Variables {
            local: WORK,
            container: WORK,
            id: Some("0123"),
        };
        let resources = Resources {
            cpu: Cpu::parse("2"),
            memory: Some(Size::gib(4)),
            processes: None,
        };
        let session = Session {
            backend,
            builds,
            workspace: WORK,
            resources: &resources,
            credential: Some(CLONE),
            taken: &["PORT"],
        };
        let merged = merge(parts, &variables)?;
        judge(&merged, &[], ".devcontainer/devcontainer.json", &session)
    }

    fn of_file(mut file: Value) -> Result<Environment> {
        if file.get("build").or(file.get("dockerFile")).is_none() {
            file["image"] = "node:1".into();
        }
        all(&parts(json!([]), json!({}), file), Backend::Container, true)
    }

    /// The code, the property and the source of a refusal.
    fn refused(result: Result<Environment>) -> (String, String, String) {
        let error = result.expect_err("it was accepted");
        let get = |name: &str| error.detail.get(name).and_then(Value::as_str);
        let get = |name| get(name).unwrap_or_default().to_owned();
        let code = error.code.as_str().trim_start_matches("environment.");
        (code.to_owned(), get("property"), get("property_source"))
    }

    #[test]
    fn what_widens_a_session_is_refused_from_every_source() {
        for (property, value) in [
            ("privileged", json!(true)),
            ("capAdd", json!(["NET_BIND_SERVICE"])),
            (
                "securityOpt",
                json!(["no-new-privileges", "seccomp=unconfined"]),
            ),
            ("securityOpt", json!(["no-new-privileges=false"])),
            ("runArgs", json!(["--network=host"])),
            ("workspaceMount", json!("source=/etc,target=/x,type=bind")),
            (
                "workspaceMount",
                json!("source=${localWorkspaceFolder}/..,target=/x,type=bind"),
            ),
            (
                "workspaceMount",
                json!("source=${localWorkspaceFolder},target=/x,type=volume"),
            ),
            ("mounts", json!(["source=/etc,target=/x,type=bind"])),
            ("mounts", json!(["source=/var/run/docker.sock,target=/x"])),
            (
                "mounts",
                json!(["source=a,target=/x,type=volume,volume-opt=device=/etc"]),
            ),
            (
                "mounts",
                json!(["source=a,target=/x,type=volume,type=bind"]),
            ),
            ("mounts", json!(["source=..,target=/x,type=volume"])),
            ("mounts", json!(["\"source=/etc\",target=/x,type=volume"])),
            ("mounts", json!(["Source=/etc,target=/x,type=volume"])),
            (
                "mounts",
                json!(["src=${localWorkspaceFolder},dst=/x,type=volume"]),
            ),
            (
                "mounts",
                json!([{"type": "npipe", "source": "a", "target": "/x"}]),
            ),
            (
                "mounts",
                json!([{"type": "volume", "source": "/dev/kvm", "target": "/x"}]),
            ),
            ("mounts", json!([{"type": "devpts", "target": "/x"}])),
        ] {
            let one = json!({ property: value });
            for (source, parts) in [
                ("image_label", parts(json!([one]), json!({}), json!({}))),
                ("feature", parts(json!([]), one.clone(), json!({}))),
                ("file", parts(json!([]), json!({}), one.clone())),
            ] {
                assert_eq!(
                    refused(all(&parts, Backend::Container, true)),
                    ("forbidden_property".into(), property.into(), source.into()),
                    "{one}"
                );
                assert!(all(&parts, Backend::Kubernetes, true).is_err());
            }
        }
        // The file does not take back what a Feature asks for.
        let parts = parts(
            json!([]),
            json!({"privileged": true}),
            json!({"privileged": false}),
        );
        assert_eq!(refused(all(&parts, Backend::Container, true)).2, "feature");
    }

    #[test]
    fn the_first_row_answers() {
        let file = json!({"runArgs": ["--x"], "privileged": true, "forwardPorts": ["db:1"]});
        assert_eq!(refused(of_file(file)).1, "forwardPorts");
    }

    #[test]
    fn a_property_of_the_file_is_refused_by_its_row() {
        let forbidden = "forbidden_property";
        let invalid = "config_invalid";
        let user = "session_user_refused";
        let secret = crate::secret::ApiToken::random().unwrap().expose();
        for (file, code, property) in [
            (
                json!({"build": {"dockerfile": "../../x"}}),
                invalid,
                "build.dockerfile",
            ),
            (
                json!({"build": {"dockerfile": "/x"}}),
                invalid,
                "build.dockerfile",
            ),
            (
                json!({"build": {"context": ".."}}),
                invalid,
                "build.dockerfile",
            ),
            (
                json!({"build": {"dockerfile": "x", "context": "../.."}}),
                invalid,
                "build.context",
            ),
            (
                json!({"build": {"dockerfile": "x", "args": {"a": 1}}}),
                invalid,
                "build.args",
            ),
            (
                json!({"build": {"dockerfile": "x", "args": {"a": CLONE}}}),
                forbidden,
                "build.args",
            ),
            (
                json!({"build": {"dockerfile": "x", "options": ["--network=host"]}}),
                forbidden,
                "build.options",
            ),
            (
                json!({"build": {"dockerfile": "x", "options": "--x"}}),
                forbidden,
                "build.options",
            ),
            (
                json!({"build": {"dockerfile": "x", "target": 1}}),
                invalid,
                "build.target",
            ),
            (json!({"dockerFile": "../../x"}), invalid, "dockerFile"),
            (
                json!({"dockerFile": "x", "context": "../../x"}),
                invalid,
                "context",
            ),
            (json!({"context": "."}), invalid, "context"),
            (
                json!({"forwardPorts": ["db:5432"]}),
                forbidden,
                "forwardPorts",
            ),
            (
                json!({"forwardPorts": ["localhost:0"]}),
                invalid,
                "forwardPorts",
            ),
            (json!({"forwardPorts": [65536]}), invalid, "forwardPorts"),
            (
                json!({"forwardPorts": (1..=1025).collect::<Vec<_>>()}),
                invalid,
                "forwardPorts",
            ),
            (
                json!({"containerEnv": {"OPENSEAT_STUDIO_X": "1"}}),
                forbidden,
                "containerEnv",
            ),
            (
                json!({"containerEnv": {"a b": "1"}}),
                invalid,
                "containerEnv",
            ),
            (json!({"containerEnv": {"A": 1}}), invalid, "containerEnv"),
            (
                json!({"remoteEnv": {"A": format!("https://{CLONE}@x")}}),
                forbidden,
                "remoteEnv",
            ),
            (
                json!({"remoteEnv": {"A": secret.expose()}}),
                forbidden,
                "remoteEnv",
            ),
            (json!({"remoteUser": "root"}), user, "remoteUser"),
            (json!({"remoteUser": "0"}), user, "remoteUser"),
            (json!({"remoteUser": "0:5"}), user, "remoteUser"),
            (json!({"remoteUser": "00"}), user, "remoteUser"),
            (json!({"containerUser": "root"}), user, "containerUser"),
            (json!({"remoteUser": "a b"}), invalid, "remoteUser"),
            (json!({"remoteUser": ["a"]}), invalid, "remoteUser"),
            (
                json!({"workspaceFolder": "/etc"}),
                invalid,
                "workspaceFolder",
            ),
            (
                json!({"workspaceFolder": "${localWorkspaceFolder}/../x"}),
                invalid,
                "workspaceFolder",
            ),
            (
                json!({"workspaceFolder": "${localWorkspaceFolder}x"}),
                invalid,
                "workspaceFolder",
            ),
            (json!({"capAdd": "ALL"}), invalid, "capAdd"),
            (json!({"privileged": "true"}), invalid, "privileged"),
            (json!({"mounts": ["type=bind"]}), invalid, "mounts"),
            (
                json!({"hostRequirements": {"gpu": true}}),
                forbidden,
                "hostRequirements.gpu",
            ),
            (
                json!({"hostRequirements": {"gpu": {"cores": 1}}}),
                forbidden,
                "hostRequirements.gpu",
            ),
            (json!({"waitFor": "postAttachCommand"}), invalid, "waitFor"),
            (
                json!({"postCreateCommand": 1}),
                invalid,
                "postCreateCommand",
            ),
        ] {
            let text = file.to_string();
            let error = of_file(file.clone()).expect_err(&text);
            let said = format!("{error} {}", Value::Object(error.detail.clone()));
            assert!(
                !said.contains(CLONE) && !said.contains(secret.expose()),
                "{said}"
            );
            assert_eq!(
                refused(of_file(file)),
                (code.into(), property.into(), "file".into()),
                "{text}"
            );
        }
    }

    #[test]
    fn what_is_accepted_comes_out() {
        let environment = of_file(json!({
            "name": "x".repeat(200),
            "build": {"dockerfile": "Dockerfile", "context": "..", "args": {"A": "1"}, "target": "t", "options": []},
            "forwardPorts": [3000, "localhost:81", 9001],
            "portsAttributes": {"3000": {"label": "web"}, "9000-9010": {"label": "many"}},
            "containerEnv": {"A": "1", "HOME": "/x", "PORT": "1"},
            "remoteEnv": {"A": null, "P": "${containerEnv:PATH}:x"},
            "remoteUser": "node",
            "containerUser": "root",
            "workspaceMount": "source=${localWorkspaceFolder},target=/work,type=bind",
            "workspaceFolder": "/work/sub/",
            "securityOpt": ["no-new-privileges:true"],
            "init": true,
            "initializeCommand": "touch /x",
            "postCreateCommand": "a",
            "waitFor": "postCreateCommand",
            "runArgs": [],
            "capAdd": [],
        }))
        .unwrap();
        assert_eq!(environment.name.as_deref().map(str::len), Some(100));
        assert_eq!(
            environment.build,
            Some(Build {
                dockerfile: ".devcontainer/Dockerfile".into(),
                context: String::new(),
                target: Some("t".into()),
                args: BTreeMap::from([("A".into(), "1".into())]),
            })
        );
        let label = |l: &str| Some(l.to_owned());
        assert_eq!(
            environment.ports,
            [(3000, label("web")), (81, None), (9001, label("many"))]
        );
        assert_eq!(
            environment.container_env,
            BTreeMap::from([("A".into(), "1".into())])
        );
        assert_eq!(environment.remote_env["A"], None);
        assert_eq!(environment.user.as_deref(), Some("node"));
        assert_eq!(environment.workspace_folder, format!("{WORK}/sub"));
        assert_eq!(environment.wait_for, "postCreateCommand");
        let commands: Vec<_> = environment.commands.iter().map(|c| c.stage).collect();
        assert_eq!(commands, ["postCreateCommand"]);
        let warned: Vec<_> = environment
            .warnings
            .iter()
            .map(|w| w.property.as_str())
            .collect();
        assert_eq!(
            warned,
            ["containerEnv", "containerEnv", "initializeCommand"]
        );
    }

    #[test]
    fn what_is_not_honoured_is_said() {
        for (file, property) in [
            (json!({"$schema": "x"}), "$schema"),
            (json!({"dockerFile": "x"}), "dockerFile"),
            (
                json!({"build": {"dockerfile": "x", "cacheFrom": "y"}}),
                "build.cacheFrom",
            ),
            (
                json!({"build": {"dockerfile": "x", "other": 1}}),
                "build.other",
            ),
            (
                json!({"portsAttributes": {"1": {"protocol": "https"}}}),
                "portsAttributes",
            ),
            (
                json!({"otherPortsAttributes": {"label": "x"}}),
                "otherPortsAttributes",
            ),
            (json!({"appPort": [1]}), "appPort"),
            (json!({"updateRemoteUserUID": true}), "updateRemoteUserUID"),
            (json!({"overrideCommand": true}), "overrideCommand"),
            (json!({"shutdownAction": "none"}), "shutdownAction"),
            (json!({"mounts": ["target=/x,type=tmpfs"]}), "mounts"),
            (
                json!({"mounts": ["source=a-${devcontainerId},target=/x,type=volume"]}),
                "mounts",
            ),
            (json!({"customizations": {"vscode": {}}}), "customizations"),
            (
                json!({"hostRequirements": {"cpus": 3}}),
                "hostRequirements.cpus",
            ),
            (
                json!({"hostRequirements": {"memory": "5gb"}}),
                "hostRequirements.memory",
            ),
            (
                json!({"hostRequirements": {"storage": "1gb"}}),
                "hostRequirements.storage",
            ),
            (json!({"extensions": ["a"]}), "extensions"),
            (json!({"anything": 1}), "anything"),
        ] {
            let text = file.to_string();
            let warnings = of_file(file).expect(&text).warnings;
            let warned: Vec<_> = warnings.iter().map(|w| w.property.as_str()).collect();
            assert_eq!(warned, [property], "{text}");
        }
        let many: Map<_, _> = (0..1000).map(|n| (format!("x{n}"), json!(1))).collect();
        assert_eq!(
            of_file(many.into()).unwrap().warnings.len(),
            MOST_WARNINGS + 1
        );
        let quiet = json!({"hostRequirements": {"cpus": 2, "memory": "4gb", "gpu": "optional"}});
        assert_eq!(of_file(quiet).unwrap().warnings, []);
        // In a Feature these count for nothing, and that is said.
        let parts = parts(
            json!([{"id": "x", "name": "n"}]),
            json!({"id": "x", "remoteUser": "a", "entrypoint": "/x"}),
            json!({"image": "a"}),
        );
        let warnings = all(&parts, Backend::Container, true).unwrap().warnings;
        let warned: Vec<_> = warnings
            .iter()
            .map(|w| (w.property.as_str(), w.source.as_str()))
            .collect();
        assert_eq!(
            warned,
            [
                ("name", "image_label"),
                ("remoteUser", "feature"),
                ("entrypoint", "feature")
            ]
        );
    }

    #[test]
    fn a_backend_that_builds_nothing_needs_a_digest() {
        let digest = format!("registry.example/a@sha256:{}", "a".repeat(64));
        let ask =
            |file: Value, backend, builds| all(&parts(json!([]), json!({}), file), backend, builds);
        for (backend, builds) in [(Backend::Kubernetes, true), (Backend::Container, false)] {
            assert_eq!(
                ask(json!({"image": digest}), backend, builds)
                    .unwrap()
                    .image,
                Some(digest.clone())
            );
            for (file, property) in [
                (json!({"image": "node"}), "image"),
                (json!({"image": digest.replace("/a@", "/a:1@")}), "image"),
                (json!({"build": {"dockerfile": "x"}}), "build"),
                (json!({"dockerFile": "x"}), "dockerFile"),
                (
                    json!({"image": digest, "features": {"ghcr.io/a/b:1": {}}}),
                    "features",
                ),
                (
                    json!({"image": digest, "overrideFeatureInstallOrder": ["x"]}),
                    "overrideFeatureInstallOrder",
                ),
            ] {
                let (code, at, _) = refused(ask(file, backend, builds));
                assert_eq!(
                    (code.as_str(), at.as_str()),
                    ("image_not_available", property)
                );
            }
        }
        let named = ask(
            json!({"image": digest, "remoteUser": "a"}),
            Backend::Kubernetes,
            true,
        )
        .unwrap();
        assert_eq!((named.user, named.warnings.len()), (None, 1));
        assert_eq!(
            refused(ask(json!({"image": digest}), Backend::Process, true)).0,
            "process_backend_refused"
        );
        assert_eq!(
            of_file(json!({})).unwrap().image.as_deref(),
            Some("docker.io/library/node:1")
        );
    }

    #[test]
    fn a_credential_is_found_in_every_dress() {
        for before in ["", "a", "ab", "abc"] {
            let plain = format!("{before}{CLONE}xyz");
            for coded in [
                plain.clone(),
                "x=git-user%3As3cr%3ft%2Fw%2Brd".to_owned(),
                plain.bytes().map(|b| format!("%{b:02X}")).collect(),
                STANDARD_NO_PAD.encode(&plain),
                format!("{}==", URL_SAFE_NO_PAD.encode(&plain)),
                STANDARD_NO_PAD
                    .encode(&plain)
                    .replace('+', "%2B")
                    .replace('/', "%2F"),
            ] {
                assert!(holds(&coded, CLONE), "{coded}");
            }
        }
        assert!(!holds("git-user:other %zz %", CLONE));
        assert!(!holds("anything", ""));
        let mut feature = Feature {
            reference: "ghcr.io/a/b:1".into(),
            digest: String::new(),
            options: json!({"token": CLONE}),
            metadata: Map::new(),
        };
        let file = json!({"image": "a", "features": {"ghcr.io/a/b:1": {}}});
        let variables = Variables {
            local: WORK,
            container: WORK,
            id: None,
        };
        let merged = merge(&parts(json!([]), json!({}), file), &variables).unwrap();
        let resources = Resources {
            cpu: None,
            memory: None,
            processes: None,
        };
        let session = Session {
            backend: Backend::Container,
            builds: true,
            workspace: WORK,
            resources: &resources,
            credential: Some(CLONE),
            taken: &[],
        };
        let mut ask = |options: Value, env: Value| {
            feature.options = options;
            feature.metadata = Map::from_iter([("containerEnv".to_owned(), env)]);
            judge(&merged, std::slice::from_ref(&feature), "a", &session)
        };
        assert!(ask(json!({"a": "b"}), json!({"A": "b"})).is_ok());
        assert_eq!(refused(ask(json!({"a": CLONE}), json!({}))).1, "features");
        assert_eq!(refused(ask(json!(CLONE), json!({}))).2, "feature");
        assert_eq!(
            refused(ask(json!({}), json!({"A": CLONE}))).1,
            "containerEnv"
        );
    }

    #[test]
    fn the_lifecycle_has_a_bound() {
        let half = "x".repeat(LARGEST_LIFECYCLE / 2);
        let file = json!({"postCreateCommand": half, "containerEnv": {"A": "b"}});
        assert!(of_file(file).is_ok());
        let file = json!({"postCreateCommand": half, "containerEnv": {"A": half.clone() + &"y".repeat(100)}});
        assert_eq!(
            refused(of_file(file)),
            (
                "config_invalid".into(),
                "containerEnv".into(),
                String::new()
            )
        );
    }

    #[test]
    fn every_property_of_the_merge_has_a_row() {
        let known = merge::known_properties();
        for name in known {
            assert!(TABLE.contains(&name), "{name}");
        }
    }
}
