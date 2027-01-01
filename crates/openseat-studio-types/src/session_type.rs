//! Session-type definitions and how one becomes a plan (STYP-01, PROD-01).

use crate::error::{Error, ErrorCode, Result};
use crate::launcher::{
    Bridge, BusyProbe, FileRule, Inject, Listen, Plan, PlanFile, Readiness, ReadinessKind,
};
use crate::units::Duration;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The current version of the format of a definition. The one before it is
/// read too.
pub const DEFINITION_VERSION: u32 = 2;

/// The definition files of the types that this build offers.
pub const BUILT_IN: [(&str, &str); 5] = [
    (
        "code-server",
        include_str!("../definitions/code-server.toml"),
    ),
    ("terminal", include_str!("../definitions/terminal.toml")),
    ("jupyterlab", include_str!("../definitions/jupyterlab.toml")),
    (
        "jupyter-notebook",
        include_str!("../definitions/jupyter-notebook.toml"),
    ),
    ("pluto", include_str!("../definitions/pluto.toml")),
];

/// The types whose listener is private only in part, each by a decision that
/// names it (DL-150, DL-356): the type, the form of its listener, what an
/// operator reads and what a person reads.
const PARTIAL: [(&str, ListenerForm, &str, &str); 3] = [
    (
        "jupyterlab",
        ListenerForm::UnixSocket,
        KERNEL_PORT,
        KERNEL_NOTE,
    ),
    (
        "jupyter-notebook",
        ListenerForm::UnixSocket,
        KERNEL_PORT,
        KERNEL_NOTE,
    ),
    (
        "pluto",
        ListenerForm::LoopbackTcp,
        "the product listens on a TCP port of loopback, which every account of the host can \
         connect to; the secret of the session keeps them out",
        "Other accounts of this host can connect to the port of this notebook. A secret that \
         only your session holds keeps them out.",
    ),
];
const NO_LISTENER_AUTH: &str = "the product listens on a TCP port of loopback and asks for no \
     secret, so every process in the network of the session can use it";
const NO_ROW: &str = "a product has no row of the licence ledger that allows hosting it";
/// The most that a definition of an operator may ask for, in milliseconds.
const MAX_STOP_GRACE: u64 = 30_000;
const KERNEL_PORT: &str = "a Python kernel keeps one TCP port on loopback, a second one while \
     its debugger is used, and every account of the host can connect to them";
const KERNEL_NOTE: &str = "Other accounts of this host can connect to one port of a running \
     notebook kernel. Without a secret value of that kernel, what they send is ignored.";

/// Types whose shape is fixed and whose product has not shipped: such a type
/// can be named, and is never available (STYP-04).
pub const CONTRACT_ONLY: [&str; 1] = ["openseat-ide"];

/// Where the package installs the definition files.
pub const DEFINITIONS_DIR: &str = "/usr/lib/openseat-studio/session-types";

/// The variable of a session that names its [`Resolution::local_state`].
pub const LOCAL_STATE_ENV: &str = "OPENSEAT_STUDIO_LOCAL_STATE";

/// The licence row of a product of the project itself.
pub const FIRST_PARTY: &str = "first-party";

/// The rows of the licence ledger that a session type may name: the row, the
/// product and its licence. A product without a row is not hosted (LEDG-01).
pub const HOSTED: [(&str, &str, &str); 8] = [
    ("LIC-01", "code-server", "MIT"),
    ("LIC-02", "Jupyter Server", "BSD-3-Clause"),
    ("LIC-03", "JupyterLab", "BSD-3-Clause"),
    ("LIC-04", "Jupyter Notebook 7", "BSD-3-Clause"),
    ("LIC-05", "ttyd", "MIT"),
    ("LIC-07", "Pluto.jl", "MIT"),
    // Never a type of the Studio itself; an operator may define one (XTND-02).
    (
        "LIC-09",
        "Eclipse Theia IDE",
        "EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0",
    ),
    ("LIC-32", "tmux", "ISC"),
];

/// Whether the Studio itself has a session type of this name.
#[must_use]
pub fn is_defined(name: &str) -> bool {
    BUILT_IN.iter().any(|(n, _)| *n == name) || CONTRACT_ONLY.contains(&name)
}

/// Whether a session type may have this name.
#[must_use]
pub fn is_type_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Who wrote a definition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Author {
    /// The project: the type ships with the Studio.
    #[default]
    Studio,
    /// The operator of this installation (XTND-01).
    Operator,
}

/// One session type, as its TOML file states it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// The version of the format.
    pub definition_version: u32,
    /// The name of the type.
    pub name: String,
    /// The name that a person reads.
    pub title: String,
    /// The product that it runs.
    pub product: String,
    /// The row of the licence ledger, or `first-party`.
    #[serde(default)]
    pub licence_row: Option<String>,
    /// What the operator says about the licence of a product without a row.
    #[serde(default, rename = "licence")]
    pub attested: Option<Attestation>,
    /// The version that it was checked with.
    pub version: Version,
    /// Further products that it needs.
    #[serde(default)]
    pub components: Vec<Component>,
    /// How the product is found on a host.
    pub install: Install,
    /// The command, with placeholders.
    pub command: Vec<String>,
    /// The environment, with placeholders.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Where the product starts.
    pub cwd: Cwd,
    /// How it listens.
    pub listener: Listener,
    /// Its path prefix, empty for none.
    pub base_path: String,
    /// The path that a person lands on.
    pub entry_path: String,
    /// When it is ready.
    pub readiness: ReadinessDefinition,
    /// Which activity it shows.
    pub activity: Activity,
    /// Whether the account needs a usable shell.
    pub needs_shell: bool,
    /// How it is stopped.
    pub stop: Stop,
    /// Whether it may present files on the html host.
    pub html_origin: HtmlOrigin,
    /// Whether it takes extensions.
    pub extensions: Extensions,
    /// The variable that names the gallery.
    #[serde(default)]
    pub gallery_env: Option<String>,
    /// Whether the product checks the origin itself.
    pub origin_check: OriginCheck,
    /// Idle limits of the type. Nothing acts on them before stage 2.
    #[serde(default)]
    pub idle: Idle,
    /// Files of the person that the product finds at its first start.
    #[serde(default)]
    pub first_files: Vec<FirstFile>,
    /// The AI chat of the product, where it brings one.
    #[serde(default)]
    pub ai_chat: Option<AiChat>,
    /// Who wrote it. The file cannot say so.
    #[serde(skip)]
    pub author: Author,
}

/// The claim of an operator about a licence. The Studio has not looked at it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    /// The SPDX expression.
    pub spdx: String,
    /// Where the operator read it.
    pub source: String,
    /// When.
    #[serde(deserialize_with = "date")]
    pub checked_date: String,
}

/// A date, which TOML can write with and without quotes.
fn date<'de, D: serde::Deserializer<'de>>(from: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Written {
        Text(String),
        Date(toml::value::Datetime),
    }
    Ok(match Written::deserialize(from)? {
        Written::Text(text) => text,
        Written::Date(date) => date.to_string(),
    })
}

/// The version that a definition was checked with.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    /// The exact version.
    pub pinned: String,
    /// The versions that may run.
    pub range: String,
    /// What the line with the version begins with.
    #[serde(default)]
    pub label: Option<String>,
    /// When it was last compared with upstream.
    #[serde(deserialize_with = "date")]
    pub checked_date: String,
}

/// A further product of a type.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct Component {
    pub product: String,
    pub licence_row: String,
    pub pinned: String,
    pub range: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub version_command: Option<Vec<String>>,
}

/// The commands that find a product.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    /// Succeeds where the product is there.
    pub presence: Vec<String>,
    /// Prints its version.
    pub version: Vec<String>,
}

/// The working directory of a product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Cwd {
    Home,
    Workspace,
}

/// How a product listens.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// A socket or a port.
    pub form: ListenerForm,
    /// What stands between the product and others.
    pub auth: ListenerAuth,
    /// How the agent presents the secret.
    #[serde(default)]
    pub inject: Option<Inject>,
    /// The cookie of the secret.
    #[serde(default)]
    pub cookie_name: Option<String>,
    /// Whether the listener is private only in part.
    pub partial: bool,
}

/// The form of a listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ListenerForm {
    UnixSocket,
    LoopbackTcp,
}

/// What guards a listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerAuth {
    /// Nothing but the socket, which only the account reaches.
    NoneBehindSocket,
    /// A secret between agent and product.
    BridgeSecret,
    /// Nothing at all: the agent is the only gate, and every process in the
    /// network of the session can walk round it. Only an operator may say so.
    NoneBehindBridge,
}

/// The readiness probe of a definition.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct ReadinessDefinition {
    pub kind: ReadinessDefinitionKind,
    pub path: String,
    pub interval: Duration,
    pub timeout: Duration,
}

/// The one kind of readiness probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ReadinessDefinitionKind {
    HttpGet,
}

/// The activity of a type.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct Activity {
    pub signals: Vec<Signal>,
    #[serde(default)]
    pub busy_probe: Option<BusyProbe>,
}

/// An activity signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Signal {
    UserInput,
    TerminalInput,
    KernelBusy,
    ProductBusy,
    CgroupCpu,
    OpenStreams,
    EstablishedConnections,
    ProductHeartbeat,
    ForwardedPortTraffic,
}

/// How a product is stopped.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct Stop {
    pub signal: String,
    pub grace: Duration,
}

/// Whether a type may use the html host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum HtmlOrigin {
    None,
    MayRequest,
}

/// Whether a type takes extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Extensions {
    None,
    Gallery,
}

/// Whether the product checks the origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum OriginCheck {
    Exact,
    NoneReliedOn,
}

/// The idle limits of a type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct Idle {
    #[serde(default)]
    pub idle_timeout: Option<Duration>,
    #[serde(default)]
    pub max_lifetime: Option<Duration>,
}

/// The values of the placeholders for one generation of one session.
#[derive(Clone, Debug)]
pub struct Resolution<'a> {
    /// The runtime directory of the generation.
    pub runtime_dir: &'a Path,
    /// The home of the account.
    pub home: &'a Path,
    /// The workspace of the session.
    pub workspace: &'a Path,
    /// The login shell.
    pub shell: &'a Path,
    /// The directory for state that need not be shared between hosts.
    pub local_state: &'a Path,
    /// The host name of the session.
    pub session_host: &'a str,
    /// The gallery as JSON, for a type that takes extensions.
    pub gallery: Option<&'a str>,
    /// Whether the product has its AI chat, if it brings one.
    pub ai_chat: bool,
    /// The port of a `loopback_tcp` listener.
    pub port: Option<u16>,
}

fn invalid(name: &str, what: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::SessionTypeDefinitionInvalid,
        format!("The definition of the session type {name} is not valid: {what}."),
    )
}

/// Everything that is wrong with a definition.
struct Faults<'a> {
    name: &'a str,
    found: Vec<Error>,
}

impl Faults<'_> {
    fn bad(&mut self, what: impl std::fmt::Display) {
        self.found.push(invalid(self.name, what));
    }

    fn of(&mut self, code: ErrorCode) {
        self.found.push(Error::of(code));
    }
}

impl Definition {
    /// Reads and checks a definition of the Studio. `file` names it in an
    /// error.
    pub fn parse(file: &str, text: &str) -> Result<Self> {
        first(Self::examine(file, text, Author::Studio))
    }

    /// Reads and checks the definition file of an operator, whose name is
    /// `name` with `.toml`.
    pub fn parse_operator(name: &str, text: &str) -> Result<Self> {
        first(Self::examine(name, text, Author::Operator))
    }

    /// The same, with everything that is wrong and not only the first.
    pub fn examine(file: &str, text: &str, author: Author) -> Result<Self, Vec<Error>> {
        let unread =
            |e: toml::de::Error| vec![invalid(file, e.message().trim_end_matches(['.', '\n']))];
        // Another version has other fields, so it is looked at first.
        let table: toml::Table = toml::from_str(text).map_err(unread)?;
        if let Some(version) = table.get("definition_version").and_then(|v| v.as_integer())
            && !(1..=i64::from(DEFINITION_VERSION)).contains(&version)
        {
            return Err(vec![
                Error::new(
                    ErrorCode::ExtensionVersionUnsupported,
                    format!(
                        "The definition of the session type {file} has the definition_version {version}; this Studio reads 1 and {DEFINITION_VERSION}."
                    ),
                )
                .with("contract", "definition_version")
                .with("version", version),
            ]);
        }
        let mut definition: Self = toml::from_str(text).map_err(unread)?;
        definition.author = author;
        let mut faults = definition.faults();
        if author == Author::Operator && definition.name != file {
            faults.push(invalid(
                file,
                format!("its name is {:?} and not that of its file", definition.name),
            ));
        }
        if faults.is_empty() {
            Ok(definition)
        } else {
            Err(faults)
        }
    }

    /// The definitions of the types that this build offers.
    pub fn built_in() -> Result<Vec<Self>> {
        BUILT_IN
            .iter()
            .map(|(name, text)| Self::parse(name, text))
            .collect()
    }

    /// The licence of the product, as its row or the operator says.
    #[must_use]
    pub fn licence(&self) -> &str {
        match (&self.licence_row, &self.attested) {
            (Some(row), _) => licence_of(row, &self.product).unwrap_or(FIRST_PARTY),
            (None, Some(claim)) => &claim.spdx,
            (None, None) => "",
        }
    }

    /// Refuses VS Code Server in every form it is known in. It comes before
    /// every other check, because it is a refusal of its own (STYP-03).
    fn check_product(&self, faults: &mut Faults<'_>) {
        let components = self.components.iter();
        let products = components.clone().map(|c| c.product.as_str());
        let commands = [&self.command, &self.install.presence, &self.install.version]
            .into_iter()
            .chain(components.filter_map(|c| c.version_command.as_ref()));
        if [self.name.as_str(), self.product.as_str()]
            .into_iter()
            .chain(products)
            .any(is_forbidden_product)
            || commands.into_iter().any(|c| runs_forbidden_product(c))
            || self.first_files.iter().any(holds_forbidden_product)
        {
            faults.of(ErrorCode::SessionTypeForbiddenProduct);
        }
    }

    /// Refuses a definition that a script has changed into something else
    /// (XTND-03).
    pub(crate) fn check(&self) -> Result<()> {
        self.faults().into_iter().next().map_or(Ok(()), Err)
    }

    /// Everything that is wrong with it. The first one is the refusal.
    fn faults(&self) -> Vec<Error> {
        let mut faults = Faults {
            name: &self.name,
            found: Vec::new(),
        };
        self.check_product(&mut faults);
        if !is_type_name(&self.name) {
            faults.bad("its name has other characters than a-z, 0-9 and hyphens, or too many");
        }
        // What is written into a home, and into the settings of a product, is
        // decided with the type itself (DL-360).
        if !BUILT_IN.iter().any(|(name, _)| *name == self.name)
            && (self.ai_chat.is_some() || !self.first_files.is_empty())
        {
            faults.bad("first_files and ai_chat are for the built-in types only");
        }
        if [&self.title, &self.product, &self.stop.signal]
            .into_iter()
            .chain(&self.licence_row)
            .any(|t| t.trim().is_empty())
        {
            faults.bad("a text is empty");
        }
        for command in [&self.command, &self.install.presence, &self.install.version] {
            if command.first().is_none_or(String::is_empty) {
                faults.bad("a command is empty");
            }
        }
        self.check_licence(&mut faults);
        let limits = [self.idle.idle_timeout, self.idle.max_lifetime];
        if limits.into_iter().flatten().any(|l| l.millis() == 0) {
            faults.bad("an idle limit or a longest lifetime is not above zero");
        }
        if !is_date(&self.version.checked_date) {
            faults.bad("its checked_date is no date");
        }
        let ranges = self
            .components
            .iter()
            .map(|c| (&c.range, &c.pinned))
            .chain([(&self.version.range, &self.version.pinned)]);
        for (range, pinned) in ranges {
            if !range_holds(range, pinned) {
                faults.bad("a pinned version is outside its range");
            }
        }
        for path in [&self.entry_path, &self.readiness.path] {
            if !path.starts_with('/') {
                faults.bad("a path does not start with a slash");
            }
        }
        if !(self.base_path.is_empty()
            || self.base_path.starts_with('/')
            || self.base_path == PATH_PREFIX)
        {
            faults.bad("its base_path does not start with a slash");
        }
        if !self.stop.signal.starts_with("SIG") {
            faults.bad("its stop signal has no signal name");
        }
        if self.readiness.interval.millis() == 0
            || self.readiness.timeout <= self.readiness.interval
        {
            faults.bad("its readiness timeout is not longer than its interval");
        }
        self.check_listener(&mut faults);
        self.check_environment(&mut faults);
        if self.author == Author::Operator {
            self.check_operator(&mut faults);
        }
        faults.found
    }

    fn check_licence(&self, faults: &mut Faults<'_>) {
        match (&self.licence_row, &self.attested) {
            (Some(row), None) if licence_of(row, &self.product).is_some() => {}
            (Some(_), None) => faults.bad(NO_ROW),
            (None, None) => faults.bad("it has neither a licence_row nor a licence"),
            (Some(_), Some(_)) => {
                faults.bad("it has a licence_row and a licence, and one is enough")
            }
            (None, Some(claim)) => {
                if self.author != Author::Operator || self.definition_version < 2 {
                    faults.bad(
                        "a licence without a row is for an operator and for definition_version 2",
                    );
                }
                if [&claim.spdx, &claim.source]
                    .iter()
                    .any(|t| t.trim().is_empty() || t.contains(char::is_control))
                {
                    faults.bad("its licence has an empty text");
                }
                if !is_date(&claim.checked_date) {
                    faults.bad("the checked_date of its licence is no date");
                }
            }
        }
        for c in &self.components {
            if licence_of(&c.licence_row, &c.product).is_none() {
                faults.bad(NO_ROW);
            }
        }
    }

    /// What a definition of an operator may not say beside the rules for all
    /// (XTND-01).
    fn check_operator(&self, faults: &mut Faults<'_>) {
        if is_defined(&self.name) {
            faults.bad("its name is the one of a type of the Studio");
        }
        if self.licence_row.as_deref() == Some(FIRST_PARTY) {
            faults.bad("first-party is for the products of the project");
        }
        if self.html_origin != HtmlOrigin::None {
            faults.bad("html_origin has to be \"none\" in the definition of an operator");
        }
        if self.stop.grace.millis() > MAX_STOP_GRACE {
            faults.bad("its stop grace is above 30s");
        }
        let everywhere = ["0.0.0.0", "[::]"];
        if self
            .command
            .iter()
            .any(|text| everywhere.iter().any(|a| text.contains(a)))
        {
            faults.bad("its command names an address of every network, and a product listens on its socket or on loopback");
        }
        let names = self.env.keys().chain(&self.gallery_env);
        for name in names {
            if !crate::names::is_variable(name) {
                faults.bad(format!("{name:?} is no name of a variable"));
            } else if crate::names::is_own_variable(name) {
                faults.bad(format!("it sets {name}, a variable of the Studio"));
            }
        }
    }

    fn check_listener(&self, faults: &mut Faults<'_>) {
        let l = &self.listener;
        let gated = l.auth == ListenerAuth::NoneBehindBridge;
        match (l.form, l.auth) {
            (ListenerForm::LoopbackTcp, ListenerAuth::NoneBehindSocket) => {
                faults.bad("a port without a secret is open to every account of the host");
            }
            (ListenerForm::LoopbackTcp, _) if !l.partial => {
                faults.bad("a port is a partial listener and has to say so");
            }
            (ListenerForm::UnixSocket, ListenerAuth::NoneBehindBridge) => {
                faults.bad("none_behind_bridge is for a listener of the form loopback_tcp");
            }
            _ => {}
        }
        if gated && (self.author != Author::Operator || self.definition_version < 2) {
            faults.bad("none_behind_bridge is for an operator and for definition_version 2");
        }
        let decided = match self.author {
            Author::Studio => PARTIAL
                .iter()
                .any(|(name, form, ..)| *name == self.name && *form == l.form),
            Author::Operator => gated,
        };
        if l.partial != decided {
            faults.bad(match self.author {
                Author::Studio => "its listener is not the one that was decided for it",
                Author::Operator => {
                    "listener.partial = true goes with listener.auth = \"none_behind_bridge\" and with nothing else"
                }
            });
        }
        if self.command.iter().any(|text| opens_the_product(text)) {
            faults.bad("its command opens the product to other origins or takes its secret away");
        }
        let secret = l.auth == ListenerAuth::BridgeSecret;
        if secret != l.inject.is_some()
            || (l.inject == Some(Inject::Cookie)) != l.cookie_name.is_some()
        {
            faults.bad("its listener does not say how the secret is presented");
        }
    }

    /// Whether the type may run only where no other person's process shares
    /// the loopback of the session (DL-242).
    #[must_use]
    pub fn needs_own_network(&self) -> bool {
        self.listener.auth == ListenerAuth::NoneBehindBridge
    }

    /// Why the type cannot keep its listener private on a backend, in the
    /// words for an operator. `shared` says whether the sessions of the
    /// backend share the loopback of the host.
    #[must_use]
    pub fn partial_listener(&self, shared: bool) -> Option<&'static str> {
        if !self.listener.partial || !(shared || self.listener.form == ListenerForm::LoopbackTcp) {
            return None;
        }
        if self.needs_own_network() {
            return Some(NO_LISTENER_AUTH);
        }
        let found = PARTIAL.iter().find(|(name, ..)| *name == self.name);
        found.map(|(_, _, why, _)| *why)
    }

    /// Every variable that the definition can set.
    fn variables(&self) -> impl Iterator<Item = (&String, &String)> {
        let chat = self.ai_chat.iter();
        self.env
            .iter()
            .chain(chat.flat_map(|chat| chat.off.env.iter().chain(&chat.on.env)))
    }

    /// Every text of the definition in which a placeholder is expanded.
    fn texts(&self) -> impl Iterator<Item = &String> {
        let chat = self.ai_chat.iter().flat_map(|chat| {
            let args = chat.off.args.iter().chain(&chat.on.args);
            args.chain([&chat.settings_file])
        });
        self.command
            .iter()
            .chain(self.variables().map(|(_, value)| value))
            .chain(self.first_files.iter().map(|f| &f.path))
            .chain(chat)
    }

    fn check_environment(&self, faults: &mut Faults<'_>) {
        if (self.extensions == Extensions::Gallery) != self.gallery_env.is_some() {
            faults.bad("gallery_env belongs to a type that takes extensions");
        }
        for (key, _) in self.variables() {
            if key.to_ascii_uppercase().contains("GALLERY") {
                faults.of(ErrorCode::SessionTypeForbiddenGallery);
            }
            if key == LOCAL_STATE_ENV {
                faults.bad("it sets a variable of the Studio");
            }
        }
        if let Some(chat) = &self.ai_chat {
            let settings: Result<serde_json::Map<_, _>, _> = serde_json::from_str(&chat.settings);
            if settings.is_err() {
                faults.bad("ai_chat.settings is not a JSON object");
            }
        }
        for text in self.texts() {
            if crate::secret::holds_agent_secret(text) {
                faults.bad("it holds a secret");
            }
            let text = text.to_ascii_lowercase();
            if crate::config::PUBLIC_GALLERIES
                .iter()
                .any(|gallery| text.contains(gallery))
            {
                faults.of(ErrorCode::SessionTypeForbiddenGallery);
            }
        }
        let known: BTreeSet<&str> = PLACEHOLDERS.into_iter().collect();
        for text in self.texts() {
            for name in placeholders(text) {
                let usable = match name {
                    "socket" => self.listener.form == ListenerForm::UnixSocket,
                    "port" => self.listener.form == ListenerForm::LoopbackTcp,
                    "gallery" => self.extensions == Extensions::Gallery,
                    "html_origin" => self.html_origin == HtmlOrigin::MayRequest,
                    other => known.contains(other),
                };
                if !usable {
                    faults.bad(format!("it cannot use the placeholder {{{name}}}"));
                }
            }
        }
    }

    /// The plan of one generation (AGNT-03).
    pub fn resolve(&self, r: &Resolution<'_>) -> Result<Plan> {
        let socket = r.runtime_dir.join(crate::names::PRODUCT_SOCKET);
        let listen = match self.listener.form {
            ListenerForm::UnixSocket => Listen::Socket(socket.clone()),
            ListenerForm::LoopbackTcp => Listen::Port(
                r.port
                    .ok_or_else(|| invalid(&self.name, "no port was chosen for it"))?,
            ),
        };
        // Each session has an origin of its own in this build.
        let base_path = self.base_path.replace(PATH_PREFIX, "");
        let expand = |text: &str| -> Result<String> {
            let mut out = String::new();
            let mut rest = text;
            while let Some((before, name, after)) = next_placeholder(rest) {
                out.push_str(before);
                match name {
                    "socket" => out.push_str(utf8(&socket)?),
                    "port" => out.push_str(&r.port.unwrap_or_default().to_string()),
                    "base_path" => out.push_str(&base_path),
                    "entry_path" => out.push_str(&self.entry_path),
                    "home" => out.push_str(utf8(r.home)?),
                    "workspace" => out.push_str(utf8(r.workspace)?),
                    "runtime_dir" => out.push_str(utf8(r.runtime_dir)?),
                    "session_host" => out.push_str(r.session_host),
                    "gallery" => out.push_str(r.gallery.ok_or_else(no_gallery)?),
                    "shell" => out.push_str(utf8(r.shell)?),
                    "local_state" => out.push_str(utf8(r.local_state)?),
                    other => return Err(invalid(&self.name, format!("no value for {{{other}}}"))),
                }
                rest = after;
            }
            out.push_str(rest);
            Ok(out)
        };
        let mut env = BTreeMap::new();
        for (key, value) in &self.env {
            env.insert(key.clone(), expand(value)?);
        }
        env.insert(LOCAL_STATE_ENV.into(), utf8(r.local_state)?.to_owned());
        if let Some(name) = &self.gallery_env {
            env.insert(name.clone(), r.gallery.ok_or_else(no_gallery)?.to_owned());
        }
        let mut command = self.command.clone();
        let mut files = Vec::new();
        for file in &self.first_files {
            files.push(PlanFile {
                path: expand(&file.path)?.into(),
                mode: "0600".into(),
                content: file.content.trim_start().to_owned(),
                rule: FileRule::IfMissing,
            });
        }
        if let Some(chat) = &self.ai_chat {
            // Read-only, so that the editor does not change it by a click.
            let (choice, rule, mode) = if r.ai_chat {
                (&chat.on, FileRule::Unmerge, "0600")
            } else {
                (&chat.off, FileRule::Merge, "0400")
            };
            command.extend_from_slice(&choice.args);
            for (key, value) in &choice.env {
                env.insert(key.clone(), expand(value)?);
            }
            files.push(PlanFile {
                path: expand(&chat.settings_file)?.into(),
                mode: mode.into(),
                content: chat.settings.clone(),
                rule,
            });
        }
        let plan = Plan {
            command: command.iter().map(|t| expand(t)).collect::<Result<_>>()?,
            env,
            cwd: match self.cwd {
                Cwd::Home => r.home.to_owned(),
                Cwd::Workspace => r.workspace.to_owned(),
            },
            listen: listen.clone(),
            base_path: base_path.clone(),
            readiness: Readiness {
                kind: ReadinessKind::Http,
                target: listen,
                path: self.readiness.path.clone(),
                interval: self.readiness.interval,
                timeout: self.readiness.timeout,
            },
            files,
            stop_signal: self.stop.signal.clone(),
            stop_grace: self.stop.grace,
            bridge: self.listener.inject.map(|inject| Bridge {
                secret_file: r.runtime_dir.join(crate::names::BRIDGE_SECRET_FILE),
                inject,
                cookie_name: self.listener.cookie_name.clone(),
            }),
            busy_probe: self.activity.busy_probe.clone(),
            session_host: r.session_host.to_owned(),
            start_hooks: Vec::new(),
        };
        plan.check()?;
        Ok(plan)
    }
}

/// A file that is written where there is none, and is the person's then.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirstFile {
    /// Where.
    pub path: String,
    /// The content, without placeholders.
    pub content: String,
}

/// How a product is told whether it has its AI chat (PROD-02).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiChat {
    /// A file with settings in JSON, which the person may use too.
    pub settings_file: String,
    /// The settings that switch the chat off. They are set before each start
    /// without the chat, and taken away before one with it.
    pub settings: String,
    /// Without the chat.
    #[serde(default)]
    pub off: AiChatChoice,
    /// With the chat.
    #[serde(default)]
    pub on: AiChatChoice,
}

/// One of the two choices of [`AiChat`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiChatChoice {
    /// More arguments for the command.
    #[serde(default)]
    pub args: Vec<String>,
    /// More variables of the environment.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// The sentence about a listener that is private only in part, for the person
/// who starts such a type.
#[must_use]
pub fn partial_listener_note(session_type: &str) -> Option<&'static str> {
    let found = PARTIAL.iter().find(|(name, ..)| *name == session_type);
    found.map(|(.., note)| *note)
}

/// `{home}/.local/share`, the local state of a single-host backend.
#[must_use]
pub fn host_local_state(home: &Path) -> PathBuf {
    home.join(".local/share")
}

/// The value of the gallery variable: the operator's mirror, or two empty
/// addresses, with which no extension can be installed. It is never left
/// out, because the product would then ask a public gallery (STYP-03).
#[must_use]
pub fn gallery_value(mirror: Option<&str>) -> String {
    let (service, item) = match mirror {
        Some(base) => {
            let base = base.trim_end_matches('/');
            (
                format!("{base}/vscode/gallery"),
                format!("{base}/vscode/item"),
            )
        }
        None => (String::new(), String::new()),
    };
    serde_json::json!({ "serviceUrl": service, "itemUrl": item }).to_string()
}

fn first(read: Result<Definition, Vec<Error>>) -> Result<Definition> {
    read.map_err(|faults| {
        let first = faults.into_iter().next();
        first.unwrap_or_else(|| Error::of(ErrorCode::SessionTypeDefinitionInvalid))
    })
}

/// The licence of a product by its row, where the row is its own.
fn licence_of(row: &str, product: &str) -> Option<&'static str> {
    if row == FIRST_PARTY {
        return (product == "OpenSeat IDE").then_some(FIRST_PARTY);
    }
    HOSTED
        .iter()
        .find(|(r, p, _)| *r == row && *p == product)
        .map(|(_, _, licence)| *licence)
}

fn is_forbidden_product(name: &str) -> bool {
    let name: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(name.as_str(), "vscode" | "visualstudiocode")
        || [
            "vscodeserver",
            "studiocodeserver",
            "codetunnel",
            "codeserveweb",
            // The backend of JetBrains, which its own client brings (SSH-04).
            "jetbrains",
        ]
        .iter()
        .any(|form| name.contains(form))
}

/// Whether a command runs the editor of Microsoft: its program, also inside
/// a shell line, or a path of its server.
fn runs_forbidden_product(command: &[String]) -> bool {
    let words = command.iter().flat_map(|text| words(text));
    words.map(str::to_ascii_lowercase).any(|word| {
        let program = word.rsplit('/').next().unwrap_or_default();
        is_of_an_editor(&word)
            || matches!(
                program,
                "code" | "code-insiders" | "code-tunnel" | "code-tunnel-insiders" | "serve-web"
            )
    })
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || ";&|()'\"".contains(c))
}

/// Whether a word names a directory or a program of the server of an editor
/// that is not hosted.
fn is_of_an_editor(word: &str) -> bool {
    [
        "vscode-server",
        "vscode-cli",
        "jetbrains",
        "remote-dev-server",
    ]
    .iter()
    .any(|part| word.contains(part))
}

/// The same for a file that the person finds. A plain `code` is a word that
/// any text can have.
fn holds_forbidden_product(file: &FirstFile) -> bool {
    let text = format!("{} {}", file.path, file.content).to_ascii_lowercase();
    is_of_an_editor(&text)
        || ["code tunnel", "code serve-web"]
            .iter()
            .any(|c| text.contains(c))
}

/// Whether an argument is one of the settings that a definition may not have:
/// another origin or a secret of its own for Jupyter, no secret for Pluto.jl.
fn opens_the_product(argument: &str) -> bool {
    let dense: String = argument.split_whitespace().collect();
    if let Some((setting, value)) = dense.strip_prefix("--").and_then(|a| a.split_once('=')) {
        let name = setting.rsplit('.').next().unwrap_or_default();
        return match name {
            "allow_origin" | "allow_origin_pat" => !value.is_empty(),
            "token" | "password" | "hashed_password" => true,
            _ => false,
        };
    }
    [
        "require_secret_for_access=",
        "require_secret_for_open_links=",
    ]
    .iter()
    .any(|name| {
        let mut found = dense.match_indices(name);
        found.any(|(at, _)| !dense[at + name.len()..].starts_with("true"))
    })
}

/// Whether the text is a date such as `2026-12-15`.
fn is_date(text: &str) -> bool {
    crate::time::Timestamp::parse(&format!("{text}T00:00:00.000Z")).is_ok()
}

fn no_gallery() -> Error {
    Error::of(ErrorCode::SessionTypeForbiddenGallery)
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(|| {
        Error::new(
            ErrorCode::LauncherStartFailed,
            "A path of the session is not valid UTF-8.",
        )
    })
}

/// The one placeholder of `base_path`.
const PATH_PREFIX: &str = "{path_prefix}";

const PLACEHOLDERS: [&str; 12] = [
    "socket",
    "port",
    "base_path",
    "entry_path",
    "home",
    "workspace",
    "runtime_dir",
    "session_host",
    "gallery",
    "shell",
    "local_state",
    "html_origin",
];

/// Splits at the next `{name}`. A brace that begins no name is text.
fn next_placeholder(text: &str) -> Option<(&str, &str, &str)> {
    let mut from = 0;
    while let Some(open) = text[from..].find('{').map(|i| i + from) {
        let rest = &text[open + 1..];
        let end = rest
            .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
            .unwrap_or(rest.len());
        if end > 0 && rest[end..].starts_with('}') {
            return Some((&text[..open], &rest[..end], &rest[end + 1..]));
        }
        from = open + 1;
    }
    None
}

fn placeholders(mut text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    while let Some((_, name, after)) = next_placeholder(text) {
        out.push(name);
        text = after;
    }
    out
}

/// Whether a version is in a range such as `4.150.x`. A range names its
/// first parts and ends in `x`; the parts of a version are numbers, and the
/// last may end in letters, as in `3.5a`.
#[must_use]
pub fn range_holds(range: &str, version: &str) -> bool {
    let Some(prefix) = range.strip_suffix(".x") else {
        return range == version;
    };
    let mut parts = version.split('.');
    prefix.split('.').all(|want| parts.next() == Some(want))
        && parts
            .next()
            .is_some_and(|p| p.starts_with(|c: char| c.is_ascii_digit()))
}

/// The version in the output of a version command: the first number with a
/// point in it, of the line that begins with `label` where there is one.
#[must_use]
pub fn version_in<'t>(output: &'t str, label: Option<&str>) -> Option<&'t str> {
    output
        .lines()
        .filter_map(|line| match label {
            Some(label) => line.trim_start().strip_prefix(label),
            None => Some(line),
        })
        .flat_map(str::split_whitespace)
        .map(|word| {
            word.trim_start_matches('v')
                .trim_end_matches([',', ';', ')'])
        })
        .find_map(|word| {
            let end = word
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
                .unwrap_or(word.len());
            let version = &word[..end];
            (version.starts_with(|c: char| c.is_ascii_digit()) && version.contains('.'))
                .then_some(version)
        })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The definition of a product that the Studio does not ship (XTND-02).
    pub(crate) const THEIA: &str = include_str!("../tests/theia.toml");

    fn resolution(gallery: &str) -> Resolution<'_> {
        Resolution {
            runtime_dir: Path::new("/run/openseat-studio/s/abcdefghijklmnop-g1"),
            home: Path::new("/home/ada"),
            workspace: Path::new("/home/ada"),
            shell: Path::new("/bin/bash"),
            local_state: Path::new("/home/ada/.local/share"),
            session_host: "abcdefghijklmnop.content.example.org",
            gallery: Some(gallery),
            ai_chat: false,
            port: None,
        }
    }

    /// The part of the definitions in AT-TYPE-01, -02, -03, -04 and -05.
    #[test]
    fn the_built_in_types_resolve_to_plans() {
        let gallery = gallery_value(None);
        let dir = "/run/openseat-studio/s/abcdefghijklmnop-g1";
        for definition in Definition::built_in().unwrap() {
            let name = definition.name.as_str();
            let r = Resolution {
                port: (name == "pluto").then_some(43210),
                ..resolution(&gallery)
            };
            let plan = definition.resolve(&r).unwrap();
            let listen = match r.port {
                Some(port) => Listen::Port(port),
                None => Listen::Socket(format!("{dir}/product.sock").into()),
            };
            assert_eq!((&plan.listen, &plan.readiness.target), (&listen, &listen));
            let texts = plan.command.iter().chain(plan.env.values());
            assert!(
                !texts.clone().any(|t| !placeholders(t).is_empty()),
                "{name}"
            );
            assert_eq!(plan.base_path, "");
            let inject = plan.bridge.as_ref().map(|b| {
                assert_eq!(b.secret_file, Path::new(dir).join("bridge.secret"));
                (b.inject, b.cookie_name.as_deref())
            });
            let jupyter = name.starts_with("jupyter");
            let expected = match name {
                _ if jupyter => Some((Inject::AuthorizationToken, None)),
                "pluto" => Some((Inject::Cookie, Some("secret"))),
                _ => None,
            };
            assert_eq!(inject, expected, "{name}");
            assert_eq!(plan.busy_probe.is_some(), jupyter, "{name}");
            assert_eq!(
                definition.partial_listener(true).is_some(),
                expected.is_some()
            );
            assert_eq!(
                definition.partial_listener(false).is_some(),
                name == "pluto"
            );
            assert_eq!(partial_listener_note(name).is_some(), expected.is_some());
        }
    }

    /// AT-TYPE-02-1: what the server is told, which no file of the person
    /// can change because it stands in the command.
    #[test]
    fn the_jupyter_types_are_one_server_with_two_entries() {
        let all = Definition::built_in().unwrap();
        let plan = |name: &str| {
            let found = all.iter().find(|d| d.name == name).unwrap();
            found.resolve(&resolution("")).unwrap()
        };
        let (lab, notebook) = (plan("jupyterlab"), plan("jupyter-notebook"));
        assert_eq!(lab.env, notebook.env);
        for (plan, entry) in [(&lab, "/lab"), (&notebook, "/tree")] {
            for argument in [
                "--ServerApp.sock_mode=0600",
                "--ServerApp.base_url=/",
                "--ServerApp.allow_remote_access=False",
                "--ServerApp.local_hostnames=['abcdefghijklmnop.content.example.org']",
                "--ServerApp.allow_origin=",
                "--ServerApp.allow_origin_pat=",
                "--KernelManager.transport=ipc",
                // AT-DEPL-07-1: both serve /lab, which asks other hosts
                // without these.
                "--LabApp.news_url=None",
                "--LabApp.check_for_updates_class=jupyterlab.NeverCheckForUpdate",
                "--LabApp.extension_manager=readonly",
                &format!("--ServerApp.default_url={entry}"),
            ] {
                assert!(plan.command.iter().any(|a| a == argument), "{argument}");
            }
        }
    }

    /// AT-TYPE-05-2: a listener is only what a decision made it.
    #[test]
    fn no_type_weakens_its_listener_by_itself() {
        let of = |name: &str| BUILT_IN.iter().find(|(n, _)| *n == name).unwrap().1;
        for (name, from, to) in [
            (
                "pluto",
                "auth = \"bridge_secret\"",
                "auth = \"none_behind_socket\"",
            ),
            ("pluto", "partial = true", "partial = false"),
            ("pluto", "form = \"loopback_tcp\"", "form = \"unix_socket\""),
            (
                "jupyterlab",
                "form = \"unix_socket\"",
                "form = \"loopback_tcp\"",
            ),
            ("jupyterlab", "partial = true", "partial = false"),
            ("terminal", "partial = false", "partial = true"),
            ("jupyterlab", "allow_origin=\"", "allow_origin=*\""),
            ("jupyterlab", "allow_origin_pat=\"", "allow_origin_pat=.*\""),
            (
                "jupyterlab",
                "ServerApp.sock_mode=0600",
                "IdentityProvider.token=",
            ),
            ("pluto", "for_access = true", "for_access = false"),
        ] {
            assert!(Definition::parse(name, of(name)).is_ok());
            let text = of(name).replacen(from, to, 1);
            let error = Definition::parse(name, &text).unwrap_err();
            assert_eq!(
                error.code,
                ErrorCode::SessionTypeDefinitionInvalid,
                "{name} {to}"
            );
        }
    }

    /// AT-TYPE-01-4: only the operator's key gives the editor its AI chat, and
    /// each start says so again, in a file that is not the person's.
    #[test]
    fn the_ai_chat_is_there_only_when_it_was_asked_for() {
        let all = Definition::built_in().unwrap();
        let gallery = gallery_value(None);
        let plan = |ai_chat| {
            let r = Resolution {
                ai_chat,
                ..resolution(&gallery)
            };
            all[0].resolve(&r).unwrap()
        };
        let (off, on) = (plan(false), plan(true));
        let of = |plan: &Plan| {
            let file = plan.files.last().unwrap().clone();
            assert_eq!(
                file.path,
                Path::new("/home/ada/.local/share/code-server/Machine/settings.json")
            );
            (file.rule, file.mode, file.content)
        };
        let (rule, mode, settings) = of(&off);
        assert_eq!((rule, mode.as_str()), (FileRule::Merge, "0400"));
        assert_eq!(
            of(&on),
            (FileRule::Unmerge, "0600".into(), settings.clone())
        );
        let settings: serde_json::Value = serde_json::from_str(&settings).unwrap();
        assert_eq!(settings["chat.disableAIFeatures"], true);
        // In both cases a path, because without one the product opens a port.
        let path = |plan: &Plan| plan.command.last().unwrap().clone();
        assert_eq!(path(&off), "agent-host-path=/dev/null/off");
        assert_eq!(
            path(&on),
            "agent-host-path=/run/openseat-studio/s/abcdefghijklmnop-g1/agent-host.sock"
        );
        let skipped = "VSCODE_SKIP_BUILTIN_EXTENSIONS";
        assert_eq!(off.env[skipped], "GitHub.copilot-chat");
        assert!(!on.env.contains_key(skipped));
        // PROD-02, no call of its own: the person's settings, if none exist.
        for plan in [&off, &on] {
            assert_eq!(plan.files.len(), 2);
            let first = &plan.files[0];
            assert_eq!(first.rule, FileRule::IfMissing);
            assert!(first.path.ends_with("code-server/User/settings.json"));
            let settings: serde_json::Value = serde_json::from_str(&first.content).unwrap();
            assert_eq!(settings["telemetry.telemetryLevel"], "off");
        }
        // The type without a chat gets no file.
        let terminal = all[1].resolve(&resolution(&gallery)).unwrap();
        assert!(terminal.files.is_empty());
    }

    #[test]
    fn code_server_never_falls_back_to_a_public_gallery() {
        let all = Definition::built_in().unwrap();
        let plan = all[0].resolve(&resolution(&gallery_value(None))).unwrap();
        assert_eq!(
            plan.env["EXTENSIONS_GALLERY"],
            r#"{"itemUrl":"","serviceUrl":""}"#
        );
        let mirror = gallery_value(Some("https://vsx.example.com/"));
        assert!(mirror.contains("https://vsx.example.com/vscode/gallery"));
        let none = Resolution {
            gallery: None,
            ..resolution("")
        };
        assert_eq!(
            all[0].resolve(&none).unwrap_err().code,
            ErrorCode::SessionTypeForbiddenGallery
        );
    }

    #[test]
    fn the_shell_of_the_terminal_runs_in_tmux() {
        let all = Definition::built_in().unwrap();
        let plan = all[1].resolve(&resolution("")).unwrap();
        assert_eq!(
            &plan.command[..3],
            [
                "ttyd",
                "-i",
                "/run/openseat-studio/s/abcdefghijklmnop-g1/product.sock"
            ]
        );
        assert_eq!(&plan.command[plan.command.len() - 2..], ["/bin/bash", "-l"]);
        assert_eq!(all[1].components[0].product, "tmux");
        assert_eq!(
            plan.env,
            BTreeMap::from([(LOCAL_STATE_ENV.into(), "/home/ada/.local/share".into())])
        );
    }

    /// AT-TYPE-07: a definition with a fault is refused when it is read.
    #[test]
    fn a_faulty_definition_is_refused() {
        let good = BUILT_IN[1].1;
        assert!(Definition::parse("terminal", good).is_ok());
        for (from, to) in [
            (
                "title = \"Terminal\"",
                "title = \"Terminal\"\ncolour = \"red\"",
            ),
            ("title = \"Terminal\"\n", ""),
            ("name = \"terminal\"", "name = \"Terminal\""),
            ("range = \"1.7.x\"", "range = \"1.6.x\""),
            ("form = \"unix_socket\"", "form = \"loopback_tcp\""),
            ("partial = false", "partial = true"),
            ("origin_check = \"exact\"", "origin_check = \"any\""),
            ("{shell}", "{password}"),
            ("{shell}", "{port}"),
            ("interval = \"1s\"", "interval = \"1\""),
        ] {
            assert!(good.contains(from), "{from}");
            let error = Definition::parse("terminal", &good.replacen(from, to, 1)).unwrap_err();
            assert_eq!(error.code, ErrorCode::SessionTypeDefinitionInvalid, "{to}");
        }
        let gallery = format!("{good}\n[env]\nEXTENSIONS_GALLERY = \"x\"\n");
        assert_eq!(
            Definition::parse("terminal", &gallery).unwrap_err().code,
            ErrorCode::SessionTypeForbiddenGallery
        );
    }

    fn operator(name: &str, text: &str) -> Result<Definition> {
        Definition::parse_operator(name, text)
    }

    /// AT-EXTN-01-1: the worked example is read and resolved.
    #[test]
    fn a_product_that_the_studio_does_not_ship_can_be_defined() {
        let theia = operator("theia", THEIA).unwrap();
        assert_eq!(
            theia.licence(),
            "EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0"
        );
        assert_eq!(theia.version.checked_date, "2026-12-17");
        assert!(theia.needs_own_network());
        assert!(theia.partial_listener(false).is_some());
        let plan = theia
            .resolve(&Resolution {
                port: Some(43210),
                ..resolution("")
            })
            .unwrap();
        assert_eq!(
            plan.command,
            [
                "theia",
                "start",
                "--hostname=127.0.0.1",
                "--port=43210",
                "/home/ada"
            ]
        );
        assert_eq!(plan.env["VSX_REGISTRY_URL"], "http://127.0.0.1:9/");
        assert!(plan.bridge.is_none());
    }

    /// AT-EXTN-01-2 and -3: what only the Studio may say, and what the gated
    /// listener needs beside it.
    #[test]
    fn a_faulty_definition_of_an_operator_is_refused() {
        use ErrorCode::{
            ExtensionVersionUnsupported, SessionTypeDefinitionInvalid as Invalid,
            SessionTypeForbiddenGallery, SessionTypeForbiddenProduct,
        };
        let claim = "licence.spdx = \"MIT\"\nlicence.source = \"LICENSE\"\nlicence.checked_date = 2026-12-17";
        for (from, to, code) in [
            ("definition_version = 2", "definition_version = 1", Invalid),
            (
                "definition_version = 2",
                "definition_version = 3",
                ExtensionVersionUnsupported,
            ),
            (
                "definition_version = 2",
                "definition_version = 0",
                ExtensionVersionUnsupported,
            ),
            (
                "definition_version = 2",
                "definition_version = \"2\"",
                Invalid,
            ),
            ("name = \"theia\"", "name = \"code-server\"", Invalid),
            ("LIC-09", "LIC-17", Invalid),
            ("LIC-09", "first-party", Invalid),
            ("licence_row = \"LIC-09\"", "", Invalid),
            (
                "licence_row = \"LIC-09\"",
                &format!("licence_row = \"LIC-09\"\n{claim}"),
                Invalid,
            ),
            (
                "Eclipse Theia IDE",
                "VS Code Server",
                SessionTypeForbiddenProduct,
            ),
            (
                "http://127.0.0.1:9/",
                "https://open-vsx.org",
                SessionTypeForbiddenGallery,
            ),
            (
                "env.VSX_REGISTRY_URL",
                "env.OPENSEAT_STUDIO_AGENT_BOOTSTRAP",
                Invalid,
            ),
            (
                "env.VSX_REGISTRY_URL",
                "env.OPENSEAT_STUDIO_RUNTIME_DIR",
                Invalid,
            ),
            ("env.VSX_REGISTRY_URL", "env.\"A=B\"", Invalid),
            (
                "listener.partial = true",
                "listener.partial = false",
                Invalid,
            ),
            ("\"loopback_tcp\"", "\"unix_socket\"", Invalid),
            ("\"none_behind_bridge\"", "\"none_behind_socket\"", Invalid),
            (
                "\"none_behind_bridge\"",
                "\"bridge_secret\"\nlistener.inject = \"authorization_token\"",
                Invalid,
            ),
            ("--hostname=127.0.0.1", "--hostname=0.0.0.0", Invalid),
            (
                "html_origin = \"none\"",
                "html_origin = \"may_request\"",
                Invalid,
            ),
            ("extensions = \"none\"", "extensions = \"gallery\"", Invalid),
            ("stop.grace = \"10s\"", "stop.grace = \"1h\"", Invalid),
            ("needs_shell = true", "needs_shell = true\nuid = 0", Invalid),
            (
                "needs_shell = true",
                "needs_shell = true\n[[first_files]]\npath = \"{home}/.profile\"\ncontent = \"x\"",
                Invalid,
            ),
        ] {
            assert!(THEIA.contains(from), "{from}");
            let error = operator("theia", &THEIA.replacen(from, to, 1)).unwrap_err();
            assert_eq!(error.code, code, "{to}");
        }
        assert_eq!(operator("other", THEIA).unwrap_err().code, Invalid);
        let claimed = operator("theia", &THEIA.replace("licence_row = \"LIC-09\"", claim)).unwrap();
        assert_eq!(claimed.licence(), "MIT");
        let empty = THEIA.replace("licence_row = \"LIC-09\"", &claim.replace("MIT", " "));
        assert_eq!(operator("theia", &empty).unwrap_err().code, Invalid);
    }

    /// The gated listener and a claim about a licence are not for the types of
    /// the project.
    #[test]
    fn a_type_of_the_studio_has_no_open_port() {
        let error = Definition::parse("theia", THEIA).unwrap_err();
        assert!(error.message.contains("none_behind_bridge"), "{error}");
    }

    /// `check` tells everything that is wrong at once.
    #[test]
    fn every_fault_of_a_file_is_told() {
        let text = THEIA
            .replace("LIC-09", "LIC-17")
            .replace("1.78.0", "1.77.0")
            .replace("\"SIGTERM\"", "\"TERM\"")
            .replace(
                "needs_shell = true",
                "needs_shell = true\nenv.\"1\" = \"x\"",
            );
        let faults = Definition::examine("theia", &text, Author::Operator).unwrap_err();
        assert_eq!(faults.len(), 4, "{faults:?}");
    }

    /// DL-360: the two fields that write files are not for an operator.
    #[test]
    fn only_a_built_in_type_has_first_files_and_a_chat() {
        let mut mine: toml::Table = toml::from_str(BUILT_IN[0].1).unwrap();
        mine.insert("name".into(), "my-editor".into());
        let parse = |without: &[&str]| {
            let mut text = mine.clone();
            for field in without {
                assert!(text.remove(*field).is_some(), "{field}");
            }
            Definition::parse("my-editor", &text.to_string())
        };
        parse(&["first_files", "ai_chat"]).unwrap();
        for without in [&[][..], &["first_files"], &["ai_chat"]] {
            let error = parse(without).unwrap_err();
            assert_eq!(error.code, ErrorCode::SessionTypeDefinitionInvalid);
            assert!(error.message.contains("first_files and ai_chat"));
        }
    }

    /// AT-TYPE-07-3: a product is hosted by its own row of the ledger only.
    #[test]
    fn a_product_without_its_licence_row_is_refused() {
        let good = BUILT_IN[1].1;
        for (from, to) in [
            ("LIC-05", "LIC-99"),
            ("LIC-05", "LIC-17"),
            ("LIC-05", "LIC-01"),
            ("LIC-05", "first-party"),
            ("LIC-32", "LIC-18"),
            ("product = \"tmux\"", "product = \"screen\""),
            ("2026-12-15", "2026-13-15"),
        ] {
            assert!(good.contains(from), "{from}");
            let error = Definition::parse("terminal", &good.replacen(from, to, 1)).unwrap_err();
            assert_eq!(error.code, ErrorCode::SessionTypeDefinitionInvalid, "{to}");
        }
        let licences = Definition::built_in().unwrap();
        let licences: Vec<_> = licences.iter().map(Definition::licence).collect();
        assert_eq!(
            licences,
            ["MIT", "MIT", "BSD-3-Clause", "BSD-3-Clause", "MIT"]
        );
    }

    /// AT-TYPE-08-3 and NT-TYPE-01b: VS Code Server in every form, with a
    /// code of its own.
    #[test]
    fn vs_code_server_is_refused_in_every_form() {
        let good = BUILT_IN[0].1;
        let command = "    \"code-server\",\n    \"--socket\"";
        assert!(good.contains(command));
        for run in [
            "\"code\", \"tunnel\"",
            "\"/usr/bin/code\", \"serve-web\"",
            "\"sh\", \"-c\", \"exec code tunnel\"",
            "\"code-tunnel\"",
            "\"/home/x/.vscode-server/bin/abc/bin/code-server\"",
            "\"/opt/idea/bin/remote-dev-server.sh\", \"run\"",
            "\"/home/x/.cache/JetBrains/RemoteDev/dist/bin/idea.sh\"",
        ] {
            let text = good.replacen(command, &format!("    {run},\n    \"--socket\""), 1);
            let error = Definition::parse("code-server", &text).unwrap_err();
            assert_eq!(error.code, ErrorCode::SessionTypeForbiddenProduct, "{run}");
        }
        for product in [
            "VS Code Server",
            "Visual Studio Code Server",
            "code tunnel",
            "JetBrains Gateway",
        ] {
            let text = good.replacen(
                "product = \"code-server\"",
                &format!("product = \"{product}\""),
                1,
            );
            let error = Definition::parse("code-server", &text).unwrap_err();
            assert_eq!(
                error.code,
                ErrorCode::SessionTypeForbiddenProduct,
                "{product}"
            );
        }
    }

    /// AT-TYPE-08-2: a definition names no public gallery, wherever.
    #[test]
    fn a_public_gallery_is_refused_in_a_definition() {
        let good = BUILT_IN[0].1;
        for more in [
            "[env]\nX = \"https://marketplace.visualstudio.com/_apis/public/gallery\"",
            "[env]\nX = \"https://Open-VSX.org/vscode/gallery\"",
            "[env]\nVSCODE_GALLERY_SERVICE_URL = \"https://mirror.example.com\"",
        ] {
            let error = Definition::parse("code-server", &format!("{good}\n{more}\n"));
            assert_eq!(
                error.unwrap_err().code,
                ErrorCode::SessionTypeForbiddenGallery,
                "{more}"
            );
        }
    }

    #[test]
    fn versions_are_read_and_compared() {
        assert_eq!(
            version_in("4.150.0 abcdef with Code 1.150.0", None),
            Some("4.150.0")
        );
        assert_eq!(
            version_in("ttyd version 1.7.7-40e79c7", None),
            Some("1.7.7")
        );
        assert_eq!(version_in("tmux 3.5a", None), Some("3.5a"));
        assert_eq!(version_in("a 1.0\nb 2.0", Some("b")), Some("2.0"));
        assert_eq!(version_in("unknown", None), None);
        assert!(range_holds("4.150.x", "4.150.12") && range_holds("3.x", "3.5a"));
        for bad in ["4.15.0", "4.1500.0", "4.150", "5.150.0", "4.150.x"] {
            assert!(!range_holds("4.150.x", bad), "{bad}");
        }
    }

    #[test]
    fn a_brace_that_is_no_placeholder_is_text() {
        assert_eq!(placeholders("{\"a\": {home}} {"), ["home"]);
    }
}
