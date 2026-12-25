//! The configuration file `studio.toml` (part 06).
//!
//! [`Config::parse`] reports everything that is wrong in one run, in line
//! order. A key of a later stage is known by its name: its default is
//! accepted, because that is how the Studio acts without it, and any other
//! value is refused, so that nothing is accepted and then ignored.

mod keys;
mod reader;

use crate::catalogue::{Limits, Preset, Principal, ResourceProfile};
use crate::error::{Error, ErrorCode};
use crate::identity::SignInMethod;
use crate::launcher::BackendKind;
use crate::names;
use crate::session_type::{LATER_TYPES, is_defined};
use crate::units::{Duration, Size};
use reader::Document;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The whole configuration of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Config {
    pub server: Server,
    pub store: Store,
    pub log: Log,
    /// Never empty, and exactly one is the default.
    pub backends: Vec<Backend>,
    pub content: Content,
    pub auth: Auth,
    pub identity: Identity,
    pub agent: Agent,
    pub lifecycle: Lifecycle,
    /// The names of the session types that are on.
    pub session_types: Vec<String>,
    /// Whether code-server has its AI chat (PROD-02).
    pub code_server_ai_chat: bool,
    pub extensions: Extensions,
    pub presets: Vec<Preset>,
    pub profiles: Vec<ResourceProfile>,
    pub limits: Limits,
    pub idle: Idle,
    pub retention: Retention,
}

/// `[idle]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Idle {
    /// Without it nothing is stopped for idleness, but where a type or a
    /// preset says so.
    pub idle_timeout: Option<Duration>,
    /// Without it a generation runs for as long as it wants.
    pub max_lifetime: Option<Duration>,
    pub warning_lead: Duration,
    pub keep_alive_step: Duration,
    pub keep_alive_max_steps: u32,
    /// Of one processor.
    pub cpu_busy_percent: u32,
}

/// `[server]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Server {
    pub host: String,
    pub listen: SocketAddr,
    pub public_port: u16,
    pub tls: Option<Tls>,
    pub trusted_proxies: Vec<IpAddr>,
    pub data_dir: PathBuf,
    pub keys_dir: PathBuf,
    pub allow_insecure_cookies: bool,
}

/// A certificate chain and the file of its key.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Tls {
    pub cert: PathBuf,
    pub key_file: PathBuf,
}

/// `[store]`. This build has SQLite only.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Store {
    pub path: PathBuf,
    pub busy_timeout: Duration,
    /// Used by PostgreSQL alone; `check` says so.
    pub max_connections: u32,
}

/// `[log]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Log {
    /// `error`, `warn`, `info`, `debug` or `trace`.
    pub level: String,
    pub json: bool,
    pub request_id: bool,
}

/// One entry of `[[backends]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Backend {
    pub name: String,
    pub kind: BackendKind,
    pub default: bool,
    pub allow_users: Vec<String>,
    pub allow_groups: Vec<String>,
    /// Any of `administrator` and `user`.
    pub allow_roles: Vec<String>,
    pub start_timeout: Option<Duration>,
    /// The two canary accounts, both or none.
    pub canary_users: Option<(String, String)>,
    pub canary_evidence_max_age: Option<Duration>,
}

/// How much isolation the operator claims for session hosts (ORIG-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Level {
    Full,
    Subdomain,
    PerName,
    Path,
}

/// `[content]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Content {
    /// The content domain. `None` at [`Level::Path`] and only there.
    pub domain: Option<String>,
    pub level: Level,
    pub tls: Option<Tls>,
    /// The Public Suffix List of the host (ORIG-02).
    pub public_suffix_list: PathBuf,
    pub auto_resume: bool,
    pub websocket_ping_interval: Duration,
    pub websocket_recheck_interval: Duration,
}

/// `[auth]` with `[auth.local]`. This build has the local method only.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Auth {
    pub session_idle: Duration,
    pub session_max: Duration,
    pub token_default_life: Duration,
    pub token_max_life: Duration,
    pub max_tokens_per_user: u32,
    pub device_flow: bool,
    pub device_max_pending: u32,
    pub throttle_free_failures: u32,
    pub throttle_max_delay: Duration,
    pub throttle_address_failures: u32,
    pub min_password_length: u32,
    pub hash_slots: u32,
    /// Whether a local user name is also a host account name.
    pub login_name_is_account: bool,
}

/// `[identity]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Identity {
    pub lookup_timeout: Duration,
    pub allocated_uid_min: u32,
    pub allocated_uid_max: u32,
    pub mapping: Vec<Mapping>,
}

/// One entry of `[[identity.mapping]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Mapping {
    pub method: SignInMethod,
    pub subject: String,
    pub account: String,
}

/// `[agent]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Agent {
    pub unix_socket: PathBuf,
    pub connect_timeout: Duration,
    pub launch_token_ttl: Duration,
    pub reconnect_grace: Duration,
    pub credential_rotate_interval: Duration,
    pub credential_max_age: Duration,
    pub heartbeat_interval: Duration,
    pub heartbeat_misses: u32,
    pub activity_interval: Duration,
    pub ports_interval: Duration,
    pub max_streams: u32,
    pub max_message: Size,
    pub log_ring_bytes: Size,
}

/// `[lifecycle]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Lifecycle {
    pub pending_timeout: Duration,
    pub start_timeout: Duration,
    pub stop_grace: Duration,
    pub stop_timeout: Duration,
    pub delete_timeout: Duration,
    pub reconcile_interval: Duration,
    /// Whether a pass only reports.
    pub reconcile_dry_run: bool,
    pub adopt_wait: Duration,
    pub lost_grace: Duration,
    pub gc_grace: Duration,
    /// Whether an orphan is removed after [`Self::orphan_grace`].
    pub remove_orphans: bool,
    pub orphan_grace: Duration,
    pub capabilities_ttl: Duration,
    /// The cap of one user. `None` is no limit.
    pub max_active_per_user: Option<u32>,
    pub startup_log_bytes: Size,
    pub tombstone_retention: Duration,
    pub lease_ttl: Duration,
}

/// `[extensions]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Extensions {
    pub gallery_url: Option<String>,
    pub allow_list: Vec<AllowedExtension>,
}

/// An extension that the operator put into the mirror (STYP-03).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct AllowedExtension {
    pub id: String,
    pub version: String,
}

impl AllowedExtension {
    /// Reads `<publisher>.<name>@<version>;licence_checked=true`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (id, version) = text
            .strip_suffix(";licence_checked=true")?
            .split_once('@')?;
        let word = |t: &str| {
            !t.is_empty()
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        let (publisher, name) = id.split_once('.')?;
        let version_ok = version.starts_with(|c: char| c.is_ascii_digit())
            && version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'));
        // `1.x` is a range, and the mirror holds one exact version.
        let version_ok = version_ok && !version.split('.').any(|p| p.eq_ignore_ascii_case("x"));
        (word(publisher) && name.split('.').all(word) && version_ok).then(|| Self {
            id: id.to_owned(),
            version: version.to_owned(),
        })
    }
}

/// `[retention]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Retention {
    pub audit: Duration,
    pub audit_hold: bool,
    pub sign_in_session_tombstone: Duration,
    pub token_tombstone: Duration,
    pub deleted_user_name: Duration,
}

/// Names of the public galleries that an editor of the Studio never asks.
pub(crate) const PUBLIC_GALLERIES: [&str; 4] = [
    "open-vsx.org",
    "visualstudio.com",
    "vsassets.io",
    "visualstudio.microsoft.com",
];

const BACKEND_KINDS: [(&str, u8); 4] = [
    ("systemd", 1),
    ("container", 3),
    ("kubernetes", 4),
    ("external", 6),
];

const METHODS: [(&str, u8); 6] = [
    ("local", 1),
    ("oidc", 2),
    ("pam", 2),
    ("header", 2),
    ("saml", 6),
    ("ldap", 6),
];

impl Config {
    /// Reads a file. Every error names the file or a key and never a secret.
    pub fn load(file: &Path) -> Result<Self, Vec<Error>> {
        let text = std::fs::read_to_string(file).map_err(|e| {
            let what = format!(
                "The configuration file {} cannot be read: {}.",
                file.display(),
                e.kind()
            );
            vec![Error::new(ErrorCode::ConfigFileUnreadable, what)]
        })?;
        Self::parse(&text)
    }

    /// Reads the text of a file.
    pub fn parse(text: &str) -> Result<Self, Vec<Error>> {
        let mut d = Document::read(text).map_err(|e| vec![e])?;
        d.require("server", "server");
        let config = Self {
            server: server(&mut d),
            store: store(&mut d),
            log: Log {
                level: d.text("log.level"),
                json: d.text("log.format") == "json",
                request_id: d.flag("log.request_id"),
            },
            backends: backends(&mut d),
            content: content(&mut d),
            auth: auth(&mut d),
            identity: identity(&mut d),
            agent: agent(&mut d),
            lifecycle: lifecycle(&mut d),
            session_types: session_types(&mut d, "session_types.enabled"),
            code_server_ai_chat: d.flag("session_types.code_server_ai_chat"),
            extensions: extensions(&mut d),
            profiles: profiles(&mut d),
            presets: presets(&mut d),
            limits: limits(&d),
            idle: Idle {
                idle_timeout: d.opt_span("idle.idle_timeout"),
                max_lifetime: d.opt_span("idle.max_lifetime"),
                warning_lead: d.span("idle.warning_lead"),
                keep_alive_step: d.span("idle.keep_alive_step"),
                keep_alive_max_steps: d.number("idle.keep_alive_max_steps"),
                cpu_busy_percent: d.number("idle.cpu_busy_percent"),
            },
            retention: Retention {
                audit: d.span("retention.audit"),
                audit_hold: d.flag("retention.audit_hold"),
                sign_in_session_tombstone: d.span("retention.sign_in_session_tombstone"),
                token_tombstone: d.span("retention.token_tombstone"),
                deleted_user_name: d.span("retention.deleted_user_name"),
            },
        };
        let problems = d.finish();
        if problems.is_empty() {
            Ok(config)
        } else {
            Err(problems)
        }
    }

    /// The backend that a start takes when it names none.
    #[must_use]
    pub fn default_backend(&self) -> &Backend {
        self.backends
            .iter()
            .find(|b| b.default)
            .unwrap_or(&self.backends[0])
    }

    /// The origin of the Studio host, as a browser writes it.
    #[must_use]
    pub fn studio_origin(&self) -> String {
        self.origin(&self.server.host)
    }

    /// The origin of any host of this installation.
    #[must_use]
    pub fn origin(&self, host: &str) -> String {
        match self.server.public_port {
            443 => format!("https://{host}"),
            port => format!("https://{host}:{port}"),
        }
    }

    /// The secret files that the configuration names, each with its key.
    #[must_use]
    pub fn secret_files(&self) -> Vec<(&'static str, &Path)> {
        let server = self
            .server
            .tls
            .iter()
            .map(|t| ("server.tls_key_file", t.key_file.as_path()));
        let content = self
            .content
            .tls
            .iter()
            .map(|t| ("content.tls_key_file", t.key_file.as_path()));
        server.chain(content).collect()
    }

    /// The settings that weaken a protection, for the warnings of `serve` and
    /// `check` (CFG-06).
    #[must_use]
    pub fn warnings(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.content.level == Level::Path {
            out.push("content.allow_insecure_same_origin is true: session content is served same-origin on the Studio host with no origin isolation, for development only");
        }
        if self.server.allow_insecure_cookies {
            out.push("server.allow_insecure_cookies is true: cookies are set over plain HTTP, for development only");
        }
        out
    }
}

/// Checks a secret file (CFG-03): a regular file of root or of the Studio
/// user that nobody else can read. A link is followed.
pub fn check_secret_file(key: &str, file: &Path, studio_uid: u32) -> crate::Result<()> {
    let refuse = |code, what: &str| {
        Err(Error::new(code, format!("The file of {key} {what}.")).with("key", key))
    };
    match std::fs::metadata(file) {
        Err(_) => refuse(
            ErrorCode::ConfigSecretFileMissing,
            "is missing or cannot be read",
        ),
        Ok(m) if !m.is_file() => {
            refuse(ErrorCode::ConfigSecretFileMissing, "is not a regular file")
        }
        Ok(m) if m.uid() != 0 && m.uid() != studio_uid => refuse(
            ErrorCode::ConfigSecretFileMode,
            "belongs to another account",
        ),
        Ok(m) if m.mode() & 0o077 != 0 => refuse(
            ErrorCode::ConfigSecretFileMode,
            "can be read by its group or by others; set its mode to 0600",
        ),
        Ok(_) if std::fs::File::open(file).is_err() => refuse(
            ErrorCode::ConfigSecretFileMissing,
            "is missing or cannot be read",
        ),
        Ok(_) => Ok(()),
    }
}

fn tls(d: &mut Document<'_>, section: &str) -> Option<Tls> {
    let (cert, key) = (
        format!("{section}.tls_cert"),
        format!("{section}.tls_key_file"),
    );
    match (d.is_set(&cert), d.is_set(&key)) {
        (true, false) => d.wrong(&cert, &format!("needs {key} beside it")),
        (false, true) => d.wrong(&key, &format!("needs {cert} beside it")),
        _ => {}
    }
    Some(Tls {
        cert: d.opt_path(&cert)?,
        key_file: d.opt_path(&key)?,
    })
}

fn server(d: &mut Document<'_>) -> Server {
    let any = SocketAddr::from(([0, 0, 0, 0], names::DEFAULT_PORT));
    Server {
        host: d.text("server.host"),
        listen: d.parsed("server.listen").unwrap_or(any),
        public_port: u16::try_from(d.number("server.public_port")).unwrap_or(names::DEFAULT_PORT),
        tls: tls(d, "server"),
        trusted_proxies: d
            .texts("server.trusted_proxies")
            .iter()
            .filter_map(|t| t.parse().ok())
            .collect(),
        data_dir: d.path("server.data_dir"),
        keys_dir: d.path("server.keys_dir"),
        allow_insecure_cookies: d.flag("server.allow_insecure_cookies"),
    }
}

fn store(d: &mut Document<'_>) -> Store {
    match d.text("store.kind").as_str() {
        "postgres" => d.later("store.kind", 4),
        "sqlite" | "" => {}
        _ => d.wrong("store.kind", "has to be one of \"sqlite\", \"postgres\""),
    }
    Store {
        path: d.path("store.path"),
        busy_timeout: d.span("store.busy_timeout"),
        max_connections: d.number("store.max_connections"),
    }
}

fn backends(d: &mut Document<'_>) -> Vec<Backend> {
    let count = d.count("backends");
    if count == 0 {
        return vec![Backend {
            name: "host".into(),
            kind: BackendKind::Systemd,
            default: true,
            allow_users: vec![],
            allow_groups: vec![],
            allow_roles: vec![],
            start_timeout: None,
            canary_users: None,
            canary_evidence_max_age: None,
        }];
    }
    let mut seen = HashSet::new();
    let mut out: Vec<Backend> = Vec::new();
    for n in 1..=count {
        let entry = format!("backends[{n}]");
        let at = |key: &str| format!("{entry}.{key}");
        d.require("backends[]", &entry);
        let name = d.text(&at("name"));
        if d.is_set(&at("name")) {
            if !names::is_entry_name(&name) {
                d.refuse(
                    ErrorCode::ConfigBackendName,
                    &at("name"),
                    "has to be 1 to 63 letters, digits and hyphens",
                );
            } else if !seen.insert(name.clone()) {
                d.refuse(
                    ErrorCode::ConfigBackendName,
                    &at("name"),
                    "is the name of another backend too",
                );
            }
        }
        let kind = d.text(&at("kind"));
        match BACKEND_KINDS.iter().find(|(word, _)| *word == kind) {
            Some((_, 1)) => {
                for path in d.later_keys_of("backends[]", &entry) {
                    d.unknown_on_kind(&path, &kind);
                }
            }
            Some((_, stage)) => d.later(&at("kind"), *stage),
            None if kind.is_empty() => {}
            None => d.wrong(
                &at("kind"),
                "has to be one of \"systemd\", \"container\", \"kubernetes\", \"external\"",
            ),
        }
        let allow_roles = d.texts(&at("allow_roles"));
        if allow_roles
            .iter()
            .any(|r| r != "administrator" && r != "user")
        {
            d.wrong(
                &at("allow_roles"),
                "takes \"administrator\" and \"user\" only",
            );
        }
        let (a, b) = (
            d.opt_text(&at("canary_user_a")),
            d.opt_text(&at("canary_user_b")),
        );
        let canary_users = match (a, b) {
            (Some(a), Some(b)) if a == b => {
                d.wrong(
                    &at("canary_user_b"),
                    "has to name another account than canary_user_a",
                );
                None
            }
            (Some(a), Some(b)) => Some((a, b)),
            (Some(_), None) => {
                d.wrong(&at("canary_user_a"), "needs canary_user_b beside it");
                None
            }
            (None, Some(_)) => {
                d.wrong(&at("canary_user_b"), "needs canary_user_a beside it");
                None
            }
            (None, None) => None,
        };
        out.push(Backend {
            name,
            kind: BackendKind::Systemd,
            default: d.flag(&at("default")),
            allow_users: d.texts(&at("allow_users")),
            allow_groups: d.texts(&at("allow_groups")),
            allow_roles,
            start_timeout: d.opt_span(&at("start_timeout")),
            canary_users,
            canary_evidence_max_age: d.opt_span(&at("canary_evidence_max_age")),
        });
    }
    if out.iter().filter(|b| b.default).count() != 1 {
        d.refuse(
            ErrorCode::ConfigDefaultBackend,
            "backends",
            "needs exactly one entry with default = true",
        );
    }
    out
}

fn content(d: &mut Document<'_>) -> Content {
    let level = match d.text("content.level").as_str() {
        "subdomain" => Level::Subdomain,
        "per-name" => Level::PerName,
        "path" => Level::Path,
        _ => Level::Full,
    };
    let flag = d.flag("content.allow_insecure_same_origin");
    let (cert, key) = ("content.tls_cert", "content.tls_key_file");
    if level == Level::Path {
        if !flag {
            d.refuse(
                ErrorCode::ConfigUnsafeNeedsFlag,
                "content.level",
                "\"path\" needs content.allow_insecure_same_origin = true",
            );
        }
        for path in ["content.domain", cert, key] {
            if d.is_set(path) {
                d.wrong(
                    path,
                    "has no meaning at content.level = \"path\"; remove it",
                );
            }
        }
    } else {
        if flag {
            d.wrong(
                "content.allow_insecure_same_origin",
                "is for content.level = \"path\" only",
            );
        }
        if !d.is_set("content.domain") {
            d.refuse(ErrorCode::ConfigMissingKey, "content.domain", "is missing");
        } else if d
            .opt_text("content.domain")
            .is_some_and(|c| c == d.text("server.host"))
        {
            d.wrong("content.domain", "has to differ from server.host");
        }
    }
    let tls = if level == Level::PerName {
        for path in [cert, key] {
            if d.is_set(path) {
                d.wrong(path, "has no meaning at content.level = \"per-name\"; the reverse proxy holds the certificates");
            }
        }
        None
    } else if level == Level::Path {
        None
    } else {
        tls(d, "content")
    };
    Content {
        domain: d.opt_text("content.domain"),
        level,
        tls,
        public_suffix_list: d.path("content.public_suffix_list"),
        auto_resume: d.flag("content.auto_resume"),
        websocket_ping_interval: d.span("content.websocket_ping_interval"),
        websocket_recheck_interval: d.span("content.websocket_recheck_interval"),
    }
}

/// Judges a word that a later stage may know.
fn staged(d: &mut Document<'_>, path: &str, word: &str, known: &[(&str, u8)]) {
    match known.iter().find(|(name, _)| *name == word) {
        Some((_, 1)) => {}
        Some((_, stage)) => d.later(path, *stage),
        None => {
            let all: Vec<_> = known
                .iter()
                .map(|(name, _)| format!("\"{name}\""))
                .collect();
            d.wrong(path, &format!("takes {}", all.join(", ")));
        }
    }
}

fn auth(d: &mut Document<'_>) -> Auth {
    let methods = d.texts("auth.methods");
    for method in &methods {
        staged(d, "auth.methods", method, &METHODS);
    }
    let unique: HashSet<_> = methods.iter().collect();
    if methods.is_empty() || unique.len() != methods.len() {
        d.wrong("auth.methods", "names at least one method, and each once");
    }
    let auth = Auth {
        session_idle: d.span("auth.session_idle"),
        session_max: d.span("auth.session_max"),
        token_default_life: d.span("auth.token_default_life"),
        token_max_life: d.span("auth.token_max_life"),
        max_tokens_per_user: d.number("auth.max_tokens_per_user"),
        device_flow: d.flag("auth.device_flow"),
        device_max_pending: d.number("auth.device_max_pending"),
        throttle_free_failures: d.number("auth.throttle_free_failures"),
        throttle_max_delay: d.span("auth.throttle_max_delay"),
        throttle_address_failures: d.number("auth.throttle_address_failures"),
        min_password_length: d.number("auth.local.min_password_length"),
        hash_slots: d.number("auth.local.hash_slots"),
        login_name_is_account: d.text("auth.local.posix_name_from") == "login_name",
    };
    if auth.session_idle.millis() > auth.session_max.millis() {
        d.wrong("auth.session_idle", "is above auth.session_max");
    }
    if auth.token_default_life.millis() > auth.token_max_life.millis() {
        d.wrong("auth.token_default_life", "is above auth.token_max_life");
    }
    auth
}

/// The uids that subordinate ranges and directory providers give out, where
/// no allocated uid may stand (SIGN-14).
const RESERVED_UIDS: (u32, u32) = (100_000, 2_000_199_999);

fn identity(d: &mut Document<'_>) -> Identity {
    let mut mapping = Vec::new();
    let mut seen = HashSet::new();
    for n in 1..=d.count("identity.mapping") {
        let entry = format!("identity.mapping[{n}]");
        d.require("identity.mapping[]", &entry);
        let method = format!("{entry}.method");
        let word = d.text(&method);
        if word == "pam" {
            d.wrong(
                &method,
                "cannot be \"pam\": a host account has its own name through PAM",
            );
        } else if !word.is_empty() {
            staged(d, &method, &word, &METHODS);
        }
        let (subject, account) = (
            d.text(&format!("{entry}.subject")),
            d.text(&format!("{entry}.account")),
        );
        if !account.is_empty() && !names::is_account_name(&account) {
            d.wrong(&format!("{entry}.account"), "is not the name of an account");
        }
        if !subject.is_empty() && !seen.insert((word, subject.clone())) {
            // Which of the two is meant is not for the Studio to choose.
            d.refuse(
                ErrorCode::IdentityMappingConflict,
                &format!("{entry}.subject"),
                "is mapped twice",
            );
        }
        mapping.push(Mapping {
            method: SignInMethod::Local,
            subject,
            account,
        });
    }
    let identity = Identity {
        lookup_timeout: d.span("identity.lookup_timeout"),
        allocated_uid_min: d.number("identity.allocated_uid_min"),
        allocated_uid_max: d.number("identity.allocated_uid_max"),
        mapping,
    };
    if identity.allocated_uid_min >= identity.allocated_uid_max {
        d.wrong(
            "identity.allocated_uid_min",
            "has to be below identity.allocated_uid_max",
        );
    } else if identity.allocated_uid_min <= RESERVED_UIDS.1
        && identity.allocated_uid_max >= RESERVED_UIDS.0
    {
        d.wrong(
            "identity.allocated_uid_min",
            &format!(
                "begins a range that overlaps the reserved uids {} to {}",
                RESERVED_UIDS.0, RESERVED_UIDS.1
            ),
        );
    }
    identity
}

fn agent(d: &mut Document<'_>) -> Agent {
    let agent = Agent {
        unix_socket: d.path("agent.unix_socket"),
        connect_timeout: d.span("agent.connect_timeout"),
        launch_token_ttl: d.span("agent.launch_token_ttl"),
        reconnect_grace: d.span("agent.reconnect_grace"),
        credential_rotate_interval: d.span("agent.credential_rotate_interval"),
        credential_max_age: d.span("agent.credential_max_age"),
        heartbeat_interval: d.span("agent.heartbeat_interval"),
        heartbeat_misses: d.number("agent.heartbeat_misses"),
        activity_interval: d.span("agent.activity_interval"),
        ports_interval: d.span("agent.ports_interval"),
        max_streams: d.number("agent.max_streams"),
        max_message: d.size("agent.max_message"),
        log_ring_bytes: d.size("agent.log_ring_bytes"),
    };
    if agent.credential_rotate_interval.millis() >= agent.credential_max_age.millis() {
        d.wrong(
            "agent.credential_rotate_interval",
            "has to be below agent.credential_max_age",
        );
    }
    agent
}

fn lifecycle(d: &mut Document<'_>) -> Lifecycle {
    let max_active = d.number("lifecycle.max_active_per_user");
    let lifecycle = Lifecycle {
        pending_timeout: d.span("lifecycle.pending_timeout"),
        start_timeout: d.span("lifecycle.start_timeout"),
        stop_grace: d.span("lifecycle.stop_grace"),
        stop_timeout: d.span("lifecycle.stop_timeout"),
        delete_timeout: d.span("lifecycle.delete_timeout"),
        reconcile_interval: d.span("lifecycle.reconcile_interval"),
        reconcile_dry_run: d.text("lifecycle.reconcile_mode") == "dry_run",
        adopt_wait: d.span("lifecycle.adopt_wait"),
        lost_grace: d.span("lifecycle.lost_grace"),
        gc_grace: d.span("lifecycle.gc_grace"),
        remove_orphans: d.text("lifecycle.orphan_action") == "remove",
        orphan_grace: d.span("lifecycle.orphan_grace"),
        capabilities_ttl: d.span("lifecycle.capabilities_ttl"),
        max_active_per_user: (max_active > 0).then_some(max_active),
        startup_log_bytes: d.size("lifecycle.startup_log_bytes"),
        tombstone_retention: d.span("lifecycle.tombstone_retention"),
        lease_ttl: d.span("lifecycle.lease_ttl"),
    };
    // Every backend of this build is of the kind systemd.
    if lifecycle.stop_grace.millis() > 30_000 {
        d.wrong(
            "lifecycle.stop_grace",
            "is at most \"30s\" with a backend of the kind systemd",
        );
    }
    for (path, limit) in [
        ("lifecycle.stop_timeout", lifecycle.stop_timeout),
        ("lifecycle.delete_timeout", lifecycle.delete_timeout),
    ] {
        if limit.millis() <= lifecycle.stop_grace.millis() {
            d.wrong(path, "has to be above lifecycle.stop_grace");
        }
    }
    if lifecycle.remove_orphans && lifecycle.orphan_grace.millis() < 300_000 {
        d.wrong(
            "lifecycle.orphan_grace",
            "is at least \"5m\" while lifecycle.orphan_action is \"remove\"",
        );
    }
    lifecycle
}

/// The session types of a list.
fn session_types(d: &mut Document<'_>, path: &str) -> Vec<String> {
    let names = d.texts(path);
    for name in &names {
        if LATER_TYPES.contains(&name.as_str()) {
            d.later(path, 2);
        } else if !is_defined(name) {
            d.wrong(path, &format!("names \"{name}\", which is no session type"));
        }
    }
    if names.iter().collect::<HashSet<_>>().len() != names.len() {
        d.wrong(path, "names a session type twice");
    }
    names
}

fn extensions(d: &mut Document<'_>) -> Extensions {
    let gallery_url = d.opt_text("extensions.gallery_url");
    if let Some(url) = &gallery_url {
        let rest = url.split_once("://").map_or("", |(_, rest)| rest);
        let host = rest
            .split(['/', ':', '?', '#'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        let public = PUBLIC_GALLERIES
            .iter()
            .any(|g| host == *g || host.strip_suffix(g).is_some_and(|rest| rest.ends_with('.')));
        if public {
            d.refuse(
                ErrorCode::SessionTypeForbiddenGallery,
                "extensions.gallery_url",
                "names a public gallery; name a mirror that you run",
            );
        }
    }
    let entries = d.texts("extensions.allow_list");
    let mut allow_list: Vec<AllowedExtension> = Vec::new();
    for entry in &entries {
        let path = "extensions.allow_list";
        match AllowedExtension::parse(entry) {
            None => d.wrong(
                path,
                &format!(
                    "has the entry \"{entry}\"; the form is \"publisher.name@1.2.3;licence_checked=true\""
                ),
            ),
            Some(e) if allow_list.iter().any(|a| a.id.eq_ignore_ascii_case(&e.id)) => {
                d.wrong(path, &format!("names the extension {} twice", e.id));
            }
            Some(e) => allow_list.push(e),
        }
    }
    Extensions {
        gallery_url,
        allow_list,
    }
}

fn limits(d: &Document<'_>) -> Limits {
    Limits {
        max_cpu: d.opt_cpu("limits.max_cpu"),
        max_memory: d.opt_size("limits.max_memory"),
        max_processes: d.opt_number("limits.max_processes"),
    }
}

/// Checks the name of an entry and that no other has it.
fn entry_name(d: &mut Document<'_>, path: &str, seen: &mut HashSet<String>) -> String {
    let name = d.text(path);
    if d.is_set(path) {
        if !names::is_entry_name(&name) {
            d.wrong(path, "has to be 1 to 63 letters, digits and hyphens");
        } else if !seen.insert(name.clone()) {
            d.wrong(path, "is the name of another entry too");
        }
    }
    name
}

fn profiles(d: &mut Document<'_>) -> Vec<ResourceProfile> {
    let limits = limits(d);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for n in 1..=d.count("profiles") {
        let entry = format!("profiles[{n}]");
        d.require("profiles[]", &entry);
        let profile = ResourceProfile {
            name: entry_name(d, &format!("{entry}.name"), &mut seen),
            cpu: d.opt_cpu(&format!("{entry}.cpu")),
            memory: d.opt_size(&format!("{entry}.memory")),
            processes: d.opt_number(&format!("{entry}.processes")),
        };
        for name in limits.exceeded(&profile) {
            d.wrong(
                &format!("{entry}.{name}"),
                &format!("has to be set and at most limits.max_{name}"),
            );
        }
        out.push(profile);
    }
    out
}

fn presets(d: &mut Document<'_>) -> Vec<Preset> {
    let known: HashSet<String> = (1..=d.count("profiles"))
        .map(|n| d.text(&format!("profiles[{n}].name")))
        .collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for n in 1..=d.count("presets") {
        let entry = format!("presets[{n}]");
        let at = |key: &str| format!("{entry}.{key}");
        d.require("presets[]", &entry);
        let name = entry_name(d, &at("name"), &mut seen);
        let types = session_types(d, &at("session_types"));
        let resource_profiles = d.texts(&at("resource_profiles"));
        for (key, list) in [
            ("session_types", &types),
            ("resource_profiles", &resource_profiles),
        ] {
            if d.is_set(&at(key)) && list.is_empty() {
                d.wrong(&at(key), "cannot be empty");
            }
        }
        if let Some(missing) = resource_profiles.iter().find(|p| !known.contains(*p)) {
            d.wrong(
                &at("resource_profiles"),
                &format!("names \"{missing}\", which is no entry of [[profiles]]"),
            );
        }
        let texts = d.texts(&at("principals"));
        let principals: Vec<_> = texts.iter().filter_map(|t| Principal::parse(t)).collect();
        if principals.len() != texts.len() {
            d.wrong(
                &at("principals"),
                "takes \"user:NAME\", \"group:NAME\", \"role:administrator\" and \"role:user\"",
            );
        }
        let default_session_type = d.opt_text(&at("default_session_type"));
        let default_resource_profile = d.opt_text(&at("default_resource_profile"));
        for (key, value, list) in [
            ("default_session_type", &default_session_type, &types),
            (
                "default_resource_profile",
                &default_resource_profile,
                &resource_profiles,
            ),
        ] {
            if value.as_ref().is_some_and(|v| !list.contains(v)) {
                d.wrong(&at(key), "is not offered by the preset");
            }
        }
        out.push(Preset {
            title: d.opt_text(&at("title")).unwrap_or_else(|| name.clone()),
            name,
            base: d.text(&at("base")),
            session_types: types,
            resource_profiles,
            principals,
            default_session_type,
            default_resource_profile,
            idle_timeout: d.opt_span(&at("idle_timeout")),
            max_lifetime: d.opt_span(&at("max_lifetime")),
        });
    }
    out
}

#[cfg(test)]
mod tests;
