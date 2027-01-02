//! The configuration file `studio.toml` (part 06).
//!
//! [`Config::parse`] reports everything that is wrong in one run, in line
//! order. A key of a later stage is known by its name: its default is
//! accepted, because that is how the Studio acts without it, and any other
//! value is refused, so that nothing is accepted and then ignored.

mod extend;
mod keys;
mod kubernetes;
mod ldap;
mod reader;
mod sign_in;

use crate::catalogue::{Limits, Preset, Principal, ResourceProfile};
use crate::endpoint::{AgentUrl, read_trust_anchor};
use crate::error::{Error, ErrorCode};
use crate::hooks::Hooks;
use crate::kubernetes::identity::IdentityMode;
use crate::launcher::{BackendKind, ContainerMode};
use crate::names;
use crate::policy::Policy;
use crate::session_type::{is_defined, is_type_name};
use crate::sharing::{Ceiling, Sharing};
use crate::units::{Duration, Size};
pub use kubernetes::{Homes, Kubernetes};
pub use ldap::{Ldap, LdapMode, LdapSearch, MAX_LDAP_SUBJECT, Protection, USERNAME};
use reader::Document;
pub use sign_in::{Auth, External, Mapping, NameFrom, Oidc, OidcMode, ProxyHeader};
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
    pub telemetry: Telemetry,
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
    /// Where the operator defines session types.
    pub definitions_dir: PathBuf,
    /// Whether the script beside a definition is run.
    pub scripts_enabled: bool,
    pub extensions: Extensions,
    pub presets: Vec<Preset>,
    pub profiles: Vec<ResourceProfile>,
    pub limits: Limits,
    pub idle: Idle,
    pub sharing: Sharing,
    pub ssh: Ssh,
    pub retention: Retention,
    /// `[policy]`. `None` decides nothing.
    pub policy: Option<Policy>,
    pub hooks: Hooks,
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

/// `[ssh]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Ssh {
    pub enabled: bool,
    pub agent_forwarding: bool,
    pub allow_direct_tcpip: bool,
    pub max_connections_per_session: u32,
    pub max_channels_per_connection: u32,
    pub auth_timeout: Duration,
    /// Without it a connection may be silent for as long as it wants.
    pub idle_timeout: Option<Duration>,
}

/// `[server]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Server {
    pub host: String,
    pub listen: SocketAddr,
    /// Where a probe asks whether the server lives and is ready.
    pub health_listen: SocketAddr,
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

/// `[store]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Store {
    pub path: PathBuf,
    /// The file with the address of the database, and none for SQLite.
    pub url_file: Option<PathBuf>,
    pub busy_timeout: Duration,
    /// Used by Postgres alone.
    pub max_connections: u32,
    /// The keys that are set and that this kind of store does not use.
    pub unused: Vec<&'static str>,
}

impl Store {
    /// The word of `store.kind`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self.url_file {
            Some(_) => "postgres",
            None => "sqlite",
        }
    }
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

/// `[telemetry]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Telemetry {
    /// The collector. Without it nothing is exported.
    pub otlp_endpoint: Option<String>,
    pub protocol: OtlpProtocol,
}

/// The wire form of `telemetry.protocol`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum OtlpProtocol {
    Grpc,
    Http,
}

impl OtlpProtocol {
    /// The word of the key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grpc => "grpc",
            Self::Http => "http",
        }
    }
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
    /// Where the ids of its sessions come from.
    pub identity_mode: IdentityMode,
    /// The program of a backend of the kind `external`.
    pub external: Option<Program>,
    /// The keys of a backend of the kind `kubernetes`.
    pub kubernetes: Option<Kubernetes>,
}

/// The program of an external backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// Its absolute path.
    pub executable: PathBuf,
    /// Its arguments, as they were written.
    pub args: Vec<String>,
    /// Whether its agents dial `agent.url` and not the socket.
    pub agent_by_url: bool,
}

impl Backend {
    /// How its containers run, where it has them. The other mode is refused
    /// when the file is read.
    #[must_use]
    pub fn container_mode(&self) -> Option<ContainerMode> {
        (self.kind == BackendKind::Container).then_some(ContainerMode::Rootless)
    }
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

/// `[identity]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Identity {
    pub lookup_timeout: Duration,
    pub allocated_uid_min: u32,
    pub allocated_uid_max: u32,
    pub mapping: Vec<Mapping>,
}

/// Where an agent dials that does not run on this host, and what it trusts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// `agent.url`.
    pub url: AgentUrl,
    /// `agent.trust_anchor`.
    pub trust_anchor_file: PathBuf,
    /// The certificates of that file. [`Config::load`] reads them, and
    /// [`Config::parse`] opens no file and leaves this empty.
    pub trust_anchor: String,
}

/// `[agent]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Agent {
    pub unix_socket: PathBuf,
    /// Set wherever a backend needs it.
    pub endpoint: Option<Endpoint>,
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

/// Where a pod finds the name of its own namespace.
const OWN_NAMESPACE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/namespace";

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
        let mut config = Self::parse(&text)?;
        if let Some(endpoint) = &mut config.agent.endpoint {
            endpoint.trust_anchor =
                read_trust_anchor(&endpoint.trust_anchor_file).map_err(|e| vec![e])?;
        }
        if let Ok(own) = std::fs::read_to_string(OWN_NAMESPACE) {
            config
                .check_own_namespace(own.trim())
                .map_err(|e| vec![e])?;
        }
        Ok(config)
    }

    /// Refuses a backend whose sessions would stand in the namespace of the
    /// Studio itself (KINS-01). A backend with a kubeconfig may mean another
    /// cluster, and is judged as if it did not.
    pub fn check_own_namespace(&self, own: &str) -> crate::Result<()> {
        for (n, backend) in (1..).zip(&self.backends) {
            let kube = backend.kubernetes.as_ref();
            if kube.is_some_and(|k| k.session_namespace == own) {
                let key = format!("backends[{n}].session_namespace");
                let what = format!(
                    "{key} is the namespace of the Studio itself; sessions need one of their own"
                );
                return Err(Error::new(ErrorCode::ConfigBadValue, what).with("key", key));
            }
        }
        Ok(())
    }

    /// Where the agents of a backend dial, and the certificates that they
    /// trust there, which are none for the socket.
    #[must_use]
    pub fn agent_address(&self, backend: &Backend) -> (String, String) {
        let by_url = backend.kubernetes.is_some()
            || backend.external.as_ref().is_some_and(|p| p.agent_by_url);
        match self.agent.endpoint.as_ref().filter(|_| by_url) {
            Some(there) => (there.url.as_str().to_owned(), there.trust_anchor.clone()),
            None => (self.agent.unix_socket.display().to_string(), String::new()),
        }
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
            telemetry: Telemetry {
                otlp_endpoint: d.opt_text("telemetry.otlp_endpoint"),
                protocol: match d.text("telemetry.protocol").as_str() {
                    "http" => OtlpProtocol::Http,
                    _ => OtlpProtocol::Grpc,
                },
            },
            backends: backends(&mut d),
            content: content(&mut d),
            auth: sign_in::auth(&mut d),
            identity: identity(&mut d),
            agent: agent(&mut d),
            lifecycle: lifecycle(&mut d),
            session_types: session_types(&mut d, "session_types.enabled"),
            code_server_ai_chat: d.flag("session_types.code_server_ai_chat"),
            definitions_dir: d.path(DEFINITIONS_DIR),
            scripts_enabled: d.flag("session_types.scripts_enabled"),
            policy: extend::policy(&mut d),
            hooks: extend::hooks(&mut d),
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
            sharing: sharing(&mut d),
            ssh: Ssh {
                enabled: d.flag("ssh.enabled"),
                agent_forwarding: d.flag("ssh.agent_forwarding"),
                allow_direct_tcpip: d.flag("ssh.allow_direct_tcpip"),
                max_connections_per_session: d.number("ssh.max_connections_per_session"),
                max_channels_per_connection: d.number("ssh.max_channels_per_connection"),
                auth_timeout: d.span("ssh.auth_timeout"),
                idle_timeout: d.opt_span("ssh.idle_timeout"),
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
        let auth = self.auth.oidc.iter().map(|o| {
            (
                "auth.oidc.client_secret_file",
                o.client_secret_file.as_path(),
            )
        });
        let header = self.auth.header.iter().map(|h| {
            (
                "auth.header.proxy_secret_file",
                h.proxy_secret_file.as_path(),
            )
        });
        let ldap = self.auth.ldap.iter().filter_map(|l| match &l.mode {
            LdapMode::Search {
                bind_password_file, ..
            } => Some(("auth.ldap.bind_password_file", bind_password_file.as_path())),
            LdapMode::Template { .. } => None,
        });
        let store = self
            .store
            .url_file
            .iter()
            .map(|file| ("store.url_file", file.as_path()));
        let kube = self.backends.iter().filter_map(|b| {
            let file = b.kubernetes.as_ref()?.kubeconfig_file.as_deref()?;
            Some(("backends[].kubeconfig_file", file))
        });
        server
            .chain(kube)
            .chain(store)
            .chain(content)
            .chain(auth)
            .chain(header)
            .chain(ldap)
            .collect()
    }

    /// Whether a session can be reached over SSH: the operator allows it, and
    /// session content has origins of its own (SSH-02, checks 1 and 2).
    #[must_use]
    pub fn offers_ssh(&self) -> bool {
        self.ssh.enabled && self.content.level != Level::Path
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
        let kube = || self.backends.iter().filter_map(|b| b.kubernetes.as_ref());
        if kube().any(|k| k.skip_tls_verify) {
            out.push("backends[].allow_insecure_skip_tls_verify is true: the certificate of the Kubernetes API is not checked, for development only");
        }
        if kube().any(|k| k.unverified_network_policy) {
            out.push("backends[].allow_insecure_unverified_network_policy is true: sessions start in a cluster that was not shown to keep them apart");
        }
        if kube().any(Kubernetes::may_reach_the_cluster) {
            out.push("backends[].egress_destinations has a default route and backends[].cluster_cidrs is empty: where pods, services, nodes or the API have public addresses, sessions reach them");
        }
        if self.auth.ldap.as_ref().is_some_and(|l| l.allow_insecure) {
            out.push("auth.ldap.allow_insecure_ldap is true: passwords may cross the network to the directory as clear text, for development only");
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
    let listen = d.parsed("server.listen").unwrap_or(any);
    let probes = SocketAddr::from(([127, 0, 0, 1], names::DEFAULT_HEALTH_PORT));
    let health_listen = d.parsed("server.health_listen").unwrap_or(probes);
    // With port 0 the kernel gives each its own.
    if listen.port() == health_listen.port() && listen.port() != 0 {
        d.refuse(
            ErrorCode::ConfigBadValue,
            "server.health_listen",
            "needs another port than server.listen",
        );
    }
    Server {
        host: d.text("server.host"),
        listen,
        health_listen,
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
    let postgres = d.text("store.kind") == "postgres";
    if postgres && !d.is_set("store.url_file") {
        d.refuse(
            ErrorCode::ConfigMissingKey,
            "store.url_file",
            "is missing: with store.kind = \"postgres\" it names the file with the address of the database",
        );
    }
    let others: &[_] = if postgres {
        &["store.path", "store.busy_timeout"]
    } else {
        &["store.url_file", "store.max_connections"]
    };
    Store {
        path: d.path("store.path"),
        url_file: postgres.then(|| d.path("store.url_file")),
        busy_timeout: d.span("store.busy_timeout"),
        max_connections: d.number("store.max_connections"),
        unused: others.iter().copied().filter(|key| d.is_set(key)).collect(),
    }
}

/// The keys of a backend that only the kind `external` has, and those that it
/// has not: its program has accounts of its own for its attempts.
const EXTERNAL: [&str; 3] = ["executable", "agent_carrier", "external_args"];
/// Every key of a backend that came with it is for the kind `kubernetes`, and
/// `identity_mode` for `external` too.
const KUBERNETES_STAGE: u8 = 4;
const CANARY: [&str; 3] = ["canary_user_a", "canary_user_b", "canary_evidence_max_age"];

/// Whether its sessions run on this host, as accounts of it.
const fn is_of_host(kind: BackendKind) -> bool {
    matches!(kind, BackendKind::Systemd | BackendKind::Container)
}

/// Reports every key of an entry that belongs to another kind of backend.
fn foreign_keys(d: &mut Document<'_>, entry: &str, kind: BackendKind) {
    const CONTAINER: [&str; 2] = ["runtime", "container_mode"];
    let mut foreign: Vec<&str> = Vec::new();
    for (keys, is_own) in [
        (&EXTERNAL[..], kind == BackendKind::External),
        (&CANARY, is_of_host(kind)),
        (&CONTAINER, kind == BackendKind::Container),
    ] {
        foreign.extend(keys.iter().filter(|_| !is_own));
    }
    let mut paths: Vec<_> = foreign.iter().map(|key| format!("{entry}.{key}")).collect();
    paths.retain(|path| d.is_set(path));
    if kind != BackendKind::Kubernetes {
        paths.extend(d.keys_of_stage("backends[]", entry, KUBERNETES_STAGE));
    }
    if kind == BackendKind::External {
        paths.retain(|path| !path.ends_with(".identity_mode"));
    }
    for path in paths {
        d.unknown_on_kind(&path, kind.as_str());
    }
}

/// The backend of a file that names none.
const ONLY_BACKEND: &str = "host";

fn backends(d: &mut Document<'_>) -> Vec<Backend> {
    let count = d.count("backends");
    if count == 0 {
        return vec![Backend {
            name: ONLY_BACKEND.into(),
            kind: BackendKind::Systemd,
            default: true,
            allow_users: vec![],
            allow_groups: vec![],
            allow_roles: vec![],
            start_timeout: None,
            canary_users: None,
            canary_evidence_max_age: None,
            identity_mode: IdentityMode::Directory,
            external: None,
            kubernetes: None,
        }];
    }
    let mut seen = HashSet::new();
    let mut out: Vec<Backend> = Vec::new();
    let mut needs_url = false;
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
        let known = BackendKind::from_word(&kind);
        match known {
            Some(known) => foreign_keys(d, &entry, known),
            None if kind.is_empty() => {}
            None => d.wrong(
                &at("kind"),
                "has to be one of \"systemd\", \"container\", \"kubernetes\", \"external\"",
            ),
        }
        // Without a known kind the file is refused, whatever stands here.
        let known = known.unwrap_or(BackendKind::Systemd);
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
        let canary = |key| d.opt_text(&at(key)).filter(|_| is_of_host(known));
        let canary_users = match (canary("canary_user_a"), canary("canary_user_b")) {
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
        let external = (known == BackendKind::External).then(|| {
            if !d.is_set(&at("executable")) {
                d.refuse(ErrorCode::ConfigMissingKey, &at("executable"), "is missing");
            }
            Program {
                executable: d.path(&at("executable")),
                args: d.texts(&at("external_args")),
                agent_by_url: d.text(&at("agent_carrier")) == "url",
            }
        });
        let kubernetes = (known == BackendKind::Kubernetes).then(|| kubernetes::read(d, &entry));
        if external.as_ref().is_some_and(|p| p.agent_by_url) || kubernetes.is_some() {
            needs_url = true;
        }
        // Only a cluster gives ids of its own unless it is told not to.
        let allocated = d.text(&at("identity_mode")) == IdentityMode::Allocated.as_str()
            && (kubernetes.is_some() || (external.is_some() && d.is_set(&at("identity_mode"))));
        out.push(Backend {
            name,
            kind: known,
            default: d.flag(&at("default")),
            allow_users: d.texts(&at("allow_users")),
            allow_groups: d.texts(&at("allow_groups")),
            allow_roles,
            start_timeout: d.opt_span(&at("start_timeout")),
            canary_users,
            canary_evidence_max_age: d.opt_span(&at("canary_evidence_max_age")),
            identity_mode: if allocated {
                IdentityMode::Allocated
            } else {
                IdentityMode::Directory
            },
            external,
            kubernetes,
        });
    }
    if needs_url && !d.is_set("agent.url") {
        d.refuse(
            ErrorCode::ConfigMissingKey,
            "agent.url",
            "is missing: the agents of a backend of the kind kubernetes, and of one with agent_carrier = \"url\", dial it",
        );
    }
    kubernetes::one_namespace_each(d, &out);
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

/// The uids that subordinate ranges and directory providers give out, where
/// no allocated uid may stand (SIGN-14).
const RESERVED_UIDS: (u32, u32) = (100_000, 2_000_199_999);

fn identity(d: &mut Document<'_>) -> Identity {
    let identity = Identity {
        lookup_timeout: d.span("identity.lookup_timeout"),
        allocated_uid_min: d.number("identity.allocated_uid_min"),
        allocated_uid_max: d.number("identity.allocated_uid_max"),
        mapping: sign_in::mapping(d),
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
    if d.is_set("agent.url") && !d.is_set("agent.trust_anchor") {
        d.refuse(
            ErrorCode::ConfigMissingKey,
            "agent.trust_anchor",
            "is missing: it names the file with the certificates that an agent trusts at agent.url",
        );
    }
    let endpoint = d.opt_text("agent.url").and_then(|t| AgentUrl::parse(&t));
    let agent = Agent {
        unix_socket: d.path("agent.unix_socket"),
        endpoint: endpoint.map(|url| Endpoint {
            url,
            trust_anchor_file: d.path("agent.trust_anchor"),
            trust_anchor: String::new(),
        }),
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
    // Another backend gets the grace as it is.
    let count = d.count("backends");
    let is_far = |n| {
        let kind = d.text(&format!("backends[{n}].kind"));
        ["external", "kubernetes"].contains(&kind.as_str())
    };
    if (count == 0 || !(1..=count).all(is_far)) && lifecycle.stop_grace.millis() > 30_000 {
        d.wrong(
            "lifecycle.stop_grace",
            "is at most \"30s\" with a backend of the kind systemd or container",
        );
    }
    for (path, limit) in [
        ("lifecycle.stop_timeout", lifecycle.stop_timeout),
        ("lifecycle.delete_timeout", lifecycle.delete_timeout),
    ] {
        if limit.millis() <= lifecycle.stop_grace.millis() {
            d.wrong(path, "has to be above lifecycle.stop_grace");
        } else if d.count("hooks.stop") > 0
            && limit.millis() < lifecycle.stop_grace.millis() + STOP_HOOK_TIME
        {
            d.wrong(
                path,
                "has to be at least 60s above lifecycle.stop_grace where [[hooks.stop]] has an entry",
            );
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

fn sharing(d: &mut Document<'_>) -> Sharing {
    let path = "sharing.group_ceilings";
    let mut group_ceilings: Vec<(String, Ceiling)> = Vec::new();
    for entry in d.texts(path) {
        // The name of a group can hold any character, an equals sign too.
        let read = entry.rsplit_once('=').and_then(|(group, ceiling)| {
            let named = !group.is_empty() && group.trim() == group;
            let ceiling = Ceiling::from_word(ceiling)?;
            named.then(|| (group.to_owned(), ceiling))
        });
        match read {
            None => d.wrong(
                path,
                &format!(
                    "has the entry \"{entry}\"; the form is \"GROUP=CEILING\", and a ceiling is off, owner, named, signed_in or public_link"
                ),
            ),
            Some((group, _)) if group_ceilings.iter().any(|(g, _)| *g == group) => {
                d.wrong(path, &format!("names the group \"{group}\" twice"));
            }
            Some(entry) => group_ceilings.push(entry),
        }
    }
    let sharing = Sharing {
        default_ceiling: Ceiling::from_word(&d.text("sharing.default_ceiling"))
            .unwrap_or(Ceiling::Off),
        group_ceilings,
        max_grants_per_session: d.number("sharing.max_grants_per_session"),
        link_default_expiry: d.span("sharing.public_link_default_expiry"),
        link_max_expiry: d.span("sharing.public_link_max_expiry"),
        requests_per_minute_per_link: d.number("sharing.public_link_requests_per_minute_per_link"),
        requests_per_minute_per_source: d
            .number("sharing.public_link_requests_per_minute_per_source"),
    };
    if sharing.link_default_expiry > sharing.link_max_expiry {
        d.wrong(
            "sharing.public_link_default_expiry",
            "cannot be above sharing.public_link_max_expiry",
        );
    }
    sharing
}

const DEFINITIONS_DIR: &str = "session_types.operator_definitions_dir";
/// What a stop needs beside its grace where hooks run in it (HOOK-04).
const STOP_HOOK_TIME: u64 = 60_000;

/// Whether a session type has this name: one of the Studio, or a file of the
/// operator, whether its content is good or not (XTND-01).
fn is_known_type(d: &Document<'_>, name: &str) -> bool {
    let file = || d.path(DEFINITIONS_DIR).join(format!("{name}.toml"));
    is_defined(name) || (is_type_name(name) && std::fs::symlink_metadata(file()).is_ok())
}

fn backend_names(d: &Document<'_>) -> HashSet<String> {
    match d.count("backends") {
        0 => HashSet::from([ONLY_BACKEND.to_owned()]),
        n => (1..=n)
            .map(|n| d.text(&format!("backends[{n}].name")))
            .collect(),
    }
}

fn profile_names(d: &Document<'_>) -> HashSet<String> {
    (1..=d.count("profiles"))
        .map(|n| d.text(&format!("profiles[{n}].name")))
        .collect()
}

/// The session types of a list.
fn session_types(d: &mut Document<'_>, path: &str) -> Vec<String> {
    let names = d.texts(path);
    for name in &names {
        if !is_known_type(d, name) {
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
    let known = profile_names(d);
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
