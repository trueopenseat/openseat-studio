//! The launcher contract: what every backend provides, and the values that
//! pass between the lifecycle and a backend (LCON-01 to LCON-05).

use crate::Handle;
use crate::catalogue::ResourceProfile;
use crate::error::{Error, ErrorCode, Result};
use crate::handle::ObjectName;
use crate::id::{InstallationId, RequestId, SessionId, UserId};
use crate::identity::PosixIdentity;
use crate::names;
use crate::secret::Secret;
use crate::session::words;
use crate::time::Timestamp;
use crate::units::Duration;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Instant;

words! {
    /// The kind of a backend.
    BackendKind {
        /// Processes of the host, as systemd units.
        Systemd => "systemd",
        /// Rootless containers. Stage 3.
        Container => "container",
        /// Pods. Stage 4.
        Kubernetes => "kubernetes",
        /// A program of the operator. Stage 6.
        External => "external",
    }
}

words! {
    /// What a backend promises about its sessions. The order is the order of
    /// every report.
    Protection {
        /// A session runs as the person's own account.
        DistinctIdentity => "distinct_identity",
        /// A session cannot read what belongs to another person.
        FsIsolation => "fs_isolation",
        /// A session cannot touch the processes of another person.
        PeerIsolation => "peer_isolation",
        /// Only the agent reaches the listener of the product.
        PrivateListener => "private_listener",
        /// Nobody else reads the bootstrap material.
        CredentialPrivacy => "credential_privacy",
        /// A stop ends every process.
        ProcessCleanup => "process_cleanup",
        /// A session goes on while the Studio restarts.
        SurvivesStudioRestart => "survives_studio_restart",
        /// The limits of the profile hold.
        ResourceLimits => "resource_limits",
        /// The outbound rule holds.
        NetworkPolicy => "network_policy",
    }
}

impl Protection {
    /// The seven that every launch needs.
    pub const BASELINE: &'static [Self] = Self::ALL.split_at(7).0;
}

words! {
    /// How far a protection is shown on this host.
    Established {
        /// An attempt to break it failed here.
        Tested => "tested",
        /// It follows from facts of the host.
        Derived => "derived",
        /// It holds in part.
        Partial => "partial",
        /// It does not hold, or nobody has shown it.
        Missing => "missing",
    }
}

/// The state of one protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionState {
    /// How far it is shown.
    pub established: Established,
    /// What shows it. Required for `tested` and `derived`.
    pub evidence: String,
    /// What does not hold. Required for `partial` and `missing`.
    pub detail: String,
}

impl ProtectionState {
    /// Whether a launch that needs the protection may go on.
    #[must_use]
    pub const fn is_met(&self) -> bool {
        matches!(self.established, Established::Tested | Established::Derived)
    }

    /// What shows it, as every surface names it. What an external backend
    /// says of itself is a claim (OPS-02), also where it gives no evidence.
    #[must_use]
    pub fn shown_by(&self, kind: BackendKind) -> String {
        match (kind, self.evidence.as_str()) {
            (BackendKind::External, "") => "Claim of the backend, without evidence".to_owned(),
            (BackendKind::External, evidence) => format!("Claim of the backend: {evidence}"),
            (_, evidence) => evidence.to_owned(),
        }
    }

    /// A protection that only an attempt can show, before one has.
    #[must_use]
    pub fn not_shown(what: &str) -> Self {
        Self {
            established: Established::Missing,
            evidence: String::new(),
            detail: format!("not shown: {what}"),
        }
    }
}

/// The evidence of a protection and what it leaves open, on one line.
#[must_use]
pub fn evidence_and_detail(evidence: &str, detail: &str) -> String {
    let both = [evidence, detail].into_iter().filter(|t| !t.is_empty());
    both.collect::<Vec<_>>().join("; ")
}

/// The answer of `capabilities`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// The kind of the backend.
    pub kind: BackendKind,
    /// All nine protections.
    pub protections: BTreeMap<Protection, ProtectionState>,
    /// Whether `logs` can follow.
    pub logs_follow: bool,
    /// Whether `events` yields events.
    pub events: bool,
    /// Whether each session has a network namespace of its own.
    pub session_network: bool,
}

impl Capabilities {
    /// Refuses an answer that leaves a protection out or gives no evidence.
    pub fn check(&self) -> Result<()> {
        for name in Protection::ALL {
            let good = self.protections.get(name).is_some_and(|p| {
                if p.is_met() {
                    !p.evidence.is_empty()
                } else {
                    !p.detail.is_empty()
                }
            });
            if !good {
                return Err(Error::new(
                    ErrorCode::LauncherUnavailable,
                    format!("The backend gave no usable answer about the protection {name}."),
                ));
            }
        }
        Ok(())
    }

    /// Refuses a launch that needs a protection which is not met. The first
    /// one in the order of the table is named (INV-LNCH-02).
    pub fn admit(&self, backend: &str, needs: &[Protection]) -> Result<()> {
        for name in Protection::ALL.iter().filter(|p| needs.contains(p)) {
            if !self
                .protections
                .get(name)
                .is_some_and(ProtectionState::is_met)
            {
                return Err(protection_missing(backend, name.as_str()));
            }
        }
        Ok(())
    }
}

/// The refusal for a protection that a backend does not provide.
#[must_use]
pub fn protection_missing(backend: &str, protection: &str) -> Error {
    Error::new(
        ErrorCode::LauncherProtectionMissing,
        format!("The backend {backend} does not provide the protection {protection}."),
    )
    .with("backend", backend)
    .with("protection", protection)
}

/// The outbound network rule of a launch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkRule {
    /// No rule of the operator.
    #[default]
    Default,
    /// Nothing may go out.
    DenyAll,
    /// Only listed destinations.
    AllowList,
}

/// The home of a session. One kind exists in this version (SOPS-02).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HomeSpec {
    /// The home of the resolved account.
    #[default]
    User,
}

impl HomeSpec {
    /// Reads the field `home` of a request or a stored spec. Every value but
    /// `{"kind":"user"}` is refused.
    pub fn from_value(value: &Value) -> Result<Self> {
        match value.as_object() {
            Some(o) if o.len() == 1 && o.get("kind").and_then(Value::as_str) == Some("user") => {
                Ok(Self::User)
            }
            _ => Err(Error::new(
                ErrorCode::SessionHomeUnsupported,
                "The home of a session is the home of your account; no other kind exists.",
            )),
        }
    }
}

impl<'de> Deserialize<'de> for HomeSpec {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// Where a product listens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Listen {
    /// A TCP port on the loopback address.
    Port(u16),
    /// A Unix socket.
    Socket(PathBuf),
}

/// How the agent learns that a product is ready.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readiness {
    /// The kind of probe.
    pub kind: ReadinessKind,
    /// What is asked: the listener of the product.
    pub target: Listen,
    /// The path of the request.
    pub path: String,
    /// The time between two probes.
    pub interval: Duration,
    /// The time after which the start fails.
    pub timeout: Duration,
}

/// The one kind of readiness probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessKind {
    /// A `GET` over HTTP.
    Http,
}

/// A file that the agent writes before it starts the product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanFile {
    /// Where.
    pub path: PathBuf,
    /// The mode, as four octal digits.
    pub mode: String,
    /// The content.
    pub content: String,
    /// What happens to a file that is there.
    #[serde(default)]
    pub rule: FileRule,
}

/// What the agent does where a file of the plan exists. The two last rules are
/// for a file that holds one JSON object, which a person may change too.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRule {
    /// It is replaced.
    #[default]
    Replace,
    /// It stays, and nothing is written through a link in the home.
    IfMissing,
    /// The members of the content are set, and all others stay.
    Merge,
    /// The members of the content go if all are there as an earlier `Merge`
    /// wrote them. Otherwise the file is not touched.
    Unmerge,
}

/// How the agent presents the bridge secret to the product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Inject {
    /// `Authorization: token <secret>`.
    AuthorizationToken,
    /// A cookie.
    Cookie,
}

/// The secret between the agent and the product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bridge {
    /// The file that holds it, mode 0600.
    pub secret_file: PathBuf,
    /// How it is presented.
    pub inject: Inject,
    /// The name of the cookie, for [`Inject::Cookie`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_name: Option<String>,
}

/// How the agent asks a product whether it is busy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusyProbe {
    /// The path of the request.
    pub path: String,
    /// How the answer is read.
    pub rule: BusyRule,
}

/// The one rule of a busy probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusyRule {
    /// Any kernel of a Jupyter server is busy.
    AnyKernelBusy,
}

/// What the agent runs: the resolved definition of the session type. It
/// carries no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// The program and its arguments.
    pub command: Vec<String>,
    /// The environment of the product.
    pub env: BTreeMap<String, String>,
    /// The working directory.
    pub cwd: PathBuf,
    /// Where the product listens.
    pub listen: Listen,
    /// The path prefix of the product, empty for none.
    pub base_path: String,
    /// The readiness probe.
    pub readiness: Readiness,
    /// Files to write first.
    pub files: Vec<PlanFile>,
    /// The signal that asks the product to end.
    pub stop_signal: String,
    /// The time the product has for it.
    pub stop_grace: Duration,
    /// The bridge secret, where the product needs one.
    pub bridge: Option<Bridge>,
    /// The busy probe, where the product has one.
    pub busy_probe: Option<BusyProbe>,
    /// The host name of the session.
    pub session_host: String,
    /// The start hooks that the agent waits for before it starts the
    /// product, by their identities. Only the plan of an agent has any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub start_hooks: Vec<String>,
}

impl Plan {
    /// Refuses a plan that no agent could run or that carries an agent
    /// secret (AGNT-06).
    pub fn check(&self) -> Result<()> {
        let bad = |what: &str| {
            Err(Error::new(
                ErrorCode::LauncherStartFailed,
                format!("The plan is not valid: {what}."),
            ))
        };
        if self.command.first().is_none_or(String::is_empty) {
            return bad("it has no command");
        }
        if !self.cwd.is_absolute() {
            return bad("its directory is not an absolute path");
        }
        if !self.base_path.is_empty() && !self.base_path.starts_with('/') {
            return bad("its base path does not start with a slash");
        }
        let texts = self
            .command
            .iter()
            .chain(self.env.keys())
            .chain(self.env.values())
            .chain(self.files.iter().map(|f| &f.content));
        for text in texts {
            if crate::secret::holds_agent_secret(text) {
                return bad("it holds a secret");
            }
            if text.contains('\0') {
                return bad("it holds a zero byte");
            }
        }
        Ok(())
    }
}

/// The four labels of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    /// The installation.
    pub installation_id: InstallationId,
    /// The session.
    pub session_id: SessionId,
    /// The generation.
    pub generation: u32,
}

impl Labels {
    /// The labels as pairs, the marker of the Studio first.
    #[must_use]
    pub fn pairs(&self) -> [(&'static str, String); 4] {
        [
            (names::LABEL_MANAGED_BY, names::PRODUCT.to_owned()),
            (names::LABEL_INSTALLATION, self.installation_id.to_string()),
            (names::LABEL_SESSION, self.session_id.to_string()),
            (names::LABEL_GENERATION, self.generation.to_string()),
        ]
    }
}

/// Whose rights a container runtime has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerMode {
    /// Podman runs as the person.
    #[default]
    Rootless,
}

impl ContainerMode {
    /// The name, as the configuration has it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rootless => "rootless",
        }
    }
}

/// The ids that an image needs its user to have inside the container.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerIds {
    /// The uid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// The gid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
}

/// Which start made an object: 128 random bits as 32 lower-case hexadecimal
/// digits (DL-354). Each generation has its own, and every `start` call of the
/// generation carries it. It is no secret and gives no right.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StartMark(String);

impl StartMark {
    /// A new mark.
    pub fn random() -> Result<Self> {
        let bytes: [u8; 16] = crate::secret::random()?;
        Ok(Self(format!("{:032x}", u128::from_be_bytes(bytes))))
    }

    /// Reads a mark. Nothing is folded: an upper-case digit is refused.
    pub fn parse(text: &str) -> Result<Self> {
        let digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        if text.len() == 32 && text.bytes().all(digit) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Error::new(
                ErrorCode::LauncherStartFailed,
                "A start mark is not 32 lower-case hexadecimal digits.",
            ))
        }
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for StartMark {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// What `validate` and `start` are given. Both get the same value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchRequest {
    /// The session.
    pub session_id: SessionId,
    /// The generation, from 1.
    pub generation: u32,
    /// The handle.
    pub handle: Handle,
    /// The name of the object.
    pub object_name: ObjectName,
    /// The mark of this start. The backend keeps it with the object, and an
    /// object of the same name with another mark, or none, is another one.
    pub start_mark: StartMark,
    /// The owner. No backend derives an account from it.
    pub owner: UserId,
    /// The account.
    pub identity: PosixIdentity,
    /// The base of the preset.
    pub base: String,
    /// What the agent will run.
    pub plan: Plan,
    /// The limits.
    pub profile: ResourceProfile,
    /// The home.
    pub home: HomeSpec,
    /// The labels.
    pub labels: Labels,
    /// The outbound rule.
    pub network: NetworkRule,
    /// Whether the account needs a usable shell.
    pub needs_shell: bool,
    /// Ids inside a container, for a container backend only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_ids: Option<ContainerIds>,
    /// Protections that the profile and the policy add, by name.
    pub requirements: Vec<String>,
}

impl LaunchRequest {
    /// The protections that this launch needs, in the order of the table. A
    /// requirement of an unknown name is refused, because no backend
    /// provides it.
    pub fn needs(&self, backend: &str) -> Result<Vec<Protection>> {
        let mut needs = Protection::BASELINE.to_vec();
        if self.profile.sets_a_limit() {
            needs.push(Protection::ResourceLimits);
        }
        if self.network != NetworkRule::Default {
            needs.push(Protection::NetworkPolicy);
        }
        for name in &self.requirements {
            needs.push(
                Protection::from_word(name).ok_or_else(|| protection_missing(backend, name))?,
            );
        }
        needs.sort_unstable();
        needs.dedup();
        Ok(needs)
    }
}

/// What an agent needs to find the Studio. The launch token makes it a
/// secret as a whole.
#[derive(Clone)]
pub struct BootstrapMaterial {
    /// The launch token.
    pub launch_token: Secret,
    /// The path of the agent socket, or a URL.
    pub server_address: String,
    /// The certificate authority for a URL, in PEM form. Empty for a socket.
    pub trust_anchor: String,
    /// The session.
    pub session_id: SessionId,
    /// The generation.
    pub generation: u32,
    /// The handle.
    pub handle: Handle,
}

/// One incarnation of an object.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectRef {
    /// The name of the backend.
    pub backend: String,
    /// The name of the object.
    pub name: ObjectName,
    /// What the backend gives to one incarnation. Compared as bytes.
    pub nonce: String,
}

impl ObjectRef {
    /// `stop` and `delete` never act without a nonce, since they could end
    /// another incarnation than the one that was meant.
    pub fn require_nonce(&self) -> Result<()> {
        if self.nonce.is_empty() {
            Err(Error::new(
                ErrorCode::LauncherStopFailed,
                "The object reference has no nonce, so nothing was stopped.",
            ))
        } else {
            Ok(())
        }
    }
}

/// The status of an object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "variant")]
pub enum ObjectStatus {
    /// The backend is sure that it is not there.
    Absent,
    /// It is being made.
    Creating,
    /// It runs.
    Running {
        /// Since when.
        since: Timestamp,
    },
    /// It ended.
    Exited {
        /// When.
        at: Timestamp,
        /// The exit code, where it exited by itself.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<i32>,
        /// The signal that ended it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
    },
    /// The backend cannot say. It is never read as absent.
    Unknown {
        /// Why.
        why: String,
    },
}

/// One entry of a listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedObject {
    /// The reference.
    #[serde(rename = "ref")]
    pub reference: ObjectRef,
    /// The session of its label.
    pub session_id: SessionId,
    /// The generation of its label.
    pub generation: u32,
    /// Its status.
    pub status: ObjectStatus,
    /// The installation of its label.
    pub installation_id: InstallationId,
    /// The start mark that stands on it. One from before the marks has none.
    pub start_mark: Option<StartMark>,
    /// When this incarnation was made, as the backend reports it, for people
    /// to read. Nothing is decided by it.
    pub created_at: Option<Timestamp>,
}

/// The answer of `list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    /// The objects of this installation.
    pub objects: Vec<ListedObject>,
    /// False where the backend could not list everything. Then an object
    /// that is not in the list is not absent.
    pub complete: bool,
    /// How many objects belong to another installation.
    pub foreign: u32,
    /// The accounts for which alone the listing is not complete, by name.
    /// Empty beside `complete: false` it is not complete for anybody.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete_for: Vec<String>,
}

impl Listing {
    /// Whether an object of this account that is not in the list is absent.
    #[must_use]
    pub fn is_complete_for(&self, account: Option<&str>) -> bool {
        self.complete
            || !self.incomplete_for.is_empty()
                && account.is_some_and(|a| !self.incomplete_for.iter().any(|n| n == a))
    }
}

/// What `list` looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ListScope {
    /// Every object of the installation on the backend.
    Studio,
    /// The objects of one session.
    Session {
        /// The session.
        session_id: SessionId,
    },
}

/// The answer of `validate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validation {
    /// The protections that the launch needs.
    pub needs: Vec<Protection>,
    /// Remarks for the operator. They decide nothing.
    pub notes: Vec<String>,
}

/// The answer of `agent_bootstrap`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivered {
    /// The object that the material is for.
    pub object_name: ObjectName,
    /// The generation that it is for.
    pub generation: u32,
    /// When it was placed.
    pub at: Timestamp,
}

/// The answer of `prepare_home`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeReady {
    /// Where the home is.
    pub path: PathBuf,
    /// Who made it.
    pub created_by: HomeCreator,
}

/// Who made a home.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HomeCreator {
    /// This call.
    Launcher,
    /// It was there.
    Existing,
}

/// The right to remove the home of a deleted user.
///
/// No value of it exists by accident: it has no default, cannot be cloned
/// and cannot be read from a message. Only the user-removal path makes one,
/// with [`HomeRemovalAuthority::for_deleted_user`].
#[derive(Debug)]
pub struct HomeRemovalAuthority {
    uid: u32,
    name: String,
    owner: UserId,
    request_id: RequestId,
    issued_at: Timestamp,
}

impl HomeRemovalAuthority {
    /// For the removal of a user that `request_id` asked for and the audit
    /// log holds. No other path of the Studio may call this.
    #[must_use]
    pub fn for_deleted_user(
        identity: &PosixIdentity,
        owner: UserId,
        request_id: RequestId,
        issued_at: Timestamp,
    ) -> Self {
        Self {
            uid: identity.uid,
            name: identity.name.clone(),
            owner,
            request_id,
            issued_at,
        }
    }

    /// Refuses an identity that the authority was not made for.
    pub fn check(&self, identity: &PosixIdentity) -> Result<()> {
        if self.uid == identity.uid && self.name == identity.name {
            Ok(())
        } else {
            Err(Error::of(ErrorCode::AccessDenied))
        }
    }

    /// The uid that it is for.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }
    /// The account name that it is for.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The user whose home is removed.
    #[must_use]
    pub const fn owner(&self) -> UserId {
        self.owner
    }
    /// The audited request.
    #[must_use]
    pub const fn request_id(&self) -> RequestId {
        self.request_id
    }
    /// When it was made.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }
}

/// What `logs` is asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogQuery {
    /// Leave out what is older.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Timestamp>,
    /// The last lines only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail: Option<u32>,
    /// Keep the stream open.
    #[serde(default)]
    pub follow: bool,
}

/// Where a line of a log comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
    /// The backend itself.
    System,
}

/// A piece of a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogChunk {
    /// When the backend wrote it.
    pub at: Timestamp,
    /// Where it comes from.
    pub stream: LogStream,
    /// At most 64 KiB, not always UTF-8.
    pub bytes: Vec<u8>,
}

/// The kind of a launcher event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum LauncherEventKind {
    Created,
    Started,
    Exited,
    OomKilled,
    Evicted,
    ImagePulling,
    ImagePulled,
    Warning,
}

/// What a backend reports by itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LauncherEvent {
    /// When the backend saw it.
    pub at: Timestamp,
    /// The object. Its nonce is empty until it has one.
    pub object: ObjectRef,
    /// What happened.
    pub kind: LauncherEventKind,
    /// A text without a secret.
    pub detail: String,
    /// The place in the stream.
    pub cursor: String,
}

words! {
    /// How a probe ended.
    ProbeOutcome {
        /// Good.
        Ok => "ok",
        /// It works, with a remark.
        Warning => "warning",
        /// The operator has to act.
        Problem => "problem",
        /// It was not tried.
        NotAttempted => "not_attempted",
    }
}

words! {
    /// Why a probe was not tried.
    ProbeReason {
        /// Nobody asked for it, or something it needs is missing.
        NotRun => "not_run",
        /// It says nothing about this host.
        NotApplicable => "not_applicable",
        /// The person who runs `check` may not.
        NotPermitted => "not_permitted",
    }
}

/// The result of one probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    /// The id of the probe.
    pub chk: String,
    /// How it ended.
    pub outcome: ProbeOutcome,
    /// Why it was not tried, and only then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ProbeReason>,
    /// What it found.
    pub text: String,
    /// What the operator does about it.
    pub fix: String,
}

/// The answer of `check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    /// The name of the backend.
    pub backend: String,
    /// The results of the probes that the backend itself runs.
    pub results: Vec<ProbeResult>,
}

/// A stream of values that a launcher yields. It ends with the value, or
/// with an error.
pub trait Source<T>: Send {
    /// The next value, and `None` at the end.
    fn next(&mut self) -> BoxFuture<'_, Option<Result<T>>>;
}

/// A boxed future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

macro_rules! contract {
    ($( $(#[$doc:meta])* fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> $out:ty; )*) => {
        /// A place where sessions run.
        ///
        /// Every call that can change something takes a deadline. A call that
        /// has not finished by then ends with the error of its operation and
        /// `deadline: true` in the detail, and it is repeated with the same
        /// name: every operation can be repeated without harm.
        pub trait Launcher: Send + Sync + 'static {
            /// The kind of the backend.
            fn kind(&self) -> BackendKind;
            $( $(#[$doc])*
            fn $name(&self $(, $arg: $ty)*) -> impl Future<Output = $out> + Send; )*
        }

        /// [`Launcher`] with boxed futures, so that backends of different
        /// kinds stand in one list. Every launcher has it for free.
        pub trait DynLauncher: Send + Sync + 'static {
            /// See [`Launcher::kind`].
            fn kind(&self) -> BackendKind;
            $( #[doc = concat!("See [`Launcher::", stringify!($name), "`].")]
            fn $name<'a>(&'a self $(, $arg: contract!(@life $ty))*) -> BoxFuture<'a, $out>; )*
        }

        impl<L: Launcher> DynLauncher for L {
            fn kind(&self) -> BackendKind {
                Launcher::kind(self)
            }
            $( fn $name<'a>(&'a self $(, $arg: contract!(@life $ty))*) -> BoxFuture<'a, $out> {
                Box::pin(Launcher::$name(self $(, $arg)*))
            } )*
        }
    };
    (@life &$ty:ty) => { &'a $ty };
    (@life $ty:ty) => { $ty };
}

contract! {
    /// What the backend can do and which protections it provides. Reads
    /// only, and never probes.
    fn capabilities(&self) -> Result<Capabilities>;

    /// Runs the backend's own probes, the canary among them. Only the
    /// command `check` calls it.
    fn check(&self, deadline: Instant) -> Result<CheckReport>;

    /// Decides whether the launch could be started, and changes nothing.
    fn validate(&self, request: LaunchRequest) -> Result<Validation>;

    /// Makes the home ready. It never empties one. A backend that keeps
    /// storage for each user names it by the owner.
    fn prepare_home(&self, owner: UserId, identity: PosixIdentity, home: HomeSpec, deadline: Instant) -> Result<HomeReady>;

    /// Places the material where only the account and root can read it.
    /// Another call for the same object replaces it.
    fn agent_bootstrap(&self, object: ObjectName, material: BootstrapMaterial, deadline: Instant) -> Result<Delivered>;

    /// Starts the agent of the session with this material. A call for an
    /// object that exists already replaces its material and returns the one
    /// that exists.
    fn start(&self, request: LaunchRequest, material: BootstrapMaterial, deadline: Instant) -> Result<ObjectRef>;

    /// Stops the object with a grace, and then by force. An object that is
    /// not there is a success.
    fn stop(&self, object: ObjectRef, grace: std::time::Duration, deadline: Instant) -> Result<()>;

    /// Removes the object and what belongs to it, and never a home.
    fn delete(&self, object: ObjectRef, deadline: Instant) -> Result<()>;

    /// The objects of this installation.
    fn list(&self, scope: ListScope) -> Result<Listing>;

    /// The status of one incarnation. What the backend cannot decide is
    /// [`ObjectStatus::Unknown`] and no error.
    fn status(&self, object: ObjectRef) -> Result<ObjectStatus>;

    /// The output of the object and the messages of the backend about it.
    fn logs(&self, object: ObjectRef, query: LogQuery) -> Result<Box<dyn Source<LogChunk>>>;

    /// What happens to the objects of this installation, after `cursor` or
    /// from now.
    fn events(&self, cursor: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>>;

    /// Removes the home of a deleted user.
    fn remove_home(&self, identity: PosixIdentity, authority: HomeRemovalAuthority, deadline: Instant) -> Result<()>;
}

/// The error of an operation that did not finish in time.
#[must_use]
pub fn deadline_passed(code: ErrorCode) -> Error {
    Error::new(code, "The backend did not finish in time.").with("deadline", true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_mark_has_one_form() {
        let mark = StartMark::random().unwrap();
        assert_eq!(StartMark::parse(mark.as_str()).unwrap(), mark);
        assert_ne!(StartMark::random().unwrap(), mark);
        let long = "0".repeat(33);
        for bad in ["", &long, &long[..31], &"A".repeat(32), &"g".repeat(32)] {
            let error = StartMark::parse(bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::LauncherStartFailed, "{bad}");
        }
    }

    fn capabilities(state: Established) -> Capabilities {
        Capabilities {
            kind: BackendKind::Systemd,
            protections: Protection::ALL
                .iter()
                .map(|p| {
                    (
                        *p,
                        ProtectionState {
                            established: state,
                            evidence: "test".into(),
                            detail: "test".into(),
                        },
                    )
                })
                .collect(),
            logs_follow: true,
            events: true,
            session_network: false,
        }
    }

    #[test]
    fn the_baseline_is_seven_of_nine() {
        assert_eq!(Protection::ALL.len(), 9);
        assert_eq!(Protection::BASELINE.len(), 7);
        assert_eq!(Protection::BASELINE[6], Protection::SurvivesStudioRestart);
    }

    #[test]
    fn only_tested_and_derived_admit_a_launch() {
        for state in Established::ALL {
            let caps = capabilities(*state);
            caps.check().unwrap();
            let answer = caps.admit("host", Protection::BASELINE);
            if matches!(state, Established::Tested | Established::Derived) {
                answer.unwrap();
            } else {
                let error = answer.unwrap_err();
                assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
                assert!(
                    error.message.contains("host") && error.message.contains("distinct_identity")
                );
            }
        }
    }

    #[test]
    fn an_answer_without_a_protection_is_not_used() {
        let mut caps = capabilities(Established::Tested);
        caps.protections.remove(&Protection::NetworkPolicy);
        assert!(caps.check().is_err());
        assert!(caps.admit("host", &[Protection::NetworkPolicy]).is_err());
    }

    /// AT-STOR-03-1 and AT-STOR-03-2.
    #[test]
    fn one_home_exists() {
        use serde_json::json;
        assert_eq!(
            serde_json::to_value(HomeSpec::User).unwrap(),
            json!({"kind": "user"})
        );
        assert_eq!(
            HomeSpec::from_value(&json!({"kind": "user"})).unwrap(),
            HomeSpec::User
        );
        for bad in [
            json!({"kind": "ephemeral"}),
            json!({"kind": "volume"}),
            json!({"kind": "dir"}),
            json!({"kind": "project"}),
            json!({"kind": "user", "path": "/x"}),
            json!({"kind": 1}),
            json!({}),
            json!("user"),
            json!(1),
            json!([]),
            json!(null),
        ] {
            let error = HomeSpec::from_value(&bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::SessionHomeUnsupported, "{bad}");
        }
    }

    #[test]
    fn a_status_is_tagged_by_its_variant() {
        let exited = ObjectStatus::Exited {
            at: Timestamp::from_millis(0),
            code: Some(1),
            signal: None,
        };
        assert_eq!(
            serde_json::to_value(&exited).unwrap(),
            serde_json::json!({"variant": "Exited", "at": "1970-01-01T00:00:00.000Z", "code": 1})
        );
        assert_eq!(
            serde_json::to_value(ListScope::Studio).unwrap(),
            serde_json::json!({"kind": "studio"})
        );
    }

    #[test]
    fn a_reference_without_a_nonce_stops_nothing() {
        let object = ObjectRef {
            backend: "host".into(),
            name: Handle::parse("abcdefghijklmnop").unwrap().object_name(1),
            nonce: String::new(),
        };
        assert_eq!(
            object.require_nonce().unwrap_err().code,
            ErrorCode::LauncherStopFailed
        );
    }

    #[test]
    fn an_authority_fits_one_account() {
        let ada = PosixIdentity {
            uid: 1001,
            gid: 1001,
            groups: vec![],
            name: "ada".into(),
            home: "/home/ada".into(),
            shell: "/bin/sh".into(),
        };
        let right = HomeRemovalAuthority::for_deleted_user(
            &ada,
            UserId::new(),
            RequestId::new(),
            Timestamp::from_millis(0),
        );
        assert!(right.check(&ada).is_ok());
        let other = PosixIdentity {
            name: "bob".into(),
            ..ada
        };
        assert_eq!(
            right.check(&other).unwrap_err().code,
            ErrorCode::AccessDenied
        );
    }
}
