//! Bodies of the management API (part 71). The command line prints the same
//! forms, so both use these types.

use crate::Handle;
use crate::authz::{Role, Scope};
use crate::error::{Error, ErrorCode, Fault};
use crate::id::{LoginIdentityId, PortGrantId, RequestId, SessionId, SignInSessionId, UserId};
use crate::identity::{IdentitySource, SignInMethod};
use crate::launcher::{BackendKind, Established, HomeSpec, Protection};
use crate::secret::{ApiTokenId, Secret};
use crate::session::{Environment, Intent, Session, SessionState, StateReason};
use crate::sharing::{Audience, Ceiling, Member};
use crate::time::Timestamp;
use crate::units::{Cpu, Duration, Size};
use crate::usage::{ResourceUse, UseSummary};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// The media type of [`Problem`].
pub const PROBLEM_JSON: &str = "application/problem+json";
/// The length of a list without `limit`.
pub const DEFAULT_LIMIT: u32 = 50;
/// The longest list.
pub const MAX_LIMIT: u32 = 200;

/// The body of every refusal and failure (API-04).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// The page that explains the code.
    #[serde(rename = "type")]
    pub kind: String,
    /// The sentence of the code.
    pub title: String,
    /// The HTTP status.
    pub status: u16,
    /// What happened this time.
    pub detail: String,
    /// The code.
    pub code: ErrorCode,
    /// Who has to act.
    pub fault: Fault,
    /// The request.
    pub request_id: RequestId,
    /// Facts for a program.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub details: Map<String, Value>,
}

impl Problem {
    /// The body of an answer with this error.
    ///
    /// A code that has no status, and a failure of the Studio itself, are
    /// answered as `internal.unexpected` with nothing of their text: that
    /// belongs in the log.
    #[must_use]
    pub fn new(error: &Error, request_id: RequestId) -> Self {
        let hidden =
            error.code.http_status().is_none() || error.code == ErrorCode::InternalUnexpected;
        let internal = Error::of(ErrorCode::InternalUnexpected);
        let shown = if hidden { &internal } else { error };
        Self {
            kind: format!("/errors/{}", shown.code),
            title: shown.code.title().to_owned(),
            status: shown.http_status(),
            detail: shown.message.clone(),
            code: shown.code,
            fault: shown.fault(),
            request_id,
            details: shown.detail.clone(),
        }
    }
}

/// A page of a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct List<T> {
    /// The entries.
    pub items: Vec<T>,
    /// Where the next page begins, and null at the end.
    pub next_cursor: Option<String>,
}

/// The body of `session.start`. `home` stays a raw value, because it is
/// judged at its own step with a code of its own (SOPS-01, step 5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartSession {
    /// The type. Without it the default of the preset is taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_type: Option<String>,
    /// What to start from.
    pub environment: Environment,
    /// The profile. Without it the default of the preset is taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_profile: Option<String>,
    /// The backend. Without it the default of the user is taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// The home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Value>,
}

/// The body of `policy.explain`: a start, and the person whom it is asked
/// for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainPolicy {
    /// The sign-in name of the person.
    pub user: String,
    /// The type. Without it the default of the preset is taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_type: Option<String>,
    /// What to start from.
    pub environment: Environment,
    /// The profile. Without it the default of the preset is taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_profile: Option<String>,
    /// The backend. Without it the default of the person is taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

/// The policy as it was loaded. Without one, only `configured` is there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyView {
    /// Whether a policy stands.
    pub configured: bool,
    /// What it says.
    #[serde(flatten)]
    pub policy: Option<LoadedPolicy>,
}

/// The rules of the operator, for administrators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedPolicy {
    /// The version of the file.
    pub policy_version: i64,
    /// The rules as they stand in the file, in its order.
    pub rules: Vec<Value>,
    /// What tells this policy from every other, with its algorithm.
    pub policy_digest: String,
}

/// What the policy would say about a start. Without one, only `configured`
/// is there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAnswer {
    /// Whether a policy stands.
    pub configured: bool,
    /// The decision.
    #[serde(flatten)]
    pub decision: Option<ExplainedDecision>,
}

/// A decision with what led to it, for administrators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainedDecision {
    /// `permit` or `deny`.
    pub effect: String,
    /// Why.
    pub reason_code: String,
    /// The rules that decided, in the order of the file.
    pub determining_rules: Vec<DeterminingRule>,
    /// The facts of the start, and null where one could not be told.
    pub facts: Option<Value>,
    /// The digest of the policy, with its algorithm.
    pub policy_digest: String,
}

/// A rule that decided.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterminingRule {
    /// Its name.
    pub id: String,
    /// The text of the operator.
    pub reason: String,
}

/// A session, as every answer shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct SessionView {
    pub id: SessionId,
    pub handle: Handle,
    pub owner: UserId,
    pub session_type: String,
    pub environment: Environment,
    pub resource_profile: String,
    pub backend: String,
    pub identity_source: IdentitySource,
    pub home: HomeSpec,
    pub state: SessionState,
    pub reason: ReasonView,
    pub generation: u32,
    pub intent: Intent,
    pub created_at: Timestamp,
    pub state_changed_at: Timestamp,
    /// The account that the session runs as, once it is resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<Timestamp>,
    /// What a policy will do to the running session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<PolicyWarning>,
    /// What it uses of its host (OPS-01).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_use: Option<ResourceUse>,
    /// The name of the owner, for an administrator alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
}

/// The clock that a policy stops a session by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum PolicyCause {
    Idle,
    Lifetime,
}

impl PolicyCause {
    /// The word of the audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Lifetime => "lifetime",
        }
    }
}

/// A warning before a stop by a policy (part 53).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyWarning {
    /// Which limit acts.
    pub policy_cause: PolicyCause,
    /// When it is reached.
    pub deadline: Timestamp,
    /// No stop follows, because nothing says whether the session works.
    #[serde(default)]
    pub warn_only: bool,
    /// The signal that holds the stop off now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_by: Option<String>,
    /// How often the owner may still keep the session alive. Absent where
    /// that moves nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_alives_left: Option<u32>,
}

/// The reason of a state with its sentence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ReasonView {
    #[serde(flatten)]
    pub reason: StateReason,
    pub text: String,
}

impl From<&Session> for SessionView {
    fn from(s: &Session) -> Self {
        Self {
            id: s.id,
            handle: s.handle.clone(),
            owner: s.spec.owner,
            session_type: s.spec.session_type.clone(),
            environment: s.spec.environment.clone(),
            resource_profile: s.spec.resource_profile.clone(),
            backend: s.spec.backend.clone(),
            identity_source: s.spec.identity_source,
            home: s.spec.home,
            state: s.state,
            reason: ReasonView {
                text: s.reason.code.sentence().to_owned(),
                reason: s.reason.clone(),
            },
            generation: s.generation,
            intent: s.intent,
            created_at: s.created_at,
            state_changed_at: s.state_changed_at,
            identity_name: None,
            last_activity_at: None,
            warnings: Vec::new(),
            resource_use: None,
            owner_name: None,
        }
    }
}

/// The answer of `session.force_delete`: the session and the objects that
/// may still exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ForceDeleted {
    #[serde(flatten)]
    pub session: SessionView,
    pub leftover_objects: Vec<String>,
}

/// The answer of `session.open`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct OpenAnswer {
    pub url: String,
}

/// The source of a session log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSource {
    /// What the Studio kept of the start.
    Startup,
    /// The agent's own lines.
    Agent,
    /// The output of the product. The owner only.
    Runtime,
}

/// One line of a log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct LogLineView {
    pub at: Timestamp,
    pub stream: String,
    pub text: String,
}

/// The answer of `session.logs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct LogView {
    pub source: LogSource,
    pub generation: u32,
    pub lines: Vec<LogLineView>,
    pub truncated: bool,
    pub object_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The answer of `me.get`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Me {
    pub id: UserId,
    pub name: String,
    pub display_name: Option<String>,
    pub roles: BTreeSet<Role>,
}

/// A preset that the caller may use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct PresetView {
    pub name: String,
    pub title: String,
    pub session_types: Vec<String>,
    pub resource_profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_session_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_resource_profile: Option<String>,
}

/// A session type that the caller may start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct SessionTypeView {
    pub name: String,
    pub title: String,
    pub product: String,
    pub licence: String,
    /// Why no session of the type can start now, where that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// The protections that hold only in part for the type, on a backend that
    /// the person may use.
    #[serde(default)]
    pub partial_protections: Vec<Protection>,
}

/// A resource profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ProfileView {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<Cpu>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<Size>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<u32>,
}

/// A backend that the caller may use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct BackendView {
    pub name: String,
    pub kind: BackendKind,
    pub default: bool,
}

/// A user, as an administrator sees one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct UserView {
    pub id: UserId,
    pub name: String,
    pub display_name: Option<String>,
    pub disabled_at: Option<Timestamp>,
    pub roles: BTreeSet<Role>,
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_identities: Vec<LoginIdentityView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_pins: Vec<PinView>,
    /// What the running sessions use together (OPS-01).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_use: Option<UseSummary>,
}

/// A login identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct LoginIdentityView {
    pub id: LoginIdentityId,
    pub method: SignInMethod,
    pub account_key: String,
}

/// The pin of a user on a backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct PinView {
    pub backend: String,
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub source: IdentitySource,
    pub pinned_at: Timestamp,
}

/// The body of `user.create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct CreateUser {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub administrator: bool,
}

/// The answer of `user.create` and `user.password_reset`. The password is in
/// this one answer and nowhere else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct OneTimePassword {
    #[serde(flatten)]
    pub user: UserView,
    pub one_time_password: Secret,
    pub one_time_expires_at: Timestamp,
}

/// The body of `user.set_display_name`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct SetDisplayName {
    pub display_name: Option<String>,
}

/// The body of `user.link`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct LinkIdentity {
    pub method: SignInMethod,
    pub account_key: String,
}

/// The body of `user.pin_clear`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct ClearPin {
    pub reason: String,
}

/// The body of `password.change`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct ChangePassword {
    pub current_password: Secret,
    pub new_password: Secret,
}

/// The body of `token.create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_docs)]
pub struct CreateToken {
    pub label: String,
    pub scopes: BTreeSet<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<Duration>,
}

/// A token without its secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct TokenView {
    pub id: ApiTokenId,
    pub owner: UserId,
    pub label: String,
    pub scopes: BTreeSet<Scope>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
}

/// The answer of `token.create`. The token is in this one answer and nowhere
/// else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct CreatedToken {
    #[serde(flatten)]
    pub metadata: TokenView,
    pub token: Secret,
}

/// Why a listener cannot be shared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum NotShareable {
    UnixSocket,
    ProductListener,
    StudioListener,
    NotOnLoopback,
    NotListening,
    #[serde(rename = "proxy.ladder_refused")]
    LadderRefused,
}

impl NotShareable {
    /// The reason in a sentence.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::UnixSocket => "It is a Unix socket, and only TCP ports can be shared.",
            Self::ProductListener => {
                "It is the editor or notebook of the session itself, which is for its owner alone."
            }
            Self::StudioListener => "It belongs to the Studio's own part of the session.",
            Self::NotOnLoopback => {
                "It listens on another address than localhost, where the Studio does not reach it."
            }
            Self::NotListening => "Nothing listens on it now.",
            Self::LadderRefused => {
                "This Studio serves sessions without hosts of their own, so no port can be opened or shared."
            }
        }
    }
}

/// The body of `port.share`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharePort {
    /// Who gets in.
    pub audience: Audience,
    /// For the audience `named`: users and groups, as `user:<name or id>`,
    /// `group:<name>`, or the plain name of a user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<String>,
    /// How long the share lasts. A public link without it gets the default
    /// of the operator, and every other share ends with the session or when
    /// it is taken back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<Duration>,
    /// The same as a time. Only one of the two may stand. `null` asks for no
    /// end, which a public link cannot have.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<Option<Timestamp>>,
}

/// Keeps a member that is `null` apart from one that is not there.
fn present<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Option<Timestamp>>, D::Error> {
    Option::deserialize(d).map(Some)
}

/// A user or a group of a share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalView {
    /// `user:<id>` or `group:<name>`.
    pub principal: Member,
    /// The name of the user now, where there still is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One share of a port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct GrantView {
    pub id: PortGrantId,
    pub session: SessionId,
    pub generation: u32,
    pub port: u16,
    pub audience: Audience,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<PrincipalView>,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    /// It is past its end and lets nobody in.
    pub expired: bool,
}

/// The answer of `port.share`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedPort {
    /// The share.
    #[serde(flatten)]
    pub grant: GrantView,
    /// The address of the port.
    pub url: String,
    /// The public link. It is in this one answer and nowhere else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_link: Option<Secret>,
}

/// A port or a socket that something in the session listens on, or that is
/// shared although nothing does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortView {
    /// The TCP port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The addresses that it is bound to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<IpAddr>,
    /// The path of a Unix socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Whether it can be shared.
    pub shareable: bool,
    /// Why not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<NotShareable>,
    /// The widest audience that gets in now.
    pub audience: Audience,
    /// Where the owner opens it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Its shares, an expired one among them.
    pub grants: Vec<GrantView>,
}

/// The answer of `port.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortsView {
    /// When the session said last what listens in it.
    pub reported_at: Timestamp,
    /// Whether that is longer ago than it should be.
    pub stale: bool,
    /// The widest audience that the operator allows the owner.
    pub ceiling: Ceiling,
    /// The ports.
    pub ports: Vec<PortView>,
}

/// A sign-in session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct SignInSessionView {
    pub id: SignInSessionId,
    pub method: SignInMethod,
    pub created_at: Timestamp,
    pub last_active_at: Timestamp,
    pub expires_at: Timestamp,
    pub current: bool,
}

/// One protection with the evidence for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ProtectionView {
    pub name: Protection,
    pub state: Established,
    pub evidence: String,
    pub checked_at: Option<Timestamp>,
    pub detail: String,
}

/// An entry of `backend.status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct BackendStatus {
    pub backend: String,
    pub kind: BackendKind,
    pub available: bool,
    pub protections: Vec<ProtectionView>,
}

/// The answer of `session_type.status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct SessionTypeStatus {
    pub session_type: String,
    pub enabled: bool,
    pub backends: Vec<SessionTypeOnBackend>,
}

/// A session type on one backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct SessionTypeOnBackend {
    pub backend: String,
    pub available: bool,
    pub protections: Vec<ProtectionView>,
}

/// The answer of `store.status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct StoreStatus {
    pub kind: String,
    pub schema_version: i64,
    pub binary_schema_version: i64,
    pub min_binary_version: String,
    pub lease_holder: Option<String>,
    pub lease_epoch: Option<i64>,
    pub lease_expires_at: Option<Timestamp>,
    pub pending_migrations: Vec<i64>,
    pub drain_opened_at: Option<Timestamp>,
    pub max_connections_used: bool,
}

/// The answer of `backup.status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct BackupStatus {
    /// None where no backup was recorded, which is no backup of age zero.
    pub backup: Option<LastBackup>,
}

/// The last backup, without the place that it lies in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct LastBackup {
    pub created_at: Timestamp,
    pub store_kind: String,
    pub schema_version: i64,
    pub manifest_checksum: String,
    pub age_seconds: u64,
    /// Whether this host can read it in some seconds and it is still what was
    /// recorded.
    pub verified: bool,
}

/// The answer of `telemetry.status`. The address of the collector is never in
/// it, because an operator can have put a secret into that.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct TelemetryStatus {
    pub endpoint_set: bool,
    /// `grpc` or `http`.
    pub protocol: String,
    /// The version of the OpenTelemetry semantic conventions.
    pub semantic_conventions: String,
    /// When the collector last took something.
    pub last_export_at: Option<Timestamp>,
    /// Which signals the collector did not take the last time, and why.
    pub last_export_error: Option<String>,
}

/// The answer of `orphan.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct OrphanList {
    pub items: Vec<Orphan>,
    pub foreign: Vec<ForeignCount>,
}

/// An object that no session names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Orphan {
    pub backend: String,
    pub object: String,
    pub session_id: Option<SessionId>,
    pub first_seen_at: Timestamp,
    pub removable_at: Option<Timestamp>,
}

/// How many objects of another installation a backend holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ForeignCount {
    pub backend: String,
    pub count: u32,
}

/// The answer of `error.get`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ErrorEntry {
    pub code: ErrorCode,
    pub what_happened: String,
    pub likely_cause: String,
    pub user_action: String,
    pub operator_action: String,
    pub retryable: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// AT-INTF-04: the members of a problem body.
    #[test]
    fn a_problem_has_its_members() {
        let id = RequestId::new();
        let error = crate::launcher::protection_missing("host", "resource_limits");
        let value = serde_json::to_value(Problem::new(&error, id)).unwrap();
        assert_eq!(value["type"], "/errors/launcher.protection_missing");
        assert_eq!(value["status"], 503);
        assert_eq!(value["fault"], "operator");
        assert_eq!(
            value["details"],
            json!({"backend": "host", "protection": "resource_limits"})
        );
        assert_eq!(value["request_id"], json!(id));
        let bare =
            serde_json::to_value(Problem::new(&Error::of(ErrorCode::AccessDenied), id)).unwrap();
        assert!(bare.get("details").is_none());
    }

    #[test]
    fn an_internal_failure_tells_nothing_of_itself() {
        for error in [
            Error::new(ErrorCode::InternalUnexpected, "SELECT marker").with("path", "/marker"),
            Error::new(ErrorCode::HelperBadRequest, "marker").with("field", "marker"),
        ] {
            let problem = Problem::new(&error, RequestId::new());
            assert_eq!(
                (problem.status, problem.code),
                (500, ErrorCode::InternalUnexpected)
            );
            assert!(!serde_json::to_string(&problem).unwrap().contains("marker"));
        }
    }

    #[test]
    fn a_start_takes_five_members_and_no_other() {
        let good = json!({"environment": {"kind": "preset", "name": "python"}});
        let start: StartSession = serde_json::from_value(good.clone()).unwrap();
        assert!(start.home.is_none());
        for extra in ["owner", "identity", "network"] {
            let mut bad = good.clone();
            bad[extra] = json!("x");
            assert!(
                serde_json::from_value::<StartSession>(bad).is_err(),
                "{extra}"
            );
        }
        let repository = json!({"environment": {"kind": "repository", "name": "x"}});
        assert!(serde_json::from_value::<StartSession>(repository).is_err());
    }
}
