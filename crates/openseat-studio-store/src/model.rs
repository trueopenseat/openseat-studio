//! The records of the store that no other crate defines.

use openseat_studio_types::audit::{Actor, AuditKind, Outcome, SubjectKind};
use openseat_studio_types::authz::{Role, Scope};
use openseat_studio_types::error::LastError;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::hooks::StartHook;
use openseat_studio_types::id::{
    AgentCredentialId, DeviceGrantId, InstanceId, LoginIdentityId, PortGrantId, SessionEventId,
    SessionId, SignInSessionId, UserId,
};
use openseat_studio_types::identity::{
    Account, IdentitySource, KeptName, PosixIdentity, SignInMethod,
};
use openseat_studio_types::launcher::{Protection, StartMark};
use openseat_studio_types::scripted::Returned;
use openseat_studio_types::secret::{AgentSecretKind, ApiTokenId, SecretHash};
use openseat_studio_types::session::{
    EventActor, Intent, ObjectRowStatus, Session, SessionEvent, SessionState, StateReason,
    Transition,
};
use openseat_studio_types::sharing::{Audience, Member};
use openseat_studio_types::{Handle, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

/// A part of a list: at most `limit` entries after the one that `after`
/// names. The order is the list's own.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Page<C> {
    pub after: Option<C>,
    pub limit: u32,
}

/// The lease of the active instance (RECN-02).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Lease {
    pub holder: InstanceId,
    pub epoch: i64,
    pub acquired_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Facts of the database for `check` and the status page.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct StoreFacts {
    pub schema_version: i64,
    pub binary_schema_version: i64,
    pub min_binary_version: String,
    pub lease: Option<Lease>,
    /// Whether that lease is the one that this store took last.
    pub lease_is_own: bool,
    pub drain_opened_at: Option<Timestamp>,
}

/// A session that stands in the way of an upgrade, as `upgrade prepare` lists
/// it. The words are those of the store, which can be of another release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct Undrained {
    pub session: String,
    pub owner_id: String,
    /// The name of the owner, and none where the user was deleted.
    pub owner: Option<String>,
    pub backend: String,
    pub state: String,
}

impl Undrained {
    /// Whether it still runs or changes. One that failed only keeps an
    /// object, which no start and no stop of the server needs.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        ["pending", "starting", "running", "stopping", "deleting"].contains(&self.state.as_str())
    }
}

/// A user.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct User {
    pub id: UserId,
    pub name: String,
    pub display_name: Option<String>,
    pub disabled_at: Option<Timestamp>,
    pub external_groups: Vec<String>,
    pub groups_at: Option<Timestamp>,
    pub allocated_uid: Option<u32>,
    pub created_at: Timestamp,
    pub row_version: i64,
    /// Whether the administrator role was given by hand.
    pub administrator: bool,
}

/// One way for a user to sign in. The password hash is never printed.
#[derive(Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct LoginIdentity {
    pub id: LoginIdentityId,
    pub user_id: UserId,
    pub method: SignInMethod,
    pub account_key: String,
    /// The names of the last sign-in: one or none.
    pub posix_name_proposals: Vec<KeptName>,
    /// An Argon2id PHC string, on the local identity only.
    pub password_hash: Option<String>,
    /// Set while the password is a one-time password.
    pub one_time_expires_at: Option<Timestamp>,
}

/// A change of one user record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserChange {
    /// Another display name, or none.
    DisplayName(Option<String>),
    /// Ends the sign-in sessions and revokes the tokens too. The last
    /// administrator stays (`role.last_administrator`), unless `mapped`: a
    /// group of a listed method gives the role as well.
    Disable {
        /// Whether such a group exists.
        mapped: bool,
    },
    /// The reverse of a disable; nothing that it ended comes back.
    Enable,
    /// Gives the administrator role.
    GrantAdministrator,
    /// Takes it. The last administrator stays, by the same rule.
    RevokeAdministrator {
        /// Whether a group gives the role as well.
        mapped: bool,
    },
}

/// A stored password.
#[derive(Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct NewPassword {
    pub hash: String,
    pub one_time_expires_at: Option<Timestamp>,
}

/// Who asks for a change that outlives the request, and what they showed.
/// It was judged when the request came; the transaction of the change judges
/// it again, so that nobody acts after their sign-in has ended.
#[derive(Clone, Debug)]
pub struct Proof {
    /// The person.
    pub user: UserId,
    /// What they showed.
    pub shown: Shown,
    /// Whether the change needs the administrator role.
    pub administrator: bool,
}

/// What a request showed.
#[derive(Clone, Debug)]
pub enum Shown {
    /// The cookie of a sign-in session.
    SignIn(SignInSessionId),
    /// An API token.
    Token(ApiTokenId),
}

/// The password of a local identity that is about to be set.
#[derive(Clone)]
pub struct PasswordChange {
    /// The local identity.
    pub identity: LoginIdentityId,
    /// The new password.
    pub password: NewPassword,
    /// The hash that the decision was made on. Where another one is stored
    /// by now, nothing changes and the answer is `auth.invalid_credentials`.
    pub expected: Option<String>,
    /// The step of a forced change, which is used up in the same
    /// transaction. One that is used or over is `auth.flow_invalid`.
    pub step: Option<SecretHash>,
    /// The session of the person who changes it, which stays. Where it has
    /// ended, nothing changes and the answer is `auth.session_expired`.
    pub keep: Option<SignInSessionId>,
}

/// The tombstone of a deleted user (DATA-05).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct DeletedUser {
    pub user_id: UserId,
    /// Erased when its retention has passed.
    pub name: Option<String>,
    pub deleted_at: Timestamp,
    pub deleting_actor: Actor,
    pub allocated_uid: Option<u32>,
    pub home_cleanup_state: String,
    pub home_cleanup_deadline: Timestamp,
    /// One entry for each backend.
    pub home_cleanup: Vec<HomeCleanup>,
}

/// How far a cleanup entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupState {
    /// It waits for its time or for the operator.
    Pending,
    /// The storage is removed, or the operator dismissed the entry.
    Complete,
}

/// What a deleted user left on one backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct HomeCleanup {
    pub backend: String,
    pub state: CleanupState,
    /// Nothing is removed before.
    pub deadline: Timestamp,
    /// The volume behind a claim that is removed.
    pub volume: Option<String>,
    pub last_session: Option<LastSession>,
    /// The uid of the account that the user had there.
    #[serde(default)]
    pub uid: Option<u32>,
    /// Its name, which is erased with the name of the user.
    #[serde(default)]
    pub name: Option<String>,
    /// The home was removed, and the entry is open for what else the user has
    /// there.
    #[serde(default)]
    pub home_is_gone: bool,
}

/// What a cleanup notes in an entry that stays open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CleanupMark {
    /// A home claim is about to be removed.
    Claim {
        /// The volume behind it, which nothing else names afterwards.
        volume: Option<String>,
        /// The end of the grace period, for a backend without an entry.
        deadline: Timestamp,
    },
    /// The home of the account was removed.
    HomeGone,
}

/// How long the storage of a deleted user stays.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grace {
    /// Where the backend has no period of its own.
    pub usual: Duration,
    /// By the names of the backends.
    pub of: BTreeMap<String, Duration>,
}

impl Grace {
    /// The period of a backend.
    #[must_use]
    pub fn on(&self, backend: &str) -> Duration {
        self.of.get(backend).copied().unwrap_or(self.usual)
    }
}

impl From<Duration> for Grace {
    fn from(usual: Duration) -> Self {
        let of = BTreeMap::new();
        Self { usual, of }
    }
}

/// The last session of a deleted user on a backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct LastSession {
    pub id: SessionId,
    /// Absent where it had not ended when the user was deleted.
    pub ended_at: Option<Timestamp>,
}

/// Who and what uses an account of a host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct AccountUse {
    pub users: Vec<UserId>,
    pub sessions: Vec<SessionId>,
}

/// A person who is signed in in a browser.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct SignInSession {
    pub id: SignInSessionId,
    pub user_id: UserId,
    pub method: SignInMethod,
    pub created_at: Timestamp,
    pub auth_time: Timestamp,
    pub last_active_at: Timestamp,
    pub expires_at: Timestamp,
    pub ended_at: Option<Timestamp>,
    pub end_reason: Option<String>,
    pub groups: Vec<String>,
    pub roles: BTreeSet<Role>,
}

/// A sign-in session that is about to be made.
#[derive(Clone)]
pub struct NewSignIn {
    /// The row. The store fills in the roles.
    pub session: SignInSession,
    /// The hash of the cookie.
    pub id_hash: SecretHash,
    /// The hash of the cookie that the browser still had.
    pub previous: Option<SecretHash>,
    /// Whether a reported group gives the administrator role.
    pub group_administrator: bool,
    /// The most live sessions of a user.
    pub most: u32,
    /// What the person signed in with.
    pub with: SignedInWith,
}

/// What a person signed in with. The transaction of the sign-in session
/// judges it again, because an administrator can take it away meanwhile.
#[derive(Clone)]
pub enum SignedInWith {
    /// A password of the Studio: the local identity and the hash that was
    /// checked.
    Password(LoginIdentityId, String),
    /// Another method, with the key of the account there and what the method
    /// proposes for the host account.
    #[allow(missing_docs)]
    External {
        account_key: String,
        posix_names: Vec<KeptName>,
        proposed_uid: Option<u32>,
        proposed_gid: Option<u32>,
    },
}

/// The numbers that the method of a sign-in proposed for the host account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ProposedIds {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// What became of a new token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenAdded {
    /// It exists.
    Added,
    /// Another token has the id.
    IdTaken,
    /// The owner has the most live tokens.
    CapReached,
    /// The owner is disabled, gone, or not an administrator for the scope.
    OwnerRefused,
    /// The grant is not approved any more, because another poll had it.
    GrantGone,
}

/// An API token without its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ApiTokenRow {
    pub id: ApiTokenId,
    pub user_id: UserId,
    pub label: String,
    pub scopes: BTreeSet<Scope>,
    pub secret_hash: SecretHash,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
}

/// The state of a device grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum DeviceGrantState {
    Pending,
    Approved,
    Denied,
    /// The token was handed out.
    Consumed,
    Expired,
}

/// A sign-in of the command line that waits for a browser (SIGN-10).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct DeviceGrant {
    pub id: DeviceGrantId,
    pub device_code_hash: SecretHash,
    pub user_code: Option<String>,
    pub scopes: BTreeSet<Scope>,
    pub label: String,
    pub source_address: String,
    pub state: DeviceGrantState,
    pub approver_id: Option<UserId>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub poll_interval_secs: u32,
    pub last_poll_at: Option<Timestamp>,
}

/// What a failure counter counts (SIGN-11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ThrottleKind {
    Pair,
    Address,
    UserCode,
}

/// A failure counter with the rule that it follows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counter {
    /// What it counts.
    pub kind: ThrottleKind,
    /// Its key.
    pub subject: String,
    /// When it says to wait.
    pub rule: ThrottleRule,
}

/// The rules of SIGN-10 and SIGN-11. All times are whole seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum ThrottleRule {
    /// A delay that doubles with each failure from the `free`th on. Without
    /// a window the failures are kept for an hour after the last delay.
    Delay {
        free: u32,
        max_delay: u64,
        window: Option<u64>,
    },
    /// At most `most` failures in a window.
    Cap { most: u32, window: u64 },
}

/// A step that a browser makes once (DATA-02, `flow_steps`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct FlowStep {
    pub id_hash: SecretHash,
    pub kind: FlowStepKind,
    pub user_id: Option<UserId>,
    pub source_address: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
    /// The binding of the kind. Never a secret in clear.
    pub values: Value,
}

/// The kinds of a step in this stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum FlowStepKind {
    PasswordChange,
    Handoff,
    /// A sign-in on its way through a provider.
    Oidc,
    /// The way for the bytes of one SSH connection.
    SshStream,
}

/// The host account that a user has on a backend.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct IdentityPin {
    pub user_id: UserId,
    pub backend: String,
    pub account: Account,
    pub source: IdentitySource,
    pub pinned_at: Timestamp,
}

/// What a start wants on a backend where the Studio gives the ids (SIGN-12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allocation {
    /// Who starts.
    pub user_id: UserId,
    /// The backend.
    pub backend: String,
    /// The account name. Without one it is `u` and the uid.
    pub name: Option<String>,
    /// The first and the last uid that may be given.
    pub range: (u32, u32),
}

/// The object row of one generation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct SessionObject {
    pub session_id: SessionId,
    pub generation: u32,
    pub backend: String,
    pub object_name: ObjectName,
    pub nonce: Option<String>,
    /// `None` only in a row of a version without marks.
    pub start_mark: Option<StartMark>,
    pub needs: Vec<Protection>,
    pub status: ObjectRowStatus,
    pub identity: Option<PosixIdentity>,
    pub created_at: Timestamp,
    pub removed_at: Option<Timestamp>,
    pub extension: Extension,
}

/// What the parts that an operator adds have to remember about a generation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extension {
    /// What the script of the session type returned for this start. It is run
    /// once, and the session keeps the answer.
    pub scripted: Option<Returned>,
    /// The hooks of the start with how far each is.
    pub start_hooks: Vec<StartHook>,
    /// When the hooks of the stop began, which they do once.
    pub stop_hooks_started_at: Option<Timestamp>,
}

/// Everything that a start writes at once.
#[derive(Clone, Debug)]
pub struct NewSession {
    /// The row, in the state `pending` with the intent `start`.
    pub session: Session,
    /// The object row of the first generation.
    pub object: SessionObject,
    /// The first row of the history.
    pub event: SessionEvent,
    /// The most sessions of the owner. `None` is no limit.
    pub cap: Option<u32>,
    /// Whether the owner may have no other session on this backend.
    pub alone: bool,
    /// The answer to keep for the idempotency key of the request.
    pub kept: Option<KeptAnswer>,
    /// Who asks. Where their sign-in or token has ended, nothing is written
    /// and the answer is `auth.session_expired` or `auth.invalid_token`.
    pub by: Option<Proof>,
}

/// A change of the object row of one generation. `None` leaves a column.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ObjectChange {
    pub generation: u32,
    pub nonce: Option<String>,
    pub start_mark: Option<StartMark>,
    pub needs: Option<Vec<Protection>>,
    pub status: Option<ObjectRowStatus>,
    pub identity: Option<PosixIdentity>,
    /// With T15 only: as [`Extension::scripted`].
    pub scripted: Option<Returned>,
    pub start_hooks: Option<Vec<StartHook>>,
    /// With T15 only: as [`NewSession::alone`].
    pub alone: bool,
    /// The first that is recorded stays.
    pub stop_hooks_started_at: Option<Timestamp>,
}

/// A change of a session row. The store asks the table of transitions
/// (LIFE-03) again inside the transaction, raises `row_version`, and writes
/// the row of the history.
///
/// What a transition means for the other rows is done here, so that no caller
/// can forget it:
///
/// - the intent becomes the one of the new state, and `none` in a state in
///   which nothing is in progress;
/// - a stop or a delete marks every object row that is not removed
///   `removing`, and its end (T8, and T17 by the Studio) marks them
///   `removed`. A forced T17 leaves them as they are;
/// - T15 marks the older object rows `stale`, adds the row of the new
///   generation, revokes the secrets of the old one and deletes the start-up
///   tails that are too old;
/// - T17 deletes every start-up tail of the session.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct SessionChange {
    pub id: SessionId,
    /// The version that the decision was made on.
    pub row_version: i64,
    pub step: Step,
    pub actor: EventActor,
    pub event_id: SessionEventId,
    /// With a transition that begins an operation: its time and actor, where
    /// they are not the ones of this change. Otherwise the new counters.
    pub intent: Option<IntentChange>,
    /// With T15 the new row: `start_mark`, `needs`, `identity`,
    /// `scripted` and `start_hooks` of the new generation.
    pub object: Option<ObjectChange>,
    /// Why the content cookies of the session end, where they do:
    /// [`ContentCookie::STOPPED`], [`ContentCookie::RESUMED`] or a word of
    /// the caller.
    pub end_content_access: Option<String>,
    /// Whether every secret of an agent of the session is revoked.
    pub revoke_agent: bool,
    /// Who asks, as in [`NewSession::by`], where the change needs it: a
    /// resume, and an administrator. With T15 a disabled owner is
    /// `access.denied` also without it.
    pub by: Option<Proof>,
}

/// How a session row moves.
#[derive(Clone, Debug)]
pub enum Step {
    /// A transition of the table. T15 raises the generation, adds its object
    /// row and deletes the start-up tails that are too old.
    Transition(Transition, StateReason),
    /// Another reason in the same state: a step of a start, or another detail
    /// of the same reason. Only the first adds a row to the history.
    Reason(StateReason),
    /// The state stays and only the intent or the object changes.
    Same,
}

/// Another intent of a session, or other counters of the same one.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct IntentChange {
    pub intent: Intent,
    pub at: Option<Timestamp>,
    pub actor: Option<EventActor>,
    pub attempts: u32,
    pub last_error: Option<LastError>,
}

/// Which sessions a list holds. An empty list is no filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct SessionFilter {
    pub owner: Option<UserId>,
    pub states: Vec<SessionState>,
    pub backend: Option<String>,
    pub session_type: Option<String>,
}

/// A stored secret of an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct AgentCredential {
    pub id: AgentCredentialId,
    pub session_id: SessionId,
    pub generation: u32,
    pub kind: AgentSecretKind,
    pub secret_hash: SecretHash,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub replaced_by: Option<AgentCredentialId>,
}

/// What became of the wish for a fresh launch token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchToken {
    /// The one before it can still be used, until then.
    Stands(Timestamp),
    /// The fresh one is kept, and the one before it is void.
    Renewed,
    /// The generation gets no other: an agent has used one, all were revoked,
    /// it had as many as it may have, or the session does not start any more.
    Closed,
}

/// The stored start-up tail of one generation, with its secrets masked.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct StartupLog {
    pub session_id: SessionId,
    pub generation: u32,
    pub tail: Value,
    pub truncated: bool,
    pub updated_at: Timestamp,
}

/// The object rows of a backend that are not removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveObjects {
    /// Each with its session.
    pub rows: Vec<(Session, SessionObject)>,
    /// The ids of the sessions that are left out, because one of their rows
    /// cannot be read. Their objects belong to a session all the same.
    pub unreadable: HashSet<String>,
}

/// What a reconcile pass saw and has not acted on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Finding {
    pub key: String,
    pub class: String,
    pub first_seen_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub listings_seen: u32,
    pub removing_since: Option<Timestamp>,
}

/// The right of a browser to one session host or port host (ORIG-04).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ContentCookie {
    pub id_hash: SecretHash,
    pub user_id: UserId,
    pub session_id: SessionId,
    pub generation: u32,
    /// The port, for the cookie of a port host. It is no right to the session
    /// host, nor to another port.
    pub port: Option<u16>,
    pub sign_in_session_id: SignInSessionId,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub revoked_cause: Option<String>,
}

impl ContentCookie {
    /// The cause of a revocation by a stop. With [`Self::RESUMED`] it lets
    /// the proxy tell a program that still holds the cookie the state of the
    /// session; every other cause is a plain refusal (REQP-01).
    pub const STOPPED: &'static str = "stop";
    /// The cause of a revocation by a resume.
    pub const RESUMED: &'static str = "resume";
}

/// Everything that the proxy reads for one request to a session host, from
/// one point in time (ORIG-05). What does not exist is `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ContentAccess {
    pub cookie: Option<ContentCookie>,
    pub sign_in: Option<SignInSession>,
    pub user: Option<User>,
    pub session: Option<Session>,
}

/// How a request to the content host finds its session.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct ContentQuery {
    pub handle: Handle,
    pub cookie: Option<SecretHash>,
}

/// Whether a grant still stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantState {
    /// It was not taken back. It can have expired.
    Live,
    /// Its owner took it back.
    Revoked,
    /// Its session stopped, resumed or was deleted.
    Ended,
}

/// The share of a port with one audience (DOM-09).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct PortGrant {
    pub id: PortGrantId,
    pub session_id: SessionId,
    pub generation: u32,
    pub port: u16,
    pub audience: Audience,
    /// For the audience `named`, and empty for the others.
    pub principals: Vec<Member>,
    /// A public link always has one.
    pub expires_at: Option<Timestamp>,
    pub state: GrantState,
    pub created_at: Timestamp,
    /// Of the credential of a public link.
    pub credential: Option<SecretHash>,
}

impl PortGrant {
    /// Whether its end has passed.
    #[must_use]
    pub fn is_expired(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|end| end <= now)
    }
}

/// The right of a visitor who went on past the warning page of a public link
/// (LINK-02).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct LinkCookie {
    pub id_hash: SecretHash,
    pub grant: PortGrantId,
    pub session_id: SessionId,
    pub generation: u32,
    /// The label of the port host.
    pub port_host: String,
    pub created_at: Timestamp,
    /// The end of the grant.
    pub expires_at: Timestamp,
}

/// How a request to a port host finds what decides it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct PortQuery {
    pub handle: Handle,
    pub port: u16,
    pub cookie: Option<SecretHash>,
    pub link: Option<LinkProof>,
}

/// What a visitor of a public link shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkProof {
    /// The credential in the address.
    Credential(SecretHash),
    /// The cookie that was given for it.
    Cookie(SecretHash),
}

/// Everything that the proxy reads for one request to a port host, from one
/// point in time (SHAR-05).
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct PortAccess {
    pub content: ContentAccess,
    /// The owner of the session, whose groups give the ceiling.
    pub owner: Option<User>,
    /// The grants of the port in the generation of the session, in every
    /// state.
    pub grants: Vec<PortGrant>,
    /// The grant that the proof names, whatever its host and state.
    pub link: Option<PortGrant>,
    /// The cookie, where the proof is one.
    pub link_cookie: Option<LinkCookie>,
}

/// A live grant with what `check` compares it with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingGrant {
    /// The grant.
    pub grant: PortGrant,
    /// The groups of the owner of the session.
    pub owner_groups: Vec<String>,
}

/// A kept answer to a create (API-03). It holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct KeptAnswer {
    pub principal: UserId,
    pub operation: String,
    pub key: String,
    pub request_digest: String,
    pub answer: Value,
    pub expires_at: Timestamp,
}

/// Which audit events a list holds (API-03).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct AuditFilter {
    pub kinds: Vec<AuditKind>,
    pub actor: Option<UserId>,
    pub subject_kind: Option<SubjectKind>,
    pub subject: Option<String>,
    pub outcome: Option<Outcome>,
    pub reason: Option<String>,
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
    pub seq_from: Option<i64>,
    pub seq_to: Option<i64>,
    /// Oldest first.
    pub ascending: bool,
}

/// The times that the cleanup keeps records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Retention {
    /// `None` while the hold is on.
    pub audit: Option<std::time::Duration>,
    /// The absolute limit of a sign-in session. It decides the reason word of
    /// one that is ended here.
    pub session_max: std::time::Duration,
    pub session_tombstone: std::time::Duration,
    pub sign_in_session: std::time::Duration,
    pub token: std::time::Duration,
    pub deleted_user_name: std::time::Duration,
}
