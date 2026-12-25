//! The repository traits. Every refusal is an [`Error`] with a registered
//! code; `store.unavailable` is the store's own.

use crate::model::*;
use openseat_studio_types::audit::{AuditEvent, NewAuditEvent};
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{
    AgentCredentialId, AuditEventId, DeviceGrantId, InstallationId, InstanceId, LoginIdentityId,
    SessionId, SignInSessionId, UserId,
};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::{ApiTokenId, SecretHash};
use openseat_studio_types::session::{Session, SessionEvent};
use openseat_studio_types::{Handle, Timestamp};

/// The events of a change.
pub type Events = Vec<NewAuditEvent>;

/// Declares a trait whose methods give boxed futures, so that a store can
/// stand behind `Arc<dyn Store>`.
macro_rules! repository {
    ($( $(#[$tdoc:meta])* trait $trait:ident {
        $( $(#[$doc:meta])* fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty; )*
    } )*) => { $(
        $(#[$tdoc])*
        pub trait $trait: Send + Sync {
            $( $(#[$doc])* fn $name(&self, $($arg: $ty),*) -> BoxFuture<'_, Result<$out>>; )*
        }
    )* };
}

repository! {
    /// The installation, its lease and the cleanup.
    trait Installation {
        /// The id of the installation. It never changes.
        fn installation_id() -> InstallationId;
        /// What `check` and the status page show.
        fn facts() -> StoreFacts;
        /// Takes the lease where nobody holds it. `None` is `store.lease_held`.
        fn take_lease(holder: InstanceId, ttl: std::time::Duration, now: Timestamp) -> Option<Lease>;
        /// Renews the lease. `false` means that it is lost.
        fn renew_lease(lease: Lease, ttl: std::time::Duration, now: Timestamp) -> bool;
        /// Ends the lease at an orderly stop.
        fn release_lease(lease: Lease, now: Timestamp) -> ();
        /// Ends the sign-in sessions past their limit and deletes what its
        /// retention has let go, in small transactions (DATA-06). Gives the
        /// number of rows by table.
        fn clean_up(retention: Retention, now: Timestamp) -> Vec<(String, u64)>;
    }

    /// The audit log.
    trait Audit {
        /// Writes events that belong to no other change: a refusal, or a
        /// read of an administrator.
        fn record(events: Events, now: Timestamp) -> ();
        /// The events after a number, in the order of the filter.
        fn audit_events(filter: AuditFilter, page: Page<i64>) -> Vec<AuditEvent>;
        /// One event.
        fn audit_event(id: AuditEventId) -> Option<AuditEvent>;
        /// How many events a filter holds, and the number of the last event
        /// of the log at the same moment.
        fn count_audit_events(filter: AuditFilter) -> (i64, i64);
    }

    /// Users and their login identities.
    trait Users {
        /// Adds a user with a first login identity. A name that is taken is
        /// `request.invalid`, an identity that is taken `user.identity_taken`.
        fn create_user(user: User, identity: LoginIdentity, events: Events, now: Timestamp) -> ();
        /// One user.
        fn user(id: UserId) -> Option<User>;
        /// The user and the identity of an account key.
        fn user_of_identity(method: SignInMethod, account_key: String) -> Option<(User, LoginIdentity)>;
        /// Users by name.
        fn users(name: Option<String>, disabled: Option<bool>, page: Page<String>) -> Vec<User>;
        /// The login identities of a user.
        fn login_identities(user: UserId) -> Vec<LoginIdentity>;
        /// Changes a user. Another version than the one given is
        /// `request.precondition_failed`.
        fn change_user(id: UserId, row_version: Option<i64>, change: UserChange, events: Events, now: Timestamp) -> User;
        /// Adds a login identity.
        fn link_identity(identity: LoginIdentity, events: Events, now: Timestamp) -> ();
        /// Removes one. The last one stays.
        fn unlink_identity(user: UserId, identity: LoginIdentityId, events: Events, now: Timestamp) -> ();
        /// Sets a password and ends the sign-in sessions of the user but one.
        fn set_password(identity: LoginIdentityId, password: NewPassword, keep: Option<SignInSessionId>, events: Events, now: Timestamp) -> ();
        /// Removes a user and writes the tombstone, with everything that
        /// DATA-05 puts into the same transaction.
        fn delete_user(tombstone: DeletedUser, events: Events, now: Timestamp) -> ();
        /// The tombstone of a deleted user.
        fn deleted_user(id: UserId) -> Option<DeletedUser>;
    }

    /// Browser sign-ins, their counters and their single steps.
    trait SignIns {
        /// Adds a sign-in session; above `most` live ones the oldest ends.
        fn create_sign_in(session: SignInSession, id_hash: SecretHash, most: u32, events: Events, now: Timestamp) -> ();
        /// The sign-in session of a cookie, also an ended one.
        fn sign_in(id_hash: SecretHash) -> Option<(SignInSession, User)>;
        /// Moves the idle end of a session.
        fn touch_sign_in(id: SignInSessionId, last_active_at: Timestamp, expires_at: Timestamp) -> ();
        /// Ends one session of a user, and its content cookies.
        fn end_sign_in(user: UserId, id: SignInSessionId, reason: String, events: Events, now: Timestamp) -> bool;
        /// Ends every session of a user.
        fn end_sign_ins(user: UserId, reason: String, events: Events, now: Timestamp) -> u32;
        /// The live sessions of a user, the newest first.
        fn sign_ins(user: UserId, now: Timestamp, page: Page<SignInSessionId>) -> Vec<SignInSession>;
        /// The failures that a counter holds.
        fn failures(kind: ThrottleKind, subject: String) -> Vec<Timestamp>;
        /// Adds a failure and drops those before `keep_from`.
        fn add_failure(kind: ThrottleKind, subject: String, at: Timestamp, keep_from: Timestamp) -> Vec<Timestamp>;
        /// Forgets the failures of a counter.
        fn clear_failures(kind: ThrottleKind, subject: String) -> ();
        /// Keeps a step.
        fn create_step(step: FlowStep) -> ();
        /// Reads a step without using it.
        fn step(id_hash: SecretHash) -> Option<FlowStep>;
        /// Uses a step. Of two requests with one value only one gets it.
        fn use_step(id_hash: SecretHash, now: Timestamp) -> Option<FlowStep>;
        /// Replaces the values of a used step.
        fn note_step(id_hash: SecretHash, values: serde_json::Value) -> ();
    }

    /// API tokens and the device flow.
    trait Tokens {
        /// Adds a token. Above `most` live ones it is `request.invalid`.
        fn create_token(token: ApiTokenRow, most: u32, events: Events, now: Timestamp) -> ();
        /// The token of an id with its owner.
        fn token(id: ApiTokenId) -> Option<(ApiTokenRow, User)>;
        /// Notes a use.
        fn touch_token(id: ApiTokenId, at: Timestamp) -> ();
        /// Revokes a token of a user. `false` where it was revoked before.
        fn revoke_token(user: UserId, id: ApiTokenId, events: Events, now: Timestamp) -> bool;
        /// The tokens of a user, the newest first.
        fn tokens(user: UserId, page: Page<ApiTokenId>) -> Vec<ApiTokenRow>;
        /// Adds a device grant, within a cap for all and one for an address.
        fn create_grant(grant: DeviceGrant, most: u32, most_of_address: u32, now: Timestamp) -> ();
        /// The grant of a device code.
        fn grant_of_device(device_code_hash: SecretHash) -> Option<DeviceGrant>;
        /// The pending grant of a user code.
        fn grant_of_code(user_code: String, now: Timestamp) -> Option<DeviceGrant>;
        /// Approves or denies a pending grant. `false` where it is not
        /// pending any more.
        fn decide_grant(id: DeviceGrantId, approver: UserId, approve: bool, events: Events, now: Timestamp) -> bool;
        /// Notes a poll and the interval from then on.
        fn note_poll(id: DeviceGrantId, at: Timestamp, interval_secs: u32) -> ();
        /// Turns an approved grant into a token, once.
        fn consume_grant(id: DeviceGrantId, token: ApiTokenRow, most: u32, events: Events, now: Timestamp) -> bool;
    }

    /// The host accounts of users.
    trait Pins {
        /// The pin of a user on a backend.
        fn pin(user: UserId, backend: String) -> Option<IdentityPin>;
        /// Every pin of a user.
        fn pins(user: UserId) -> Vec<IdentityPin>;
        /// Pins an account, or confirms the pin that stands. Another account
        /// than the pinned one is `identity.changed`; an account of
        /// another user is `identity.mapping_conflict`.
        fn pin_identity(pin: IdentityPin, events: Events, now: Timestamp) -> IdentityPin;
        /// Removes a pin. `false` where there was none.
        fn clear_pin(user: UserId, backend: String, events: Events, now: Timestamp) -> bool;
    }

    /// Sessions, their objects and their history. Every write stands under
    /// the lease that this store took (RECN-02 rule 6).
    trait Sessions {
        /// Adds a session with its first object row and its first event
        /// (T1). The cap of the owner is counted in the same transaction and
        /// is `session.limit_reached`. A kept answer that stands already for
        /// its key is `request.idempotency_conflict`: another request with the
        /// key came first.
        fn create_session(new: NewSession, events: Events, now: Timestamp) -> ();
        /// One session.
        fn session(id: SessionId) -> Option<Session>;
        /// The session of a host label.
        fn session_of_handle(handle: Handle) -> Option<Session>;
        /// Sessions, the newest first.
        fn sessions(filter: SessionFilter, page: Page<SessionId>) -> Vec<Session>;
        /// Moves a session. `None` where its row changed since it was read:
        /// the caller reads and decides again.
        fn change_session(change: SessionChange, events: Events, now: Timestamp) -> Option<Session>;
        /// The history of a session, the oldest first.
        fn session_events(id: SessionId) -> Vec<SessionEvent>;
        /// The object row of one generation.
        fn object(session: SessionId, generation: u32) -> Option<SessionObject>;
        /// The object rows of a session.
        fn objects(session: SessionId) -> Vec<SessionObject>;
        /// Every object row of a backend that is not removed.
        fn live_objects(backend: String) -> Vec<(Session, SessionObject)>;
        /// Changes the object row of a generation and leaves the session row
        /// as it is.
        fn change_object(session: SessionId, change: ObjectChange, now: Timestamp) -> ();
        /// Replaces the start-up tail of a generation.
        fn put_startup_log(log: StartupLog) -> ();
        /// The start-up tail of a generation.
        fn startup_log(session: SessionId, generation: u32) -> Option<StartupLog>;
        /// Every finding of the reconcile passes.
        fn findings() -> Vec<Finding>;
        /// Adds or replaces findings and forgets others, by key and class,
        /// with the events of both.
        fn change_findings(put: Vec<Finding>, drop: Vec<(String, String)>, events: Events, now: Timestamp) -> ();
    }

    /// The secrets of agents, by hash. A secret is live until its
    /// `revoked_at`, which can lie in the future, and its `expires_at`.
    trait AgentCredentials {
        /// Keeps a launch token and voids every unused one of the same
        /// generation before it (AGNT-02 step 1).
        fn add_agent_credential(credential: AgentCredential) -> ();
        /// The secrets whose hash begins like this one. The caller compares
        /// the whole hash in constant time.
        fn agent_credentials(lookup: [u8; 8]) -> Vec<AgentCredential>;
        /// Keeps the first session credential that a launch token gives, and
        /// revokes one that an earlier use of the token gave and nobody
        /// confirmed. `false` where the token is not usable any more.
        fn first_agent_credential(token: AgentCredentialId, credential: AgentCredential, now: Timestamp) -> bool;
        /// Keeps the next credential, and revokes the one before it that was
        /// to replace the same old one. `false` where the old one is revoked.
        fn rotate_agent_credential(old: AgentCredentialId, new: AgentCredential, now: Timestamp) -> bool;
        /// Notes that the agent holds a credential: the launch token that
        /// gave it is used, and the credential that it replaces ends after
        /// the overlap.
        fn confirm_agent_credential(new: AgentCredentialId, now: Timestamp) -> ();
        /// Revokes the secrets of a session.
        fn revoke_agent_credentials(session: SessionId, events: Events, now: Timestamp) -> u32;
    }

    /// The rights of browsers to session hosts.
    trait ContentCookies {
        /// Keeps a cookie and gives its end, which is the end of the sign-in
        /// session that it was made from, and `cookie.expires_at` at most.
        /// Where that sign-in has ended, nothing is kept and the answer is
        /// `None`.
        fn create_content_cookie(cookie: ContentCookie, events: Events, now: Timestamp) -> Option<Timestamp>;
        /// What decides one request, read at one point in time.
        fn content_access(query: ContentQuery) -> ContentAccess;
    }

    /// Kept answers to creates.
    trait Idempotency {
        /// The answer of a key that has not expired.
        fn kept_answer(principal: UserId, operation: String, key: String, now: Timestamp) -> Option<KeptAnswer>;
        /// Keeps an answer. `false` where one stands already for the key: the
        /// first answer stands.
        fn keep_answer(kept: KeptAnswer, now: Timestamp) -> bool;
    }
}

/// The whole store.
pub trait Store:
    Installation
    + Audit
    + Users
    + SignIns
    + Tokens
    + Pins
    + Sessions
    + AgentCredentials
    + ContentCookies
    + Idempotency
{
}

impl<
    T: Installation
        + Audit
        + Users
        + SignIns
        + Tokens
        + Pins
        + Sessions
        + AgentCredentials
        + ContentCookies
        + Idempotency,
> Store for T
{
}

/// The failure of the store itself. The cause goes to the log and never into
/// an answer.
pub(crate) fn unavailable(cause: impl std::fmt::Display) -> Error {
    tracing::error!(%cause, "the store failed");
    Error::of(openseat_studio_types::ErrorCode::StoreUnavailable)
}
