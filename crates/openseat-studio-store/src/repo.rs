//! The repository traits. Every refusal is an [`Error`] with a registered
//! code; `store.unavailable` is the store's own.

use crate::backup::BackupRecord;
use crate::model::*;
use crate::watch::Watched;
use openseat_studio_types::audit::{Actor, AuditEvent, NewAuditEvent};
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{
    AgentCredentialId, AuditEventId, DeviceGrantId, InstallationId, InstanceId, LoginIdentityId,
    PortGrantId, SessionId, SignInSessionId, UserId,
};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::kubernetes::evidence::NetworkEvidence;
use openseat_studio_types::kubernetes::homes::KeptHome;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::{ApiTokenId, SecretHash};
use openseat_studio_types::session::{Session, SessionEvent, SessionState};
use openseat_studio_types::{Handle, Timestamp};

/// The events of a change.
pub type Events = Vec<NewAuditEvent>;

/// Declares a trait whose methods give boxed futures, so that a store can
/// stand behind `Arc<dyn Store>`, and has a [`Watched`] store pass each call on.
macro_rules! repository {
    ($( $(#[$tdoc:meta])* trait $trait:ident {
        $( $(#[$doc:meta])* fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty; )*
    } )*) => { $(
        $(#[$tdoc])*
        pub trait $trait: Send + Sync {
            $( $(#[$doc])* fn $name(&self, $($arg: $ty),*) -> BoxFuture<'_, Result<$out>>; )*
        }

        impl $trait for Watched {
            $( fn $name(&self, $($arg: $ty),*) -> BoxFuture<'_, Result<$out>> {
                self.measured(stringify!($name), $trait::$name(self.store(), $($arg),*))
            } )*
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
        /// Brings the schema to the version of this program, before anything
        /// is served. Only the holder of the lease does it (DATA-03).
        fn prepare(now: Timestamp) -> ();
        /// What tells apart the keys that this store was served with, and
        /// none before the first server.
        fn key_fingerprint() -> Option<String>;
        /// Puts another fingerprint in the place of `old`, for the holder of
        /// the lease. `false` where that is not there any more.
        fn replace_key_fingerprint(old: Option<String>, new: String) -> bool;
        /// Takes the lease where nobody holds it, or where this holder does
        /// and does not know it, because the answer was lost. So nothing that
        /// needs the lease may run in this process. The epoch is a new one
        /// each time. `None` is `store.lease_held`.
        fn take_lease(holder: InstanceId, ttl: std::time::Duration, now: Timestamp) -> Option<Lease>;
        /// Takes the lease from a holder that has stopped without a word,
        /// while the row is still as it was `seen`. `None` where it moved.
        /// The caller has seen it so for the whole life of a lease (DL-382).
        fn take_still_lease(seen: Lease, holder: InstanceId, ttl: std::time::Duration, now: Timestamp) -> Option<Lease>;
        /// Renews the lease. `false` means that it is lost.
        fn renew_lease(lease: Lease, ttl: std::time::Duration, now: Timestamp) -> bool;
        /// Waits until a change is refused, or was since the last wait,
        /// because another instance has the lease.
        fn lease_refused() -> ();
        /// Ends the lease at an orderly stop.
        fn release_lease(lease: Lease, now: Timestamp) -> ();
        /// Ends the sign-in sessions past their limit and deletes what its
        /// retention has let go, in small transactions (DATA-06). Gives the
        /// number of rows by table.
        fn clean_up(retention: Retention, now: Timestamp) -> Vec<(String, u64)>;
    }

    /// What a backup and an upgrade note and ask (OPS-03, OPS-04).
    trait Upkeep {
        /// The last backup that was made.
        fn last_backup() -> Option<BackupRecord>;
        /// Remembers a backup in the place of the one before.
        fn record_backup(backup: BackupRecord, events: Events, now: Timestamp) -> ();
        /// The version of the program that serves the store.
        fn serving_version() -> String;
        /// Whether that program can go on with the store once this one has
        /// brought it to its own version.
        fn rolls_back() -> bool;
        /// Lets no session start until the drain is closed. `false` where it
        /// was open.
        fn open_drain(events: Events, now: Timestamp) -> bool;
        /// The reverse. `false` where it was not open.
        fn close_drain(events: Events, now: Timestamp) -> bool;
        /// The sessions that have an object or are about to change.
        fn undrained() -> Vec<Undrained>;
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
    ///
    /// `by` is who asks, and none for a command of the server host. Where the
    /// sign-in or the token has ended by the time of the change, nothing
    /// changes and the answer is `auth.session_expired` or
    /// `auth.invalid_token`; without the role that it needs `access.denied`.
    trait Users {
        /// Adds a user with a first login identity. A name that is taken is
        /// `request.invalid`, an identity that is taken `user.identity_taken`.
        fn create_user(user: User, identity: LoginIdentity, by: Option<Proof>, events: Events, now: Timestamp) -> ();
        /// One user.
        fn user(id: UserId) -> Option<User>;
        /// The user and the identity of an account key.
        fn user_of_identity(method: SignInMethod, account_key: String) -> Option<(User, LoginIdentity)>;
        /// Whether another account key of the method shares one of the two
        /// parts `first|second` with this one.
        fn half_known(method: SignInMethod, account_key: String) -> bool;
        /// Users by name.
        fn users(name: Option<String>, disabled: Option<bool>, page: Page<String>) -> Vec<User>;
        /// The login identities of a user.
        fn login_identities(user: UserId) -> Vec<LoginIdentity>;
        /// Changes a user. A version that is none of those given is
        /// `request.precondition_failed`.
        fn change_user(id: UserId, row_versions: Option<Vec<i64>>, change: UserChange, by: Option<Proof>, events: Events, now: Timestamp) -> User;
        /// Adds a login identity.
        fn link_identity(identity: LoginIdentity, by: Option<Proof>, events: Events, now: Timestamp) -> ();
        /// Removes one. The last one stays.
        fn unlink_identity(user: UserId, identity: LoginIdentityId, by: Option<Proof>, events: Events, now: Timestamp) -> ();
        /// Sets a password, ends the live sign-in sessions of the user and
        /// revokes the tokens.
        fn set_password(change: PasswordChange, events: Events, now: Timestamp) -> ();
        /// Sets a one-time password for somebody else, with the same end of
        /// what the user has.
        fn reset_password(identity: LoginIdentityId, password: NewPassword, by: Option<Proof>, events: Events, now: Timestamp) -> ();
        /// Replaces the hash of an unchanged password. Nothing happens where
        /// the stored hash is not `old` any more.
        fn rehash_password(identity: LoginIdentityId, old: String, new: String) -> ();
        /// Removes a user and writes the tombstone, with everything that
        /// DATA-05 puts into the same transaction.
        fn delete_user(user: UserId, actor: Actor, grace: Grace, by: Option<Proof>, events: Events, now: Timestamp) -> DeletedUser;
        /// The tombstone of a deleted user.
        fn deleted_user(id: UserId) -> Option<DeletedUser>;
    }

    /// The storage that deleted users left (HOME-04). Only a command of the
    /// server host uses it.
    trait HomeCleanups {
        /// The deleted users with a cleanup entry that is not closed.
        fn open_home_cleanups() -> Vec<DeletedUser>;
        /// Every way in which a user signs in.
        fn every_login_identity() -> Vec<LoginIdentity>;
        /// Who has the uid or the name of an account by a pin, and the
        /// sessions that have not ended and run as it or belong to `user`.
        fn account_use(user: UserId, uid: u32, name: String) -> AccountUse;
        /// Notes something in the open entry of a user on a backend. For a
        /// claim it makes the entry where the deletion made none. One that is
        /// closed is `storage.cleanup_refused`.
        fn mark_home_cleanup(user: UserId, backend: String, mark: CleanupMark, events: Events, now: Timestamp) -> ();
        /// Closes the entry of a user on a backend. One that is not open is
        /// `storage.cleanup_refused`.
        fn close_home_cleanup(user: UserId, backend: String, events: Events, now: Timestamp) -> ();
    }

    /// Browser sign-ins, their counters and their single steps.
    trait SignIns {
        /// Writes the groups, the times and the end of a live sign-in session
        /// as they are given, and the groups with the user too. An
        /// authenticating proxy says both again at every request (SIGN-06).
        fn follow_proxy(session: SignInSession, now: Timestamp) -> ();
        /// Adds a sign-in session with its roles and groups, and names the
        /// roles in the first event. The session of the same browser ends,
        /// and above `most` live ones the oldest. A user who is disabled is
        /// `auth.not_permitted`, a password that was changed since it was
        /// checked is `auth.invalid_credentials`, and an account of another
        /// method that is not linked to the user any more is
        /// `identity.unmapped`.
        fn create_sign_in(new: NewSignIn, events: Events, now: Timestamp) -> SignInSession;
        /// The sign-in session of a cookie, also an ended one.
        fn sign_in(id_hash: SecretHash) -> Option<(SignInSession, User)>;
        /// Moves the idle end of a session.
        fn touch_sign_in(id: SignInSessionId, last_active_at: Timestamp, expires_at: Timestamp) -> ();
        /// Ends one session of a user, and its content cookies. `None` where
        /// the user has no such session, `false` where it had ended.
        fn end_sign_in(user: UserId, id: SignInSessionId, reason: String, events: Events, now: Timestamp) -> Option<bool>;
        /// Ends every live session of a user, and denies the device grants
        /// that the user approved. The one event that is given is
        /// written for each of them. `by` is judged again where somebody else
        /// asks for it.
        fn end_sign_ins(user: UserId, reason: String, by: Option<Proof>, events: Events, now: Timestamp) -> u32;
        /// The live sessions of a user, the newest first.
        fn sign_ins(user: UserId, now: Timestamp, page: Page<SignInSessionId>) -> Vec<SignInSession>;
        /// What the newest sign-in of a user by a method proposed, also where
        /// that sign-in has ended. `None` where the store has none any more.
        fn proposed_ids(user: UserId, method: SignInMethod) -> Option<ProposedIds>;
        /// Computes the stored end of every session that has not ended again,
        /// for limits that may have changed.
        fn recompute_sign_in_ends(idle: std::time::Duration, max: std::time::Duration) -> ();
        /// Counts an attempt in every counter at once, before it is judged.
        /// Where one of them says to wait, the answer is the seconds and
        /// nothing is counted (SIGN-11).
        fn reserve_attempt(counters: Vec<Counter>, now: Timestamp) -> Option<u64>;
        /// Takes back what [`SignIns::reserve_attempt`] counted at `at`.
        fn undo_attempt(counters: Vec<Counter>, at: Timestamp) -> ();
        /// Counts a failure that nothing delays.
        fn add_failure(counter: Counter, at: Timestamp) -> ();
        /// Forgets the failures of a counter.
        fn clear_failures(kind: ThrottleKind, subject: String) -> ();
        /// Keeps a step.
        fn create_step(step: FlowStep) -> ();
        /// Keeps the step of a sign-in that goes to a provider. Where the
        /// address holds `most` live ones, the answer is the seconds until
        /// the oldest ends, and nothing is kept (SIGN-11).
        fn start_flow(step: FlowStep, most: u32) -> Option<u64>;
        /// Keeps the step of a forced change, as the only one of its user.
        /// `false` where the password that was checked is not the stored one
        /// any more.
        fn open_password_change(step: FlowStep, identity: LoginIdentityId, checked: String) -> bool;
        /// Reads a step without using it.
        fn step(id_hash: SecretHash) -> Option<FlowStep>;
        /// Uses a step. Of two requests with one value only one gets it. A
        /// sealed verifier in it is erased by this, and only the answer has it.
        fn use_step(id_hash: SecretHash, now: Timestamp) -> Option<FlowStep>;
        /// Replaces the values of a used step.
        fn note_step(id_hash: SecretHash, values: serde_json::Value) -> ();
    }

    /// API tokens and the device flow.
    trait Tokens {
        /// Adds a token, unless the owner has `most` live ones.
        fn create_token(token: ApiTokenRow, most: u32, by: Proof, events: Events, now: Timestamp) -> TokenAdded;
        /// The token of an id with its owner, and whether the owner is an
        /// administrator now, by hand or by a live sign-in session.
        fn token(id: ApiTokenId, now: Timestamp) -> Option<(ApiTokenRow, User, bool)>;
        /// How many live tokens a user has.
        fn live_tokens(user: UserId, now: Timestamp) -> u32;
        /// Notes a use.
        fn touch_token(id: ApiTokenId, at: Timestamp) -> ();
        /// Revokes a token of a user. `false` where it was revoked before.
        /// `by` is judged again where it is not the owner who asks.
        fn revoke_token(user: UserId, id: ApiTokenId, by: Option<Proof>, events: Events, now: Timestamp) -> bool;
        /// The tokens of a user, the newest first.
        fn tokens(user: UserId, page: Page<ApiTokenId>) -> Vec<ApiTokenRow>;
        /// Adds a device grant, within a cap for all and one for an address.
        /// `false` where another pending grant has the user code.
        fn create_grant(grant: DeviceGrant, most: u32, most_of_address: u32, now: Timestamp) -> bool;
        /// The grant of a device code, and whether this poll came too early.
        /// The poll is noted, and an early one makes the interval longer.
        fn poll_grant(device_code_hash: SecretHash, now: Timestamp) -> Option<(DeviceGrant, bool)>;
        /// The pending grant of a user code.
        fn grant_of_code(user_code: String, now: Timestamp) -> Option<DeviceGrant>;
        /// Approves or denies a pending grant. `false` where it is not
        /// pending any more.
        fn decide_grant(id: DeviceGrantId, by: Proof, approve: bool, events: Events, now: Timestamp) -> bool;
        /// Turns an approved grant into a token, once. Where the approver may
        /// not have the token any more, the grant ends as denied.
        fn consume_grant(id: DeviceGrantId, token: ApiTokenRow, most: u32, events: Events, now: Timestamp) -> TokenAdded;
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
        /// Gives the pin of a user on a backend of allocated ids. Without one
        /// it pins the uid that the user has from another such backend, or
        /// else the next one that nobody ever had, and adds the account to
        /// the events. The range with none left is
        /// `identity.allocation_exhausted`, a pin of another kind
        /// `identity.changed`, a name of another user
        /// `identity.mapping_conflict`, and a user who is gone
        /// `access.denied`.
        fn allocate_identity(want: Allocation, events: Events, now: Timestamp) -> IdentityPin;
        /// Removes a pin. `false` where there was none. `by` is judged again,
        /// and is none for a command of the server host. The user has no
        /// allocated uid any more where the pin held one.
        /// It goes with what is known of a home claim there.
        fn clear_pin(user: UserId, backend: String, by: Option<Proof>, events: Events, now: Timestamp) -> bool;
        /// The home claim that the user of a pin got on a cluster, as it was
        /// seen last. None where there never was one.
        fn kept_home(user: UserId, backend: String) -> Option<KeptHome>;
        /// Keeps what is known of it. Without a pin nothing is kept.
        fn keep_home(user: UserId, backend: String, home: KeptHome) -> ();
    }

    /// Sessions, their objects and their history. Every write stands under
    /// the lease that this store took (RECN-02 rule 6).
    trait Sessions {
        /// Adds a session with its first object row and its first event
        /// (T1). The cap of the owner is counted in the same transaction and
        /// is `session.limit_reached`, as is another session of theirs on a
        /// backend where they may have one alone. A kept answer that stands already for
        /// its key is `request.idempotency_conflict`: another request with the
        /// key came first.
        fn create_session(new: NewSession, events: Events, now: Timestamp) -> ();
        /// One session.
        fn session(id: SessionId) -> Option<Session>;
        /// The session of a host label.
        fn session_of_handle(handle: Handle) -> Option<Session>;
        /// Sessions, the newest first. A row that cannot be read is left out
        /// and reported once in the log, so that it stops no other session.
        fn sessions(filter: SessionFilter, page: Page<SessionId>) -> Vec<Session>;
        /// How many sessions each backend has in each state, by the name of
        /// the backend. A pair without a session is left out, and so are rows
        /// whose state is unknown, which are reported once in the log.
        fn session_counts() -> Vec<(String, SessionState, u64)>;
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
        fn live_objects(backend: String) -> LiveObjects;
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
        /// Keeps a fresh launch token where the one before it expired unused,
        /// or is `unreached`, which never came to its agent, and voids that one.
        /// A generation gets `most` in all.
        fn renew_launch_token(fresh: AgentCredential, unreached: Option<AgentCredentialId>, most: u32, now: Timestamp) -> LaunchToken;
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

    /// The shares of ports, and the visitors of public links.
    trait Sharing {
        /// The grants of the generation of a session that nobody took back,
        /// by port and audience. An expired one is among them.
        fn port_grants(session: SessionId, generation: u32) -> Vec<PortGrant>;
        /// One grant, in any state.
        fn port_grant(id: PortGrantId) -> Option<PortGrant>;
        /// Which of these groups nobody has.
        fn unknown_groups(groups: Vec<String>) -> Vec<String>;
        /// Shares a port, in the place of the grant that the audience had.
        /// Where the session does not run in this generation any more the
        /// answer is `sharing.not_shareable`, and where it has `most` other
        /// live grants `sharing.grant_limit_reached`.
        fn share_port(grant: PortGrant, most: u32, by: Proof, events: Events, now: Timestamp) -> ();
        /// Takes a grant back. `false` where it was not live any more.
        fn revoke_grant(id: PortGrantId, by: Proof, events: Events, now: Timestamp) -> bool;
        /// Keeps the cookie of a visitor. `false` where the grant is gone.
        /// Where it has `most` already, nothing is written and the answer is
        /// `sharing.link_rate_limited`.
        fn create_link_cookie(cookie: LinkCookie, most: u32, events: Events, now: Timestamp) -> bool;
        /// What decides one request to a port host.
        fn port_access(query: PortQuery) -> PortAccess;
        /// Every live grant of a session that runs, for `check`.
        fn standing_grants() -> Vec<StandingGrant>;
    }

    /// The network tests that the operator recorded (KINS-04).
    trait NetworkTests {
        /// The newest test of a backend.
        fn network_evidence(backend: String) -> Option<NetworkEvidence>;
        /// Keeps a test in the place of the one before it.
        fn record_network_evidence(backend: String, evidence: NetworkEvidence, events: Events, now: Timestamp) -> ();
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
    + Upkeep
    + Audit
    + Users
    + HomeCleanups
    + SignIns
    + Tokens
    + Pins
    + Sessions
    + AgentCredentials
    + ContentCookies
    + Sharing
    + NetworkTests
    + Idempotency
{
}

impl<
    T: Installation
        + Upkeep
        + Audit
        + Users
        + HomeCleanups
        + SignIns
        + Tokens
        + Pins
        + Sessions
        + AgentCredentials
        + ContentCookies
        + Sharing
        + NetworkTests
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
