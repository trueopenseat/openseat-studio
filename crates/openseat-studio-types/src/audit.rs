//! Audit events: the envelope and the register of kinds (CONV-05, AUDT-02).

use crate::id::{AuditEventId, RequestId, UserId};
use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;

/// How an audited act ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It was done.
    Success,
    /// A rule refused it.
    Denied,
    /// It could not be done or decided.
    Failed,
}

impl Outcome {
    /// The word as it stands in the log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failed => "failed",
        }
    }
}

/// What kind of thing an event is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum SubjectKind {
    Audit,
    Backend,
    Backup,
    Build,
    DeviceGrant,
    Environment,
    Identity,
    Policy,
    Port,
    Repository,
    Session,
    SessionType,
    SignInSession,
    Store,
    Token,
    User,
}

macro_rules! kinds {
    ($( $variant:ident => $text:literal, $subject:ident, [$($outcome:ident),*]; )*) => {
        /// The kind of an event. The register holds the kinds of every stage.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum AuditKind {
            $( #[doc = concat!("`", $text, "`")] #[serde(rename = $text)] $variant, )*
        }

        impl AuditKind {
            /// Every kind, in the order of the alphabet.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )* ];

            /// The name as it stands in the log.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $( Self::$variant => $text, )* }
            }

            /// What the events of the kind are about.
            #[must_use]
            pub const fn subject(self) -> SubjectKind {
                match self { $( Self::$variant => SubjectKind::$subject, )* }
            }

            /// The outcomes that the kind can have.
            #[must_use]
            pub const fn outcomes(self) -> &'static [Outcome] {
                match self { $( Self::$variant => &[ $( Outcome::$outcome, )* ], )* }
            }
        }
    };
}

kinds! {
    AgentRefused => "agent.refused", Session, [Denied];
    AgentRevoked => "agent.revoked", Session, [Success, Denied];
    AuditExported => "audit.exported", Audit, [Success, Denied, Failed];
    AuditPurged => "audit.purged", Audit, [Success, Failed];
    AuditViewed => "audit.viewed", Audit, [Success, Denied];
    BackendExternalRestarted => "backend.external_restarted", Backend, [Success];
    BackendNetworkEvidenceRecorded => "backend.network_evidence_recorded", Backend, [Success, Denied, Failed];
    BackupCreated => "backup.created", Backup, [Success, Denied, Failed];
    DefinitionRefused => "definition.refused", SessionType, [Denied];
    DeviceGrantApproved => "device_grant.approved", DeviceGrant, [Success, Denied, Failed];
    EnvironmentPropertyRefused => "environment.property_refused", Environment, [Denied];
    HelperCanaryEvidenceWritten => "helper.canary_evidence_written", Session, [Success, Failed];
    HelperHomeCreated => "helper.home_created", Identity, [Success, Failed];
    HelperHomeRemovalRefused => "helper.home_removal_refused", Identity, [Denied];
    HelperHomeRemoved => "helper.home_removed", Identity, [Success, Failed];
    HelperRefused => "helper.refused", Identity, [Denied];
    HookRan => "hook.ran", Session, [Success, Failed];
    IdentityPinCleared => "identity.pin_cleared", Identity, [Success, Denied, Failed];
    IdentityPinned => "identity.pinned", Identity, [Success, Failed];
    IdentityRefused => "identity.refused", Identity, [Denied];
    PolicyDecided => "policy.decided", Session, [Success, Denied];
    PolicyExplained => "policy.explained", Policy, [Success, Denied];
    PortAdmissionRefused => "port.admission_refused", Port, [Denied];
    PortShared => "port.shared", Port, [Success, Denied, Failed];
    PortUnshared => "port.unshared", Port, [Success, Denied, Failed];
    PublicLinkExchanged => "public_link.exchanged", Port, [Success, Denied];
    RepositoryBuilt => "repository.built", Build, [Success, Denied, Failed];
    RepositoryCloned => "repository.cloned", Repository, [Success, Denied, Failed];
    RepositoryCredentialRevoked => "repository.credential_revoked", User, [Success, Denied, Failed];
    RepositoryCredentialStored => "repository.credential_stored", User, [Success, Denied, Failed];
    RepositoryImageRemoved => "repository.image_removed", Build, [Success, Failed];
    RepositoryLifecycleFailed => "repository.lifecycle_failed", Session, [Failed];
    RepositoryRecoveryStarted => "repository.recovery_started", Session, [Success, Denied, Failed];
    RestoreCompleted => "restore.completed", Backup, [Success, Denied, Failed];
    RoleAssigned => "role.assigned", User, [Success, Denied, Failed];
    SessionAdopted => "session.adopted", Session, [Success, Failed];
    SessionDeleted => "session.deleted", Session, [Success, Denied, Failed];
    SessionFailed => "session.failed", Session, [Success];
    SessionKeepAliveGranted => "session.keep_alive_granted", Session, [Success, Denied];
    SessionLaunched => "session.launched", Session, [Success, Denied, Failed];
    SessionListed => "session.listed", Session, [Success, Denied];
    SessionLost => "session.lost", Session, [Success];
    SessionOpened => "session.opened", Session, [Success];
    SessionOrphanFound => "session.orphan_found", Session, [Success];
    SessionOrphanRemoved => "session.orphan_removed", Session, [Success, Failed];
    SessionResumed => "session.resumed", Session, [Success, Denied, Failed];
    SessionStopped => "session.stopped", Session, [Success, Denied, Failed];
    SessionViewed => "session.viewed", Session, [Success, Denied];
    SessionWarned => "session.warned", Session, [Success];
    SignInSessionCreated => "sign_in_session.created", SignInSession, [Success, Denied, Failed];
    SignInSessionEnded => "sign_in_session.ended", SignInSession, [Success];
    SshConnected => "ssh.connected", Session, [Success, Failed];
    SshRefused => "ssh.refused", Session, [Denied];
    StorageCleanupRemoved => "storage.cleanup_removed", Identity, [Success, Denied, Failed];
    StorageCleanupReported => "storage.cleanup_reported", Identity, [Success, Denied, Failed];
    StoreMigrated => "store.migrated", Store, [Success, Failed];
    TokenCreated => "token.created", Token, [Success, Denied, Failed];
    TokenRevoked => "token.revoked", Token, [Success, Denied, Failed];
    UpgradePrepared => "upgrade.prepared", Store, [Success, Denied, Failed];
    UserCreated => "user.created", User, [Success, Denied, Failed];
    UserDeleted => "user.deleted", User, [Success, Denied, Failed];
    UserDisabled => "user.disabled", User, [Success, Denied, Failed];
    UserLinked => "user.linked", User, [Success, Denied, Failed];
    UserPasswordChanged => "user.password_changed", User, [Success, Denied, Failed];
    UserUpdated => "user.updated", User, [Success, Denied, Failed];
    UserViewed => "user.viewed", User, [Success, Denied];
}

impl fmt::Display for AuditKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who did what an event records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// Nobody known: a request with no accepted credential, or a command on
    /// the server host.
    Anonymous,
    /// A rule of the operator.
    Policy,
    /// The Studio itself.
    System,
    /// A user.
    User,
}

/// The actor of an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// The kind of actor.
    pub kind: ActorKind,
    /// The user, and null for every other kind.
    pub id: Option<UserId>,
}

impl Actor {
    /// Nobody known.
    pub const ANONYMOUS: Self = Self {
        kind: ActorKind::Anonymous,
        id: None,
    };
    /// The Studio itself.
    pub const SYSTEM: Self = Self {
        kind: ActorKind::System,
        id: None,
    };

    /// A user.
    #[must_use]
    pub const fn user(id: UserId) -> Self {
        Self {
            kind: ActorKind::User,
            id: Some(id),
        }
    }
}

/// The subject of an event. The id is text because a token, a backend and a
/// session type are not named by a UUID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// The kind of subject.
    pub kind: SubjectKind,
    /// The id, and null where there is none.
    pub id: Option<String>,
}

/// An event before the store gives it its number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAuditEvent {
    /// The kind.
    pub kind: AuditKind,
    /// Who acted.
    pub actor: Actor,
    /// The id of the subject. Its kind follows from the kind of the event.
    pub subject: Option<String>,
    /// How the act ended.
    pub outcome: Outcome,
    /// An error code or a registered reason word.
    pub reason: Option<String>,
    /// The request that caused the event.
    pub request_id: Option<RequestId>,
    /// The address that the request came from.
    pub source_addr: Option<String>,
    /// Facts of the kind. Never a secret, and a user name only in the members
    /// `name`, `account_key` and `ssh_user` (DL-308).
    pub detail: Map<String, Value>,
}

impl NewAuditEvent {
    /// Adds the account that a pin got.
    #[must_use]
    pub fn with_account(self, account: &crate::identity::Account) -> Self {
        self.with("uid", account.uid)
            .with("gid", account.gid)
            .with("name", account.name.clone())
    }

    /// An event with no reason, request or detail yet.
    #[must_use]
    pub fn new(kind: AuditKind, actor: Actor, outcome: Outcome) -> Self {
        debug_assert!(
            kind.outcomes().contains(&outcome),
            "{kind} has no outcome {outcome:?}"
        );
        Self {
            kind,
            actor,
            subject: None,
            outcome,
            reason: None,
            request_id: None,
            source_addr: None,
            detail: Map::new(),
        }
    }

    /// Names the subject.
    #[must_use]
    pub fn about(mut self, id: impl fmt::Display) -> Self {
        self.subject = Some(id.to_string());
        self
    }

    /// Gives the reason.
    #[must_use]
    pub fn because(mut self, reason: impl fmt::Display) -> Self {
        self.reason = Some(reason.to_string());
        self
    }

    /// Names the request and where it came from.
    #[must_use]
    pub fn from_request(mut self, id: RequestId, source_addr: Option<String>) -> Self {
        self.request_id = Some(id);
        self.source_addr = source_addr;
        self
    }

    /// Adds one fact.
    #[must_use]
    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.detail.insert(name.to_owned(), value.into());
        self
    }
}

/// A stored event: the eleven fields and no other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    /// The id.
    pub id: AuditEventId,
    /// The place in the log. Readers order by it and not by the time.
    pub seq: i64,
    /// When the event was written.
    pub created_at: Timestamp,
    /// The kind.
    pub kind: AuditKind,
    /// Who acted.
    pub actor: Actor,
    /// What it is about.
    pub subject: Subject,
    /// How the act ended.
    pub outcome: Outcome,
    /// An error code or a registered reason word.
    pub reason: Option<String>,
    /// The request that caused it.
    pub request_id: Option<RequestId>,
    /// The address that the request came from.
    pub source_addr: Option<String>,
    /// Facts of the kind.
    pub detail: Map<String, Value>,
}

impl AuditEvent {
    /// The digest of the policy that decided, where a policy did.
    #[must_use]
    pub fn policy_digest(&self) -> Option<&str> {
        self.detail.get("policy_digest").and_then(Value::as_str)
    }
}

/// What every surface says beside a recorded decision, which is never made
/// again: whether its policy is the one that is loaded now (OPS-02).
#[must_use]
pub fn decided_under(recorded: &str, loaded: Option<&str>) -> &'static str {
    match loaded {
        Some(loaded) if loaded == recorded => {
            "The policy that decided this is the one that is loaded now."
        }
        Some(_) => {
            "This was decided under another policy than the one that is loaded now. It is shown as it was decided then."
        }
        None => {
            "This was decided under a policy, and none is loaded now. It is shown as it was decided then."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_register_holds_every_kind_once() {
        assert_eq!(AuditKind::ALL.len(), 66);
        for pair in AuditKind::ALL.windows(2) {
            assert!(pair[0].as_str() < pair[1].as_str());
        }
        for kind in AuditKind::ALL {
            assert!(!kind.outcomes().is_empty());
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
        }
    }

    #[test]
    fn the_envelope_has_eleven_fields() {
        let event = AuditEvent {
            id: AuditEventId::new(),
            seq: 1,
            created_at: Timestamp::from_millis(0),
            kind: AuditKind::SessionStopped,
            actor: Actor::SYSTEM,
            subject: Subject {
                kind: AuditKind::SessionStopped.subject(),
                id: None,
            },
            outcome: Outcome::Success,
            reason: None,
            request_id: None,
            source_addr: None,
            detail: Map::new(),
        };
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 11);
        assert_eq!(
            value["actor"],
            serde_json::json!({"kind": "system", "id": null})
        );
        assert_eq!(serde_json::from_value::<AuditEvent>(value).unwrap(), event);
    }
}
