//! The one error type and the register of its codes (CONV-04).
//!
//! Every refusal and failure has a stable code of the form
//! `<area>.<reason>`, and a fault that says who has to act.

use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;

/// The result of an operation of the Studio.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Who has to act for the error to go away.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    /// The sender of the request.
    Caller,
    /// The author of the session's environment.
    Environment,
    /// The person who runs the Studio.
    Operator,
    /// The Studio itself.
    Studio,
}

macro_rules! codes {
    ($( $variant:ident => $text:literal, $http:expr, $fault:ident, $title:literal; )*) => {
        /// A stable error code. The register holds the codes of every stage.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum ErrorCode {
            $( #[doc = $title] #[serde(rename = $text)] $variant, )*
        }

        impl ErrorCode {
            /// Every code, in the order of the register.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )* ];

            /// The code as it stands in answers, events and logs.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $( Self::$variant => $text, )* }
            }

            /// The HTTP status, or `None` for a code that never answers a
            /// request.
            #[must_use]
            pub const fn http_status(self) -> Option<u16> {
                match self { $( Self::$variant => $http, )* }
            }

            /// Who has to act.
            #[must_use]
            pub const fn fault(self) -> Fault {
                match self { $( Self::$variant => Fault::$fault, )* }
            }

            /// One sentence that is true for every occurrence of the code.
            #[must_use]
            pub const fn title(self) -> &'static str {
                match self { $( Self::$variant => $title, )* }
            }
        }
    };
}

codes! {
    AccessDenied => "access.denied", Some(403), Caller, "You are not allowed to do this.";
    AgentAlreadyConnected => "agent.already_connected", Some(409), Caller, "This session already has a connected agent.";
    AgentCredentialRevoked => "agent.credential_revoked", Some(401), Caller, "The session credential is not accepted.";
    AgentLaunchTokenInvalid => "agent.launch_token_invalid", Some(401), Caller, "The launch token is not accepted.";
    AgentNotConnected => "agent.not_connected", Some(503), Environment, "The session's agent is not connected.";
    AgentProtocolError => "agent.protocol_error", None, Caller, "The agent connection broke the protocol and was closed.";
    AgentStreamRefused => "agent.stream_refused", Some(502), Caller, "The agent did not open the stream.";
    AgentVersionUnsupported => "agent.version_unsupported", Some(426), Caller, "The agent speaks no protocol version that this server supports.";
    AgentWrongSession => "agent.wrong_session", Some(403), Caller, "The agent does not belong to the session it named.";
    ApiVersionUnsupported => "api.version_unsupported", Some(404), Caller, "This API version does not exist or is no longer supported.";
    AuthBrokerUnavailable => "auth.broker_unavailable", Some(503), Operator, "Sign-in with a host account is not available now.";
    AuthDeviceDenied => "auth.device_denied", Some(400), Caller, "The sign-in request was refused.";
    AuthDeviceExpired => "auth.device_expired", Some(400), Caller, "The sign-in request has expired.";
    AuthDevicePending => "auth.device_pending", Some(400), Caller, "The sign-in request waits for approval.";
    AuthFlowInvalid => "auth.flow_invalid", Some(400), Caller, "This sign-in step is not valid any more; start again.";
    AuthInsufficientScope => "auth.insufficient_scope", Some(403), Caller, "The API token does not have the scope this needs.";
    AuthInvalidCredentials => "auth.invalid_credentials", Some(401), Caller, "The user name or the password is wrong.";
    AuthInvalidToken => "auth.invalid_token", Some(401), Caller, "The API token is not accepted.";
    AuthNotPermitted => "auth.not_permitted", Some(403), Caller, "This account may not sign in here.";
    AuthOriginRefused => "auth.origin_refused", Some(403), Caller, "The request did not come from the Studio's own pages.";
    AuthPamTimeout => "auth.pam_timeout", Some(503), Operator, "The host did not check the account in time.";
    AuthPasswordExpired => "auth.password_expired", Some(403), Caller, "The password of the host account has expired; change it on the host.";
    AuthRateLimited => "auth.rate_limited", Some(429), Caller, "Too many attempts; wait before you try again.";
    AuthReauthRequired => "auth.reauth_required", Some(401), Caller, "Sign in again to do this.";
    AuthSamlRefused => "auth.saml_refused", Some(403), Caller, "The answer of the identity provider was refused.";
    AuthSessionExpired => "auth.session_expired", Some(401), Caller, "You are not signed in, or your sign-in has ended.";
    AuthSlowDown => "auth.slow_down", Some(400), Caller, "The device request was polled too early; wait longer between polls.";
    BackupInvalid => "backup.invalid", Some(422), Operator, "The backup is damaged or incomplete.";
    ConfigBackendName => "config.backend_name", None, Operator, "A backend name is not valid or is used twice.";
    ConfigBadValue => "config.bad_value", None, Operator, "A configuration value is not valid.";
    ConfigDefaultBackend => "config.default_backend", None, Operator, "The configuration needs exactly one default backend.";
    ConfigFileUnreadable => "config.file_unreadable", None, Operator, "The configuration file cannot be read.";
    ConfigMissingKey => "config.missing_key", None, Operator, "A required configuration key is missing.";
    ConfigParseError => "config.parse_error", None, Operator, "The configuration file is not valid TOML.";
    ConfigRenamedKey => "config.renamed_key", None, Operator, "A configuration key has a new name.";
    ConfigSecretFileMissing => "config.secret_file_missing", None, Operator, "A secret file does not exist or cannot be read.";
    ConfigSecretFileMode => "config.secret_file_mode", None, Operator, "A secret file can be read by other accounts.";
    ConfigUnknownKey => "config.unknown_key", None, Operator, "The configuration holds a key that does not exist.";
    ConfigUnsafeNeedsFlag => "config.unsafe_needs_flag", None, Operator, "An unsafe setting needs the flag that acknowledges it.";
    EnvironmentBuildFailed => "environment.build_failed", Some(422), Environment, "The image of the environment could not be built.";
    EnvironmentBuilderUnavailable => "environment.builder_unavailable", Some(503), Operator, "The builder of environments is not available.";
    EnvironmentCloneCredentialRefused => "environment.clone_credential_refused", Some(403), Caller, "The clone credential is not accepted.";
    EnvironmentCloneFailed => "environment.clone_failed", Some(422), Caller, "The repository could not be cloned.";
    EnvironmentComposeUnsupported => "environment.compose_unsupported", Some(422), Environment, "Compose configurations are not supported.";
    EnvironmentConfigInvalid => "environment.config_invalid", Some(422), Environment, "The devcontainer configuration is not valid.";
    EnvironmentConfigNotFound => "environment.config_not_found", Some(422), Environment, "No devcontainer configuration was found.";
    EnvironmentFeatureNotAllowed => "environment.feature_not_allowed", Some(422), Environment, "A devcontainer Feature is not allowed.";
    EnvironmentForbiddenProperty => "environment.forbidden_property", Some(422), Environment, "The environment asks for something that is never granted.";
    EnvironmentImageNotAvailable => "environment.image_not_available", Some(503), Operator, "An image that the session needs is not available.";
    EnvironmentLifecycleFailed => "environment.lifecycle_failed", Some(422), Environment, "A lifecycle command of the environment failed.";
    EnvironmentProcessBackendRefused => "environment.process_backend_refused", Some(422), Caller, "This backend cannot run a repository environment.";
    EnvironmentRepositoryDisabled => "environment.repository_disabled", Some(403), Caller, "Starting from a repository is switched off.";
    EnvironmentSessionUserRefused => "environment.session_user_refused", Some(422), Environment, "The user that the environment names is not allowed.";
    ExtensionVersionUnsupported => "extension.version_unsupported", None, Operator, "An extension uses a contract version that is not supported.";
    HelperBadRequest => "helper.bad_request", None, Studio, "The launch helper refused a malformed request.";
    HookFailed => "hook.failed", Some(502), Environment, "A start hook failed.";
    IdentityAccountExpired => "identity.account_expired", Some(403), Operator, "The host account has expired.";
    IdentityAccountLocked => "identity.account_locked", Some(403), Operator, "The host account is locked.";
    IdentityAllocationExhausted => "identity.allocation_exhausted", Some(503), Operator, "No user number is left to give out.";
    IdentityChanged => "identity.changed", Some(403), Operator, "The host account no longer matches the one recorded for this user.";
    IdentityDirectoryUnavailable => "identity.directory_unavailable", Some(503), Operator, "The account directory does not answer.";
    IdentityGroupNotAllowed => "identity.group_not_allowed", Some(403), Operator, "The host account is in none of the allowed groups.";
    IdentityHomeMissing => "identity.home_missing", Some(403), Operator, "The home directory does not exist.";
    IdentityHomeNotOwned => "identity.home_not_owned", Some(403), Operator, "The home directory is not safe to use for this account.";
    IdentityMappingConflict => "identity.mapping_conflict", Some(403), Operator, "This host account cannot be given to this user.";
    IdentityNoAccount => "identity.no_account", Some(403), Operator, "This user has no host account here.";
    IdentitySubidMissing => "identity.subid_missing", Some(403), Operator, "The host account has no usable subordinate id ranges.";
    IdentityUidRefused => "identity.uid_refused", Some(403), Operator, "The number of the host account is not allowed.";
    IdentityUnmapped => "identity.unmapped", Some(403), Operator, "This sign-in belongs to no user of the Studio.";
    InternalUnexpected => "internal.unexpected", Some(500), Studio, "The Studio failed unexpectedly.";
    KubernetesAdmissionBoundaryBroken => "kubernetes.admission_boundary_broken", None, Operator, "The cluster's admission rule does not hold.";
    KubernetesClusterTooOld => "kubernetes.cluster_too_old", None, Operator, "The cluster version is not supported.";
    KubernetesNetworkPolicyUnverified => "kubernetes.network_policy_unverified", None, Operator, "The cluster's network policy could not be verified.";
    KubernetesRoleInsufficient => "kubernetes.role_insufficient", None, Operator, "The Studio's rights in the cluster are not as required.";
    LauncherBackendNotAllowed => "launcher.backend_not_allowed", Some(403), Caller, "You may not use this backend.";
    LauncherObjectConflict => "launcher.object_conflict", Some(409), Operator, "Something else already uses the name of this session's object.";
    LauncherProtectionMissing => "launcher.protection_missing", Some(503), Operator, "A protection the launch needs cannot be enforced.";
    LauncherStartFailed => "launcher.start_failed", Some(502), Operator, "The backend could not start the session.";
    LauncherStopFailed => "launcher.stop_failed", Some(502), Operator, "The backend could not stop or remove the session.";
    LauncherUnavailable => "launcher.unavailable", Some(503), Operator, "The backend cannot be reached now.";
    ListenerAddressInUse => "listener.address_in_use", None, Operator, "The listen address is already in use.";
    OfflineArtefactMissing => "offline.artefact_missing", Some(503), Operator, "Something that is needed is not in the local mirror.";
    PamdBadRequest => "pamd.bad_request", None, Studio, "The sign-in broker refused an unknown operation.";
    PolicyDenied => "policy.denied", Some(403), Caller, "The launch policy does not allow this session.";
    PresetNotOffered => "preset.not_offered", Some(403), Caller, "This preset is not offered to you.";
    PresetProfileNotOffered => "preset.profile_not_offered", Some(422), Caller, "The preset does not offer this resource profile.";
    PresetTypeNotOffered => "preset.type_not_offered", Some(422), Caller, "The preset does not offer this session type.";
    PresetUnknown => "preset.unknown", Some(422), Caller, "There is no preset of this name.";
    ProfileUnknown => "profile.unknown", Some(422), Caller, "There is no resource profile of this name.";
    ProxyHandoffInvalid => "proxy.handoff_invalid", Some(400), Caller, "The link to the session is not valid any more; open it again.";
    ProxyLadderRefused => "proxy.ladder_refused", Some(503), Operator, "This installation's domain setup does not allow this.";
    ProxyOriginMismatch => "proxy.origin_mismatch", Some(403), Caller, "The request came from another site.";
    ProxyRateLimited => "proxy.rate_limited", Some(429), Caller, "Too many refused requests; wait before you try again.";
    ProxySessionNotRunning => "proxy.session_not_running", Some(409), Caller, "The session is not running.";
    ProxyUpstreamInvalid => "proxy.upstream_invalid", Some(502), Environment, "The session's product gave an answer that is not valid.";
    RequestCsrfRefused => "request.csrf_refused", Some(403), Caller, "The form has expired; load the page again.";
    RequestIdempotencyConflict => "request.idempotency_conflict", Some(409), Caller, "The idempotency key was already used for another request.";
    RequestInvalid => "request.invalid", Some(400), Caller, "The request is not valid.";
    RequestPreconditionFailed => "request.precondition_failed", Some(412), Caller, "The object has changed since you read it.";
    RestoreRefused => "restore.refused", None, Operator, "The restore was refused.";
    RoleLastAdministrator => "role.last_administrator", Some(409), Caller, "This would leave the Studio without an administrator.";
    ScriptEvaluationFailed => "script.evaluation_failed", Some(422), Environment, "The definition script failed.";
    ScriptLimitExceeded => "script.limit_exceeded", Some(422), Environment, "The definition script used more than its limit.";
    ScriptLoadRefused => "script.load_refused", Some(422), Environment, "The definition script tried to load a module.";
    ServerAlreadyRunning => "server.already_running", None, Operator, "Another server already uses this data directory.";
    SessionDraining => "session.draining", Some(503), Operator, "No session can start while the Studio is being upgraded.";
    SessionHomeUnsupported => "session.home_unsupported", Some(400), Caller, "This kind of home is not supported.";
    SessionInvalidTransition => "session.invalid_transition", Some(409), Caller, "The session's state does not allow this.";
    SessionKeepAliveRefused => "session.keep_alive_refused", Some(409), Caller, "The session cannot be kept alive longer.";
    SessionLimitReached => "session.limit_reached", Some(429), Caller, "You have the most sessions that are allowed.";
    SessionOperationInProgress => "session.operation_in_progress", Some(409), Caller, "Another operation on this session has not finished.";
    SessionTypeDefinitionInvalid => "session_type.definition_invalid", None, Operator, "A session-type definition is not valid.";
    SessionTypeDisabled => "session_type.disabled", Some(403), Caller, "This session type is not enabled.";
    SessionTypeExtensionNotAllowed => "session_type.extension_not_allowed", Some(422), Environment, "The mirror serves an extension that is not on the list.";
    SessionTypeForbiddenGallery => "session_type.forbidden_gallery", Some(422), Environment, "This extension gallery is not allowed.";
    SessionTypeForbiddenProduct => "session_type.forbidden_product", Some(422), Environment, "This product may not be hosted.";
    SessionTypeGalleryUnavailable => "session_type.gallery_unavailable", None, Operator, "The extension gallery does not answer as expected.";
    SessionTypeUnavailable => "session_type.unavailable", Some(503), Operator, "The product of this session type is not installed in a supported version.";
    SessionTypeUnknown => "session_type.unknown", Some(422), Caller, "There is no session type of this name.";
    SharingAudienceNotAllowed => "sharing.audience_not_allowed", Some(403), Caller, "You may not share with this audience.";
    SharingGrantExpired => "sharing.grant_expired", Some(410), Caller, "This share has expired.";
    SharingGrantLimitReached => "sharing.grant_limit_reached", Some(429), Caller, "The session has the most shares that are allowed.";
    SharingLinkExpired => "sharing.link_expired", Some(410), Caller, "This link has expired.";
    SharingLinkInvalid => "sharing.link_invalid", Some(404), Caller, "This link is not valid.";
    SharingLinkRateLimited => "sharing.link_rate_limited", Some(429), Caller, "This link is used too often; wait before you try again.";
    SharingNotShareable => "sharing.not_shareable", Some(422), Caller, "This port cannot be shared.";
    SharingPrincipalUnknown => "sharing.principal_unknown", Some(422), Caller, "There is no such user or group to share with.";
    SharingPublicDisabled => "sharing.public_disabled", Some(403), Caller, "Public links are switched off.";
    SshAuthenticationFailed => "ssh.authentication_failed", Some(401), Caller, "The SSH sign-in is not accepted.";
    SshChannelRefused => "ssh.channel_refused", None, Caller, "This SSH channel is not allowed.";
    SshDisabled => "ssh.disabled", Some(403), Caller, "SSH access is switched off.";
    SshHostKeyMismatch => "ssh.host_key_mismatch", None, Caller, "The session's SSH host key could not be read.";
    SshIdentityMismatch => "ssh.identity_mismatch", None, Caller, "The SSH user name is not the account of the session.";
    SshLadderRefused => "ssh.ladder_refused", Some(503), Operator, "This installation's domain setup does not allow SSH.";
    SshLimitReached => "ssh.limit_reached", Some(429), Caller, "An SSH limit is reached.";
    SshSessionNotRunning => "ssh.session_not_running", Some(409), Caller, "The session is not running.";
    StorageCleanupFailed => "storage.cleanup_failed", None, Operator, "The storage of a deleted user could not be removed.";
    StorageCleanupRefused => "storage.cleanup_refused", Some(409), Operator, "The storage of the deleted user may not be removed now.";
    StoreKeysDiffer => "store.keys_differ", None, Operator, "This server has other keys than those with which the store was served.";
    StoreLeaseHeld => "store.lease_held", None, Operator, "Another instance of the Studio is active.";
    StoreMigrationFailed => "store.migration_failed", None, Operator, "The database could not be migrated.";
    StoreSchemaNewer => "store.schema_newer", None, Operator, "The database belongs to a newer version of the Studio.";
    StoreUnavailable => "store.unavailable", Some(503), Operator, "The database is not available.";
    UserDeleted => "user.deleted", Some(409), Caller, "This user has been deleted.";
    UserIdentityTaken => "user.identity_taken", Some(409), Caller, "This login identity already belongs to another user.";
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The text is no registered code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownCode;

impl std::str::FromStr for ErrorCode {
    type Err = UnknownCode;
    fn from_str(text: &str) -> std::result::Result<Self, UnknownCode> {
        Self::ALL
            .iter()
            .copied()
            .find(|code| code.as_str() == text)
            .ok_or(UnknownCode)
    }
}

/// A refusal or a failure.
///
/// `message` says what happened this time. Neither it nor `detail` ever
/// holds a password, a token, a cookie or a key (INV-ERR-01). `retry_after`
/// becomes the `Retry-After` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// The stable code.
    pub code: ErrorCode,
    /// The occurrence in one sentence.
    pub message: String,
    /// Facts for a program, by member name.
    pub detail: Map<String, Value>,
    /// When the caller may try again.
    pub retry_after: Option<u64>,
    /// The fault where the occurrence differs from the register, as for uid 0
    /// asked for through a mapping (SIGN-12).
    fault: Option<Fault>,
}

impl Error {
    /// An error with a sentence of its own.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: Map::new(),
            retry_after: None,
            fault: None,
        }
    }

    /// An error with the sentence of its code.
    #[must_use]
    pub fn of(code: ErrorCode) -> Self {
        Self::new(code, code.title())
    }

    /// The answer of a function that is not written yet. It is a failure,
    /// never a success that did nothing.
    #[must_use]
    pub fn unfinished(what: &str) -> Self {
        Self::new(
            ErrorCode::InternalUnexpected,
            format!("{what} is not implemented in this build."),
        )
    }

    /// Adds one fact.
    #[must_use]
    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.detail.insert(name.to_owned(), value.into());
        self
    }

    /// Says after how many seconds the caller may try again.
    #[must_use]
    pub const fn retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }

    /// Names another fault than the one of the register.
    #[must_use]
    pub const fn with_fault(mut self, fault: Fault) -> Self {
        self.fault = Some(fault);
        self
    }

    /// Who has to act.
    #[must_use]
    pub fn fault(&self) -> Fault {
        self.fault.unwrap_or_else(|| self.code.fault())
    }

    /// The HTTP status of an answer with this error. A code that never
    /// answers a request is a defect when it reaches one, so it is 500.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        self.code.http_status().unwrap_or(500)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

/// The error as CONV-04 writes it: in frames, logs and records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorObject {
    /// The stable code.
    pub code: ErrorCode,
    /// Who has to act.
    pub fault: Fault,
    /// What happened, in one sentence.
    pub message: String,
    /// Facts for a program.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub detail: Map<String, Value>,
}

impl From<&Error> for ErrorObject {
    fn from(error: &Error) -> Self {
        Self {
            code: error.code,
            fault: error.fault(),
            message: error.message.clone(),
            detail: error.detail.clone(),
        }
    }
}

impl From<ErrorObject> for Error {
    fn from(object: ErrorObject) -> Self {
        let fault = (object.fault != object.code.fault()).then_some(object.fault);
        Self {
            code: object.code,
            message: object.message,
            detail: object.detail,
            retry_after: None,
            fault,
        }
    }
}

/// The last failure of an operation, as a session keeps it (LIFE-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastError {
    /// The code of the failure.
    pub code: ErrorCode,
    /// When it happened.
    pub at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn the_register_is_complete_and_well_formed() {
        assert_eq!(ErrorCode::ALL.len(), 145);
        let mut seen = HashSet::new();
        for code in ErrorCode::ALL {
            let text = code.as_str();
            let (area, reason) = text.split_once('.').unwrap();
            assert!(!area.is_empty() && !reason.is_empty());
            assert!(
                text.bytes()
                    .all(|b| b.is_ascii_lowercase() || matches!(b, b'.' | b'_'))
            );
            assert!(seen.insert(text), "{text} stands twice");
            assert_eq!(text.parse::<ErrorCode>().unwrap(), *code);
            assert_eq!(serde_json::to_string(code).unwrap(), format!("\"{text}\""));
            assert!(code.title().ends_with('.'));
        }
        assert!("auth.nothing".parse::<ErrorCode>().is_err());
    }

    #[test]
    fn statuses_and_faults_follow_the_register() {
        assert_eq!(ErrorCode::AccessDenied.http_status(), Some(403));
        assert_eq!(ErrorCode::HelperBadRequest.http_status(), None);
        assert_eq!(ErrorCode::HelperBadRequest.fault(), Fault::Studio);
        assert_eq!(
            ErrorCode::LauncherProtectionMissing.fault(),
            Fault::Operator
        );
        assert_eq!(Error::of(ErrorCode::HelperBadRequest).http_status(), 500);
    }

    #[test]
    fn an_error_keeps_its_fault_through_a_frame() {
        let error = Error::of(ErrorCode::IdentityUidRefused)
            .with_fault(Fault::Caller)
            .with("uid", 0);
        let text = serde_json::to_string(&ErrorObject::from(&error)).unwrap();
        let back: Error = serde_json::from_str::<ErrorObject>(&text).unwrap().into();
        assert_eq!(back, error);
        assert_eq!(back.fault(), Fault::Caller);
    }

    #[test]
    fn an_unfinished_function_fails() {
        let error = Error::unfinished("Sign-in");
        assert_eq!(error.http_status(), 500);
        assert!(error.message.contains("not implemented"));
    }
}
