//! The operation table: every operation of the management interface with its
//! paths, its rule of access and its audit kind (INTF-04). The router, the
//! API description, the pages and the command line are checked against it.

use crate::audit::AuditKind;
use crate::authz::Access;

/// The stage of this build. An operation of a later stage has no route, no
/// page and no command.
pub const STAGE: u8 = 2;

/// The operations of later stages that this build has already.
const AHEAD: &[&str] = &[
    "port.list",
    "port.share",
    "port.unshare",
    "ssh.connect",
    "storage.cleanup",
    "policy.get",
    "policy.explain",
    "offline.status",
    "backup.status",
    "backup.create",
    "restore.dry_run",
    "restore.apply",
    "upgrade.prepare",
    "telemetry.status",
    "backend.record_network_evidence",
];

/// An HTTP method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    /// The method as HTTP writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// One row of the table.
#[derive(Clone, Copy, Debug)]
pub struct Operation {
    /// The stable id, which is also the `operationId` of the description.
    pub id: &'static str,
    /// The stage that brings it.
    pub stage: u8,
    /// Its routes. Empty for a command of the server host.
    pub routes: &'static [(Method, &'static str)],
    /// The status of a success. A `DELETE` route beside another method
    /// answers 204.
    pub success: u16,
    /// Who may do it.
    pub access: Access,
    /// The kind of the event that it writes, where it writes one always or
    /// for a part of its callers.
    pub audit: Option<AuditKind>,
}

const fn op(
    id: &'static str,
    stage: u8,
    routes: &'static [(Method, &'static str)],
    success: u16,
    access: Access,
    audit: Option<AuditKind>,
) -> Operation {
    Operation {
        id,
        stage,
        routes,
        success,
        access,
        audit,
    }
}

/// Every operation of every stage.
pub const OPERATIONS: &[Operation] = &[
    op(
        "me.get",
        1,
        &[(Method::Get, "/api/v1/me")],
        200,
        Access::Read,
        None,
    ),
    op(
        "preset.list",
        1,
        &[(Method::Get, "/api/v1/presets")],
        200,
        Access::Read,
        None,
    ),
    op(
        "session_type.list",
        1,
        &[(Method::Get, "/api/v1/session-types")],
        200,
        Access::Read,
        None,
    ),
    op(
        "resource_profile.list",
        1,
        &[(Method::Get, "/api/v1/resource-profiles")],
        200,
        Access::Read,
        None,
    ),
    op(
        "backend.list",
        1,
        &[(Method::Get, "/api/v1/backends")],
        200,
        Access::Read,
        None,
    ),
    op(
        "session.list",
        1,
        &[(Method::Get, "/api/v1/sessions")],
        200,
        Access::ListSessions,
        Some(AuditKind::SessionListed),
    ),
    op(
        "session.get",
        1,
        &[(Method::Get, "/api/v1/sessions/{id}")],
        200,
        Access::ReadSession,
        Some(AuditKind::SessionViewed),
    ),
    op(
        "session.start",
        1,
        &[(Method::Post, "/api/v1/sessions")],
        202,
        Access::StartSession,
        Some(AuditKind::SessionLaunched),
    ),
    op(
        "session.resume",
        1,
        &[(Method::Post, "/api/v1/sessions/{id}/resume")],
        202,
        Access::UseSession,
        Some(AuditKind::SessionResumed),
    ),
    op(
        "session.stop",
        1,
        &[(Method::Post, "/api/v1/sessions/{id}/stop")],
        202,
        Access::ControlSession,
        Some(AuditKind::SessionStopped),
    ),
    op(
        "session.delete",
        1,
        &[(Method::Delete, "/api/v1/sessions/{id}")],
        204,
        Access::ControlSession,
        Some(AuditKind::SessionDeleted),
    ),
    op(
        "session.force_delete",
        1,
        &[(Method::Post, "/api/v1/sessions/{id}/force-delete")],
        200,
        Access::AdministratorFresh,
        Some(AuditKind::SessionDeleted),
    ),
    op(
        "session.agent_revoke",
        1,
        &[(Method::Post, "/api/v1/sessions/{id}/agent/revoke")],
        204,
        Access::Administrator,
        Some(AuditKind::AgentRevoked),
    ),
    op(
        "session.keep_alive",
        2,
        &[(Method::Post, "/api/v1/sessions/{id}/keep-alive")],
        200,
        Access::UseSession,
        Some(AuditKind::SessionKeepAliveGranted),
    ),
    op(
        "session.open",
        1,
        &[(Method::Post, "/api/v1/sessions/{id}/open")],
        200,
        Access::UseSession,
        Some(AuditKind::SessionOpened),
    ),
    op(
        "session.logs",
        1,
        &[(Method::Get, "/api/v1/sessions/{id}/logs")],
        200,
        Access::ReadSession,
        Some(AuditKind::SessionViewed),
    ),
    op(
        "build.get",
        5,
        &[(Method::Get, "/api/v1/sessions/{id}/build")],
        200,
        Access::ReadSession,
        Some(AuditKind::SessionViewed),
    ),
    op(
        "build.log",
        5,
        &[(Method::Get, "/api/v1/sessions/{id}/build/log")],
        200,
        Access::ReadSession,
        None,
    ),
    op(
        "port.list",
        3,
        &[(Method::Get, "/api/v1/sessions/{id}/ports")],
        200,
        Access::ReadSession,
        None,
    ),
    op(
        "port.share",
        3,
        &[(Method::Post, "/api/v1/sessions/{id}/ports/{port}/grants")],
        201,
        Access::UseSession,
        Some(AuditKind::PortShared),
    ),
    op(
        "port.unshare",
        3,
        &[(Method::Delete, "/api/v1/port-grants/{id}")],
        204,
        Access::UseSession,
        Some(AuditKind::PortUnshared),
    ),
    op(
        "ssh.connect",
        3,
        &[(Method::Post, "/api/v1/sessions/{id}/ssh")],
        200,
        Access::UseSession,
        Some(AuditKind::SshConnected),
    ),
    op(
        "repository_credential.list",
        5,
        &[(Method::Get, "/api/v1/repository-credentials")],
        200,
        Access::Read,
        None,
    ),
    op(
        "repository_credential.store",
        5,
        &[(Method::Post, "/api/v1/repository-credentials")],
        201,
        Access::StartSession,
        Some(AuditKind::RepositoryCredentialStored),
    ),
    op(
        "repository_credential.revoke",
        5,
        &[(Method::Delete, "/api/v1/repository-credentials/{id}")],
        204,
        Access::StartSession,
        Some(AuditKind::RepositoryCredentialRevoked),
    ),
    op(
        "token.list",
        1,
        &[(Method::Get, "/api/v1/tokens")],
        200,
        Access::BrowserOnly,
        None,
    ),
    op(
        "token.create",
        1,
        &[(Method::Post, "/api/v1/tokens")],
        201,
        Access::BrowserOnly,
        Some(AuditKind::TokenCreated),
    ),
    op(
        "token.revoke",
        1,
        &[(Method::Delete, "/api/v1/tokens/{id}")],
        204,
        Access::BrowserOnly,
        Some(AuditKind::TokenRevoked),
    ),
    op(
        "sign_in_session.list",
        1,
        &[(Method::Get, "/api/v1/sign-in-sessions")],
        200,
        Access::BrowserOnly,
        None,
    ),
    op(
        "sign_in_session.end",
        1,
        &[(Method::Delete, "/api/v1/sign-in-sessions/{id}")],
        204,
        Access::BrowserOnly,
        Some(AuditKind::SignInSessionEnded),
    ),
    op(
        "password.change",
        1,
        &[(Method::Post, "/api/v1/me/password")],
        200,
        Access::BrowserOnly,
        Some(AuditKind::UserPasswordChanged),
    ),
    op(
        "user.list",
        1,
        &[(Method::Get, "/api/v1/users")],
        200,
        Access::Administrator,
        Some(AuditKind::UserViewed),
    ),
    op(
        "user.get",
        1,
        &[(Method::Get, "/api/v1/users/{id}")],
        200,
        Access::Administrator,
        Some(AuditKind::UserViewed),
    ),
    op(
        "user.create",
        1,
        &[(Method::Post, "/api/v1/users")],
        201,
        Access::Administrator,
        Some(AuditKind::UserCreated),
    ),
    op(
        "user.disable",
        1,
        &[(Method::Post, "/api/v1/users/{id}/disable")],
        200,
        Access::AdministratorFresh,
        Some(AuditKind::UserDisabled),
    ),
    op(
        "user.enable",
        1,
        &[(Method::Post, "/api/v1/users/{id}/enable")],
        200,
        Access::AdministratorFresh,
        Some(AuditKind::UserDisabled),
    ),
    op(
        "user.link",
        1,
        &[(Method::Post, "/api/v1/users/{id}/login-identities")],
        201,
        Access::AdministratorFresh,
        Some(AuditKind::UserLinked),
    ),
    op(
        "user.unlink",
        1,
        &[(
            Method::Delete,
            "/api/v1/users/{id}/login-identities/{identity-id}",
        )],
        204,
        Access::AdministratorFresh,
        Some(AuditKind::UserLinked),
    ),
    op(
        "user.set_display_name",
        1,
        &[(Method::Patch, "/api/v1/users/{id}")],
        200,
        Access::AdministratorFresh,
        Some(AuditKind::UserUpdated),
    ),
    op(
        "user.role_assign",
        1,
        &[
            (Method::Put, "/api/v1/users/{id}/roles/administrator"),
            (Method::Delete, "/api/v1/users/{id}/roles/administrator"),
        ],
        200,
        Access::AdministratorFresh,
        Some(AuditKind::RoleAssigned),
    ),
    op(
        "user.pin_clear",
        1,
        &[(
            Method::Post,
            "/api/v1/users/{id}/identity-pins/{backend}/clear",
        )],
        200,
        Access::AdministratorFresh,
        Some(AuditKind::IdentityPinCleared),
    ),
    op(
        "user.sign_in_sessions_end",
        1,
        &[(Method::Delete, "/api/v1/users/{id}/sign-in-sessions")],
        204,
        Access::AdministratorFresh,
        Some(AuditKind::SignInSessionEnded),
    ),
    op(
        "user.password_reset",
        1,
        &[(Method::Post, "/api/v1/users/{id}/password-reset")],
        200,
        Access::AdministratorFresh,
        Some(AuditKind::UserPasswordChanged),
    ),
    op(
        "user.delete",
        1,
        &[(Method::Delete, "/api/v1/users/{id}")],
        204,
        Access::AdministratorFresh,
        Some(AuditKind::UserDeleted),
    ),
    op(
        "policy.get",
        6,
        &[(Method::Get, "/api/v1/policy")],
        200,
        Access::Administrator,
        None,
    ),
    op(
        "policy.explain",
        6,
        &[(Method::Post, "/api/v1/policy/explain")],
        200,
        Access::Administrator,
        Some(AuditKind::PolicyExplained),
    ),
    op(
        "session_type.status",
        1,
        &[(Method::Get, "/api/v1/admin/session-types/{name}/status")],
        200,
        Access::Administrator,
        None,
    ),
    op(
        "backend.status",
        1,
        &[(Method::Get, "/api/v1/admin/backends")],
        200,
        Access::Administrator,
        None,
    ),
    op(
        "audit.list",
        1,
        &[(Method::Get, "/api/v1/audit-events")],
        200,
        Access::Administrator,
        Some(AuditKind::AuditViewed),
    ),
    op(
        "audit.get",
        1,
        &[(Method::Get, "/api/v1/audit-events/{id}")],
        200,
        Access::Administrator,
        Some(AuditKind::AuditViewed),
    ),
    op(
        "audit.export",
        1,
        &[(Method::Get, "/api/v1/audit-events/export")],
        200,
        Access::Administrator,
        Some(AuditKind::AuditExported),
    ),
    op(
        "error.get",
        1,
        &[(Method::Get, "/api/v1/errors/{code}")],
        200,
        Access::Public,
        None,
    ),
    op(
        "api.description.get",
        1,
        &[(Method::Get, "/api/v1/openapi.json")],
        200,
        Access::Read,
        None,
    ),
    op(
        "store.status",
        1,
        &[(Method::Get, "/api/v1/admin/store")],
        200,
        Access::Administrator,
        None,
    ),
    op(
        "telemetry.status",
        6,
        &[(Method::Get, "/api/v1/admin/telemetry")],
        200,
        Access::Administrator,
        None,
    ),
    op(
        "offline.status",
        6,
        &[(Method::Get, "/api/v1/admin/offline")],
        200,
        Access::Administrator,
        None,
    ),
    op(
        "backup.status",
        6,
        &[(Method::Get, "/api/v1/admin/backup")],
        200,
        Access::Administrator,
        None,
    ),
    op(
        "orphan.list",
        1,
        &[(Method::Get, "/api/v1/admin/orphans")],
        200,
        Access::Administrator,
        None,
    ),
    op(
        "backup.create",
        6,
        &[],
        200,
        Access::OperatorHost,
        Some(AuditKind::BackupCreated),
    ),
    op("restore.dry_run", 6, &[], 200, Access::OperatorHost, None),
    op(
        "restore.apply",
        6,
        &[],
        200,
        Access::OperatorHost,
        Some(AuditKind::RestoreCompleted),
    ),
    op(
        "upgrade.prepare",
        6,
        &[],
        200,
        Access::OperatorHost,
        Some(AuditKind::UpgradePrepared),
    ),
    op(
        "storage.cleanup",
        4,
        &[],
        200,
        Access::OperatorHost,
        Some(AuditKind::StorageCleanupReported),
    ),
    op(
        "backend.record_network_evidence",
        4,
        &[],
        200,
        Access::OperatorHost,
        Some(AuditKind::BackendNetworkEvidenceRecorded),
    ),
    op("reconcile.dry_run", 1, &[], 200, Access::OperatorHost, None),
    op("check.run", 1, &[], 200, Access::OperatorHost, None),
];

/// The operations that this build has.
pub fn current() -> impl Iterator<Item = &'static Operation> {
    OPERATIONS
        .iter()
        .filter(|o| o.stage <= STAGE || AHEAD.contains(&o.id))
}

/// The operation of an id, where this build has it.
#[must_use]
pub fn find(id: &str) -> Option<&'static Operation> {
    current().find(|o| o.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The table as AT-INTF-04 counts it.
    #[test]
    fn ids_and_routes_are_unique() {
        assert_eq!(OPERATIONS.len(), 66);
        assert_eq!(
            OPERATIONS.iter().filter(|o| !o.routes.is_empty()).count(),
            58
        );
        let mut ids = HashSet::new();
        let mut routes = HashSet::new();
        for o in OPERATIONS {
            assert!(ids.insert(o.id), "{}", o.id);
            assert_eq!(
                o.routes.is_empty(),
                matches!(o.access, Access::OperatorHost),
                "{}",
                o.id
            );
            for route in o.routes {
                assert!(route.1.starts_with("/api/v1/"));
                assert!(routes.insert(*route), "{route:?}");
            }
        }
    }

    #[test]
    fn a_later_operation_is_not_found() {
        assert!(find("session.start").is_some());
        assert!(find("port.share").is_some());
        assert!(find("repository_credential.store").is_none());
        assert!(find("nothing").is_none());
    }
}
