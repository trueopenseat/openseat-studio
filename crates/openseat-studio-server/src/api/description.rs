//! The OpenAPI description (API-05), made from the operation table. It names
//! nothing of this installation, so every installation of a release answers
//! the same one.

use openseat_studio_types::api::PROBLEM_JSON;
use openseat_studio_types::authz::Access;
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::names::SESSION_COOKIE;
use openseat_studio_types::ops::{self, Operation};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// What every operation can answer besides its own codes.
const COMMON: [ErrorCode; 10] = [
    ErrorCode::AuthSessionExpired,
    ErrorCode::AuthInvalidToken,
    ErrorCode::AuthInsufficientScope,
    ErrorCode::AuthReauthRequired,
    ErrorCode::AuthOriginRefused,
    ErrorCode::RequestCsrfRefused,
    ErrorCode::RequestInvalid,
    ErrorCode::AccessDenied,
    ErrorCode::StoreUnavailable,
    ErrorCode::InternalUnexpected,
];

/// The codes of an operation besides the common ones.
fn codes(operation: &str) -> &'static [ErrorCode] {
    use ErrorCode as C;
    match operation {
        "backend.list" | "backend.status" => &[C::LauncherUnavailable],
        "session.start" => &[
            C::PresetUnknown,
            C::PresetNotOffered,
            C::PresetTypeNotOffered,
            C::PresetProfileNotOffered,
            C::ProfileUnknown,
            C::SessionTypeUnknown,
            C::SessionTypeDisabled,
            C::SessionTypeUnavailable,
            C::SessionLimitReached,
            C::SessionHomeUnsupported,
            C::LauncherBackendNotAllowed,
            C::LauncherProtectionMissing,
            C::LauncherStartFailed,
            C::LauncherUnavailable,
            C::OfflineArtefactMissing,
            C::RequestIdempotencyConflict,
        ],
        "session.resume" => &[
            C::SessionInvalidTransition,
            C::SessionOperationInProgress,
            C::SessionLimitReached,
            C::PresetUnknown,
            C::PresetNotOffered,
            C::SessionTypeDisabled,
            C::SessionTypeUnavailable,
            C::LauncherProtectionMissing,
            C::LauncherStartFailed,
            C::LauncherUnavailable,
            C::OfflineArtefactMissing,
        ],
        "session.stop" | "session.delete" | "session.force_delete" => &[
            C::SessionInvalidTransition,
            C::SessionOperationInProgress,
            C::LauncherStopFailed,
            C::LauncherUnavailable,
        ],
        "session.keep_alive" => &[
            C::SessionKeepAliveRefused,
            C::SessionInvalidTransition,
            C::SessionOperationInProgress,
        ],
        "session.open" => &[
            C::ProxySessionNotRunning,
            C::ProxyLadderRefused,
            C::ProxyHandoffInvalid,
            C::AgentNotConnected,
            C::SessionInvalidTransition,
            C::SessionOperationInProgress,
        ],
        "session.logs" => &[C::AgentNotConnected],
        "token.create" => &[C::RequestIdempotencyConflict],
        "password.change" => &[C::AuthInvalidCredentials, C::AuthRateLimited],
        "user.get"
        | "user.enable"
        | "user.unlink"
        | "user.sign_in_sessions_end"
        | "user.password_reset" => &[C::UserDeleted],
        "user.set_display_name" => &[C::UserDeleted, C::RequestPreconditionFailed],
        "user.create" => &[
            C::UserIdentityTaken,
            C::RoleLastAdministrator,
            C::RequestIdempotencyConflict,
        ],
        "user.disable" | "user.role_assign" => &[C::RoleLastAdministrator, C::UserDeleted],
        "user.link" => &[
            C::UserIdentityTaken,
            C::UserDeleted,
            C::RequestIdempotencyConflict,
        ],
        "user.pin_clear" => &[C::IdentityChanged, C::UserDeleted],
        "user.delete" => &[
            C::RoleLastAdministrator,
            C::UserDeleted,
            C::StorageCleanupRefused,
        ],
        "policy.explain" => &[
            C::PresetUnknown,
            C::PresetNotOffered,
            C::PresetTypeNotOffered,
            C::PresetProfileNotOffered,
            C::ProfileUnknown,
            C::SessionTypeUnknown,
            C::SessionTypeDisabled,
            C::LauncherBackendNotAllowed,
        ],
        "session_type.status" => &[C::SessionTypeUnknown, C::LauncherUnavailable],
        "store.status" => &[C::StoreSchemaNewer],
        "offline.status" => &[C::OfflineArtefactMissing],
        _ => &[],
    }
}

/// The query members of an operation, and those that may be repeated.
fn members(operation: &str) -> &'static [(&'static str, bool)] {
    match operation {
        "session.list" => &[
            ("owner", false),
            ("state", true),
            ("backend", false),
            ("session_type", false),
            ("cursor", false),
            ("limit", false),
        ],
        "session.logs" => &[
            ("source", false),
            ("tail", false),
            ("since", false),
            ("follow", false),
            ("generation", false),
        ],
        "token.list" => &[("owner", false), ("cursor", false), ("limit", false)],
        "user.list" => &[
            ("name", false),
            ("disabled", false),
            ("cursor", false),
            ("limit", false),
        ],
        "audit.list" => &[
            ("kind", true),
            ("actor", false),
            ("subject_kind", false),
            ("subject", false),
            ("outcome", false),
            ("reason", false),
            ("since", false),
            ("until", false),
            ("seq_from", false),
            ("seq_to", false),
            ("order", false),
            ("cursor", false),
            ("limit", false),
        ],
        "audit.export" => &[
            ("kind", true),
            ("actor", false),
            ("subject_kind", false),
            ("subject", false),
            ("outcome", false),
            ("reason", false),
            ("since", false),
            ("until", false),
            ("seq_from", false),
            ("seq_to", false),
        ],
        _ => &[],
    }
}

/// Who may use an operation, in words.
const fn rule(access: Access) -> &'static str {
    match access {
        Access::Public => "Anyone, without a credential.",
        Access::Read => "A user; a token needs the scope read.",
        Access::ListSessions => {
            "A user; a token needs the scope read. The list holds the caller's own sessions. For an administrator it holds every session; a token needs the scope admin too."
        }
        Access::ReadSession => {
            "The owner; a token needs the scope read. Or an administrator; a token needs the scope admin."
        }
        Access::UseSession => "The owner only; a token needs the scope session.",
        Access::StartSession => "A user, for themselves; a token needs the scope session.",
        Access::ControlSession => {
            "The owner; a token needs the scope session. Or an administrator; a token needs the scope admin."
        }
        Access::BrowserOnly => "A user who signed in with a browser.",
        Access::Administrator => "An administrator; a token needs the scope admin.",
        Access::AdministratorFresh => {
            "An administrator who signed in with a browser at most five minutes ago."
        }
        Access::OperatorHost => "The operator, on the server host.",
    }
}

fn parameters(operation: &Operation, path: &str) -> Vec<Value> {
    let in_path = path.split('/').filter_map(|p| {
        let name = p.strip_prefix('{')?.strip_suffix('}')?;
        Some(
            json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string" } }),
        )
    });
    let in_query = members(operation.id).iter().map(|(name, repeated)| {
        let schema = if *repeated {
            json!({ "type": "array", "items": { "type": "string" } })
        } else {
            json!({ "type": "string" })
        };
        json!({ "name": name, "in": "query", "schema": schema })
    });
    let repeatable = codes(operation.id).contains(&ErrorCode::RequestIdempotencyConflict);
    let key = repeatable.then(|| {
        json!({ "name": "Idempotency-Key", "in": "header", "schema": { "type": "string", "maxLength": 128 } })
    });
    in_path.chain(in_query).chain(key).collect()
}

fn responses(operation: &Operation, success: u16) -> Value {
    let mut responses = Map::new();
    let media = match operation.id {
        "audit.export" => "application/x-ndjson",
        _ => "application/json",
    };
    responses.insert(
        success.to_string(),
        if success == 204 {
            json!({ "description": "Done." })
        } else {
            json!({ "description": "Done.", "content": { media: {} } })
        },
    );
    let mut refusals = BTreeMap::<u16, BTreeSet<&str>>::new();
    let common: &[ErrorCode] = match operation.access {
        Access::Public => &[
            ErrorCode::AuthOriginRefused,
            ErrorCode::RequestInvalid,
            ErrorCode::InternalUnexpected,
        ],
        _ => &COMMON,
    };
    for code in common.iter().chain(codes(operation.id)) {
        if let Some(status) = code.http_status() {
            refusals.entry(status).or_default().insert(code.as_str());
        }
    }
    for (status, codes) in refusals {
        let codes: Vec<_> = codes.into_iter().collect();
        responses.insert(
            status.to_string(),
            json!({
                "description": codes.join(", "),
                "x-error-codes": codes,
                "content": { PROBLEM_JSON: { "schema": { "$ref": "#/components/schemas/Problem" } } },
            }),
        );
    }
    Value::Object(responses)
}

/// The description of the operations of this build.
#[must_use]
pub fn document() -> Value {
    let mut paths = Map::new();
    for operation in ops::current() {
        for (index, (method, path)) in operation.routes.iter().enumerate() {
            // The second route of an operation takes back what the first
            // gives, and answers like a deletion.
            let (id, success) = match index {
                0 => (operation.id.to_owned(), operation.success),
                _ => (format!("{}.remove", operation.id), 204),
            };
            let mut entry = json!({
                "operationId": id,
                "description": rule(operation.access),
                "parameters": parameters(operation, path),
                "responses": responses(operation, success),
            });
            if operation.access == Access::Public {
                entry["security"] = json!([]);
            }
            paths.entry(*path).or_insert_with(|| json!({}))[method.as_str().to_lowercase()] = entry;
        }
    }
    json!({
        "openapi": "3.1.1",
        "info": { "title": "OpenSeat Studio", "version": env!("CARGO_PKG_VERSION") },
        "paths": paths,
        "security": [{ "token": [] }, { "browser": [] }],
        "components": {
            "securitySchemes": {
                "token": { "type": "http", "scheme": "bearer" },
                "browser": { "type": "apiKey", "in": "cookie", "name": SESSION_COOKIE },
            },
            "schemas": {
                "Problem": {
                    "type": "object",
                    "required": ["type", "title", "status", "detail", "code", "fault", "request_id"],
                    "properties": {
                        "type": { "type": "string" },
                        "title": { "type": "string" },
                        "status": { "type": "integer" },
                        "detail": { "type": "string" },
                        "code": { "type": "string" },
                        "fault": { "enum": ["caller", "environment", "operator", "studio"] },
                        "request_id": { "type": "string" },
                        "details": { "type": "object" },
                    },
                },
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AT-INTF-04-1: the description has one operation for each route of the
    /// table, and nothing else.
    #[test]
    fn at_intf_04_1_the_description_is_the_table() {
        let document = document();
        assert!(document["openapi"].as_str().unwrap().starts_with("3.1."));
        let mut described = BTreeSet::new();
        for (path, methods) in document["paths"].as_object().unwrap() {
            for (method, operation) in methods.as_object().unwrap() {
                described.insert((method.to_uppercase(), path.clone()));
                let id = operation["operationId"].as_str().unwrap();
                let id = id.strip_suffix(".remove").unwrap_or(id);
                let row = ops::find(id).unwrap();
                assert_eq!(operation["description"], rule(row.access));
                assert!(operation["responses"]["400"].is_object(), "{id}");
            }
        }
        let table: BTreeSet<_> = ops::current()
            .flat_map(|o| o.routes)
            .map(|(method, path)| (method.as_str().to_owned(), (*path).to_owned()))
            .collect();
        assert_eq!(described, table);
        for path in ["/api/v1/agent/connect", "/health/live"] {
            assert!(document["paths"].get(path).is_none());
        }
    }
}
