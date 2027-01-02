//! The HTTP API (part 71). The routes come from the operation table of the
//! types crate, so none exists that the table does not name. An operation is
//! answered by the module of its area.

mod account;
mod admin;
mod audit;
mod catalogue;
pub mod description;
mod policy;
mod ports;
pub mod request;
mod sessions;
mod ssh;
mod standing;
mod users;

pub(crate) use audit::check_export;

use crate::{App, Client, telemetry};
use axum::Router;
use axum::extract::{Path, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, any, on};
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use openseat_studio_auth::{Admitted, Origin};
use openseat_studio_proxy::Changed;
use openseat_studio_types::api::Problem;
use openseat_studio_types::authz::{Access, Target};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::{REQUEST_ID_HEADER, SESSION_COOKIE, UNATTENDED_HEADER};
use openseat_studio_types::ops::{self, Method, Operation};
use openseat_studio_types::secret::Secret;
use std::collections::HashMap;

/// A request to one operation.
pub struct Call {
    /// The row of the table.
    pub operation: &'static Operation,
    /// The id of the request.
    pub request_id: RequestId,
    /// Who asks. `None` for a public operation only.
    pub who: Option<Admitted>,
    /// The parts of the path in braces.
    pub path: HashMap<String, String>,
    /// The head of the request.
    pub head: http::request::Parts,
    /// Its body, or why it could not be read. An operation tells that only
    /// after the refusals that need no body.
    body: Result<Bytes>,
    /// The origin of the Studio host.
    studio_origin: String,
}

impl Call {
    /// A request. Until it is told the origin of the Studio host, a change by
    /// a cookie is refused.
    #[must_use]
    pub fn new(
        operation: &'static Operation,
        request_id: RequestId,
        who: Option<Admitted>,
        path: HashMap<String, String>,
        head: http::request::Parts,
        body: Result<Bytes>,
    ) -> Self {
        Self {
            operation,
            request_id,
            who,
            path,
            head,
            body,
            studio_origin: String::new(),
        }
    }
}

/// The answer of a success.
pub enum Answer {
    /// The status of the table with this body.
    Json(serde_json::Value),
    /// The status of the table with no body.
    Empty,
    /// Something else, such as an export.
    Response(Response),
}

/// An answer with this body.
pub(crate) fn json(body: &impl serde::Serialize) -> Result<Answer> {
    serde_json::to_value(body)
        .map(Answer::Json)
        .map_err(|_| Error::of(ErrorCode::InternalUnexpected))
}

/// The routes of the operations of this stage, and the refusal of every
/// other path under `/api`. They answer JSON. The pages put a layer in front
/// that turns their forms into such requests.
///
/// A request carries a `RequestId` and a [`crate::Client`] in its extensions.
pub fn routes() -> Router<App> {
    let mut router = Router::new();
    for operation in ops::current() {
        for (method, route) in operation.routes {
            let handler = move |State(app): State<App>,
                                Path(path): Path<HashMap<String, String>>,
                                request: Request| {
                let answer = serve(app, operation, *method, path, request);
                telemetry::operation(operation.id, route, answer)
            };
            router = router.route(route, on(filter(*method), handler));
        }
    }
    router
        .route(ssh::STREAM, on(MethodFilter::GET, ssh::stream))
        .method_not_allowed_fallback(nothing_here)
        .route("/api", any(nothing_here))
        .route("/api/{*rest}", any(nothing_here))
}

/// The answer for a path or a method that no operation has. It names none
/// that exists.
async fn nothing_here(request: Request) -> Response {
    let version = request
        .uri()
        .path()
        .strip_prefix("/api/v")
        .and_then(|p| p.split('/').next());
    let other =
        version.is_some_and(|v| v != "1" && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
    let error = if other {
        Error::of(ErrorCode::ApiVersionUnsupported)
    } else {
        request::invalid("The API has no operation with this path and method.")
    };
    problem(&error, request_id(request.extensions()))
}

fn request_id(extensions: &http::Extensions) -> RequestId {
    extensions
        .get::<RequestId>()
        .copied()
        .unwrap_or_else(RequestId::new)
}

/// Where a request comes from. The listener says so for every request. Without
/// it all callers would share one limit, so there is no value to fall back to.
pub fn origin(extensions: &http::Extensions) -> Result<Origin> {
    let client = extensions.get::<Client>();
    let client = client.ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))?;
    Ok(Origin {
        address: client.address,
        request_id: request_id(extensions),
    })
}

const fn filter(method: Method) -> MethodFilter {
    match method {
        Method::Get => MethodFilter::GET,
        Method::Post => MethodFilter::POST,
        Method::Put => MethodFilter::PUT,
        Method::Patch => MethodFilter::PATCH,
        Method::Delete => MethodFilter::DELETE,
    }
}

async fn serve(
    app: App,
    operation: &'static Operation,
    method: Method,
    path: HashMap<String, String>,
    request: Request,
) -> Response {
    let (head, body) = request.into_parts();
    let request_id = request_id(&head.extensions);
    let cookie = !head.headers.contains_key(header::AUTHORIZATION)
        && head.headers.contains_key(header::COOKIE);
    let status = match (method, operation.routes.len()) {
        (Method::Delete, 2..) => 204,
        _ => operation.success,
    };
    let answer = async {
        if operation.id == "ssh.connect" {
            let body = request::read_body(body, request::MAX_BODY).await;
            let call = Call::new(operation, request_id, None, path, head, body);
            return ssh::connect(&app, call).await;
        }
        let mut who = None;
        if operation.access != Access::Public {
            who = Some(admit(&app, &head.headers, origin(&head.extensions)?).await?);
        }
        let body = if method == Method::Get {
            Ok(Bytes::new())
        } else {
            let body = request::read_body(body, request::MAX_BODY).await;
            // The sender decides how long that took, and the sign-in can have
            // ended or lost a role since.
            if who.is_some() {
                who = Some(admit(&app, &head.headers, origin(&head.extensions)?).await?);
            }
            body
        };
        let mut call = Call::new(operation, request_id, who, path, head, body);
        call.studio_origin = app.config.studio_origin();
        let changed = whose(&call);
        let answer = dispatch(&app, call).await;
        // Open connections are judged at once and not at their next check. A
        // refused change costs only that judgement.
        if let Some(changed) = changed {
            app.access_changed(changed);
        } else if operation.id == "token.revoke" {
            // No connection of a browser stands on a token.
            app.rights.send_replace(());
        }
        answer
    };
    let mut response = match answer.await {
        Ok(Answer::Json(body)) => axum::Json(body).into_response(),
        Ok(Answer::Empty) => StatusCode::NO_CONTENT.into_response(),
        Ok(Answer::Response(response)) => return with_id(response, request_id),
        Err(error) => {
            let mut response = problem(&error, request_id);
            if cookie && error.code == ErrorCode::AuthSessionExpired {
                // The browser need not send again what is worth nothing.
                let gone =
                    format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax");
                if let Ok(gone) = HeaderValue::from_str(&gone) {
                    response.headers_mut().insert(header::SET_COOKIE, gone);
                }
            }
            return response;
        }
    };
    if let Ok(status) = StatusCode::from_u16(status) {
        *response.status_mut() = status;
    }
    with_id(response, request_id)
}

/// Names the request in an answer.
fn with_id(mut response: Response, request_id: RequestId) -> Response {
    if let Ok(id) = HeaderValue::from_str(&request_id.to_string()) {
        response.headers_mut().insert(REQUEST_ID_HEADER, id);
    }
    response
}

/// Finds out who asks: a token in `Authorization`, else the cookie of a
/// browser. Whether they may is decided by the area with
/// `openseat_studio_types::authz::authorize`.
pub async fn admit(app: &App, headers: &http::HeaderMap, origin: Origin) -> Result<Admitted> {
    holder(app, headers, origin, true).await
}

/// `asks` is false where a request of before is judged again. A request can
/// say itself that no person made it. Neither moves the end of a sign-in.
async fn holder(
    app: &App,
    headers: &http::HeaderMap,
    origin: Origin,
    asks: bool,
) -> Result<Admitted> {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let second = headers.get_all(header::AUTHORIZATION).iter().nth(1);
        let token = value.to_str().ok().and_then(|v| v.split_once(' '));
        let token = token.filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"));
        let token = token.filter(|_| second.is_none());
        // What is no token at all is a failure of its address like a wrong
        // one, and an empty one is always wrong.
        let token = token.map_or("", |(_, token)| token.trim_start_matches(' '));
        return app.auth.admit_token(&Secret::new(token), origin).await;
    }
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == SESSION_COOKIE);
    let asks = asks && !headers.contains_key(UNATTENDED_HEADER);
    // Two cookies of the name cannot both be ours: neither is believed.
    match (found.next(), found.next()) {
        (Some((_, cookie)), None) if asks => app.auth.admit_cookie(&Secret::new(cookie)).await,
        (Some((_, cookie)), None) => app.auth.readmit_cookie(&Secret::new(cookie)).await,
        (Some(_), Some(_)) => Err(request::invalid(
            "The sign-in cookie stands more than once.",
        )),
        (None, _) => Err(Error::of(ErrorCode::AuthSessionExpired)),
    }
}

/// Whose open connections an operation may end.
fn whose(call: &Call) -> Option<Changed> {
    let id = call.path.get("id");
    match call.operation.id {
        "session.stop" | "session.resume" | "session.delete" | "session.force_delete" => {
            id?.parse().ok().map(Changed::Session)
        }
        "user.disable"
        | "user.delete"
        | "user.role_assign"
        | "user.unlink"
        | "user.sign_in_sessions_end"
        | "user.password_reset" => id?.parse().ok().map(Changed::User),
        "sign_in_session.end" => id?.parse().ok().map(Changed::SignIn),
        "password.change" => Some(Changed::User(call.who.as_ref()?.caller.user)),
        _ => None,
    }
}

/// The troubleshooting entry of a code, for anybody.
fn error_entry(call: &Call) -> Result<Answer> {
    call.query(&[], &[])?;
    let code: ErrorCode = call
        .path
        .get("code")
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| request::invalid("There is no error code of this name."))?;
    json(&code.entry())
}

async fn dispatch(app: &App, call: Call) -> Result<Answer> {
    let id = call.operation.id;
    match id {
        "error.get" => return error_entry(&call),
        "api.description.get" => {
            call.authorize(app, Target::None)?;
            call.query(&[], &[])?;
            return Ok(Answer::Json(description::document()));
        }
        _ => {}
    }
    match id.split('.').next().unwrap_or(id) {
        "me" | "token" | "sign_in_session" | "password" => account::answer(app, call).await,
        "user" => users::answer(app, call).await,
        "session" => sessions::answer(app, call).await,
        "port" => ports::answer(app, call).await,
        "preset" | "session_type" | "resource_profile" | "backend" => {
            catalogue::answer(app, call).await
        }
        "audit" => audit::answer(app, call).await,
        "policy" => policy::answer(app, call).await,
        "store" | "backup" | "orphan" | "offline" | "telemetry" => admin::answer(app, call).await,
        _ => Err(Error::unfinished(&format!("The operation {id}"))),
    }
}

/// The answer of a refusal or a failure (API-04). What the Studio itself did
/// wrong goes to the log.
pub fn problem(error: &Error, request_id: RequestId) -> Response {
    let body = Problem::new(error, request_id);
    if body.status >= 500 {
        let request_id = telemetry::logged(request_id);
        tracing::error!(request_id, code = error.code.as_str(), "{}", error.message);
    }
    let status = StatusCode::from_u16(body.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = (status, axum::Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    if let Some(seconds) = error.retry_after {
        headers.insert(header::RETRY_AFTER, seconds.into());
    }
    with_id(response, request_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use openseat_studio_auth::identity::{Accounts, ChildLookup};
    use openseat_studio_launch::Backends;
    use openseat_studio_store::{SqliteStore, Store};
    use openseat_studio_types::config::Config;
    use openseat_studio_types::time::{Clock, SystemClock};
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    /// Every route of the stage exists and, without a sign-in, gives nothing
    /// but a problem document.
    #[tokio::test]
    async fn every_operation_has_its_routes_and_refuses_a_stranger() {
        let dir = std::env::temp_dir().join(format!("studio-api-{}", RequestId::new()));
        std::fs::create_dir(&dir).unwrap();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let config = Config::parse(
            "[server]\nhost = \"studio.example.org\"\n[[backends]]\nname = \"host\"\nkind = \"systemd\"\ndefault = true\n[content]\ndomain = \"sessions.example.net\"\n",
        );
        let config = Arc::new(config.unwrap());
        let store = SqliteStore::open(&dir.join("studio.db"), Duration::from_secs(5), clock.now())
            .await
            .unwrap();
        let shared: Arc<dyn Store> = Arc::new(store.clone());
        let lookup = Arc::new(ChildLookup {
            program: "/nonexistent".into(),
            timeout: Duration::from_secs(1),
        });
        let accounts = Accounts::new(config.clone(), shared.clone(), clock.clone(), lookup);
        let app = App::new(config, shared, clock, accounts, Backends::default());
        let router = routes().with_state(app);

        for operation in ops::current() {
            for (method, path) in operation.routes {
                let request = Request::builder()
                    .extension(crate::Client {
                        address: [127, 0, 0, 1].into(),
                        https: true,
                    })
                    .method(method.as_str())
                    .uri(path.replace(['{', '}'], ""));
                let response = router
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = response.status().as_u16();
                // `code` is no error code.
                let expected = if operation.access == Access::Public {
                    400
                } else {
                    401
                };
                assert_eq!(status, expected, "{} {path}", operation.id);
                assert_eq!(
                    response.headers()[header::CONTENT_TYPE],
                    "application/problem+json"
                );
                assert!(response.headers().contains_key(REQUEST_ID_HEADER));
            }
        }
        // A request without its client is a defect, not an unknown address.
        let request = Request::get("/api/v1/me").header("authorization", "Bearer x");
        let request = request.body(Body::empty()).unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status().as_u16(), 500);

        // AT-INTF-04-2: what no row names is refused, and an unknown version
        // by its name.
        for (method, path, code) in [
            ("GET", "/api/v1/nothing", "request.invalid"),
            ("PUT", "/api/v1/sessions", "request.invalid"),
            ("OPTIONS", "/api/v1/sessions", "request.invalid"),
            ("GET", "/api", "request.invalid"),
            ("GET", "/api/openapi.json", "request.invalid"),
            ("GET", "/api/v2/sessions", "api.version_unsupported"),
            ("POST", "/api/v10", "api.version_unsupported"),
        ] {
            let request = Request::builder().method(method).uri(path);
            let response = router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let body = axum::body::to_bytes(response.into_body(), 4096).await;
            let body: Problem = serde_json::from_slice(&body.unwrap()).unwrap();
            assert_eq!(body.code.as_str(), code, "{method} {path}");
            assert!(!body.detail.contains("/api/"));
        }
        store.close().await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}
