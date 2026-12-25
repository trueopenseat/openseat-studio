//! The HTTP API (part 71). The routes come from the operation table of the
//! types crate, so none exists that the table does not name. An operation is
//! answered by the module of its area.

mod account;
mod admin;
mod audit;
mod catalogue;
mod sessions;
mod users;

use crate::{App, Client};
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, on};
use http::{HeaderValue, StatusCode, header, request};
use openseat_studio_auth::{Admitted, Origin};
use openseat_studio_types::api::Problem;
use openseat_studio_types::authz::Access;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::{REQUEST_ID_HEADER, SESSION_COOKIE};
use openseat_studio_types::ops::{self, Method, Operation};
use openseat_studio_types::secret::Secret;
use std::collections::HashMap;
use std::net::Ipv4Addr;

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
    pub head: request::Parts,
    /// Its body, not read yet.
    pub body: Body,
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

/// The routes of the operations of this stage.
pub fn routes() -> Router<App> {
    let mut router = Router::new();
    for operation in ops::current() {
        for (method, path) in operation.routes {
            let handler = move |State(app): State<App>,
                                Path(path): Path<HashMap<String, String>>,
                                request: Request| {
                serve(app, operation, *method, path, request)
            };
            router = router.route(path, on(filter(*method), handler));
        }
    }
    router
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
    let request_id = head
        .extensions
        .get::<RequestId>()
        .copied()
        .unwrap_or_else(RequestId::new);
    let status = match (method, operation.routes.len()) {
        (Method::Delete, 2..) => 204,
        _ => operation.success,
    };
    let answer = async {
        let who = match operation.access {
            Access::Public => None,
            _ => Some(admit(&app, &head, request_id).await?),
        };
        let call = Call {
            operation,
            request_id,
            who,
            path,
            head,
            body,
        };
        dispatch(&app, call).await
    };
    let mut response = match answer.await {
        Ok(Answer::Json(body)) => axum::Json(body).into_response(),
        Ok(Answer::Empty) => StatusCode::NO_CONTENT.into_response(),
        Ok(Answer::Response(response)) => return response,
        Err(error) => return problem(&error, request_id),
    };
    if let Ok(status) = StatusCode::from_u16(status) {
        *response.status_mut() = status;
    }
    response
}

/// Finds out who asks: a token in `Authorization`, else the cookie of a
/// browser. Whether they may is decided by the area with
/// `openseat_studio_types::authz::authorize`.
async fn admit(app: &App, head: &request::Parts, request_id: RequestId) -> Result<Admitted> {
    let headers = &head.headers;
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let token = value.to_str().ok().and_then(|v| v.strip_prefix("Bearer "));
        let token = token.ok_or_else(|| Error::of(ErrorCode::AuthInvalidToken))?;
        let client = head.extensions.get::<Client>();
        let origin = Origin {
            address: client.map_or(Ipv4Addr::UNSPECIFIED.into(), |c| c.address),
            request_id,
        };
        return app.auth.admit_token(&Secret::new(token), origin).await;
    }
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == SESSION_COOKIE);
    // Two cookies of the name cannot both be ours: neither is believed.
    match (found.next(), found.next()) {
        (Some((_, cookie)), None) => app.auth.admit_cookie(&Secret::new(cookie)).await,
        _ => Err(Error::of(ErrorCode::AuthSessionExpired)),
    }
}

async fn dispatch(app: &App, call: Call) -> Result<Answer> {
    let id = call.operation.id;
    match id.split('.').next().unwrap_or(id) {
        "me" | "token" | "sign_in_session" | "password" => account::answer(app, call).await,
        "user" => users::answer(app, call).await,
        "session" => sessions::answer(app, call).await,
        "preset" | "session_type" | "resource_profile" | "backend" | "error" | "api" => {
            catalogue::answer(app, call).await
        }
        "audit" => audit::answer(app, call).await,
        "store" | "orphan" => admin::answer(app, call).await,
        _ => Err(Error::unfinished(&format!("The operation {id}"))),
    }
}

/// The answer of a refusal or a failure (API-04). What the Studio itself did
/// wrong goes to the log.
pub fn problem(error: &Error, request_id: RequestId) -> Response {
    let body = Problem::new(error, request_id);
    if body.status >= 500 {
        tracing::error!(%request_id, code = error.code.as_str(), "{}", error.message);
    }
    let status = StatusCode::from_u16(body.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = (status, axum::Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    if let Ok(id) = HeaderValue::from_str(&request_id.to_string()) {
        headers.insert(REQUEST_ID_HEADER, id);
    }
    if let Some(seconds) = error.retry_after {
        headers.insert(header::RETRY_AFTER, seconds.into());
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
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
                    .method(method.as_str())
                    .uri(path.replace(['{', '}'], ""));
                let response = router
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = response.status().as_u16();
                let expected = if operation.access == Access::Public {
                    500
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
        store.close().await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}
