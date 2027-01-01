//! The pages (part 70): made on the server, complete without a script, and
//! with nothing from outside.
//!
//! [`site`] is the whole Studio host. A page reads through the API of the
//! same process as its person, and a form becomes a request to that API, so
//! the pages decide nothing that the API decides.

mod admin;
mod assets;
mod forms;
mod html;
mod launch;
mod open;
mod page;
mod ports;
mod provider;
mod proxied;
mod refusals;
mod saml;
mod sessions;
mod shared;
mod sign_in;
mod tokens;
mod visit;

#[cfg(test)]
mod tests;

pub use proxied::sign_in as sign_in_proxied;
pub use shared::link_warning;
pub use visit::set_session_cookie;

use crate::App;
use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::routing::{get, post};
use http::{HeaderMap, HeaderValue, header};
use openseat_studio_proxy::Refused;
use openseat_studio_types::config::Config;
use openseat_studio_types::id::RequestId;

/// What every page works with.
#[derive(Clone)]
struct Site {
    app: App,
    /// The operations, as `api::routes` serves them.
    api: Router,
    /// The policy of every page.
    policy: HeaderValue,
}

/// The Studio host: the pages, the sign-in, and the API, whose forms are
/// translated on the way. `api` is `api::routes` with its state.
///
/// A request carries a `RequestId` and a [`crate::Client`] in its extensions.
pub fn site(app: App, api: Router) -> Router {
    let policy = policy(&app.config);
    let device_flow = app.config.auth.device_flow;
    let site = Site { app, api, policy };
    let mut router = Router::new()
        .route("/", get(sessions::home))
        .route("/launch", get(launch::launch))
        .route("/sessions/{id}", get(sessions::detail))
        .route("/sessions/{id}/ports", get(ports::ports))
        .route("/open", get(open::open))
        .route("/tokens", get(tokens::tokens))
        .route("/errors/{code}", get(refusals::explained))
        .route(
            "/auth/sign-in",
            get(sign_in::sign_in).post(sign_in::sign_in_post),
        )
        .route("/auth/oidc/start", get(provider::start))
        .route("/auth/oidc/callback", get(provider::callback))
        .route("/auth/saml/start", get(saml::off))
        .route("/auth/saml/acs", post(saml::off))
        .route("/auth/sign-out", post(sign_in::sign_out))
        .merge(admin::routes());
    if device_flow {
        router = router
            .route(
                "/auth/device",
                get(sign_in::device).post(sign_in::device_post),
            )
            .route("/auth/device/code", post(sign_in::device_code))
            .route("/auth/device/token", post(sign_in::device_token));
    }
    router
        .method_not_allowed_fallback(other)
        // Not a route: its parameters would come to the operations.
        .fallback(other)
        .layer(from_fn_with_state(site.clone(), protect))
        .with_state(site)
}

/// Everything that is no page: the API, a file of the pages, or nothing.
async fn other(State(site): State<Site>, request: Request) -> Response {
    let path = request.uri().path();
    if path == "/api" || path.starts_with("/api/") {
        return forms::api(&site, request).await;
    }
    if let Some(file) = assets::serve(path) {
        return file;
    }
    let (head, _) = request.into_parts();
    refusals::nothing(&visit::Visit::of(&head, &site))
}

/// Whether a request is that of a browser that wants to show a page.
/// Everything else is a program and gets no page and no redirect to one.
#[must_use]
pub fn wants_page(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.contains("text/html"))
}

/// The page of a refusal for a browser that navigates to a host other than
/// the Studio host, such as that of a session. It needs no other file.
#[must_use]
pub fn refusal(config: &Config, refused: &Refused, request_id: RequestId) -> Response {
    refusals::elsewhere(refused, request_id, &config.studio_origin())
}

/// The content security policy of the pages. A form may lead to a session
/// host, because the browser holds the redirects after a form to this rule
/// too: the sign-in goes on to the session that somebody wanted to open.
fn policy(config: &Config) -> HeaderValue {
    let sessions = config.content.domain.as_ref();
    let sessions = sessions
        .map(|domain| format!(" {}", config.origin(&format!("*.{domain}"))))
        .unwrap_or_default();
    let policy = format!(
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; \
         connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'{sessions}"
    );
    HeaderValue::from_str(&policy)
        .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"))
}

/// Puts the policy on every page. The listener sets the other headers, which
/// the answers of the API have too; they stand here as well, so that a page
/// is never without them.
async fn protect(State(site): State<Site>, request: Request, next: Next) -> Response {
    if let Some(page) = request.extensions().get::<MatchedPath>() {
        crate::telemetry::route(page.as_str());
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let html = headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"text/html"));
    if html {
        headers.insert(header::CONTENT_SECURITY_POLICY, site.policy.clone());
    }
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        // `no-referrer` would make the `Origin` of a form `null`.
        (header::REFERRER_POLICY, "same-origin"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}
