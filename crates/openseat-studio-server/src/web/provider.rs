//! The two requests of a sign-in at the provider (SIGN-03): the way there,
//! and the way back.

use super::sign_in::{SignInForm, over_https, refused_with, welcome};
use super::visit::{Page, Visit, clear_cookie, cookie, see_other, set_cookie};
use super::{Site, open};
use axum::extract::State;
use axum::response::Response;
use openseat_studio_auth::Return;
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::names::FLOW_COOKIE;

/// How long a sign-in may stay at the provider, in seconds.
const FLOW_LIFE: u64 = 600;

/// `GET /auth/oidc/start`.
pub async fn start(State(_): State<Site>, visit: Visit) -> Response {
    let page = started(&visit).await;
    visit.show(page)
}

async fn started(visit: &Visit) -> Page {
    over_https(visit)?;
    let next = visit.asked("next")?.and_then(|next| open::kept(&next));
    let auth = &visit.site.app.auth;
    let done = auth.start_oidc(next.as_deref(), visit.origin()).await?;
    let mut response = see_other(&done.to);
    set_cookie(&mut response, FLOW_COOKIE, done.flow.expose(), FLOW_LIFE);
    Ok(response)
}

/// `GET /auth/oidc/callback`.
pub async fn callback(State(_): State<Site>, visit: Visit) -> Response {
    // One that cannot be read, or stands twice, is as good as none.
    let flow = cookie(&visit.headers, FLOW_COOKIE).ok().flatten();
    let previous = visit.cookie().ok().flatten();
    let query = visit.query().unwrap_or_default();
    let once = |name: &str| {
        let mut found = query.iter().filter(|(key, _)| key == name);
        match (found.next(), found.next()) {
            (Some((_, value)), None) => Some(value.as_str()),
            _ => None,
        }
    };
    let failed = query.iter().any(|(key, _)| key == "error");
    let back = Return {
        flow: flow.as_ref(),
        state: once("state"),
        code: once("code").filter(|_| !failed),
    };
    let auth = &visit.site.app.auth;
    let done = auth
        .finish_oidc(back, previous.as_ref(), visit.origin())
        .await;
    let error = match done {
        Ok(done) => return welcome(&visit, &done),
        Err(error) => error,
    };
    // Where trying again can help, the ways to sign in are there with it.
    let again = matches!(
        error.code,
        ErrorCode::AuthFlowInvalid
            | ErrorCode::AuthInvalidCredentials
            | ErrorCode::AuthRateLimited
            | ErrorCode::IdentityDirectoryUnavailable
    );
    let mut response = if again && visit.is_browser() {
        let form = SignInForm {
            refused: Some(&error),
            ..SignInForm::of(&visit)
        };
        refused_with(&error, form.page())
    } else {
        visit.refused(&error)
    };
    // A delay reads no row, so the person can come back after it.
    if error.code != ErrorCode::AuthRateLimited {
        clear_cookie(&mut response, FLOW_COOKIE);
    }
    response
}
