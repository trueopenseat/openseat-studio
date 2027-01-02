//! The two addresses of a sign-in with SAML (SIGN-05). The configuration
//! refuses the method, so they only say that it is off.

use super::Site;
use super::visit::Visit;
use axum::extract::State;
use axum::response::Response;
use openseat_studio_auth::not_listed;

/// `GET /auth/saml/start` and `POST /auth/saml/acs`. The body is not read.
pub async fn off(State(_): State<Site>, visit: Visit) -> Response {
    visit.refused(&not_listed())
}
