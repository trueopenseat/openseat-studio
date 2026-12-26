//! The page before a public link (LINK-02).

use super::html::{html, moment};
use super::page::{answer, standalone};
use axum::response::Response;
use http::{StatusCode, header};
use openseat_studio_proxy::LinkWarning;
use openseat_studio_types::time::Timestamp;

/// Says who shared what before anything of it is shown. The form goes to the
/// address of the page itself, so the page does not hold the credential, and
/// it has no field, because a visitor has nothing to type here.
#[must_use]
pub fn link_warning(warning: &LinkWarning, now: Timestamp) -> Response {
    let body = html!(
        r#"<h1>{owner} shared something with you</h1>
<p>It is what a program of <strong>{owner}</strong> serves in a development session. It is not a page of OpenSeat Studio, and the Studio has not checked it.</p>
<dl class="facts"><dt>Session</dt><dd>{session_type} <code>{handle}</code></dd>
<dt>Port</dt><dd>{port}</dd>
<dt>Link ends</dt><dd>{end}<span class="mt">{exact} UTC</span></dd></dl>
<p>This page never asks for a password, a sign-in or a payment. Be careful if the shared content does.</p>
<form method="post" class="actions"><button class="p">Continue</button></form>"#,
        owner = warning.owner,
        session_type = warning.session_type,
        handle = warning.handle.as_str(),
        port = warning.port,
        end = moment(warning.expires_at, now),
        exact = warning.expires_at.to_string()[..16].replace('T', " "),
    );
    let (page, policy) = standalone("Shared with you", &body);
    let mut response = answer(StatusCode::OK, page);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    response
}
