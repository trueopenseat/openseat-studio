//! What a person sees when something was refused or failed: the sentence, the
//! code with the way to its explanation, and what they can do now.

use super::html::{Html, Icon, html};
use super::page::{answer, plain, standalone};
use super::visit::{Page, Visit};
use axum::extract::{Path, State};
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use openseat_studio_proxy::Refused;
use openseat_studio_types::api::{ErrorEntry, Problem};
use openseat_studio_types::error::{Error, ErrorCode, Fault};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::ERROR_HEADER;

/// The page of a refusal. `back` is the page of the Studio that the person
/// came from.
pub fn page(error: &Error, request_id: RequestId, back: Option<&str>) -> Response {
    let shown = shown(error, request_id);
    let body = content(&shown, error.retry_after, back, None, "");
    finish(
        error,
        &shown,
        plain(heading(shown.code), &Html::default(), &body),
    )
}

/// The same page for a host that has none of the files and pages of the
/// Studio: it holds its styles, and its links lead to `studio`.
///
/// Who came by an old public link gets a way to the same place with their own
/// account. It is a link and no redirect, because most visitors have none.
pub fn elsewhere(refused: &Refused, request_id: RequestId, studio: &str) -> Response {
    let error = &refused.error;
    let shown = shown(error, request_id);
    let own = refused.own_account.as_deref();
    let body = content(&shown, error.retry_after, None, own, studio);
    let (page, policy) = standalone(heading(shown.code), &body);
    let mut response = finish(error, &shown, page);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    response
}

/// What may be said: the rule of the API holds here too.
fn shown(error: &Error, request_id: RequestId) -> Problem {
    let shown = Problem::new(error, request_id);
    if shown.status >= 500 {
        let request_id = crate::telemetry::logged(request_id);
        tracing::error!(request_id, code = error.code.as_str(), "{}", error.message);
    }
    shown
}

fn content(
    shown: &Problem,
    wait: Option<u64>,
    back: Option<&str>,
    own_account: Option<&str>,
    studio: &str,
) -> Html {
    let signed_out = shown.code == ErrorCode::AuthSessionExpired;
    let title = heading(shown.code);
    html!(
        r#"<h1>{title}</h1>
{detail}{wait}{next}
<p class="actions">{back}{home}</p>
<dl class="facts"><dt>Code</dt><dd><a href="{studio}/errors/{code}"><code>{code}</code></a></dd>
<dt>Request</dt><dd><code>{request}</code></dd></dl>"#,
        title = title,
        detail = (shown.detail != shown.code.title())
            .then(|| html!("<p>{text}</p>", text = shown.detail)),
        wait = wait.map(|seconds| html!("<p>Try again in {wait}.</p>", wait = duration(seconds))),
        next = advice(shown.code, shown.fault).map(|text| html!("<p>{text}</p>", text = text)),
        back = back
            .filter(|_| !signed_out)
            .map(|to| html!(r#"<a class="btn p" href="{to}">Go back</a>"#, to = to)),
        home = if let Some(to) = own_account {
            html!(
                r#"<a class="btn p" href="{to}">Open with your account</a>"#,
                to = to
            )
        } else if signed_out {
            html!(
                r#"<a class="btn p" href="{studio}/auth/sign-in">Sign in</a>"#,
                studio = studio
            )
        } else {
            html!(
                r#"<a class="btn{first}" href="{studio}/">Your sessions</a>"#,
                first = if back.is_some() { "" } else { " p" },
                studio = studio,
            )
        },
        studio = studio,
        code = shown.code.as_str(),
        request = shown.request_id.to_string(),
    )
}

fn finish(error: &Error, shown: &Problem, page: Html) -> Response {
    let status = StatusCode::from_u16(shown.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = answer(status, page);
    let headers = response.headers_mut();
    if let Some(seconds) = error.retry_after {
        headers.insert(header::RETRY_AFTER, seconds.into());
    }
    headers.insert(ERROR_HEADER, HeaderValue::from_static(shown.code.as_str()));
    response
}

/// The sentence of a code as a heading, which has no full stop.
fn heading(code: ErrorCode) -> &'static str {
    code.title().trim_end_matches('.')
}

/// Seconds in words, rounded up.
pub fn duration(seconds: u64) -> String {
    let (count, unit) = if seconds < 90 {
        (seconds.max(1), "second")
    } else {
        (seconds.div_ceil(60), "minute")
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

/// What to do now, where the title does not say it. One sentence.
fn advice(code: ErrorCode, fault: Fault) -> Option<&'static str> {
    match code {
        ErrorCode::AccessDenied => Some(
            "The address may be wrong, the session may be gone, or it belongs to someone else.",
        ),
        ErrorCode::RequestCsrfRefused => {
            Some("Nothing was changed. Go back, load the page again and repeat what you did.")
        }
        ErrorCode::AuthOriginRefused => Some("Nothing was changed."),
        ErrorCode::SessionLimitReached => {
            Some("Stop or delete a session that you do not need, then start this one again.")
        }
        ErrorCode::AgentNotConnected => Some(
            "The session is running, but it is not connected to the Studio now. This often passes within a minute.",
        ),
        ErrorCode::AuthSessionExpired => None,
        _ => match fault {
            Fault::Operator => {
                Some("Ask your administrator, and give them the code and the request below.")
            }
            Fault::Studio => Some("Please report it to your administrator with the request below."),
            Fault::Caller | Fault::Environment => None,
        },
    }
}

/// `/errors/{code}`: the explanation of a code, for anyone.
pub async fn explained(
    State(_): State<super::Site>,
    Path(code): Path<String>,
    visit: Visit,
) -> Response {
    let page = explanation(&visit, &code).await;
    visit.show(page)
}

async fn explanation(visit: &Visit, code: &str) -> Page {
    let code: ErrorCode = code
        .parse()
        .map_err(|_| Error::new(ErrorCode::RequestInvalid, "There is no error of this code."))?;
    let entry: ErrorEntry = visit.get(&format!("/api/v1/errors/{code}")).await?;
    let part = |name: &'static str, text: &str| {
        html!("<h2>{name}</h2><p>{text}</p>", name = name, text = text)
    };
    let body = html!(
        r#"<p class="sub"><code>{code}</code></p>
<h1>{title}</h1>
{what}{cause}{user}{operator}{retry}
<p class="actions"><a class="btn" href="/">{icon}Your sessions</a></p>"#,
        code = code.as_str(),
        title = heading(code),
        what = part("What happened", &entry.what_happened),
        cause = part("Likely cause", &entry.likely_cause),
        user = part("What you can do", &entry.user_action),
        operator = part("What the operator can do", &entry.operator_action),
        retry = part("Does it help to try again?", &entry.retryable),
        icon = Icon::Back,
    );
    Ok(answer(
        StatusCode::OK,
        plain(heading(code), &Html::default(), &body),
    ))
}

/// An address that is no page.
pub fn nothing(visit: &Visit) -> Response {
    let mut response = visit.refused(&Error::new(
        ErrorCode::RequestInvalid,
        "There is no page at this address.",
    ));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response
}
