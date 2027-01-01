//! The forms of the pages (WEB-01, DL-284). A form is posted to the path of
//! its operation. Here it becomes the JSON request that a program would send,
//! with the cookie of the person, and the answer becomes a page or the way to
//! one. The API decides everything; this only translates, and refuses a form
//! that no page of the Studio made for this sign-in.

use super::html::decode_pairs;
use super::visit::{Page, Visit, clear_cookie, read, see_other};
use super::{Site, admin, open, page, ports, tokens};
use crate::api::request::read_body;
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use http::{HeaderMap, HeaderValue, Method, header};
use openseat_studio_types::api::{OneTimePassword, OpenAnswer, SessionView, UserView};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::SESSION_COOKIE;
use openseat_studio_types::ops::{self, Operation};
use serde_json::{Map, Value};
use tower::ServiceExt;

/// The largest form.
pub const MAX_FORM: usize = 64 * 1024;
/// The members that are a list in the body of their operation.
const LISTS: [&str; 2] = ["scopes", "principals"];
/// The members that are a yes or a no.
const FLAGS: [&str; 1] = ["administrator"];

/// Whether the body of a request is a form of a browser.
pub fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| {
            kind.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// Reads the members of a form.
pub async fn members(body: Body) -> Result<Vec<(String, String)>> {
    let refused = || Error::new(ErrorCode::RequestInvalid, "The form is not valid.");
    let bytes = read_body(body, MAX_FORM).await?;
    let text = std::str::from_utf8(&bytes).map_err(|_| refused())?;
    decode_pairs(text).ok_or_else(refused)
}

/// Whether a request comes from a page of the Studio host.
pub fn check_origin(visit: &Visit) -> Result<()> {
    let mut origins = visit.headers.get_all(header::ORIGIN).iter();
    let own = visit.site.app.config.studio_origin();
    match (origins.next(), origins.next()) {
        (Some(origin), None) if origin.as_bytes() == own.as_bytes() => Ok(()),
        _ => Err(Error::of(ErrorCode::AuthOriginRefused)),
    }
}

/// A request below `/api/`: a form is translated, everything else goes to
/// the API as it is.
pub async fn api(site: &Site, request: Request) -> Response {
    if request.method() != Method::POST || !is_form(request.headers()) {
        if is_export(&request) {
            return export(site, request).await;
        }
        let answer = site.api.clone().oneshot(request).await;
        return answer.unwrap_or_else(|never| match never {});
    }
    let (head, body) = request.into_parts();
    let visit = Visit::of(&head, site);
    let page = submit(&visit, body).await;
    visit.show(page)
}

/// Whether a browser sent the form of the export. It is the one form of the
/// pages that changes nothing, and so the one with `GET`.
fn is_export(request: &Request) -> bool {
    request.method() == Method::GET
        && request.uri().path() == admin::EXPORT
        && super::wants_page(request.headers())
        && !request.headers().contains_key(header::AUTHORIZATION)
}

/// The file as the API streams it, or the page of its refusal.
async fn export(site: &Site, request: Request) -> Response {
    let (head, body) = request.into_parts();
    let visit = Visit::of(&head, site);
    let request = Request::from_parts(head, body);
    let answer = site.api.clone().oneshot(request).await;
    let answer = answer.unwrap_or_else(|never| match never {});
    if answer.status().is_success() {
        return answer;
    }
    let page = refused(&visit, answer).await;
    visit.show(page)
}

/// What a form asks for.
struct Asked {
    method: Method,
    operation: &'static Operation,
    key: Option<HeaderValue>,
    members: Map<String, Value>,
}

async fn submit(visit: &Visit, body: Body) -> Page {
    // A program sends JSON. A form beside a token is neither.
    if visit.headers.contains_key(header::AUTHORIZATION) || visit.uri.query().is_some() {
        return Err(Error::of(ErrorCode::RequestInvalid).into());
    }
    let cookie = visit
        .cookie()?
        .ok_or_else(|| Error::of(ErrorCode::AuthSessionExpired))?;
    check_origin(visit)?;
    let mut members = members(body).await?;
    let mut take = |name: &str| -> Result<Option<String>> {
        let mut found = members.extract_if(.., |(key, _)| key == name);
        match (found.next(), found.next()) {
            (_, Some(_)) => Err(Error::of(ErrorCode::RequestInvalid)),
            (first, None) => Ok(first.map(|(_, value)| value)),
        }
    };
    let csrf = take("_csrf")?.unwrap_or_default();
    if !page::csrf_matches(&cookie, &csrf) {
        return Err(Error::of(ErrorCode::RequestCsrfRefused).into());
    }
    let method = match take("_method")?.as_deref() {
        None => Method::POST,
        Some("DELETE") => Method::DELETE,
        Some("PATCH") => Method::PATCH,
        Some("PUT") => Method::PUT,
        Some(_) => return Err(Error::of(ErrorCode::RequestInvalid).into()),
    };
    let key = take("_idempotency_key")?
        .map(|key| HeaderValue::from_str(&key))
        .transpose()
        .map_err(|_| Error::of(ErrorCode::RequestInvalid))?;
    let path = visit.uri.path();
    let asked = Asked {
        operation: operation(&method, path).ok_or_else(|| Error::of(ErrorCode::RequestInvalid))?,
        method,
        key,
        members: json(members)?,
    };
    // An operation without members takes no body.
    // The display name is the one whose empty field says something: that
    // there is none any more.
    let body = (!asked.members.is_empty() || asked.operation.id == "user.set_display_name")
        .then(|| serde_json::to_vec(&asked.members))
        .transpose()
        .map_err(|_| Error::of(ErrorCode::RequestInvalid))?;
    let answer = visit
        .call(asked.method.clone(), path, body, asked.key.clone())
        .await?;
    if !answer.status().is_success() {
        return refused(visit, answer).await;
    }
    answered(visit, &asked, answer).await
}

/// The row of the operation table that a method and a path name.
fn operation(method: &Method, path: &str) -> Option<&'static Operation> {
    let fits = |pattern: &str| {
        let mut parts = path.split('/');
        pattern.split('/').all(|want| {
            parts
                .next()
                .is_some_and(|got| want == got || (want.starts_with('{') && !got.is_empty()))
        }) && parts.next().is_none()
    };
    ops::current().find(|operation| {
        operation
            .routes
            .iter()
            .any(|(m, pattern)| m.as_str() == method.as_str() && fits(pattern))
    })
}

/// The members as the JSON body of the operation: `a.b` is a member of the
/// object `a`, and an empty field is an absent one.
fn json(members: Vec<(String, String)>) -> Result<Map<String, Value>> {
    let refused = || Error::of(ErrorCode::RequestInvalid);
    let mut out = Map::new();
    for (name, value) in members {
        if value.is_empty() {
            continue;
        }
        let (object, name) = match name.split_once('.') {
            Some((object, name)) => (Some(object.to_owned()), name.to_owned()),
            None => (None, name),
        };
        let place = match object {
            None => &mut out,
            Some(object) => out
                .entry(object)
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or_else(refused)?,
        };
        if LISTS.contains(&name.as_str()) {
            // A field of several lines has one entry on each.
            let lines = value.lines().map(str::trim).filter(|line| !line.is_empty());
            place
                .entry(name)
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(refused)?
                .extend(lines.map(|line| Value::String(line.to_owned())));
            continue;
        }
        let value = match (FLAGS.contains(&name.as_str()), value.as_str()) {
            (true, "true") => Value::Bool(true),
            _ => Value::String(value),
        };
        if place.insert(name, value).is_some() {
            return Err(refused());
        }
    }
    Ok(out)
}

/// A refusal: a page with its status. On the way to a session the person
/// stays where they were, and a sign-in that is too old is made again.
async fn refused(visit: &Visit, answer: Response) -> Page {
    let error = match read::<Value>(answer).await {
        Err(error) => error,
        Ok(_) => Error::of(ErrorCode::InternalUnexpected),
    };
    if error.code == ErrorCode::AuthReauthRequired {
        return Ok(see_other("/auth/sign-in?again=1"));
    }
    if let Some(target) = visit.came_from().as_deref().and_then(open::target_of) {
        return open::refused_resume(visit, &target, &error).await;
    }
    let response = visit.refused(&error);
    Ok(response)
}

/// The answer of a success, by the table of WEB-01.
async fn answered(visit: &Visit, asked: &Asked, answer: Response) -> Page {
    let from = visit.came_from().unwrap_or_default();
    let of_administrator = from.starts_with("/admin/");
    Ok(match asked.operation.id {
        "session.start" => {
            let session: SessionView = read(answer).await?;
            see_other(&format!("/sessions/{}", session.id))
        }
        "session.resume" | "session.stop" | "session.keep_alive" => {
            let session: SessionView = read(answer).await?;
            match open::target_of(&from) {
                Some(target) if asked.operation.id == "session.resume" => {
                    open::resumed(visit, &session).await?;
                    see_other(&open::address(&target))
                }
                _ => see_other(&detail(of_administrator, &session.id.to_string())),
            }
        }
        "session.agent_revoke" => {
            let id = visit.uri.path().split('/').nth(4).unwrap_or_default();
            see_other(&detail(of_administrator, id))
        }
        "session.open" => {
            let open: OpenAnswer = read(answer).await?;
            see_other(&open.url)
        }
        "session.delete" | "session.force_delete" => see_other(if of_administrator {
            "/admin/sessions"
        } else {
            "/"
        }),
        "port.share" => {
            let id = visit.uri.path().split('/').nth(4).unwrap_or_default();
            return ports::shared(visit, id, read(answer).await?).await;
        }
        // The path names the share and not its session, so the way back is
        // the page that it was ended on.
        "port.unshare" => {
            let page = from.split('?').next().unwrap_or_default();
            let mut parts = page.split('/').skip(1);
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("sessions"), Some(id), Some("ports"), None) => see_other(&shares_of(id)),
                _ => see_other("/"),
            }
        }
        "token.create" => return tokens::created(visit, read(answer).await?).await,
        "token.revoke" | "password.change" if !of_administrator => see_other("/tokens"),
        "sign_in_session.end" => match visit.me().await {
            Ok(_) => see_other("/tokens"),
            // It was this one.
            Err(_) => {
                let mut response = see_other("/auth/sign-in");
                clear_cookie(&mut response, SESSION_COOKIE);
                response
            }
        },
        "user.create" | "user.password_reset" => {
            let value: Value = read(answer).await?;
            match serde_json::from_value::<OneTimePassword>(value.clone()) {
                Ok(password) => tokens::one_time_password(visit, &password),
                Err(_) => {
                    let user: UserView = serde_json::from_value(value)
                        .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
                    see_other(&format!("/admin/users/{}", user.id))
                }
            }
        }
        "user.delete" => see_other("/admin/users"),
        "policy.explain" => return admin::explained(visit, read(answer).await?).await,
        // Every other change is one of a user by an administrator. The query
        // is the question before the change, which is answered.
        _ if of_administrator => see_other(from.split('?').next().unwrap_or_default()),
        _ => see_other("/"),
    })
}

/// The page of the ports of a session.
pub fn shares_of(id: &str) -> String {
    format!("/sessions/{id}/ports")
}

fn detail(of_administrator: bool, id: &str) -> String {
    let area = if of_administrator { "/admin" } else { "" };
    format!("{area}/sessions/{id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pairs(text: &str) -> Vec<(String, String)> {
        decode_pairs(text).unwrap()
    }

    /// DL-284: the members of a form are the members of the JSON body.
    #[test]
    fn a_form_means_the_same_as_the_body() {
        let start = "environment.kind=preset&environment.name=python&session_type=&backend=host";
        assert_eq!(
            Value::Object(json(pairs(start)).unwrap()),
            json!({"environment": {"kind": "preset", "name": "python"}, "backend": "host"})
        );
        let token = "label=ci&scopes=read&scopes=session";
        assert_eq!(
            Value::Object(json(pairs(token)).unwrap()),
            json!({"label": "ci", "scopes": ["read", "session"]})
        );
        assert_eq!(
            Value::Object(json(pairs("administrator=true")).unwrap()),
            json!({"administrator": true})
        );
        let share = "audience=named&principals=bob%0D%0A%0D%0A+group%3Alab+%0D%0A&expires_in=";
        assert_eq!(
            Value::Object(json(pairs(share)).unwrap()),
            json!({"audience": "named", "principals": ["bob", "group:lab"]})
        );
        assert!(json(pairs("label=a&label=b")).is_err());
        assert!(json(pairs("a=1&a.b=2")).is_err());
    }

    #[test]
    fn a_path_names_one_operation() {
        let id = |method: Method, path| operation(&method, path).map(|o| o.id);
        assert_eq!(id(Method::POST, "/api/v1/sessions"), Some("session.start"));
        assert_eq!(
            id(Method::DELETE, "/api/v1/sessions/x"),
            Some("session.delete")
        );
        assert_eq!(id(Method::DELETE, "/api/v1/tokens/x"), Some("token.revoke"));
        assert_eq!(id(Method::POST, "/api/v1/tokens/x"), None);
        assert_eq!(id(Method::DELETE, "/api/v1/sessions/"), None);
        assert_eq!(id(Method::DELETE, "/api/v1/sessions/x/y"), None);
    }
}
