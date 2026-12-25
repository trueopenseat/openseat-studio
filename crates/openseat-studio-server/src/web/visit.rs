//! One request for a page. A page reads through the API of the same process
//! with the cookie of its person, so what a person may see, and what is
//! audited, is decided in one place.

use super::{Site, html, page};
use crate::Client;
use axum::Router;
use axum::body::Body;
use axum::extract::{FromRequestParts, Request};
use axum::response::{IntoResponse, Redirect, Response};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header, request};
use http_body_util::{BodyExt, Limited};
use openseat_studio_auth::{Admitted, SignedIn};
use openseat_studio_types::api::{Me, Problem};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::{SESSION_COOKIE, UNATTENDED_HEADER};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::Timestamp;
use serde::de::DeserializeOwned;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr};
use tower::ServiceExt;

/// The largest answer of the API that a page reads.
const MAX_ANSWER: usize = 8 * 1024 * 1024;

/// The end of a page before it is made.
pub enum Stop {
    /// A refusal or a failure.
    Refused(Error),
    /// Another answer, such as the way to the sign-in.
    Answer(Box<Response>),
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Self::Refused(error)
    }
}

impl From<Response> for Stop {
    fn from(response: Response) -> Self {
        Self::Answer(Box::new(response))
    }
}

/// The result of a page.
pub type Page = Result<Response, Stop>;

/// The request.
pub struct Visit {
    pub site: Site,
    pub uri: Uri,
    pub headers: HeaderMap,
    pub client: Client,
    pub request_id: RequestId,
}

impl FromRequestParts<Site> for Visit {
    type Rejection = Infallible;
    async fn from_request_parts(
        parts: &mut request::Parts,
        site: &Site,
    ) -> Result<Self, Infallible> {
        Ok(Self::of(parts, site))
    }
}

impl Visit {
    pub fn of(parts: &request::Parts, site: &Site) -> Self {
        // The listener notes who asks. Without it (a test of the pages alone)
        // the address is one that no person has.
        let client = parts.extensions.get::<Client>().copied();
        let request_id = parts.extensions.get::<RequestId>().copied();
        Self {
            site: site.clone(),
            uri: parts.uri.clone(),
            headers: parts.headers.clone(),
            client: client.unwrap_or(Client {
                address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                https: true,
            }),
            request_id: request_id.unwrap_or_else(RequestId::new),
        }
    }

    /// Whether a browser asks for a page.
    pub fn is_browser(&self) -> bool {
        super::wants_page(&self.headers)
    }

    /// Whether a browser only guesses that the page will be wanted.
    pub fn is_prefetch(&self) -> bool {
        ["sec-purpose", "purpose"]
            .iter()
            .filter_map(|name| self.headers.get(*name)?.to_str().ok())
            .any(|value| value.contains("prefetch") || value.contains("prerender"))
    }

    /// Who holds the cookie. A token opens no page.
    pub async fn admitted(&self) -> Result<Admitted> {
        let cookie = self
            .cookie()?
            .ok_or_else(|| Error::of(ErrorCode::AuthSessionExpired))?;
        let auth = &self.site.app.auth;
        if self.headers.contains_key(UNATTENDED_HEADER) {
            return auth.readmit_cookie(&cookie).await;
        }
        auth.admit_cookie(&cookie).await
    }

    /// The sign-in cookie. Two of them are refused, because neither can be
    /// trusted.
    pub fn cookie(&self) -> Result<Option<Secret>> {
        cookie(&self.headers, SESSION_COOKIE)
    }

    /// The token for the forms of this person.
    pub fn csrf(&self) -> Result<String> {
        Ok(self.cookie()?.as_ref().map(page::csrf).unwrap_or_default())
    }

    /// The time of this request.
    pub fn now(&self) -> Timestamp {
        self.site.app.clock.now()
    }

    /// The members of the address. One that is repeated or unreadable is
    /// refused.
    pub fn query(&self) -> Result<Vec<(String, String)>> {
        let pairs = html::decode_pairs(self.uri.query().unwrap_or_default());
        pairs.ok_or_else(|| Error::of(ErrorCode::RequestInvalid))
    }

    /// One member of the address.
    pub fn asked(&self, name: &str) -> Result<Option<String>> {
        Ok(self
            .query()?
            .into_iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
            .filter(|value| !value.is_empty()))
    }

    /// Asks an operation of the API as this person.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        key: Option<HeaderValue>,
    ) -> Result<Response> {
        let mut request = Request::builder().method(method).uri(path);
        let unattended = HeaderName::from_bytes(UNATTENDED_HEADER.as_bytes()).ok();
        let given = [header::COOKIE, header::ORIGIN, header::USER_AGENT];
        for name in given.into_iter().chain(unattended) {
            for value in self.headers.get_all(&name) {
                request = request.header(&name, value);
            }
        }
        if let Some(key) = key {
            request = request.header("idempotency-key", key);
        }
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .extension(self.request_id)
            .extension(self.client)
            .body(body.map_or_else(Body::empty, Body::from))
            .map_err(|_| Error::of(ErrorCode::RequestInvalid))?;
        let api: Router = self.site.api.clone();
        api.oneshot(request).await.map_err(|never| match never {})
    }

    /// Reads one resource.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        read(self.call(Method::GET, path, None, None).await?).await
    }

    /// Who is signed in. Nobody is sent to the sign-in.
    pub async fn me(&self) -> Result<Me, Stop> {
        match self.get("/api/v1/me").await {
            Ok(me) => Ok(me),
            Err(error) if error.code == ErrorCode::AuthSessionExpired && self.is_browser() => {
                Err(self.to_sign_in("/auth/sign-in").into())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The way to the sign-in. A cookie that names no live sign-in goes.
    pub fn to_sign_in(&self, address: &str) -> Response {
        let mut response = Redirect::to(address).into_response();
        if let Ok(Some(_)) = self.cookie() {
            clear_cookie(&mut response, SESSION_COOKIE);
        }
        response
    }

    /// Ends a page: a refusal becomes a page of its own.
    pub fn show(&self, page: Page) -> Response {
        match page {
            Ok(response) => response,
            Err(Stop::Answer(response)) => *response,
            Err(Stop::Refused(error)) => self.refused(&error),
        }
    }

    /// A refusal: a page for a browser, the problem document for a program.
    /// A cookie that names no live sign-in goes.
    pub fn refused(&self, error: &Error) -> Response {
        let mut response = if self.is_browser() {
            let back = self.came_from();
            super::refusals::page(error, self.request_id, back.as_deref())
        } else {
            crate::api::problem(error, self.request_id)
        };
        if error.code == ErrorCode::AuthSessionExpired && matches!(self.cookie(), Ok(Some(_))) {
            clear_cookie(&mut response, SESSION_COOKIE);
        }
        response
    }

    /// The page of the Studio that this request came from, as path and
    /// query. It is used for a way back and for nothing that decides.
    pub fn came_from(&self) -> Option<String> {
        let referer = self.headers.get(header::REFERER)?.to_str().ok()?;
        let path = referer.strip_prefix(&self.site.app.config.studio_origin())?;
        (path.starts_with('/') && !path.starts_with("//") && !path.contains('\\'))
            .then(|| path.to_owned())
    }
}

/// One cookie of a request.
pub fn cookie(headers: &HeaderMap, name: &str) -> Result<Option<Secret>> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(key, _)| *key == name);
    match (found.next(), found.next()) {
        (_, Some(_)) => Err(Error::of(ErrorCode::RequestInvalid)),
        (first, None) => Ok(first.map(|(_, value)| Secret::new(value))),
    }
}

/// Sets a cookie of the Studio host with the attributes that each has.
/// They are always `Secure`: a browser takes a name with `__Host-` in no
/// other way, and takes it on `localhost` without TLS too.
pub fn set_cookie(response: &mut Response, name: &str, value: &str, max_age: u64) {
    let text = format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    if let Ok(value) = HeaderValue::from_str(&text) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

/// Gives the browser the cookie of a sign-in that was just made.
pub fn set_session_cookie(response: &mut Response, config: &Config, done: &SignedIn) {
    let life = config.auth.session_max.millis() / 1000;
    set_cookie(response, SESSION_COOKIE, done.cookie.expose(), life);
}

/// Clears one.
pub fn clear_cookie(response: &mut Response, name: &str) {
    set_cookie(response, name, "", 0);
}

/// Reads an answer of the API: the resource, or the error of the problem.
pub async fn read<T: DeserializeOwned>(response: Response) -> Result<T> {
    let (head, body) = response.into_parts();
    let bytes = Limited::new(body, MAX_ANSWER)
        .collect()
        .await
        .map_err(|_| {
            Error::new(
                ErrorCode::InternalUnexpected,
                "An answer of the API could not be read.",
            )
        })?
        .to_bytes();
    if head.status.is_success() {
        // An answer without a body reads as `null`.
        let bytes: &[u8] = if bytes.is_empty() { b"null" } else { &bytes };
        return serde_json::from_slice(bytes).map_err(|error| {
            Error::new(
                ErrorCode::InternalUnexpected,
                format!("An answer of the API has another form: {error}"),
            )
        });
    }
    let problem: Problem =
        serde_json::from_slice(&bytes).map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
    let mut error = Error::new(problem.code, problem.detail);
    error.detail = problem.details;
    error.retry_after = head
        .headers
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok()?.parse().ok());
    Err(error)
}

/// Answers 303: the browser asks for the address with a `GET`.
pub fn see_other(address: &str) -> Response {
    match HeaderValue::from_str(address) {
        Ok(address) => (StatusCode::SEE_OTHER, [(header::LOCATION, address)]).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
