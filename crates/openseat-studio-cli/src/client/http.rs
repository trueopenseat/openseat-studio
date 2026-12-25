//! The one way in which a command asks a server.
//!
//! What a request may wait for, that no redirect is followed, and what is
//! said when no usable answer comes are adapted from the Hub,
//! `crates/openseat-cli/src/client.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

use crate::output::{Failure, Result, clean};
use openseat_studio_types::authz::Access;
use openseat_studio_types::error::Error;
use openseat_studio_types::ops::{self, Method};
use openseat_studio_types::secret::Secret;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_TYPE, HeaderValue, LOCATION, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use reqwest::{RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::time::Duration;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

/// A connection that has become a WebSocket.
pub type Socket = reqwest::Upgraded;

/// The longest answer that is held in memory. A stream has no limit.
const MAX_BODY: usize = 32 << 20;
const CONNECT: Duration = Duration::from_secs(10);
/// How long a connection may be silent.
const SILENCE: Duration = Duration::from_secs(120);

/// An operation with the values of one command.
pub struct Request {
    method: Method,
    path: String,
    body: Option<Value>,
    needs_token: bool,
}

impl Request {
    /// The operation of an id. The values fill the names in braces in their
    /// order.
    pub fn new(id: &str, values: &[&str]) -> Result<Self> {
        let route = ops::find(id).and_then(|o| o.routes.first().map(|r| (o, r)));
        let (operation, (method, template)) =
            route.ok_or_else(|| Failure::from(Error::unfinished(&format!("The request {id}"))))?;
        let mut values = values.iter();
        let part = |part: &str| {
            if part.starts_with('{') {
                values.next().map(|v| encode(v)).unwrap_or_default()
            } else {
                part.to_owned()
            }
        };
        let path: Vec<String> = template.split('/').map(part).collect();
        Ok(Self {
            method: *method,
            path: path.join("/"),
            body: None,
            needs_token: operation.access != Access::Public,
        })
    }

    pub fn query(mut self, members: &[(&str, String)]) -> Self {
        if !members.is_empty() {
            self.path = format!("{}?{}", self.path, form(members));
        }
        self
    }

    pub fn body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }
}

/// Text as one part of a path, a query or a form.
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn form(members: &[(&str, String)]) -> String {
    let pairs: Vec<String> = members
        .iter()
        .map(|(name, value)| format!("{name}={}", encode(value)))
        .collect();
    pairs.join("&")
}

/// A server, and the token for it.
pub struct Client {
    http: reqwest::Client,
    server: String,
    token: Option<Secret>,
}

impl Client {
    pub fn new(server: String, token: Option<Secret>) -> Result<Self> {
        // The process has one provider for TLS. A second call changes
        // nothing. The library advises against ring for its lack of
        // post-quantum key exchange; the stack of the Studio names it.
        #[expect(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .user_agent(concat!("openseat-studio/", env!("CARGO_PKG_VERSION")))
            // The token goes to the host that the person named and nowhere
            // else.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT)
            .read_timeout(SILENCE)
            .build()
            .map_err(|_| Failure::usage("TLS could not be set up on this computer"))?;
        let plain = server.strip_prefix("http://");
        if plain.is_some_and(|host| !is_loopback(host)) {
            eprintln!(
                "warning: {server} is not an https address; whoever is on the way can read the token"
            );
        }
        Ok(Self {
            http,
            server,
            token,
        })
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    /// Asks, and gives the answer once its status is a success.
    pub async fn open(&self, request: Request) -> Result<Response> {
        let url = format!("{}{}", self.server, request.path);
        let changes = request.method != Method::Get;
        let method = reqwest::Method::from_bytes(request.method.as_str().as_bytes())
            .map_err(|_| Failure::usage("the request could not be built"))?;
        let mut builder = self
            .http
            .request(method, url)
            .header(ACCEPT, "application/json, application/problem+json");
        if request.needs_token {
            let token = self.token.as_ref().ok_or_else(|| self.not_signed_in())?;
            builder = builder.header(AUTHORIZATION, bearer(token)?);
        }
        if let Some(body) = &request.body {
            builder = builder.json(body);
        }
        let response = self.send(builder, changes).await?;
        if response.status().is_success() {
            return Ok(response);
        }
        Err(self.refusal(response, changes).await)
    }

    /// Opens a WebSocket for bytes at a path of the server. A refusal is the
    /// same as that of any other request.
    pub async fn socket(
        &self,
        path: &str,
        protocol: &'static str,
        (name, value): (&'static str, HeaderValue),
    ) -> Result<Socket> {
        let token = self.token.as_ref().ok_or_else(|| self.not_signed_in())?;
        let key = generate_key();
        let builder = self
            .http
            .get(format!("{}{path}", self.server))
            .header(ACCEPT, "application/problem+json")
            .header(AUTHORIZATION, bearer(token)?)
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header(SEC_WEBSOCKET_VERSION, "13")
            .header(SEC_WEBSOCKET_KEY, &key)
            .header(SEC_WEBSOCKET_PROTOCOL, protocol)
            .header(name, value);
        let response = self.send(builder, false).await?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(self.refusal(response, false).await);
        }
        let said = |name| response.headers().get(name).map(HeaderValue::as_bytes);
        if said(SEC_WEBSOCKET_ACCEPT) != Some(derive_accept_key(key.as_bytes()).as_bytes())
            || said(SEC_WEBSOCKET_PROTOCOL) != Some(protocol.as_bytes())
        {
            return Err(self.strange("its WebSocket is not the one that was asked for"));
        }
        response
            .upgrade()
            .await
            .map_err(|e| self.no_answer(&e, false))
    }

    /// Asks, and reads the whole answer.
    pub async fn ask(&self, request: Request) -> Result<String> {
        let changes = request.method != Method::Get;
        let response = self.open(request).await?;
        self.read(response, changes).await
    }

    /// Sends one of the two forms of the device flow. It needs no token and
    /// its refusals are not problem documents.
    pub async fn post_form(
        &self,
        path: &str,
        members: &[(&str, String)],
    ) -> Result<(StatusCode, String)> {
        let builder = self
            .http
            .post(format!("{}{path}", self.server))
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form(members));
        let response = self.send(builder, false).await?;
        let status = response.status();
        if status.is_redirection() {
            return Err(self.refusal(response, false).await);
        }
        Ok((status, self.read(response, false).await?))
    }

    async fn send(&self, builder: RequestBuilder, changes: bool) -> Result<Response> {
        builder
            .send()
            .await
            .map_err(|e| self.no_answer(&e, changes))
    }

    async fn read(&self, mut response: Response, changes: bool) -> Result<String> {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| self.no_answer(&e, changes))?
        {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(self.strange("its answer is too long"));
            }
            body.extend_from_slice(&chunk);
        }
        String::from_utf8(body).map_err(|_| self.strange("its answer is not text"))
    }

    /// The failure of a request that was sent and not answered.
    fn no_answer(&self, error: &reqwest::Error, changes: bool) -> Failure {
        let why = if error.is_timeout() {
            "it did not answer in time"
        } else if error.is_connect() {
            "no connection could be made"
        } else {
            "the connection ended before the answer"
        };
        let mut text = format!("cannot reach the server at {}: {why}", self.server);
        // A request that never left cannot have changed anything.
        if changes && !error.is_connect() {
            text.push_str(
                ". The outcome is not known: the change may have been made. Look at the state before you ask again",
            );
        }
        Failure::Unreachable(text)
    }

    pub fn strange(&self, what: &str) -> Failure {
        Failure::Unreachable(format!(
            "the server at {} did not answer as a Studio does: {what}",
            self.server
        ))
    }

    async fn refusal(&self, response: Response, changes: bool) -> Failure {
        let status = response.status();
        if status.is_redirection() {
            let to = response.headers().get(LOCATION);
            let to = to
                .and_then(|v| v.to_str().ok())
                .unwrap_or("another address");
            return self.strange(&format!(
                "it redirects to {}. No redirect is followed, so that a token reaches no other host",
                clean(to)
            ));
        }
        let body = match self.read(response, changes).await {
            Ok(body) => body,
            Err(failure) => return failure,
        };
        match serde_json::from_str::<Value>(&body) {
            Ok(problem) if problem.get("code").is_some_and(Value::is_string) => {
                Failure::Api(problem)
            }
            // Something between here and the Studio answered.
            _ => self.strange(&format!("status {} without a code", status.as_u16())),
        }
    }

    pub fn not_signed_in(&self) -> Failure {
        Failure::NotSignedIn(format!(
            "you are not signed in to {}; run openseat-studio login",
            self.server
        ))
    }

    /// Reads an answer into its type.
    pub fn parse<T: DeserializeOwned>(&self, body: &str) -> Result<T> {
        serde_json::from_str(body).map_err(|_| {
            self.strange("this command cannot read the answer; the two may be of different releases, and --json shows it as it is")
        })
    }
}

fn bearer(token: &Secret) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
        .map_err(|_| Failure::usage("the held token is not a token"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn is_loopback(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    name == "localhost"
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_stays_in_its_place() {
        let request = Request::new("user.pin_clear", &["a/../b", "x?y"]).unwrap();
        assert_eq!(
            request.path,
            "/api/v1/users/a%2F..%2Fb/identity-pins/x%3Fy/clear"
        );
        let list = Request::new("user.list", &[])
            .unwrap()
            .query(&[("name", "a&disabled=true".into())]);
        assert_eq!(list.path, "/api/v1/users?name=a%26disabled%3Dtrue");
        assert!(!Request::new("error.get", &["x"]).unwrap().needs_token);
        assert!(Request::new("repository_credential.store", &[]).is_err());
    }

    #[test]
    fn only_this_computer_is_loopback() {
        for yes in ["127.0.0.1:80", "localhost:1", "[::1]:8490", "127.8.8.8"] {
            assert!(is_loopback(yes), "{yes}");
        }
        for no in ["127.0.0.1.example.com", "localhost.example.com", "10.0.0.1"] {
            assert!(!is_loopback(no), "{no}");
        }
    }
}
