//! Signing in and out (CLI-02, SIGN-10).
//!
//! The poll of the device flow is adapted from the Hub,
//! `crates/openseat-cli/src/cmd/login.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

use super::files::{Credentials, token_of_env};
use super::http::{Client, Request};
use crate::output::{Failure, Form, Result, clean, say, say_json};
use openseat_studio_types::api::Me;
use openseat_studio_types::authz::Scope;
use openseat_studio_types::names::TOKEN_ENV;
use openseat_studio_types::secret::{ApiToken, Secret};
use openseat_studio_types::time::{Clock, SystemClock};
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

/// The paths of the device flow. They are no operations.
const START: &str = "/auth/device/code";
const TOKEN: &str = "/auth/device/token";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// What `slow_down` adds to the pause.
const STEP: Duration = Duration::from_secs(5);
/// The pauses and the wait that are believed, whatever a server says.
const PAUSES: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));
const LONGEST_WAIT: Duration = Duration::from_secs(30 * 60);

#[derive(Deserialize)]
struct Started {
    device_code: Secret,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct Granted {
    access_token: Secret,
    expires_in: u64,
    scope: String,
}

/// A name for this computer. The person sees it when they approve.
fn label() -> String {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let host: String = host
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        .take(48)
        .collect();
    if host.is_empty() {
        "cli".into()
    } else {
        format!("cli {host}")
    }
}

pub async fn login(client: &Client, scopes: &[Scope], form: Form) -> Result<()> {
    // A token that cannot be kept is not asked for.
    let mut held = Credentials::load()?;
    Credentials::prepare()?;

    let mut members = vec![("label", label())];
    if !scopes.is_empty() {
        let words: Vec<_> = scopes.iter().map(|s| s.as_str()).collect();
        members.push(("scope", words.join(" ")));
    }
    let (status, body) = client.post_form(START, &members).await?;
    if !status.is_success() {
        return Err(refusal(client, status, &body));
    }
    let started: Started = client.parse(&body)?;
    let page = started
        .verification_uri_complete
        .as_deref()
        .unwrap_or(&started.verification_uri);
    eprintln!("Open this page in a browser and approve the request:\n");
    eprintln!("    {}\n", clean(page));
    eprintln!("The page shows the code {}.", clean(&started.user_code));

    let ask = async || {
        let members = [
            ("grant_type", GRANT.to_owned()),
            ("device_code", started.device_code.expose().to_owned()),
        ];
        client.post_form(TOKEN, &members).await
    };
    let body = poll(client, &started, tokio::time::sleep, ask).await?;
    let granted: Granted = client.parse(&body)?;
    let token = granted.access_token;
    let earlier = held.token(client.server());
    held.set(client.server(), token.clone());
    let signed_in = Client::new(client.server().to_owned(), Some(token.clone()))?;
    if let Err(failure) = held.save() {
        // A live token that nobody holds is given up.
        let _ = revoke(&signed_in, &token).await;
        return Err(failure);
    }

    let expires = SystemClock
        .now()
        .plus(Duration::from_secs(granted.expires_in));
    // The token is held, so a failure of this one read does not undo that.
    let me: Option<Me> = match signed_in.ask(Request::new("me.get", &[])?).await {
        Ok(body) => client.parse(&body).ok(),
        Err(_) => None,
    };
    if token_of_env().is_some() {
        eprintln!("warning: {TOKEN_ENV} is set and goes before the token that is now stored");
    }
    if let Some(old) = earlier.and_then(|t| ApiToken::parse(t.expose())) {
        eprintln!(
            "note: the token {} that this computer held before works until it expires or is revoked in the browser",
            old.id
        );
    }
    if form == Form::Json {
        return say_json(&json!({
            "server": client.server(),
            "account": me,
            "scopes": granted.scope.split_whitespace().collect::<Vec<_>>(),
            "expires_at": expires,
        }));
    }
    let who = me.map_or_else(|| "an account that could not be read".into(), |m| m.name);
    say(&format!(
        "Signed in to {} as {}. Scopes: {}. The token expires at {expires}.",
        client.server(),
        clean(&who),
        clean(&granted.scope)
    ));
    Ok(())
}

/// Asks for the token until the person decides or the request expires.
async fn poll<S: Future<Output = ()>>(
    client: &Client,
    started: &Started,
    pause_for: impl Fn(Duration) -> S,
    mut ask: impl AsyncFnMut() -> Result<(StatusCode, String)>,
) -> Result<String> {
    let mut left = Duration::from_secs(started.expires_in).min(LONGEST_WAIT);
    let mut pause = Duration::from_secs(started.interval.unwrap_or(5)).clamp(PAUSES.0, PAUSES.1);
    loop {
        left = left.checked_sub(pause).ok_or_else(|| {
            Failure::NotSignedIn(
                "the request expired before it was approved; run openseat-studio login again"
                    .into(),
            )
        })?;
        pause_for(pause).await;
        let (status, body) = ask().await?;
        if status.is_success() {
            return Ok(body);
        }
        let answer: Value = serde_json::from_str(&body).unwrap_or_default();
        match answer.get("error").and_then(Value::as_str) {
            Some("authorization_pending") => {}
            Some("slow_down") => pause = (pause + STEP).min(PAUSES.1),
            _ => return Err(refusal(client, status, &body)),
        }
    }
}

/// The end of a sign-in that gave no token. The answer has a code, which
/// begins with `auth.` where the person or the time decided.
fn refusal(client: &Client, status: StatusCode, body: &str) -> Failure {
    let mut answer: Value = serde_json::from_str(body).unwrap_or_default();
    let text = |name: &str| answer.get(name).and_then(Value::as_str).map(str::to_owned);
    let Some(code) = text("code") else {
        return client.strange(&format!("status {} without a code", status.as_u16()));
    };
    // The token endpoint says `message` where a problem document says
    // `detail`.
    if text("detail").is_none() {
        let message = text("message").unwrap_or(code);
        answer["detail"] = json!(message);
    }
    Failure::Api(answer)
}

/// What became of a token that is given up.
#[derive(PartialEq)]
enum Revoked {
    Now,
    Before,
}

async fn revoke(client: &Client, token: &Secret) -> Result<Revoked> {
    let id = ApiToken::parse(token.expose())
        .ok_or_else(|| Failure::usage("the held token is not a token of a Studio"))?
        .id;
    let request = Request::new("token.revoke", &[id.as_str()])?;
    match client.ask(request).await {
        Ok(_) => Ok(Revoked::Now),
        // The server does not take the token any more.
        Err(failure) if failure.code() == Some("auth.invalid_token") => Ok(Revoked::Before),
        Err(failure) => Err(failure),
    }
}

pub async fn logout(server: String, form: Form) -> Result<()> {
    let from_env = token_of_env();
    let is_env = from_env.is_some();
    let mut held = Credentials::load()?;
    let token = from_env.or_else(|| held.token(&server));
    let client = Client::new(server, token.clone())?;
    let token = token.ok_or_else(|| client.not_signed_in())?;
    // The file is kept where the server was not reached: the token lives on
    // there, and the person has to be able to give it up later.
    let outcome = revoke(&client, &token).await?;
    if !is_env {
        held.remove(client.server());
        held.save()?;
    }
    if form == Form::Json {
        return say_json(&json!({
            "server": client.server(),
            "revoked": outcome == Revoked::Now,
            "removed": !is_env,
        }));
    }
    let what = match outcome {
        Revoked::Now => "The token is revoked",
        Revoked::Before => "The server did not take the token any more",
    };
    say(&if is_env {
        format!("{what}. It came from {TOKEN_ENV}, which this command cannot unset.")
    } else {
        format!("{what}. It is removed from this computer.")
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn started(expires_in: u64, interval: u64) -> Started {
        Started {
            device_code: Secret::new("d"),
            user_code: "u".into(),
            verification_uri: "v".into(),
            verification_uri_complete: None,
            expires_in,
            interval: Some(interval),
        }
    }

    /// Polls with these answers, and gives the pauses that were made.
    async fn run(started: Started, answers: &[(u16, &str)]) -> (Vec<u64>, Result<String>) {
        let client = Client::new("http://127.0.0.1:1".into(), None).unwrap();
        let pauses = RefCell::new(Vec::new());
        let mut answers = answers.iter();
        let pause_for = |pause: Duration| {
            pauses.borrow_mut().push(pause.as_secs());
            std::future::ready(())
        };
        let ask = async || {
            let (status, body) = answers.next().expect("polled once more");
            Ok((StatusCode::from_u16(*status).unwrap(), (*body).to_owned()))
        };
        let end = poll(&client, &started, pause_for, ask).await;
        (pauses.into_inner(), end)
    }

    const PENDING: (u16, &str) = (
        400,
        r#"{"error":"authorization_pending","code":"auth.device_pending","message":"m"}"#,
    );
    const SLOW: (u16, &str) = (
        400,
        r#"{"error":"slow_down","code":"auth.slow_down","message":"m"}"#,
    );

    #[tokio::test]
    async fn a_poll_waits_as_the_server_says() {
        let (pauses, end) = run(started(600, 5), &[PENDING, SLOW, PENDING, (200, "token")]).await;
        assert_eq!(pauses, [5, 5, 10, 10]);
        assert_eq!(end.unwrap(), "token");
    }

    #[tokio::test]
    async fn a_poll_ends_with_the_request() {
        let (pauses, end) = run(started(11, 5), &[PENDING, PENDING]).await;
        assert_eq!((pauses.len(), end.unwrap_err().status()), (2, 3));
        // No server makes this command spin or wait for a day.
        let (pauses, _) = run(started(2, 0), &[PENDING, PENDING]).await;
        assert_eq!(pauses, [1, 1]);
        let (pauses, _) = run(started(u64::MAX, u64::MAX), &[PENDING; 30]).await;
        assert_eq!((pauses.len(), pauses[0]), (30, 60));
    }

    #[tokio::test]
    async fn a_refused_request_is_a_refusal_with_its_code() {
        let denied = r#"{"error":"access_denied","code":"auth.device_denied","message":"no"}"#;
        let (_, end) = run(started(600, 5), &[(400, denied)]).await;
        let failure = end.unwrap_err();
        assert_eq!(
            (failure.status(), failure.code()),
            (3, Some("auth.device_denied"))
        );
        let (_, end) = run(started(600, 5), &[(502, "<html>")]).await;
        assert_eq!(end.unwrap_err().status(), 4);
    }
}
