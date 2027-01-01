// Adapted from the Hub, `crates/openseat-auth/src/provider.rs` and
// `oauth2.rs` at 4689afc401cec0114899cb0c1bb891bb3dc08c6b, and the fresh
// sign-in from `accounts.rs` (`signed_in_just_now`) and `oidc.rs` there at
// 489131b37549fe6f0b7360abc048ff3f370f41a9.

//! The provider of `[auth.oidc]`: the requests to it, the exchange of the
//! code, and what its claims say of a person (SIGN-03).

use crate::oidc::{Discovery, KeyCache};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use openseat_studio_types::authz::FRESH_SECS;
use openseat_studio_types::config::{NameFrom, Oidc, OidcMode};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::identity::{ExternalIdentity, KeptName, SignInMethod};
use openseat_studio_types::secret::{Secret, SecretHash};
use openseat_studio_types::time::{Clock, Timestamp};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// The longest answer that is read.
const MAX_BODY: usize = 1024 * 1024;
/// The longest subject, in characters.
const MAX_SUBJECT: usize = 255;
/// The most bytes that are kept of a proposed account name. It is more than
/// any account name has, so a longer value fails as it should.
const MAX_NAME: usize = 256;

/// How far the clock of the provider may be ahead of ours, in seconds.
const CLOCK_LEEWAY: i64 = 60;

/// The oldest `auth_time` that makes a sign-in fresh, in seconds. A minute is
/// left then to do what the person signed in again for.
const OLDEST: i64 = FRESH_SECS - 60;

/// What a sign-in on its way remembers for the callback.
pub(crate) struct Expected {
    pub nonce: SecretHash,
    /// The PKCE verifier.
    pub verifier: Secret,
    /// Whether the provider was asked to sign the person in anew.
    pub again: bool,
}

/// The configured provider.
pub(crate) struct Provider {
    pub(crate) config: Oidc,
    secret: Secret,
    http: reqwest::Client,
    /// Where the provider sends the browser back to.
    redirect_uri: String,
    pub(crate) discovery: tokio::sync::Mutex<Discovery>,
    /// How often the discovery document was asked for.
    pub(crate) discoveries: std::sync::atomic::AtomicU64,
    pub(crate) keys: tokio::sync::Mutex<KeyCache>,
    /// How often the keys were asked for.
    pub(crate) key_requests: std::sync::atomic::AtomicU64,
}

/// Why nobody was identified.
pub(crate) struct Unidentified {
    pub error: Error,
    /// Whether it counts against the address. What the Studio or the
    /// provider did wrong does not: all people would be locked out for it.
    pub counts: bool,
}

impl From<Error> for Unidentified {
    fn from(error: Error) -> Self {
        let counts = matches!(
            error.code,
            ErrorCode::AuthFlowInvalid | ErrorCode::AuthInvalidCredentials
        );
        Self { error, counts }
    }
}

impl From<Failed> for Unidentified {
    fn from(failed: Failed) -> Self {
        Error::from(failed).into()
    }
}

/// As [`refused`], where the sender had no part in it.
fn refused_uncounted(why: &str) -> Unidentified {
    Unidentified {
        error: refused(why),
        counts: false,
    }
}

/// The refusal of what the provider or the browser sent. The cause is for the
/// operator, so it goes to the log.
pub(crate) fn refused(why: &str) -> Error {
    tracing::info!(why, "a sign-in through the provider was refused");
    Error::of(ErrorCode::AuthInvalidCredentials)
}

/// The refusal where the provider was to sign the person in anew and does not
/// say that it did.
pub(crate) fn not_confirmed(why: &str) -> Error {
    tracing::info!(why, "the provider did not confirm a fresh sign-in");
    Error::new(
        ErrorCode::AuthReauthRequired,
        "Your organisation's sign-in did not confirm that you signed in just now, so the Studio \
         cannot do what you asked for. Try it once more. If that does not help, ask the people \
         who run this Studio for another way.",
    )
}

/// The refusal where the provider has no way to say it, so that another try is
/// of no use.
pub(crate) fn cannot_confirm() -> Error {
    Error::new(ErrorCode::AuthReauthRequired, CANNOT_CONFIRM)
}

/// What a person is told of such a provider.
pub const CANNOT_CONFIRM: &str = "Your organisation's sign-in cannot confirm that you signed in \
     just now, so it does not help here. Ask the people who run this Studio for another way.";

/// The failure of a request to the provider.
#[derive(Debug)]
pub struct Failed {
    what: &'static str,
    /// Why, for the operator.
    pub why: String,
    /// Whether the provider or the directory gave an answer, which cannot be used.
    pub answered: bool,
}

pub(crate) fn unusable(what: &'static str, why: impl Into<String>) -> Failed {
    Failed {
        what,
        why: why.into(),
        answered: true,
    }
}

/// The same where it is not known that an answer came.
pub(crate) fn unreached(what: &'static str, why: impl Into<String>) -> Failed {
    Failed {
        answered: false,
        ..unusable(what, why)
    }
}

impl From<Failed> for Error {
    fn from(failed: Failed) -> Self {
        let Failed { what, why, .. } = failed;
        tracing::warn!(
            what,
            why,
            "the provider or the directory of the sign-in cannot be used"
        );
        Self::of(ErrorCode::IdentityDirectoryUnavailable)
    }
}

impl Provider {
    /// `roots` are certificates that are trusted beside those of the host.
    pub(crate) fn new(
        config: Oidc,
        secret: Secret,
        studio_origin: &str,
        roots: Vec<reqwest::Certificate>,
    ) -> Result<Self> {
        // Whoever installs it first wins, and another call changes nothing.
        #[allow(deprecated)] // As the server.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let limit = config.http_timeout.std();
        let http = reqwest::Client::builder()
            .https_only(true)
            // A redirect could lead a request that carries the client secret
            // or a code somewhere else.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(limit)
            .timeout(limit)
            .tls_certs_merge(roots)
            .user_agent(concat!("openseat-studio/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                Error::new(
                    ErrorCode::InternalUnexpected,
                    format!("The HTTP client for the sign-in provider cannot be made: {e}."),
                )
            })?;
        Ok(Self {
            config,
            secret,
            http,
            redirect_uri: format!("{studio_origin}/auth/oidc/callback"),
            discovery: tokio::sync::Mutex::default(),
            discoveries: Default::default(),
            keys: tokio::sync::Mutex::default(),
            key_requests: Default::default(),
        })
    }

    pub(crate) fn get(&self, url: &str) -> reqwest::RequestBuilder {
        self.http.get(url).header("accept", "application/json")
    }

    /// Sends a request and reads the answer, of bounded size. A redirect, an
    /// error of the server and no answer at all are failures.
    pub(crate) async fn send(
        &self,
        request: reqwest::RequestBuilder,
        what: &'static str,
    ) -> std::result::Result<(u16, Vec<u8>), Failed> {
        let failed = |e: reqwest::Error| unreached(what, plain_cause(&e));
        let mut response = request.send().await.map_err(failed)?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) || status >= 500 {
            return Err(unusable(what, format!("it answered {status}")));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(unusable(what, "the answer is too long"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok((status, body))
    }

    /// As [`Self::send`], for an answer that has to be 200 with a JSON object.
    pub(crate) async fn send_for_object(
        &self,
        request: reqwest::RequestBuilder,
        what: &'static str,
    ) -> std::result::Result<Map<String, Value>, Failed> {
        let (status, body) = self.send(request, what).await?;
        object(status, &body, what)
    }

    /// The address at the provider to send the browser to.
    pub(crate) async fn authorize_url(
        &self,
        state: &Secret,
        nonce: &Secret,
        verifier: &Secret,
        again: bool,
    ) -> Result<String> {
        let scopes = self.config.scopes.join(" ");
        let challenge = challenge(verifier);
        let mut pairs = vec![
            ("response_type", "code"),
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("scope", scopes.as_str()),
            ("state", state.expose()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        let address = match &self.config.mode {
            OidcMode::Oidc { .. } => {
                pairs.push(("nonce", nonce.expose()));
                self.discovered().await?.authorization_endpoint
            }
            // Without an ID token nothing would bring the nonce back.
            OidcMode::Oauth2 {
                authorization_url, ..
            } => authorization_url.clone(),
        };
        if again {
            pairs.extend([("prompt", "login"), ("max_age", "0")]);
        }
        Ok(with_query(&address, &url_pairs(&pairs)))
    }

    /// Exchanges the code and says who signed in.
    pub(crate) async fn identity(
        &self,
        code: &str,
        expected: &Expected,
        clock: &dyn Clock,
    ) -> std::result::Result<ExternalIdentity, Unidentified> {
        match &self.config.mode {
            OidcMode::Oidc { issuer } => {
                let discovery = self.discovered().await?;
                let tokens = self
                    .exchange_code(&discovery.token_endpoint, code, &expected.verifier)
                    .await?;
                // The access token is not used and not kept.
                let token = tokens.get("id_token").and_then(Value::as_str);
                let token = token.ok_or_else(|| refused("there is no ID token"))?;
                let claims = self
                    .id_token_claims(token, issuer, &discovery.jwks_uri, expected.nonce, clock)
                    .await?;
                let subject = claims.get("sub").and_then(Value::as_str);
                let mut person = self.person(issuer, subject.unwrap_or_default(), &claims)?;
                // Unasked, a provider may give the time of its answer from a
                // sign-in of its own that is old, so that time says nothing.
                if expected.again {
                    let at = just_now(claims.get("auth_time"), clock.now());
                    let at = at.ok_or_else(|| {
                        not_confirmed("the ID token has no auth_time of the last four minutes")
                    })?;
                    person.auth_time = Some(at);
                }
                Ok(person)
            }
            OidcMode::Oauth2 {
                token_url,
                userinfo_url,
                subject_field,
                ..
            } => {
                let tokens = self
                    .exchange_code(token_url, code, &expected.verifier)
                    .await?;
                let text = |name: &str| tokens.get(name).and_then(Value::as_str);
                let access = text("access_token").filter(|t| !t.is_empty());
                let bearer = text("token_type").is_some_and(|t| t.eq_ignore_ascii_case("bearer"));
                let access = access
                    .filter(|_| bearer)
                    .ok_or_else(|| refused("there is no access token of the type bearer"))?;
                let what = "asking who signed in";
                let request = self
                    .get(userinfo_url)
                    .header("authorization", format!("Bearer {access}"));
                let (status, body) = self.send(request, what).await?;
                if status == 401 {
                    return Err(refused_uncounted("the access token is not taken"));
                }
                let claims = object(status, &body, what)?;
                let subject = match claims.get(subject_field) {
                    Some(Value::String(text)) => text.clone(),
                    Some(Value::Number(n)) if n.is_i64() || n.is_u64() => n.to_string(),
                    _ => String::new(),
                };
                Ok(self.person(token_url, &subject, &claims)?)
            }
        }
    }

    /// Exchanges the authorisation code, with the PKCE verifier. The client
    /// secret goes in the `Authorization` header, which every server of
    /// OAuth 2.0 takes.
    async fn exchange_code(
        &self,
        token_url: &str,
        code: &str,
        verifier: &Secret,
    ) -> std::result::Result<Map<String, Value>, Unidentified> {
        let what = "exchanging the code";
        let basic = STANDARD.encode(format!(
            "{}:{}",
            url_encode(&self.config.client_id),
            url_encode(self.secret.expose())
        ));
        let request = self
            .http
            .post(token_url)
            .header("accept", "application/json")
            .header("authorization", format!("Basic {basic}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(url_pairs(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.redirect_uri),
                ("code_verifier", verifier.expose()),
            ]));
        let (status, body) = self.send(request, what).await?;
        if status == 200 {
            return Ok(object(status, &body, what)?);
        }
        let answer: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let error = answer.get("error").and_then(Value::as_str);
        match (status, error) {
            (400, Some(error)) | (401, Some(error @ "invalid_client")) => {
                // These judge the Studio, not the code that was sent.
                let ours = matches!(
                    error,
                    "invalid_client" | "unauthorized_client" | "unsupported_grant_type"
                );
                // What can be shown of a text from elsewhere.
                let error: String = error
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    .take(64)
                    .collect();
                Err(Unidentified {
                    error: refused(&format!("it answered {error} to the code")),
                    counts: !ours,
                })
            }
            _ => Err(unusable(what, format!("it answered {status}")).into()),
        }
    }

    /// The person whom the claims name. Only top-level claims are read, and
    /// neither an email address nor a name that is shown is one of them.
    fn person(
        &self,
        authority: &str,
        subject: &str,
        claims: &Map<String, Value>,
    ) -> Result<ExternalIdentity> {
        // No database keeps U+0000 in a text for certain.
        if !(1..=MAX_SUBJECT).contains(&subject.chars().count()) || subject.contains('\0') {
            return Err(refused("the subject is missing or cannot be used"));
        }
        let posix_names = match &self.config.people.posix_name_from {
            NameFrom::Attribute(claim) => kept(claim, claims.get(claim).and_then(Value::as_str)),
            NameFrom::Mapping | NameFrom::LoginName => None,
        };
        let id = |claim: &Option<String>| {
            let id = claims.get(claim.as_ref()?)?.as_u64()?;
            u32::try_from(id).ok()
        };
        Ok(ExternalIdentity {
            method: SignInMethod::Oidc,
            account_key: format!("{authority}|{subject}"),
            groups: groups(claims.get(&self.config.groups_claim)),
            posix_names: posix_names.into_iter().collect(),
            proposed_uid: id(&self.config.uid_claim),
            proposed_gid: id(&self.config.gid_claim),
            auth_time: None,
        })
    }
}

/// A proposed account name as it is kept, and none where there is none or it
/// has a zero character, which can be in no name and in no store.
pub(crate) fn kept(from: &str, value: Option<&str>) -> Option<KeptName> {
    let value = value.filter(|v| !v.is_empty() && !v.contains('\0'))?;
    let mut end = value.len().min(MAX_NAME);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    Some(KeptName {
        from: from.to_owned(),
        value: value[..end].to_owned(),
    })
}

/// The time of an `auth_time` that is recent enough for a fresh sign-in. The
/// clock of the provider may be ahead a little, and the time here is never
/// later than now. The number may have a fraction, as `exp` may.
fn just_now(auth_time: Option<&Value>, now: Timestamp) -> Option<Timestamp> {
    // A float becomes the nearest whole number there is, and no number wraps.
    #[allow(clippy::cast_possible_truncation)]
    let at = auth_time?.as_f64()?.floor() as i64;
    let age = now.seconds().checked_sub(at)?;
    let age = (-CLOCK_LEEWAY..=OLDEST).contains(&age).then_some(age)?;
    Some(now.minus(Duration::from_secs(u64::try_from(age).unwrap_or(0))))
}

/// The groups of a claim: a list, or one text, which is the name of one
/// group with all that stands in it.
fn groups(claim: Option<&Value>) -> Vec<String> {
    match claim {
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(Value::String(one)) if !one.is_empty() => vec![one.clone()],
        _ => Vec::new(),
    }
}

fn object(
    status: u16,
    body: &[u8],
    what: &'static str,
) -> std::result::Result<Map<String, Value>, Failed> {
    if status != 200 {
        return Err(unusable(what, format!("it answered {status}")));
    }
    serde_json::from_slice(body).map_err(|_| unusable(what, "the answer is not a JSON object"))
}

/// The cause of a failed request in a few words, without the address, which
/// may carry a code.
fn plain_cause(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "no answer in time"
    } else if e.is_connect() {
        "no connection"
    } else {
        "the request failed"
    }
}

/// The PKCE challenge of a verifier, method `S256`.
fn challenge(verifier: &Secret) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()))
}

/// `address` with `query` added to it.
fn with_query(address: &str, query: &str) -> String {
    let joiner = if address.contains('?') { '&' } else { '?' };
    format!("{address}{joiner}{query}")
}

/// `text` as a query or form value.
fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `name=value` pairs joined for a query or a form body.
fn url_pairs(pairs: &[(&str, &str)]) -> String {
    let pairs = pairs.iter();
    let pairs = pairs.map(|(name, value)| format!("{}={}", url_encode(name), url_encode(value)));
    pairs.collect::<Vec<_>>().join("&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The example of RFC 7636, appendix B.
    #[test]
    fn the_challenge_is_that_of_the_standard() {
        assert_eq!(
            challenge(&Secret::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_query_is_added_to_an_address_with_or_without_one() {
        assert_eq!(with_query("https://a/b", "x=1"), "https://a/b?x=1");
        assert_eq!(with_query("https://a/b?t=2", "x=1"), "https://a/b?t=2&x=1");
        assert_eq!(url_pairs(&[("a b", "c&d=é")]), "a%20b=c%26d%3D%C3%A9");
    }

    #[test]
    fn groups_come_from_a_list_or_are_one_text() {
        for (claim, expected) in [
            (json!(["a b", 7, "c", null]), vec!["a b", "c"]),
            (json!("a, b,,c d"), vec!["a, b,,c d"]),
            (json!(""), vec![]),
            (json!({"a": 1}), vec![]),
            (json!(7), vec![]),
        ] {
            assert_eq!(groups(Some(&claim)), expected, "{claim}");
        }
        assert!(groups(None).is_empty());
    }

    #[test]
    fn a_long_name_is_cut_and_still_too_long() {
        let name = kept("uid", Some(&"é".repeat(200))).unwrap();
        assert_eq!((name.value.len(), name.from.as_str()), (256, "uid"));
        assert_eq!(kept("uid", Some("")), None);
        assert_eq!(kept("uid", None), None);
    }
}
