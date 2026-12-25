// Adapted from the Hub, `crates/openseat-hub/tests/common/idp.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! A sign-in provider for tests, over https with a certificate of its own:
//! OpenID Connect discovery, published keys that can be changed, the token
//! and user-info addresses, and plain OAuth 2.0 with the same addresses.
//!
//! Nobody types a password here. A test says who signs in, and
//! [`Idp::authorize`] stands for the page of the provider and the way of the
//! browser through it. So every request that is recorded is one of the
//! Studio. A test can change the claims and the signature of a token, and
//! what an address answers.

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::{HeaderMap, StatusCode, header};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use openseat_studio_types::config::Config;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::{Clock, FakeClock, SystemClock};
use reqwest::Url;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex, OnceLock};
use tower::ServiceExt;

const CLIENT_ID: &str = "studio";
/// Of characters that the header has to escape.
const CLIENT_SECRET: &str = "a secret: of the test+provider";

/// How the next ID tokens are signed.
#[derive(Clone, Copy, Debug)]
pub enum Signature {
    Good,
    /// With a key that is not published, under the id of the one that is.
    OtherKey,
    /// With the published key as a shared secret.
    PublicKeyAsSecret,
    None,
}

/// What an address answers in place of the right thing.
#[derive(Clone, Debug)]
pub enum Instead {
    Status(u16),
    Redirect(String),
    Body(String),
    Refusal(u16, String),
    /// It takes the request and never answers.
    Silence,
    /// The right thing, after this time.
    Late(std::time::Duration),
}

struct Key {
    kid: String,
    signing: EncodingKey,
    jwk: Value,
}

fn new_key(kid: &str) -> Key {
    let pair = rcgen::KeyPair::generate().unwrap();
    // An uncompressed point: 0x04, then X and Y of 32 bytes each.
    let point = pair.public_key_raw();
    Key {
        kid: kid.to_owned(),
        signing: EncodingKey::from_ec_der(&pair.serialize_der()),
        jwk: json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        }),
    }
}

struct Code {
    person: Value,
    nonce: Option<String>,
    challenge: String,
    redirect_uri: String,
}

type Change = Box<dyn Fn(&mut Value) + Send>;

struct Inner {
    issuer: String,
    key: Mutex<Key>,
    signature: Mutex<Signature>,
    change: Mutex<Change>,
    instead: Mutex<HashMap<String, Instead>>,
    codes: Mutex<HashMap<String, Code>>,
    access: Mutex<HashMap<String, Value>>,
    seen: Mutex<Vec<String>>,
    clock: OnceLock<Arc<FakeClock>>,
}

/// The running provider. It ends with this value.
pub struct Idp {
    inner: Arc<Inner>,
    /// Its certificate.
    pub pem: String,
    serving: tokio::task::JoinHandle<()>,
}

impl Drop for Idp {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

fn random() -> String {
    Secret::random().unwrap().expose().to_owned()
}

impl Idp {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let key = made.key_pair.serialize_der().try_into().unwrap();
        #[allow(deprecated)] // As the server.
        let provider = rustls::crypto::ring::default_provider();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key)
            .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let inner = Arc::new(Inner {
            issuer: format!("https://localhost:{port}"),
            key: Mutex::new(new_key("key-1")),
            signature: Mutex::new(Signature::Good),
            change: Mutex::new(Box::new(|_| {})),
            instead: Mutex::default(),
            codes: Mutex::default(),
            access: Mutex::default(),
            seen: Mutex::default(),
            clock: OnceLock::new(),
        });
        let router = Router::new().fallback(answer).with_state(inner.clone());
        let serving = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (tls, router) = (tls.clone(), router.clone());
                tokio::spawn(async move {
                    let Ok(stream) = tls.accept(stream).await else {
                        return;
                    };
                    let service =
                        service_fn(move |request: http::Request<hyper::body::Incoming>| {
                            router.clone().oneshot(request.map(Body::new))
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            inner,
            pem: made.cert.pem(),
            serving,
        }
    }

    pub fn issuer(&self) -> &str {
        &self.inner.issuer
    }

    /// The time of its tokens from now on.
    pub fn follow(&self, clock: Arc<FakeClock>) {
        assert!(self.inner.clock.set(clock).is_ok());
    }

    /// Changes the claims of the ID tokens that follow.
    pub fn claims(&self, change: impl Fn(&mut Value) + Send + 'static) {
        *self.inner.change.lock().unwrap() = Box::new(change);
    }

    pub fn sign(&self, how: Signature) {
        *self.inner.signature.lock().unwrap() = how;
    }

    /// Makes an address answer something else, or the right thing again.
    pub fn answer(&self, path: &str, instead: Option<Instead>) {
        let mut all = self.inner.instead.lock().unwrap();
        match instead {
            Some(instead) => all.insert(path.to_owned(), instead),
            None => all.remove(path),
        };
    }

    /// Replaces the signing key with a new one under a new id.
    pub fn new_key(&self, kid: &str) {
        *self.inner.key.lock().unwrap() = new_key(kid);
    }

    /// How often the Studio asked for this address.
    pub fn asked(&self, path: &str) -> usize {
        let seen = self.inner.seen.lock().unwrap();
        seen.iter().filter(|seen| *seen == path).count()
    }

    /// How often it asked for anything.
    pub fn requests(&self) -> usize {
        self.inner.seen.lock().unwrap().len()
    }

    /// The person signs in on the page at `address`, and the browser is sent
    /// back: gives the path and the query at the Studio.
    pub fn authorize(&self, address: &str, person: Value) -> String {
        let url = Url::parse(address).unwrap();
        assert!(address.starts_with(&format!("{}/authorize?", self.inner.issuer)));
        let get = |name: &str| {
            let mut found = url.query_pairs().filter(|(key, _)| key == name);
            let value = found.next().map(|(_, value)| value.into_owned());
            assert!(found.next().is_none(), "{name} stands twice");
            value
        };
        let need = |name: &str| get(name).unwrap_or_else(|| panic!("no {name}"));
        assert_eq!(need("response_type"), "code");
        assert_eq!(need("client_id"), CLIENT_ID);
        assert_eq!(need("code_challenge_method"), "S256");
        assert_eq!(need("scope"), "openid profile");
        let redirect_uri = need("redirect_uri");
        assert_eq!(
            redirect_uri,
            "https://studio.example.org/auth/oidc/callback"
        );
        let code = random();
        self.inner.codes.lock().unwrap().insert(
            code.clone(),
            Code {
                person,
                nonce: get("nonce"),
                challenge: need("code_challenge"),
                redirect_uri,
            },
        );
        format!("/auth/oidc/callback?code={code}&state={}", need("state"))
    }
}

async fn answer(State(idp): State<Arc<Inner>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    idp.seen.lock().unwrap().push(path.clone());
    let instead = idp.instead.lock().unwrap().get(&path).cloned();
    match instead {
        None => {}
        Some(Instead::Status(status)) => {
            return StatusCode::from_u16(status).unwrap().into_response();
        }
        Some(Instead::Redirect(to)) => {
            return (StatusCode::FOUND, [(header::LOCATION, to)]).into_response();
        }
        Some(Instead::Refusal(status, body)) => {
            return (StatusCode::from_u16(status).unwrap(), body).into_response();
        }
        Some(Instead::Body(body)) => return body.into_response(),
        Some(Instead::Silence) => std::future::pending().await,
        Some(Instead::Late(time)) => tokio::time::sleep(time).await,
    }
    let (head, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 65536).await.unwrap();
    match path.as_str() {
        "/.well-known/openid-configuration" => axum::Json(idp.published()).into_response(),
        "/keys" => {
            let jwk = idp.key.lock().unwrap().jwk.clone();
            // A key of a kind that nobody can read stands beside the usable
            // one.
            axum::Json(json!({ "keys": [ { "kty": "FUTURE", "kid": "other" }, jwk ] }))
                .into_response()
        }
        "/token" => idp.token(&head.headers, &body),
        "/userinfo" => idp.userinfo(&head.headers),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn refused(status: StatusCode, error: &str) -> Response {
    (status, axum::Json(json!({ "error": error }))).into_response()
}

/// `text` as the client has to write it in the `Authorization` header.
fn encoded(text: &str) -> String {
    text.replace(' ', "%20")
        .replace(':', "%3A")
        .replace('+', "%2B")
}

impl Inner {
    pub fn published(&self) -> Value {
        let issuer = &self.issuer;
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "userinfo_endpoint": format!("{issuer}/userinfo"),
            "jwks_uri": format!("{issuer}/keys"),
        })
    }

    fn token(&self, headers: &HeaderMap, body: &Bytes) -> Response {
        let expected = format!(
            "Basic {}",
            STANDARD.encode(format!("{CLIENT_ID}:{}", encoded(CLIENT_SECRET)))
        );
        if headers[header::AUTHORIZATION] != expected.as_str() {
            return refused(StatusCode::UNAUTHORIZED, "invalid_client");
        }
        assert_eq!(
            headers[header::CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );
        let body = std::str::from_utf8(body).unwrap();
        let form = Url::parse(&format!("https://form/?{body}")).unwrap();
        let form: HashMap<_, _> = form.query_pairs().into_owned().collect();
        // A code works once.
        let Some(code) = self.codes.lock().unwrap().remove(&form["code"]) else {
            return refused(StatusCode::BAD_REQUEST, "invalid_grant");
        };
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&form["code_verifier"]));
        assert_eq!(form["code_verifier"].len(), 43);
        if form["grant_type"] != "authorization_code"
            || form["redirect_uri"] != code.redirect_uri
            || challenge != code.challenge
        {
            return refused(StatusCode::BAD_REQUEST, "invalid_grant");
        }
        let access = random();
        self.access
            .lock()
            .unwrap()
            .insert(access.clone(), code.person.clone());
        axum::Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": 300,
            "id_token": self.id_token(code),
        }))
        .into_response()
    }

    fn id_token(&self, code: Code) -> String {
        let now = self
            .clock
            .get()
            .map_or_else(|| SystemClock.now(), |c| c.now());
        let now = now.seconds();
        let mut claims = code.person;
        claims["iss"] = json!(self.issuer);
        claims["aud"] = json!(CLIENT_ID);
        claims["iat"] = json!(now);
        claims["exp"] = json!(now + 300);
        claims["nonce"] = json!(code.nonce);
        (self.change.lock().unwrap())(&mut claims);

        let key = self.key.lock().unwrap();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(key.kid.clone());
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        match *self.signature.lock().unwrap() {
            Signature::Good => jsonwebtoken::encode(&header, &claims, &key.signing).unwrap(),
            Signature::OtherKey => {
                jsonwebtoken::encode(&header, &claims, &new_key("other").signing).unwrap()
            }
            Signature::PublicKeyAsSecret => {
                header.alg = Algorithm::HS256;
                let secret = EncodingKey::from_secret(key.jwk.to_string().as_bytes());
                jsonwebtoken::encode(&header, &claims, &secret).unwrap()
            }
            Signature::None => {
                let head = json!({"alg": "none", "typ": "JWT", "kid": key.kid});
                format!("{}.{}.", part(&head), part(&claims))
            }
        }
    }

    fn userinfo(&self, headers: &HeaderMap) -> Response {
        let sent = headers[header::AUTHORIZATION].to_str().unwrap();
        let sent = sent.strip_prefix("Bearer ").unwrap();
        match self.access.lock().unwrap().get(sent) {
            Some(person) => axum::Json(person.clone()).into_response(),
            None => refused(StatusCode::UNAUTHORIZED, "invalid_token"),
        }
    }
}

/// Gives a configuration the sign-in of a file with these lines after
/// `[auth]`.
pub fn with_auth(config: &mut Config, auth: &str) {
    let file = format!(
        "[server]\nhost = \"studio.example.org\"\ntrusted_proxies = [\"127.0.0.1\"]\n\
         [content]\ndomain = \"sessions.example.net\"\n[auth]\n{auth}\n"
    );
    let read = Config::parse(&file).unwrap_or_else(|e| panic!("{e:?}\n{file}"));
    config.auth = read.auth;
    config.identity = read.identity;
    config.server.trusted_proxies = read.server.trusted_proxies;
}

/// Writes a file as a secret has to be.
pub fn secret_file(config: &Config, name: &str, content: &str) -> String {
    use std::io::Write;
    let path = config.server.data_dir.join(name);
    let mut options = std::fs::OpenOptions::new();
    let mut file = options
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(content.as_bytes()).unwrap();
    path.display().to_string()
}

/// The methods `local` and `oidc` with a provider of this issuer, and more
/// keys of its table.
pub fn with_provider(config: &mut Config, issuer: &str, more: &str) {
    let secret = secret_file(config, "client-secret", &format!("{CLIENT_SECRET}\n"));
    let auth = format!(
        "methods = [\"local\", \"oidc\"]\n[auth.oidc]\nissuer = \"{issuer}\"\n\
         client_id = \"{CLIENT_ID}\"\nclient_secret_file = \"{secret}\"\n{more}"
    );
    with_auth(config, &auth);
}

/// The same for a provider that issues no ID token.
pub fn with_oauth2(config: &mut Config, issuer: &str, more: &str) {
    let mode = format!(
        "mode = \"oauth2\"\nauthorization_url = \"{issuer}/authorize\"\n\
         token_url = \"{issuer}/token\"\nuserinfo_url = \"{issuer}/userinfo\"\n{more}"
    );
    with_provider(config, issuer, &mode);
}
