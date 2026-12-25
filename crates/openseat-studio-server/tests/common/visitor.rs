//! A browser that keeps cookies, over real connections through a trusted
//! proxy that ends TLS.

use super::{Person, Reply, Studio, idp::Idp};
use openseat_studio_auth::Methods;
use openseat_studio_types::config::Config;
use openseat_studio_types::names::{FLOW_COOKIE, SESSION_COOKIE};
use openseat_studio_types::secret::Secret;
use serde_json::Value;
use std::collections::BTreeMap;
use std::os::unix::fs::DirBuilderExt;

pub struct Web<'a> {
    studio: &'a Studio,
    client: reqwest::Client,
    /// The address that the proxy names.
    pub address: &'static str,
    /// More headers, which the proxy puts on every request.
    pub headers: Vec<(&'static str, String)>,
    pub jar: BTreeMap<String, String>,
}

impl<'a> Web<'a> {
    pub fn new(studio: &'a Studio) -> Self {
        #[allow(deprecated)] // As the server.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        Self {
            studio,
            client,
            address: "198.51.100.7",
            headers: Vec::new(),
            jar: BTreeMap::new(),
        }
    }

    pub async fn get(&mut self, path: &str) -> Reply {
        self.send("GET", path, None).await
    }

    pub async fn post(&mut self, path: &str, form: &str) -> Reply {
        self.send("POST", path, Some(form)).await
    }

    async fn send(&mut self, method: &str, path: &str, form: Option<&str>) -> Reply {
        let url = format!("http://{}{path}", self.studio.address);
        let mut request = self
            .client
            .request(method.parse().unwrap(), url)
            .header("host", "studio.example.org")
            .header("accept", "text/html")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", self.address);
        for (name, value) in &self.headers {
            let value = http::HeaderValue::from_bytes(value.as_bytes()).unwrap();
            request = request.header(*name, value);
        }
        if !self.jar.is_empty() {
            let pairs: Vec<_> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            request = request.header("cookie", pairs.join("; "));
        }
        if let Some(form) = form {
            request = request
                .header("origin", "https://studio.example.org")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form.to_owned());
        }
        let answer = request.send().await.unwrap();
        let (status, headers) = (answer.status().as_u16(), answer.headers().clone());
        for value in headers.get_all("set-cookie") {
            let pair = value.to_str().unwrap().split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            if value.is_empty() {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_owned(), value.to_owned());
            }
        }
        Reply {
            status,
            headers,
            text: answer.text().await.unwrap(),
        }
    }

    /// Goes to the provider, where this person signs in, and gives the
    /// address of the way back.
    pub async fn go_to_provider(&mut self, idp: &Idp, person: Value) -> String {
        let start = self.get("/auth/oidc/start").await;
        assert_eq!(start.status, 303, "{}", start.text);
        idp.authorize(start.location(), person)
    }

    /// A whole sign-in at the provider: the answer of the callback.
    pub async fn sign_in(&mut self, idp: &Idp, person: Value) -> Reply {
        let back = self.go_to_provider(idp, person).await;
        self.get(&back).await
    }

    pub fn has_session(&self) -> bool {
        self.jar.contains_key(SESSION_COOKIE)
    }

    pub fn has_flow(&self) -> bool {
        self.jar.contains_key(FLOW_COOKIE)
    }

    /// Who is signed in, for requests to the API.
    pub async fn person(&self) -> Person {
        let value = &self.jar[SESSION_COOKIE];
        let auth = &self.studio.app.auth;
        let who = auth.admit_cookie(&Secret::new(value)).await.unwrap();
        Person {
            id: who.caller.user,
            cookie: format!("{SESSION_COOKIE}={value}"),
        }
    }
}

impl Reply {
    pub fn location(&self) -> &str {
        self.headers["location"].to_str().unwrap()
    }

    /// The attributes of a cookie that the answer sets.
    pub fn set_cookie(&self, name: &str) -> Vec<String> {
        let all = self.headers.get_all("set-cookie").iter();
        let all = all.map(|v| v.to_str().unwrap().split("; ").map(str::to_owned));
        all.map(Iterator::collect::<Vec<_>>)
            .rfind(|parts| parts[0].starts_with(&format!("{name}=")))
            .unwrap_or_default()
    }

    /// The code of a refusal on a page.
    pub fn refusal(&self) -> (u16, &str) {
        let code = self.headers.get("x-openseat-studio-error");
        (self.status, code.map_or("none", |c| c.to_str().unwrap()))
    }
}

impl Studio {
    /// Starts a server whose sign-in is that of `change`, and which trusts
    /// the certificate of `idp`.
    pub async fn with_methods(idp: Option<&Idp>, change: impl FnOnce(&mut Config)) -> Self {
        let mut studio = Self::prepare(change).await;
        if let Some(idp) = idp {
            idp.follow(studio.time.clone());
        }
        studio.trust(idp.map_or("", |idp| &idp.pem));
        studio.begin().await
    }

    /// Opens the methods of the configuration, with this certificate among
    /// those that a provider may have.
    pub fn trust(&mut self, pem: &str) {
        let config = &self.app.config;
        let keys = &config.server.keys_dir;
        std::fs::DirBuilder::new().mode(0o700).create(keys).unwrap();
        let keys = openseat_secrets::Keys::load_or_create(keys).unwrap();
        let methods = match pem {
            "" => Methods::open(config, keys.sealer()),
            pem => Methods::trusting(config, keys.sealer(), pem),
        };
        self.app.auth = self.app.auth.clone().with_methods(methods.unwrap());
    }
}
