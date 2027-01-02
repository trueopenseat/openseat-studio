// Adapted from the Hub, `crates/openseat-hub/tests/sign_in_dex.rs` and
// `tests/e2e/idp/dex.yaml` at 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! The sign-in through a provider that this project did not write: dex, over
//! https with a certificate of the test. dex signs with RS256, so this is a
//! second algorithm beside the ES256 of the provider in `common`.
//!
//! `OPENSEAT_STUDIO_TEST_DEX` names the program of dex, 2.46.1 when this was
//! written. The test starts it and stops it.

mod common;

use common::idp::{secret_file, with_auth};
use common::visitor::Web;
use common::{Reply, Studio, browser};
use openseat_studio_types::audit::Outcome;
use openseat_studio_types::identity::SignInMethod;
use reqwest::Url;
use std::os::unix::fs::DirBuilderExt;
use std::process::{Child, Command};
use std::time::Duration;

/// Test values, published here on purpose. They protect nothing.
const SECRET: &str = "dex test secret, not a real one";
const PASSWORD: &str = "ada test password, not a secret";
const HASH: &str = "$2b$10$HpkJZz3if2wujTwa0MJOl.zQdwiAAtC53nuHbymw3T2NyjA392Q2m";

struct Dex {
    process: Child,
    dir: std::path::PathBuf,
    issuer: String,
    pem: String,
    client: reqwest::Client,
}

impl Drop for Dex {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Dex {
    async fn start() -> Self {
        let program = std::env::var_os("OPENSEAT_STUDIO_TEST_DEX")
            .expect("OPENSEAT_STUDIO_TEST_DEX names the program of dex");
        let dir = std::env::temp_dir().join(format!("studio-dex-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let pem = made.cert.pem();
        std::fs::write(dir.join("cert.pem"), &pem).unwrap();
        std::fs::write(dir.join("key.pem"), made.key_pair.serialize_pem()).unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let issuer = format!("https://localhost:{port}/dex");
        let config = format!(
            "issuer: {issuer}\nstorage:\n  type: memory\nweb:\n  https: 127.0.0.1:{port}\n  \
             tlsCert: {0}/cert.pem\n  tlsKey: {0}/key.pem\noauth2:\n  responseTypes: [code]\n  \
             skipApprovalScreen: false\nenablePasswordDB: true\nstaticPasswords:\n  \
             - email: ada@example.com\n    hash: \"{HASH}\"\n    username: ada\n    \
             preferredUsername: ada\n    userID: 6f3c2a1e-0d6b-4b8e-9a51-ada000000001\n    \
             groups: [studio-admins, data-team]\nstaticClients:\n  - id: studio\n    \
             name: Studio\n    secret: \"{SECRET}\"\n    redirectURIs:\n      \
             - https://studio.example.org/auth/oidc/callback\n",
            dir.display()
        );
        std::fs::write(dir.join("dex.yaml"), config).unwrap();
        let process = Command::new(&program)
            .arg("serve")
            .arg(dir.join("dex.yaml"))
            .spawn()
            .unwrap();
        #[allow(deprecated)] // As the server.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let own = reqwest::Certificate::from_pem(pem.as_bytes()).unwrap();
        let client = reqwest::Client::builder()
            .tls_certs_only([own])
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let dex = Self {
            process,
            dir,
            issuer,
            pem,
            client,
        };
        let discovery = format!("{}/.well-known/openid-configuration", dex.issuer);
        for _ in 0..200 {
            if dex.client.get(&discovery).send().await.is_ok() {
                return dex;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("dex does not answer");
    }

    /// What a person does at dex: the form with this password, then the page
    /// that asks for their consent. Gives the path of the way back, or
    /// nothing where dex shows its form again.
    async fn sign_in(&self, address: &str, password: &str) -> Option<String> {
        let mut at = Url::parse(address).unwrap();
        let mut form: Option<Vec<(&str, String)>> = None;
        let mut typed = false;
        for _ in 0..10 {
            let request = match form.take() {
                None => self.client.get(at.clone()),
                Some(form) => {
                    let mut body = Url::parse("https://form/").unwrap();
                    body.query_pairs_mut().extend_pairs(form);
                    self.client
                        .post(at.clone())
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(body.query().unwrap().to_owned())
                }
            };
            let answer = request.send().await.unwrap();
            if let Some(to) = answer.headers().get("location") {
                let to = to.to_str().unwrap();
                if let Some(path) = to.strip_prefix("https://studio.example.org") {
                    return Some(path.to_owned());
                }
                at = at.join(to).unwrap();
                continue;
            }
            let status = answer.status();
            let page = answer.text().await.unwrap();
            if page.contains("name=\"login\"") {
                if typed {
                    return None;
                }
                typed = true;
                let to = attribute(&page, "<form", "action").replace("&amp;", "&");
                at = at.join(&to).unwrap();
                form = Some(vec![
                    ("login", "ada@example.com".to_owned()),
                    ("password", password.to_owned()),
                ]);
            } else if page.contains("name=\"approval\"") {
                let request = attribute(&page, "name=\"req\"", "value");
                form = Some(vec![("req", request), ("approval", "approve".to_owned())]);
            } else {
                panic!("a page of dex that the test does not know: {status}\n{page}");
            }
        }
        panic!("dex did not send the browser back");
    }
}

/// The value of an attribute in the first tag at or after `after`.
fn attribute(html: &str, after: &str, name: &str) -> String {
    let rest = &html[html.find(after).unwrap()..];
    let start = rest.find(&format!("{name}=\"")).unwrap() + name.len() + 2;
    rest[start..].split('"').next().unwrap().to_owned()
}

async fn sign_in(web: &mut Web<'_>, dex: &Dex) -> Reply {
    let start = web.get("/auth/oidc/start").await;
    assert_eq!(start.status, 303, "{}", start.text);
    let back = dex.sign_in(start.location(), PASSWORD).await.unwrap();
    web.get(&back).await
}

/// AT-AUTH-02-1 and AT-ACCS-01-1 through dex, and a client secret that dex
/// refuses.
#[tokio::test]
#[ignore = "needs the program of dex, which OPENSEAT_STUDIO_TEST_DEX names"]
async fn a_person_signs_in_through_dex() {
    let dex = Dex::start().await;
    for (secret, good) in [(SECRET, true), ("not the secret", false)] {
        let mut studio = Studio::prepare(|c| {
            let file = secret_file(c, "client-secret", secret);
            let auth = format!(
                "methods = [\"oidc\"]\n[auth.oidc]\nissuer = \"{}\"\nclient_id = \"studio\"\n\
                 client_secret_file = \"{file}\"\nscopes = [\"openid\", \"profile\", \"groups\"]\n\
                 [[auth.oidc.group_map]]\ngroup = \"studio-admins\"\nrole = \"administrator\"",
                dex.issuer
            );
            with_auth(c, &auth);
        })
        .await;
        studio.trust(&dex.pem);
        let studio = studio.begin().await;
        let mut web = Web::new(&studio);
        let done = sign_in(&mut web, &dex).await;
        let last = studio.events(&["sign_in_session.created"]).await.pop();
        if !good {
            assert_ne!(done.status, 303);
            assert!(!web.has_session());

            assert_ne!(last.unwrap().outcome, Outcome::Success);
            studio.stop().await;
            continue;
        }
        assert_eq!((done.status, done.location()), (303, "/"), "{}", done.text);
        let who = web.person().await;
        let user = studio.app.store.user(who.id).await.unwrap().unwrap();
        assert_eq!(user.external_groups, ["data-team", "studio-admins"]);
        assert_eq!(user.display_name, None);
        let logins = studio.app.store.login_identities(who.id).await.unwrap();
        assert_eq!(logins[0].method, SignInMethod::Oidc);
        assert!(
            logins[0]
                .account_key
                .starts_with(&format!("{}|", dex.issuer))
        );
        let users = studio.ask(browser(&who, "GET", "/api/v1/users")).await;
        assert_eq!(users.status, 200);
        // The second time it is the same person.
        web.jar.clear();
        assert_eq!(sign_in(&mut web, &dex).await.status, 303);
        assert_eq!(web.person().await.id, who.id);
        // SIGN-08: an ordinary sign-in makes no token of an administrator. One
        // that dex was asked for does, because dex confirms its time.
        let who = web.person().await;
        let token = async |who| {
            let new = serde_json::json!({ "label": "ci", "scopes": ["admin"] });
            studio
                .ask(browser(who, "POST", "/api/v1/tokens").with(new))
                .await
        };
        let refused = token(&who).await;
        assert_eq!(refused.status, 401, "{}", refused.text);
        assert_eq!(refused.code(), "auth.reauth_required");
        let start = web.get("/auth/oidc/start?again=1").await;
        let back = dex.sign_in(start.location(), PASSWORD).await.unwrap();
        let done = web.get(&back).await;
        assert_eq!(done.status, 303, "{}", done.text);
        let made = token(&web.person().await).await;
        assert_eq!(made.status, 201, "{}", made.text);
        // A wrong password never comes back.
        let start = web.get("/auth/oidc/start").await;
        assert_eq!(dex.sign_in(start.location(), "wrong").await, None);
        studio.stop().await;
    }
}
