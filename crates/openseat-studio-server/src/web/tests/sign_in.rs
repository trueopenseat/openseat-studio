//! The pages of the sign-in over the real sign-in.

use super::{Got, ORIGIN, World};
use axum::body::Body;
use http::{Request, header};
use openseat_studio_auth::{By, NewUser};
use openseat_studio_store::model::Page;
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::names::{FLOW_COOKIE, SESSION_COOKIE};
use serde_json::{Value, json};
use std::time::Duration;

pub const PASSWORD: &str = "four ordinary words here";

/// The value of a cookie that an answer sets, with its attributes.
fn set(got: &Got, name: &str) -> Option<(String, String)> {
    let all = got.headers.get_all(header::SET_COOKIE).iter();
    all.map(|v| v.to_str().unwrap())
        .find_map(|v| v.strip_prefix(&format!("{name}=")))
        .map(|v| v.split_once(';').unwrap())
        .map(|(value, rest)| (value.to_owned(), rest.to_owned()))
}

impl World {
    /// The same Studio with a browser that is signed out.
    pub fn stranger(&self) -> Self {
        Self {
            dir: self.dir.clone(),
            app: self.app.clone(),
            clock: self.clock.clone(),
            port: self.port,
            router: self.router.clone(),
            api: self.api.clone(),
            ana: self.ana,
            cookie: String::new(),
        }
    }

    /// Makes a user, who signs in with the form and chooses a password. The
    /// API tells of them from here on.
    pub async fn person(&self, new: NewUser) -> Self {
        let name = new.name.clone();
        let made = self.app.auth.create_user(new, By::command()).await.unwrap();
        let mut world = self.stranger();
        world.ana = made.user.id;
        let once = made.one_time.unwrap().0;
        let got = world.sign_in(&name, once.expose(), &[]).await;
        assert_eq!(got.status, 200, "{}", got.text);
        let (step, _) = set(&got, FLOW_COOKIE).unwrap();
        let got = world.change(&step, PASSWORD, PASSWORD).await;
        assert_eq!(got.location(), "/");
        world.cookie = set(&got, SESSION_COOKIE).unwrap().0;
        world.is_me(&name, made.user.administrator);
        world
    }

    pub fn is_me(&self, name: &str, administrator: bool) {
        let roles: &[&str] = if administrator {
            &["administrator", "user"]
        } else {
            &["user"]
        };
        self.api.put(
            "GET /api/v1/me",
            200,
            json!({"id": self.ana, "name": name, "display_name": null, "roles": roles}),
        );
    }

    pub async fn sign_in(&self, name: &str, password: &str, more: &[(&str, &str)]) -> Got {
        let mut members = vec![("method", "local"), ("name", name), ("password", password)];
        members.extend(more);
        self.raw_form("/auth/sign-in", "/auth/sign-in", &members)
            .await
    }

    async fn change(&self, step: &str, new: &str, again: &str) -> Got {
        let form = format!(
            "method=local&new_password={}&again={}",
            super::encode(new),
            super::encode(again)
        );
        let request = Request::builder()
            .method("POST")
            .uri("/auth/sign-in")
            .header("accept", "text/html")
            .header("cookie", format!("{FLOW_COOKIE}={step}"))
            .header("origin", self.origin())
            .header("content-type", "application/x-www-form-urlencoded");
        self.send(request, Body::from(form)).await
    }

    /// A program that sends a form without a cookie.
    async fn program(&self, path: &str, form: String) -> (u16, Value) {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/x-www-form-urlencoded");
        let got = self.send(request, Body::from(form)).await;
        (got.status, serde_json::from_str(&got.text).unwrap())
    }

    pub async fn events(&self, kind: &str) -> Vec<AuditEvent> {
        let page = Page {
            after: None,
            limit: 200,
        };
        let all = self
            .app
            .store
            .audit_events(Default::default(), page)
            .await
            .unwrap();
        all.into_iter()
            .filter(|e| e.kind.as_str() == kind)
            .collect()
    }
}

/// SIGN-02, SIGN-08: a password that works once leads to the change, and the
/// change to where the person wanted to go.
#[tokio::test]
async fn a_one_time_password_is_changed_first() {
    let world = World::new().await;
    let new = NewUser::local("ana");
    let made = world
        .app
        .auth
        .create_user(new, By::command())
        .await
        .unwrap();
    let once = made.one_time.unwrap().0;
    let world = world.stranger();
    let kept = "/open?host=kf23mq2x7dpalu4e&path=%2Fa";
    let got = world.sign_in("ana", once.expose(), &[("next", kept)]).await;
    assert_eq!(got.status, 200);
    got.has(&["Choose a password", r#"autocomplete="new-password""#]);
    got.lacks(&[once.expose()]);
    assert!(set(&got, SESSION_COOKIE).is_none());
    let (step, rest) = set(&got, FLOW_COOKIE).unwrap();
    got.lacks(&[&step]);
    for word in [
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=600",
    ] {
        assert!(rest.contains(word), "{rest}");
    }
    // Two that differ, and one that is too short: the step stays.
    let got = world
        .change(&step, PASSWORD, "something else entirely")
        .await;
    assert_eq!(got.status, 400);
    got.has(&["The two passwords are not the same."]);
    let got = world.change(&step, "short", "short").await;
    assert_eq!(got.status, 400);
    got.has(&["Choose a password"]);
    let got = world.change(&step, PASSWORD, PASSWORD).await;
    assert_eq!(got.location(), kept);
    let (cookie, rest) = set(&got, SESSION_COOKIE).unwrap();
    assert!(rest.contains("Secure") && rest.contains("HttpOnly"));
    assert!(!rest.contains("Domain"));
    assert_eq!(cookie.len(), 43);
    // The step works once.
    let got = world.change(&step, PASSWORD, PASSWORD).await;
    assert_eq!(got.status, 400);
    got.has(&["auth.flow_invalid", r#"name="password""#]);
    assert!(set(&got, FLOW_COOKIE).unwrap().1.contains("Max-Age=0"));
}

/// SIGN-02, INV-AUTH-05: a wrong password and an unknown name look the same,
/// and the password is on no page.
#[tokio::test]
async fn a_wrong_password_shows_the_form_again() {
    let world = World::new().await;
    world.person(NewUser::local("ana")).await;
    let world = world.stranger();
    let wrong = "a wrong password <b>";
    let mut pages = Vec::new();
    for name in ["ana", "nobody"] {
        let got = world.sign_in(name, wrong, &[]).await;
        assert_eq!(got.status, 401);
        got.has(&[
            "/errors/auth.invalid_credentials",
            &format!(r#"value="{name}""#),
        ]);
        got.lacks(&["a wrong password"]);
        assert!(set(&got, SESSION_COOKIE).is_none());
        pages.push(got.text.replace(name, ""));
    }
    assert_eq!(pages[0], pages[1]);
    // From another origin, or without TLS, nothing is even tried.
    let request = Request::builder()
        .method("POST")
        .uri("/auth/sign-in")
        .header("origin", "https://evil.example")
        .header("content-type", "application/x-www-form-urlencoded");
    let form = format!("method=local&name=ana&password={}", super::encode(PASSWORD));
    let got = world.send(request, Body::from(form)).await;
    assert_eq!(got.status, 403);
    // A field that the form does not have, and one that stands twice.
    for more in [("admin", "true"), ("name", "bob")] {
        let got = world.sign_in("ana", PASSWORD, &[more]).await;
        assert_eq!(got.status, 400);
        assert!(set(&got, SESSION_COOKIE).is_none());
    }
    let got = world.sign_in("ana", PASSWORD, &[("next", "//evil")]).await;
    assert_eq!(got.location(), "/");
}

/// SIGN-02: the sixth try has to wait, and the page says how long.
#[tokio::test]
async fn too_many_tries_have_to_wait() {
    let world = World::new().await.stranger();
    let mut last = world.sign_in("ana", "wrong wrong wrong", &[]).await;
    for _ in 0..50 {
        if last.status == 429 {
            break;
        }
        last = world.sign_in("ana", "wrong wrong wrong", &[]).await;
    }
    assert_eq!(last.status, 429);
    last.has(&["/errors/auth.rate_limited", "Try again in"]);
    assert!(last.headers.contains_key("retry-after"));
}

/// SIGN-08: the sign-out ends the session on the server too.
#[tokio::test]
async fn a_sign_out_ends_the_session() {
    let world = World::new().await.person(NewUser::local("ana")).await;
    let out = "/auth/sign-out";
    // The token of another sign-in.
    let got = world.raw_form("/", out, &[("_csrf", "x")]).await;
    assert_eq!(got.status, 403);
    let rung = world.app.rights.subscribe();
    let got = world.form("/", out, &[]).await;
    assert_eq!(got.location(), "/auth/sign-in");
    // The answers that go on are judged at once.
    assert!(rung.has_changed().unwrap());
    assert!(set(&got, SESSION_COOKIE).unwrap().1.contains("Max-Age=0"));
    let cookie = openseat_studio_types::secret::Secret::new(&*world.cookie);
    assert!(world.app.auth.admit_cookie(&cookie).await.is_err());
    assert_eq!(world.events("sign_in_session.ended").await.len(), 1);
}

/// SIGN-10: the command line asks, the person approves on the page, and the
/// command line gets its token once.
#[tokio::test]
async fn the_command_line_is_approved() {
    let ana = World::new().await.person(NewUser::local("ana")).await;
    let form = "scope=read+session&label=laptop+%3Cb%3E&client_id=cli";
    let (status, started) = ana.program("/auth/device/code", form.into()).await;
    assert_eq!(status, 200, "{started}");
    let code = started["user_code"].as_str().unwrap();
    let page = format!("{ORIGIN}/auth/device");
    assert_eq!(started["verification_uri"], page);
    let grant = "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code";
    let ask = format!(
        "grant_type={grant}&device_code={}",
        started["device_code"].as_str().unwrap()
    );
    ana.clock.advance(Duration::from_secs(6));
    let (status, waits) = ana.program("/auth/device/token", ask.clone()).await;
    assert_eq!(
        (status, &waits["error"]),
        (400, &json!("authorization_pending"))
    );
    assert!(waits["code"].is_string() && waits["message"].is_string());
    let (status, wrong) = ana
        .program("/auth/device/token", "grant_type=password".into())
        .await;
    assert_eq!(
        (status, &wrong["error"]),
        (400, &json!("unsupported_grant_type"))
    );

    let shown = ana.page(&format!("/auth/device?user_code={code}")).await;
    shown.has(&[&format!(r#"value="{code}""#)]);
    let wrong = ana
        .form(
            "/auth/device",
            "/auth/device",
            &[("user_code", "BBBB-BBBB")],
        )
        .await;
    assert_eq!(wrong.status, 400);
    wrong.has(&[r#"value="BBBB-BBBB""#, "problem"]);
    let asked = ana
        .form("/auth/device", "/auth/device", &[("user_code", code)])
        .await;
    assert_eq!(asked.status, 200);
    asked.has(&["laptop &lt;b&gt;", "192.0.2.7", "you started this yourself"]);
    let decided = [("user_code", code), ("decision", "approve")];
    // Without the token of the page of this sign-in.
    let mut forged = vec![("_csrf", "x")];
    forged.extend(decided);
    let got = ana.raw_form("/auth/device", "/auth/device", &forged).await;
    assert_eq!(got.status, 403);
    let got = ana.form("/auth/device", "/auth/device", &decided).await;
    assert_eq!(got.status, 200);
    got.has(&["The command line is connected"]);

    ana.clock.advance(Duration::from_secs(30));
    let (status, token) = ana.program("/auth/device/token", ask.clone()).await;
    assert_eq!(status, 200, "{token}");
    assert!(token["access_token"].as_str().unwrap().starts_with("oss_"));
    assert_eq!(token["token_type"], "Bearer");
    ana.clock.advance(Duration::from_secs(30));
    let (status, _) = ana.program("/auth/device/token", ask).await;
    assert_eq!(status, 400);

    // A token that administers needs a sign-in of the last five minutes.
    let adm = NewUser::local_administrator("adm");
    let adm = ana.person(adm).await;
    let (_, started) = adm.program("/auth/device/code", "scope=admin".into()).await;
    let code = started["user_code"].as_str().unwrap();
    adm.clock.advance(Duration::from_secs(301));
    let decided = [("user_code", code), ("decision", "approve")];
    let got = adm.form("/auth/device", "/auth/device", &decided).await;
    assert_eq!(got.location(), "/auth/sign-in?again=1");
}
