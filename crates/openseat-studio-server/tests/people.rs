//! The operations of the own account and of users, asked as a client asks
//! them: credentials, origins, fresh sign-ins, events and what is shown.

mod common;

use axum::body::Body;
use axum::http::{HeaderMap, Request};
use common::Studio;
use openseat_studio_auth::{Browser, By, NewUser, Origin, SignIn};
use openseat_studio_server::{Client, api};
use openseat_studio_store::model::{AuditFilter, Page};
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::names::SESSION_COOKIE;
use openseat_studio_types::secret::Secret;
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

const CLIENT: Client = Client {
    address: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    https: true,
};
const PASSWORD: &str = "a good password";

fn origin() -> Origin {
    Origin {
        address: [192, 0, 2, 1].into(),
        request_id: RequestId::new(),
    }
}

/// How a request says who sends it.
#[derive(Clone)]
enum By_ {
    Cookie(Secret),
    /// A cookie with an `Origin` header of another site, or with none.
    Foreign(Secret, Option<&'static str>),
    Token(String),
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn code(&self) -> (u16, &str) {
        (self.status, self.body["code"].as_str().unwrap_or("none"))
    }

    fn text(&self, name: &str) -> String {
        self.body[name].as_str().unwrap_or_default().to_owned()
    }
}

struct People {
    studio: Studio,
    app: axum::Router,
}

impl People {
    async fn new() -> Self {
        let studio = Studio::prepare(|_| {}).await;
        let app = api::routes().with_state(studio.app.clone());
        Self { studio, app }
    }

    async fn user(&self, new: NewUser) -> UserId {
        let name = new.name.clone();
        let auth = &self.studio.app.auth;
        let made = auth.create_user(new, By::command()).await.unwrap();
        let one_time = made.one_time.unwrap().0;
        let step = auth
            .sign_in_local(&name, one_time, Browser::default(), origin())
            .await
            .unwrap();
        let SignIn::ChangePassword { step } = step else {
            panic!("no change step")
        };
        let new = Secret::new(PASSWORD);
        let done = auth.finish_password_change(&step, new, None, origin());
        auth.sign_out(&done.await.unwrap().cookie, false, origin())
            .await
            .unwrap();
        made.user.id
    }

    async fn sign_in(&self, name: &str) -> By_ {
        let password = Secret::new(PASSWORD);
        let auth = &self.studio.app.auth;
        match auth
            .sign_in_local(name, password, Browser::default(), origin())
            .await
            .unwrap()
        {
            SignIn::Done(done) => By_::Cookie(done.cookie),
            SignIn::ChangePassword { .. } => panic!("a change step"),
        }
    }

    async fn ask_with(
        &self,
        by: &By_,
        method: &str,
        path: &str,
        body: Option<Value>,
        more: &[(&str, &str)],
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .extension(RequestId::new())
            .extension(CLIENT);
        for (name, value) in more {
            request = request.header(*name, *value);
        }
        let cookie = |c: &Secret| format!("{SESSION_COOKIE}={}", c.expose());
        request = match by {
            By_::Cookie(c) => request
                .header("cookie", cookie(c))
                .header("origin", self.studio.app.config.studio_origin()),
            By_::Foreign(c, None) => request.header("cookie", cookie(c)),
            By_::Foreign(c, Some(from)) => {
                request.header("cookie", cookie(c)).header("origin", *from)
            }
            By_::Token(t) => request.header("authorization", format!("Bearer {t}")),
        };
        let request = match body {
            Some(body) => request
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        };
        let answer = self.app.clone().oneshot(request.unwrap()).await.unwrap();
        let (head, body) = answer.into_parts();
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        Answer {
            status: head.status.as_u16(),
            headers: head.headers,
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        }
    }

    async fn ask(&self, by: &By_, method: &str, path: &str, body: Option<Value>) -> Answer {
        self.ask_with(by, method, path, body, &[]).await
    }

    async fn events(&self, kind: &str) -> Vec<AuditEvent> {
        let filter = AuditFilter {
            ascending: true,
            ..AuditFilter::default()
        };
        let page = Page {
            after: None,
            limit: 1000,
        };
        let all = self.studio.app.store.audit_events(filter, page).await;
        let all = all.unwrap().into_iter();
        all.filter(|e| e.kind.as_str() == kind).collect()
    }

    /// The outcome and reason of every event of a kind.
    async fn outcomes(&self, kind: &str) -> Vec<String> {
        let events = self.events(kind).await;
        let word = |e: &AuditEvent| {
            let outcome = serde_json::to_value(e.outcome).unwrap();
            let reason = e.reason.clone().unwrap_or_default();
            format!("{} {reason}", outcome.as_str().unwrap())
        };
        events.iter().map(word).collect()
    }

    async fn later(&self, seconds: u64) {
        self.studio.time.advance(Duration::from_secs(seconds));
    }
}

/// AT-AUTH-08-1, 08-2 and 08-6 over the API, and that a token may revoke
/// itself and nothing else.
#[tokio::test]
async fn tokens_are_made_listed_and_revoked() {
    let people = People::new().await;
    let ana = people.user(NewUser::local("ana")).await;
    people.user(NewUser::local("bob")).await;
    people.user(NewUser::local_administrator("root")).await;
    let (by, bob) = (people.sign_in("ana").await, people.sign_in("bob").await);
    let root = people.sign_in("root").await;
    let new = json!({ "label": "ci", "scopes": ["read"] });

    let made = people.ask(&by, "POST", "tokens", Some(new.clone())).await;
    assert_eq!(made.status, 201);
    let token = made.text("token");
    assert!(token.len() == 56 && token.starts_with("oss_"));
    let path = format!("tokens/{}", made.text("id"));

    let list = people.ask(&by, "GET", "tokens", None).await;
    assert_eq!(list.body["items"][0]["label"], "ci");
    let text = list.body.to_string();
    assert!(!text.contains(&token[13..]) && !text.contains("hash"));

    let by_token = By_::Token(token.clone());
    let me = people.ask(&by_token, "GET", "me", None).await;
    assert_eq!(
        me.body,
        json!({ "id": ana, "name": "ana", "display_name": null, "roles": ["user"] })
    );
    for (method, path, body) in [
        ("POST", "tokens", Some(new.clone())),
        ("GET", "tokens", None),
        ("GET", "sign-in-sessions", None),
        ("DELETE", "tokens/AAAAAAAA", None),
    ] {
        let refused = people.ask(&by_token, method, path, body).await;
        assert_eq!(refused.code(), (403, "access.denied"), "{method} {path}");
    }

    // Another person's token and an unknown one look the same.
    let foreign = people.ask(&bob, "DELETE", &path, None).await;
    let unknown = people.ask(&bob, "DELETE", "tokens/AAAAAAAA", None).await;
    assert_eq!(foreign.code(), (403, "access.denied"));
    assert_eq!(unknown.body["detail"], foreign.body["detail"]);
    let of_ana = format!("tokens?owner={ana}");
    assert_eq!(people.ask(&bob, "GET", &of_ana, None).await.status, 403);
    assert_eq!(people.ask(&root, "GET", &of_ana, None).await.status, 200);

    assert_eq!(
        people.ask(&by_token, "DELETE", &path, None).await.status,
        204
    );
    assert_eq!(people.ask(&by, "DELETE", &path, None).await.status, 204);
    let strange = By_::Token(format!("oss_AAAAAAAA_{}", "a".repeat(43)));
    let revoked = people.ask(&by_token, "GET", "me", None).await;
    let strange = people.ask(&strange, "GET", "me", None).await;
    assert_eq!(revoked.code(), (401, "auth.invalid_token"));
    let plain = |mut a: Answer| {
        a.body["request_id"] = Value::Null;
        a.headers.remove("x-openseat-studio-request-id");
        (a.status, a.headers, a.body)
    };
    assert_eq!(plain(revoked), plain(strange));
    let revocations = people.outcomes("token.revoked").await;
    let done: Vec<_> = revocations
        .iter()
        .filter(|r| r.contains("success"))
        .collect();
    assert_eq!(done, ["success owner"]);
}

/// AT-AUTH-07-6 over the API, and the replay of a create without its secret.
#[tokio::test]
async fn a_repeated_create_gives_no_secret_again() {
    let people = People::new().await;
    people.user(NewUser::local_administrator("root")).await;
    let root = people.sign_in("root").await;
    let new = json!({ "label": "ci", "scopes": ["read"], "expires_in": "1h" });
    let key = [("idempotency-key", "one")];
    let ask = |body: Value| people.ask_with(&root, "POST", "tokens", Some(body), &key);
    let (first, again) = (ask(new.clone()).await, ask(new).await);
    assert_eq!((first.status, again.status), (201, 201));
    assert_eq!(first.body["id"], again.body["id"]);
    assert!(again.body.get("token").is_none() && again.body["replayed"] == true);
    let other = ask(json!({ "label": "other", "scopes": ["read"] })).await;
    assert_eq!(other.code(), (409, "request.idempotency_conflict"));

    people.later(600).await;
    let admin = json!({ "label": "ci", "scopes": ["admin"] });
    let old = people
        .ask(&root, "POST", "tokens", Some(admin.clone()))
        .await;
    assert_eq!(old.code(), (401, "auth.reauth_required"));
    let fresh = people.sign_in("root").await;
    let made = people.ask(&fresh, "POST", "tokens", Some(admin)).await;
    assert_eq!(made.status, 201);
}

/// The rest of AT-AUTH-07 that the API shows.
#[tokio::test]
async fn sign_ins_are_listed_and_ended() {
    let people = People::new().await;
    people.user(NewUser::local("ana")).await;
    let (a, b) = (people.sign_in("ana").await, people.sign_in("ana").await);
    let list = people.ask(&a, "GET", "sign-in-sessions", None).await;
    let items = list.body["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 2);
    let current: Vec<_> = items.iter().filter(|i| i["current"] == true).collect();
    assert_eq!(current.len(), 1);
    let other = items.iter().find(|i| i["current"] == false).unwrap();
    let path = format!("sign-in-sessions/{}", other["id"].as_str().unwrap());

    let By_::Cookie(cookie) = a.clone() else {
        unreachable!()
    };
    for from in [None, Some("https://other.example"), Some("null")] {
        let foreign = By_::Foreign(cookie.clone(), from);
        let refused = people.ask(&foreign, "DELETE", &path, None).await;
        assert_eq!(refused.code(), (403, "auth.origin_refused"), "{from:?}");
    }
    assert_eq!(people.ask(&b, "GET", "me", None).await.status, 200);
    assert_eq!(people.ask(&a, "DELETE", &path, None).await.status, 204);
    let out = people.ask(&b, "GET", "me", None).await;
    assert_eq!(out.code(), (401, "auth.session_expired"));
    let cleared = out.headers["set-cookie"].to_str().unwrap();
    assert!(cleared.contains("Max-Age=0"));

    let two = format!("{0}={1}; {0}={1}", SESSION_COOKIE, cookie.expose());
    let request = Request::get("/api/v1/me")
        .header("cookie", two)
        .extension(CLIENT);
    let answer = people
        .app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(answer.status().as_u16(), 400);
}

#[tokio::test]
async fn a_password_is_changed_over_the_api() {
    let people = People::new().await;
    people.user(NewUser::local("ana")).await;
    let (a, b) = (people.sign_in("ana").await, people.sign_in("ana").await);
    let change = |old: &str, new: &str| {
        let body = json!({ "current_password": old, "new_password": new });
        let (people, a) = (&people, a.clone());
        async move { people.ask(&a, "POST", "me/password", Some(body)).await }
    };
    let wrong = change("a wrong password", "another password").await;
    assert_eq!(wrong.code(), (401, "auth.invalid_credentials"));
    assert_eq!(
        change(PASSWORD, "short").await.code(),
        (400, "request.invalid")
    );
    assert_eq!(change(PASSWORD, "another password").await.status, 200);
    assert_eq!(people.ask(&a, "GET", "me", None).await.status, 200);
    assert_eq!(people.ask(&b, "GET", "me", None).await.status, 401);
    let log = serde_json::to_string(&people.events("user.password_changed").await).unwrap();
    assert!(!log.contains("another password") && !log.contains(PASSWORD));
}
