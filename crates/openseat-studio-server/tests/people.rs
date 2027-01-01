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
use openseat_studio_types::config::Config;
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::identity::{ExternalIdentity, SignInMethod};
use openseat_studio_types::names::SESSION_COOKIE;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::Clock;
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

const CLIENT: Client = Client {
    address: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    https: true,
};
/// Group maps are read with the configuration.
const ADMINISTRATORS: &str =
    "[[auth.oidc.group_map]]\ngroup = \"studio-admins\"\nrole = \"administrator\"";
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
    /// With a provider beside `local`, whose group map gives the
    /// administrator role.
    async fn new() -> Self {
        Self::with(|c| {
            common::idp::with_provider(c, "https://idp.example.org", ADMINISTRATORS);
            c.auth.login_name_is_account = true;
        })
        .await
    }

    async fn with(change: impl FnOnce(&mut Config)) -> Self {
        let studio = Studio::prepare(change).await;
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

    /// Signs `ana` in as a provider with these groups does that asked her anew.
    async fn external(&self, groups: &[&str]) -> (UserId, By_) {
        let identity = ExternalIdentity {
            method: SignInMethod::Oidc,
            account_key: "https://idp.example.org|1".to_owned(),
            groups: groups.iter().map(|&g| g.to_owned()).collect(),
            posix_names: Vec::new(),
            proposed_uid: None,
            proposed_gid: None,
            auth_time: Some(self.studio.time.now()),
        };
        let auth = &self.studio.app.auth;
        let done = auth
            .sign_in_external(identity, Browser::default(), origin())
            .await
            .unwrap();
        let who = auth.admit_cookie(&done.cookie).await.unwrap();
        (who.caller.user, By_::Cookie(done.cookie))
    }

    /// The roles of the last sign-in, as its event has them.
    async fn last_roles(&self) -> Value {
        let last = self.events("sign_in_session.created").await.pop();
        last.unwrap().detail["roles"].clone()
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

/// AT-ACCS-01-6.
#[tokio::test]
async fn at_accs_01_6_a_manual_assignment_needs_a_fresh_sign_in() {
    let people = People::new().await;
    people.user(NewUser::local_administrator("boss")).await;
    let ana = people.user(NewUser::local("ana")).await;
    let boss = people.sign_in("boss").await;
    let admin = json!({ "label": "ci", "scopes": ["admin"] });
    let token = people.ask(&boss, "POST", "tokens", Some(admin)).await;
    let token = By_::Token(token.text("token"));
    people.later(600).await;
    let by_ana = people.sign_in("ana").await;
    let path = format!("users/{ana}/roles/administrator");
    for by in [&boss, &token] {
        let refused = people.ask(by, "PUT", &path, None).await;
        assert_eq!(refused.code(), (401, "auth.reauth_required"));
    }
    // Who is no administrator gets no hint of the user.
    let refused = people.ask(&by_ana, "PUT", &path, None).await;
    assert_eq!(refused.code(), (403, "access.denied"));
    assert_eq!(people.ask(&by_ana, "GET", "me", None).await.status, 200);

    let boss = people.sign_in("boss").await;
    let done = people.ask(&boss, "PUT", &path, None).await;
    assert_eq!(done.status, 200);
    assert_eq!(done.body["roles"], json!(["administrator", "user"]));
    assert_eq!(people.ask(&by_ana, "GET", "me", None).await.status, 401);
    assert_eq!(
        people.outcomes("role.assigned").await,
        [
            "denied auth.reauth_required",
            "denied auth.reauth_required",
            "denied access.denied",
            "success added"
        ]
    );
    let events = people.events("role.assigned").await;
    let subjects: Vec<_> = events.iter().map(|e| e.subject.id.is_some()).collect();
    assert_eq!(subjects, [true, true, false, true]);
    people.sign_in("ana").await;
    assert_eq!(people.last_roles().await, json!(["administrator", "user"]));
}

/// AT-ACCS-01-3.
#[tokio::test]
async fn at_accs_01_3_the_last_administrator_cannot_be_removed() {
    // `local` alone: a group map would be another way to the role.
    let people = People::with(|_| {}).await;
    let id = people.user(NewUser::local_administrator("boss")).await;
    let boss = people.sign_in("boss").await;
    people.later(120).await;
    let role = format!("users/{id}/roles/administrator");
    let last = (409, "role.last_administrator");
    assert_eq!(people.ask(&boss, "DELETE", &role, None).await.code(), last);
    let auth = &people.studio.app.auth;
    let command = auth.set_administrator(id, false, By::command()).await;
    assert_eq!(command.unwrap_err().code.as_str(), last.1);
    let disable = format!("users/{id}/disable");
    assert_eq!(people.ask(&boss, "POST", &disable, None).await.code(), last);
    let delete = format!("users/{id}");
    assert_eq!(
        people.ask(&boss, "DELETE", &delete, None).await.code(),
        last
    );
    let me = people.ask(&boss, "GET", "me", None).await;
    assert_eq!(me.body["roles"], json!(["administrator", "user"]));
    let events = people.events("role.assigned").await;
    assert_eq!(events.len(), 2);
    let [first, second] = [&events[0], &events[1]];
    assert_eq!((first.actor.id, second.actor.id), (Some(id), None));
    assert_eq!(second.detail["via"], "command");
    let denied = "denied role.last_administrator";
    assert_eq!(people.outcomes("role.assigned").await, [denied; 2]);
}

/// SIGN-15: where a group of a listed method gives the role, the last
/// assignment may go, because the group is a way to the role.
#[tokio::test]
async fn a_group_map_lets_the_last_assignment_go() {
    let people = People::new().await;
    let id = people.user(NewUser::local_administrator("boss")).await;
    let boss = people.sign_in("boss").await;
    let role = format!("users/{id}/roles/administrator");
    let gone = people.ask(&boss, "DELETE", &role, None).await;
    assert_eq!(gone.status, 204);
    let user = people.studio.app.store.user(id).await.unwrap().unwrap();
    assert!(!user.administrator);
}

/// Making, reading, changing and deleting a user, with the events.
#[tokio::test]
async fn an_administrator_manages_users() {
    let people = People::new().await;
    people.user(NewUser::local_administrator("root")).await;
    people.user(NewUser::local("bob")).await;
    let root = people.sign_in("root").await;
    let new = json!({ "name": "ana", "display_name": "Ana" });
    let key = [("idempotency-key", "k")];
    let made = people
        .ask_with(&root, "POST", "users", Some(new.clone()), &key)
        .await;
    assert_eq!(made.status, 201);
    let password = made.text("one_time_password");
    assert_eq!(password.len(), 43);
    let again = people
        .ask_with(&root, "POST", "users", Some(new.clone()), &key)
        .await;
    assert_eq!(again.body["id"], made.body["id"]);
    assert!(!again.body.to_string().contains(&password));
    let taken = people.ask(&root, "POST", "users", Some(new)).await;
    assert_eq!(taken.code(), (400, "request.invalid"));

    let path = format!("users/{}", made.text("id"));
    let read = people.ask(&root, "GET", &path, None).await;
    assert_eq!(read.body["login_identities"][0]["account_key"], "ana");
    let tag = read.headers["etag"].to_str().unwrap().to_owned();
    let name = |text: &str| Some(json!({ "display_name": text }));
    let tagged = [("if-match", tag.as_str())];
    let changed = people
        .ask_with(&root, "PATCH", &path, name("Ana B"), &tagged)
        .await;
    assert_eq!(changed.body["display_name"], "Ana B");
    let stale = people
        .ask_with(&root, "PATCH", &path, name("Ana C"), &tagged)
        .await;
    assert_eq!(stale.code(), (412, "request.precondition_failed"));

    let list = people.ask(&root, "GET", "users?name=ana&disabled=false", None);
    assert_eq!(list.await.body["items"].as_array().unwrap().len(), 1);
    let viewed = people.events("user.viewed").await;
    let filter = &viewed.last().unwrap().detail["filter"];
    assert_eq!(*filter, json!({ "name": "given", "disabled": "false" }));
    let first = people.ask(&root, "GET", "users?limit=2", None).await;
    let next = first.text("next_cursor");
    let rest = people
        .ask(&root, "GET", &format!("users?limit=2&cursor={next}"), None)
        .await;
    assert_eq!(rest.body["items"][0]["name"], "root");
    assert_eq!(rest.body["next_cursor"], Value::Null);

    let bob = people.sign_in("bob").await;
    let refused = people.ask(&bob, "GET", "users", None).await;
    assert_eq!(refused.code(), (403, "access.denied"));

    let link = json!({ "method": "local", "account_key": "bob" });
    let identities = format!("{path}/login-identities");
    let linked = people.ask(&root, "POST", &identities, Some(link)).await;
    assert_eq!(linked.code(), (409, "user.identity_taken"));
    let reset = people
        .ask(&root, "POST", &format!("{path}/password-reset"), None)
        .await;
    assert_eq!(reset.text("one_time_password").len(), 43);
    for (action, disabled) in [("disable", true), ("enable", false)] {
        let done = people
            .ask(&root, "POST", &format!("{path}/{action}"), None)
            .await;
        assert_eq!(done.status, 200);
        assert_eq!(done.body["disabled_at"].is_string(), disabled);
    }
    let sign_ins = format!("{path}/sign-in-sessions");
    assert_eq!(
        people.ask(&root, "DELETE", &sign_ins, None).await.status,
        204
    );

    assert_eq!(people.ask(&root, "DELETE", &path, None).await.status, 204);
    for (method, path) in [("GET", path.clone()), ("POST", format!("{path}/enable"))] {
        let gone = people.ask(&root, method, &path, None).await;
        assert_eq!(gone.body["code"], "user.deleted");
    }
    let unknown = format!("users/{}", UserId::new());
    let unknown = people.ask(&root, "GET", &unknown, None).await;
    assert_eq!(unknown.code(), (400, "request.invalid"));

    // A token makes a user, and an administrator needs a fresh sign-in.
    let admin = json!({ "label": "ci", "scopes": ["admin"] });
    let token = people.ask(&root, "POST", "tokens", Some(admin)).await;
    let token = By_::Token(token.text("token"));
    people.later(600).await;
    let new = |name: &str, administrator: bool| {
        Some(json!({ "name": name, "administrator": administrator }))
    };
    let made = people.ask(&token, "POST", "users", new("cal", false)).await;
    assert_eq!(made.status, 201);
    for by in [&token, &root] {
        let refused = people.ask(by, "POST", "users", new("dan", true)).await;
        assert_eq!(refused.code(), (401, "auth.reauth_required"));
    }
}

/// AT-ACCS-01-2, without the provider: a request never asks for the groups
/// again, but that no provider is called is not seen here.
#[tokio::test]
async fn at_accs_01_2_the_role_of_a_group_lasts_as_long_as_the_sign_in() {
    let people = People::new().await;
    people.user(NewUser::local_administrator("root")).await;
    let (ana, first) = people.external(&["studio-admins", "staff"]).await;
    assert_eq!(people.last_roles().await, json!(["administrator", "user"]));
    people.later(7200).await;
    let list = async |by: &By_| people.ask(by, "GET", "users", None).await;
    assert_eq!(list(&first).await.status, 200);

    let (again, second) = people.external(&["staff"]).await;
    assert_eq!(again, ana);
    assert_eq!(people.last_roles().await, json!(["user"]));
    assert_eq!(list(&second).await.code(), (403, "access.denied"));
    assert_eq!(list(&first).await.status, 200);
    assert!(people.events("role.assigned").await.is_empty());

    let root = people.sign_in("root").await;
    let path = format!("users/{ana}/sign-in-sessions");
    let ended = people.ask(&root, "DELETE", &path, None).await;
    assert_eq!(ended.status, 204);
    assert_eq!(list(&first).await.code(), (401, "auth.session_expired"));
}

/// AT-ACCS-01-8.
#[tokio::test]
async fn at_accs_01_8_an_admin_token_of_a_group_needs_a_live_sign_in() {
    let people = People::new().await;
    let groups = ["studio-admins"];
    let (ana, by) = people.external(&groups).await;
    let new = json!({ "label": "ci", "scopes": ["admin"] });
    let made = people.ask(&by, "POST", "tokens", Some(new)).await;
    assert_eq!(made.status, 201);
    let token = By_::Token(made.text("token"));
    let store = &people.studio.app.store;
    let page = Page {
        after: None,
        limit: 10,
    };
    let row = async || format!("{:?}", store.tokens(ana, page.clone()).await.unwrap());
    let list = async || people.ask(&token, "GET", "users", None).await;
    assert_eq!(list().await.status, 200);
    let before = row().await;

    let By_::Cookie(cookie) = &by else {
        unreachable!()
    };
    let auth = &people.studio.app.auth;
    auth.sign_out(cookie, false, origin()).await.unwrap();
    assert_eq!(list().await.code(), (403, "access.denied"));
    people.external(&groups).await;
    assert_eq!(list().await.status, 200);
    assert_eq!(row().await, before);
}

/// The pin of an account is cleared by an administrator with a fresh sign-in,
/// who says why.
#[tokio::test]
async fn an_administrator_clears_a_pin() {
    let people = People::new().await;
    people.user(NewUser::local_administrator("root")).await;
    let ana = people.user(NewUser::local("ana")).await;
    people.studio.account("ana", Some(1001));
    let accounts = &people.studio.app.accounts;
    let pinned = accounts.resolve(ana, "host", RequestId::new()).await;
    pinned.unwrap();
    let user = format!("users/{ana}");
    let path = format!("{user}/identity-pins/host/clear");
    let why = || Some(json!({ "reason": "The account was made anew." }));
    let root = people.sign_in("root").await;
    let pins = async || {
        let read = people.ask(&root, "GET", &user, None).await;
        assert_eq!(read.status, 200);
        read.body["identity_pins"].as_array().map_or(0, Vec::len)
    };
    assert_eq!(pins().await, 1);

    let by_ana = people.sign_in("ana").await;
    let refused = people.ask(&by_ana, "POST", &path, why()).await;
    assert_eq!(refused.code(), (403, "access.denied"));
    people.later(600).await;
    let refused = people.ask(&root, "POST", &path, why()).await;
    assert_eq!(refused.code(), (401, "auth.reauth_required"));
    let fresh = people.sign_in("root").await;
    let empty = Some(json!({ "reason": " " }));
    let other = format!("{user}/identity-pins/other/clear");
    for (path, body) in [(&path, empty), (&path, None), (&other, why())] {
        let refused = people.ask(&fresh, "POST", path, body).await;
        assert_eq!(refused.code(), (400, "request.invalid"));
    }
    assert_eq!(pins().await, 1);

    let done = people.ask(&fresh, "POST", &path, why()).await;
    assert_eq!(done.status, 200, "{}", done.body);
    assert_eq!(done.body["id"], json!(ana));
    assert_eq!(pins().await, 0);
    let events = people.events("identity.pin_cleared").await;
    let last = events.last().unwrap();
    assert_eq!(last.detail["note"], "The account was made anew.");
    assert_eq!(last.detail["backend"], "host");
    assert_eq!(
        people.outcomes("identity.pin_cleared").await,
        [
            "denied access.denied",
            "denied auth.reauth_required",
            "success "
        ]
    );
}
