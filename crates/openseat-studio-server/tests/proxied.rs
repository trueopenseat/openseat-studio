//! The sign-in by an authenticating proxy (SIGN-06): AT-AUTH-05, the roles
//! of AT-ACCS-01-9 and the names of AT-IDEN-03-6. The browser of these tests
//! stands behind the proxy, so it sends what the proxy adds.

mod common;

use common::idp::{secret_file, with_auth};
use common::visitor::Web;
use common::{Studio, browser, program};
use openseat_studio_auth::{By, NewUser};
use openseat_studio_types::audit::Outcome;
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::Config;
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::names::{SESSION_COOKIE, UNATTENDED_HEADER};
use openseat_studio_types::secret::{Secret, SecretHash};
use serde_json::json;
use std::time::Duration;

const ATTEMPT: &str = "sign_in_session.created";
const SECRET: &str = "0123456789abcdef0123456789abcdef~";
const USER: &str = "x-openseat-studio-user";
const GROUPS: &str = "x-openseat-studio-groups";
const SHARED: &str = "x-openseat-studio-proxy-secret";

fn header(config: &mut Config, more: &str) {
    let file = secret_file(config, "proxy-secret", &format!("{SECRET}\n"));
    let auth =
        format!("methods = [\"header\"]\n[auth.header]\nproxy_secret_file = \"{file}\"\n{more}");
    with_auth(config, &auth);
}

async fn studio(more: &str) -> Studio {
    Studio::with_methods(None, |c| header(c, more)).await
}

fn says(user: &str, groups: &str) -> Vec<(&'static str, String)> {
    vec![
        (SHARED, SECRET.to_owned()),
        (USER, user.to_owned()),
        (GROUPS, groups.to_owned()),
    ]
}

/// A browser behind the proxy.
fn through<'a>(studio: &'a Studio, user: &str, groups: &str) -> Web<'a> {
    let mut web = Web::new(studio);
    web.headers = says(user, groups);
    web
}

#[tokio::test]
async fn at_auth_05_1_the_proxy_signs_a_person_in() {
    let studio = studio("sign_out_url = \"https://proxy.example.org/out\"").await;
    let mut web = through(&studio, "alice", "staff, eng,,");
    let page = web.get("/").await;
    assert_eq!(page.status, 200, "{}", page.text);
    let mut cookie = page.set_cookie(SESSION_COOKIE);
    cookie.remove(0);
    cookie.retain(|part| !part.starts_with("Max-Age="));
    cookie.sort();
    assert_eq!(cookie, ["HttpOnly", "Path=/", "SameSite=Lax", "Secure"]);
    let who = web.person().await.id;
    let logins = studio.app.store.login_identities(who).await.unwrap();
    assert_eq!(logins[0].method, SignInMethod::Header);
    assert_eq!(logins[0].account_key, "alice");
    let user = studio.app.store.user(who).await.unwrap().unwrap();
    assert_eq!(user.external_groups, ["eng", "staff"]);
    assert!(user.name.starts_with("header-"));

    // The next requests go on with that sign-in and write nothing.
    let page = web.get("/tokens").await;
    assert_eq!(page.status, 200);
    assert!(page.set_cookie(SESSION_COOKIE).is_empty());
    let events = studio.events(&[]).await;
    let kinds: Vec<_> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["user.created", ATTEMPT]);
    assert!(events.iter().all(|e| e.outcome == Outcome::Success));
    assert!(events.iter().all(|e| e.actor.id == Some(who)));

    // Another case is another person, and one browser has one of them.
    web.headers = says("Alice", "");
    assert_eq!(web.get("/").await.status, 200);
    assert_ne!(web.person().await.id, who);
    let ended = studio.events(&["sign_in_session.ended"]).await;
    assert_eq!(ended[0].reason.as_deref(), Some("revocation"));

    // The end of the sign-in begins no other one.
    let attempts = studio.events(&[ATTEMPT]).await.len();
    let out = web.post("/auth/sign-out", "").await;
    assert_eq!(
        (out.status, out.location()),
        (303, "https://proxy.example.org/out")
    );
    assert!(!web.has_session());
    assert_eq!(studio.events(&[ATTEMPT]).await.len(), attempts);
    studio.stop().await;
}

/// AT-AUTH-05-2: what a process on the host can send is a name without the
/// secret. The same holds for the right secret from another address.
#[tokio::test]
async fn at_auth_05_2_a_name_without_the_secret_is_nothing() {
    let near = studio("").await;
    let far = Studio::with_methods(None, |c| {
        header(c, "");
        c.server.trusted_proxies = vec![[10, 0, 0, 5].into()];
    })
    .await;
    let twice = [says("alice", ""), vec![(SHARED, SECRET.to_owned())]].concat();
    for (studio, headers) in [
        (&near, vec![(USER, "alice".to_owned())]),
        (&near, vec![(USER, "alice".into()), (SHARED, String::new())]),
        (
            &near,
            vec![(USER, "alice".into()), (SHARED, format!("{SECRET}x"))],
        ),
        (&near, twice),
        (&far, says("alice", "")),
    ] {
        let mut web = Web::new(studio);
        web.headers = headers;
        let page = web.get("/").await;
        assert_eq!((page.status, page.location()), (303, "/auth/sign-in"));
        // Nothing can be done on that page.
        let page = web.get("/auth/sign-in").await;
        assert_eq!(page.refusal(), (401, "auth.session_expired"));
        assert!(!page.text.contains("<form"));
        assert!(!web.has_session());
        assert!(studio.events(&[]).await.is_empty());
    }
    near.stop().await;
    far.stop().await;
}

/// AT-AUTH-05-3, the part of the server: the method alone works, and a token
/// signs a request in beside it. The proxy adds its headers to that too.
#[tokio::test]
async fn at_auth_05_3_a_token_works_beside_the_method() {
    let studio = studio("").await;
    let web = {
        let mut web = through(&studio, "alice", "");
        web.get("/").await;
        web
    };
    let token = studio.token(&web.person().await, &[Scope::Read]).await;
    let me = studio.ask(program(&token, "GET", "/api/v1/me")).await;
    assert_eq!(me.status, 200);
    let before = studio.events(&[]).await.len();
    let mut other = through(&studio, "bob", "");
    other
        .headers
        .push(("authorization", format!("Bearer {token}")));
    let me = other.get("/api/v1/me").await;
    assert_eq!(me.json()["id"], web.person().await.id.to_string());
    assert!(!other.has_session());
    assert_eq!(studio.events(&[]).await.len(), before);
    // No form signs in.
    let answer = other.post("/auth/sign-in", "method=header").await;
    assert_eq!(answer.refusal(), (400, "request.invalid"));
    studio.stop().await;
}

/// AT-AUTH-05-4 and the other ways to break the rule of the headers, whose
/// events are capped.
#[tokio::test]
async fn at_auth_05_4_a_request_of_the_proxy_names_one_person() {
    let studio = studio("").await;
    let secret = (SHARED, SECRET.to_owned());
    let alice = (USER, "alice".to_owned());
    let mut asked = 0;
    for headers in [
        vec![secret.clone()],
        vec![secret.clone(), alice.clone(), alice.clone()],
        vec![secret.clone(), (USER, String::new())],
        vec![secret.clone(), (USER, "a".repeat(256))],
        vec![secret.clone(), (USER, "zoë".to_owned())],
        vec![
            secret.clone(),
            alice.clone(),
            (GROUPS, "a".into()),
            (GROUPS, "b".into()),
        ],
        vec![secret, alice, (GROUPS, "zoë".into())],
    ] {
        let mut web = Web::new(&studio);
        web.headers = headers;
        let page = web.get("/").await;
        assert_eq!(page.refusal(), (401, "auth.invalid_credentials"));
        assert!(!web.has_session());
        asked += 1;
        let last = studio.events(&[ATTEMPT]).await;
        assert_eq!(last.len(), asked);
        let last = last.last().unwrap();
        assert_eq!((last.outcome, last.actor.id), (Outcome::Denied, None));
        assert_eq!(last.reason.as_deref(), Some("auth.invalid_credentials"));
    }
    let mut web = Web::new(&studio);
    web.headers = vec![(SHARED, SECRET.to_owned())];
    for _ in 0..8 {
        web.get("/").await;
    }
    assert_eq!(studio.events(&[ATTEMPT]).await.len(), 10);
    studio.time.advance(Duration::from_secs(60));
    studio.app.auth.write_summaries().await.unwrap();
    let summary = studio.events(&[ATTEMPT]).await.pop().unwrap();
    assert_eq!(summary.detail["suppressed"], 5);
    studio.stop().await;
}

/// The rules of the method are asked at every request and not at the first
/// only.
#[tokio::test]
async fn a_person_who_may_not_come_in_any_more_is_out_at_once() {
    let studio = studio("allow_groups = [\"staff\"]").await;
    let mut web = through(&studio, "alice", "staff");
    assert_eq!(web.get("/").await.status, 200);
    let who = web.person().await.id;
    web.headers = says("alice", "other");
    assert_eq!(web.get("/").await.refusal(), (403, "auth.not_permitted"));
    web.headers = says("alice", "staff");
    assert_eq!(web.get("/").await.status, 200);
    let auth = &studio.app.auth;
    auth.disable_user(who, By::command()).await.unwrap();
    assert_eq!(web.get("/").await.refusal(), (403, "auth.not_permitted"));
    let last = studio.events(&[ATTEMPT]).await.pop().unwrap();
    assert_eq!((last.outcome, last.actor.id), (Outcome::Denied, Some(who)));

    let studio = self::studio("provision = \"preregistered\"").await;
    let mut web = through(&studio, "alice", "");
    assert_eq!(web.get("/").await.refusal(), (403, "identity.unmapped"));
    let new = NewUser {
        method: SignInMethod::Header,
        account_key: "alice".to_owned(),
        ..NewUser::local("al")
    };
    let made = studio.app.auth.create_user(new, By::command()).await;
    assert_eq!(web.get("/").await.status, 200);
    assert_eq!(web.person().await.id, made.unwrap().user.id);
    studio.stop().await;
}

/// SIGN-08: the proxy vouches for the person at each request, so the time of
/// the check goes with it, and the end of the sign-in too.
#[tokio::test]
async fn a_request_of_the_proxy_is_a_fresh_check() {
    let studio = studio("").await;
    let mut web = through(&studio, "alice", "");
    web.get("/").await;
    let first = web.jar[SESSION_COOKIE].clone();
    let row = async || {
        let hash = SecretHash::of(&first);
        studio.app.store.sign_in(hash).await.unwrap().unwrap().0
    };
    let made = row().await;
    studio.time.advance(Duration::from_secs(59));
    web.get("/").await;
    assert_eq!(row().await.auth_time, made.auth_time);
    studio.time.advance(Duration::from_secs(1));
    // A page that reads itself again moves nothing.
    web.headers.push((UNATTENDED_HEADER, "1".to_owned()));
    assert_eq!(web.get("/").await.status, 200);
    assert_eq!(row().await.expires_at, made.expires_at);
    web.headers.pop();
    web.get("/").await;
    let later = row().await;
    assert_eq!(
        later.auth_time,
        made.auth_time.plus(Duration::from_secs(60))
    );
    assert_eq!(later.last_active_at, later.auth_time);
    assert_eq!(
        later.expires_at,
        made.expires_at.plus(Duration::from_secs(60))
    );
    assert_eq!(web.jar[SESSION_COOKIE], first);
    studio.stop().await;
}

#[tokio::test]
async fn at_accs_01_9_the_roles_stay_with_the_sign_in() {
    let map = "[[auth.header.group_map]]\ngroup = \"studio-admins\"\nrole = \"administrator\"";
    let studio = studio(map).await;
    let mut web = through(&studio, "alice", "studio-admins,staff");
    web.get("/").await;
    let who = web.person().await;
    web.headers = says("alice", "staff");
    assert_eq!(web.get("/").await.status, 200);
    let user = studio.app.store.user(who.id).await.unwrap().unwrap();
    assert_eq!(user.external_groups, ["staff"]);
    let cookie = Secret::new(&*web.jar[SESSION_COOKIE]);
    let held = studio.app.auth.admit_cookie(&cookie).await.unwrap();
    assert_eq!(held.caller.groups, ["staff"]);
    let users = studio.ask(browser(&who, "GET", "/api/v1/users")).await;
    assert_eq!(users.status, 200);
    let auth = &studio.app.auth;
    auth.end_sign_ins(who.id, By::command()).await.unwrap();
    assert_eq!(web.get("/").await.status, 200);
    let last = studio.events(&[ATTEMPT]).await.pop().unwrap();
    assert_eq!(last.detail["roles"], json!(["user"]));
    studio.stop().await;
}

/// AT-IDEN-03-6 with one method on: the name of the login is the account by
/// the operator's word, and that of a method that is off does not count.
#[tokio::test]
async fn at_iden_03_6_the_login_name_is_the_account_where_it_is_said() {
    let studio = studio("posix_name_from = \"login_name\"").await;
    studio.account("analyst1", Some(1500));
    let mut web = through(&studio, "analyst1", "");
    web.get("/").await;
    let who = web.person().await.id;
    let accounts = &studio.app.accounts;
    let id = openseat_studio_types::id::RequestId::new;
    let found = accounts.resolve(who, "host", id()).await.unwrap();
    assert_eq!((found.uid, found.name.as_str()), (1500, "analyst1"));
    let mut web = through(&studio, "Analyst 1", "");
    web.get("/").await;
    let who = web.person().await.id;
    let refused = accounts.resolve(who, "host", id()).await;
    assert_eq!(refused.unwrap_err().code.as_str(), "identity.no_account");
    studio.stop().await;
}
