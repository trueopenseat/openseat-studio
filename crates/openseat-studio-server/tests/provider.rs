//! The sign-in through a provider (SIGN-03), against a small provider of our
//! own over https: AT-AUTH-02, the cases of roles and names that begin with
//! it, and what the client of the provider does when an answer is wrong
//! (experiment X-27).

mod common;

use common::idp::{Idp, Instead, Signature, with_oauth2, with_provider};
use common::visitor::Web;
use common::{Person, Reply, Studio, browser};
use openseat_studio_auth::{By, NewUser};
use openseat_studio_types::audit::{AuditEvent, Outcome};
use openseat_studio_types::config::Config;
use openseat_studio_types::id::RequestId;
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::names::{FLOW_COOKIE, SESSION_COOKIE};
use openseat_studio_types::time::Clock;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

const ATTEMPT: &str = "sign_in_session.created";
const DISCOVERY: &str = "/.well-known/openid-configuration";
const ADMINISTRATORS: &str =
    "[[auth.oidc.group_map]]\ngroup = \"studio-admins\"\nrole = \"administrator\"";

async fn studio(idp: &Idp, more: &str) -> Studio {
    Studio::with_methods(Some(idp), |c| with_provider(c, idp.issuer(), more)).await
}

fn ana() -> Value {
    json!({ "sub": "s-1", "email": "ana@example.com", "preferred_username": "ana", "name": "Ana" })
}

fn in_groups(sub: &str, groups: &[&str]) -> Value {
    json!({ "sub": sub, "groups": groups })
}

impl Studio {
    /// The outcome and the reason of the last attempt, and whether it has no
    /// actor.
    async fn last_attempt(&self) -> (String, String, bool) {
        let event = self.events(&[ATTEMPT]).await.pop().unwrap();
        (
            format!("{:?}", event.outcome).to_lowercase(),
            event.reason.unwrap_or_default(),
            event.actor.id.is_none(),
        )
    }

    async fn made(&self) -> Vec<AuditEvent> {
        self.events(&["user.created"]).await
    }

    /// Sees that nobody came in and that the attempt was written.
    async fn nobody(&self, web: &Web<'_>, outcome: &str, reason: &str) {
        let expected = (outcome.to_owned(), reason.to_owned(), true);
        assert_eq!(self.last_attempt().await, expected);
        assert!(!web.has_session());
        assert!(self.made().await.is_empty());
    }
}

#[tokio::test]
async fn at_auth_02_1_a_first_sign_in_creates_a_user() {
    let idp = Idp::start().await;
    let studio = Studio::with_methods(Some(&idp), |c| {
        with_provider(c, idp.issuer(), "");
        c.auth.methods.retain(|m| *m == SignInMethod::Oidc);
    })
    .await;
    let mut web = Web::new(&studio);
    let start = web.get("/auth/oidc/start").await;
    let mut flow = start.set_cookie(FLOW_COOKIE);
    flow.remove(0);
    flow.sort();
    let life = |seconds: u64| format!("Max-Age={seconds}");
    let mut expected = vec!["HttpOnly".to_owned(), life(600), "Path=/".into()];
    expected.extend(["SameSite=Lax".to_owned(), "Secure".into()]);
    assert_eq!(flow, expected);
    let done = web.get(&idp.authorize(start.location(), ana())).await;
    assert_eq!((done.status, done.location()), (303, "/"), "{}", done.text);
    let mut session = done.set_cookie(SESSION_COOKIE);
    assert!(session.remove(0).len() > SESSION_COOKIE.len() + 40);
    session.sort();
    expected[1] = life(studio.app.config.auth.session_max.millis() / 1000);
    assert_eq!(session, expected);
    assert_eq!(done.set_cookie(FLOW_COOKIE)[0], format!("{FLOW_COOKIE}="));

    let who = web.person().await;
    let made = studio.made().await;
    assert_eq!(made.len(), 1);
    assert_eq!(made[0].actor.id, Some(who.id));
    let (outcome, _, _) = studio.last_attempt().await;
    assert_eq!(outcome, "success");
    let attempt = studio.events(&[ATTEMPT]).await.pop().unwrap();
    assert_eq!(attempt.actor.id, Some(who.id));
    let key = format!("{}|s-1", idp.issuer());
    let (user, login) = studio
        .app
        .store
        .user_of_identity(SignInMethod::Oidc, key.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((user.id, login.account_key), (who.id, key));
    // The name is of the account key and of nothing that the person has.
    assert!(user.name.starts_with("oidc-") && user.name.len() == 15);
    assert_eq!(user.display_name, None);

    assert_eq!(web.post("/auth/sign-out", "").await.status, 303);
    assert!(!web.has_session());
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    assert_eq!(web.person().await.id, who.id);
    assert_eq!(studio.made().await.len(), 1);
    studio.stop().await;
}

#[tokio::test]
async fn at_auth_02_2_a_callback_needs_the_flow_of_its_browser() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let mut other = Web::new(&studio);
    let stolen = other.go_to_provider(&idp, ana()).await;
    let mut web = Web::new(&studio);
    // With no flow cookie, then with that of another flow.
    for own in [false, true] {
        if own {
            web.go_to_provider(&idp, ana()).await;
        }
        let answer = web.get(&stolen).await;
        assert_eq!(answer.refusal(), (400, "auth.flow_invalid"));
        assert_eq!(answer.set_cookie(FLOW_COOKIE)[0], format!("{FLOW_COOKIE}="));
        studio.nobody(&web, "denied", "auth.flow_invalid").await;
    }
    assert_eq!(idp.asked("/token"), 0);
    // A second time, with the cookie of the first.
    let back = web.go_to_provider(&idp, ana()).await;
    let flow = web.jar[FLOW_COOKIE].clone();
    assert_eq!(web.get(&back).await.status, 303);
    web.jar.clear();
    web.jar.insert(FLOW_COOKIE.to_owned(), flow);
    let answer = web.get(&back).await;
    assert_eq!(answer.refusal(), (400, "auth.flow_invalid"));
    assert!(!web.has_flow() && !web.has_session());
    let (outcome, reason, anonymous) = studio.last_attempt().await;
    assert_eq!(
        (outcome.as_str(), reason.as_str()),
        ("denied", "auth.flow_invalid")
    );
    assert!(anonymous);
    assert_eq!(studio.made().await.len(), 1);
    assert_eq!(idp.asked("/token"), 1);
    studio.stop().await;
}

/// The other ways in which a callback is not the end of its flow. Each uses
/// the flow up.
#[tokio::test]
async fn a_flow_works_once_and_for_ten_minutes() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let mut web = Web::new(&studio);
    for wrong in ["none", "twice", "other", "late"] {
        let good = web.go_to_provider(&idp, ana()).await;
        let (code, state) = good.split_once("&state=").unwrap();
        let bad = match wrong {
            "none" => code.to_owned(),
            "twice" => format!("{good}&state={state}"),
            "other" => format!("{code}&state={}", "A".repeat(43)),
            _ => {
                studio.time.advance(Duration::from_secs(600));
                good.clone()
            }
        };
        let flow = web.jar[FLOW_COOKIE].clone();
        assert_eq!(web.get(&bad).await.refusal(), (400, "auth.flow_invalid"));
        web.jar.insert(FLOW_COOKIE.to_owned(), flow);
        assert_eq!(web.get(&good).await.refusal(), (400, "auth.flow_invalid"));
    }
    // The person did not agree at the provider.
    let start = web.get("/auth/oidc/start").await;
    let state = start.location().split("state=").nth(1).unwrap();
    let state = state.split('&').next().unwrap();
    let answer = web
        .get(&format!(
            "/auth/oidc/callback?error=access_denied&code=x&state={state}"
        ))
        .await;
    assert_eq!(answer.refusal(), (401, "auth.invalid_credentials"));
    // The page offers the ways to sign in again.
    assert!(answer.text.contains("/auth/oidc/start"));
    assert_eq!(idp.asked("/token"), 0);
    studio
        .nobody(&web, "denied", "auth.invalid_credentials")
        .await;
    studio.stop().await;
}

/// AT-AUTH-02-3 with its variants, and the other claims that are wrong.
#[tokio::test]
async fn at_auth_02_3_a_wrong_id_token_is_refused() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let mut web = Web::new(&studio);
    type Change = fn(&mut Value);
    let changes: [(&str, Change); 10] = [
        ("audience", |c| c["aud"] = json!("another-client")),
        ("two audiences", |c| {
            c["aud"] = json!(["studio", "another-client"]);
        }),
        ("azp", |c| c["azp"] = json!("another-client")),
        ("nbf", |c| c["nbf"] = json!("now")),
        ("issuer", |c| c["iss"] = json!("https://evil.example")),
        ("expired", |c| {
            c["exp"] = json!(c["iat"].as_i64().unwrap() - 60);
        }),
        ("no end", |c| c["exp"] = Value::Null),
        ("old nonce", |c| c["nonce"] = json!("A".repeat(43))),
        ("no nonce", |c| {
            c.as_object_mut().unwrap().remove("nonce");
        }),
        ("subject", |c| c["sub"] = json!("")),
    ];
    for (n, (what, change)) in changes.into_iter().enumerate() {
        // A new address each time, so that no delay runs.
        web.address = ["192.0.2.1", "192.0.2.2", "192.0.2.3"][n % 3];
        idp.claims(change);
        let answer = web.sign_in(&idp, ana()).await;
        assert_eq!(
            answer.refusal(),
            (401, "auth.invalid_credentials"),
            "{what}"
        );
        studio
            .nobody(&web, "denied", "auth.invalid_credentials")
            .await;
    }
    idp.claims(|_| {});
    for how in [
        Signature::PublicKeyAsSecret,
        Signature::None,
        Signature::OtherKey,
    ] {
        idp.sign(how);
        let answer = web.sign_in(&idp, ana()).await;
        assert_eq!(
            answer.refusal(),
            (401, "auth.invalid_credentials"),
            "{how:?}"
        );
        studio
            .nobody(&web, "denied", "auth.invalid_credentials")
            .await;
    }
    idp.sign(Signature::Good);
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    studio.stop().await;
}

/// A code of one browser that comes back with the flow of another: the
/// provider holds it for the other verifier.
#[tokio::test]
async fn a_swapped_code_is_refused() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let (mut thief, mut web) = (Web::new(&studio), Web::new(&studio));
    let theirs = thief.go_to_provider(&idp, json!({ "sub": "thief" })).await;
    let mine = web.go_to_provider(&idp, ana()).await;
    let (code, _) = theirs.split_once("&state=").unwrap();
    let (_, state) = mine.split_once("&state=").unwrap();
    let answer = web.get(&format!("{code}&state={state}")).await;
    assert_eq!(answer.refusal(), (401, "auth.invalid_credentials"));
    assert_eq!(idp.asked("/token"), 1);
    studio
        .nobody(&web, "denied", "auth.invalid_credentials")
        .await;
    studio.stop().await;
}

/// AT-AUTH-02-4, and X-27 for a redirect at the other addresses.
#[tokio::test]
async fn at_auth_02_4_a_redirect_is_not_followed() {
    let inside = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = format!("http://{}/internal", inside.local_addr().unwrap());
    let reached = Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    let recording = tokio::spawn(async move {
        loop {
            let _ = inside.accept().await.unwrap();
            count.fetch_add(1, SeqCst);
        }
    });
    for path in ["/token", "/keys", DISCOVERY] {
        let idp = Idp::start().await;
        idp.answer(path, Some(Instead::Redirect(to.clone())));
        let studio = studio(&idp, "").await;
        let mut web = Web::new(&studio);
        if path == DISCOVERY {
            let start = web.get("/auth/oidc/start").await;
            assert_eq!(start.refusal(), (503, "identity.directory_unavailable"));
            assert!(!web.has_flow());
            assert!(studio.events(&[ATTEMPT]).await.is_empty());
        } else {
            let answer = web.sign_in(&idp, ana()).await;
            assert_eq!(answer.refusal(), (503, "identity.directory_unavailable"));
            studio
                .nobody(&web, "failed", "identity.directory_unavailable")
                .await;
        }
        studio.stop().await;
    }
    assert_eq!(reached.load(SeqCst), 0);
    recording.abort();
}

/// X-27: an answer of more than 1 MiB, none in time, and an address without
/// TLS are failed requests, and nothing counts against the person.
#[tokio::test]
async fn a_provider_that_answers_badly_is_unavailable() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "http_timeout = \"1s\"").await;
    let mut web = Web::new(&studio);
    let published = format!(
        "{{\"issuer\":\"{0}\",\"authorization_endpoint\":\"{0}/authorize\",\
         \"token_endpoint\":\"{0}/token\",\"jwks_uri\":\"http{1}/keys\"}}",
        idp.issuer(),
        idp.issuer().strip_prefix("https").unwrap()
    );
    let failed = (503, "identity.directory_unavailable");
    for instead in [
        Instead::Body(published.clone()),
        Instead::Body(published.replace("\"issuer\":\"https", "\"issuer\":\"http")),
        Instead::Body(" ".repeat(1024 * 1024 + 1)),
        Instead::Status(500),
        Instead::Silence,
    ] {
        idp.answer(DISCOVERY, Some(instead));
        assert_eq!(web.get("/auth/oidc/start").await.refusal(), failed);
    }
    // A failure is not kept.
    idp.answer(DISCOVERY, None);
    for path in ["/token", "/keys"] {
        for instead in [
            Instead::Body(format!("{{\"a\":\"{}\"}}", "x".repeat(1024 * 1024))),
            Instead::Body("no JSON".to_owned()),
            Instead::Status(403),
            Instead::Status(500),
            Instead::Silence,
        ] {
            idp.answer(path, Some(instead));
            assert_eq!(web.sign_in(&idp, ana()).await.refusal(), failed);
        }
        idp.answer(path, None);
    }
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    // Kept until the server restarts.
    assert_eq!(idp.asked(DISCOVERY), 6);
    studio.stop().await;
}

/// The key set: at most one request a minute, a new key within a minute, and
/// the last keys for a day while the provider gives none.
#[tokio::test]
async fn the_keys_of_the_provider_change() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let mut web = Web::new(&studio);
    let after = |seconds| studio.time.advance(Duration::from_secs(seconds));
    for _ in 0..3 {
        assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    }
    assert_eq!(idp.asked("/keys"), 1);
    idp.new_key("key-2");
    let answer = web.sign_in(&idp, ana()).await;
    assert_eq!(answer.refusal(), (401, "auth.invalid_credentials"));
    assert_eq!(idp.asked("/keys"), 1);
    after(61);
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    assert_eq!(idp.asked("/keys"), 2);

    idp.answer("/keys", Some(Instead::Status(500)));
    after(61);
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    assert_eq!(idp.asked("/keys"), 3);
    after(24 * 3600 - 61);
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    after(1);
    let answer = web.sign_in(&idp, ana()).await;
    assert_eq!(answer.refusal(), (503, "identity.directory_unavailable"));
    after(60);
    idp.answer("/keys", None);
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    studio.stop().await;
}

#[tokio::test]
async fn at_auth_02_5_a_person_outside_the_groups_is_refused() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "allow_groups = [\"studio-users\"]").await;
    let mut web = Web::new(&studio);
    for person in [in_groups("s-1", &["other"]), json!({ "sub": "s-2" })] {
        let answer = web.sign_in(&idp, person).await;
        assert_eq!(answer.refusal(), (403, "auth.not_permitted"));
        studio.nobody(&web, "denied", "auth.not_permitted").await;
        assert!(!web.has_flow());
    }
    let good = in_groups("s-3", &["studio-users"]);
    assert_eq!(web.sign_in(&idp, good).await.status, 303);
    // A known person whose user is disabled is named in the event.
    let who = web.person().await.id;
    studio
        .app
        .auth
        .disable_user(who, By::command())
        .await
        .unwrap();
    let good = in_groups("s-3", &["studio-users"]);
    let answer = web.sign_in(&idp, good).await;
    assert_eq!(answer.refusal(), (403, "auth.not_permitted"));
    let last = studio.events(&[ATTEMPT]).await.pop().unwrap();
    assert_eq!(last.actor.id, Some(who));
    studio.stop().await;
}

/// Plain OAuth 2.0: no discovery, no keys and no nonce. The account key is
/// the token URL and the subject, which may be a number.
#[tokio::test]
async fn a_provider_without_id_tokens_is_asked_who_it_was() {
    let idp = Idp::start().await;
    let studio = Studio::with_methods(Some(&idp), |c| {
        with_oauth2(c, idp.issuer(), "subject_field = \"id\"");
    })
    .await;
    let mut web = Web::new(&studio);
    let start = web.get("/auth/oidc/start").await;
    assert!(!start.location().contains("nonce"));
    let person = json!({ "id": 4711, "email": "ana@example.com", "groups": "a, b" });
    let done = web.get(&idp.authorize(start.location(), person)).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let who = web.person().await.id;
    let logins = studio.app.store.login_identities(who).await.unwrap();
    assert_eq!(
        logins[0].account_key,
        format!("{}/token|4711", idp.issuer())
    );
    let user = studio.app.store.user(who).await.unwrap().unwrap();
    assert_eq!(user.external_groups, ["a, b"]);
    assert_eq!(idp.asked(DISCOVERY) + idp.asked("/keys"), 0);

    for person in [
        json!({ "sub": "s-1" }),
        json!({ "id": 1.5 }),
        json!({ "id": "" }),
        json!({ "id": "x".repeat(256) }),
    ] {
        let answer = web.sign_in(&idp, person).await;
        assert_eq!(answer.refusal(), (401, "auth.invalid_credentials"));
    }
    idp.answer("/userinfo", Some(Instead::Status(401)));
    let answer = web.sign_in(&idp, json!({ "id": 1 })).await;
    assert_eq!(answer.refusal(), (401, "auth.invalid_credentials"));
    idp.answer("/userinfo", Some(Instead::Status(403)));
    let answer = web.sign_in(&idp, json!({ "id": 1 })).await;
    assert_eq!(answer.refusal(), (503, "identity.directory_unavailable"));
    let no_bearer = "{\"access_token\":\"a\",\"token_type\":\"mac\"}";
    idp.answer("/token", Some(Instead::Body(no_bearer.to_owned())));
    let answer = web.sign_in(&idp, json!({ "id": 1 })).await;
    assert_eq!(answer.refusal(), (401, "auth.invalid_credentials"));
    studio.stop().await;
}

/// SIGN-03 step 6: one text is the name of one group, with the spaces and the
/// commas that it has. Cut into words it could hold the name of a group that
/// nobody gave to the person.
#[tokio::test]
async fn a_text_of_groups_is_one_group() {
    let idp = Idp::start().await;
    let studio = studio(&idp, ADMINISTRATORS).await;
    let mut web = Web::new(&studio);
    for (groups, held) in [
        ("guests of studio-admins", vec!["guests of studio-admins"]),
        ("staff,studio-admins", vec!["staff,studio-admins"]),
        ("", vec![]),
    ] {
        let person = json!({ "sub": "s-1", "groups": groups });
        assert_eq!(web.sign_in(&idp, person).await.status, 303);
        let who = web.person().await;
        let user = studio.app.store.user(who.id).await.unwrap().unwrap();
        assert_eq!(user.external_groups, held);
        let users = studio.ask(browser(&who, "GET", "/api/v1/users")).await;
        assert_eq!(users.status, 403, "{groups}");
    }
    let person = json!({ "sub": "s-1", "groups": "studio-admins" });
    web.sign_in(&idp, person).await;
    let who = web.person().await;
    let users = studio.ask(browser(&who, "GET", "/api/v1/users")).await;
    assert_eq!(users.status, 200);
    studio.stop().await;
}

/// Asks for a token with the scope `admin`, as the page of the tokens does.
async fn admin_token(web: &mut Web<'_>) -> Reply {
    let page = web.get("/tokens").await;
    let csrf = page.text.split("name=\"_csrf\" value=\"").nth(1).unwrap();
    let csrf = csrf.split('"').next().unwrap();
    let form = format!("_csrf={csrf}&label=ci&scopes=admin&expires_in=1d");
    web.post("/api/v1/tokens", &form).await
}

/// The link to the provider on a page.
fn link(page: &Reply) -> String {
    let link = page.text.split("href=\"/auth/oidc/start").nth(1).unwrap();
    let link = link.split('"').next().unwrap().replace("&amp;", "&");
    format!("/auth/oidc/start{link}")
}

const AGAIN: &str = "/auth/sign-in?again=1";

/// SIGN-08: the provider may answer from a sign-in of its own that is hours
/// old, and nobody typed a password. So an ordinary sign-in is not fresh,
/// whatever time the provider gives with it.
#[tokio::test]
async fn an_ordinary_sign_in_through_a_provider_is_not_fresh() {
    for oauth2 in [false, true] {
        let idp = Idp::start().await;
        let with = if oauth2 { with_oauth2 } else { with_provider };
        let studio =
            Studio::with_methods(Some(&idp), |c| with(c, idp.issuer(), ADMINISTRATORS)).await;
        let mut web = Web::new(&studio);
        for said in [None, Some(studio.time.now().seconds())] {
            let mut person = in_groups("s-1", &["studio-admins"]);
            if let Some(said) = said {
                person["auth_time"] = json!(said);
            }
            let start = web.get("/auth/oidc/start").await;
            for word in ["prompt", "max_age"] {
                assert!(!start.location().contains(word), "{word}");
            }
            let done = web.get(&idp.authorize(start.location(), person)).await;
            assert_eq!(done.status, 303, "{}", done.text);
            let who = web.person().await;
            let users = studio.ask(browser(&who, "GET", "/api/v1/users")).await;
            assert_eq!(users.status, 200);
            let refused = admin_token(&mut web).await;
            assert_eq!(refused.status, 303, "{oauth2} {said:?}: {}", refused.text);
            assert_eq!(refused.location(), AGAIN);
        }
        studio.stop().await;
    }
}

/// SIGN-08: who is sent to sign in again is asked for it by the provider, and
/// the sign-in counts from the time that the provider gives.
#[tokio::test]
async fn a_sign_in_that_the_provider_asked_for_anew_is_fresh() {
    let idp = Idp::start().await;
    let studio = studio(&idp, ADMINISTRATORS).await;
    let mut web = Web::new(&studio);
    let admin = || in_groups("s-1", &["studio-admins"]);
    web.sign_in(&idp, admin()).await;
    // How long ago the provider says it was, and how long that is fresh.
    for (age, left) in [(0, 300), (200, 100), (240, 60), (-60, 300)] {
        let page = web.get(AGAIN).await;
        let start = web.get(&link(&page)).await;
        for pair in ["&prompt=login", "&max_age=0"] {
            assert!(start.location().contains(pair), "{}", start.location());
        }
        let mut person = admin();
        person["auth_time"] = json!(studio.time.now().seconds() - age);
        let done = web.get(&idp.authorize(start.location(), person)).await;
        assert_eq!((done.status, done.location()), (303, "/"), "{}", done.text);
        studio.time.advance(Duration::from_secs(left));
        let made = admin_token(&mut web).await;
        assert_eq!(made.status, 200, "{age}: {}", made.text);
        assert!(made.text.contains("oss_"));
        studio.time.advance(Duration::from_secs(1));
        assert_eq!(admin_token(&mut web).await.location(), AGAIN);
    }
    studio.stop().await;
}

/// A provider that answers without a time, or with an old one, did not ask
/// the person. They are told, stay signed in as they were, and are not
/// counted as somebody who guesses.
#[tokio::test]
async fn a_provider_that_did_not_ask_anew_is_told_of() {
    let idp = Idp::start().await;
    let studio = studio(&idp, ADMINISTRATORS).await;
    let mut web = Web::new(&studio);
    let admin = || in_groups("s-1", &["studio-admins"]);
    web.sign_in(&idp, admin()).await;
    let before = web.jar[SESSION_COOKIE].clone();
    let now = studio.time.now().seconds();
    for said in [
        Value::Null,
        json!(now - 301),
        // It would be fresh for too short a time to do anything with it.
        json!(now - 300),
        json!(now - 241),
        json!(now as f64 - 240.5),
        json!(now + 61),
        json!(now.to_string()),
        json!(0),
        json!(i64::MIN),
        json!(u64::MAX),
        json!(true),
    ] {
        let mut person = admin();
        person["auth_time"] = said.clone();
        let page = web.get(AGAIN).await;
        let start = web.get(&link(&page)).await;
        let answer = web.get(&idp.authorize(start.location(), person)).await;
        assert_eq!(answer.refusal(), (401, "auth.reauth_required"), "{said}");
        assert!(answer.text.contains("did not confirm"), "{}", answer.text);
        // The way from here is again the one that asks the provider.
        assert!(link(&answer).contains("again=1"));
        let (outcome, reason, _) = studio.last_attempt().await;
        assert_eq!((&*outcome, &*reason), ("denied", "auth.reauth_required"));
        assert!(!web.has_flow());
        assert_eq!(web.jar[SESSION_COOKIE], before);
        assert_eq!(admin_token(&mut web).await.location(), AGAIN);
    }
    // No claim at all, as most providers that do not know the question.
    let page = web.get(AGAIN).await;
    let start = web.get(&link(&page)).await;
    let answer = web.get(&idp.authorize(start.location(), admin())).await;
    assert_eq!(answer.refusal(), (401, "auth.reauth_required"));
    // The password of the Studio is the other way, on the same page.
    assert!(answer.text.contains("name=\"password\""));
    studio.stop().await;
}

/// A number of JSON may have a fraction, as `exp` and `nbf` may. A part of a
/// second counts as gone.
#[tokio::test]
async fn a_time_with_a_fraction_is_a_time() {
    let idp = Idp::start().await;
    let studio = studio(&idp, ADMINISTRATORS).await;
    let mut web = Web::new(&studio);
    let admin = || in_groups("s-1", &["studio-admins"]);
    web.sign_in(&idp, admin()).await;
    for (age, left) in [(0.0, 300), (1.5, 298), (-60.0, 300)] {
        let page = web.get(AGAIN).await;
        let start = web.get(&link(&page)).await;
        let mut person = admin();
        person["auth_time"] = json!(studio.time.now().seconds() as f64 - age);
        assert!(person["auth_time"].is_f64());
        let done = web.get(&idp.authorize(start.location(), person)).await;
        assert_eq!((done.status, done.location()), (303, "/"), "{}", done.text);
        studio.time.advance(Duration::from_secs(left));
        assert_eq!(admin_token(&mut web).await.status, 200, "{age}");
        studio.time.advance(Duration::from_secs(1));
        assert_eq!(admin_token(&mut web).await.location(), AGAIN);
    }
    studio.stop().await;
}

/// A provider that cannot sign the person in anew may answer with an error.
/// It is the same as no time: they are told, and nobody guessed anything.
#[tokio::test]
async fn a_provider_that_refuses_to_ask_anew_is_told_of() {
    let idp = Idp::start().await;
    let studio = studio(&idp, ADMINISTRATORS).await;
    let mut web = Web::new(&studio);
    web.sign_in(&idp, in_groups("s-1", &["studio-admins"]))
        .await;
    let before = web.jar[SESSION_COOKIE].clone();
    let mut to = link(&web.get(AGAIN).await);
    // More often than an address may fail.
    for _ in 0..=studio.app.config.auth.throttle_address_failures {
        let start = web.get(&to).await;
        assert!(start.location().contains("prompt=login"));
        let state = start.location().split("&state=").nth(1).unwrap();
        let state = state.split('&').next().unwrap();
        let back = format!("/auth/oidc/callback?error=login_required&state={state}");
        let answer = web.get(&back).await;
        assert_eq!(answer.refusal(), (401, "auth.reauth_required"));
        assert!(answer.text.contains("did not confirm"), "{}", answer.text);
        let (outcome, reason, _) = studio.last_attempt().await;
        assert_eq!((&*outcome, &*reason), ("denied", "auth.reauth_required"));
        assert!(!web.has_flow());
        assert_eq!(web.jar[SESSION_COOKIE], before);
        to = link(&answer);
        assert!(to.contains("again=1"), "{to}");
    }
    // It costs a sender nothing, so it does not fill the audit log either.
    let events = studio.events(&[ATTEMPT]).await.into_iter();
    let events = events.filter(|e| e.reason.as_deref() == Some("auth.reauth_required"));
    assert_eq!(events.count(), 10);
    // Somebody else there signs in as always.
    let mut other = Web::new(&studio);
    assert_eq!(other.sign_in(&idp, ana()).await.status, 303);
    studio.stop().await;
}

/// Whatever fails on the way back, the link asks the provider for the same as
/// before: a sign-in that is not fresh would be of no use.
#[tokio::test]
async fn the_way_to_sign_in_again_stays_when_it_fails() {
    let idp = Idp::start().await;
    let studio = Studio::with_methods(Some(&idp), |c| {
        with_provider(c, idp.issuer(), "");
        c.auth.throttle_address_failures = 2;
    })
    .await;
    let mut web = Web::new(&studio);
    for again in [false, true] {
        let start = if again { "?again=1" } else { "" };
        let start = format!("/auth/oidc/start{start}");
        let mut seen = Vec::new();
        for what in ["down", "code", "state", "delay"] {
            let to = web.get(&start).await;
            let mut back = idp.authorize(to.location(), ana());
            match what {
                "down" => idp.answer("/token", Some(Instead::Status(503))),
                "code" => back = back.replace("code=", "code=x"),
                "state" => back.push('x'),
                _ => {}
            }
            let answer = web.get(&back).await;
            idp.answer("/token", None);
            assert_eq!(link(&answer).contains("again=1"), again, "{what}");
            seen.push(answer.refusal().1.to_owned());
        }
        let expected = [
            "identity.directory_unavailable",
            "auth.invalid_credentials",
            "auth.flow_invalid",
            "auth.rate_limited",
        ];
        assert_eq!(seen, expected);
        studio.time.advance(Duration::from_secs(600));
    }
    studio.stop().await;
}

/// A wrong password beside the link does not change what the link asks for.
#[tokio::test]
async fn the_way_to_sign_in_again_stays_after_a_wrong_password() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    for asked in ["/auth/sign-in", AGAIN] {
        let again = asked == AGAIN;
        let mut web = Web::new(&studio);
        let mut page = web.get(asked).await;
        // The second wrong one is sent from the page that the first one gave.
        for _ in 0..2 {
            let form = page.text.split("<form").nth(1).unwrap();
            let mut sent = String::from("name=ana&password=wrong");
            for hidden in form.split("type=\"hidden\" name=\"").skip(1) {
                let mut parts = hidden.split('"');
                let (name, value) = (parts.next().unwrap(), parts.nth(1).unwrap());
                sent += &format!("&{name}={value}");
            }
            page = web.post("/auth/sign-in", &sent).await;
            assert_eq!(page.refusal(), (401, "auth.invalid_credentials"));
            assert_eq!(link(&page).contains("again=1"), again, "{sent}");
            assert_eq!(page.text.contains("last five minutes"), again);
        }
    }
    studio.stop().await;
}

/// The mode `oauth2` has nothing that could say when the person signed in, so
/// nobody is sent there for it.
#[tokio::test]
async fn a_provider_without_id_tokens_cannot_sign_in_again() {
    for alone in [false, true] {
        let idp = Idp::start().await;
        let studio = Studio::with_methods(Some(&idp), |c| {
            with_oauth2(c, idp.issuer(), ADMINISTRATORS);
            if alone {
                c.auth.methods.retain(|m| *m == SignInMethod::Oidc);
            }
        })
        .await;
        let mut web = Web::new(&studio);
        web.sign_in(&idp, in_groups("s-1", &["studio-admins"]))
            .await;
        let page = web.get(AGAIN).await;
        assert_eq!(page.status, 200);
        assert!(page.text.contains("cannot confirm"), "{}", page.text);
        assert!(!page.text.contains("/auth/oidc/start"));
        // Only who has another way here is told to take it.
        assert_ne!(page.text.contains("Sign in again, then"), alone);
        assert_ne!(page.text.contains("name=\"password\""), alone);
        let answer = web.get("/auth/oidc/start?again=1").await;
        assert_eq!(answer.refusal(), (401, "auth.reauth_required"));
        // The provider was not asked, and would never say it.
        assert!(answer.text.contains("cannot confirm"), "{}", answer.text);
        assert!(!answer.text.contains("once more"));
        assert!(!web.has_flow() && web.has_session());
        studio.stop().await;
    }
}

/// The way for the administrators of a provider that says no time: the same
/// user gets a password of the Studio, by the commands of the server host.
#[tokio::test]
async fn an_administrator_has_a_password_beside_the_provider() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let mut web = Web::new(&studio);
    web.sign_in(&idp, ana()).await;
    let who = web.person().await.id;
    let auth = &studio.app.auth;
    let role = auth.set_administrator(who, true, By::command()).await;
    role.unwrap();
    let local = SignInMethod::Local;
    let linked = auth.link_identity(who, local, "ana".to_owned(), By::command());
    linked.await.unwrap();
    let (first, _) = auth.reset_password(who, By::command()).await.unwrap();

    web.sign_in(&idp, ana()).await;
    assert_eq!(admin_token(&mut web).await.location(), AGAIN);
    let form = format!("method=local&name=ana&password={}", first.expose());
    let page = web.post("/auth/sign-in", &form).await;
    assert!(page.text.contains("Choose a password"), "{}", page.text);
    let form = "method=local&new_password=a+good+password&again=a+good+password";
    assert_eq!(web.post("/auth/sign-in", form).await.status, 303);
    assert_eq!(web.person().await.id, who);
    let made = admin_token(&mut web).await;
    assert_eq!(made.status, 200, "{}", made.text);
    // It goes on with the password: the provider alone is still not enough.
    web.jar.clear();
    web.sign_in(&idp, ana()).await;
    assert_eq!(web.person().await.id, who);
    assert_eq!(admin_token(&mut web).await.location(), AGAIN);
    studio.stop().await;
}

/// SIGN-11: a callback that fails counts for its address alone, and an
/// address has a hundred sign-ins on their way at most.
#[tokio::test]
async fn an_address_that_fails_or_floods_has_to_wait() {
    let idp = Idp::start().await;
    let studio = Studio::with_methods(Some(&idp), |c| {
        with_provider(c, idp.issuer(), "");
        c.auth.throttle_address_failures = 3;
    })
    .await;
    let mut web = Web::new(&studio);
    for _ in 0..3 {
        let answer = web.get("/auth/oidc/callback").await;
        assert_eq!(answer.refusal(), (400, "auth.flow_invalid"));
    }
    // Nothing is looked at during the delay, so the flow is still good.
    let back = web.go_to_provider(&idp, ana()).await;
    let answer = web.get(&back).await;
    assert_eq!(answer.refusal(), (429, "auth.rate_limited"));
    let wait: u64 = answer.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(web.has_flow());
    assert_eq!(idp.asked("/token"), 0);
    studio.time.advance(Duration::from_secs(wait));
    assert_eq!(web.get(&back).await.status, 303);

    let mut flood = Web::new(&studio);
    flood.address = "192.0.2.77";
    let before = studio.events(&[]).await.len();
    for _ in 0..100 {
        assert_eq!(flood.get("/auth/oidc/start").await.status, 303);
    }
    flood.jar.clear();
    let answer = flood.get("/auth/oidc/start").await;
    assert_eq!(answer.refusal(), (429, "auth.rate_limited"));
    assert_eq!(answer.headers["retry-after"], "600");
    assert!(!flood.has_flow());
    assert_eq!(studio.events(&[]).await.len(), before);
    assert_eq!(web.get("/auth/oidc/start").await.status, 303);
    studio.time.advance(Duration::from_secs(600));
    assert_eq!(flood.get("/auth/oidc/start").await.status, 303);
    studio.stop().await;
}

/// An answer that is JSON and holds no key says nothing of the good keys, so
/// it is a failed request like any other, and the last keys still count.
#[tokio::test]
async fn an_answer_without_keys_does_not_replace_the_keys() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let mut web = Web::new(&studio);
    let person = || json!({ "sub": "s-1" });
    assert_eq!(web.sign_in(&idp, person()).await.status, 303);
    let mut answers = Vec::new();
    for body in ["{\"error\":\"maintenance\"}", "{\"keys\":[]}"] {
        idp.answer("/keys", Some(Instead::Body(body.to_owned())));
        studio.time.advance(Duration::from_secs(61));
        answers.push(web.sign_in(&idp, person()).await.status);
    }
    studio.stop().await;
    assert_eq!(answers, [303, 303]);
}

/// A callback whose exchange takes longer than that of a later one finds
/// keys which came after its own time. They are not too old.
#[tokio::test]
async fn a_slow_callback_may_use_keys_that_are_newer_than_it() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let (mut slow, mut quick) = (Web::new(&studio), Web::new(&studio));
    let first = quick.sign_in(&idp, json!({ "sub": "s-1" })).await;
    assert_eq!(first.status, 303);
    studio.time.advance(Duration::from_secs(61));

    let back = slow.go_to_provider(&idp, json!({ "sub": "s-2" })).await;
    idp.answer("/token", Some(Instead::Late(Duration::from_secs(3))));
    let asked = idp.asked("/token");
    let between = async {
        // The slow one is at the provider before the clock goes on.
        while idp.asked("/token") == asked {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        idp.answer("/token", None);
        studio.time.advance(Duration::from_secs(1));
        let status = quick.sign_in(&idp, json!({ "sub": "s-1" })).await.status;
        idp.answer("/keys", Some(Instead::Status(500)));
        status
    };
    let (late, status) = tokio::join!(slow.get(&back), between);
    assert_eq!(status, 303);
    let keys = idp.asked("/keys");
    let refusal = late.refusal();
    studio.stop().await;
    assert_eq!((refusal, keys), ((303, "none"), 2));
}

/// Who waits for the first keys takes the failure of the request that is
/// under way, as at the discovery, and does not begin one more each.
#[tokio::test]
async fn callbacks_do_not_queue_for_keys_that_do_not_come() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "http_timeout = \"1s\"").await;
    idp.answer("/keys", Some(Instead::Silence));
    let mut webs: Vec<Web<'_>> = (0..5).map(|_| Web::new(&studio)).collect();
    let mut backs = Vec::new();
    for web in &mut webs {
        backs.push(web.go_to_provider(&idp, json!({ "sub": "s-1" })).await);
    }
    let began = Instant::now();
    let all = webs.iter_mut().zip(&backs).map(|(web, back)| web.get(back));
    let answers = futures_util::future::join_all(all).await;
    let took = began.elapsed();
    studio.stop().await;
    assert!(answers.iter().all(|a| a.status == 503));
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// A browser that goes away does not end the attempt without its event, as
/// with an account of the host.
#[tokio::test]
async fn a_callback_that_is_left_still_has_its_event() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "http_timeout = \"1s\"").await;
    let mut web = Web::new(&studio);
    let back = web.go_to_provider(&idp, json!({ "sub": "s-1" })).await;
    idp.answer("/token", Some(Instead::Silence));
    let left = tokio::time::timeout(Duration::from_millis(400), web.get(&back));
    assert!(left.await.is_err());
    assert_eq!(idp.asked("/token"), 1);
    for _ in 0..500 {
        if studio.events(&[ATTEMPT]).await.len() == 1 {
            let expected = ("failed", "identity.directory_unavailable");
            studio.nobody(&web, expected.0, expected.1).await;
            return studio.stop().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the attempt has no event");
}

/// What the provider holds against the Studio, or did not publish, says
/// nothing of the person, and locks nobody out.
#[tokio::test]
async fn a_fault_that_is_not_the_persons_is_not_counted() {
    let idp = Idp::start().await;
    let studio = Studio::with_methods(Some(&idp), |c| {
        with_provider(c, idp.issuer(), "");
        c.auth.throttle_address_failures = 3;
    })
    .await;
    let mut web = Web::new(&studio);
    let refused = (401, "auth.invalid_credentials");
    let body = |error: &str| json!({ "error": error }).to_string();
    for (status, error) in [
        (401, "invalid_client"),
        (400, "invalid_client"),
        (400, "unauthorized_client"),
        (400, "unsupported_grant_type"),
    ] {
        idp.answer("/token", Some(Instead::Refusal(status, body(error))));
        assert_eq!(web.sign_in(&idp, ana()).await.refusal(), refused, "{error}");
    }
    idp.answer("/token", None);
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    idp.new_key("key-2");
    for _ in 0..4 {
        assert_eq!(web.sign_in(&idp, ana()).await.refusal(), refused);
    }
    // A code that it does not know can be one that somebody made up.
    idp.answer("/token", Some(Instead::Refusal(400, body("invalid_grant"))));
    for _ in 0..3 {
        assert_eq!(web.sign_in(&idp, ana()).await.refusal(), refused);
    }
    let answer = web.sign_in(&idp, ana()).await;
    assert_eq!(answer.refusal(), (429, "auth.rate_limited"));
    studio.stop().await;
}

/// AT-AUTH-07-11, the part of the provider: the address is kept beside the
/// flow and never told to the provider.
#[tokio::test]
async fn at_auth_07_11_the_open_page_is_kept_through_the_provider() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "").await;
    let mut web = Web::new(&studio);
    let wanted = "/open?host=abcdefghijklmnop-p8080&path=%2Fdocs%3Fx%3D1";
    let first = web.get(wanted).await;
    assert_eq!(first.status, 303, "{}", first.text);
    assert!(first.location().starts_with("/auth/sign-in?next="));
    let page = web.get(first.location()).await;
    // Both ways are on the page, and each has the address.
    assert!(page.text.contains("name=\"password\""));
    let link = page.text.split("href=\"/auth/oidc/start").nth(1).unwrap();
    let link = format!("/auth/oidc/start{}", link.split('"').next().unwrap());
    let start = web.get(&link).await;
    for part in ["next", "8080", "docs", "%2Fopen", "abcdef"] {
        assert!(!start.location().contains(part), "{part}");
    }
    let done = web.get(&idp.authorize(start.location(), ana())).await;
    assert_eq!((done.status, done.location()), (303, wanted));
    for bad in ["https%3A%2F%2Fevil.example%2F", "%2Fadmin%2Fusers"] {
        let start = web.get(&format!("/auth/oidc/start?next={bad}")).await;
        let done = web.get(&idp.authorize(start.location(), ana())).await;
        assert_eq!((done.status, done.location()), (303, "/"));
    }
    studio.stop().await;
}

/// A method that is not listed has no way in, and its page does not offer it.
#[tokio::test]
async fn a_method_that_is_off_is_refused() {
    let studio = Studio::with_methods(None, |c| c.server.trusted_proxies = local()).await;
    let mut web = Web::new(&studio);
    for path in ["/auth/oidc/start", "/auth/oidc/callback?code=a&state=b"] {
        assert_eq!(web.get(path).await.refusal(), (400, "request.invalid"));
    }
    // No configuration can list `saml`, and its addresses say so (SIGN-05).
    let start = web.get("/auth/saml/start").await;
    assert_eq!(start.refusal(), (400, "request.invalid"));
    assert!(start.text.contains("not switched on"), "{}", start.text);
    let answer = web
        .post("/auth/saml/acs", "SAMLResponse=PHg%2BPC94Pg")
        .await;
    assert_eq!(answer.refusal(), (400, "request.invalid"));
    let page = web.get("/auth/sign-in").await.text;
    assert!(page.contains("name=\"password\"") && !page.contains("oidc"));
    studio.stop().await;

    let idp = Idp::start().await;
    let studio = Studio::with_methods(Some(&idp), |c| {
        with_provider(c, idp.issuer(), "");
        c.auth.methods.retain(|m| *m == SignInMethod::Oidc);
    })
    .await;
    let mut web = Web::new(&studio);
    let page = web.get("/auth/sign-in").await.text;
    assert!(!page.contains("name=\"password\"") && page.contains("/auth/oidc/start"));
    let form = "method=local&name=ana&password=a+good+password";
    for form in [form, "method=oidc"] {
        let answer = web.post("/auth/sign-in", form).await;
        assert_eq!(answer.refusal(), (400, "request.invalid"));
    }
    studio.stop().await;
}

fn local() -> Vec<std::net::IpAddr> {
    vec![[127, 0, 0, 1].into()]
}

/// AT-ACCS-01-1 and AT-ACCS-01-2: the role of a group is that of the sign-in,
/// and the provider is asked at a sign-in only.
#[tokio::test]
async fn at_accs_01_2_the_role_of_a_group_lasts_as_long_as_the_sign_in() {
    let idp = Idp::start().await;
    let studio = studio(&idp, ADMINISTRATORS).await;
    let mut web = Web::new(&studio);
    let users = "/api/v1/users";
    web.sign_in(&idp, in_groups("s-1", &["studio-admins", "staff"]))
        .await;
    let first = web.person().await;
    let event = studio.events(&[ATTEMPT]).await.pop().unwrap();
    assert_eq!(event.detail["roles"], json!(["administrator", "user"]));
    assert_eq!(studio.ask(browser(&first, "GET", users)).await.status, 200);
    let user = studio.app.store.user(first.id).await.unwrap().unwrap();
    assert!(!user.administrator);
    assert_eq!(user.external_groups, ["staff", "studio-admins"]);
    assert_eq!(user.groups_at, Some(event.created_at));
    assert!(studio.events(&["role.assigned"]).await.is_empty());

    let asked = idp.requests();
    studio.time.advance(Duration::from_secs(2 * 3600));
    assert_eq!(studio.ask(browser(&first, "GET", users)).await.status, 200);
    assert_eq!(idp.requests(), asked);
    web.jar.clear();
    web.sign_in(&idp, in_groups("s-1", &["staff"])).await;
    let second = web.person().await;
    assert_eq!(second.id, first.id);
    let event = studio.events(&[ATTEMPT]).await.pop().unwrap();
    assert_eq!(event.detail["roles"], json!(["user"]));
    let answer = studio.ask(browser(&second, "GET", users)).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "access.denied")
    );
    assert!(studio.events(&["role.assigned"]).await.is_empty());

    assert_eq!(studio.ask(browser(&first, "GET", users)).await.status, 200);
    let ended = studio.app.auth.end_sign_ins(first.id, By::command()).await;
    assert_eq!(ended.unwrap(), 2);
    let answer = studio.ask(browser(&first, "GET", users)).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (401, "auth.session_expired")
    );
    studio.stop().await;
}

#[tokio::test]
async fn at_accs_01_4_groups_are_compared_exactly() {
    let idp = Idp::start().await;
    let studio = studio(&idp, ADMINISTRATORS).await;
    for (sub, group) in [("bea", "Studio-Admins"), ("cal", "studio-admins ")] {
        let mut web = Web::new(&studio);
        assert_eq!(
            web.sign_in(&idp, in_groups(sub, &[group])).await.status,
            303
        );
        let event = studio.events(&[ATTEMPT]).await.pop().unwrap();
        assert_eq!(event.detail["roles"], json!(["user"]));
        let who = web.person().await;
        let user = studio.app.store.user(who.id).await.unwrap().unwrap();
        assert_eq!(user.external_groups, [group]);
        let answer = studio.ask(browser(&who, "GET", "/api/v1/users")).await;
        assert_eq!(answer.code(), "access.denied");
    }
    studio.stop().await;
}

/// AT-IDEN-04-5, and that an administrator can link the refused account.
#[tokio::test]
async fn at_iden_04_5_an_unknown_subject_is_refused_under_preregistered() {
    let idp = Idp::start().await;
    let studio = studio(&idp, "provision = \"preregistered\"").await;
    let known = studio.person("ana", false).await;
    let before = studio.app.store.login_identities(known.id).await.unwrap();
    let mut web = Web::new(&studio);
    let answer = web.sign_in(&idp, ana()).await;
    assert_eq!(answer.refusal(), (403, "identity.unmapped"));
    assert!(!web.has_session());
    let event = studio.events(&[ATTEMPT]).await.pop().unwrap();
    let key = format!("{}|s-1", idp.issuer());
    assert_eq!(event.detail["account_key"], key.as_str());
    assert_eq!(studio.made().await.len(), 1);
    let after = studio.app.store.login_identities(known.id).await.unwrap();
    assert!(after == before);

    let auth = &studio.app.auth;
    let oidc = SignInMethod::Oidc;
    auth.link_identity(known.id, oidc, key.clone(), By::command())
        .await
        .unwrap();
    assert_eq!(web.sign_in(&idp, ana()).await.status, 303);
    assert_eq!(web.person().await.id, known.id);

    // AT-ACCS-03-6: it is nobody else's now, neither by a link nor by a new
    // user, and a text of another form is no account key.
    let other = studio.person("bo", false).await;
    let taken = auth
        .link_identity(other.id, oidc, key.clone(), By::command())
        .await;
    assert_eq!(taken.err().unwrap().code.as_str(), "user.identity_taken");
    let denied = studio.events(&["user.linked"]).await.pop().unwrap();
    assert_eq!(denied.outcome, Outcome::Denied);
    assert_eq!(denied.reason.as_deref(), Some("user.identity_taken"));
    for (account_key, code) in [
        (key.as_str(), "user.identity_taken"),
        ("s-1", "request.invalid"),
    ] {
        let new = NewUser {
            method: oidc,
            account_key: account_key.to_owned(),
            ..NewUser::local("cy")
        };
        let refused = auth.create_user(new, By::command()).await;
        assert_eq!(refused.unwrap_err().code.as_str(), code);
        let denied = studio.made().await.pop().unwrap();
        assert_eq!(denied.reason.as_deref(), Some(code));
        assert_eq!(denied.detail["via"], "command");
    }
    let new = NewUser {
        method: oidc,
        account_key: format!("{}|s-9", idp.issuer()),
        ..NewUser::local("cy")
    };
    let made = auth.create_user(new, By::command()).await.unwrap();
    assert!(made.one_time.is_none());
    web.jar.clear();
    web.sign_in(&idp, json!({ "sub": "s-9" })).await;
    assert_eq!(web.person().await.id, made.user.id);
    studio.stop().await;
}

/// Asks for a session as this person: the status and the code.
async fn launch(studio: &Studio, web: &Web<'_>) -> (u16, String) {
    launch_of(studio, &web.person().await).await
}

async fn launch_of(studio: &Studio, who: &Person) -> (u16, String) {
    let body = json!({
        "session_type": "terminal",
        "environment": { "kind": "preset", "name": "team" },
        "resource_profile": "small",
    });
    let ask = browser(who, "POST", "/api/v1/sessions").with(body);
    let answer = studio.ask(ask).await;
    let code = match answer.status {
        202 => String::new(),
        _ => answer.code(),
    };
    (answer.status, code)
}

/// AT-IDEN-04-2, 04-3 and 04-4: the name comes from the claim that the
/// operator names, as it is, or from nowhere.
#[tokio::test]
async fn at_iden_04_the_claim_gives_the_name_as_it_is() {
    let idp = Idp::start().await;
    let more = "posix_name_from = \"attribute\"\nposix_name_claim = \"unix_name\"";
    let studio = studio(&idp, more).await;
    for (n, name) in ["a", "ana", "example", "good"].into_iter().enumerate() {
        studio.account(name, Some(30_000 + u32::try_from(n).unwrap()));
    }
    let mut web = Web::new(&studio);
    for claim in [
        json!("a@b.example"),
        Value::Null,
        json!(""),
        json!("Example"),
        json!(["good"]),
        json!("good\n"),
    ] {
        let mut person = ana();
        person["unix_name"] = claim.clone();
        assert_eq!(web.sign_in(&idp, person).await.status, 303);
        let refused = (403, "identity.no_account".to_owned());
        assert_eq!(launch(&studio, &web).await, refused, "{claim}");
        assert!(studio.events(&["identity.pinned"]).await.is_empty());
    }
    let mut person = ana();
    person["unix_name"] = json!("good");
    web.sign_in(&idp, person).await;
    assert_eq!(launch(&studio, &web).await.0, 202);
    let pinned = studio.events(&["identity.pinned"]).await;
    assert_eq!(pinned[0].detail["name"], "good");
    // The next sign-in without the claim takes the old value away.
    web.sign_in(&idp, ana()).await;
    assert_eq!(launch(&studio, &web).await.1, "identity.no_account");
    studio.stop().await;
}

/// AT-IDEN-03-1, 03-2 and 08-5: a mapping entry gives the account, nothing
/// else does by default, and two names of one user refuse the start.
#[tokio::test]
async fn at_iden_03_a_mapping_gives_the_account() {
    let idp = Idp::start().await;
    let entry = format!(
        "[[identity.mapping]]\nmethod = \"oidc\"\nsubject = \"{}|s-1\"\naccount = \"analyst1\"",
        idp.issuer()
    );
    let studio = Studio::with_methods(Some(&idp), |c: &mut Config| {
        with_provider(c, idp.issuer(), &entry);
        c.auth.login_name_is_account = true;
    })
    .await;
    studio.account("analyst1", Some(1500));
    studio.account("ana", Some(1501));
    let mut web = Web::new(&studio);
    let mut other = ana();
    other["sub"] = json!("s-2");
    web.sign_in(&idp, other).await;
    let refused = (403, "identity.no_account".to_owned());
    assert_eq!(launch(&studio, &web).await, refused);
    let last = studio.events(&["session.launched"]).await.pop().unwrap();
    assert_eq!(last.outcome, Outcome::Denied);
    assert_eq!(last.reason.as_deref(), Some("identity.no_account"));

    web.sign_in(&idp, ana()).await;
    let mapped = web.person().await.id;
    let name = studio.app.store.user(mapped).await.unwrap().unwrap().name;
    assert_eq!(launch(&studio, &web).await.0, 202);
    let pinned = studio.events(&["identity.pinned"]).await;
    assert_eq!(pinned.len(), 1);
    assert_eq!(pinned[0].detail["uid"], 1500);
    assert_eq!(pinned[0].detail["name"], "analyst1");
    let after = studio.app.store.user(mapped).await.unwrap().unwrap().name;
    assert_eq!(after, name);

    // AT-IDEN-03-6 with `local` in the place of `header`, which allows no
    // method beside it: equal names are one, and different names are none.
    let auth = &studio.app.auth;
    let local = SignInMethod::Local;
    let same = auth.link_identity(mapped, local, "analyst1".into(), By::command());
    let same = same.await.unwrap();
    assert_eq!(launch(&studio, &web).await.0, 202);
    auth.unlink_identity(mapped, same.id, By::command())
        .await
        .unwrap();
    auth.link_identity(mapped, local, "ana".into(), By::command())
        .await
        .unwrap();
    let conflict = (403, "identity.mapping_conflict".to_owned());
    assert_eq!(launch(&studio, &web).await, conflict);
    let accounts = &studio.app.accounts;
    let refused = accounts.resolve(mapped, "host", RequestId::new()).await;
    assert_eq!(refused.unwrap_err().code.as_str(), conflict.1);
    studio.stop().await;
}

/// AT-IDEN-08-7: two names, or none, are told before a pin that differs.
#[tokio::test]
async fn at_iden_08_7_the_first_refusal_of_the_order_is_the_answer() {
    let idp = Idp::start().await;
    let entry = |subject: &str, account: &str| {
        format!(
            "[[identity.mapping]]\nmethod = \"oidc\"\nsubject = \"{}|{subject}\"\n\
             account = \"{account}\"\n",
            idp.issuer()
        )
    };
    let entries = entry("s-1", "analyst1") + &entry("s-2", "ghost");
    let studio = Studio::with_methods(Some(&idp), |c: &mut Config| {
        with_provider(c, idp.issuer(), &entries);
        c.auth.login_name_is_account = true;
    })
    .await;
    let first = studio.person("ana", false).await;
    for (name, uid) in [("ana", 1001), ("analyst1", 1500), ("ghost", 1003)] {
        studio.account(name, Some(uid));
    }
    assert_eq!(launch_of(&studio, &first).await.0, 202);
    let mut second = Web::new(&studio);
    second.sign_in(&idp, json!({ "sub": "s-2" })).await;
    assert_eq!(launch(&studio, &second).await.0, 202);

    studio.account("ana", Some(1002));
    let changed = (403, "identity.changed".to_owned());
    assert_eq!(launch_of(&studio, &first).await, changed);
    let key = format!("{}|s-1", idp.issuer());
    let auth = &studio.app.auth;
    auth.link_identity(first.id, SignInMethod::Oidc, key, By::command())
        .await
        .unwrap();
    studio.account("ghost", None);
    let conflict = (403, "identity.mapping_conflict".to_owned());
    assert_eq!(launch_of(&studio, &first).await, conflict);
    let gone = (403, "identity.no_account".to_owned());
    assert_eq!(launch(&studio, &second).await, gone);
    let pins = studio.events(&["identity.pinned"]).await;
    let uids: Vec<_> = pins.iter().map(|e| e.detail["uid"].clone()).collect();
    assert_eq!(uids, [1001, 1003]);
    studio.stop().await;
}
