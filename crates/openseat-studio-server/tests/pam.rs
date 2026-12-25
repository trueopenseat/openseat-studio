//! The sign-in with an account of the host (SIGN-04), against a broker of our
//! own: AT-AUTH-03, the part of the server. The real broker with a real PAM is
//! tested on a host of its own, in `tests/e2e`.

mod common;

use common::broker::Broker;
use common::idp::with_auth;
use common::visitor::Web;
use common::{BROKER_TIMEOUT, Studio};
use openseat_studio_auth::{By, NewUser};
use openseat_studio_types::audit::{AuditEvent, Outcome};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::names::SESSION_COOKIE;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const ATTEMPT: &str = "sign_in_session.created";

async fn studio(auth: &str) -> (Studio, Broker) {
    let studio = Studio::start(|c| with_auth(c, auth)).await;
    let broker = Broker::start(&studio);
    (studio, broker)
}

fn form(name: &str, password: &str) -> String {
    format!("method=pam&name={name}&password={password}")
}

impl Studio {
    async fn last(&self) -> AuditEvent {
        self.events(&[ATTEMPT]).await.pop().unwrap()
    }

    /// Posts a form that is refused, and sees the event, that nobody came in
    /// and that no user was made.
    async fn refused(&self, sent: &str, status: u16, code: &str) {
        let users = self.events(&["user.created"]).await.len();
        let mut web = Web::new(self);
        let answer = web.post("/auth/sign-in", sent).await;
        assert_eq!(answer.refusal(), (status, code), "{sent}");
        assert!(!web.has_session());
        let event = self.last().await;
        let outcome = if status >= 500 {
            Outcome::Failed
        } else {
            Outcome::Denied
        };
        assert_eq!(
            (event.outcome, event.reason.as_deref()),
            (outcome, Some(code))
        );
        assert_eq!(self.events(&["user.created"]).await.len(), users);
    }

    async fn pam_user(&self, key: &str) -> openseat_studio_store::model::User {
        let found = self
            .app
            .store
            .user_of_identity(SignInMethod::Pam, key.into());
        found.await.unwrap().unwrap().0
    }
}

/// AT-AUTH-03-1, and AT-AUTH-03-6 for the name in another case.
#[tokio::test]
async fn at_auth_03_1_a_host_account_signs_in() {
    let (studio, broker) = studio("methods = [\"pam\"]").await;
    for typed in ["studio-test", "Studio-Test"] {
        broker.account(typed, 1500, "studio-test", &["studio-test", "data"]);
    }
    let mut web = Web::new(&studio);
    let page = web.get("/auth/sign-in").await;
    assert_eq!(page.status, 200);
    assert!(page.text.contains("name=\"method\" value=\"pam\""));
    assert!(!page.text.contains("<h2>"), "one form needs no title");

    let done = web
        .post("/auth/sign-in", &form("studio-test", "right"))
        .await;
    assert_eq!((done.status, done.location()), (303, "/"), "{}", done.text);
    let mut cookie = done.set_cookie(SESSION_COOKIE);
    cookie.remove(0);
    for part in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(cookie.iter().any(|p| p == part), "{cookie:?}");
    }
    assert!(!cookie.iter().any(|p| p.starts_with("Domain")));
    let asked = json!({ "op": "authenticate", "user": "studio-test", "password": "right",
        "client_address": "198.51.100.7" });
    assert_eq!(broker.asked(), [asked]);

    let user = studio.pam_user("1500|studio-test").await;
    assert_eq!(
        (user.name.as_str(), user.display_name),
        ("studio-test", None)
    );
    let event = studio.last().await;
    assert_eq!(
        (event.outcome, event.actor.id),
        (Outcome::Success, Some(user.id))
    );
    let made = studio.events(&["user.created"]).await;
    assert_eq!((made.len(), made[0].actor.id), (1, Some(user.id)));

    let mut again = Web::new(&studio);
    let sent = form("Studio-Test", "right") + "&next=%2Ftokens";
    assert_eq!(again.post("/auth/sign-in", &sent).await.location(), "/");
    assert_eq!(again.person().await.id, user.id);
    assert_eq!(studio.events(&["user.created"]).await.len(), 1);
    studio.stop().await;
}

/// AT-AUTH-03-2, -4, -7, -8, -9 and -13: what the broker or its absence says
/// reaches the person, with the form to try again.
#[tokio::test]
async fn at_auth_03_2_a_refusal_of_the_host_is_told() {
    let (studio, broker) = studio("methods = [\"pam\"]").await;
    for (status, code) in [
        (403, "auth.password_expired"),
        (403, "auth.not_permitted"),
        (403, "identity.account_locked"),
        (403, "identity.no_account"),
        (503, "identity.directory_unavailable"),
        (503, "auth.pam_timeout"),
        (401, "auth.invalid_credentials"),
    ] {
        broker.says("authenticate", "ada", json!({ "result": code }));
        studio.refused(&form("ada", "x"), status, code).await;
    }
    let answer = Web::new(&studio)
        .post("/auth/sign-in", &form("ada", "x"))
        .await;
    assert!(answer.text.contains("value=\"ada\"") && !answer.text.contains("value=\"x\""));

    // A defect of the broker is one of the Studio.
    for odd in [
        json!({ "result": "pamd.bad_request" }),
        json!({ "result": "ok" }),
        json!({ "result": "ok", "uid": 1, "shadow": "$6$x" }),
        json!("no JSON"),
    ] {
        broker.says("authenticate", "ada", odd);
        studio
            .refused(&form("ada", "x"), 500, "internal.unexpected")
            .await;
    }

    broker.stop().await;
    let unavailable = (503, "auth.broker_unavailable");
    studio
        .refused(&form("ada", "x"), unavailable.0, unavailable.1)
        .await;
    std::fs::remove_file(studio.dir.join("pamd.sock")).unwrap();
    studio
        .refused(&form("ada", "x"), unavailable.0, unavailable.1)
        .await;
    studio.stop().await;
}

/// AT-AUTH-03-3, the time of the server: a broker that gives no answer is
/// left, and an attempt whose browser goes away still ends with an event.
#[tokio::test]
async fn at_auth_03_3_no_answer_ends_in_time() {
    let (studio, broker) = studio("methods = [\"pam\"]").await;
    broker.says("authenticate", "slow", Value::Null);
    let began = Instant::now();
    studio
        .refused(&form("slow", "x"), 503, "auth.pam_timeout")
        .await;
    let took = began.elapsed();
    assert!(
        took >= BROKER_TIMEOUT && took < BROKER_TIMEOUT * 3,
        "{took:?}"
    );

    let mut web = Web::new(&studio);
    let sent = form("slow", "x");
    let left = tokio::time::timeout(Duration::from_millis(500), web.post("/auth/sign-in", &sent));
    assert!(left.await.is_err());
    assert_eq!(studio.events(&[ATTEMPT]).await.len(), 1);
    for _ in 0..500 {
        if studio.events(&[ATTEMPT]).await.len() == 2 {
            return studio.stop().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the attempt has no event");
}

/// Steps 1 to 3 of SIGN-04, and what counts as a failure.
#[tokio::test]
async fn only_a_wrong_password_is_counted() {
    let (studio, broker) = studio("methods = [\"pam\"]\nthrottle_free_failures = 2").await;
    let long = |n: usize| "x".repeat(n);
    for (name, password) in [(long(65), "x".into()), ("ada".into(), long(513))] {
        studio
            .refused(&form(&name, &password), 400, "request.invalid")
            .await;
    }
    assert!(broker.asked().is_empty());

    broker.says(
        "authenticate",
        "ada",
        json!({ "result": "auth.password_expired" }),
    );
    for _ in 0..4 {
        studio
            .refused(&form("ada", "x"), 403, "auth.password_expired")
            .await;
    }
    // The name counts in any case, and an empty password counts too.
    let wrong = "auth.invalid_credentials";
    broker.says("authenticate", "ADA", json!({ "result": wrong }));
    broker.asked();
    studio.refused(&form("ada", ""), 401, wrong).await;
    assert!(broker.asked().is_empty());
    studio.refused(&form("ADA", "x"), 401, wrong).await;
    broker.asked();
    let answer = Web::new(&studio)
        .post("/auth/sign-in", &form("ada", "x"))
        .await;
    assert_eq!(answer.refusal(), (429, "auth.rate_limited"));
    assert!(answer.headers.contains_key("retry-after"));
    assert!(
        broker.asked().is_empty(),
        "no password is tried during a delay"
    );

    // A success clears the count of the name.
    studio.time.advance(Duration::from_secs(400));
    broker.account("ada", 1500, "ada", &[]);
    for _ in 0..3 {
        let done = Web::new(&studio)
            .post("/auth/sign-in", &form("ada", "x"))
            .await;
        assert_eq!(done.status, 303, "{}", done.text);
    }
    studio.stop().await;
}

/// Step 12: a name with another uid, and a uid with another name, are
/// somebody else until an administrator has linked the account.
#[tokio::test]
async fn an_account_that_changed_is_not_signed_in() {
    let (studio, broker) = studio("methods = [\"pam\"]").await;
    broker.account("ana", 1500, "ana", &[]);
    broker.account("ben", 1501, "ben", &[]);
    for name in ["ana", "ben"] {
        let done = Web::new(&studio)
            .post("/auth/sign-in", &form(name, "x"))
            .await;
        assert_eq!(done.status, 303);
    }
    for (uid, name) in [(1600, "ana"), (1500, "eve"), (1500, "ben")] {
        broker.account("ana", uid, name, &[]);
        studio
            .refused(&form("ana", "x"), 403, "identity.changed")
            .await;
    }
    // Whose names only begin alike are other people.
    broker.account("an", 150, "an", &[]);
    let done = Web::new(&studio)
        .post("/auth/sign-in", &form("an", "x"))
        .await;
    assert_eq!(done.status, 303, "{}", done.text);

    let ana = studio.pam_user("1500|ana").await;
    let auth = &studio.app.auth;
    let link = |key: &str| auth.link_identity(ana.id, SignInMethod::Pam, key.into(), By::command());
    link("1600|ana").await.unwrap();
    broker.account("ana", 1600, "ana", &[]);
    studio
        .refused(&form("ana", "x"), 403, "identity.changed")
        .await;
    assert_eq!(studio.last().await.actor.id, Some(ana.id));
    let logins = studio.app.store.login_identities(ana.id).await.unwrap();
    let old = logins.iter().find(|l| l.account_key == "1500|ana").unwrap();
    auth.unlink_identity(ana.id, old.id, By::command())
        .await
        .unwrap();
    let mut web = Web::new(&studio);
    assert_eq!(
        web.post("/auth/sign-in", &form("ana", "x")).await.status,
        303
    );
    assert_eq!(web.person().await.id, ana.id);
    studio.stop().await;
}

/// Steps 13 and 14: who may come in, and as what.
#[tokio::test]
async fn the_rules_of_the_method_are_applied() {
    let (studio, broker) = studio(
        "methods = [\"local\", \"pam\"]\n[auth.pam]\nallow_groups = [\"staff\"]\n\
         provision = \"preregistered\"\n\
         [[auth.pam.group_map]]\ngroup = \"wheel\"\nrole = \"administrator\"",
    )
    .await;
    broker.account("ana", 1500, "ana", &["staff", "wheel"]);
    broker.account("ben", 1501, "ben", &["Staff"]);
    studio
        .refused(&form("ana", "x"), 403, "identity.unmapped")
        .await;
    let new = |uid: u32, name: &str| NewUser {
        name: name.into(),
        method: SignInMethod::Pam,
        account_key: format!("{uid}|{name}"),
        ..NewUser::local(name)
    };
    let auth = &studio.app.auth;
    let mut other = new(1500, "ana");
    other.name = "anna".into();
    let error = auth.create_user(other, By::command()).await.unwrap_err();
    assert_eq!(error.code.as_str(), "request.invalid");
    for (uid, name) in [(1500, "ana"), (1501, "ben"), (1502, "Eve@corp")] {
        auth.create_user(new(uid, name), By::command())
            .await
            .unwrap();
    }
    studio
        .refused(&form("ben", "x"), 403, "auth.not_permitted")
        .await;
    let mut web = Web::new(&studio);
    let done = web.post("/auth/sign-in", &form("ana", "x")).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let me = web.get("/api/v1/me").await.json();
    assert_eq!(me["name"], "ana");
    assert_eq!(me["roles"], json!(["administrator", "user"]), "{me}");
    studio.stop().await;
}

/// Both forms stand on the page, and a refusal is in the one that was sent.
/// A user of the Studio with the name of an account is not that account.
#[tokio::test]
async fn two_forms_are_told_apart() {
    let (studio, broker) = studio("methods = [\"local\", \"pam\"]").await;
    let text = Web::new(&studio).get("/auth/sign-in").await.text;
    for once in [
        "id=\"name\"",
        "id=\"name-2\"",
        "id=\"password\"",
        "id=\"password-2\"",
        " autofocus",
    ] {
        assert_eq!(text.matches(once).count(), 1, "{once}");
    }
    assert_eq!(text.matches("<h2>").count(), 2);
    let forms = |text: &str| -> Vec<bool> {
        let forms = text.split("<form ").skip(1);
        forms.map(|f| f.contains("value=\"ada\"")).collect()
    };
    broker.says(
        "authenticate",
        "ada",
        json!({ "result": "auth.password_expired" }),
    );
    let mut web = Web::new(&studio);
    let answer = web.post("/auth/sign-in", &form("ada", "x")).await;
    assert_eq!(forms(&answer.text), [true, false]);
    let answer = web
        .post("/auth/sign-in", "method=local&name=ada&password=x")
        .await;
    assert_eq!(answer.refusal(), (401, "auth.invalid_credentials"));
    assert_eq!(forms(&answer.text), [false, true]);

    studio.person("ada", false).await;
    broker.account("ada", 1500, "ada", &[]);
    studio
        .refused(&form("ada", "x"), 400, "request.invalid")
        .await;
    let answer = web.post("/auth/sign-in", &form("ada", "x")).await;
    assert!(answer.text.contains("name of your host account"));
    studio.stop().await;
}

/// The two methods count on their own: whoever knows the password of the
/// user `ada` gets no more tries at the account `ada` of the host.
#[tokio::test]
async fn a_local_success_does_not_clear_the_count_of_the_host() {
    let (studio, broker) =
        studio("methods = [\"local\", \"pam\"]\nthrottle_free_failures = 2").await;
    studio.person("ada", false).await;
    let wrong = "auth.invalid_credentials";
    broker.says("authenticate", "ada", json!({ "result": wrong }));
    for _ in 0..2 {
        studio.refused(&form("ada", "x"), 401, wrong).await;
    }
    let local = format!("method=local&name=ada&password={}", "a+good+password");
    let done = Web::new(&studio).post("/auth/sign-in", &local).await;
    assert_eq!(done.status, 303, "{}", done.text);
    studio
        .refused(&form("ada", "x"), 429, "auth.rate_limited")
        .await;
    studio.stop().await;
}

/// The attempts that wait for the broker are bounded, and one above the
/// bound is told to come back.
#[tokio::test]
async fn only_so_many_passwords_wait_for_the_broker() {
    let (studio, broker) = studio("methods = [\"pam\"]\nthrottle_address_failures = 100").await;
    let mut all = Vec::new();
    for n in 0..33 {
        let name = format!("slow{n}");
        broker.says("authenticate", &name, Value::Null);
        let studio = &studio;
        all.push(async move {
            let mut web = Web::new(studio);
            let answer = web.post("/auth/sign-in", &form(&name, "x")).await;
            let again = answer.headers.contains_key("retry-after");
            (answer.status, again)
        });
    }
    let answers = futures_util::future::join_all(all).await;
    assert_eq!(answers.iter().filter(|a| **a == (429, true)).count(), 1);
    assert_eq!(answers.iter().filter(|a| **a == (503, false)).count(), 32);
    assert_eq!(broker.asked().len(), 32);
    // The places are free again.
    broker.account("ada", 1500, "ada", &[]);
    let done = Web::new(&studio)
        .post("/auth/sign-in", &form("ada", "x"))
        .await;
    assert_eq!(done.status, 303, "{}", done.text);
    studio.stop().await;
}

/// While the broker is away nothing slows an attempt down, so its events are
/// summed up, as failures.
#[tokio::test]
async fn failures_are_summed_up_too() {
    let (studio, broker) = studio("methods = [\"pam\"]").await;
    broker.stop().await;
    let mut web = Web::new(&studio);
    for _ in 0..13 {
        let answer = web.post("/auth/sign-in", &form("ada", "x")).await;
        assert_eq!(answer.refusal(), (503, "auth.broker_unavailable"));
    }
    assert_eq!(studio.events(&[ATTEMPT]).await.len(), 10);
    studio.time.advance(Duration::from_secs(61));
    studio.app.auth.write_summaries().await.unwrap();
    let sum = studio.last().await;
    assert_eq!(sum.outcome, Outcome::Failed);
    assert_eq!(sum.reason.as_deref(), Some("auth.broker_unavailable"));
    assert_eq!(sum.detail["suppressed"], 3);
    studio.stop().await;
}

#[tokio::test]
async fn a_method_that_is_not_listed_asks_no_broker() {
    let (studio, broker) = studio("methods = [\"local\"]").await;
    let mut web = Web::new(&studio);
    let answer = web.post("/auth/sign-in", &form("ada", "x")).await;
    assert_eq!(answer.refusal(), (400, "request.invalid"));
    assert!(broker.asked().is_empty());
    studio.stop().await;
}
