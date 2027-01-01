//! The sign-in by LDAP (SIGN-07) through the pages: AT-AUTH-06. The cases
//! with a directory need the OpenLDAP that `tests/e2e/ldap.sh` starts.

mod common;

use common::Studio;
use common::idp::{secret_file, with_auth};
use common::visitor::Web;
use openseat_studio_types::audit::Outcome;
use openseat_studio_types::config::Config;
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::names::SESSION_COOKIE;
use std::process::Command;

const ATTEMPT: &str = "sign_in_session.created";
/// The server and the bytes of 3f2a9c1e-7d54-4b0a-9a31-5c8e2d6b1f07.
const ANA: &str =
    "localhost|33663261396331652d376435342d346230612d396133312d356338653264366231663037";

/// The method `ldap` with the server at this URL, and these lines more.
fn directory(config: &mut Config, methods: &str, url: &str, more: &str) {
    let file = secret_file(config, "bind", "pw-studio\n");
    let auth = format!(
        "methods = [{methods}]\n[auth.ldap]\nurl = \"{url}\"\nbind_dn = \"cn=studio,dc=example,dc=com\"\n\
         bind_password_file = \"{file}\"\nuser_base = \"dc=example,dc=com\"\n\
         user_filter = \"(&(objectClass=inetOrgPerson)(uid={{username}}))\"\n{more}"
    );
    with_auth(config, &auth);
}

/// Posts a form that is refused, and sees the event and that nobody came in.
async fn refused(studio: &Studio, sent: &str, status: u16, code: &str) {
    let mut web = Web::new(studio);
    let answer = web.post("/auth/sign-in", sent).await;
    assert_eq!(answer.refusal(), (status, code), "{sent}: {}", answer.text);
    assert!(!web.has_session());
    let event = studio.events(&[ATTEMPT]).await.pop().unwrap();
    let outcome = if status == 503 {
        Outcome::Failed
    } else {
        Outcome::Denied
    };
    assert_eq!(
        (event.outcome, event.reason.as_deref()),
        (outcome, Some(code))
    );
    assert!(studio.events(&["user.created"]).await.is_empty());
}

/// AT-AUTH-06-4, and the form: it stands beside the others, and comes again
/// with the name after a refusal.
#[tokio::test]
async fn at_auth_06_4_the_form_and_a_directory_that_is_away() {
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ldaps://localhost:{}", gone.local_addr().unwrap().port());
    drop(gone);
    let methods = "\"local\", \"pam\", \"ldap\"";
    let studio = Studio::with_methods(None, |c| directory(c, methods, &url, "")).await;
    let mut web = Web::new(&studio);
    let page = web.get("/auth/sign-in").await.text;
    for id in [
        "name",
        "name-2",
        "name-3",
        "password",
        "password-2",
        "password-3",
    ] {
        assert_eq!(page.matches(&format!(" id=\"{id}\"")).count(), 1, "{id}");
    }
    assert_eq!(page.matches("<h2>").count(), 3);
    assert_eq!(page.matches(" autofocus").count(), 1);
    assert!(page.contains("name=\"method\" value=\"ldap\""));

    refused(
        &studio,
        "method=ldap&name=ana&password=x",
        503,
        "identity.directory_unavailable",
    )
    .await;
    refused(
        &studio,
        "method=ldap&name=ana&password=",
        401,
        "auth.invalid_credentials",
    )
    .await;
    let sent = format!("method=ldap&name={}&password=x", "a".repeat(257));
    refused(&studio, &sent, 400, "request.invalid").await;
    let again = web
        .post("/auth/sign-in", "method=ldap&name=ana&password=x")
        .await;
    assert!(again.text.contains("value=\"ana\""), "{}", again.text);
    studio.stop().await;

    // One way alone needs no title, and one that is off is not offered.
    let studio = Studio::with_methods(None, |c| directory(c, "\"ldap\"", &url, "")).await;
    let page = Web::new(&studio).get("/auth/sign-in").await.text;
    assert!(page.contains("value=\"ldap\"") && !page.contains("<h2>"));
    studio.stop().await;
    let studio = Studio::with_methods(None, |_| {}).await;
    let mut web = Web::new(&studio);
    let answer = web
        .post("/auth/sign-in", "method=ldap&name=a&password=x")
        .await;
    assert_eq!(answer.refusal(), (400, "request.invalid"));
    studio.stop().await;
}

/// What the log of the good server has more than before.
struct Log(std::path::PathBuf, usize);

impl Log {
    fn of(server: &str) -> Self {
        let mut log = Self(home().join(format!("{server}.log")), 0);
        log.news();
        log
    }

    fn news(&mut self) -> String {
        // The server writes a line after it has answered.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let all = std::fs::read_to_string(&self.0).unwrap();
        let news = all[self.1..].to_owned();
        self.1 = all.len();
        news
    }
}

fn home() -> std::path::PathBuf {
    let dir = std::env::var_os("OPENSEAT_STUDIO_TEST_LDAP");
    dir.expect("tests/e2e/ldap.sh sets OPENSEAT_STUDIO_TEST_LDAP")
        .into()
}

async fn real(url: &str, more: &str) -> Studio {
    let ca = home().join("ca.crt").display().to_string();
    let more = format!("ca_cert = \"{ca}\"\n{more}");
    Studio::with_methods(None, |c| directory(c, "\"ldap\"", url, &more)).await
}

const GOOD: &str = "ldaps://localhost:6360";

/// AT-AUTH-06-1.
#[tokio::test]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn at_auth_06_1_a_person_is_known_after_a_move() {
    let studio = real(GOOD, "").await;
    let mut web = Web::new(&studio);
    let sent = "method=ldap&name=ana&password=pw-ana";
    let done = web.post("/auth/sign-in", sent).await;
    assert_eq!((done.status, done.location()), (303, "/"), "{}", done.text);
    let mut cookie = done.set_cookie(SESSION_COOKIE);
    cookie.remove(0);
    for part in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(cookie.iter().any(|p| p == part), "{cookie:?}");
    }
    assert!(!cookie.iter().any(|p| p.starts_with("Domain")));
    let known = studio
        .app
        .store
        .user_of_identity(SignInMethod::Ldap, ANA.into());
    let (user, _) = known.await.unwrap().unwrap();
    assert!(user.name.starts_with("ldap-"), "{}", user.name);
    let event = studio.events(&[ATTEMPT]).await.pop().unwrap();
    assert_eq!(event.outcome, Outcome::Success);

    let moved = |from: &str, to: &str| {
        let done = Command::new("ldapmodrdn")
            .args(["-x", "-H", "ldap://localhost:3890", "-w", "throwaway"])
            .args(["-D", "cn=admin,dc=example,dc=com", "-s"])
            .arg(format!("ou={to},dc=example,dc=com"))
            .arg(format!("uid=ana,ou={from},dc=example,dc=com"))
            .arg("uid=ana")
            .status();
        assert!(done.unwrap().success());
    };
    moved("people", "moved");
    let mut web = Web::new(&studio);
    let again = web.post("/auth/sign-in", sent).await;
    moved("moved", "people");
    assert_eq!(again.status, 303, "{}", again.text);
    assert_eq!(web.person().await.id, user.id);
    assert_eq!(studio.events(&["user.created"]).await.len(), 1);
    studio.stop().await;
}

/// AT-AUTH-06-2 and -3.
#[tokio::test]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn at_auth_06_2_and_3_what_is_typed_stays_a_value() {
    const WRONG: &str = "auth.invalid_credentials";
    let studio = real(GOOD, "").await;
    let mut log = Log::of("good");
    refused(&studio, "method=ldap&name=ana&password=", 401, WRONG).await;
    refused(&studio, "method=ldap&name=&password=x", 401, WRONG).await;
    let news = log.news();
    assert!(!news.contains("ACCEPT") && !news.contains("BIND"), "{news}");

    refused(
        &studio,
        "method=ldap&name=%2A%29%28uid%3D%2A&password=x",
        401,
        WRONG,
    )
    .await;
    let news = log.news();
    let filter = r"(&(objectClass=inetOrgPerson)(uid=\2A\29\28uid=\2A))";
    assert_eq!(news.matches(" SRCH base=").count(), 1, "{news}");
    assert!(
        news.to_lowercase().contains(&filter.to_lowercase()),
        "{news}"
    );
    assert!(!news.contains("BIND dn=\"uid"), "{news}");
    studio.stop().await;

    let template =
        "mode = \"template\"\nuser_dn_template = \"uid={username},ou=people,dc=example,dc=com\"";
    let studio = real(GOOD, template).await;
    refused(
        &studio,
        "method=ldap&name=ana%2Cou%3Dadmins&password=x",
        401,
        WRONG,
    )
    .await;
    let news = log.news().to_lowercase();
    // OpenLDAP writes the escaped comma as its number.
    let as_sent = r"uid=ana\,ou=admins,ou=people";
    let as_number = r"uid=ana\2cou\3dadmins,ou=people";
    let doubled = r"uid=ana\\2cou\\3dadmins,ou=people";
    assert!(
        [as_sent, as_number, doubled]
            .iter()
            .any(|dn| news.contains(dn)),
        "{news}"
    );
    studio.stop().await;
}

/// AT-AUTH-06-5. That no key turns the check off is a test of the file.
#[tokio::test]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn at_auth_06_5_an_untrusted_certificate_ends_it_before_a_bind() {
    let mut log = Log::of("untrusted");
    let studio = real("ldaps://localhost:6361", "").await;
    let sent = "method=ldap&name=ana&password=pw-ana";
    refused(&studio, sent, 503, "identity.directory_unavailable").await;
    let news = log.news();
    assert!(news.contains("ACCEPT") && !news.contains("BIND"), "{news}");
    studio.stop().await;
}
