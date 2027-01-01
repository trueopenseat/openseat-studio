//! AT-AUTH-06 against a directory of the test, which can also be broken. What
//! needs a real one is in the tests of the server.

mod fake;
mod real;

use super::*;
use fake::{Asked, BIND, DONE, Does, Fake, SERVICE, bound, dn_of, end, entry, person, referral};
use openseat_studio_store::repo::Users as _;
use std::time::Instant;

const WRONG: ErrorCode = ErrorCode::AuthInvalidCredentials;
const AWAY: ErrorCode = ErrorCode::IdentityDirectoryUnavailable;
/// The key of `ana`: the bytes of `id-ana`.
const ANA: &str = "localhost|69642d616e61";

impl Studio {
    async fn with_directory(keys: &str) -> Self {
        let mut studio = Self::with(keys).await;
        let methods = studio.methods(keys).unwrap();
        studio.auth = studio.auth.clone().with_methods(methods);
        studio
    }

    fn methods(&self, keys: &str) -> Result<Methods, Error> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("studio-keys-{}", uuid::Uuid::now_v7()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let made = openseat_secrets::Keys::load_or_create(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let sealer = made.sealer();
        Methods::open(&config(keys), sealer)
    }

    async fn enter(&self, name: &str, password: &str) -> Result<SignedIn, Error> {
        let password = Secret::new(password);
        self.auth
            .sign_in_ldap(name, password, Browser::default(), here())
            .await
    }

    async fn pair(&self, name: &str) -> usize {
        self.failures("pair", &format!("ldap {name} 192.0.2.1"))
            .await
    }

    async fn proposals(&self) -> String {
        sqlx::query_scalar(
            "SELECT posix_name_proposals FROM login_identities WHERE method = 'ldap'",
        )
        .fetch_one(&self.rows)
        .await
        .unwrap()
    }
}

fn denied(code: &str) -> Vec<Event> {
    vec![("denied".into(), Some(code.into()), None, None)]
}

/// AT-AUTH-06-1.
#[tokio::test]
async fn a_person_of_the_directory_signs_in() {
    let fake = Fake::usual().await;
    let more = "uid_number_attribute = \"uidNumber\"\ngid_number_attribute = \"gidNumber\"\n\
        [[auth.ldap.group_map]]\ngroup = \"staff\"\nrole = \"administrator\"";
    let studio = Studio::with_directory(&fake.keys(more)).await;
    let done = studio.enter("Ana", "pw-ana").await.unwrap();
    assert_eq!(done.session.groups, ["staff"]);
    let who = studio.admitted(&done.cookie).await;
    assert!(who.caller.administrator);
    let user = studio.auth.present(done.session.user_id).await.unwrap();
    assert!(user.name.starts_with("ldap-"), "{}", user.name);
    let id = Some(user.id.to_string());
    let events = studio.events("sign_in_session.created").await;
    assert_eq!(events.len(), 1);
    assert_eq!((&events[0].0[..], &events[0].2), ("success", &id));
    let numbers: (i64, i64) =
        sqlx::query_as("SELECT proposed_uid, proposed_gid FROM sign_in_sessions")
            .fetch_one(&studio.rows)
            .await
            .unwrap();
    assert_eq!(numbers, (5001, 5002));

    // The service account looks, and the person binds on another connection.
    let asked = fake.asked();
    let ways: Vec<_> = asked
        .iter()
        .map(|(connection, asked)| match asked {
            Asked::Bind(dn, _) => (*connection, dn.as_str()),
            Asked::Search(base, ..) => (*connection, base.as_str()),
            Asked::Unbind => (*connection, "unbind"),
            Asked::StartTls => (*connection, "tls"),
        })
        .collect();
    let own = dn_of("ana");
    for expected in [
        (0, SERVICE),
        (0, "dc=test"),
        (0, "unbind"),
        (1, &own),
        (1, "unbind"),
    ] {
        assert!(ways.contains(&expected), "{expected:?}: {ways:?}");
    }
    assert_eq!(ways.len(), 5);
    assert!(asked.contains(&(
        0,
        Asked::Search("dc=test".into(), "uid".into(), "Ana".into(), vec![])
    )));
    assert!(!studio.holds("pw-ana"));

    // The next time it is the same user.
    let again = studio.enter("ana", "pw-ana").await.unwrap();
    assert_eq!(again.session.user_id, user.id);
}

/// SIGN-13: the name in the directory and the name that was typed are kept,
/// and the configuration says which of them counts.
#[tokio::test]
async fn both_names_of_a_host_account_are_kept() {
    let fake = Fake::usual().await;
    let studio = Studio::with_directory(&fake.keys("")).await;
    studio.enter("ANA", "pw-ana").await.unwrap();
    let kept: serde_json::Value = serde_json::from_str(&studio.proposals().await).unwrap();
    let expected = serde_json::json!([
        {"from": "uid", "value": "ana"}, {"from": "{username}", "value": "ANA"},
    ]);
    assert_eq!(kept, expected);
    let known = studio
        .store
        .user_of_identity(SignInMethod::Ldap, ANA.into());
    let login = known.await.unwrap().unwrap().1;
    for (from, expected) in [
        ("attribute", Some("ana")),
        // The rule for a name of an account has no capitals.
        ("login_name", None),
        ("mapping", None),
    ] {
        let config = config(&fake.keys(&format!("posix_name_from = \"{from}\"")));
        let accounts = crate::identity::accounts_of(&config, std::slice::from_ref(&login));
        let names: Vec<_> = accounts.keys().map(String::as_str).collect();
        assert_eq!(names, expected.into_iter().collect::<Vec<_>>(), "{from}");
    }
    studio.enter("ana", "pw-ana").await.unwrap();
    let known = studio
        .store
        .user_of_identity(SignInMethod::Ldap, ANA.into());
    let login = known.await.unwrap().unwrap().1;
    let config = config(&fake.keys("posix_name_from = \"login_name\""));
    assert!(crate::identity::accounts_of(&config, &[login]).contains_key("ana"));
}

/// AT-AUTH-06-2: a server that is asked with an empty password says yes, so
/// it is never asked. Nor is it asked for what is too long.
#[tokio::test]
async fn an_empty_password_never_reaches_the_directory() {
    let fake = Fake::usual().await;
    let studio = Studio::with_directory(&fake.keys("")).await;
    for (name, password) in [("ana", ""), ("", "pw-ana"), ("", "")] {
        assert_eq!(code(studio.enter(name, password).await), WRONG);
    }
    assert_eq!(studio.pair("ana").await, 1);
    assert_eq!(studio.failures("address", "192.0.2.1").await, 3);
    let (name, password) = ("a".repeat(257), "a".repeat(1025));
    for (name, password) in [(name.as_str(), "x"), ("ana", &password)] {
        let refused = code(studio.enter(name, password).await);
        assert_eq!(refused, ErrorCode::RequestInvalid);
    }
    assert_eq!(studio.failures("address", "192.0.2.1").await, 3);
    assert_eq!(fake.asked(), []);
    // A password without a name beside it in a template is no bind either.
    let keys = fake.keys("mode = \"template\"\nuser_dn_template = \"{username}\"");
    let studio = Studio::with_directory(&keys).await;
    assert_eq!(code(studio.enter("", "x").await), WRONG);
    assert_eq!(fake.asked(), []);
}

/// INV-AUTH-02: whoever tries does not learn which names exist.
#[tokio::test]
async fn an_unknown_person_and_a_wrong_password_are_answered_alike() {
    let fake = Fake::start(|asked| match asked {
        Asked::Bind(dn, _) if *dn == dn_of("ben") => Some(bound(48, "")),
        Asked::Search(_, _, name, _) => match name.as_str() {
            "elsewhere" => Some(Does::Answers(vec![referral(), end(DONE, 0, "")])),
            "far" => Some(Does::Answers(vec![end(DONE, 10, "")])),
            "moved" => Some(Does::Answers(vec![person("moved"), end(DONE, 0, "")])),
            _ => None,
        },
        Asked::Bind(dn, _) if *dn == dn_of("moved") => Some(bound(32, "")),
        _ => None,
    })
    .await;
    let studio = Studio::with_directory(&fake.keys("")).await;
    let names = [
        "ana",
        "nobody",
        "twin",
        "elsewhere",
        "far",
        "ben",
        "moved",
        "*",
        "*)(uid=*",
    ];
    let mut messages = BTreeSet::new();
    for name in names {
        studio.forget_events().await;
        let began = Instant::now();
        let error = studio.enter(name, "wrong").await.unwrap_err();
        assert_eq!(error.code, WRONG, "{name}");
        let took = began.elapsed();
        assert!(took >= Duration::from_millis(500), "{name}: {took:?}");
        messages.insert((error.message, format!("{:?}", error.detail)));
        let events = studio.events("sign_in_session.created").await;
        assert_eq!(events, denied("auth.invalid_credentials"), "{name}");
        assert_eq!(studio.failures("address", "192.0.2.1").await, 1, "{name}");
        sqlx::query("DELETE FROM sign_in_throttle")
            .execute(&studio.rows)
            .await
            .unwrap();
    }
    assert_eq!(messages.len(), 1);
    let bound = [SERVICE.to_owned(), dn_of("ana")];
    let own = [
        SERVICE.to_owned(),
        dn_of("ben"),
        SERVICE.to_owned(),
        dn_of("moved"),
    ];
    let mut expected = bound.to_vec();
    // The unknown, the two entries and the two referrals lead to no bind.
    expected.extend(vec![SERVICE.to_owned(); 4]);
    expected.extend(own);
    expected.extend(vec![SERVICE.to_owned(); 2]);
    assert_eq!(fake.binds(), expected);
}

/// The event names the user whose entry it was, and the answer does not.
#[tokio::test]
async fn a_wrong_password_of_a_known_person_names_them_in_the_event() {
    let fake = Fake::usual().await;
    let studio = Studio::with_directory(&fake.keys("")).await;
    let ana = studio.enter("ana", "pw-ana").await.unwrap().session.user_id;
    studio.forget_events().await;
    assert_eq!(code(studio.enter("ana", "wrong").await), WRONG);
    let events = studio.events("sign_in_session.created").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].2, Some(ana.to_string()));
}

/// SIGN-11 with a directory: during a delay it is not asked, another case of
/// the name is the same one, and a password of the Studio has its own counter.
#[tokio::test]
async fn guessing_is_slowed_down_before_the_directory() {
    let fake = Fake::usual().await;
    let studio = Studio::with_directory(&fake.keys("")).await;
    studio.person("ana").await;
    for name in ["ana", "ANA", "Ana", "aNa", "anA"] {
        assert_eq!(code(studio.enter(name, "wrong").await), WRONG);
    }
    assert_eq!(studio.pair("ana").await, 5);
    fake.asked();
    let refused = refusal(studio.enter("ana", "pw-ana").await);
    assert_eq!(refused, (ErrorCode::AuthRateLimited, Some(1)));
    assert_eq!(fake.asked(), []);
    studio.try_in("ana", PASSWORD, "192.0.2.1").await.unwrap();
    assert_eq!(studio.pair("ana").await, 5);
    studio.at(1);
    studio.enter("ana", "pw-ana").await.unwrap();
    assert_eq!(studio.pair("ana").await, 0);
    assert_eq!(studio.failures("address", "192.0.2.1").await, 5);
}

/// What a directory reads as one name has one counter.
#[tokio::test]
async fn a_name_is_counted_once_however_it_is_written() {
    let fake = Fake::usual().await;
    let studio = Studio::with_directory(&fake.keys("")).await;
    let ways = [
        " josé",
        "JOSÉ",
        "josé  ",
        "\u{ff2a}\u{ff4f}sé",
        "Jo\u{17f}é",
    ];
    for name in ways {
        assert_eq!(code(studio.enter(name, "wrong").await), WRONG);
    }
    let refused = refusal(studio.enter("josé", "wrong").await);
    assert_eq!(refused, (ErrorCode::AuthRateLimited, Some(1)));
    // Spaces within a name count as one, and are not nothing.
    for (at, name) in ["jo sé", "jo  sé", "jo\u{3000}sé"].iter().enumerate() {
        studio.at(600 * (i64::try_from(at).unwrap() + 1));
        assert_eq!(code(studio.enter(name, "wrong").await), WRONG);
    }
    let pairs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sign_in_throttle WHERE kind = 'pair'")
            .fetch_one(&studio.rows)
            .await
            .unwrap();
    assert_eq!(pairs, 2);
}

/// A spelling that only the directory knows to be the same gives no more
/// guesses at a person. The answer does not tell that they exist.
#[tokio::test]
async fn another_spelling_gives_no_more_guesses_at_a_person() {
    let any = |asked: &Asked| match asked {
        Asked::Search(_, _, name, _) if !name.starts_with("nobody") => {
            Some(Does::Answers(vec![person("ana"), end(DONE, 0, "")]))
        }
        _ => None,
    };
    let fake = Fake::start(any).await;
    let studio = Studio::with_directory(&fake.keys("")).await;
    let own = || {
        let binds = fake.binds();
        binds.iter().filter(|dn| **dn == dn_of("ana")).count()
    };
    for end in 0..8 {
        for name in ["ana", "nobody"] {
            let error = studio.enter(&format!("{name}{end}"), "wrong").await;
            assert_eq!(code(error), WRONG, "{name}{end}");
        }
    }
    assert_eq!(own(), 5);
    // A right guess is not told either.
    let began = Instant::now();
    assert_eq!(code(studio.enter("ana9", "pw-ana").await), WRONG);
    assert!(began.elapsed() >= Duration::from_millis(500));
    assert_eq!(own(), 0);
    studio.at(1);
    studio.enter("ana9", "pw-ana").await.unwrap();
    // The success clears what was counted for the person, and the address
    // forgets after ten minutes.
    studio.at(700);
    for end in 10..15 {
        assert_eq!(code(studio.enter(&format!("ana{end}"), "x").await), WRONG);
    }
    assert_eq!(own(), 1 + 5);
}

/// A directory that is away, slow or broken at any step gives one answer in
/// time, and nobody's attempt counts.
#[tokio::test]
async fn a_broken_directory_is_unavailable_and_no_failure() {
    type Step = fn(&Asked) -> bool;
    let steps: [(&str, Step); 3] = [
        (
            "service",
            |a| matches!(a, Asked::Bind(dn, _) if dn == SERVICE),
        ),
        ("search", |a| matches!(a, Asked::Search(..))),
        (
            "person",
            |a| matches!(a, Asked::Bind(dn, _) if dn != SERVICE),
        ),
    ];
    let half = &end(BIND, 0, "")[..5];
    let ways: [(&str, Does); 7] = [
        ("hangs", Does::Hangs),
        ("cuts", Does::Cuts),
        (
            "half",
            Does::Says([&[0x30, 0x0c, 2, 1, 1][..], half].concat()),
        ),
        (
            "http",
            Does::Says(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()),
        ),
        ("nonsense", Does::Says(vec![0x30, 0x03, 0x04, 0x01, 0x00])),
        ("empty", Does::Says(vec![0x30, 0x00])),
        (
            "busy",
            Does::Answers(vec![end(BIND, 51, ""), end(DONE, 51, "")]),
        ),
    ];
    for (step, fits) in steps {
        for (way, does) in &ways {
            let does = does.clone();
            let fake = Fake::start(move |asked| fits(asked).then(|| does.clone())).await;
            let studio = Studio::with_directory(&fake.keys("")).await;
            let began = Instant::now();
            let refused = code(studio.enter("ana", "pw-ana").await);
            assert_eq!(refused, AWAY, "{step} {way}");
            assert!(began.elapsed() < Duration::from_secs(4), "{step} {way}");
            assert_eq!(studio.pair("ana").await, 0, "{step} {way}");
            let events = studio.events("sign_in_session.created").await;
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].0, "failed", "{step} {way}");
        }
    }
    // Nothing listens there.
    let fake = Fake::usual().await;
    let gone = fake.keys("").replace("localhost", "127.0.0.9");
    let studio = Studio::with_directory(&gone).await;
    assert_eq!(code(studio.enter("ana", "pw-ana").await), AWAY);
}

/// A directory that keeps sending does not hold a sign-in for longer than the
/// one that is silent, and another result of a search is no empty one.
#[tokio::test]
async fn a_search_has_one_end_for_all_its_pages() {
    // Each page is right and says that there is another.
    let more = |asked: &Asked| match asked {
        Asked::Search(_, name, ..) if name == "member" => {
            std::thread::sleep(Duration::from_millis(100));
            Some(Does::Answers(vec![paged(end(DONE, 0, ""), b"on")]))
        }
        _ => None,
    };
    let fake = Fake::start(more).await;
    let groups = "groups_from = \"search\"\ngroup_base = \"ou=groups,dc=test\"\n\
        group_filter = \"(member={dn})\"\n";
    let studio = Studio::with_directory(&fake.keys(groups)).await;
    let began = Instant::now();
    assert_eq!(code(studio.enter("ana", "pw-ana").await), AWAY);
    assert!(began.elapsed() < Duration::from_secs(3));
}

/// The end of a search with the control that names the next page.
fn paged(end: Vec<u8>, cookie: &[u8]) -> Vec<u8> {
    use fake::tlv;
    let value = tlv(0x30, &[tlv(2, &[0]), tlv(4, cookie)].concat());
    let control = [tlv(4, b"1.2.840.113556.1.4.319"), tlv(4, &value)].concat();
    [end, tlv(0xa0, &tlv(0x30, &control))].concat()
}

/// SIGN-07: all pages of the groups count, and a search that fails is no
/// empty list.
#[tokio::test]
async fn groups_are_searched_to_the_last_page() {
    let group = |name: &str| entry(&format!("cn={name},dc=test"), &[("cn", &[name])]);
    let script = move |asked: &Asked| match asked {
        Asked::Search(base, attribute, value, cookie) if attribute == "member" => {
            assert_eq!((base.as_str(), value), ("ou=groups,dc=test", &dn_of("ana")));
            Some(Does::Answers(match cookie.as_slice() {
                b"" => vec![group("a"), group("b"), paged(end(DONE, 0, ""), b"two")],
                b"two" => vec![group("last"), paged(end(DONE, 0, ""), b"")],
                _ => panic!("another cookie"),
            }))
        }
        _ => None,
    };
    let fake = Fake::start(script).await;
    let groups = "page_size = 2\ngroups_from = \"search\"\ngroup_base = \"ou=groups,dc=test\"\n\
        group_filter = \"(member={dn})\"\n";
    let studio = Studio::with_directory(&fake.keys(groups)).await;
    let done = studio.enter("ana", "pw-ana").await.unwrap();
    assert_eq!(done.session.groups, ["a", "b", "last"]);

    // Too many entries, no such base, and a base on another server.
    for result in [4, 32, 10] {
        let fake = groups_end_with(vec![end(DONE, result, "")]).await;
        let studio = Studio::with_directory(&fake.keys(groups)).await;
        let refused = code(studio.enter("ana", "pw-ana").await);
        assert_eq!(refused, AWAY, "{result}");
    }
    // Active Directory names other servers beside every answer about a whole
    // domain.
    let fake = groups_end_with(vec![group("a"), referral(), end(DONE, 0, "")]).await;
    let studio = Studio::with_directory(&fake.keys(groups)).await;
    let done = studio.enter("ana", "pw-ana").await.unwrap();
    assert_eq!(done.session.groups, ["a"]);
}

/// SIGN-08: a sign-in counts from the check of the password, and not from a
/// search before or after it.
#[tokio::test]
async fn a_sign_in_is_as_fresh_as_the_check_of_its_password() {
    let clock = Arc::new(std::sync::OnceLock::<Arc<FakeClock>>::new());
    let times = clock.clone();
    let script = move |asked: &Asked| {
        if let (Asked::Search(_, attribute, ..), Some(clock)) = (asked, times.get()) {
            let takes = if attribute == "member" { 100 } else { 10 };
            clock.advance(Duration::from_secs(takes));
        }
        None
    };
    let fake = Fake::start(script).await;
    let groups = "groups_from = \"search\"\ngroup_base = \"ou=groups,dc=test\"\n\
        group_filter = \"(member={dn})\"\n";
    let studio = Studio::with_directory(&fake.keys(groups)).await;
    assert!(clock.set(studio.clock.clone()).is_ok());
    let done = studio.enter("ana", "pw-ana").await.unwrap();
    assert_eq!(studio.clock.now().seconds(), START + 110);
    assert_eq!(done.session.auth_time.seconds(), START + 10);
}

/// An ordinary directory with this answer to a search for groups.
async fn groups_end_with(answer: Vec<Vec<u8>>) -> Fake {
    Fake::start(move |asked| {
        matches!(asked, Asked::Search(_, attribute, ..) if attribute == "member")
            .then(|| Does::Answers(answer.clone()))
    })
    .await
}

/// No password is sent before TLS stands, and no certificate of another
/// authority is taken.
#[tokio::test]
async fn nothing_is_asked_without_the_right_tls() {
    let fake = Fake::usual().await;
    let trust = format!("ca_cert = \"{}\"", fake.ca());
    for scheme in ["ldaps", "ldap"] {
        let studio = Studio::with_directory(&fake.address(scheme, &trust)).await;
        studio.enter("ana", "pw-ana").await.unwrap();
        fake.asked();
        // Without the key it is an authority that nobody knows.
        let studio = Studio::with_directory(&fake.address(scheme, "")).await;
        assert_eq!(code(studio.enter("ana", "pw-ana").await), AWAY);
        // The right authority and another name.
        let other = fake
            .address(scheme, &trust)
            .replace("localhost", "127.0.0.1");
        let studio = Studio::with_directory(&other).await;
        assert_eq!(code(studio.enter("ana", "pw-ana").await), AWAY);
        assert!(fake.asked().iter().all(|(_, a)| *a == Asked::StartTls));
    }
    // An answer that is nested without end must not end the server.
    let nested = [
        &[0x30, 0x84, 0, 0x40, 0, 0][..],
        &[0x30, 0x80].repeat(1 << 20),
    ]
    .concat();
    let refusals = [
        Does::Answers(vec![end(0x78, 52, "")]),
        Does::Answers(vec![end(0x78, 0, ""), end(BIND, 0, "")]),
        Does::Says(nested),
        Does::Hangs,
        Does::Cuts,
    ];
    for refusal in refusals {
        let fake = Fake::start(move |a| (*a == Asked::StartTls).then(|| refusal.clone())).await;
        let trust = format!("ca_cert = \"{}\"", fake.ca());
        let studio = Studio::with_directory(&fake.address("ldap", &trust)).await;
        assert_eq!(code(studio.enter("ana", "pw-ana").await), AWAY);
        assert_eq!(fake.asked(), [(0, Asked::StartTls)]);
    }
}

/// One file that is broken or that only root may read spoils none of the
/// other authorities of the host.
#[tokio::test]
async fn the_authorities_of_the_host_count_without_a_broken_one() {
    const TEST: &str = "tests::ldap::the_authorities_of_the_host_count_without_a_broken_one";
    const DIR: &str = "SSL_CERT_DIR";
    const INNER: &str = "OPENSEAT_STUDIO_TEST_AUTHORITIES";
    if std::env::var_os(INNER).is_some() {
        let fake = Fake::usual().await;
        let dir = std::path::PathBuf::from(std::env::var_os(DIR).unwrap());
        std::fs::copy(fake.ca(), dir.join("good.pem")).unwrap();
        let studio = Studio::with_directory(&fake.address("ldaps", "")).await;
        studio.enter("ana", "pw-ana").await.unwrap();
        return;
    }
    // The environment of a process cannot be changed safely, so each case has
    // its own.
    for (case, mode) in [
        ("good", None),
        ("garbage", Some(0o644)),
        ("locked", Some(0)),
    ] {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("studio-roots-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir).unwrap();
        if let Some(mode) = mode {
            let bad = dir.join("bad.pem");
            let text = "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n";
            std::fs::write(&bad, text).unwrap();
            std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let done = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env(INNER, "1")
            .env(DIR, &dir)
            .env_remove("SSL_CERT_FILE")
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let told = String::from_utf8_lossy(&done.stdout);
        assert!(
            done.status.success() && told.contains("1 passed"),
            "{case}: {told}"
        );
    }
}

/// What Active Directory says of an account beside the password. Its messages
/// are played here: there was none to try.
#[tokio::test]
async fn active_directory_says_why_a_bind_is_refused() {
    for (number, expected) in [
        ("52e", WRONG),
        ("525", WRONG),
        ("532", ErrorCode::AuthPasswordExpired),
        ("773", ErrorCode::AuthPasswordExpired),
        ("533", ErrorCode::IdentityAccountLocked),
        ("701", ErrorCode::IdentityAccountLocked),
        ("775", ErrorCode::IdentityAccountLocked),
    ] {
        let message = format!(
            "80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data {number}, v4563"
        );
        let fake = Fake::start(move |asked| match asked {
            Asked::Bind(dn, _) if dn != SERVICE => Some(bound(49, &message)),
            _ => None,
        })
        .await;
        let studio = Studio::with_directory(&fake.keys("")).await;
        let refused = code(studio.enter("ana", "pw-ana").await);
        assert_eq!(refused, expected, "{number}");
        let counted = usize::from(expected == WRONG);
        assert_eq!(studio.pair("ana").await, counted, "{number}");
    }
}

/// AT-AUTH-06-3: what is typed stays one value of the name.
#[tokio::test]
async fn a_template_takes_a_name_as_one_value() {
    let fake = Fake::usual().await;
    let template = "mode = \"template\"\nuser_dn_template = \"uid={username},ou=people,dc=test\"";
    let studio = Studio::with_directory(&fake.keys(template)).await;
    let done = studio.enter("ana", "pw-ana").await.unwrap();
    assert_eq!(done.session.groups, ["staff"]);
    assert!(fake.asked().iter().all(|(connection, _)| *connection == 0));
    assert_eq!(code(studio.enter("ana,ou=admins", "wrong").await), WRONG);
    assert_eq!(fake.binds(), [r"uid=ana\,ou=admins,ou=people,dc=test"]);
    // The entry that a person may not read says not who they are.
    let fake = Fake::start(|asked| {
        matches!(asked, Asked::Search(..)).then(|| Does::Answers(vec![end(DONE, 0, "")]))
    })
    .await;
    let studio = Studio::with_directory(&fake.keys(template)).await;
    let refused = code(studio.enter("ana", "pw-ana").await);
    assert_eq!(refused, ErrorCode::IdentityUnmapped);
}

/// An entry that cannot be known again signs nobody in, and so does one whose
/// list of groups is cut.
#[tokio::test]
async fn an_entry_needs_one_lasting_key() {
    let long = "a".repeat(256);
    let cases: [(fake::Values<'_>, ErrorCode); 5] = [
        (&[("uid", &["ana"])], ErrorCode::IdentityUnmapped),
        (&[("entryUUID", &["1", "2"])], ErrorCode::IdentityUnmapped),
        (&[("entryUUID", &[""])], ErrorCode::IdentityUnmapped),
        (&[("entryUUID", &[&long])], ErrorCode::IdentityUnmapped),
        (
            &[("entryUUID", &["1"]), ("memberOf;range=0-1499", &["cn=a"])],
            AWAY,
        ),
    ];
    for (attributes, expected) in cases {
        let found = entry(&dn_of("ana"), attributes);
        let fake = Fake::start(move |asked| {
            matches!(asked, Asked::Search(..))
                .then(|| Does::Answers(vec![found.clone(), end(DONE, 0, "")]))
        })
        .await;
        let studio = Studio::with_directory(&fake.keys("")).await;
        assert_eq!(code(studio.enter("ana", "pw-ana").await), expected);
        assert_eq!(studio.pair("ana").await, 0);
    }
}

/// The rules of the method decide after the directory (SIGN-09, AT-IDEN-03-7).
#[tokio::test]
async fn the_rules_of_the_method_decide_who_may_enter() {
    let fake = Fake::usual().await;
    let studio = Studio::with_directory(&fake.keys("provision = \"preregistered\"")).await;
    let refused = code(studio.enter("ana", "pw-ana").await);
    assert_eq!(refused, ErrorCode::IdentityUnmapped);
    let events = studio.events("sign_in_session.created").await;
    assert_eq!(events, denied("identity.unmapped"));
    assert!(studio.holds(ANA), "the event tells the key");
    let lena = NewUser {
        name: "lena".into(),
        display_name: None,
        method: SignInMethod::Ldap,
        account_key: ANA.into(),
        administrator: false,
    };
    for bad in [
        "localhost",
        "localhost|ana",
        "localhost|69642D",
        "LDAPS://Localhost:636|3366",
    ] {
        let new = NewUser {
            account_key: bad.into(),
            ..lena.clone()
        };
        let made = studio.auth.create_user(new, By::command()).await;
        assert_eq!(code(made), ErrorCode::RequestInvalid, "{bad}");
    }
    let made = studio.auth.create_user(lena, By::command()).await.unwrap();
    let done = studio.enter("ana", "pw-ana").await.unwrap();
    assert_eq!(done.session.user_id, made.user.id);
    let user = made.user.id;
    studio.auth.disable_user(user, By::command()).await.unwrap();
    let refused = code(studio.enter("ana", "pw-ana").await);
    assert_eq!(refused, ErrorCode::AuthNotPermitted);

    let studio = Studio::with_directory(&fake.keys("allow_groups = [\"admins\"]")).await;
    let refused = code(studio.enter("ana", "pw-ana").await);
    assert_eq!(refused, ErrorCode::AuthNotPermitted);
}

/// The files and the filters are judged at the start.
#[tokio::test]
async fn a_start_needs_files_and_filters_that_work() {
    let fake = Fake::usual().await;
    let studio = Studio::with_directory(&fake.keys("")).await;
    let empty = fake.ca().replace("ca.pem", "empty");
    std::fs::write(&empty, "").unwrap();
    let password = fake.ca().replace("ca.pem", "password");
    for (keys, key) in [
        (fake.keys(&format!("ca_cert = \"{empty}\"")), "ca_cert"),
        (fake.keys(&format!("ca_cert = \"{password}\"")), "ca_cert"),
        (fake.keys("ca_cert = \"/nowhere\""), "ca_cert"),
        (
            fake.keys("").replace(&password, &empty),
            "bind_password_file",
        ),
        (
            fake.keys("").replace("(uid={username})", "(uid={username}"),
            "user_filter",
        ),
    ] {
        let error = studio.methods(&keys).err().expect(key);
        assert_eq!(error.code, ErrorCode::ConfigBadValue, "{key}");
        assert_eq!(error.detail["key"], format!("auth.ldap.{key}"));
        assert!(check_directory(&config(&keys)).is_err(), "{key}");
    }
    // The method that is not listed, and a server without its files.
    let studio = Studio::with("").await;
    let refused = code(studio.enter("ana", "pw-ana").await);
    assert_eq!(refused, ErrorCode::RequestInvalid);
}

/// CHK-SIGN-07.
#[tokio::test]
async fn a_probe_asks_all_that_needs_no_person() {
    let fake = Fake::usual().await;
    let probe = async |keys: String| probe_directory(&config(&keys)).await.unwrap();
    probe(fake.keys("")).await.unwrap();
    assert_eq!(fake.binds(), [SERVICE]);
    let template = "mode = \"template\"\nuser_dn_template = \"uid={username}\"";
    probe(fake.keys(template)).await.unwrap();
    assert_eq!(fake.binds(), [""; 0]);
    let wrong = fake.keys("").replace(SERVICE, "cn=other,dc=test");
    assert!(probe(wrong).await.unwrap_err().answered);
    let untrusted = probe(fake.address("ldaps", "")).await.unwrap_err();
    assert!(!untrusted.answered, "{}", untrusted.why);

    // It searches as a sign-in does, and finds nobody: an account with few
    // rights may not read the base itself.
    let groups = "groups_from = \"search\"\ngroup_base = \"ou=groups,dc=test\"\n\
        group_filter = \"(member={dn})\"\n";
    probe(fake.keys(groups)).await.unwrap();
    for (base, key) in [
        ("dc=test", "auth.ldap.user_base"),
        ("ou=groups,dc=test", "auth.ldap.group_base"),
    ] {
        for result in [32, 10] {
            let fake = Fake::start(move |asked| {
                matches!(asked, Asked::Search(at, ..) if at == base)
                    .then(|| Does::Answers(vec![end(DONE, result, "")]))
            })
            .await;
            let failed = probe(fake.keys(groups)).await.unwrap_err();
            assert!(
                failed.answered && failed.why.contains(key),
                "{}",
                failed.why
            );
        }
    }
}
