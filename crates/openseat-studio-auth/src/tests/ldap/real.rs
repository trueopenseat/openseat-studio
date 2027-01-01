//! The experiment X-26 against the OpenLDAP that `tests/e2e/ldap.sh` starts.
//! It prints what `experiments/X-26/RESULT.md` records.

use super::*;
use crate::ldap::Directory;
use std::path::PathBuf;

const UUID: &str = "3f2a9c1e-7d54-4b0a-9a31-5c8e2d6b1f07";

fn dir() -> PathBuf {
    let dir = std::env::var_os("OPENSEAT_STUDIO_TEST_LDAP");
    PathBuf::from(dir.expect("tests/e2e/ldap.sh sets OPENSEAT_STUDIO_TEST_LDAP"))
}

/// The keys for the server at a URL.
fn keys(url: &str, more: &str) -> String {
    let dir = dir();
    format!(
        "methods = [\"ldap\"]\n[auth.ldap]\nurl = \"{url}\"\nca_cert = \"{0}/ca.crt\"\n\
         bind_dn = \"cn=studio,dc=example,dc=com\"\nbind_password_file = \"{0}/password\"\n\
         user_base = \"dc=example,dc=com\"\nuser_filter = \"(uid={{username}})\"\n{more}\n",
        dir.display()
    )
}

const GOOD: &str = "ldaps://localhost:6360";
const TEMPLATE: &str =
    "mode = \"template\"\nuser_dn_template = \"uid={username},ou=people,dc=example,dc=com\"\n";
const GROUPS: &str = "groups_from = \"search\"\ngroup_base = \"ou=groups,dc=example,dc=com\"\n\
    group_filter = \"(member={dn})\"\n";

/// How many binds the log of a server holds.
fn binds(server: &str) -> usize {
    let log = std::fs::read_to_string(dir().join(format!("{server}.log"))).unwrap();
    log.lines().filter(|l| l.contains(" BIND dn=")).count()
}

/// Those of them with this in the name.
fn binds_of(server: &str, name: &str) -> usize {
    // The server writes a line after it has answered.
    std::thread::sleep(Duration::from_millis(200));
    let log = std::fs::read_to_string(dir().join(format!("{server}.log"))).unwrap();
    let begin = format!(" BIND dn=\"{name}");
    // It writes a second line for a bind that was good.
    let first = |l: &&str| l.contains(&begin) && l.contains(" method=");
    log.lines().filter(first).count()
}

/// Steps 1 and 2.
#[tokio::test]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn tls_is_checked_before_a_bind() {
    for url in [GOOD, "ldap://localhost:3890"] {
        for mode in ["", TEMPLATE] {
            let studio = Studio::with_directory(&keys(url, mode)).await;
            let done = studio.enter("ana", "pw-ana").await.unwrap();
            println!("step 1: {url}: groups {:?}", done.session.groups);
            assert_eq!(done.session.groups, ["staff"]);
        }
    }
    for (name, tls, plain) in [
        ("untrusted", 6361, 3891),
        ("expired", 6362, 3892),
        ("name", 6363, 3893),
    ] {
        for url in [
            format!("ldaps://localhost:{tls}"),
            format!("ldap://localhost:{plain}"),
        ] {
            let studio = Studio::with_directory(&keys(&url, "")).await;
            assert_eq!(code(studio.enter("ana", "pw-ana").await), AWAY, "{url}");
            let why = probe_directory(&config(&keys(&url, ""))).await.unwrap();
            println!("step 2: {name} {url}: {}", why.unwrap_err().why);
        }
        assert_eq!(binds(name), 0, "{name}");
    }
}

/// Steps 3, 6, 7, 8 and 9.
#[tokio::test]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn each_state_of_an_account_has_its_answer() {
    let search = Studio::with_directory(&keys(GOOD, "")).await;
    let template = Studio::with_directory(&keys(GOOD, TEMPLATE)).await;
    let before = binds("good");
    for name in ["ana", ""] {
        assert_eq!(code(search.enter(name, "").await), WRONG);
        assert_eq!(code(template.enter(name, "").await), WRONG);
    }
    assert_eq!(binds("good"), before, "no bind for an empty password");
    let mut last = 0;
    for (name, password, by_search, by_template) in [
        ("bob", "pw-bob", None, None),
        ("bob", "wrong", Some(WRONG), Some(WRONG)),
        ("nobody", "wrong", Some(WRONG), Some(WRONG)),
        ("*)(uid=*", "wrong", Some(WRONG), Some(WRONG)),
        ("nopass", "wrong", Some(WRONG), Some(WRONG)),
        ("away", "wrong", Some(WRONG), None),
        ("twin", "pw-twin", Some(WRONG), None),
        ("expired", "wrong", Some(WRONG), Some(WRONG)),
        ("expired", "pw-expired", Some(WRONG), Some(WRONG)),
        ("locked", "wrong", Some(WRONG), Some(WRONG)),
        ("locked", "pw-locked", Some(WRONG), Some(WRONG)),
        ("unicode", "pw-\u{e4}", None, None),
        ("unicode", "pw-a\u{308}", Some(WRONG), Some(WRONG)),
        ("change", "wrong", Some(WRONG), Some(WRONG)),
    ] {
        // Nothing here is about the throttle.
        last += 1;
        let from = origin(&format!("198.51.100.{last}"));
        for (way, studio, expected) in [
            ("search", &search, by_search),
            ("template", &template, by_template),
        ] {
            let password = Secret::new(password);
            let browser = Browser::default();
            let answer = studio
                .auth
                .sign_in_ldap(name, password.clone(), browser, from);
            let answer = answer.await.err().map(|e| e.code);
            println!("{way}: {name:?} with {:?}: {answer:?}", password.expose());
            // What a referral and two entries are to a template is only told.
            if way == "search" || !["away", "twin"].contains(&name) {
                assert_eq!(answer, expected, "{way} {name}");
            }
        }
    }
    // What the rest of the Studio makes of a password that has to be changed
    // is recorded and not judged.
    for (way, studio) in [("search", &search), ("template", &template)] {
        let answer = studio
            .enter("change", "pw-change")
            .await
            .map(|_| "signed in");
        println!(
            "{way}: a password that has to be changed: {:?}",
            answer.map_err(|e| e.code)
        );
    }
}

/// Step 4: 130 groups where a search without pages ends at 100, and the two
/// ways to the groups of a person.
#[tokio::test]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn every_page_of_the_groups_is_read() {
    for more in ["page_size = 50\n", "page_size = 100\n", ""] {
        let studio = Studio::with_directory(&keys(GOOD, &format!("{GROUPS}{more}"))).await;
        let groups = studio
            .enter("bob", "pw-bob")
            .await
            .map(|d| d.session.groups);
        println!("step 4: {more:?}: {:?}", groups.as_ref().map(Vec::len));
        if !more.is_empty() {
            let groups = groups.unwrap();
            assert_eq!(groups.len(), 130);
            assert_eq!(groups[129], "group-130");
        }
    }
    let studio = Studio::with_directory(&keys(GOOD, "")).await;
    let done = studio.enter("bob", "pw-bob").await.unwrap();
    assert_eq!(done.session.groups.len(), 130);
    let hex: String = UUID.bytes().map(|b| format!("{b:02x}")).collect();
    studio.enter("ana", "pw-ana").await.unwrap();
    assert!(studio.holds(&format!("localhost|{hex}")));
}

/// How a name may be written, and that guesses under all of them count as
/// guesses at one person.
#[tokio::test]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn all_spellings_of_a_name_share_their_guesses() {
    let ways = [
        "jose",
        " jose",
        "jose  ",
        "JOSE",
        "\u{ff4a}\u{ff4f}se",
        "jos\u{e9}",
        "JOS\u{c9}",
        "jose\u{301}",
        "\u{1d423}ose",
    ];
    let studio = Studio::with_directory(&keys(GOOD, "")).await;
    let mut known = 0;
    for (at, name) in ways.iter().enumerate() {
        let from = origin(&format!("198.51.100.{at}"));
        let password = Secret::new("pw-jose");
        let done = studio
            .auth
            .sign_in_ldap(name, password, Browser::default(), from);
        let answer = done.await.map(|d| d.session.user_id).map_err(|e| e.code);
        known += usize::from(answer.is_ok());
        println!("{name:?}: {answer:?}");
    }
    assert!(known > 5, "{known}");
    let before = binds_of("good", "uid=jose");
    for name in ways {
        let refused = code(studio.enter(name, "wrong").await);
        println!("{name:?} with a wrong password: {refused:?}");
    }
    assert_eq!(binds_of("good", "uid=jose") - before, 5);
}

/// A search for groups that has no answer signs nobody in, and the probe says
/// so before. It finds no fault with an account of few rights.
#[tokio::test]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn the_probe_and_a_sign_in_agree() {
    let probe = async |keys: &str| probe_directory(&config(keys)).await.unwrap();
    for base in ["ou=elsewhere", "ou=group"] {
        let keys = keys(GOOD, &GROUPS.replace("ou=groups", base));
        let studio = Studio::with_directory(&keys).await;
        assert_eq!(code(studio.enter("ana", "pw-ana").await), AWAY, "{base}");
        let why = probe(&keys).await.unwrap_err().why;
        println!("{base}: {why}");
        assert!(why.contains("auth.ldap.group_base"), "{why}");
    }
    probe(&keys(GOOD, GROUPS)).await.unwrap();
    let least = keys(GOOD, "")
        .replace("cn=studio", "cn=least")
        .replace("user_base = \"", "user_base = \"ou=people,");
    probe(&least).await.unwrap();
    let studio = Studio::with_directory(&least).await;
    studio.enter("ana", "pw-ana").await.unwrap();
}

/// Step 10: 200 answers for a name that nobody has and 200 for a wrong
/// password, without the floor and with it. The two names take turns, so that
/// whatever else the host does is the same for both.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs an OpenLDAP, tests/e2e/ldap.sh"]
async fn the_floor_hides_which_names_exist() {
    const NAMES: [&str; 2] = ["nobody", "bob"];
    let keys = keys(GOOD, "");
    let ldap = config(&keys).auth.ldap.unwrap();
    let directory = Directory::open(&ldap).unwrap();
    let studio = Studio::with_directory(&keys).await;
    let (mut without, mut with) = ([const { Vec::new() }; 2], [const { Vec::new() }; 2]);
    for turn in 0..200_u32 {
        for (at, name) in NAMES.into_iter().enumerate() {
            let began = Instant::now();
            let judged = async {
                let found = directory.find(name).await?;
                directory.judge(found, name, &Secret::new("wrong")).await
            };
            let judged = judged.await;
            without[at].push(began.elapsed());
            assert_eq!(code(judged), WRONG);
            // One name from one address would be slowed down.
            let from = origin(&format!("10.0.{turn}.1"));
            let began = Instant::now();
            let refused =
                studio
                    .auth
                    .sign_in_ldap(name, Secret::new("wrong"), Browser::default(), from);
            assert_eq!(code(refused.await), WRONG);
            with[at].push(began.elapsed());
        }
    }
    let mut middles = Vec::new();
    for (floor, both) in [("without the floor", without), ("with the floor", with)] {
        for (name, mut times) in NAMES.into_iter().zip(both) {
            times.sort_unstable();
            println!(
                "step 10: {name}, {floor}: smallest {:?}, middle {:?}, p95 {:?}, largest {:?}",
                times[0], times[100], times[190], times[199]
            );
            middles.push(times[100]);
        }
    }
    let apart = middles[2].abs_diff(middles[3]);
    assert!(apart < Duration::from_millis(20), "{middles:?}");
}
