//! What administrators see of people and sessions, over the real parts: the
//! resource use (OPS-01), the events of their reads, and that nobody else
//! sees anything (AT-ADMN-01, AT-INTF-03).

mod common;

use common::{Person, Studio, browser, program};
use openseat_studio_server::usage::{SAMPLE_EVERY, Usage};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::Config;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::launcher::{BackendKind, Established, Protection};
use openseat_studio_types::names;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// The control groups of a host, as files.
struct Groups(std::path::PathBuf);

impl Groups {
    fn of(studio: &mut Studio) -> Self {
        let dir = studio.dir.join("groups");
        std::fs::create_dir(&dir).unwrap();
        let clock = studio.app.clock.clone();
        studio.app.usage = Arc::new(Usage::below(dir.clone(), clock));
        Self(dir)
    }

    /// A session has used so many microseconds and holds so many bytes.
    async fn write(&self, studio: &Studio, session: SessionId, cpu: u64, memory: u64) {
        let session = studio.app.store.session(session).await.unwrap().unwrap();
        let unit = names::session_unit(&session.handle.object_name(session.generation));
        let dir = self.0.join(unit);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cpu.stat"), format!("usage_usec {cpu}\n")).unwrap();
        std::fs::write(dir.join("memory.current"), format!("{memory}\n")).unwrap();
        std::fs::write(dir.join("pids.current"), "4\n").unwrap();
    }
}

async fn change(studio: &Studio, session: SessionId, change: &str) {
    let sql = format!("UPDATE sessions SET {change} WHERE id = '{session}'");
    studio
        .store
        .seed(Box::leak(sql.into_boxed_str()))
        .await
        .unwrap();
}

fn find(items: &[Value], id: impl ToString) -> Value {
    let id = id.to_string();
    let found = items.iter().find(|item| item["id"] == id.as_str());
    found.unwrap_or_else(|| panic!("no {id}")).clone()
}

fn second_backend(config: &mut Config) {
    let mut away = config.backends[0].clone();
    away.name = "away".into();
    away.default = false;
    away.kind = BackendKind::External;
    config.backends.push(away);
}

async fn people(studio: &Studio) -> (Person, Person, Person) {
    (
        studio.person("ana", false).await,
        studio.person("bob", false).await,
        studio.person("adm", true).await,
    )
}

#[tokio::test]
async fn at_admn_01_2_resource_use_is_what_was_read() {
    let mut studio = Studio::prepare(second_backend).await;
    let groups = Groups::of(&mut studio);
    let (ana, bob, adm) = people(&studio).await;
    let (one, two) = (studio.running(&ana).await, studio.running(&ana).await);
    let (read, away) = (studio.running(&bob).await, studio.running(&bob).await);
    let stopped = studio.running(&bob).await;
    change(
        &studio,
        away,
        "backend = 'away', spec = json_set(spec, '$.backend', 'away')",
    )
    .await;
    change(&studio, stopped, "state = 'stopped'").await;
    for (session, used) in [(one, 0), (two, 0), (read, 0)] {
        groups.write(&studio, session, used, 100).await;
    }
    studio.app.usage.sample();
    studio.time.advance(SAMPLE_EVERY);
    for (session, used) in [(one, 30_000_000), (two, 3_000_000), (read, 60_000_000)] {
        groups.write(&studio, session, used, 200).await;
    }
    studio.app.usage.sample();
    let at = studio.app.clock.now().to_string();

    let sessions = studio.ask(browser(&adm, "GET", "/api/v1/sessions")).await;
    let sessions = sessions.items();
    assert_eq!(
        find(&sessions, one)["resource_use"],
        json!({"cpu": 1000, "memory": 200, "processes": 4, "source_backend": "host",
            "sampled_at": at, "stale": false})
    );
    assert_eq!(find(&sessions, two)["resource_use"]["cpu"], 100);
    assert_eq!(find(&sessions, one)["owner_name"], "ana");
    let none = |backend: &str, reason: &str| {
        json!({"cpu": "unknown", "memory": "unknown", "processes": "unknown",
            "source_backend": backend, "sampled_at": null, "stale": false, "reason": reason})
    };
    let of = |id| find(&sessions, id)["resource_use"].clone();
    assert_eq!(of(away), none("away", "no_readback"));
    assert_eq!(of(stopped), none("host", "not_running"));

    let users = studio
        .ask(browser(&adm, "GET", "/api/v1/users"))
        .await
        .items();
    let of = |who: &Person| find(&users, who.id)["resource_use"].clone();
    let whole = of(&ana);
    assert_eq!(whole["cpu"], 1100);
    assert_eq!(
        (&whole["memory"], &whole["processes"]),
        (&json!(400), &json!(8))
    );
    assert_eq!(
        (&whole["running"], &whole["sampled_at"]),
        (&json!(2), &json!(at))
    );
    // One of the two of bob cannot be read: no sum, and its name.
    let part = of(&bob);
    assert_eq!(
        (&part["cpu"], &part["running"]),
        (&json!("unknown"), &json!(2))
    );
    assert_eq!(
        part["unread"],
        json!([{"session": away, "source_backend": "away", "reason": "no_readback"}])
    );
    assert_eq!(of(&adm)["reason"], "not_running");
    let path = format!("/api/v1/users/{}", ana.id);
    let user = studio.ask(browser(&adm, "GET", &path)).await;
    assert_eq!(user.json()["resource_use"], whole);

    // An old sample keeps its time and loses its numbers.
    studio.time.advance(Duration::from_secs(121));
    let sessions = studio.ask(browser(&adm, "GET", "/api/v1/sessions")).await;
    let old = find(&sessions.items(), one)["resource_use"].clone();
    assert_eq!(old["memory"], "unknown");
    assert_eq!(
        (&old["stale"], &old["sampled_at"]),
        (&json!(true), &json!(at))
    );
    assert_eq!(old["reason"], "stale");
}

#[tokio::test]
async fn the_owner_is_named_to_an_administrator_alone() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, _, adm) = people(&studio).await;
    let session = studio.running(&ana).await;
    let path = format!("/api/v1/sessions/{session}");
    let own = studio.ask(browser(&ana, "GET", &path)).await.json();
    assert_eq!(own["resource_use"]["reason"], "not_sampled");
    assert!(own.get("owner_name").is_none());
    let list = studio.ask(browser(&ana, "GET", "/api/v1/sessions")).await;
    assert!(list.items()[0].get("owner_name").is_none());
    let seen = studio.ask(browser(&adm, "GET", &path)).await.json();
    assert_eq!(seen["owner_name"], "ana");

    // A token without the scope of an administrator sees its own alone.
    studio.running(&adm).await;
    let token = studio.token(&adm, &[Scope::Read]).await;
    let list = studio.ask(program(&token, "GET", "/api/v1/sessions")).await;
    assert_eq!(list.items().len(), 1);
}

/// What was written since the last time it was asked for.
struct Log(usize);

impl Log {
    async fn more(&mut self, studio: &Studio) -> Vec<Value> {
        let all = studio.events(&[]).await;
        let new = all[self.0..].iter();
        let new = new.map(|event| serde_json::to_value(event).unwrap());
        let new: Vec<Value> = new.collect();
        self.0 = all.len();
        new
    }

    async fn kinds(&mut self, studio: &Studio) -> Vec<String> {
        let more = self.more(studio).await;
        let word =
            |event: &Value| format!("{} {}", event["kind"], event["outcome"]).replace('"', "");
        more.iter().map(word).collect()
    }
}

/// AT-ADMN-01-3, AT-INTF-03-2: each read of a page is in the log, and so is
/// each refusal, which says nothing about what exists.
#[tokio::test]
async fn at_admn_01_3_the_pages_write_what_was_read() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bob, adm) = people(&studio).await;
    let (of_bob, own) = (studio.running(&bob).await, studio.running(&adm).await);
    let mut log = Log(0);
    log.more(&studio).await;
    for (path, kinds) in [
        ("/admin/users".to_owned(), &["user.viewed success"][..]),
        (
            format!("/admin/sessions/{of_bob}"),
            &["session.viewed success"],
        ),
        (format!("/admin/sessions/{own}"), &[]),
        ("/admin/sessions".to_owned(), &["session.listed success"]),
        ("/admin/audit".to_owned(), &["audit.viewed success"]),
    ] {
        let page = studio.ask(browser(&adm, "GET", &path)).await;
        assert_eq!(page.status, 200, "{path}: {}", page.text);
        let written = log.kinds(&studio).await;
        for kind in kinds {
            assert!(written.iter().any(|k| k == kind), "{path}: {written:?}");
        }
        assert!(!kinds.is_empty() || !written.contains(&"session.viewed success".to_owned()));
    }

    // Nobody else gets a page, and the answer is one and the same.
    let mut answers = Vec::new();
    for path in [
        "/admin/users".to_owned(),
        "/admin/sessions".to_owned(),
        format!("/admin/sessions/{of_bob}"),
        format!("/admin/sessions/{}", SessionId::new()),
        "/admin/policy".to_owned(),
        "/admin/session-types".to_owned(),
        "/admin/audit".to_owned(),
        "/admin/operations".to_owned(),
    ] {
        let page = studio.ask(browser(&ana, "GET", &path)).await;
        assert_eq!(page.status, 403, "{path}");
        assert!(page.text.contains("access.denied"));
        assert!(!page.text.contains("bob") && !page.text.contains(&of_bob.to_string()));
        answers.push(page.text.len());
        let written = log.kinds(&studio).await;
        // The log keeps the refused read of itself. That of a list by who is
        // no administrator has no event.
        let expected: &[&str] = if path == "/admin/audit" {
            &["audit.viewed denied"]
        } else {
            &[]
        };
        assert_eq!(written, expected, "{path}");
    }
    assert!(
        answers.windows(2).all(|two| two[0] == two[1]),
        "{answers:?}"
    );

    // What a stop and a deletion by an administrator write is in `whole.rs`.
    // Who may not stop it is written down.
    let stop = format!("/api/v1/sessions/{of_bob}/stop");
    assert_eq!(studio.ask(browser(&ana, "POST", &stop)).await.status, 403);
    assert_eq!(log.kinds(&studio).await, ["session.stopped denied"]);
}

/// AT-ADMN-01-1: the page has the values of the API, and nothing secret.
#[tokio::test]
async fn at_admn_01_1_the_page_and_the_api_agree() {
    let mut studio = Studio::prepare(|_| {}).await;
    let groups = Groups::of(&mut studio);
    let (_, bob, adm) = people(&studio).await;
    let session = studio.running(&bob).await;
    let token = studio.token(&bob, &[Scope::Read]).await;
    groups.write(&studio, session, 0, 340 << 20).await;
    studio.app.usage.sample();
    studio.time.advance(SAMPLE_EVERY);
    groups.write(&studio, session, 37_500_000, 340 << 20).await;
    studio.app.usage.sample();
    let user = format!("/admin/users/{}", bob.id);
    let one = format!("/admin/sessions/{session}");
    for path in ["/admin/users", "/admin/sessions", &user, &one] {
        let page = studio.ask(browser(&adm, "GET", path)).await;
        assert_eq!(page.status, 200, "{path}: {}", page.text);
        for part in ["1.25", "340 MiB", "bob"] {
            assert!(page.text.contains(part), "{path}: {part}");
        }
        for secret in [token.as_str(), "a good password", "argon2", "agent_secret"] {
            assert!(!page.text.contains(secret), "{path}: {secret}");
        }
    }
    let api = studio.ask(browser(&adm, "GET", "/api/v1/sessions")).await;
    assert_eq!(api.items()[0]["resource_use"]["cpu"], 1250);
}

/// What the policy answers and writes is in `policy.rs`. Here are the pages
/// of a Studio that has none.
#[tokio::test]
async fn at_admn_01_4_the_pages_of_a_studio_without_a_policy() {
    let studio = Studio::prepare(|_| {}).await;
    let (_, _, adm) = people(&studio).await;
    let page = studio.ask(browser(&adm, "GET", "/admin/policy")).await;
    assert!(page.text.contains("No policy is present"), "{}", page.text);
    for path in ["/admin/session-types", "/admin/operations"] {
        let page = studio.ask(browser(&adm, "GET", path)).await;
        assert_eq!(page.status, 200, "{path}: {}", page.text);
    }
    // Every state of the operations page is one that the server tells.
    let page = studio.ask(browser(&adm, "GET", "/admin/operations")).await;
    let sections = page.text.split("<section ").skip(1);
    let sections: Vec<_> = sections.collect();
    for (section, title) in sections.iter().zip([
        "Store",
        "Last backup",
        "Telemetry",
        "What would need the network",
        "Objects without a session",
    ]) {
        assert!(section.contains(title), "{title}: {section}");
        assert!(section.contains("<dl>"), "{title}: {section}");
    }
    assert_eq!(sections.len(), 5);
}

/// AT-INTF-03-4: an export is in the log, also of a range without events.
#[tokio::test]
async fn at_intf_03_4_an_empty_range_is_an_empty_file() {
    let studio = Studio::prepare(|_| {}).await;
    let (_, _, adm) = people(&studio).await;
    let range = "since=2001-01-01T00:00:00.000Z&until=2001-01-02T00:00:00.000Z";
    let path = format!("/api/v1/audit-events/export?{range}");
    let file = studio.ask(browser(&adm, "GET", &path)).await;
    assert_eq!((file.status, file.text.as_str()), (200, ""));
    assert_eq!(studio.events(&["audit.exported"]).await.len(), 1);
}

/// AT-ADMN-01-1: the page leaves out nothing that the API lists.
#[tokio::test]
async fn at_admn_01_1_all_sessions_are_all_that_the_api_lists() {
    let studio = Studio::prepare(|_| {}).await;
    let (_, bob, adm) = people(&studio).await;
    let gone = studio.running(&bob).await;
    change(&studio, gone, "state = 'deleted'").await;
    let api = studio.ask(browser(&adm, "GET", "/api/v1/sessions")).await;
    assert_eq!(api.items().len(), 1);
    let page = studio.ask(browser(&adm, "GET", "/admin/sessions")).await;
    assert!(page.text.contains(&gone.to_string()), "{}", page.text);
}

/// WEB-01: the question names the token that the form would revoke, and there
/// is none about a token of somebody else.
#[tokio::test]
async fn the_question_about_a_token_is_about_one_of_the_person() {
    let studio = Studio::prepare(|config| config.auth.max_tokens_per_user = 300).await;
    let (ana, bob, adm) = people(&studio).await;
    // `oss_ID_SECRET`, where either can hold the sign `_` too.
    let id = |token: &str| token["oss_".len()..][..8].to_owned();
    let of_ana = id(&studio.token(&ana, &[Scope::Read]).await);
    let ask = |token: &str| format!("/admin/users/{}?confirm=revoke&of={token}", bob.id);
    let page = studio.ask(browser(&adm, "GET", &ask(&of_ana))).await;
    assert_eq!(page.status, 403, "{}", page.text);
    assert!(!page.text.contains("_method"));

    // One behind the first page of a long list is named too.
    let mut of_bob = Vec::new();
    for _ in 0..201 {
        of_bob.push(id(&studio.token(&bob, &[Scope::Read]).await));
    }
    for token in [&of_bob[0], &of_bob[200]] {
        let page = studio.ask(browser(&adm, "GET", &ask(token))).await;
        assert_eq!(page.status, 200, "{}", page.text);
        assert!(page.text.contains(&format!("a test <code>{token}</code>")));
    }

    // What is revoked needs no question.
    let revoke = format!("/api/v1/tokens/{}", of_bob[0]);
    let done = studio.ask(browser(&adm, "DELETE", &revoke)).await;
    assert_eq!(done.status, 204);
    let page = studio.ask(browser(&adm, "GET", &ask(&of_bob[0]))).await;
    assert_eq!(page.status, 303);
    assert_eq!(page.headers["location"], format!("/admin/users/{}", bob.id));
}

/// OPS-02, AT-INTF-03-3: what an external backend says is called a claim also
/// where it gives no evidence. That it says nothing is no claim of it.
#[tokio::test]
async fn at_intf_03_3_a_claim_without_evidence_is_a_claim() {
    let studio = Studio::prepare(|config| {
        config.backends[0].kind = BackendKind::External;
    })
    .await;
    let (_, _, adm) = people(&studio).await;
    studio.host.claim(
        Protection::PeerIsolation,
        Established::Partial,
        "",
        "only between machines",
    );
    let evidence = async || {
        let path = "/api/v1/admin/backends";
        let items = studio.ask(browser(&adm, "GET", path)).await.items();
        let all = items[0]["protections"].as_array().unwrap().clone();
        let one = all.into_iter().find(|p| p["name"] == "peer_isolation");
        one.unwrap()["evidence"].as_str().unwrap().to_owned()
    };
    assert_eq!(evidence().await, "Claim of the backend, without evidence");
    let page = studio.ask(browser(&adm, "GET", "/admin/session-types"));
    let page = page.await;
    assert!(
        page.text.contains("Claim of the backend, without evidence"),
        "{}",
        page.text
    );
    let code = openseat_studio_types::error::ErrorCode::LauncherUnavailable;
    studio.host.fail("capabilities", code, None);
    assert_eq!(evidence().await, "");
}

/// WEB-01: a browser that asks for the file gets a page where it is refused,
/// and a program gets what it always gets.
#[tokio::test]
async fn a_refused_export_is_a_page() {
    const EXPORT: &str = "/api/v1/audit-events/export";
    const HTML: &str = "text/html,*/*;q=0.8";
    let studio = Studio::prepare(|_| {}).await;
    let (ana, _, adm) = people(&studio).await;
    let wrong = format!("{EXPORT}?kind=bogus");
    let page = studio.ask(browser(&adm, "GET", &wrong).header("accept", HTML));
    let page = page.await;
    assert_eq!(page.status, 400);
    assert_eq!(page.headers["content-type"], "text/html; charset=utf-8");
    assert!(page.text.contains("/errors/request.invalid"));
    let page = studio.ask(browser(&ana, "GET", EXPORT).header("accept", HTML));
    assert!(page.await.text.contains("/errors/access.denied"));

    // The sign-in ended between the step and the button.
    let mut late = adm.clone();
    late.cookie = format!("{}={}", names::SESSION_COOKIE, "d".repeat(43));
    let page = studio.ask(browser(&late, "GET", EXPORT).header("accept", HTML));
    let page = page.await;
    assert_eq!(page.status, 401);
    assert!(
        page.text.contains(r#"href="/auth/sign-in""#),
        "{}",
        page.text
    );

    let program = studio.ask(browser(&adm, "GET", &wrong)).await;
    assert_eq!(program.code(), "request.invalid");
    let file = studio.ask(browser(&adm, "GET", EXPORT).header("accept", HTML));
    let file = file.await;
    assert_eq!(file.status, 200);
    assert_eq!(file.headers["content-type"], "application/x-ndjson");

    // The step before it takes no range that the export refuses.
    for range in [
        "kind=bogus",
        "outcome=bogus",
        "subject_kind=bogus",
        "reason=%00",
    ] {
        let step = format!("/admin/audit?export=1&{range}");
        let page = studio.ask(browser(&adm, "GET", &step).header("accept", HTML));
        let page = page.await;
        assert_eq!(page.status, 400, "{range}: {}", page.text);
        assert!(!page.text.contains(EXPORT), "{range}");
    }
}
