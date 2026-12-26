//! The launch policy as administrators see it, and as others do not
//! (AT-EXTN-04-4, NT-EXTN-04).

mod common;

use common::{Studio, browser, program};
use openseat_studio_types::audit::Outcome;
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::Config;
use openseat_studio_types::policy::{Effect, Fact, Policy, Rule};
use serde_json::{Value, json};

const GET: &str = "/api/v1/policy";
const EXPLAIN: &str = "/api/v1/policy/explain";

fn rule(id: &str, effect: Effect, fact: Option<(Fact, &str)>) -> Rule {
    let mut stated = json!({ "id": id, "effect": effect, "reason": format!("why {id}") });
    if let Some((fact, value)) = fact {
        stated[fact.as_str()] = json!(value);
    }
    Rule {
        id: id.into(),
        effect,
        reason: format!("why {id}"),
        matches: fact
            .map(|(f, v)| (f, vec![v.to_owned()]))
            .into_iter()
            .collect(),
        stated,
    }
}

fn with_policy(config: &mut Config) {
    let rules = vec![
        rule("all", Effect::Permit, None),
        rule("not-ana", Effect::Forbid, Some((Fact::User, "ana"))),
    ];
    config.policy = Some(Policy::new(1, rules));
}

fn asked(user: &str) -> Value {
    let mut body = common::running::start_body();
    body["user"] = json!(user);
    body
}

#[tokio::test]
async fn at_extn_04_4_an_administrator_asks_what_would_be_decided() {
    let studio = Studio::prepare(with_policy).await;
    let adm = studio.person("adm", true).await;
    studio.person("ana", false).await;
    let policy = studio.ask(browser(&adm, "GET", GET)).await.json();
    assert_eq!(policy["configured"], true);
    assert_eq!(policy["policy_version"], 1);
    assert_eq!(policy["rules"][1]["user"], "ana");
    let digest = policy["policy_digest"].as_str().unwrap().to_owned();
    assert!(digest.starts_with("sha256:"));

    let reply = studio
        .ask(browser(&adm, "POST", EXPLAIN).with(asked("ana")))
        .await;
    assert_eq!(reply.status, 200, "{}", reply.json());
    let denied = reply.json();
    assert_eq!(denied["configured"], true);
    assert_eq!(denied["effect"], "deny");
    assert_eq!(denied["reason_code"], "policy.forbidden");
    assert_eq!(
        denied["determining_rules"],
        json!([{ "id": "not-ana", "reason": "why not-ana" }])
    );
    assert_eq!(denied["policy_digest"], json!(digest));
    assert_eq!(denied["facts"]["user"], "ana");
    assert_eq!(denied["facts"]["roles"], json!(["user"]));
    let token = studio.token(&adm, &[Scope::Admin]).await;
    let reply = studio
        .ask(program(&token, "POST", EXPLAIN).with(asked("adm")))
        .await;
    assert_eq!(reply.json()["effect"], "permit");
    assert_eq!(reply.json()["determining_rules"][0]["id"], "all");

    let events = studio.events(&["policy.explained"]).await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].detail["effect"], "deny");
    assert_eq!(events[0].detail["determining_rules"], json!(["not-ana"]));
    assert_eq!(events[0].detail["policy_digest"], json!(digest));
    assert_eq!(events[0].detail.len(), 4);
    assert!(events.iter().all(|e| e.subject.id.is_none()));
    // Nothing was started and no launch was decided.
    let others = studio.events(&["policy.decided", "session.launched"]).await;
    assert!(others.is_empty());
}

#[tokio::test]
async fn at_extn_04_4_nobody_else_learns_whether_a_policy_stands() {
    let mut answers = Vec::new();
    for change in [with_policy, |_: &mut Config| {}] {
        let studio = Studio::prepare(change).await;
        let (ana, adm) = (
            studio.person("ana", false).await,
            studio.person("adm", true).await,
        );
        let own = studio.token(&ana, &[Scope::Read, Scope::Session]).await;
        let read = studio.token(&adm, &[Scope::Read]).await;
        for ask in [
            browser(&ana, "GET", GET),
            browser(&ana, "POST", EXPLAIN).with(asked("ana")),
            browser(&ana, "POST", EXPLAIN).with(json!({ "no": "sense" })),
            program(&own, "POST", EXPLAIN).with(asked("ana")),
            program(&read, "GET", GET),
            program(&read, "POST", EXPLAIN).with(asked("ana")),
        ] {
            let reply = studio.ask(ask).await;
            assert_eq!(reply.status, 403);
            answers.push(reply.without_id());
        }
        let events = studio.events(&["policy.explained"]).await;
        assert_eq!(events.len(), 4);
        assert!(events.iter().all(|e| e.outcome == Outcome::Denied));
        assert_eq!(events[0].reason.as_deref(), Some("access.denied"));
    }
    let (with, without) = answers.split_at(answers.len() / 2);
    assert_eq!(with, without);
}

#[tokio::test]
async fn at_extn_04_4_without_a_policy_there_is_no_decision() {
    let studio = Studio::prepare(|_| {}).await;
    let adm = studio.person("adm", true).await;
    let policy = studio.ask(browser(&adm, "GET", GET)).await;
    assert_eq!(policy.json(), json!({ "configured": false }));
    let reply = studio
        .ask(browser(&adm, "POST", EXPLAIN).with(asked("adm")))
        .await;
    assert_eq!(reply.json(), json!({ "configured": false }));
    let events = studio.events(&["policy.explained"]).await;
    assert_eq!(events[0].reason.as_deref(), Some("no_policy"));
    assert_eq!(events[0].outcome, Outcome::Success);
    assert!(events[0].detail.is_empty());
}

/// What the question names wrongly is refused, and that is told too.
#[tokio::test]
async fn a_question_about_nothing_is_refused() {
    let studio = Studio::prepare(with_policy).await;
    let adm = studio.person("adm", true).await;
    let mut other = asked("adm");
    other["session_type"] = json!("nothing");
    let mut more = asked("adm");
    more["home"] = json!({ "kind": "user" });
    for (body, code) in [
        (asked("nobody"), "request.invalid"),
        (other, "session_type.unknown"),
        (more, "request.invalid"),
    ] {
        let reply = studio.ask(browser(&adm, "POST", EXPLAIN).with(body)).await;
        assert_eq!(reply.code(), code);
        let events = studio.events(&["policy.explained"]).await;
        let last = events.last().unwrap();
        assert_eq!(last.outcome, Outcome::Denied);
        assert_eq!(last.reason.as_deref(), Some(code));
    }
}
