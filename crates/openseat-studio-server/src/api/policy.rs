//! The launch policy, for administrators (POLC-03, API-05): what stands, and
//! what it would say about a start.

use super::request::invalid;
use super::{Answer, Call, json};
use crate::App;
use crate::catalogue::Person;
use crate::lifecycle::with_decision;
use openseat_studio_store::model::Page;
use openseat_studio_types::api::{
    DeterminingRule, ExplainPolicy, ExplainedDecision, LoadedPolicy, PolicyAnswer, PolicyView,
    StartSession,
};
use openseat_studio_types::audit::{AuditKind, Outcome};
use openseat_studio_types::authz::Target;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::policy::{Decision, Facts, Policy};

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    match call.operation.id {
        "policy.get" => {
            call.authorize(app, Target::None)?;
            call.query(&[], &[])?;
            json(&view(app.config.policy.as_ref()))
        }
        "policy.explain" => match explain(app, &call).await {
            Ok(answer) => Ok(answer),
            Err(error) => {
                let refused = call.event(AuditKind::PolicyExplained, Outcome::Denied);
                let refused = refused.because(error.code);
                app.store.record(vec![refused], app.clock.now()).await?;
                Err(error)
            }
        },
        id => Err(Error::unfinished(&format!("The operation {id}"))),
    }
}

fn view(policy: Option<&Policy>) -> PolicyView {
    PolicyView {
        configured: policy.is_some(),
        policy: policy.map(|policy| LoadedPolicy {
            policy_version: policy.version,
            rules: policy.rules.iter().map(|r| r.stated.clone()).collect(),
            policy_digest: policy.digest.clone(),
        }),
    }
}

/// Decides as a start would, and starts nothing. No host is asked, so what
/// it has not installed plays no part.
async fn explain(app: &App, call: &Call) -> Result<Answer> {
    call.authorize(app, Target::None)?;
    call.query(&[], &[])?;
    let asked: ExplainPolicy = call.json().await?;
    let one = Page {
        after: None,
        limit: 1,
    };
    let mut found = app.store.users(Some(asked.user), None, one).await?;
    let user = found
        .pop()
        .ok_or_else(|| invalid("There is no user of this name."))?;
    let who = Person {
        name: &user.name,
        groups: &user.external_groups,
        administrator: user.administrator,
    };
    let start = StartSession {
        session_type: asked.session_type,
        environment: asked.environment,
        resource_profile: asked.resource_profile,
        backend: asked.backend,
        home: None,
    };
    let spec = app.catalogue.choose(who, user.id, &start)?;
    let event = call.event(AuditKind::PolicyExplained, Outcome::Success);
    let (event, decision) = match &app.config.policy {
        None => (event.because("no_policy"), None),
        Some(policy) => {
            let facts = app.catalogue.facts(who, &spec);
            let decision = policy.decide(facts.as_ref());
            let shown = shown(policy, &decision, facts.as_ref());
            (with_decision(event, &decision), Some(shown))
        }
    };
    app.store.record(vec![event], app.clock.now()).await?;
    json(&PolicyAnswer {
        configured: decision.is_some(),
        decision,
    })
}

fn shown(policy: &Policy, decision: &Decision, facts: Option<&Facts>) -> ExplainedDecision {
    let deciding = policy
        .rules
        .iter()
        .filter(|r| decision.rules.contains(&r.id));
    ExplainedDecision {
        effect: decision.effect().to_owned(),
        reason_code: decision.reason.as_str().to_owned(),
        determining_rules: deciding
            .map(|r| DeterminingRule {
                id: r.id.clone(),
                reason: r.reason.clone(),
            })
            .collect(),
        facts: facts.map(Facts::to_json),
        policy_digest: decision.digest.clone(),
    }
}
