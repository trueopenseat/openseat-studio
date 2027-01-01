//! `/admin/policy`: the launch policy as it is loaded, and what it would say
//! about a start. Nothing here changes it: it is a file of the operator.

use super::{Area, Desk, choices, code, fact, field, json, text};
use crate::web::html::{Html, Icon, html};
use crate::web::page::Form;
use crate::web::sessions::Titles;
use crate::web::visit::{Page, Visit};
use openseat_studio_types::api::{LoadedPolicy, PolicyAnswer, PolicyView};
use openseat_studio_types::error::Result;
use serde_json::{Map, Value};

const POLICY: &str = "/api/v1/policy";
/// How the digest of a policy is made.
const ALGORITHM: &str = "SHA-256 over canonical JSON";

pub async fn page(visit: &Visit) -> Page {
    let desk = Desk::open(visit, Some(POLICY)).await?;
    let view: PolicyView = visit.get(POLICY).await?;
    let titles = Titles::read(visit).await;
    let loaded = match &view.policy {
        Some(policy) => loaded(policy),
        None => html!(
            r#"<div class="card empty"><h2>No policy is present</h2><p>Everybody may start what the configuration offers them. A policy is a file that the operator names in the configuration.</p></div>"#
        ),
    };
    let body = html!(
        r#"<div class="top"><h1>Launch policy</h1></div>
{loaded}
<section class="card panel" aria-labelledby="try"><h2 id="try">Try a start</h2>
<p class="help">It shows what the policy says about a start and which rules decide. Nothing is started, and the question is kept in the audit log.</p>{form}</section>"#,
        loaded = loaded,
        form = try_form(&desk, &titles),
    );
    desk.show(Area::Policy, "Launch policy", &body)
}

fn digest(digest: &str) -> Html {
    html!(
        r#"{code}<span class="mt">{algorithm}</span>"#,
        code = code(digest),
        algorithm = ALGORITHM,
    )
}

fn loaded(policy: &LoadedPolicy) -> Html {
    let rules: Html = policy.rules.iter().map(rule).collect();
    let rules = if rules.is_empty() {
        html!(r#"<p class="quiet">It has no rules, so it refuses every start.</p>"#)
    } else {
        html!("<ol>{rules}</ol>", rules = rules)
    };
    html!(
        r#"<div class="card"><header><h2>What is loaded</h2></header><dl>{version}{digest}</dl></div>
<section class="card" aria-labelledby="rules"><header><h2 id="rules">Rules, in the order of the file</h2></header>{rules}</section>"#,
        version = fact("Version", &text(&policy.policy_version.to_string())),
        digest = fact("Digest", &digest(&policy.policy_digest)),
        rules = rules,
    )
}

/// One rule as the file states it.
fn rule(stated: &Value) -> Html {
    let word = |name| stated.get(name).and_then(Value::as_str).unwrap_or_default();
    let rest: Map<String, Value> = stated
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| !matches!(name.as_str(), "id" | "effect" | "reason"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    html!(
        r#"<li class="li"><div class="x"><span class="nm">{id}</span><span class="mt">{reason}</span></div>{effect}{rest}</li>"#,
        id = word("id"),
        reason = word("reason"),
        effect = effect(word("effect")),
        rest = (!rest.is_empty()).then(|| json(&Value::Object(rest))),
    )
}

fn effect(word: &str) -> Html {
    html!(
        r#"<span class="state" data-state="{word}">{word}</span>"#,
        word = word
    )
}

fn try_form(desk: &Desk<'_>, titles: &Titles) -> Html {
    let config = &desk.visit.site.app.config;
    let form = Form {
        action: format!("{POLICY}/explain"),
        csrf: &desk.csrf,
        method: None,
        once: false,
        class: "",
    };
    let select = |id: &'static str, name: &'static str, label: &'static str, options: Html| {
        let control = html!(
            r#"<select id="{id}" name="{name}">{options}</select>"#,
            id = id,
            name = name,
            options = options
        );
        field(id, label, &control)
    };
    let usual = "the usual one";
    let same = |name| (name, name);
    let presets: Html = config
        .presets
        .iter()
        .map(|p| html!(r#"<option value="{n}">{n}</option>"#, n = p.name))
        .collect();
    let types = config.session_types.iter().map(|name| {
        let known = titles.types.iter().find(|t| t.name == *name);
        (name.as_str(), known.map_or(name.as_str(), |t| &t.title))
    });
    form.around(&html!(
        r#"<div class="fields">{user}{preset}{kind}{profile}{backend}</div><input type="hidden" name="environment.kind" value="preset">
<div class="actions"><button class="p">{icon}Ask the policy</button></div>"#,
        user = field(
            "user",
            "Name of the person",
            &html!(
                r#"<input id="user" name="user" required autocomplete="off" autocapitalize="none" spellcheck="false">"#
            )
        ),
        preset = select("preset", "environment.name", "Preset", presets),
        kind = select("kind", "session_type", "Session type", choices("", usual, types)),
        profile = select(
            "profile",
            "resource_profile",
            "Resource profile",
            choices("", usual, config.profiles.iter().map(|p| same(p.name.as_str())))
        ),
        backend = select(
            "backend",
            "backend",
            "Backend",
            choices("", usual, config.backends.iter().map(|b| same(b.name.as_str())))
        ),
        icon = Icon::Shield,
    ))
}

/// The answer to the form: the decision as data.
pub async fn explained(visit: &Visit, answer: PolicyAnswer) -> Page {
    let desk = Desk::open(visit, None).await?;
    let decision = match &answer.decision {
        None => html!(
            r#"<div class="card empty"><h2>No policy is present</h2><p>There is nothing that could decide about this start.</p></div>"#
        ),
        Some(decision) => {
            let rules: Html = decision
                .determining_rules
                .iter()
                .map(|r| {
                    html!(
                        r#"<li class="li"><div class="x"><span class="nm">{id}</span><span class="mt">{reason}</span></div></li>"#,
                        id = r.id,
                        reason = r.reason
                    )
                })
                .collect();
            let rules = if rules.is_empty() {
                html!(r#"<p class="quiet">No rule permits it, and none forbids it by name.</p>"#)
            } else {
                html!("<ol>{rules}</ol>", rules = rules)
            };
            let facts: Html = decision
                .facts
                .as_ref()
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(|(name, value)| fact(name, &plainly(value)))
                .collect();
            let facts = if decision.facts.is_none() {
                html!(
                    r#"<p class="quiet">A fact of this start could not be told, so it is refused.</p>"#
                )
            } else {
                html!("<dl>{facts}</dl>", facts = facts)
            };
            html!(
                r#"<div class="g"><div><div class="card"><header><h2>What it says</h2>{effect}</header><dl>{reason}{digest}</dl></div>
<section class="card" aria-labelledby="deciding"><header><h2 id="deciding">The rules that decide</h2></header>{rules}</section></div>
<section class="card" aria-labelledby="facts"><header><h2 id="facts">Facts of the start</h2></header>{facts}</section></div>"#,
                effect = effect(&decision.effect),
                reason = fact("Reason", &code(&decision.reason_code)),
                digest = fact("Digest of the policy", &digest(&decision.policy_digest)),
                rules = rules,
                facts = facts,
            )
        }
    };
    let body = html!(
        r#"<a class="crumb" href="/admin/policy">{back}Launch policy</a>
<div class="top"><div><h1>What the policy says</h1><p class="sub">Nothing was started.</p></div></div>
{decision}"#,
        back = Icon::Back,
        decision = decision,
    );
    desk.show(Area::Policy, "What the policy says", &body)
}

/// A value of a fact in words.
fn plainly(value: &Value) -> Html {
    match value {
        Value::Null => text("not stated"),
        Value::String(value) => text(value),
        Value::Array(all) if all.is_empty() => text("none"),
        Value::Array(all) => {
            let all: Vec<String> = all
                .iter()
                .map(|one| one.as_str().map_or_else(|| one.to_string(), str::to_owned))
                .collect();
            text(&all.join(", "))
        }
        other => text(&other.to_string()),
    }
}

/// The digest of the policy that is loaded now, where one is.
pub async fn loaded_digest(visit: &Visit) -> Result<Option<String>> {
    let view: PolicyView = visit.get(POLICY).await?;
    Ok(view.policy.map(|policy| policy.policy_digest))
}
