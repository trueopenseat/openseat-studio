//! `/admin/audit`: the one log of who did what. Each look at it is written
//! down there too.

use super::policy::loaded_digest;
use super::{Area, Desk, Filter, address, choices, code, fact, field, json, pages, text};
use crate::api::check_export;
use crate::web::html::{Html, Icon, html, moment};
use crate::web::visit::{Page, Visit};
use openseat_studio_types::api::{List, UserView};
use openseat_studio_types::audit::{
    Actor, AuditEvent, AuditKind, Outcome, Subject, SubjectKind, decided_under,
};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{AuditEventId, UserId};
use openseat_studio_types::time::Timestamp;
use serde_json::Value;
use std::time::Duration;

const AUDIT: &str = "/admin/audit";
const EVENTS: &str = "/api/v1/audit-events";
/// Where the form of an export goes.
pub const EXPORT: &str = "/api/v1/audit-events/export";
const DAY: Duration = Duration::from_secs(24 * 3600);

/// The members of the filter with their labels.
const FILTER: [(&str, &str); 8] = [
    ("since", "From the day"),
    ("until", "To the day"),
    ("kind", "What happened"),
    ("outcome", "How it ended"),
    ("actor", "Who did it"),
    ("subject_kind", "What it is about"),
    ("subject", "Its id"),
    ("reason", "Reason"),
];

pub async fn list(visit: &Visit) -> Page {
    let desk = Desk::open(visit, Some(EVENTS)).await?;
    let filter = Filter::of(visit, &FILTER.map(|(name, _)| name))?;
    let asked = asked(visit, &filter).await?;
    if visit.asked("export")?.is_some() {
        let members = asked.iter().map(|(name, value)| (*name, value.as_str()));
        let file = address(EXPORT, members).parse();
        check_export(&file.map_err(|_| Error::of(ErrorCode::RequestInvalid))?)?;
        return export(&desk, &filter, &asked);
    }
    let cursor = visit.asked("cursor")?;
    let members = asked.iter().map(|(name, value)| (*name, value.as_str()));
    let cursor_of = cursor.iter().map(|c| ("cursor", c.as_str()));
    let events: List<AuditEvent> = visit
        .get(&address(EVENTS, members.chain(cursor_of)))
        .await?;
    let rows: Html = events.items.iter().map(|e| row(&desk, e)).collect();
    let table = if rows.is_empty() {
        html!(r#"<div class="card empty"><p>No event fits.</p></div>"#)
    } else {
        html!(
            r#"<table class="card list"><caption class="visually-hidden">Events, the newest first</caption>
<thead><tr><th scope="col">Event</th><th scope="col">When</th><th scope="col">Who</th><th scope="col">About</th><th scope="col">Outcome</th></tr></thead>
<tbody>{rows}</tbody></table>"#,
            rows = rows
        )
    };
    let body = html!(
        r#"<div class="top"><h1>Audit log</h1><div class="actions"><a class="btn" href="{export}">Export</a></div></div>
{form}
{table}{pages}"#,
        export = filter.address(AUDIT, &[("export", "1")]),
        form = form(&filter),
        table = table,
        pages = pages(
            AUDIT,
            &filter,
            events.next_cursor.as_ref(),
            cursor.is_some()
        ),
    );
    desk.show(Area::Audit, "Audit log", &body)
}

/// The filter as the API takes it. A day begins and ends in UTC, and the
/// name of a person stands for their id.
async fn asked(visit: &Visit, filter: &Filter) -> Result<Vec<(&'static str, String)>> {
    let mut out = Vec::new();
    for (name, value) in &filter.0 {
        let value = match *name {
            "since" => day(value)?.to_string(),
            "until" => day(value)?.plus(DAY).to_string(),
            "actor" if UserId::parse(value).is_err() => {
                let named = address("/api/v1/users", [("name", value.as_str())]);
                let mut found: List<UserView> = visit.get(&named).await?;
                let user = found.items.pop().ok_or_else(|| {
                    Error::new(
                        ErrorCode::RequestInvalid,
                        "There is no user of this name. Of a deleted user the id is needed.",
                    )
                })?;
                user.id.to_string()
            }
            _ => value.clone(),
        };
        out.push((*name, value));
    }
    Ok(out)
}

fn day(text: &str) -> Result<Timestamp> {
    Timestamp::parse(&format!("{text}T00:00:00.000Z"))
        .map_err(|_| Error::new(ErrorCode::RequestInvalid, "A day is written as 2026-01-31."))
}

fn form(filter: &Filter) -> Html {
    let fields: Html = FILTER
        .iter()
        .map(|(name, label)| {
            let now = filter.get(name);
            let options = match *name {
                "kind" => {
                    let all = AuditKind::ALL.iter().map(|k| (k.as_str(), k.as_str()));
                    Some(choices(now, "everything", all))
                }
                "outcome" => {
                    let all = [Outcome::Success, Outcome::Denied, Outcome::Failed];
                    let all = all.map(outcome);
                    Some(choices(now, "in any way", all.map(|word| (word, word))))
                }
                "subject_kind" => {
                    let all: Vec<String> = SUBJECTS.iter().map(word).collect();
                    let all = all.iter().map(|word| (word.as_str(), word.as_str()));
                    Some(choices(now, "anything", all))
                }
                _ => None,
            };
            let control = match options {
                Some(options) => html!(
                    r#"<select id="{id}" name="{id}">{options}</select>"#,
                    id = *name,
                    options = options
                ),
                None => html!(
                    r#"<input id="{id}" name="{id}" type="{kind}" value="{now}" autocomplete="off" autocapitalize="none" spellcheck="false">"#,
                    id = *name,
                    kind = if matches!(*name, "since" | "until") { "date" } else { "text" },
                    now = now,
                ),
            };
            field(name, label, &control)
        })
        .collect();
    // Eight fields before the first event would push it off a phone.
    html!(
        r#"<details class="card finder"{open}><summary>Find events</summary><form method="get" action="/admin/audit"><div class="fields">{fields}</div>
<p class="help">A day is one in UTC. Who did it is a name or an id.</p><div class="actions"><button class="p">Show</button><a class="btn" href="/admin/audit">Show everything</a></div></form></details>"#,
        open = (!filter.is_empty()).then(|| Html::fixed(" open")),
        fields = fields,
    )
}

const SUBJECTS: [SubjectKind; 16] = [
    SubjectKind::Audit,
    SubjectKind::Backend,
    SubjectKind::Backup,
    SubjectKind::Build,
    SubjectKind::DeviceGrant,
    SubjectKind::Environment,
    SubjectKind::Identity,
    SubjectKind::Policy,
    SubjectKind::Port,
    SubjectKind::Repository,
    SubjectKind::Session,
    SubjectKind::SessionType,
    SubjectKind::SignInSession,
    SubjectKind::Store,
    SubjectKind::Token,
    SubjectKind::User,
];

/// The word of a value as the log has it.
fn word(value: &impl serde::Serialize) -> String {
    let word = serde_json::to_value(value).unwrap_or_default();
    word.as_str().unwrap_or_default().to_owned()
}

const fn outcome(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Success => "success",
        Outcome::Denied => "denied",
        Outcome::Failed => "failed",
    }
}

fn row(desk: &Desk<'_>, event: &AuditEvent) -> Html {
    html!(
        r#"<tr><th scope="row"><a class="nm whole" href="/admin/audit/{id}">{kind}</a></th><td data-name="When">{at}</td><td data-name="Who">{actor}</td><td data-name="About">{subject}</td><td data-name="Outcome">{outcome}{reason}</td></tr>"#,
        id = event.id.to_string(),
        kind = event.kind.as_str(),
        at = moment(event.created_at, desk.now),
        actor = actor(desk, &event.actor),
        subject = subject(&event.subject),
        outcome = chip(event.outcome),
        reason = event
            .reason
            .as_ref()
            .map(|reason| html!(r#"<span class="mt whole">{r}</span>"#, r = reason)),
    )
}

fn chip(of: Outcome) -> Html {
    html!(
        r#"<span class="state" data-state="{word}">{word}</span>"#,
        word = outcome(of)
    )
}

/// Who acted. The log has ids and no names, and so has this page: to read a
/// name is another look at a person, which would be written down as one.
fn actor(desk: &Desk<'_>, actor: &Actor) -> Html {
    match actor.id {
        Some(id) if id == desk.me.id => text("you"),
        Some(id) => html!(
            r#"<a href="/admin/users/{id}"><code>{id}</code></a>"#,
            id = id.to_string()
        ),
        None => text(&word(&actor.kind)),
    }
}

fn subject(subject: &Subject) -> Html {
    let kind = word(&subject.kind).replace('_', " ");
    let Some(id) = &subject.id else {
        return text(&kind);
    };
    let area = match subject.kind {
        SubjectKind::Session => Some("sessions"),
        SubjectKind::User => Some("users"),
        SubjectKind::Audit => Some("audit"),
        _ => None,
    };
    let id = match area {
        Some(area) => html!(
            r#"<a href="/admin/{area}/{to}"><code>{id}</code></a>"#,
            area = area,
            to = crate::web::html::encode(id),
            id = id
        ),
        None => code(id),
    };
    html!("{kind} {id}", kind = kind, id = id)
}

pub async fn detail(visit: &Visit, id: &str) -> Page {
    let desk = Desk::open(visit, Some(EVENTS)).await?;
    let id = AuditEventId::parse(id)?;
    let event: AuditEvent = visit.get(&format!("{EVENTS}/{id}")).await?;
    let policy = match event.policy_digest() {
        None => None,
        Some(recorded) => {
            let says = decided_under(recorded, loaded_digest(visit).await?.as_deref());
            Some(html!(r#"<p class="note">{says}</p>"#, says = says))
        }
    };
    let facts: Html = event
        .detail
        .iter()
        .map(|(name, value)| {
            let value = match value {
                Value::String(value) => text(value),
                Value::Null => text("null"),
                Value::Object(_) | Value::Array(_) => json(value),
                other => text(&other.to_string()),
            };
            fact(name, &value)
        })
        .collect();
    let facts = if facts.is_empty() {
        html!(r#"<p class="quiet">Nothing more was written down.</p>"#)
    } else {
        html!("<dl>{facts}</dl>", facts = facts)
    };
    let body = html!(
        r#"<a class="crumb" href="/admin/audit">{back}Audit log</a>
<div class="top"><div class="head"><h1>{kind}</h1>{outcome}</div></div>
{policy}
<div class="g"><section class="card" aria-labelledby="facts"><header><h2 id="facts">What was written down</h2></header>{facts}</section>
<section class="card" aria-labelledby="event"><header><h2 id="event">The event</h2></header><dl>{at}{actor}{subject}{reason}{from}{request}{seq}{id}</dl></section></div>"#,
        back = Icon::Back,
        kind = event.kind.as_str(),
        outcome = chip(event.outcome),
        policy = policy,
        facts = facts,
        at = fact(
            "When",
            &html!(
                r#"{ago}<span class="mt">{exact}</span>"#,
                ago = moment(event.created_at, desk.now),
                exact = event.created_at.to_string()
            )
        ),
        actor = fact("Who", &actor(&desk, &event.actor)),
        subject = fact("About", &subject(&event.subject)),
        reason = event.reason.as_ref().map(|r| fact("Reason", &code(r))),
        from = event
            .source_addr
            .as_ref()
            .map(|a| fact("Address", &code(a))),
        request = event
            .request_id
            .map(|id| fact("Request", &code(&id.to_string()))),
        seq = fact("Place in the log", &text(&event.seq.to_string())),
        id = fact("Id", &code(&event.id.to_string())),
    );
    desk.show(Area::Audit, event.kind.as_str(), &body)
}

/// The step before an export: it names the range, and the button gets the
/// file.
fn export(desk: &Desk<'_>, filter: &Filter, asked: &[(&'static str, String)]) -> Page {
    let range: Html = FILTER
        .iter()
        .filter(|(name, _)| !filter.get(name).is_empty())
        .map(|(name, label)| fact(label, &text(filter.get(name))))
        .collect();
    let range = if range.is_empty() {
        html!(
            r#"<p class="quiet">The whole log, from its first event to the last one before the export.</p>"#
        )
    } else {
        html!("<dl>{range}</dl>", range = range)
    };
    let members: Html = asked
        .iter()
        .map(|(name, value)| {
            html!(
                r#"<input type="hidden" name="{name}" value="{value}">"#,
                name = *name,
                value = value
            )
        })
        .collect();
    let back = filter.address(AUDIT, &[]);
    let body = html!(
        r#"<a class="crumb" href="{to}">{back}Audit log</a>
<div class="top"><h1>Export the audit log</h1></div>
<section class="card" aria-labelledby="range"><header><h2 id="range">What the file will hold</h2></header>{range}
<form method="get" action="{file}" class="quiet">{members}<p>The file has one event on each line, as JSON, the oldest first. A range without an event gives an empty file. The export is kept in the audit log.</p>
<div class="actions"><button class="p">Export</button><a class="btn" href="{to}">Cancel</a></div></form></section>"#,
        to = back,
        back = Icon::Back,
        range = range,
        file = EXPORT,
        members = members,
    );
    desk.show(Area::Audit, "Export the audit log", &body)
}
