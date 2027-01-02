//! `/admin/operations`: the state of the Studio, to read. What changes it is
//! a command on the server host.

use super::{Area, Desk, fact, text};
use crate::web::html::{Html, html, moment};
use crate::web::page::problem;
use crate::web::visit::{Page, Visit};
use openseat_studio_types::ops;
use openseat_studio_types::time::Timestamp;
use serde_json::{Map, Value};

/// The operations that tell a state, with what stands above and below it.
const STATES: [(&str, &str, &str); 5] = [
    (
        "store.status",
        "Store",
        "Migrations and the change of the active server are done on the server host.",
    ),
    (
        "backup.status",
        "Last backup",
        "A backup is made with a command on the server host.",
    ),
    (
        "telemetry.status",
        "Telemetry",
        "The address that it goes to is not shown.",
    ),
    (
        "offline.status",
        "What would need the network",
        "Every artefact that a launch or an editor needs. One that is not present has to go into a mirror of your own.",
    ),
    (
        "orphan.list",
        "Objects without a session",
        "What the backends hold and no session names. An object of another installation is only counted.",
    ),
];

pub async fn page(visit: &Visit) -> Page {
    let desk = Desk::open(visit, Some("/api/v1/admin/store")).await?;
    let mut sections = Vec::new();
    for (id, title, more) in STATES {
        // One that this build does not have is not mentioned.
        let operation = ops::find(id);
        let Some((_, path)) = operation.and_then(|o| o.routes.first()) else {
            continue;
        };
        // One state that cannot be read takes no other with it.
        let state = match visit.get::<Value>(path).await {
            Ok(value) => shown(id, &value, desk.now),
            Err(error) => html!(
                r#"<div class="quiet">{problem}</div>"#,
                problem = problem(&error.message, Some(error.code.as_str()))
            ),
        };
        sections.push(html!(
            r#"<section class="card" aria-labelledby="{id}"><header><h2 id="{id}">{title}</h2></header>{state}<p class="quiet">{more}</p></section>"#,
            id = id,
            title = title,
            state = state,
            more = more,
        ));
    }
    let body = html!(
        r#"<div class="top"><div><h1>Operations</h1><p class="sub">To read only. Nothing on this page changes anything.</p></div></div>
{sections}"#,
        sections = sections.into_iter().collect::<Html>(),
    );
    desk.show(Area::Operations, "Operations", &body)
}

/// An answer as facts. A list of objects becomes a table below them.
fn shown(of: &str, value: &Value, now: Timestamp) -> Html {
    let Some(members) = value.as_object() else {
        return Html::default();
    };
    let is_table =
        |value: &Value| matches!(value, Value::Array(all) if all.iter().any(Value::is_object));
    let facts: Html = members
        .iter()
        .filter(|(_, value)| !is_table(value) && !value.is_object())
        .map(|(name, value)| fact(&caption(of, name), &plainly(value, now)))
        .collect();
    let facts = (!facts.is_empty()).then(|| html!("<dl>{facts}</dl>", facts = facts));
    let parts: Html = members
        .iter()
        .map(|(name, value)| match value {
            Value::Object(_) => shown(of, value, now),
            Value::Array(all) if is_table(value) => table(&caption(of, name), all, now),
            _ => Html::default(),
        })
        .collect();
    html!("{facts}{parts}", facts = facts, parts = parts)
}

fn table(name: &str, rows: &[Value], now: Timestamp) -> Html {
    let rows: Vec<&Map<String, Value>> = rows.iter().filter_map(Value::as_object).collect();
    let columns: Vec<&String> = rows.first().map(|r| r.keys().collect()).unwrap_or_default();
    let heads: Html = columns
        .iter()
        .map(|c| html!(r#"<th scope="col">{c}</th>"#, c = label(c)))
        .collect();
    let rows: Html = rows
        .iter()
        .map(|row| {
            let cells: Html = columns
                .iter()
                .map(|c| {
                    html!(
                        r#"<td data-name="{name}">{value}</td>"#,
                        name = label(c),
                        value = plainly(row.get(*c).unwrap_or(&Value::Null), now)
                    )
                })
                .collect();
            html!("<tr>{cells}</tr>", cells = cells)
        })
        .collect();
    html!(
        r#"<table class="list"><caption>{name}</caption><thead><tr>{heads}</tr></thead><tbody>{rows}</tbody></table>"#,
        name = name,
        heads = heads,
        rows = rows,
    )
}

/// The name of a member of the answer of the operation `of`.
fn caption(of: &str, name: &str) -> String {
    match (of, name) {
        ("orphan.list", "items") => "Of this installation".to_owned(),
        ("orphan.list", "foreign") => "Of other installations".to_owned(),
        ("offline.status", "items") => "Artefacts".to_owned(),
        _ => label(name),
    }
}

/// `first_seen_at` as `First seen`.
fn label(name: &str) -> String {
    let words = name.strip_suffix("_at").unwrap_or(name).replace('_', " ");
    let mut letters = words.chars();
    let first = letters.next().map(|c| c.to_ascii_uppercase());
    first.into_iter().chain(letters).collect()
}

fn plainly(value: &Value, now: Timestamp) -> Html {
    match value {
        Value::Null => text("none"),
        Value::Bool(true) => text("yes"),
        Value::Bool(false) => text("no"),
        Value::Number(number) => text(&number.to_string()),
        Value::String(word) => match Timestamp::parse(word) {
            Ok(at) => moment(at, now),
            Err(_) => text(word),
        },
        Value::Array(all) if all.is_empty() => text("none"),
        Value::Array(all) => all
            .iter()
            .enumerate()
            .map(|(at, one)| {
                let comma = (at > 0).then_some(", ");
                html!("{comma}{one}", comma = comma, one = plainly(one, now))
            })
            .collect(),
        Value::Object(_) => Html::default(),
    }
}
