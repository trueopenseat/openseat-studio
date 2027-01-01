//! The audit log (AUDT-01). Every read of it is an event of its own, written
//! before the answer.

use super::request::{Query, invalid};
use super::standing::Standing;
use super::{Answer, Call, json};
use crate::App;
use bytes::Bytes;
use http::{HeaderValue, Uri, header};
use openseat_studio_store::Store;
use openseat_studio_store::model::{AuditFilter, Page};
use openseat_studio_types::audit::{AuditEvent, AuditKind, Outcome};
use openseat_studio_types::authz::Target;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::AuditEventId;
use std::sync::Arc;
use tokio::sync::mpsc;

/// The members that `audit.list` and `audit.export` share, besides `kind`.
const FILTER: [&str; 9] = [
    "actor",
    "subject_kind",
    "subject",
    "outcome",
    "reason",
    "since",
    "until",
    "seq_from",
    "seq_to",
];
/// How many events an export reads at once.
const CHUNK: u32 = 500;

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    if let Err(e) = call.authorize(app, Target::None) {
        return Err(refused(app, &call, e).await);
    }
    match call.operation.id {
        "audit.list" => list(app, &call).await,
        "audit.get" => get(app, &call).await,
        "audit.export" => export(app, &call).await,
        id => Err(Error::unfinished(&format!("The operation {id}"))),
    }
}

/// Writes the event of a refused read and gives the refusal back.
async fn refused(app: &App, call: &Call, error: Error) -> Error {
    let kind = call.operation.audit.unwrap_or(AuditKind::AuditViewed);
    let mut event = call.event(kind, Outcome::Denied).because(error.code);
    // Only an id is written, not any text that somebody put in its place.
    event.subject = call
        .part::<AuditEventId>("id")
        .ok()
        .map(|id| id.to_string());
    match app.store.record(vec![event], app.clock.now()).await {
        Ok(()) => error,
        Err(e) => e,
    }
}

fn filter(query: &Query) -> Result<AuditFilter> {
    let ascending = match query.get("order") {
        None | Some("desc") => false,
        Some("asc") => true,
        Some(_) => return Err(invalid("The order is desc or asc.")),
    };
    Ok(AuditFilter {
        kinds: query.words("kind")?,
        actor: query.parse("actor")?,
        subject_kind: query.word("subject_kind")?,
        subject: query.get("subject").map(str::to_owned),
        outcome: query.word("outcome")?,
        reason: query.get("reason").map(str::to_owned),
        since: query.word("since")?,
        until: query.word("until")?,
        seq_from: query.parse("seq_from")?,
        seq_to: query.parse("seq_to")?,
        ascending,
    })
}

/// Refuses the address of an export that the operation would refuse, for the
/// step of the pages before it.
pub fn check_export(uri: &Uri) -> Result<()> {
    filter(&Query::read(uri, &FILTER, &["kind"])?).map(drop)
}

async fn list(app: &App, call: &Call) -> Result<Answer> {
    let mut names = FILTER.to_vec();
    names.extend(["order", "cursor", "limit"]);
    let query = call.query(&names, &["kind"])?;
    let filter = filter(&query)?;
    let paging = call.paging::<i64>(app, &query)?;
    let events = app.store.audit_events(filter, paging.page.clone()).await?;
    let answer = paging.list(events, |e| e.seq, |e| e);
    let viewed = call
        .event(AuditKind::AuditViewed, Outcome::Success)
        .with("filter", query.filter());
    app.store.record(vec![viewed], app.clock.now()).await?;
    json(&answer)
}

async fn get(app: &App, call: &Call) -> Result<Answer> {
    call.query(&[], &[])?;
    let id: AuditEventId = call.part("id")?;
    let Some(event) = app.store.audit_event(id).await? else {
        return Err(refused(app, call, Error::of(ErrorCode::AccessDenied)).await);
    };
    let viewed = call
        .event(AuditKind::AuditViewed, Outcome::Success)
        .about(id);
    app.store.record(vec![viewed], app.clock.now()).await?;
    json(&event)
}

/// JSON lines, the oldest event first. The event of the export is written
/// before the first line, so it says what was asked for and how much there
/// was, and an export that cannot write it sends nothing.
async fn export(app: &App, call: &Call) -> Result<Answer> {
    let query = call.query(&FILTER, &["kind"])?;
    let mut filter = filter(&query)?;
    filter.ascending = true;
    let standing = match Standing::of(app, call, call.operation.access, Target::None).await {
        Ok(standing) => standing,
        Err(e) => return Err(refused(app, call, e).await),
    };
    let (count, last) = app.store.count_audit_events(filter.clone()).await?;
    // What is written from now on, the event of this export too, is not part
    // of it.
    filter.seq_to = Some(filter.seq_to.map_or(last, |to| to.min(last)));
    let first = events(&app.store, &filter, None).await?;
    let exported = call
        .event(AuditKind::AuditExported, Outcome::Success)
        .with("export_range", query.filter().to_string())
        .with("event_count", count);
    app.store.record(vec![exported], app.clock.now()).await?;

    let (lines, body) = mpsc::channel(1);
    let store = app.store.clone();
    let request_id = call.request_id;
    tokio::spawn(async move {
        if let Err(e) = send(&store, &filter, first, &lines).await {
            let request_id = crate::telemetry::logged(request_id);
            tracing::error!(request_id, "an export ended before its end: {e}");
            // An error of the body cuts the connection, so the client does
            // not take the part for the whole.
            let _ = lines.send(Err(std::io::Error::other("cut"))).await;
        }
    });
    let mut response = standing.answer(body);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"audit-events.jsonl\""),
    );
    Ok(Answer::Response(response))
}

async fn events(
    store: &Arc<dyn Store>,
    filter: &AuditFilter,
    after: Option<i64>,
) -> Result<Vec<AuditEvent>> {
    let page = Page {
        after,
        limit: CHUNK,
    };
    store.audit_events(filter.clone(), page).await
}

async fn send(
    store: &Arc<dyn Store>,
    filter: &AuditFilter,
    mut part: Vec<AuditEvent>,
    lines: &mpsc::Sender<std::io::Result<Bytes>>,
) -> Result<()> {
    while let Some(last) = part.last().map(|e| e.seq) {
        let mut text = Vec::new();
        for event in &part {
            serde_json::to_writer(&mut text, event)
                .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
            text.push(b'\n');
        }
        if lines.send(Ok(text.into())).await.is_err() {
            // The client is gone.
            return Ok(());
        }
        part = events(store, filter, Some(last)).await?;
    }
    Ok(())
}
