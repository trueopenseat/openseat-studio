//! What can be started, and the evidence about types and backends.

use super::{Answer, Call};
use crate::App;
use crate::catalogue::Person;
use axum::extract::Query;
use openseat_studio_launch::{Backends, Protection, ProtectionState};
use openseat_studio_types::api::{
    BackendStatus, DEFAULT_LIMIT, List, MAX_LIMIT, ProtectionView, SessionTypeOnBackend,
    SessionTypeStatus,
};
use openseat_studio_types::authz::{Target, authorize};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::session_type::is_defined;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    let who = call
        .who
        .as_ref()
        .ok_or_else(|| unfinished(call.operation.id))?;
    authorize(
        &who.caller,
        call.operation.access,
        Target::None,
        app.clock.now(),
    )?;
    let offer = || app.catalogue.offer(Person::from(&who.caller));
    match call.operation.id {
        "preset.list" => list(&call, offer().presets, |p| &p.name),
        "session_type.list" => list(&call, offer().session_types, |t| &t.name),
        "resource_profile.list" => list(&call, offer().profiles, |p| &p.name),
        "backend.list" => list(&call, offer().backends, |b| &b.name),
        "backend.status" => {
            let items = backends(app).await;
            list(&call, items, |b| &b.backend)
        }
        "session_type.status" => {
            let name = call.path.get("name").map_or("", String::as_str);
            json(&session_type(app, name).await?)
        }
        id => Err(unfinished(id)),
    }
}

/// The texts of the errors and the description of the API are of the module
/// that owns the error catalogue.
fn unfinished(id: &str) -> Error {
    Error::unfinished(&format!("The operation {id}"))
}

fn json(body: &impl Serialize) -> Result<Answer> {
    serde_json::to_value(body)
        .map(Answer::Json)
        .map_err(|_| Error::of(ErrorCode::InternalUnexpected))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    cursor: Option<String>,
    limit: Option<u32>,
}

/// One page. The cursor names the operation and the last entry of the page
/// before; one that belongs to another list, or whose entry is gone, is
/// refused and starts nothing again from the front.
fn list<T: Serialize>(call: &Call, items: Vec<T>, name: impl Fn(&T) -> &String) -> Result<Answer> {
    let invalid = |what: &str| Error::new(ErrorCode::RequestInvalid, what);
    let Query(page) = Query::<Page>::try_from_uri(&call.head.uri)
        .map_err(|_| invalid("The list takes the members cursor and limit only."))?;
    let limit = page.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(invalid("The limit of a list is from 1 to 200."));
    }
    let prefix = format!("{}~", call.operation.id);
    let from = match &page.cursor {
        None => 0,
        Some(cursor) => cursor
            .strip_prefix(&prefix)
            .and_then(|last| items.iter().position(|item| name(item) == last))
            .map(|at| at + 1)
            .ok_or_else(|| invalid("The cursor is not valid for this list."))?,
    };
    let more = items.len() - from > limit as usize;
    let items: Vec<T> = items.into_iter().skip(from).take(limit as usize).collect();
    let last = items.last().filter(|_| more);
    let next_cursor = last.map(|item| format!("{prefix}{}", name(item)));
    json(&List { items, next_cursor })
}

/// The nine protections as the backend reports them, or none shown where it
/// does not answer.
async fn protections(backends: &Backends, name: &str) -> (bool, Vec<ProtectionView>) {
    let asked = async { backends.get(name)?.capabilities().await };
    let answer = match tokio::time::timeout(Duration::from_secs(10), asked).await {
        Ok(Ok(answer)) => answer.check().map(|()| answer),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(Error::of(ErrorCode::LauncherUnavailable)),
    };
    if let Err(error) = &answer {
        tracing::warn!(backend = name, code = %error.code, "{}", error.message);
    }
    let silent = ProtectionState::not_shown("the backend does not answer");
    let state = |p: &Protection| {
        let known = answer.as_ref().ok().and_then(|a| a.protections.get(p));
        known.unwrap_or(&silent).clone()
    };
    let views = Protection::ALL.iter().map(|p| {
        let state = state(p);
        ProtectionView {
            name: *p,
            state: state.established,
            evidence: state.evidence,
            // The answer of a backend does not say when it looked.
            checked_at: None,
            detail: state.detail,
        }
    });
    (answer.is_ok(), views.collect())
}

async fn backends(app: &App) -> Vec<BackendStatus> {
    let mut items = Vec::new();
    for backend in &app.config.backends {
        let (available, protections) = protections(&app.backends, &backend.name).await;
        items.push(BackendStatus {
            backend: backend.name.clone(),
            kind: backend.kind,
            available,
            protections,
        });
    }
    items
}

async fn session_type(app: &App, name: &str) -> Result<SessionTypeStatus> {
    if !is_defined(name) {
        return Err(Error::of(ErrorCode::SessionTypeUnknown));
    }
    let definition = app.catalogue.definitions().find(|(n, _)| *n == name);
    let installed = match definition {
        Some((_, Ok(definition))) => {
            let found = app.catalogue.installed(definition).await;
            found.verdict(definition).is_ok()
        }
        _ => false,
    };
    let backends = backends(app).await.into_iter();
    Ok(SessionTypeStatus {
        session_type: name.to_owned(),
        enabled: app.catalogue.is_enabled(name),
        backends: backends
            .map(|b| SessionTypeOnBackend {
                backend: b.backend,
                available: b.available && installed,
                protections: b.protections,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http::Request;
    use openseat_studio_types::id::RequestId;
    use openseat_studio_types::ops;

    fn call(query: &str) -> Call {
        let request = Request::get(format!("/api/v1/presets{query}"));
        let (head, body) = request.body(Body::empty()).unwrap().into_parts();
        Call {
            operation: ops::current().find(|o| o.id == "preset.list").unwrap(),
            request_id: RequestId::new(),
            who: None,
            path: std::collections::HashMap::new(),
            head,
            body,
        }
    }

    fn page(query: &str) -> Result<serde_json::Value> {
        let items: Vec<_> = ["a", "b", "c"].map(String::from).into();
        match list(&call(query), items, |s| s)? {
            Answer::Json(body) => Ok(body),
            _ => panic!("not JSON"),
        }
    }

    #[test]
    fn a_list_is_read_in_pages() {
        let first = page("?limit=2").unwrap();
        assert_eq!(first["items"], serde_json::json!(["a", "b"]));
        let cursor = first["next_cursor"].as_str().unwrap();
        let second = page(&format!("?limit=2&cursor={cursor}")).unwrap();
        assert_eq!(second["items"], serde_json::json!(["c"]));
        assert!(second["next_cursor"].is_null());
        assert!(page("").unwrap()["next_cursor"].is_null());
        for bad in [
            "?limit=0",
            "?limit=201",
            "?limit=x",
            "?color=red",
            "?cursor=preset.list~z",
            "?cursor=backend.list~a",
        ] {
            assert_eq!(
                page(bad).unwrap_err().code,
                ErrorCode::RequestInvalid,
                "{bad}"
            );
        }
    }
}
