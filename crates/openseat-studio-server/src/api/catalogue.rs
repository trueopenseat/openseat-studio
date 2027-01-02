//! What can be started, and the evidence about types and backends.

use super::{Answer, Call};
use crate::App;
use crate::catalogue::{Person, shares_loopback};
use axum::extract::Query;
use openseat_studio_launch::{Backends, Protection, ProtectionState};
use openseat_studio_types::api::{
    BackendStatus, DEFAULT_LIMIT, List, MAX_LIMIT, ProtectionView, SessionTypeOnBackend,
    SessionTypeStatus,
};
use openseat_studio_types::authz::{Target, authorize};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::launcher::{BackendKind, Established};
use openseat_studio_types::time::Timestamp;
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

/// When a protection was tried. The contract of a backend has no member for
/// it, and the built-in ones begin the words of the canary with its time. Of
/// an external backend such a text is a claim, and it counts as unchecked.
fn checked_at(kind: BackendKind, state: &ProtectionState) -> Option<Timestamp> {
    if kind == BackendKind::External {
        return None;
    }
    let tried = |text: &str| {
        let rest = text.strip_prefix("the attempt of ").unwrap_or(text);
        let rest = rest.strip_prefix("the canary at ")?;
        Timestamp::parse(rest.get(..=rest.find('Z')?)?).ok()
    };
    tried(&state.evidence).or_else(|| tried(&state.detail))
}

/// The nine protections as the backend reports them, or none shown where it
/// does not answer.
async fn protections(
    backends: &Backends,
    name: &str,
    kind: BackendKind,
) -> (bool, Vec<ProtectionView>) {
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
            checked_at: checked_at(kind, &state),
            // That a backend is silent is no claim of it.
            evidence: answer
                .as_ref()
                .map(|_| state.shown_by(kind))
                .unwrap_or_default(),
            detail: state.detail,
        }
    });
    (answer.is_ok(), views.collect())
}

async fn backends(app: &App) -> Vec<BackendStatus> {
    let mut items = Vec::new();
    for backend in &app.config.backends {
        let (available, protections) =
            protections(&app.backends, &backend.name, backend.kind).await;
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
    if !app.catalogue.is_known(name) {
        return Err(Error::of(ErrorCode::SessionTypeUnknown));
    }
    let mut definitions = app.catalogue.definitions();
    let definition = definitions.find(|(n, _)| *n == name);
    let definition = definition.and_then(|(_, d)| d.ok());
    let installed = match definition {
        Some(definition) => {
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
            .map(|mut b| {
                let partial = definition.and_then(|d| d.partial_listener(shares_loopback(b.kind)));
                for view in &mut b.protections {
                    // The type weakens what the backend has shown, and never
                    // betters what it has not.
                    if view.name == Protection::PrivateListener
                        && view.state != Established::Missing
                        && let Some(why) = partial
                    {
                        view.state = Established::Partial;
                        view.detail = why.to_owned();
                    }
                }
                // What an image holds is known when a person has it.
                let has_product = match b.kind {
                    BackendKind::Container | BackendKind::Kubernetes => {
                        definition.is_some() && app.catalogue.is_served(name, &b.backend)
                    }
                    // What there is with an external backend, only it knows.
                    BackendKind::External => definition.is_some(),
                    BackendKind::Systemd => installed,
                };
                SessionTypeOnBackend {
                    backend: b.backend,
                    available: b.available && has_product,
                    protections: b.protections,
                }
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;
    use openseat_studio_auth::Admitted;
    use openseat_studio_auth::identity::{Accounts, ChildLookup};
    use openseat_studio_launch::fake::FakeHost;
    use openseat_studio_store::{SqliteStore, Store};
    use openseat_studio_types::authz::{Caller, Credential, Scope};
    use openseat_studio_types::config::Config;
    use openseat_studio_types::id::{InstallationId, RequestId, UserId};
    use openseat_studio_types::ops;
    use openseat_studio_types::time::{Clock, FakeClock, SystemClock};
    use std::sync::Arc;

    #[test]
    fn a_protection_tells_when_it_was_tried() {
        let at = "2027-01-04T08:00:00.000Z";
        let state = |evidence: &str, detail: &str| ProtectionState {
            established: Established::Tested,
            evidence: evidence.to_owned(),
            detail: detail.to_owned(),
        };
        let passed = state(&format!("the canary at {at}: nothing: was read"), "");
        let failed = state(
            "",
            &format!("the attempt of the canary at {at} failed: it was read"),
        );
        let time = Timestamp::parse(at).ok();
        assert!(time.is_some());
        assert_eq!(checked_at(BackendKind::Systemd, &passed), time);
        assert_eq!(checked_at(BackendKind::Systemd, &failed), time);
        assert_eq!(checked_at(BackendKind::External, &passed), None);
        let shown = |kind, text: &str| state(text, "").shown_by(kind);
        assert_eq!(shown(BackendKind::External, "a"), "Claim of the backend: a");
        assert_eq!(
            shown(BackendKind::External, ""),
            "Claim of the backend, without evidence"
        );
        assert_eq!(shown(BackendKind::Systemd, "a"), "a");
        for other in ["", "UID differs", "the canary at noon: Z"] {
            assert_eq!(checked_at(BackendKind::Systemd, &state(other, "")), None);
        }
    }

    fn call(query: &str) -> Call {
        let request = Request::get(format!("/api/v1/presets{query}"));
        let (head, ()) = request.body(()).unwrap().into_parts();
        let operation = ops::find("preset.list").unwrap();
        Call::new(
            operation,
            RequestId::new(),
            None,
            Default::default(),
            head,
            Ok(Default::default()),
        )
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

    async fn app(dir: &std::path::Path, host: &FakeHost) -> App {
        let app = app_of(dir, host, |_| ()).await;
        app.catalogue.assume_installed();
        app
    }

    async fn app_of(
        dir: &std::path::Path,
        host: &FakeHost,
        change: impl FnOnce(&mut Config),
    ) -> App {
        let config = Config::parse(
            r#"
[server]
host = "studio.example.org"
[content]
domain = "sessions.example.net"
[session_types]
enabled = ["terminal"]
[[backends]]
name = "local"
kind = "systemd"
default = true
[[profiles]]
name = "small"
[[presets]]
name = "team"
base = "host"
session_types = ["terminal"]
resource_profiles = ["small"]
"#,
        );
        let mut config = config.unwrap();
        change(&mut config);
        let config = Arc::new(config);
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let wait = Duration::from_secs(5);
        let file = dir.join("studio.db");
        let store = SqliteStore::open(&file, wait, clock.now());
        let store: Arc<dyn Store> = Arc::new(store.await.unwrap());
        let lookup = Arc::new(ChildLookup {
            program: "/nonexistent".into(),
            timeout: Duration::from_secs(1),
        });
        let accounts = Accounts::new(config.clone(), store.clone(), clock.clone(), lookup);
        let mut backends = Backends::default();
        let launcher = host.launcher("local", InstallationId::new());
        backends.insert("local", Arc::new(launcher));
        App::new(config, store, clock, accounts, backends)
    }

    /// A pod runs what its image holds. The server has no product beside it,
    /// and can itself be a pod.
    #[tokio::test]
    async fn a_type_in_an_image_is_there_without_the_products_of_this_host() {
        let host = FakeHost::new(Arc::new(FakeClock::at(SystemClock.now())));
        let image = format!("registry.example/ide@sha256:{}", "1".repeat(64));
        for kind in [BackendKind::Container, BackendKind::Kubernetes] {
            let name = format!("studio-catalogue-{}", RequestId::new());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir(&dir).unwrap();
            let app = app_of(&dir, &host, |config| {
                config.backends[0].kind = kind;
                config.presets[0].base.clone_from(&image);
            });
            let app = app.await;
            // The one preset offers a terminal and no code-server.
            for (name, is_there) in [("terminal", true), ("code-server", false)] {
                let status = ask(&app, "session_type.status", name, true, Scope::Admin);
                let status = status.await.unwrap();
                let found = &status["backends"][0]["available"];
                assert_eq!(found, is_there, "{kind:?} {name}");
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    async fn ask(
        app: &App,
        id: &str,
        name: &str,
        administrator: bool,
        scope: Scope,
    ) -> Result<serde_json::Value> {
        let caller = Caller {
            user: UserId::new(),
            name: "ana".into(),
            groups: vec![],
            administrator,
            credential: Credential::Token {
                scopes: [scope].into(),
            },
        };
        let mut call = call("");
        call.operation = ops::current().find(|o| o.id == id).unwrap();
        call.path.insert("name".into(), name.into());
        call.who = Some(Admitted {
            caller,
            sign_in: None,
            token: None,
        });
        match answer(app, call).await? {
            Answer::Json(body) => Ok(body),
            _ => panic!("not JSON"),
        }
    }

    /// The lists are for everyone who may read, and the evidence is for an
    /// administrator with the scope for it (SIGN-16).
    #[tokio::test]
    async fn the_operations_answer_those_who_may_ask() {
        let dir = std::env::temp_dir().join(format!("studio-catalogue-{}", RequestId::new()));
        std::fs::create_dir(&dir).unwrap();
        let host = FakeHost::new(Arc::new(FakeClock::at(SystemClock.now())));
        let app = app(&dir, &host).await;
        for (id, name) in [
            ("preset.list", "team"),
            ("session_type.list", "terminal"),
            ("resource_profile.list", "small"),
            ("backend.list", "local"),
        ] {
            let body = ask(&app, id, "", false, Scope::Read).await.unwrap();
            assert_eq!(body["items"][0]["name"], name, "{id}");
            let refused = ask(&app, id, "", false, Scope::Session).await;
            assert_eq!(refused.unwrap_err().code, ErrorCode::AuthInsufficientScope);
        }
        for id in ["session_type.status", "backend.status"] {
            for (administrator, scope) in [(false, Scope::Admin), (true, Scope::Read)] {
                let refused = ask(&app, id, "terminal", administrator, scope).await;
                assert!(refused.is_err(), "{id}");
            }
        }
        let status = ask(&app, "session_type.status", "terminal", true, Scope::Admin)
            .await
            .unwrap();
        assert_eq!(status["enabled"], true);
        let on = &status["backends"][0];
        assert_eq!(
            (&on["backend"], &on["available"]),
            (&"local".into(), &true.into())
        );
        assert_eq!(on["protections"].as_array().unwrap().len(), 9);
        assert_eq!(on["protections"][0]["state"], "tested");
        let unknown = ask(&app, "session_type.status", "rstudio", true, Scope::Admin).await;
        assert_eq!(unknown.unwrap_err().code, ErrorCode::SessionTypeUnknown);

        // The evidence of the backend holds for the type only in part.
        let status = ask(&app, "session_type.status", "pluto", true, Scope::Admin).await;
        let status = status.unwrap();
        let protections = status["backends"][0]["protections"].as_array().unwrap();
        for protection in protections {
            let own = protection["name"] == "private_listener";
            let expected = if own { "partial" } else { "tested" };
            assert_eq!(protection["state"], expected, "{protection}");
        }

        // A backend that does not answer has shown nothing.
        host.fail("capabilities", ErrorCode::LauncherUnavailable, None);
        let status = ask(&app, "backend.status", "", true, Scope::Admin)
            .await
            .unwrap();
        let backend = &status["items"][0];
        assert_eq!(backend["available"], false);
        for protection in backend["protections"].as_array().unwrap() {
            assert_eq!(protection["state"], "missing");
            assert!(
                protection["detail"]
                    .as_str()
                    .unwrap()
                    .starts_with("not shown")
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
