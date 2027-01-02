//! `/admin/sessions`: the sessions of everybody with what they use, and one
//! of them without its content.

use super::{
    Area, Desk, Filter, Question, choices, code, fact, field, measured, pages, sign_in_again,
    source, text,
};
use crate::web::html::{Html, Icon, html, moment, tile};
use crate::web::page::{Verb, act, chip, name_of};
use crate::web::sessions::{LOG_LINES, SOURCES, Titles, log_lines, why};
use crate::web::visit::{Page, Visit, see_other};
use openseat_studio_types::api::{List, LogSource, LogView, SessionView, UserView};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::{SessionId, UserId};
use openseat_studio_types::session::{SessionState, Transition};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::usage::{ResourceUse, Unread, bytes, cores};

const SESSIONS: &str = "/admin/sessions";

pub async fn list(visit: &Visit) -> Page {
    let desk = Desk::open(visit, None).await?;
    let filter = Filter::of(visit, &["owner", "state", "backend", "session_type"])?;
    let cursor = visit.asked("cursor")?;
    let titles = Titles::read(visit).await;
    // A name in the field of the owner is as good as an id.
    let owner = match filter.get("owner") {
        "" => Some(None),
        given => match UserId::parse(given) {
            Ok(id) => Some(Some(id)),
            Err(_) => {
                let named = super::address("/api/v1/users", [("name", given)]);
                let mut found: List<UserView> = visit.get(&named).await?;
                found.items.pop().map(|user| Some(user.id))
            }
        },
    };
    let list: List<SessionView> = match owner {
        // Nobody has the name, so there is nothing to ask for.
        None => List {
            items: Vec::new(),
            next_cursor: None,
        },
        Some(owner) => {
            let owner = owner.map(|id| id.to_string());
            let asked = filter.0.iter().filter(|(name, _)| *name != "owner");
            let asked = asked.map(|(name, value)| (*name, value.as_str()));
            let owner = owner.iter().map(|id| ("owner", id.as_str()));
            let cursor = cursor.iter().map(|c| ("cursor", c.as_str()));
            let path = super::address("/api/v1/sessions", asked.chain(owner).chain(cursor));
            visit.get(&path).await?
        }
    };
    let rows: Html = list
        .items
        .iter()
        .map(|session| row(&desk, session, &titles))
        .collect();
    let table = if rows.is_empty() {
        let text = if filter.is_empty() && cursor.is_none() {
            "There are no sessions."
        } else {
            "No session fits."
        };
        html!(
            r#"<div class="card empty"><p>{text}</p></div>"#,
            text = text
        )
    } else {
        html!(
            r#"<table class="card list"><caption class="visually-hidden">Sessions of everybody</caption>
<thead><tr><th scope="col">Session</th><th scope="col">State</th><th scope="col" class="num">CPU</th><th scope="col" class="num">Memory</th><th scope="col" class="num">Processes</th><th scope="col">Measured on</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
<tbody>{rows}</tbody></table>"#,
            rows = rows
        )
    };
    let body = html!(
        r#"<div class="top"><h1>Sessions</h1></div>
<form method="get" action="/admin/sessions" class="filter">{owner}{state}{backend}{kind}<button>Show</button></form>
{table}{pages}"#,
        owner = field(
            "owner",
            "Owner",
            &html!(
                r#"<input id="owner" name="owner" value="{now}" autocomplete="off" autocapitalize="none" spellcheck="false">"#,
                now = filter.get("owner")
            )
        ),
        state = select(
            "state",
            "State",
            &choices(
                filter.get("state"),
                "all",
                SessionState::ALL.iter().map(|s| (s.as_str(), s.as_str()))
            )
        ),
        backend = select(
            "backend",
            "Backend",
            &choices(
                filter.get("backend"),
                "all",
                backends(visit).map(|name| (name, name))
            )
        ),
        kind = select(
            "session_type",
            "Type",
            &choices(
                filter.get("session_type"),
                "all",
                titles.types.iter().map(|t| (&*t.name, &*t.title))
            )
        ),
        table = table,
        pages = pages(
            SESSIONS,
            &filter,
            list.next_cursor.as_ref(),
            cursor.is_some()
        ),
    );
    desk.show(Area::Sessions, "Sessions of everybody", &body)
}

fn select(id: &'static str, label: &'static str, options: &Html) -> Html {
    let select = html!(
        r#"<select id="{id}" name="{id}">{options}</select>"#,
        id = id,
        options = *options
    );
    field(id, label, &select)
}

/// The backends that the operator has set up.
fn backends(visit: &Visit) -> impl Iterator<Item = &str> {
    let all = visit.site.app.config.backends.iter();
    all.map(|backend| backend.name.as_str())
}

/// Whose a session is. A person who was deleted has no name any more.
fn owner(session: &SessionView) -> Html {
    let id = session.owner.to_string();
    match &session.owner_name {
        Some(name) => html!(
            r#"<a href="/admin/users/{id}">{name}</a>"#,
            id = id,
            name = name
        ),
        None => html!("a deleted user, <code>{id}</code>", id = id),
    }
}

/// What a session uses, and `unknown` where the answer says nothing of it.
fn used(session: &SessionView) -> ResourceUse {
    let none = || ResourceUse::unknown(session.backend.clone(), Unread::NotSampled);
    session.resource_use.clone().unwrap_or_else(none)
}

/// What a session uses, as facts of its page.
pub fn use_facts(session: &SessionView, now: Timestamp) -> Html {
    let used = used(session);
    let number = |value: Option<String>| text(value.as_deref().unwrap_or("unknown"));
    html!(
        "{cpu}{memory}{processes}{source}",
        cpu = fact("CPU", &number(used.cpu.0.map(cores))),
        memory = fact("Memory", &number(used.memory.0.map(bytes))),
        processes = fact(
            "Processes",
            &number(used.processes.0.map(|n| n.to_string()))
        ),
        source = fact("Measured on", &source(&used, now)),
    )
}

fn row(desk: &Desk<'_>, session: &SessionView, titles: &Titles) -> Html {
    let title = titles.of(session);
    let name = name_of(session, &title);
    let used = used(session);
    html!(
        r#"<tr><th scope="row"><a class="nm" href="/admin/sessions/{id}">{title}</a><span class="mt">of {owner} · <code>{handle}</code></span></th><td data-name="State">{chip}<span class="mt">{since}</span></td>{measured}<td data-name="Measured on">{source}</td><td class="acts">{actions}</td></tr>"#,
        id = session.id.to_string(),
        title = title,
        owner = owner(session),
        handle = session.handle.as_str(),
        chip = chip(session.state),
        since = moment(session.state_changed_at, desk.now),
        measured = measured(used.cpu, used.memory, used.processes),
        source = source(&used, desk.now),
        actions = actions(desk, session, &name),
    )
}

/// Stop and delete. There is no way to open the session of somebody else.
fn actions(desk: &Desk<'_>, session: &SessionView, name: &str) -> Html {
    let stop = Transition::for_stop(session.state)
        .is_ok()
        .then(|| act(&desk.csrf, session, Verb::Stop, name, false));
    let delete = Transition::for_delete(session.state).is_ok().then(|| {
        html!(
            r#"<a class="btn" href="/admin/sessions/{id}?confirm=delete">{icon}Delete<span class="visually-hidden"> {name}</span></a>"#,
            id = session.id.to_string(),
            icon = Icon::Trash,
            name = name,
        )
    });
    html!("{stop}{delete}", stop = stop, delete = delete)
}

pub async fn detail(visit: &Visit, id: &str) -> Page {
    let desk = Desk::open(visit, None).await?;
    let id = SessionId::parse(id)?;
    let session: SessionView = visit.get(&format!("/api/v1/sessions/{id}")).await?;
    let titles = Titles::read(visit).await;
    let title = titles.of(&session);
    let name = name_of(&session, &title);
    if let Some(step) = visit.asked("confirm")? {
        return confirm(&desk, &session, &title, &name, &step).await;
    }
    // The output of the product is never read here, not even that of an own
    // session: this is the page of somebody who looks after all of them.
    let logs = || SOURCES.iter().filter(|(s, ..)| *s != LogSource::Runtime);
    let asked = visit.asked("log")?;
    let asked = asked.as_deref().unwrap_or("startup");
    let (shown, word, _) = *logs()
        .find(|(_, word, _)| *word == asked)
        .ok_or_else(|| Error::of(ErrorCode::RequestInvalid))?;
    let log = visit
        .get::<LogView>(&format!(
            "/api/v1/sessions/{id}/logs?source={word}&tail={LOG_LINES}"
        ))
        .await;
    let tabs: Html = logs()
        .map(|(source, word, title)| {
            html!(
                r#"<a href="/admin/sessions/{id}?log={word}"{current}>{title}</a>"#,
                id = id.to_string(),
                word = *word,
                current = (*source == shown).then(|| Html::fixed(r#" aria-current="true""#)),
                title = *title,
            )
        })
        .collect();
    let account = session.identity_name.as_ref();
    let activity = session.last_activity_at;
    let facts = html!(
        "{owner}{used}{kind}{environment}{profile}{account}{created}{changed}{activity}{run}{id}",
        owner = fact("Owner", &owner(&session)),
        used = use_facts(&session, desk.now),
        kind = fact("Session type", &text(&session.session_type)),
        environment = fact("Started from", &text(titles.environment(&session))),
        profile = fact("Resource profile", &text(&session.resource_profile)),
        account = account.map(|name| fact("Runs as", &code(name))),
        created = fact("Created", &moment(session.created_at, desk.now)),
        changed = fact("Last change", &moment(session.state_changed_at, desk.now)),
        activity = activity.map(|at| fact("Last activity", &moment(at, desk.now))),
        run = fact("Starts so far", &html!("{n}", n = session.generation)),
        id = fact("Id", &code(&id.to_string())),
    );
    let body = html!(
        r#"<a class="crumb" href="/admin/sessions">{back}All sessions</a>
<div class="top"><div class="head">{tile}<div><h1>{title}</h1><p class="sub"><code>{handle}</code></p></div>{chip}</div><div class="actions">{actions}</div></div>
<p class="lead">Its owner reads: {why}</p>
<div class="g"><div>
<div class="card"><header><h2>Logs</h2><nav class="seg" aria-label="Logs">{tabs}</nav></header>{log}</div>
{more}</div>
<div class="card"><header><h2>Details</h2></header><dl>{facts}</dl></div></div>"#,
        back = Icon::Back,
        tile = tile(&title),
        title = title,
        handle = session.handle.as_str(),
        chip = chip(session.state),
        actions = actions(&desk, &session, &name),
        why = why(&session.reason.text, &session.reason.reason.detail),
        tabs = tabs,
        log = log_lines(&log, shown),
        more = force(&session, &name),
        facts = facts,
    );
    desk.show(Area::Sessions, &name, &body)
}

/// What only an administrator does, where the state allows it: the usual way
/// comes first, so force is offered once a deletion hangs.
fn force(session: &SessionView, name: &str) -> Html {
    use SessionState as S;
    let ask = |step: &'static str, word: &'static str, text: &'static str, more: &'static str| {
        html!(
            r#"<div class="li"><div class="x">{text}<span class="mt">{more}</span></div><a class="btn" href="/admin/sessions/{id}?confirm={step}">{word}<span class="visually-hidden"> {name}</span></a></div>"#,
            text = text,
            more = more,
            id = session.id.to_string(),
            step = step,
            word = word,
            name = name,
        )
    };
    let revoke = matches!(session.state, S::Starting | S::Running | S::Lost).then(|| {
        ask(
            "revoke-agent",
            "Revoke",
            "Revoke the credentials of its agent",
            "For a session that somebody else may have taken over. It ends, and its owner can resume it.",
        )
    });
    let force = (session.state == S::Deleting).then(|| {
        ask(
            "force-delete",
            "Delete by force",
            "Delete by force",
            "For a deletion that the backend does not finish. It is refused until one try has failed.",
        )
    });
    if revoke.is_none() && force.is_none() {
        return Html::default();
    }
    html!(
        r#"<section class="card" aria-labelledby="force"><header><h2 id="force">When something is wrong</h2></header>{revoke}{force}</section>"#,
        revoke = revoke,
        force = force,
    )
}

async fn confirm(
    desk: &Desk<'_>,
    session: &SessionView,
    title: &str,
    name: &str,
    step: &str,
) -> Page {
    let here = format!("{SESSIONS}/{}", session.id);
    let at = format!("/api/v1/sessions/{}", session.id);
    let what = html!(
        "<strong>{title} <code>{handle}</code></strong> of {owner}, which is {state} now",
        title = title,
        handle = session.handle.as_str(),
        owner = owner(session),
        state = session.state.as_str(),
    );
    let question = match step {
        "delete" if Transition::for_delete(session.state).is_err() => return Ok(see_other(&here)),
        "delete" => Question {
            title: "Delete this session?",
            text: html!(
                "<p>You are about to delete {what}. Programs that run in it end, and nobody can resume it.</p><p>The home directory and the files of the workspace stay.</p>",
                what = what
            ),
            fields: Html::default(),
            button: "Delete the session",
            name,
            action: at,
            method: Some("DELETE"),
            back: SESSIONS,
        },
        "force-delete" => {
            if !desk.is_fresh().await {
                return Ok(sign_in_again());
            }
            Question {
                title: "Delete this session by force?",
                text: html!(
                    "<p>You are about to delete {what}. The Studio forgets it even where the backend does not answer.</p><p>Programs and objects of it can stay behind on the backend. The operations page shows them once the backend is reached again.</p>",
                    what = what
                ),
                fields: Html::default(),
                button: "Delete by force",
                name,
                action: format!("{at}/force-delete"),
                method: None,
                back: &here,
            }
        }
        "revoke-agent" => Question {
            title: "Revoke the credentials of the agent?",
            text: html!(
                "<p>This is about {what}. Its agent is refused from now on, and the programs in it end. Its owner can resume it.</p>",
                what = what
            ),
            fields: Html::default(),
            button: "Revoke the credentials",
            name,
            action: format!("{at}/agent/revoke"),
            method: None,
            back: &here,
        },
        _ => return Err(Error::of(ErrorCode::RequestInvalid).into()),
    };
    Ok(question.ask(&desk.csrf))
}
