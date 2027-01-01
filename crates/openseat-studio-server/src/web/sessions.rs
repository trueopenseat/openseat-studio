//! The pages of the own sessions: the list, and one session with its logs
//! (WEB-03).

use super::Site;
use super::admin;
use super::html::{Html, Icon, encode, html, moment, tile};
use super::launch::{listener_note, size};
use super::open;
use super::page::{Form, Here, Verb, act, answer, chip, framed, name_of, plain};
use super::visit::{Page, Visit, see_other};
use axum::extract::{Path, State};
use axum::response::Response;
use http::StatusCode;
use openseat_studio_types::api::{
    List, LogSource, LogView, Me, PolicyCause, PolicyWarning, PresetView, ProfileView,
    SessionTypeView, SessionView,
};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::session::{Environment, SessionState, Transition};
use openseat_studio_types::ssh::{HostKey, alias, client_block};
use openseat_studio_types::time::Timestamp;

/// How many lines of a log a page shows.
pub const LOG_LINES: u32 = 200;

/// The names of what sessions are made of, as people read them.
#[derive(Default)]
pub struct Titles {
    pub types: Vec<SessionTypeView>,
    pub presets: Vec<PresetView>,
}

impl Titles {
    /// Reads them. A page is still useful with the plain names, so a
    /// catalogue that cannot be read takes nothing else with it.
    pub async fn read(visit: &Visit) -> Self {
        let types = visit.get::<List<SessionTypeView>>("/api/v1/session-types");
        let presets = visit.get::<List<PresetView>>("/api/v1/presets");
        let (types, presets) = tokio::join!(types, presets);
        Self {
            types: types.map(|list| list.items).unwrap_or_default(),
            presets: presets.map(|list| list.items).unwrap_or_default(),
        }
    }

    pub fn of(&self, session: &SessionView) -> String {
        let name = &session.session_type;
        let found = self.types.iter().find(|t| t.name == *name);
        found.map_or(name, |t| &t.title).clone()
    }

    pub fn environment<'a>(&'a self, session: &'a SessionView) -> &'a str {
        let Environment::Preset { name } = &session.environment;
        let found = self.presets.iter().find(|p| p.name == *name);
        found.map_or(name, |p| &p.title)
    }
}

/// The mark of a part that the script reads again while something moves.
fn live(moving: bool) -> Option<Html> {
    moving.then(|| Html::fixed(r#" data-live="3""#))
}

/// One warning of a policy, with what its reader can do about it.
fn warning(w: &PolicyWarning, session: &SessionView, own: bool, d: &Detail<'_>) -> Html {
    let at = moment(w.deadline, d.now);
    let over = w.deadline <= d.now;
    let left = w.keep_alives_left.unwrap_or_default();
    let what = match (w.policy_cause, w.warn_only, w.held_by.is_some()) {
        (PolicyCause::Lifetime, ..) => html!(
            "This session reaches its longest run time and stops {at}. Work in it does not change that, and it cannot be kept running.",
            at = at,
        ),
        (PolicyCause::Idle, true, _) => html!(
            "Nobody has worked in this session for as long as its idle limit allows ({at}). It is not stopped for that, because nothing tells whether it is busy.",
            at = at,
        ),
        (PolicyCause::Idle, false, true) if over => html!(
            "This session reached its idle limit {at}, but {what}. It goes on until that ends, and stops some minutes later.",
            at = at,
            what = busy(w),
        ),
        (PolicyCause::Idle, false, true) => html!(
            "Nobody works in this session, and its idle limit is reached {at}. Now {what}: while that lasts it is not stopped.",
            at = at,
            what = busy(w),
        ),
        (PolicyCause::Idle, false, false) => html!(
            "Nobody works in this session. It stops {at}, unless somebody goes on in it.",
            at = at,
        ),
    };
    let idle = w.policy_cause == PolicyCause::Idle;
    let may = (idle && own).then(|| match left {
        0 => html!(" It has been kept running as often as is allowed."),
        1 => html!(" You can keep it running once more."),
        n => html!(" You can keep it running {n} more times.", n = n),
    });
    let button = (idle && own && left > 0).then(|| {
        let name = name_of(session, &d.titles.of(session));
        html!(
            r#"<div class="actions">{a}</div>"#,
            a = act(d.csrf, session, Verb::KeepAlive, &name, true)
        )
    });
    html!(
        r#"<div class="note" data-policy="{cause}"><p>{what}{may}</p>{button}</div>"#,
        cause = w.policy_cause.as_str(),
        what = what,
        may = may,
        button = button,
    )
}

fn busy(w: &PolicyWarning) -> &'static str {
    match w.held_by.as_deref() {
        Some("kernel_busy") => "a notebook is computing",
        Some("cgroup_cpu") => "its programs are using the processor",
        _ => "it is busy",
    }
}

/// The things that the owner can do now, the likeliest first.
fn actions(session: &SessionView, name: &str, csrf: &str) -> Html {
    let state = session.state;
    let link = |text: &'static str| {
        html!(
            r#"<a class="btn p" href="{to}">{icon}{text}<span class="visually-hidden"> {name}</span></a>"#,
            to = open::address_of(&session.handle, "/"),
            icon = Icon::Open,
            text = text,
            name = name,
        )
    };
    let first = match state {
        SessionState::Running => link("Open"),
        SessionState::Pending | SessionState::Starting => link("Open when ready"),
        _ => Html::default(),
    };
    let resume = Transition::for_resume(state)
        .is_ok()
        .then(|| act(csrf, session, Verb::Resume, name, true));
    let stop = Transition::for_stop(state)
        .is_ok()
        .then(|| act(csrf, session, Verb::Stop, name, false));
    let delete = Transition::for_delete(state).is_ok().then(|| {
        html!(
            r#"<a class="btn" href="/sessions/{id}?confirm=delete">{icon}Delete<span class="visually-hidden"> {name}</span></a>"#,
            id = session.id.to_string(),
            icon = Icon::Trash,
            name = name,
        )
    });
    html!(
        "{first}{resume}{stop}{delete}",
        first = first,
        resume = resume,
        stop = stop,
        delete = delete
    )
}

/// `/`: the sessions of the person, whatever their role is.
pub async fn home(State(_): State<Site>, visit: Visit) -> Response {
    let page = home_page(&visit).await;
    visit.show(page)
}

async fn home_page(visit: &Visit) -> Page {
    let me = visit.me().await?;
    let cursor = visit.asked("cursor")?;
    let mut path = format!("/api/v1/sessions?owner={}", me.id);
    for state in SessionState::ALL {
        if *state != SessionState::Deleted {
            path.push_str("&state=");
            path.push_str(state.as_str());
        }
    }
    if let Some(cursor) = &cursor {
        path.push_str("&cursor=");
        path.push_str(&encode(cursor));
    }
    let list: List<SessionView> = visit.get(&path).await?;
    let titles = Titles::read(visit).await;
    let csrf = visit.csrf()?;
    let body = home_body(&list, cursor.is_some(), &titles, &csrf, visit.now());
    Ok(answer(
        StatusCode::OK,
        framed(&me, &csrf, Here::Sessions, "Sessions", &body),
    ))
}

fn home_body(
    list: &List<SessionView>,
    further: bool,
    titles: &Titles,
    csrf: &str,
    now: Timestamp,
) -> Html {
    let rows: Html = list
        .items
        .iter()
        .map(|session| row(session, titles, csrf, now))
        .collect();
    let sessions = if !rows.is_empty() {
        html!(r#"<ul class="card rows">{rows}</ul>"#, rows = rows)
    } else if further {
        html!(r#"<div class="card empty"><p>There are no more sessions.</p></div>"#)
    } else {
        html!(
            r#"<div class="card empty">{icon}<h2>You have no sessions yet</h2>
<p>A session is an editor or a terminal that runs on your organisation's machines, with your own files.</p>
<p><a class="btn p" href="/launch">{plus}Start your first session</a></p></div>"#,
            icon = Icon::Screen,
            plus = Icon::Plus,
        )
    };
    let more = list.next_cursor.as_ref().map(|cursor| {
        html!(
            r#"<a class="btn" href="/?cursor={cursor}">Older sessions</a>"#,
            cursor = encode(cursor)
        )
    });
    let newest = further.then(|| html!(r#"<a class="btn" href="/">Newest sessions</a>"#));
    let start = (!list.items.is_empty() || further).then(|| {
        html!(
            r#"<a class="btn p" href="/launch">{plus}New session</a>"#,
            plus = Icon::Plus
        )
    });
    html!(
        r#"<div class="top"><h1>Your sessions</h1>{start}</div>
<section id="sessions" aria-label="Your sessions"{live}>{sessions}</section>
<div class="actions">{newest}{more}</div>"#,
        start = start,
        live = live(list.items.iter().any(|s| s.state.in_progress())),
        sessions = sessions,
        newest = newest,
        more = more,
    )
}

fn row(session: &SessionView, titles: &Titles, csrf: &str, now: Timestamp) -> Html {
    let title = titles.of(session);
    // A session that runs, or that rests, needs no sentence.
    let why = (!matches!(session.state, SessionState::Running | SessionState::Stopped))
        .then(|| html!(r#"<p class="why">{why}</p>"#, why = session.reason.text));
    html!(
        r#"<li class="row">{tile}
<div class="what"><h2><a href="/sessions/{id}">{title}</a></h2>
<p class="mt">{environment} · {profile} · {backend} · <code>{handle}</code></p>{why}</div>
<div class="how">{chip}<span class="mt">{since}</span></div>
<div class="acts">{actions}</div></li>"#,
        handle = session.handle.as_str(),
        tile = tile(&title),
        id = session.id.to_string(),
        title = title,
        environment = titles.environment(session),
        profile = session.resource_profile,
        backend = session.backend,
        why = why,
        chip = chip(session.state),
        since = moment(session.state_changed_at, now),
        actions = actions(session, &name_of(session, &title), csrf),
    )
}

/// `/sessions/{id}`: one session, for its owner and, with less on it, for an
/// administrator.
pub async fn detail(State(_): State<Site>, Path(id): Path<String>, visit: Visit) -> Response {
    let page = detail_page(&visit, &id).await;
    visit.show(page)
}

/// A session with one of its logs.
struct Detail<'a> {
    me: &'a Me,
    session: &'a SessionView,
    titles: &'a Titles,
    profile: Option<&'a ProfileView>,
    source: LogSource,
    log: Result<LogView, Error>,
    csrf: &'a str,
    now: Timestamp,
    /// How to reach it over SSH, for the owner where the operator allows it.
    ssh: Option<Ssh>,
}

/// What an SSH client has to know.
struct Ssh {
    /// The origin of this Studio, for the command.
    studio: String,
    /// The host key, while the agent is connected.
    key: Option<HostKey>,
}

/// The logs of a session: the word in an address and the word on a page.
pub const SOURCES: [(LogSource, &str, &str); 3] = [
    (LogSource::Startup, "startup", "Start-up"),
    (LogSource::Agent, "agent", "Agent"),
    (LogSource::Runtime, "runtime", "Output"),
];

async fn detail_page(visit: &Visit, id: &str) -> Page {
    let me = visit.me().await?;
    let id = SessionId::parse(id)?;
    let session: SessionView = visit.get(&format!("/api/v1/sessions/{id}")).await?;
    let csrf = visit.csrf()?;
    let titles = Titles::read(visit).await;
    let own = session.owner == me.id;
    let title = titles.of(&session);
    if own && visit.asked("confirm")?.as_deref() == Some("delete") {
        if Transition::for_delete(session.state).is_err() {
            return Ok(see_other(&format!("/sessions/{id}")));
        }
        let from_list = visit.came_from().as_deref() == Some("/");
        return Ok(answer(
            StatusCode::OK,
            confirm_delete(&session, &title, &csrf, from_list),
        ));
    }
    let asked = visit.asked("log")?;
    let asked = asked.as_deref().unwrap_or("startup");
    let (source, name, _) = SOURCES
        .into_iter()
        .find(|(_, name, _)| *name == asked)
        .ok_or_else(|| Error::of(ErrorCode::RequestInvalid))?;
    let log = visit
        .get::<LogView>(&format!(
            "/api/v1/sessions/{id}/logs?source={name}&tail={LOG_LINES}"
        ))
        .await;
    // The output of the product is the owner's alone.
    if let Err(error) = &log
        && error.code == ErrorCode::AccessDenied
    {
        return Err(error.clone().into());
    }
    let profiles = visit.get::<List<ProfileView>>("/api/v1/resource-profiles");
    let profiles = profiles.await.map(|list| list.items).unwrap_or_default();
    let app = &visit.site.app;
    let ssh = (own && app.config.offers_ssh()).then(|| Ssh {
        studio: app.config.studio_origin(),
        key: app.agents.ssh_host_key(id, session.generation),
    });
    let body = detail_body(&Detail {
        me: &me,
        session: &session,
        titles: &titles,
        profile: profiles.iter().find(|p| p.name == session.resource_profile),
        source,
        log,
        csrf: &csrf,
        now: visit.now(),
        ssh,
    });
    let here = if own { Here::Sessions } else { Here::Elsewhere };
    let page = framed(&me, &csrf, here, &name_of(&session, &title), &body);
    Ok(answer(StatusCode::OK, page))
}

/// Why a session is as it is. What is known of the case mostly begins with the
/// sentence of the reason, which is not said twice.
pub fn why(sentence: &str, detail: &str) -> String {
    if detail.is_empty() {
        sentence.to_owned()
    } else if detail.starts_with(sentence) {
        detail.to_owned()
    } else {
        format!("{sentence} {detail}")
    }
}

fn detail_body(d: &Detail<'_>) -> Html {
    let s = d.session;
    let own = s.owner == d.me.id;
    let title = d.titles.of(s);
    let fact =
        |name: &'static str, value: Html| html!("<dt>{n}</dt><dd>{v}</dd>", n = name, v = value);
    let text = |value: &str| html!("{v}", v = value);
    let code = |value: &str| html!("<code>{v}</code>", v = value);
    let resources = match d.profile {
        Some(profile) => html!(
            r#"{name}<span class="mt">{size}</span>"#,
            name = profile.name,
            size = size(profile)
        ),
        None => text(&s.resource_profile),
    };
    let owner = (!own).then(|| {
        html!(
            "{owner}{used}",
            owner = fact("Owner", code(&s.owner.to_string())),
            used = admin::use_facts(s, d.now),
        )
    });
    let account = s.identity_name.as_ref();
    let activity = s.last_activity_at;
    let facts = html!(
        "{owner}{environment}{kind}{resources}{backend}{account}{created}{changed}{activity}{run}{handle}",
        owner = owner,
        environment = fact("Started from", text(d.titles.environment(s))),
        kind = fact("Session type", text(&title)),
        resources = fact("Resources", resources),
        backend = fact("Backend", text(&s.backend)),
        account = account.map(|name| fact("Runs as", code(name))),
        created = fact("Created", moment(s.created_at, d.now)),
        changed = fact("Last change", moment(s.state_changed_at, d.now)),
        activity = activity.map(|at| fact("Last activity", moment(at, d.now))),
        run = fact("Starts so far", html!("{n}", n = s.generation)),
        handle = fact("Name", code(s.handle.as_str())),
    );
    let name = name_of(s, &title);
    let ports = (s.state == SessionState::Running).then(|| {
        html!(
            r#"<a class="btn" href="/sessions/{id}/ports">Ports</a>"#,
            id = s.id.to_string()
        )
    });
    let actions = own.then(|| {
        html!(
            r#"<div class="actions">{ports}{a}</div>"#,
            ports = ports,
            a = actions(s, &name, d.csrf)
        )
    });
    let warnings: Html = s.warnings.iter().map(|w| warning(w, s, own, d)).collect();
    // A warning has to reach a page that is already open. Each visit of
    // somebody else is recorded, so theirs is not read again by itself.
    let runs = own && s.state == SessionState::Running;
    let live = live(s.state.in_progress()).or(runs.then(|| Html::fixed(r#" data-live="30""#)));
    let note = (!own).then(|| {
        html!(r#"<p class="note">This session belongs to someone else. You see its data and its start-up and agent logs, and your visit is recorded. Only its owner can open it.</p>"#)
    });
    let of_type = d.titles.types.iter().find(|t| t.name == s.session_type);
    let listener = of_type
        .and_then(listener_note)
        .map(|text| html!(r#"<p class="note">{text}</p>"#, text = text));
    html!(
        r#"<a class="crumb" href="/">{back}Your sessions</a>
<section id="session" aria-label="The session"{live}>
<div class="top"><div class="head">{tile}<div><h1>{title}</h1><p class="sub"><code>{handle}</code></p></div>{chip}</div>{actions}</div>
<p class="lead">{why}</p>
{warnings}{note}{listener}
<div class="g">
<div class="card"><header><h2>Logs</h2>{tabs}</header>{log}</div>
<div class="card"><header><h2>Details</h2></header><dl>{facts}</dl></div>
</div>
{ssh}</section>"#,
        back = Icon::Back,
        live = live,
        warnings = warnings,
        tile = tile(&title),
        title = title,
        handle = s.handle.as_str(),
        chip = chip(s.state),
        actions = actions,
        why = why(&s.reason.text, &s.reason.reason.detail),
        note = note,
        listener = listener,
        tabs = log_tabs(d, own),
        log = log_lines(&d.log, d.source),
        facts = facts,
        ssh = d.ssh.as_ref().map(|ssh| ssh_card(s, ssh)),
    )
}

/// What the owner puts on their computer to use `ssh`, `scp` and `sftp`.
fn ssh_card(s: &SessionView, ssh: &Ssh) -> Html {
    let Some(user) = &s.identity_name else {
        return Html::default();
    };
    let Some(block) = client_block(&s.handle, user, s.id) else {
        return html!(
            r#"<div class="card ssh"><header><h2>SSH</h2></header><p>The name of the account of this session cannot stand in the configuration of an SSH client.</p></div>"#
        );
    };
    let lines = |id: &'static str, text: &str| {
        html!(
            r#"<div class="lines"><pre id="{id}" tabindex="0">{text}</pre><button type="button" data-copy="{id}" hidden>Copy</button></div>"#,
            id = id,
            text = text,
        )
    };
    let name = alias(&s.handle);
    let server = format!("[profiles.default]\nserver = \"{}\"\n", ssh.studio);
    let uses = format!("ssh {name}\nscp FILE {name}:\nsftp {name}\n");
    let key = match &ssh.key {
        Some(key) => html!("<code>{f}</code>", f = key.fingerprint()),
        None => html!("shown while the session runs"),
    };
    html!(
        r#"<div class="card ssh"><header><h2>SSH</h2></header>
<p>You reach this session with <code>ssh</code>, <code>scp</code> and <code>sftp</code> from your computer while it runs. The command <code>openseat-studio</code> has to be installed there. Nobody else can reach it, and no key of yours is needed.</p>
<p>Name this Studio in <code>~/.config/openseat-studio/config.toml</code>, and run <code>openseat-studio login</code> once:</p>
{server}
<p>Put these lines into <code>~/.ssh/config</code>, before every <code>Host *</code> and before a <code>ProxyJump</code> of your own: the first value that the client finds counts.</p>
{block}
<p>Then use the name of the session:</p>
{uses}
<dl><dt>User name</dt><dd><code>{user}</code></dd><dt>Fingerprint of the host key</dt><dd>{key}</dd></dl>
</div>"#,
        server = lines("ssh-server", &server),
        block = lines("ssh-config", &block),
        uses = lines("ssh-uses", &uses),
        user = user,
        key = key,
    )
}

fn log_tabs(d: &Detail<'_>, own: bool) -> Html {
    let tabs: Html = SOURCES
        .iter()
        .filter(|(source, ..)| own || *source != LogSource::Runtime)
        .map(|(source, name, word)| {
            html!(
                r#"<a href="/sessions/{id}?log={name}"{current}>{word}</a>"#,
                id = d.session.id.to_string(),
                name = *name,
                current = (*source == d.source).then(|| Html::fixed(r#" aria-current="true""#)),
                word = *word,
            )
        })
        .collect();
    html!(
        r#"<nav class="seg" aria-label="Logs">{tabs}</nav>"#,
        tabs = tabs
    )
}

/// The lines of a log, or why there are none.
pub fn log_lines(log: &Result<LogView, Error>, source: LogSource) -> Html {
    let log = match log {
        Ok(log) => log,
        Err(error) => {
            return html!(
                r#"<div class="quiet"><p>{text}</p><p><a href="/errors/{code}"><code>{code}</code></a></p></div>"#,
                text = error.message,
                code = error.code.as_str(),
            );
        }
    };
    if log.lines.is_empty() {
        let text = log.note.as_deref().unwrap_or(match source {
            LogSource::Runtime => "The session has written nothing yet.",
            _ => "This log has no lines yet.",
        });
        return html!(r#"<p class="quiet">{text}</p>"#, text = text);
    }
    let lines: Html = log
        .lines
        .iter()
        .map(|line| {
            let time = line.at.to_string();
            html!(
                "<span class=\"at\">{at}</span> <span{class}>{text}</span>\n",
                at = &time[11..19],
                class = (line.stream == "stderr").then(|| Html::fixed(r#" class="err""#)),
                text = line.text,
            )
        })
        .collect();
    let hint = log
        .note
        .as_deref()
        .or(log.truncated.then_some("Older lines are not shown."));
    html!(
        r#"{hint}<pre class="log" tabindex="0" aria-label="Lines of the log, times in UTC">{lines}</pre>"#,
        hint = hint.map(|hint| html!(r#"<p class="quiet">{hint}</p>"#, hint = hint)),
        lines = lines,
    )
}

fn confirm_delete(session: &SessionView, title: &str, csrf: &str, from_list: bool) -> Html {
    let form = Form {
        action: format!("/api/v1/sessions/{}", session.id),
        csrf,
        method: Some("DELETE"),
        once: false,
        class: "actions",
    };
    let here = format!("/sessions/{}", session.id);
    let body = html!(
        r#"<h1>Delete this session?</h1>
<p>You are about to delete <strong>{title} <code>{handle}</code></strong>, which is {state} now. Programs that run in it end, and you cannot resume it.</p>
<p>Your home directory and the files of your workspace stay.</p>
{form}"#,
        title = title,
        handle = session.handle.as_str(),
        state = session.state.as_str(),
        form = form.around(&html!(
            r#"<button class="danger">{icon}Delete the session<span class="visually-hidden"> {name}</span></button><a class="btn" href="{back}">Cancel</a>"#,
            icon = Icon::Trash,
            name = name_of(session, title),
            back = if from_list { "/" } else { &here },
        )),
    );
    plain("Delete a session", &Html::default(), &body)
}
