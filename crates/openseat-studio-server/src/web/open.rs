//! `/open`: the way to a session and to a port of one (OPEN-01 to OPEN-03). It leads to the
//! session host, or shows why there is nothing to lead to yet. To look at it
//! changes nothing; only the Resume button does.

use super::Site;
use super::html::{Html, encode, html};
use super::page::{Verb, act, answer, chip, name_of, plain, problem};
use super::sessions::{Titles, why};
use super::visit::{Page, Visit, see_other};
use axum::extract::State;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use openseat_studio_auth::Admitted;
use openseat_studio_proxy::Resume;
use openseat_studio_proxy::host::Label;
use openseat_studio_proxy::open::Request;
use openseat_studio_proxy::{Opening, Ticket};
use openseat_studio_types::Handle;
use openseat_studio_types::api::SessionView;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::config::Level;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::ERROR_HEADER;
use openseat_studio_types::session::{Reason, Session, SessionState};
use openseat_studio_types::time::Timestamp;

/// The longest address that is kept through a sign-in (SIGN-08).
const MAX_KEPT: usize = 4096;

/// Where an opening goes: the label of a session host, and a path on it.
pub struct Target {
    label: Label,
    path: String,
}

/// The address of the open page for a target.
pub fn address(target: &Target) -> String {
    let label = target.label.to_string();
    format!("/open?host={label}&path={}", encode(&target.path))
}

/// The address of the open page for a session.
pub fn address_of(handle: &Handle, path: &str) -> String {
    format!("/open?host={}&path={}", handle.as_str(), encode(path))
}

/// The target of an address of the open page, and `None` for every other
/// address.
pub fn target_of(address: &str) -> Option<Target> {
    let query = address.strip_prefix("/open?")?;
    let request = Request::parse(Some(query)).ok()?;
    Some(Target {
        label: request.label,
        path: request.path,
    })
}

/// The address to come back to after a sign-in: that of the open page,
/// written anew from what was read, with nothing else in it.
pub fn kept(next: &str) -> Option<String> {
    if next.len() > MAX_KEPT {
        return None;
    }
    let kept = address(&target_of(next)?);
    (kept.len() <= MAX_KEPT).then_some(kept)
}

/// The page.
pub async fn open(State(_): State<Site>, visit: Visit) -> Response {
    let page = open_page(&visit).await;
    visit.show(page)
}

async fn open_page(visit: &Visit) -> Page {
    let app = &visit.site.app;
    let request = Request::parse(visit.uri.query())?;
    let target = Target {
        label: request.label.clone(),
        path: request.path.clone(),
    };
    let me = match visit.admitted().await {
        Ok(me) => me,
        Err(error) if error.code == ErrorCode::AuthSessionExpired && visit.is_browser() => {
            let next = kept(&address(&target)).map(|next| encode(&next));
            let to = next.map_or_else(
                || "/auth/sign-in".to_owned(),
                |next| format!("/auth/sign-in?next={next}"),
            );
            return Ok(visit.to_sign_in(&to));
        }
        Err(error) => return Err(error.into()),
    };
    // Unknown, deleted and foreign look the same from here on.
    let session = app.store.session_of_handle(target.label.handle().clone());
    let session = session.await?.filter(|s| s.state != SessionState::Deleted);
    let own = matches!(&session, Some(s) if s.spec.owner == me.caller.user);
    if let Some(port) = target.label.port() {
        // The host of a port is for whoever a share names too. It is asked
        // for its owner as well, whom the operator can refuse.
        let runs = matches!(&session, Some(s) if s.state == SessionState::Running);
        if !own || runs {
            may_open_port(visit, &me, &target.label, port).await?;
        }
    } else if !own {
        return Err(foreign(visit, &me, session.as_ref()).await?.into());
    }
    let session = session.ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
    if session.state == SessionState::Running {
        return to_session(visit, &me, &session, &target, &request).await;
    }
    if !own {
        // A share ends with the run of its session, so this one just did.
        return Err(Error::of(ErrorCode::AccessDenied).into());
    }
    if !visit.is_browser() {
        return Err(Error::of(ErrorCode::ProxySessionNotRunning).into());
    }
    // The operator can choose that opening a stopped session resumes it. A
    // refusal of the resume stands on the page, where the button is.
    let mut refused = None;
    if app.config.content.auto_resume
        && session.state == SessionState::Stopped
        && !visit.is_prefetch()
    {
        let resume = app.lifecycle.resume_for_open(session.id, visit.request_id);
        refused = resume.await.err();
    }
    let view: SessionView = visit
        .get(&format!("/api/v1/sessions/{}", session.id))
        .await?;
    if view.state == SessionState::Running {
        return Ok(see_other(&address(&target)));
    }
    waiting_page(visit, &view, &target, refused.as_ref()).await
}

/// Whether the person gets into a shared port. The proxy decides, by the rules
/// that hold for each request to the port later, and writes what it refuses.
async fn may_open_port(visit: &Visit, me: &Admitted, label: &Label, port: u16) -> Result<()> {
    let app = &visit.site.app;
    let user = app.store.user(me.caller.user).await?;
    let user = user.ok_or_else(|| Error::of(ErrorCode::AuthSessionExpired))?;
    app.proxy
        .may_open_port(label, port, &user, visit.client.address, visit.request_id)
        .await
}

/// The refusal for a session of nobody here. The attempt of an administrator
/// is on the record.
async fn foreign(visit: &Visit, me: &Admitted, session: Option<&Session>) -> Result<Error> {
    let app = &visit.site.app;
    let real = session.filter(|s| s.state != SessionState::Deleted);
    if let Some(session) = real.filter(|_| me.caller.administrator) {
        let actor = Actor::user(me.caller.user);
        let event = NewAuditEvent::new(AuditKind::SessionViewed, actor, Outcome::Denied)
            .about(session.id)
            .because(ErrorCode::AccessDenied)
            .from_request(visit.request_id, Some(visit.client.address.to_string()));
        app.store.record(vec![event], app.clock.now()).await?;
    }
    Ok(app.proxy.refused(visit.client.address))
}

/// On to the session host. An address without a challenge goes to `begin`
/// there first, which sends the browser back with one.
async fn to_session(
    visit: &Visit,
    me: &Admitted,
    session: &Session,
    target: &Target,
    request: &Request,
) -> Page {
    let app = &visit.site.app;
    if app.config.content.level == Level::Path {
        return Err(Error::of(ErrorCode::ProxyLadderRefused).into());
    }
    let own = session.spec.owner == me.caller.user;
    if !app.agents.is_connected(session.id, session.generation) {
        if !own {
            return Err(Error::of(ErrorCode::AgentNotConnected).into());
        }
        return not_connected(visit, session, target).await;
    }
    let Some(challenge) = request.challenge.clone() else {
        let begin = app
            .proxy
            .begin_address(&target.label, &target.path, request.retry);
        return Ok(see_other(&begin));
    };
    let sign_in = me
        .sign_in
        .ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
    let ticket = app
        .proxy
        .ticket(Opening {
            session,
            user: me.caller.user,
            sign_in,
            label: &target.label,
            path: &target.path,
            challenge: &challenge,
            source: visit.client.address,
        })
        .await?;
    Ok(match ticket {
        Ticket::Go(address) => see_other(&address),
        Ticket::NotCompleting => {
            let body = html!(
                r#"<h1>Opening does not complete</h1>
<p>The Studio sent your browser to the session several times, and each time it came back. The browser may refuse the cookies of the session, or the session may not answer.</p>
{path}
<p class="actions"><a class="btn p" href="{again}">Try again</a>{details}</p>"#,
                path = path_of(target),
                again = app.proxy.retry_address(&target.label, &target.path),
                details = own.then(|| html!(
                    r#"<a class="btn" href="/sessions/{id}">Session details</a>"#,
                    id = session.id.to_string(),
                )),
            );
            answer(
                StatusCode::OK,
                plain("Opening does not complete", &Html::default(), &body),
            )
        }
    })
}

/// The session runs, but its agent is away. That passes, so the page has the
/// same way once more. It does not ask by itself: the state that it would
/// ask for does not tell.
async fn not_connected(visit: &Visit, session: &Session, target: &Target) -> Page {
    let error = Error::of(ErrorCode::AgentNotConnected);
    if !visit.is_browser() {
        return Err(error.into());
    }
    let titles = Titles::read(visit).await;
    let view = SessionView::from(session);
    let body = html!(
        r#"<h1>{title} does not answer now</h1>
<p>{chip}</p>
<p>{text} The session is running, and this often passes within a minute.</p>
{path}
<p class="actions"><a class="btn p" href="{again}">Try again</a><a class="btn" href="/sessions/{id}">Session details</a></p>
<p class="help"><a href="/errors/{code}"><code>{code}</code></a></p>"#,
        title = titles.of(&view),
        chip = chip(session.state),
        text = error.message,
        path = path_of(target),
        again = address(target),
        id = session.id.to_string(),
        code = error.code.as_str(),
    );
    let status = StatusCode::from_u16(error.http_status()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut response = answer(status, plain("Not connected", &Html::default(), &body));
    let code = HeaderValue::from_static(error.code.as_str());
    response.headers_mut().insert(ERROR_HEADER, code);
    Ok(response)
}

/// The path that is opened, where it is more than the start page.
fn path_of(target: &Target) -> Option<Html> {
    (target.path != "/").then(|| {
        html!(
            r#"<p class="help">Opens <code>{path}</code></p>"#,
            path = target.path
        )
    })
}

/// The steps that a start goes through, as a person knows them.
const STEPS: [(Reason, &str); 5] = [
    (Reason::Queued, "Accepted"),
    (Reason::CreatingSession, "Creating the session"),
    (Reason::PreparingHome, "Preparing your home directory"),
    (Reason::WaitingForAgent, "Connecting to the session"),
    (Reason::StartingProduct, "Starting the editor or notebook"),
];

fn steps(reason: Reason) -> Option<Html> {
    let here = STEPS.iter().position(|(r, _)| *r == reason)?;
    let items: Html = STEPS
        .iter()
        .enumerate()
        .map(|(i, (_, words))| {
            let mark = match i.cmp(&here) {
                std::cmp::Ordering::Less => r#" class="done""#,
                std::cmp::Ordering::Equal => r#" aria-current="step""#,
                std::cmp::Ordering::Greater => "",
            };
            html!(
                "<li{mark}>{words}{done}</li>",
                mark = Html::fixed(mark),
                words = *words,
                done = (i < here)
                    .then(|| Html::fixed(r#"<span class="visually-hidden"> (done)</span>"#)),
            )
        })
        .collect();
    Some(html!(r#"<ol class="steps">{items}</ol>"#, items = items))
}

/// Whether the session is longer in its state than it may be, so that the
/// page cannot trust what it shows.
fn stalled(visit: &Visit, session: &SessionView, now: Timestamp) -> bool {
    let config = &visit.site.app.config;
    let backend = config.backends.iter().find(|b| b.name == session.backend);
    let limit = match session.state {
        SessionState::Pending => config.lifecycle.pending_timeout,
        SessionState::Starting => backend
            .and_then(|b| b.start_timeout)
            .unwrap_or(config.lifecycle.start_timeout),
        _ => return false,
    };
    now.since(session.state_changed_at).as_millis() > u128::from(limit.millis())
}

/// The page for every state in which the session cannot be opened.
async fn waiting_page(
    visit: &Visit,
    session: &SessionView,
    target: &Target,
    refused: Option<&Error>,
) -> Page {
    let titles = Titles::read(visit).await;
    let title = titles.of(session);
    let state = session.state;
    let stalled = stalled(visit, session, visit.now());
    let moving = state.in_progress() && !stalled;
    let heading = match state {
        _ if stalled => format!("{title} takes longer than it should"),
        SessionState::Pending | SessionState::Starting => format!("{title} is starting"),
        SessionState::Stopping => format!("{title} is stopping"),
        SessionState::Deleting => format!("{title} is being deleted"),
        SessionState::Failed => format!("{title} failed"),
        SessionState::Lost => format!("{title} is lost"),
        _ => format!("{title} is stopped"),
    };
    let next = match state {
        _ if stalled => Some(
            "The Studio should have started it or given up by now, so this page has stopped asking. Load it again, or ask your administrator.",
        ),
        SessionState::Pending | SessionState::Starting => {
            Some("It opens here by itself as soon as it is ready.")
        }
        SessionState::Stopping => Some("You can resume it once it has stopped."),
        _ => None,
    };
    let name = name_of(session, &title);
    let resume = matches!(
        state,
        SessionState::Stopped | SessionState::Failed | SessionState::Lost
    );
    let csrf = visit.csrf()?;
    let body = html!(
        r#"<section id="way" aria-label="The state of the session" aria-live="polite"{live}>
<h1>{heading}</h1>
<p>{chip} <code>{handle}</code></p>
{refused}
<p>{why}</p>
{steps}{next}{path}
<p class="help">Reason: <code>{reason}</code></p>
<div class="actions">{resume}{reload}<a class="btn" href="/sessions/{id}">Details and logs</a><a class="btn" href="/">Your sessions</a></div>
</section>"#,
        live = moving.then(|| Html::fixed(r#" data-live="2""#)),
        heading = heading,
        chip = chip(state),
        handle = session.handle.as_str(),
        refused = refused.map(|e| problem(&e.message, Some(e.code.as_str()))),
        why = why(&session.reason.text, &session.reason.reason.detail),
        steps = (!stalled)
            .then(|| steps(session.reason.reason.code))
            .flatten(),
        next = next.map(|text| html!("<p>{text}</p>", text = text)),
        path = path_of(target),
        reason = session.reason.reason.code.as_str(),
        resume = resume.then(|| act(&csrf, session, Verb::Resume, &name, true)),
        reload = stalled.then(|| html!(
            r#"<a class="btn p" href="{again}">Load again</a>"#,
            again = address(target)
        )),
        id = session.id.to_string(),
    );
    // Without a script the browser asks again.
    let head = if moving {
        html!(r#"<noscript><meta http-equiv="refresh" content="3"></noscript>"#)
    } else {
        Html::default()
    };
    let status = refused.map_or(200, Error::http_status);
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let mut response = answer(status, plain(&heading, &head, &body));
    if let Some(error) = refused {
        let headers = response.headers_mut();
        headers.insert(ERROR_HEADER, HeaderValue::from_static(error.code.as_str()));
        if let Some(seconds) = error.retry_after {
            headers.insert(header::RETRY_AFTER, seconds.into());
        }
    }
    Ok(response)
}

/// A resume from this page that was refused: the same page, with the
/// sentence of the refusal.
pub async fn refused_resume(visit: &Visit, target: &Target, error: &Error) -> Page {
    let app = &visit.site.app;
    let handle = target.label.handle().clone();
    if let Some(session) = app.store.session_of_handle(handle).await? {
        let path = format!("/api/v1/sessions/{}", session.id);
        // The API decides whether the person may see it.
        if let Ok(view) = visit.get::<SessionView>(&path).await
            && view.state != SessionState::Running
        {
            return waiting_page(visit, &view, target, Some(error)).await;
        }
    }
    Err(error.clone().into())
}

/// Records that a session was opened by the Resume of this page (OPEN-03).
pub async fn resumed(visit: &Visit, session: &SessionView) -> Result<()> {
    let app = &visit.site.app;
    let event = NewAuditEvent::new(
        AuditKind::SessionOpened,
        Actor::user(session.owner),
        Outcome::Success,
    )
    .about(session.id)
    .because("resume")
    .from_request(visit.request_id, Some(visit.client.address.to_string()));
    app.store.record(vec![event], app.clock.now()).await
}
