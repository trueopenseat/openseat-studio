//! `/sessions/{id}/ports`: what listens in a session of one's own, who gets
//! in, and the forms that let others in or keep them out (WEB-04).

use super::Site;
use super::forms::shares_of;
use super::html::{Html, Icon, encode, html, moment};
use super::page::{Form, Here, answer, framed, name_of, plain, problem, secret};
use super::sessions::Titles;
use super::tokens::life_in_words;
use super::visit::{Page, Visit, see_other};
use axum::extract::{Path, State};
use axum::response::Response;
use http::StatusCode;
use openseat_studio_types::api::{
    GrantView, NotShareable, PortView, PortsView, SessionView, SharedPort,
};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::{PortGrantId, SessionId};
use openseat_studio_types::sharing::{Audience, Ceiling, parse_port};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units::Duration;
use serde_json::Value;

/// The page.
pub async fn ports(State(_): State<Site>, Path(id): Path<String>, visit: Visit) -> Response {
    let page = ports_page(&visit, &id).await;
    visit.show(page)
}

async fn ports_page(visit: &Visit, id: &str) -> Page {
    let me = visit.me().await?;
    let id = SessionId::parse(id)?;
    let csrf = visit.csrf()?;
    // Only the owner gets this list, so it is asked for before anything else
    // of the session is.
    let list: Result<PortsView, Error> = visit.get(&format!("/api/v1/sessions/{id}/ports")).await;
    let list = match list {
        // It does not run, or its agent is away. That is a state of the page.
        Err(error) if error.code != ErrorCode::AgentNotConnected => return Err(error.into()),
        list => list,
    };
    let session: SessionView = visit.get(&format!("/api/v1/sessions/{id}")).await?;
    let title = Titles::read(visit).await.of(&session);
    let name = name_of(&session, &title);
    let view = View {
        session: &session,
        name: &name,
        csrf: &csrf,
        now: visit.now(),
        visit,
    };
    if let Some(grant) = visit.asked("revoke")? {
        let grant = PortGrantId::parse(&grant)?;
        let ports = list.iter().flat_map(|list| &list.ports);
        let grant = ports
            .flat_map(|port| &port.grants)
            .find(|g| g.id == grant)
            .ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
        if grant.expired {
            return Err(Error::of(ErrorCode::SharingGrantExpired).into());
        }
        return Ok(answer(StatusCode::OK, view.confirm(grant)));
    }
    if let Some(port) = visit.asked("share")? {
        let port = parse_port(&port)?;
        let list = list?;
        let audience = visit.asked("audience")?;
        let body = view.share(&list, port, audience.as_deref())?;
        let page = framed(&me, &csrf, Here::Sessions, "Share a port", &body);
        return Ok(answer(StatusCode::OK, page));
    }
    let body = view.list(&list);
    let page = framed(&me, &csrf, Here::Sessions, "Ports", &body);
    Ok(answer(StatusCode::OK, page))
}

/// Who an audience is, in a few words.
const fn who(audience: Audience) -> &'static str {
    match audience {
        Audience::Owner => "only you",
        Audience::Named => "the people and groups below",
        Audience::SignedIn => "everybody who can sign in here",
        Audience::PublicLink => "anyone with the link",
    }
}

/// The people of a share as a person writes them.
fn names(grant: &GrantView) -> String {
    let names = grant.principals.iter().map(|p| {
        let full = p.principal.to_string();
        let name = p.name.clone();
        match full.strip_prefix("group:") {
            Some(group) => format!("the group {group}"),
            None => name.unwrap_or_else(|| "a user who is gone".to_owned()),
        }
    });
    names.collect::<Vec<_>>().join(", ")
}

struct View<'a> {
    session: &'a SessionView,
    name: &'a str,
    csrf: &'a str,
    now: Timestamp,
    visit: &'a Visit,
}

impl View<'_> {
    fn home(&self) -> String {
        shares_of(&self.session.id.to_string())
    }

    /// When a share ends.
    fn end(&self, grant: &GrantView) -> Html {
        match grant.expires_at {
            Some(at) if grant.expired => html!("expired {at}", at = moment(at, self.now)),
            Some(at) => html!("ends {at}", at = moment(at, self.now)),
            None => html!("ends when the session stops"),
        }
    }

    fn list(&self, list: &Result<PortsView, Error>) -> Html {
        let inner = match list {
            Err(error) => html!(
                r#"<div class="card empty"><h2>No list of ports now</h2><p>{text} The session is <strong>{state}</strong>. Shares end when it stops.</p></div>"#,
                text = error.message,
                state = self.session.state.as_str(),
            ),
            Ok(list) => self.found(list),
        };
        html!(
            r#"<a class="crumb" href="/sessions/{id}">{back}{name}</a>
<div class="top"><div><h1>Ports</h1><p class="sub">What programs in your session listen on. Only you get in, until you share a port.</p></div></div>
<section id="ports" aria-label="The ports" data-live="30">
{inner}
</section>"#,
            id = self.session.id.to_string(),
            back = Icon::Back,
            name = self.name,
            inner = inner,
        )
    }

    fn found(&self, list: &PortsView) -> Html {
        let stale = list.stale.then(|| {
            html!(
                r#"<p class="note">This is what the session said {at}. It has said nothing since, so no port can be shared now.</p>"#,
                at = moment(list.reported_at, self.now)
            )
        });
        let bound = match list.ceiling {
            Ceiling::Off => Some("The operator has turned ports off, so nobody can open one."),
            Ceiling::Owner => {
                Some("The operator does not let you share ports. You can open them yourself.")
            }
            _ => None,
        };
        let bound = bound.map(|text| html!(r#"<p class="note">{text}</p>"#, text = text));
        let refused = list
            .ports
            .iter()
            .any(|p| p.reason == Some(NotShareable::LadderRefused))
            .then(|| {
                problem(
                    NotShareable::LadderRefused.text(),
                    Some(ErrorCode::ProxyLadderRefused.as_str()),
                )
            });
        let rows: Html = list
            .ports
            .iter()
            .map(|port| self.port(port, list))
            .collect();
        let rows = if list.ports.is_empty() {
            html!(
                r#"<div class="card empty"><h2>Nothing listens</h2><p>Start a program on a port of localhost, such as a development server, and it appears here.</p></div>"#
            )
        } else {
            html!(
                r#"<div class="card ports"><ul>{rows}</ul></div>"#,
                rows = rows
            )
        };
        html!(
            "{refused}{bound}{stale}{rows}",
            bound = bound,
            refused = refused,
            stale = stale,
            rows = rows
        )
    }

    fn port(&self, port: &PortView, list: &PortsView) -> Html {
        let title = match (port.port, &port.path) {
            (Some(number), _) => html!("Port {n}", n = number),
            (None, path) => html!(
                "Socket <code>{path}</code>",
                path = path.as_deref().unwrap_or_default()
            ),
        };
        let open = port.url.as_ref().map(|url| {
            html!(
                r#"<a class="btn" href="{url}">{icon}Open<span class="visually-hidden"> {title}</span></a>"#,
                url = url,
                icon = Icon::Open,
                title = title,
            )
        });
        let may = port.shareable && !list.stale && list.ceiling.allows(Audience::Named);
        let share = port.port.filter(|_| may).map(|number| {
            html!(
                r#"<a class="btn" href="{home}?share={number}">Share<span class="visually-hidden"> {title}</span></a>"#,
                home = self.home(),
                number = number,
                title = title,
            )
        });
        let why = match port.reason {
            Some(reason) => html!("{t}", t = reason.text()),
            None => html!("open to {who}", who = who(port.audience)),
        };
        let grants: Html = port.grants.iter().map(|g| self.grant(g)).collect();
        html!(
            r#"<li class="li"><div class="x"><h2>{title}</h2><span class="mt">{why}</span></div><div class="acts">{open}{share}</div>{grants}</li>"#,
            title = title,
            why = why,
            open = open,
            share = share,
            grants = (!grants.is_empty()).then(|| html!(
                r#"<ul class="shares" aria-label="Shares">{g}</ul>"#,
                g = grants
            )),
        )
    }

    fn grant(&self, grant: &GrantView) -> Html {
        let (title, people) = match grant.audience {
            Audience::Named => (format!("Shared with {}", names(grant)), names(grant)),
            Audience::PublicLink => ("Public link".to_owned(), who(grant.audience).to_owned()),
            other => (format!("Shared with {}", who(other)), who(other).to_owned()),
        };
        // One that is over lets nobody in, and there is nothing to end.
        let action = if grant.expired {
            html!(r#"<span class="state">expired</span>"#)
        } else {
            html!(
                r#"<a class="btn" href="{home}?revoke={id}">End<span class="visually-hidden"> the share of port {port} with {people}</span></a>"#,
                home = self.home(),
                id = encode(&grant.id.to_string()),
                port = grant.port,
                people = people,
            )
        };
        html!(
            r#"<li><div class="x"><span class="nm">{title}</span><span class="mt">{end}</span></div>{action}</li>"#,
            title = title,
            end = self.end(grant),
            action = action,
        )
    }

    /// The form that shares a port with one kind of audience. The kind is
    /// chosen before, so the page says exactly what the button does.
    fn share(&self, list: &PortsView, port: u16, asked: Option<&str>) -> Result<Html, Error> {
        let sharing = &self.visit.site.app.config.sharing;
        let offered: Vec<Audience> = [Audience::Named, Audience::SignedIn, Audience::PublicLink]
            .into_iter()
            .filter(|audience| list.ceiling.allows(*audience))
            .collect();
        let first = offered.first().copied();
        let audience = match asked {
            None => first.ok_or_else(|| Error::of(ErrorCode::SharingAudienceNotAllowed))?,
            Some(asked) => Audience::ALL
                .iter()
                .copied()
                .find(|a| a.as_str() == asked && offered.contains(a))
                .ok_or_else(|| Error::of(ErrorCode::SharingAudienceNotAllowed))?,
        };
        let found = list.ports.iter().find(|p| p.port == Some(port));
        let found = found.ok_or_else(|| Error::of(ErrorCode::SharingNotShareable))?;
        if let Some(reason) = found.reason {
            return Err(Error::new(ErrorCode::SharingNotShareable, reason.text()));
        }
        let home = self.home();
        let tabs: Html = offered
            .iter()
            .map(|a| {
                html!(
                    r#"<a href="{home}?share={port}&amp;audience={a}"{current}>{word}</a>"#,
                    home = home,
                    port = port,
                    a = a.as_str(),
                    current = (*a == audience).then(|| Html::fixed(r#" aria-current="true""#)),
                    word = match a {
                        Audience::SignedIn => "Everybody here",
                        Audience::PublicLink => "Public link",
                        _ => "People and groups",
                    },
                )
            })
            .collect();
        let admits = match audience {
            Audience::PublicLink => {
                "Anyone who has the link gets in, without an account and without signing in. Whoever gets the link can pass it on."
            }
            Audience::SignedIn => "Everybody who can sign in to this Studio gets in.",
            _ => {
                "Only the people you name, and the members of the groups you name, get in, after they sign in to this Studio."
            }
        };
        let people = (audience == Audience::Named).then(|| {
            html!(
                r#"<div class="field"><label for="who">Who gets in</label><textarea id="who" name="principals" rows="3" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="who-help"></textarea><p class="help" id="who-help">One on each line: the name that a person signs in with, or <code>group:</code> and the name of a group.</p></div>"#
            )
        });
        let replaced = found
            .grants
            .iter()
            .find(|g| g.audience == audience && !g.expired);
        let replaced = replaced.map(|g| {
            let text = match audience {
                Audience::PublicLink => {
                    "The port has a public link already. A new one takes its place, and the old link stops working at once.".to_owned()
                }
                Audience::Named => format!(
                    "The port is shared with {} already. The new share takes the place of that one, so name everybody who should get in.",
                    names(g)
                ),
                _ => "The port is shared like this already. The new share takes the place of that one.".to_owned(),
            };
            html!(r#"<p class="note">{text}</p>"#, text = text)
        });
        let ends = if audience == Audience::PublicLink {
            lives(sharing.link_default_expiry, sharing.link_max_expiry)
        } else {
            html!(
                r#"<option value="">When the session stops</option>{more}"#,
                more = ["1h", "8h", "1d", "7d"]
                    .into_iter()
                    .filter_map(Duration::parse)
                    .map(|life| life_option(life, false))
                    .collect::<Html>()
            )
        };
        let form = Form {
            action: format!("/api/v1/sessions/{}/ports/{port}/grants", self.session.id),
            csrf: self.csrf,
            method: None,
            once: true,
            class: "",
        };
        let form = form.around(&html!(
            r#"<input type="hidden" name="audience" value="{audience}">{people}
<div class="field"><label for="life">The share ends</label><select id="life" name="expires_in">{ends}</select><p class="help">You can end it at any time, and it never outlasts this run of the session.</p></div>
<div class="actions"><button class="p">{word}</button><a class="btn" href="{home}">Cancel</a></div>"#,
            audience = audience.as_str(),
            people = people,
            ends = ends,
            word = if audience == Audience::PublicLink {
                "Create the link"
            } else {
                "Share the port"
            },
            home = home,
        ));
        Ok(html!(
            r#"<a class="crumb" href="{home}">{back}Ports</a>
<div class="top"><div><h1>Share port {port}</h1><p class="sub">{name}</p></div></div>
<nav class="seg" aria-label="With whom">{tabs}</nav>
<section class="card panel narrow">
<p><strong>{admits}</strong></p>
<p>They reach the program itself, not a copy, and whatever else listens on port {port} until the share ends. A development server can show them your source code, and some programs let them run commands as you.</p>
{replaced}{form}</section>"#,
            home = home,
            back = Icon::Back,
            port = port,
            name = self.name,
            tabs = tabs,
            admits = admits,
            replaced = replaced,
            form = form,
        ))
    }

    fn confirm(&self, grant: &GrantView) -> Html {
        let form = Form {
            action: format!("/api/v1/port-grants/{}", grant.id),
            csrf: self.csrf,
            method: Some("DELETE"),
            once: false,
            class: "actions",
        };
        let people = match grant.audience {
            Audience::Named => names(grant),
            audience => who(audience).to_owned(),
        };
        let body = html!(
            r#"<h1>End this share?</h1>
<p>You are about to end the share of <strong>port {port}</strong> of {name} with <strong>{people}</strong>, which {end}. Whoever is connected by it is cut off at once.</p>{form}"#,
            port = grant.port,
            name = self.name,
            people = people,
            end = self.end(grant),
            form = form.around(&html!(
                r#"<button class="danger">End the share<span class="visually-hidden"> of port {port} with {people}</span></button><a class="btn" href="{home}">Cancel</a>"#,
                port = grant.port,
                people = people,
                home = self.home(),
            )),
        );
        plain("End a share", &Html::default(), &body)
    }
}

/// How long a link can last: the default of the operator, and what people ask
/// for, up to the limit.
fn lives(default: Duration, max: Duration) -> Html {
    let default = if default.millis() <= max.millis() {
        default
    } else {
        max
    };
    let mut lives: Vec<Duration> = ["1h", "8h", "1d", "3d", "7d"]
        .into_iter()
        .filter_map(Duration::parse)
        .filter(|life| life.millis() <= max.millis() && life.millis() != default.millis())
        .chain([default])
        .collect();
    lives.sort_by_key(|life| life.millis());
    lives
        .iter()
        .map(|life| life_option(*life, life.millis() == default.millis()))
        .collect()
}

fn life_option(life: Duration, chosen: bool) -> Html {
    html!(
        r#"<option value="{life}"{on}>After {words}</option>"#,
        life = life.to_string(),
        on = chosen.then(|| Html::fixed(" selected")),
        words = life_in_words(life),
    )
}

/// The answer to a form that shared a port. A public link stands in it, once.
pub async fn shared(visit: &Visit, session: &str, made: Value) -> Page {
    let made: SharedPort =
        serde_json::from_value(made).map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
    let home = shares_of(session);
    if made.grant.audience != Audience::PublicLink {
        return Ok(see_other(&home));
    }
    let port = made.grant.port;
    let (title, body) = match &made.public_link {
        Some(link) => (
            "Your public link",
            html!(
                r#"<h1>Your public link</h1>
<p>Copy the link to <strong>port {port}</strong> now. It is not shown again. Anyone who has it gets in without signing in.</p>
{secret}
<p class="help">It ends {end}, and when the session stops.</p>
<p class="actions"><a class="btn" href="{home}">I have copied it</a></p>"#,
                port = port,
                secret = secret("The public link", link.expose()),
                end = made.grant.expires_at.map(|at| moment(at, visit.now())),
                home = home,
            ),
        ),
        None => (
            "Your public link",
            html!(
                r#"<h1>This link was made already</h1>
<p>The form was sent twice and made one link to <strong>port {port}</strong>. It stood in the first answer and is not shown again. If you did not copy it, share the port again: the old link stops working then.</p>
<p class="actions"><a class="btn p" href="{home}">The ports</a></p>"#,
                port = port,
                home = home,
            ),
        ),
    };
    Ok(answer(
        StatusCode::OK,
        plain(title, &Html::default(), &body),
    ))
}
