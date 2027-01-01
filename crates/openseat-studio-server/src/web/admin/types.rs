//! `/admin/session-types`: what each backend has shown of the nine
//! protections, for itself and for a session type. Every state stands as it
//! was earned, and there is no score over them.

use super::{Area, Desk, text};
use crate::web::html::{Html, Icon, encode, html, moment};
use crate::web::sessions::Titles;
use crate::web::visit::{Page, Visit};
use openseat_studio_types::api::{BackendStatus, List, ProtectionView, SessionTypeStatus};
use openseat_studio_types::error::Result;
use openseat_studio_types::launcher::{BackendKind, Established, Protection};
use openseat_studio_types::session_type::partial_listener_note;
use openseat_studio_types::time::Timestamp;

const BACKENDS: &str = "/api/v1/admin/backends";

pub async fn page(visit: &Visit) -> Page {
    let desk = Desk::open(visit, Some(BACKENDS)).await?;
    let titles = Titles::read(visit).await;
    let chosen = visit.asked("type")?;
    let sections = match &chosen {
        Some(name) => of_type(&desk, name, &titles).await?,
        None => of_backends(&desk).await?,
    };
    let app = &visit.site.app;
    let types: Html = app
        .catalogue
        .definitions()
        .map(|(name, definition)| {
            let known = titles.types.iter().find(|t| t.name == name);
            let state = match (&definition, app.catalogue.is_enabled(name)) {
                (Err(_), _) => ("failed", "refused"),
                (Ok(_), true) => ("running", "enabled"),
                (Ok(_), false) => ("off", "not enabled"),
            };
            html!(
                r#"<li class="li"><div class="x"><a class="nm" href="/admin/session-types?type={to}"{current}>{title}</a><span class="mt"><code>{name}</code></span></div><span class="state" data-state="{state}">{word}</span></li>"#,
                to = encode(name),
                current = (chosen.as_deref() == Some(name))
                    .then(|| Html::fixed(r#" aria-current="true""#)),
                title = known.map_or(name, |t| &t.title),
                name = name,
                state = state.0,
                word = state.1,
            )
        })
        .collect();
    let types = if types.is_empty() {
        html!(r#"<p class="quiet">There are none.</p>"#)
    } else {
        html!("<ul>{types}</ul>", types = types)
    };
    let body = html!(
        r#"{sections}
<section class="card" aria-labelledby="types"><header><h2 id="types">Session types</h2></header>{types}</section>"#,
        sections = sections,
        types = types,
    );
    desk.show(Area::Types, "Session types and protections", &body)
}

async fn of_backends(desk: &Desk<'_>) -> Result<Html> {
    let backends: List<BackendStatus> = desk.visit.get(&format!("{BACKENDS}?limit=200")).await?;
    let sections: Html = backends
        .items
        .iter()
        .map(|b| {
            section(
                &b.backend,
                Some(b.kind),
                b.available,
                &b.protections,
                desk.now,
            )
        })
        .collect();
    Ok(html!(
        r#"<div class="top"><div><h1>Session types and protections</h1><p class="sub">What each backend has shown. Choose a type below to see what it changes.</p></div></div>
{sections}"#,
        sections = sections
    ))
}

async fn of_type(desk: &Desk<'_>, name: &str, titles: &Titles) -> Result<Html> {
    let path = format!("/api/v1/admin/session-types/{}/status", encode(name));
    let status: SessionTypeStatus = desk.visit.get(&path).await?;
    let config = &desk.visit.site.app.config;
    let sections: Html = status
        .backends
        .iter()
        .map(|b| {
            let known = config.backends.iter().find(|c| c.name == b.backend);
            let kind = known.map(|c| c.kind);
            section(&b.backend, kind, b.available, &b.protections, desk.now)
        })
        .collect();
    let listener = status.backends.iter().any(|b| {
        let mut all = b.protections.iter();
        all.any(|p| p.name == Protection::PrivateListener && p.state == Established::Partial)
    });
    let note = listener
        .then(|| partial_listener_note(name))
        .flatten()
        .map(|note| html!(r#"<p class="note">{note}</p>"#, note = note));
    let title = titles.types.iter().find(|t| t.name == name);
    Ok(html!(
        r#"<a class="crumb" href="/admin/session-types">{back}All backends</a>
<div class="top"><div><h1>{title}</h1><p class="sub">{enabled} What each backend has shown for this type.</p></div></div>
{note}{sections}"#,
        back = Icon::Back,
        title = title.map_or(name, |t| &t.title),
        enabled = if status.enabled {
            "People can start it."
        } else {
            "The configuration does not enable it."
        },
        note = note,
        sections = sections,
    ))
}

/// One backend with its nine protections.
fn section(
    name: &str,
    kind: Option<BackendKind>,
    available: bool,
    protections: &[ProtectionView],
    now: Timestamp,
) -> Html {
    let rows: Html = protections.iter().map(|p| row(p, now)).collect();
    let (state, word) = if available {
        ("running", "available")
    } else {
        ("failed", "not available")
    };
    html!(
        r#"<section class="backend"><header><h2>{name}</h2><span class="mt">{kind}</span><span class="state" data-state="{state}">{word}</span></header>
<table class="card list"><caption class="visually-hidden">The protections of {name}</caption>
<thead><tr><th scope="col">Protection</th><th scope="col">State</th><th scope="col">What shows it</th><th scope="col">Checked</th></tr></thead>
<tbody>{rows}</tbody></table></section>"#,
        name = name,
        kind = kind.map(|kind| kind.as_str()),
        state = state,
        word = word,
        rows = rows,
    )
}

fn row(p: &ProtectionView, now: Timestamp) -> Html {
    let evidence = match p.evidence.as_str() {
        "" => text("nothing"),
        evidence => text(evidence),
    };
    let class = if p.state == Established::Partial {
        "warning"
    } else {
        "mt"
    };
    let detail = (!p.detail.is_empty()).then(|| {
        html!(
            r#"<span class="{class}">{warning}{detail}</span>"#,
            class = class,
            warning = (p.state == Established::Partial).then_some("Warning: "),
            detail = p.detail,
        )
    });
    html!(
        r#"<tr><th scope="row"><span class="nm">{words}</span><span class="mt"><code>{name}</code></span></th><td data-name="State"><span class="state" data-state="{state}">{state}</span></td><td data-name="What shows it" class="wide">{evidence}{detail}</td><td data-name="Checked">{checked}</td></tr>"#,
        words = words(p.name),
        name = p.name.as_str(),
        state = p.state.as_str(),
        evidence = evidence,
        detail = detail,
        checked = p
            .checked_at
            .map_or_else(|| text("unchecked"), |at| moment(at, now)),
    )
}

/// What a protection is about.
const fn words(protection: Protection) -> &'static str {
    match protection {
        Protection::DistinctIdentity => "Runs as the person's own account",
        Protection::FsIsolation => "Cannot read files of others",
        Protection::PeerIsolation => "Cannot touch processes of others",
        Protection::PrivateListener => "Only its agent reaches its product",
        Protection::CredentialPrivacy => "Nobody else reads its secrets",
        Protection::ProcessCleanup => "A stop ends every process",
        Protection::SurvivesStudioRestart => "Goes on while the Studio restarts",
        Protection::ResourceLimits => "Keeps to its resource limits",
        Protection::NetworkPolicy => "Keeps to its network rules",
    }
}
