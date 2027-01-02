//! `/launch`: the start of a session (WEB-03). The page offers what the
//! catalogue offers to this person and adds no rule of its own.

use super::Site;
use super::html::{Html, Icon, encode, html, tile};
use super::page::{Form, Here, answer, framed, problem};
use super::sessions::Titles;
use super::visit::{Page, Visit};
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use openseat_studio_types::api::{BackendView, List, PresetView, ProfileView, SessionTypeView};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::launcher::{BackendKind, Protection};
use openseat_studio_types::session_type::partial_listener_note;

/// The page.
pub async fn launch(State(_): State<Site>, visit: Visit) -> Response {
    let page = launch_page(&visit).await;
    visit.show(page)
}

/// What is offered to the person.
struct Choices {
    titles: Titles,
    profiles: Vec<ProfileView>,
    backends: Result<Vec<BackendView>, Error>,
}

async fn launch_page(visit: &Visit) -> Page {
    let me = visit.me().await?;
    let csrf = visit.csrf()?;
    let presets: List<PresetView> = visit.get("/api/v1/presets").await?;
    let types: List<SessionTypeView> = visit.get("/api/v1/session-types").await?;
    let profiles: List<ProfileView> = visit.get("/api/v1/resource-profiles").await?;
    let backends = visit.get::<List<BackendView>>("/api/v1/backends").await;
    let choices = Choices {
        titles: Titles {
            types: types.items,
            presets: presets.items,
        },
        profiles: profiles.items,
        backends: backends.map(|list| list.items),
    };
    let presets = &choices.titles.presets[..];
    let chosen = match (visit.asked("preset")?, presets) {
        (Some(name), _) => Some(
            presets
                .iter()
                .find(|preset| preset.name == name)
                .ok_or_else(|| Error::of(ErrorCode::PresetUnknown))?,
        ),
        (None, [only]) => Some(only),
        (None, _) => None,
    };
    let body = match chosen {
        Some(preset) => form_of(preset, &choices, &csrf),
        None => list(&choices, &csrf),
    };
    Ok(answer(
        StatusCode::OK,
        framed(&me, &csrf, Here::Launch, "New session", &body),
    ))
}

impl Choices {
    /// The types of a preset, and the one that a start takes when it names
    /// none: the default, or the only one.
    fn types_of(&self, preset: &PresetView) -> (Vec<&SessionTypeView>, Option<&SessionTypeView>) {
        let offered = self.titles.types.iter();
        let offered: Vec<_> = offered
            .filter(|t| preset.session_types.contains(&t.name))
            .collect();
        let usual = match &preset.default_session_type {
            Some(default) => offered.iter().find(|t| t.name == *default).copied(),
            None => (offered.len() == 1).then(|| offered[0]),
        };
        (offered, usual)
    }

    /// The same for the profiles.
    fn profiles_of(&self, preset: &PresetView) -> (Vec<&ProfileView>, Option<&ProfileView>) {
        let offered = self.profiles.iter();
        let offered: Vec<_> = offered
            .filter(|p| preset.resource_profiles.contains(&p.name))
            .collect();
        let usual = match &preset.default_resource_profile {
            Some(default) => offered.iter().find(|p| p.name == *default).copied(),
            None => (offered.len() == 1).then(|| offered[0]),
        };
        (offered, usual)
    }
}

fn start_form<'a>(csrf: &'a str, class: &'static str) -> Form<'a> {
    Form {
        action: "/api/v1/sessions".to_owned(),
        csrf,
        method: None,
        once: true,
        class,
    }
}

/// The members that name the preset.
fn of_preset(preset: &PresetView) -> Html {
    html!(
        r#"<input type="hidden" name="environment.kind" value="preset"><input type="hidden" name="environment.name" value="{name}">"#,
        name = preset.name
    )
}

/// Several presets: each can be started as it is, or with other choices.
fn list(choices: &Choices, csrf: &str) -> Html {
    let presets = &choices.titles.presets;
    if presets.is_empty() {
        return html!(
            r#"<div class="top"><h1>New session</h1></div>
<div class="card empty">{icon}<h2>Nothing to start from</h2><p>No preset is offered to you on this installation. Ask your administrator for one.</p></div>"#,
            icon = Icon::Screen
        );
    }
    let cards: Html = presets
        .iter()
        .map(|preset| {
            let (types, kind) = choices.types_of(preset);
            let (_, profile) = choices.profiles_of(preset);
            let start = kind.zip(profile).map(|(kind, _)| {
                start_form(csrf, "act").around(&html!(
                    r#"{preset}<button class="p">{icon}Start {kind}<span class="visually-hidden"> from {title}</span></button>"#,
                    preset = of_preset(preset),
                    icon = Icon::Play,
                    kind = kind.title,
                    title = preset.title,
                ))
            });
            let words: Vec<&str> = types.iter().map(|t| t.title.as_str()).collect();
            html!(
                r#"<li class="card preset"><div class="head">{tile}<div><h2>{title}</h2><p class="mt">{types}</p></div></div>
<p class="sub">{size}</p>
<div class="actions">{start}<a class="btn{class}" href="/launch?preset={name}">Choose options<span class="visually-hidden"> for {title}</span></a></div></li>"#,
                tile = tile(&preset.title),
                title = preset.title,
                types = words.join(", "),
                size = profile.map_or_else(
                    || "You choose how much of the machine it gets.".to_owned(),
                    |p| format!("Size {}: {}", p.name, size(p)),
                ),
                class = if start.is_some() { "" } else { " p" },
                start = start,
                name = encode(&preset.name),
            )
        })
        .collect();
    html!(
        r#"<div class="top"><div><h1>New session</h1><p class="sub">Start with one of the presets of your organisation.</p></div></div>
<ul class="presets">{cards}</ul>"#,
        cards = cards
    )
}

fn option(group: &'static str, value: &str, on: bool, title: &str, more: &str) -> Html {
    html!(
        r#"<label class="option"><input type="radio" name="{group}" value="{value}" required{on}><span><span class="nm">{title}</span><span class="mt">{more}</span></span></label>"#,
        group = group,
        value = value,
        on = on.then(|| Html::fixed(" checked")),
        title = title,
        more = *more,
    )
}

fn group(legend: &'static str, options: &Html) -> Html {
    html!(
        r#"<fieldset><legend>{legend}</legend><div class="options">{options}</div></fieldset>"#,
        legend = legend,
        options = *options
    )
}

/// One preset with everything that can be chosen for it.
fn form_of(preset: &PresetView, choices: &Choices, csrf: &str) -> Html {
    let (types, kind) = choices.types_of(preset);
    let types: Html = types
        .iter()
        .map(|t| {
            let on = kind.is_some_and(|usual| usual.name == t.name);
            let product = (!t.title.contains(&t.product)).then_some(t.product.as_str());
            let note = listener_note(t);
            let more: Vec<&str> = product.into_iter().chain(note).collect();
            option("session_type", &t.name, on, &t.title, &more.join(". "))
        })
        .collect();
    let (profiles, profile) = choices.profiles_of(preset);
    let profiles: Html = profiles
        .iter()
        .map(|p| {
            let on = profile.is_some_and(|usual| usual.name == p.name);
            option("resource_profile", &p.name, on, &p.name, &size(p))
        })
        .collect();
    let backends = match &choices.backends {
        Err(error) => problem(&error.message, Some(error.code.as_str())),
        Ok(backends) if backends.is_empty() => {
            problem("No backend is open to you. Ask your administrator.", None)
        }
        // One backend is no choice.
        Ok(backends) if backends.len() == 1 => html!(
            r#"<input type="hidden" name="backend" value="{name}">"#,
            name = backends[0].name
        ),
        Ok(backends) => group(
            "Where it runs",
            &backends
                .iter()
                .map(|b| option("backend", &b.name, b.default, &b.name, place(b.kind)))
                .collect(),
        ),
    };
    let crumb = (choices.titles.presets.len() > 1).then(|| {
        html!(
            r#"<a class="crumb" href="/launch">{back}All presets</a>"#,
            back = Icon::Back
        )
    });
    html!(
        r#"{crumb}<div class="top"><div class="head">{tile}<div><h1>New session</h1><p class="sub">From the preset {title}</p></div></div></div>
{form}"#,
        crumb = crumb,
        tile = tile(&preset.title),
        title = preset.title,
        form = start_form(csrf, "card panel").around(&html!(
            r#"{preset}{types}{profiles}{backends}
<p class="help">Your home directory is the same in every session. What you save in it stays when a session ends.</p>
<div class="actions"><button class="p">{icon}Start the session</button><a class="btn" href="/">Cancel</a></div>"#,
            preset = of_preset(preset),
            types = group("What to work with", &types),
            profiles = group("How much of the machine it gets", &profiles),
            backends = backends,
            icon = Icon::Play,
        )),
    )
}

/// What a person should know about a type whose listener is private only in
/// part.
pub fn listener_note(session_type: &SessionTypeView) -> Option<&'static str> {
    let partial = &session_type.partial_protections;
    let shown = partial.contains(&Protection::PrivateListener);
    shown.then(|| partial_listener_note(&session_type.name))?
}

/// Where a kind of backend runs a session.
const fn place(kind: BackendKind) -> &'static str {
    match kind {
        BackendKind::Systemd => "On the host of the Studio",
        BackendKind::Container => "In a container on the host of the Studio",
        BackendKind::Kubernetes => "In a cluster of your organisation",
        BackendKind::External => "Where your organisation runs its own sessions",
    }
}

/// The limits of a profile in words.
pub fn size(profile: &ProfileView) -> String {
    let parts: Vec<String> = [
        profile.cpu.map(|cpu| format!("{cpu} CPU")),
        profile.memory.map(|memory| {
            // `4GiB` as people write it.
            let text = memory.to_string();
            let unit = text.trim_start_matches(|c: char| c.is_ascii_digit());
            format!("{} {unit} memory", &text[..text.len() - unit.len()])
        }),
        profile.processes.map(|count| format!("{count} processes")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if parts.is_empty() {
        "no limit of its own".to_owned()
    } else {
        parts.join(" · ")
    }
}
