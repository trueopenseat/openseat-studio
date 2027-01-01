//! What every page has: the frame with the way to the other pages, the plain
//! frame of a sign-in or a refusal, and the parts that several pages share.

use super::assets;
use super::html::{Html, Icon, html};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::{HeaderValue, StatusCode, header};
use openseat_studio_types::api::{Me, SessionView};
use openseat_studio_types::authz::Role;
use openseat_studio_types::secret::{Secret, SecretHash, random};
use openseat_studio_types::session::SessionState;
use std::sync::LazyLock;

/// The entry of the side that is marked as the present page.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Here {
    Sessions,
    Launch,
    Access,
    Administration,
    Elsewhere,
}

/// Gives a page with its status.
pub fn answer(status: StatusCode, page: Html) -> Response {
    let html = HeaderValue::from_static("text/html; charset=utf-8");
    (status, [(header::CONTENT_TYPE, html)], page.into_string()).into_response()
}

fn document(title: &str, head: &Html, body: &Html) -> Html {
    html!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{title} · OpenSeat Studio</title>
<link rel="icon" href="{icon}" type="image/svg+xml">
<link rel="stylesheet" href="{tokens}">
<link rel="stylesheet" href="{styles}">
<script src="{script}" defer></script>
{head}</head>
{body}
</html>
"#,
        title = title,
        icon = assets::ICON.path(),
        tokens = assets::TOKENS.path(),
        styles = assets::STYLES.path(),
        script = assets::SCRIPT.path(),
        head = *head,
        body = *body,
    )
}

fn wordmark(home: bool) -> Html {
    let words = html!(
        r#"<span class="wordmark-name">OpenSeat</span><span class="wordmark-ipa" role="img" aria-label="pronounced open seat">/əu.pən'si:t/</span><span class="product">Studio</span>"#
    );
    if home {
        html!(r#"<a class="wordmark" href="/">{w}</a>"#, w = words)
    } else {
        html!(r#"<p class="wordmark">{w}</p>"#, w = words)
    }
}

/// The roles in words.
fn roles(me: &Me) -> &'static str {
    if me.roles.contains(&Role::Administrator) {
        "Administrator"
    } else {
        "User"
    }
}

/// A page of a person who is signed in.
pub fn framed(me: &Me, csrf: &str, here: Here, title: &str, body: &Html) -> Html {
    let link = |to: &'static str, entry: Here, icon: Icon, text: &'static str| {
        html!(
            r#"<a class="n" href="{to}"{current}>{icon}<span>{text}</span></a>"#,
            to = to,
            current = (here == entry).then(|| Html::fixed(r#" aria-current="page""#)),
            icon = icon,
            text = text,
        )
    };
    let shown = me.display_name.as_deref().unwrap_or(&me.name);
    let initial: String = shown.chars().take(1).flat_map(char::to_uppercase).collect();
    let body = html!(
        r##"<body class="app">
<a class="skip" href="#main">Skip to the content</a>
<header class="side">
{wordmark}
<nav aria-label="Studio">{home}{launch}{access}{admin}</nav>
<div class="me">
<p class="who"><span class="av" aria-hidden="true">{initial}</span><span class="name"><span class="nm">{name}</span><span class="role">{roles}</span></span></p>
<form method="post" action="/auth/sign-out"><input type="hidden" name="_csrf" value="{csrf}"><button class="n">{out}<span>Sign out</span></button></form>
</div>
</header>
<div class="page">
<main id="main" tabindex="-1">
{body}
</main>
<footer><a href="/api/v1/openapi.json">API description</a></footer>
</div>
</body>"##,
        wordmark = wordmark(true),
        home = link("/", Here::Sessions, Icon::Grid, "Sessions"),
        launch = link("/launch", Here::Launch, Icon::Plus, "New session"),
        access = link("/tokens", Here::Access, Icon::Key, "Account"),
        admin = me.roles.contains(&Role::Administrator).then(|| link(
            "/admin/users",
            Here::Administration,
            Icon::Shield,
            "Admin"
        )),
        initial = initial,
        name = shown,
        roles = roles(me),
        csrf = csrf,
        out = Icon::Out,
        body = *body,
    );
    document(title, &Html::default(), &body)
}

/// A page with one card: the sign-in, the way to a session, a refusal.
pub fn plain(title: &str, head: &Html, body: &Html) -> Html {
    document(title, head, &card(body))
}

fn card(body: &Html) -> Html {
    html!(
        r#"<body class="plain">
<main id="main">
{wordmark}
<div class="card one">
{body}
</div>
</main>
</body>"#,
        wordmark = wordmark(false),
        body = *body,
    )
}

/// The plain frame for a host that serves no file of the Studio: the styles
/// are in the page, and the policy allows these styles and nothing else.
pub fn standalone(title: &str, body: &Html) -> (Html, HeaderValue) {
    const STYLES: &str = concat!(
        include_str!("static/tokens.css"),
        include_str!("static/studio.css")
    );
    static POLICY: LazyLock<HeaderValue> = LazyLock::new(|| {
        let hash = STANDARD.encode(SecretHash::of(STYLES).as_bytes());
        let policy = format!(
            "default-src 'none'; style-src 'sha256-{hash}'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        );
        HeaderValue::from_str(&policy).expect("the policy is ASCII")
    });
    let page = html!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · OpenSeat Studio</title>
<style>{styles}</style>
</head>
{body}
</html>
"#,
        title = title,
        styles = Html::fixed(STYLES),
        body = card(body),
    );
    (page, POLICY.clone())
}

/// The hidden members of a form. `once` is for a form that makes something:
/// sent twice, it acts once.
fn hidden(csrf: &str, method: Option<&str>, once: bool) -> Html {
    // Without a random value the form still works; it is only not
    // protected against being sent twice.
    let key = once
        .then(random::<16>)
        .and_then(Result::ok)
        .map(u128::from_be_bytes)
        .map(|key| {
            html!(
                r#"<input type="hidden" name="_idempotency_key" value="{key}">"#,
                key = format!("{key:032x}"),
            )
        });
    html!(
        r#"<input type="hidden" name="_csrf" value="{csrf}">{method}{key}"#,
        csrf = csrf,
        method =
            method.map(|m| html!(r#"<input type="hidden" name="_method" value="{m}">"#, m = m)),
        key = key,
    )
}

/// A form of one operation.
pub struct Form<'a> {
    /// The path of the operation.
    pub action: String,
    /// The token of the sign-in session.
    pub csrf: &'a str,
    /// The method, where it is not `POST`.
    pub method: Option<&'static str>,
    /// Whether the operation makes something.
    pub once: bool,
    /// Classes of the form.
    pub class: &'static str,
}

impl Form<'_> {
    /// The form around its fields and its button.
    pub fn around(&self, fields: &Html) -> Html {
        html!(
            r#"<form method="post" action="{action}" class="{class}">{hidden}{fields}</form>"#,
            action = self.action,
            class = self.class,
            hidden = hidden(self.csrf, self.method, self.once),
            fields = *fields,
        )
    }
}

/// What [`act`] does.
#[derive(Clone, Copy)]
pub enum Verb {
    Resume,
    Stop,
    KeepAlive,
}

/// A button that does one thing to a session. `name` says to which one, for
/// a person who hears the button without the row around it.
pub fn act(csrf: &str, session: &SessionView, verb: Verb, name: &str, main: bool) -> Html {
    let (path, icon, word) = match verb {
        Verb::Resume => ("resume", Icon::Play, "Resume"),
        Verb::Stop => ("stop", Icon::Stop, "Stop"),
        Verb::KeepAlive => ("keep-alive", Icon::Clock, "Keep running"),
    };
    let form = Form {
        action: format!("/api/v1/sessions/{}/{path}", session.id),
        csrf,
        method: None,
        once: false,
        class: "act",
    };
    form.around(&html!(
        r#"<button{class}>{icon}{word}<span class="visually-hidden"> {name}</span></button>"#,
        class = main.then(|| Html::fixed(r#" class="p""#)),
        icon = icon,
        word = word,
        name = name,
    ))
}

/// The state as a chip: the word, and a colour beside it.
pub fn chip(state: SessionState) -> Html {
    html!(
        r#"<span class="state" data-state="{state}">{state}</span>"#,
        state = state.as_str(),
    )
}

/// A message about what was refused, for a page that goes on.
pub fn problem(text: &str, code: Option<&str>) -> Html {
    html!(
        r#"<div class="problem" role="alert"><p>{text}{code}</p></div>"#,
        text = text,
        code = code.map(|code| html!(
            r#" <a href="/errors/{code}"><code>{code}</code></a>"#,
            code = code
        )),
    )
}

/// A secret that is shown once, with a button that copies it where a script
/// runs.
pub fn secret(name: &'static str, value: &str) -> Html {
    html!(
        r#"<div class="secret"><output id="secret" aria-label="{name}">{value}</output><button type="button" data-copy="secret" hidden>Copy</button></div>"#,
        name = name,
        value = value,
    )
}

/// How a session is called where a sentence names it.
pub fn name_of(session: &SessionView, title: &str) -> String {
    format!("{title} ({})", session.handle)
}

/// The token of the forms of one sign-in session: derived from its cookie,
/// which no other site can read, so nothing is stored for it.
pub fn csrf(cookie: &Secret) -> String {
    Secret::new(format!("openseat-studio csrf\n{}", cookie.expose()))
        .hash()
        .to_hex()
}

/// Whether a form carries the token of its sign-in session.
pub fn csrf_matches(cookie: &Secret, given: &str) -> bool {
    Secret::new(csrf(cookie))
        .hash()
        .matches(&Secret::new(given).hash())
}
