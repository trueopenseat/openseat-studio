//! `/tokens`: the API tokens, the sign-ins and the password of a person
//! (WEB-05), and the pages that show a secret once.

use super::Site;
use super::html::{Html, Icon, encode, html, moment};
use super::page::{Form, Here, answer, framed, plain, secret};
use super::visit::{Page, Visit, see_other};
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use openseat_studio_types::api::{
    CreatedToken, List, Me, OneTimePassword, SignInSessionView, TokenView,
};
use openseat_studio_types::authz::{Role, Scope};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::secret::ApiTokenId;
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units::Duration;
use serde_json::Value;

/// The page.
pub async fn tokens(State(_): State<Site>, visit: Visit) -> Response {
    let page = tokens_page(&visit).await;
    visit.show(page)
}

async fn tokens_page(visit: &Visit) -> Page {
    let me = visit.me().await?;
    let csrf = visit.csrf()?;
    let tokens: Vec<TokenView> = everything(visit, "/api/v1/tokens").await?;
    if let Some(id) = visit.asked("revoke")? {
        let id = ApiTokenId::parse(&id)?;
        let token = tokens
            .iter()
            .find(|token| token.id == id)
            .ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
        if token.revoked_at.is_some() {
            return Ok(see_other("/tokens"));
        }
        return Ok(answer(StatusCode::OK, confirm_revoke(token, &csrf)));
    }
    let sign_ins: Vec<SignInSessionView> = everything(visit, "/api/v1/sign-in-sessions").await?;
    let auth = &visit.site.app.config.auth;
    let now = visit.now();
    // The password belongs to this Studio only where the person signs in
    // with one.
    let local = sign_ins
        .iter()
        .any(|s| s.current && s.method == SignInMethod::Local);
    let body = html!(
        r#"<div class="top"><h1>Your account</h1></div>
<section class="card" aria-labelledby="tokens"><header><h2 id="tokens">API tokens</h2></header>
<p class="quiet">A token lets the command line or a script act as you.</p>{tokens}</section>
<section class="card panel" aria-labelledby="create"><h2 id="create">Create a token</h2>{create}</section>
<section class="card" aria-labelledby="sign-ins"><header><h2 id="sign-ins">Where you are signed in</h2>{everywhere}</header>{sign_ins}</section>
{password}"#,
        tokens = token_list(&tokens, now),
        create = create_form(&me, &csrf, auth.token_default_life, auth.token_max_life),
        everywhere = html!(
            r#"<form method="post" action="/auth/sign-out" class="act"><input type="hidden" name="_csrf" value="{csrf}"><input type="hidden" name="everywhere" value="true"><button>Sign out everywhere</button></form>"#,
            csrf = csrf
        ),
        sign_ins = sign_in_list(&sign_ins, &csrf, now),
        password = local.then(|| password_form(&me, &csrf, auth.min_password_length)),
    );
    let page = framed(&me, &csrf, Here::Access, "Your account", &body);
    Ok(answer(StatusCode::OK, page))
}

/// Every page of a list. Both lists here are short: a person has a limited
/// number of live tokens, and the bound below ends the rest.
async fn everything<T: serde::de::DeserializeOwned>(
    visit: &Visit,
    path: &str,
) -> Result<Vec<T>, Error> {
    let mut all = Vec::new();
    let mut address = format!("{path}?limit=200");
    for _ in 0..10 {
        let list: List<T> = visit.get(&address).await?;
        all.extend(list.items);
        match list.next_cursor {
            Some(cursor) => address = format!("{path}?limit=200&cursor={}", encode(&cursor)),
            None => break,
        }
    }
    Ok(all)
}

pub const fn may(scope: Scope) -> &'static str {
    match scope {
        Scope::Read => "read your sessions and settings",
        Scope::Session => "start, use and end your sessions",
        Scope::Admin => "act as an administrator",
    }
}

fn token_list(tokens: &[TokenView], now: Timestamp) -> Html {
    let over = |t: &TokenView| t.revoked_at.is_some() || t.expires_at <= now;
    let row = |token: &TokenView| {
        let scopes: Vec<&str> = token.scopes.iter().map(|scope| scope.as_str()).collect();
        let end = match token.revoked_at {
            Some(at) => html!("revoked {at}", at = moment(at, now)),
            None if over(token) => html!("expired {at}", at = moment(token.expires_at, now)),
            None => html!("expires {at}", at = moment(token.expires_at, now)),
        };
        let used = match token.last_used_at {
            Some(at) => html!("last used {at}", at = moment(at, now)),
            None => html!("never used"),
        };
        let action = (!over(token)).then(|| {
            html!(
                r#"<a class="btn" href="/tokens?revoke={id}">Revoke<span class="visually-hidden"> {label}</span></a>"#,
                id = encode(&token.id.to_string()),
                label = token.label,
            )
        });
        html!(
            r#"<li class="li"><div class="x"><span class="nm">{label}</span><span class="mt"><code>{id}</code> · {scopes}</span><span class="mt">created {created} · {used} · {end}</span></div>{action}</li>"#,
            label = token.label,
            id = token.id.to_string(),
            scopes = scopes.join(", "),
            created = moment(token.created_at, now),
            used = used,
            end = end,
            action = action,
        )
    };
    if tokens.is_empty() {
        return html!(r#"<p class="quiet">You have no tokens.</p>"#);
    }
    // What works comes before what is over.
    let live = tokens.iter().filter(|t| !over(t)).map(row);
    let ended = tokens.iter().filter(|t| over(t)).map(row);
    html!(
        r#"<ul>{rows}</ul>"#,
        rows = live.chain(ended).collect::<Html>()
    )
}

fn create_form(me: &Me, csrf: &str, default: Duration, max: Duration) -> Html {
    let administrator = me.roles.contains(&Role::Administrator);
    let scopes: Html = Scope::ALL
        .iter()
        .filter(|scope| administrator || **scope != Scope::Admin)
        .map(|scope| {
            html!(
                r#"<label class="option"><input type="checkbox" name="scopes" value="{scope}"{on}><span><span class="nm">{scope}</span><span class="mt">{may}{fresh}</span></span></label>"#,
                scope = scope.as_str(),
                on = (*scope != Scope::Admin).then(|| Html::fixed(" checked")),
                may = may(*scope),
                fresh = if *scope == Scope::Admin {
                    "; asks you to sign in again"
                } else {
                    ""
                },
            )
        })
        .collect();
    // The default of the operator, and what people ask for, below the limit.
    let mut lives: Vec<Duration> = ["7d", "30d", "90d", "365d"]
        .into_iter()
        .filter_map(Duration::parse)
        .filter(|life| life.millis() <= max.millis() && life.millis() != default.millis())
        .chain([default])
        .collect();
    lives.sort_by_key(|life| life.millis());
    let lives: Html = lives
        .iter()
        .map(|life| {
            html!(
                r#"<option value="{life}"{on}>{words}</option>"#,
                life = life.to_string(),
                on = (life.millis() == default.millis()).then(|| Html::fixed(" selected")),
                words = life_in_words(*life),
            )
        })
        .collect();
    let form = Form {
        action: "/api/v1/tokens".to_owned(),
        csrf,
        method: None,
        once: true,
        class: "",
    };
    form.around(&html!(
        r#"<div class="field"><label for="label">Name</label><input id="label" name="label" required maxlength="64" autocomplete="off" aria-describedby="label-help"><p class="help" id="label-help">So that you know it again, such as the computer that uses it.</p></div>
<fieldset><legend>What it may do</legend><div class="options">{scopes}</div></fieldset>
<div class="field"><label for="life">How long it works</label><select id="life" name="expires_in">{lives}</select></div>
<div class="actions"><button class="p">{icon}Create the token</button></div>"#,
        scopes = scopes,
        lives = lives,
        icon = Icon::Key,
    ))
}

pub fn life_in_words(life: Duration) -> String {
    const HOUR: u64 = 3_600_000;
    let millis = life.millis();
    let (count, unit) = if millis.is_multiple_of(24 * HOUR) {
        (millis / (24 * HOUR), "day")
    } else if millis.is_multiple_of(HOUR) {
        (millis / HOUR, "hour")
    } else {
        return life.to_string();
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

fn sign_in_list(sign_ins: &[SignInSessionView], csrf: &str, now: Timestamp) -> Html {
    let rows: Html = sign_ins
        .iter()
        .map(|s| {
            let form = Form {
                action: format!("/api/v1/sign-in-sessions/{}", s.id),
                csrf,
                method: Some("DELETE"),
                once: false,
                class: "act",
            };
            let title = if s.current {
                html!(r#"This browser <span class="state" data-state="running">current</span>"#)
            } else {
                html!("Another browser")
            };
            let end = form.around(&html!(
                r#"<button>{word}<span class="visually-hidden"> of {id}</span></button>"#,
                word = if s.current { "Sign out" } else { "End" },
                id = s.id.to_string(),
            ));
            html!(
                r#"<li class="li"><div class="x"><span class="nm">{title}</span><span class="mt">signed in {created} · last active {active} · ends {end}</span></div>{form}</li>"#,
                title = title,
                created = moment(s.created_at, now),
                active = moment(s.last_active_at, now),
                end = moment(s.expires_at, now),
                form = end,
            )
        })
        .collect();
    html!(r#"<ul>{rows}</ul>"#, rows = rows)
}

fn password_form(me: &Me, csrf: &str, least: u32) -> Html {
    let form = Form {
        action: "/api/v1/me/password".to_owned(),
        csrf,
        method: None,
        once: false,
        class: "",
    };
    // The hidden name lets a password manager store the pair.
    html!(
        r#"<section class="card panel" aria-labelledby="password"><h2 id="password">Change your password</h2>
<p class="help">Your other sign-ins and all your tokens end with the change.</p>{form}</section>"#,
        form = form.around(&html!(
            r#"<div class="field"><label for="current">Current password</label><input id="current" name="current_password" type="password" required autocomplete="current-password"></div>
<div class="field"><label for="new">New password</label><input id="new" name="new_password" type="password" required minlength="{least}" autocomplete="new-password" aria-describedby="new-help"><p class="help" id="new-help">At least {least} characters. The name you sign in with is {name}.</p></div>
<div class="actions"><button class="p">Change the password</button></div>"#,
            least = least,
            name = me.name,
        )),
    )
}

fn confirm_revoke(token: &TokenView, csrf: &str) -> Html {
    let form = Form {
        action: format!("/api/v1/tokens/{}", token.id),
        csrf,
        method: Some("DELETE"),
        once: false,
        class: "actions",
    };
    let body = html!(
        r#"<h1>Revoke this token?</h1>
<p>You are about to revoke <strong>{label} <code>{id}</code></strong>. Whatever uses it is refused from then on, and you cannot take this back.</p>{form}"#,
        label = token.label,
        id = token.id.to_string(),
        form = form.around(&html!(
            r#"<button class="danger">Revoke the token<span class="visually-hidden"> {label}</span></button><a class="btn" href="/tokens">Cancel</a>"#,
            label = token.label,
        )),
    );
    plain("Revoke a token", &Html::default(), &body)
}

/// The answer to a form that made a token. It shows the secret, once. A form
/// that was sent twice made one token, and only its first answer has it.
pub async fn created(visit: &Visit, made: Value) -> Page {
    let page = match serde_json::from_value::<CreatedToken>(made.clone()) {
        Ok(made) => {
            let body = html!(
                r#"<h1>Your new token</h1>
<p>Copy the token of <strong>{label}</strong> now. It is not shown again.</p>
{secret}
<p class="help">It expires {end}.</p>
<p class="actions"><a class="btn" href="/tokens">I have copied it</a></p>"#,
                label = made.metadata.label,
                secret = secret("The token", made.token.expose()),
                end = moment(made.metadata.expires_at, visit.now()),
            );
            plain("Your new token", &Html::default(), &body)
        }
        Err(_) => {
            let made: TokenView = serde_json::from_value(made)
                .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
            let body = html!(
                r#"<h1>This token was made already</h1>
<p>The form was sent twice and made one token, <strong>{label}</strong>. Its secret stood in the first answer and is not shown again. If you did not copy it, revoke the token and create another.</p>
<p class="actions"><a class="btn p" href="/tokens">Your tokens</a><a class="btn" href="/tokens?revoke={id}">Revoke it</a></p>"#,
                label = made.label,
                id = encode(&made.id.to_string()),
            );
            plain("Your token", &Html::default(), &body)
        }
    };
    Ok(answer(StatusCode::OK, page))
}

/// The answer to a form that made a password for somebody else.
pub fn one_time_password(visit: &Visit, made: &OneTimePassword) -> Response {
    let body = html!(
        r#"<h1>A password for one sign-in</h1>
<p>Give this password to <strong>{name}</strong> over a way that you trust. It is not shown again.</p>
{secret}
<p class="help">It ends {end}. At the first sign-in with it the person chooses a password of their own.</p>
<p class="actions"><a class="btn" href="/admin/users/{id}">Done</a></p>"#,
        name = made.user.name,
        secret = secret("The password", made.one_time_password.expose()),
        end = moment(made.one_time_expires_at, visit.now()),
        id = made.user.id.to_string(),
    );
    answer(
        StatusCode::OK,
        plain("A password for one sign-in", &Html::default(), &body),
    )
}
