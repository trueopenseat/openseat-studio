//! `/admin/users`: the people of the Studio, and what an administrator does
//! with one of them.

use super::{
    Area, Desk, Filter, NOT_ALL, Question, choices, code, fact, field, measured, pages,
    sign_in_again, text, unread,
};
use crate::web::html::{Html, Icon, encode, html, moment};
use crate::web::page::Form;
use crate::web::visit::{Page, Visit, see_other};
use openseat_studio_types::api::{List, MAX_LIMIT, SessionView, TokenView, UserView};
use openseat_studio_types::authz::Role;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::secret::ApiTokenId;
use openseat_studio_types::usage::{Unread, UseSummary, bytes, cores};

const USERS: &str = "/admin/users";

pub async fn list(visit: &Visit) -> Page {
    let desk = Desk::open(visit, Some("/api/v1/users")).await?;
    let filter = Filter::of(visit, &["name", "disabled"])?;
    let cursor = visit.asked("cursor")?;
    let more: Vec<_> = cursor.iter().map(|c| ("cursor", c.as_str())).collect();
    let users: List<UserView> = visit.get(&filter.address("/api/v1/users", &more)).await?;
    let rows: Html = users.items.iter().map(|user| row(user, &desk)).collect();
    let list = if rows.is_empty() {
        html!(
            r#"<div class="card empty"><p>No person fits. The name is the whole name that they sign in with.</p></div>"#
        )
    } else {
        html!(
            r#"<table class="card list"><caption class="visually-hidden">People</caption>
<thead><tr><th scope="col">Person</th><th scope="col">Roles</th><th scope="col" class="num">Running</th><th scope="col" class="num">CPU</th><th scope="col" class="num">Memory</th><th scope="col" class="num">Processes</th><th scope="col">Measured on</th></tr></thead>
<tbody>{rows}</tbody></table>"#,
            rows = rows
        )
    };
    let states = [("false", "can sign in"), ("true", "disabled")];
    let body = html!(
        r#"<div class="top"><h1>Users</h1><div class="actions"><a class="btn p" href="{new}">{plus}New user</a></div></div>
<form method="get" action="/admin/users" class="filter">{name}{state}<button>Show</button></form>
{list}{pages}
<section class="card panel" aria-labelledby="new"><h2 id="new">New user</h2>{create}</section>"#,
        new = Html::fixed("#new"),
        plus = Icon::Plus,
        name = field(
            "name",
            "Name",
            &html!(
                r#"<input id="name" name="name" value="{now}" autocomplete="off" autocapitalize="none" spellcheck="false">"#,
                now = filter.get("name")
            )
        ),
        state = field(
            "disabled",
            "State",
            &html!(
                r#"<select id="disabled" name="disabled">{all}</select>"#,
                all = choices(filter.get("disabled"), "everybody", states)
            )
        ),
        list = list,
        pages = pages(USERS, &filter, users.next_cursor.as_ref(), cursor.is_some()),
        create = create(&desk).await,
    );
    desk.show(Area::Users, "Users", &body)
}

fn row(user: &UserView, desk: &Desk<'_>) -> Html {
    let unknown = UseSummary::of(&[]);
    let used = user.resource_use.as_ref().unwrap_or(&unknown);
    html!(
        r#"<tr><th scope="row"><a class="nm" href="/admin/users/{id}">{name}</a><span class="mt">{shown}</span></th><td data-name="Roles">{roles}{disabled}</td><td class="num" data-name="Running">{running}</td>{measured}<td data-name="Measured on">{source}</td></tr>"#,
        id = user.id.to_string(),
        name = user.name,
        shown = user.display_name,
        roles = roles(user),
        disabled = user.disabled_at.map(|_| off("disabled")),
        running = used.running,
        measured = measured(used.cpu, used.memory, used.processes),
        source = sources(used, desk),
    )
}

fn off(word: &'static str) -> Html {
    html!(
        r#" <span class="state" data-state="failed">{word}</span>"#,
        word = word
    )
}

fn roles(user: &UserView) -> &'static str {
    if user.roles.contains(&Role::Administrator) {
        "administrator"
    } else {
        "user"
    }
}

/// Where a sum comes from. The sessions that are missing in it are named one
/// by one.
fn sources(used: &UseSummary, desk: &Desk<'_>) -> Html {
    if used.running == 0 {
        return html!(r#"<span class="mt">nothing runs</span>"#);
    }
    let missing: Html = used
        .unread
        .iter()
        .map(|one| {
            html!(
                r#"<li><a href="/admin/sessions/{id}"><code>{id}</code></a><span class="mt">{backend}, {why}</span></li>"#,
                id = one.session.to_string(),
                backend = one.source_backend,
                why = match one.reason {
                    // Of some numbers or of all: the sum says which.
                    Unread::NoReadback => NOT_ALL,
                    reason => unread(reason),
                },
            )
        })
        .collect();
    let missing = (!used.unread.is_empty()).then(|| {
        html!(
            r#"<details><summary>{count} of {all} not measured</summary><ul>{missing}</ul></details>"#,
            count = used.unread.len(),
            all = used.running,
            missing = missing,
        )
    });
    html!(
        "{backends}{at}{missing}",
        backends = used.source_backends.join(", "),
        at = used
            .sampled_at
            .map(|at| html!(", {at}", at = moment(at, desk.now))),
        missing = missing,
    )
}

/// The form of a new person. Only a fresh sign-in may give the role with it.
async fn create(desk: &Desk<'_>) -> Html {
    let form = Form {
        action: "/api/v1/users".to_owned(),
        csrf: &desk.csrf,
        method: None,
        once: true,
        class: "",
    };
    let role = if desk.is_fresh().await {
        html!(
            r#"<label class="option"><input type="checkbox" name="administrator" value="true"><span><span class="nm">Administrator</span><span class="mt">sees and changes everything on these pages</span></span></label>"#
        )
    } else {
        html!(
            r#"<p class="help">To make an administrator, <a href="/auth/sign-in?again=1">sign in again</a> first.</p>"#
        )
    };
    form.around(&html!(
        r#"<div class="field"><label for="new-name">Name to sign in with</label><input id="new-name" name="name" required autocomplete="off" autocapitalize="none" spellcheck="false"></div>
<div class="field"><label for="new-shown">Name to show</label><input id="new-shown" name="display_name" autocomplete="off" aria-describedby="new-shown-help"><p class="help" id="new-shown-help">Optional.</p></div>
{role}
<p class="help">The next page shows a password for one sign-in, once.</p>
<div class="actions"><button class="p">{plus}Create the user</button></div>"#,
        role = role,
        plus = Icon::Plus,
    ))
}

pub async fn detail(visit: &Visit, id: &str) -> Page {
    let desk = Desk::open(visit, None).await?;
    let id = UserId::parse(id)?;
    let user: UserView = visit.get(&format!("/api/v1/users/{id}")).await?;
    let fresh = desk.is_fresh().await;
    if let Some(step) = visit.asked("confirm")? {
        return confirm(&desk, &user, &step, fresh).await;
    }
    let cursor = visit.asked("cursor")?;
    let tokens = Filter(vec![("owner", id.to_string())]);
    let more: Vec<_> = cursor.iter().map(|c| ("cursor", c.as_str())).collect();
    let tokens: List<TokenView> = visit.get(&tokens.address("/api/v1/tokens", &more)).await?;
    let body = html!(
        r#"<a class="crumb" href="/admin/users">{back}All users</a>
<div class="top"><div><h1>{name}{disabled}</h1><p class="sub">{shown}</p></div><div class="actions"><a class="btn" href="/admin/sessions?owner={id}">Sessions</a></div></div>
{note}
<div class="g"><div>
{role}{sign_in}{pins}{tokens}{end}
</div>
<div class="card"><header><h2>Details</h2></header><dl>{facts}</dl></div></div>"#,
        back = Icon::Back,
        name = user.name,
        disabled = user.disabled_at.map(|_| off("disabled")),
        shown = user.display_name,
        id = id.to_string(),
        note = (!fresh).then(|| html!(
            r#"<div class="note"><p>To change this person, sign in again first: a change needs a sign-in of the last five minutes. Then come back to this page.</p><div class="actions"><a class="btn p" href="/auth/sign-in?again=1">Sign in again</a></div></div>"#
        )),
        role = names_and_role(&desk, &user, fresh),
        sign_in = sign_in(&desk, &user, fresh),
        pins = pins(&desk, &user),
        tokens = token_list(&desk, &user, &tokens, cursor.is_some()),
        end = ends(&user),
        facts = facts(&desk, &user),
    );
    desk.show(Area::Users, &user.name, &body)
}

fn facts(desk: &Desk<'_>, user: &UserView) -> Html {
    let unknown = UseSummary::of(&[]);
    let used = user.resource_use.as_ref().unwrap_or(&unknown);
    let number = |value: Option<String>| text(value.as_deref().unwrap_or("unknown"));
    html!(
        "{roles}{created}{disabled}{running}{cpu}{memory}{processes}{source}{id}",
        roles = fact("Role", &text(roles(user))),
        created = fact("Created", &moment(user.created_at, desk.now)),
        disabled = user
            .disabled_at
            .map(|at| fact("Disabled", &moment(at, desk.now))),
        running = fact("Running sessions", &html!("{n}", n = used.running)),
        cpu = fact("CPU", &number(used.cpu.0.map(cores))),
        memory = fact("Memory", &number(used.memory.0.map(bytes))),
        processes = fact(
            "Processes",
            &number(used.processes.0.map(|n| n.to_string()))
        ),
        source = fact("Measured on", &sources(used, desk)),
        id = fact("Id", &code(&user.id.to_string())),
    )
}

/// The way to the question before a change.
fn asks(user: &UserView, step: &str, of: Option<&str>, word: &str, name: &str) -> Html {
    html!(
        r#"<a class="btn" href="/admin/users/{id}?confirm={step}{of}">{word}<span class="visually-hidden"> {name}</span></a>"#,
        id = user.id.to_string(),
        step = step,
        of = of.map(|of| html!("&amp;of={of}", of = encode(of))),
        word = word,
        name = name,
    )
}

fn card(id: &'static str, title: &'static str, body: &Html) -> Html {
    html!(
        r#"<section class="card" aria-labelledby="{id}"><header><h2 id="{id}">{title}</h2></header>{body}</section>"#,
        id = id,
        title = title,
        body = *body,
    )
}

fn names_and_role(desk: &Desk<'_>, user: &UserView, fresh: bool) -> Html {
    let form = Form {
        action: format!("/api/v1/users/{}", user.id),
        csrf: &desk.csrf,
        method: Some("PATCH"),
        once: false,
        class: "inline",
    };
    let shown = fresh.then(|| {
        form.around(&html!(
            r#"<div class="field"><label for="shown">Name to show</label><input id="shown" name="display_name" value="{now}" autocomplete="off"></div><button>Save</button>"#,
            now = user.display_name,
        ))
    });
    let is = user.roles.contains(&Role::Administrator);
    let (says, step, word) = if is {
        (
            "This person is an administrator.",
            "remove-role",
            "Remove the role",
        )
    } else {
        (
            "This person is no administrator.",
            "grant-role",
            "Make administrator",
        )
    };
    let role = html!(
        r#"<div class="li"><div class="x">{says}<span class="mt">A group of the sign-in can give the role as well. That is not shown here.</span></div>{ask}</div>"#,
        says = says,
        ask = asks(user, step, None, word, &user.name),
    );
    card(
        "role",
        "Name and role",
        &html!("{shown}{role}", shown = shown, role = role),
    )
}

fn sign_in(desk: &Desk<'_>, user: &UserView, fresh: bool) -> Html {
    let rows: Html = user
        .login_identities
        .iter()
        .map(|identity| {
            let of = identity.id.to_string();
            html!(
                r#"<li class="li"><div class="x"><span class="nm">{key}</span><span class="mt">{method}</span></div>{ask}</li>"#,
                key = identity.account_key,
                method = method(identity.method),
                ask = asks(user, "unlink", Some(&of), "Unlink", &identity.account_key),
            )
        })
        .collect();
    let local = user
        .login_identities
        .iter()
        .any(|identity| identity.method == SignInMethod::Local);
    let password = local.then(|| {
        html!(
            r#"<div class="li"><div class="x">Password<span class="mt">A new password for one sign-in takes the place of theirs.</span></div>{ask}</div>"#,
            ask = asks(user, "password", None, "New password", &user.name),
        )
    });
    let live = html!(
        r#"<div class="li"><div class="x">Where they are signed in<span class="mt">Every browser has to sign in again.</span></div>{ask}</div>"#,
        ask = asks(user, "sign-out", None, "Sign out everywhere", &user.name),
    );
    let form = Form {
        action: format!("/api/v1/users/{}/login-identities", user.id),
        csrf: &desk.csrf,
        method: None,
        once: false,
        class: "inline",
    };
    // What the operator switched on. A password comes with the user.
    let methods = &desk.visit.site.app.config.auth.methods;
    let mut others = methods
        .iter()
        .filter(|m| **m != SignInMethod::Local)
        .map(|m| {
            html!(
                r#"<option value="{m}">{word}</option>"#,
                m = m.as_str(),
                word = method(*m)
            )
        })
        .peekable();
    let link = (fresh && others.peek().is_some()).then(|| {
        form.around(&html!(
            r#"<div class="field"><label for="method">Another way to sign in</label><select id="method" name="method">{others}</select></div><div class="field"><label for="key">Key of the account there</label><input id="key" name="account_key" required autocomplete="off" autocapitalize="none" spellcheck="false"></div><button>Link</button>"#,
            others = others.collect::<Html>(),
        ))
    });
    card(
        "sign-in",
        "Sign-in",
        &html!(
            "<ul>{rows}</ul>{password}{live}{link}",
            rows = rows,
            password = password,
            live = live,
            link = link,
        ),
    )
}

const fn method(method: SignInMethod) -> &'static str {
    match method {
        SignInMethod::Local => "password of the Studio",
        SignInMethod::Oidc => "OpenID Connect",
        SignInMethod::Pam => "account of the host (PAM)",
        SignInMethod::Saml => "SAML",
        SignInMethod::Header => "proxy in front of the Studio",
        SignInMethod::Ldap => "LDAP",
    }
}

fn pins(desk: &Desk<'_>, user: &UserView) -> Html {
    let rows: Html = user
        .identity_pins
        .iter()
        .map(|pin| {
            html!(
                r#"<li class="li"><div class="x"><span class="nm">{name}</span><span class="mt">on {backend} · uid {uid} · gid {gid} · since {at}</span></div>{ask}</li>"#,
                name = pin.name,
                backend = pin.backend,
                uid = pin.uid,
                gid = pin.gid,
                at = moment(pin.pinned_at, desk.now),
                ask = asks(user, "clear-pin", Some(&pin.backend), "Clear", &format!("the account on {}", pin.backend)),
            )
        })
        .collect();
    let body = if rows.is_empty() {
        html!(r#"<p class="quiet">None yet. The first session on a backend settles it.</p>"#)
    } else {
        html!("<ul>{rows}</ul>", rows = rows)
    };
    card("pins", "Accounts that their sessions run as", &body)
}

fn token_list(desk: &Desk<'_>, user: &UserView, tokens: &List<TokenView>, further: bool) -> Html {
    let rows: Html = tokens
        .items
        .iter()
        .map(|token| {
            let scopes: Vec<&str> = token.scopes.iter().map(|scope| scope.as_str()).collect();
            let live = token.revoked_at.is_none() && token.expires_at > desk.now;
            let end = match token.revoked_at {
                Some(at) => html!("revoked {at}", at = moment(at, desk.now)),
                None if live => html!("expires {at}", at = moment(token.expires_at, desk.now)),
                None => html!("expired {at}", at = moment(token.expires_at, desk.now)),
            };
            let used = token.last_used_at.map_or_else(
                || html!("never used"),
                |at| html!("last used {at}", at = moment(at, desk.now)),
            );
            let of = token.id.to_string();
            html!(
                r#"<li class="li"><div class="x"><span class="nm">{label}</span><span class="mt"><code>{id}</code> · {scopes}</span><span class="mt">{used} · {end}</span></div>{ask}</li>"#,
                label = token.label,
                id = of,
                scopes = scopes.join(", "),
                used = used,
                end = end,
                ask = live.then(|| asks(user, "revoke", Some(&of), "Revoke", &token.label)),
            )
        })
        .collect();
    let list = if rows.is_empty() {
        html!(r#"<p class="quiet">There are no tokens.</p>"#)
    } else {
        html!("<ul>{rows}</ul>", rows = rows)
    };
    let here = format!("{USERS}/{}", user.id);
    let none = Filter(Vec::new());
    let pages = pages(&here, &none, tokens.next_cursor.as_ref(), further);
    card(
        "tokens",
        "API tokens",
        &html!("{list}{pages}", list = list, pages = pages),
    )
}

fn ends(user: &UserView) -> Html {
    let name = &user.name;
    let disable = if user.disabled_at.is_some() {
        html!(
            r#"<div class="li"><div class="x">This person cannot sign in.</div>{ask}</div>"#,
            ask = asks(user, "enable", None, "Enable", name),
        )
    } else {
        html!(
            r#"<div class="li"><div class="x">Keep this person out<span class="mt">Everything stays, and can be used again later.</span></div>{ask}</div>"#,
            ask = asks(user, "disable", None, "Disable", name),
        )
    };
    let delete = html!(
        r#"<div class="li"><div class="x">Delete this person<span class="mt">This cannot be taken back.</span></div>{ask}</div>"#,
        ask = asks(user, "delete", None, "Delete", name),
    );
    card(
        "end",
        "End",
        &html!("{disable}{delete}", disable = disable, delete = delete),
    )
}

/// The question before a change, by its word in the address.
async fn confirm(desk: &Desk<'_>, user: &UserView, step: &str, fresh: bool) -> Page {
    // Asked for before the question and not after it.
    if !fresh && step != "revoke" {
        return Ok(sign_in_again());
    }
    let of = desk.visit.asked("of")?.unwrap_or_default();
    let gone = || Error::of(ErrorCode::AccessDenied);
    let back = format!("{USERS}/{}", user.id);
    let at = format!("/api/v1/users/{}", user.id);
    let who = html!("<strong>{name}</strong>", name = user.name);
    let question = Question {
        title: "",
        text: Html::default(),
        fields: Html::default(),
        button: "",
        name: &user.name,
        action: String::new(),
        method: None,
        back: &back,
    };
    let question = match step {
        "disable" => Question {
            title: "Disable this user?",
            text: html!(
                "<p>{who} is signed out everywhere and cannot sign in again until you enable them. Their tokens are revoked for good, and their sessions end. Their files stay.</p>",
                who = who
            ),
            button: "Disable the user",
            action: format!("{at}/disable"),
            ..question
        },
        "enable" => Question {
            title: "Enable this user?",
            text: html!("<p>{who} can sign in again.</p>", who = who),
            button: "Enable the user",
            action: format!("{at}/enable"),
            ..question
        },
        "grant-role" => Question {
            title: "Make this person an administrator?",
            text: html!(
                "<p>{who} can then see and change everything on these pages, the role of others too. They have to sign in again.</p>",
                who = who
            ),
            button: "Make administrator",
            action: format!("{at}/roles/administrator"),
            method: Some("PUT"),
            ..question
        },
        "remove-role" => Question {
            title: "Remove the administrator role?",
            text: html!(
                "<p>{who} can no longer open these pages, and has to sign in again.</p>",
                who = who
            ),
            button: "Remove the role",
            action: format!("{at}/roles/administrator"),
            method: Some("DELETE"),
            ..question
        },
        "sign-out" => Question {
            title: "Sign this person out everywhere?",
            text: html!(
                "<p>Every browser in which {who} is signed in has to sign in again. Running sessions go on.</p>",
                who = who
            ),
            button: "Sign out everywhere",
            action: format!("{at}/sign-in-sessions"),
            method: Some("DELETE"),
            ..question
        },
        "password" => Question {
            title: "Make a new password?",
            text: html!(
                "<p>The password of {who} stops working at once. They are signed out everywhere, and their tokens are revoked. The next page shows a password for one sign-in, once.</p>",
                who = who
            ),
            button: "Make a new password",
            action: format!("{at}/password-reset"),
            ..question
        },
        "unlink" => {
            let mut all = user.login_identities.iter();
            let identity = all.find(|i| i.id.to_string() == of).ok_or_else(gone)?;
            Question {
                title: "Unlink this way to sign in?",
                text: html!(
                    "<p>{who} can no longer sign in as <strong>{key}</strong> ({method}).</p>",
                    who = who,
                    key = identity.account_key,
                    method = method(identity.method),
                ),
                button: "Unlink",
                action: format!("{at}/login-identities/{}", identity.id),
                method: Some("DELETE"),
                ..question
            }
        }
        "clear-pin" => {
            let mut all = user.identity_pins.iter();
            let pin = all.find(|p| p.backend == of).ok_or_else(gone)?;
            Question {
                title: "Clear this account?",
                text: html!(
                    "<p>The sessions of {who} on <strong>{backend}</strong> run as <strong>{name}</strong> (uid {uid}). The next start there settles the account anew. If it is another one, the files of the old one stay behind.</p>",
                    who = who,
                    backend = pin.backend,
                    name = pin.name,
                    uid = pin.uid,
                ),
                fields: html!(
                    r#"<div class="field"><label for="reason">Why</label><input id="reason" name="reason" required autocomplete="off" aria-describedby="reason-help"><p class="help" id="reason-help">It is kept in the audit log.</p></div>"#
                ),
                button: "Clear the account",
                action: format!("{at}/identity-pins/{}/clear", encode(&pin.backend)),
                ..question
            }
        }
        "revoke" => {
            let token = token_of(desk, user, &ApiTokenId::parse(&of)?).await?;
            if token.revoked_at.is_some() {
                return Ok(see_other(&back));
            }
            Question {
                title: "Revoke this token?",
                text: html!(
                    "<p>Whatever uses the token <strong>{label} <code>{id}</code></strong> of {who} is refused from then on. This cannot be taken back.</p>",
                    label = token.label,
                    id = of,
                    who = who,
                ),
                button: "Revoke the token",
                action: format!("/api/v1/tokens/{}", token.id),
                method: Some("DELETE"),
                ..question
            }
        }
        "delete" => Question {
            title: "Delete this user?",
            text: deletion(desk, user, &who).await?,
            button: "Delete the user",
            action: at,
            method: Some("DELETE"),
            ..question
        },
        _ => return Err(Error::of(ErrorCode::RequestInvalid).into()),
    };
    Ok(question.ask(&desk.csrf))
}

/// A token of this person. The API would revoke one of anybody, so a question
/// that names the person stands only for one that is found here.
async fn token_of(desk: &Desk<'_>, user: &UserView, id: &ApiTokenId) -> Result<TokenView> {
    let of_user = Filter(vec![
        ("owner", user.id.to_string()),
        ("limit", MAX_LIMIT.to_string()),
    ]);
    let mut path = of_user.address("/api/v1/tokens", &[]);
    loop {
        let tokens: List<TokenView> = desk.visit.get(&path).await?;
        if let Some(token) = tokens.items.into_iter().find(|t| t.id == *id) {
            return Ok(token);
        }
        let next = tokens.next_cursor;
        let next = next.ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
        path = of_user.address("/api/v1/tokens", &[("cursor", &next)]);
    }
}

/// What a deletion does, with the state in which it leaves the home (HOME-04).
async fn deletion(desk: &Desk<'_>, user: &UserView, who: &Html) -> Result<Html> {
    let path = format!("/api/v1/sessions?owner={}&limit=1", user.id);
    let sessions: List<SessionView> = desk.visit.get(&path).await?;
    let home = if user.identity_pins.is_empty() && sessions.items.is_empty() {
        html!(
            r#"<p>Their home cleanup is <strong>complete</strong> at once: they never had a home here.</p>"#
        )
    } else {
        html!(
            r#"<p>Their home cleanup starts as <strong>pending</strong>: the home directory stays as it is. After the period of grace the operator can remove it with <code>openseat-studio storage cleanup</code>. Nothing removes it by itself.</p>"#
        )
    };
    Ok(html!(
        "<p>You are about to delete {who}. Their sessions end, and their tokens and ways to sign in are gone. This cannot be taken back.</p>\n{home}",
        who = *who,
        home = home,
    ))
}
