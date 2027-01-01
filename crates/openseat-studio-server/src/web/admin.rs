//! The pages of the administrators (WEB-06): people, sessions, the policy,
//! the session types, the audit log and the state of the Studio.
//!
//! As every page they read through the API, which judges the role and writes
//! down what is read. For everybody else each address here answers the same,
//! whatever it names.

mod audit;
mod operations;
mod policy;
mod sessions;
mod types;
mod users;

pub use audit::EXPORT;
pub use policy::explained;
pub use sessions::use_facts;

use super::Site;
use super::html::{Html, encode, html, moment};
use super::page::{Form, Here, answer, framed, plain};
use super::visit::{Page, Stop, Visit, see_other};
use axum::Router;
use axum::extract::Path;
use axum::response::Response;
use axum::routing::get;
use http::StatusCode;
use openseat_studio_types::api::Me;
use openseat_studio_types::authz::Role;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::usage::{Reading, ResourceUse, Unread, bytes, cores};
use serde_json::Value;

/// The addresses of these pages.
pub fn routes() -> Router<Site> {
    /// A page, and one that names something.
    macro_rules! page {
        ($page:path) => {
            get(async |visit: Visit| {
                let page = $page(&visit).await;
                visit.show(page)
            })
        };
        ($page:path, id) => {
            get(async |Path(id): Path<String>, visit: Visit| {
                let page = $page(&visit, &id).await;
                visit.show(page)
            })
        };
    }
    Router::new()
        .route("/admin", get(async || see_other("/admin/users")))
        .route("/admin/users", page!(users::list))
        .route("/admin/users/{id}", page!(users::detail, id))
        .route("/admin/sessions", page!(sessions::list))
        .route("/admin/sessions/{id}", page!(sessions::detail, id))
        .route("/admin/policy", page!(policy::page))
        .route("/admin/session-types", page!(types::page))
        .route("/admin/audit", page!(audit::list))
        .route("/admin/audit/{id}", page!(audit::detail, id))
        .route("/admin/operations", page!(operations::page))
}

/// The areas, in the order of their links.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Area {
    Users,
    Sessions,
    Policy,
    Types,
    Audit,
    Operations,
}

const AREAS: [(Area, &str, &str); 6] = [
    (Area::Users, "/admin/users", "Users"),
    (Area::Sessions, "/admin/sessions", "Sessions"),
    (Area::Policy, "/admin/policy", "Policy"),
    (Area::Types, "/admin/session-types", "Session types"),
    (Area::Audit, "/admin/audit", "Audit log"),
    (Area::Operations, "/admin/operations", "Operations"),
];

/// An administrator who looks at a page.
struct Desk<'a> {
    visit: &'a Visit,
    me: Me,
    csrf: String,
    now: Timestamp,
}

impl<'a> Desk<'a> {
    /// Lets an administrator in. Of everybody else `asks` is asked as well,
    /// because the API writes down some of its refusals. It never names what
    /// the address names, so nothing can be learned from the answer.
    async fn open(visit: &'a Visit, asks: Option<&str>) -> Result<Self, Stop> {
        let me = visit.me().await?;
        if !me.roles.contains(&Role::Administrator) {
            if let Some(path) = asks {
                visit.get::<Value>(path).await?;
            }
            return Err(Error::of(ErrorCode::AccessDenied).into());
        }
        Ok(Self {
            me,
            csrf: visit.csrf()?,
            now: visit.now(),
            visit,
        })
    }

    /// Whether the person signed in a moment ago, as some changes want it.
    async fn is_fresh(&self) -> bool {
        let admitted = self.visit.admitted().await;
        admitted.is_ok_and(|who| who.caller.is_fresh(self.now))
    }

    /// A page with the way to the other areas.
    fn show(&self, area: Area, title: &str, body: &Html) -> Page {
        let links: Html = AREAS
            .into_iter()
            .map(|(one, to, word)| {
                html!(
                    r#"<a href="{to}"{current}>{word}</a>"#,
                    to = *to,
                    current = (one == area).then(|| Html::fixed(r#" aria-current="true""#)),
                    word = *word,
                )
            })
            .collect();
        let body = html!(
            r#"<nav class="seg areas" aria-label="Administration">{links}</nav>
{body}"#,
            links = links,
            body = *body,
        );
        let here = Here::Administration;
        let page = framed(&self.me, &self.csrf, here, title, &body);
        Ok(answer(StatusCode::OK, page))
    }
}

/// The way to a new sign-in, before something that needs a fresh one.
fn sign_in_again() -> Response {
    see_other("/auth/sign-in?again=1")
}

/// A question before something that cannot be taken back, or that ends the
/// work of somebody.
struct Question<'a> {
    title: &'static str,
    text: Html,
    /// More fields of the form.
    fields: Html,
    button: &'static str,
    /// What the button acts on, for a person who hears it alone.
    name: &'a str,
    action: String,
    method: Option<&'static str>,
    back: &'a str,
}

impl Question<'_> {
    fn ask(&self, csrf: &str) -> Response {
        let form = Form {
            action: self.action.clone(),
            csrf,
            method: self.method,
            once: false,
            class: "",
        };
        let body = html!(
            "<h1>{title}</h1>\n{text}{form}",
            title = self.title,
            text = self.text,
            form = form.around(&html!(
                r#"{fields}<div class="actions"><button class="danger">{button}<span class="visually-hidden"> {name}</span></button><a class="btn" href="{back}">Cancel</a></div>"#,
                fields = self.fields,
                button = self.button,
                name = self.name,
                back = self.back,
            )),
        );
        answer(
            StatusCode::OK,
            plain(self.title.trim_end_matches('?'), &Html::default(), &body),
        )
    }
}

/// What the address of a list asks for: only the members that the list has,
/// and none that is empty.
struct Filter(Vec<(&'static str, String)>);

impl Filter {
    fn of(visit: &Visit, names: &[&'static str]) -> Result<Self> {
        let given = visit.query()?;
        let one = |name: &&'static str| {
            let (_, value) = given.iter().find(|(key, _)| key == name)?;
            let value = value.trim();
            (!value.is_empty()).then(|| (*name, value.to_owned()))
        };
        Ok(Self(names.iter().filter_map(one).collect()))
    }

    fn get(&self, name: &str) -> &str {
        let found = self.0.iter().find(|(key, _)| *key == name);
        found.map_or("", |(_, value)| value)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `path` with the members and with `more` behind it.
    fn address(&self, path: &str, more: &[(&str, &str)]) -> String {
        let own = self.0.iter().map(|(name, value)| (*name, value.as_str()));
        let all = own.chain(more.iter().copied());
        address(path, all)
    }
}

/// A path with a query.
fn address<'a>(path: &str, members: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let query: Vec<String> = members
        .into_iter()
        .map(|(name, value)| format!("{name}={}", encode(value)))
        .collect();
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", query.join("&"))
    }
}

/// The links below a list that has more than one page.
fn pages(path: &str, filter: &Filter, next: Option<&String>, further: bool) -> Html {
    let more = next.map(|cursor| {
        html!(
            r#"<a class="btn" href="{to}">Next page</a>"#,
            to = filter.address(path, &[("cursor", cursor)])
        )
    });
    let first = further.then(|| {
        html!(
            r#"<a class="btn" href="{to}">First page</a>"#,
            to = filter.address(path, &[])
        )
    });
    if more.is_none() && first.is_none() {
        return Html::default();
    }
    html!(
        r#"<nav class="actions" aria-label="Pages of the list">{first}{more}</nav>"#,
        first = first,
        more = more,
    )
}

/// The choices of a `select`: the value and the word, with the present one
/// chosen. A present value that is no choice is shown too, so that the form
/// says what the list shows.
fn choices<'a>(now: &str, any: &'a str, all: impl IntoIterator<Item = (&'a str, &'a str)>) -> Html {
    let mut all: Vec<_> = std::iter::once(("", any)).chain(all).collect();
    if !all.iter().any(|(value, _)| *value == now) {
        all.push((now, now));
    }
    all.into_iter()
        .map(|(value, word)| {
            html!(
                r#"<option value="{value}"{on}>{word}</option>"#,
                value = value,
                on = (value == now).then(|| Html::fixed(" selected")),
                word = word,
            )
        })
        .collect()
}

/// A field above a list.
fn field(id: &'static str, label: &'static str, control: &Html) -> Html {
    html!(
        r#"<div class="field"><label for="{id}">{label}</label>{control}</div>"#,
        id = id,
        label = label,
        control = *control,
    )
}

/// A list of facts.
fn fact(name: &str, value: &Html) -> Html {
    html!("<dt>{n}</dt><dd>{v}</dd>", n = name, v = *value)
}

fn text(value: &str) -> Html {
    html!("{v}", v = value)
}

fn code(value: &str) -> Html {
    html!("<code>{v}</code>", v = value)
}

/// JSON as it stands, for what has no page of its own.
fn json(value: &Value) -> Html {
    let text = serde_json::to_string_pretty(value).unwrap_or_default();
    html!(
        r#"<pre class="json" tabindex="0">{text}</pre>"#,
        text = text
    )
}

/// The three numbers of a use as cells of a table.
fn measured(cpu: Reading, memory: Reading, processes: Reading) -> Html {
    let cell = |name: &'static str, value: Option<String>| {
        let value = value.map_or_else(
            || Html::fixed(r#"<span class="mt">unknown</span>"#),
            |value| text(&value),
        );
        html!(
            r#"<td class="num" data-name="{name}">{value}</td>"#,
            name = name,
            value = value
        )
    };
    html!(
        "{cpu}{memory}{processes}",
        cpu = cell("CPU", cpu.0.map(cores)),
        memory = cell("Memory", memory.0.map(bytes)),
        processes = cell("Processes", processes.0.map(|n| n.to_string())),
    )
}

/// Where a use was read and how old it is, or why it is not known.
fn source(used: &ResourceUse, now: Timestamp) -> Html {
    let at = used.sampled_at.map(|at| moment(at, now));
    match (used.reason, at) {
        (Some(Unread::Stale), Some(at)) => html!(
            r#"{backend}, {at}<span class="mt">too old to go by</span>"#,
            backend = used.source_backend,
            at = at,
        ),
        // A number that is missing beside others that are there.
        (Some(reason), Some(at)) => html!(
            r#"{backend}, {at}<span class="mt">{why}</span>"#,
            backend = used.source_backend,
            at = at,
            why = match reason {
                Unread::NoReadback => NOT_ALL,
                _ => "not everything is measured yet",
            },
        ),
        (None, Some(at)) => html!("{backend}, {at}", backend = used.source_backend, at = at),
        (reason, None) => html!(
            r#"{backend}<span class="mt">{why}</span>"#,
            backend = used.source_backend,
            why = unread(reason.unwrap_or(Unread::NotSampled)),
        ),
    }
}

/// Of a backend that never gives one of the numbers.
const NOT_ALL: &str = "does not report every number";

/// Why a use is not known, in a few words behind the name of the backend.
const fn unread(reason: Unread) -> &'static str {
    match reason {
        Unread::NotRunning => "not running",
        Unread::NoReadback => "does not report use",
        Unread::NotSampled => "not measured yet",
        Unread::Stale => "measured too long ago",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_keeps_what_somebody_wrote() {
        let to = address("/admin/users", [("name", "a&b=c"), ("cursor", "x/y")]);
        assert_eq!(to, "/admin/users?name=a%26b%3Dc&cursor=x%2Fy");
        assert_eq!(address("/admin/users", []), "/admin/users");
    }
}
