//! The pages of the sign-in: the form, the forced change of a password, the
//! sign-out, and the approval of the command line (SIGN-02, SIGN-08,
//! SIGN-10).

use super::Site;
use super::forms::{check_origin, is_form, members};
use super::html::{Html, Icon, encode, html};
use super::open;
use super::page::{Here, answer, csrf_matches, framed, plain, problem};
use super::refusals::duration;
use super::visit::{Page, Visit, clear_cookie, cookie, see_other, set_cookie, set_session_cookie};
use axum::Json;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use openseat_studio_auth::{Admitted, Browser, CANNOT_CONFIRM, Origin, SignIn, SignedIn};
use openseat_studio_store::model::DeviceGrant;
use openseat_studio_types::api::{Me, Problem};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::Oidc;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::names::{ERROR_HEADER, FLOW_COOKIE, SESSION_COOKIE};
use openseat_studio_types::secret::{Secret, is_base64url};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// How long a forced change of the password may take, in seconds.
const STEP_LIFE: u64 = 600;
/// The grant type of the device flow.
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The members of a form. Each stands once, and none is unknown. One may be a
/// password, so the values are overwritten when they are dropped.
struct Fields(Vec<(String, Secret)>);

impl Fields {
    async fn read(request: Request, known: &[&str]) -> Result<Self> {
        if !is_form(request.headers()) {
            return Err(Error::new(
                ErrorCode::RequestInvalid,
                "The body has to be a form.",
            ));
        }
        let fields = members(request.into_body()).await?.into_iter();
        let fields: Vec<_> = fields.map(|(n, v)| (n, Secret::new(v))).collect();
        for (i, (name, _)) in fields.iter().enumerate() {
            if !known.contains(&name.as_str()) || fields[..i].iter().any(|(n, _)| n == name) {
                return Err(Error::new(
                    ErrorCode::RequestInvalid,
                    "The form has a member that it should not have.",
                ));
            }
        }
        Ok(Self(fields))
    }

    fn get(&self, name: &str) -> Option<&str> {
        let found = self.0.iter().find(|(n, _)| n == name);
        found.map(|(_, value)| value.expose())
    }

    /// The token of a form here is checked where there is one. These posts
    /// need the exact `Origin` in any case, and a program that signs out or
    /// approves with the cookie has seen no form.
    fn check_csrf(&self, visit: &Visit) -> Result<()> {
        match (visit.cookie()?, self.get("_csrf")) {
            (Some(cookie), Some(given)) if !csrf_matches(&cookie, given) => {
                Err(Error::of(ErrorCode::RequestCsrfRefused))
            }
            _ => Ok(()),
        }
    }
}

impl Visit {
    pub fn origin(&self) -> Origin {
        Origin {
            address: self.client.address,
            request_id: self.request_id,
        }
    }
}

/// `GET /auth/sign-in`.
pub async fn sign_in(State(_): State<Site>, visit: Visit) -> Response {
    let page = sign_in_page(&visit).await;
    visit.show(page)
}

async fn sign_in_page(visit: &Visit) -> Page {
    // An address that is not the open page is dropped and not refused: the
    // person can still sign in.
    let next = visit.asked("next")?.and_then(|next| open::kept(&next));
    let methods = SignInForm::of(visit);
    // A person who is asked to sign in again is signed in, and gets the form.
    // Behind an authenticating proxy each request is a new check.
    let again = visit.asked("again")?.is_some() && methods.is_any();
    if !again && visit.cookie()?.is_some() && visit.get::<Me>("/api/v1/me").await.is_ok() {
        return Ok(see_other(next.as_deref().unwrap_or("/")));
    }
    if !methods.is_any() {
        let error = Error::of(ErrorCode::AuthSessionExpired);
        return Ok(refused_with(&error, no_form(&error)));
    }
    let form = SignInForm {
        next: next.as_deref(),
        again,
        ..methods
    };
    Ok(answer(StatusCode::OK, form.page()))
}

/// What stands on the page where an authenticating proxy signs people in and
/// this request did not come through it.
fn no_form(error: &Error) -> Html {
    let body = html!(
        r#"<h1>Sign in</h1>
{refused}
<p>Your organisation signs you in before you reach the Studio. Open the Studio at its usual address. If you see this page there, tell your administrator.</p>"#,
        refused = refusal(error),
    );
    plain("Sign in", &Html::default(), &body)
}

/// The page with the ways to sign in.
#[derive(Default)]
pub struct SignInForm<'a> {
    pub local: bool,
    pub pam: bool,
    pub ldap: bool,
    pub provider: bool,
    /// Whether the provider can say that a sign-in was just now.
    pub provider_says_when: bool,
    pub next: Option<&'a str>,
    pub again: bool,
    /// The form that was sent, with the name in it.
    pub sent: Option<(SignInMethod, &'a str)>,
    pub refused: Option<&'a Error>,
}

impl SignInForm<'_> {
    /// The ways that are on, and nothing said about them yet.
    pub fn of(visit: &Visit) -> Self {
        let auth = &visit.site.app.config.auth;
        Self {
            local: auth.lists(SignInMethod::Local),
            pam: auth.lists(SignInMethod::Pam),
            ldap: auth.lists(SignInMethod::Ldap),
            provider: auth.lists(SignInMethod::Oidc),
            provider_says_when: auth.oidc.as_ref().is_some_and(Oidc::says_when),
            ..Self::default()
        }
    }

    fn is_any(&self) -> bool {
        self.has_form() || self.provider
    }

    fn has_form(&self) -> bool {
        self.forms().next().is_some()
    }

    /// The ways that ask for a password here, in the order of the page.
    fn forms(&self) -> impl Iterator<Item = SignInMethod> {
        [
            (self.pam, SignInMethod::Pam),
            (self.ldap, SignInMethod::Ldap),
            (self.local, SignInMethod::Local),
        ]
        .into_iter()
        .filter_map(|(on, method)| on.then_some(method))
    }

    /// The link to the provider, or why it is of no use here.
    fn to_provider(&self) -> Html {
        if self.again && !self.provider_says_when {
            return html!(r#"<p class="note">{why}</p>"#, why = CANNOT_CONFIRM);
        }
        let members = [
            self.again.then(|| "again=1".to_owned()),
            self.next.map(|next| format!("next={}", encode(next))),
        ];
        let members: Vec<_> = members.into_iter().flatten().collect();
        let mark = if members.is_empty() { "" } else { "?" };
        html!(
            r#"<div class="actions"><a class="btn wide{first}" href="/auth/oidc/start{members}">Sign in with your organisation</a></div>"#,
            first = if self.has_form() { "" } else { " p" },
            members = format!("{mark}{}", members.join("&")),
        )
    }

    pub fn page(&self) -> Html {
        let body = html!(
            r#"<h1>Sign in</h1>
{why}{refused}
{provider}{forms}"#,
            why = self.again.then(|| html!(
                r#"<p class="note">For your protection, what you asked for needs a sign-in of the last five minutes.{then}</p>"#,
                // Not where nothing on this page can do it.
                then = (self.has_form() || self.provider_says_when)
                    .then(|| Html::fixed(" Sign in again, then repeat it.")),
            )),
            refused = self.refused.map(refusal),
            provider = self.provider.then(|| self.to_provider()),
            forms = self
                .forms()
                .enumerate()
                .map(|(at, method)| self.password_form(at, method))
                .collect::<Html>(),
        );
        plain("Sign in", &Html::default(), &body)
    }

    /// The form at this place of the page for a name and a password. A person
    /// who has several keeps them apart by the title.
    fn password_form(&self, at: usize, method: SignInMethod) -> Html {
        let first = at == 0;
        let sent = self.sent.filter(|(of, _)| *of == method);
        let name = sent.map_or("", |(_, name)| name);
        let title = (self.forms().count() > 1).then_some(match method {
            SignInMethod::Pam => "With your account on this server",
            SignInMethod::Ldap => "With your account of your organisation",
            _ => "With a password of the Studio",
        });
        // An id stands once on a page.
        let (id, password) = [
            ("name", "password"),
            ("name-2", "password-2"),
            ("name-3", "password-3"),
        ][at.min(2)];
        html!(
            r#"<form method="post" action="/auth/sign-in">{title}<input type="hidden" name="method" value="{method}">{next}{again}
<div class="field"><label for="{id}">Name</label><input id="{id}" name="name" value="{name}" required maxlength="{longest}" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false"{on_name}></div>
{password}
<div class="actions"><button class="{primary}wide">Sign in</button></div></form>"#,
            title = title.map(|title| html!("<h2>{title}</h2>", title = title)),
            method = method.as_str(),
            next = self.next.map(|next| html!(
                r#"<input type="hidden" name="next" value="{next}">"#,
                next = next
            )),
            // A refusal brings the same page back, with its link to the
            // provider.
            again = self
                .again
                .then(|| Html::fixed(r#"<input type="hidden" name="again" value="1">"#)),
            id = id,
            name = name,
            longest = if method == SignInMethod::Pam {
                "64"
            } else {
                "256"
            },
            on_name = (self.sent.is_none() && first).then(|| Html::fixed(" autofocus")),
            password = password_field(
                password,
                "password",
                "Password",
                "current-password",
                &Html::default(),
                sent.is_some(),
            ),
            primary = if first { "p " } else { "" },
        )
    }
}

/// A field for a password with a button that shows what was typed.
fn password_field(
    id: &'static str,
    name: &'static str,
    label: &'static str,
    kind: &'static str,
    more: &Html,
    focus: bool,
) -> Html {
    html!(
        r#"<div class="field"><label for="{id}">{label}</label><div class="reveal"><input id="{id}" name="{name}" type="password" required autocomplete="{kind}"{focus}><button type="button" data-reveal="{id}" aria-pressed="false" hidden>Show</button></div>{more}</div>"#,
        id = id,
        name = name,
        label = label,
        kind = kind,
        focus = focus.then(|| Html::fixed(" autofocus")),
        more = *more,
    )
}

/// A refusal above a form that can be sent again.
fn refusal(error: &Error) -> Html {
    let text = match error.retry_after {
        Some(seconds) => format!("{} Try again in {}.", error.message, duration(seconds)),
        None => error.message.clone(),
    };
    problem(&text, Some(error.code.as_str()))
}

/// A form page with the status of the refusal on it.
pub fn refused_with(error: &Error, page: Html) -> Response {
    let status = StatusCode::from_u16(error.http_status()).unwrap_or(StatusCode::BAD_REQUEST);
    let mut response = answer(status, page);
    let headers = response.headers_mut();
    headers.insert(ERROR_HEADER, HeaderValue::from_static(error.code.as_str()));
    if let Some(seconds) = error.retry_after {
        headers.insert(header::RETRY_AFTER, seconds.into());
    }
    response
}

/// Whether a refusal is about what the person typed, so that the form is
/// shown again with it.
const fn typed(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::AuthInvalidCredentials | ErrorCode::AuthRateLimited | ErrorCode::RequestInvalid
    )
}

/// The same for the password of an account of the host or of a directory. The
/// person can act on all that is said of it there, or try again.
const fn typed_elsewhere(code: ErrorCode) -> bool {
    typed(code)
        || matches!(
            code,
            ErrorCode::AuthBrokerUnavailable
                | ErrorCode::AuthNotPermitted
                | ErrorCode::AuthPamTimeout
                | ErrorCode::AuthPasswordExpired
                | ErrorCode::IdentityAccountLocked
                | ErrorCode::IdentityChanged
                | ErrorCode::IdentityDirectoryUnavailable
                | ErrorCode::IdentityNoAccount
                | ErrorCode::IdentityUnmapped
        )
}

/// `POST /auth/sign-in`: the password, or the new password of a forced
/// change.
pub async fn sign_in_post(State(_): State<Site>, visit: Visit, request: Request) -> Response {
    let page = signed_in(&visit, request).await;
    visit.show(page)
}

/// Whether the browser may be given a sign-in cookie.
pub fn over_https(visit: &Visit) -> Result<()> {
    let config = &visit.site.app.config;
    if visit.client.https || config.server.allow_insecure_cookies {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::RequestInvalid,
        "Sign in over HTTPS. This connection is not protected.",
    ))
}

async fn signed_in(visit: &Visit, request: Request) -> Page {
    check_origin(visit)?;
    over_https(visit)?;
    let fields = Fields::read(
        request,
        &[
            "method",
            "name",
            "password",
            "new_password",
            "again",
            "next",
            "_csrf",
        ],
    )
    .await?;
    let methods = SignInForm::of(visit);
    // The other methods are not signed in with by a form.
    let method = match fields.get("method") {
        Some("local") if methods.local => SignInMethod::Local,
        Some("pam") if methods.pam => SignInMethod::Pam,
        Some("ldap") if methods.ldap => SignInMethod::Ldap,
        _ => {
            return Err(Error::new(
                ErrorCode::RequestInvalid,
                "This Studio does not offer that way to sign in.",
            )
            .into());
        }
    };
    if method == SignInMethod::Local && fields.get("new_password").is_some() {
        return changed(visit, &fields).await;
    }
    let (Some(name), Some(password)) = (fields.get("name"), fields.get("password")) else {
        return Err(Error::of(ErrorCode::RequestInvalid).into());
    };
    let previous = visit.cookie()?;
    let next = fields.get("next").and_then(open::kept);
    let browser = Browser {
        previous: previous.as_ref(),
        next: next.as_deref(),
    };
    let auth = &visit.site.app.auth;
    let (password, origin) = (Secret::new(password), visit.origin());
    let done = match method {
        SignInMethod::Pam => auth
            .sign_in_pam(name, password, browser, origin)
            .await
            .map(SignIn::Done),
        SignInMethod::Ldap => auth
            .sign_in_ldap(name, password, browser, origin)
            .await
            .map(SignIn::Done),
        _ => auth.sign_in_local(name, password, browser, origin).await,
    };
    let shown = match method {
        SignInMethod::Pam | SignInMethod::Ldap => typed_elsewhere,
        _ => typed,
    };
    match done {
        Ok(SignIn::Done(done)) => Ok(welcome(visit, &done)),
        Ok(SignIn::ChangePassword { step }) => {
            let mut response = answer(StatusCode::OK, change_page(visit, None));
            set_cookie(&mut response, FLOW_COOKIE, step.expose(), STEP_LIFE);
            Ok(response)
        }
        Err(error) if shown(error.code) => {
            let form = SignInForm {
                next: next.as_deref(),
                again: fields.get("again").is_some(),
                sent: Some((method, name)),
                refused: Some(&error),
                ..methods
            };
            Ok(refused_with(&error, form.page()))
        }
        Err(error) => Err(error.into()),
    }
}

/// The way on after a sign-in.
pub fn welcome(visit: &Visit, done: &SignedIn) -> Response {
    let next = done.next.as_deref().and_then(open::kept);
    let mut response = see_other(next.as_deref().unwrap_or("/"));
    set_session_cookie(&mut response, &visit.site.app.config, done);
    if visit.headers.contains_key(header::COOKIE) {
        clear_cookie(&mut response, FLOW_COOKIE);
    }
    response
}

fn change_page(visit: &Visit, refused: Option<&Error>) -> Html {
    let least = visit.site.app.config.auth.min_password_length;
    let help = html!(
        r#"<p class="help">At least {least} characters. A few words that you remember are a good password.</p>"#,
        least = least
    );
    let body = html!(
        r#"<h1>Choose a password</h1>
<p>You signed in with a password that works once. Choose one of your own to go on.</p>
{refused}
<form method="post" action="/auth/sign-in"><input type="hidden" name="method" value="local">
{new}{again}
<div class="actions"><button class="p wide">Save the password and sign in</button></div></form>"#,
        refused = refused.map(refusal),
        new = password_field(
            "new_password",
            "new_password",
            "New password",
            "new-password",
            &help,
            true
        ),
        again = password_field(
            "again",
            "again",
            "The same password again",
            "new-password",
            &Html::default(),
            false
        ),
    );
    plain("Choose a password", &Html::default(), &body)
}

/// The end of a forced change.
async fn changed(visit: &Visit, fields: &Fields) -> Page {
    let step = cookie(&visit.headers, FLOW_COOKIE)?
        .ok_or_else(|| Error::of(ErrorCode::AuthFlowInvalid))?;
    let new = fields.get("new_password").unwrap_or_default();
    if fields.get("again").is_some_and(|again| again != new) {
        let error = Error::new(
            ErrorCode::RequestInvalid,
            "The two passwords are not the same.",
        );
        return Ok(refused_with(&error, change_page(visit, Some(&error))));
    }
    let previous = visit.cookie()?;
    let done = visit
        .site
        .app
        .auth
        .finish_password_change(&step, Secret::new(new), previous.as_ref(), visit.origin())
        .await;
    match done {
        Ok(done) => Ok(welcome(visit, &done)),
        Err(error) if error.code == ErrorCode::RequestInvalid => {
            Ok(refused_with(&error, change_page(visit, Some(&error))))
        }
        Err(error) if error.code == ErrorCode::AuthFlowInvalid => {
            let form = SignInForm {
                refused: Some(&error),
                ..SignInForm::of(visit)
            };
            let mut response = refused_with(&error, form.page());
            clear_cookie(&mut response, FLOW_COOKIE);
            Ok(response)
        }
        Err(error) => Err(error.into()),
    }
}

/// `POST /auth/sign-out`.
pub async fn sign_out(State(_): State<Site>, visit: Visit, request: Request) -> Response {
    let page = signed_out(&visit, request).await;
    visit.show(page)
}

async fn signed_out(visit: &Visit, request: Request) -> Page {
    check_origin(visit)?;
    // A post without a body is the plain sign-out.
    let fields = if request.headers().contains_key(header::CONTENT_TYPE) {
        Fields::read(request, &["everywhere", "_csrf"]).await?
    } else {
        Fields(Vec::new())
    };
    fields.check_csrf(visit)?;
    let everywhere = match fields.get("everywhere") {
        None => false,
        Some("true") => true,
        Some(_) => return Err(Error::of(ErrorCode::RequestInvalid).into()),
    };
    let cookie = visit
        .cookie()?
        .ok_or_else(|| Error::of(ErrorCode::AuthSessionExpired))?;
    let app = &visit.site.app;
    let me = app.auth.admit_cookie(&cookie).await.ok();
    app.auth
        .sign_out(&cookie, everywhere, visit.origin())
        .await?;
    if let Some(me) = me {
        // The open connections to sessions end with the sign-in.
        app.access_changed(openseat_studio_proxy::Changed::User(me.caller.user));
    }
    // A proxy holds a sign-in of its own, which only its own address ends.
    let to = match &app.config.auth.header {
        Some(header) => header.sign_out_url.as_deref().unwrap_or("/"),
        None => "/auth/sign-in",
    };
    let mut response = see_other(to);
    clear_cookie(&mut response, SESSION_COOKIE);
    Ok(response)
}

/// `GET /auth/device`: where a person types the code of the command line.
pub async fn device(State(_): State<Site>, visit: Visit) -> Response {
    let page = device_page(&visit).await;
    visit.show(page)
}

async fn device_page(visit: &Visit) -> Page {
    let me = visit.me().await?;
    let code = visit.asked("user_code")?.unwrap_or_default();
    // It is shown in the field only, and looked up when it is sent.
    let code: String = code.chars().take(32).collect();
    Ok(answer(
        StatusCode::OK,
        code_form(&me, &visit.csrf()?, &code, None),
    ))
}

fn code_form(me: &Me, csrf: &str, code: &str, refused: Option<&Error>) -> Html {
    let body = html!(
        r#"<div class="top"><div><h1>Connect the command line</h1><p class="sub">Type the code that <code>openseat-studio login</code> shows on your computer.</p></div></div>
<div class="card panel narrow">{refused}
<form method="post" action="/auth/device"><input type="hidden" name="_csrf" value="{csrf}">
<div class="field code"><label for="user_code">Code</label><input id="user_code" name="user_code" value="{code}" required maxlength="32" placeholder="XXXX-XXXX" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" autofocus></div>
<div class="actions"><button class="p">Continue</button><a class="btn" href="/">Cancel</a></div></form></div>"#,
        refused = refused.map(refusal),
        csrf = csrf,
        code = code,
    );
    framed(me, csrf, Here::Elsewhere, "Connect the command line", &body)
}

/// `POST /auth/device`: the code, and then the decision.
pub async fn device_post(State(_): State<Site>, visit: Visit, request: Request) -> Response {
    let page = device_decided(&visit, request).await;
    visit.show(page)
}

async fn device_decided(visit: &Visit, request: Request) -> Page {
    // A token must not make another one, so it is refused before the body is
    // read (INV-AUTH-07).
    if visit.headers.contains_key(header::AUTHORIZATION) {
        return Err(Error::of(ErrorCode::AccessDenied).into());
    }
    check_origin(visit)?;
    let app = &visit.site.app;
    let cookie = visit
        .cookie()?
        .ok_or_else(|| Error::of(ErrorCode::AuthSessionExpired))?;
    let by: Admitted = app.auth.admit_cookie(&cookie).await?;
    let me = visit.me().await?;
    let fields = Fields::read(request, &["user_code", "decision", "_csrf"]).await?;
    fields.check_csrf(visit)?;
    let code = fields.get("user_code").unwrap_or_default();
    let approve = match fields.get("decision") {
        None => {
            let page = match app.auth.device_of_code(&by, code, visit.origin()).await {
                Ok(grant) => answer(StatusCode::OK, confirm_device(visit, &me, code, &grant)?),
                Err(error) => device_refused(visit, &me, code, error)?,
            };
            return Ok(page);
        }
        Some("approve") => true,
        Some("deny") => false,
        Some(_) => return Err(Error::of(ErrorCode::RequestInvalid).into()),
    };
    match app
        .auth
        .decide_device(&by, code, approve, visit.origin())
        .await
    {
        Ok(()) => {
            let (title, text) = if approve {
                (
                    "The command line is connected",
                    "It goes on by itself within a few seconds. You can close this page.",
                )
            } else {
                (
                    "The request is refused",
                    "The computer that asked gets no access. If you did not start the request yourself, somebody else may have sent you the code.",
                )
            };
            let body = html!(
                r#"<div class="card empty"><h1>{title}</h1><p>{text}</p><p><a class="btn" href="/">Your sessions</a> <a class="btn" href="/tokens">Your tokens</a></p></div>"#,
                title = title,
                text = text
            );
            let page = framed(&me, &visit.csrf()?, Here::Elsewhere, title, &body);
            Ok(answer(StatusCode::OK, page))
        }
        Err(error) => device_refused(visit, &me, code, error),
    }
}

fn device_refused(visit: &Visit, me: &Me, code: &str, error: Error) -> Page {
    if error.code == ErrorCode::AuthReauthRequired {
        return Ok(see_other("/auth/sign-in?again=1"));
    }
    if !typed(error.code) {
        return Err(error.into());
    }
    let page = code_form(me, &visit.csrf()?, code, Some(&error));
    Ok(refused_with(&error, page))
}

fn confirm_device(visit: &Visit, me: &Me, code: &str, grant: &DeviceGrant) -> Result<Html> {
    let csrf = visit.csrf()?;
    let scopes: Html = grant
        .scopes
        .iter()
        .map(|scope| {
            html!(
                "<li><strong>{scope}</strong>: {may}</li>",
                scope = scope.as_str(),
                may = super::tokens::may(*scope)
            )
        })
        .collect();
    let body = html!(
        r#"<div class="top"><h1>Connect this computer?</h1></div>
<div class="card panel narrow">
<p class="note">Approve only if <strong>you started this yourself</strong>, just now, on a computer that you control. If somebody sent you the code, refuse.</p>
<dl><dt>Computer</dt><dd>{label}</dd><dt>Its address</dt><dd><code>{address}</code></dd><dt>Acts as</dt><dd>{name}</dd><dt>It may</dt><dd><ul>{scopes}</ul></dd></dl>
<form method="post" action="/auth/device" class="actions"><input type="hidden" name="_csrf" value="{csrf}"><input type="hidden" name="user_code" value="{code}"><button class="p" name="decision" value="approve">{icon}Approve</button><button name="decision" value="deny">Refuse</button></form></div>"#,
        label = grant.label,
        address = grant.source_address,
        name = me.name,
        scopes = scopes,
        csrf = csrf,
        code = code,
        icon = Icon::Key,
    );
    Ok(framed(
        me,
        &csrf,
        Here::Elsewhere,
        "Connect this computer",
        &body,
    ))
}

/// `POST /auth/device/code`: the command line starts (RFC 8628).
pub async fn device_code(State(site): State<Site>, visit: Visit, request: Request) -> Response {
    let started = async {
        let fields = Fields::read(request, &["scope", "label", "client_id"]).await?;
        let mut scopes = BTreeSet::new();
        for word in fields.get("scope").unwrap_or("read session").split(' ') {
            let scope = Scope::from_word(word).filter(|scope| scopes.insert(*scope));
            scope
                .ok_or_else(|| Error::new(ErrorCode::RequestInvalid, "The scope is not valid."))?;
        }
        let label = fields.get("label").unwrap_or("cli").to_owned();
        let auth = &site.app.auth;
        auth.start_device(scopes, label, visit.origin()).await
    }
    .await;
    match started {
        Ok(started) => {
            let page = format!("{}/auth/device", site.app.config.studio_origin());
            Json(json!({
                "device_code": started.device_code.expose(),
                "user_code": started.user_code,
                "verification_uri": page,
                "verification_uri_complete": format!("{page}?user_code={}", started.user_code),
                "expires_in": started.expires_in.as_secs(),
                "interval": started.interval.as_secs(),
            }))
            .into_response()
        }
        Err(error) => error_object(&visit, &error, None),
    }
}

/// `POST /auth/device/token`: the command line asks whether it is approved.
pub async fn device_token(State(site): State<Site>, visit: Visit, request: Request) -> Response {
    let invalid = || Error::of(ErrorCode::RequestInvalid);
    let fields = match Fields::read(request, &["grant_type", "device_code", "client_id"]).await {
        Ok(fields) => fields,
        Err(error) => return error_object(&visit, &error, Some("invalid_request")),
    };
    match fields.get("grant_type") {
        Some(DEVICE_GRANT) => {}
        None | Some("") => return error_object(&visit, &invalid(), Some("invalid_request")),
        Some(_) => return error_object(&visit, &invalid(), Some("unsupported_grant_type")),
    }
    let code = fields.get("device_code").unwrap_or_default();
    if !is_base64url(code, 43) {
        return error_object(&visit, &invalid(), Some("invalid_request"));
    }
    let auth = &site.app.auth;
    match auth.poll_device(&Secret::new(code), visit.origin()).await {
        Ok((row, token)) => {
            let scope: Vec<&str> = row.scopes.iter().map(|scope| scope.as_str()).collect();
            Json(json!({
                "access_token": token.expose(),
                "token_type": "Bearer",
                "expires_in": row.expires_at.since(visit.now()).as_secs(),
                "scope": scope.join(" "),
            }))
            .into_response()
        }
        Err(error) => {
            let word = openseat_studio_auth::device_error_word(&error);
            error_object(&visit, &error, word)
        }
    }
}

/// The error object of these two paths, with the word of RFC 8628 at the
/// token endpoint.
fn error_object(visit: &Visit, error: &Error, word: Option<&str>) -> Response {
    let shown = Problem::new(error, visit.request_id);
    if shown.status >= 500 {
        let request_id = crate::telemetry::logged(visit.request_id);
        tracing::error!(request_id, code = error.code.as_str(), "{}", error.message);
    }
    let mut body = json!({"code": shown.code, "fault": shown.fault, "message": shown.detail});
    if let Some(word) = word {
        body["error"] = word.into();
        // The characters that RFC 6749 allows here.
        let text = shown.detail.replace(['"', '\\'], "'");
        body["message"] = text.clone().into();
        body["error_description"] = text.into();
    }
    if !shown.details.is_empty() {
        body["detail"] = Value::Object(shown.details);
    }
    let status = if word.is_some() { 400 } else { shown.status };
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = (status, Json(body)).into_response();
    if let Some(seconds) = error.retry_after {
        let headers = response.headers_mut();
        headers.insert(header::RETRY_AFTER, seconds.into());
    }
    response
}
