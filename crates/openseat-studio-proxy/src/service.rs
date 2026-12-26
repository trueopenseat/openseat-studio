//! The path of one request on a session host or a port host, step by step (REQP-01).

use crate::activity::{Kind, Socket, Watch};
use crate::admission::{Attempt, Core, Grant, Refusal, Verdict, within};
use crate::host::{ContentHost, Label, content_host};
use crate::link::{self, LinkWarning, Refused};
use crate::open::{self, HANDOFF_LIFE};
use crate::port::Judged;
use crate::relay::{self, Timing};
use crate::rewrite::{
    keep_inside, request_headers, request_id_value, response_headers, strip_hop_by_hop,
    studio_cookies,
};
use crate::upgrade::{self, Answered, Offer};
use crate::visitors::Held;
use crate::{Body, ByteStream, Opening, Peer, Ticket, forward, framing, origin};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{ACCEPT, CACHE_CONTROL, HeaderValue, LOCATION, SET_COOKIE};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Body as _;
use hyper_util::rt::TokioIo;
use openseat_studio_store::model::{
    ContentCookie, ContentQuery, FlowStep, FlowStepKind, LinkCookie,
};
use openseat_studio_types::agent::{RefusalReason, StreamOpen, StreamTarget};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::config::ProxyHeader;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{RequestId, SessionId, SignInSessionId, UserId};
use openseat_studio_types::names::{
    CONTENT_COOKIE, LINK_COOKIE, LINK_PATH, REQUEST_ID_HEADER, STATE_COOKIE,
};
use openseat_studio_types::secret::{Secret, random};
use openseat_studio_types::session::SessionState;
use openseat_studio_types::sharing::{Audience, is_link_credential};
use openseat_studio_types::{Handle, Timestamp};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};

/// How long an agent may take to open a stream, and an upgrade altogether.
const OPEN: Duration = Duration::from_secs(10);
/// How long an exchange may take, with all that it writes.
const EXCHANGE: Duration = Duration::from_secs(10);
/// How long a browser keeps the cookie of a public link past its end.
const LATE: Duration = Duration::from_secs(24 * 3600);

/// Whether a request is a person who goes to a page, and not a program or a
/// part of a page. Only a person is led to the open page; everybody else
/// gets an answer for a machine (REQP-01).
#[must_use]
pub fn is_navigation(method: &Method, headers: &HeaderMap) -> bool {
    let html = headers.get_all(ACCEPT).iter().any(|value| {
        value
            .to_str()
            .is_ok_and(|v| v.to_ascii_lowercase().contains("text/html"))
    });
    let mut destinations = headers.get_all(origin::DEST).iter();
    let document = destinations.next().is_none_or(|d| d == "document");
    method == Method::GET
        && html
        && document
        && destinations.next().is_none()
        && !upgrade::is_asked(headers)
}

/// A request behind the first step, which knows its host.
struct Asked<'a> {
    label: Label,
    /// The origin of the requested host.
    own: String,
    content_cookie: Option<&'a str>,
    link_cookie: Option<&'a str>,
    state_cookie: Option<&'a str>,
    navigation: bool,
    peer: &'a Peer,
}

/// The answer to a request on a session host or a port host.
#[derive(Debug)]
pub enum Answer {
    /// The whole answer.
    Response(Response<Body>),
    /// The page before a public link, which the server writes. Its fields come
    /// from [`LinkWarning::seal`].
    Warning(LinkWarning),
}

/// What a refusal has to say about public links, as far as it is known.
#[derive(Default)]
struct AboutLinks {
    /// The request is one by a public link.
    is_link: bool,
    /// Where the browser goes whose cookie of a link is of no use.
    own_account: String,
}

pub(crate) async fn handle(
    core: &Arc<Core>,
    peer: Peer,
    request: Request<Body>,
) -> std::result::Result<Answer, Refused> {
    let mut about = AboutLinks::default();
    let answered = answer(core, peer, request, &mut about).await;
    answered.map_err(|error| {
        let useless = matches!(
            error.code,
            ErrorCode::SharingLinkExpired
                | ErrorCode::SharingLinkInvalid
                | ErrorCode::SharingPublicDisabled
        );
        Refused {
            own_account: Some(about.own_account).filter(|to| useless && !to.is_empty()),
            link: about.is_link,
            error,
        }
    })
}

async fn answer(
    core: &Arc<Core>,
    peer: Peer,
    request: Request<Body>,
    about: &mut AboutLinks,
) -> Result<Answer> {
    let arrived = Instant::now();
    let (mut parts, body) = request.into_parts();
    let violation = peer
        .framing
        .violation()
        .or_else(|| framing::check_headers(&parts.headers).err());
    if let Some(violation) = violation {
        return Err(Error::new(ErrorCode::RequestInvalid, violation.message()));
    }
    // What the connection needs is read first. Then its fields go, before
    // anything is believed.
    let navigation = is_navigation(&parts.method, &parts.headers);
    let offer = upgrade::is_asked(&parts.headers)
        .then(|| Offer::read(&parts.method, parts.version, &parts.headers));
    strip_hop_by_hop(&mut parts.headers);
    let (host, name) = content_host(
        &core.parts.config,
        &parts.uri,
        &parts.headers,
        peer.server_name.as_deref(),
    )?;
    let port = match &host {
        ContentHost::Label(label) => label.port(),
        ContentHost::Html => None,
    };
    let credential = port.and_then(|_| parts.uri.path().strip_prefix(LINK_PATH));
    about.is_link = credential.is_some();
    if matches!(parts.method, Method::TRACE | Method::CONNECT) {
        return Err(Error::new(
            ErrorCode::RequestInvalid,
            "The method is not served here.",
        ));
    }
    let offer = offer.transpose()?;
    if offer.is_some() && !body.is_end_stream() {
        // The bytes behind an upgrade are frames, so a body has no place.
        return Err(Error::new(
            ErrorCode::RequestInvalid,
            "A WebSocket handshake has no body.",
        ));
    }
    let reserved = open::is_reserved(parts.uri.path());
    let label = match host {
        ContentHost::Label(label) => label,
        // It has no cookie, and no file is presented in this stage.
        ContentHost::Html if !reserved => {
            let (source, request) = (peer.address.ip(), peer.request_id);
            return Err(core.refuse(Refusal::nobody(), source, request).await);
        }
        ContentHost::Html => return Err(not_here()),
    };

    let head = parts.headers.clone();
    let cookies = studio_cookies(&head)?;
    let cookie = |name: &str| cookies.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    let asked = Asked {
        own: core.parts.config.origin(&name),
        content_cookie: cookie(CONTENT_COOKIE),
        // It is a cookie of the port hosts. Elsewhere it says nothing.
        link_cookie: cookie(LINK_COOKIE).filter(|_| label.port().is_some()),
        label,
        state_cookie: cookie(STATE_COOKIE),
        navigation,
        peer: &peer,
    };

    // Until it is judged, for an answer that comes before that.
    about.is_link |= asked.link_cookie.is_some() && asked.content_cookie.is_none();

    if let (Some(port), Some(credential)) = (port, credential) {
        if offer.is_some() || !matches!(parts.method, Method::GET | Method::POST) {
            return Err(not_here());
        }
        return visit(core, &asked, port, credential, &parts.method, &head).await;
    }
    if reserved {
        origin::fetch_metadata(&parts.method, &head, offer.is_some())?;
        if offer.is_some() || parts.method != Method::GET {
            return Err(not_here());
        }
        let led = match parts.uri.path() {
            open::BEGIN => {
                let (target, retry) = open::begin_query(parts.uri.query())?;
                begin(core, &asked, &target, retry)
            }
            open::EXCHANGE => timeout(EXCHANGE, exchange(core, &asked, parts.uri.query()))
                .await
                .unwrap_or_else(|_| Err(handoff_invalid())),
            _ => Err(not_here()),
        };
        return led.map(Answer::Response);
    }

    if asked.link_cookie.is_some() {
        let target = target_of(&parts.uri);
        let target = open::check_target(target).map_or("/", |()| target);
        let page = open::open_path(&asked.label, target, None);
        about.own_account = format!("{}{page}", core.parts.config.studio_origin());
    }
    let is_upgrade = offer.is_some();
    let admitted = admit(core, &asked, &parts.method, &head, is_upgrade, about).await?;
    let grant = match admitted {
        Admission::Admitted(grant) => grant,
        Admission::ToOpenPage => {
            let target = target_of(&parts.uri);
            open::check_target(target)?;
            return begin(core, &asked, target, false).map(Answer::Response);
        }
    };
    if grant.was_shared && fetches_worker(&head) {
        // A worker that a browser keeps would answer later visits in the
        // place of the Studio, the page before a public link among them.
        return Err(Error::new(
            ErrorCode::RequestInvalid,
            "A port that is shared installs no service worker.",
        ));
    }
    core.completions
        .admitted(&asked.label, target_of(&parts.uri));

    let request_id = peer.request_id;
    // No product may see whom the proxy in front names, and what proves that
    // it is the proxy.
    let said_by_proxy = core.parts.config.auth.header.as_ref();
    let said_by_proxy = said_by_proxy.map(ProxyHeader::names).unwrap_or_default();
    request_headers(&mut parts.headers, request_id, &said_by_proxy);
    parts.uri = target_of(&parts.uri).parse().map_err(|_| not_here())?;
    parts.version = Version::HTTP_11;
    // What the program on a port makes of a request is not known, so each one
    // of the owner counts.
    let is_input =
        port.is_some() || Kind::of(&grant.session_type).is_input(&parts.method, parts.uri.path());
    if offer.is_none() && is_input {
        core.user_input(&grant);
    }
    let (path, session_type) = (parts.uri.path().to_owned(), grant.session_type.clone());
    let request = Request::from_parts(parts, body);
    match offer {
        None => {
            let opened = open_stream(core, &grant, request_id);
            let stream = timeout(OPEN, opened).await.map_err(|_| no_agent())??;
            let framing = peer.framing.clone();
            let mut response = forward::exchange(core, grant, framing, stream, request)
                .await
                .map_err(|error| {
                    // Where the upload itself was broken, the product is not
                    // to blame.
                    match peer.framing.violation() {
                        Some(v) => Error::new(ErrorCode::RequestInvalid, v.message()),
                        None => error,
                    }
                })?;
            response_headers(response.headers_mut(), request_id);
            if about.is_link {
                link::proxied_answer(response.headers_mut());
            }
            if port.is_none() {
                keep_inside(response.headers_mut(), &session_type, &path);
            }
            Ok(Answer::Response(response))
        }
        Some(offer) => {
            let mut response = socket(core, &peer, grant, request, &offer, arrived + OPEN).await?;
            if about.is_link {
                link::proxied_answer(response.headers_mut());
            }
            Ok(Answer::Response(response))
        }
    }
}

fn not_here() -> Error {
    Error::new(
        ErrorCode::RequestInvalid,
        "The Studio keeps this path for itself and serves nothing at it.",
    )
}

fn no_agent() -> Error {
    Error::of(ErrorCode::AgentNotConnected)
}

fn target_of(uri: &Uri) -> &str {
    uri.path_and_query().map_or("/", |p| p.as_str())
}

enum Admission {
    Admitted(Grant),
    /// A person whom the open page leads on.
    ToOpenPage,
}

/// Whether a browser fetches the script of a service worker.
fn fetches_worker(headers: &HeaderMap) -> bool {
    headers
        .get_all("service-worker")
        .iter()
        .any(|value| value.as_bytes().eq_ignore_ascii_case(b"script"))
}

/// The steps from the session to its running state, in their order.
async fn admit(
    core: &Arc<Core>,
    asked: &Asked<'_>,
    method: &Method,
    headers: &HeaderMap,
    is_upgrade: bool,
    about: &mut AboutLinks,
) -> Result<Admission> {
    let (label, content) = (&asked.label, asked.content_cookie);
    let source = asked.peer.address.ip();
    let verdict = match label.port() {
        None => {
            let hash = content.map(|value| Secret::new(value).hash());
            core.session_verdict(label.handle(), hash).await?
        }
        Some(port) => {
            let link = asked.link_cookie;
            let (verdict, is_link) = core
                .port_verdict(label, port, content, link, source)
                .await?;
            about.is_link = is_link;
            verdict
        }
    };
    if let Verdict::Refused(refusal) = verdict {
        if asked.navigation && refusal.leads_on {
            return Ok(Admission::ToOpenPage);
        }
        return Err(core.refuse(refusal, source, asked.peer.request_id).await);
    }
    origin::check(method, headers, is_upgrade, &asked.own)?;
    match verdict {
        Verdict::Admitted(grant) => Ok(Admission::Admitted(grant)),
        _ if asked.navigation => Ok(Admission::ToOpenPage),
        _ => Err(Error::of(ErrorCode::ProxySessionNotRunning)),
    }
}

/// A visit of the address of a public link: the page before it for a `GET`,
/// and for the `POST` of that page the cookie (LINK-02). Only a person who
/// presses its button gets further, and no program that looks at addresses.
async fn visit(
    core: &Arc<Core>,
    asked: &Asked<'_>,
    port: u16,
    credential: &str,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Answer> {
    let (source, request) = (asked.peer.address.ip(), asked.peer.request_id);
    let goes_on = method == Method::POST;
    let refuse = async |refusal: Refusal| match refusal.attempt {
        Attempt::Link(judged) if goes_on => {
            let kind = AuditKind::PublicLinkExchanged;
            let code = refusal.error.code;
            core.note_visitor(kind, &judged, code, source, request)
                .await;
            refusal.error
        }
        _ => core.refuse(refusal, source, request).await,
    };
    let hash = is_link_credential(credential).then(|| Secret::new(credential).hash());
    let judged = core
        .credential_verdict(&asked.label, port, hash, source)
        .await?;
    let open = match judged {
        Ok(open) => open,
        Err(refusal) => return Err(refuse(refusal).await),
    };
    origin::check(method, headers, false, &asked.own)?;
    let end = open.grant.expires_at.unwrap_or_else(|| core.now());
    if !goes_on {
        return Ok(Answer::Warning(LinkWarning {
            owner: open.owner,
            session_type: open.session.spec.session_type,
            handle: open.session.handle,
            port,
            expires_at: end,
        }));
    }
    let now = core.now();
    let value = Secret::random()?;
    let row = LinkCookie {
        id_hash: value.hash(),
        grant: open.grant.id,
        session_id: open.session.id,
        generation: open.session.generation,
        port_host: asked.label.to_string(),
        created_at: now,
        expires_at: end,
    };
    let judged = Judged {
        port,
        session: Some(open.session.id),
        grant: Some(open.grant.id),
        audience: Some(Audience::PublicLink),
        ceiling: None,
    };
    let kind = AuditKind::PublicLinkExchanged;
    let event = judged
        .describe(NewAuditEvent::new(kind, Actor::ANONYMOUS, Outcome::Success))
        .from_request(request, Some(source.to_string()))
        .with("expires_at", end.to_string());
    let store = &core.parts.store;
    let kept = within(store.create_link_cookie(row, link::VISITORS, vec![event], now)).await;
    let refusal = match kept {
        Ok(true) => None,
        // It was taken back a moment ago.
        Ok(false) => Some(Error::of(ErrorCode::SharingLinkInvalid)),
        // The cookies of a link live as long as the link.
        Err(error) if error.code == ErrorCode::SharingLinkRateLimited => {
            Some(error.retry_after(end.since(now).as_secs().max(1)))
        }
        Err(error) => return Err(error),
    };
    if let Some(error) = refusal {
        return Err(refuse(Refusal {
            error,
            attempt: Attempt::Link(Box::new(judged)),
            leads_on: false,
        })
        .await);
    }
    // The browser keeps it past the end, so that a late visitor is told of the
    // end and not asked to sign in.
    let life = end.since(now) + LATE;
    let cookie = cookie(LINK_COOKIE, value.expose(), life);
    let mut response = see_other("/", Some(&cookie), request)?;
    link::own_answer(response.headers_mut());
    link::clear_storage(response.headers_mut());
    Ok(Answer::Response(response))
}

/// Opens the stream to the product, or to the port of the host name.
async fn open_stream(
    core: &Core,
    grant: &Grant,
    request_id: RequestId,
) -> Result<Box<dyn ByteStream>> {
    let session = grant.parties.session;
    let place = match grant.audience {
        Audience::Owner => None,
        _ => {
            let most = core.parts.config.agent.max_streams;
            Some(core.visitors.enter(session, most).ok_or_else(no_agent)?)
        }
    };
    let to = |target| {
        core.parts
            .channels
            .open(session, StreamOpen { target, request_id })
    };
    let opened = match grant.label.port() {
        None => {
            to(StreamTarget::Unix {
                path: grant.socket(),
            })
            .await
        }
        Some(port) => {
            let loopback = |host: &str| StreamTarget::Tcp {
                host: host.to_owned(),
                port,
            };
            match to(loopback("127.0.0.1")).await {
                // Many development servers listen on `localhost`, which can be
                // the other loopback alone. A port of somebody else there is no
                // reason to look further.
                Err(error) if reason_of(&error) == Some(RefusalReason::ConnectFailed.as_str()) => {
                    to(loopback("::1")).await
                }
                opened => opened,
            }
        }
    };
    let stream = opened.map_err(|error| {
        // At the limit of streams the product is out of reach for a moment,
        // which is no refusal of its own (part 41).
        if reason_of(&error) == Some(RefusalReason::LimitReached.as_str()) {
            no_agent()
        } else {
            error
        }
    })?;
    Ok(match place {
        None => stream,
        Some(_place) => Box::new(Held { _place, stream }),
    })
}

fn reason_of(error: &Error) -> Option<&str> {
    let reason = error.detail.get("reason").and_then(Value::as_str);
    reason.filter(|_| error.code == ErrorCode::AgentStreamRefused)
}

/// An admitted upgrade: the stream, the handshake with the product, and only
/// then the answer that opens the socket of the browser.
async fn socket(
    core: &Arc<Core>,
    peer: &Peer,
    grant: Grant,
    mut request: Request<Body>,
    offer: &Offer,
    deadline: Instant,
) -> Result<Response<Body>> {
    if core.live.is_draining() {
        return Err(no_agent());
    }
    let socket = match grant.label.port() {
        None => Kind::of(&grant.session_type).socket(request.uri().path()),
        Some(_) => Socket::Everything,
    };
    let stream = timeout_at(deadline, open_stream(core, &grant, peer.request_id))
        .await
        .map_err(|_| no_agent())??;
    let browser = hyper::upgrade::on(&mut request);
    let late = |_| forward::refused(&std::io::Error::from(std::io::ErrorKind::TimedOut));
    let answered = timeout_at(deadline, upgrade::ask(stream, request, offer))
        .await
        .map_err(late)??;
    let (product, mut headers) = match answered {
        Answered::Open(product, headers) => (product, headers),
        Answered::Refused(mut response) => {
            response_headers(response.headers_mut(), peer.request_id);
            return Ok(response);
        }
    };
    // From here on a change of the rights is told to this socket. One that
    // came between the admission and now is found by the second look.
    let place = core.live.enter(grant.parties, true).ok_or_else(no_agent)?;
    if !core.stands_now(&grant).await? {
        let error = match grant.audience {
            // It is nobody's any more, as the next request will hear too.
            Audience::PublicLink => Error::of(ErrorCode::SharingLinkInvalid),
            _ => {
                let source = peer.address.ip();
                core.refuse(Refusal::nobody(), source, peer.request_id)
                    .await
            }
        };
        return Err(error);
    }
    response_headers(&mut headers, peer.request_id);
    let timing = Timing {
        ping: core.parts.config.content.websocket_ping_interval.std(),
    };
    let core = Arc::clone(core);
    tokio::spawn(async move {
        let (product, _connection) = *product;
        // It fails where the browser has gone, and then nothing is left open.
        if let Ok(browser) = browser.await {
            let of = grant.clone();
            let mut watch = Watch::new(socket);
            let typed = |text: bool, part: &[u8], last: bool| {
                if watch.part(text, part, last) {
                    core.user_input(&of);
                }
            };
            let guard = core.watch(grant, &place, core.first_recheck());
            let (browser, product) = (TokioIo::new(browser), TokioIo::new(product));
            relay::run(browser, product, timing, guard, typed).await;
        }
    });
    Ok(upgrade::switching(headers))
}

/// An answer of the proxy that leads elsewhere.
fn see_other(location: &str, cookie: Option<&str>, request: RequestId) -> Result<Response<Body>> {
    let body = Full::default().map_err(|never| match never {});
    let mut response = Response::new(body.boxed_unsync());
    *response.status_mut() = StatusCode::SEE_OTHER;
    let headers = response.headers_mut();
    let value = |text: &str| {
        HeaderValue::from_str(text)
            .map_err(|_| Error::new(ErrorCode::RequestInvalid, "The address cannot be written."))
    };
    headers.insert(LOCATION, value(location)?);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REQUEST_ID_HEADER, request_id_value(request));
    if let Some(cookie) = cookie {
        headers.insert(SET_COOKIE, value(cookie)?);
    }
    Ok(response)
}

fn cookie(name: &str, value: &str, life: Duration) -> String {
    format!(
        "{name}={value}; Max-Age={}; Path=/; Secure; HttpOnly; SameSite=Lax",
        life.as_secs()
    )
}

/// Gives the browser a name of its own and sends it to the open page. It
/// reads no store, and its answer is the same for every handle.
fn begin(core: &Core, asked: &Asked<'_>, target: &str, retry: bool) -> Result<Response<Body>> {
    let kept = asked
        .state_cookie
        .filter(|_| !retry)
        .and_then(open::bytes_of);
    let state = match kept {
        Some(state) => state,
        None => random::<32>()?,
    };
    let challenge = open::challenge_of(&state);
    let page = open::open_path(&asked.label, target, Some(("challenge", &challenge)));
    let location = format!("{}{page}", core.parts.config.studio_origin());
    let cookie = cookie(STATE_COOKIE, &URL_SAFE_NO_PAD.encode(state), HANDOFF_LIFE);
    see_other(&location, Some(&cookie), asked.peer.request_id)
}

fn handoff_invalid() -> Error {
    Error::of(ErrorCode::ProxyHandoffInvalid)
}

/// What a handoff is bound to, as its row holds it (DATA-02).
struct Binding {
    session: SessionId,
    generation: u32,
    label: Label,
    path: String,
    challenge: String,
    sign_in: SignInSessionId,
}

impl Binding {
    fn write(&self, outcome: Option<&str>) -> Value {
        json!({
            "session": self.session,
            "generation": self.generation,
            "label": self.label.to_string(),
            "path": self.path,
            "challenge": self.challenge,
            "sign_in": self.sign_in,
            "outcome": outcome,
        })
    }

    fn read(values: &Value) -> Option<Self> {
        let text = |name: &str| values.get(name)?.as_str();
        Some(Self {
            session: SessionId::parse(text("session")?).ok()?,
            generation: values.get("generation")?.as_u64()?.try_into().ok()?,
            label: Label::parse(text("label")?)?,
            path: text("path")?.to_owned(),
            challenge: text("challenge")?.to_owned(),
            sign_in: SignInSessionId::parse(text("sign_in")?).ok()?,
        })
    }
}

pub(crate) async fn ticket(core: &Core, opening: Opening<'_>) -> Result<Ticket> {
    let Opening {
        session,
        user,
        sign_in,
        label,
        path,
        challenge,
        source,
    } = opening;
    open::check_target(path)?;
    if label.handle() != &session.handle {
        return Err(core.refusals.refuse(source, core.now()));
    }
    if open::bytes_of(challenge).is_none() {
        return Err(Error::of(ErrorCode::RequestInvalid));
    }
    if session.state != SessionState::Running {
        return Err(Error::of(ErrorCode::ProxySessionNotRunning));
    }
    let now = core.now();
    core.parts.ladder.admit(now)?;
    if core.completions.loops(label, path, challenge, now) {
        return Ok(Ticket::NotCompleting);
    }
    let state = Secret::random()?;
    let binding = Binding {
        session: session.id,
        generation: session.generation,
        label: label.clone(),
        path: path.to_owned(),
        challenge: challenge.to_owned(),
        sign_in,
    };
    let step = FlowStep {
        id_hash: state.hash(),
        kind: FlowStepKind::Handoff,
        user_id: Some(user),
        source_address: source.to_string(),
        created_at: now,
        expires_at: now.plus(HANDOFF_LIFE),
        used_at: None,
        values: binding.write(None),
    };
    within(core.parts.store.create_step(step)).await?;
    Ok(Ticket::Go(core.on(
        label,
        &format!("{}?state={}", open::EXCHANGE, state.expose()),
    )))
}

/// Turns the one-time value into the content cookie. The value is used up by
/// the first request that shows it, however that request ends.
async fn exchange(core: &Core, asked: &Asked<'_>, query: Option<&str>) -> Result<Response<Body>> {
    let store = &core.parts.store;
    let now = core.now();
    let [state] = open::members(query, ["state"]).ok_or_else(handoff_invalid)?;
    let state = state
        .filter(|s| open::bytes_of(s).is_some())
        .map(Secret::new)
        .ok_or_else(handoff_invalid)?;
    let id = state.hash();
    let step = store
        .use_step(id, now)
        .await?
        .filter(|step| step.kind == FlowStepKind::Handoff && now < step.expires_at)
        .ok_or_else(handoff_invalid)?;
    let binding = Binding::read(&step.values).ok_or_else(handoff_invalid)?;
    let finished = finish_exchange(core, asked, &step, &binding, now).await;
    let outcome = match &finished {
        Ok((_, outcome)) => outcome,
        Err(_) => "failed",
    };
    // The outcome is for a reader of the table. The count of OPEN-03 stands
    // in memory, so a failure here takes nothing from the person.
    if let Err(error) = store.note_step(id, binding.write(Some(outcome))).await {
        tracing::warn!(%error, "the outcome of a handoff was not written");
    }
    if finished.is_ok() {
        core.completions
            .note(&asked.label, &binding.path, &binding.challenge, now);
    }
    finished.map(|(response, _)| response)
}

async fn finish_exchange(
    core: &Core,
    asked: &Asked<'_>,
    step: &FlowStep,
    binding: &Binding,
    now: Timestamp,
) -> Result<(Response<Body>, &'static str)> {
    let store = &core.parts.store;
    let request_id = asked.peer.request_id;
    let user = step.user_id.ok_or_else(handoff_invalid)?;
    let session = session_of(core, asked.label.handle())
        .await?
        .filter(|(id, generation, _)| *id == binding.session && *generation == binding.generation);
    if session.is_none() || binding.label != asked.label {
        return Err(handoff_invalid());
    }
    let browser = asked
        .state_cookie
        .and_then(open::bytes_of)
        .ok_or_else(handoff_invalid)?;
    // Both sides are hashes that the browser has seen; none is a secret.
    if open::challenge_of(&browser) != binding.challenge {
        let again = open::begin_path(&binding.path, false);
        return Ok((see_other(&again, None, request_id)?, "restarted"));
    }
    let value = Secret::random()?;
    let row = ContentCookie {
        id_hash: value.hash(),
        user_id: user,
        session_id: binding.session,
        generation: binding.generation,
        port: asked.label.port(),
        sign_in_session_id: binding.sign_in,
        created_at: now,
        expires_at: now.plus(core.parts.config.auth.session_max.std()),
        revoked_at: None,
        revoked_cause: None,
    };
    // The kind is about the owner who opens a session. That a share admits
    // somebody writes no event.
    let events = if session.is_some_and(|(.., owner)| owner == user) {
        let kind = AuditKind::SessionOpened;
        let source = asked.peer.address.ip().to_string();
        let event = NewAuditEvent::new(kind, Actor::user(user), Outcome::Success)
            .about(binding.session)
            .from_request(request_id, Some(source));
        vec![event]
    } else {
        Vec::new()
    };
    let end = store
        .create_content_cookie(row, events, now)
        .await?
        .ok_or_else(handoff_invalid)?;
    let cookie = cookie(CONTENT_COOKIE, value.expose(), end.since(now));
    Ok((
        see_other(&binding.path, Some(&cookie), request_id)?,
        "succeeded",
    ))
}

/// The running session behind a handle, with its generation and its owner.
async fn session_of(core: &Core, handle: &Handle) -> Result<Option<(SessionId, u32, UserId)>> {
    let query = ContentQuery {
        handle: handle.clone(),
        cookie: None,
    };
    let access = core.parts.store.content_access(query).await?;
    Ok(access
        .session
        .filter(|session| session.state == SessionState::Running)
        .map(|session| (session.id, session.generation, session.spec.owner)))
}
