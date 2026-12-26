//! The ports of a session and their shares (parts 45 and 46). Every operation
//! here is the owner's alone. An administrator bounds the shares of others by
//! the ceiling, and ends them with the session.

use super::request::{invalid, once};
use super::sessions::{known, target, unread};
use super::{Answer, Call, json};
use crate::App;
use crate::lifecycle::Listening;
use openseat_studio_auth::Admitted;
use openseat_studio_proxy::Changed;
use openseat_studio_proxy::host::Label;
use openseat_studio_store::model::{GrantState, Page, PortGrant};
use openseat_studio_types::agent::{ListenerRole, PortListener};
use openseat_studio_types::api::{
    GrantView, NotShareable, PortView, PortsView, PrincipalView, SharePort, SharedPort,
};
use openseat_studio_types::audit::{NewAuditEvent, Outcome};
use openseat_studio_types::authz::{ReadKind, Target};
use openseat_studio_types::config::Level;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{PortGrantId, UserId};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::sharing::{
    Audience, Ceiling, Member, link_credential, link_path, parse_port,
};
use openseat_studio_types::time::Timestamp;
use serde_json::{Value, json as object};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The most users and groups of one share.
const MAX_PRINCIPALS: usize = 100;

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    match call.operation.id {
        "port.list" => list(app, &call).await,
        "port.share" => share(app, &call).await,
        "port.unshare" => unshare(app, &call).await,
        id => Err(Error::unfinished(&format!("The operation {id}"))),
    }
}

/// The ceiling of the owner of a session, by their groups as they are now.
async fn ceiling(app: &App, owner: UserId) -> Result<Ceiling> {
    let owner = app.store.user(owner).await?;
    let owner = owner.ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
    Ok(app.config.sharing.ceiling(&owner.external_groups))
}

/// Whether the Studio reaches a listener that is bound to this address: the
/// agent connects to the loopback addresses alone.
fn on_loopback(address: IpAddr) -> bool {
    let address = address.to_canonical();
    address.is_unspecified() || address == Ipv4Addr::LOCALHOST || address == Ipv6Addr::LOCALHOST
}

/// What listens on one TCP port.
#[derive(Default)]
struct OnPort {
    addresses: BTreeSet<IpAddr>,
    roles: Vec<ListenerRole>,
}

impl OnPort {
    /// Why the port cannot be shared. One listener of the session itself on
    /// it is enough, because a visitor could reach that one.
    fn reason(&self) -> Option<NotShareable> {
        if self.addresses.is_empty() {
            Some(NotShareable::NotListening)
        } else if self.roles.contains(&ListenerRole::Product) {
            Some(NotShareable::ProductListener)
        } else if self.roles.contains(&ListenerRole::Studio) {
            Some(NotShareable::StudioListener)
        } else if !self.addresses.iter().copied().any(on_loopback) {
            Some(NotShareable::NotOnLoopback)
        } else {
            None
        }
    }
}

fn by_port(listeners: &[PortListener]) -> BTreeMap<u16, OnPort> {
    let mut ports: BTreeMap<u16, OnPort> = BTreeMap::new();
    for listener in listeners {
        if let PortListener::Tcp {
            address,
            port,
            role,
        } = listener
        {
            let on = ports.entry(*port).or_default();
            on.addresses.insert(*address);
            on.roles.push(*role);
        }
    }
    ports
}

/// What the grants show of their principals.
async fn names(app: &App, grants: &[PortGrant]) -> Result<HashMap<UserId, String>> {
    let mut names = HashMap::new();
    for member in grants.iter().flat_map(|grant| &grant.principals) {
        if let Member::User(id) = member
            && !names.contains_key(id)
            && let Some(user) = app.store.user(*id).await?
        {
            names.insert(*id, user.name);
        }
    }
    Ok(names)
}

fn view(grant: PortGrant, names: &HashMap<UserId, String>, now: Timestamp) -> GrantView {
    GrantView {
        id: grant.id,
        session: grant.session_id,
        generation: grant.generation,
        port: grant.port,
        audience: grant.audience,
        expired: grant.is_expired(now),
        created_at: grant.created_at,
        expires_at: grant.expires_at,
        principals: grant
            .principals
            .into_iter()
            .map(|principal| PrincipalView {
                name: match &principal {
                    Member::User(id) => names.get(id).cloned(),
                    Member::Group(name) => Some(name.clone()),
                },
                principal,
            })
            .collect(),
    }
}

async fn list(app: &App, call: &Call) -> Result<Answer> {
    let (id, session, target) = target(app, call).await?;
    let allowed = call.authorize(app, target).and_then(|who| {
        // The rule of the operation lets an administrator read a session, and
        // what runs in it and who sees it is no part of that (INV-PORT-07).
        if target == Target::OwnedBy(who.caller.user) {
            Ok(())
        } else {
            Err(Error::of(ErrorCode::AccessDenied))
        }
    });
    if let Err(e) = allowed {
        return Err(unread(app, call, id, target, ReadKind::Content, e).await);
    }
    call.query(&[], &[])?;
    let session = known(session)?;
    let listening = (session.state == SessionState::Running)
        .then(|| app.lifecycle.listening(&session))
        .flatten()
        .ok_or_else(|| Error::of(ErrorCode::AgentNotConnected))?;
    json(&ports_view(app, &session, listening).await?)
}

async fn ports_view(app: &App, session: &Session, listening: Listening) -> Result<PortsView> {
    let now = app.clock.now();
    let grants = app.store.port_grants(session.id, session.generation);
    let grants = grants.await?;
    let ceiling = ceiling(app, session.spec.owner).await?;
    let names = names(app, &grants).await?;
    let no_hosts = app.config.content.level == Level::Path;

    let mut ports = by_port(&listening.listeners);
    // What is shared is shown, whether or not anything listens on it now.
    let mut shares: HashMap<u16, Vec<GrantView>> = HashMap::new();
    for grant in grants {
        ports.entry(grant.port).or_default();
        let port = grant.port;
        shares
            .entry(port)
            .or_default()
            .push(view(grant, &names, now));
    }
    let tcp = ports.into_iter().map(|(port, on)| {
        let grants = shares.remove(&port).unwrap_or_default();
        let reason = if no_hosts {
            Some(NotShareable::LadderRefused)
        } else {
            on.reason()
        };
        let open = grants.iter().filter(|g| !g.expired);
        let open = open
            .map(|g| g.audience)
            .filter(|audience| ceiling.allows(*audience));
        let label = Label::of_port(session.handle.clone(), port);
        let reachable = matches!(reason, None | Some(NotShareable::NotListening));
        PortView {
            port: Some(port),
            addresses: on.addresses.into_iter().collect(),
            path: None,
            shareable: reason.is_none(),
            reason,
            audience: open.max().unwrap_or(Audience::Owner),
            url: (reachable && ceiling != Ceiling::Off).then(|| app.proxy.address(&label, "/")),
            grants,
        }
    });
    let tcp: Vec<_> = tcp.collect();
    let sockets = listening.listeners.iter().filter_map(|listener| {
        let PortListener::Unix { path, role } = listener else {
            return None;
        };
        let reason = match role {
            ListenerRole::Program => NotShareable::UnixSocket,
            ListenerRole::Product => NotShareable::ProductListener,
            ListenerRole::Studio => NotShareable::StudioListener,
        };
        Some(PortView {
            port: None,
            addresses: Vec::new(),
            path: Some(path.to_string_lossy().into_owned()),
            shareable: false,
            reason: Some(reason),
            audience: Audience::Owner,
            url: None,
            grants: Vec::new(),
        })
    });
    Ok(PortsView {
        reported_at: listening.at,
        stale: listening.stale,
        ceiling,
        ports: tcp.into_iter().chain(sockets).collect(),
    })
}

/// Writes the event of a refused change and gives the refusal back. Only
/// what exists is named in it.
async fn denied(app: &App, call: &Call, about: About, error: Error) -> Error {
    let Some(kind) = call.operation.audit else {
        return error;
    };
    let outcome = if error.code == ErrorCode::ProxyLadderRefused || error.http_status() < 500 {
        Outcome::Denied
    } else {
        Outcome::Failed
    };
    let mut event = about.describe(call.event(kind, outcome).because(error.code));
    if error.code == ErrorCode::SharingAudienceNotAllowed
        && let Some(ceiling) = about.ceiling
    {
        event = event.with("ceiling", ceiling.as_str());
    }
    match app.store.record(vec![event], app.clock.now()).await {
        Ok(()) => error,
        Err(e) => e,
    }
}

/// What a change is about, as far as it is known when it is refused.
#[derive(Clone, Default)]
struct About {
    session: Option<Session>,
    port: Option<u16>,
    grant: Option<PortGrantId>,
    audience: Option<Audience>,
    ceiling: Option<Ceiling>,
}

impl About {
    fn describe(&self, mut event: NewAuditEvent) -> NewAuditEvent {
        if let (Some(session), Some(port)) = (&self.session, self.port) {
            event = event
                .about(format!("{}/{port}", session.id))
                .with("session", session.id.to_string())
                .with("generation", session.generation)
                .with("owner", session.spec.owner.to_string());
        }
        if let Some(port) = self.port {
            event = event.with("port", port);
        }
        if let Some(grant) = self.grant {
            event = event.with("port_grant", grant.to_string());
        }
        if let Some(audience) = self.audience {
            event = event.with("audience", audience.as_str());
        }
        event
    }
}

/// The end that a share asks for.
fn end_of(app: &App, request: &SharePort, now: Timestamp) -> Result<Option<Timestamp>> {
    let sharing = &app.config.sharing;
    let link = request.audience == Audience::PublicLink;
    let end = match (request.expires_in, request.expires_at) {
        (Some(_), Some(_)) => {
            return Err(invalid("Give either expires_in or expires_at, not both."));
        }
        (Some(life), None) => Some(now.plus(life.std())),
        (None, Some(at)) => at,
        (None, None) if link => Some(now.plus(sharing.link_default_expiry.std())),
        (None, None) => None,
    };
    let most = sharing.link_max_expiry;
    let bound = format!("A public link lasts at most {most}");
    match end {
        Some(end) if end <= now => Err(invalid(if link {
            format!("{bound}, and its end lies in the future.")
        } else {
            "The end of a share lies in the future.".to_owned()
        })),
        // It is refused and not shortened: the owner would tell others an end
        // that is not true.
        Some(end) if link && end > now.plus(most.std()) => Err(invalid(format!("{bound}."))),
        None if link => Err(invalid(format!("{bound}, so it always has an end."))),
        end => Ok(end),
    }
}

/// Finds the users and groups of a share. All that nobody has are named in
/// one refusal.
async fn resolve(app: &App, asked: &[String]) -> Result<Vec<Member>> {
    let mut found = BTreeSet::new();
    let mut unknown = Vec::new();
    for text in asked {
        let text = text.trim();
        if let Some(group) = text.strip_prefix("group:") {
            let groups = vec![group.to_owned()];
            if group.is_empty() || !app.store.unknown_groups(groups).await?.is_empty() {
                unknown.push(text);
            } else {
                found.insert(Member::Group(group.to_owned()));
            }
            continue;
        }
        let name = text.strip_prefix("user:").unwrap_or(text);
        let user = match UserId::parse(name) {
            Ok(id) => app.store.user(id).await?,
            Err(_) => {
                let page = Page {
                    after: None,
                    limit: 1,
                };
                let users = app.store.users(Some(name.to_owned()), None, page);
                users.await?.pop()
            }
        };
        match user {
            Some(user) => {
                found.insert(Member::User(user.id));
            }
            None => unknown.push(text),
        }
    }
    if unknown.is_empty() {
        return Ok(found.into_iter().collect());
    }
    Err(Error::new(
        ErrorCode::SharingPrincipalUnknown,
        format!(
            "This Studio has no user or group of this name: {}.",
            unknown.join(", ")
        ),
    ))
}

/// The refusals in their order: the port, the principals, the ceiling. The
/// number of shares is counted where the share is stored.
async fn judge(
    app: &App,
    session: &Session,
    port: u16,
    request: &SharePort,
    ceiling: Ceiling,
) -> Result<PortGrant> {
    if app.config.content.level == Level::Path {
        return Err(Error::of(ErrorCode::ProxyLadderRefused));
    }
    let not_shareable = |text: &str| Error::new(ErrorCode::SharingNotShareable, text);
    let listening = (session.state == SessionState::Running)
        .then(|| app.lifecycle.listening(session))
        .flatten()
        .filter(|listening| !listening.stale)
        .ok_or_else(|| {
            not_shareable("The session does not say now what listens in it. Try again shortly.")
        })?;
    let on = by_port(&listening.listeners).remove(&port);
    if let Some(reason) = on.unwrap_or_default().reason() {
        return Err(not_shareable(reason.text()));
    }
    let principals = resolve(app, &request.principals).await?;
    if let Some(code) = ceiling.refusal(request.audience, false) {
        return Err(Error::new(
            code,
            format!(
                "The operator allows you to share with the audience {} at most.",
                ceiling.as_str()
            ),
        ));
    }
    let now = app.clock.now();
    Ok(PortGrant {
        id: PortGrantId::new(),
        session_id: session.id,
        generation: session.generation,
        port,
        audience: request.audience,
        principals,
        expires_at: end_of(app, request, now)?,
        state: GrantState::Live,
        created_at: now,
        credential: None,
    })
}

async fn share(app: &App, call: &Call) -> Result<Answer> {
    let (_, session, target) = target(app, call).await?;
    let mut about = About {
        session: session.clone(),
        port: call.path.get("port").and_then(|port| parse_port(port).ok()),
        ..About::default()
    };
    let checked = async {
        call.authorize(app, target)?;
        call.query(&[], &[])?;
        let port = parse_port(call.path.get("port").map_or("", String::as_str))?;
        let body: Value = call.json().await?;
        let repeat = call.repeat(&object!({
            "session": call.path.get("id"), "port": port, "body": body,
        }))?;
        let request: SharePort = serde_json::from_value(body)
            .map_err(|_| invalid("The body does not fit this operation."))?;
        shaped(&request)?;
        Ok((known(session)?, port, request, repeat))
    };
    let (session, port, request, repeat) = match checked.await {
        Ok(checked) => checked,
        Err(e) => return Err(denied(app, call, about, e).await),
    };
    about.audience = Some(request.audience);
    let who = call.who()?;
    let act = begin(app, call, who, &session, port, &request, about.clone());
    Ok(Answer::Json(once(app, call, repeat, act).await?))
}

/// What can be said of a share without looking anything up.
fn shaped(request: &SharePort) -> Result<()> {
    let named = request.audience == Audience::Named;
    if request.audience == Audience::Owner {
        return Err(invalid(
            "The owner reaches every port without a share. Take a share back to end it.",
        ));
    }
    if named == request.principals.is_empty() {
        return Err(invalid(if named {
            "The audience named needs at least one user or group."
        } else {
            "Users and groups are for the audience named alone."
        }));
    }
    if request.principals.len() > MAX_PRINCIPALS {
        return Err(invalid(format!(
            "A share names at most {MAX_PRINCIPALS} users and groups."
        )));
    }
    Ok(())
}

async fn begin(
    app: &App,
    call: &Call,
    who: &Admitted,
    session: &Session,
    port: u16,
    request: &SharePort,
    mut about: About,
) -> Result<(Value, Option<Value>)> {
    let ceiling = ceiling(app, session.spec.owner).await?;
    about.ceiling = Some(ceiling);
    let mut grant = match judge(app, session, port, request, ceiling).await {
        Ok(grant) => grant,
        Err(e) => return Err(denied(app, call, about, e).await),
    };
    let credential = match grant.audience {
        Audience::PublicLink => Some(link_credential()?),
        _ => None,
    };
    grant.credential = credential.as_ref().map(|c| c.hash());
    about.grant = Some(grant.id);
    let kind = call.operation.audit;
    let kind = kind.ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))?;
    let mut event = about.describe(call.event(kind, Outcome::Success));
    if !grant.principals.is_empty() {
        event = event.with("principals", object!(grant.principals));
    }
    if let Some(end) = grant.expires_at {
        event = event.with("expires_at", end.to_string());
    }
    let most = app.config.sharing.max_grants_per_session;
    let stored = app.store.share_port(
        grant.clone(),
        most,
        who.proof(false)?,
        vec![event],
        app.clock.now(),
    );
    if let Err(e) = stored.await {
        // Nothing was stored, so there is no grant to name.
        about.grant = None;
        return Err(denied(app, call, about, e).await);
    }
    // Whoever the replaced share admitted is out at once.
    app.access_changed(Changed::Session(session.id));
    let names = names(app, std::slice::from_ref(&grant)).await?;
    let label = Label::of_port(session.handle.clone(), port);
    let mut shared = SharedPort {
        grant: view(grant, &names, app.clock.now()),
        url: app.proxy.address(&label, "/"),
        public_link: None,
    };
    let value = |shared: &SharedPort| {
        serde_json::to_value(shared).map_err(|_| Error::of(ErrorCode::InternalUnexpected))
    };
    // A repeat of the request gets everything but the link.
    let kept = value(&shared)?;
    shared.public_link = credential.map(|c| Secret::new(app.proxy.address(&label, &link_path(&c))));
    Ok((value(&shared)?, Some(kept)))
}

async fn unshare(app: &App, call: &Call) -> Result<Answer> {
    let id: PortGrantId = call.part("id")?;
    let grant = app.store.port_grant(id).await?;
    let session = match &grant {
        Some(grant) => app.store.session(grant.session_id).await?,
        None => None,
    };
    let target = session
        .as_ref()
        .map_or(Target::Unknown, |s| Target::OwnedBy(s.spec.owner));
    let about = About {
        session: session.clone(),
        port: grant.as_ref().map(|g| g.port),
        grant: grant.as_ref().map(|g| g.id),
        audience: grant.as_ref().map(|g| g.audience),
        ceiling: None,
    };
    let now = app.clock.now();
    let checked = async {
        call.authorize(app, target)?;
        call.query(&[], &[])?;
        call.no_body().await?;
        let (Some(grant), Some(session)) = (grant, session) else {
            return Err(Error::of(ErrorCode::AccessDenied));
        };
        let current = grant.generation == session.generation && grant.state == GrantState::Live;
        if !current {
            return Err(Error::new(
                ErrorCode::AccessDenied,
                "This share is over already.",
            ));
        }
        // It says so and does not pretend that this request ended it.
        if grant.is_expired(now) {
            return Err(Error::of(ErrorCode::SharingGrantExpired));
        }
        call.who()?.proof(false)
    };
    let proof = match checked.await {
        Ok(proof) => proof,
        Err(e) => return Err(denied(app, call, about, e).await),
    };
    let kind = call.operation.audit;
    let kind = kind.ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))?;
    let event = about.describe(call.event(kind, Outcome::Success));
    match app.store.revoke_grant(id, proof, vec![event], now).await {
        Ok(true) => {}
        // Somebody was faster, or the session ended.
        Ok(false) => {
            let gone = Error::new(ErrorCode::AccessDenied, "This share is over already.");
            return Err(denied(app, call, about, gone).await);
        }
        Err(e) => return Err(denied(app, call, about, e).await),
    }
    if let Some(session) = &about.session {
        app.access_changed(Changed::Session(session.id));
    }
    Ok(Answer::Empty)
}
