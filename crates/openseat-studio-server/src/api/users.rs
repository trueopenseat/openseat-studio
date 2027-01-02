//! Users, for administrators (SIGN-15, SIGN-16). What is allowed is decided
//! here; what a change does and which events it writes, `Auth` decides, for
//! this route and for the command of the server host alike.

use super::account::{allowed, replayed, value};
use super::request::{once, with_version};
use super::sessions::usage_of;
use super::{Answer, Call, json};
use crate::App;
use crate::usage::of_person;
use http::StatusCode;
use openseat_studio_auth::identity::Clearer;
use openseat_studio_auth::{Admitted, By, NewUser};
use openseat_studio_store::model::{LoginIdentity, User};
use openseat_studio_types::api::{
    ClearPin, CreateUser, LinkIdentity, LoginIdentityView, OneTimePassword, PinView,
    SetDisplayName, UserView,
};
use openseat_studio_types::audit::{AuditKind, Outcome};
use openseat_studio_types::authz::{Access, Role};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{LoginIdentityId, UserId};
use openseat_studio_types::identity::SignInMethod;
use serde_json::json as object;

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    let call = &call;
    match call.operation.id {
        "user.list" => list(app, call).await,
        "user.create" => create(app, call).await,
        // Every other operation names one user.
        id => {
            let user = call.part("id");
            let about = user.as_ref().ok().copied();
            let who = allowed(app, call, call.operation.access, about).await?;
            let user: UserId = user?;
            call.query(&[], &[])?;
            let by = By::administrator(who, call.origin()?)?;
            match id {
                "user.get" => get(app, call, user).await,
                "user.disable" | "user.enable" | "user.role_assign" => {
                    switch(app, call, user, by).await
                }
                "user.set_display_name" => {
                    let versions = call.if_match();
                    let body: SetDisplayName = call.json().await?;
                    let user = app
                        .auth
                        .set_display_name(user, body.display_name, versions, by)
                        .await?;
                    one(app, user).await
                }
                "user.link" => {
                    let body: LinkIdentity = call.json().await?;
                    let made = app
                        .auth
                        .link_identity(user, body.method, body.account_key, by)
                        .await?;
                    json(&identity_view(made))
                }
                "user.unlink" => {
                    let identity: LoginIdentityId = call.part("identity-id")?;
                    call.no_body().await?;
                    app.auth.unlink_identity(user, identity, by).await?;
                    Ok(Answer::Empty)
                }
                "user.pin_clear" => clear_pin(app, call, who, user).await,
                "user.sign_in_sessions_end" => {
                    call.no_body().await?;
                    app.auth.end_sign_ins(user, by).await?;
                    Ok(Answer::Empty)
                }
                "user.password_reset" => {
                    call.no_body().await?;
                    let (password, end) = app.auth.reset_password(user, by).await?;
                    json(&OneTimePassword {
                        user: full(app, app.auth.present(user).await?).await?,
                        one_time_password: password,
                        one_time_expires_at: end,
                    })
                }
                "user.delete" => {
                    call.no_body().await?;
                    app.auth.delete_user(user, by).await?;
                    Ok(Answer::Empty)
                }
                id => Err(Error::unfinished(&format!("The operation {id}"))),
            }
        }
    }
}

/// The changes that have no body.
async fn switch(app: &App, call: &Call, user: UserId, by: By) -> Result<Answer> {
    call.no_body().await?;
    let auth = &app.auth;
    let user = match call.operation.id {
        "user.disable" => auth.disable_user(user, by).await?,
        "user.enable" => auth.enable_user(user, by).await?,
        _ if call.head.method == http::Method::DELETE => {
            auth.set_administrator(user, false, by).await?;
            return Ok(Answer::Empty);
        }
        _ => auth.set_administrator(user, true, by).await?,
    };
    one(app, user).await
}

/// A user without what other tables hold. The roles are those that an
/// administrator gave; a group gives one to a sign-in session.
fn view(user: User) -> UserView {
    let mut roles = std::collections::BTreeSet::from([Role::User]);
    if user.administrator {
        roles.insert(Role::Administrator);
    }
    UserView {
        id: user.id,
        name: user.name,
        display_name: user.display_name,
        disabled_at: user.disabled_at,
        roles,
        created_at: user.created_at,
        login_identities: Vec::new(),
        identity_pins: Vec::new(),
        resource_use: None,
    }
}

fn identity_view(identity: LoginIdentity) -> LoginIdentityView {
    LoginIdentityView {
        id: identity.id,
        method: identity.method,
        account_key: identity.account_key,
    }
}

/// A user with the login identities and the pins.
async fn full(app: &App, user: User) -> Result<UserView> {
    let identities = app.store.login_identities(user.id).await?;
    let pins = app.store.pins(user.id).await?;
    let mut view = view(user);
    view.login_identities = identities.into_iter().map(identity_view).collect();
    view.identity_pins = pins
        .into_iter()
        .map(|pin| PinView {
            backend: pin.backend,
            uid: pin.account.uid,
            gid: pin.account.gid,
            name: pin.account.name,
            source: pin.source,
            pinned_at: pin.pinned_at,
        })
        .collect();
    view.resource_use = Some(of_person(&*app.store, view.id, |s| usage_of(app, s)).await?);
    Ok(view)
}

async fn one(app: &App, user: User) -> Result<Answer> {
    let version = user.row_version;
    let body = value(&full(app, user).await?)?;
    Ok(with_version(StatusCode::OK, &body, version))
}

async fn list(app: &App, call: &Call) -> Result<Answer> {
    allowed(app, call, call.operation.access, None).await?;
    let query = call.query(&["name", "disabled", "cursor", "limit"], &[])?;
    let paging = call.paging::<String>(app, &query)?;
    let name = query.get("name").map(str::to_owned);
    let users = app
        .store
        .users(name, query.parse("disabled")?, paging.page.clone())
        .await?;
    let mut answer = paging.list(users, |user| user.name.clone(), view);
    for user in &mut answer.items {
        user.resource_use = Some(of_person(&*app.store, user.id, |s| usage_of(app, s)).await?);
    }
    // The event never holds a name that somebody searched for (DL-308).
    let mut filter = query.filter();
    if filter.get("name").is_some() {
        filter["name"] = object!("given");
    }
    let event = call
        .event(AuditKind::UserViewed, Outcome::Success)
        .with("filter", filter);
    app.store.record(vec![event], app.clock.now()).await?;
    json(&answer)
}

async fn get(app: &App, call: &Call, user: UserId) -> Result<Answer> {
    let found = match app.auth.present(user).await {
        Ok(found) => found,
        Err(error) => {
            let by = By::user(call.who()?.caller.user, call.origin()?);
            let refused = app
                .auth
                .refused(&by, AuditKind::UserViewed, Some(user), error);
            return Err(refused.await);
        }
    };
    let answer = one(app, found).await?;
    let event = call
        .event(AuditKind::UserViewed, Outcome::Success)
        .about(user);
    app.store.record(vec![event], app.clock.now()).await?;
    Ok(answer)
}

async fn create(app: &App, call: &Call) -> Result<Answer> {
    let who = allowed(app, call, call.operation.access, None).await?;
    call.query(&[], &[])?;
    let new: CreateUser = call.json().await?;
    if new.administrator {
        allowed(app, call, Access::AdministratorFresh, None).await?;
    }
    let repeat = call.repeat(&new)?;
    let by = By::administrator(who, call.origin()?)?;
    let act = async {
        let new = NewUser {
            account_key: new.name.clone(),
            name: new.name,
            display_name: new.display_name,
            method: SignInMethod::Local,
            administrator: new.administrator,
        };
        let made = app.auth.create_user(new, by).await?;
        let (password, end) = made
            .one_time
            .ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))?;
        let user = full(app, made.user).await?;
        let kept = replayed(value(&user)?);
        let shown = OneTimePassword {
            user,
            one_time_password: password,
            one_time_expires_at: end,
        };
        Ok((value(&shown)?, Some(kept)))
    };
    Ok(Answer::Json(once(app, call, repeat, act).await?))
}

async fn clear_pin(app: &App, call: &Call, who: &Admitted, user: UserId) -> Result<Answer> {
    let body: ClearPin = call.json().await?;
    let user = app.auth.present(user).await?;
    let backend: String = call.part("backend")?;
    let by = Clearer::Caller(who);
    app.accounts
        .clear_pin(by, user.id, &backend, &body.reason, Some(call.request_id))
        .await?;
    one(app, user).await
}
