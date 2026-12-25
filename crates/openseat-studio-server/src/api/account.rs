//! Your own account: `me`, tokens, sign-in sessions and the password
//! (SIGN-08, SIGN-09). An administrator reaches the tokens of others here.

use super::request::once;
use super::{Answer, Call, json};
use crate::App;
use openseat_studio_auth::{Admitted, By};
use openseat_studio_store::model::{ApiTokenRow, SignInSession};
use openseat_studio_types::api::{
    ChangePassword, CreateToken, CreatedToken, Me, SignInSessionView, TokenView,
};
use openseat_studio_types::audit::AuditKind;
use openseat_studio_types::authz::{Access, Role, Target};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{SignInSessionId, UserId};
use openseat_studio_types::secret::ApiTokenId;
use serde_json::{Value, json as object, to_value};

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    match call.operation.id {
        "me.get" => me(app, &call).await,
        "token.list" => tokens(app, &call).await,
        "token.create" => create_token(app, &call).await,
        "token.revoke" => revoke_token(app, &call).await,
        "sign_in_session.list" => sign_ins(app, &call).await,
        "sign_in_session.end" => end_sign_in(app, &call).await,
        "password.change" => change_password(app, &call).await,
        id => Err(Error::unfinished(&format!("The operation {id}"))),
    }
}

/// A value as the JSON of an answer.
pub(super) fn value(body: &impl serde::Serialize) -> Result<Value> {
    to_value(body).map_err(|_| Error::of(ErrorCode::InternalUnexpected))
}

/// Decides a change by the rule of its operation, and writes the event of a
/// refusal. `about` is whom the request names; the event names them only
/// where the requester is an administrator.
pub(super) async fn allowed<'a>(
    app: &App,
    call: &'a Call,
    access: Access,
    about: Option<UserId>,
) -> Result<&'a Admitted> {
    match call.authorize_as(app, access, Target::None) {
        Ok(who) => Ok(who),
        Err(error) => {
            let who = &call.who()?.caller;
            let by = By::user(who.user, call.origin()?);
            match call.operation.audit {
                // The end of a sign-in has no event of a refusal, and the
                // refused read of who is no administrator has none.
                None | Some(AuditKind::SignInSessionEnded) => Err(error),
                Some(AuditKind::UserViewed) if !who.administrator => Err(error),
                Some(kind) => {
                    let about = about.filter(|_| who.administrator);
                    Err(app.auth.refused(&by, kind, about, error).await)
                }
            }
        }
    }
}

async fn me(app: &App, call: &Call) -> Result<Answer> {
    let who = call.authorize(app, Target::None)?;
    call.query(&[], &[])?;
    let user = app.auth.present(who.caller.user).await?;
    json(&view_of_me(who, user.display_name))
}

fn view_of_me(who: &Admitted, display_name: Option<String>) -> Me {
    let mut roles = [Role::User]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    if who.caller.administrator {
        roles.insert(Role::Administrator);
    }
    Me {
        id: who.caller.user,
        name: who.caller.name.clone(),
        display_name,
        roles,
    }
}

fn token_view(row: ApiTokenRow) -> TokenView {
    TokenView {
        id: row.id,
        owner: row.user_id,
        label: row.label,
        scopes: row.scopes,
        created_at: row.created_at,
        expires_at: row.expires_at,
        last_used_at: row.last_used_at,
        revoked_at: row.revoked_at,
    }
}

async fn tokens(app: &App, call: &Call) -> Result<Answer> {
    let who = call.authorize(app, Target::None)?;
    let query = call.query(&["owner", "cursor", "limit"], &[])?;
    let owner = query.parse::<UserId>("owner")?.unwrap_or(who.caller.user);
    if owner != who.caller.user && !who.caller.administrator {
        return Err(Error::of(ErrorCode::AccessDenied));
    }
    let paging = call.paging::<ApiTokenId>(app, &query)?;
    let rows = app.store.tokens(owner, paging.page.clone()).await?;
    json(&paging.list(rows, |row| row.id.clone(), token_view))
}

async fn create_token(app: &App, call: &Call) -> Result<Answer> {
    let who = allowed(app, call, call.operation.access, None).await?;
    call.query(&[], &[])?;
    let new: CreateToken = call.json().await?;
    let repeat = call.repeat(&new)?;
    let act = async {
        let life = new.expires_in.map(|life| life.std());
        let (row, token) = app
            .auth
            .create_token(who, new.label, new.scopes, life, call.origin()?)
            .await?;
        let metadata = token_view(row);
        let kept = replayed(value(&metadata)?);
        Ok((value(&CreatedToken { metadata, token })?, Some(kept)))
    };
    Ok(Answer::Json(once(app, call, repeat, act).await?))
}

/// The answer that a repeat of a create gets: what was made, without the
/// secret that was shown once, and that it was made before (API-03).
pub(super) fn replayed(mut view: Value) -> Value {
    view["replayed"] = object!(true);
    view
}

async fn revoke_token(app: &App, call: &Call) -> Result<Answer> {
    // The rule depends on whose token it is, and a token may revoke itself:
    // `Auth` decides it. Only the origin of a browser is judged here.
    let who = allowed(app, call, Access::Public, None).await?;
    let id: ApiTokenId = call.part("id")?;
    call.query(&[], &[])?;
    call.no_body().await?;
    app.auth.revoke_token(who, id, call.origin()?).await?;
    app.rights.send_replace(());
    Ok(Answer::Empty)
}

async fn sign_ins(app: &App, call: &Call) -> Result<Answer> {
    let who = call.authorize(app, Target::None)?;
    let query = call.query(&["cursor", "limit"], &[])?;
    let paging = call.paging::<SignInSessionId>(app, &query)?;
    let rows = app
        .store
        .sign_ins(who.caller.user, app.clock.now(), paging.page.clone())
        .await?;
    let view = |row: SignInSession| SignInSessionView {
        id: row.id,
        method: row.method,
        created_at: row.created_at,
        last_active_at: row.last_active_at,
        expires_at: row.expires_at,
        current: who.sign_in == Some(row.id),
    };
    json(&paging.list(rows, |row| row.id, view))
}

async fn end_sign_in(app: &App, call: &Call) -> Result<Answer> {
    let who = call.authorize(app, Target::None)?;
    let id: SignInSessionId = call.part("id")?;
    call.query(&[], &[])?;
    call.no_body().await?;
    app.auth
        .end_sign_in(who.caller.user, id, call.origin()?)
        .await?;
    Ok(Answer::Empty)
}

async fn change_password(app: &App, call: &Call) -> Result<Answer> {
    let me = call.who()?.caller.user;
    let who = allowed(app, call, call.operation.access, Some(me)).await?;
    call.query(&[], &[])?;
    let body: ChangePassword = call.json().await?;
    app.auth
        .change_password(
            who,
            body.current_password,
            body.new_password,
            call.origin()?,
        )
        .await?;
    let user = app.auth.present(me).await?;
    json(&view_of_me(who, user.display_name))
}
