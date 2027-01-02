//! AT-ACCS-01, and what an administrator does with users.

use super::*;
use crate::identity::{Accounts, Clearer, Lookup};
use openseat_studio_store::model::IdentityPin;
use openseat_studio_types::identity::{Account, IdentitySource, LookupAnswer, Resolution};
use openseat_studio_types::launcher::BoxFuture;

/// What a method of stage 2 reports about a person who signed in just now.
fn external(key: &str, groups: &[&str]) -> ExternalIdentity {
    ExternalIdentity {
        method: SignInMethod::Oidc,
        account_key: key.to_owned(),
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        posix_names: Vec::new(),
        proposed_uid: None,
        proposed_gid: None,
        auth_time: Some(Timestamp::from_millis(START * 1000)),
    }
}

/// A configuration with the method `oidc` and these keys of its table.
fn with_oidc(more: &str) -> String {
    format!(
        "methods = [\"local\", \"oidc\"]\n[auth.oidc]\n\
         issuer = \"https://login.example.com\"\nclient_id = \"studio\"\n\
         client_secret_file = \"/etc/openseat-studio/client-secret\"\n{more}\n"
    )
}

const ADMINISTRATORS: &str =
    "[[auth.oidc.group_map]]\ngroup = \"studio-admins\"\nrole = \"administrator\"";

/// Of two that take the role from each other at once, one keeps it.
#[tokio::test]
async fn the_last_administrator_keeps_the_role() {
    let studio = Studio::new().await;
    let one = studio.enrol(NewUser::local_administrator("one")).await.id;
    let two = studio.enrol(NewUser::local_administrator("two")).await.id;
    let auth = &studio.auth;
    let (a, b) = tokio::join!(
        auth.set_administrator(one, false, By::command()),
        auth.disable_user(two, By::command()),
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let (left, lost) = if a.is_ok() { (two, b) } else { (one, a) };
    assert_eq!(code(lost), ErrorCode::RoleLastAdministrator);
    assert_eq!(
        code(auth.set_administrator(left, false, By::command()).await),
        ErrorCode::RoleLastAdministrator
    );
    assert_eq!(
        code(auth.disable_user(left, By::command()).await),
        ErrorCode::RoleLastAdministrator
    );
    assert_eq!(
        code(auth.delete_user(left, By::command()).await),
        ErrorCode::RoleLastAdministrator
    );
    assert!(auth.present(left).await.unwrap().administrator);
    let denied = studio.reasons("user.disabled", "denied").await;
    assert_eq!(denied.last().unwrap(), "role.last_administrator");
}

/// A change of the role ends the sign-ins of the user, so that the next one
/// has the new role.
#[tokio::test]
async fn a_role_takes_effect_with_the_next_sign_in() {
    let studio = Studio::new().await;
    studio.enrol(NewUser::local_administrator("root")).await;
    let ana = studio.person("ana").await;
    for administrator in [true, false] {
        let cookie = studio.sign_in("ana").await.cookie;
        studio
            .auth
            .set_administrator(ana.id, administrator, By::command())
            .await
            .unwrap();
        assert!(studio.is_out(&cookie).await);
        let who = studio.browser("ana").await;
        assert_eq!(who.caller.administrator, administrator);
    }
    let reasons = studio.reasons("role.assigned", "success").await;
    assert_eq!(reasons, ["added", "removed"]);
}

#[tokio::test]
async fn a_group_gives_the_role_while_the_sign_in_lives() {
    let studio = Studio::with(&with_oidc(ADMINISTRATORS)).await;
    let auth = &studio.auth;
    let sign_in = |groups: &'static [&'static str]| {
        auth.sign_in_external(external("sub-1", groups), Browser::default(), here())
    };
    let first = sign_in(&["studio-admins", "dev"]).await.unwrap();
    let who = studio.admitted(&first.cookie).await;
    assert!(who.caller.administrator);
    assert_eq!(who.caller.groups, ["dev", "studio-admins"]);
    let (_, token) = auth
        .create_token(&who, "ci".to_owned(), scopes(&[Scope::Admin]), None, here())
        .await
        .unwrap();
    let admitted = auth.admit_token(&token, here()).await.unwrap();
    assert!(admitted.caller.administrator);
    // The group is gone at the next sign-in, and the old session with it.
    let second = sign_in(&["dev"]).await.unwrap();
    assert_eq!(second.session.user_id, first.session.user_id);
    auth.sign_out(&first.cookie, false, here()).await.unwrap();
    assert!(!studio.admitted(&second.cookie).await.caller.administrator);
    let admitted = auth.admit_token(&token, here()).await.unwrap();
    assert!(!admitted.caller.administrator);
}

#[tokio::test]
async fn an_external_person_follows_the_rules_of_the_method() {
    fn sign_in<'a>(
        studio: &'a Studio,
        groups: &'a [&'a str],
    ) -> impl Future<Output = Result<SignedIn>> + 'a {
        let person = external("sub-1", groups);
        studio
            .auth
            .sign_in_external(person, Browser::default(), here())
    }
    let studio = Studio::with(&with_oidc("provision = \"preregistered\"")).await;
    assert_eq!(
        code(sign_in(&studio, &[]).await),
        ErrorCode::IdentityUnmapped
    );
    let studio = studio.restart(&with_oidc("allow_groups = [\"dev\"]")).await;
    assert_eq!(
        code(sign_in(&studio, &["ops"]).await),
        ErrorCode::AuthNotPermitted
    );
    // Who is outside the groups makes no user.
    assert_eq!(studio.count("SELECT COUNT(*) FROM users").await, 0);
    let (one, two) = tokio::join!(sign_in(&studio, &["dev"]), sign_in(&studio, &["dev"]));
    assert_eq!(one.unwrap().session.user_id, two.unwrap().session.user_id);
    assert_eq!(studio.count("SELECT COUNT(*) FROM users").await, 1);
    let created = studio.events("user.created").await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].2, created[0].3);
}

#[tokio::test]
async fn a_name_and_an_identity_are_taken_once() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let bob = studio.person("bob").await;
    let auth = &studio.auth;
    for bad in ["ana", "Ana", "", "a b", "../x"] {
        let made = auth.create_user(NewUser::local(bad), By::command()).await;
        assert_eq!(code(made), ErrorCode::RequestInvalid, "{bad}");
    }
    let link = |user, key: &str| {
        auth.link_identity(user, SignInMethod::Local, key.to_owned(), By::command())
    };
    assert_eq!(
        code(link(bob.id, "ana").await),
        ErrorCode::UserIdentityTaken
    );
    let own = link(ana.id, "ana").await.unwrap();
    assert!(
        studio
            .events("user.linked")
            .await
            .iter()
            .all(|e| e.0 == "denied")
    );
    let unlink = auth.unlink_identity(ana.id, own.id, By::command());
    assert_eq!(code(unlink.await), ErrorCode::RequestInvalid);
    let second = link(ana.id, "ana2").await.unwrap();
    auth.unlink_identity(ana.id, second.id, By::command())
        .await
        .unwrap();
    studio.sign_in("ana").await;
}

#[tokio::test]
async fn a_display_name_is_changed_from_the_version_that_was_read() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let set = |name: &str, version| {
        studio
            .auth
            .set_display_name(ana.id, Some(name.to_owned()), version, By::command())
    };
    let changed = set("Ana", Some(vec![ana.row_version])).await.unwrap();
    assert_eq!(changed.display_name.as_deref(), Some("Ana"));
    assert_eq!(
        code(set("Other", Some(vec![ana.row_version])).await),
        ErrorCode::RequestPreconditionFailed
    );
    assert_eq!(code(set("a\nb", None).await), ErrorCode::RequestInvalid);
    assert_eq!(
        code(set(&"x".repeat(81), None).await),
        ErrorCode::RequestInvalid
    );
}

#[tokio::test]
async fn a_deleted_user_leaves_a_tombstone() {
    let studio = Studio::new().await;
    let root = studio.enrol(NewUser::local_administrator("root")).await;
    let ana = studio.person("ana").await;
    let cookie = studio.sign_in("ana").await.cookie;
    sqlx::query(
        "INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at)
         VALUES (?, 'host', 1001, 1001, 'ana', 'derived', 0)",
    )
    .bind(ana.id.to_string())
    .execute(&studio.rows)
    .await
    .unwrap();
    let who = studio.browser("root").await;
    let by = || By::administrator(&who, here()).unwrap();
    let tombstone = studio.auth.delete_user(ana.id, by()).await.unwrap();
    assert_eq!(tombstone.home_cleanup_state, "pending");
    let entry = &tombstone.home_cleanup[0];
    assert_eq!((entry.backend.as_str(), entry.uid), ("host", Some(1001)));
    assert_eq!(entry.name.as_deref(), Some("ana"));
    let grace = tombstone.home_cleanup_deadline.seconds() - tombstone.deleted_at.seconds();
    assert_eq!(grace, 30 * 24 * 3600);
    let kept = studio.auth.store.deleted_user(ana.id).await.unwrap();
    assert_eq!(kept, Some(tombstone));
    assert!(studio.is_out(&cookie).await);
    assert_eq!(
        code(studio.try_in("ana", PASSWORD, "192.0.2.1").await),
        ErrorCode::AuthInvalidCredentials
    );
    assert_eq!(
        code(studio.auth.present(ana.id).await),
        ErrorCode::UserDeleted
    );
    assert_eq!(
        code(studio.auth.delete_user(ana.id, by()).await),
        ErrorCode::UserDeleted
    );
    assert_eq!(
        code(studio.auth.present(UserId::new()).await),
        ErrorCode::RequestInvalid
    );
    let first = studio.events("user.deleted").await.remove(0);
    assert_eq!(first, ("success".to_owned(), None, id(&root), id(&ana)));
    // The name is free, and the new person is another one.
    assert_ne!(studio.person("ana").await.id, ana.id);
}

/// An administrator who was admitted and then lost the sign-in, the token or
/// the role changes nobody any more, by any operation.
#[tokio::test]
async fn an_ended_administrator_changes_no_user() {
    let studio = Studio::new().await;
    let auth = &studio.auth;
    studio.enrol(NewUser::local_administrator("root")).await;
    let eve = studio.enrol(NewUser::local_administrator("eve")).await.id;
    let ana = studio.person("ana").await.id;
    let by_token = async |who: &Admitted| {
        let (row, token) = auth
            .create_token(who, "ci".to_owned(), scopes(&[Scope::Admin]), None, here())
            .await
            .unwrap();
        (row.id, auth.admit_token(&token, here()).await.unwrap())
    };
    let signed_out = studio.browser("eve").await;
    let (revoked_id, revoked) = by_token(&signed_out).await;
    let (_, demoted) = by_token(&signed_out).await;
    auth.revoke_token(&signed_out, revoked_id, here())
        .await
        .unwrap();
    auth.set_administrator(eve, false, By::command())
        .await
        .unwrap();
    let identity = auth.store.login_identities(ana).await.unwrap()[0].id;
    let users = "SELECT COUNT(*) + SUM(row_version) FROM users";
    let of_ana = studio.sign_in("ana").await.cookie;
    let before = studio.count(users).await;
    for (who, refusal) in [
        (&signed_out, ErrorCode::AuthSessionExpired),
        (&revoked, ErrorCode::AuthInvalidToken),
        (&demoted, ErrorCode::AccessDenied),
    ] {
        let by = || By::administrator(who, here()).unwrap();
        let key = "other".to_owned();
        let refusals = [
            code(auth.create_user(NewUser::local("mallory"), by()).await),
            code(auth.set_administrator(eve, true, by()).await),
            code(auth.enable_user(ana, by()).await),
            code(auth.disable_user(ana, by()).await),
            code(
                auth.set_display_name(ana, Some("A".to_owned()), None, by())
                    .await,
            ),
            code(
                auth.link_identity(ana, SignInMethod::Local, key, by())
                    .await,
            ),
            code(auth.unlink_identity(ana, identity, by()).await),
            code(auth.reset_password(ana, by()).await),
            code(auth.delete_user(ana, by()).await),
            code(auth.end_sign_ins(ana, by()).await),
        ];
        assert_eq!(refusals, [refusal; 10]);
    }
    assert_eq!(studio.count(users).await, before);
    assert!(!studio.is_out(&of_ana).await);
    // An actor without what they showed is a mistake of the caller.
    let bare = auth.disable_user(ana, By::user(eve, here())).await;
    assert_eq!(code(bare), ErrorCode::InternalUnexpected);
}

/// The same for the token and the host account of another person, which only a
/// browser takes away.
#[tokio::test]
async fn an_ended_administrator_revokes_no_token_and_clears_no_pin() {
    let studio = Studio::new().await;
    let auth = &studio.auth;
    let root = studio.enrol(NewUser::local_administrator("root")).await;
    studio.person("ana").await;
    let ana = studio.browser("ana").await;
    let (row, token) = studio.token(&ana, &[Scope::Read], None).await.unwrap();
    let user = ana.caller.user;
    let now = auth.clock.now();
    let pin = IdentityPin {
        user_id: user,
        backend: "host".to_owned(),
        account: Account {
            uid: 1001,
            gid: 1001,
            name: "ana".to_owned(),
        },
        source: IdentitySource::Host,
        pinned_at: now,
    };
    auth.store.pin_identity(pin, vec![], now).await.unwrap();
    let accounts = Accounts::new(
        auth.config.clone(),
        auth.store.clone(),
        auth.clock.clone(),
        Arc::new(Nobody),
    );
    let clear = |who| accounts.clear_pin(Clearer::Caller(who), user, "host", "moved", None);

    let who = studio.browser("root").await;
    auth.sign_out_everywhere(root.id, here()).await.unwrap();
    let revoked = auth.revoke_token(&who, row.id.clone(), here()).await;
    assert_eq!(code(revoked), ErrorCode::AuthSessionExpired);
    assert_eq!(code(clear(&who).await), ErrorCode::AuthSessionExpired);
    auth.admit_token(&token, here()).await.unwrap();
    assert_eq!(auth.store.pins(user).await.unwrap().len(), 1);
    let refusal = ["auth.session_expired"];
    assert_eq!(studio.reasons("token.revoked", "denied").await, refusal);
    assert_eq!(
        studio.reasons("identity.pin_cleared", "denied").await,
        refusal
    );

    let who = studio.browser("root").await;
    auth.revoke_token(&who, row.id, here()).await.unwrap();
    clear(&who).await.unwrap();
    assert!(auth.admit_token(&token, here()).await.is_err());
    assert!(auth.store.pins(user).await.unwrap().is_empty());
}

struct Nobody;

impl Lookup for Nobody {
    fn lookup(&self, _: String) -> BoxFuture<'_, openseat_studio_types::error::Result<Resolution>> {
        Box::pin(async {
            Ok(Resolution {
                answer: LookupAnswer::NotFound,
                local: false,
            })
        })
    }
}

/// HOME-04: a cluster has a grace period of its own, and the other backends
/// keep theirs.
#[tokio::test]
async fn a_cluster_says_how_long_its_homes_stay() {
    let image = format!("registry.example.com/agent@sha256:{}", "0".repeat(64));
    let studio = Studio::with(&format!(
        "[agent]\nurl = \"https://studio.example.com/api/v1/agent/connect\"\n\
         trust_anchor = \"/ca.pem\"\n\
         [[backends]]\nname = \"cluster\"\nkind = \"kubernetes\"\ndefault = true\n\
         session_namespace = \"sessions\"\nstorage_class = \"fast\"\n\
         agent_image = \"{image}\"\nhome_cleanup_grace_period = \"90d\"\n"
    ))
    .await;
    studio.enrol(NewUser::local_administrator("root")).await;
    let ana = studio.person("ana").await;
    for (backend, uid) in [("host", 1001), ("cluster", 2_100_000_000_i64)] {
        sqlx::query(
            "INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at)
             VALUES (?, ?, ?, 1001, 'ana', 'derived', 0)",
        )
        .bind(ana.id.to_string())
        .bind(backend)
        .bind(uid)
        .execute(&studio.rows)
        .await
        .unwrap();
    }
    let left = studio.auth.delete_user(ana.id, By::command()).await;
    let left = left.unwrap();
    let days = |at: Timestamp| (at.seconds() - left.deleted_at.seconds()) / (24 * 3600);
    let each: Vec<_> = left
        .home_cleanup
        .iter()
        .map(|e| (e.backend.as_str(), days(e.deadline)))
        .collect();
    assert_eq!(each, [("cluster", 90), ("host", 30)]);
    assert_eq!(days(left.home_cleanup_deadline), 90);
}
