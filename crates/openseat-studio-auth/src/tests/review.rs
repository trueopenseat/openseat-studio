//! Defects that an independent review found. Each test states what should
//! hold and fails until the defect is fixed.

use super::*;
use openseat_studio_types::authz::Scope;

const NEW: &str = "another good password";

impl Studio {
    /// A thief with the cookie of ana approves a request of their own and
    /// holds back the poll.
    async fn approved_by_thief(&self) -> Secret {
        let who = self.browser("ana").await;
        let start = self
            .auth
            .start_device(scopes(&[Scope::Session]), "thief".to_owned(), here())
            .await
            .unwrap();
        self.auth
            .decide_device(&who, &start.user_code, true, here())
            .await
            .unwrap();
        start.device_code
    }

    /// Whether a poll gives a token that is then accepted.
    async fn yields_a_token(&self, code: &Secret) -> bool {
        match self.auth.poll_device(code, here()).await {
            Ok((_, token)) => self.auth.admit_token(&token, here()).await.is_ok(),
            Err(_) => false,
        }
    }
}

#[tokio::test]
async fn a_password_change_ends_an_approved_device_request() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let code = studio.approved_by_thief().await;
    let ana = studio.browser("ana").await;
    studio
        .auth
        .change_password(&ana, Secret::new(PASSWORD), Secret::new(NEW), here())
        .await
        .unwrap();
    studio.at(30);
    assert!(!studio.yields_a_token(&code).await);
}

#[tokio::test]
async fn disabling_a_user_ends_an_approved_device_request_for_good() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let code = studio.approved_by_thief().await;
    studio
        .auth
        .disable_user(ana.id, By::command())
        .await
        .unwrap();
    studio
        .auth
        .enable_user(ana.id, By::command())
        .await
        .unwrap();
    studio.at(30);
    assert!(!studio.yields_a_token(&code).await);
}

/// A request that was admitted before the change and acts after it, as one
/// whose body comes slowly.
#[tokio::test]
async fn an_ended_sign_in_makes_no_token() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let thief = studio.browser("ana").await;
    let ana = studio.browser("ana").await;
    studio
        .auth
        .change_password(&ana, Secret::new(PASSWORD), Secret::new(NEW), here())
        .await
        .unwrap();
    let made = studio
        .auth
        .create_token(
            &thief,
            "x".to_owned(),
            scopes(&[Scope::Session]),
            None,
            here(),
        )
        .await;
    assert!(made.is_err());
}

/// The administrator replaces a one-time password that leaked, while its
/// check waits for a hashing slot.
#[tokio::test]
async fn a_replaced_one_time_password_opens_no_change() {
    let studio = Studio::new().await;
    let made = studio
        .auth
        .create_user(NewUser::local("ana"), By::command())
        .await
        .unwrap();
    let leaked = made.one_time.unwrap().0;
    let slots = studio.auth.config.auth.hash_slots;
    let all = studio.auth.slots.clone();
    let held = all.acquire_many_owned(slots).await.unwrap();
    let auth = studio.auth.clone();
    let attempt = tokio::spawn(async move {
        auth.sign_in_local("ana", leaked, Browser::default(), here())
            .await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(studio.auth.hashes(), 1, "only the one of create_user");
    // What `reset_password` stores, which would need a slot itself.
    let identity = studio.auth.store.login_identities(made.user.id).await;
    let identity = identity.unwrap().remove(0);
    let hash = identity.password_hash.clone().unwrap();
    let last = if hash.ends_with('A') { 'E' } else { 'A' };
    let other = format!("{}{last}", &hash[..hash.len() - 1]);
    assert_ne!(other, hash);
    let change = openseat_studio_store::model::PasswordChange {
        identity: identity.id,
        password: openseat_studio_store::model::NewPassword {
            hash: other,
            one_time_expires_at: identity.one_time_expires_at,
        },
        expected: None,
        step: None,
        keep: None,
    };
    let now = studio.clock.now();
    studio
        .auth
        .store
        .set_password(change, Vec::new(), now)
        .await
        .unwrap();
    drop(held);
    let entered = attempt.await.unwrap();
    if let Ok(SignIn::ChangePassword { step }) = entered {
        let taken = studio
            .auth
            .finish_password_change(&step, Secret::new(NEW), None, here())
            .await;
        assert!(taken.is_err(), "the replaced password took the account");
    }
}
