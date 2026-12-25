//! AT-AUTH-08 and AT-AUTH-09, with AT-AUTH-07-6.

use super::*;
use openseat_studio_store::model::ApiTokenRow;
use openseat_studio_types::authz::Credential;

impl Studio {
    pub(super) async fn token(
        &self,
        by: &Admitted,
        wanted: &[Scope],
        life: Option<Duration>,
    ) -> Result<(ApiTokenRow, Secret), Error> {
        self.auth
            .create_token(by, "ci".to_owned(), scopes(wanted), life, here())
            .await
    }

    async fn device(&self, wanted: &[Scope]) -> DeviceStart {
        self.auth
            .start_device(scopes(wanted), "cli laptop".to_owned(), here())
            .await
            .unwrap()
    }

    async fn poll(&self, code: &Secret) -> Result<(ApiTokenRow, Secret), Error> {
        self.auth.poll_device(code, here()).await
    }

    async fn poll_word(&self, code: &Secret) -> &'static str {
        device_error_word(&self.poll(code).await.unwrap_err()).unwrap()
    }
}

#[tokio::test]
async fn at_auth_07_6_an_administrator_token_needs_a_fresh_sign_in() {
    let studio = Studio::new().await;
    studio.enrol(NewUser::local_administrator("root")).await;
    let cookie = studio.sign_in("root").await.cookie;
    studio.at(600);
    let who = studio.admitted(&cookie).await;
    assert_eq!(
        code(studio.token(&who, &[Scope::Admin], None).await),
        ErrorCode::AuthReauthRequired
    );
    assert_eq!(studio.count("SELECT COUNT(*) FROM api_tokens").await, 0);
    let who = studio.browser("root").await;
    studio.token(&who, &[Scope::Admin], None).await.unwrap();
    let events = studio.events("token.created").await;
    let outcomes: Vec<_> = events.iter().map(|(o, ..)| o.as_str()).collect();
    assert_eq!(outcomes, ["denied", "success"]);

    studio.person("ana").await;
    let who = studio.browser("ana").await;
    assert_eq!(
        code(studio.token(&who, &[Scope::Admin], None).await),
        ErrorCode::AccessDenied
    );
}

#[tokio::test]
async fn at_auth_08_1_the_store_holds_only_the_hash_of_a_token() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let who = studio.browser("ana").await;
    let (row, shown) = studio.token(&who, &[Scope::Session], None).await.unwrap();
    let text = shown.expose();
    assert!(text.len() == 56 && text.starts_with("oss_"));
    let secret = &text[text.len() - 43..];
    let list = studio
        .auth
        .store
        .tokens(
            ana.id,
            Page {
                after: None,
                limit: 9,
            },
        )
        .await
        .unwrap();
    assert_eq!(list, std::slice::from_ref(&row));
    assert_eq!(
        row.expires_at.seconds() - row.created_at.seconds(),
        30 * 24 * 3600
    );
    assert!(studio.holds(&Secret::new(secret).hash().to_hex()));
    assert!(!studio.holds(secret));
    let who = studio.auth.admit_token(&shown, here()).await.unwrap();
    assert_eq!((who.caller.user, who.token), (ana.id, Some(row.id.clone())));
    let expected = Credential::Token {
        scopes: scopes(&[Scope::Session]),
    };
    assert_eq!(who.caller.credential, expected);
    let subject = Some(row.id.to_string());
    assert_eq!(
        studio.events("token.created").await,
        [("success".to_owned(), None, id(&ana), subject)]
    );
}

/// AT-AUTH-08-2 and AT-AUTH-08-6.
#[tokio::test]
async fn a_revoked_token_is_refused_like_an_unknown_one() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.person("bob").await;
    let (ana, bob) = (studio.browser("ana").await, studio.browser("bob").await);
    let (row, token) = studio.token(&ana, &[Scope::Read], None).await.unwrap();
    studio.auth.admit_token(&token, here()).await.unwrap();
    let revoke = |by, row: &ApiTokenRow| studio.auth.revoke_token(by, row.id.clone(), here());
    assert_eq!(code(revoke(&bob, &row).await), ErrorCode::AccessDenied);
    revoke(&ana, &row).await.unwrap();
    let first = "SELECT revoked_at FROM api_tokens";
    let at = studio.count(first).await;
    studio.at(10);
    let revoked = studio.auth.admit_token(&token, here()).await.unwrap_err();
    // The id of the token with another secret, and one that nobody has.
    let wrong = format!("{}{}", &token.expose()[..13], "a".repeat(43));
    let unknown = openseat_studio_types::secret::ApiToken::random().unwrap();
    for other in [Secret::new(wrong), unknown.expose(), Secret::new("oss_x")] {
        let error = studio.auth.admit_token(&other, here()).await.unwrap_err();
        assert_eq!(error, revoked);
    }
    revoke(&ana, &row).await.unwrap();
    assert_eq!(studio.count(first).await, at);
    let events = studio.reasons("token.revoked", "success").await;
    assert_eq!(events, ["owner"]);
}

#[tokio::test]
async fn at_auth_08_4_an_expired_token_is_refused() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let who = studio.browser("ana").await;
    let hour = Some(Duration::from_secs(3600));
    let (_, token) = studio.token(&who, &[Scope::Read], hour).await.unwrap();
    studio.at(59 * 60);
    studio.auth.admit_token(&token, here()).await.unwrap();
    studio.at(61 * 60);
    assert_eq!(
        code(studio.auth.admit_token(&token, here()).await),
        ErrorCode::AuthInvalidToken
    );
    for life in [Duration::ZERO, Duration::from_secs(400 * 24 * 3600)] {
        assert_eq!(
            code(studio.token(&who, &[Scope::Read], Some(life)).await),
            ErrorCode::RequestInvalid
        );
    }
}

#[tokio::test]
async fn at_auth_08_5_the_token_above_the_cap_is_refused() {
    let studio = Studio::with("max_tokens_per_user = 50").await;
    let ana = studio.person("ana").await;
    let who = studio.browser("ana").await;
    let mut rows = Vec::new();
    for _ in 0..50 {
        rows.push(studio.token(&who, &[Scope::Read], None).await.unwrap().0);
    }
    assert_eq!(
        code(studio.token(&who, &[Scope::Read], None).await),
        ErrorCode::RequestInvalid
    );
    let denied = studio.reasons("token.created", "denied").await;
    assert_eq!(denied, ["request.invalid"]);
    studio
        .auth
        .revoke_token(&who, rows[0].id.clone(), here())
        .await
        .unwrap();
    let (one, two) = tokio::join!(
        studio.token(&who, &[Scope::Read], None),
        studio.token(&who, &[Scope::Read], None)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    assert_eq!(code(one.and(two)), ErrorCode::RequestInvalid);
    let now = studio.clock.now();
    assert_eq!(
        studio.auth.store.live_tokens(ana.id, now).await.unwrap(),
        50
    );
}

/// The list is newest first, and a page goes on where the last one ended.
#[tokio::test]
async fn the_tokens_come_in_pages() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let who = studio.browser("ana").await;
    let mut expected = Vec::new();
    for n in 0..5 {
        studio.at(n / 2);
        expected.push(studio.token(&who, &[Scope::Read], None).await.unwrap().0);
    }
    expected.sort_by(|a, b| (b.created_at, a.id.as_str()).cmp(&(a.created_at, b.id.as_str())));
    let mut found = Vec::new();
    loop {
        let after = found.last().map(|r: &ApiTokenRow| r.id.clone());
        let page = studio.auth.store.tokens(ana.id, Page { after, limit: 2 });
        let page = page.await.unwrap();
        if page.is_empty() {
            break;
        }
        found.extend(page);
    }
    assert_eq!(found, expected);
}

#[tokio::test]
async fn at_auth_09_1_the_device_flow_yields_a_token() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let who = studio.browser("ana").await;
    let start = studio.device(&[Scope::Read, Scope::Session]).await;
    studio.at(5);
    assert_eq!(
        studio.poll_word(&start.device_code).await,
        "authorization_pending"
    );
    let shown = studio
        .auth
        .device_of_code(&who, &start.user_code, here())
        .await
        .unwrap();
    assert_eq!(
        (shown.label.as_str(), shown.source_address.as_str()),
        ("cli laptop", "192.0.2.1")
    );
    studio
        .auth
        .decide_device(&who, &start.user_code.to_lowercase(), true, here())
        .await
        .unwrap();
    studio.at(10);
    let (row, token) = studio.poll(&start.device_code).await.unwrap();
    assert_eq!((row.user_id, row.label.as_str()), (ana.id, "cli laptop"));
    assert_eq!(row.scopes, scopes(&[Scope::Read, Scope::Session]));
    studio.auth.admit_token(&token, here()).await.unwrap();
    assert_eq!(studio.poll_word(&start.device_code).await, "invalid_grant");
    let code = start.device_code.expose();
    assert!(studio.holds(&start.device_code.hash().to_hex()) && !studio.holds(code));
    for kind in ["device_grant.approved", "token.created"] {
        let events = studio.events(kind).await;
        assert_eq!(events.len(), 1);
        assert_eq!((events[0].0.as_str(), &events[0].2), ("success", &id(&ana)));
    }
}

/// Two polls that arrive together after the approval: one gets the token.
#[tokio::test]
async fn an_approved_grant_gives_one_token_in_a_race() {
    let studio = Studio::with("").await;
    studio.person("ana").await;
    let who = studio.browser("ana").await;
    let start = studio.device(&[Scope::Read]).await;
    studio
        .auth
        .decide_device(&who, &start.user_code, true, here())
        .await
        .unwrap();
    studio.at(20);
    let (one, two) = tokio::join!(
        studio.poll(&start.device_code),
        studio.poll(&start.device_code)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    assert_eq!(studio.count("SELECT COUNT(*) FROM api_tokens").await, 1);
}

#[tokio::test]
async fn at_auth_09_2_an_early_poll_makes_the_interval_longer() {
    let studio = Studio::new().await;
    let start = studio.device(&[Scope::Read]).await;
    let interval = "SELECT poll_interval FROM device_grants";
    for (second, word, after) in [
        (2, "slow_down", 10),
        (12, "authorization_pending", 10),
        (17, "slow_down", 15),
    ] {
        studio.at(second);
        assert_eq!(studio.poll_word(&start.device_code).await, word);
        assert_eq!(studio.count(interval).await, after);
    }
}

#[tokio::test]
async fn at_auth_09_3_a_denied_request_yields_access_denied() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let who = studio.browser("ana").await;
    let start = studio.device(&[Scope::Read]).await;
    studio
        .auth
        .decide_device(&who, &start.user_code, false, here())
        .await
        .unwrap();
    for _ in 0..2 {
        assert_eq!(studio.poll_word(&start.device_code).await, "access_denied");
    }
    assert_eq!(studio.count("SELECT COUNT(*) FROM api_tokens").await, 0);
    let (outcome, reason, actor, _) = studio.events("device_grant.approved").await.remove(0);
    assert_eq!(outcome, "denied");
    assert_eq!(reason.as_deref(), Some("auth.device_denied"));
    assert_eq!(actor, id(&ana));
    // The code is worth nothing after the decision.
    assert_eq!(
        code(
            studio
                .auth
                .device_of_code(&who, &start.user_code, here())
                .await
        ),
        ErrorCode::RequestInvalid
    );
}

#[tokio::test]
async fn at_auth_09_4_a_grant_expires_after_600_seconds() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let who = studio.browser("ana").await;
    let start = studio.device(&[Scope::Read]).await;
    studio.at(599);
    assert_eq!(
        studio.poll_word(&start.device_code).await,
        "authorization_pending"
    );
    studio.at(601);
    assert_eq!(studio.poll_word(&start.device_code).await, "expired_token");
    studio.at(602);
    let find = |code: String| {
        let (auth, who) = (studio.auth.clone(), who.clone());
        async move { auth.device_of_code(&who, &code, here()).await.unwrap_err() }
    };
    assert_eq!(
        find(start.user_code).await,
        find("BCDF-GHJK".to_owned()).await
    );
}

#[tokio::test]
async fn at_auth_09_5_only_a_fresh_administrator_approves_admin() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let dana = studio.enrol(NewUser::local_administrator("dana")).await;
    let old = studio.browser("dana").await;
    studio.at(360);
    let start = studio.device(&[Scope::Admin]).await;
    let ana = studio.browser("ana").await;
    let approve = |by: Admitted| {
        let (auth, code) = (studio.auth.clone(), start.user_code.clone());
        async move { auth.decide_device(&by, &code, true, here()).await }
    };
    assert_eq!(code(approve(ana).await), ErrorCode::AccessDenied);
    assert_eq!(code(approve(old).await), ErrorCode::AuthReauthRequired);
    approve(studio.browser("dana").await).await.unwrap();
    studio.at(370);
    let (row, _) = studio.poll(&start.device_code).await.unwrap();
    assert_eq!(
        (row.user_id, row.scopes),
        (dana.id, scopes(&[Scope::Admin]))
    );
    let denied = studio.reasons("device_grant.approved", "denied").await;
    assert_eq!(denied, ["access.denied", "auth.reauth_required"]);
}

/// Who approved and lost the role before the poll gets no token.
#[tokio::test]
async fn an_approval_is_judged_again_when_the_token_is_made() {
    let studio = Studio::new().await;
    let dana = studio.enrol(NewUser::local_administrator("dana")).await;
    studio.enrol(NewUser::local_administrator("root")).await;
    let word = async |start: &DeviceStart| {
        studio.at(studio.clock.now().seconds() - START + 5);
        studio.poll_word(&start.device_code).await
    };
    for disable in [false, true] {
        let who = studio.browser("dana").await;
        let start = studio.device(&[Scope::Admin]).await;
        let decided = studio
            .auth
            .decide_device(&who, &start.user_code, true, here())
            .await;
        decided.unwrap();
        if disable {
            studio
                .auth
                .disable_user(dana.id, By::command())
                .await
                .unwrap();
        } else {
            studio
                .auth
                .set_administrator(dana.id, false, By::command())
                .await
                .unwrap();
        }
        assert_eq!(word(&start).await, "access_denied");
        // The approval does not come back with the role or the account.
        studio
            .auth
            .set_administrator(dana.id, true, By::command())
            .await
            .unwrap();
        studio
            .auth
            .enable_user(dana.id, By::command())
            .await
            .unwrap();
        assert_eq!(word(&start).await, "access_denied");
    }
    assert_eq!(studio.count("SELECT COUNT(*) FROM api_tokens").await, 0);
}

#[tokio::test]
async fn at_auth_09_7_a_token_cannot_approve_a_device_request() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let who = studio.browser("ana").await;
    let (_, token) = studio.token(&who, &[Scope::Session], None).await.unwrap();
    let start = studio.device(&[Scope::Read]).await;
    let by_token = studio.auth.admit_token(&token, here()).await.unwrap();
    let approve = studio
        .auth
        .decide_device(&by_token, &start.user_code, true, here());
    assert_eq!(code(approve.await), ErrorCode::AccessDenied);
    let pending = "SELECT COUNT(*) FROM device_grants WHERE state = 'pending'";
    assert_eq!(studio.count(pending).await, 1);
    // And it makes no token either.
    assert_eq!(
        code(studio.token(&by_token, &[Scope::Read], None).await),
        ErrorCode::AccessDenied
    );
}

#[tokio::test]
async fn at_auth_09_8_wrong_user_codes_are_capped() {
    const WRONG: (ErrorCode, Option<u64>) = (ErrorCode::RequestInvalid, None);
    let limited = |wait| (ErrorCode::AuthRateLimited, Some(wait));
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.person("bob").await;
    let (ana, bob) = (studio.browser("ana").await, studio.browser("bob").await);
    let right = studio.device(&[Scope::Read]).await.user_code;
    let wrong = if right == "BBBB-BBBB" {
        "CCCC-CCCC"
    } else {
        "BBBB-BBBB"
    };
    let find = |by: &Admitted, code: &str| {
        let (auth, by, code) = (studio.auth.clone(), by.clone(), code.to_owned());
        async move { auth.device_of_code(&by, &code, here()).await }
    };
    for second in 1..=4 {
        studio.at(second);
        assert_eq!(refusal(find(&ana, wrong).await), WRONG);
    }
    studio.at(5);
    find(&ana, &right).await.unwrap();
    studio.at(6);
    assert_eq!(refusal(find(&ana, wrong).await), WRONG);
    studio.at(7);
    assert_eq!(refusal(find(&ana, wrong).await), limited(594));
    studio.at(8);
    assert_eq!(refusal(find(&ana, &right).await), limited(593));
    assert_eq!(refusal(find(&bob, wrong).await), WRONG);
    studio.at(600);
    assert_eq!(refusal(find(&ana, wrong).await), limited(1));
    studio.at(601);
    assert_eq!(refusal(find(&ana, wrong).await), WRONG);
    assert_eq!(refusal(find(&ana, wrong).await), limited(1));

    let events = studio.events("device_grant.approved").await;
    let with = |reason: &str| {
        events
            .iter()
            .filter(|(o, r, _, subject)| {
                o == "denied" && r.as_deref() == Some(reason) && subject.is_none()
            })
            .count()
    };
    assert_eq!((with("request.invalid"), with("auth.rate_limited")), (7, 4));
    assert_eq!(events.len(), 11);
}

/// Whatever ends the sign-ins of a user ends what the user approved, also
/// where no program asks before the user may have tokens again.
#[tokio::test]
async fn an_approval_ends_with_the_sign_ins() {
    let studio = Studio::new().await;
    let auth = &studio.auth;
    studio.enrol(NewUser::local_administrator("root")).await;
    let ana = studio.person("ana").await.id;
    let bob = studio.person("bob").await;
    let approve = async |name: &str| {
        let who = studio.browser(name).await;
        let start = studio.device(&[Scope::Session]).await;
        auth.decide_device(&who, &start.user_code, true, here())
            .await
            .unwrap();
        start.device_code
    };
    let kept = approve("bob").await;
    let mut codes = Vec::new();
    for way in 0..5 {
        codes.push(approve("ana").await);
        match way {
            0 => auth.sign_out_everywhere(ana, here()).await.unwrap(),
            1 => drop(auth.end_sign_ins(ana, By::command()).await.unwrap()),
            2 => drop(
                auth.set_administrator(ana, true, By::command())
                    .await
                    .unwrap(),
            ),
            3 => drop(
                auth.set_administrator(ana, false, By::command())
                    .await
                    .unwrap(),
            ),
            _ => drop(auth.reset_password(ana, By::command()).await.unwrap()),
        }
        let denied = studio.reasons("device_grant.approved", "denied").await;
        assert_eq!(denied, vec!["auth.device_denied"; codes.len()], "{way}");
    }
    studio.at(5);
    for code in &codes {
        assert_eq!(studio.poll_word(code).await, "access_denied");
    }
    let (row, _) = studio.poll(&kept).await.unwrap();
    assert_eq!(row.user_id, bob.id);
}

/// A decision needs the sign-in to live when it is written, and a refused
/// one leaves the request as it is.
#[tokio::test]
async fn an_ended_sign_in_decides_no_device_request() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let signed = studio.sign_in("ana").await;
    let who = studio.admitted(&signed.cookie).await;
    let start = studio.device(&[Scope::Session]).await;
    studio
        .auth
        .sign_out(&signed.cookie, false, here())
        .await
        .unwrap();
    for approve in [true, false] {
        let decided = studio
            .auth
            .decide_device(&who, &start.user_code, approve, here());
        assert_eq!(code(decided.await), ErrorCode::AuthSessionExpired);
    }
    let pending = "SELECT COUNT(*) FROM device_grants WHERE state = 'pending'";
    assert_eq!(studio.count(pending).await, 1);
}
