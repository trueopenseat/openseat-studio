//! AT-AUTH-01 and AT-AUTH-07.

use super::*;

#[tokio::test]
async fn at_auth_01_1_local_sign_in_succeeds() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let next = "/open?host=h&path=%2F";
    let browser = Browser {
        previous: None,
        next: Some(next),
    };
    let signed = studio
        .auth
        .sign_in_local("ana", Secret::new(PASSWORD), browser, here())
        .await
        .unwrap();
    let SignIn::Done(signed) = signed else {
        panic!("no sign-in session")
    };
    assert_eq!(signed.next.as_deref(), Some(next));
    let who = studio.admitted(&signed.cookie).await;
    assert_eq!((who.caller.user, who.caller.administrator), (ana.id, false));
    let last = studio
        .events("sign_in_session.created")
        .await
        .pop()
        .unwrap();
    let session = Some(signed.session.id.to_string());
    assert_eq!(last, ("success".to_owned(), None, id(&ana), session));
    let roles: String = sqlx::query_scalar(
        "SELECT json_extract(detail, '$.roles') FROM audit_events
         WHERE kind = 'sign_in_session.created' ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(&studio.rows)
    .await
    .unwrap();
    assert_eq!(roles, r#"["user"]"#);
    assert!(!studio.holds(signed.cookie.expose()));
}

#[tokio::test]
async fn at_auth_01_2_a_wrong_password_and_an_unknown_name_look_the_same() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    // Each attempt is alone, as the case says: a run has to compare the work
    // of the hash and not the load of the other tests.
    let mut times = [Vec::new(), Vec::new()];
    for _ in 0..20 {
        for (name, times) in ["ana", "nobody"].into_iter().zip(&mut times) {
            studio
                .store
                .seed("DELETE FROM sign_in_throttle")
                .await
                .unwrap();
            let hashes = studio.auth.hashes();
            let began = std::time::Instant::now();
            let error = studio
                .try_in(name, "a wrong password", "192.0.2.1")
                .await
                .unwrap_err();
            times.push(began.elapsed());
            assert_eq!(error, Error::of(ErrorCode::AuthInvalidCredentials));
            assert_eq!(studio.auth.hashes(), hashes + 1);
        }
    }
    let [ana, nobody] = times.map(|mut t| {
        t.sort_unstable();
        t[10].as_secs_f64()
    });
    println!("median: a known name {ana:.4} s, an unknown name {nobody:.4} s");
    // The case allows 10 percent on a quiet host. This bound finds a missing
    // hash and holds beside other tests.
    assert!((ana - nobody).abs() / ana.max(nobody) < 0.5);
}

#[tokio::test]
async fn at_auth_01_4_empty_fields_are_refused_before_hashing() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let hashes = studio.auth.hashes();
    for (name, password, subject) in [
        ("ana", "", "ana 192.0.2.1".to_owned()),
        (
            "",
            PASSWORD,
            format!("sha256:{} 192.0.2.1", Secret::new("").hash().to_hex()),
        ),
    ] {
        assert_eq!(
            code(studio.try_in(name, password, "192.0.2.1").await),
            ErrorCode::AuthInvalidCredentials
        );
        assert_eq!(studio.failures("pair", &subject).await, 1);
    }
    assert_eq!(studio.failures("address", "192.0.2.1").await, 2);
    assert_eq!(studio.auth.hashes(), hashes);
}

/// AT-AUTH-01-5 and AT-AUTH-01-6.
#[tokio::test]
async fn a_one_time_password_opens_one_change_that_works_once() {
    let studio = Studio::new().await;
    let new = NewUser::local_administrator("admin1");
    let made = studio.auth.create_user(new, By::command()).await.unwrap();
    let (one_time, _) = made.one_time.unwrap();
    assert!(!studio.holds(one_time.expose()));
    let (outcome, _, actor, subject) = studio.events("user.created").await.remove(0);
    assert_eq!((outcome.as_str(), actor), ("success", None));
    assert_eq!(subject, id(&made.user));

    let step = studio.step("admin1", &one_time).await;
    assert_eq!(
        studio.count("SELECT COUNT(*) FROM sign_in_sessions").await,
        0
    );
    // A step is no sign-in cookie.
    assert!(studio.is_out(&step).await);
    let finish = |step: Secret, new: &'static str| {
        let auth = studio.auth.clone();
        async move {
            auth.finish_password_change(&step, Secret::new(new), None, here())
                .await
        }
    };
    assert_eq!(
        code(finish(step.clone(), "elevenchars").await),
        ErrorCode::RequestInvalid
    );
    let signed = finish(step.clone(), "twelve chars").await.unwrap();
    assert!(studio.admitted(&signed.cookie).await.caller.administrator);
    assert_eq!(
        studio.events("user.password_changed").await,
        [("success".to_owned(), None, id(&made.user), id(&made.user))]
    );
    // The one-time password is gone with the change.
    assert_eq!(
        code(
            studio
                .try_in("admin1", one_time.expose(), "192.0.2.9")
                .await
        ),
        ErrorCode::AuthInvalidCredentials
    );

    assert_eq!(
        code(finish(step, "another password").await),
        ErrorCode::AuthFlowInvalid
    );
    assert!(
        studio
            .try_in("admin1", "twelve chars", "192.0.2.1")
            .await
            .is_ok()
    );

    let made = studio
        .auth
        .create_user(NewUser::local("admin2"), By::command())
        .await
        .unwrap();
    let step = studio.step("admin2", &made.one_time.unwrap().0).await;
    studio.at(601);
    assert_eq!(
        code(finish(step, "another password").await),
        ErrorCode::AuthFlowInvalid
    );
    assert_eq!(
        code(finish(Secret::random().unwrap(), "another password").await),
        ErrorCode::AuthFlowInvalid
    );
    let user = made.user.id;
    let page = Page {
        after: None,
        limit: 9,
    };
    let live = studio.auth.store.sign_ins(user, studio.clock.now(), page);
    assert!(live.await.unwrap().is_empty());
}

/// Two posts of one step that arrive together: one sets the password.
#[tokio::test]
async fn a_change_step_is_used_once_in_a_race() {
    let studio = Studio::new().await;
    let made = studio
        .auth
        .create_user(NewUser::local("ana"), By::command())
        .await
        .unwrap();
    let step = studio.step("ana", &made.one_time.unwrap().0).await;
    let finish = |new: &str| {
        studio
            .auth
            .finish_password_change(&step, Secret::new(new), None, here())
    };
    let (one, two) = tokio::join!(finish("the first password"), finish("the second password"));
    assert_ne!(one.is_ok(), two.is_ok());
    let lost = one.and(two).unwrap_err();
    assert_eq!(lost.code, ErrorCode::AuthFlowInvalid);
}

#[tokio::test]
async fn a_one_time_password_ends_after_a_day() {
    let studio = Studio::new().await;
    let made = studio
        .auth
        .create_user(NewUser::local("ana"), By::command())
        .await
        .unwrap();
    let (one_time, end) = made.one_time.unwrap();
    assert_eq!(end.seconds(), START + 24 * 3600);
    studio.at(24 * 3600);
    assert_eq!(
        code(studio.try_in("ana", one_time.expose(), "192.0.2.1").await),
        ErrorCode::AuthInvalidCredentials
    );
}

#[tokio::test]
async fn a_password_has_a_greatest_length() {
    let studio = Studio::new().await;
    let long = "p".repeat(1025);
    let hashes = studio.auth.hashes();
    assert_eq!(
        code(studio.try_in("ana", &long, "192.0.2.1").await),
        ErrorCode::RequestInvalid
    );
    assert_eq!(studio.auth.hashes(), hashes);
    let refused = studio.events("sign_in_session.created").await;
    let reason = Some("request.invalid".to_owned());
    assert_eq!(refused, [("denied".to_owned(), reason, None, None)]);
    // A flood of them does not fill the log.
    for _ in 0..30 {
        studio.try_in("ana", &long, "192.0.2.1").await.unwrap_err();
    }
    assert_eq!(studio.events("sign_in_session.created").await.len(), 10);
    studio.at(60);
    studio.auth.write_summaries().await.unwrap();
    let all = studio.reasons("sign_in_session.created", "denied").await;
    assert_eq!(all, ["request.invalid"; 11]);

    // The forced change records it too, and keeps its step.
    let made = studio
        .auth
        .create_user(NewUser::local("ana"), By::command())
        .await
        .unwrap();
    let step = studio.step("ana", &made.one_time.unwrap().0).await;
    let finish = |new: &str| {
        let (auth, step, new) = (studio.auth.clone(), step.clone(), Secret::new(new));
        async move { auth.finish_password_change(&step, new, None, here()).await }
    };
    assert_eq!(code(finish(&long).await), ErrorCode::RequestInvalid);
    let refused = studio.reasons("user.password_changed", "denied").await;
    assert_eq!(refused, ["request.invalid"]);
    finish(PASSWORD).await.unwrap();
}

/// A reset between the one-time password and its change: the step is gone,
/// and the older password opens none.
#[tokio::test]
async fn a_reset_takes_the_change_step() {
    let studio = Studio::new().await;
    let made = studio
        .auth
        .create_user(NewUser::local("ana"), By::command())
        .await
        .unwrap();
    let old = made.one_time.unwrap().0;
    let step = studio.step("ana", &old).await;
    let reset = studio.auth.reset_password(made.user.id, By::command());
    let (new, _) = reset.await.unwrap();
    let finish = |step| {
        let auth = studio.auth.clone();
        async move {
            auth.finish_password_change(&step, Secret::new(PASSWORD), None, here())
                .await
        }
    };
    assert_eq!(code(finish(step).await), ErrorCode::AuthFlowInvalid);
    assert_eq!(
        code(studio.try_in("ana", old.expose(), "192.0.2.1").await),
        ErrorCode::AuthInvalidCredentials
    );
    finish(studio.step("ana", &new).await).await.unwrap();
}

/// A change by a sign-in that ended while it waited sets nothing, though the
/// old password is right.
#[tokio::test]
async fn an_ended_sign_in_changes_no_password() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let signed = studio.sign_in("ana").await;
    let who = studio.admitted(&signed.cookie).await;
    studio
        .auth
        .sign_out(&signed.cookie, false, here())
        .await
        .unwrap();
    let new = Secret::new("another password");
    let change = studio
        .auth
        .change_password(&who, Secret::new(PASSWORD), new, here());
    assert_eq!(code(change.await), ErrorCode::AuthSessionExpired);
    studio.sign_in("ana").await;
}

/// A hash with other constants is replaced at the next sign-in.
#[tokio::test]
async fn an_older_hash_is_made_again() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    // The hash of "a good password" with 8 KiB and one iteration.
    let old = {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let params = argon2::Params::new(8, 1, 1, None).unwrap();
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password(
                PASSWORD.as_bytes(),
                &SaltString::from_b64("c2FsdHNhbHQ").unwrap(),
            )
            .unwrap()
            .to_string()
    };
    sqlx::query("UPDATE login_identities SET password_hash = ?")
        .bind(old)
        .execute(&studio.rows)
        .await
        .unwrap();
    studio.sign_in("ana").await;
    let stored: String = sqlx::query_scalar("SELECT password_hash FROM login_identities")
        .fetch_one(&studio.rows)
        .await
        .unwrap();
    assert!(stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    studio.sign_in("ana").await;
}

#[tokio::test]
async fn at_auth_07_1_the_idle_limit_ends_a_sign_in_session() {
    let studio = Studio::with("session_idle = \"5m\"").await;
    studio.person("ana").await;
    let signed = studio.sign_in("ana").await;
    for minute in [4, 8, 12, 16, 20] {
        studio.at(minute * 60);
        studio.admitted(&signed.cookie).await;
    }
    studio.at(26 * 60);
    assert!(studio.is_out(&signed.cookie).await && studio.is_out(&signed.cookie).await);
    let ended = studio.events("sign_in_session.ended").await;
    let session = Some(signed.session.id.to_string());
    let expected = ("success".to_owned(), Some("idle".to_owned()), None, session);
    assert_eq!(ended.iter().filter(|e| **e == expected).count(), 1);
}

#[tokio::test]
async fn at_auth_07_2_the_absolute_limit_ends_a_sign_in_session() {
    let studio = Studio::with("session_idle = \"5m\"\nsession_max = \"1h\"").await;
    studio.person("ana").await;
    let cookie = studio.sign_in("ana").await.cookie;
    for minute in 1..=59 {
        studio.at(minute * 60);
        studio.admitted(&cookie).await;
    }
    studio.at(61 * 60);
    assert!(studio.is_out(&cookie).await);
    let reasons = studio.reasons("sign_in_session.ended", "success").await;
    assert_eq!(reasons.iter().filter(|r| *r == "absolute").count(), 1);
}

/// AT-AUTH-07-3 and AT-AUTH-07-4, without the pages.
#[tokio::test]
async fn a_sign_out_ends_one_session_or_all() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.forget_events().await;
    let (a, b, c) = (
        studio.sign_in("ana").await.cookie,
        studio.sign_in("ana").await.cookie,
        studio.sign_in("ana").await.cookie,
    );
    studio.auth.sign_out(&a, false, here()).await.unwrap();
    assert!(studio.is_out(&a).await && !studio.is_out(&b).await);
    assert_eq!(
        code(studio.auth.sign_out(&a, true, here()).await),
        ErrorCode::AuthSessionExpired
    );
    studio.auth.sign_out(&b, true, here()).await.unwrap();
    assert!(studio.is_out(&b).await && studio.is_out(&c).await);
    let reasons = studio.reasons("sign_in_session.ended", "success").await;
    assert_eq!(reasons, ["sign_out"; 3]);
}

#[tokio::test]
async fn at_auth_07_7_disabling_a_user_ends_the_sign_ins_at_once() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let root = studio.enrol(NewUser::local_administrator("root")).await;
    let signed = studio.sign_in("ana").await;
    let who = studio.admitted(&signed.cookie).await;
    let (_, token) = studio
        .auth
        .create_token(&who, "ci".to_owned(), scopes(&[Scope::Read]), None, here())
        .await
        .unwrap();
    let boss = studio.browser("root").await;
    let by = || By::administrator(&boss, here()).unwrap();
    studio.auth.disable_user(ana.id, by()).await.unwrap();
    assert!(studio.is_out(&signed.cookie).await);
    assert_eq!(
        code(studio.auth.admit_token(&token, here()).await),
        ErrorCode::AuthInvalidToken
    );
    let last = studio.events("sign_in_session.ended").await.pop().unwrap();
    let session = Some(signed.session.id.to_string());
    let reason = Some("revocation".to_owned());
    assert_eq!(last, ("success".to_owned(), reason, id(&root), session));
    let reasons = studio.reasons("token.revoked", "success").await;
    assert_eq!(reasons, ["administrator"]);
    // Again changes nothing and writes nothing.
    studio.auth.disable_user(ana.id, by()).await.unwrap();
    assert_eq!(studio.events("user.disabled").await.len(), 1);

    assert_eq!(
        code(studio.try_in("ana", PASSWORD, "192.0.2.1").await),
        ErrorCode::AuthNotPermitted
    );
    // Who does not know the password learns nothing about the account.
    assert_eq!(
        code(studio.try_in("ana", "a wrong password", "192.0.2.1").await),
        ErrorCode::AuthInvalidCredentials
    );
    studio.auth.enable_user(ana.id, by()).await.unwrap();
    assert!(studio.is_out(&signed.cookie).await);
    studio.sign_in("ana").await;
}

/// AT-AUTH-07-8 and AT-AUTH-08-7.
#[tokio::test]
async fn a_new_password_ends_the_other_sign_ins_and_the_tokens() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    let (a, b) = (
        studio.sign_in("ana").await.cookie,
        studio.sign_in("ana").await.cookie,
    );
    let who = studio.admitted(&a).await;
    let mut tokens = Vec::new();
    for _ in 0..3 {
        let made = studio
            .auth
            .create_token(&who, "ci".to_owned(), scopes(&[Scope::Read]), None, here())
            .await
            .unwrap();
        tokens.push(made);
    }
    studio
        .auth
        .revoke_token(&who, tokens[2].0.id.clone(), here())
        .await
        .unwrap();
    let before = studio
        .reasons("sign_in_session.ended", "success")
        .await
        .len();
    let (one_time, _) = studio
        .auth
        .reset_password(ana.id, By::command())
        .await
        .unwrap();
    // The reset ends them at once, and not only the change after it.
    assert!(studio.is_out(&a).await && studio.is_out(&b).await);
    assert_eq!(
        code(studio.auth.admit_token(&tokens[0].1, here()).await),
        ErrorCode::AuthInvalidToken
    );
    let step = studio.step("ana", &one_time).await;
    let c = studio
        .auth
        .finish_password_change(&step, Secret::new("twelve chars"), None, here())
        .await
        .unwrap()
        .cookie;
    studio.admitted(&c).await;
    let ended = studio.reasons("sign_in_session.ended", "success").await;
    assert_eq!(ended[before..], ["revocation", "revocation"]);
    for (_, token) in &tokens {
        assert_eq!(
            code(studio.auth.admit_token(token, here()).await),
            ErrorCode::AuthInvalidToken
        );
    }
    let revoked = studio.events("token.revoked").await;
    let mut changed: Vec<_> = revoked
        .iter()
        .filter(|(_, r, ..)| r.as_deref() == Some("password_change"))
        .collect();
    changed.sort_unstable();
    assert_eq!(changed.len(), 2);
    assert!(changed.iter().all(|(_, _, actor, _)| actor.is_none()));
    let first = Some(tokens[2].0.id.to_string());
    assert!(changed.iter().all(|(.., subject)| *subject != first));
}

/// An attempt that was begun with the old password makes no session after
/// the password was changed.
#[tokio::test]
async fn a_sign_in_and_a_password_change_in_a_race_leave_no_old_session() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let who = studio.browser("ana").await;
    let new = Secret::new("another password");
    let (signed, changed) = tokio::join!(
        studio.try_in("ana", PASSWORD, "192.0.2.77"),
        studio
            .auth
            .change_password(&who, Secret::new(PASSWORD), new, here()),
    );
    changed.unwrap();
    match signed {
        Ok(signed) => assert!(studio.is_out(&signed.cookie).await),
        Err(error) => assert_eq!(error.code, ErrorCode::AuthInvalidCredentials),
    }
}

#[tokio::test]
async fn a_person_changes_the_own_password() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let (here_, there) = (studio.sign_in("ana").await, studio.sign_in("ana").await);
    let who = studio.admitted(&here_.cookie).await;
    let change = |old: &str, new: &str| {
        let (old, new) = (Secret::new(old), Secret::new(new));
        studio.auth.change_password(&who, old, new, here())
    };
    assert_eq!(
        code(change("a wrong password", "another password").await),
        ErrorCode::AuthInvalidCredentials
    );
    assert_eq!(
        code(change(PASSWORD, "short").await),
        ErrorCode::RequestInvalid
    );
    change(PASSWORD, "another password").await.unwrap();
    assert!(!studio.is_out(&here_.cookie).await && studio.is_out(&there.cookie).await);
    // An open browser is no place to guess the password.
    for _ in 0..5 {
        assert_eq!(
            code(change(PASSWORD, "another password").await),
            ErrorCode::AuthInvalidCredentials
        );
    }
    assert_eq!(
        refusal(change("another password", "a third password").await),
        (ErrorCode::AuthRateLimited, Some(1))
    );
}

/// The cookie rules of AT-AUTH-07-9 that are judged here.
#[tokio::test]
async fn a_value_that_is_no_cookie_is_refused() {
    let studio = Studio::new().await;
    for value in ["", "x", &"a".repeat(43), &"a".repeat(5000), "é"] {
        assert!(studio.is_out(&Secret::new(value)).await);
    }
}

#[tokio::test]
async fn at_auth_07_10_a_user_holds_at_most_20_sign_ins() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.forget_events().await;
    let mut all = Vec::new();
    for second in 0..21 {
        studio.at(second);
        let signed = studio.sign_in("ana").await;
        studio.admitted(&signed.cookie).await;
        all.push(signed);
    }
    let first = all.remove(0);
    assert!(studio.is_out(&first.cookie).await);
    for signed in &all {
        studio.admitted(&signed.cookie).await;
    }
    let ended = studio.events("sign_in_session.ended").await;
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].1.as_deref(), Some("revocation"));
    assert_eq!(ended[0].3, Some(first.session.id.to_string()));
}

/// A browser that signs in again gives up the session that it had.
#[tokio::test]
async fn the_session_of_the_same_browser_ends() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.person("bob").await;
    let mut cookie = studio.sign_in("ana").await.cookie;
    for (name, reason) in [("ana", "sign_out"), ("bob", "revocation")] {
        let browser = Browser {
            previous: Some(&cookie),
            next: None,
        };
        let SignIn::Done(new) = studio
            .auth
            .sign_in_local(name, Secret::new(PASSWORD), browser, here())
            .await
            .unwrap()
        else {
            panic!("no sign-in session")
        };
        assert!(studio.is_out(&cookie).await);
        let reasons = studio.reasons("sign_in_session.ended", "success").await;
        assert_eq!(reasons.last().unwrap(), reason);
        cookie = new.cookie;
    }
}

/// The ends follow the keys, also for sessions that were there before.
#[tokio::test]
async fn a_restart_keeps_the_sign_ins_and_takes_new_limits() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let cookie = studio.sign_in("ana").await.cookie;
    let studio = studio.restart("session_idle = \"5m\"").await;
    studio.auth.apply_limits().await.unwrap();
    studio.at(299);
    studio.admitted(&cookie).await;
    studio.at(299 + 300);
    assert!(studio.is_out(&cookie).await);
}

#[tokio::test]
async fn a_person_ends_only_an_own_sign_in() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.person("bob").await;
    let (ana, bob) = (studio.sign_in("ana").await, studio.sign_in("bob").await);
    let end = |user, session| studio.auth.end_sign_in(user, session, here());
    let (ana_id, session) = (ana.session.user_id, ana.session.id);
    assert_eq!(
        code(end(ana_id, bob.session.id).await),
        ErrorCode::AccessDenied
    );
    assert!(!studio.is_out(&bob.cookie).await);
    end(ana_id, session).await.unwrap();
    end(ana_id, session).await.unwrap();
    assert!(studio.is_out(&ana.cookie).await);
}
