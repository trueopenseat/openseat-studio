//! AT-AUTH-10.

use super::*;
use openseat_studio_store::model::ThrottleKind;

const A: &str = "198.51.100.7";
const LIMITED: ErrorCode = ErrorCode::AuthRateLimited;
const WRONG: ErrorCode = ErrorCode::AuthInvalidCredentials;

impl Studio {
    async fn wrong(&self, name: &str, from: &str) -> (ErrorCode, Option<u64>) {
        refusal(self.try_in(name, "a wrong password", from).await)
    }

    /// Failures of `ana` and [`A`] that were made just now.
    async fn failed(&self, count: usize) {
        for _ in 0..count {
            for counter in self
                .auth
                .password_counters(SignInMethod::Local, "ana", origin(A))
            {
                let now = self.clock.now();
                self.auth.store.add_failure(counter, now).await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn at_auth_10_1_the_sixth_attempt_waits_one_second() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.failed(4).await;
    let hashes = studio.auth.hashes();
    assert_eq!(studio.wrong("ana", A).await, (WRONG, None));
    assert_eq!(studio.wrong("ana", A).await, (LIMITED, Some(1)));
    assert_eq!(studio.auth.hashes(), hashes + 1);
    studio.at(1);
    assert_eq!(studio.wrong("ana", A).await, (WRONG, None));
    assert_eq!(studio.wrong("ana", A).await, (LIMITED, Some(2)));
    assert_eq!(studio.failures("pair", &format!("ana {A}")).await, 6);
}

#[tokio::test]
async fn at_auth_10_2_the_right_password_during_a_delay_is_refused() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.failed(5).await;
    let hashes = studio.auth.hashes();
    let refused = studio.try_in("ana", PASSWORD, A).await;
    assert_eq!(refusal(refused), (LIMITED, Some(1)));
    assert_eq!(studio.auth.hashes(), hashes);
    studio.at(1);
    studio.try_in("ana", PASSWORD, A).await.unwrap();
    assert_eq!(studio.failures("pair", &format!("ana {A}")).await, 0);
    assert_eq!(studio.failures("address", A).await, 5);
}

#[tokio::test]
async fn at_auth_10_3_twenty_failures_delay_every_name_of_an_address() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    for n in 1..=20 {
        studio.at(n / 2);
        assert_eq!(studio.wrong(&format!("u{n:02}"), A).await, (WRONG, None));
    }
    let refused = studio.try_in("ana", PASSWORD, A).await;
    assert_eq!(refusal(refused), (LIMITED, Some(1)));
    studio.at(11);
    studio.try_in("ana", PASSWORD, A).await.unwrap();
    studio
        .try_in("ana", PASSWORD, "198.51.100.99")
        .await
        .unwrap();

    // Only 19 failures lie within ten minutes.
    let studio = Studio::new().await;
    for n in 1..=20 {
        studio.at(if n == 1 { 0 } else { 100 });
        if n == 20 {
            studio.at(601);
        }
        assert_eq!(studio.wrong(&format!("u{n:02}"), A).await, (WRONG, None));
    }
    assert_eq!(studio.wrong("u21", A).await, (WRONG, None));
}

/// The second process of the case is a second [`Auth`] over the store: the
/// store of one host has one server.
#[tokio::test]
async fn at_auth_10_4_a_restart_keeps_the_delays() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.failed(12).await;
    let studio = studio.restart("").await;
    let second = Auth::new(
        Arc::new(config("")),
        Arc::new(studio.store.clone()),
        studio.clock.clone(),
    );
    studio.at(10);
    for auth in [&studio.auth, &second] {
        let refused = auth
            .sign_in_local("ana", Secret::new(PASSWORD), Browser::default(), origin(A))
            .await;
        assert_eq!(refusal(refused), (LIMITED, Some(118)));
    }
    let live = "SELECT COUNT(*) FROM sign_in_sessions WHERE ended_at IS NULL";
    assert_eq!(studio.count(live).await, 0);
}

/// AT-AUTH-10-5: the part that is counted. Which address stands behind a
/// proxy is decided where the connection is taken.
#[tokio::test]
async fn at_auth_10_5_a_subscriber_of_ipv6_is_one_address() {
    let studio = Studio::new().await;
    for n in 0..20 {
        let peer = ["2001:db8:1:2::1", "2001:db8:1:2:ffff::9"][n % 2];
        assert_eq!(studio.wrong(&format!("u{n}"), peer).await, (WRONG, None));
    }
    assert_eq!(
        studio.wrong("v1", "2001:db8:1:2:3::4").await,
        (LIMITED, Some(1))
    );
    assert_eq!(studio.wrong("v2", "2001:db8:1:3::1").await, (WRONG, None));
}

#[tokio::test]
async fn at_auth_10_6_no_number_of_failures_locks_an_account() {
    let studio = Studio::new().await;
    let ana = studio.person("ana").await;
    for n in 1..=40 {
        for _ in 0..5 {
            let from = format!("203.0.113.{n}");
            assert_eq!(studio.wrong("ana", &from).await, (WRONG, None));
        }
    }
    studio
        .try_in("ana", PASSWORD, "203.0.113.41")
        .await
        .unwrap();
    let denied = studio.events("sign_in_session.created").await;
    let expected = Some(WRONG.as_str().to_owned());
    let counted = denied
        .iter()
        .filter(|(o, r, a, _)| o == "denied" && *r == expected && *a == id(&ana));
    assert_eq!(counted.count(), 200);
    assert_eq!(studio.wrong("ana", "203.0.113.1").await, (LIMITED, Some(1)));
}

/// AT-AUTH-10-7, the device requests. The other flows are of stage 2.
#[tokio::test]
async fn at_auth_10_7_the_device_requests_of_an_address_are_bounded() {
    let studio = Studio::with("device_max_pending = 12").await;
    let start = |from: &str| {
        let label = "cli".to_owned();
        studio
            .auth
            .start_device(scopes(&[Scope::Read]), label, origin(from))
    };
    for _ in 0..10 {
        start(A).await.unwrap();
    }
    studio.at(100);
    assert_eq!(refusal(start(A).await), (LIMITED, Some(500)));
    start("198.51.100.8").await.unwrap();
    start("198.51.100.8").await.unwrap();
    // The cap for all of them.
    assert_eq!(refusal(start("198.51.100.9").await), (LIMITED, Some(500)));
    studio.at(600);
    start(A).await.unwrap();
}

#[tokio::test]
async fn at_auth_10_8_failed_tokens_count_by_address() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    let who = studio.browser("ana").await;
    let token = |life: Option<Duration>| {
        let read = scopes(&[Scope::Read]);
        studio
            .auth
            .create_token(&who, "ci".to_owned(), read, life, here())
    };
    let (_, live) = token(None).await.unwrap();
    let (revoked_row, revoked) = token(None).await.unwrap();
    let (_, expired) = token(Some(Duration::from_secs(60))).await.unwrap();
    studio
        .auth
        .revoke_token(&who, revoked_row.id, here())
        .await
        .unwrap();
    studio.at(100);
    let unknown = || async {
        openseat_studio_types::secret::ApiToken::random()
            .unwrap()
            .expose()
    };
    let admit = |token: Secret, from: &'static str| {
        let auth = studio.auth.clone();
        async move { auth.admit_token(&token, origin(from)).await }
    };

    for n in 0..20 {
        assert_eq!(studio.wrong(&format!("u{n}"), A).await, (WRONG, None));
    }
    assert_eq!(studio.wrong("ana", A).await, (LIMITED, Some(1)));
    admit(live, A).await.unwrap();
    assert_eq!(
        refusal(admit(unknown().await, A).await),
        (ErrorCode::AuthInvalidToken, None)
    );

    for _ in 0..20 {
        assert!(admit(unknown().await, "192.0.2.3").await.is_err());
        assert!(admit(revoked.clone(), "192.0.2.4").await.is_err());
        assert!(admit(expired.clone(), "192.0.2.4").await.is_err());
    }
    assert_eq!(studio.wrong("ana", "192.0.2.3").await, (LIMITED, Some(1)));
    assert_eq!(studio.wrong("ana", "192.0.2.4").await, (WRONG, None));
}

/// Attempts that arrive together are counted before they are judged, so
/// that a volley gets no more tries than a queue.
#[tokio::test]
async fn a_volley_gets_no_more_tries_than_a_queue() {
    let studio = Arc::new(Studio::new().await);
    studio.person("ana").await;
    let hashes = studio.auth.hashes();
    let mut volley = tokio::task::JoinSet::new();
    for _ in 0..30 {
        let studio = Arc::clone(&studio);
        volley.spawn(async move { studio.wrong("ana", A).await.0 });
    }
    let codes = volley.join_all().await;
    assert_eq!(codes.iter().filter(|c| **c == WRONG).count(), 5);
    assert_eq!(studio.auth.hashes(), hashes + 5);
}

/// A flood of refusals writes ten events in a minute and one summary.
#[tokio::test]
async fn refusals_are_summed_up() {
    let studio = Studio::new().await;
    studio.person("ana").await;
    studio.failed(12).await;
    studio.forget_events().await;
    for _ in 0..25 {
        assert_eq!(studio.wrong("ana", A).await.0, LIMITED);
    }
    assert_eq!(studio.events("sign_in_session.created").await.len(), 10);
    studio.auth.write_summaries().await.unwrap();
    assert_eq!(studio.events("sign_in_session.created").await.len(), 10);
    studio.at(60);
    studio.auth.write_summaries().await.unwrap();
    let sum =
        "SELECT json_extract(detail, '$.suppressed') FROM audit_events ORDER BY seq DESC LIMIT 1";
    assert_eq!(studio.count(sum).await, 15);
}

#[tokio::test]
async fn a_long_name_is_kept_as_a_hash() {
    let studio = Studio::new().await;
    let name = "x".repeat(500);
    assert_eq!(studio.wrong(&name, A).await, (WRONG, None));
    assert!(!studio.holds(&name));
    let counter = &studio
        .auth
        .password_counters(SignInMethod::Local, &name, origin(A))[0];
    assert_eq!(counter.kind, ThrottleKind::Pair);
    assert_eq!(studio.failures("pair", &counter.subject).await, 1);
}
