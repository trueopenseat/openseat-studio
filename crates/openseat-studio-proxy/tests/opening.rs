//! The way of a browser without a content cookie: `begin`, the open page and
//! the exchange (ORIG-04, OPEN-01, OPEN-03).

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use openseat_studio_proxy::{Ticket, open};
use sha2::{Digest, Sha256};
use std::time::Duration;

const BEGIN: &str = "/.openseat-studio/begin";
const EXCHANGE: &str = "/.openseat-studio/exchange";
const STATE: &str = "__Host-openseat_studio_state";
const CONTENT: &str = "__Host-openseat_studio_content";

struct Begun {
    state: String,
    challenge: String,
    path: String,
}

/// Follows a page to the open page.
async fn begin(studio: &Studio, session: &Running, path: &str, cookie: &str) -> Begun {
    let reply = get(&session.host(), path)
        .browser()
        .cookie(cookie)
        .send(studio)
        .await;
    assert_eq!(reply.status, 303, "{reply:?}");
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    let location = reply.header("location").unwrap();
    let query = location
        .strip_prefix("https://studio.example.com/open?")
        .unwrap();
    let asked = open::Request::parse(Some(query)).unwrap();
    assert_eq!(asked.label, session.label());
    let state = reply.cookie(STATE).unwrap();
    let set = reply.header("set-cookie").unwrap();
    for part in [
        "Secure",
        "HttpOnly",
        "Path=/",
        "SameSite=Lax",
        "Max-Age=600",
    ] {
        assert!(set.contains(part), "{set}");
    }
    assert!(!set.contains("Domain"));
    let challenge = asked.challenge.unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(&state).unwrap();
    assert_eq!(bytes.len(), 32);
    assert_eq!(challenge, URL_SAFE_NO_PAD.encode(Sha256::digest(&bytes)));
    Begun {
        state: format!("{STATE}={state}"),
        challenge,
        path: asked.path,
    }
}

/// The exchange address for this opening, as path and query.
async fn go(studio: &Studio, person: &Person, session: &Running, begun: &Begun) -> String {
    let ticket = studio
        .ticket(person, session, &begun.path, &begun.challenge)
        .await
        .unwrap();
    let Ticket::Go(address) = ticket else {
        panic!("{ticket:?}")
    };
    let path = address.strip_prefix(&session.origin()).unwrap();
    assert!(path.starts_with(EXCHANGE), "{path}");
    path.to_owned()
}

async fn follow(studio: &Studio, session: &Running, address: &str, cookie: &str) -> Reply {
    let call = get(&session.host(), address)
        .browser()
        .header("Sec-Fetch-Site", "same-site");
    let call = match cookie {
        "" => call,
        cookie => call.cookie(cookie),
    };
    call.send(studio).await
}

/// AT-PRXY-03-5.
#[tokio::test]
async fn a_browser_gets_its_cookie_and_ends_where_it_wanted() {
    let studio = studio().await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let begun = begin(&studio, &session, "/lab/tree/a%20b?x=1&y=%26", "a=1").await;
    assert_eq!(begun.path, "/lab/tree/a%20b?x=1&y=%26");
    let address = go(&studio, &person, &session, &begun).await;
    studio.clock.advance(Duration::from_secs(599));
    let reply = follow(&studio, &session, &address, &begun.state).await;
    assert_eq!(reply.status, 303, "{reply:?}");
    assert_eq!(reply.header("location"), Some(&*begun.path));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    let set = reply.header("set-cookie").unwrap();
    // The sign-in session ends before the seven days of a session.
    for part in [
        "Secure",
        "HttpOnly",
        "Path=/",
        "SameSite=Lax",
        "Max-Age=42601",
    ] {
        assert!(set.contains(part), "{set}");
    }
    assert!(!set.contains("Domain"));
    let cookie = format!("{CONTENT}={}", reply.cookie(CONTENT).unwrap());
    let page = follow(&studio, &session, &begun.path, &cookie).await;
    assert_eq!((page.status, &page.body[..]), (200, &b"hello"[..]));

    let events = studio.audit().await;
    assert_eq!(events.len(), 1);
    let event = serde_json::to_value(&events[0]).unwrap();
    assert_eq!(
        (&event["kind"], &event["outcome"]),
        (&"session.opened".into(), &"success".into())
    );

    // AT-PRXY-06-4: it worked once.
    let again = follow(&studio, &session, &address, &begun.state).await;
    again.assert(400, "proxy.handoff_invalid");
}

/// AT-PRXY-03-5: the reserved path is the Studio's.
#[tokio::test]
async fn nothing_under_the_reserved_path_reaches_the_product() {
    let (studio, _, session, cookie) = opened().await;
    let base = BEGIN.rsplit_once('/').unwrap().0;
    for path in [
        base.to_owned(),
        format!("{base}/"),
        format!("{base}/other"),
        format!("{base}/begin/x"),
    ] {
        let reply = follow(&studio, &session, &path, &cookie).await;
        reply.assert(400, "request.invalid");
    }
    for bad in [
        "https://evil.test/",
        "//evil.test/",
        "/\\evil.test",
        BEGIN,
        "relative",
        "",
    ] {
        let encoded = bad
            .replace('/', "%2F")
            .replace(':', "%3A")
            .replace('\\', "%5C");
        let path = format!("{}?path={encoded}", BEGIN);
        let reply = follow(&studio, &session, &path, "a=1").await;
        reply.assert(400, "request.invalid");
        assert!(open::check_target(bad).is_err(), "{bad}");
    }
    let post = call("POST", &session.host(), EXCHANGE)
        .cookie(&cookie)
        .header("Origin", &session.origin())
        .send(&studio)
        .await;
    post.assert(400, "request.invalid");
    assert_eq!(studio.product.count(), 0);
}

/// AT-PRXY-03-6, AT-PRXY-03-10.
#[tokio::test]
async fn every_failure_of_an_exchange_looks_the_same() {
    let studio = studio().await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let second = studio.session(&person).await;
    let begun = begin(&studio, &session, "/", "a=1").await;
    let mut replies = Vec::new();

    // Not a value at all, and one that nobody made.
    let unknown = format!("{}?state={}", EXCHANGE, "A".repeat(43));
    for address in [EXCHANGE, &format!("{}?state=x", EXCHANGE), &unknown] {
        replies.push(follow(&studio, &session, address, &begun.state).await);
    }
    // Without the state cookie, with a malformed one: and it is used up.
    for state in ["", &format!("{STATE}=short")] {
        let address = go(&studio, &person, &session, &begun).await;
        replies.push(follow(&studio, &session, &address, state).await);
        replies.push(follow(&studio, &session, &address, &begun.state).await);
    }
    // On the host of another session.
    let address = go(&studio, &person, &session, &begun).await;
    replies.push(follow(&studio, &second, &address, &begun.state).await);
    // Of an earlier generation, of a session that has stopped.
    for change in ["generation = 2", "state = 'stopped'"] {
        let address = go(&studio, &person, &second, &begun).await;
        studio
            .seed(format!(
                "UPDATE sessions SET {change} WHERE id = '{}'",
                second.id
            ))
            .await;
        replies.push(follow(&studio, &second, &address, &begun.state).await);
    }
    // Too late.
    let address = go(&studio, &person, &session, &begun).await;
    studio.clock.advance(Duration::from_secs(601));
    replies.push(follow(&studio, &session, &address, &begun.state).await);
    // The person has signed out in between.
    let address = go(&studio, &person, &session, &begun).await;
    studio
        .seed(format!(
            "UPDATE sign_in_sessions SET ended_at = 1, end_reason = 'sign_out' WHERE id = '{}'",
            person.sign_in
        ))
        .await;
    replies.push(follow(&studio, &session, &address, &begun.state).await);

    let mut shapes = Vec::new();
    for reply in replies {
        reply.assert(400, "proxy.handoff_invalid");
        let mut headers = reply.headers;
        headers.retain(|(name, _)| name != "date");
        shapes.push(headers);
    }
    assert!(shapes.windows(2).all(|two| two[0] == two[1]));
    assert!(studio.audit().await.is_empty());
}

/// AT-PRXY-03-10: the address of one browser in another one.
#[tokio::test]
async fn an_exchange_address_works_in_no_other_browser() {
    let studio = studio().await;
    let bob = studio.person(false).await;
    let session = studio.session(&bob).await;
    let his = begin(&studio, &session, "/work", "a=1").await;
    let hers = begin(&studio, &session, "/", "a=1").await;
    let address = go(&studio, &bob, &session, &his).await;
    let reply = follow(&studio, &session, &address, &hers.state).await;
    assert_eq!(reply.status, 303);
    assert_eq!(reply.headers("set-cookie").len(), 0);
    let to = reply.header("location").unwrap();
    assert!(to.starts_with(BEGIN), "{to}");
    // `begin` keeps her browser's name and leads to the open page, which asks
    // who she is.
    let again = begin(&studio, &session, to, &hers.state).await;
    assert_eq!(
        (again.path, again.challenge),
        ("/work".into(), hers.challenge)
    );
    let reply = follow(&studio, &session, &address, &his.state).await;
    reply.assert(400, "proxy.handoff_invalid");
}

/// AT-PRXY-03-11: five tabs, whose answers all name the browser anew.
#[tokio::test]
async fn tabs_that_open_together_all_arrive() {
    let studio = studio().await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let mut tabs = Vec::new();
    for n in 0..5 {
        tabs.push(begin(&studio, &session, &format!("/tab/{n}"), "a=1").await);
    }
    // The browser keeps the last one.
    let state = tabs[4].state.clone();
    for (n, mut tab) in tabs.into_iter().enumerate() {
        let mut turns = 0;
        let end = loop {
            turns += 1;
            assert!(turns <= 2, "tab {n} goes in a circle");
            let address = go(&studio, &person, &session, &tab).await;
            let reply = follow(&studio, &session, &address, &state).await;
            assert_eq!(reply.status, 303, "tab {n}");
            let to = reply.header("location").unwrap().to_owned();
            if !to.starts_with(BEGIN) {
                break to;
            }
            tab = begin(&studio, &session, &to, &state).await;
        };
        assert_eq!(end, format!("/tab/{n}"));
    }
}

/// AT-PRXY-03-11, the other half: a browser that keeps no content cookie.
#[tokio::test]
async fn an_opening_that_never_completes_is_told() {
    let studio = studio().await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let mut state = "a=1".to_owned();
    for _ in 0..3 {
        let begun = begin(&studio, &session, "/", &state).await;
        state = begun.state.clone();
        let address = go(&studio, &person, &session, &begun).await;
        assert_eq!(
            follow(&studio, &session, &address, &state).await.status,
            303
        );
    }
    let begun = begin(&studio, &session, "/", &state).await;
    let ask = |begun: &Begun| {
        let (path, challenge) = (begun.path.clone(), begun.challenge.clone());
        let (studio, person, session) = (&studio, &person, &session);
        async move {
            studio
                .ticket(person, session, &path, &challenge)
                .await
                .unwrap()
        }
    };
    assert_eq!(ask(&begun).await, Ticket::NotCompleting);
    // The person tries again, with a new name of the browser.
    let retry = studio.proxy.begin_address(&session.label(), "/", true);
    let path = retry.strip_prefix(&session.origin()).unwrap();
    let begun = begin(&studio, &session, path, &state).await;
    assert!(matches!(ask(&begun).await, Ticket::Go(_)));
}

/// AT-PRXY-06-3: whether a session exists does not show at `begin`.
#[tokio::test]
async fn a_page_of_an_unknown_session_leads_to_the_open_page_too() {
    let (studio, person, session, cookie) = opened().await;
    studio.set_state(&session, "stopped").await;
    let bob = studio.person(false).await;
    let foreign = studio.session(&bob).await;
    begin(&studio, &session, "/", &cookie).await;
    begin(&studio, &foreign, "/", &cookie).await;
    let nobody = Running {
        id: session.id,
        handle: openseat_studio_types::Handle::parse("aaaaaaaaaaaaaaaa").unwrap(),
    };
    begin(&studio, &nobody, "/", &cookie).await;
    assert!(studio.audit().await.is_empty());
    let begun = begin(&studio, &session, "/", "a=1").await;
    let error = studio
        .ticket(&person, &session, "/", &begun.challenge)
        .await
        .unwrap_err();
    assert_eq!(error.code.as_str(), "proxy.session_not_running");
}

/// OPEN-05: a level that the facts do not support opens nothing.
#[tokio::test]
async fn an_unsupported_level_makes_no_handoff() {
    let studio = studio_at(
        443,
        "tls_cert = \"/nonexistent/cert.pem\"\ntls_key_file = \"/nonexistent/key.pem\"\n",
    )
    .await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let begun = begin(&studio, &session, "/", "a=1").await;
    let refused = studio
        .ticket(&person, &session, "/", &begun.challenge)
        .await;
    assert_eq!(refused.unwrap_err().code.as_str(), "proxy.ladder_refused");
}

/// REQP-02: a page of another session can only lead a person to the reserved
/// path. An image or a frame of it would write the state cookie of this host,
/// or use up the one-time value.
#[tokio::test]
async fn a_page_of_another_session_cannot_load_the_reserved_path() {
    let studio = studio().await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let begun = begin(&studio, &session, "/", "a=1").await;
    let address = go(&studio, &person, &session, &begun).await;
    let first = format!("{BEGIN}?path=%2F");
    for site in ["same-site", "cross-site"] {
        for (mode, dest) in [
            ("no-cors", "image"),
            ("navigate", "iframe"),
            ("cors", "empty"),
        ] {
            for path in [&first, &address] {
                let reply = get(&session.host(), path)
                    .header("Accept", "text/html")
                    .header("Sec-Fetch-Site", site)
                    .header("Sec-Fetch-Mode", mode)
                    .header("Sec-Fetch-Dest", dest)
                    .cookie(&begun.state)
                    .send(&studio)
                    .await;
                reply.assert(403, "proxy.origin_mismatch");
            }
        }
    }
    // The value still works.
    let reply = follow(&studio, &session, &address, &begun.state).await;
    assert!(reply.cookie(CONTENT).is_some(), "{reply:?}");
}

/// ORIG-04: a handoff is for one host. The port hosts of a session have its
/// handle too, so the handle alone does not tell them apart.
#[tokio::test]
async fn a_handoff_of_the_session_host_is_none_of_its_port_hosts() {
    let studio = studio().await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let begun = begin(&studio, &session, "/", "a=1").await;
    let address = go(&studio, &person, &session, &begun).await;
    let port = session.host().replacen('.', "-p8080.", 1);
    let reply = get(&port, &address)
        .browser()
        .cookie(&begun.state)
        .send(&studio)
        .await;
    reply.assert(400, "proxy.handoff_invalid");
    assert!(studio.audit().await.is_empty());
}
