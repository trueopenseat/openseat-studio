//! Requests to a session host over real sockets: who is admitted, what the
//! product gets, and what comes back.

mod common;

use common::*;
use openseat_studio_proxy::framing::FramingWatch;
use openseat_studio_proxy::{Answer, Changed, Peer};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::secret::ApiToken;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// AT-PRXY-02-1, AT-PRXY-02-8.
#[tokio::test]
async fn an_admitted_request_goes_over_one_stream_of_the_agent() {
    let (studio, _, session, cookie) = opened().await;
    let reply = call("POST", &session.host(), "/a//b%2F?q=1&q=%zz")
        .cookie(&cookie)
        .header("Origin", &session.origin())
        .body(b"marked")
        .send(&studio)
        .await;
    assert_eq!((reply.status, &reply.body[..]), (200, &b"marked"[..]));
    assert_eq!(reply.header("cache-control"), Some("private"));
    let seen = studio.product.last();
    assert_eq!(seen.request_line(), "POST /a//b%2F?q=1&q=%zz HTTP/1.1");
    assert_eq!(seen.header("host"), Some(session.host()));
    assert_eq!(seen.header("origin"), Some(session.origin()));
    let opened = studio.product.opened.lock().unwrap().clone();
    let [(id, open)] = &opened[..] else {
        panic!("{opened:?}")
    };
    assert_eq!(*id, session.id);
    assert_eq!(
        socket_of(open),
        format!("/run/openseat-studio/s/{}-g1/product.sock", session.handle)
    );
    let request_id = seen.header("x-openseat-studio-request-id").unwrap();
    assert_eq!(request_id, open.request_id.to_string());
    assert_eq!(
        reply.header("x-openseat-studio-request-id"),
        Some(&*request_id)
    );
}

/// AT-PRXY-01-1: a Studio that browsers reach on another port.
#[tokio::test]
async fn the_public_port_is_a_part_of_the_origin() {
    let studio = studio_at(8443, "").await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let cookie = studio.cookie(&person, &session).await;
    let host = format!("{}:8443", session.host());
    let post = |origin: String| {
        call("POST", &host, "/")
            .cookie(&cookie)
            .header("Origin", &origin)
            .body(b"")
    };
    let own = format!("https://{host}");
    assert_eq!(post(own).send(&studio).await.status, 200);
    assert_eq!(studio.product.last().header("host"), Some(host.clone()));
    let reply = post(session.origin()).send(&studio).await;
    reply.assert(403, "proxy.origin_mismatch");
    let reply = get(&host, "/x").browser().send(&studio).await;
    let start = "https://studio.example.com:8443/open?";
    assert!(reply.header("location").unwrap().starts_with(start));
}

/// AT-PRXY-01-4, AT-PRXY-01-6.
#[tokio::test]
async fn a_name_that_is_not_canonical_is_refused_before_the_store() {
    let (studio, _, session, cookie) = opened().await;
    let handle = session.handle.to_string();
    for host in [
        format!("a.{handle}.{DOMAIN}"),
        format!("{handle}.{DOMAIN}."),
        format!("{}.{DOMAIN}", handle.to_uppercase()),
        format!("{handle}.{}", DOMAIN.to_uppercase()),
        format!("{}_.{DOMAIN}", &handle[1..]),
        format!("%61{}.{DOMAIN}", &handle[1..]),
        format!("user@{handle}.{DOMAIN}"),
        format!("{}1.{DOMAIN}", &handle[1..]),
        format!("{handle}-x.{DOMAIN}"),
        format!("{handle}-p080.{DOMAIN}"),
        format!("{handle}.{DOMAIN}:8443"),
    ] {
        let reply = get(&host, "/")
            .browser()
            .cookie(&cookie)
            .send(&studio)
            .await;
        assert_eq!(reply.status, 400, "{host}");
        assert_eq!(reply.header("location"), None, "{host}");
    }
    let absolute = format!("https://{}/", session.host());
    let reply = get(STUDIO, &absolute).cookie(&cookie).send(&studio).await;
    reply.assert(400, "request.invalid");
    assert!(studio.product.opened.lock().unwrap().is_empty());
}

/// AT-PRXY-01-6: the host alone names the session.
#[tokio::test]
async fn nothing_but_the_host_names_the_session() {
    let (studio, person, session, cookie) = opened().await;
    let second = studio.session(&person).await;
    let reply = get(&session.host(), &format!("/?session={}", second.handle))
        .cookie(&format!("{cookie}; session={}", second.handle))
        .header("X-Forwarded-Host", &second.host())
        .send(&studio)
        .await;
    assert_eq!(reply.status, 200);
    assert_eq!(studio.product.opened.lock().unwrap()[0].0, session.id);
    let seen = studio.product.last();
    assert_eq!(seen.header("x-forwarded-host"), None);
    assert!(studio.proxy.serves(&session.host()));
    assert!(studio.proxy.serves(&format!("bad_name.{DOMAIN}")));
    assert!(!studio.proxy.serves(STUDIO));
    assert!(!studio.proxy.serves(DOMAIN));
}

/// AT-PRXY-03-2.
#[tokio::test]
async fn nothing_of_the_studio_reaches_the_product() {
    let (studio, _, session, cookie) = opened().await;
    let token = ApiToken::random().unwrap().expose();
    let token = format!("Bearer {}", token.expose());
    let reply = get(&session.host(), "/")
        .cookie(&format!("__Host-openseat_studio_session=s; {cookie}"))
        .cookie("mine=1")
        .header("X-OpenSeat-Studio-User", "root")
        .header("X_OpenSeat_Studio_Groups", "admin")
        .header("Forwarded", "for=192.0.2.1")
        .header("X-Forwarded-For", "192.0.2.1")
        .header("X-Real-IP", "192.0.2.1")
        .header("X-OpenSeat-Studio-Request-Id", "mine")
        .header("Authorization", &token)
        .send(&studio)
        .await;
    assert_eq!(reply.status, 200);
    let head = studio.product.last().head;
    let lower = head.to_ascii_lowercase();
    for gone in [
        "192.0.2.1",
        "root",
        "admin",
        "forwarded",
        "real-ip",
        "__host-",
    ] {
        assert!(!lower.contains(gone), "{gone}: {head}");
    }
    assert_eq!(lower.matches("openseat").count(), 1, "{head}");
    let seen = studio.product.last();
    assert_eq!(seen.header("cookie").as_deref(), Some("mine=1"));
    let id = seen.header("x-openseat-studio-request-id").unwrap();
    assert!(RequestId::parse(&id).is_ok());
}

/// AT-PRXY-03-4, AT-PRXY-02-8.
#[tokio::test]
async fn an_answer_of_the_product_stays_on_its_host() {
    let (studio, _, session, cookie) = opened().await;
    let reply = get(&session.host(), "/cookies")
        .cookie(&cookie)
        .send(&studio)
        .await;
    let cookies = reply.headers("set-cookie");
    assert_eq!(cookies.len(), 2, "{cookies:?}");
    for cookie in cookies {
        assert!(!cookie.to_ascii_lowercase().contains("domain"), "{cookie}");
        assert!(cookie.contains("Secure"), "{cookie}");
    }
    let cache = reply.header("cache-control").unwrap();
    assert!(cache.contains("private") && cache.contains("max-age=60"));
    assert!(!cache.contains("public"));
    assert_ne!(reply.header("x-openseat-studio-request-id"), Some("forged"));
    assert_eq!(reply.header("x-private"), None);
    assert_eq!(reply.header("x-app"), Some("kept"));
}

/// AT-PRXY-02-8, with a product's own headers for shared caches; and
/// AT-PRXY-03-8, where its CORS headers pass.
#[tokio::test]
async fn shared_caches_are_told_to_keep_nothing() {
    let (studio, _, session, cookie) = opened().await;
    studio.product.manner.lock().unwrap().answer = Some(
        b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=31536000, s-maxage=31536000\r\n\
          CDN-Cache-Control: max-age=31536000\r\nETag: \"1\"\r\n\
          Access-Control-Allow-Origin: https://a.example\r\nContent-Length: 2\r\n\r\nok"
            .to_vec(),
    );
    let reply = get(&session.host(), "/asset.js")
        .cookie(&cookie)
        .send(&studio)
        .await;
    let cache = reply.header("cache-control").unwrap();
    assert!(cache.contains("private") && cache.contains("max-age=31536000"));
    assert!(!cache.contains("public") && !cache.contains("s-maxage"));
    assert_eq!(reply.header("cdn-cache-control"), None);
    assert_eq!(reply.header("etag"), Some("\"1\""));
    assert_eq!(
        reply.header("access-control-allow-origin"),
        Some("https://a.example")
    );
    let reply = get(&session.host(), "/asset.js").send(&studio).await;
    reply.assert(403, "access.denied");
}

/// AT-PRXY-03-1, AT-PRXY-03-8, on the level of HTTP.
#[tokio::test]
async fn another_origin_reaches_nothing() {
    let (studio, _, session, cookie) = opened().await;
    let bob = studio.person(false).await;
    let hostile = studio.session(&bob).await.origin();
    let host = session.host();
    let with = |method: &str, headers: &[(&str, &str)]| {
        let mut call = call(method, &host, "/").cookie(&cookie);
        for (name, value) in headers {
            call = call.header(name, value);
        }
        call
    };
    let same_site = ("Sec-Fetch-Site", "same-site");
    for attack in [
        with("POST", &[("Origin", &hostile), same_site]),
        with("POST", &[("Origin", &hostile)]),
        with("POST", &[("Origin", "null")]),
        with("POST", &[]),
        with(
            "DELETE",
            &[("Origin", &session.origin()), ("Origin", &hostile)],
        ),
        with(
            "GET",
            &[
                same_site,
                ("Sec-Fetch-Mode", "no-cors"),
                ("Sec-Fetch-Dest", "image"),
            ],
        ),
        with(
            "GET",
            &[
                same_site,
                ("Sec-Fetch-Mode", "no-cors"),
                ("Sec-Fetch-Dest", "script"),
            ],
        ),
        with(
            "GET",
            &[("Origin", &hostile), same_site, ("Sec-Fetch-Mode", "cors")],
        ),
        with(
            "GET",
            &[
                same_site,
                ("Sec-Fetch-Mode", "navigate"),
                ("Sec-Fetch-Dest", "iframe"),
            ],
        ),
        with(
            "OPTIONS",
            &[
                ("Origin", &hostile),
                ("Access-Control-Request-Method", "PUT"),
            ],
        ),
    ] {
        let text = String::from_utf8_lossy(&attack.bytes()).into_owned();
        let reply = attack.send(&studio).await;
        assert_eq!(
            (reply.status, &*reply.code()),
            (403, "proxy.origin_mismatch"),
            "{text}"
        );
        assert_eq!(reply.header("access-control-allow-origin"), None);
    }
    assert!(studio.product.opened.lock().unwrap().is_empty());
    // A plain link on the hostile page.
    let link = get(&host, "/")
        .browser()
        .cookie(&cookie)
        .header("Sec-Fetch-Site", "same-site")
        .send(&studio)
        .await;
    assert_eq!(link.status, 200);
}

/// AT-PRXY-03-7, AT-PRXY-06-6.
#[tokio::test]
async fn only_the_cookie_of_this_very_session_is_a_right() {
    let (studio, person, session, cookie) = opened().await;
    let second = studio.session(&person).await;
    let other = studio.cookie(&person, &second).await;
    let value = cookie.split_once('=').unwrap().1;
    let sign_in = format!("__Host-openseat_studio_session={value}");
    for wrong in [&other, &sign_in, "a=1", "__Host-openseat_studio_content=x"] {
        let reply = get(&session.host(), "/").cookie(wrong).send(&studio).await;
        reply.assert(403, "access.denied");
    }
    let port = format!("{}-p3000.{DOMAIN}", session.handle);
    let reply = get(&port, "/").cookie(&cookie).send(&studio).await;
    reply.assert(403, "access.denied");
    let html = format!("{}-html.{DOMAIN}", session.handle);
    let reply = get(&html, "/")
        .browser()
        .cookie(&cookie)
        .send(&studio)
        .await;
    reply.assert(403, "access.denied");
    let twice = format!("{cookie}; {other}");
    let reply = get(&session.host(), "/").cookie(&twice).send(&studio).await;
    reply.assert(400, "request.invalid");
    // A resume makes a new generation, and the old cookie no right to it.
    studio
        .seed(format!(
            "UPDATE sessions SET generation = 2 WHERE id = '{}'",
            session.id
        ))
        .await;
    let reply = get(&session.host(), "/")
        .cookie(&cookie)
        .send(&studio)
        .await;
    reply.assert(403, "access.denied");
    assert_eq!(studio.product.count(), 0);
}

/// AT-PRXY-06-1: one connection, one cookie, and rights that change.
#[tokio::test]
async fn every_request_is_judged_by_the_rows_of_now() {
    let user = |sql: &str| format!("UPDATE users SET {sql} WHERE id = ");
    let cases = [
        (user("disabled_at = 1"), 'u', 403, "access.denied"),
        ("UPDATE sign_in_sessions SET ended_at = 1, end_reason = 'sign_out' WHERE user_id = ".into(), 'u', 403, "access.denied"),
        ("UPDATE content_cookies SET revoked_at = 1, revoked_cause = 'sign_out' WHERE user_id = ".into(), 'u', 403, "access.denied"),
        ("UPDATE content_cookies SET revoked_at = 1, revoked_cause = 'resume' WHERE user_id = ".into(), 'u', 403, "access.denied"),
        ("UPDATE sessions SET state = 'stopped' WHERE id = ".into(), 's', 409, "proxy.session_not_running"),
        ("UPDATE content_cookies SET revoked_at = 1, revoked_cause = 'stop' WHERE user_id = ".into(), 'x', 409, "proxy.session_not_running"),
        ("UPDATE sessions SET state = 'deleted' WHERE id = ".into(), 's', 403, "access.denied"),
    ];
    for (sql, what, status, code) in cases {
        let (studio, person, session, cookie) = opened().await;
        let request = get(&session.host(), "/")
            .cookie(&cookie)
            .header("Connection", "keep-alive")
            .bytes();
        let mut stream = TcpStream::connect(studio.addr).await.unwrap();
        stream.write_all(&request).await.unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"hello") {
            answer.push(stream.read_u8().await.unwrap());
        }
        let id = match what {
            's' => session.id.to_string(),
            _ => person.id.to_string(),
        };
        studio.seed(format!("{sql} '{id}'")).await;
        if what == 'x' {
            studio.set_state(&session, "stopped").await;
        }
        stream.write_all(&request).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let reply = parse_reply(&raw);
        assert_eq!((reply.status, &*reply.code()), (status, code), "{sql}");
        let (socket, _) = shake(&studio, upgrade(&session, "/", &cookie)).await;
        assert_eq!(socket.status, status, "{sql}");
        assert_eq!(studio.product.count(), 1);
    }
}

/// AT-PRXY-06-7: the end that the row says, and not the browser.
#[tokio::test]
async fn a_cookie_ends_with_its_sign_in() {
    let (studio, _, session, cookie) = opened().await;
    let ask = || get(&session.host(), "/").cookie(&cookie).send(&studio);
    studio.clock.advance(Duration::from_secs(43_199));
    assert_eq!(ask().await.status, 200);
    studio.clock.advance(Duration::from_secs(1));
    ask().await.assert(403, "access.denied");
}

/// AT-PRXY-06-3.
#[tokio::test]
async fn unknown_foreign_and_deleted_sessions_look_the_same() {
    let (studio, _, session, cookie) = opened().await;
    let bob = studio.person(false).await;
    let foreign = studio.session(&bob).await;
    let deleted = studio.session(&bob).await;
    studio.set_state(&deleted, "deleted").await;
    let adm = studio.person(true).await;
    let adm_cookie = studio.cookie(&adm, &foreign).await;
    let unknown = format!("aaaaaaaaaaaaaaaa.{DOMAIN}");
    let mut answers = Vec::new();
    for (host, cookie) in [
        (foreign.host(), &cookie),
        (deleted.host(), &cookie),
        (unknown.clone(), &cookie),
        (foreign.host(), &adm_cookie),
    ] {
        let reply = get(&host, "/").cookie(cookie).send(&studio).await;
        reply.assert(403, "access.denied");
        let mut headers = reply.headers;
        headers.retain(|(name, _)| name != "date");
        answers.push(headers);
    }
    assert!(
        answers.windows(2).all(|two| two[0] == two[1]),
        "{answers:?}"
    );
    let events = studio.audit().await;
    assert_eq!(events.len(), 1, "{events:?}");
    let event = serde_json::to_value(&events[0]).unwrap();
    assert_eq!(event["kind"], "session.viewed");
    assert_eq!(event["outcome"], "denied");
    let text = event.to_string();
    assert!(text.contains(&adm.id.to_string()) && text.contains(&foreign.id.to_string()));

    for _ in answers.len()..30 {
        let reply = get(&unknown, "/").send(&studio).await;
        reply.assert(403, "access.denied");
    }
    let reply = get(&unknown, "/").send(&studio).await;
    reply.assert(429, "proxy.rate_limited");
    let own = get(&session.host(), "/")
        .cookie(&cookie)
        .send(&studio)
        .await;
    assert_eq!(own.status, 200);
    studio.clock.advance(Duration::from_secs(61));
    let reply = get(&unknown, "/").send(&studio).await;
    reply.assert(403, "access.denied");
}

/// AT-PRXY-06-5, the part of a request: no store, no answer.
#[tokio::test]
async fn a_store_that_cannot_be_read_admits_nobody() {
    let (studio, _, session, cookie) = opened().await;
    studio
        .seed("ALTER TABLE content_cookies RENAME TO gone".into())
        .await;
    let reply = get(&session.host(), "/")
        .cookie(&cookie)
        .send(&studio)
        .await;
    reply.assert(503, "store.unavailable");
    let (reply, _) = shake(&studio, upgrade(&session, "/", &cookie)).await;
    assert_eq!(reply.status, 503);
    assert_eq!(studio.product.count(), 0);
}

/// AT-PRXY-02-6, the part of an agent; and one that never answers.
#[tokio::test]
async fn without_an_agent_there_is_no_way() {
    let (studio, _, session, cookie) = opened().await;
    let ask = || get(&session.host(), "/").cookie(&cookie).send(&studio);
    studio.product.manner.lock().unwrap().refuse = Some(Error::of(ErrorCode::AgentNotConnected));
    ask().await.assert(503, "agent.not_connected");
    studio.product.manner.lock().unwrap().refuse = Some(Error::of(ErrorCode::AgentStreamRefused));
    ask().await.assert(502, "agent.stream_refused");
    // At the limit of streams the session is there and out of reach.
    let full = Error::of(ErrorCode::AgentStreamRefused).with("reason", "limit_reached");
    studio.product.manner.lock().unwrap().refuse = Some(full);
    ask().await.assert(503, "agent.not_connected");
    *studio.product.manner.lock().unwrap() = Manner {
        hang: true,
        ..Manner::default()
    };
    let clock = Hold::clock();
    let asked = async {
        eventually("the agent is asked", || {
            studio.product.opened.lock().unwrap().len() == 4
        })
        .await;
        clock.pass(11).await;
    };
    let (reply, ()) = tokio::join!(ask(), asked);
    reply.assert(503, "agent.not_connected");
}

/// AT-PRXY-02-4: silence before the first byte.
#[tokio::test]
async fn a_silent_product_is_given_up_after_thirty_seconds() {
    let (studio, _, session, cookie) = opened().await;
    let clock = Hold::clock();
    let mut stream = TcpStream::connect(studio.addr).await.unwrap();
    let request = get(&session.host(), "/silent").cookie(&cookie).bytes();
    stream.write_all(&request).await.unwrap();
    eventually("the product is asked", || studio.product.count() == 1).await;
    clock.pass(29).await;
    assert_eq!(studio.product.open.load(Ordering::SeqCst), 1);
    clock.pass(2).await;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    parse_reply(&raw).assert(502, "agent.stream_refused");
    eventually("the stream ends", || {
        studio.product.open.load(Ordering::SeqCst) == 0
    })
    .await;
}

/// A body that never arrives: without a right it is not waited for, and with
/// one it is given up after a time.
#[tokio::test]
async fn a_body_that_never_arrives_is_given_up() {
    let (studio, _, session, cookie) = opened().await;
    let clock = Hold::clock();
    let begin = |cookie: &str| {
        let head = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nCookie: {cookie}\r\n\
             Content-Length: 100\r\n\r\nfirst",
            session.host(),
            session.origin()
        );
        let addr = studio.addr;
        async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(head.as_bytes()).await.unwrap();
            stream
        }
    };
    let mut raw = Vec::new();
    let mut stream = begin("a=1").await;
    // The clock stands still: this answer waits for nothing.
    stream.read_to_end(&mut raw).await.unwrap();
    parse_reply(&raw).assert(403, "access.denied");
    assert!(studio.product.opened.lock().unwrap().is_empty());

    let mut stream = begin(&cookie).await;
    let open = || studio.product.open.load(Ordering::SeqCst);
    eventually("the stream opens", || open() == 1).await;
    clock.pass(20).await;
    // Bytes that move give it more time.
    stream.write_all(b"more").await.unwrap();
    clock.pass(20).await;
    assert_eq!(open(), 1);
    clock.pass(12).await;
    raw.clear();
    stream.read_to_end(&mut raw).await.unwrap();
    parse_reply(&raw).assert(502, "agent.stream_refused");
    eventually("the stream ends", || open() == 0).await;
}

/// A product that ends before or within its answer.
#[tokio::test]
async fn a_broken_answer_is_never_a_whole_one() {
    let (studio, _, session, cookie) = opened().await;
    let ask = |path| get(&session.host(), path).cookie(&cookie).send(&studio);
    ask("/die-early").await.assert(502, "agent.stream_refused");
    let reply = ask("/die-late").await;
    assert_eq!((reply.status, reply.complete), (200, false));
    for (answer, status, code) in [
        (
            &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n"[..],
            502,
            "proxy.upstream_invalid",
        ),
        (b"not http at all\r\n\r\n", 502, "agent.stream_refused"),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            502,
            "agent.stream_refused",
        ),
    ] {
        studio.product.manner.lock().unwrap().answer = Some(answer.to_vec());
        ask("/").await.assert(status, code);
    }
}

async fn read_until(stream: &mut TcpStream, end: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    while !got.ends_with(end) {
        got.push(stream.read_u8().await.unwrap());
    }
    got
}

/// AT-PRXY-02-4 and AT-PRXY-06-1: a long answer has no deadline, and a right
/// that has to stand.
async fn ends_with_the_access(path: &str) {
    let (studio, person, session, cookie) = opened().await;
    let clock = Hold::clock();
    let mut stream = TcpStream::connect(studio.addr).await.unwrap();
    let request = get(&session.host(), path).cookie(&cookie).bytes();
    stream.write_all(&request).await.unwrap();
    read_until(&mut stream, b"\r\n\r\n").await;
    let open = || studio.product.open.load(Ordering::SeqCst) == 1;
    // Past every deadline of the admission, and past two judgements.
    clock.pass(150).await;
    assert!(open(), "{path}");
    studio
        .seed(format!(
            "UPDATE sign_in_sessions SET ended_at = 1, end_reason = 'sign_out' WHERE id = '{}'",
            person.sign_in
        ))
        .await;
    studio.proxy.access_changed(Changed::SignIn(person.sign_in));
    eventually("the stream of the product ends", || !open()).await;
    // Nobody read the flood, and its connection ends all the same: no write
    // can go on, so nothing but the end of the access can end it.
    eventually("the connection of the browser ends", || {
        studio.connections.load(Ordering::SeqCst) == 0
    })
    .await;
    let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let _ = stream.read_to_end(&mut raw).await;
    assert!(
        !raw.ends_with(b"\r\n0\r\n\r\n"),
        "{path}: it looks complete"
    );
}

#[tokio::test]
async fn a_long_answer_ends_with_the_access() {
    ends_with_the_access("/stream").await;
}

/// Nobody reads this one, so its end cannot wait for a write.
#[tokio::test]
async fn an_answer_that_nobody_reads_ends_too() {
    ends_with_the_access("/flood").await;
}

/// A browser that leaves takes the stream with it.
#[tokio::test]
async fn a_browser_that_leaves_ends_the_stream() {
    let (studio, _, session, cookie) = opened().await;
    for path in ["/stream", "/silent"] {
        let mut stream = TcpStream::connect(studio.addr).await.unwrap();
        let request = get(&session.host(), path).cookie(&cookie).bytes();
        stream.write_all(&request).await.unwrap();
        let open = || studio.product.open.load(Ordering::SeqCst);
        eventually("the stream opens", || open() == 1).await;
        drop(stream);
        eventually("the stream ends", || open() == 0).await;
    }
}

/// AT-PRXY-01-2: a connection that was made for one session host carries no
/// request for another one. The browser may use one connection for all names
/// of a wildcard certificate, and a proxy in front may have chosen by the name
/// of the greeting.
#[tokio::test]
async fn the_name_of_the_tls_greeting_is_that_of_the_request() {
    let (studio, person, session, cookie) = opened().await;
    let sibling = studio.session(&person).await;
    let ask = async |name: Option<String>| {
        let peer = Peer {
            address: "127.0.0.1:4000".parse().unwrap(),
            request_id: RequestId::new(),
            server_name: name,
            framing: FramingWatch::default(),
        };
        let request = http::Request::get("/")
            .header("host", session.host())
            .header("cookie", &cookie)
            .body(Default::default())
            .unwrap();
        let answer = studio.proxy.handle(peer, request).await;
        match answer {
            Ok(Answer::Response(response)) => Ok(response.status().as_u16()),
            Ok(Answer::Warning(warning)) => panic!("{warning:?}"),
            Err(refused) => Err(refused.error.code),
        }
    };
    assert_eq!(ask(Some(session.host())).await, Ok(200));
    for other in [sibling.host(), STUDIO.to_owned(), String::new()] {
        let got = ask(Some(other.clone())).await;
        assert_eq!(got, Err(ErrorCode::RequestInvalid), "{other}");
    }
    assert_eq!(studio.product.count(), 1);
}

/// ORIG-04: a cookie whose sign-in is another person's is no right. Its roles
/// and groups would be those of the other one.
#[tokio::test]
async fn a_cookie_and_its_sign_in_are_of_one_person() {
    let (studio, _, session, cookie) = opened().await;
    let other = studio.person(true).await;
    let ask = async || {
        get(&session.host(), "/")
            .cookie(&cookie)
            .send(&studio)
            .await
    };
    assert_eq!(ask().await.status, 200);
    studio
        .seed(format!(
            "UPDATE content_cookies SET sign_in_session_id = '{}'",
            other.sign_in
        ))
        .await;
    ask().await.assert(403, "access.denied");
    assert_eq!(studio.product.count(), 1);
}

/// REQP-04: a body without a length arrives with every method, and one with a
/// length keeps it.
#[tokio::test]
async fn a_body_arrives_with_every_method() {
    let (studio, _, session, cookie) = opened().await;
    for method in ["GET", "HEAD", "DELETE", "POST"] {
        for (framing, body) in [
            ("Transfer-Encoding: chunked", "5\r\nquery\r\n0\r\n\r\n"),
            ("Content-Length: 5", "query"),
        ] {
            let raw = format!(
                "{method} /search HTTP/1.1\r\nHost: {}\r\nCookie: {cookie}\r\nOrigin: {}\r\n\
                 Connection: close\r\n{framing}\r\n\r\n{body}",
                session.host(),
                session.origin()
            );
            let reply = parse_reply(&send_raw(studio.addr, raw.as_bytes()).await);
            assert_eq!(reply.status, 200, "{method} {framing}");
            let seen = studio.product.last();
            assert_eq!(seen.body, b"query", "{method} {framing}");
            let length = seen.header("content-length").is_some();
            assert_eq!(length, framing.starts_with("Content"), "{method}");
        }
    }
    // Without a body there is no word of one.
    get(&session.host(), "/")
        .cookie(&cookie)
        .send(&studio)
        .await;
    assert_eq!(studio.product.last().header("transfer-encoding"), None);
}

/// REQP-04: the length of an answer is one number, or there is no answer.
#[tokio::test]
async fn a_product_gives_one_length() {
    let (studio, _, session, cookie) = opened().await;
    for (method, answer, status) in [
        ("GET", "200 OK\r\nContent-Length: 2, 2\r\n\r\nok", 200),
        (
            "GET",
            "200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
            200,
        ),
        ("GET", "200 OK\r\nContent-Length: 2, 3\r\n\r\nok", 502),
        ("GET", "200 OK\r\nContent-Length: +2\r\n\r\nok", 502),
        // Here the library does not look.
        ("HEAD", "200 OK\r\nContent-Length: 2, 2\r\n\r\n", 200),
        ("HEAD", "200 OK\r\nContent-Length: 2, 3\r\n\r\n", 502),
        ("HEAD", "200 OK\r\nContent-Length: x\r\n\r\n", 502),
    ] {
        let raw = format!("HTTP/1.1 {answer}").into_bytes();
        studio.product.manner.lock().unwrap().answer = Some(raw);
        let request = call(method, &session.host(), "/").cookie(&cookie);
        let reply = parse_reply(&send_raw(studio.addr, &request.bytes()).await);
        assert_eq!(reply.status, status, "{method} {answer}");
        if status == 200 {
            assert_eq!(reply.header("content-length"), Some("2"), "{answer}");
        }
    }
}
