//! WebSockets through the whole proxy: raw handshakes and real streams.
//! The clocks and limits of a socket are tested where the relay stands.

mod common;

use common::*;
use futures_util::{SinkExt, StreamExt};
use openseat_studio_proxy::Changed;
use openseat_studio_types::error::{Error, ErrorCode};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

async fn connect(studio: &Studio, call: Call) -> WebSocketStream<TcpStream> {
    let (reply, stream) = shake(studio, call).await;
    assert_eq!(reply.status, 101, "{reply:?}");
    WebSocketStream::from_raw_socket(stream, Role::Client, None).await
}

async fn echo(socket: &mut WebSocketStream<TcpStream>, message: Message) {
    // Where the proxy has closed, its frame says why.
    let _ = socket.send(message.clone()).await;
    assert_eq!(next(socket).await, message);
}

/// The next message that is not a ping of the proxy.
async fn next(socket: &mut WebSocketStream<TcpStream>) -> Message {
    loop {
        match socket.next().await.unwrap().unwrap() {
            Message::Ping(_) => {}
            other => return other,
        }
    }
}

fn code(message: &Message) -> u16 {
    match message {
        Message::Close(Some(frame)) => frame.code.into(),
        other => panic!("{other:?}"),
    }
}

/// AT-PRXY-02-2, AT-PRXY-03-3, AT-PRXY-02-8.
#[tokio::test]
async fn a_socket_has_two_handshakes_and_whole_messages() {
    let (studio, _, session, cookie) = opened().await;
    let call = upgrade(
        &session,
        "/ws?a=1",
        &format!("{cookie}; mine=1; __Host-openseat_studio_state=x"),
    )
    .header("Sec-WebSocket-Protocol", "v2, v1")
    .header("Sec-WebSocket-Extensions", "permessage-deflate")
    .header("X-OpenSeat-Studio-User", "root")
    .header("X-Forwarded-For", "192.0.2.1")
    .header("X-Forwarded-Host", "evil.test")
    .header("X_Forwarded_Host", "evil.test")
    .header("Forwarded", "for=192.0.2.1");
    let (reply, stream) = shake(&studio, call).await;
    assert_eq!(reply.status, 101);
    assert_eq!(
        reply.header("sec-websocket-accept"),
        Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    );
    assert_eq!(reply.header("sec-websocket-protocol"), Some("v2"));
    assert_eq!(reply.header("sec-websocket-extensions"), None);
    let set = reply.header("set-cookie").unwrap();
    assert!(!set.to_ascii_lowercase().contains("domain"), "{set}");

    let seen = studio.product.last();
    assert_eq!(seen.request_line(), "GET /ws?a=1 HTTP/1.1");
    assert_ne!(
        seen.header("sec-websocket-key").as_deref(),
        Some("dGhlIHNhbXBsZSBub25jZQ==")
    );
    assert_eq!(seen.header("sec-websocket-version").as_deref(), Some("13"));
    assert_eq!(
        seen.header("sec-websocket-protocol").as_deref(),
        Some("v2, v1")
    );
    assert_eq!(seen.header("host"), Some(session.host()));
    assert_eq!(seen.header("origin"), Some(session.origin()));
    assert_eq!(seen.header("cookie").as_deref(), Some("mine=1"));
    for gone in [
        "sec-websocket-extensions",
        "x-openseat-studio-user",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x_forwarded_host",
    ] {
        assert_eq!(seen.header(gone), None, "{gone}");
    }
    assert!(seen.header("x-openseat-studio-request-id").is_some());

    let mut socket = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    echo(&mut socket, Message::text("text")).await;
    echo(&mut socket, Message::binary(vec![5; 200_000])).await;
    // Bytes that would be a broken request, if a request were expected.
    let smuggled = "GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
    echo(&mut socket, Message::text(smuggled)).await;
    socket.close(None).await.unwrap();
    while socket.next().await.is_some() {}
    eventually("the stream ends", || {
        studio.product.open.load(Ordering::SeqCst) == 0
    })
    .await;
}

/// AT-PRXY-06-2.
#[tokio::test]
async fn the_origin_of_an_upgrade_is_compared_exactly() {
    let (studio, person, session, cookie) = opened().await;
    let own = session.origin();
    let sibling = studio.session(&person).await.origin();
    let evil = format!("{own}.evil.test");
    let upper = own.to_uppercase();
    let port = format!("{own}:443");
    let plain = own.replace("https", "http");
    let site = |value: &'static str| ("Sec-Fetch-Site", value);
    for headers in [
        vec![("Origin", &*evil)],
        vec![],
        vec![("Origin", &*own), ("Origin", &*own)],
        vec![("Origin", &*upper)],
        vec![("Origin", &*port)],
        vec![("Origin", &*plain)],
        vec![("Origin", "null")],
        vec![("Origin", &*sibling), site("same-site")],
        vec![("Origin", &*own), site("same-site")],
        vec![("Origin", &*own), site("cross-site")],
        // What code-server would believe more than the `Host`.
        vec![
            ("Origin", "https://evil.test"),
            ("X-Forwarded-Host", "evil.test"),
        ],
        vec![
            ("Origin", "https://evil.test"),
            ("Forwarded", "host=evil.test"),
        ],
    ] {
        let mut call = get(&session.host(), "/ws")
            .cookie(&cookie)
            .header("Accept", "text/html")
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
        for (name, value) in &headers {
            call = call.header(name, value);
        }
        let (reply, _) = shake(&studio, call).await;
        assert_eq!(reply.status, 403, "{headers:?}");
        assert_eq!(reply.header("location"), None);
    }
    assert!(studio.product.opened.lock().unwrap().is_empty());
}

/// AT-PRXY-02-6.
#[tokio::test]
async fn a_handshake_that_the_product_fails_opens_nothing() {
    let (studio, _, session, cookie) = opened().await;
    let ask = || {
        let call = upgrade(&session, "/ws", &cookie).header("Sec-WebSocket-Protocol", "a");
        let addr = studio.addr;
        async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(&call.bytes()).await.unwrap();
            let mut raw = Vec::new();
            loop {
                assert_ne!(stream.read_buf(&mut raw).await.unwrap(), 0);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    let reply = parse_reply(&raw);
                    if reply.complete {
                        return reply;
                    }
                }
            }
        }
    };
    let answer = |text: String| studio.product.manner.lock().unwrap().answer = Some(text.into());
    answer(
        "HTTP/1.1 418 No\r\nContent-Length: 6\r\n\
         Set-Cookie: a=1; Domain=example.org\r\n\r\nmarked"
            .into(),
    );
    let reply = ask().await;
    assert_eq!((reply.status, &reply.body[..]), (418, &b"marked"[..]));
    assert!(!reply.header("set-cookie").unwrap().contains("Domain"));
    answer(format!(
        "HTTP/1.1 403 No\r\nContent-Length: {}\r\n\r\n{}",
        2 << 20,
        "x".repeat(2 << 20)
    ));
    assert_eq!(ask().await.status, 502);
    // An answer to another key.
    answer(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            .into(),
    );
    ask().await.assert(502, "proxy.upstream_invalid");
    *studio.product.manner.lock().unwrap() = Manner {
        refuse: Some(Error::of(ErrorCode::AgentNotConnected)),
        ..Manner::default()
    };
    ask().await.assert(503, "agent.not_connected");
    // Every stream has ended.
    eventually("the streams end", || {
        studio.product.open.load(Ordering::SeqCst) == 0
    })
    .await;
}

/// An upgrade that is not one of version 13 reaches nothing.
#[tokio::test]
async fn a_malformed_upgrade_is_refused() {
    let (studio, _, session, cookie) = opened().await;
    let with = |version: &str, key: &str, upgrade: &str| {
        get(&session.host(), "/ws")
            .cookie(&cookie)
            .header("Origin", &session.origin())
            .header("Connection", "Upgrade")
            .header("Upgrade", upgrade)
            .header("Sec-WebSocket-Version", version)
            .header("Sec-WebSocket-Key", key)
    };
    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    for call in [
        with("8", KEY, "websocket"),
        with("13", "short", "websocket"),
        with("13", KEY, "h2c, websocket").header("Sec-WebSocket-Key", KEY),
        with("13", KEY, "websocket").body(b"body"),
    ] {
        let reply = parse_reply(&send_raw(studio.addr, &call.bytes()).await);
        reply.assert(400, "request.invalid");
    }
    // Another protocol is not switched to; the request is a plain one.
    let reply = get(&session.host(), "/")
        .cookie(&cookie)
        .header("Upgrade", "h2c")
        .header("Connection", "Upgrade, close")
        .send(&studio)
        .await;
    assert_eq!(reply.status, 200);
    assert_eq!(studio.product.last().header("upgrade"), None);
}

/// AT-PRXY-06-4, AT-PRXY-06-5: a change is felt at once, by the sockets that
/// it concerns.
#[tokio::test]
async fn a_socket_ends_with_the_access() {
    let (studio, person, session, cookie) = opened().await;
    let bob = studio.person(false).await;
    let his = studio.session(&bob).await;
    let his_cookie = studio.cookie(&bob, &his).await;
    let mut socket = connect(&studio, upgrade(&session, "/", &cookie)).await;
    let mut other = connect(&studio, upgrade(&his, "/", &his_cookie)).await;
    // An event with the access still valid ends nothing.
    studio.proxy.access_changed(Changed::User(person.id));
    echo(&mut socket, Message::text("still")).await;
    studio
        .seed(format!(
            "UPDATE sign_in_sessions SET ended_at = 1, end_reason = 'sign_out' WHERE id = '{}'",
            person.sign_in
        ))
        .await;
    studio.proxy.access_changed(Changed::SignIn(person.sign_in));
    let end = next(&mut socket).await;
    assert_eq!(code(&end), 1008);
    echo(&mut other, Message::text("not mine")).await;
}

/// AT-PRXY-06-5: without an event, the interval finds the change; and a store
/// that cannot be read is asked twice, and then it is an end.
#[tokio::test]
async fn a_socket_is_judged_again_at_every_interval() {
    let (studio, person, session, cookie) = opened().await;
    let mut socket = connect(&studio, upgrade(&session, "/", &cookie)).await;
    let clock = Hold::clock();
    for _ in 0..8 {
        clock.pass(20).await;
        echo(&mut socket, Message::text("held")).await;
    }
    studio
        .seed(format!(
            "UPDATE users SET disabled_at = 1 WHERE id = '{}'",
            person.id
        ))
        .await;
    let (end, ()) = tokio::join!(next(&mut socket), clock.pass(61));
    assert_eq!(code(&end), 1008);
}

#[tokio::test]
async fn a_socket_ends_where_the_store_cannot_be_read() {
    let (studio, _, session, cookie) = opened().await;
    let mut socket = connect(&studio, upgrade(&session, "/", &cookie)).await;
    let clock = Hold::clock();
    studio
        .seed("ALTER TABLE content_cookies RENAME TO gone".into())
        .await;
    studio.proxy.access_changed(Changed::Session(session.id));
    clock.pass(4).await;
    echo(&mut socket, Message::text("asked once")).await;
    clock.pass(8).await;
    assert_eq!(code(&next(&mut socket).await), 1008);
}

#[tokio::test]
async fn a_store_that_comes_back_in_time_keeps_the_socket() {
    let (studio, _, session, cookie) = opened().await;
    let mut socket = connect(&studio, upgrade(&session, "/", &cookie)).await;
    let clock = Hold::clock();
    studio
        .seed("ALTER TABLE content_cookies RENAME TO gone".into())
        .await;
    studio.proxy.access_changed(Changed::Session(session.id));
    echo(&mut socket, Message::text("one")).await;
    studio
        .seed("ALTER TABLE gone RENAME TO content_cookies".into())
        .await;
    clock.pass(12).await;
    echo(&mut socket, Message::text("two")).await;
}

/// The stop of a Studio.
#[tokio::test]
async fn a_draining_proxy_closes_its_sockets_and_opens_none() {
    let (studio, _, session, cookie) = opened().await;
    let mut socket = connect(&studio, upgrade(&session, "/", &cookie)).await;
    let ended = async {
        let end = next(&mut socket).await;
        while socket.next().await.is_some() {}
        code(&end)
    };
    let drained = tokio::time::timeout(Duration::from_secs(20), studio.proxy.drain());
    let (drained, end) = tokio::join!(drained, ended);
    drained.unwrap();
    assert_eq!(end, 1012);
    let (reply, _) = shake(&studio, upgrade(&session, "/", &cookie)).await;
    assert_eq!(reply.status, 503);
    // A plain request is still answered.
    let reply = get(&session.host(), "/")
        .cookie(&cookie)
        .send(&studio)
        .await;
    assert_eq!(reply.status, 200);
}

/// AT-SESS-09-3: input is told of as the type of the session has it, for the
/// generation that got it, and nothing else is.
#[tokio::test]
async fn input_is_told_and_nothing_else() {
    let (studio, _, session, cookie) = opened().await;
    let set_type = async |name: &str| {
        let sql = "UPDATE sessions SET generation = 1, spec = json_set(spec, '$.session_type', '";
        studio.seed(format!("{sql}{name}')")).await;
    };
    // An editor: its binary messages, and no request of its page.
    let mut socket = connect(&studio, upgrade(&session, "/ws", &cookie)).await;
    assert!(studio.inputs.take().is_empty());
    echo(&mut socket, Message::text("text")).await;
    socket.send(Message::Ping(vec![1].into())).await.unwrap();
    assert!(matches!(next(&mut socket).await, Message::Pong(_)));
    assert!(studio.inputs.take().is_empty());
    echo(&mut socket, Message::binary(vec![5; 3])).await;
    assert_eq!(studio.inputs.take(), [(session.id, 1)]);

    set_type("terminal").await;
    let mut socket = connect(&studio, upgrade(&session, "/ws", &cookie)).await;
    echo(&mut socket, Message::binary(b"1{}".to_vec())).await;
    assert!(studio.inputs.take().is_empty());
    echo(&mut socket, Message::binary(b"0ls".to_vec())).await;
    assert_eq!(studio.inputs.take(), [(session.id, 1)]);
}
