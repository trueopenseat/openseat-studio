//! The listener over real connections: hosts, TLS and what is refused below
//! the operations.

mod common;

use common::Studio;
use openseat_studio_server::listener::{Places, Site, serve};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HEALTHY: &str = "/api/v1/errors/request.invalid";

/// A request with this host and more header lines, as bytes on the wire.
fn get(host: &str, path: &str, more: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{more}\r\n")
}

#[tokio::test]
async fn only_the_hosts_of_the_studio_are_served() {
    let studio = Studio::start(|_| {}).await;
    for (host, served) in [
        ("studio.example.org", true),
        ("STUDIO.example.org:8490", true),
        ("127.0.0.1", false),
        ("example.org", false),
        ("a.b.sessions.example.net", false),
        ("sessions.example.net", false),
    ] {
        let answer = studio.raw(&get(host, "/api/v1/me", "")).await;
        let expected = if served { "401" } else { "400" };
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {expected} ")),
            "{host}: {answer}"
        );
        let id = answer
            .lines()
            .find_map(|l| l.strip_prefix("x-openseat-studio-request-id: "));
        assert!(answer.contains(&format!("\"request_id\":\"{}\"", id.unwrap())));
    }
    studio.stop().await;
}

/// AT-INTF-04-4: the Studio makes the request id and takes none.
#[tokio::test]
async fn at_intf_04_4_a_request_id_is_never_adopted() {
    let studio = Studio::start(|_| {}).await;
    let sent = "0123456789abcdef0123456789abcdef";
    let header = format!("X-OpenSeat-Studio-Request-Id: {sent}\r\n");
    let answer = studio
        .raw(&get("studio.example.org", "/api/v1/me", &header))
        .await;
    assert!(answer.starts_with("HTTP/1.1 401 "));
    assert!(!answer.contains(sent));
    studio.stop().await;
}

/// REQP-04: what the guard finds is refused on the Studio host too, and ends
/// the connection.
#[tokio::test]
async fn a_smuggled_request_is_refused() {
    let studio = Studio::start(|_| {}).await;
    let request = "POST /api/v1/sessions HTTP/1.1\r\nHost: studio.example.org\r\n\
        Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n\
        GET /api/v1/me HTTP/1.1\r\nHost: studio.example.org\r\n\r\n";
    let answer = studio.raw(request).await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    assert_eq!(answer.matches("HTTP/1.1 ").count(), 1, "{answer}");
    studio.stop().await;
}

/// The certificate follows the name, and a connection for one name does not
/// serve another.
#[tokio::test]
async fn tls_is_chosen_by_name() {
    let studio = Studio::start(common::with_tls).await;
    let (name, answer) = studio
        .tls(
            "studio.example.org",
            &get("studio.example.org", "/api/v1/me", ""),
        )
        .await;
    assert_eq!(name, "studio");
    assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    let host = "s1.sessions.example.net";
    let (name, _) = studio.tls(host, &get(host, "/", "")).await;
    assert_eq!(name, "content");
    let (_, answer) = studio
        .tls(host, &get("studio.example.org", HEALTHY, ""))
        .await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    studio.stop().await;
}

#[tokio::test]
async fn a_trusted_proxy_may_send_the_studio_host_over_any_connection() {
    let studio = Studio::start(|config| {
        common::with_tls(config);
        config.server.trusted_proxies = vec!["127.0.0.1".parse().unwrap()];
    })
    .await;
    let session = "abcdefghijklmnop.sessions.example.net";
    let (_, answer) = studio
        .tls(session, &get("studio.example.org", HEALTHY, ""))
        .await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    // For a session host the names have to agree, whoever sends it.
    let (_, answer) = studio
        .tls("studio.example.org", &get(session, "/", ""))
        .await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    studio.stop().await;
}

#[tokio::test]
async fn an_address_in_use_is_a_refused_start() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap();
    let studio = Studio::prepare(|c| c.server.listen = address).await;
    let error =
        openseat_studio_server::serve::drive(studio.app.clone(), std::future::pending(), None)
            .await
            .unwrap_err();
    assert_eq!(error.code.as_str(), "listener.address_in_use");
}

#[test]
fn the_example_configuration_is_valid() {
    let config = include_str!("../studio.example.toml");
    openseat_studio_types::config::Config::parse(config).unwrap();
}

/// WEB-05: a browser gets a page for a refusal on every host, which needs
/// nothing else from there, and a program gets the problem document.
#[tokio::test]
async fn a_browser_gets_a_page_of_a_refusal() {
    let studio = Studio::start(|_| {}).await;
    let browser = "Accept: text/html,*/*;q=0.8\r\n";
    let answer = studio.raw(&get("example.org", "/", browser)).await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    assert!(answer.contains("content-type: text/html"));
    assert!(answer.contains("content-security-policy: default-src 'none'; style-src 'sha256-"));
    assert!(answer.contains("href=\"https://studio.example.org/errors/request.invalid\""));
    let answer = studio.raw(&get("example.org", "/", "")).await;
    assert!(answer.contains("content-type: application/problem+json"));
    // The Studio host has the pages beside the API.
    let answer = studio
        .raw(&get("studio.example.org", "/tokens", browser))
        .await;
    assert!(answer.starts_with("HTTP/1.1 303 "), "{answer}");
    assert!(answer.contains("location: /auth/sign-in\r\n"));
    let answer = studio
        .raw(&get("studio.example.org", "/auth/sign-in", browser))
        .await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.contains("style-src 'self'"));
    studio.stop().await;
}

/// RECN-02 rules 3, 5 and 7: without the lease nothing is served. The
/// instance waits, serves again once it has the lease, and gives it back when
/// it is stopped.
#[tokio::test]
async fn an_instance_without_the_lease_serves_nothing() {
    use tokio::net::{TcpStream, UnixStream};
    let until = async |what: &str, holds: &dyn Fn(bool) -> bool, path: &std::path::Path| {
        for _ in 0..1500 {
            if holds(UnixStream::connect(path).await.is_ok()) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("it did not happen: {what}");
    };
    let studio = Studio::start(|c| {
        c.lifecycle.lease_ttl = openseat_studio_types::units::Duration::secs(6);
    })
    .await;
    let socket = studio.dir.join("agent.sock");
    until("the agent socket is there", &|open| open, &socket).await;
    // Another instance took it, as after a long pause of this one.
    let taken = "UPDATE leases SET epoch = epoch + 1, holder = 'other'";
    studio.store.seed(taken).await.unwrap();
    until("the agent socket is closed", &|open| !open, &socket).await;
    assert!(TcpStream::connect(studio.address).await.is_err());
    let gone = "UPDATE leases SET expires_at = 0";
    studio.store.seed(gone).await.unwrap();
    until("it serves again", &|open| open, &socket).await;

    let store = studio.store.clone();
    let now = studio.app.clock.now();
    studio.stop_only().await;
    let next = openseat_studio_types::id::InstanceId::new();
    let ttl = std::time::Duration::from_secs(6);
    use openseat_studio_store::repo::Installation;
    assert!(store.take_lease(next, ttl, now).await.unwrap().is_some());
    store.close().await;
}

/// A connection needs no sign-in, so there is a most of them. The place of
/// one that ends is free again.
#[tokio::test]
async fn a_connection_too_many_is_closed() {
    let studio = Studio::prepare(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let site = Site::new(studio.app.clone()).with_places(Places::new(1, 2));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let limit = Duration::from_secs(5);
    let server = tokio::spawn(serve(Arc::new(site), socket, None, stopped, limit));
    let ask = async || {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let request = get("studio.example.org", HEALTHY, "");
        // The other side may be closed already.
        let _ = stream.write_all(request.as_bytes()).await;
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer).await;
        answer
    };
    // An answer that goes on: the server works for this client, so nobody
    // takes the place away.
    let follow = async || {
        let id = studio.running(&ana).await;
        for sql in [
            format!("UPDATE sessions SET state = 'starting' WHERE id = '{id}'"),
            format!(
                "INSERT INTO session_startup_log (session_id, generation, tail, truncated, updated_at)
                 VALUES ('{id}', 1, '[]', 0, 0)"
            ),
        ] {
            // A test program is short, so its few statements may stay.
            studio.store.seed(Box::leak(sql.into())).await.unwrap();
        }
        let mut stream = TcpStream::connect(address).await.unwrap();
        let path = format!("/api/v1/sessions/{id}/logs?source=startup&follow=true");
        let cookie = format!("Cookie: {}\r\n", ana.cookie);
        let request = get("studio.example.org", &path, &cookie);
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = [0; 12];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HTTP/1.1 200");
        stream
    };
    let first = follow().await;
    let _second = follow().await;
    assert_eq!(ask().await, "");
    drop(first);
    let mut answer = String::new();
    for _ in 0..50 {
        answer = ask().await;
        if !answer.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    stop.send(true).unwrap();
    server.await.unwrap();
}

/// AT-PRXY-03-1, the part of the Studio host (REQP-02): a page of a session
/// can be of the same site, so the browser adds the cookie of the person to
/// what it asks. Only a person who goes to the Studio is let in from there.
#[tokio::test]
async fn at_prxy_03_1_another_origin_may_only_lead_to_the_studio() {
    let studio = Studio::start(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let ask = async |method: &str, path: &str, fetch: &[(&str, &str)], more: &str| {
        let fetch: String = fetch.iter().map(|(n, v)| format!("{n}: {v}\r\n")).collect();
        studio
            .raw(&format!(
                "{method} {path} HTTP/1.1\r\nHost: studio.example.org\r\nConnection: close\r\n\
                 Cookie: {}\r\n{fetch}{more}\r\n",
                ana.cookie
            ))
            .await
    };
    let (site, mode, dest) = ("Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest");
    // The name of a file of the pages has the digest of its content.
    let home = ask("GET", "/", &[], "").await;
    assert!(home.starts_with("HTTP/1.1 200 "), "{home}");
    let end = home.find(".css\"").unwrap() + ".css".len();
    let file = &home[home[..end].rfind('"').unwrap() + 1..end];
    assert!(ask("GET", file, &[], "").await.starts_with("HTTP/1.1 200 "));
    let paths = [
        "/",
        "/launch",
        "/api/v1/me",
        "/api/v1/errors/request.invalid",
        "/auth/sign-in",
        "/open?host=abcdefghijklmnop&path=%2F",
        "/errors/request.invalid",
        file,
        "/nothing",
    ];
    let refused = |answer: &str| {
        answer.starts_with("HTTP/1.1 403 ") && answer.contains("auth.origin_refused")
    };

    let link = [(mode, "navigate"), (dest, "document")];
    for path in paths {
        // A program, a browser of before these headers, a page of the Studio
        // and an address that the person typed.
        for fetch in [
            &[][..],
            &[(site, "same-origin"), (mode, "cors"), (dest, "empty")],
            &[(site, "same-origin"), (mode, "no-cors"), (dest, "style")],
            &[(site, "none"), link[0], link[1]],
            &[(site, "same-site"), link[0], link[1]],
            &[(site, "cross-site"), link[0], link[1]],
        ] {
            let answer = ask("GET", path, fetch, "").await;
            assert!(!answer.contains("auth.origin_refused"), "{path} {fetch:?}");
            assert_eq!(
                answer.lines().next(),
                ask("GET", path, &[], "").await.lines().next(),
                "{path} {fetch:?}"
            );
        }
        for from in ["same-site", "cross-site"] {
            for (how, what) in [
                ("cors", "empty"),
                ("no-cors", "empty"),
                ("no-cors", "image"),
                ("no-cors", "script"),
                ("no-cors", "style"),
                ("navigate", "iframe"),
                ("navigate", "object"),
                ("websocket", "empty"),
            ] {
                let fetch = [(site, from), (mode, how), (dest, what)];
                let answer = ask("GET", path, &fetch, "").await;
                assert!(refused(&answer), "{path} {fetch:?} {answer}");
            }
            for method in ["POST", "OPTIONS", "DELETE"] {
                let fetch = [(site, from), link[0], link[1]];
                let answer = ask(method, path, &fetch, "Content-Length: 0\r\n").await;
                assert!(refused(&answer), "{method} {path} {from} {answer}");
            }
            let answer = ask("GET", path, &[(site, from)], "").await;
            assert!(refused(&answer), "{path} {from} alone {answer}");
        }
        for fetch in [
            &[(site, "elsewhere"), link[0], link[1]][..],
            &[(site, "none"), (site, "none")],
            &[(site, "cross-site"), link[0], link[0], link[1]],
        ] {
            let answer = ask("GET", path, fetch, "").await;
            assert!(refused(&answer), "{path} {fetch:?} {answer}");
        }
    }

    // No cookie is read before: two of them would be another refusal.
    let image = [(site, "same-site"), (mode, "no-cors"), (dest, "image")];
    let second = format!("Cookie: {}\r\n", ana.cookie);
    let answer = ask("GET", "/api/v1/me", &image, &second).await;
    assert!(refused(&answer), "{answer}");

    // A token of a program needs none of these headers.
    let token = studio
        .token(&ana, &[openseat_studio_types::authz::Scope::Read])
        .await;
    let bearer = format!("Authorization: Bearer {token}\r\n");
    let answer = studio
        .raw(&get("studio.example.org", "/api/v1/me", &bearer))
        .await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");

    // What a page of the Studio itself sends goes through. This one signs out.
    let own = [(site, "same-origin"), link[0], link[1]];
    let form = "Origin: https://studio.example.org\r\nContent-Length: 0\r\n";
    let answer = ask("POST", "/auth/sign-out", &own, form).await;
    assert!(answer.starts_with("HTTP/1.1 303 "), "{answer}");
    studio.stop().await;
}

/// What dials while the server is busy waits at the door. The system drops
/// what finds its queue full, and a flood would keep everybody else out there,
/// before any place is given.
#[tokio::test]
async fn many_dials_at_one_moment_wait_at_the_door() {
    let studio = Studio::prepare(|_| {}).await;
    let site = Site::new(studio.app.clone());
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let limit = Duration::from_secs(5);
    let server = tokio::spawn(serve(Arc::new(site), socket, None, stopped, limit));
    tokio::task::yield_now().await;
    // The one thread of this test is here, so the server accepts nobody. More
    // dials would be more files than a test program may have open.
    let dial = |_| std::net::TcpStream::connect_timeout(&address, Duration::from_millis(500));
    let dials: Result<Vec<_>, _> = (0..400).map(dial).collect();
    assert!(dials.is_ok(), "{dials:?}");
    drop(dials);
    stop.send(true).unwrap();
    server.await.unwrap();
}
