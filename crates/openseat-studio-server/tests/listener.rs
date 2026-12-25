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
    let first = TcpStream::connect(address).await.unwrap();
    let _second = TcpStream::connect(address).await.unwrap();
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
