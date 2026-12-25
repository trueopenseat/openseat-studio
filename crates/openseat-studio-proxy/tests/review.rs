//! Failing cases of the security review of the proxy.

mod common;

use common::*;

fn answers(studio: &Studio, text: &str) {
    studio.product.manner.lock().unwrap().answer = Some(text.as_bytes().to_vec());
}

/// `Clear-Site-Data: "cookies"` ends the cookies of the whole registrable
/// domain: those of every sibling session, and at the level `subdomain` the
/// sign-in cookie of the Studio host.
#[tokio::test]
async fn a_product_cannot_clear_the_cookies_of_its_siblings() {
    let (studio, _, session, cookie) = opened().await;
    for value in ["\"cookies\"", "\"*\"", "\"cache\", \"cookies\""] {
        answers(
            &studio,
            &format!("HTTP/1.1 200 OK\r\nClear-Site-Data: {value}\r\nContent-Length: 0\r\n\r\n"),
        );
        let reply = get(&session.host(), "/")
            .cookie(&cookie)
            .send(&studio)
            .await;
        assert_eq!(reply.status, 200);
        for sent in reply.headers("clear-site-data") {
            assert!(!sent.contains("cookies") && !sent.contains('*'), "{sent}");
        }
    }
}

/// nginx puts `X-Accel-Expires` before `Cache-Control`, and follows
/// `X-Accel-Redirect` to its internal locations.
#[tokio::test]
async fn a_product_cannot_steer_the_reverse_proxy_in_front() {
    let (studio, _, session, cookie) = opened().await;
    answers(
        &studio,
        "HTTP/1.1 200 OK\r\nX-Accel-Expires: 86400\r\nX-Accel-Redirect: /internal/x\r\n\
         X-Sendfile: /etc/passwd\r\nContent-Length: 0\r\n\r\n",
    );
    let reply = get(&session.host(), "/")
        .cookie(&cookie)
        .send(&studio)
        .await;
    assert_eq!(reply.header("cache-control"), Some("private"));
    for name in ["x-accel-expires", "x-accel-redirect", "x-sendfile"] {
        assert_eq!(reply.header(name), None, "{name}");
    }
}

/// One byte that is no UTF-8, or one broken escape, turns the decoding off.
#[tokio::test]
async fn no_spelling_of_the_reserved_path_reaches_the_product() {
    let (studio, _, session, cookie) = opened().await;
    for path in [
        "/%2eopenseat-studio/begin",
        "/%2eopenseat-studio/begin/%FF",
        "/%2eopenseat-studio/link/x%",
        "/%2Eopenseat-studio/%zz",
    ] {
        let reply = get(&session.host(), path)
            .cookie(&cookie)
            .send(&studio)
            .await;
        assert_eq!(reply.status, 400, "{path} reached the product");
    }
    assert_eq!(studio.product.count(), 0);
}

/// The HTTP library drops the body of a `GET` of unknown length.
#[tokio::test]
async fn a_chunked_body_of_a_get_arrives_or_is_refused() {
    let (studio, _, session, cookie) = opened().await;
    let head = format!(
        "GET /search HTTP/1.1\r\nHost: {}\r\nCookie: {cookie}\r\nConnection: close\r\n\
         Transfer-Encoding: chunked\r\n\r\n5\r\nquery\r\n0\r\n\r\n",
        session.host()
    );
    let reply = parse_reply(&send_raw(studio.addr, head.as_bytes()).await);
    if reply.status == 200 {
        assert_eq!(studio.product.last().body, b"query");
    }
}

/// The length that a product writes in a form that only our library reads.
#[tokio::test]
async fn a_length_is_passed_on_in_one_form() {
    let (studio, _, session, cookie) = opened().await;
    answers(&studio, "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nok");
    let reply = get(&session.host(), "/")
        .cookie(&cookie)
        .send(&studio)
        .await;
    if reply.status == 200 {
        assert_eq!(reply.header("content-length"), Some("2"));
    }
}

/// A `304` with the length of the file, as many servers send it.
#[tokio::test]
async fn an_unchanged_file_is_answered() {
    let (studio, _, session, cookie) = opened().await;
    answers(
        &studio,
        "HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n",
    );
    let reply = get(&session.host(), "/")
        .cookie(&cookie)
        .send(&studio)
        .await;
    assert_eq!(reply.status, 304);
}

/// A socket whose right ends between the admission and the answer.
#[tokio::test]
async fn a_right_that_ends_during_the_handshake_opens_no_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (studio, person, session, cookie) = opened().await;
    let dir = std::env::temp_dir().join(format!("review-{}", session.handle));
    let listener = tokio::net::UnixListener::bind(&dir).unwrap();
    studio.product.manner.lock().unwrap().socket = Some(dir.clone());
    let product = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        studio
            .seed(format!(
                "UPDATE users SET disabled_at = 1 WHERE id = '{}'",
                person.id
            ))
            .await;
        let head = String::from_utf8(head).unwrap();
        let key = head
            .lines()
            .find_map(|l| l.strip_prefix("sec-websocket-key: "))
            .unwrap();
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(answer.as_bytes()).await.unwrap();
        stream
    };
    let ((reply, _), _stream) =
        tokio::join!(shake(&studio, upgrade(&session, "/", &cookie)), product);
    let _ = std::fs::remove_file(dir);
    assert_eq!(reply.status, 403);
}
