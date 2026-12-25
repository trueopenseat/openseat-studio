//! Failing cases of the security review of the proxy, at the listener.

mod common;

use common::Studio;

/// A page of a session can put `X-Forwarded-Host` on a request to its own
/// host, and a proxy such as nginx passes it on. The host of the request
/// still decides, so the answer is not that of the control API.
#[tokio::test]
async fn a_session_host_is_never_the_control_api() {
    let studio =
        Studio::start(|c| c.server.trusted_proxies = vec!["127.0.0.1".parse().unwrap()]).await;
    let answer = studio
        .raw(
            "GET /api/v1/errors/request.invalid HTTP/1.1\r\n\
             Host: abcdefghijklmnop.sessions.example.net\r\n\
             X-Forwarded-Host: studio.example.org\r\nConnection: close\r\n\r\n",
        )
        .await;
    assert!(!answer.starts_with("HTTP/1.1 200 "), "{answer}");
    studio.stop().await;
}
