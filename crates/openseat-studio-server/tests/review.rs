//! Defects that an independent review found. Each test states what should
//! hold and fails until the defect is fixed.

mod common;

use common::{Studio, program};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const HOST: &str = "Host: studio.example.org\r\n";

/// Nobody has to be signed in to hold a connection for ever.
#[tokio::test]
async fn a_body_that_never_comes_is_given_up() {
    let studio = Studio::start(|_| {}).await;
    let mut stream = TcpStream::connect(studio.address).await.unwrap();
    let head = format!(
        "POST /auth/device/code HTTP/1.1\r\n{HOST}\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\nscope="
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(90), stream.read_to_end(&mut answer));
    let ended = ended.await.is_ok();
    drop(stream);
    studio.stop().await;
    assert!(
        ended,
        "open after 90 s: {}",
        String::from_utf8_lossy(&answer)
    );
}

/// The same with a request that needs a sign-in: it is judged when it
/// begins, and acts when its body is there.
#[tokio::test]
async fn a_slow_request_does_not_outlive_its_sign_in() {
    let studio = Studio::start(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let body = r#"{"label":"kept","scopes":["session"]}"#;
    let mut stream = TcpStream::connect(studio.address).await.unwrap();
    let head = format!(
        "POST /api/v1/tokens HTTP/1.1\r\n{HOST}Origin: https://studio.example.org\r\n\
         Cookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        ana.cookie,
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let auth = &studio.app.auth;
    auth.sign_out_everywhere(ana.id, common::origin())
        .await
        .unwrap();
    stream.write_all(body.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    studio.stop().await;
    assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
}

/// SIGN-09: the name of the scheme is compared without regard to case.
#[tokio::test]
async fn the_scheme_of_a_token_has_no_case() {
    let studio = Studio::prepare(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let token = studio
        .token(&ana, &[openseat_studio_types::authz::Scope::Read])
        .await;
    let mut ask = program(&token, "GET", "/api/v1/me");
    ask.headers = vec![("authorization", format!("bearer {token}"))];
    assert_eq!(studio.ask(ask).await.status, 200);
}
