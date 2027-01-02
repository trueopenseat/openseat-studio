//! The pages in a real browser: `tests/browser/pages.cjs` drives it against
//! the stand-in for the API, which it can change on the way.
//!
//! Needs Node with Playwright and its Chromium. Without them the test fails;
//! `OPENSEAT_SKIP_BROWSER_TESTS=1` skips it and says so.

use super::admin::scene;
use super::{Api, World, fill, tokens};
use crate::Client;
use axum::Router;
use axum::extract::{Request, State};
use axum::routing::post;
use openseat_studio_auth::NewUser;
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::SESSION_COOKIE;
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const SKIP: &str = "OPENSEAT_SKIP_BROWSER_TESTS";
const HOST: &str = "studio.example.org";

/// A listener with TLS, because the cookies are for HTTPS only.
struct Tls(TcpListener, TlsAcceptor);

impl axum::serve::Listener for Tls {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // A browser gives up connections as it likes.
            if let Ok((stream, peer)) = self.0.accept().await
                && let Ok(stream) = self.1.accept(stream).await
            {
                return (stream, peer);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

#[allow(deprecated)] // As the server.
fn acceptor() -> TlsAcceptor {
    let made = rcgen::generate_simple_self_signed([HOST.to_owned()]).unwrap();
    let key = PrivateKeyDer::from_pem_slice(made.key_pair.serialize_pem().as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

/// Changes answers of the stand-in, and tells which changes it was asked for
/// since the last time.
async fn control(
    State(api): State<Api>,
    axum::Json(answers): axum::Json<Vec<(String, u16, Value)>>,
) -> axum::Json<Vec<Value>> {
    for (what, status, body) in answers {
        api.put(&what, status, body);
    }
    let changes = api.changes();
    api.asked.lock().unwrap().clear();
    let shown = |asked: &super::Asked| json!({"what": format!("{} {}", asked.method, asked.path), "body": asked.body});
    axum::Json(changes.iter().map(shown).collect())
}

fn skipped() -> bool {
    let skip = std::env::var(SKIP).is_ok_and(|v| v == "1");
    if skip {
        eprintln!("SKIPPED: {SKIP}=1, so nothing was checked in a browser.");
    }
    skip
}

async fn listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// AT-INTF-01-1 to -4 in a browser: with and without scripts, with the
/// keyboard alone, in the light and in the dark, and on a small screen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_intf_01_the_pages_in_a_browser() {
    if skipped() {
        return;
    }
    let (listener, port) = listener().await;
    let world = World::on(port).await;
    let sessions = fill(&world);
    tokens(&world);
    let limit = Error::of(ErrorCode::SessionLimitReached);
    let limit = openseat_studio_types::api::Problem::new(&limit, RequestId::new());
    let more = json!({"sessions": sessions, "limit": limit});
    drive(&world, listener, "pages.cjs", more, 12).await;
}

/// AT-INTF-03 in a browser: every page of the administrators in both
/// schemes and on small screens, the keyboard, and a change without a script.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_intf_03_the_pages_of_administrators_in_a_browser() {
    if skipped() {
        return;
    }
    let (listener, port) = listener().await;
    let world = World::on(port).await;
    // One browser is signed in just now, the other long ago.
    let new = NewUser {
        administrator: true,
        ..NewUser::local("adm")
    };
    let world = world.person(new).await;
    let scene = scene(&world);
    let more = json!({"bob": scene.bob, "event": scene.event, "sessions": scene.sessions,
        "stale": "c".repeat(43)});
    drive(&world, listener, "admin.cjs", more, 9).await;
}

/// Serves the pages of a world and runs a script against them.
async fn drive(world: &World, listener: TcpListener, script: &str, more: Value, steps: usize) {
    let port = listener.local_addr().unwrap().port();
    let client = Client {
        address: "192.0.2.7".parse().unwrap(),
        https: true,
    };
    // Its own address: the name of the Studio resolves in the browser only.
    let steering = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_at = format!("http://{}/", steering.local_addr().unwrap());
    let steer = Router::new()
        .route("/", post(control))
        .with_state(world.api.clone());
    let steer = tokio::spawn(async move { axum::serve(steering, steer).await.unwrap() });
    let router = world.router.clone().layer(axum::middleware::map_request(
        move |mut request: Request| async move {
            request.extensions_mut().insert(client);
            request.extensions_mut().insert(RequestId::new());
            request
        },
    ));
    let server = tokio::spawn(async move {
        axum::serve(Tls(listener, acceptor()), router)
            .await
            .unwrap();
    });
    let mut input = json!({
        "origin": format!("https://{HOST}:{port}"), "host": HOST,
        "cookie": {"name": SESSION_COOKIE, "value": world.cookie}, "control": control_at,
    });
    let more = more.as_object().unwrap().clone();
    input.as_object_mut().unwrap().extend(more);
    let script = format!("{}/tests/browser/{script}", env!("CARGO_MANIFEST_DIR"));
    let run = tokio::process::Command::new("node")
        .arg(script)
        .env("OPENSEAT_BROWSER_TEST", input.to_string())
        .kill_on_drop(true)
        .output();
    let output = run.await.unwrap_or_else(|e| {
        panic!("`node` could not be run ({e}). Install it with Playwright, or set {SKIP}=1.")
    });
    server.abort();
    steer.abort();
    let seen: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        let why = String::from_utf8_lossy(&output.stderr);
        panic!("The script gave no result; it needs Playwright, or set {SKIP}=1.\n{why}")
    });
    assert_eq!(seen["ok"], true, "{seen:#}");
    // A page that the policy refuses a part of says so on the console.
    assert_eq!(seen["complaints"], json!([]), "{seen:#}");
    assert_eq!(seen["steps"].as_array().unwrap().len(), steps, "{seen:#}");
}
