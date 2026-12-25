//! Real products behind the proxy. They are not a part of the repository, so
//! these tests run on demand, with the paths of the programs:
//!
//! ```text
//! STUDIO_TTYD=... STUDIO_CODE_SERVER=... cargo test --test products -- --ignored
//! ```

mod common;

use common::*;
use futures_util::{SinkExt, StreamExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

/// A running product, with a directory of its own.
struct Program {
    child: Child,
    dir: PathBuf,
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts the program that the variable names, and has the Studio use it.
async fn start(
    studio: &Studio,
    variable: &str,
    args: impl Fn(&str, &Path) -> Vec<String>,
) -> Program {
    let program = std::env::var(variable).expect(variable);
    let id = openseat_studio_types::id::RequestId::new();
    let dir = std::env::temp_dir().join(format!("sp-{id}"));
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("p.sock");
    let child = Command::new(program)
        .args(args(socket.to_str().unwrap(), &dir))
        .env("HOME", &dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let program = Program { child, dir };
    for _ in 0..600 {
        if tokio::net::UnixStream::connect(&socket).await.is_ok() {
            studio.product.manner.lock().unwrap().socket = Some(socket);
            return program;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the product does not listen");
}

/// The page, and a command typed into its terminal.
#[tokio::test]
#[ignore = "needs the program ttyd, named by STUDIO_TTYD"]
async fn a_terminal_works() {
    let (studio, _, session, cookie) = opened().await;
    let _ttyd = start(&studio, "STUDIO_TTYD", |socket, _| {
        ["-i", socket, "-W", "-O", "sh"].map(str::to_owned).to_vec()
    })
    .await;
    let page = get(&session.host(), "/").browser().cookie(&cookie);
    let page = page.send(&studio).await;
    assert_eq!(page.status, 200);
    assert!(page.complete && String::from_utf8_lossy(&page.body).contains("ttyd"));

    let call = upgrade(&session, "/ws", &cookie)
        .header("Sec-WebSocket-Protocol", "tty")
        .header("Sec-WebSocket-Extensions", "permessage-deflate");
    let (reply, stream) = shake(&studio, call).await;
    assert_eq!(reply.status, 101);
    assert_eq!(reply.header("sec-websocket-protocol"), Some("tty"));
    assert_eq!(reply.header("sec-websocket-extensions"), None);
    let mut socket = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    let hello = r#"{"AuthToken":"","columns":80,"rows":24}"#;
    socket.send(Message::binary(hello)).await.unwrap();
    socket
        .send(Message::binary("0echo $((6*7))x\n"))
        .await
        .unwrap();
    let answer = async {
        let mut seen = String::new();
        while !seen.contains("42x") {
            let message = socket.next().await.unwrap().unwrap();
            seen.push_str(&String::from_utf8_lossy(&message.into_data()));
        }
    };
    tokio::time::timeout(Duration::from_secs(20), answer)
        .await
        .unwrap();
}

/// The page of the editor, and the socket of its server.
#[tokio::test]
#[ignore = "needs code-server, named by STUDIO_CODE_SERVER"]
async fn an_editor_works() {
    let (studio, _, session, cookie) = opened().await;
    let _editor = start(&studio, "STUDIO_CODE_SERVER", |socket, dir| {
        let data = dir.join("data").display().to_string();
        let args = [
            "--auth",
            "none",
            "--socket",
            socket,
            "--user-data-dir",
            &data,
        ];
        args.map(str::to_owned).to_vec()
    })
    .await;
    let page = get(&session.host(), "/").browser().cookie(&cookie);
    let mut page = page.send(&studio).await;
    if let Some(to) = page.header("location") {
        let to = to.strip_prefix('.').unwrap_or(to).to_owned();
        page = get(&session.host(), &to)
            .browser()
            .cookie(&cookie)
            .send(&studio)
            .await;
    }
    assert_eq!(page.status, 200, "{page:?}");
    let text = String::from_utf8_lossy(&page.body).into_owned();
    assert!(page.complete && text.contains("workbench"));
    let path = "/?reconnectionToken=0c0b2f4e-0000-4000-8000-000000000001\
                &reconnection=false&skipWebSocketFrames=false";
    let (reply, stream) = shake(&studio, upgrade(&session, path, &cookie)).await;
    assert_eq!(reply.status, 101);
    let mut socket = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    // A frame of its protocol: a control message, 13 bytes of head, `auth`.
    let auth = br#"{"type":"auth","auth":"00000000000000000000","data":""}"#;
    let mut frame = vec![2, 0, 0, 0, 1, 0, 0, 0, 0];
    frame.extend_from_slice(&u32::try_from(auth.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(auth);
    socket.send(Message::binary(frame)).await.unwrap();
    let answer = async {
        loop {
            let message = socket.next().await.unwrap().unwrap();
            if String::from_utf8_lossy(&message.into_data()).contains("\"sign\"") {
                return;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), answer)
        .await
        .unwrap();
}
