//! Real products behind the proxy. They are not a part of the repository, so
//! these tests run on demand, with the paths of the programs:
//!
//! ```text
//! STUDIO_TTYD=... STUDIO_CODE_SERVER=... cargo test --test products -- --ignored
//! ```
//!
//! The last one also needs Node.js with Playwright and its Chromium.

mod common;

use common::*;
use futures_util::{SinkExt, StreamExt};
use std::os::unix::process::CommandExt;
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
        // The editor is several processes, which outlive the first one where
        // only that is killed. They end in order at a SIGTERM; the group takes
        // what is left.
        let group = format!("-{}", self.child.id());
        for signal in ["-TERM", "-KILL"] {
            let _ = Command::new("kill").args([signal, "--", &group]).status();
            std::thread::sleep(Duration::from_secs(1));
        }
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
        .process_group(0)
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

/// AT-PRXY-02-5: the page of the editor in a browser, whose terminal prints
/// 200 MB (X-08).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs code-server, named by STUDIO_CODE_SERVER, and a browser"]
async fn an_editor_prints_much() {
    drive_an_editor(["200", "0", "0"]).await;
}

/// The page sends the text of a file of 30 MB in one message, and the editor
/// works on. With a limit of 16 MiB its socket ended here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs code-server, named by STUDIO_CODE_SERVER, and a browser"]
async fn an_editor_sends_a_message_of_thirty_megabytes() {
    drive_an_editor(["1", "0", "30"]).await;
}

/// `through-proxy.mjs` with its last three arguments.
async fn drive_an_editor(case: [&str; 3]) {
    let (studio, _, session, cookie) = opened().await;
    let editor = start(&studio, "STUDIO_CODE_SERVER", |socket, dir| {
        let settings = dir.join("data/User");
        std::fs::create_dir_all(&settings).unwrap();
        std::fs::create_dir(dir.join("work")).unwrap();
        std::fs::write(
            settings.join("settings.json"),
            r#"{"security.workspace.trust.enabled":false,"workbench.editorLargeFileConfirmation":500}"#,
        )
        .unwrap();
        let args = ["--auth", "none", "--disable-telemetry"];
        let mut args = args.map(str::to_owned).to_vec();
        args.extend(["--socket".into(), socket.to_owned()]);
        for (name, place) in [("--user-data-dir", "data"), ("--config", "c.yaml")] {
            args.extend([name.into(), dir.join(place).display().to_string()]);
        }
        args.push(dir.join("work").display().to_string());
        args
    })
    .await;
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../experiments/X-08/through-proxy.mjs"
    );
    let status = tokio::process::Command::new("node")
        .arg(script)
        .arg(studio.addr.to_string())
        .arg(session.host())
        .arg(editor.dir.join("work"))
        .args(case)
        .env("STUDIO_COOKIE", &cookie)
        .status()
        .await
        .unwrap();
    assert!(status.success());
}
