//! The agent with the real products. A test is skipped with a message where
//! its product is not on the path; `OPENSEAT_STUDIO_TEST_PRODUCTS` names a
//! directory to look in first.

mod common;

use common::*;
use futures_util::{SinkExt, StreamExt};
use openseat_studio_types::agent::{AgentFrame, LogRing, PortListener, StreamTarget};
use openseat_studio_types::launcher::Plan;
use openseat_studio_types::session_type::{
    Definition, Resolution, gallery_value, host_local_state,
};
use std::path::{Path, PathBuf};
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

fn program(name: &str) -> Option<PathBuf> {
    let path = test_path();
    let found = std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file());
    if found.is_none() {
        eprintln!("skipped: {name} is not installed");
    }
    found
}

/// The plan that the server makes from the built-in definition.
fn plan(host: &Host, name: &str) -> Plan {
    let workspace = host.home.join("work");
    std::fs::create_dir(&workspace).unwrap();
    host.give(&workspace, 0o700);
    let definitions = Definition::built_in().unwrap();
    let definition = definitions.iter().find(|d| d.name == name).unwrap();
    definition
        .resolve(&Resolution {
            session_host: "abcdefghijklmnop.content.test",
            runtime_dir: &host.dir,
            home: &host.home,
            workspace: &workspace,
            shell: Path::new("/bin/bash"),
            local_state: &host_local_state(&host.home),
            gallery: Some(&gallery_value(None)),
            port: None,
        })
        .unwrap()
}

/// Every process that names this directory in its command.
fn of_host(dir: &Path) -> Vec<String> {
    processes(dir).into_iter().map(|(_, c)| c).collect()
}

fn processes(dir: &Path) -> Vec<(PathBuf, String)> {
    let dir = dir.display().to_string();
    std::fs::read_dir("/proc")
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter_map(|p| Some((std::fs::read(p.join("cmdline")).ok()?, p)))
        .map(|(c, p)| (p, String::from_utf8_lossy(&c).replace('\0', " ")))
        .filter(|(_, c)| c.contains(&dir))
        .collect()
}

/// The rows of the kernel's tables for the TCP listeners of these processes.
fn tcp_listeners(dir: &Path) -> Vec<String> {
    let sockets: Vec<String> = processes(dir)
        .iter()
        .flat_map(|(p, _)| std::fs::read_dir(p.join("fd")).into_iter().flatten())
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter_map(|l| Some(l.to_str()?.strip_prefix("socket:[")?.replace(']', "")))
        .collect();
    assert!(!sockets.is_empty());
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .flat_map(|t| {
            std::fs::read_to_string(t)
                .unwrap_or_default()
                .lines()
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|row| {
            let fields: Vec<&str> = row.split_whitespace().collect();
            fields.get(3) == Some(&"0A")
                && sockets.iter().any(|s| fields.get(9) == Some(&s.as_str()))
        })
        .collect()
}

/// AT-TYPE-01-1, AT-TYPE-04-1, -2 and AT-PRXY-04-1, the part of the agent:
/// code-server as the built-in definition starts it.
#[tokio::test]
async fn code_server_on_its_private_socket() {
    if program("code-server").is_none() {
        return;
    }
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let plan = plan(&host, "code-server");
    let mut channel = server.admit(plan).await;
    channel.ready().await;
    let socket = host.product_socket();
    let page = channel.get(unix(&socket), "/healthz").await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    if is_root() {
        assert!(connect_as_other(&socket).is_err());
    }
    channel
        .frame("the socket among the listeners", |f| match f {
            AgentFrame::Ports(p) => p
                .listeners
                .iter()
                .any(|l| matches!(l, PortListener::Unix { path } if *path == socket))
                .then_some(()),
            _ => None,
        })
        .await;
    // The product itself has no port. The report cannot show it: other
    // programs of the same account may run on this machine.
    assert_eq!(tcp_listeners(&host.dir), Vec::<String>::new());
    channel.stop().await;
    channel.ended().await;
    assert_eq!(agent.exit().await.code(), Some(0));
    assert_eq!(of_host(&host.dir), Vec::<String>::new());
}

/// AT-TYPE-01-1, -3 and AT-TYPE-04-1, the part of the agent: ttyd with tmux.
/// The shell outlives the browser's connection and ends with the session.
#[tokio::test]
async fn ttyd_with_tmux_on_its_private_socket() {
    if program("ttyd").is_none() || program("tmux").is_none() {
        return;
    }
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let socket = host.product_socket();
    let plan = plan(&host, "terminal");
    let mut channel = server.admit(plan).await;
    channel.ready().await;
    if is_root() {
        assert!(connect_as_other(&socket).is_err());
    }

    type_into(&channel, &socket, "x=kept; echo fir''st $x\r", "first kept").await;
    // Another connection, as after a sleep of the laptop: the same shell.
    type_into(&channel, &socket, "echo sec''ond $x\r", "second kept").await;
    assert!(!of_host(&host.dir).is_empty());

    let mut lines = channel
        .open(StreamTarget::Log {
            source: LogRing::Agent,
            tail_bytes: 1 << 20,
            follow: false,
        })
        .await
        .unwrap();
    assert!(!read_all(&mut lines).await.contains("kept"));
    channel.stop().await;
    channel.ended().await;
    assert_eq!(agent.exit().await.code(), Some(0));
    assert_eq!(of_host(&host.dir), Vec::<String>::new());
}

/// Types into the terminal of ttyd over a stream, as its page does, until
/// the text has come.
async fn type_into(channel: &Channel, socket: &Path, keys: &str, text: &str) {
    let stream = channel.open(unix(socket)).await.unwrap();
    let mut request = "ws://localhost/ws".into_client_request().unwrap();
    let headers = request.headers_mut();
    headers.insert("sec-websocket-protocol", "tty".parse().unwrap());
    headers.insert("origin", "http://localhost".parse().unwrap());
    let (mut page, _) = client_async(request, stream).await.unwrap();
    let hello = r#"{"AuthToken":"","columns":100,"rows":30}"#;
    page.send(Message::binary(hello.as_bytes().to_vec()))
        .await
        .unwrap();
    // The shell reads what is typed before its prompt too.
    page.send(Message::binary(format!("0{keys}").into_bytes()))
        .await
        .unwrap();
    within(text, async {
        let mut seen = String::new();
        while !seen.contains(text) {
            let message = page.next().await.unwrap().unwrap();
            seen += &String::from_utf8_lossy(&message.into_data());
        }
    })
    .await;
}
