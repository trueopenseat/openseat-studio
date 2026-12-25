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
            ai_chat: false,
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

/// The rows of the kernel's tables for the TCP listeners and the abstract
/// sockets of these processes.
fn open_listeners(dir: &Path) -> Vec<String> {
    let sockets: Vec<String> = processes(dir)
        .iter()
        .flat_map(|(p, _)| std::fs::read_dir(p.join("fd")).into_iter().flatten())
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter_map(|l| Some(l.to_str()?.strip_prefix("socket:[")?.replace(']', "")))
        .collect();
    assert!(!sockets.is_empty());
    let rows = |table: &str| std::fs::read_to_string(table).unwrap_or_default();
    let tcp = rows("/proc/net/tcp") + &rows("/proc/net/tcp6");
    let tcp = tcp.lines().filter(|row| {
        let fields: Vec<&str> = row.split_whitespace().collect();
        fields.get(3) == Some(&"0A") && sockets.iter().any(|s| fields.get(9) == Some(&s.as_str()))
    });
    let unix = rows("/proc/net/unix");
    let unix = unix.lines().filter(|row| {
        let fields: Vec<&str> = row.split_whitespace().collect();
        fields.get(7).is_some_and(|name| name.starts_with('@'))
            && sockets.iter().any(|s| fields.get(6) == Some(&s.as_str()))
    });
    tcp.chain(unix).map(String::from).collect()
}

/// AT-TYPE-01-1 and AT-PRXY-04-1, the part of the agent:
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
    // A file of the person that would open the editor to the host.
    let config = host.home.join(".config/code-server");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config.yaml"),
        "bind-addr: 0.0.0.0:18080\nauth: password\npassword: x\n",
    )
    .unwrap();
    for dir in [host.home.join(".config"), config] {
        host.give(&dir, 0o700);
    }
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
    assert_eq!(open_listeners(&host.dir), Vec::<String>::new());
    let state = format!(
        "OPENSEAT_STUDIO_LOCAL_STATE={}",
        host_local_state(&host.home).display()
    );
    assert!(processes(&host.dir).iter().any(|(p, _)| {
        std::fs::read_to_string(p.join("environ")).is_ok_and(|e| e.split('\0').any(|v| v == state))
    }));
    channel.stop().await;
    channel.ended().await;
    assert_eq!(agent.exit().await.code(), Some(0));
    assert_eq!(of_host(&host.dir), Vec::<String>::new());
}

/// AT-TYPE-04-1, AT-TYPE-04-4 and AT-PRXY-04-1, the part of the agent: ttyd with tmux.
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

    assert_eq!(open_listeners(&host.dir), Vec::<String>::new());

    // The marks are cut in two, so that what is typed is not what is found.
    let ask = "echo PI''D=$$ $x $PWD.\r";
    let begin = format!("x=kept; {ask}(sleep 1; echo finis''hed) &\r");
    let shell = pid_in(&type_into(&channel, &socket, &begin, "PID=").await);
    // The page is loaded again.
    let seen = type_into(&channel, &socket, ask, "PID=").await;
    assert_eq!(pid_in(&seen), shell, "{seen}");
    // The server starts again.
    drop(channel);
    let mut channel = server.accept().await.welcome(&welcome(false)).await;
    channel.ready().await;
    let seen = type_into(&channel, &socket, ask, "finished").await;
    let work = host.home.join("work");
    assert!(
        seen.contains(&format!("PID={shell} kept {}", work.display())),
        "{seen}"
    );
    // A new shell follows one that the person ended.
    type_into(&channel, &socket, "echo la''st; exit\r", "last").await;
    until("the end of the shell", || !runs(shell)).await;
    let seen = type_into(&channel, &socket, ask, "PID=").await;
    assert_ne!(pid_in(&seen), shell);
    assert!(seen.contains(&format!("{}.", work.display())), "{seen}");
    assert!(!of_host(&host.dir).is_empty());

    let mut lines = channel
        .open(StreamTarget::Log {
            source: LogRing::Agent,
            tail_bytes: 1 << 20,
            follow: false,
        })
        .await
        .unwrap();
    assert!(!read_all(&mut lines).await.contains("PID"));
    channel.stop().await;
    channel.ended().await;
    assert_eq!(agent.exit().await.code(), Some(0));
    assert_eq!(of_host(&host.dir), Vec::<String>::new());
}

/// Types into the terminal of ttyd over a stream, as its page does, until
/// the text has come and the line after it is whole. Gives what came.
async fn type_into(channel: &Channel, socket: &Path, keys: &str, text: &str) -> String {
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
        while !seen
            .split_once(text)
            .is_some_and(|(_, rest)| rest.contains('\n'))
        {
            match page.next().await {
                Some(Ok(message)) => seen += &String::from_utf8_lossy(&message.into_data()),
                // A client of tmux that has ended ends the page.
                _ => break,
            }
        }
        assert!(seen.contains(text), "{seen}");
        seen
    })
    .await
}

fn pid_in(seen: &str) -> i32 {
    let (_, rest) = seen.split_once("PID=").unwrap();
    rest.split(' ').next().unwrap().parse().unwrap()
}
