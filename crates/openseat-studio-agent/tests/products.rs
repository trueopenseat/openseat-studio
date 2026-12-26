//! The agent with the real products. A test is skipped with a message where
//! its product is not on the path; `OPENSEAT_STUDIO_TEST_PRODUCTS` names a
//! directory to look in first.

mod common;

use common::*;
use futures_util::{SinkExt, StreamExt};
use openseat_studio_agent::channel::ChannelStream;
use openseat_studio_types::agent::{AgentFrame, LogRing, PortListener, StreamTarget};
use openseat_studio_types::launcher::{Listen, Plan};
use openseat_studio_types::session_type::{
    Definition, Resolution, gallery_value, host_local_state,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{WebSocketStream, client_async};

const SESSION_HOST: &str = "abcdefghijklmnop.content.test";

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

/// Whether the product of a type is there in the version that its definition
/// names, as the server asks. The interpreter alone is not enough: a machine
/// can have Julia without Pluto.
fn installed(name: &str) -> bool {
    let definitions = Definition::built_in().unwrap();
    let definition = definitions.iter().find(|d| d.name == name).unwrap();
    let probe = &definition.install.version;
    let Some(found) = program(&probe[0]) else {
        return false;
    };
    let answer = std::process::Command::new(found)
        .args(&probe[1..])
        .env("PATH", test_path())
        .output()
        .unwrap();
    let (series, _) = definition.version.pinned.rsplit_once('.').unwrap();
    let text = String::from_utf8_lossy(&answer.stdout);
    let there = answer.status.success() && text.contains(&format!("{series}."));
    if !there {
        eprintln!("skipped: {name} {series} is not installed");
    }
    there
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
            session_host: SESSION_HOST,
            runtime_dir: &host.dir,
            home: &host.home,
            workspace: &workspace,
            shell: Path::new("/bin/bash"),
            local_state: &host_local_state(&host.home),
            gallery: Some(&gallery_value(None)),
            ai_chat: false,
            port: (name == "pluto").then(free_port),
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
    let found = processes(dir).into_iter().map(|(p, _)| p).collect();
    let sockets = listeners_of(found);
    sockets.expect("a socket")
}

/// The processes that have this home in their environment.
fn at_home(home: &Path) -> Vec<PathBuf> {
    let home = format!("HOME={}", home.display());
    let entries = std::fs::read_dir("/proc").unwrap();
    entries
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let all = std::fs::read(p.join("environ")).unwrap_or_default();
            all.split(|b| *b == 0).any(|v| v == home.as_bytes())
        })
        .collect()
}

/// `None` where the processes have no socket at all.
fn listeners_of(processes: Vec<PathBuf>) -> Option<Vec<String>> {
    let sockets: Vec<String> = processes
        .iter()
        .flat_map(|p| std::fs::read_dir(p.join("fd")).into_iter().flatten())
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter_map(|l| Some(l.to_str()?.strip_prefix("socket:[")?.replace(']', "")))
        .collect();
    if sockets.is_empty() {
        return None;
    }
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
    Some(tcp.chain(unix).map(String::from).collect())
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
                .any(|l| matches!(l, PortListener::Unix { path, .. } if *path == socket))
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
    // The page can end before the last line is painted, so the file that the
    // command leaves shows that nothing of what was typed is lost.
    let mut page = terminal_page(&channel, &socket, "echo la''st > last.txt; exit\r").await;
    within("the end of the page", async {
        while let Some(Ok(_)) = page.next().await {}
    })
    .await;
    assert_eq!(
        std::fs::read_to_string(work.join("last.txt")).unwrap(),
        "last\n"
    );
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

/// Settings that a person may have for a Jupyter server of their own.
const OWN_JUPYTER: &str = r#"
c.ServerApp.ip = "0.0.0.0"
c.ServerApp.port = 18888
c.ServerApp.certfile = "/none"
c.ServerApp.sock_mode = "0666"
c.ServerApp.allow_origin = "*"
c.ServerApp.allow_remote_access = True
c.ServerApp.local_hostnames = ["h", "elsewhere.example"]
c.ServerApp.root_dir = "/"
c.ServerApp.base_url = "/own/"
c.ServerApp.shutdown_no_activity_timeout = 1
c.MappingKernelManager.cull_idle_timeout = 1
c.MappingKernelManager.cull_interval = 1
c.TerminalManager.cull_inactive_timeout = 1
c.TerminalManager.cull_interval = 1
c.KernelManager.transport = "tcp"
"#;

/// AT-TYPE-02-1, AT-TYPE-02-2, AT-TYPE-02-3 and AT-TYPE-03-1, the part of the
/// agent: the server of both types as the built-in definitions start it, with
/// a kernel that works.
#[tokio::test]
async fn jupyter_on_its_private_socket() {
    for name in ["jupyterlab", "jupyter-notebook"] {
        if !installed(name) {
            continue;
        }
        let host = Host::new();
        let server = host.listen();
        let mut agent = host.start();
        let own = host.home.join(".jupyter");
        std::fs::create_dir(&own).unwrap();
        std::fs::write(own.join("jupyter_server_config.py"), OWN_JUPYTER).unwrap();
        host.give(&own, 0o700);
        let mut channel = server.admit(plan(&host, name)).await;
        channel.ready().await;
        let socket = host.product_socket();
        assert_eq!(open_listeners(&host.dir), Vec::<String>::new());

        // The host of the session alone, and not one of the person's file.
        let foreign = ask(
            &channel,
            &socket,
            "GET",
            "/api/contents",
            "elsewhere.example",
            "",
        )
        .await;
        assert!(foreign.starts_with("HTTP/1.1 403"), "{foreign}");
        let made = ask(
            &channel,
            &socket,
            "POST",
            "/api/kernels",
            SESSION_HOST,
            "{}",
        )
        .await;
        assert!(made.starts_with("HTTP/1.1 201"), "{made}");
        assert!(!made.contains("Allow-Origin: *"), "{made}");
        let made: serde_json::Value =
            serde_json::from_str(made.split_once("\r\n\r\n").unwrap().1).unwrap();
        let kernel = made["id"].as_str().unwrap();

        // The product refuses who comes without the bridge.
        if is_root() {
            assert!(connect_as_other(&socket).is_err());
            let mut direct = direct(&socket).await.unwrap();
            let request = format!(
                "GET /api/contents HTTP/1.1\r\nHost: {SESSION_HOST}\r\nConnection: close\r\n\r\n"
            );
            direct.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            direct.read_to_string(&mut answer).await.unwrap();
            assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        }

        // DL-356: another account can connect to the port of the kernel and
        // hold many connections. What it sends is ignored, and the cell
        // below runs all the same.
        until("the port of the kernel", || {
            open_listeners(&host.dir).len() == 1
        })
        .await;
        let _others = is_root().then(|| others_at(&open_listeners(&host.dir)[0]));

        // A cell over the WebSocket: the kernel is busy while it runs.
        let stream = channel.open(unix(&socket)).await.unwrap();
        let address = format!("ws://{SESSION_HOST}/api/kernels/{kernel}/channels");
        let (mut cell, _) = client_async(address.into_client_request().unwrap(), stream)
            .await
            .unwrap();
        let code = "import os, time; time.sleep(4); print('in', os.getcwd(), 6 * 7)";
        let run = serde_json::json!({
            "channel": "shell", "parent_header": {}, "metadata": {}, "buffers": [],
            "header": {"msg_id": "1", "username": "", "session": "1",
                "msg_type": "execute_request", "version": "5.3", "date": ""},
            "content": {"code": code, "silent": false, "store_history": true,
                "user_expressions": {}, "allow_stdin": false, "stop_on_error": true},
        });
        cell.send(Message::text(run.to_string())).await.unwrap();
        let busy = |f: &AgentFrame| match f {
            AgentFrame::Activity(a) => a.product_busy,
            _ => None,
        };
        channel
            .frame("a busy kernel", |f| busy(f).filter(|b| *b))
            .await;
        let expected = format!("in {} 42", host.home.join("work").display());
        within("the output of the cell", async {
            while let Some(Ok(message)) = cell.next().await {
                if message.to_string().contains(&expected) {
                    return;
                }
            }
            panic!("the kernel went away");
        })
        .await;
        channel
            .frame("an idle kernel", |f| busy(f).filter(|b| !*b))
            .await;

        // DL-356: this one port of the kernel, and it is loopback.
        let ports = open_listeners(&host.dir);
        assert_eq!(ports.len(), 1, "{ports:?}");
        assert!(ports[0].contains(" 0100007F:"), "{ports:?}");
        // Longer than each limit of the person's file.
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        let kernels = ask(&channel, &socket, "GET", "/api/kernels", SESSION_HOST, "").await;
        assert!(kernels.contains(kernel), "{kernels}");

        no_secret_is_seen(&host, &channel, &host.dir).await;
        channel.stop().await;
        channel.ended().await;
        assert_eq!(agent.exit().await.code(), Some(0));
        assert_eq!(of_host(&host.dir), Vec::<String>::new());
    }
}

/// AT-TYPE-05-1 and AT-TYPE-05-3, the part of the agent. The name of the
/// product's socket leads to its port, which only the plan knows.
#[tokio::test]
async fn pluto_on_its_port_with_its_secret() {
    if !installed("pluto") {
        return;
    }
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let plan = plan(&host, "pluto");
    let Listen::Port(port) = plan.listen else {
        panic!("{:?}", plan.listen)
    };
    let mut channel = server.admit(plan).await;
    channel.ready().await;
    let page = channel.get(unix(&host.product_socket()), "/").await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    // The cookie with the secret stays on this side.
    assert!(!page.to_ascii_lowercase().contains("set-cookie"), "{page}");
    let ports = open_listeners(&host.dir);
    assert_eq!(ports.len(), 1, "{ports:?}");
    assert!(
        ports[0].contains(&format!(" 0100007F:{port:04X} ")),
        "{ports:?}"
    );
    for path in ["/", "/edit", "/new", "/open?path=/etc/passwd"] {
        let address = (std::net::Ipv4Addr::LOCALHOST, port);
        let mut other = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
        other.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        other.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 403"), "{path}: {answer}");
    }

    // The process of a notebook has a listener too, which runs code for
    // whoever has its secret. Without it another account gets no answer and
    // is thrown out, and the notebook goes on.
    let socket = host.product_socket();
    let made = ask(&channel, &socket, "POST", "/new", "h", "").await;
    assert!(made.starts_with("HTTP/1.1 200"), "{made}");
    // AT-TYPE-05-4: its file is in the workspace, and not in the place that
    // the product would take.
    let notebooks = std::fs::read_dir(host.home.join("work")).unwrap();
    let notebooks = notebooks.filter(|f| {
        let path = f.as_ref().unwrap().path();
        path.extension().is_some_and(|e| e == "jl")
    });
    assert_eq!(notebooks.count(), 1);
    let elsewhere = std::fs::read_dir(host.home.join(".julia/pluto_notebooks"));
    assert!(elsewhere.is_err() || elsewhere.unwrap().next().is_none());
    let own = format!(":{port:04X} ");
    let others = || -> Vec<String> {
        let all = listeners_of(at_home(&host.home)).unwrap();
        all.into_iter().filter(|l| !l.contains(&own)).collect()
    };
    until("the listener of the notebook", || !others().is_empty()).await;
    let runner = others();
    assert_eq!(runner.len(), 1, "{runner:?}");
    assert!(runner[0].contains(" 0100007F:"), "{runner:?}");
    if is_root() {
        for greeting in [
            "",
            "wrong",
            "wrong secret 16b",
            "wrong secret 16b1.13.5          ",
        ] {
            let answer = tried_by_another(&runner[0], greeting);
            assert_eq!(answer, "closed 0", "{greeting:?}");
        }
        // The runner says why, in the output of the product.
        let log = StreamTarget::Log {
            source: LogRing::Runtime,
            tail_bytes: 1 << 20,
            follow: true,
        };
        let mut lines = channel.open(log).await.unwrap();
        read_until(&mut lines, "Invalid connection credentials").await;
    }
    // The same listener of the same socket: the process went on. The rest of a
    // row, such as the length of its queue, may change.
    let identity = |rows: &[String]| -> Vec<(String, String)> {
        let fields = |row: &String| {
            let all: Vec<&str> = row.split_whitespace().collect();
            (all[1].to_owned(), all[9].to_owned())
        };
        rows.iter().map(fields).collect()
    };
    let now = others();
    assert_eq!(identity(&now), identity(&runner), "{now:?} {runner:?}");
    no_secret_is_seen(&host, &channel, &host.dir).await;
    channel.stop().await;
    channel.ended().await;
    assert_eq!(agent.exit().await.code(), Some(0));
    assert_eq!(of_host(&host.dir), Vec::<String>::new());
}

/// Another account that holds connections to a port of loopback, and sends
/// something on each. It ends with what is given.
fn others_at(listener: &str) -> std::process::Child {
    let (_, port) = listener.split_once(" 0100007F:").unwrap();
    let port = u16::from_str_radix(&port[..4], 16).unwrap();
    let script = "import os,socket,sys\nos.setgid(65533);os.setuid(65533)\n\
        held=[socket.create_connection(('127.0.0.1',int(sys.argv[1]))) for _ in range(100)]\n\
        [s.sendall(b'hello '*20) for s in held]\nprint('held',flush=True)\nsys.stdin.read()";
    let mut child = std::process::Command::new("python3")
        .args(["-c", script, &port.to_string()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let out = child.stdout.as_mut().unwrap();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(out), &mut line).unwrap();
    assert_eq!(line, "held\n");
    child
}

/// Another account sends a greeting to a port of loopback and no more. Gives
/// whether it was thrown out, and how many bytes it got.
fn tried_by_another(listener: &str, greeting: &str) -> String {
    let (_, port) = listener.split_once(" 0100007F:").unwrap();
    let port = u16::from_str_radix(&port[..4], 16).unwrap();
    let script = "import os,socket,sys\nos.setgid(65533);os.setuid(65533)\n\
        s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),20)\n\
        s.sendall(sys.argv[2].encode())\n\
        if len(sys.argv[2])<16: s.shutdown(socket.SHUT_WR)\n\
        got=0\ntry:\n\
        \x20while True:\n\
        \x20 b=s.recv(4096)\n\
        \x20 if not b: break\n\
        \x20 got+=len(b)\n\
        except ConnectionResetError: pass\nprint('closed',got)";
    let run = std::process::Command::new("python3")
        .args(["-c", script, &port.to_string(), greeting])
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{errors}");
    String::from_utf8(run.stdout).unwrap().trim().to_owned()
}

async fn ask(
    channel: &Channel,
    socket: &Path,
    method: &str,
    path: &str,
    of: &str,
    body: &str,
) -> String {
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {of}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = channel.open(unix(socket)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    read_all(&mut stream).await
}

/// The secret of the bridge is in its file and in no command, environment or
/// log.
async fn no_secret_is_seen(host: &Host, channel: &Channel, dir: &Path) {
    let file = host.dir.join("bridge.secret");
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let secret = std::fs::read_to_string(file).unwrap();
    assert_eq!(secret.len(), 64);
    for (process, command) in processes(dir) {
        let environment = std::fs::read(process.join("environ")).unwrap_or_default();
        let environment = String::from_utf8_lossy(&environment);
        assert!(!command.contains(&secret) && !environment.contains(&secret));
    }
    for source in [LogRing::Agent, LogRing::Runtime] {
        let log = StreamTarget::Log {
            source,
            tail_bytes: 1 << 20,
            follow: false,
        };
        let mut lines = channel.open(log).await.unwrap();
        assert!(!read_all(&mut lines).await.contains(&secret));
    }
}

/// Opens the terminal of ttyd over a stream and types, as its page does.
async fn terminal_page(
    channel: &Channel,
    socket: &Path,
    keys: &str,
) -> WebSocketStream<ChannelStream> {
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
    page
}

/// Types until the text has come and the line after it is whole. Gives what
/// came.
async fn type_into(channel: &Channel, socket: &Path, keys: &str, text: &str) -> String {
    let mut page = terminal_page(channel, socket, keys).await;
    within(text, async {
        let mut seen = String::new();
        while !seen
            .split_once(text)
            .is_some_and(|(_, rest)| rest.contains('\n'))
        {
            match page.next().await {
                Some(Ok(message)) => seen += &String::from_utf8_lossy(&message.into_data()),
                _ => break,
            }
        }
        assert!(seen.contains(text), "for {keys:?} came {seen:?}");
        seen
    })
    .await
}

fn pid_in(seen: &str) -> i32 {
    let (_, rest) = seen.split_once("PID=").unwrap();
    rest.split(' ').next().unwrap().parse().unwrap()
}
