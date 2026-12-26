//! A session that runs on the whole server. A client that speaks the side of
//! the agent stands where the program of a session would.

use super::{Person, Reply, Studio, browser, exchange};
use futures_util::{SinkExt, StreamExt};
use openseat_studio_agent::channel::{
    ChannelStream, Mux, Role, VERSION, WsByteStream, read_body, read_control, websocket_config,
    write_all, write_control,
};
use openseat_studio_server::agents::Events;
use openseat_studio_types::agent::{
    AgentFrame, Hello, ListenerRole, PortListener, PortsReport, ReadyReport, Seq, ServerFrame,
    StreamOpen, StreamResult, StreamTarget,
};
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::time::Clock;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UnixStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

pub const SESSIONS: &str = "/api/v1/sessions";
const MAX: usize = 256 * 1024;

/// Waits for something that the server does by itself.
pub async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..1000 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("it did not happen: {what}");
}

pub fn start_body() -> Value {
    json!({
        "session_type": "terminal",
        "environment": { "kind": "preset", "name": "team" },
        "resource_profile": "small",
    })
}

pub struct Running {
    pub id: SessionId,
    pub handle: Handle,
    pub agent: JoinHandle<()>,
}

impl Running {
    pub fn path(&self, more: &str) -> String {
        format!("{SESSIONS}/{}{more}", self.id)
    }
}

pub async fn state(studio: &Studio, who: &Person, id: SessionId) -> String {
    let path = format!("{SESSIONS}/{id}");
    let reply = studio.ask(browser(who, "GET", &path)).await;
    match reply.status {
        200 => reply.json()["state"].as_str().unwrap().to_owned(),
        status => format!("{status}"),
    }
}

/// Takes a session from its start to `running`.
pub async fn run(studio: &Studio, who: &Person) -> Running {
    let ask = browser(who, "POST", SESSIONS).with(start_body());
    let reply = studio.ask(ask).await;
    assert_eq!(reply.status, 202, "{}", reply.text);
    follow(studio, who, &reply).await
}

pub async fn follow(studio: &Studio, who: &Person, started: &Reply) -> Running {
    let started = started.json();
    let id: SessionId = serde_json::from_value(started["id"].clone()).unwrap();
    let handle: Handle = serde_json::from_value(started["handle"].clone()).unwrap();
    let object = handle.object_name(1);
    until("the start on the host", async || {
        studio.host.placed_token(&object).is_some()
    })
    .await;
    // The endpoint compares the account of the socket, which is that of this
    // test and not that of the invented host.
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
    let sql = format!(
        "UPDATE session_objects SET identity = json_set(identity, '$.uid', {uid})
         WHERE session_id = '{id}'"
    );
    studio.store.seed(Box::leak(sql.into())).await.unwrap();
    let token = studio.host.placed_token(&object).unwrap();
    let agent = tokio::spawn(agent(studio, id, handle.clone(), &token).await);
    until("running", async || {
        state(studio, who, id).await == "running"
    })
    .await;
    Running { id, handle, agent }
}

/// The side of the agent: it is ready at once, and every data stream leads to
/// a product that says which path it was asked for.
pub async fn agent(
    studio: &Studio,
    id: SessionId,
    handle: Handle,
    token: &str,
) -> impl Future<Output = ()> + Send + 'static {
    let request = http::Request::get("ws://localhost/api/v1/agent/connect")
        .header("Host", "localhost")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Protocol", "openseat-studio-agent.v1")
        .header("Authorization", format!("Bearer {token}"))
        .body(())
        .unwrap();
    let stream = UnixStream::connect(studio.dir.join("agent.sock"))
        .await
        .unwrap();
    let config = Some(websocket_config(MAX));
    let (socket, _) = tokio_tungstenite::client_async_with_config(request, stream, config)
        .await
        .unwrap();
    let started_at = studio.time.now();
    async move {
        let (mux, mut inbound) = Mux::start(WsByteStream::new(socket, MAX), Role::Agent, 256);
        let mut control = mux.open().await.unwrap();
        let hello = Hello {
            protocol_versions: vec![1],
            agent_version: "0.1.0".into(),
            session_id: id,
            generation: 1,
            handle,
            started_at,
            has_plan: false,
            features: Vec::new(),
        };
        say(&mut control, AgentFrame::Hello(hello)).await;
        loop {
            tokio::select! {
                frame = read_control::<ServerFrame, _>(&mut control) => match frame {
                    Ok(ServerFrame::Plan(_)) => {
                        let ready = ReadyReport { seq: 1, since: started_at, detail: String::new() };
                        say(&mut control, AgentFrame::Ready(ready)).await;
                        say(&mut control, AgentFrame::Heartbeat(Seq { seq: 2 })).await;
                    }
                    Ok(ServerFrame::Close(_)) | Err(_) => return,
                    Ok(_) => {}
                },
                stream = inbound.recv() => match stream {
                    Some(stream) => { tokio::spawn(product(stream)); }
                    None => return,
                },
            }
        }
    }
}

/// What the agent reports to listen in the session.
pub async fn listens(studio: &Studio, session: &Running, listeners: Vec<PortListener>) {
    let report = AgentFrame::Ports(PortsReport { seq: 0, listeners });
    let life = &studio.app.lifecycle;
    life.reported(session.id, 1, report).await.unwrap();
}

/// A program that listens on the loopback address.
pub fn on(port: u16) -> PortListener {
    PortListener::Tcp {
        address: "127.0.0.1".parse().unwrap(),
        port,
        role: ListenerRole::Program,
    }
}

pub async fn say(control: &mut ChannelStream, frame: AgentFrame) {
    let _ = write_control(control, &frame).await;
}

/// Answers one request with its first line and its cookies, or repeats the
/// messages of a WebSocket.
pub async fn product(mut stream: ChannelStream) {
    let open = StreamOpen::decode(&read_body(&mut stream).await.unwrap()).unwrap();
    let who = match open.target {
        StreamTarget::Tcp { port, .. } => format!("port {port}"),
        _ => "the product".to_owned(),
    };
    let ok = StreamResult::OPEN.encode(VERSION).unwrap();
    write_all(&mut stream, &ok).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => return,
        }
    }
    let head = String::from_utf8(head).unwrap();
    let key = head.lines().find_map(|l| {
        let (name, value) = l.split_once(':')?;
        let key = name.eq_ignore_ascii_case("sec-websocket-key");
        key.then(|| value.trim())
    });
    if let Some(key) = key {
        let accept = derive_accept_key(key.as_bytes());
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        write_all(&mut stream, answer.as_bytes()).await.unwrap();
        let mut socket = WebSocketStream::from_raw_socket(stream, WsRole::Server, None).await;
        while let Some(Ok(message)) = socket.next().await {
            if message.is_text() {
                let _ = socket.send(message).await;
            }
        }
        return;
    }
    let seen: String = head
        .lines()
        .filter(|l| l.starts_with("GET ") || l.to_ascii_lowercase().starts_with("cookie"))
        .collect();
    let body = format!("{who} saw {seen}");
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = write_all(&mut stream, answer.as_bytes()).await;
}

/// A browser: one cookie jar for each host, over real connections.
#[derive(Default)]
pub struct Jar(pub Vec<(String, String)>);

impl Jar {
    pub fn header(&self, host: &str) -> String {
        let cookies: Vec<_> = self
            .0
            .iter()
            .filter(|(h, _)| h == host)
            .map(|(_, c)| c.as_str())
            .collect();
        match cookies.is_empty() {
            true => String::new(),
            false => format!("Cookie: {}\r\n", cookies.join("; ")),
        }
    }

    pub fn keep(&mut self, host: &str, answer: &str) {
        for line in answer.split("\r\n\r\n").next().unwrap().lines() {
            if let Some(cookie) = line.strip_prefix("set-cookie: ") {
                let pair = cookie.split(';').next().unwrap();
                let name = pair.split_once('=').unwrap().0.to_owned() + "=";
                self.0.retain(|(h, c)| h != host || !c.starts_with(&name));
                if !cookie.contains("Max-Age=0") {
                    self.0.push((host.to_owned(), pair.to_owned()));
                }
            }
        }
    }

    /// Goes to an address and follows where it leads.
    pub async fn go(&mut self, studio: &Studio, address: &str) -> (Vec<String>, String) {
        self.go_by(studio.address, address).await
    }

    /// The same by way of the server that listens at `server`.
    pub async fn go_by(&mut self, server: SocketAddr, address: &str) -> (Vec<String>, String) {
        let (mut address, mut way) = (address.to_owned(), Vec::new());
        for _ in 0..10 {
            let rest = address.strip_prefix("https://").unwrap();
            let (host, path) = rest.split_once('/').unwrap();
            way.push(format!("{host}/{}", path.split('?').next().unwrap()));
            let stream = TcpStream::connect(server).await.unwrap();
            let answer = exchange(stream, &format!(
                    "GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\
                     X-Forwarded-Proto: https\r\nAccept: text/html\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n{}\r\n",
                    self.header(host)
                ))
                .await;
            self.keep(host, &answer);
            match answer.lines().find_map(|l| l.strip_prefix("location: ")) {
                Some(to) if to.starts_with('/') => address = format!("https://{host}{to}"),
                Some(to) => address = to.to_owned(),
                None => return (way, answer),
            }
        }
        panic!("the browser goes round in circles: {way:?}");
    }
}
