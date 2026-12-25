//! Stands for the server: joins the client's WebSocket to an `ssh` stream of
//! the agent channel. It admits everybody; the checks before it are no part of
//! this experiment.

use futures_util::{SinkExt, StreamExt};
use openseat_studio_agent::channel::{Mux, Role, open_stream};
use openseat_studio_types::agent::{MAX_STREAMS, StreamOpen, StreamTarget};
use openseat_studio_types::id::RequestId;
use session_ssh::{bytes_of, ws_config};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone)]
struct Agent {
    mux: Mux,
    host_key: String,
    user: String,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let address = std::env::args().nth(1).ok_or("usage: studio ADDRESS")?;
    let listener = TcpListener::bind(address).await?;
    let agent = Arc::new(Mutex::new(None));
    loop {
        let (tcp, _) = listener.accept().await?;
        let agent = Arc::clone(&agent);
        tokio::spawn(async move {
            if let Err(error) = serve(tcp, agent).await {
                eprintln!("studio: {error}");
            }
        });
    }
}

async fn serve(tcp: TcpStream, slot: Arc<Mutex<Option<Agent>>>) -> Result<(), Error> {
    tcp.set_nodelay(true)?;
    let mut path = String::new();
    #[allow(clippy::result_large_err)]
    let note = |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
        path = request.uri().path().to_owned();
        Ok(response)
    };
    let mut socket =
        tokio_tungstenite::accept_hdr_async_with_config(tcp, note, Some(ws_config())).await?;
    if path == "/agent" {
        let (mux, mut inbound) = Mux::start(bytes_of(socket), Role::Studio, MAX_STREAMS as usize);
        let control = inbound.recv().await.ok_or("no control stream")?;
        let mut lines = BufReader::new(control).lines();
        let host_key = lines.next_line().await?.ok_or("no host key")?;
        let user = lines.next_line().await?.ok_or("no user")?;
        *slot.lock().unwrap() = Some(Agent {
            mux,
            host_key,
            user,
        });
        // The end of the control stream is the end of the agent.
        let _ = lines.next_line().await;
        *slot.lock().unwrap() = None;
        return Ok(());
    }
    let key = match socket.next().await.ok_or("no first message")?? {
        Message::Text(text) => text.to_string(),
        _ => return Err("the first message is no text".into()),
    };
    let agent = slot.lock().unwrap().clone().ok_or("agent.not_connected")?;
    let answer = serde_json::json!({ "host_public_key": agent.host_key, "ssh_user": agent.user });
    socket.send(Message::text(answer.to_string())).await?;
    let open = StreamOpen {
        target: StreamTarget::Ssh {
            client_public_key: key,
        },
        request_id: RequestId::new(),
    };
    let mut stream = open_stream(&agent.mux, &open)
        .await
        .map_err(|e| e.message)?;
    let mut client = bytes_of(socket);
    let done = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut stream, 32768, 32768);
    match done.await {
        Ok((up, down)) => eprintln!("studio: a stream ended, {up} bytes up, {down} down"),
        Err(error) => eprintln!("studio: a stream was cut: {error}"),
    }
    Ok(())
}
