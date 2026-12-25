//! Experiment X-17: OpenSSH clients through an SSH server in the session agent.

pub mod agent;
pub mod server;
pub mod sftp;
pub mod sshd;
pub mod terminal;

// The rule about listeners is the product's own source, unchanged.
#[path = "../../../crates/openseat-studio-agent/src/sockets.rs"]
#[allow(dead_code)]
mod sockets;

use openseat_studio_agent::channel::{WsByteStream, websocket_config};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::WebSocketStream;

/// The largest message, on both legs.
pub const MAX_MESSAGE: usize = 1024 * 1024;

pub fn bytes_of<S: AsyncRead + AsyncWrite + Unpin>(socket: WebSocketStream<S>) -> WsByteStream<S> {
    WsByteStream::new(socket, MAX_MESSAGE)
}

pub fn ws_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    websocket_config(MAX_MESSAGE)
}

/// One line for the script that judges the run. Product code would send an
/// `ssh_event` frame instead.
pub fn event(what: &str, detail: &str) {
    eprintln!("event {what} {detail}");
}
