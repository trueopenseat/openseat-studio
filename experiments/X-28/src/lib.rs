//! The agent channel: one WebSocket carries one yamux connection, and every
//! byte between the Studio and a development session travels in its streams.
//!
//! The agent dials out and is the yamux client. Its first stream is the
//! control stream. The Studio opens every other stream.
//!
//! This is the prototype of experiment X-28, also used to carry the products
//! of X-05 and X-06. It has the transport, the stream opening rules and the
//! heartbeat. It has no credentials, no plan and no supervision of a product.

mod agent;
mod frame;
mod heartbeat;
mod mux;
mod studio;
mod ws_stream;

pub use agent::{Agent, AgentConfig, dial};
pub use frame::{Frame, Limits, MAX_FRAME, read_frame, write_frame};
pub use mux::{ChannelStream, Inbound, Mux, Role, WindowLimit};
pub use studio::{DataStream, Session, accept};
pub use ws_stream::WsByteStream;

use std::io;

/// The WebSocket subprotocol, which names the version of the protocol.
pub const SUBPROTOCOL: &str = "openseat-studio-agent.v1";

/// The version that the frames carry.
pub const PROTOCOL_VERSION: u32 = 1;

/// The largest WebSocket message that either end sends or accepts.
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// Open data streams that the Studio may hold on one connection.
pub const MAX_STREAMS: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    #[error("websocket: {0}")]
    WebSocket(Box<tokio_tungstenite::tungstenite::Error>),
    #[error("yamux: {0}")]
    Yamux(#[from] yamux::ConnectionError),
    #[error("protocol: {0}")]
    Protocol(&'static str),
    #[error("stream refused: {0}")]
    StreamRefused(String),
    #[error("the connection is closed")]
    Closed,
}

impl From<tokio_tungstenite::tungstenite::Error> for Error {
    fn from(error: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(error))
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
