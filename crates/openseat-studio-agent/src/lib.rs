//! The agent that runs in every session as the person, and the channel that
//! joins it to the server.
//!
//! [`channel`] is for both ends, and [`carry`] takes the bytes of SSH from the
//! command line to the server. The rest is the agent itself and needs the
//! feature `session`.

#![warn(missing_docs)]

pub mod carry;
pub mod channel;
#[cfg(test)]
mod pings;

#[cfg(feature = "session")]
mod activity;
#[cfg(feature = "session")]
mod backoff;
#[cfg(feature = "session")]
pub mod bootstrap;
#[cfg(feature = "session")]
pub mod canary;
#[cfg(feature = "session")]
mod dial;
#[cfg(feature = "session")]
mod files;
#[cfg(feature = "session")]
mod holders;
#[cfg(feature = "session")]
mod hooks;
#[cfg(feature = "session")]
mod http;
#[cfg(feature = "session")]
pub mod image;
#[cfg(feature = "session")]
mod link;
#[cfg(feature = "session")]
pub mod logs;
#[cfg(feature = "session")]
pub mod pod;
#[cfg(feature = "session")]
pub mod processes;
#[cfg(feature = "session")]
mod product;
#[cfg(feature = "session")]
pub mod run;
#[cfg(feature = "session")]
pub mod session;
#[cfg(feature = "session")]
mod sockets;
#[cfg(feature = "session")]
mod ssh;
#[cfg(feature = "session")]
mod streams;
#[cfg(feature = "session")]
mod terminal;
