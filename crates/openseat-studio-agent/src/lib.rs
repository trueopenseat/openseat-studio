//! The agent that runs in every session as the person, and the channel that
//! joins it to the server.
//!
//! [`channel`] is for both ends. The rest is the agent itself and needs the
//! feature `session`.

#![warn(missing_docs)]

pub mod channel;

#[cfg(feature = "session")]
pub mod bootstrap;
#[cfg(feature = "session")]
pub mod session;
