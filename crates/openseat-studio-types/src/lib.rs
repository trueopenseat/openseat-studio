//! Types that more than one part of OpenSeat Studio uses.
//!
//! This crate holds data, validation and pure functions. It opens no
//! socket, starts no process and reads no file except the configuration
//! file and the files that it names.
//!
//! Comments cite requirement and decision ids of the specification, such as
//! `CONV-02` or `DL-121`.

#![warn(missing_docs)]

pub mod agent;
pub mod api;
pub mod audit;
pub mod authz;
pub mod catalogue;
pub mod config;
pub mod devcontainer;
pub mod endpoint;
pub mod error;
pub mod error_entries;
pub mod frame;
pub mod handle;
pub mod helper;
pub mod hooks;
pub mod id;
pub mod identity;
pub mod image;
pub mod kubernetes;
pub mod launcher;
pub mod names;
#[cfg(feature = "nss")]
pub mod nss;
pub mod offline;
pub mod ops;
pub mod pamd;
pub mod policy;
pub mod scripted;
pub mod secret;
pub mod session;
pub mod session_type;
pub mod sharing;
pub mod ssh;
pub mod text;
pub mod time;
pub mod units;
pub mod usage;

pub use error::{Error, ErrorCode, Fault, Result};
pub use handle::Handle;
pub use time::{Clock, Millis, SystemClock, Timestamp};
