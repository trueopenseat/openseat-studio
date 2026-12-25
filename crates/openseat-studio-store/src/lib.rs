//! The state of the Studio (part 74).
//!
//! The traits of [`repo`] speak the words of the domain. Each method is one
//! transaction, and a method that changes something takes the audit events
//! of the change and writes them in that transaction (INV-AUD-01).
//!
//! [`SqliteStore`] is the one implementation of this stage. Its queries stand
//! in one file for each area, so that the packages of the build plan do not
//! meet in a file.

#![warn(missing_docs)]

pub mod model;
pub mod repo;
mod sqlite;

pub use repo::Store;
pub use sqlite::{SqliteStore, options_for_check};
