//! The state of the Studio (part 74).
//!
//! The traits of [`repo`] speak the words of the domain. Each method is one
//! transaction, and a method that changes something takes the audit events
//! of the change and writes them in that transaction (INV-AUD-01).
//!
//! [`SqliteStore`] keeps it in one file on one host, and [`PostgresStore`] in a
//! database that several servers reach. Their queries are the same text, in
//! `src/sql` with one file for each area, which each of the two compiles for
//! itself; a statement that cannot be the same stands in the `dialect` of
//! both. So a new method or a new step of the schema is written once and
//! tested on both.

#![warn(missing_docs)]
#![allow(
    clippy::duplicate_mod,
    reason = "the files of `src/sql` are compiled once for each engine"
)]

mod any;
pub mod backup;
pub mod model;
mod postgres;
pub mod repo;
pub mod restore;
mod sqlite;
mod throttle;
mod watch;

pub use any::AnyStore;
pub use postgres::{Address, PostgresStore};
pub use repo::Store;
pub use sqlite::{SqliteStore, options_for_check};
pub use watch::{Watch, Watched};
