//! echom tunnel server.
//!
//! The process terminates TLS, authenticates agents, and splices each public
//! connection onto one stream of the agent session. SQLite is the default control-plane store.
//! PostgreSQL is selected by `database_url` at startup. Neither is consulted
//! while a request is being copied.

mod accounts;
mod acme;
mod admin;
mod agent;
mod cluster;
mod mail;
mod public;
mod tcp;
mod tls;

pub mod access;
pub mod cert;
pub mod config;
pub mod router;
pub mod serve;
pub mod store;

pub use config::Config;
pub use serve::{start, ServerHandle};
