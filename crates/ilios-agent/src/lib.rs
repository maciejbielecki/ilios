//! # ilios-agent
//!
//! The ILIOS monitoring agent for Windows and Linux: module runtime,
//! privacy stage, durable SQLite buffer, mutual-TLS transport to the ILIOS
//! server, privilege separation, service integration and signed updates.
//!
//! The binary (`src/main.rs`) is a thin CLI over this library; the library
//! form exists so the whole agent can be exercised by integration tests
//! against an in-process mock server.

pub mod agent;
pub mod buffer;
pub mod config;
pub mod enroll;
pub mod fsutil;
pub mod helper;
pub mod helper_link;
pub mod identity;
pub mod installer;
pub mod ipc;
pub mod logging;
pub mod outbox;
pub mod platform;
pub mod privacy;
pub mod response;
pub mod rollback;
pub mod runtime;
pub mod secure_state;
pub mod service;
pub mod state_lock;
pub mod status;
pub mod sysstat;
pub mod transport;
pub mod trust;
pub mod update;
#[cfg(windows)]
pub mod winsec;
pub mod worker;

/// Agent version (from Cargo).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
