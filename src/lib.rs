//! agent-shieldr: a read-only PostgreSQL wire-protocol proxy for AI coding agents.
//!
//! Exposed as a library so integration tests can drive the proxy in-process;
//! `main.rs` is a thin CLI dispatcher over these modules.

pub mod audit;
pub mod broker;
pub mod config;
pub mod errors;
pub mod masking;
pub mod mongo;
pub mod mysql;
pub mod net;
pub mod pg;
pub mod redis;
pub mod rules;

pub use config::Settings;
pub use pg::proxy::Proxy;
