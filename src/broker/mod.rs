//! HTTP secret broker: a loopback reverse proxy that holds third-party API
//! keys in agent-shieldr's environment and injects them at egress, so an agent can
//! use an API without ever reading its key. Engine-agnostic; runs standalone
//! or concurrently with a DB proxy.

pub mod body;
pub mod config;
pub mod manage;
pub mod router;
pub mod serve;

pub use serve::Broker;
