//! Redis engine: RESP2 read-only proxy. See docs/superpowers/specs/2026-07-22-redis-engine-design.md.
pub mod classify;
pub mod masks;
pub mod proxy;
pub mod reply;
pub mod wire;
