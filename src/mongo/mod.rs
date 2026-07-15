//! The MongoDB engine. Spec:
//! docs/superpowers/specs/2026-07-15-mongodb-support-design.md
//! M1 scope: OP_MSG relay, proxy-terminated hello, minimal command allowlist
//! (find/getMore + protocol commands), SCRAM upstream auth, privilege-verified
//! read-only upstream user. No masking/deny-collections/result caps/cursor
//! registry yet — those are refused or rejected, never silently skipped.

pub mod classify;
pub mod documents;
pub mod proxy;
pub mod scram;
pub mod wire;
