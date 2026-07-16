//! The MongoDB engine. Spec:
//! docs/superpowers/specs/2026-07-15-mongodb-support-design.md
//! M1: OP_MSG relay, proxy-terminated hello, minimal command allowlist
//! (find/getMore + protocol commands), SCRAM upstream auth, privilege-verified
//! read-only upstream user. M2 (current): the full read/metadata command
//! allowlist, an aggregate pipeline stage allowlist, deny-collections
//! (command targets + join references + listCollections reply filtering),
//! and maxTimeMS injection/clamping. No masking, row caps, or a general
//! cursor registry yet (M2 pulled a narrow cursor registry forward, scoped to
//! filtering listCollections getMore batches) — unimplemented surface is
//! refused or rejected, never silently skipped.

pub mod catalog;
pub mod classify;
pub mod cursors;
pub mod documents;
pub mod proxy;
pub mod scram;
pub mod wire;
