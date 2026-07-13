//! The MySQL/MariaDB engine. Spec:
//! docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md
//! M1 scope: text protocol (COM_QUERY), SELECT-only classifier, session
//! read-only guard, audit. No masking/deny-tables/row caps/prepared
//! statements yet — those are refused or rejected, never silently skipped.

pub mod classify;
pub mod packets;
pub mod proxy;
