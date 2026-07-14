//! The MySQL/MariaDB engine. Spec:
//! docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md
//! M4 scope: full classifier, session read-only guard, deny-tables, prepared
//! statements (COM_STMT_*), column masking (text + binary resultsets),
//! audit. No row caps / KILL cancel (M5) yet — those are refused or
//! rejected, never silently skipped.

pub mod classify;
pub mod columns;
pub mod packets;
pub mod proxy;
pub mod resultset;
