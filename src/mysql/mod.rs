//! The MySQL/MariaDB engine. Spec:
//! docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md
//! M5 scope: full classifier, session read-only guard, deny-tables, prepared
//! statements (COM_STMT_*), column masking (text + binary resultsets),
//! two-layer row caps + KILL QUERY cancel translation, audit. Remaining:
//! M6 polish (docs, engine-aware check/init, demo, release matrix).

pub mod classify;
pub mod columns;
pub mod packets;
pub mod proxy;
pub mod resultset;
