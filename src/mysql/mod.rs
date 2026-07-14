//! The MySQL/MariaDB engine. Spec:
//! docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md
//! Full parity with the PostgreSQL engine (M1–M6 complete): classifier,
//! session read-only guard, deny-tables, prepared statements (COM_STMT_*),
//! column masking (text + binary resultsets), two-layer row caps + KILL QUERY
//! cancel translation, unified audit. See DECISIONS.md "MySQL engine (M1..M6)".

pub mod classify;
pub mod columns;
pub mod packets;
pub mod proxy;
pub mod resultset;
