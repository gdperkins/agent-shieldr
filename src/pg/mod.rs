//! The PostgreSQL engine: wire protocol, pg_query classifier, OID-based
//! masking. Engine-agnostic layers (config, audit, errors) live at the crate
//! root; everything under this module is PostgreSQL-specific.

pub mod masking;
pub mod policy;
pub mod proxy;
