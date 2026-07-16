//! `dbshield broker add|list|rm` — non-secret TOML config editing.
//!
//! TEMPORARY STUB: the real implementation (TOML upsert/remove of
//! `[[broker.upstream]]` blocks) lands in the next milestone. This stub
//! exists only so `broker_cmd`'s action dispatch (`src/main.rs`) compiles and
//! the run-mode path (`dbshield broker` with no subcommand) is testable
//! without waiting on the management commands.

use crate::config::{BrokerAddArgs, BrokerListArgs, BrokerRmArgs};
use anyhow::{bail, Result};

pub fn add(_args: &BrokerAddArgs) -> Result<()> {
    bail!("broker add/list/rm is implemented in the next milestone")
}

pub fn list(_args: &BrokerListArgs) -> Result<()> {
    bail!("broker add/list/rm is implemented in the next milestone")
}

pub fn remove(_args: &BrokerRmArgs) -> Result<()> {
    bail!("broker add/list/rm is implemented in the next milestone")
}
