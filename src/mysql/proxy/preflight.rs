//! Startup preflight: authenticate once, snapshot server identity and
//! capabilities (drives the client-side advertisement), prove the guards
//! apply and read back. Fail here → dbshield refuses to start.

use super::upstream::{self, ServerInfo};
use crate::config::UpstreamConfig;
use anyhow::{Context, Result};
use std::time::Duration;

pub async fn snapshot(cfg: &UpstreamConfig, timeout: Duration) -> Result<ServerInfo> {
    let mut up = upstream::connect(cfg, super::proxy_caps())
        .await
        .context("upstream connection")?;
    up.apply_guards(timeout)
        .await
        .context("applying session guards")?;
    up.verify_guards()
        .await
        .context("verifying session guards")?;
    let info = up.info.clone();
    up.quit().await;
    Ok(info)
}
