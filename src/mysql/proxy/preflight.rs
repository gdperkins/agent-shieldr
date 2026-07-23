//! Startup preflight: authenticate once, snapshot server identity and
//! capabilities, prove the guards apply and read back, and probe that
//! session state actually persists across statements (a multiplexing
//! middlebox — ProxySQL and friends — silently un-persists session SETs,
//! which is fatal for layer 2). Fail here → agent-shieldr refuses to start.
//! Per-session `verify_guards` (client_side.rs) remains the last line.

use super::upstream::{self, Flavor, ServerInfo, Upstream};
use crate::config::UpstreamConfig;
use crate::errors::AgentShieldrError;
use anyhow::{bail, Context, Result};
use std::time::Duration;

/// Read-back iterations for the startup probe. Tests lower this; the
/// default is cheap (one round-trip each) and near-certain against a
/// pool that reassigns per statement.
pub const DEFAULT_PROBE_ITERATIONS: usize = 10;

/// One read-back of session state during the probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSample {
    pub read_only: String,
    pub timeout: String,
    pub connection_id: String,
}

/// Pure verdict over collected samples. `Some(reason)` proves the upstream
/// does not pin sessions (on a pinned backend, session variables and
/// CONNECTION_ID() are constant by definition — false positives are
/// impossible). `None` never proves absence; the per-session read-back
/// stays on regardless.
pub fn verdict(samples: &[ProbeSample]) -> Option<String> {
    for s in samples {
        if s.read_only != "1" && !s.read_only.eq_ignore_ascii_case("on") {
            return Some(format!(
                "the session read-only guard did not persist across statements (read back {:?})",
                s.read_only
            ));
        }
        if s.timeout.parse::<f64>().unwrap_or(0.0) <= 0.0 {
            return Some(format!(
                "the statement-timeout guard did not persist across statements (read back {:?})",
                s.timeout
            ));
        }
    }
    if let Some(first) = samples.first() {
        if let Some(other) = samples
            .iter()
            .find(|s| s.connection_id != first.connection_id)
        {
            return Some(format!(
                "the upstream connection id changed across statements ({} then {})",
                first.connection_id, other.connection_id
            ));
        }
    }
    None
}

fn probe_readback_sql(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::MySql => {
            "SELECT @@session.transaction_read_only, @@session.max_execution_time, CONNECTION_ID()"
        }
        Flavor::MariaDb => {
            "SELECT @@session.tx_read_only, @@session.max_statement_time, CONNECTION_ID()"
        }
    }
}

/// Reads guard state + connection id back `iterations` times on `up` (whose
/// guards were just applied) while a churn connection competes for pooled
/// backends. Churn-connection failure only degrades the probe (common
/// legitimate cause: max_connections pressure); read-back errors on the
/// probe connection itself fail closed via `?`.
async fn probe(
    up: &mut Upstream,
    cfg: &UpstreamConfig,
    iterations: usize,
) -> Result<Option<String>> {
    let churn = match upstream::connect(cfg, super::proxy_caps()).await {
        Ok(mut c) => Some(tokio::spawn(async move {
            while c.query_drop("SELECT 1").await.is_ok() {}
        })),
        Err(e) => {
            tracing::warn!(error = %e, "churn connection failed; running degraded probe");
            None
        }
    };
    let sql = probe_readback_sql(up.info.flavor);
    let mut samples = Vec::with_capacity(iterations);
    let mut failure: Option<anyhow::Error> = None;
    for _ in 0..iterations {
        match up.query_rows(sql).await {
            Ok(rows) => match parse_sample(&rows) {
                Some(s) => samples.push(s),
                None => {
                    failure = Some(anyhow::anyhow!("probe read-back returned a malformed row"));
                    break;
                }
            },
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if let Some(task) = churn {
        task.abort();
    }
    if let Some(e) = failure {
        return Err(e.context("probe read-back failed"));
    }
    Ok(verdict(&samples))
}

fn parse_sample(rows: &[Vec<Option<String>>]) -> Option<ProbeSample> {
    let row = rows.first()?;
    Some(ProbeSample {
        read_only: row.first()?.clone()?,
        timeout: row.get(1)?.clone()?,
        connection_id: row.get(2)?.clone()?,
    })
}

pub async fn snapshot(
    cfg: &UpstreamConfig,
    timeout: Duration,
    probe_iterations: usize,
) -> Result<ServerInfo> {
    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        let mut up = upstream::connect(cfg, super::proxy_caps())
            .await
            .context("upstream connection")?;
        up.apply_guards(timeout)
            .await
            .context("applying session guards")?;
        up.verify_guards()
            .await
            .context("verifying session guards")?;
        let detected = probe(&mut up, cfg, probe_iterations)
            .await
            .context("session-persistence probe failed")?;
        if let Some(reason) = detected {
            bail!(AgentShieldrError::TransactionPooling(format!(
                "connection-multiplexing pooling detected ({reason}): agent-shieldr's session \
                 read-only guard cannot be enforced. Point agent-shieldr at the database \
                 directly, or at a pooler running in session mode."
            )));
        }
        let info = up.info.clone();
        up.quit().await;
        Ok(info)
    })
    .await
    .context("upstream preflight timed out after 30s")?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(ro: &str, timeout: &str, cid: &str) -> ProbeSample {
        ProbeSample {
            read_only: ro.into(),
            timeout: timeout.into(),
            connection_id: cid.into(),
        }
    }

    #[test]
    fn verdict_clean_samples_pass() {
        let s = vec![
            sample("1", "15000", "77"),
            sample("1", "15000", "77"),
            sample("ON", "15.000000", "77"), // MariaDB spellings
        ];
        assert_eq!(verdict(&s), None);
    }

    #[test]
    fn verdict_detects_lost_read_only_guard() {
        let s = vec![sample("1", "15000", "77"), sample("0", "15000", "77")];
        assert!(verdict(&s).expect("must detect").contains("read-only"));
    }

    #[test]
    fn verdict_detects_lost_timeout_guard() {
        let s = vec![sample("1", "15000", "77"), sample("1", "0", "77")];
        assert!(verdict(&s).expect("must detect").contains("timeout"));
    }

    #[test]
    fn verdict_detects_connection_id_change() {
        let s = vec![sample("1", "15000", "77"), sample("1", "15000", "78")];
        assert!(verdict(&s).expect("must detect").contains("connection id"));
    }

    #[test]
    fn verdict_empty_samples_pass() {
        assert_eq!(verdict(&[]), None);
    }
}
