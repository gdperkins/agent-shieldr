//! Upstream pooler preflight: refuse transaction-mode pooling before serving.
//!
//! agent-shieldr's layer-2 read-only guard is a session-level `SET`; behind a
//! transaction-mode pooler (Supavisor, PgBouncer) each transaction may run on
//! a different backend and the guard silently stops persisting. Three
//! fail-closed layers:
//!   1. `known_transaction_pooler` — deterministic heuristic for Supabase's
//!      documented transaction-mode endpoint (`*.pooler.supabase.com:6543`).
//!   2. `probe` — behavioral detector run once at startup. False positives
//!      are impossible (on a pinned backend, session SETs persist by
//!      definition); false negatives are possible and documented.
//!   3. `Upstream::verify_guards` — per-session read-back (client_side.rs).

use crate::config::UpstreamConfig;
use crate::errors::AgentShieldrError;
use anyhow::{bail, Context, Result};
use std::time::Duration;

/// Read-back iterations for the startup probe. Tests raise this for
/// near-certain detection against a live transaction pooler.
pub const DEFAULT_PROBE_ITERATIONS: usize = 10;

/// Sentinel session `statement_timeout` set only on the throwaway probe
/// connection. Deliberately not a round number of seconds so
/// `current_setting('statement_timeout')` always prints it as `"31417ms"`.
pub const SENTINEL_TIMEOUT_MS: u64 = 31_417;

/// One read-back of session state during the probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSample {
    pub read_only: String,
    pub statement_timeout: String,
    pub backend_pid: String,
}

/// Deterministic heuristic: Supabase's documented transaction-mode pooler
/// endpoint. Session mode on the same host uses port 5432 and is safe.
pub fn known_transaction_pooler(cfg: &UpstreamConfig) -> Option<String> {
    if cfg.host.ends_with(".pooler.supabase.com") && cfg.port == 6543 {
        return Some(format!(
            "{}:{} is Supabase's transaction-mode pooler endpoint",
            cfg.host, cfg.port
        ));
    }
    None
}

/// Pure verdict over collected samples. `Some(reason)` proves transaction
/// pooling. `None` means nothing detected — which never proves its absence;
/// the per-session read-back stays on regardless.
pub fn verdict(samples: &[ProbeSample]) -> Option<String> {
    let expected_timeout = format!("{SENTINEL_TIMEOUT_MS}ms");
    for s in samples {
        if s.read_only != "on" {
            return Some(format!(
                "default_transaction_read_only did not persist across statements (read back {:?})",
                s.read_only
            ));
        }
        if s.statement_timeout != expected_timeout {
            return Some(format!(
                "statement_timeout sentinel did not persist across statements (set {expected_timeout}, read back {:?})",
                s.statement_timeout
            ));
        }
    }
    if let Some(first) = samples.first() {
        if let Some(other) = samples.iter().find(|s| s.backend_pid != first.backend_pid) {
            return Some(format!(
                "backend PID changed across statements ({} then {})",
                first.backend_pid, other.backend_pid
            ));
        }
    }
    None
}

/// One statement per read-back = one transaction per read-back under a
/// transaction pooler, which is exactly the reassignment boundary we probe.
const PROBE_SQL: &str = "SELECT current_setting('default_transaction_read_only'), \
     current_setting('statement_timeout'), pg_backend_pid()::text";

/// Behavioral startup probe. Sets the read-only guard plus a sentinel
/// statement_timeout on a throwaway connection, then reads them back across
/// separate statements while a second "churn" connection competes for pooled
/// backends. On a pinned backend (direct connection or session pooling) the
/// settings persist by definition, so any mismatch proves transaction
/// pooling — false positives are impossible.
///
/// A churn-connection failure only degrades the probe (common legitimate
/// condition: max_connections pressure). Errors on the probe connection
/// itself are returned as `Err` — control queries never legitimately fail,
/// so the caller fails closed.
pub async fn probe(cfg: &UpstreamConfig, iterations: usize) -> Result<Option<String>> {
    tokio::time::timeout(Duration::from_secs(30), probe_inner(cfg, iterations))
        .await
        .context("pooler probe timed out after 30s")?
}

async fn probe_inner(cfg: &UpstreamConfig, iterations: usize) -> Result<Option<String>> {
    let mut conn = super::upstream::connect(cfg)
        .await
        .context("opening probe connection")?;
    conn.simple_query(&format!(
        "SET default_transaction_read_only = on; SET statement_timeout = {SENTINEL_TIMEOUT_MS};"
    ))
    .await
    .context("applying probe sentinels")?;

    let churn = match super::upstream::connect(cfg).await {
        Ok(mut c) => Some(tokio::spawn(async move {
            while c.simple_query("SELECT 1").await.is_ok() {}
        })),
        Err(e) => {
            tracing::warn!(error = %e, "churn connection failed; running degraded probe");
            None
        }
    };

    let mut samples = Vec::with_capacity(iterations);
    let mut failure: Option<anyhow::Error> = None;
    for _ in 0..iterations {
        match conn.simple_query(PROBE_SQL).await {
            Ok(rows) => match parse_sample(&rows) {
                Some(s) => samples.push(s),
                None => {
                    failure = Some(anyhow::anyhow!("probe query returned a malformed row"));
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
        statement_timeout: row.get(1)?.clone()?,
        backend_pid: row.get(2)?.clone()?,
    })
}

/// Heuristic, then probe. `Err` means: refuse to serve this upstream.
pub async fn ensure_session_safe(cfg: &UpstreamConfig, iterations: usize) -> Result<()> {
    let refusal = |reason: String| {
        AgentShieldrError::TransactionPooling(format!(
            "transaction-mode pooling detected ({reason}): agent-shieldr's read-only guard \
             cannot be enforced. Use a direct connection or session-mode pooling — \
             for Supabase, port 5432 instead of 6543."
        ))
    };
    if let Some(reason) = known_transaction_pooler(cfg) {
        bail!(refusal(reason));
    }
    if let Some(reason) = probe(cfg, iterations)
        .await
        .context("pooler probe failed")?
    {
        bail!(refusal(reason));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SslMode, UpstreamConfig};

    fn cfg(host: &str, port: u16) -> UpstreamConfig {
        UpstreamConfig {
            host: host.into(),
            port,
            user: "postgres.abcdefghijklmnop".into(),
            password: "pw".into(),
            database: "postgres".into(),
            auth_database: None,
            sslmode: SslMode::Require,
        }
    }

    fn sample(read_only: &str, statement_timeout: &str, pid: &str) -> ProbeSample {
        ProbeSample {
            read_only: read_only.into(),
            statement_timeout: statement_timeout.into(),
            backend_pid: pid.into(),
        }
    }

    #[test]
    fn heuristic_flags_supabase_transaction_pooler() {
        let reason = known_transaction_pooler(&cfg("aws-0-us-east-1.pooler.supabase.com", 6543));
        assert!(reason.is_some());
        assert!(reason.unwrap().contains("transaction-mode"));
    }

    #[test]
    fn heuristic_passes_session_mode_and_unrelated_hosts() {
        assert!(
            known_transaction_pooler(&cfg("aws-0-us-east-1.pooler.supabase.com", 5432)).is_none()
        );
        assert!(known_transaction_pooler(&cfg("db.abcdefghijklmnop.supabase.co", 5432)).is_none());
        assert!(known_transaction_pooler(&cfg("db.internal", 6543)).is_none());
        // must be a subdomain match, not a substring match
        assert!(
            known_transaction_pooler(&cfg("evilpooler.supabase.com.attacker.io", 6543)).is_none()
        );
    }

    #[test]
    fn verdict_clean_samples_pass() {
        let samples = vec![
            sample("on", "31417ms", "100"),
            sample("on", "31417ms", "100"),
            sample("on", "31417ms", "100"),
        ];
        assert_eq!(verdict(&samples), None);
    }

    #[test]
    fn verdict_detects_lost_read_only_guard() {
        let samples = vec![
            sample("on", "31417ms", "100"),
            sample("off", "31417ms", "100"),
        ];
        let reason = verdict(&samples).expect("must detect");
        assert!(reason.contains("default_transaction_read_only"));
    }

    #[test]
    fn verdict_detects_lost_sentinel_timeout() {
        let samples = vec![sample("on", "31417ms", "100"), sample("on", "0", "100")];
        let reason = verdict(&samples).expect("must detect");
        assert!(reason.contains("statement_timeout"));
    }

    #[test]
    fn verdict_detects_backend_pid_change() {
        let samples = vec![
            sample("on", "31417ms", "100"),
            sample("on", "31417ms", "200"),
        ];
        let reason = verdict(&samples).expect("must detect");
        assert!(reason.contains("backend PID"));
    }

    #[test]
    fn verdict_empty_samples_pass() {
        assert_eq!(verdict(&[]), None);
    }
}
