# Supabase Compatibility Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** agent-shieldr works end-to-end against Supabase (direct or session-mode pooling) and detects + refuses transaction-mode pooling, where its layer-2 read-only guard silently stops persisting.

**Architecture:** A new `src/proxy/preflight.rs` module provides three fail-closed detection layers: a deterministic host heuristic for Supabase's documented transaction-mode endpoint, a behavioral startup probe (false positives impossible by construction), and a per-session guard read-back. `Proxy::bind` runs the preflight before binding; `agent-shieldr check` reuses it. No data-path changes.

**Tech Stack:** Rust, tokio, postgres-protocol (existing). Test-only additions: `bitnami/pgbouncer:1.23.1` and `supabase/postgres` (pinned) docker images via the existing testcontainers 0.23 dev-dependency. No new crates.

**Spec:** `docs/superpowers/specs/2026-07-12-supabase-support-design.md`

## Global Constraints

- `pg_query` for SQL classification; NEVER `sqlparser-rs`. (unchanged by this plan)
- `postgres-protocol` for framing/SCRAM; NEVER `tokio-postgres` on the data path (dev-dependency test client is fine).
- Data path streams raw frames — this plan must not touch `session.rs` frame handling.
- No network calls other than to the upstream database. No telemetry.
- Must pass `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` at every commit.
- No new runtime dependencies. New test-only docker images must be recorded in DECISIONS.md.
- Deny-by-default: ambiguous choices resolve to the more restrictive option.
- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- Keep the full suite green at every commit: `just test` (integration tests need Docker; image `postgres:16-alpine` pre-pulled).

---

### Task 1: Preflight pure logic — heuristic + verdict

**Files:**
- Create: `src/proxy/preflight.rs`
- Modify: `src/proxy/mod.rs` (add `pub mod preflight;` next to the other module declarations at the top)
- Modify: `src/errors.rs` (new variant)
- Modify: `src/config.rs` (tests module only — URL regression tests)

**Interfaces:**
- Produces: `preflight::known_transaction_pooler(&UpstreamConfig) -> Option<String>`, `preflight::verdict(&[ProbeSample]) -> Option<String>`, `pub struct ProbeSample { read_only: String, statement_timeout: String, backend_pid: String }`, `pub const DEFAULT_PROBE_ITERATIONS: usize = 10`, `pub const SENTINEL_TIMEOUT_MS: u64 = 31_417`, `AgentShieldrError::TransactionPooling(String)`.
- Consumes: `crate::config::UpstreamConfig` (existing).

- [ ] **Step 1: Write the failing unit tests**

Create `src/proxy/preflight.rs` containing ONLY the tests module for now:

```rust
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
        assert!(known_transaction_pooler(&cfg("aws-0-us-east-1.pooler.supabase.com", 5432)).is_none());
        assert!(known_transaction_pooler(&cfg("db.abcdefghijklmnop.supabase.co", 5432)).is_none());
        assert!(known_transaction_pooler(&cfg("db.internal", 6543)).is_none());
        // must be a subdomain match, not a substring match
        assert!(known_transaction_pooler(&cfg("evilpooler.supabase.com.attacker.io", 6543)).is_none());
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
        let samples = vec![sample("on", "31417ms", "100"), sample("off", "31417ms", "100")];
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
        let samples = vec![sample("on", "31417ms", "100"), sample("on", "31417ms", "200")];
        let reason = verdict(&samples).expect("must detect");
        assert!(reason.contains("backend PID"));
    }

    #[test]
    fn verdict_empty_samples_pass() {
        assert_eq!(verdict(&[]), None);
    }
}
```

Register the module: in `src/proxy/mod.rs`, next to the existing `pub mod upstream;` / `pub mod session;` / etc. declarations, add:

```rust
pub mod preflight;
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib proxy::preflight`
Expected: COMPILE ERROR — `known_transaction_pooler`, `verdict`, `ProbeSample` not found.

- [ ] **Step 3: Write the implementation**

Add above the tests module in `src/proxy/preflight.rs`:

```rust
use crate::config::UpstreamConfig;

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
```

Add the error variant in `src/errors.rs` after `ClientProtocol`:

```rust
    #[error("refusing upstream: {0}")]
    TransactionPooling(String),
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib proxy::preflight`
Expected: 7 tests PASS.

- [ ] **Step 5: Add Supabase URL regression tests**

In the existing `mod tests` at the bottom of `src/config.rs`, add:

```rust
    #[test]
    fn parses_supabase_urls() {
        // Session pooler: dotted username, percent-encoded password.
        let u = parse_pg_url(
            "postgres://postgres.abcdefghijklmnop:p%40ss@aws-0-us-east-1.pooler.supabase.com:5432/postgres?sslmode=require",
        )
        .unwrap();
        assert_eq!(u.user, "postgres.abcdefghijklmnop");
        assert_eq!(u.password, "p@ss");
        assert_eq!(u.host, "aws-0-us-east-1.pooler.supabase.com");
        assert_eq!(u.port, 5432);
        assert_eq!(u.sslmode, SslMode::Require);

        // Direct connection host.
        let d = parse_pg_url("postgres://postgres:pw@db.abcdefghijklmnop.supabase.co:5432/postgres?sslmode=verify-full").unwrap();
        assert_eq!(d.host, "db.abcdefghijklmnop.supabase.co");
        assert_eq!(d.sslmode, SslMode::VerifyFull);
    }
```

- [ ] **Step 6: Run full unit gate + lint**

Run: `cargo test --lib && cargo fmt --check && cargo clippy --all-targets -- -D warnings`
Expected: PASS (clippy may flag the still-unused `SENTINEL_TIMEOUT_MS`/`DEFAULT_PROBE_ITERATIONS` — they are `pub`, so no dead-code warning; if anything else fires, fix it).

- [ ] **Step 7: Commit**

```bash
git add src/proxy/preflight.rs src/proxy/mod.rs src/errors.rs src/config.rs
git commit -m "feat: pooler preflight heuristic and probe verdict logic"
```

---

### Task 2: Behavioral probe + `ensure_session_safe`

**Files:**
- Modify: `src/proxy/preflight.rs`

**Interfaces:**
- Consumes: `super::upstream::connect(&UpstreamConfig) -> Result<Upstream>`, `Upstream::simple_query(&str) -> Result<Vec<Vec<Option<String>>>>` (existing, `src/proxy/upstream.rs`).
- Produces: `pub async fn probe(cfg: &UpstreamConfig, iterations: usize) -> Result<Option<String>>` (Ok(Some(reason)) = detected, Ok(None) = clean, Err = probe-connection failure → caller fails closed), `pub async fn ensure_session_safe(cfg: &UpstreamConfig, iterations: usize) -> Result<()>` (Err = refuse; error chain contains `"transaction-mode pooling detected"` when detection fired).

Note on test order: this async code is exercised by integration tests written in Tasks 3 and 6 (a real transaction pooler is needed to make it fail meaningfully). The pure decision logic was TDD'd in Task 1; this task is wiring around it. Keep it mechanical.

- [ ] **Step 1: Implement the probe**

Add to `src/proxy/preflight.rs` (below `verdict`, above the tests module). Also extend the `use` block at the top of the file:

```rust
use crate::errors::AgentShieldrError;
use anyhow::{bail, Context, Result};
use std::time::Duration;
```

```rust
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
    if let Some(reason) = probe(cfg, iterations).await.context("pooler probe failed")? {
        bail!(refusal(reason));
    }
    Ok(())
}
```

- [ ] **Step 2: Build + lint**

Run: `cargo build && cargo test --lib && cargo fmt --check && cargo clippy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 3: Commit**

```bash
git add src/proxy/preflight.rs
git commit -m "feat: behavioral transaction-pooling probe with churn connection"
```

---

### Task 3: Startup wiring — preflight in `Proxy::bind`

**Files:**
- Modify: `src/config.rs` (`Settings` struct + `resolve()`)
- Modify: `src/proxy/mod.rs` (`Proxy::bind`, around line 242)
- Modify: `tests/integration.rs:38-56` (Settings literal)
- Modify: `tests/classifier.rs:9` (Settings literal)

**Interfaces:**
- Consumes: `preflight::ensure_session_safe`, `preflight::DEFAULT_PROBE_ITERATIONS` (Task 2).
- Produces: `Settings.probe_iterations: usize` field — every later task constructing `Settings` must set it. `Proxy::bind` now errors when the upstream is a transaction pooler (error chain contains `"transaction-mode pooling detected"`) or unreachable.

- [ ] **Step 1: Write the failing integration test**

In `tests/integration.rs`, after the last existing test, add:

```rust
// ===========================================================================
// M7: Supabase / pooler preflight
// ===========================================================================

/// Direct (unpooled) postgres must pass the startup preflight — this guards
/// the probe's no-false-positive property against a real server.
#[tokio::test]
async fn preflight_passes_direct_postgres() {
    let env = start_env(|_| {}).await;
    let client = through_proxy(&env).await;
    let rows = client.simple_query("SELECT 1").await.unwrap();
    assert!(!rows.is_empty());
}
```

(`start_env` already binds the proxy — if the preflight false-positives, every test in the file fails; this one documents the property explicitly.)

- [ ] **Step 2: Add the `probe_iterations` field**

In `src/config.rs`, `Settings` struct (after `layer1_enforce`):

```rust
    /// Startup pooler-probe read-back count. `DEFAULT_PROBE_ITERATIONS` in
    /// production paths; integration tests raise it for near-certain
    /// detection against a live transaction pooler. Not exposed on the CLI.
    pub probe_iterations: usize,
```

In `resolve()`, add to the `Ok(Settings { ... })` literal:

```rust
        probe_iterations: crate::proxy::preflight::DEFAULT_PROBE_ITERATIONS,
```

- [ ] **Step 3: Run preflight in `Proxy::bind`**

In `src/proxy/mod.rs`, at the top of `Proxy::bind` (before `TcpListener::bind`):

```rust
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy> {
        // Refuse transaction-mode pooling before serving a single client:
        // layer 2 (default_transaction_read_only) cannot be enforced there.
        // Side effect: the upstream must be reachable at startup, which
        // surfaces misconfiguration immediately (see DECISIONS.md).
        preflight::ensure_session_safe(&settings.upstream, settings.probe_iterations)
            .await
            .context("upstream preflight")?;
        let listener = TcpListener::bind(settings.listen)
```

- [ ] **Step 4: Fix the two test Settings literals**

Both `tests/integration.rs` (the `start_env` literal at line 38) and `tests/classifier.rs` (the `settings()` helper at line 9) gain one field. In `tests/integration.rs` use a raised count:

```rust
        probe_iterations: 40,
```

In `tests/classifier.rs` (no live upstream; the policy engine never runs the probe):

```rust
        probe_iterations: 10,
```

- [ ] **Step 5: Run the full suite**

Run: `cargo test --lib && cargo test --test classifier && cargo test --test integration -- --test-threads=1`
Expected: ALL PASS, including the new `preflight_passes_direct_postgres`. Every pre-existing integration test now also exercises the probe against direct postgres (no false positives).

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/config.rs src/proxy/mod.rs tests/integration.rs tests/classifier.rs
git commit -m "feat: refuse transaction-mode pooling at proxy startup"
```

---

### Task 4: Per-session guard read-back

**Files:**
- Modify: `src/proxy/upstream.rs` (new method on `Upstream`, after `apply_guards`)
- Modify: `src/proxy/client_side.rs:71` (wire read-back + audit + client error)

**Interfaces:**
- Consumes: `Upstream::simple_query`, `AgentShieldrError::TransactionPooling` (Task 1), `AuditEvent::base` (`src/audit/mod.rs:56`), `build_error_response` (`src/proxy/mod.rs:130`).
- Produces: `Upstream::verify_guards(&mut self) -> Result<()>`; audit event `event: "guard_verification_failed"` with `reason` and `client_addr` set.

- [ ] **Step 1: Implement `verify_guards`**

In `src/proxy/upstream.rs`, inside `impl Upstream`, directly after `apply_guards`:

```rust
    /// Confirms the read-only guard actually persisted — the per-session
    /// safety net against transaction-mode pooling that appeared after the
    /// startup preflight (or evaded it). Runs as its own statement so a
    /// pooler reassignment between apply_guards and here is observable.
    pub async fn verify_guards(&mut self) -> Result<()> {
        let rows = self
            .simple_query("SELECT current_setting('default_transaction_read_only')")
            .await
            .context("guard read-back query")?;
        let got = rows.first().and_then(|r| r.first()).and_then(|v| v.as_deref());
        if got != Some("on") {
            bail!(AgentShieldrError::TransactionPooling(format!(
                "read-only guard did not persist (default_transaction_read_only = {:?}); \
                 transaction-mode pooling suspected. Use a direct connection or \
                 session-mode pooling — for Supabase, port 5432 instead of 6543.",
                got.unwrap_or("<missing>")
            )));
        }
        Ok(())
    }
```

(`Context` and `bail` are already imported in this file.)

- [ ] **Step 2: Wire into session setup**

In `src/proxy/client_side.rs`, replace line 71 (`upstream.apply_guards(shared.settings.timeout).await?;`) with:

```rust
    upstream.apply_guards(shared.settings.timeout).await?;
    if let Err(e) = upstream.verify_guards().await {
        let mut ev = AuditEvent::base(&session_id, "guard_verification_failed");
        ev.client_addr = Some(peer.to_string());
        ev.reason = Some(format!("{e:#}"));
        shared.audit.emit(ev);
        let err = super::build_error_response("08004", &format!("agent-shieldr: {e:#}"), None);
        let _ = write_all(&mut socket, &err).await;
        bail!(e);
    }
```

`AuditEvent`, `write_all`, and `bail` are already in scope in this file (used at lines 59-69 and 109). SQLSTATE `08004` = `sqlserver_rejected_establishment_of_sqlconnection` — the semantically correct class for "the server refuses this connection".

- [ ] **Step 3: Run the suite**

Run: `cargo test --test integration -- --test-threads=1 && cargo fmt --check && cargo clippy --all-targets -- -D warnings`
Expected: PASS — direct postgres always reads back `on`, so the read-back is exercised (pass-path) by every integration test. The fail-path decision logic is one string comparison; the pooler tests in Task 6 prove the surrounding system refuses transaction pooling at startup before sessions even start.

- [ ] **Step 4: Commit**

```bash
git add src/proxy/upstream.rs src/proxy/client_side.rs
git commit -m "feat: per-session read-only guard verification"
```

---

### Task 5: `agent-shieldr check` preflight verdict

**Files:**
- Modify: `src/main.rs` (the `check()` function, lines 126-182)

**Interfaces:**
- Consumes: `proxy::preflight::{known_transaction_pooler, probe, DEFAULT_PROBE_ITERATIONS}` (Tasks 1-2).

- [ ] **Step 1: Add the heuristic check (fail fast, before connecting)**

In `src/main.rs` `check()`, immediately after `let cfg = config::parse_pg_url(&url)?;`:

```rust
    if let Some(reason) = proxy::preflight::known_transaction_pooler(&cfg) {
        println!("✗ transaction-mode pooling: {reason}");
        println!("  agent-shieldr's read-only guard cannot be enforced there.");
        println!("  Use session mode — for Supabase, port 5432 instead of 6543.");
        anyhow::bail!("transaction-mode pooling detected");
    }
```

- [ ] **Step 2: Add the behavioral probe (last check, before "all checks passed")**

Immediately before `println!("all checks passed");`:

```rust
    match proxy::preflight::probe(&cfg, proxy::preflight::DEFAULT_PROBE_ITERATIONS).await? {
        Some(reason) => {
            println!("✗ transaction-mode pooling: {reason}");
            println!("  Use a direct connection or session-mode pooling.");
            anyhow::bail!("transaction-mode pooling detected");
        }
        None => println!("✓ no transaction pooling detected (best-effort probe)"),
    }
```

- [ ] **Step 3: Verify manually against a throwaway postgres**

Run:
```bash
docker run -d --rm --name agent-shieldr-check-test -e POSTGRES_PASSWORD=pw -p 15432:5432 postgres:16-alpine
sleep 3
cargo run -- check "postgres://postgres:pw@127.0.0.1:15432/postgres"
docker stop agent-shieldr-check-test
```
Expected output ends with:
```
✓ no transaction pooling detected (best-effort probe)
all checks passed
```

Also verify the heuristic path needs no network:
```bash
cargo run -- check "postgres://u:p@aws-0-us-east-1.pooler.supabase.com:6543/postgres"
```
Expected: prints `✗ transaction-mode pooling: ...` and exits non-zero WITHOUT attempting a connection.

- [ ] **Step 4: Lint + commit**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings`

```bash
git add src/main.rs
git commit -m "feat: pooler preflight verdict in agent-shieldr check"
```

---

### Task 6: PgBouncer pooler integration tests

**Files:**
- Create: `tests/pooler.rs`
- Modify: `justfile` (`test-integration` recipe)
- Modify: `.github/workflows/ci.yml` (pre-pull + test step)

**Interfaces:**
- Consumes: `agent_shieldr::{Proxy, audit, config::{Settings, SslMode, UpstreamConfig}, masking::MaskRule}` (existing lib surface), `Settings.probe_iterations` (Task 3).

- [ ] **Step 1: Verify the pinned pgbouncer image locally**

Run: `docker pull bitnami/pgbouncer:1.23.1`
Expected: pull succeeds. If the tag is gone (bitnami prunes old tags), run
`curl -s 'https://hub.docker.com/v2/repositories/bitnami/pgbouncer/tags?page_size=25' | grep -o '"name":"[^"]*"'`,
pick the newest 1.x tag, and use it everywhere this plan says `1.23.1`.

- [ ] **Step 2: Write the test file**

Create `tests/pooler.rs`:

```rust
//! Pooler integration tests: agent-shieldr behind PgBouncer (stand-in for
//! Supabase's Supavisor). Session mode must work end-to-end; transaction
//! mode must be refused at startup by the behavioral probe.
//!
//! Requires Docker. Images: postgres:16-alpine, bitnami/pgbouncer:1.23.1.

use agent_shieldr::config::{Settings, SslMode, UpstreamConfig};
use agent_shieldr::masking::MaskRule;
use agent_shieldr::{audit, Proxy};
use std::sync::atomic::{AtomicU32, Ordering};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use testcontainers_modules::postgres::Postgres;
use tokio_postgres::NoTls;

const PGBOUNCER_TAG: &str = "1.23.1";
const NETWORK: &str = "agent-shieldr-pooler-test";

static NAME_SEQ: AtomicU32 = AtomicU32::new(0);

/// Unique container name per test invocation: pgbouncer must address the
/// postgres container by name on the shared docker network.
fn unique(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        NAME_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

struct PoolerEnv {
    _pg: ContainerAsync<Postgres>,
    _bouncer: ContainerAsync<GenericImage>,
    /// Direct host port to postgres (seeding, bypasses pgbouncer).
    pg_port: u16,
    /// Host port to pgbouncer (agent-shieldr's upstream).
    bouncer_port: u16,
}

async fn start_pooler_env(pool_mode: &str) -> PoolerEnv {
    let pg_name = unique("agent-shieldr-pg");
    let pg = Postgres::default()
        .with_tag("16-alpine")
        .with_network(NETWORK)
        .with_container_name(&pg_name)
        .start()
        .await
        .expect("starting postgres container (is Docker running?)");
    let pg_port = pg.get_host_port_ipv4(5432).await.unwrap();

    let bouncer = GenericImage::new("bitnami/pgbouncer", PGBOUNCER_TAG)
        .with_exposed_port(6432.tcp())
        .with_wait_for(WaitFor::seconds(2))
        .with_network(NETWORK)
        .with_env_var("POSTGRESQL_HOST", &pg_name)
        .with_env_var("POSTGRESQL_PORT_NUMBER", "5432")
        .with_env_var("POSTGRESQL_USERNAME", "postgres")
        .with_env_var("POSTGRESQL_PASSWORD", "postgres")
        .with_env_var("POSTGRESQL_DATABASE", "postgres")
        .with_env_var("PGBOUNCER_DATABASE", "postgres")
        .with_env_var("PGBOUNCER_AUTH_TYPE", "trust")
        .with_env_var("PGBOUNCER_POOL_MODE", pool_mode)
        .with_env_var("PGBOUNCER_DEFAULT_POOL_SIZE", "4")
        .with_env_var("PGBOUNCER_IGNORE_STARTUP_PARAMETERS", "application_name")
        .start()
        .await
        .expect("starting pgbouncer container");
    let bouncer_port = bouncer.get_host_port_ipv4(6432).await.unwrap();

    let env = PoolerEnv {
        _pg: pg,
        _bouncer: bouncer,
        pg_port,
        bouncer_port,
    };
    wait_for_pgbouncer(&env).await;
    env
}

/// pgbouncer readiness is only observable by connecting through it.
async fn wait_for_pgbouncer(env: &PoolerEnv) {
    for _ in 0..60 {
        if let Ok((client, conn)) = tokio_postgres::connect(
            &format!(
                "host=127.0.0.1 port={} user=postgres dbname=postgres",
                env.bouncer_port
            ),
            NoTls,
        )
        .await
        {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            if client.simple_query("SELECT 1").await.is_ok() {
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("pgbouncer did not become ready within 30s");
}

fn pooler_settings(env: &PoolerEnv, audit_path: std::path::PathBuf) -> Settings {
    Settings {
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: env.bouncer_port,
            user: "postgres".into(),
            password: "postgres".into(),
            database: "postgres".into(),
            sslmode: SslMode::Disable,
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 1000,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![MaskRule::parse("users.email:email").unwrap()],
        audit_path,
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 40,
    }
}

async fn seed(env: &PoolerEnv) {
    let (client, conn) = tokio_postgres::connect(
        &format!(
            "host=127.0.0.1 port={} user=postgres password=postgres dbname=postgres",
            env.pg_port
        ),
        NoTls,
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
        .batch_execute(
            "CREATE TABLE users (id int, email text); \
             INSERT INTO users VALUES (1, 'alice@example.com');",
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn session_mode_pooler_works_end_to_end() {
    let env = start_pooler_env("session").await;
    seed(&env).await;

    let tmp = tempfile::tempdir().unwrap();
    let settings = pooler_settings(&env, tmp.path().join("audit.jsonl"));
    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = Proxy::bind(settings, audit_handle)
        .await
        .expect("session-mode pooling must pass the startup preflight");
    let addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    let (agent, conn) = tokio_postgres::connect(
        &format!("host=127.0.0.1 port={} user=agent dbname=anything", addr.port()),
        NoTls,
    )
    .await
    .expect("agent connects through proxy via session-mode pooler");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Masking works through the pooler.
    let rows = agent.query("SELECT email FROM users", &[]).await.unwrap();
    let email: &str = rows[0].get(0);
    assert_ne!(email, "alice@example.com", "email must be masked");

    // Writes are rejected through the pooler.
    let err = agent
        .execute("INSERT INTO users VALUES (2, 'bob@example.com')", &[])
        .await
        .expect_err("writes must be rejected");
    assert!(err.as_db_error().is_some(), "expected a policy rejection: {err}");
}

#[tokio::test]
async fn transaction_mode_pooler_refused_at_startup() {
    let env = start_pooler_env("transaction").await;

    let tmp = tempfile::tempdir().unwrap();
    let settings = pooler_settings(&env, tmp.path().join("audit.jsonl"));
    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let err = Proxy::bind(settings, audit_handle)
        .await
        .expect_err("transaction-mode pooling must be refused at startup");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("transaction-mode pooling detected"),
        "unexpected refusal message: {msg}"
    );
}
```

- [ ] **Step 3: Run the pooler tests**

Run: `cargo test --test pooler -- --test-threads=1`
Expected: both tests PASS.

Flake triage, in order, if `transaction_mode_pooler_refused_at_startup` fails (probe missed):
1. Bump `probe_iterations` in `pooler_settings` from 40 to 100.
2. Reduce the probe's inter-iteration sleep from 5ms to 1ms in `src/proxy/preflight.rs`.
3. In `start_pooler_env`, set `PGBOUNCER_DEFAULT_POOL_SIZE` to `2` (fewer idle backends → more contention with the churn connection → more reassignment).

If `session_mode_pooler_works_end_to_end` fails at `Proxy::bind` (false positive), STOP — that violates the probe's core property; debug the probe rather than tuning the test (check that the probe connection is a single TCP connection and the samples parse correctly).

- [ ] **Step 4: Update justfile + CI**

`justfile` — replace the `test-integration` recipe:

```makefile
# Integration tests (testcontainers; postgres:16-alpine, bitnami/pgbouncer,
# supabase/postgres). Docker must run.
test-integration:
    cargo test --test integration -- --test-threads=1
    cargo test --test pooler -- --test-threads=1
```

`.github/workflows/ci.yml` — in the `test` job, extend the pre-pull step and add the pooler test step after the existing integration step:

```yaml
      - name: Pre-pull test images
        run: |
          docker pull postgres:16-alpine
          docker pull bitnami/pgbouncer:1.23.1
```

```yaml
      - name: Pooler integration tests
        run: cargo test --test pooler -- --test-threads=1
```

(Rename the existing `Pre-pull postgres image` step to the above; keep everything else.)

- [ ] **Step 5: Full local gate + commit**

Run: `just lint && just test`
Expected: PASS.

```bash
git add tests/pooler.rs justfile .github/workflows/ci.yml
git commit -m "test: pgbouncer session/transaction pooler integration suite"
```

---

### Task 7: supabase/postgres engine-delta tests

**Files:**
- Create: `tests/supabase_engine.rs`
- Modify: `justfile` (`test-integration` recipe)
- Modify: `.github/workflows/ci.yml` (pre-pull + test step)

**Interfaces:**
- Consumes: same lib surface as Task 6.

- [ ] **Step 1: Resolve and verify the pinned image tag**

Run: `docker pull supabase/postgres:15.8.1.085`
If that tag doesn't exist, run
`curl -s 'https://hub.docker.com/v2/repositories/supabase/postgres/tags?page_size=50' | grep -o '"name":"[^"]*"' | head -20`,
pick the newest stable 15.x tag, and substitute it for `15.8.1.085` in this task (test file + justfile comment + CI).

- [ ] **Step 2: Write the test file**

Create `tests/supabase_engine.rs`:

```rust
//! Engine-delta checks against the pinned supabase/postgres image: the same
//! core behaviors tests/integration.rs proves against vanilla postgres —
//! guard application, catalog snapshot (incl. view resolution), masked
//! SELECT, classifier write-rejection.
//!
//! Requires Docker. Image: supabase/postgres:15.8.1.085 (pinned).

use agent_shieldr::config::{Settings, SslMode, UpstreamConfig};
use agent_shieldr::masking::MaskRule;
use agent_shieldr::{audit, Proxy};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use tokio_postgres::NoTls;

const SUPABASE_TAG: &str = "15.8.1.085";

/// The image restarts postgres during init; retry until a query round-trips.
async fn connect_retry(port: u16) -> tokio_postgres::Client {
    for _ in 0..120 {
        if let Ok((client, conn)) = tokio_postgres::connect(
            &format!("host=127.0.0.1 port={port} user=postgres password=postgres dbname=postgres"),
            NoTls,
        )
        .await
        {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            if client.simple_query("SELECT 1").await.is_ok() {
                return client;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("supabase/postgres did not become ready within 60s");
}

#[tokio::test]
async fn engine_delta_supabase_postgres() {
    let container = GenericImage::new("supabase/postgres", SUPABASE_TAG)
        .with_exposed_port(5432.tcp())
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        .with_env_var("POSTGRES_PASSWORD", "postgres")
        .start()
        .await
        .expect("starting supabase/postgres (is Docker running?)");
    let pg_port = container.get_host_port_ipv4(5432).await.unwrap();

    let seed = connect_retry(pg_port).await;
    seed.batch_execute(
        "CREATE TABLE users (id int, email text, ssn text); \
         INSERT INTO users VALUES (1, 'alice@example.com', '123-45-6789'); \
         CREATE VIEW user_emails AS SELECT id, email FROM users;",
    )
    .await
    .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let settings = Settings {
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: pg_port,
            user: "postgres".into(),
            password: "postgres".into(),
            database: "postgres".into(),
            sslmode: SslMode::Prefer,
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 1000,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![
            MaskRule::parse("users.email:email").unwrap(),
            MaskRule::parse("*.ssn:partial").unwrap(),
        ],
        audit_path: tmp.path().join("audit.jsonl"),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 10,
    };
    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = Proxy::bind(settings, audit_handle)
        .await
        .expect("preflight must pass against supabase/postgres");
    let addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    let (agent, conn) = tokio_postgres::connect(
        &format!("host=127.0.0.1 port={} user=agent dbname=anything", addr.port()),
        NoTls,
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Layer-2 guard applied and persisted on this engine.
    let ro = agent
        .query_one("SELECT current_setting('default_transaction_read_only')", &[])
        .await
        .unwrap();
    assert_eq!(ro.get::<_, &str>(0), "on");

    // Base-table masking.
    let row = agent.query_one("SELECT email, ssn FROM users", &[]).await.unwrap();
    assert_ne!(row.get::<_, &str>(0), "alice@example.com");
    assert_ne!(row.get::<_, &str>(1), "123-45-6789");

    // View-column resolution masks through the view.
    let row = agent.query_one("SELECT email FROM user_emails", &[]).await.unwrap();
    assert_ne!(row.get::<_, &str>(0), "alice@example.com");

    // Classifier rejects writes.
    let err = agent
        .execute("UPDATE users SET email = 'x' WHERE id = 1", &[])
        .await
        .expect_err("writes must be rejected");
    assert!(err.as_db_error().is_some(), "expected a policy rejection: {err}");
}
```

- [ ] **Step 3: Run it**

Run: `cargo test --test supabase_engine -- --test-threads=1`
Expected: PASS. If connection auth fails, check `docker logs <container>` — if the image ignores `POSTGRES_PASSWORD`, connect with the image's documented default password (`postgres` on supabase/postgres images) and delete the env var from the test.

- [ ] **Step 4: Update justfile + CI**

`justfile` `test-integration` — append:

```makefile
    cargo test --test supabase_engine -- --test-threads=1
```

`.github/workflows/ci.yml` — extend the pre-pull step with `docker pull supabase/postgres:15.8.1.085` and add after the pooler step:

```yaml
      - name: Supabase engine-delta tests
        run: cargo test --test supabase_engine -- --test-threads=1
```

- [ ] **Step 5: Full gate + commit**

Run: `just lint && just test`

```bash
git add tests/supabase_engine.rs justfile .github/workflows/ci.yml
git commit -m "test: engine-delta suite against supabase/postgres image"
```

---

### Task 8: Live Supabase smoke test + CI gating

**Files:**
- Create: `tests/supabase_live.rs`
- Modify: `justfile` (new recipe)
- Modify: `.github/workflows/ci.yml` (new gated job)

**Interfaces:**
- Consumes: `agent_shieldr::proxy::preflight::{ensure_session_safe, known_transaction_pooler}`, `agent_shieldr::proxy::upstream::connect` (as the TLS-capable seeding client — avoids a new `tokio-postgres-rustls` dev-dependency), `config::parse_pg_url`, plus the lib surface from Task 6.

- [ ] **Step 1: Write the test file**

Create `tests/supabase_live.rs`:

```rust
//! Live smoke test against a real Supabase project. Ignored by default;
//! gated on AGENT_SHIELDR_SUPABASE_URL (a SESSION-pooler URL, port 5432):
//!   postgres://postgres.<ref>:<pw>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require
//! Run: just test-supabase
//!
//! Seeding uses agent-shieldr's own upstream client (TLS-capable) rather than a
//! new TLS-enabled tokio-postgres dev-dependency.

use agent_shieldr::config::{parse_pg_url, Settings};
use agent_shieldr::proxy::{preflight, upstream};
use agent_shieldr::{audit, Proxy};
use tokio_postgres::NoTls;

const SMOKE_TABLE: &str = "agent_shieldr_smoke_test";

#[tokio::test]
#[ignore = "live test; needs AGENT_SHIELDR_SUPABASE_URL (Supabase session-pooler URL)"]
async fn live_supabase_smoke() {
    let Ok(url) = std::env::var("AGENT_SHIELDR_SUPABASE_URL") else {
        eprintln!("AGENT_SHIELDR_SUPABASE_URL not set; skipping live smoke test");
        return;
    };
    let cfg = parse_pg_url(&url).expect("AGENT_SHIELDR_SUPABASE_URL must be a valid postgres URL");
    assert_ne!(cfg.port, 6543, "use the SESSION pooler URL (port 5432)");

    // 1. Preflight passes against the real session pooler (TLS + SCRAM here).
    preflight::ensure_session_safe(&cfg, preflight::DEFAULT_PROBE_ITERATIONS)
        .await
        .expect("session-pooler preflight must pass");
    println!("✓ preflight passed (TLS + SCRAM + no transaction pooling)");

    // 2. The same host on port 6543 is refused by the heuristic (pure, no I/O).
    let mut txn_cfg = cfg.clone();
    txn_cfg.port = 6543;
    assert!(
        preflight::known_transaction_pooler(&txn_cfg).is_some(),
        "transaction-pooler heuristic must fire for {}:6543",
        txn_cfg.host
    );
    println!("✓ port-6543 variant refused by heuristic");

    // 3. Seed via agent-shieldr's own upstream client (no guards applied here).
    let mut seed = upstream::connect(&cfg).await.expect("direct seed connection");
    seed.simple_query(&format!(
        "DROP TABLE IF EXISTS {SMOKE_TABLE}; \
         CREATE TABLE {SMOKE_TABLE} (id int, email text); \
         INSERT INTO {SMOKE_TABLE} VALUES (1, 'alice@example.com');"
    ))
    .await
    .expect("seeding");

    // 4. Proxy in front of Supabase, with masking.
    let tmp = tempfile::tempdir().unwrap();
    let settings = Settings {
        upstream: cfg.clone(),
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 100,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![agent_shieldr::masking::MaskRule::parse(&format!("{SMOKE_TABLE}.email:email")).unwrap()],
        audit_path: tmp.path().join("audit.jsonl"),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: preflight::DEFAULT_PROBE_ITERATIONS,
    };
    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = Proxy::bind(settings, audit_handle).await.expect("proxy binds");
    let addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    let (agent, conn) = tokio_postgres::connect(
        &format!("host=127.0.0.1 port={} user=agent dbname=anything", addr.port()),
        NoTls,
    )
    .await
    .expect("agent connects through proxy");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // 5. Masked SELECT through the real pooler.
    let row = agent
        .query_one(&format!("SELECT email FROM {SMOKE_TABLE}"), &[])
        .await
        .unwrap();
    assert_ne!(row.get::<_, &str>(0), "alice@example.com", "email must be masked");
    println!("✓ masked SELECT");

    // 6. Writes rejected.
    let err = agent
        .execute(&format!("DELETE FROM {SMOKE_TABLE}"), &[])
        .await
        .expect_err("writes must be rejected");
    assert!(err.as_db_error().is_some(), "expected policy rejection: {err}");
    println!("✓ write rejected");

    // 7. CancelRequest observation (informational — Supavisor may not
    //    forward cancels; that degrades row-cap latency, not safety).
    let token = agent.cancel_token();
    let sleeper = tokio::spawn(async move { agent.query("SELECT pg_sleep(8)", &[]).await });
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    token.cancel_query(NoTls).await.expect("sending CancelRequest to proxy");
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(12), sleeper)
        .await
        .expect("pg_sleep query must return within 12s")
        .unwrap();
    match outcome {
        Err(_) => println!("✓ CancelRequest forwarded (query canceled)"),
        Ok(_) => println!("⚠ CancelRequest NOT forwarded (query ran to completion)"),
    }
    conn_task.abort();

    // 8. Cleanup.
    seed.simple_query(&format!("DROP TABLE IF EXISTS {SMOKE_TABLE}"))
        .await
        .expect("cleanup");
}
```

- [ ] **Step 2: Compile-check without credentials**

Run: `cargo test --test supabase_live`
Expected: `1 ignored` (compiles, does not run).

- [ ] **Step 3: Run live (needs a Supabase project)**

Run:
```bash
AGENT_SHIELDR_SUPABASE_URL='postgres://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require' \
  cargo test --test supabase_live -- --ignored --nocapture
```
Expected: PASS with the `✓` lines above; the CancelRequest line may print `⚠` — record which in the PR/commit notes.

- [ ] **Step 4: justfile recipe + gated CI job**

`justfile` — append:

```makefile
# Live Supabase smoke test. Needs AGENT_SHIELDR_SUPABASE_URL: a SESSION-pooler URL,
# postgres://postgres.<ref>:<pw>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require
test-supabase:
    cargo test --test supabase_live -- --ignored --nocapture
```

`.github/workflows/ci.yml` — append a job (secrets are unavailable inside `if:` at job level, so gate inside the step):

```yaml
  supabase-smoke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
      - name: Live Supabase smoke test
        env:
          AGENT_SHIELDR_SUPABASE_URL: ${{ secrets.AGENT_SHIELDR_SUPABASE_URL }}
        run: |
          if [ -z "$AGENT_SHIELDR_SUPABASE_URL" ]; then
            echo "AGENT_SHIELDR_SUPABASE_URL secret not set; skipping live smoke test"
            exit 0
          fi
          cargo test --test supabase_live -- --ignored --nocapture
```

- [ ] **Step 5: Full gate + commit**

Run: `just lint && just test-unit && cargo test --test supabase_live`

```bash
git add tests/supabase_live.rs justfile .github/workflows/ci.yml
git commit -m "test: env-gated live Supabase smoke test"
```

---

### Task 9: Documentation — README + DECISIONS.md

**Files:**
- Modify: `README.md`
- Modify: `DECISIONS.md`

- [ ] **Step 1: Find the insertion point in README**

Run: `grep -n '^## ' README.md`
Insert the new section after the configuration/usage section and before any development/testing section.

- [ ] **Step 2: Add the README section**

```markdown
## Supabase

agent-shieldr works against Supabase over its **session-mode pooler** (or a direct
connection). Use the session pooler URL — port **5432**, not 6543:

```
agent-shieldr "postgres://postgres.<project-ref>:${DB_PASSWORD}@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require"
```

- Username is `postgres.<project-ref>` (Supabase's pooled format); TLS is
  required (`sslmode=require`, or `verify-full` for certificate pinning).
- **Port 6543 (transaction-mode pooling) is refused at startup.** agent-shieldr's
  second read-only layer is a session-level `SET`; behind a transaction-mode
  pooler each transaction can run on a different backend and that layer
  silently stops applying. agent-shieldr detects this (a Supabase endpoint
  heuristic plus a behavioral probe that also catches self-hosted PgBouncer
  in transaction mode) and exits rather than serve with degraded enforcement.
- Direct connections (`db.<project-ref>.supabase.co:5432`) also work but are
  IPv6-only on most Supabase plans; the session pooler works everywhere.
- Preflight a URL without starting the proxy:

```
agent-shieldr check "postgres://postgres.<project-ref>:${DB_PASSWORD}@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require"
```
```

- [ ] **Step 3: Add DECISIONS.md entries**

Append this section to `DECISIONS.md` before the `## Dependencies` section:

```markdown
## Pooler preflight (Supabase)

- **Transaction-mode pooling is detected and refused — no opt-out flag.**
  Layer 2 (`default_transaction_read_only`) is a session-level SET; behind a
  transaction-mode pooler (Supabase port 6543, PgBouncer) it silently stops
  persisting. Deny-by-default: refuse to start rather than serve with a
  silently degraded layer. Three fail-closed layers: a deterministic
  heuristic for Supabase's documented endpoint (`*.pooler.supabase.com:6543`),
  a behavioral startup probe, and a per-session guard read-back (audit event
  `guard_verification_failed`, client sees SQLSTATE 08004).
- **The probe cannot false-positive.** It sets the read-only guard plus a
  sentinel `statement_timeout` on a throwaway connection while a second
  "churn" connection competes for pooled backends, then reads both back (and
  `pg_backend_pid()`) across separate statements. On a pinned backend (direct
  or session pooling) session SETs persist by definition, so any mismatch
  proves transaction pooling. False negatives are possible — an idle pool can
  keep reusing one backend — which is why the heuristic and the per-session
  read-back exist.
- **Churn-connection failure degrades the probe instead of refusing**:
  `max_connections` pressure is a common legitimate condition. Errors on the
  probe connection itself still fail closed.
- **Proxy startup now requires a reachable upstream** (preflight runs in
  `Proxy::bind`). Previously the proxy could start with a down upstream and
  fail per-connection; failing fast surfaces misconfiguration immediately.
- **Test-only images**: `bitnami/pgbouncer:1.23.1` (pooler stand-in, both
  modes) and `supabase/postgres:15.8.1.085` (engine-delta suite). Runtime
  dependencies unchanged.
```

- [ ] **Step 4: Final full gate + commit**

Run: `just lint && just test`
Expected: PASS.

```bash
git add README.md DECISIONS.md
git commit -m "docs: Supabase support, pooler preflight decisions"
```

---

## Plan Self-Review (completed)

- **Spec coverage**: heuristic (Task 1), probe + churn fallback (Task 2), startup refusal (Task 3), per-session read-back + audit event + 08004 (Task 4), `agent-shieldr check` verdict (Task 5), PgBouncer session/transaction tests (Task 6), supabase/postgres engine-delta scenarios (Task 7), live smoke incl. CancelRequest observation + `just test-supabase` + gated CI (Task 8), README + DECISIONS (Task 9). Non-goals untouched: no data-path changes anywhere (`session.rs` is never modified).
- **Placeholders**: docker tags are pinned with explicit resolution commands where external drift is possible (Tasks 6/7, Step 1) — deliberate, not a placeholder.
- **Type consistency**: `ProbeSample { read_only, statement_timeout, backend_pid: String }` used identically in Tasks 1-2; `Settings.probe_iterations: usize` set in every `Settings` literal (Tasks 3, 6, 7, 8); refusal string `"transaction-mode pooling detected"` produced in Task 2 and asserted in Task 6.
