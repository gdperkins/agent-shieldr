# MySQL/MariaDB Support — M0+M1 (Restructure + Wire Core + Read-Only Floor) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A MySQL/MariaDB engine inside the agent-shieldr binary: an agent given `mysql://agent@127.0.0.1:6432/app` can run SELECTs (text protocol) against MySQL 8.0+ / MariaDB 10.6+, with writes blocked independently by the SQL classifier (layer 1) and a session read-only guard (layer 2), every statement audited.

**Architecture:** The existing PostgreSQL engine moves unchanged under `src/pg/` (M0). A new `src/mysql/` stack implements MySQL packet framing, trust-auth client handshake with capability pinning, upstream auth (`mysql_native_password` + `caching_sha2_password`), a minimal SELECT-only classifier on `sqlparser-rs`, and flavor-aware session guards. `main.rs` dispatches on the upstream URL scheme. Shared: config, audit, errors, a new `src/net.rs` (TLS + stream types).

**Tech Stack:** Rust, tokio, rustls (existing). New: `sqlparser` (MySQL dialect — scoped PRD exception, see spec), `mysql_common` (default-features off; auth scrambles + protocol constants). Dev-only: `mysql_async` test client, testcontainers images `mysql:8.0` and `mariadb:10.6`.

**Spec:** `docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md` (M0 and M1 sections; later milestones get their own plans as each gate passes).

## Global Constraints

- `pg_query` for **PostgreSQL** classification; `sqlparser-rs` is permitted **only** in `src/mysql/` (scoped exception per the spec — Task 5 records it in DECISIONS.md and amends CLAUDE.md).
- `postgres-protocol` never touches the MySQL path; `mysql_async` is a dev-dependency test client only — never on the data path (same rule as `tokio-postgres`).
- Data path streams raw frames/packets; no buffering of full result sets.
- No network calls other than to the upstream database. No telemetry.
- Deny-by-default: ambiguous choices resolve to the more restrictive option and are recorded in DECISIONS.md.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` at every commit.
- Keep the full existing suite green at every commit: `just test` (Docker needed for integration; `postgres:16-alpine` pre-pulled; Tasks 10–11 also need `mysql:8.0` and `mariadb:10.6` — pre-pull with `docker pull mysql:8.0 mariadb:10.6`... (run as two commands)).
- Conventional commits (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- Supported servers: MySQL 8.0+, MariaDB 10.6+. MySQL 8.4 disables `mysql_native_password`, so `caching_sha2_password` support is mandatory, not optional.
- M1 scope fence: masking, deny-tables, row caps, prepared statements, `COM_INIT_DB` are **not** in M1. Where a v1 feature is absent, agent-shieldr must refuse or reject (fail closed), never silently skip (Task 3 refuses mask/deny-table/copy-to config for the MySQL engine; Task 8 rejects unsupported commands).

---

### Task 1: M0 — move the PostgreSQL engine under `src/pg/` (pure move)

**Files:**
- Move (git mv): `src/proxy/` → `src/pg/proxy/`, `src/policy/` → `src/pg/policy/`, `src/masking/` → `src/pg/masking/`
- Create: `src/pg/mod.rs`
- Modify: `src/lib.rs`, `src/main.rs`, `src/config.rs`, `tests/integration.rs`, `tests/classifier.rs`, `tests/pooler.rs`, `tests/supabase_engine.rs`, `tests/supabase_live.rs` (import paths only)

**Interfaces:**
- Consumes: the entire existing crate as-is.
- Produces: `agent_shieldr::pg::{proxy, policy, masking}` module paths. `agent_shieldr::Proxy` and `agent_shieldr::Settings` re-exports keep working (`Proxy` now points at `pg::proxy::Proxy`). **No behavior change anywhere** — this commit is a pure move and must be reviewable as one.

- [ ] **Step 1: Move the trees**

```bash
mkdir -p src/pg
git mv src/proxy src/pg/proxy
git mv src/policy src/pg/policy
git mv src/masking src/pg/masking
```

- [ ] **Step 2: Create `src/pg/mod.rs`**

```rust
//! The PostgreSQL engine: wire protocol, pg_query classifier, OID-based
//! masking. Engine-agnostic layers (config, audit, errors) live at the crate
//! root; everything under this module is PostgreSQL-specific.

pub mod masking;
pub mod policy;
pub mod proxy;
```

- [ ] **Step 3: Update `src/lib.rs`**

Replace the three engine module declarations with `pg`:

```rust
//! agent-shieldr: a read-only database proxy for AI coding agents.
//!
//! Exposed as a library so integration tests can drive the proxy in-process;
//! `main.rs` is a thin CLI dispatcher over these modules.

pub mod audit;
pub mod config;
pub mod errors;
pub mod pg;

pub use config::Settings;
pub use pg::proxy::Proxy;
```

- [ ] **Step 4: Rewrite crate-internal paths mechanically**

```bash
# Inside the moved engine + shared files + tests: engine modules now live under pg::
LC_ALL=C find src tests -name '*.rs' -exec sed -i '' \
  -e 's/crate::policy/crate::pg::policy/g' \
  -e 's/crate::masking/crate::pg::masking/g' \
  -e 's/crate::proxy/crate::pg::proxy/g' \
  -e 's/agent_shieldr::policy/agent_shieldr::pg::policy/g' \
  -e 's/agent_shieldr::masking/agent_shieldr::pg::masking/g' \
  -e 's/agent_shieldr::proxy/agent_shieldr::pg::proxy/g' {} +
```

In `src/main.rs`, fix the grouped import by hand (sed above doesn't catch it):

```rust
use agent_shieldr::pg::{masking, proxy};
use agent_shieldr::{audit, config};
```

(Adjust the existing `use agent_shieldr::{audit, masking, proxy};` line and keep the
`config::{...}` import line as-is.)

- [ ] **Step 5: Build and chase stragglers**

Run: `cargo build --all-targets 2>&1 | head -50`
Expected: clean, or a handful of unresolved-path errors — fix each by prefixing `pg::`. Do NOT change any logic while fixing paths.

- [ ] **Step 6: Full verification**

Run: `just lint && just test`
Expected: everything green, zero behavior diffs. If any test fails, the move broke something — fix the path, never the test.

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "refactor: move PostgreSQL engine under src/pg (pure move, no logic changes)"
```

---

### Task 2: Shared stream + TLS module `src/net.rs`

The MySQL upstream needs the same rustls connector the PG engine uses (same sslmode semantics, same `NoVerify` for `require`/`prefer`). Extract it verbatim; PG behavior unchanged.

**Files:**
- Create: `src/net.rs`
- Modify: `src/lib.rs` (add `pub mod net;`)
- Modify: `src/pg/proxy/mod.rs` (replace `AsyncStream`/`BoxedStream` definitions with re-exports)
- Modify: `src/pg/proxy/upstream.rs:290-405` (use `net::wrap_tls`; delete the moved `tls_connector`/`NoVerify`)

**Interfaces:**
- Consumes: `crate::config::SslMode`, `crate::errors::AgentShieldrError`.
- Produces:
  - `pub trait net::AsyncStream: AsyncRead + AsyncWrite + Unpin + Send` (+ blanket impl), `pub type net::BoxedStream = Box<dyn AsyncStream>`
  - `pub async fn net::wrap_tls(tcp: tokio::net::TcpStream, host: &str, mode: SslMode) -> anyhow::Result<BoxedStream>` — TLS-wraps an already-connected TCP stream (the caller has already done any protocol-specific "may I start TLS?" dance).
  - `agent_shieldr::pg::proxy::{AsyncStream, BoxedStream}` continue to resolve (re-exports), so no other pg file changes.

- [ ] **Step 1: Create `src/net.rs`**

Move — verbatim, cut from `src/pg/proxy/upstream.rs` — the `fn tls_connector` (lines ~333–356) and `struct NoVerify` + its three impls (lines ~358–405), then add the stream types and wrapper:

```rust
//! Engine-agnostic networking: the boxed async-stream type both engines pass
//! around, and the rustls client connector implementing agent-shieldr's sslmode
//! semantics (require/prefer encrypt without verification; verify-ca and
//! verify-full verify chain + hostname — stricter than libpq, see DECISIONS.md).

use crate::config::SslMode;
use crate::errors::AgentShieldrError;
use anyhow::{bail, Context, Result};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxedStream = Box<dyn AsyncStream>;

/// TLS-wraps an established TCP stream. The caller has already completed any
/// protocol-level TLS negotiation (Postgres SSLRequest, MySQL SSLRequest
/// packet); this performs only the TLS handshake itself.
pub async fn wrap_tls(tcp: TcpStream, host: &str, mode: SslMode) -> Result<BoxedStream> {
    let connector = tls_connector(mode)?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| AgentShieldrError::InvalidUrl(format!("bad TLS host {host:?}")))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake with upstream")?;
    Ok(Box::new(tls))
}

// ... `fn tls_connector(mode: SslMode) -> Result<tokio_rustls::TlsConnector>`
// and `struct NoVerify` + impls: MOVED VERBATIM from src/pg/proxy/upstream.rs.
// The only edit: `fn tls_connector` stays private to this module.
```

- [ ] **Step 2: Point the pg engine at it**

In `src/pg/proxy/mod.rs`, delete the `AsyncStream` trait + blanket impl + `BoxedStream` alias and replace with:

```rust
pub use crate::net::{AsyncStream, BoxedStream};
```

In `src/pg/proxy/upstream.rs`, replace the `b'S' => { ... }` arm of `open_stream` with:

```rust
b'S' => crate::net::wrap_tls(tcp, &cfg.host, cfg.sslmode).await,
```

and delete the now-unused local `tls_connector`, `NoVerify`, and any imports the compiler flags as unused. Add `pub mod net;` to `src/lib.rs`.

- [ ] **Step 3: Verify**

Run: `just lint && just test`
Expected: all green — the TLS code paths are exercised by the existing supabase/pooler suites' `sslmode` handling and unit tests.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "refactor: extract shared TLS connector and stream types into src/net"
```

---

### Task 3: Engine detection in config (`mysql://` URLs, ssl-mode, M1 scope fences)

**Files:**
- Modify: `src/config.rs`
- Modify: `tests/integration.rs`, `tests/pooler.rs`, `tests/supabase_engine.rs` (add `engine: Engine::Postgres` to `Settings` literals)
- Modify: `src/main.rs` (`check()` uses `parse_upstream_url`; run-path dispatch lands in Task 9)

**Interfaces:**
- Consumes: existing `UpstreamConfig`, `SslMode`, `Settings`, `resolve()`.
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum config::Engine { Postgres, MySql }`
  - `Settings.engine: Engine` (new field)
  - `pub fn config::parse_mysql_url(url: &str) -> Result<UpstreamConfig>` (default port **3306**, `?ssl-mode=` DISABLED/PREFERRED/REQUIRED/VERIFY_CA/VERIFY_IDENTITY, case-insensitive; also accepts pg-style `?sslmode=` lowercase values; default `Prefer`)
  - `pub fn config::parse_upstream_url(url: &str) -> Result<(Engine, UpstreamConfig)>` — dispatches on scheme: `postgres`/`postgresql` → `parse_pg_url`, `mysql`/`mariadb` → `parse_mysql_url`.
  - `resolve()` sets `engine` and **fails closed** for MySQL + not-yet-implemented features: any `--mask`, `--deny-table`, or `--allow-copy-to` with a MySQL upstream is a startup error naming the milestone that delivers it.

- [ ] **Step 1: Write the failing unit tests**

Append to the existing `#[cfg(test)] mod tests` in `src/config.rs`:

```rust
#[test]
fn mysql_url_basic() {
    let (engine, cfg) = parse_upstream_url("mysql://root:pw@db.internal:3307/app").unwrap();
    assert_eq!(engine, Engine::MySql);
    assert_eq!(cfg.host, "db.internal");
    assert_eq!(cfg.port, 3307);
    assert_eq!(cfg.user, "root");
    assert_eq!(cfg.password, "pw");
    assert_eq!(cfg.database, "app");
    assert_eq!(cfg.sslmode, SslMode::Prefer);
}

#[test]
fn mysql_url_default_port_and_mariadb_alias() {
    let (engine, cfg) = parse_upstream_url("mariadb://u@h/db").unwrap();
    assert_eq!(engine, Engine::MySql);
    assert_eq!(cfg.port, 3306);
    assert_eq!(cfg.password, "");
}

#[test]
fn mysql_url_ssl_modes() {
    for (q, want) in [
        ("ssl-mode=DISABLED", SslMode::Disable),
        ("ssl-mode=PREFERRED", SslMode::Prefer),
        ("ssl-mode=REQUIRED", SslMode::Require),
        ("ssl-mode=VERIFY_CA", SslMode::VerifyCa),
        ("ssl-mode=VERIFY_IDENTITY", SslMode::VerifyFull),
        ("ssl-mode=required", SslMode::Require), // case-insensitive
        ("sslmode=require", SslMode::Require),   // pg-style spelling accepted
    ] {
        let (_, cfg) = parse_upstream_url(&format!("mysql://u:p@h/d?{q}")).unwrap();
        assert_eq!(cfg.sslmode, want, "query {q:?}");
    }
    assert!(parse_upstream_url("mysql://u:p@h/d?ssl-mode=bogus").is_err());
}

#[test]
fn mysql_url_percent_encoded_password() {
    let (_, cfg) = parse_upstream_url("mysql://u:p%40ss%2Fw@h/d").unwrap();
    assert_eq!(cfg.password, "p@ss/w");
}

#[test]
fn pg_urls_still_map_to_postgres_engine() {
    let (engine, _) = parse_upstream_url("postgres://u:p@h:5432/d").unwrap();
    assert_eq!(engine, Engine::Postgres);
    let (engine, _) = parse_upstream_url("postgresql://u:p@h/d").unwrap();
    assert_eq!(engine, Engine::Postgres);
}

#[test]
fn unknown_scheme_rejected() {
    assert!(parse_upstream_url("oracle://u:p@h/d").is_err());
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib config`
Expected: COMPILE ERROR — `Engine`, `parse_upstream_url` not found.

- [ ] **Step 3: Implement**

In `src/config.rs`:

1. Add next to `SslMode`:

```rust
/// Which wire-protocol engine serves this upstream, selected by URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Postgres,
    MySql,
}
```

2. Add `pub engine: Engine,` as the first field of `Settings` (doc comment: `/// Selected by the upstream URL scheme (postgres:// vs mysql://).`).

3. Implement URL dispatch. `parse_pg_url` already splits scheme/userinfo/host/port/db/query — factor `parse_mysql_url` the same way it does (reuse its percent-decoding helper; read it before writing this). The distinct parts:

```rust
pub fn parse_upstream_url(url: &str) -> Result<(Engine, UpstreamConfig)> {
    let scheme = url.split("://").next().unwrap_or_default().to_ascii_lowercase();
    match scheme.as_str() {
        "postgres" | "postgresql" => Ok((Engine::Postgres, parse_pg_url(url)?)),
        "mysql" | "mariadb" => Ok((Engine::MySql, parse_mysql_url(url)?)),
        other => bail!(AgentShieldrError::InvalidUrl(format!(
            "unsupported scheme {other:?} (expected postgres:// or mysql://)"
        ))),
    }
}

fn mysql_ssl_mode(value: &str) -> Result<SslMode> {
    // MySQL convention (--ssl-mode) plus pg-style lowercase spellings.
    Ok(match value.to_ascii_lowercase().replace('-', "_").as_str() {
        "disabled" | "disable" => SslMode::Disable,
        "preferred" | "prefer" => SslMode::Prefer,
        "required" | "require" => SslMode::Require,
        "verify_ca" => SslMode::VerifyCa,
        "verify_identity" | "verify_full" => SslMode::VerifyFull,
        other => bail!(AgentShieldrError::InvalidUrl(format!("unknown ssl-mode {other:?}"))),
    })
}
```

`parse_mysql_url` itself mirrors `parse_pg_url`'s structure with: default port `3306`, query keys `ssl-mode` and `sslmode` both routed through `mysql_ssl_mode` (the `replace('-', "_")` normalizes MySQL's `VERIFY_CA` and pg-style `verify-ca` to one spelling), unknown query keys rejected (deny-by-default, same as `parse_pg_url`).

4. In `resolve()`, after the existing URL parse: switch it to `parse_upstream_url`, store `engine`, and add the M1 scope fences:

```rust
if engine == Engine::MySql {
    if !masks.is_empty() {
        bail!("column masking for MySQL/MariaDB is not implemented yet (spec milestone M4); refusing to start rather than serve unmasked");
    }
    if !deny_tables.is_empty() {
        bail!("--deny-table for MySQL/MariaDB is not implemented yet (spec milestone M2)");
    }
    if allow_copy_to {
        bail!("--allow-copy-to is a PostgreSQL-only flag");
    }
    tracing::warn!("MySQL engine: row caps are not enforced yet (spec milestone M5)");
}
```

(Adapt variable names to `resolve()`'s locals — it builds these values before constructing `Settings`.)

5. Fix every `Settings { ... }` literal the compiler now flags (three test files + any in `src/`): add `engine: Engine::Postgres,` (tests import `agent_shieldr::config::Engine`). In `src/main.rs` `check()`, switch `parse_pg_url` to `parse_upstream_url` and for `Engine::MySql` print `"mysql upstream detected — engine checks land in Task 9"` and return Ok (temporary; Task 9 replaces it).

- [ ] **Step 4: Verify**

Run: `cargo test --lib config && just lint && just test-unit`
Expected: new tests PASS, everything else green.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: engine detection from upstream URL scheme (mysql://, ssl-mode mapping)"
```

---
### Task 4: MySQL packet framing (`src/mysql/packets.rs`)

MySQL framing: every wire packet is `[len: u24 LE][seq: u8][payload]`, payload ≤ `0xFFFFFF`. A logical payload of ≥ 16MB−1 bytes is split across consecutive packets; a packet whose payload length is exactly `0xFFFFFF` means "continued in the next packet" (an exact multiple is terminated by an empty packet). Reference: https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_basic_packets.html

**Files:**
- Create: `src/mysql/mod.rs`, `src/mysql/packets.rs`
- Modify: `src/lib.rs` (add `pub mod mysql;`), `Cargo.toml` (add `mysql_common`)

**Interfaces:**
- Consumes: `bytes`, `tokio::io`, `mysql_common::constants::{CapabilityFlags, StatusFlags}`.
- Produces (used by every later task):
  - `pub const MAX_PAYLOAD: usize = 0xFF_FFFF;` `pub const MAX_COMMAND_LEN: usize = 16 * 1024 * 1024;`
  - `pub struct Packet { pub seq: u8, pub payload: Bytes }`
  - `pub struct PacketReader<R> { pub fn new(R) -> Self; pub async fn next_packet(&mut self) -> Result<Option<Packet>>; pub async fn next_payload(&mut self) -> Result<Option<(u8, Bytes)>> }` — `next_payload` assembles split packets (returns the **first** packet's seq) and rejects assemblies over `MAX_COMMAND_LEN`.
  - `pub struct PacketWriter<W> { pub fn new(W) -> Self; pub async fn write_payload(&mut self, seq: u8, payload: &[u8]) -> Result<u8>; pub async fn forward(&mut self, p: &Packet) -> Result<()> }` — `write_payload` splits ≥16MB payloads and returns the next free seq; `forward` re-emits a packet verbatim (header rebuilt from `p`, byte-identical relay).
  - Helpers: `pub fn read_lenenc_int(buf: &mut &[u8]) -> Option<u64>`, `pub fn build_err(code: u16, sqlstate: &str, msg: &str) -> Bytes` (ERR *payload*), `pub fn build_handshake_ok() -> Bytes`, `pub fn is_eof(payload: &[u8]) -> bool`, `pub fn eof_status(payload: &[u8]) -> u16`, `pub fn ok_status(payload: &[u8]) -> Option<u16>`, `pub fn format_err(payload: &[u8]) -> String`.

- [ ] **Step 1: Add the dependency**

In `Cargo.toml` `[dependencies]`:

```toml
mysql_common = { version = "0.37", default-features = false }
```

Run: `cargo build` — must compile (crate unused so far). If default-features-off drops the `constants`/`scramble` modules (it should not; they are core), enable the minimal feature the compiler asks for and note it in the Task 6 DECISIONS.md entry.

- [ ] **Step 2: Write the failing unit tests**

Create `src/mysql/mod.rs`:

```rust
//! The MySQL/MariaDB engine. Spec:
//! docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md
//! M1 scope: text protocol (COM_QUERY), SELECT-only classifier, session
//! read-only guard, audit. No masking/deny-tables/row caps/prepared
//! statements yet — those are refused or rejected, never silently skipped.

pub mod packets;
```

Add `pub mod mysql;` to `src/lib.rs`. Create `src/mysql/packets.rs` with only the tests module:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn wire(packets: &[(&[u8], u8)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (payload, seq) in packets {
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
            out.push(*seq);
            out.extend_from_slice(payload);
        }
        out
    }

    #[tokio::test]
    async fn reads_single_packet() {
        let data = wire(&[(b"hello", 0)]);
        let mut r = PacketReader::new(&data[..]);
        let p = r.next_packet().await.unwrap().unwrap();
        assert_eq!(p.seq, 0);
        assert_eq!(&p.payload[..], b"hello");
        assert!(r.next_packet().await.unwrap().is_none()); // clean EOF
    }

    #[tokio::test]
    async fn eof_mid_packet_is_an_error() {
        let mut data = wire(&[(b"hello", 0)]);
        data.truncate(6); // header + 2 of 5 payload bytes
        let mut r = PacketReader::new(&data[..]);
        assert!(r.next_packet().await.is_err());
    }

    #[tokio::test]
    async fn assembles_split_payload() {
        // A 0xFFFFFF-byte chunk followed by a 3-byte remainder.
        let big = vec![0xAAu8; MAX_PAYLOAD];
        let data = wire(&[(&big, 0), (b"end", 1)]);
        let mut r = PacketReader::new(&data[..]);
        let (seq, payload) = r.next_payload().await.unwrap().unwrap();
        assert_eq!(seq, 0);
        assert_eq!(payload.len(), MAX_PAYLOAD + 3);
        assert_eq!(&payload[MAX_PAYLOAD..], b"end");
    }

    #[tokio::test]
    async fn oversized_assembly_rejected() {
        // MAX_COMMAND_LEN is 16MiB = MAX_PAYLOAD + 1 + a bit; two full chunks
        // exceed it.
        let big = vec![0u8; MAX_PAYLOAD];
        let data = wire(&[(&big, 0), (&big, 1), (b"x", 2)]);
        let mut r = PacketReader::new(&data[..]);
        assert!(r.next_payload().await.is_err());
    }

    #[tokio::test]
    async fn writer_splits_and_terminates_exact_multiple() {
        let payload = vec![0xBBu8; MAX_PAYLOAD]; // exactly one full chunk
        let mut sink = Vec::new();
        let next = {
            let mut w = PacketWriter::new(&mut sink);
            w.write_payload(0, &payload).await.unwrap()
        };
        // full chunk (seq 0) + terminating empty packet (seq 1)
        assert_eq!(next, 2);
        assert_eq!(sink.len(), 4 + MAX_PAYLOAD + 4);
        assert_eq!(&sink[4 + MAX_PAYLOAD..], &[0, 0, 0, 1]); // empty pkt, seq 1
    }

    #[test]
    fn lenenc_int_forms() {
        let mut b: &[u8] = &[0xFA];
        assert_eq!(read_lenenc_int(&mut b), Some(0xFA));
        let mut b: &[u8] = &[0xFC, 0x34, 0x12];
        assert_eq!(read_lenenc_int(&mut b), Some(0x1234));
        let mut b: &[u8] = &[0xFD, 0x56, 0x34, 0x12];
        assert_eq!(read_lenenc_int(&mut b), Some(0x123456));
        let mut b: &[u8] = &[0xFE, 1, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(read_lenenc_int(&mut b), Some(1));
        let mut b: &[u8] = &[0xFB]; // NULL marker is not an int
        assert_eq!(read_lenenc_int(&mut b), None);
        let mut b: &[u8] = &[0xFC, 0x01]; // truncated
        assert_eq!(read_lenenc_int(&mut b), None);
    }

    #[test]
    fn err_packet_round_trip() {
        let p = build_err(1235, "42000", "agent-shieldr: nope");
        assert_eq!(p[0], 0xFF);
        assert_eq!(u16::from_le_bytes([p[1], p[2]]), 1235);
        assert_eq!(p[3], b'#');
        assert_eq!(&p[4..9], b"42000");
        assert!(format_err(&p).contains("nope"));
        assert!(format_err(&p).contains("1235"));
    }

    #[test]
    fn eof_and_ok_classification() {
        // EOF: 0xFE, warnings=0, status=SERVER_MORE_RESULTS_EXISTS
        let eof = [0xFE, 0, 0, 0x08, 0x00];
        assert!(is_eof(&eof));
        assert_eq!(eof_status(&eof) & 0x0008, 0x0008);
        // a row whose first cell is a lenenc-0xFE 8-byte length is NOT an EOF
        let long_row = [0xFE, 9, 0, 0, 0, 0, 0, 0, 0, b'x'];
        assert!(!is_eof(&long_row));
        // OK: affected=0 (lenenc), last_insert_id=0 (lenenc), status, warnings
        let ok = [0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        assert_eq!(ok_status(&ok), Some(0x0002));
        assert!(ok_status(&[0xFF, 0, 0]).is_none());
    }
}
```

- [ ] **Step 3: Run to verify failure**

Run: `cargo test --lib mysql::packets`
Expected: COMPILE ERROR — none of the items exist.

- [ ] **Step 4: Implement**

Above the tests module in `src/mysql/packets.rs`:

```rust
//! MySQL wire packets: `[len: u24 LE][seq: u8][payload]`. Payloads of
//! `0xFFFFFF` bytes continue in the next packet; an exact multiple is
//! terminated by an empty packet. The relay path forwards packets verbatim
//! (`PacketWriter::forward`); assembly (`next_payload`) is only for packets
//! agent-shieldr itself must parse — client commands and handshakes — and is
//! capped at `MAX_COMMAND_LEN`, deny-by-default.

use anyhow::{bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest single wire packet payload (2^24 - 1).
pub const MAX_PAYLOAD: usize = 0xFF_FFFF;
/// Cap on an assembled logical payload agent-shieldr will parse. No legitimate
/// agent statement needs more; bigger is rejected (fail closed).
pub const MAX_COMMAND_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Packet {
    pub seq: u8,
    pub payload: Bytes,
}

pub struct PacketReader<R> {
    inner: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> PacketReader<R> {
    pub fn new(inner: R) -> PacketReader<R> {
        PacketReader {
            inner,
            buf: BytesMut::with_capacity(16 * 1024),
        }
    }

    /// Next wire packet. `Ok(None)` on clean EOF at a packet boundary.
    pub async fn next_packet(&mut self) -> Result<Option<Packet>> {
        loop {
            if self.buf.len() >= 4 {
                let len =
                    u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], 0]) as usize;
                if self.buf.len() >= 4 + len {
                    let mut frame = self.buf.split_to(4 + len);
                    let seq = frame[3];
                    frame.advance(4);
                    return Ok(Some(Packet {
                        seq,
                        payload: frame.freeze(),
                    }));
                }
            }
            let n = self.inner.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!("connection closed mid-packet");
            }
        }
    }

    /// Next logical payload, reassembling `0xFFFFFF`-length continuations.
    /// Returns the first packet's sequence id. Capped at `MAX_COMMAND_LEN`.
    pub async fn next_payload(&mut self) -> Result<Option<(u8, Bytes)>> {
        let first = match self.next_packet().await? {
            Some(p) => p,
            None => return Ok(None),
        };
        if first.payload.len() < MAX_PAYLOAD {
            return Ok(Some((first.seq, first.payload)));
        }
        let seq = first.seq;
        let mut out = BytesMut::from(&first.payload[..]);
        loop {
            let p = match self.next_packet().await? {
                Some(p) => p,
                None => bail!("connection closed inside a split packet"),
            };
            out.extend_from_slice(&p.payload);
            if out.len() > MAX_COMMAND_LEN {
                bail!("packet exceeds {MAX_COMMAND_LEN} bytes");
            }
            if p.payload.len() < MAX_PAYLOAD {
                return Ok(Some((seq, out.freeze())));
            }
        }
    }
}

pub struct PacketWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> PacketWriter<W> {
    pub fn new(inner: W) -> PacketWriter<W> {
        PacketWriter { inner }
    }

    /// Writes one logical payload, splitting at `MAX_PAYLOAD` (including the
    /// terminating empty packet for exact multiples). Returns the next free
    /// sequence id.
    pub async fn write_payload(&mut self, mut seq: u8, payload: &[u8]) -> Result<u8> {
        let mut out = BytesMut::new();
        let mut rest = payload;
        loop {
            let take = rest.len().min(MAX_PAYLOAD);
            out.put_uint_le(take as u64, 3);
            out.put_u8(seq);
            out.put_slice(&rest[..take]);
            seq = seq.wrapping_add(1);
            rest = &rest[take..];
            if take < MAX_PAYLOAD {
                break;
            }
        }
        self.inner.write_all(&out).await?;
        self.inner.flush().await?;
        Ok(seq)
    }

    /// Relays a wire packet verbatim (same seq, same payload).
    pub async fn forward(&mut self, p: &Packet) -> Result<()> {
        let mut header = [0u8; 4];
        header[..3].copy_from_slice(&(p.payload.len() as u32).to_le_bytes()[..3]);
        header[3] = p.seq;
        self.inner.write_all(&header).await?;
        self.inner.write_all(&p.payload).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

/// Length-encoded integer. `None` for the 0xFB NULL marker, 0xFF, or a
/// truncated buffer. Advances `buf` past the consumed bytes on success.
pub fn read_lenenc_int(buf: &mut &[u8]) -> Option<u64> {
    let (first, rest) = buf.split_first()?;
    match first {
        0x00..=0xFA => {
            *buf = rest;
            Some(*first as u64)
        }
        0xFC if rest.len() >= 2 => {
            let v = u16::from_le_bytes([rest[0], rest[1]]) as u64;
            *buf = &rest[2..];
            Some(v)
        }
        0xFD if rest.len() >= 3 => {
            let v = u32::from_le_bytes([rest[0], rest[1], rest[2], 0]) as u64;
            *buf = &rest[3..];
            Some(v)
        }
        0xFE if rest.len() >= 8 => {
            let v = u64::from_le_bytes(rest[..8].try_into().ok()?);
            *buf = &rest[8..];
            Some(v)
        }
        _ => None,
    }
}

/// ERR packet payload (CLIENT_PROTOCOL_41 form, which agent-shieldr always pins).
pub fn build_err(code: u16, sqlstate: &str, msg: &str) -> Bytes {
    debug_assert_eq!(sqlstate.len(), 5);
    let mut b = BytesMut::with_capacity(9 + msg.len());
    b.put_u8(0xFF);
    b.put_u16_le(code);
    b.put_u8(b'#');
    b.put_slice(&sqlstate.as_bytes()[..5]);
    b.put_slice(msg.as_bytes());
    b.freeze()
}

/// OK payload finishing the client handshake (status = SERVER_STATUS_AUTOCOMMIT).
pub fn build_handshake_ok() -> Bytes {
    Bytes::from_static(&[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])
}

/// EOF packet: tag 0xFE with a payload shorter than 9 bytes (a row whose
/// first cell starts with a lenenc 0xFE would be at least 9 bytes long).
pub fn is_eof(payload: &[u8]) -> bool {
    !payload.is_empty() && payload[0] == 0xFE && payload.len() < 9
}

/// Status flags of a classic EOF packet (`0xFE warnings:u16 status:u16`).
pub fn eof_status(payload: &[u8]) -> u16 {
    if payload.len() >= 5 {
        u16::from_le_bytes([payload[3], payload[4]])
    } else {
        0
    }
}

/// Status flags of an OK packet, or `None` if this is not an OK packet.
pub fn ok_status(payload: &[u8]) -> Option<u16> {
    if payload.first() != Some(&0x00) || payload.len() < 7 {
        return None;
    }
    let mut rest = &payload[1..];
    read_lenenc_int(&mut rest)?; // affected_rows
    read_lenenc_int(&mut rest)?; // last_insert_id
    if rest.len() < 2 {
        return None;
    }
    Some(u16::from_le_bytes([rest[0], rest[1]]))
}

/// Renders an upstream ERR payload as "code/message" for logs and errors.
pub fn format_err(payload: &[u8]) -> String {
    if payload.first() != Some(&0xFF) || payload.len() < 3 {
        return "malformed error packet".into();
    }
    let code = u16::from_le_bytes([payload[1], payload[2]]);
    let mut msg = &payload[3..];
    if msg.first() == Some(&b'#') && msg.len() >= 6 {
        msg = &msg[6..]; // skip '#' + 5-byte sqlstate
    }
    format!("server error {code}: {}", String::from_utf8_lossy(msg))
}
```

- [ ] **Step 5: Run tests**

Run: `cargo test --lib mysql::packets && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: MySQL wire packet framing (reader/writer, lenenc, ERR/OK/EOF helpers)"
```

---

### Task 5: Minimal M1 classifier (`src/mysql/classify.rs`) + parser-exception paperwork

M1 allowlist: exactly one statement, and it must be a `SELECT` (including UNION/CTE/VALUES forms) with no locking clause and no `INTO`. Everything else — including parse failures, multi-statements, `SET`, `USE`, `SHOW`, transactions — is rejected. M2 widens this to spec parity; rejections today are false-restrictive, never permissive.

**Files:**
- Create: `src/mysql/classify.rs`, `tests/classifier_mysql.rs`
- Modify: `src/mysql/mod.rs` (`pub mod classify;`), `Cargo.toml` (add `sqlparser`), `DECISIONS.md`, `CLAUDE.md`, `justfile`

**Interfaces:**
- Consumes: `sqlparser` (MySqlDialect).
- Produces:
  - `pub enum classify::Verdict { Allow { kind: &'static str }, Reject { kind: String, reason: String } }`
  - `pub fn classify::classify(sql: &str) -> Verdict`
  - Task 8's session calls `classify` for every `COM_QUERY`; audit uses `kind`/`reason` strings.

- [ ] **Step 1: Add the dependency + record the exception**

`Cargo.toml` `[dependencies]`:

```toml
sqlparser = "0.62"
```

Append to `DECISIONS.md` under a new `## MySQL engine (M1)` heading:

```markdown
## MySQL engine (M1)

- **`sqlparser-rs` (MySQL dialect) classifies MySQL/MariaDB SQL — a scoped
  exception to the PRD's parser ban.** The ban exists because pg_query is the
  real PostgreSQL parser and sqlparser-rs is not; for MySQL there is no
  extractable real-parser library at all. The exception covers `src/mysql/`
  only; the PostgreSQL path remains pg_query-exclusively. Dialect gaps fail
  closed: any statement sqlparser cannot parse is rejected, so parser gaps are
  false rejections, never bypasses. (Spec: 2026-07-13 design, Decisions §1.)
- **M1 classifier is SELECT-only.** SET/USE/SHOW/transaction-control arrive
  with the full allowlist in M2; until then they are rejected (false-restrictive
  by design).
```

In `CLAUDE.md`, amend the hard rule (first bullet under "Hard rules") to:

```markdown
- `pg_query` (libpg_query) for **PostgreSQL** SQL classification/rewriting —
  NEVER `sqlparser-rs` on the PostgreSQL path. The MySQL engine (`src/mysql/`)
  uses `sqlparser-rs` (MySQL dialect) under a scoped exception; see
  DECISIONS.md "MySQL engine (M1)".
```

- [ ] **Step 2: Write the failing tests**

Create `tests/classifier_mysql.rs`:

```rust
//! MySQL classifier unit tests — no Docker required. M1 scope: SELECT-only
//! allowlist; M2 extends this file to the full spec matrix.

use agent_shieldr::mysql::classify::{classify, Verdict};

fn allowed(sql: &str) {
    match classify(sql) {
        Verdict::Allow { .. } => {}
        Verdict::Reject { reason, .. } => panic!("expected allow for {sql:?}, got: {reason}"),
    }
}

fn rejected(sql: &str) {
    if let Verdict::Allow { kind } = classify(sql) {
        panic!("expected reject for {sql:?}, got allow ({kind})");
    }
}

#[test]
fn plain_selects_allowed() {
    allowed("SELECT 1");
    allowed("SELECT * FROM users WHERE id = 1");
    allowed("SELECT u.name FROM users u JOIN orders o ON o.user_id = u.id");
    allowed("SELECT (SELECT MAX(id) FROM orders)");
    allowed("WITH recent AS (SELECT * FROM orders) SELECT COUNT(*) FROM recent");
    allowed("SELECT a FROM t UNION SELECT b FROM u");
    allowed("VALUES ROW(1,2)");
    allowed("SELECT @@version_comment LIMIT 1"); // mysql CLI banner query
    allowed("select 1 -- trailing comment");
}

#[test]
fn dml_and_ddl_rejected() {
    rejected("INSERT INTO t VALUES (1)");
    rejected("UPDATE t SET a = 1");
    rejected("DELETE FROM t");
    rejected("REPLACE INTO t VALUES (1)");
    rejected("DROP TABLE t");
    rejected("CREATE TABLE t (a INT)");
    rejected("CREATE TEMPORARY TABLE t (a INT)"); // writable even in RO txns
    rejected("TRUNCATE TABLE t");
    rejected("ALTER TABLE t ADD COLUMN b INT");
    rejected("GRANT SELECT ON *.* TO 'x'@'%'");
    rejected("LOAD DATA INFILE '/tmp/x' INTO TABLE t");
}

#[test]
fn m1_scope_statements_rejected_for_now() {
    // Legitimate statements that M2 will allow — M1 rejects (fail closed).
    rejected("SHOW TABLES");
    rejected("USE app");
    rejected("SET NAMES utf8mb4");
    rejected("BEGIN");
    rejected("START TRANSACTION");
    rejected("COMMIT");
    rejected("EXPLAIN SELECT 1");
}

#[test]
fn side_channels_rejected() {
    rejected("SELECT * FROM t FOR UPDATE");
    rejected("SELECT * FROM t FOR SHARE");
    rejected("SELECT * FROM t LOCK IN SHARE MODE");
    rejected("SELECT * FROM t INTO OUTFILE '/tmp/leak'");
    rejected("SELECT * FROM t INTO DUMPFILE '/tmp/leak'");
    rejected("SELECT 1 INTO @v");
    rejected("CALL some_proc()");
    rejected("DO SLEEP(1)");
    rejected("HANDLER t OPEN");
    rejected("PREPARE s FROM 'SELECT 1'");
    rejected("EXECUTE s");
    rejected("KILL 42");
    rejected("XA START 'x'");
    rejected("LOCK TABLES t READ");
    rejected("SET GLOBAL max_connections = 1");
    rejected("SET SESSION transaction_read_only = OFF");
}

#[test]
fn multi_statement_and_garbage_rejected() {
    rejected("SELECT 1; SELECT 2");
    rejected("SELECT 1; DROP TABLE users");
    rejected("");
    rejected("   ");
    rejected("SELEC 1");
    rejected("SELECT * FROM"); // parse error → fail closed
}
```

- [ ] **Step 3: Run to verify failure**

Run: `cargo test --test classifier_mysql`
Expected: COMPILE ERROR — `agent_shieldr::mysql::classify` does not exist.

- [ ] **Step 4: Implement**

Create `src/mysql/classify.rs` (add `pub mod classify;` to `src/mysql/mod.rs`):

```rust
//! Layer-1 SQL classification for the MySQL engine (M1: SELECT-only).
//!
//! sqlparser-rs (MySqlDialect) under a scoped PRD exception — see DECISIONS.md
//! "MySQL engine (M1)". The allowlist principle from the PG engine carries
//! over exactly: anything not explicitly allowed — including anything the
//! parser cannot parse — is rejected. Parser gaps therefore fail closed.

use sqlparser::ast::{Query, SetExpr, Statement};
use sqlparser::dialect::MySqlDialect;
use sqlparser::parser::Parser;

#[derive(Debug, Clone)]
pub enum Verdict {
    Allow { kind: &'static str },
    Reject { kind: String, reason: String },
}

fn reject(kind: &str, reason: impl Into<String>) -> Verdict {
    Verdict::Reject {
        kind: kind.to_string(),
        reason: reason.into(),
    }
}

pub fn classify(sql: &str) -> Verdict {
    let statements = match Parser::parse_sql(&MySqlDialect {}, sql) {
        Ok(s) => s,
        Err(e) => return reject("parse_error", format!("statement not permitted (unparseable: {e})")),
    };
    match statements.len() {
        0 => reject("empty", "empty statement"),
        1 => classify_statement(&statements[0]),
        n => reject("multi_statement", format!("multi-statement batches are not permitted ({n} statements)")),
    }
}

fn classify_statement(stmt: &Statement) -> Verdict {
    match stmt {
        Statement::Query(q) => classify_query(q),
        other => reject(
            "not_allowed",
            format!("statement kind not permitted (M1 allows SELECT only): {}", kind_name(other)),
        ),
    }
}

fn classify_query(q: &Query) -> Verdict {
    if !q.locks.is_empty() {
        return reject("locking_select", "SELECT with a locking clause (FOR UPDATE/SHARE) is not permitted");
    }
    if let Some(reason) = body_disallowed(&q.body) {
        return reject("select_side_channel", reason);
    }
    Verdict::Allow { kind: "select" }
}

/// Walks the set-expression tree; returns a rejection reason for anything
/// that is not a plain read (SELECT INTO, nested DML, unknown node kinds).
fn body_disallowed(body: &SetExpr) -> Option<String> {
    match body {
        SetExpr::Select(s) => {
            if s.into.is_some() {
                return Some("SELECT ... INTO is not permitted".into());
            }
            None
        }
        SetExpr::Query(q) => {
            if !q.locks.is_empty() {
                return Some("nested SELECT with a locking clause is not permitted".into());
            }
            body_disallowed(&q.body)
        }
        SetExpr::SetOperation { left, right, .. } => {
            body_disallowed(left).or_else(|| body_disallowed(right))
        }
        SetExpr::Values(_) => None,
        // Insert/Update/Delete/Table and any future variants: fail closed.
        other => Some(format!("query body not permitted: {}", set_expr_name(other))),
    }
}

fn kind_name(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Insert { .. } => "INSERT",
        Statement::Update { .. } => "UPDATE",
        Statement::Delete { .. } => "DELETE",
        Statement::Drop { .. } => "DROP",
        Statement::Truncate { .. } => "TRUNCATE",
        Statement::CreateTable { .. } => "CREATE TABLE",
        Statement::AlterTable { .. } => "ALTER TABLE",
        Statement::ShowVariable { .. } | Statement::ShowTables { .. } => "SHOW",
        Statement::Use { .. } => "USE",
        Statement::StartTransaction { .. } => "BEGIN/START TRANSACTION",
        Statement::Commit { .. } => "COMMIT",
        Statement::Rollback { .. } => "ROLLBACK",
        Statement::Call { .. } => "CALL",
        Statement::Prepare { .. } => "PREPARE",
        Statement::Execute { .. } => "EXECUTE",
        Statement::Kill { .. } => "KILL",
        _ => "other",
    }
}

fn set_expr_name(e: &SetExpr) -> &'static str {
    match e {
        SetExpr::Insert(_) => "INSERT",
        SetExpr::Update(_) => "UPDATE",
        SetExpr::Table(_) => "TABLE",
        _ => "other",
    }
}
```

**sqlparser 0.62 API notes for the implementer** (field/variant names above track 0.62; if the pinned version resolves differently, the compiler tells you — adjust the *names*, never the deny-by-default structure):
- `Query { body, locks, .. }` — always destructure with `..`; the struct has many fields.
- Statement variants are numerous; `kind_name`'s `_ => "other"` arm keeps the match total. Only `Statement::Query` is ever allowed — the `kind_name` detail exists purely for good audit/reject messages.
- If any test-listed statement (e.g. `HANDLER t OPEN`, `LOCK IN SHARE MODE`) is a *parse error* in this sqlparser version, that is fine — the test asserts rejection, not the rejection path.
- If `SELECT @@version_comment LIMIT 1` fails to parse (older sqlparser MySQL dialects varied here), do NOT special-case a regex bypass — upgrade the crate or accept the CLI banner query failing with a visible error; record whichever in DECISIONS.md.

- [ ] **Step 5: Run tests**

Run: `cargo test --test classifier_mysql && just lint`
Expected: PASS. Update `justfile` `test-unit` recipe to include the new suite:

```make
test-unit:
    cargo test --lib
    cargo test --test classifier
    cargo test --test classifier_mysql
```

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: minimal MySQL classifier (SELECT-only allowlist, sqlparser scoped exception)"
```

---
### Task 6: Upstream connection + auth (`src/mysql/proxy/upstream.rs`)

Connects to MySQL/MariaDB: parse HandshakeV10, detect flavor, optional TLS (MySQL's SSLRequest happens *after* the server handshake, unlike Postgres), authenticate via `mysql_native_password` or `caching_sha2_password` (full auth requires TLS — fail closed with an actionable message otherwise), apply and verify flavor-specific session guards.

Protocol reference: https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html — consult it rather than guessing; connection-phase framing mistakes are this milestone's highest-risk area.

**Files:**
- Create: `src/mysql/proxy/mod.rs`, `src/mysql/proxy/upstream.rs`
- Modify: `src/mysql/mod.rs` (`pub mod proxy;`), `DECISIONS.md`

**Interfaces:**
- Consumes: `packets::*` (Task 4), `net::wrap_tls` (Task 2), `config::{UpstreamConfig, SslMode}`, `mysql_common::constants::CapabilityFlags`.
- Produces:
  - `src/mysql/proxy/mod.rs`: `pub fn proxy_caps() -> CapabilityFlags`, `pub fn required_caps() -> CapabilityFlags` (plus, in Task 7, `Shared`/`Proxy`).
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum upstream::Flavor { MySql, MariaDb }` with `pub fn as_str(&self) -> &'static str` (`"mysql"` / `"mariadb"`)
  - `#[derive(Debug, Clone)] pub struct upstream::ServerInfo { pub version: String, pub flavor: Flavor, pub capabilities: CapabilityFlags }`
  - `pub struct upstream::Upstream { pub reader: PacketReader<ReadHalf<BoxedStream>>, pub writer: PacketWriter<WriteHalf<BoxedStream>>, pub info: ServerInfo, pub thread_id: u32, pub effective_caps: CapabilityFlags }`
  - `pub async fn upstream::connect(cfg: &UpstreamConfig, desired_caps: CapabilityFlags) -> Result<Upstream>`
  - `impl Upstream`: `pub async fn query_rows(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>>`, `pub async fn query_drop(&mut self, sql: &str) -> Result<()>`, `pub async fn apply_guards(&mut self, timeout: Duration) -> Result<()>`, `pub async fn verify_guards(&mut self) -> Result<()>`, `pub async fn quit(mut self)`
  - `pub fn upstream::guard_sql(flavor: Flavor, timeout: Duration) -> String`, `pub fn upstream::guard_readback_sql(flavor: Flavor) -> &'static str`
  - `pub fn upstream::parse_handshake(payload: &[u8]) -> Result<Handshake>` with `pub struct Handshake { pub server_version: String, pub thread_id: u32, pub nonce: Vec<u8>, pub capabilities: CapabilityFlags, pub auth_plugin: String }`
  - `pub fn upstream::detect_flavor(raw_version: &str) -> (Flavor, String)`
  - `pub fn upstream::build_server_handshake(version: &str, thread_id: u32, salt: &[u8; 20], caps: CapabilityFlags) -> Bytes` (also used by Task 7's client side — kept here so build and parse sit together and round-trip in tests)

- [ ] **Step 1: Write the failing unit tests**

Create `src/mysql/proxy/mod.rs`:

```rust
//! MySQL engine: listener, connection lifecycle, capability policy.

pub mod upstream;

use mysql_common::constants::CapabilityFlags;

/// Everything agent-shieldr is willing to speak, on either side. Both connections
/// are pinned to (client ∩ upstream ∩ this), so resultset frames stream
/// through without re-framing. Deliberately excluded — never advertised,
/// never requested (see spec §"Wire protocol & auth" and DECISIONS.md):
/// MULTI_STATEMENTS (protocol-level `SELECT 1; DROP ...` bypass),
/// LOCAL_FILES (client-file exfiltration), COMPRESS, SSL (client side is
/// loopback plaintext), DEPRECATE_EOF (M1 pins classic EOF framing so the
/// relay state machine has exactly one shape), QUERY_ATTRIBUTES (changes
/// COM_QUERY layout), SESSION_TRACK (changes OK layout), CONNECT_ATTRS.
pub fn proxy_caps() -> CapabilityFlags {
    CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB
        | CapabilityFlags::CLIENT_TRANSACTIONS
        | CapabilityFlags::CLIENT_FOUND_ROWS
        | CapabilityFlags::CLIENT_IGNORE_SPACE
        | CapabilityFlags::CLIENT_MULTI_RESULTS
        | CapabilityFlags::CLIENT_PS_MULTI_RESULTS
}

/// The upstream must offer at least these or agent-shieldr refuses at preflight.
pub fn required_caps() -> CapabilityFlags {
    CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB
}
```

Create `src/mysql/proxy/upstream.rs` containing only the tests module for now:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use mysql_common::constants::CapabilityFlags;
    use std::time::Duration;

    #[test]
    fn flavor_detection() {
        assert_eq!(detect_flavor("8.0.36"), (Flavor::MySql, "8.0.36".into()));
        // MariaDB prepends a replication-compat "5.5.5-" prefix.
        assert_eq!(
            detect_flavor("5.5.5-10.6.22-MariaDB-1:10.6.22+maria~ubu2004"),
            (Flavor::MariaDb, "10.6.22-MariaDB-1:10.6.22+maria~ubu2004".into())
        );
        assert_eq!(detect_flavor("11.4.2-MariaDB"), (Flavor::MariaDb, "11.4.2-MariaDB".into()));
    }

    #[test]
    fn guard_sql_per_flavor() {
        let t = Duration::from_secs(15);
        assert_eq!(
            guard_sql(Flavor::MySql, t),
            "SET SESSION transaction_read_only = ON, SESSION max_execution_time = 15000"
        );
        assert_eq!(
            guard_sql(Flavor::MariaDb, t),
            "SET SESSION tx_read_only = ON, SESSION max_statement_time = 15"
        );
        assert!(guard_readback_sql(Flavor::MySql).contains("@@session.transaction_read_only"));
        assert!(guard_readback_sql(Flavor::MariaDb).contains("@@session.tx_read_only"));
    }

    #[test]
    fn handshake_build_parse_round_trip() {
        let salt: [u8; 20] = *b"abcdefghijklmnopqrst";
        let caps = crate::mysql::proxy::proxy_caps();
        let payload = build_server_handshake("8.0.36", 0x42, &salt, caps);
        let hs = parse_handshake(&payload).unwrap();
        assert_eq!(hs.server_version, "8.0.36");
        assert_eq!(hs.thread_id, 0x42);
        assert_eq!(hs.nonce, salt.to_vec());
        assert_eq!(hs.auth_plugin, "mysql_native_password");
        assert!(hs.capabilities.contains(CapabilityFlags::CLIENT_PROTOCOL_41));
        assert!(!hs.capabilities.contains(CapabilityFlags::CLIENT_DEPRECATE_EOF));
    }

    #[test]
    fn auth_response_shapes() {
        let nonce = [7u8; 20];
        // Empty password → empty auth response (protocol convention).
        assert!(auth_response("mysql_native_password", "", &nonce).unwrap().is_empty());
        assert_eq!(auth_response("mysql_native_password", "pw", &nonce).unwrap().len(), 20);
        assert_eq!(auth_response("caching_sha2_password", "pw", &nonce).unwrap().len(), 32);
        assert!(auth_response("sha256_password", "pw", &nonce).is_err());
    }
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy` — COMPILE ERROR (items missing). Add `pub mod proxy;` to `src/mysql/mod.rs` first.

- [ ] **Step 3: Implement `src/mysql/proxy/upstream.rs`**

```rust
//! Upstream MySQL/MariaDB connection: HandshakeV10, optional TLS, auth
//! plugins, session guards (layer 2 of read-only enforcement).

use crate::config::{SslMode, UpstreamConfig};
use crate::errors::AgentShieldrError;
use crate::mysql::packets::{
    format_err, is_eof, read_lenenc_int, PacketReader, PacketWriter,
};
use crate::net::BoxedStream;
use anyhow::{bail, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use mysql_common::constants::CapabilityFlags;
use std::time::Duration;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    MySql,
    MariaDb,
}

impl Flavor {
    pub fn as_str(&self) -> &'static str {
        match self {
            Flavor::MySql => "mysql",
            Flavor::MariaDb => "mariadb",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub version: String,
    pub flavor: Flavor,
    pub capabilities: CapabilityFlags,
}

pub struct Upstream {
    pub reader: PacketReader<ReadHalf<BoxedStream>>,
    pub writer: PacketWriter<WriteHalf<BoxedStream>>,
    pub info: ServerInfo,
    pub thread_id: u32,
    pub effective_caps: CapabilityFlags,
}

/// MariaDB reports "5.5.5-<real version>" for replication compatibility.
pub fn detect_flavor(raw: &str) -> (Flavor, String) {
    let version = raw.strip_prefix("5.5.5-").unwrap_or(raw).to_string();
    if version.to_ascii_lowercase().contains("mariadb") {
        (Flavor::MariaDb, version)
    } else {
        (Flavor::MySql, version)
    }
}

/// Layer 2. MySQL renamed `tx_read_only` → `transaction_read_only` in 8.0;
/// MariaDB kept the old name. Timeout: `max_execution_time` (ms, MySQL) vs
/// `max_statement_time` (s, MariaDB).
pub fn guard_sql(flavor: Flavor, timeout: Duration) -> String {
    match flavor {
        Flavor::MySql => format!(
            "SET SESSION transaction_read_only = ON, SESSION max_execution_time = {}",
            timeout.as_millis()
        ),
        Flavor::MariaDb => format!(
            "SET SESSION tx_read_only = ON, SESSION max_statement_time = {}",
            timeout.as_secs().max(1)
        ),
    }
}

pub fn guard_readback_sql(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::MySql => "SELECT @@session.transaction_read_only, @@session.max_execution_time",
        Flavor::MariaDb => "SELECT @@session.tx_read_only, @@session.max_statement_time",
    }
}

#[derive(Debug)]
pub struct Handshake {
    pub server_version: String,
    pub thread_id: u32,
    pub nonce: Vec<u8>,
    pub capabilities: CapabilityFlags,
    pub auth_plugin: String,
}

fn take_cstr<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let end = buf
        .iter()
        .position(|&b| b == 0)
        .context("unterminated string in handshake")?;
    let (s, rest) = buf.split_at(end);
    *buf = &rest[1..];
    Ok(s)
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if buf.len() < n {
        bail!("handshake truncated");
    }
    let (s, rest) = buf.split_at(n);
    *buf = rest;
    Ok(s)
}

/// HandshakeV10:
/// https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_handshake_v10.html
pub fn parse_handshake(payload: &[u8]) -> Result<Handshake> {
    let mut b = payload;
    let proto = take(&mut b, 1)?[0];
    if proto != 0x0A {
        bail!(AgentShieldrError::UpstreamProtocol(format!(
            "unsupported handshake protocol version {proto}"
        )));
    }
    let server_version = String::from_utf8_lossy(take_cstr(&mut b)?).into_owned();
    let thread_id = u32::from_le_bytes(take(&mut b, 4)?.try_into().unwrap());
    let mut nonce = take(&mut b, 8)?.to_vec();
    take(&mut b, 1)?; // filler
    let cap_low = u16::from_le_bytes(take(&mut b, 2)?.try_into().unwrap());
    take(&mut b, 1)?; // charset
    take(&mut b, 2)?; // status flags
    let cap_high = u16::from_le_bytes(take(&mut b, 2)?.try_into().unwrap());
    let capabilities = CapabilityFlags::from_bits_truncate(
        (cap_low as u32) | ((cap_high as u32) << 16),
    );
    let auth_len = take(&mut b, 1)?[0] as usize;
    take(&mut b, 10)?; // reserved (MariaDB stashes extended caps here; ignored)
    if capabilities.contains(CapabilityFlags::CLIENT_SECURE_CONNECTION) {
        let part2 = take(&mut b, std::cmp::max(13, auth_len.saturating_sub(8)))?;
        nonce.extend_from_slice(part2);
        if nonce.last() == Some(&0) {
            nonce.pop(); // trailing NUL is not part of the scramble
        }
        nonce.truncate(20);
    }
    let auth_plugin = if capabilities.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH) {
        String::from_utf8_lossy(take_cstr(&mut b)?).into_owned()
    } else {
        "mysql_native_password".into()
    };
    Ok(Handshake {
        server_version,
        thread_id,
        nonce,
        capabilities,
        auth_plugin,
    })
}

/// HandshakeV10 we synthesize toward the client (Task 7). Kept beside the
/// parser so the pair round-trips in unit tests.
pub fn build_server_handshake(
    version: &str,
    thread_id: u32,
    salt: &[u8; 20],
    caps: CapabilityFlags,
) -> Bytes {
    let bits = caps.bits();
    let mut b = BytesMut::with_capacity(96 + version.len());
    b.put_u8(0x0A);
    b.put_slice(version.as_bytes());
    b.put_u8(0);
    b.put_u32_le(thread_id);
    b.put_slice(&salt[..8]);
    b.put_u8(0);
    b.put_u16_le((bits & 0xFFFF) as u16);
    b.put_u8(45); // utf8mb4_general_ci — known to every supported server
    b.put_u16_le(0x0002); // SERVER_STATUS_AUTOCOMMIT
    b.put_u16_le((bits >> 16) as u16);
    b.put_u8(21); // auth plugin data length (8 + 12 + NUL)
    b.put_slice(&[0u8; 10]);
    b.put_slice(&salt[8..20]);
    b.put_u8(0);
    b.put_slice(b"mysql_native_password");
    b.put_u8(0);
    b.freeze()
}

/// Scrambled auth response for the given plugin. Empty password → empty
/// response (protocol convention). mysql_common implements the scramble math.
fn auth_response(plugin: &str, password: &str, nonce: &[u8]) -> Result<Vec<u8>> {
    let nonce = &nonce[..nonce.len().min(20)];
    match plugin {
        "mysql_native_password" => Ok(mysql_common::scramble::scramble_native(
            nonce,
            password.as_bytes(),
        )
        .map(|a| a.to_vec())
        .unwrap_or_default()),
        "caching_sha2_password" => Ok(mysql_common::scramble::scramble_sha256(
            nonce,
            password.as_bytes(),
        )
        .map(|a| a.to_vec())
        .unwrap_or_default()),
        other => bail!(AgentShieldrError::UpstreamAuth(format!(
            "unsupported auth plugin {other:?} (supported: mysql_native_password, caching_sha2_password)"
        ))),
    }
}

pub async fn connect(cfg: &UpstreamConfig, desired_caps: CapabilityFlags) -> Result<Upstream> {
    let mut tcp = TcpStream::connect((cfg.host.as_str(), cfg.port))
        .await
        .with_context(|| format!("connecting to {}:{}", cfg.host, cfg.port))?;
    tcp.set_nodelay(true)?;

    // The server speaks first. Read the handshake straight off the TCP
    // stream; the server sends nothing further until our response.
    let (hs_seq, hs_payload) = {
        let mut r = PacketReader::new(&mut tcp);
        let (seq, payload) = r
            .next_payload()
            .await?
            .context("upstream closed before handshake")?;
        (seq, payload)
    };
    if hs_payload.first() == Some(&0xFF) {
        bail!(AgentShieldrError::UpstreamProtocol(format_err(&hs_payload)));
    }
    let hs = parse_handshake(&hs_payload)?;
    let (flavor, version) = detect_flavor(&hs.server_version);

    let missing = super::required_caps() - hs.capabilities;
    if !missing.is_empty() {
        bail!(AgentShieldrError::UpstreamProtocol(format!(
            "server lacks required capabilities: {missing:?}"
        )));
    }
    let effective = desired_caps & hs.capabilities & super::proxy_caps() | super::required_caps();

    let use_tls = match cfg.sslmode {
        SslMode::Disable => false,
        SslMode::Prefer => hs.capabilities.contains(CapabilityFlags::CLIENT_SSL),
        _ => {
            if !hs.capabilities.contains(CapabilityFlags::CLIENT_SSL) {
                bail!(AgentShieldrError::UpstreamProtocol(
                    "server does not offer TLS but ssl-mode requires it".into()
                ));
            }
            true
        }
    };

    let mut seq = hs_seq.wrapping_add(1);
    let wire_caps = if use_tls {
        effective | CapabilityFlags::CLIENT_SSL
    } else {
        effective
    };

    let stream: BoxedStream = if use_tls {
        // SSLRequest = the fixed 32-byte prefix of HandshakeResponse41.
        let mut ssl_req = BytesMut::with_capacity(32);
        ssl_req.put_u32_le(wire_caps.bits());
        ssl_req.put_u32_le(crate::mysql::packets::MAX_COMMAND_LEN as u32);
        ssl_req.put_u8(45);
        ssl_req.put_slice(&[0u8; 23]);
        let mut w = PacketWriter::new(&mut tcp);
        seq = w.write_payload(seq, &ssl_req).await?;
        crate::net::wrap_tls(tcp, &cfg.host, cfg.sslmode).await?
    } else {
        Box::new(tcp)
    };

    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = PacketReader::new(read_half);
    let mut writer = PacketWriter::new(write_half);

    // HandshakeResponse41.
    let scramble = auth_response(&hs.auth_plugin, &cfg.password, &hs.nonce)?;
    let mut resp = BytesMut::with_capacity(96);
    resp.put_u32_le(wire_caps.bits());
    resp.put_u32_le(crate::mysql::packets::MAX_COMMAND_LEN as u32);
    resp.put_u8(45);
    resp.put_slice(&[0u8; 23]);
    resp.put_slice(cfg.user.as_bytes());
    resp.put_u8(0);
    if effective.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) {
        resp.put_u8(scramble.len() as u8); // scrambles are < 251 bytes: 1-byte lenenc
    } else {
        resp.put_u8(scramble.len() as u8);
    }
    resp.put_slice(&scramble);
    resp.put_slice(cfg.database.as_bytes());
    resp.put_u8(0);
    resp.put_slice(hs.auth_plugin.as_bytes());
    resp.put_u8(0);
    seq = writer.write_payload(seq, &resp).await?;

    // Authentication loop.
    loop {
        let p = reader
            .next_packet()
            .await?
            .context("upstream closed during authentication")?;
        seq = p.seq.wrapping_add(1);
        match p.payload.first() {
            Some(0x00) => break, // OK — authenticated
            Some(0xFF) => bail!(AgentShieldrError::UpstreamAuth(format_err(&p.payload))),
            Some(0xFE) => {
                // AuthSwitchRequest: plugin name + new nonce.
                let mut b = &p.payload[1..];
                let plugin = String::from_utf8_lossy(take_cstr(&mut b)?).into_owned();
                let mut nonce = b.to_vec();
                if nonce.last() == Some(&0) {
                    nonce.pop();
                }
                let data = auth_response(&plugin, &cfg.password, &nonce)?;
                seq = writer.write_payload(seq, &data).await?;
            }
            Some(0x01) => match p.payload.get(1) {
                Some(0x03) => {} // caching_sha2 fast-auth success; OK follows
                Some(0x04) => {
                    // Full auth: cleartext password — only ever over TLS.
                    if !use_tls {
                        bail!(AgentShieldrError::UpstreamAuth(
                            "caching_sha2_password full authentication requires an encrypted \
                             connection: add ?ssl-mode=REQUIRED to the upstream URL, or use a \
                             mysql_native_password account"
                                .into()
                        ));
                    }
                    let mut pw = cfg.password.as_bytes().to_vec();
                    pw.push(0);
                    seq = writer.write_payload(seq, &pw).await?;
                }
                other => bail!(AgentShieldrError::UpstreamAuth(format!(
                    "unexpected auth continuation {other:?}"
                ))),
            },
            other => bail!(AgentShieldrError::UpstreamProtocol(format!(
                "unexpected packet during authentication: {other:?}"
            ))),
        }
    }

    Ok(Upstream {
        reader,
        writer,
        info: ServerInfo {
            version,
            flavor,
            capabilities: hs.capabilities,
        },
        thread_id: hs.thread_id,
        effective_caps: effective,
    })
}

impl Upstream {
    /// Sends COM_QUERY and parses a text resultset (classic EOF framing —
    /// agent-shieldr never negotiates CLIENT_DEPRECATE_EOF). For guard/preflight
    /// SQL only; the data path relays packets without parsing rows.
    pub async fn query_rows(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>> {
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(0x03); // COM_QUERY
        cmd.extend_from_slice(sql.as_bytes());
        self.writer.write_payload(0, &cmd).await?;

        let (_, head) = self.reader.next_payload().await?.context("upstream closed")?;
        match head.first() {
            Some(0xFF) => bail!(AgentShieldrError::UpstreamProtocol(format_err(&head))),
            Some(0x00) => return Ok(vec![]),
            Some(0xFB) => bail!("unexpected LOCAL INFILE request"),
            _ => {}
        }
        let mut b = &head[..];
        let ncols = read_lenenc_int(&mut b).context("bad column count")? as usize;
        for _ in 0..ncols {
            self.reader.next_payload().await?.context("upstream closed")?;
        }
        let (_, eof) = self.reader.next_payload().await?.context("upstream closed")?;
        if !is_eof(&eof) {
            bail!("missing EOF after column definitions");
        }
        let mut rows = Vec::new();
        loop {
            let (_, p) = self.reader.next_payload().await?.context("upstream closed")?;
            if is_eof(&p) {
                return Ok(rows);
            }
            if p.first() == Some(&0xFF) {
                bail!(AgentShieldrError::UpstreamProtocol(format_err(&p)));
            }
            let mut cur = &p[..];
            let mut row = Vec::with_capacity(ncols);
            for _ in 0..ncols {
                if cur.first() == Some(&0xFB) {
                    cur = &cur[1..];
                    row.push(None);
                } else {
                    let n = read_lenenc_int(&mut cur).context("bad row value")? as usize;
                    if cur.len() < n {
                        bail!("row value truncated");
                    }
                    row.push(Some(String::from_utf8_lossy(&cur[..n]).into_owned()));
                    cur = &cur[n..];
                }
            }
            rows.push(row);
        }
    }

    pub async fn query_drop(&mut self, sql: &str) -> Result<()> {
        self.query_rows(sql).await.map(|_| ())
    }

    pub async fn apply_guards(&mut self, timeout: Duration) -> Result<()> {
        self.query_drop(&guard_sql(self.info.flavor, timeout)).await
    }

    /// Reads the guards back. A mismatch means the guard did not persist
    /// (connection-multiplexing pooler, unsupported server) — fail closed.
    pub async fn verify_guards(&mut self) -> Result<()> {
        let rows = self.query_rows(guard_readback_sql(self.info.flavor)).await?;
        let row = rows.first().context("guard read-back returned no rows")?;
        let ro = row.first().cloned().flatten().unwrap_or_default();
        if ro != "1" && ro.to_ascii_uppercase() != "ON" {
            bail!(
                "read-only guard did not persist (read back {ro:?}); refusing to serve"
            );
        }
        let timeout = row.get(1).cloned().flatten().unwrap_or_default();
        if timeout.parse::<f64>().unwrap_or(0.0) <= 0.0 {
            bail!("statement-timeout guard did not persist (read back {timeout:?})");
        }
        Ok(())
    }

    /// Best-effort COM_QUIT (used by preflight; sessions just drop).
    pub async fn quit(mut self) {
        let _ = self.writer.write_payload(0, &[0x01]).await;
    }
}
```

- [ ] **Step 4: Run tests**

Run: `cargo test --lib mysql && just lint`
Expected: PASS. If `mysql_common::scramble` resolves differently in the pinned version (`cargo doc -p mysql_common --no-deps` to check), fix the one import in `auth_response` — the function names `scramble_native`/`scramble_sha256` are the crate's stable public API used by mysql_async.

- [ ] **Step 5: Record decisions**

Append to the `## MySQL engine (M1)` section of DECISIONS.md:

```markdown
- **`mysql_common` (default-features off) provides auth scrambles and
  protocol constants** — the `postgres-protocol` analog. It is not a client;
  framing is hand-rolled in `src/mysql/packets.rs` (repo style) and the data
  path relays raw packets.
- **caching_sha2_password full authentication requires TLS.** Over plaintext
  it needs an RSA key exchange agent-shieldr deliberately does not implement (v1);
  startup fails with an actionable message. Fast-path auth (server-side cached
  credentials) works on any channel.
- **Capability pinning**: both connections speak one effective set
  (client ∩ upstream ∩ proxy). Never advertised: CLIENT_MULTI_STATEMENTS,
  CLIENT_LOCAL_FILES, CLIENT_COMPRESS, client-side CLIENT_SSL,
  CLIENT_DEPRECATE_EOF (M1), CLIENT_QUERY_ATTRIBUTES, CLIENT_SESSION_TRACK,
  CLIENT_CONNECT_ATTRS. Rationale in src/mysql/proxy/mod.rs.
```

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: MySQL upstream connection, auth plugins, flavor-aware session guards"
```

---

### Task 7: Client handshake + listener (`client_side.rs`, `preflight.rs`, `Proxy`)

**Files:**
- Create: `src/mysql/proxy/client_side.rs`, `src/mysql/proxy/preflight.rs`
- Modify: `src/mysql/proxy/mod.rs` (add `Shared`, `Proxy`, module decls)

**Interfaces:**
- Consumes: Tasks 4–6 (`packets`, `upstream`, `proxy_caps`), `audit::AuditHandle`, `config::Settings`.
- Produces:
  - `pub struct proxy::Shared { pub settings: Settings, pub audit: AuditHandle, pub server: upstream::ServerInfo }`
  - `pub struct proxy::Proxy` with `pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy>`, `pub fn local_addr(&self) -> Result<SocketAddr>`, `pub async fn run(self) -> Result<()>`, `pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> Result<()>` — signature-identical to `pg::proxy::Proxy` so `main.rs` and tests treat engines uniformly.
  - `pub async fn preflight::snapshot(cfg: &UpstreamConfig, timeout: Duration) -> Result<ServerInfo>`
  - `pub async fn client_side::serve_connection(socket: TcpStream, peer: SocketAddr, shared: Arc<Shared>) -> Result<()>`
  - `client_side::parse_client_response(payload: &[u8]) -> Result<CapabilityFlags>` (pub(crate), unit-tested)
  - Consumes from Task 8 (forward reference): `session::Session::new(reader: PacketReader<ReadHalf<BoxedStream>>, writer: PacketWriter<WriteHalf<BoxedStream>>, upstream: Upstream, shared: Arc<Shared>, session_id: &str)` + `.run()`. The crate does not compile until Task 8 provides it — implement Tasks 7 and 8 back-to-back, committing each with its own message; only Task 8's commit must have the full suite green.

- [ ] **Step 1: Write the failing unit test**

In `src/mysql/proxy/client_side.rs` (tests module first):

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};
    use mysql_common::constants::CapabilityFlags;

    fn response(caps: u32) -> Vec<u8> {
        let mut b = BytesMut::new();
        b.put_u32_le(caps);
        b.put_u32_le(1 << 24);
        b.put_u8(45);
        b.put_slice(&[0u8; 23]);
        b.put_slice(b"agent\0");
        b.put_u8(0); // empty auth response
        b.to_vec()
    }

    #[test]
    fn accepts_protocol41_client() {
        let caps = (CapabilityFlags::CLIENT_PROTOCOL_41 | CapabilityFlags::CLIENT_PLUGIN_AUTH).bits();
        let got = parse_client_response(&response(caps)).unwrap();
        assert!(got.contains(CapabilityFlags::CLIENT_PROTOCOL_41));
    }

    #[test]
    fn rejects_pre41_and_ssl_clients() {
        assert!(parse_client_response(&response(0)).is_err()); // no PROTOCOL_41
        let ssl = (CapabilityFlags::CLIENT_PROTOCOL_41 | CapabilityFlags::CLIENT_SSL).bits();
        assert!(parse_client_response(&response(ssl)).is_err());
        assert!(parse_client_response(&[0x01, 0x02]).is_err()); // truncated
    }
}
```

- [ ] **Step 2: Run to verify failure** — `cargo test --lib mysql::proxy::client_side` → COMPILE ERROR.

- [ ] **Step 3: Implement**

`src/mysql/proxy/preflight.rs`:

```rust
//! Startup preflight: authenticate once, snapshot server identity and
//! capabilities (drives the client-side advertisement), prove the guards
//! apply and read back. Fail here → agent-shieldr refuses to start.

use super::upstream::{self, ServerInfo};
use crate::config::UpstreamConfig;
use anyhow::{Context, Result};
use std::time::Duration;

pub async fn snapshot(cfg: &UpstreamConfig, timeout: Duration) -> Result<ServerInfo> {
    let mut up = upstream::connect(cfg, super::proxy_caps())
        .await
        .context("upstream connection")?;
    up.apply_guards(timeout).await.context("applying session guards")?;
    up.verify_guards().await.context("verifying session guards")?;
    let info = up.info.clone();
    up.quit().await;
    Ok(info)
}
```

`src/mysql/proxy/client_side.rs`:

```rust
//! Client-facing side: synthesized HandshakeV10, trust auth (loopback only),
//! capability pinning, upstream connect + guards, hand-off to the session.

use super::upstream::{self, build_server_handshake};
use super::Shared;
use crate::audit::AuditEvent;
use crate::mysql::packets::{build_err, build_handshake_ok, PacketReader, PacketWriter};
use crate::net::BoxedStream;
use anyhow::{bail, Context, Result};
use mysql_common::constants::CapabilityFlags;
use rand::Rng;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::net::TcpStream;

static NEXT_THREAD_ID: AtomicU32 = AtomicU32::new(1000);

/// Minimal HandshakeResponse41 parse: we only need the capability flags —
/// username/database are ignored (trust auth; we always proxy to the
/// configured upstream, PRD §7.1 semantics carried over).
pub(crate) fn parse_client_response(payload: &[u8]) -> Result<CapabilityFlags> {
    if payload.len() < 32 {
        bail!("handshake response truncated");
    }
    let raw = u32::from_le_bytes(payload[..4].try_into().unwrap());
    let caps = CapabilityFlags::from_bits_truncate(raw);
    if !caps.contains(CapabilityFlags::CLIENT_PROTOCOL_41) {
        bail!("client does not speak protocol 4.1");
    }
    if caps.contains(CapabilityFlags::CLIENT_SSL) {
        // Never advertised; a client demanding TLS to the proxy is misconfigured.
        bail!("TLS between agent and agent-shieldr is not supported (loopback plaintext trust)");
    }
    Ok(caps)
}

pub async fn serve_connection(
    socket: TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let stream: BoxedStream = Box::new(socket);
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = PacketReader::new(read_half);
    let mut writer = PacketWriter::new(write_half);

    // Server speaks first.
    let mut salt = [0u8; 20];
    for b in salt.iter_mut() {
        *b = rand::thread_rng().gen_range(1..=125); // printable-ish, never NUL
    }
    let thread_id = NEXT_THREAD_ID.fetch_add(1, Ordering::Relaxed);
    let advertised = super::proxy_caps() & shared.server.capabilities;
    let hello = build_server_handshake(&shared.server.version, thread_id, &salt, advertised);
    writer.write_payload(0, &hello).await?;

    let (resp_seq, resp) = match reader.next_payload().await? {
        Some(p) => p,
        None => return Ok(()), // client probed and left
    };
    let client_caps = match parse_client_response(&resp) {
        Ok(c) => c,
        Err(e) => {
            let err = build_err(1043, "08S01", &format!("agent-shieldr: {e}"));
            let _ = writer.write_payload(resp_seq.wrapping_add(1), &err).await;
            bail!(e);
        }
    };
    let effective = client_caps & advertised;
    writer
        .write_payload(resp_seq.wrapping_add(1), &build_handshake_ok())
        .await?;

    // Per-connection upstream, pinned to the same effective capability set.
    let session_id = new_session_id();
    let mut up = match upstream::connect(&shared.settings.upstream, effective).await {
        Ok(u) => u,
        Err(e) => {
            let err = build_err(2003, "08S01", &format!("agent-shieldr: upstream connection failed: {e:#}"));
            let _ = writer.write_payload(0, &err).await;
            bail!(e);
        }
    };
    up.apply_guards(shared.settings.timeout).await?;
    if let Err(e) = up.verify_guards().await {
        let mut ev = AuditEvent::base(&session_id, "guard_verification_failed");
        ev.client_addr = Some(peer.to_string());
        ev.reason = Some(format!("{e:#}"));
        ev.engine = Some(shared.server.flavor.as_str().into());
        shared.audit.emit(ev);
        let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
        let _ = writer.write_payload(0, &err).await;
        bail!(e);
    }

    let mut connect_ev = AuditEvent::connect(&session_id, peer);
    connect_ev.engine = Some(shared.server.flavor.as_str().into());
    shared.audit.emit(connect_ev);

    let result = super::session::Session::new(reader, writer, up, shared.clone(), &session_id)
        .run()
        .await;

    let mut disc_ev = AuditEvent::disconnect(&session_id, peer);
    disc_ev.engine = Some(shared.server.flavor.as_str().into());
    shared.audit.emit(disc_ev);
    result
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill(&mut bytes);
    hex::encode(bytes)
}
```

*(The `AuditEvent.engine` field and `session::Session` land in Task 8 — until then, keep those five lines commented with `// Task 8` markers or land Tasks 7+8 as one review unit; the milestone commit history stays green either way by committing Task 7 with the session call stubbed as `todo!()` **only if** Task 8 follows immediately. Prefer implementing Tasks 7 and 8 back-to-back before committing if the executor wants every commit green — in that case use one commit message per task, second commit right after the first.)*

In `src/mysql/proxy/mod.rs`, add module decls and the listener (mirrors `src/pg/proxy/mod.rs::{Shared, Proxy}` minus catalog/cancel-map, which M1 doesn't have):

```rust
pub mod client_side;
pub mod preflight;
pub mod session;
pub mod upstream;

use crate::audit::AuditHandle;
use crate::config::Settings;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

pub struct Shared {
    pub settings: Settings,
    pub audit: AuditHandle,
    /// Snapshotted at preflight; drives the client-side capability
    /// advertisement and flavor-specific guard SQL.
    pub server: upstream::ServerInfo,
}

pub struct Proxy {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl Proxy {
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy> {
        let server = preflight::snapshot(&settings.upstream, settings.timeout)
            .await
            .context("upstream preflight")?;
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding {}", settings.listen))?;
        let shared = Arc::new(Shared {
            settings,
            audit,
            server,
        });
        Ok(Proxy { listener, shared })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        self.run_until(std::future::pending::<()>()).await
    }

    pub async fn run_until(self, shutdown: impl std::future::Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok((socket, peer)) => {
                        let shared = self.shared.clone();
                        tokio::spawn(async move {
                            if let Err(e) = client_side::serve_connection(socket, peer, shared).await {
                                tracing::debug!(%peer, error = %e, "connection ended with error");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed; continuing to listen");
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                },
                _ = &mut shutdown => {
                    tracing::info!("shutdown signal received; no longer accepting connections");
                    return Ok(());
                }
            }
        }
    }
}
```

- [ ] **Step 4: Verify** — the crate cannot fully compile until Task 8 provides `session::Session` (see Interfaces note). Check that the only errors are the missing session module: `cargo check 2>&1 | grep "error\[" | grep -v session` → empty. The `cargo test --lib mysql && just lint` gate for this task's tests runs at the end of Task 8.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MySQL client handshake, capability pinning, listener + preflight"
```

---

### Task 8: Session loop (`src/mysql/proxy/session.rs`) + audit `engine` field

**Files:**
- Create: `src/mysql/proxy/session.rs`
- Modify: `src/audit/mod.rs` (add `engine` field), `src/mysql/proxy/client_side.rs` (un-stub the session call if stubbed)

**Interfaces:**
- Consumes: everything above; `classify::classify` (Task 5).
- Produces:
  - `pub struct session::Session` with `pub fn new(reader: PacketReader<ReadHalf<BoxedStream>>, writer: PacketWriter<WriteHalf<BoxedStream>>, upstream: Upstream, shared: Arc<Shared>, session_id: &str) -> Session` and `pub async fn run(self) -> Result<()>`
  - `AuditEvent.engine: Option<String>` (`#[serde(skip_serializing_if = "Option::is_none")]`, `None` in `base()` — PG events unchanged on the wire).

- [ ] **Step 1: Add the audit field**

In `src/audit/mod.rs`, add to `AuditEvent` after `event`:

```rust
/// Engine that produced the event ("mysql" | "mariadb"); absent for the
/// PostgreSQL engine (pre-existing log format unchanged).
#[serde(skip_serializing_if = "Option::is_none")]
#[serde(default)]
pub engine: Option<String>,
```

and `engine: None,` in `AuditEvent::base`. Run `cargo test --lib audit` — existing tests still pass (serde default keeps old JSONL parseable).

- [ ] **Step 2: Write the failing session tests**

`src/mysql/proxy/session.rs`, tests module (uses in-memory duplex streams — no Docker):

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditHandle;
    use crate::config::{Engine, Settings, SslMode, UpstreamConfig};
    use crate::mysql::packets::{PacketReader, PacketWriter};
    use crate::mysql::proxy::upstream::{Flavor, ServerInfo, Upstream};
    use crate::net::BoxedStream;
    use mysql_common::constants::CapabilityFlags;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn test_settings() -> Settings {
        Settings {
            engine: Engine::MySql,
            upstream: UpstreamConfig {
                host: "127.0.0.1".into(), port: 3306, user: "u".into(),
                password: "p".into(), database: "d".into(), sslmode: SslMode::Disable,
            },
            listen: "127.0.0.1:0".parse().unwrap(),
            allow_remote: false, max_rows: 1000,
            timeout: std::time::Duration::from_secs(15),
            deny_tables: vec![], masks: vec![],
            audit_path: "/dev/null".into(), allow_copy_to: false,
            layer1_enforce: true, probe_iterations: 1,
        }
    }

    fn info() -> ServerInfo {
        ServerInfo { version: "8.0-test".into(), flavor: Flavor::MySql,
                     capabilities: CapabilityFlags::CLIENT_PROTOCOL_41 }
    }

    /// (session under test, client test-side, upstream test-side)
    fn harness() -> (Session, DuplexStream, DuplexStream) {
        let (client_mine, client_theirs) = tokio::io::duplex(1 << 20);
        let (up_mine, up_theirs) = tokio::io::duplex(1 << 20);
        let (cr, cw) = tokio::io::split(Box::new(client_mine) as BoxedStream);
        let (ur, uw) = tokio::io::split(Box::new(up_mine) as BoxedStream);
        let upstream = Upstream {
            reader: PacketReader::new(ur), writer: PacketWriter::new(uw),
            info: info(), thread_id: 1, effective_caps: CapabilityFlags::CLIENT_PROTOCOL_41,
        };
        let shared = std::sync::Arc::new(crate::mysql::proxy::Shared {
            settings: test_settings(), audit: AuditHandle::disabled(), server: info(),
        });
        let session = Session::new(PacketReader::new(cr), PacketWriter::new(cw), upstream, shared, "test");
        (session, client_theirs, up_theirs)
    }

    fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
        v.push(seq);
        v.extend_from_slice(payload);
        v
    }

    async fn read_packet(s: &mut DuplexStream) -> Vec<u8> {
        let mut header = [0u8; 4];
        s.read_exact(&mut header).await.unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        payload
    }

    #[tokio::test]
    async fn insert_is_rejected_and_never_reaches_upstream() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03INSERT INTO t VALUES (1)")).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("agent-shieldr"));

        // Upstream must have seen nothing.
        let mut probe = [0u8; 1];
        let got = tokio::time::timeout(
            std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "rejected statement leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap(); // COM_QUIT
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn allowed_select_relays_upstream_response() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03SELECT 1");
        // Upstream answers OK.
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])).await.unwrap();
        let ok = read_packet(&mut client).await;
        assert_eq!(ok[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unknown_command_rejected_and_more_results_tears_down() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        // COM_STMT_PREPARE (0x16): rejected in M1.
        client.write_all(&packet(0, b"\x16SELECT 1")).await.unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        // SELECT answered with OK carrying SERVER_MORE_RESULTS_EXISTS → teardown.
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await;
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00])).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    #[tokio::test]
    async fn layer1_disabled_forwards_unclassified() {
        let (mut session, mut client, mut up) = {
            let (s, c, u) = harness();
            (s, c, u)
        };
        session.shared_settings_layer1_off_for_test();
        let handle = tokio::spawn(session.run());
        client.write_all(&packet(0, b"\x03INSERT INTO t VALUES (1)")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd[0], 0x03); // reached upstream — layer 2's job now
        up.write_all(&packet(1, &[0xFF, 0x00, 0x07, b'#', b'2', b'5', b'0', b'0', b'6'])).await.unwrap();
        let _ = read_packet(&mut client).await;
        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
}
```

(`shared_settings_layer1_off_for_test` is a `#[cfg(test)]` helper on `Session` that rebuilds `shared` with `layer1_enforce: false` — three lines, keeps the production field non-mut.)

- [ ] **Step 3: Run to verify failure** — `cargo test --lib mysql::proxy::session` → COMPILE ERROR.

- [ ] **Step 4: Implement**

```rust
//! Per-connection session: strictly request-response (the classic protocol
//! has no pipelining), so the state machine is "one command, one response
//! set". Commands are allowlisted; COM_QUERY goes through the classifier.
//! Anything outside the M1 surface gets a synthetic ERR (or a teardown where
//! answering would desync the client — see command table in the spec).

use super::upstream::Upstream;
use super::Shared;
use crate::audit::AuditEvent;
use crate::mysql::classify::{classify, Verdict};
use crate::mysql::packets::{
    build_err, eof_status, is_eof, ok_status, read_lenenc_int, Packet, PacketReader,
    PacketWriter, MAX_PAYLOAD,
};
use crate::net::BoxedStream;
use anyhow::{bail, Context, Result};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{ReadHalf, WriteHalf};

const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;

pub struct Session {
    client_r: PacketReader<ReadHalf<BoxedStream>>,
    client_w: PacketWriter<WriteHalf<BoxedStream>>,
    upstream: Upstream,
    shared: Arc<Shared>,
    session_id: String,
}

impl Session {
    pub fn new(
        client_r: PacketReader<ReadHalf<BoxedStream>>,
        client_w: PacketWriter<WriteHalf<BoxedStream>>,
        upstream: Upstream,
        shared: Arc<Shared>,
        session_id: &str,
    ) -> Session {
        Session { client_r, client_w, upstream, shared, session_id: session_id.into() }
    }

    fn event(&self, kind: &str) -> AuditEvent {
        let mut ev = AuditEvent::base(&self.session_id, kind);
        ev.engine = Some(self.upstream.info.flavor.as_str().into());
        ev
    }

    pub async fn run(mut self) -> Result<()> {
        loop {
            let Some((_, cmd)) = self.client_r.next_payload().await? else { return Ok(()) };
            let Some(&op) = cmd.first() else {
                bail!("empty command packet");
            };
            match op {
                0x01 => return Ok(()), // COM_QUIT
                0x0E => self.relay_ping(&cmd).await?, // COM_PING
                0x03 => self.handle_query(&cmd).await?, // COM_QUERY
                // COM_STMT_SEND_LONG_DATA / COM_STMT_CLOSE expect no server
                // response; answering would desync the client. Tear down.
                0x18 | 0x19 => {
                    let mut ev = self.event("rejected_command");
                    ev.reason = Some(format!("no-response command {op:#04x} without a prepared statement"));
                    self.shared.audit.emit(ev);
                    bail!("no-response command {op:#04x}; tearing down");
                }
                other => self.reject_command(other).await?,
            }
        }
    }

    async fn relay_ping(&mut self, cmd: &[u8]) -> Result<()> {
        self.upstream.writer.write_payload(0, cmd).await?;
        let p = self.upstream.reader.next_packet().await?.context("upstream closed on ping")?;
        self.client_w.forward(&p).await
    }

    async fn reject_command(&mut self, op: u8) -> Result<()> {
        let name = command_name(op);
        let mut ev = self.event("rejected_command");
        ev.reason = Some(format!("command {name} is not permitted"));
        self.shared.audit.emit(ev);
        let err = build_err(1235, "42000", &format!("agent-shieldr: command {name} is not permitted"));
        self.client_w.write_payload(1, &err).await?;
        Ok(())
    }

    async fn handle_query(&mut self, cmd: &[u8]) -> Result<()> {
        // Charset note: both sides are pinned to utf8mb4 in the handshakes;
        // non-UTF-8 bytes here mean a client we refuse to classify for
        // (fail closed — ASCII-transparency is a classifier soundness
        // precondition, see spec).
        let Ok(sql) = std::str::from_utf8(&cmd[1..]) else {
            let err = build_err(1064, "42000", "agent-shieldr: query must be valid UTF-8");
            self.client_w.write_payload(1, &err).await?;
            let mut ev = self.event("rejected");
            ev.reason = Some("non-UTF-8 query bytes".into());
            self.shared.audit.emit(ev);
            return Ok(());
        };
        let sql = sql.trim().to_string();

        let verdict = if self.shared.settings.layer1_enforce {
            classify(&sql)
        } else {
            Verdict::Allow { kind: "unclassified" }
        };

        match verdict {
            Verdict::Reject { kind, reason } => {
                let mut ev = self.event("rejected");
                ev.sql = Some(sql);
                ev.kind = Some(kind);
                ev.reason = Some(reason.clone());
                ev.decision = Some("reject".into());
                self.shared.audit.emit(ev);
                let err = build_err(1235, "42000", &format!("agent-shieldr: {reason}"));
                self.client_w.write_payload(1, &err).await?;
                Ok(())
            }
            Verdict::Allow { kind } => {
                let started = Instant::now();
                self.upstream.writer.write_payload(0, cmd).await?;
                match self.relay_response().await {
                    Ok(rows) => {
                        let mut ev = self.event("statement");
                        ev.sql = Some(sql);
                        ev.kind = Some(kind.into());
                        ev.decision = Some("allow".into());
                        ev.rows = Some(rows);
                        ev.duration_ms = Some(started.elapsed().as_millis() as u64);
                        self.shared.audit.emit(ev);
                        Ok(())
                    }
                    Err(e) => {
                        let mut ev = self.event("protocol_violation");
                        ev.sql = Some(sql);
                        ev.reason = Some(format!("{e:#}"));
                        self.shared.audit.emit(ev);
                        let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
                        let _ = self.client_w.write_payload(1, &err).await;
                        Err(e)
                    }
                }
            }
        }
    }

    /// Relays one COM_QUERY response set packet-by-packet (classic EOF
    /// framing — DEPRECATE_EOF is never negotiated). Returns relayed row
    /// count. Errors are protocol violations → the caller tears down.
    async fn relay_response(&mut self) -> Result<u64> {
        enum St { Head, Cols, Rows }
        let mut st = St::Head;
        let mut rows: u64 = 0;
        let mut continued = false; // previous packet was a 0xFFFFFF split
        loop {
            let p: Packet = self.upstream.reader.next_packet().await?
                .context("upstream closed mid-response")?;
            let was_continuation = continued;
            continued = p.payload.len() == MAX_PAYLOAD;
            if was_continuation {
                self.client_w.forward(&p).await?; // middle of a split row
                continue;
            }
            match st {
                St::Head => match p.payload.first() {
                    Some(0xFF) => { self.client_w.forward(&p).await?; return Ok(rows); }
                    Some(0x00) => {
                        if ok_status(&p.payload).unwrap_or(0) & SERVER_MORE_RESULTS_EXISTS != 0 {
                            bail!("unexpected multi-result response (CALL/multi-statements are never negotiated)");
                        }
                        self.client_w.forward(&p).await?;
                        return Ok(rows);
                    }
                    Some(0xFB) => bail!("upstream requested LOCAL INFILE (never negotiated)"),
                    _ => {
                        let mut b = &p.payload[..];
                        read_lenenc_int(&mut b).context("malformed column count")?;
                        st = St::Cols;
                        self.client_w.forward(&p).await?;
                    }
                },
                St::Cols => {
                    if is_eof(&p.payload) { st = St::Rows; }
                    self.client_w.forward(&p).await?;
                }
                St::Rows => {
                    if is_eof(&p.payload) {
                        if eof_status(&p.payload) & SERVER_MORE_RESULTS_EXISTS != 0 {
                            bail!("unexpected multi-result response");
                        }
                        self.client_w.forward(&p).await?;
                        return Ok(rows);
                    }
                    if p.payload.first() == Some(&0xFF) {
                        self.client_w.forward(&p).await?; // mid-resultset server error
                        return Ok(rows);
                    }
                    rows += 1;
                    self.client_w.forward(&p).await?;
                }
            }
        }
    }

    #[cfg(test)]
    fn shared_settings_layer1_off_for_test(&mut self) {
        let mut settings = self.shared.settings.clone();
        settings.layer1_enforce = false;
        self.shared = Arc::new(Shared {
            settings,
            audit: crate::audit::AuditHandle::disabled(),
            server: self.shared.server.clone(),
        });
    }
}

fn command_name(op: u8) -> &'static str {
    match op {
        0x02 => "COM_INIT_DB",
        0x04 => "COM_FIELD_LIST",
        0x05 => "COM_CREATE_DB",
        0x06 => "COM_DROP_DB",
        0x08 => "COM_SHUTDOWN",
        0x09 => "COM_STATISTICS",
        0x0C => "COM_PROCESS_KILL",
        0x0D => "COM_DEBUG",
        0x11 => "COM_CHANGE_USER",
        0x16 => "COM_STMT_PREPARE",
        0x17 => "COM_STMT_EXECUTE",
        0x1A => "COM_STMT_RESET",
        0x1B => "COM_SET_OPTION",
        0x1C => "COM_STMT_FETCH",
        0x1F => "COM_RESET_CONNECTION",
        _ => "unknown",
    }
}
```

Add `pub mod session;` if not already declared in `src/mysql/proxy/mod.rs`; un-stub the Task 7 call if it was stubbed.

- [ ] **Step 5: Run tests** — `cargo test --lib mysql && cargo test --test classifier_mysql && just lint` → PASS.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: MySQL session loop — command allowlist, classify, relay, audit engine field"
```

---
### Task 9: CLI dispatch — `run` and `check` per engine

**Files:**
- Modify: `src/main.rs`

**Interfaces:**
- Consumes: `config::{Engine, parse_upstream_url}`, `agent_shieldr::mysql::proxy::{Proxy as MysqlProxy, preflight}`, existing pg path.
- Produces: `agent-shieldr mysql://...` starts the MySQL engine; `agent-shieldr check mysql://...` runs the MySQL preflight. No new public library items.

- [ ] **Step 1: Dispatch `run()`**

In `src/main.rs::run`, after `config::resolve`, branch on engine. The pg arm is the existing body unchanged; the mysql arm mirrors it:

```rust
let scheme = match settings.engine {
    config::Engine::Postgres => "postgres",
    config::Engine::MySql => "mysql",
};
// ... banner, audit spawn as today ...
match settings.engine {
    config::Engine::Postgres => {
        let proxy = proxy::Proxy::bind(settings, audit).await?;
        let addr = proxy.local_addr()?;
        print_agent_url(scheme, listen.ip(), addr.port(), &dbname);
        let result = proxy.run_until(shutdown_signal()).await;
        audit_drain.flush().await;
        result
    }
    config::Engine::MySql => {
        let proxy = agent_shieldr::mysql::proxy::Proxy::bind(settings, audit).await?;
        let addr = proxy.local_addr()?;
        print_agent_url(scheme, listen.ip(), addr.port(), &dbname);
        let result = proxy.run_until(shutdown_signal()).await;
        audit_drain.flush().await;
        result
    }
}
```

with the one-line helper:

```rust
fn print_agent_url(scheme: &str, ip: std::net::IpAddr, port: u16, db: &str) {
    println!("listening on {ip}:{port}");
    println!("\nhand your agent this connection string:\n");
    println!("  {scheme}://agent@{ip}:{port}/{db}\n");
}
```

(Refactor the existing pg println block into the helper so both arms share it. Keep `print_banner` as-is — it is engine-neutral; change its `policy` line to note `row cap {}` only for Postgres, e.g. append `" (mysql: M5)"` when engine is MySql — one-line conditional.)

- [ ] **Step 2: Dispatch `check()`**

Replace the Task 3 placeholder arm:

```rust
config::Engine::MySql => {
    println!("connecting to {}:{}/{} as {} ...", cfg.host, cfg.port, cfg.database, cfg.user);
    let info = agent_shieldr::mysql::proxy::preflight::snapshot(&cfg, std::time::Duration::from_secs(15))
        .await
        .context("MySQL preflight failed")?;
    println!("✓ connected + authenticated");
    println!("✓ server {} ({})", info.version, info.flavor.as_str());
    println!("✓ session guards applied and verified (read-only + statement timeout)");
    println!("all checks passed");
    return Ok(());
}
```

(The pg arm keeps its existing body; wrap its pooler/catalog logic in the `Engine::Postgres` match arm.)

- [ ] **Step 3: Verify manually**

Run: `cargo build && cargo run -- check "mysql://nobody@127.0.0.1:1/none"`
Expected: clean build; check fails with a *connection* error (nothing listening) — proving dispatch reaches the MySQL path.

Run: `just lint && just test-unit`
Expected: green.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "feat: engine-dispatched run and check for mysql:// upstreams"
```

---

### Task 10: Integration tests against real MySQL 8.0 and MariaDB 10.6

**Files:**
- Create: `tests/integration_mysql.rs`
- Modify: `Cargo.toml` (dev-deps), `justfile` (`test-integration`), `DECISIONS.md` (test images + client)

**Interfaces:**
- Consumes: the whole M1 engine via `agent_shieldr::mysql::proxy::Proxy` (in-process, like the pg suite).
- Produces: the M1 gate evidence. Every test runs against **both** images via a `Server` enum parameter.

- [ ] **Step 1: Add dev-dependencies**

`Cargo.toml`:

```toml
[dev-dependencies]
# existing entries unchanged, plus:
mysql_async = "0.37"
```

and extend the existing testcontainers-modules line:

```toml
testcontainers-modules = { version = "0.11", features = ["postgres", "mysql", "mariadb"] }
```

Append to DECISIONS.md `## MySQL engine (M1)`:

```markdown
- **Test-only additions**: `mysql_async` as the integration client (the
  `tokio-postgres` analog — never on the data path), testcontainers images
  `mysql:8.0` and `mariadb:10.6` (the oldest supported lines, so the matrix
  exercises the floor). MySQL runs with ssl-mode=REQUIRED against the
  container's auto-generated certs, exercising TLS + caching_sha2 full auth;
  MariaDB runs plaintext + mysql_native_password.
```

Pre-pull images: `docker pull mysql:8.0` and `docker pull mariadb:10.6`.

- [ ] **Step 2: Write the tests**

Create `tests/integration_mysql.rs`:

```rust
//! M1 integration tests against real MySQL 8.0 and MariaDB 10.6
//! (testcontainers). mysql_async is the client. Every test runs against both
//! servers. MySQL connects with ssl-mode=REQUIRED (TLS + caching_sha2 full
//! auth); MariaDB plaintext (mysql_native_password) — together they cover
//! both auth paths.

use agent_shieldr::audit::AuditEvent;
use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::{audit, mysql};
use mysql_async::prelude::*;
use std::net::SocketAddr;
use std::path::PathBuf;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::ImageExt;

#[derive(Clone, Copy, Debug)]
enum Server {
    MySql,
    MariaDb,
}

struct TestEnv {
    _container: Box<dyn std::any::Any>, // keeps the container alive
    db_port: u16,
    proxy_addr: SocketAddr,
    audit_path: PathBuf,
    _tmp: tempfile::TempDir,
}

async fn start_env(server: Server, mutate: impl FnOnce(&mut Settings)) -> TestEnv {
    let (container, db_port): (Box<dyn std::any::Any>, u16) = match server {
        Server::MySql => {
            let c = testcontainers_modules::mysql::Mysql::default()
                .with_tag("8.0")
                .with_env_var("MYSQL_ROOT_PASSWORD", "shield")
                .with_env_var("MYSQL_DATABASE", "app")
                .start()
                .await
                .expect("starting mysql container (is Docker running?)");
            let port = c.get_host_port_ipv4(3306).await.unwrap();
            (Box::new(c), port)
        }
        Server::MariaDb => {
            let c = testcontainers_modules::mariadb::Mariadb::default()
                .with_tag("10.6")
                .with_env_var("MARIADB_ROOT_PASSWORD", "shield")
                .with_env_var("MARIADB_DATABASE", "app")
                .start()
                .await
                .expect("starting mariadb container");
            let port = c.get_host_port_ipv4(3306).await.unwrap();
            (Box::new(c), port)
        }
    };

    let tmp = tempfile::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.jsonl");
    let mut settings = Settings {
        engine: Engine::MySql,
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: db_port,
            user: "root".into(),
            password: "shield".into(),
            database: "app".into(),
            // MySQL: TLS (auto-generated certs) → caching_sha2 full auth.
            // MariaDB 10.6 container has no TLS → plaintext native password.
            sslmode: match server {
                Server::MySql => SslMode::Require,
                Server::MariaDb => SslMode::Prefer,
            },
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 1000,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![],
        audit_path: audit_path.clone(),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 1,
    };
    mutate(&mut settings);

    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = mysql::proxy::Proxy::bind(settings, audit_handle)
        .await
        .expect("proxy bind (preflight)");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    TestEnv { _container: container, db_port, proxy_addr, audit_path, _tmp: tmp }
}

/// Direct root connection to the container (bypasses the proxy) for seeding.
async fn direct(env: &TestEnv) -> mysql_async::Conn {
    let opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(env.db_port)
        .user(Some("root"))
        .pass(Some("shield"))
        .db_name(Some("app"));
    mysql_async::Conn::new(opts).await.unwrap()
}

/// Agent connection through the proxy: no credentials.
async fn through_proxy(env: &TestEnv) -> mysql_async::Conn {
    let opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(env.proxy_addr.port())
        .user(Some("agent"))
        .db_name(Some("app"))
        .prefer_socket(false);
    mysql_async::Conn::new(opts).await.unwrap()
}

async fn read_audit(env: &TestEnv) -> Vec<AuditEvent> {
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    std::fs::read_to_string(&env.audit_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

// --- the actual scenarios, engine-parametrized ------------------------------

async fn scenario_select_passthrough(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut admin = direct(&env).await;
    admin.query_drop("CREATE TABLE users (id INT, email TEXT)").await.unwrap();
    admin.query_drop("INSERT INTO users VALUES (1, 'a@x.io'), (2, 'b@x.io')").await.unwrap();
    drop(admin);

    let mut agent = through_proxy(&env).await;
    // .query() uses the text protocol (COM_QUERY) — M1's surface.
    let rows: Vec<(i32, String)> = agent.query("SELECT id, email FROM users ORDER BY id").await.unwrap();
    assert_eq!(rows, vec![(1, "a@x.io".into()), (2, "b@x.io".into())]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.decision.as_deref() == Some("allow")
            && e.rows == Some(2)),
        "expected an allowed 2-row statement event, got {events:?}"
    );
}

async fn scenario_write_rejected_by_classifier(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut agent = through_proxy(&env).await;
    let err = agent.query_drop("INSERT INTO users VALUES (3, 'evil@x.io')").await.unwrap_err();
    assert!(err.to_string().contains("agent-shieldr"), "got: {err}");
    // Session survives a rejection.
    let one: Vec<i64> = agent.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);

    let events = read_audit(&env).await;
    assert!(events.iter().any(|e| e.event == "rejected"));
    assert!(events.iter().all(|e| e.engine.is_some()), "mysql events must carry engine");
}

async fn scenario_layer2_blocks_alone(server: Server) {
    // Classifier off — the read-only session guard must stop the write by itself.
    let env = start_env(server, |s| s.layer1_enforce = false).await;
    let mut admin = direct(&env).await;
    admin.query_drop("CREATE TABLE t2 (id INT)").await.unwrap();
    drop(admin);

    let mut agent = through_proxy(&env).await;
    let err = agent.query_drop("INSERT INTO t2 VALUES (1)").await.unwrap_err();
    match err {
        mysql_async::Error::Server(ref s) => {
            // ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION = 1792 on both engines.
            assert_eq!(s.code, 1792, "expected read-only rejection, got {s:?}");
        }
        other => panic!("expected server error, got {other}"),
    }
    // And the data really did not land.
    let mut admin = direct(&env).await;
    let n: Vec<i64> = admin.query("SELECT COUNT(*) FROM t2").await.unwrap();
    assert_eq!(n, vec![0]);
}

async fn scenario_multi_statement_rejected(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut agent = through_proxy(&env).await;
    let err = agent.query_drop("SELECT 1; DROP TABLE users").await.unwrap_err();
    assert!(err.to_string().contains("agent-shieldr"), "got: {err}");
}

// --- entry points ------------------------------------------------------------

#[tokio::test]
async fn mysql_select_passthrough() { scenario_select_passthrough(Server::MySql).await }
#[tokio::test]
async fn mariadb_select_passthrough() { scenario_select_passthrough(Server::MariaDb).await }
#[tokio::test]
async fn mysql_write_rejected() { scenario_write_rejected_by_classifier(Server::MySql).await }
#[tokio::test]
async fn mariadb_write_rejected() { scenario_write_rejected_by_classifier(Server::MariaDb).await }
#[tokio::test]
async fn mysql_layer2_blocks_alone() { scenario_layer2_blocks_alone(Server::MySql).await }
#[tokio::test]
async fn mariadb_layer2_blocks_alone() { scenario_layer2_blocks_alone(Server::MariaDb).await }
#[tokio::test]
async fn mysql_multi_statement_rejected() { scenario_multi_statement_rejected(Server::MySql).await }
#[tokio::test]
async fn mariadb_multi_statement_rejected() { scenario_multi_statement_rejected(Server::MariaDb).await }

/// Cold-cache caching_sha2 over plaintext must fail closed, actionably.
/// A dedicated never-authenticated user guarantees the full-auth path.
#[tokio::test]
async fn mysql_caching_sha2_plaintext_cold_cache_fails_actionably() {
    let env = start_env(Server::MySql, |_| {}).await;
    let mut admin = direct(&env).await;
    admin.query_drop("CREATE USER 'cold'@'%' IDENTIFIED WITH caching_sha2_password BY 'coldpw'")
        .await.unwrap();
    admin.query_drop("GRANT SELECT ON app.* TO 'cold'@'%'").await.unwrap();
    drop(admin);

    let settings_err = {
        let audit_handle = audit::spawn_writer(&env.audit_path).await.unwrap();
        let settings = Settings {
            engine: Engine::MySql,
            upstream: UpstreamConfig {
                host: "127.0.0.1".into(),
                port: env.db_port,
                user: "cold".into(),
                password: "coldpw".into(),
                database: "app".into(),
                sslmode: SslMode::Disable, // plaintext on purpose
            },
            listen: "127.0.0.1:0".parse().unwrap(),
            allow_remote: false,
            max_rows: 1000,
            timeout: std::time::Duration::from_secs(15),
            deny_tables: vec![],
            masks: vec![],
            audit_path: env.audit_path.clone(),
            allow_copy_to: false,
            layer1_enforce: true,
            probe_iterations: 1,
        };
        mysql::proxy::Proxy::bind(settings, audit_handle).await.unwrap_err()
    };
    let msg = format!("{settings_err:#}");
    assert!(msg.contains("ssl-mode=REQUIRED"), "error must be actionable, got: {msg}");
}
```

**Implementation notes for the executor:**
- If `testcontainers-modules` 0.11 lacks the `mysql`/`mariadb` features (check `cargo build` output), bump the dev-dependency to the latest 0.1x line that has them — dev-only, note it in DECISIONS.md next to the images.
- If the MariaDB module rejects `MARIADB_*` env names, the `MYSQL_*` spellings work on the mariadb image too.
- `mysql_async::Conn::new` against the proxy exercises the client-side handshake with a real driver; if it stalls, compare capability expectations first (`RUST_LOG=agent_shieldr=trace`).

- [ ] **Step 3: Run the new suite**

Run: `cargo test --test integration_mysql -- --test-threads=1`
Expected: all 9 tests PASS (first run pulls layers if not pre-pulled; MySQL container startup is slow — allow minutes).

- [ ] **Step 4: Wire into justfile**

```make
test-integration:
    cargo test --test integration -- --test-threads=1
    cargo test --test pooler -- --test-threads=1
    cargo test --test supabase_engine -- --test-threads=1
    cargo test --test integration_mysql -- --test-threads=1
```

(Also update the recipe's image-list comment to mention `mysql:8.0`, `mariadb:10.6`.)

- [ ] **Step 5: Full suite + commit**

Run: `just lint && just test`
Expected: everything green — pg suites unaffected.

```bash
git add -A
git commit -m "test: MySQL/MariaDB integration suite (both auth paths, layer-1/layer-2 independence)"
```

---

### Task 11: M1 gate — verification sweep

No new code. This task certifies the milestone.

**Files:**
- Modify (only if gaps found): none expected.

- [ ] **Step 1: Full matrix**

Run, in order, expecting green at each step:

```bash
just lint
just test-unit
just test-integration
```

- [ ] **Step 2: Manual gate check (spec M1 gate)**

With Docker running:

```bash
docker run -d --rm --name m1gate -e MYSQL_ROOT_PASSWORD=shield -e MYSQL_DATABASE=app -p 33061:3306 mysql:8.0
# wait for: docker logs m1gate 2>&1 | grep "ready for connections" → appears twice
cargo run -- "mysql://root:shield@127.0.0.1:33061/app?ssl-mode=REQUIRED" --listen 127.0.0.1:16432
```

In another terminal (needs the `mysql` CLI; `brew install mysql-client` if absent):

```bash
mysql -h 127.0.0.1 -P 16432 -u agent app -e "SELECT 1"                     # → returns 1
mysql -h 127.0.0.1 -P 16432 -u agent app -e "CREATE TABLE x (a INT)"       # → ERROR ... agent-shieldr
mysql -h 127.0.0.1 -P 16432 -u agent app -e "INSERT INTO app.t VALUES(1)"  # → ERROR ... agent-shieldr
cargo run -- log --file agent-shieldr-*.jsonl | tail -5                          # → events show engine=mysql
docker stop m1gate
```

- [ ] **Step 3: Confirm the paperwork**

- DECISIONS.md has the `## MySQL engine (M1)` section with: parser exception, mysql_common, caching_sha2/TLS, capability pinning, test images.
- CLAUDE.md hard-rule now scopes the sqlparser ban to the PostgreSQL path.
- README intentionally not updated (spec M6 owns docs) — verify nothing in this plan touched it.

- [ ] **Step 4: Milestone commit (if anything moved)**

```bash
git add -A
git commit -m "chore: M1 gate verification for MySQL/MariaDB engine"  # only if there are changes
```

**M1 gate (from the spec):** SELECTs work via the mysql CLI against both containers; a write is blocked by layer 1, and — with layer 1 disabled — independently by layer 2. When this passes, write the M2 plan (classifier parity + guard durability) from the spec.

---

## Execution notes

- **Order is strict**: Tasks 1→11. Task 7's session call may be stubbed only until Task 8 (consecutive commits).
- **Docker images**: pre-pull `postgres:16-alpine`, `mysql:8.0`, `mariadb:10.6` before Tasks 10–11.
- **API-drift rule**: `sqlparser` and `mysql_common` versions are pinned by `Cargo.lock` at first build. If a name in this plan doesn't compile, fix the *name* against the pinned version's docs — never restructure the deny-by-default logic around it.
- **Later milestones** (M2 classifier parity + guard durability, M3 prepared statements, M4 masking, M5 row caps + cancel, M6 docs/polish) each get their own plan when the previous gate passes; the spec is the source of truth for their scope.
