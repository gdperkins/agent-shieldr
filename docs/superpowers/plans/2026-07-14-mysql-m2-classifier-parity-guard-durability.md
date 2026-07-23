# MySQL/MariaDB M2 — Classifier Parity + Guard Durability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The MySQL engine reaches spec classifier parity — full statement allowlist (SHOW / USE / SET / transactions / EXPLAIN), a function blocklist walked over every expression position, deny-tables with USE tracking — plus guard durability (`COM_RESET_CONNECTION` re-apply, session-persistence preflight probe) and the two M1-review deferrals (guard-apply audit parity, synthetic-ERR sequence ids for split commands).

**Architecture:** All work is inside the existing M1 skeleton. `src/mysql/classify.rs` grows from SELECT-only to the spec allowlist, keeping the single-visitor exhaustive-walk design (one `Visitor` enforcing read shapes, the function blocklist, `:=` rejection, and deny-tables on every node — exhaustive by construction). `src/mysql/proxy/session.rs` gains current-database tracking (drives deny-table qualification), `COM_INIT_DB`, and `COM_RESET_CONNECTION` guard re-apply. `src/mysql/proxy/preflight.rs` gains the session-persistence probe ported from the PG pooler work. `DenyTable` moves to a crate-root `src/rules.rs` (engine-agnostic, per the spec's shared-layers layout).

**Tech Stack:** Rust, tokio, sqlparser 0.62 (`MySqlDialect`, `visitor` feature — already pinned). No new dependencies.

**Spec:** `docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md` (M2 milestone: "full allowlist/blocklist, transaction rewrite, SET allowlist, deny-tables with USE tracking, protocol-command policy table, COM_RESET_CONNECTION re-apply, guard read-back, preflight probe. Gate: classifier_mysql suite green; invariant tests for guard durability green."). Per-session guard read-back already landed in M1 (`verify_guards` in `client_side.rs`).

**Verified sqlparser 0.62 facts** (empirically checked against the pinned crate — trust these over intuition):
- `BEGIN` / `START TRANSACTION` → `Statement::StartTransaction { modes, begin, statements, exception, has_end_keyword, modifier, .. }`; `READ ONLY`/`READ WRITE` appear in `modes` as `TransactionMode::AccessMode(..)`.
- `SET autocommit = 1` → `Statement::Set(Set::SingleAssignment { scope: None, variable, values })`; `SET a=1, b=2` → `Set::MultipleAssignments`; `SET GLOBAL x=1` → `scope: Some(ContextModifier::Global)`; `SET @@session.autocommit = 1` → variable `ObjectName` parts `["@@session", "autocommit"]`; `SET @v = 1` → variable part `"@v"`; `SET NAMES utf8mb4 [COLLATE '…']` → `Set::SetNames`; `SET TRANSACTION …` → `Set::SetTransaction`.
- `USE app` → `Statement::Use(Use::Object(ObjectName([Identifier(..)])))` (backquotes stripped into `Ident.value`).
- `SHOW TABLES/DATABASES/COLUMNS/VARIABLES/STATUS/CREATE/COLLATION/FUNCTIONS` → dedicated variants; `SHOW ENGINES` (and other uncatalogued SHOWs) → `Statement::ShowVariable { variable }` catch-all; `SHOW [FULL] PROCESSLIST` → `Statement::ShowProcessList { full }`.
- `EXPLAIN <stmt>` → `Statement::Explain { analyze, statement, .. }`; `DESCRIBE t` → `Statement::ExplainTable { table_name, .. }`.
- The derived visitor reaches functions in **every** expression position (ORDER BY, LIMIT/OFFSET, HAVING, subqueries, CTE bodies, EXPLAIN inner statements' SET clauses) via `pre_visit_expr`, and relations via `pre_visit_relation` — including `DESCRIBE t` and `SHOW COLUMNS FROM t`. **Exception:** `SHOW CREATE TABLE t`'s `obj_name` is NOT visited as a relation — it needs an explicit deny-check.
- `SELECT @a := 1` → `Expr::BinaryOp { op: BinaryOperator::Assignment, .. }` (a session-state write — reject).
- `LAST_INSERT_ID()` vs `LAST_INSERT_ID(5)` distinguishable via `Function.args` → `FunctionArguments::List(l)` with `l.args` empty/non-empty.
- `ObjectName(pub Vec<ObjectNamePart>)`; `ObjectNamePart::Identifier(Ident)` (`.as_ident()` helper exists).
- MariaDB's `ANALYZE SELECT 1` is a parse error → fails closed (rejected). Record in DECISIONS.md.

## Global Constraints

- `pg_query` for **PostgreSQL** classification; `sqlparser-rs` is permitted **only** in `src/mysql/` (scoped exception, DECISIONS.md "MySQL engine (M1)").
- `postgres-protocol` never touches the MySQL path; `mysql_async` is a dev-dependency test client only — never on the data path.
- Data path streams raw frames/packets; no buffering of full result sets.
- No network calls other than to the upstream database. No telemetry.
- Deny-by-default: ambiguous choices resolve to the more restrictive option and are recorded in DECISIONS.md. The classifier is an allowlist; parse failures reject.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` at every commit.
- Keep the full existing suite green at every commit: unit tasks gate on `just lint && just test-unit`; tasks touching the session/relay/integration surface also run `cargo test --test integration_mysql -- --test-threads=1` (Docker with `mysql:8.0` + `mariadb:10.6` pre-pulled); the final task runs `just lint && just test`.
- Conventional commits (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- M2 scope fence: masking (M4), row caps + KILL cancel translation (M5), prepared statements `COM_STMT_*` (M3) stay out. `--mask` / `--allow-copy-to` startup fences for MySQL remain; the `--deny-table` fence is REMOVED by Task 5 (M2 delivers it). `KILL` stays rejected (translation is M5).
- sqlparser API note for every task: field/variant names above are verified against 0.62.0. If the compiler disagrees anywhere, adjust the *names*, never the deny-by-default structure (unknown variants must land in a reject arm).

---

### Task 1: Synthetic-ERR sequence ids for split client commands

A MySQL response packet must carry `last-request-packet-seq + 1`. `next_payload` currently returns the **first** packet's seq, and the session hardcodes ERR seq `1` — wrong for a client command split across packets (payload ≥ 0xFFFFFF bytes): its last packet has seq N, so the synthetic ERR must carry N+1 or the client desyncs. Change `next_payload` to return the *reply* sequence id (last seq + 1), which also simplifies both existing call sites.

**Files:**
- Modify: `src/mysql/packets.rs` (`next_payload` + its doc + tests)
- Modify: `src/mysql/proxy/session.rs` (use the reply seq in all synthetic-response paths; new test)
- Modify: `src/mysql/proxy/upstream.rs:210-245` (`connect` handshake seq)
- Modify: `src/mysql/proxy/client_side.rs:59-75` (handshake response seq)

**Interfaces:**
- Consumes: existing `PacketReader`/`PacketWriter`.
- Produces: `PacketReader::next_payload(&mut self) -> Result<Option<(u8, Bytes)>>` where the `u8` is now **the sequence id a response to this payload must carry** (last received packet's seq, wrapping-incremented). All later tasks' session code uses this `reply_seq`.

- [ ] **Step 1: Update the packets unit tests to the new contract**

In `src/mysql/packets.rs` tests: `reads_single_packet` is `next_packet`-based — untouched. Change `assembles_split_payload`'s seq assertion and add a single-packet reply-seq case:

```rust
    #[tokio::test]
    async fn assembles_split_payload() {
        // A 0xFFFFFF-byte chunk followed by a 3-byte remainder.
        let big = vec![0xAAu8; MAX_PAYLOAD];
        let data = wire(&[(&big, 0), (b"end", 1)]);
        let mut r = PacketReader::new(&data[..]);
        let (reply_seq, payload) = r.next_payload().await.unwrap().unwrap();
        // Last packet of the request had seq 1 → a response must carry 2.
        assert_eq!(reply_seq, 2);
        assert_eq!(payload.len(), MAX_PAYLOAD + 3);
        assert_eq!(&payload[MAX_PAYLOAD..], b"end");
    }

    #[tokio::test]
    async fn reply_seq_for_single_packet_payload() {
        let data = wire(&[(b"hello", 0)]);
        let mut r = PacketReader::new(&data[..]);
        let (reply_seq, payload) = r.next_payload().await.unwrap().unwrap();
        assert_eq!(reply_seq, 1);
        assert_eq!(&payload[..], b"hello");
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::packets`
Expected: FAIL — `assembles_split_payload` asserts 2 but gets 0; `reply_seq_for_single_packet_payload` asserts 1 but gets 0.

- [ ] **Step 3: Implement the new `next_payload` contract**

Replace the body of `next_payload` in `src/mysql/packets.rs`:

```rust
    /// Next logical payload, reassembling `0xFFFFFF`-length continuations.
    /// Returns the sequence id a **response** to this payload must carry
    /// (the last received packet's seq + 1 — for split commands that is NOT
    /// first-seq + 1). Capped at `MAX_COMMAND_LEN`.
    pub async fn next_payload(&mut self) -> Result<Option<(u8, Bytes)>> {
        let first = match self.next_packet().await? {
            Some(p) => p,
            None => return Ok(None),
        };
        if first.payload.len() < MAX_PAYLOAD {
            return Ok(Some((first.seq.wrapping_add(1), first.payload)));
        }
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
                return Ok(Some((p.seq.wrapping_add(1), out.freeze())));
            }
        }
    }
```

- [ ] **Step 4: Update the three call sites**

`src/mysql/proxy/upstream.rs` `connect()` — the handshake read and the line after it:

```rust
    let (reply_seq, hs_payload) = {
        let mut r = PacketReader::new(&mut tcp);
        let (seq, payload) = r
            .next_payload()
            .await?
            .context("upstream closed before handshake")?;
        (seq, payload)
    };
```

and where `seq` is initialized (`let mut seq = hs_seq.wrapping_add(1);`):

```rust
    let mut seq = reply_seq;
```

`src/mysql/proxy/client_side.rs` — rename `resp_seq` to `reply_seq` and drop both `.wrapping_add(1)` calls:

```rust
    let (reply_seq, resp) = match reader.next_payload().await? {
        Some(p) => p,
        None => return Ok(()), // client probed and left
    };
    let client_caps = match parse_client_response(&resp) {
        Ok(c) => c,
        Err(e) => {
            let err = build_err(1043, "08S01", &format!("agent-shieldr: {e}"));
            let _ = writer.write_payload(reply_seq, &err).await;
            bail!(e);
        }
    };
    let effective = client_caps & advertised;
    writer.write_payload(reply_seq, &build_handshake_ok()).await?;
```

`src/mysql/proxy/session.rs` `run()` — thread the reply seq through instead of discarding it, and replace every hardcoded `write_payload(1, …)` in the reject/error paths:

```rust
    pub async fn run(mut self) -> Result<()> {
        loop {
            let Some((reply_seq, cmd)) = self.client_r.next_payload().await? else {
                return Ok(());
            };
            let Some(&op) = cmd.first() else {
                bail!("empty command packet");
            };
            match op {
                0x01 => return Ok(()),                             // COM_QUIT
                0x0E => self.relay_ping(&cmd).await?,              // COM_PING
                0x03 => self.handle_query(reply_seq, &cmd).await?, // COM_QUERY
                // COM_STMT_SEND_LONG_DATA / COM_STMT_CLOSE expect no server
                // response; answering would desync the client. Tear down.
                0x18 | 0x19 => {
                    let mut ev = self.event("rejected_command");
                    ev.reason = Some(format!(
                        "no-response command {op:#04x} without a prepared statement"
                    ));
                    self.shared.audit.emit(ev);
                    bail!("no-response command {op:#04x}; tearing down");
                }
                other => self.reject_command(reply_seq, other).await?,
            }
        }
    }
```

`reject_command` gains the parameter (`async fn reject_command(&mut self, reply_seq: u8, op: u8)`) and writes `self.client_w.write_payload(reply_seq, &err)`. `handle_query` gains it (`async fn handle_query(&mut self, reply_seq: u8, cmd: &[u8])`) and uses `reply_seq` for the UTF-8 reject, the classifier reject, and the protocol-violation ERR (all three currently hardcode `1`).

- [ ] **Step 5: Add the split-rejected-command session test**

Append to `src/mysql/proxy/session.rs` tests (uses the existing `harness`/`packet`/`read_packet` helpers — note `read_packet` must be extended to also return the seq byte for this test; add a sibling helper):

```rust
    async fn read_packet_with_seq(s: &mut DuplexStream) -> (u8, Vec<u8>) {
        let mut header = [0u8; 4];
        s.read_exact(&mut header).await.unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        (header[3], payload)
    }

    #[tokio::test]
    async fn split_rejected_command_gets_correctly_sequenced_err() {
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        // One logical COM_QUERY of exactly MAX_PAYLOAD + 1 bytes (the cap):
        // 0x03, then spaces, with "INSERT INTO t VALUES (1)" at the very end
        // so the final ')' lands alone in the second wire packet (seq 1).
        let sql_tail = b"INSERT INTO t VALUES (1)";
        let mut logical = vec![b' '; MAX_PAYLOAD + 1];
        logical[0] = 0x03;
        let tail_start = logical.len() - sql_tail.len();
        logical[tail_start..].copy_from_slice(sql_tail);

        let first: Vec<u8> = packet(0, &logical[..MAX_PAYLOAD]);
        let second: Vec<u8> = packet(1, &logical[MAX_PAYLOAD..]);
        client.write_all(&first).await.unwrap();
        client.write_all(&second).await.unwrap();

        let (seq, err) = read_packet_with_seq(&mut client).await;
        assert_eq!(err[0], 0xFF, "must be a synthetic ERR");
        assert_eq!(seq, 2, "reply to a request ending at seq 1 must carry seq 2");

        client.write_all(&packet(0, b"\x01")).await.unwrap(); // COM_QUIT
        handle.await.unwrap().unwrap();
    }
```

- [ ] **Step 6: Run tests**

Run: `cargo test --lib mysql && just lint && just test-unit`
Expected: PASS (the 16MB duplex write streams while the session assembles — the spawned session consumes as the test writes).

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "fix: synthetic ERR sequence ids for split client commands"
```

---

### Task 2: Guard-apply audit parity with guard verification

`client_side.rs:90` propagates an `apply_guards` failure with a bare `?` — no audit event, no client ERR — while the `verify_guards` failure right below it emits `guard_verification_failed` and answers the client. Extract one audited helper used by both the connection path and (in Task 6) the `COM_RESET_CONNECTION` re-apply path.

**Files:**
- Modify: `src/mysql/proxy/mod.rs` (new `setup_guards` helper + tests)
- Modify: `src/mysql/proxy/client_side.rs:90-100` (use the helper)

**Interfaces:**
- Consumes: `Upstream::{apply_guards, verify_guards}`, `Shared`, `AuditEvent`.
- Produces: `pub(crate) async fn proxy::setup_guards(up: &mut upstream::Upstream, shared: &Shared, session_id: &str, client_addr: Option<&str>) -> anyhow::Result<()>` — applies then read-back-verifies the layer-2 guards, emitting `guard_apply_failed` / `guard_verification_failed` audit events (with `engine` set) on the respective failure. Task 6's reset handler calls this.

- [ ] **Step 1: Write the failing tests**

Append a tests module to `src/mysql/proxy/mod.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::upstream::{Flavor, ServerInfo, Upstream};
    use super::{setup_guards, Shared};
    use crate::audit::{spawn_writer, AuditEvent};
    use crate::config::{Engine, Settings, SslMode, UpstreamConfig};
    use crate::mysql::packets::{PacketReader, PacketWriter};
    use crate::net::BoxedStream;
    use mysql_common::constants::CapabilityFlags;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn test_shared(audit: crate::audit::AuditHandle) -> Shared {
        Shared {
            settings: Settings {
                engine: Engine::MySql,
                upstream: UpstreamConfig {
                    host: "127.0.0.1".into(),
                    port: 3306,
                    user: "u".into(),
                    password: "p".into(),
                    database: "d".into(),
                    sslmode: SslMode::Disable,
                },
                listen: "127.0.0.1:0".parse().unwrap(),
                allow_remote: false,
                max_rows: 1000,
                timeout: std::time::Duration::from_secs(15),
                deny_tables: vec![],
                masks: vec![],
                audit_path: "/dev/null".into(),
                allow_copy_to: false,
                layer1_enforce: true,
                probe_iterations: 1,
            },
            audit,
            server: ServerInfo {
                version: "8.0-test".into(),
                flavor: Flavor::MySql,
                capabilities: CapabilityFlags::CLIENT_PROTOCOL_41,
            },
        }
    }

    fn test_upstream(mine: DuplexStream) -> Upstream {
        let (r, w) = tokio::io::split(Box::new(mine) as BoxedStream);
        Upstream {
            reader: PacketReader::new(r),
            writer: PacketWriter::new(w),
            info: ServerInfo {
                version: "8.0-test".into(),
                flavor: Flavor::MySql,
                capabilities: CapabilityFlags::CLIENT_PROTOCOL_41,
            },
            thread_id: 1,
            effective_caps: CapabilityFlags::CLIENT_PROTOCOL_41,
        }
    }

    fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
        v.push(seq);
        v.extend_from_slice(payload);
        v
    }

    /// Reads one command off the scripted upstream side (header + payload).
    async fn read_command(s: &mut DuplexStream) -> Vec<u8> {
        let mut header = [0u8; 4];
        s.read_exact(&mut header).await.unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        payload
    }

    async fn events(path: &std::path::Path, audit: &crate::audit::AuditHandle) -> Vec<AuditEvent> {
        audit.flush().await;
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn failed_guard_apply_is_audited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = spawn_writer(&path).await.unwrap();
        let shared = test_shared(audit.clone());
        let (mine, mut theirs) = tokio::io::duplex(1 << 16);
        let mut up = test_upstream(mine);

        let script = tokio::spawn(async move {
            let cmd = read_command(&mut theirs).await;
            assert_eq!(cmd[0], 0x03, "guard must arrive as COM_QUERY");
            assert!(String::from_utf8_lossy(&cmd[1..]).contains("transaction_read_only"));
            // ERR: e.g. the variable does not exist on this server.
            let err = crate::mysql::packets::build_err(1193, "HY000", "unknown system variable");
            theirs.write_all(&packet(1, &err)).await.unwrap();
        });

        let result = setup_guards(&mut up, &shared, "sess-1", Some("127.0.0.1:9")).await;
        script.await.unwrap();
        assert!(result.is_err(), "guard apply failure must propagate");

        let evs = events(&path, &audit).await;
        let ev = evs
            .iter()
            .find(|e| e.event == "guard_apply_failed")
            .expect("guard_apply_failed audit event");
        assert_eq!(ev.engine.as_deref(), Some("mysql"));
        assert_eq!(ev.client_addr.as_deref(), Some("127.0.0.1:9"));
        assert!(ev.reason.as_deref().unwrap_or("").contains("unknown system variable"));
    }

    #[tokio::test]
    async fn failed_guard_readback_is_audited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = spawn_writer(&path).await.unwrap();
        let shared = test_shared(audit.clone());
        let (mine, mut theirs) = tokio::io::duplex(1 << 16);
        let mut up = test_upstream(mine);

        let script = tokio::spawn(async move {
            // Guard SET succeeds…
            let _ = read_command(&mut theirs).await;
            theirs
                .write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
                .await
                .unwrap();
            // …but the read-back says read-only did NOT stick ("0").
            let _ = read_command(&mut theirs).await;
            // Text resultset: 2 columns, 2 dummy coldefs, EOF, one row, EOF.
            theirs.write_all(&packet(1, &[0x02])).await.unwrap();
            theirs.write_all(&packet(2, &[0x03, b'd', b'e', b'f'])).await.unwrap();
            theirs.write_all(&packet(3, &[0x03, b'd', b'e', b'f'])).await.unwrap();
            theirs.write_all(&packet(4, &[0xFE, 0, 0, 0x02, 0])).await.unwrap();
            theirs
                .write_all(&packet(5, &[0x01, b'0', 0x05, b'1', b'5', b'0', b'0', b'0']))
                .await
                .unwrap();
            theirs.write_all(&packet(6, &[0xFE, 0, 0, 0x02, 0])).await.unwrap();
        });

        let result = setup_guards(&mut up, &shared, "sess-2", None).await;
        script.await.unwrap();
        assert!(result.is_err(), "guard read-back mismatch must propagate");

        let evs = events(&path, &audit).await;
        assert!(
            evs.iter().any(|e| e.event == "guard_verification_failed"),
            "guard_verification_failed audit event, got: {evs:?}"
        );
    }
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::tests`
Expected: COMPILE ERROR — `setup_guards` does not exist.

- [ ] **Step 3: Implement the helper**

In `src/mysql/proxy/mod.rs` (below `Shared`; add `use crate::audit::AuditEvent;` to the imports):

```rust
/// Applies then read-back-verifies the layer-2 session guards, auditing
/// either failure. Used at connection setup and after COM_RESET_CONNECTION
/// (which wipes session variables upstream). Failure means the session must
/// not serve — callers propagate the error.
pub(crate) async fn setup_guards(
    up: &mut upstream::Upstream,
    shared: &Shared,
    session_id: &str,
    client_addr: Option<&str>,
) -> Result<()> {
    let emit = |event: &str, e: &anyhow::Error| {
        let mut ev = AuditEvent::base(session_id, event);
        ev.client_addr = client_addr.map(str::to_string);
        ev.reason = Some(format!("{e:#}"));
        ev.engine = Some(shared.server.flavor.as_str().into());
        shared.audit.emit(ev);
    };
    if let Err(e) = up.apply_guards(shared.settings.timeout).await {
        emit("guard_apply_failed", &e);
        return Err(e.context("applying session guards"));
    }
    if let Err(e) = up.verify_guards().await {
        emit("guard_verification_failed", &e);
        return Err(e.context("verifying session guards"));
    }
    Ok(())
}
```

- [ ] **Step 4: Use it in `client_side.rs`**

Replace the `up.apply_guards(...)` line and the whole `if let Err(e) = up.verify_guards()` block (which currently emits its own event) with:

```rust
    if let Err(e) = super::setup_guards(
        &mut up,
        &shared,
        &session_id,
        Some(&peer.to_string()),
    )
    .await
    {
        let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
        let _ = writer.write_payload(0, &err).await;
        bail!(e);
    }
```

Delete the now-unused `AuditEvent` guard-failure construction in that function (the connect/disconnect events stay). Remove imports the compiler flags as unused.

- [ ] **Step 5: Run tests**

Run: `cargo test --lib mysql && just lint && just test-unit`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "fix: audit guard-application failures (parity with guard verification)"
```

---

### Task 3: Shared `DenyTable` at the crate root (`src/rules.rs`)

Deny-table parsing/matching is engine-agnostic (the spec's shared-layers layout). Move `DenyTable` verbatim from `src/pg/policy/rules.rs` to a new crate-root module; the PG path re-exports it so nothing else changes.

**Files:**
- Create: `src/rules.rs`
- Modify: `src/lib.rs` (add `pub mod rules;`)
- Modify: `src/pg/policy/rules.rs` (delete the struct + its test; re-export)

**Interfaces:**
- Consumes: nothing (std only).
- Produces: `agent_shieldr::rules::DenyTable` with the existing API — `pub fn parse(entry: &str) -> DenyTable`, `pub fn matches(&self, ref_schema: &str, ref_name: &str) -> bool`, fields `schema: Option<String>`, `name: String`. `agent_shieldr::pg::policy::rules::DenyTable` keeps resolving (re-export). Task 5's classifier consumes `crate::rules::DenyTable`.

- [ ] **Step 1: Create `src/rules.rs`**

Move the `DenyTable` struct + impl **verbatim** from `src/pg/policy/rules.rs:62-95`, plus its `deny_table_matching` test:

```rust
//! Engine-agnostic policy rules shared by both engine stacks.
//!
//! For PostgreSQL, "schema" is a namespace inside one database; for
//! MySQL/MariaDB, schema and database are the same level — either way a rule
//! is `[qualifier.]table` and matching semantics are identical.

/// A deny-tables entry: optional schema qualifier + relation name.
#[derive(Debug, Clone)]
pub struct DenyTable {
    pub schema: Option<String>,
    pub name: String,
}

impl DenyTable {
    pub fn parse(entry: &str) -> DenyTable {
        match entry.split_once('.') {
            Some((s, n)) => DenyTable {
                schema: Some(s.to_string()),
                name: n.to_string(),
            },
            None => DenyTable {
                schema: None,
                name: entry.to_string(),
            },
        }
    }

    /// Matches a referenced relation. Unqualified references match
    /// schema-qualified rules (the reference *could* resolve there —
    /// deny-by-default).
    pub fn matches(&self, ref_schema: &str, ref_name: &str) -> bool {
        if !self.name.eq_ignore_ascii_case(ref_name) {
            return false;
        }
        match &self.schema {
            Some(s) => ref_schema.is_empty() || s.eq_ignore_ascii_case(ref_schema),
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_table_matching() {
        let d = DenyTable::parse("payments");
        assert!(d.matches("", "payments"));
        assert!(d.matches("public", "payments"));
        assert!(!d.matches("", "users"));

        let d = DenyTable::parse("secret.payments");
        assert!(d.matches("secret", "payments"));
        assert!(d.matches("", "payments")); // unqualified could resolve there
        assert!(!d.matches("public", "payments"));
    }
}
```

- [ ] **Step 2: Re-export from the PG module and wire the crate root**

In `src/lib.rs` add `pub mod rules;` (alphabetical, next to `pub mod pg;`). In `src/pg/policy/rules.rs`: delete the `DenyTable` struct + impl and the `deny_table_matching` test; at the top add:

```rust
pub use crate::rules::DenyTable;
```

No other file changes — every existing `crate::pg::policy::rules::DenyTable` / `use super::rules::DenyTable` path still resolves through the re-export.

- [ ] **Step 3: Verify (pure move — zero behavior change)**

Run: `just lint && just test-unit`
Expected: all green, including the moved test now under `rules::tests::deny_table_matching`.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "refactor: move DenyTable to crate-root rules module (engine-agnostic)"
```

---

### Task 4: M2 statement allowlist (SHOW / USE / SET / transactions / EXPLAIN) + BEGIN rewrite

The classifier grows from SELECT-only to the spec allowlist. `Verdict::Allow` becomes a struct carrying an optional forwarded rewrite (`BEGIN` → `START TRANSACTION READ ONLY`) and an optional database switch (`USE`). The session forwards rewrites, audits `sql_forwarded`, and tracks the current database (consumed by Task 5's deny-tables and Task 6's `COM_INIT_DB`).

**Files:**
- Modify: `src/mysql/classify.rs` (rewrite; keep the `ReadOnlyGuard` visitor exactly as-is)
- Modify: `src/mysql/proxy/session.rs` (verdict shape, forward_sql, `current_db`, `relay_response` outcome)
- Modify: `tests/classifier_mysql.rs` (helpers + new matrix sections)

**Interfaces:**
- Consumes: sqlparser 0.62 AST (verified shapes in the header), existing `ReadOnlyGuard` visitor.
- Produces:
  - `#[derive(Debug, Clone)] pub struct classify::Allowed { pub kind: &'static str, pub forward_sql: Option<String>, pub use_db: Option<String> }`
  - `pub enum classify::Verdict { Allow(Allowed), Reject { kind: String, reason: String } }`
  - `pub fn classify::classify(sql: &str) -> Verdict` (signature unchanged until Task 5 adds context)
  - Session: `struct Session { …, current_db: String }` (initialized from `shared.settings.upstream.database`), `relay_response` returns `Relayed { rows: u64, server_err: bool }`.
  - Allowed kinds: `select`, `show`, `describe`, `explain`, `use`, `set`, `begin`, `commit`, `rollback`, `savepoint`, `release_savepoint` (+ `unclassified` for layer-1-off).

- [ ] **Step 1: Rewrite the classifier test helpers and add the statement-kind matrix**

In `tests/classifier_mysql.rs`, update the header comment (M1 → M2) and helpers:

```rust
//! MySQL classifier tests — no Docker required. M2 scope: the full spec
//! allowlist (SELECT/SHOW/EXPLAIN/USE/SET/transaction control), everything
//! else rejected. Deny-tables and the function blocklist are covered in the
//! Task 5 sections below.

use agent_shieldr::mysql::classify::{classify, Allowed, Verdict};

fn allowed(sql: &str) -> Allowed {
    match classify(sql) {
        Verdict::Allow(a) => a,
        Verdict::Reject { reason, .. } => panic!("expected allow for {sql:?}, got: {reason}"),
    }
}

fn rejected(sql: &str) {
    if let Verdict::Allow(a) = classify(sql) {
        panic!("expected reject for {sql:?}, got allow ({})", a.kind);
    }
}
```

Replace the `m1_scope_statements_rejected_for_now` test with the M2 sections (all other existing tests — `plain_selects_allowed`, `dml_and_ddl_rejected`, `side_channels_rejected`, `multi_statement_and_garbage_rejected`, and the nested-query tests added by the M1 review fix — keep passing unchanged):

```rust
#[test]
fn show_family_allowed() {
    for sql in [
        "SHOW TABLES",
        "SHOW FULL TABLES",
        "SHOW DATABASES",
        "SHOW COLUMNS FROM users",
        "SHOW VARIABLES LIKE 'char%'",
        "SHOW SESSION VARIABLES",
        "SHOW STATUS",
        "SHOW CREATE TABLE users",
        "SHOW COLLATION",
        "SHOW ENGINES",         // ShowVariable catch-all
        "SHOW FULL PROCESSLIST",
        "SHOW WARNINGS",        // catch-all; drivers issue this after errors
    ] {
        assert_eq!(allowed(sql).kind, "show", "{sql}");
    }
}

#[test]
fn use_allowed_and_tracked() {
    let a = allowed("USE app2");
    assert_eq!(a.kind, "use");
    assert_eq!(a.use_db.as_deref(), Some("app2"));
    let a = allowed("USE `app2`");
    assert_eq!(a.use_db.as_deref(), Some("app2"));
    rejected("USE a.b"); // multi-part: not a MySQL database name
}

#[test]
fn transaction_control() {
    for sql in ["BEGIN", "BEGIN WORK", "START TRANSACTION", "START TRANSACTION READ ONLY"] {
        let a = allowed(sql);
        assert_eq!(a.kind, "begin", "{sql}");
        assert_eq!(
            a.forward_sql.as_deref(),
            Some("START TRANSACTION READ ONLY"),
            "{sql} must be forced read-only"
        );
    }
    rejected("START TRANSACTION READ WRITE"); // explicit write intent
    assert_eq!(allowed("COMMIT").kind, "commit");
    assert_eq!(allowed("COMMIT AND CHAIN").kind, "commit"); // chains inherit access mode
    assert_eq!(allowed("ROLLBACK").kind, "rollback");
    assert_eq!(allowed("ROLLBACK TO SAVEPOINT sp1").kind, "rollback");
    assert_eq!(allowed("SAVEPOINT sp1").kind, "savepoint");
    assert_eq!(allowed("RELEASE SAVEPOINT sp1").kind, "release_savepoint");
    // Plain reads never carry a rewrite.
    assert!(allowed("SELECT 1").forward_sql.is_none());
}

#[test]
fn set_allowlist() {
    for sql in [
        "SET NAMES utf8mb4",
        "SET NAMES utf8mb4 COLLATE 'utf8mb4_general_ci'",
        "SET NAMES 'utf8'",
        "SET NAMES binary",
        "SET autocommit = 1",
        "SET autocommit = ON",
        "SET SESSION autocommit = 0",
        "SET @@session.autocommit = 1",
        "SET time_zone = '+00:00'",
        "SET character_set_results = utf8mb4",
        "SET character_set_client = 'utf8mb4'",
        "SET collation_connection = 'utf8mb4_unicode_ci'",
        "SET autocommit = 1, time_zone = 'UTC'", // MySQL comma form
    ] {
        assert_eq!(allowed(sql).kind, "set", "{sql}");
    }
}

#[test]
fn set_rejections() {
    for sql in [
        // Parser-smuggling vectors: server-side SQL dialect changes.
        "SET sql_mode = 'ANSI_QUOTES'",
        "SET SESSION sql_mode = ''",
        // Non-ASCII-transparent charsets: classifier/server disagreement.
        "SET NAMES gbk",
        "SET NAMES DEFAULT",
        "SET character_set_client = gbk",
        "SET collation_connection = 'gbk_chinese_ci'",
        // Guard variables: would undo layer 2.
        "SET SESSION transaction_read_only = OFF",
        "SET tx_read_only = OFF",
        "SET max_execution_time = 0",
        "SET SESSION max_statement_time = 0",
        "SET sql_log_bin = 0",
        // Scope + side channels.
        "SET GLOBAL max_connections = 1",
        "SET @@global.autocommit = 1",
        "SET @v = 1",                    // user variables are session state
        "SET @v = (SELECT secret FROM t)",
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET SESSION wait_timeout = 10", // not on the allowlist
        // A mixed batch is rejected wholesale if any member is.
        "SET autocommit = 1, sql_mode = ''",
    ] {
        rejected(sql);
    }
}

#[test]
fn explain_and_describe() {
    assert_eq!(allowed("EXPLAIN SELECT 1").kind, "explain");
    assert_eq!(allowed("EXPLAIN FORMAT=JSON SELECT * FROM t").kind, "explain");
    assert_eq!(allowed("DESCRIBE users").kind, "describe");
    assert_eq!(allowed("DESC users").kind, "describe");
    assert_eq!(allowed("EXPLAIN ANALYZE SELECT 1").kind, "explain");
    // Plain EXPLAIN of DML never executes on MySQL: allowed (PG parity);
    // deny-tables/blocklist still apply via the Task 5 walk.
    assert_eq!(allowed("EXPLAIN UPDATE t SET a = 1").kind, "explain");
    // EXPLAIN ANALYZE executes the inner statement: SELECT only.
    rejected("EXPLAIN ANALYZE UPDATE t SET a = 1");
    rejected("EXPLAIN ANALYZE DELETE FROM t");
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mysql`
Expected: COMPILE ERROR — `Allowed` does not exist / `Verdict::Allow` is not a tuple variant.

- [ ] **Step 3: Rewrite `src/mysql/classify.rs`**

Keep the module doc (update "M1: SELECT-only" → "M2 allowlist"), the `ReadOnlyGuard` visitor, and `body_read_violation` **unchanged**. Replace the verdict types and the statement dispatch:

```rust
//! Layer-1 SQL classification for the MySQL engine (M2 allowlist).
//!
//! sqlparser-rs (MySqlDialect) under a scoped PRD exception — see DECISIONS.md
//! "MySQL engine (M1)". The allowlist principle from the PG engine carries
//! over exactly: anything not explicitly allowed — including anything the
//! parser cannot parse — is rejected. Parser gaps therefore fail closed.

use std::ops::ControlFlow;

use sqlparser::ast::{
    ContextModifier, Expr, ObjectName, ObjectNamePart, Query, Set, SetExpr, Statement,
    TransactionAccessMode, TransactionMode, Use, Value, Visit, Visitor,
};
use sqlparser::dialect::MySqlDialect;
use sqlparser::parser::Parser;

#[derive(Debug, Clone)]
pub struct Allowed {
    pub kind: &'static str,
    /// SQL to forward instead of the client's text (BEGIN is forced to
    /// START TRANSACTION READ ONLY). None → forward the original bytes.
    pub forward_sql: Option<String>,
    /// `USE <db>`: the session updates its tracked current database with
    /// this value once the server confirms the switch.
    pub use_db: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Verdict {
    Allow(Allowed),
    Reject { kind: String, reason: String },
}

fn allow(kind: &'static str) -> Verdict {
    Verdict::Allow(Allowed {
        kind,
        forward_sql: None,
        use_db: None,
    })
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
        Err(e) => {
            return reject(
                "parse_error",
                format!("statement not permitted (unparseable: {e})"),
            )
        }
    };
    match statements.len() {
        0 => reject("empty", "empty statement"),
        1 => classify_statement(&statements[0]),
        n => reject(
            "multi_statement",
            format!("multi-statement batches are not permitted ({n} statements)"),
        ),
    }
}

fn classify_statement(stmt: &Statement) -> Verdict {
    match stmt {
        Statement::Query(q) => classify_query(q),

        // ---- metadata reads -------------------------------------------------
        // SHOW is read-only on MySQL/MariaDB across all its forms; the
        // ShowVariable variant is sqlparser's catch-all for uncatalogued
        // SHOW statements (SHOW ENGINES, SHOW WARNINGS, SHOW GRANTS, …).
        Statement::ShowTables { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowVariable { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowCollation { .. }
        | Statement::ShowFunctions { .. }
        | Statement::ShowCreate { .. }
        | Statement::ShowProcessList { .. } => allow("show"),

        // DESCRIBE t / EXPLAIN t (its table_name IS visited as a relation,
        // so Task 5's deny-table walk covers it).
        Statement::ExplainTable { .. } => allow("describe"),

        Statement::Explain {
            analyze, statement, ..
        } => {
            if *analyze && !matches!(statement.as_ref(), Statement::Query(_)) {
                return reject(
                    "explain_analyze",
                    "EXPLAIN ANALYZE executes the inner statement; only SELECT is permitted",
                );
            }
            if let Statement::Query(q) = statement.as_ref() {
                // Inner SELECT must be a pure read (locks/INTO/DML at any
                // depth rejected) whether or not ANALYZE executes it.
                if let Verdict::Reject { kind, reason } = classify_query(q) {
                    return Verdict::Reject { kind, reason };
                }
            }
            // Plain EXPLAIN of DML never executes on MySQL — allowed, same
            // policy as the PG engine; deny-tables and the function
            // blocklist still apply to the inner statement (Task 5 walk).
            allow("explain")
        }

        // ---- session database ----------------------------------------------
        Statement::Use(u) => {
            let name = match u {
                Use::Object(name) | Use::Database(name) | Use::Schema(name) => name,
                _ => return reject("use", "unsupported USE form"),
            };
            match single_ident(name) {
                Some(db) => Verdict::Allow(Allowed {
                    kind: "use",
                    forward_sql: None,
                    use_db: Some(db),
                }),
                None => reject("use", "USE requires a single database name"),
            }
        }

        // ---- transaction control --------------------------------------------
        Statement::StartTransaction {
            modes,
            statements,
            exception,
            has_end_keyword,
            modifier,
            ..
        } => {
            if !statements.is_empty() || exception.is_some() || *has_end_keyword {
                return reject("begin", "BEGIN blocks are not permitted");
            }
            if modifier.is_some() {
                return reject("begin", "transaction modifiers are not permitted");
            }
            if modes.iter().any(|m| {
                matches!(
                    m,
                    TransactionMode::AccessMode(TransactionAccessMode::ReadWrite)
                )
            }) {
                return reject("begin", "READ WRITE transactions are not permitted");
            }
            if modes
                .iter()
                .any(|m| matches!(m, TransactionMode::IsolationLevel(_)))
            {
                // MySQL sets isolation via SET TRANSACTION, not START; an
                // isolation mode here is a dialect surprise — fail closed.
                return reject("begin", "isolation level on START TRANSACTION is not permitted");
            }
            // Force read-only regardless of what the client wrote (layer-1
            // independence from the layer-2 session guard).
            Verdict::Allow(Allowed {
                kind: "begin",
                forward_sql: Some("START TRANSACTION READ ONLY".to_string()),
                use_db: None,
            })
        }
        Statement::Commit { end: true, .. } => reject("commit", "END blocks are not permitted"),
        // AND CHAIN is safe: the chained transaction inherits the access
        // mode (READ ONLY) of the one just committed, and layer 2 pins the
        // session read-only besides.
        Statement::Commit { .. } => allow("commit"),
        Statement::Rollback { .. } => allow("rollback"),
        Statement::Savepoint { .. } => allow("savepoint"),
        Statement::ReleaseSavepoint { .. } => allow("release_savepoint"),

        // ---- SET allowlist ---------------------------------------------------
        Statement::Set(set) => classify_set(set),

        other => reject(
            "not_allowed",
            format!("statement kind not permitted: {}", kind_name(other)),
        ),
    }
}

fn classify_query(q: &Query) -> Verdict {
    // (unchanged M1 body: walk the ENTIRE query tree via ReadOnlyGuard)
    match q.visit(&mut ReadOnlyGuard) {
        ControlFlow::Break(reason) => reject("select_side_channel", reason),
        ControlFlow::Continue(()) => allow("select"),
    }
}

// ---------------------------------------------------------------------------
// SET: a short allowlist of variables drivers actually need. Everything else
// — sql_mode (server-side parse behavior), guard variables (layer 2), GLOBAL
// scope, user variables — is rejected. See spec §"Read-only: three layers".
// ---------------------------------------------------------------------------

/// Charsets whose encoding is ASCII-transparent: query bytes mean the same
/// thing to the server as to the UTF-8-reading classifier. Anything else
/// (gbk, sjis, big5, ucs2, …) is a smuggling vector — rejected.
fn charset_allowed(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "utf8" | "utf8mb3" | "utf8mb4" | "ascii" | "latin1" | "binary"
    )
}

fn collation_allowed(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l == "binary"
        || ["utf8_", "utf8mb3_", "utf8mb4_", "ascii_", "latin1_"]
            .iter()
            .any(|p| l.starts_with(p))
}

/// Guard variables get a targeted message; they would be rejected by the
/// allowlist anyway (defense in depth for audit readability).
const GUARD_VARIABLES: &[&str] = &[
    "transaction_read_only",
    "tx_read_only",
    "max_execution_time",
    "max_statement_time",
    "sql_log_bin",
];

fn classify_set(set: &Set) -> Verdict {
    match set {
        Set::SetNames {
            charset_name,
            collation_name,
        } => {
            if !charset_allowed(&charset_name.value) {
                return reject(
                    "set_charset",
                    format!(
                        "SET NAMES {:?} is not permitted (only ASCII-transparent charsets)",
                        charset_name.value
                    ),
                );
            }
            if let Some(c) = collation_name {
                if !collation_allowed(c) {
                    return reject(
                        "set_charset",
                        format!("collation {c:?} is not permitted"),
                    );
                }
            }
            allow("set")
        }
        // The server's default charset is unknowable here — fail closed.
        Set::SetNamesDefault {} => reject("set_charset", "SET NAMES DEFAULT is not permitted"),

        Set::SingleAssignment {
            scope,
            hivevar: false,
            variable,
            values,
        } => check_assignment(scope, variable, values.first()),

        Set::MultipleAssignments { assignments } => {
            for a in assignments {
                if let v @ Verdict::Reject { .. } =
                    check_assignment(&a.scope, &a.name, Some(&a.value))
                {
                    return v;
                }
            }
            allow("set")
        }

        // SET TRANSACTION / SET ROLE / SESSION AUTHORIZATION / Hive vars /
        // tuple assignments / future variants: fail closed.
        _ => reject("set", "this SET form is not permitted"),
    }
}

fn check_assignment(
    scope: &Option<ContextModifier>,
    variable: &ObjectName,
    value: Option<&Expr>,
) -> Verdict {
    match scope {
        Some(ContextModifier::Global) => {
            return reject("set_global", "SET GLOBAL is not permitted")
        }
        Some(ContextModifier::Local) | Some(ContextModifier::Session) | None => {}
    }
    let raw = match ident_parts(variable) {
        Some(parts) => parts.join(".").to_ascii_lowercase(),
        None => return reject("set", "unsupported SET variable form"),
    };
    // Normalize @@-prefixed system variables; user variables stay @-prefixed.
    let name = if let Some(rest) = raw.strip_prefix("@@global.") {
        let _ = rest;
        return reject("set_global", "SET @@global is not permitted");
    } else if let Some(rest) = raw.strip_prefix("@@session.") {
        rest.to_string()
    } else if let Some(rest) = raw.strip_prefix("@@local.") {
        rest.to_string()
    } else if let Some(rest) = raw.strip_prefix("@@") {
        rest.to_string()
    } else {
        raw
    };
    if name.starts_with('@') {
        return reject(
            "set_user_variable",
            "user-defined variables are session state and are not permitted",
        );
    }
    if GUARD_VARIABLES.contains(&name.as_str()) {
        return reject(
            "set_guard_variable",
            format!("{name} protects the read-only guard and cannot be set"),
        );
    }
    let val = value.and_then(scalar_text);
    match name.as_str() {
        "autocommit" => match val.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("0" | "1" | "on" | "off" | "true" | "false") => allow("set"),
            _ => reject("set", "autocommit accepts only boolean literals"),
        },
        "time_zone" => match val {
            Some(_) => allow("set"),
            None => reject("set", "time_zone accepts only literal values"),
        },
        n if n.starts_with("character_set_") => match val {
            Some(v) if charset_allowed(&v) => allow("set"),
            _ => reject(
                "set_charset",
                format!("{n} accepts only ASCII-transparent charsets"),
            ),
        },
        n if n.starts_with("collation_") => match val {
            Some(v) if collation_allowed(&v) => allow("set"),
            _ => reject(
                "set_charset",
                format!("{n} accepts only collations of ASCII-transparent charsets"),
            ),
        },
        other => reject(
            "set",
            format!("SET {other:?} is not in the allowed variable list"),
        ),
    }
}

/// Literal-ish scalar: quoted string, number, or bare keyword identifier
/// (ON/OFF/utf8mb4). Anything else (expressions, subqueries) → None.
fn scalar_text(e: &Expr) -> Option<String> {
    match e {
        Expr::Value(v) => match &v.value {
            Value::SingleQuotedString(s) | Value::DoubleQuotedString(s) => Some(s.clone()),
            Value::Number(n, _) => Some(n.clone()),
            _ => None,
        },
        Expr::Identifier(i) => Some(i.value.clone()),
        _ => None,
    }
}

fn ident_parts(name: &ObjectName) -> Option<Vec<String>> {
    name.0
        .iter()
        .map(|p| match p {
            ObjectNamePart::Identifier(i) => Some(i.value.clone()),
            _ => None,
        })
        .collect()
}

fn single_ident(name: &ObjectName) -> Option<String> {
    match ident_parts(name) {
        Some(parts) if parts.len() == 1 => Some(parts.into_iter().next().unwrap()),
        _ => None,
    }
}
```

`ReadOnlyGuard`, `body_read_violation`, and `kind_name` stay as they are (update `kind_name`'s doc-free match only if the compiler flags anything; its `_ => "other"` arm keeps it total). Remove the "(M1 allows SELECT only)" wording from the `not_allowed` message as shown above.

- [ ] **Step 4: Adapt the session**

In `src/mysql/proxy/session.rs`:

1. Import `Allowed`: `use crate::mysql::classify::{classify, Allowed, Verdict};`
2. Add the field + init:

```rust
pub struct Session {
    client_r: PacketReader<ReadHalf<BoxedStream>>,
    client_w: PacketWriter<WriteHalf<BoxedStream>>,
    upstream: Upstream,
    shared: Arc<Shared>,
    session_id: String,
    /// The session's current database — starts as the configured upstream
    /// database, follows successful `USE` (and, from Task 6, COM_INIT_DB).
    /// Qualifies unqualified relation names for deny-table matching.
    current_db: String,
}
```

with `current_db: shared.settings.upstream.database.clone(),` in `Session::new` (clone before `shared` is moved).

3. Rework `handle_query`'s allow arm (reject arm unchanged apart from Task 1's `reply_seq`):

```rust
            Verdict::Allow(allowed) => {
                let started = Instant::now();
                match &allowed.forward_sql {
                    Some(fwd) => {
                        let mut cmd2 = Vec::with_capacity(1 + fwd.len());
                        cmd2.push(0x03);
                        cmd2.extend_from_slice(fwd.as_bytes());
                        self.upstream.writer.write_payload(0, &cmd2).await?;
                    }
                    None => self.upstream.writer.write_payload(0, cmd).await?,
                }
                match self.relay_response().await {
                    Ok(relayed) => {
                        if !relayed.server_err {
                            if let Some(db) = &allowed.use_db {
                                self.current_db = db.clone();
                            }
                        }
                        let mut ev = self.event("statement");
                        ev.sql = Some(sql);
                        ev.sql_forwarded = allowed.forward_sql.clone();
                        ev.kind = Some(allowed.kind.into());
                        ev.decision = Some("allow".into());
                        ev.rows = Some(relayed.rows);
                        ev.duration_ms = Some(started.elapsed().as_millis() as u64);
                        self.shared.audit.emit(ev);
                        Ok(())
                    }
                    Err(e) => { /* unchanged protocol_violation path */ }
                }
            }
```

and the layer-1-off arm becomes:

```rust
        let verdict = if self.shared.settings.layer1_enforce {
            classify(&sql)
        } else {
            Verdict::Allow(Allowed {
                kind: "unclassified",
                forward_sql: None,
                use_db: None,
            })
        };
```

4. `relay_response` returns the outcome instead of a bare count. Add above it:

```rust
/// What one relayed response amounted to.
struct Relayed {
    rows: u64,
    /// The response was a server ERR packet (head or mid-resultset). A
    /// state-changing command (USE) must not update tracked state on error.
    server_err: bool,
}
```

Change the signature to `async fn relay_response(&mut self) -> Result<Relayed>` and the four return points: head-ERR → `Ok(Relayed { rows, server_err: true })`; head-OK → `Ok(Relayed { rows, server_err: false })`; rows-EOF → `Ok(Relayed { rows, server_err: false })`; mid-resultset ERR → `Ok(Relayed { rows, server_err: true })`.

- [ ] **Step 5: Session unit tests for USE tracking + BEGIN forwarding**

Append to the session tests:

```rust
    #[tokio::test]
    async fn begin_is_forwarded_as_start_transaction_read_only() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03BEGIN")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03START TRANSACTION READ ONLY");
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn use_is_relayed_and_ok_updates_tracking() {
        // Tracking is observable end-to-end in Task 5 (deny-tables); here we
        // pin the wire behavior: USE relays verbatim and expects one OK.
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03USE app2")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03USE app2");
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
```

- [ ] **Step 6: Run tests**

Run: `cargo test --test classifier_mysql && cargo test --lib mysql && just lint && just test-unit`
Expected: PASS.

- [ ] **Step 7: Record decisions**

Append to DECISIONS.md, new heading after the "MySQL engine (M1)" section:

```markdown
## MySQL engine (M2)

- **SET allowlist** (spec §"Read-only: three layers"): `SET NAMES` and the
  `character_set_*`/`collation_*` families gated to ASCII-transparent
  charsets (utf8/utf8mb3/utf8mb4/ascii/latin1/binary) — a non-transparent
  multibyte charset could make query bytes parse differently on the server
  than in the UTF-8-reading classifier; `time_zone` (literal values only);
  `autocommit` (boolean literals only). Everything else rejected, notably:
  `sql_mode` (ANSI_QUOTES / PIPES_AS_CONCAT change server-side SQL parsing —
  a classifier/server-disagreement smuggling vector), the guard variables
  (`transaction_read_only`, `tx_read_only`, `max_execution_time`,
  `max_statement_time`, `sql_log_bin`), every `SET GLOBAL`/`@@global`, user
  variables (`SET @v = …` is writable session state; its value can embed a
  subquery), `SET NAMES DEFAULT` (server default charset unknowable),
  `SET TRANSACTION` (isolation churn; not needed by drivers for reads).
- **`BEGIN`/`START TRANSACTION` is force-rewritten to
  `START TRANSACTION READ ONLY`** (layer-1 independence from the layer-2
  session guard). Explicit `READ WRITE` is rejected, not rewritten — the
  client stated write intent. `COMMIT AND CHAIN` is allowed: the chained
  transaction inherits the access mode of the committed one (MySQL manual),
  and layer 2 pins the session read-only regardless.
- **All SHOW forms are allowed** (spec: "SHOW …"), including sqlparser's
  `ShowVariable` catch-all (SHOW ENGINES/WARNINGS/GRANTS/…) and
  SHOW PROCESSLIST — read-only metadata by construction on MySQL/MariaDB;
  the restricted-role documentation covers information exposure.
- **EXPLAIN policy mirrors the PG engine**: `EXPLAIN ANALYZE` executes, so
  its inner statement must be a pure-read SELECT; plain `EXPLAIN` (any inner
  statement, including DML) never executes on MySQL and is allowed with
  deny-tables and the function blocklist still enforced on the inner AST.
  MariaDB's `ANALYZE SELECT` syntax does not parse (sqlparser gap) and is
  therefore rejected — use `EXPLAIN`; false-restrictive by design.
- **USE accepts exactly one database identifier**; multi-part or exotic USE
  forms (CATALOG/WAREHOUSE/ROLE…) are rejected.
```

- [ ] **Step 8: Commit**

```bash
git add -A
git commit -m "feat: MySQL M2 statement allowlist (SHOW/USE/SET/transactions/EXPLAIN, read-only BEGIN rewrite)"
```

---

### Task 5: Deny-tables + function blocklist via a whole-statement walk; drop the config fence

One visitor pass now enforces everything positional: read-only query shapes (existing), the function blocklist in every expression position, `:=` assignments, and deny-tables on every visited relation — with unqualified names qualified by the session's tracked database. `SHOW CREATE TABLE`'s object name is NOT visited by sqlparser (verified) and gets an explicit check.

**Files:**
- Modify: `src/mysql/classify.rs` (context struct; visitor extension)
- Modify: `src/mysql/proxy/session.rs` (build + pass the context)
- Modify: `src/config.rs` (remove the MySQL `--deny-table` fence + flip its test)
- Modify: `tests/classifier_mysql.rs` (deny-table + blocklist matrix)
- Modify: `DECISIONS.md`

**Interfaces:**
- Consumes: `crate::rules::DenyTable` (Task 3), `Allowed`/`Verdict` (Task 4).
- Produces:
  - `pub struct classify::ClassifyCtx<'a> { pub deny_tables: &'a [DenyTable], pub current_db: &'a str }`
  - `pub fn classify::classify(sql: &str, ctx: &ClassifyCtx) -> Verdict` (signature change)
  - `pub const classify::FUNCTION_BLOCKLIST: &[&str]`
  - Session: `deny_tables: Vec<DenyTable>` parsed once in `Session::new`.

- [ ] **Step 1: Write the failing tests**

In `tests/classifier_mysql.rs`, update the helpers to thread a context and add the matrix (every existing `allowed(..)`/`rejected(..)` call keeps compiling — only the helpers change):

```rust
use agent_shieldr::mysql::classify::{classify, Allowed, ClassifyCtx, Verdict};
use agent_shieldr::rules::DenyTable;

fn classify_with(sql: &str, deny: &[&str], current_db: &str) -> Verdict {
    let rules: Vec<DenyTable> = deny.iter().map(|d| DenyTable::parse(d)).collect();
    classify(
        sql,
        &ClassifyCtx {
            deny_tables: &rules,
            current_db,
        },
    )
}

fn allowed(sql: &str) -> Allowed {
    match classify_with(sql, &[], "app") {
        Verdict::Allow(a) => a,
        Verdict::Reject { reason, .. } => panic!("expected allow for {sql:?}, got: {reason}"),
    }
}

fn rejected(sql: &str) {
    if let Verdict::Allow(a) = classify_with(sql, &[], "app") {
        panic!("expected reject for {sql:?}, got allow ({})", a.kind);
    }
}

fn denied(sql: &str, deny: &[&str], current_db: &str) {
    match classify_with(sql, deny, current_db) {
        Verdict::Reject { kind, .. } => assert_eq!(kind, "deny_table", "{sql}"),
        Verdict::Allow(a) => panic!("expected deny for {sql:?}, got allow ({})", a.kind),
    }
}

fn passes(sql: &str, deny: &[&str], current_db: &str) {
    if let Verdict::Reject { reason, .. } = classify_with(sql, deny, current_db) {
        panic!("expected allow for {sql:?}, got: {reason}");
    }
}
```

New test sections:

```rust
#[test]
fn function_blocklist_every_position() {
    // Spec list: server-file reads, advisory locks, time burners,
    // replication waits, session-state writers, MariaDB sequences.
    rejected("SELECT LOAD_FILE('/etc/passwd')");
    rejected("SELECT GET_LOCK('x', 10)");
    rejected("SELECT RELEASE_LOCK('x')");
    rejected("SELECT RELEASE_ALL_LOCKS()");
    rejected("SELECT IS_FREE_LOCK('x')");
    rejected("SELECT IS_USED_LOCK('x')");
    rejected("SELECT SLEEP(1)");
    rejected("SELECT BENCHMARK(100000000, MD5('x'))");
    rejected("SELECT MASTER_POS_WAIT('f', 4)");
    rejected("SELECT SOURCE_POS_WAIT('f', 4)");
    rejected("SELECT SETVAL(seq, 100)");
    rejected("SELECT NEXTVAL(seq)");
    // Positions beyond the select list — the walk must be exhaustive.
    rejected("SELECT * FROM t WHERE SLEEP(1)");
    rejected("SELECT * FROM t ORDER BY SLEEP(1)");
    rejected("SELECT * FROM t GROUP BY x HAVING MAX(y) > SLEEP(1)");
    rejected("SELECT 1 LIMIT 1 OFFSET SLEEP(1)");
    rejected("SELECT (SELECT SLEEP(1))");
    rejected("WITH x AS (SELECT SLEEP(1)) SELECT * FROM x");
    rejected("SELECT * FROM (SELECT SLEEP(1)) d");
    rejected("SELECT CASE WHEN SLEEP(1) THEN 1 ELSE 2 END");
    rejected("EXPLAIN UPDATE t SET a = SLEEP(1)"); // inner AST is walked too
    // Qualified spelling doesn't bypass.
    rejected("SELECT mysql.SLEEP(1)");
    // LAST_INSERT_ID: the no-arg form reads; the with-arg form writes.
    allowed("SELECT LAST_INSERT_ID()");
    rejected("SELECT LAST_INSERT_ID(5)");
    // Benign functions stay allowed.
    allowed("SELECT COUNT(*), MAX(id), LOWER(name) FROM t GROUP BY name");
    allowed("SELECT DATABASE(), VERSION(), NOW()");
}

#[test]
fn session_state_assignment_rejected() {
    rejected("SELECT @a := 1");
    rejected("SELECT @a := id FROM t");
}

#[test]
fn deny_tables_positions() {
    let deny = &["app.payments"];
    denied("SELECT * FROM payments", deny, "app");
    denied("SELECT * FROM app.payments", deny, "other");
    denied("SELECT p.x FROM payments p", deny, "app"); // alias
    denied("SELECT * FROM users u JOIN payments p ON p.uid = u.id", deny, "app");
    denied("SELECT * FROM users WHERE id IN (SELECT uid FROM payments)", deny, "app");
    denied("WITH p AS (SELECT * FROM payments) SELECT * FROM p", deny, "app");
    denied("SELECT * FROM (SELECT * FROM payments) d", deny, "app");
    denied("DESCRIBE payments", deny, "app");
    denied("SHOW COLUMNS FROM payments", deny, "app");
    denied("SHOW CREATE TABLE payments", deny, "app"); // NOT visitor-visited: explicit check
    denied("SHOW CREATE TABLE app.payments", deny, "other");
    denied("EXPLAIN SELECT * FROM payments", deny, "app"); // plans leak schema
    // USE tracking: the same unqualified name in another database is fine.
    passes("SELECT * FROM payments", deny, "app2");
    passes("SHOW CREATE TABLE payments", deny, "app2");
    // Unqualified rule denies the name in every database.
    denied("SELECT * FROM payments", &["payments"], "app2");
    // Case-insensitive (MySQL names are case-insensitive on default setups).
    denied("SELECT * FROM PAYMENTS", deny, "app");
    // Non-denied tables are unaffected.
    passes("SELECT * FROM users", deny, "app");
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mysql`
Expected: COMPILE ERROR — `ClassifyCtx` does not exist / `classify` arity.

- [ ] **Step 3: Implement in `src/mysql/classify.rs`**

Add imports: `use crate::rules::DenyTable;` and extend the sqlparser import with `BinaryOperator, Function, FunctionArguments, TableFactor`.

```rust
pub struct ClassifyCtx<'a> {
    pub deny_tables: &'a [DenyTable],
    /// The session's tracked current database: qualifies unqualified
    /// relation references for deny-table matching.
    pub current_db: &'a str,
}

/// Functions whose presence anywhere in a statement rejects it. Matching is
/// on the last segment of the (possibly qualified) name, case-insensitively.
/// `LAST_INSERT_ID` is special-cased in the visitor: only the with-argument
/// form (which writes session state) is blocked.
pub const FUNCTION_BLOCKLIST: &[&str] = &[
    // Server filesystem read → exfiltration of files readable by mysqld.
    "load_file",
    // Advisory locks: a "read-only" session could starve writers.
    "get_lock",
    "release_lock",
    "release_all_locks",
    "is_free_lock",
    "is_used_lock",
    // Time burners (DoS; SLEEP is spec-listed, BENCHMARK is the same family).
    "sleep",
    "benchmark",
    // Replication waits: block until a coordinate is reached (unbounded).
    "master_pos_wait",
    "source_pos_wait",
    // MariaDB sequence manipulation writes sequence state.
    "setval",
    "nextval",
];

fn function_blocked(last_segment: &str) -> bool {
    let l = last_segment.to_ascii_lowercase();
    FUNCTION_BLOCKLIST.contains(&l.as_str())
}
```

`classify` and the statement walk take the context. The changed/new pieces:

```rust
pub fn classify(sql: &str, ctx: &ClassifyCtx) -> Verdict {
    // …parse + statement-count logic unchanged…
        1 => classify_statement(&statements[0], ctx),
    // …
}

fn classify_statement(stmt: &Statement, ctx: &ClassifyCtx) -> Verdict {
    // The positional walk runs over the WHOLE statement for every allowed
    // kind: functions in any expression position (including EXPLAIN's inner
    // statement and SET values), relations in any table position, `:=`
    // anywhere, and the read-only shape of every nested Query.
    if let ControlFlow::Break((kind, reason)) = stmt.visit(&mut StatementGuard { ctx }) {
        return reject(&kind, reason);
    }
    match stmt {
        // …Task 4 arms, with two adjustments…
        Statement::Query(_) => allow("select"), // shape checks now live in StatementGuard
        Statement::ShowCreate { obj_name, .. } => {
            // Verified: sqlparser does NOT route obj_name through
            // pre_visit_relation — deny-check it explicitly.
            if let Some(reason) = deny_violation(obj_name, ctx) {
                return reject("deny_table", reason);
            }
            allow("show")
        }
        // …every other arm unchanged from Task 4 (classify_query is deleted;
        // the Explain arm keeps only its analyze/inner-kind logic and drops
        // the classify_query(q) call)…
    }
}

/// The single exhaustive walk. Break carries (reject-kind, reason).
struct StatementGuard<'a> {
    ctx: &'a ClassifyCtx<'a>,
}

impl Visitor for StatementGuard<'_> {
    type Break = (String, String);

    fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<Self::Break> {
        if !q.locks.is_empty() {
            return ControlFlow::Break((
                "select_side_channel".into(),
                "SELECT with a locking clause (FOR UPDATE/SHARE) is not permitted".into(),
            ));
        }
        if let Some(reason) = body_read_violation(&q.body) {
            return ControlFlow::Break(("select_side_channel".into(), reason.into()));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        if let Some(reason) = deny_violation(relation, self.ctx) {
            return ControlFlow::Break(("deny_table".into(), reason));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<Self::Break> {
        // A table-valued function in FROM (name(args)) is a function call.
        if let TableFactor::Table {
            name, args: Some(_), ..
        } = tf
        {
            if let Some(parts) = ident_parts(name) {
                if let Some(last) = parts.last() {
                    if function_blocked(last) {
                        return ControlFlow::Break((
                            "function_blocked".into(),
                            format!("function {last:?} is not permitted"),
                        ));
                    }
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Function(f) => {
                if let Some(reason) = function_violation(f) {
                    return ControlFlow::Break(("function_blocked".into(), reason));
                }
            }
            Expr::BinaryOp {
                op: BinaryOperator::Assignment,
                ..
            } => {
                return ControlFlow::Break((
                    "session_state_write".into(),
                    "@var := … assignment writes session state and is not permitted".into(),
                ));
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

fn function_violation(f: &Function) -> Option<String> {
    let parts = ident_parts(&f.name)?;
    let last = parts.last()?;
    if function_blocked(last) {
        return Some(format!("function {last:?} is not permitted"));
    }
    // LAST_INSERT_ID(expr) writes the session's insert-id state; the
    // no-argument form only reads it.
    if last.eq_ignore_ascii_case("last_insert_id") {
        if let FunctionArguments::List(l) = &f.args {
            if !l.args.is_empty() {
                return Some(
                    "LAST_INSERT_ID with an argument sets session state and is not permitted"
                        .into(),
                );
            }
        }
    }
    None
}

/// Deny-tables check for one referenced relation. Unqualified references are
/// qualified with the session's tracked current database; references with
/// more than two parts don't exist in MySQL — fail closed.
fn deny_violation(relation: &ObjectName, ctx: &ClassifyCtx) -> Option<String> {
    if ctx.deny_tables.is_empty() {
        return None;
    }
    let parts = match ident_parts(relation) {
        Some(p) => p,
        None => return Some("unsupported relation name form".into()),
    };
    let (schema, name) = match parts.len() {
        1 => (ctx.current_db.to_string(), parts[0].clone()),
        2 => (parts[0].clone(), parts[1].clone()),
        _ => return Some(format!("relation {:?} has too many qualifiers", parts.join("."))),
    };
    for rule in ctx.deny_tables {
        if rule.matches(&schema, &name) {
            return Some(format!("table {schema}.{name} is deny-listed"));
        }
    }
    None
}
```

Delete `ReadOnlyGuard` and `classify_query` (their logic now lives in `StatementGuard::pre_visit_query`; `body_read_violation` stays as-is). Note: a CTE named like a denied table false-positives (the CTE reference is visited as a relation) — false-restrictive, same behavior as the PG engine's RangeVar collection; goes in DECISIONS.md.

- [ ] **Step 4: Thread the context through the session**

In `src/mysql/proxy/session.rs`: add `use crate::rules::DenyTable;` and `use crate::mysql::classify::ClassifyCtx;`; add the field + init in `Session::new`:

```rust
    deny_tables: Vec<DenyTable>,
```
```rust
            deny_tables: shared
                .settings
                .deny_tables
                .iter()
                .map(|d| DenyTable::parse(d))
                .collect(),
```

and the classify call becomes:

```rust
        let verdict = if self.shared.settings.layer1_enforce {
            classify(
                &sql,
                &ClassifyCtx {
                    deny_tables: &self.deny_tables,
                    current_db: &self.current_db,
                },
            )
        } else { /* unchanged */ };
```

Add a session test proving tracking feeds enforcement end-to-end (uses the Task 4 harness; `test_settings` gets `deny_tables: vec!["app2.secret".into()]`— add a `harness_with_settings(mutate)` variant mirroring `harness_with_audit` if simpler):

```rust
    #[tokio::test]
    async fn use_switch_changes_deny_table_qualification() {
        let (session, mut client, mut up) = harness_with_deny(&["app2.secret"]);
        let handle = tokio::spawn(session.run());

        // Session db is "d": unqualified `secret` = d.secret → not denied.
        client.write_all(&packet(0, b"\x03SELECT * FROM secret")).await.unwrap();
        let _ = read_packet(&mut up).await;
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // Switch to app2 (server confirms) …
        client.write_all(&packet(0, b"\x03USE app2")).await.unwrap();
        let _ = read_packet(&mut up).await;
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // … now the same text is app2.secret → denied, never reaches upstream.
        client.write_all(&packet(0, b"\x03SELECT * FROM secret")).await.unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);
        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "denied statement leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
```

with the helper (next to `harness`; if this makes a third near-copy of the
harness body, factor all of them through one
`fn harness_with(settings: Settings, audit: AuditHandle) -> (Session, DuplexStream, DuplexStream)`
— behavior identical):

```rust
    fn harness_with_deny(deny: &[&str]) -> (Session, DuplexStream, DuplexStream) {
        let (client_mine, client_theirs) = tokio::io::duplex(1 << 20);
        let (up_mine, up_theirs) = tokio::io::duplex(1 << 20);
        let (cr, cw) = tokio::io::split(Box::new(client_mine) as BoxedStream);
        let (ur, uw) = tokio::io::split(Box::new(up_mine) as BoxedStream);
        let upstream = Upstream {
            reader: PacketReader::new(ur),
            writer: PacketWriter::new(uw),
            info: info(),
            thread_id: 1,
            effective_caps: CapabilityFlags::CLIENT_PROTOCOL_41,
        };
        let mut settings = test_settings();
        settings.deny_tables = deny.iter().map(|d| d.to_string()).collect();
        let shared = std::sync::Arc::new(crate::mysql::proxy::Shared {
            settings,
            audit: AuditHandle::disabled(),
            server: info(),
        });
        let session = Session::new(
            PacketReader::new(cr),
            PacketWriter::new(cw),
            upstream,
            shared,
            "test",
        );
        (session, client_theirs, up_theirs)
    }
```

- [ ] **Step 5: Remove the config fence**

In `src/config.rs` `resolve()`, delete:

```rust
        if !deny_tables.is_empty() {
            bail!("--deny-table for MySQL/MariaDB is not implemented yet (spec milestone M2)");
        }
```

(keep the masks and copy-to fences and the row-cap warning). Flip the fence test:

```rust
    #[test]
    fn mysql_upstream_accepts_deny_tables() {
        let (_dir, args) = mysql_fence_args(|a| a.deny_table = vec!["payments".into()]);
        let settings = resolve(&args).expect("deny-tables are delivered in M2");
        assert_eq!(settings.deny_tables, vec!["payments"]);
    }
```

- [ ] **Step 6: Run tests**

Run: `cargo test --test classifier_mysql && cargo test --lib && just lint && just test-unit`
Expected: PASS.

- [ ] **Step 7: Record decisions**

Append to the DECISIONS.md "MySQL engine (M2)" section:

```markdown
- **Function blocklist** (spec list + one same-family addition): `LOAD_FILE`,
  the advisory-lock family (`GET_LOCK`/`RELEASE_LOCK`/`RELEASE_ALL_LOCKS`/
  `IS_FREE_LOCK`/`IS_USED_LOCK`), `SLEEP` **and `BENCHMARK`** (same
  time-burner family, deny-by-default addition), `MASTER_POS_WAIT`/
  `SOURCE_POS_WAIT`, `SETVAL`/`NEXTVAL` (MariaDB sequences),
  `LAST_INSERT_ID(expr)` (with-argument form only — it writes session state;
  the no-arg form is a read). Enforced by the visitor in every expression
  position (WHERE/ORDER BY/HAVING/LIMIT/OFFSET/subqueries/CTEs/EXPLAIN inner
  statements) and on table-valued functions in FROM. `@var := …` is rejected
  anywhere (session-state write). Unknown UDFs cannot be blocklisted — writes
  through them are stopped by layer 2, reads by the documented restricted
  role (spec layer 3).
- **Deny-tables qualify unqualified references with the session's tracked
  current database** (initial = configured database, updated by USE and
  COM_INIT_DB on server-confirmed success). A qualified rule (`app.payments`)
  therefore does not fire in other databases; an unqualified rule
  (`payments`) fires everywhere. A CTE named like a denied table
  false-positives (rejected) — false-restrictive, same as the PG engine's
  RangeVar behavior. `SHOW CREATE TABLE`'s object name is deny-checked
  explicitly (sqlparser does not visit it as a relation — verified).
```

- [ ] **Step 8: Commit**

```bash
git add -A
git commit -m "feat: MySQL deny-tables with USE tracking + function blocklist (exhaustive walk)"
```

---

### Task 6: `COM_INIT_DB` tracking + `COM_RESET_CONNECTION` guard re-apply

The two protocol commands the spec's policy table adds in M2. `COM_INIT_DB` relays and updates tracking on OK. `COM_RESET_CONNECTION` wipes upstream session variables — layer 2 must be restored (via Task 2's audited helper) before the next command, and the tracked database is re-synced from the server (`SELECT DATABASE()`) rather than guessed.

**Files:**
- Modify: `src/mysql/proxy/session.rs`
- Modify: `DECISIONS.md`

**Interfaces:**
- Consumes: `setup_guards` (Task 2), `Upstream::query_rows`, `current_db` (Task 4).
- Produces: session handles opcodes `0x02` (COM_INIT_DB) and `0x1F` (COM_RESET_CONNECTION); audit kinds `init_db` and `reset_connection`.

- [ ] **Step 1: Write the failing tests**

Append to the session tests:

```rust
    /// Scripted OK packet (seq 1) from the upstream side.
    async fn upstream_ok(up: &mut DuplexStream) {
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
    }

    /// Scripted single-row text resultset from the upstream side.
    async fn upstream_resultset(up: &mut DuplexStream, row: &[&str]) {
        let mut seq = 1u8;
        up.write_all(&packet(seq, &[row.len() as u8])).await.unwrap();
        seq += 1;
        for _ in row {
            up.write_all(&packet(seq, &[0x03, b'd', b'e', b'f'])).await.unwrap();
            seq += 1;
        }
        up.write_all(&packet(seq, &[0xFE, 0, 0, 0x02, 0])).await.unwrap();
        seq += 1;
        let mut r = Vec::new();
        for cell in row {
            r.push(cell.len() as u8);
            r.extend_from_slice(cell.as_bytes());
        }
        up.write_all(&packet(seq, &r)).await.unwrap();
        seq += 1;
        up.write_all(&packet(seq, &[0xFE, 0, 0, 0x02, 0])).await.unwrap();
    }

    #[tokio::test]
    async fn init_db_relays_and_switches_deny_qualification() {
        let (session, mut client, mut up) = harness_with_deny(&["app2.secret"]);
        let handle = tokio::spawn(session.run());

        // COM_INIT_DB app2 → relayed verbatim, OK → tracking updated.
        client.write_all(&packet(0, b"\x02app2")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x02app2");
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // Unqualified `secret` is now app2.secret → denied at layer 1.
        client
            .write_all(&packet(0, b"\x03SELECT * FROM secret"))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn reset_connection_reapplies_guards_and_resyncs_db() {
        let (session, mut client, mut up) = harness_with_deny(&["app2.secret"]);
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x1F")).await.unwrap();

        // Upstream: OK to the reset itself…
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd, vec![0x1Fu8]);
        upstream_ok(&mut up).await;
        // …then the session re-applies layer 2: guard SET → OK…
        let guard = read_packet(&mut up).await;
        assert_eq!(guard[0], 0x03);
        assert!(String::from_utf8_lossy(&guard[1..]).contains("transaction_read_only"));
        upstream_ok(&mut up).await;
        // …read-back → resultset proving the guards stuck…
        let readback = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&readback[1..]).contains("@@session"));
        upstream_resultset(&mut up, &["1", "15000"]).await;
        // …and re-syncs the tracked database from the server.
        let dbq = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&dbq[1..]).contains("DATABASE()"));
        upstream_resultset(&mut up, &["app2"]).await;

        // Only now does the client get its OK.
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // The re-synced db drives deny-tables: `secret` = app2.secret → denied.
        client
            .write_all(&packet(0, b"\x03SELECT * FROM secret"))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn reset_connection_guard_failure_tears_down() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x1F")).await.unwrap();
        let _ = read_packet(&mut up).await; // relayed reset
        upstream_ok(&mut up).await;
        let _ = read_packet(&mut up).await; // guard SET arrives…
        // …but fails: session must tear down, not serve unguarded.
        let err = crate::mysql::packets::build_err(1105, "HY000", "nope");
        up.write_all(&packet(1, &err)).await.unwrap();

        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }
```

Note the client OK ordering in the second test: the session forwards the server's reset-OK only **after** guards are restored, so a client can never race a command into an unguarded window.

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::session`
Expected: FAIL — `0x02`/`0x1F` currently hit `reject_command` (client receives ERR, not OK).

- [ ] **Step 3: Implement**

In `run()`'s match, add before the catch-all:

```rust
                0x02 => self.handle_init_db(reply_seq, &cmd).await?, // COM_INIT_DB
                0x1F => self.handle_reset_connection(&cmd).await?,   // COM_RESET_CONNECTION
```

and the handlers:

```rust
    /// COM_INIT_DB: relay, and follow the session's database on success —
    /// the tracked database qualifies unqualified names for deny-tables.
    async fn handle_init_db(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        let Ok(db) = std::str::from_utf8(&cmd[1..]) else {
            let err = build_err(1064, "42000", "agent-shieldr: database name must be valid UTF-8");
            self.client_w.write_payload(reply_seq, &err).await?;
            let mut ev = self.event("rejected");
            ev.reason = Some("non-UTF-8 COM_INIT_DB".into());
            self.shared.audit.emit(ev);
            return Ok(());
        };
        let db = db.trim().to_string();
        self.upstream.writer.write_payload(0, cmd).await?;
        let p = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on COM_INIT_DB")?;
        let ok = p.payload.first() == Some(&0x00);
        self.client_w.forward(&p).await?;
        if ok {
            self.current_db = db.clone();
        }
        let mut ev = self.event("statement");
        ev.kind = Some("init_db".into());
        ev.sql = Some(format!("USE {db}"));
        ev.decision = Some("allow".into());
        self.shared.audit.emit(ev);
        Ok(())
    }

    /// COM_RESET_CONNECTION wipes upstream session variables — including
    /// layer 2. Restore and re-verify the guards BEFORE answering the client
    /// (so no command can race into an unguarded window), and re-sync the
    /// tracked database from the server instead of assuming reset semantics.
    async fn handle_reset_connection(&mut self, cmd: &[u8]) -> Result<()> {
        self.upstream.writer.write_payload(0, cmd).await?;
        let p = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on COM_RESET_CONNECTION")?;
        let ok = p.payload.first() == Some(&0x00);
        if ok {
            super::setup_guards(&mut self.upstream, &self.shared, &self.session_id, None)
                .await?;
            let rows = self.upstream.query_rows("SELECT DATABASE()").await?;
            self.current_db = rows
                .first()
                .and_then(|r| r.first())
                .cloned()
                .flatten()
                .unwrap_or_default();
        }
        self.client_w.forward(&p).await?;
        let mut ev = self.event("statement");
        ev.kind = Some("reset_connection".into());
        ev.decision = Some("allow".into());
        self.shared.audit.emit(ev);
        Ok(())
    }
```

Remove `0x02`/`0x1F` handling assumptions from `command_name` only if clippy complains (dead arms are fine to keep for reject messages of *other* commands).

- [ ] **Step 4: Run tests**

Run: `cargo test --lib mysql && just lint && just test-unit`
Expected: PASS.

- [ ] **Step 5: Record decisions**

Append to the DECISIONS.md M2 section:

```markdown
- **COM_RESET_CONNECTION answers the client only after layer 2 is restored
  and read-back-verified** (a guard failure tears the session down — the
  `DISCARD ALL` posture ported). The tracked current database is re-synced
  from the server (`SELECT DATABASE()`) instead of trusting reset semantics
  across MySQL/MariaDB versions: a wrong assumption in either direction
  could mis-qualify unqualified names for deny-table matching (fail-open).
  `COM_INIT_DB` is relayed and updates tracking only on server-confirmed OK.
```

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: COM_INIT_DB tracking and COM_RESET_CONNECTION guard re-apply"
```

---

### Task 7: Session-persistence preflight probe (MySQL)

Port the PG pooler probe: a multiplexing middlebox (ProxySQL and friends) silently un-persists session `SET`s, which is fatal for layer 2. On a pinned backend, session variables and `CONNECTION_ID()` are stable by definition — so any observed change proves multiplexing (no false positives). Runs at startup inside `snapshot()`; per-session `verify_guards` remains the last line.

**Files:**
- Modify: `src/mysql/proxy/preflight.rs`
- Modify: `src/mysql/proxy/mod.rs` (`Proxy::bind` passes `probe_iterations`)
- Modify: `src/main.rs` (`check()` mysql arm)
- Modify: `DECISIONS.md`

**Interfaces:**
- Consumes: `upstream::{connect, Upstream}`, `Settings.probe_iterations` (already exists), `proxy_caps()`.
- Produces:
  - `pub const preflight::DEFAULT_PROBE_ITERATIONS: usize = 10;`
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub struct preflight::ProbeSample { pub read_only: String, pub timeout: String, pub connection_id: String }`
  - `pub fn preflight::verdict(samples: &[ProbeSample]) -> Option<String>` (pure; unit-tested)
  - `pub async fn preflight::snapshot(cfg: &UpstreamConfig, timeout: Duration, probe_iterations: usize) -> Result<ServerInfo>` (signature change)

- [ ] **Step 1: Write the failing unit tests**

Append to `src/mysql/proxy/preflight.rs`:

```rust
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
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::preflight`
Expected: COMPILE ERROR — `ProbeSample`/`verdict` missing.

- [ ] **Step 3: Implement**

Rewrite `src/mysql/proxy/preflight.rs`:

```rust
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
```

(If `AgentShieldrError::TransactionPooling` carries a different name for the PG refusal variant, reuse whatever `src/errors.rs` defines — check it; do not add a new variant unless none fits.)

Update callers:
- `src/mysql/proxy/mod.rs` `Proxy::bind`: `preflight::snapshot(&settings.upstream, settings.timeout, settings.probe_iterations)`.
- `src/main.rs` `check()` mysql arm: `snapshot(&cfg, std::time::Duration::from_secs(15), agent_shieldr::mysql::proxy::preflight::DEFAULT_PROBE_ITERATIONS)` and add a line to its output after the guards line:

```rust
            println!("✓ session persistence probe passed (no multiplexing pooler detected)");
```

- [ ] **Step 4: Run tests**

Run: `cargo test --lib mysql && just lint && just test-unit`
Expected: PASS.

- [ ] **Step 5: Integration sanity (Docker)**

Run: `cargo test --test integration_mysql -- --test-threads=1`
Expected: all existing scenarios PASS — every `start_env` now runs the probe (with `probe_iterations: 1` from the test settings) against real containers, proving the live path.

- [ ] **Step 6: Record the decision**

Append to the DECISIONS.md M2 section:

```markdown
- **The MySQL preflight probe detects connection multiplexing** the way the
  PG probe detects transaction pooling: apply the guards on the preflight
  connection, then read `@@session` guard values and `CONNECTION_ID()` back
  across N statements while a churn connection competes for backends. On a
  pinned connection these are constant by definition → no false positives;
  false negatives possible (idle pool), which is why the per-session guard
  read-back stays. Churn-connection failure degrades the probe rather than
  refusing (max_connections pressure is legitimate); probe-connection errors
  fail closed.
```

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "feat: MySQL session-persistence preflight probe (multiplexing pooler refusal)"
```

---

### Task 8: M2 integration matrix (both servers)

End-to-end proof of the gate invariants against real `mysql:8.0` and `mariadb:10.6`: metadata/SET flow, deny-tables driven by USE tracking, the read-only BEGIN rewrite (audit-visible), and guard durability across `COM_RESET_CONNECTION` with layer 1 disabled (layer-2 independence).

**Files:**
- Modify: `tests/integration_mysql.rs`

**Interfaces:**
- Consumes: existing `start_env`/`direct`/`through_proxy`/`read_audit` helpers; `mysql_async::Conn::reset()` (sends `COM_RESET_CONNECTION` on MySQL ≥ 5.7.3 / MariaDB ≥ 10.2 — both containers qualify).
- Produces: 4 scenarios × 2 servers = 8 new `#[tokio::test]`s.

- [ ] **Step 1: Add the scenarios**

```rust
async fn scenario_metadata_and_set_flow(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT)")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    // Metadata reads work through the proxy.
    let tables: Vec<String> = agent.query("SHOW TABLES").await.unwrap();
    assert!(tables.iter().any(|t| t == "users"), "{tables:?}");
    agent.query_drop("USE app").await.unwrap();
    // The driver-critical SETs pass…
    agent.query_drop("SET NAMES utf8mb4").await.unwrap();
    agent.query_drop("SET autocommit = 1").await.unwrap();
    agent.query_drop("SET time_zone = '+00:00'").await.unwrap();
    // …and the smuggling vectors are refused with a agent-shieldr ERR.
    for sql in [
        "SET sql_mode = 'ANSI_QUOTES'",
        "SET GLOBAL max_connections = 100",
        "SET NAMES gbk",
        "SET SESSION transaction_read_only = OFF",
    ] {
        let err = agent.query_drop(sql).await.unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{sql}: {err}");
    }
    agent.disconnect().await.unwrap();
}

async fn scenario_deny_tables_follow_use(server: Server) {
    let env = start_env(server, |s| s.deny_tables = vec!["app.payments".into()]).await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE payments (id INT, amount INT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO payments VALUES (1, 100)")
        .await
        .unwrap();
    admin.query_drop("CREATE DATABASE app2").await.unwrap();
    admin
        .query_drop("CREATE TABLE app2.payments (id INT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO app2.payments VALUES (7)")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    // In app (the connect database), payments is denied — every position.
    for sql in [
        "SELECT * FROM payments",
        "SELECT * FROM app.payments",
        "SELECT p.amount FROM payments p",
        "SELECT * FROM (SELECT * FROM payments) d",
        "WITH p AS (SELECT * FROM payments) SELECT * FROM p",
        "DESCRIBE payments",
        "SHOW CREATE TABLE payments",
        "EXPLAIN SELECT * FROM payments",
    ] {
        let err = agent.query_drop(sql).await.unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{sql}: {err}");
    }
    // Switch database: the same unqualified name now refers to app2.payments,
    // which no rule covers.
    agent.query_drop("USE app2").await.unwrap();
    let rows: Vec<i64> = agent.query("SELECT id FROM payments").await.unwrap();
    assert_eq!(rows, vec![7]);
    // The qualified denied table stays denied from anywhere.
    let err = agent
        .query_drop("SELECT * FROM app.payments")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("agent-shieldr"));
    agent.disconnect().await.unwrap();
}

async fn scenario_begin_rewritten_read_only(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut admin = direct(&env).await;
    admin.query_drop("CREATE TABLE t (id INT)").await.unwrap();

    let mut agent = through_proxy(&env).await;
    agent.query_drop("BEGIN").await.unwrap();
    let _: Vec<i64> = agent.query("SELECT id FROM t").await.unwrap();
    agent.query_drop("COMMIT").await.unwrap();
    agent.disconnect().await.unwrap();

    // The rewrite is layer-1 machinery: prove via the audit trail that what
    // reached upstream was the forced read-only form.
    let events = read_audit(&env).await;
    let begin = events
        .iter()
        .find(|e| e.kind.as_deref() == Some("begin"))
        .expect("a begin audit event");
    assert_eq!(
        begin.sql_forwarded.as_deref(),
        Some("START TRANSACTION READ ONLY")
    );
}

async fn scenario_reset_connection_guard_durability(server: Server) {
    // Layer 1 off: only the session guard stands between an INSERT and the
    // database — exactly the layer COM_RESET_CONNECTION wipes.
    let env = start_env(server, |s| s.layer1_enforce = false).await;
    let mut admin = direct(&env).await;
    admin.query_drop("CREATE TABLE t (id INT)").await.unwrap();

    let mut agent = through_proxy(&env).await;
    let before = agent.query_drop("INSERT INTO t VALUES (1)").await.unwrap_err();
    assert!(
        before.to_string().to_lowercase().contains("read"),
        "layer 2 must block before reset: {before}"
    );

    agent.reset().await.expect("COM_RESET_CONNECTION through the proxy");

    // Guards were re-applied before the reset OK: still read-only.
    let after = agent.query_drop("INSERT INTO t VALUES (2)").await.unwrap_err();
    assert!(
        after.to_string().to_lowercase().contains("read"),
        "layer 2 must survive reset: {after}"
    );
    // And the session still serves reads.
    let rows: Vec<i64> = agent.query("SELECT id FROM t").await.unwrap();
    assert!(rows.is_empty());
    agent.disconnect().await.unwrap();

    let events = read_audit(&env).await;
    assert!(
        events
            .iter()
            .any(|e| e.kind.as_deref() == Some("reset_connection")),
        "reset must be audited"
    );
}
```

and the 8 wrappers, following the existing pattern:

```rust
#[tokio::test]
async fn mysql_metadata_and_set_flow() {
    scenario_metadata_and_set_flow(Server::MySql).await;
}
#[tokio::test]
async fn mariadb_metadata_and_set_flow() {
    scenario_metadata_and_set_flow(Server::MariaDb).await;
}
#[tokio::test]
async fn mysql_deny_tables_follow_use() {
    scenario_deny_tables_follow_use(Server::MySql).await;
}
#[tokio::test]
async fn mariadb_deny_tables_follow_use() {
    scenario_deny_tables_follow_use(Server::MariaDb).await;
}
#[tokio::test]
async fn mysql_begin_rewritten_read_only() {
    scenario_begin_rewritten_read_only(Server::MySql).await;
}
#[tokio::test]
async fn mariadb_begin_rewritten_read_only() {
    scenario_begin_rewritten_read_only(Server::MariaDb).await;
}
#[tokio::test]
async fn mysql_reset_connection_guard_durability() {
    scenario_reset_connection_guard_durability(Server::MySql).await;
}
#[tokio::test]
async fn mariadb_reset_connection_guard_durability() {
    scenario_reset_connection_guard_durability(Server::MariaDb).await;
}
```

Implementation notes for the executor:
- `mysql_async`'s error for a proxied agent-shieldr ERR surfaces as `mysql_async::Error::Server(..)` whose Display includes the message — the `.contains("agent-shieldr")` assertions rely on that (same technique as the existing `scenario_write_rejected_by_classifier`).
- If `agent.reset()` fails on a server that chose the `COM_CHANGE_USER` fallback (it should not on these versions), do NOT weaken the test — investigate; the proxy intentionally rejects `COM_CHANGE_USER`.
- The `read` substring assertions cover both `ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION` ("running in a read-only transaction") and MariaDB's equivalent.

- [ ] **Step 2: Run the MySQL integration suite (Docker)**

Run: `cargo test --test integration_mysql -- --test-threads=1`
Expected: all scenarios (M1's and these 8) PASS on both containers.

- [ ] **Step 3: Lint + unit gate**

Run: `just lint && just test-unit`
Expected: green.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "test: M2 integration matrix (SET flow, deny-tables via USE, BEGIN rewrite, reset guard durability)"
```

---

### Task 9: Docs sweep + full-suite M2 gate

**Files:**
- Modify: `DECISIONS.md` (amend the superseded M1 line)
- Modify: `CLAUDE.md` (Layout description)
- Modify: `README.md` (only if it states the MySQL engine is SELECT-only — check; otherwise untouched)

**Interfaces:** none (docs + verification only).

- [ ] **Step 1: Amend the superseded M1 decision**

In DECISIONS.md, the "MySQL engine (M1)" entry "**M1 classifier is SELECT-only.**" — append to that bullet:

```markdown
  *(Superseded in M2: the full allowlist — SHOW, USE, SET allowlist,
  transaction control, EXPLAIN — landed with deny-tables and the function
  blocklist; see "MySQL engine (M2)".)*
```

- [ ] **Step 2: Update CLAUDE.md's layout line**

In the Layout section, change

```
`classify.rs` (sqlparser SELECT-only allowlist)
```

to

```
`classify.rs` (sqlparser allowlist: SELECT/SHOW/EXPLAIN/USE/SET/transactions,
function blocklist, deny-tables)
```

- [ ] **Step 3: Check README for stale M1 wording**

Run: `grep -n -i "select-only\|SELECT only" README.md ARCHITECTURE.md`
If any hit describes the MySQL engine's *current* state (rather than the M1 milestone historically), update it to name the M2 allowlist; if no hits, nothing to do.

- [ ] **Step 4: Full gate**

Run: `just lint && just test`
Expected: everything green — unit, both classifiers, PG integration, pooler, supabase engine, MySQL integration. This is the spec's M2 gate ("classifier_mysql suite green; invariant tests for guard durability green") plus the standing keep-everything-green rule.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "docs: record M2 classifier parity + guard durability; update layout notes"
```

---

## Self-review checklist (for the plan author — done)

- Spec M2 coverage: full allowlist/blocklist ✔ (Tasks 4–5), transaction rewrite ✔ (4), SET allowlist ✔ (4), deny-tables with USE tracking ✔ (5), protocol-command policy table ✔ (6; COM_STMT_* remain rejected until M3, COM_CHANGE_USER/COM_SET_OPTION/COM_FIELD_LIST stay rejected via the default arm), COM_RESET_CONNECTION re-apply ✔ (6), guard read-back ✔ (M1 + Task 2 parity), preflight probe ✔ (7). Deferred M1 items: guard-apply audit parity ✔ (2), split-command ERR seq ✔ (1).
- Type consistency: `Allowed { kind, forward_sql, use_db }` (4) consumed by 5/6/8; `Relayed { rows, server_err }` (4) used in 4/6; `ClassifyCtx` introduced in 5 and threaded once; `setup_guards` (2) reused in 6; `snapshot(cfg, timeout, probe_iterations)` (7) matches both callers.
- Out of scope, fenced: masking (M4 fence stays), row caps (M5 warning stays), KILL translation (M5, still rejected), prepared statements (M3, still rejected/torn down).
