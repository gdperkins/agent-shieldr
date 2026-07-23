# MySQL/MariaDB M3 — Prepared Statements Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The MySQL engine enforces the server-side prepared-statement lifecycle — `COM_STMT_PREPARE` is classified like `COM_QUERY`, a per-session stmt-id table keys every later `COM_STMT_*` command to a statement the proxy allowed, and binary resultsets relay through the existing streaming state machine — so binary-protocol clients (mysql_async, JDBC, Connector/*) work with no prepared-statement bypass.

**Architecture:** All work is inside the existing M1/M2 skeleton. `src/mysql/packets.rs` gains one pure parser for the `COM_STMT_PREPARE` OK head. `src/mysql/proxy/session.rs` gains a `stmts: HashMap<u32, PreparedStmt>` table and handlers for `COM_STMT_PREPARE/_EXECUTE/_CLOSE/_RESET/_SEND_LONG_DATA`; `COM_STMT_FETCH` stays rejected (cursors are never permitted). The existing `relay_response` state machine is provably sound for binary resultsets unchanged (see wire facts below) — no new relay code for EXECUTE responses. `COM_RESET_CONNECTION` clears the stmt table (the server deallocates prepared statements on reset).

**Tech Stack:** Rust, tokio, sqlparser 0.62 (already pinned). No new dependencies. `mysql_async` (already a dev-dependency) drives the binary protocol in the M3 gate test.

**Spec:** `docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md` — M3 milestone: "`COM_STMT_*` lifecycle, stmt-id table, binary resultset relay. Gate: `mysql_async` (binary protocol) passes the read path; prepared `INSERT` rejected." Command table: `COM_STMT_PREPARE` → "classify; on allow, relay; stmt-id table records verdict + mask/cap metadata"; `COM_STMT_EXECUTE`/`_CLOSE`/`_RESET`/`_SEND_LONG_DATA` → "relay, keyed to prepared stmt-id state." (Mask metadata slots are consumed by M4; M3 records what the prepare response provides: kind, SQL, param/column counts.)

**Verified wire-protocol facts** (MySQL client/server protocol, command phase — https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_command_phase_ps.html; trust these over intuition, verify against the docs if the servers disagree):

- `COM_STMT_PREPARE` (0x16): payload = opcode byte + SQL text (no other fields).
- PREPARE response: ERR packet, **or** a 12-byte OK head
  `[0x00][stmt_id: u32 LE][num_columns: u16 LE][num_params: u16 LE][filler: u8][warning_count: u16 LE]`,
  then — because `CLIENT_DEPRECATE_EOF` is **never** negotiated by agent-shieldr — `num_params` × ColumnDefinition41 packets + EOF (only if `num_params > 0`), then `num_columns` × ColumnDefinition41 packets + EOF (only if `num_columns > 0`).
- `COM_STMT_EXECUTE` (0x17): `[opcode][stmt_id: u32 LE][flags: u8][iteration_count: u32 LE]` then parameter data. Minimum length 10 bytes. `flags`: 0x00 = CURSOR_TYPE_NO_CURSOR, 0x01 = READ_ONLY cursor, 0x02 = FOR_UPDATE, 0x04 = SCROLLABLE, 0x08 = PARAMETER_COUNT_AVAILABLE (sent only under `CLIENT_QUERY_ATTRIBUTES`, which agent-shieldr never negotiates — `proxy_caps()` pins the set).
- EXECUTE response framing is **identical to the COM_QUERY response** (OK / ERR / `[column_count][coldefs][EOF][rows...][EOF]`) except rows are binary-encoded. A binary row packet **always starts with a 0x00 header byte** (then the NULL bitmap at offset 2), so in the Rows state the first byte is never 0xFE (EOF) or 0xFF (ERR) — `relay_response`'s classification and row counting are sound for binary resultsets with zero changes.
- `COM_STMT_CLOSE` (0x19) `[opcode][stmt_id: u32 LE]` and `COM_STMT_SEND_LONG_DATA` (0x18) `[opcode][stmt_id: u32][param_id: u16][data]`: **no server response**. A policy ERR is impossible without desyncing the client.
- `COM_STMT_RESET` (0x1A) `[opcode][stmt_id: u32 LE]`: exactly one OK/ERR response.
- `COM_STMT_FETCH` (0x1C): cursor-only; meaningless when cursor flags are refused.
- `COM_RESET_CONNECTION` deallocates **all** prepared statements server-side.
- `ER_UNKNOWN_STMT_HANDLER` = 1243, SQLSTATE `HY000` — the authentic server error for an unknown stmt id.
- mysql_async 0.37: `exec*` methods drive `COM_STMT_PREPARE`/`COM_STMT_EXECUTE` (binary protocol) with an LRU statement cache that issues `COM_STMT_CLOSE` on eviction/drop; `query*` methods are text protocol (`COM_QUERY`).
- sqlparser 0.62 (`MySqlDialect`) parses `?` placeholders as `Expr::Value(Value::Placeholder)` in any expression position — prepared SELECTs classify through the existing visitor unchanged.

## Global Constraints

- `pg_query` for **PostgreSQL** classification; `sqlparser-rs` is permitted **only** in `src/mysql/` (scoped exception, DECISIONS.md "MySQL engine (M1)").
- `postgres-protocol` never touches the MySQL path; `mysql_async` is a dev-dependency test client only — never on the data path.
- Data path streams raw frames/packets; no buffering of full result sets. PREPARE metadata and EXECUTE resultsets relay packet-by-packet.
- No network calls other than to the upstream database. No telemetry.
- Deny-by-default: ambiguous choices resolve to the more restrictive option and are recorded in DECISIONS.md. Unknown stmt ids on no-response commands tear the session down; on response-expecting commands they get a synthetic ERR.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` at every commit.
- Keep the full existing suite green at every commit: unit tasks gate on `just lint && just test-unit`; tasks touching the session/relay/integration surface also run `cargo test --test integration_mysql -- --test-threads=1` (Docker with `mysql:8.0` + `mariadb:10.6` pre-pulled); the final task runs `just lint && just test`.
- Conventional commits (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- M3 scope fence: masking (M4) and row caps + KILL cancel translation (M5) stay out — `PreparedStmt` records the counts M4/M5 will consume, nothing more. Cursor support stays out permanently unless a future spec adds it: EXECUTE cursor flags must be 0x00 and `COM_STMT_FETCH` stays rejected.

---

### Task 1: `COM_STMT_PREPARE` OK-head parser (`packets.rs`)

A pure function: given the first response packet's payload, extract the server-assigned statement id and the two metadata counts that drive the relay of the definition blocks. Fail closed: anything that is not a well-formed 12-byte-minimum OK head parses to `None`.

**Files:**
- Modify: `src/mysql/packets.rs` (new struct + function + tests)

**Interfaces:**
- Consumes: nothing new.
- Produces: `pub struct StmtPrepareOk { pub stmt_id: u32, pub num_columns: u16, pub num_params: u16 }` and `pub fn parse_stmt_prepare_ok(payload: &[u8]) -> Option<StmtPrepareOk>`. Task 2's session code calls this on the head packet of every PREPARE response.

- [x] **Step 1: Write the failing tests**

Add to the `tests` module in `src/mysql/packets.rs`:

```rust
    #[test]
    fn stmt_prepare_ok_head_parse() {
        // [00][stmt_id=7][num_columns=2][num_params=1][filler][warnings=0]
        let head = [0x00u8, 7, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0];
        let ok = parse_stmt_prepare_ok(&head).unwrap();
        assert_eq!(ok.stmt_id, 7);
        assert_eq!(ok.num_columns, 2);
        assert_eq!(ok.num_params, 1);

        // Trailing bytes beyond the 12-byte head are tolerated (ignored).
        let mut longer = head.to_vec();
        longer.push(0xAB);
        assert_eq!(parse_stmt_prepare_ok(&longer), Some(ok));

        // Truncated head, ERR packet, empty payload: all None (fail closed).
        assert!(parse_stmt_prepare_ok(&head[..11]).is_none());
        assert!(parse_stmt_prepare_ok(&[0xFF, 0x51, 0x04]).is_none());
        assert!(parse_stmt_prepare_ok(&[]).is_none());
    }
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::packets`
Expected: FAIL — `parse_stmt_prepare_ok` not found.

- [x] **Step 3: Implement the parser**

Add to `src/mysql/packets.rs` (near `ok_status`, after `build_handshake_ok`):

```rust
/// COM_STMT_PREPARE OK-head payload:
/// `[0x00][stmt_id: u32 LE][num_columns: u16 LE][num_params: u16 LE]
///  [filler: u8][warning_count: u16 LE]` — 12 bytes minimum. Anything else
/// (ERR, truncated, wrong tag) is `None`; the caller fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StmtPrepareOk {
    pub stmt_id: u32,
    pub num_columns: u16,
    pub num_params: u16,
}

pub fn parse_stmt_prepare_ok(payload: &[u8]) -> Option<StmtPrepareOk> {
    if payload.len() < 12 || payload[0] != 0x00 {
        return None;
    }
    Some(StmtPrepareOk {
        stmt_id: u32::from_le_bytes(payload[1..5].try_into().unwrap()),
        num_columns: u16::from_le_bytes([payload[5], payload[6]]),
        num_params: u16::from_le_bytes([payload[7], payload[8]]),
    })
}
```

- [x] **Step 4: Run to verify pass + lint**

Run: `cargo test --lib mysql::packets && just lint`
Expected: PASS, clean lint.

- [x] **Step 5: Commit**

```bash
git add src/mysql/packets.rs
git commit -m "feat: COM_STMT_PREPARE OK-head parser"
```

---

### Task 2: `COM_STMT_PREPARE` — classify, relay, record (`session.rs`)

PREPARE is classified with the same classifier as COM_QUERY, with one extra fence: only verdicts that forward the client's bytes **verbatim** are preparable. A rewrite verdict (`BEGIN` → `START TRANSACTION READ ONLY`) or a state-tracking verdict (`USE`) cannot be honored through PREPARE/EXECUTE — forwarding the original bytes would bypass the rewrite — so those fail closed (the server would refuse to prepare them anyway; we never find out). On allow: relay, parse the OK head, relay the two metadata blocks packet-by-packet, record the statement.

**Files:**
- Modify: `src/mysql/proxy/session.rs` (dispatch, `PreparedStmt`, `handle_stmt_prepare`, `relay_prepare_response`, `relay_metadata_block`, tests)
- Modify: `tests/classifier_mysql.rs` (placeholder classification pin)

**Interfaces:**
- Consumes: `parse_stmt_prepare_ok` / `StmtPrepareOk` from Task 1; existing `classify`, `build_err`, `is_eof`, `MAX_PAYLOAD`.
- Produces: `Session.stmts: HashMap<u32, PreparedStmt>` where `struct PreparedStmt { sql: String, kind: &'static str, num_params: u16, num_columns: u16 }` — Tasks 3 and 4 key every other `COM_STMT_*` command off this table. Audit event `"prepare"` (new event string; the viewer formats unknown events generically).

- [x] **Step 1: Update the M1 test that pins PREPARE rejection, then write the failing session tests**

The existing `unknown_command_rejected_and_more_results_tears_down` test sends `\x16SELECT 1` and asserts a synthetic ERR ("COM_STMT_PREPARE (0x16): rejected in M1"). That pin inverts in this task. Change that test's first section to use a command that stays rejected — `COM_CHANGE_USER` (0x11):

```rust
        // COM_CHANGE_USER (0x11): rejected (re-auth as another user).
        client.write_all(&packet(0, b"\x11")).await.unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);
```

(and update the test's comment; keep the MORE_RESULTS teardown half unchanged).

Then add to the `tests` module in `src/mysql/proxy/session.rs`:

```rust
    #[tokio::test]
    async fn prepared_insert_rejected_never_reaches_upstream() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16INSERT INTO t VALUES (?)"))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("agent-shieldr"));

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "rejected prepare leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn prepared_begin_rejected_not_preparable() {
        // BEGIN classifies as a rewrite (forward_sql) — not honorable through
        // PREPARE/EXECUTE, so it fails closed at prepare time.
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x16BEGIN")).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("not preparable"));

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_prepare_relays_ok_head_and_metadata_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) = harness_with_audit(audit.clone());
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16SELECT id FROM t WHERE id > ?"))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x16SELECT id FROM t WHERE id > ?");

        // OK head: stmt_id=7, num_columns=1, num_params=1.
        let head = [0x00u8, 7, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        let coldef = [0x03u8, b'd', b'e', b'f'];
        let eof = [0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap(); // param definition
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &coldef)).await.unwrap(); // column definition
        up.write_all(&packet(5, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, head.to_vec());
        assert_eq!(read_packet(&mut client).await, coldef.to_vec());
        assert_eq!(read_packet(&mut client).await, eof.to_vec());
        assert_eq!(read_packet(&mut client).await, coldef.to_vec());
        assert_eq!(read_packet(&mut client).await, eof.to_vec());

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let prep = contents
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap())
            .find(|e| e.event == "prepare")
            .expect("a prepare audit event was recorded");
        assert_eq!(prep.kind.as_deref(), Some("select"));
        assert!(prep.sql.as_deref().unwrap().contains("SELECT id FROM t"));
    }

    #[tokio::test]
    async fn stmt_prepare_zero_params_zero_columns_relays_head_only() {
        // SET is preparable (forwarded verbatim) and prepares with no
        // parameter or column metadata: the response is the bare OK head.
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16SET autocommit = 1"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        let head = [0x00u8, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        assert_eq!(read_packet(&mut client).await, head.to_vec());

        // Session still serves the next command.
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_prepare_server_err_forwarded_session_continues() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16SELECT missing_col FROM t"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        let err = [
            0xFFu8, 0x36, 0x04, b'#', b'4', b'2', b'S', b'2', b'2', b'b', b'a', b'd',
        ];
        up.write_all(&packet(1, &err)).await.unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_prepare_layer1_off_forwards_unclassified() {
        let (mut session, mut client, mut up) = harness();
        session.shared_settings_layer1_off_for_test();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16INSERT INTO t VALUES (?)"))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd[0], 0x16); // reached upstream — layer 2's job at execute
        let head = [0x00u8, 3, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let coldef = [0x03u8, b'd', b'e', b'f'];
        let eof = [0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        assert_eq!(read_packet(&mut client).await, head.to_vec());
        assert_eq!(read_packet(&mut client).await, coldef.to_vec());
        assert_eq!(read_packet(&mut client).await, eof.to_vec());

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
```

- [x] **Step 2: Add the classifier placeholder pin**

In `tests/classifier_mysql.rs`, add (near the other allow tests, using the file's existing `allowed(sql)` helper, which panics on reject and returns the `Allowed`):

```rust
#[test]
fn select_with_placeholders_is_allowed() {
    // Prepared-statement texts arrive with `?` placeholders; sqlparser
    // parses them as Value::Placeholder in any expression position.
    for sql in [
        "SELECT id FROM users WHERE id > ?",
        "SELECT id FROM users WHERE id > ? ORDER BY id LIMIT ?",
        "SELECT * FROM a JOIN b ON a.id = b.id WHERE b.x IN (?, ?, ?)",
    ] {
        assert_eq!(allowed(sql).kind, "select", "{sql}");
    }
}
```

- [x] **Step 3: Run to verify failure**

Run: `cargo test --lib mysql::proxy::session && cargo test --test classifier_mysql select_with_placeholders`
Expected: session tests FAIL — PREPARE currently falls into `reject_command` (synthetic ERR for every prepare, so `stmt_prepare_relays_ok_head_and_metadata_blocks` hangs or asserts 0xFF where it expects the head). The classifier test should PASS already (placeholders parse) — it is a pin, not a change driver; if it fails, the classifier has a real gap to fix in this task.

- [x] **Step 4: Implement prepare handling**

In `src/mysql/proxy/session.rs`:

1. Extend imports:

```rust
use crate::mysql::packets::{
    build_err, eof_status, is_eof, ok_status, parse_stmt_prepare_ok, read_lenenc_int, Packet,
    PacketReader, PacketWriter, StmtPrepareOk, MAX_PAYLOAD,
};
use std::collections::HashMap;
```

2. Add above `pub struct Session`:

```rust
/// One server-side prepared statement this session prepared through policy.
/// M4 (masking) extends this with column metadata; M5 (row caps) consumes
/// `kind`. Entries exist only for statements the classifier allowed and the
/// server confirmed, so the table is bounded by the server's own
/// max_prepared_stmt_count.
struct PreparedStmt {
    sql: String,
    kind: &'static str,
    #[allow(dead_code)] // consumed by M4/M5
    num_params: u16,
    #[allow(dead_code)]
    num_columns: u16,
}

/// Outcome of relaying a COM_STMT_PREPARE response.
enum PrepareRelay {
    /// Server answered ERR; already forwarded to the client verbatim.
    ServerErr(String),
    Prepared(StmtPrepareOk),
}
```

3. Add the field to `Session` and initialize it in `new`:

```rust
    /// Prepared statements by server-assigned id (COM_STMT_PREPARE OK head).
    stmts: HashMap<u32, PreparedStmt>,
```

```rust
            stmts: HashMap::new(),
```

4. In `run()`'s dispatch, add before the `0x18 | 0x19` arm:

```rust
                0x16 => self.handle_stmt_prepare(reply_seq, &cmd).await?, // COM_STMT_PREPARE
```

5. Add the handlers (after `handle_query`):

```rust
    /// COM_STMT_PREPARE: classified like COM_QUERY, with one extra fence —
    /// only verdicts that forward the client's bytes verbatim are preparable.
    /// A rewrite verdict (BEGIN) or state-tracking verdict (USE) cannot be
    /// honored through PREPARE/EXECUTE, so those fail closed.
    async fn handle_stmt_prepare(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        let Ok(sql) = std::str::from_utf8(&cmd[1..]) else {
            let err = build_err(1064, "42000", "agent-shieldr: statement must be valid UTF-8");
            self.client_w.write_payload(reply_seq, &err).await?;
            let mut ev = self.event("rejected");
            ev.reason = Some("non-UTF-8 prepare bytes".into());
            self.shared.audit.emit(ev);
            return Ok(());
        };
        let sql = sql.trim().to_string();

        let verdict = if self.shared.settings.layer1_enforce {
            match classify(
                &sql,
                &ClassifyCtx {
                    deny_tables: &self.deny_tables,
                    current_db: &self.current_db,
                },
            ) {
                Verdict::Allow(a) if a.forward_sql.is_some() || a.use_db.is_some() => {
                    Verdict::Reject {
                        kind: a.kind.to_string(),
                        reason: format!("{} is not preparable through agent-shieldr", a.kind),
                    }
                }
                v => v,
            }
        } else {
            Verdict::Allow(Allowed {
                kind: "unclassified",
                forward_sql: None,
                use_db: None,
            })
        };

        let allowed = match verdict {
            Verdict::Reject { kind, reason } => {
                let mut ev = self.event("rejected");
                ev.sql = Some(sql);
                ev.kind = Some(kind);
                ev.reason = Some(reason.clone());
                ev.decision = Some("reject".into());
                self.shared.audit.emit(ev);
                let err = build_err(1235, "42000", &format!("agent-shieldr: {reason}"));
                self.client_w.write_payload(reply_seq, &err).await?;
                return Ok(());
            }
            Verdict::Allow(a) => a,
        };

        self.upstream.writer.write_payload(0, cmd).await?;
        match self.relay_prepare_response().await {
            Ok(PrepareRelay::Prepared(head)) => {
                self.stmts.insert(
                    head.stmt_id,
                    PreparedStmt {
                        sql: sql.clone(),
                        kind: allowed.kind,
                        num_params: head.num_params,
                        num_columns: head.num_columns,
                    },
                );
                let mut ev = self.event("prepare");
                ev.sql = Some(sql);
                ev.kind = Some(allowed.kind.into());
                ev.decision = Some("allow".into());
                self.shared.audit.emit(ev);
                Ok(())
            }
            Ok(PrepareRelay::ServerErr(server_err)) => {
                let mut ev = self.event("prepare");
                ev.sql = Some(sql);
                ev.kind = Some(allowed.kind.into());
                ev.decision = Some("allow".into());
                ev.reason = Some(server_err);
                self.shared.audit.emit(ev);
                Ok(())
            }
            Err(e) => {
                let mut ev = self.event("protocol_violation");
                ev.sql = Some(sql);
                ev.reason = Some(format!("{e:#}"));
                self.shared.audit.emit(ev);
                let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
                let _ = self.client_w.write_payload(reply_seq, &err).await;
                Err(e)
            }
        }
    }

    /// Relays one COM_STMT_PREPARE response: the ERR or OK head, then (on OK)
    /// the parameter- and column-definition blocks. Classic framing — each
    /// non-empty block is `count` ColumnDefinition41 packets plus an EOF.
    async fn relay_prepare_response(&mut self) -> Result<PrepareRelay> {
        let head = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on COM_STMT_PREPARE")?;
        if head.payload.first() == Some(&0xFF) {
            let msg = crate::mysql::packets::format_err(&head.payload);
            self.client_w.forward(&head).await?;
            return Ok(PrepareRelay::ServerErr(msg));
        }
        let Some(ok) = parse_stmt_prepare_ok(&head.payload) else {
            bail!("malformed COM_STMT_PREPARE response head");
        };
        self.client_w.forward(&head).await?;
        if ok.num_params > 0 {
            self.relay_metadata_block(ok.num_params).await?;
        }
        if ok.num_columns > 0 {
            self.relay_metadata_block(ok.num_columns).await?;
        }
        Ok(PrepareRelay::Prepared(ok))
    }

    /// Relays `count` definition packets plus the terminating EOF, tolerating
    /// 0xFFFFFF continuations. Anything else is a protocol violation.
    async fn relay_metadata_block(&mut self, count: u16) -> Result<()> {
        let mut remaining = u32::from(count);
        let mut continued = false;
        loop {
            let p = self
                .upstream
                .reader
                .next_packet()
                .await?
                .context("upstream closed in prepare metadata")?;
            let was_continuation = continued;
            continued = p.payload.len() == MAX_PAYLOAD;
            if was_continuation {
                self.client_w.forward(&p).await?;
                continue;
            }
            if remaining == 0 {
                if !is_eof(&p.payload) {
                    bail!("expected EOF terminating prepare metadata");
                }
                return self.client_w.forward(&p).await;
            }
            remaining -= 1;
            self.client_w.forward(&p).await?;
        }
    }
```

- [x] **Step 5: Run to verify pass**

Run: `cargo test --lib mysql::proxy::session && cargo test --test classifier_mysql && just lint`
Expected: PASS, clean lint. (`clippy` will flag the unused `stmts` reads until Task 3 — the `#[allow(dead_code)]` markers cover only `num_params`/`num_columns`; `sql`/`kind` are read by the audit path in this task, and the map itself is written here and read in Task 3. If clippy complains about a never-read field at this commit, extend the `#[allow(dead_code)]` to that field and remove it in the task that consumes it.)

- [x] **Step 6: Commit**

```bash
git add src/mysql/proxy/session.rs tests/classifier_mysql.rs
git commit -m "feat: COM_STMT_PREPARE classification, relay, and stmt-id table"
```

---

### Task 3: `COM_STMT_EXECUTE` — keyed relay of binary resultsets (`session.rs`)

EXECUTE is pure table lookup + relay: the SQL was already classified at PREPARE. Unknown id → authentic `ER_UNKNOWN_STMT_HANDLER` (1243). Cursor flags → refused (0x00 only), which is what makes the response an immediate OK/ERR/resultset that the existing `relay_response` handles unchanged (binary rows start 0x00, so EOF/ERR detection and row counting are sound).

**Files:**
- Modify: `src/mysql/proxy/session.rs` (dispatch, `handle_stmt_execute`, tests)

**Interfaces:**
- Consumes: `self.stmts` from Task 2; existing `relay_response`, `build_err`.
- Produces: audit `"statement"` events for executes (same shape as the COM_QUERY path: `sql`, `kind`, `decision`, `rows`, `duration_ms`), so `agent-shieldr log` shows one line per execution.

- [x] **Step 1: Write the failing tests**

Add to the `tests` module in `src/mysql/proxy/session.rs`:

```rust
    /// Drives a scripted COM_STMT_PREPARE of `sql` (stmt_id 7, one column,
    /// no params) through a running session and consumes the client-side
    /// response, leaving the session ready for follow-up COM_STMT_* tests.
    async fn prepare_scripted(client: &mut DuplexStream, up: &mut DuplexStream, sql: &str) {
        let mut cmd = vec![0x16u8];
        cmd.extend_from_slice(sql.as_bytes());
        client.write_all(&packet(0, &cmd)).await.unwrap();
        let fwd = read_packet(up).await;
        assert_eq!(fwd[0], 0x16);
        let head = [0x00u8, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let coldef = [0x03u8, b'd', b'e', b'f'];
        let eof = [0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        assert_eq!(read_packet(client).await, head.to_vec());
        assert_eq!(read_packet(client).await, coldef.to_vec());
        assert_eq!(read_packet(client).await, eof.to_vec());
    }

    /// COM_STMT_EXECUTE for stmt_id 7, no cursor, iteration_count 1.
    fn execute_cmd(stmt_id: u32, flags: u8) -> Vec<u8> {
        let mut v = vec![0x17u8];
        v.extend_from_slice(&stmt_id.to_le_bytes());
        v.push(flags);
        v.extend_from_slice(&1u32.to_le_bytes());
        v
    }

    #[tokio::test]
    async fn stmt_execute_unknown_id_gets_synthetic_err() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, &execute_cmd(42, 0)))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1243);

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "unknown-id execute leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_execute_cursor_flags_rejected() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t").await;

        client
            .write_all(&packet(0, &execute_cmd(7, 0x01))) // READ_ONLY cursor
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("cursor"));

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "cursor execute leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_execute_relays_binary_resultset_and_audits_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) = harness_with_audit(audit.clone());
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t").await;

        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd, execute_cmd(7, 0));

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        // Binary rows: 0x00 header, NULL bitmap, then values — opaque to the
        // relay; what matters is the 0x00 first byte.
        let brow1 = vec![0x00u8, 0x00, 0x01, b'a'];
        let brow2 = vec![0x00u8, 0x00, 0x01, b'b'];

        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &brow1)).await.unwrap();
        up.write_all(&packet(5, &brow2)).await.unwrap();
        up.write_all(&packet(6, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, brow1);
        assert_eq!(read_packet(&mut client).await, brow2);
        assert_eq!(read_packet(&mut client).await, eof);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let stmt = contents
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap())
            .find(|e| e.event == "statement")
            .expect("an execute statement event was recorded");
        assert_eq!(stmt.rows, Some(2));
        assert_eq!(stmt.kind.as_deref(), Some("select"));
        assert!(stmt.sql.as_deref().unwrap().contains("SELECT id FROM t"));
    }

    #[tokio::test]
    async fn stmt_execute_ok_only_response_relays() {
        // A prepared statement with no resultset (e.g. SET) answers a bare OK.
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SET autocommit = 1").await;

        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::session stmt_execute`
Expected: FAIL — 0x17 still falls into `reject_command`, so executes get a generic 1235 ERR (not 1243) and the relay tests never see forwarded commands.

- [x] **Step 3: Implement execute handling**

In `run()`'s dispatch:

```rust
                0x17 => self.handle_stmt_execute(reply_seq, &cmd).await?, // COM_STMT_EXECUTE
```

Handler (after `relay_metadata_block`):

```rust
    /// COM_STMT_EXECUTE: `[0x17][stmt_id: u32][flags: u8][iteration: u32]…`.
    /// The SQL was classified at PREPARE; execute is table lookup + relay.
    /// Cursor flags are refused (cursors are never negotiated, so every
    /// response is an immediate OK/ERR/resultset — binary rows start 0x00,
    /// which is what keeps relay_response's EOF/ERR detection sound here).
    async fn handle_stmt_execute(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        if cmd.len() < 10 {
            bail!("malformed COM_STMT_EXECUTE ({} bytes)", cmd.len());
        }
        let stmt_id = u32::from_le_bytes(cmd[1..5].try_into().unwrap());
        let flags = cmd[5];
        let Some(stmt) = self.stmts.get(&stmt_id) else {
            let mut ev = self.event("rejected");
            ev.kind = Some("stmt_execute".into());
            ev.reason = Some(format!("unknown prepared statement id {stmt_id}"));
            self.shared.audit.emit(ev);
            let err = build_err(1243, "HY000", "agent-shieldr: unknown prepared statement id");
            self.client_w.write_payload(reply_seq, &err).await?;
            return Ok(());
        };
        let (sql, kind) = (stmt.sql.clone(), stmt.kind);
        if flags != 0 {
            let mut ev = self.event("rejected");
            ev.sql = Some(sql);
            ev.kind = Some("stmt_execute".into());
            ev.reason = Some(format!("cursor flags {flags:#04x} are not permitted"));
            self.shared.audit.emit(ev);
            let err = build_err(1235, "42000", "agent-shieldr: cursors are not permitted");
            self.client_w.write_payload(reply_seq, &err).await?;
            return Ok(());
        }

        let started = Instant::now();
        self.upstream.writer.write_payload(0, cmd).await?;
        match self.relay_response().await {
            Ok(relayed) => {
                let mut ev = self.event("statement");
                ev.sql = Some(sql);
                ev.kind = Some(kind.into());
                ev.decision = Some("allow".into());
                ev.rows = Some(relayed.rows);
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
                let _ = self.client_w.write_payload(reply_seq, &err).await;
                Err(e)
            }
        }
    }
```

Note the borrow order: `(sql, kind)` are cloned out of the table entry **before** any `&mut self` call — `stmt` borrows `self.stmts` and would otherwise conflict with `self.client_w`.

If Task 2 left `#[allow(dead_code)]` on `sql`/`kind`, remove those markers now (this task reads them). `num_params`/`num_columns` keep theirs until M4/M5.

- [x] **Step 4: Run to verify pass**

Run: `cargo test --lib mysql::proxy::session && just lint`
Expected: PASS, clean lint.

- [x] **Step 5: Commit**

```bash
git add src/mysql/proxy/session.rs
git commit -m "feat: COM_STMT_EXECUTE keyed relay with binary resultsets"
```

---

### Task 4: CLOSE / RESET / SEND_LONG_DATA lifecycle + reset-connection invalidation (`session.rs`)

The no-response commands (`CLOSE`, `SEND_LONG_DATA`) can only be relayed or torn down — an ERR would desync the client — so unknown ids tear down (fail closed; this replaces M1's unconditional teardown for 0x18/0x19). `RESET` expects a response, so unknown ids get the 1243 ERR. `COM_RESET_CONNECTION` deallocates every prepared statement server-side, so it must clear the proxy's table too — otherwise the table would leak stale ids that the server might later reuse for statements we never classified (fail-open). `COM_STMT_FETCH` stays in the default reject arm; pin it with a test.

**Files:**
- Modify: `src/mysql/proxy/session.rs` (dispatch, three handlers, `handle_reset_connection`, tests)

**Interfaces:**
- Consumes: `self.stmts` from Task 2.
- Produces: nothing new for later tasks; completes the `COM_STMT_*` policy table from the spec.

- [x] **Step 1: Write the failing tests**

Add to the `tests` module in `src/mysql/proxy/session.rs`:

```rust
    #[tokio::test]
    async fn stmt_close_relays_and_forgets_id() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t").await;

        // CLOSE stmt 7: relayed verbatim, no response expected.
        let mut close = vec![0x19u8];
        close.extend_from_slice(&7u32.to_le_bytes());
        client.write_all(&packet(0, &close)).await.unwrap();
        assert_eq!(read_packet(&mut up).await, close);

        // The id is gone: executing it now yields ER_UNKNOWN_STMT_HANDLER.
        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1243);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_close_unknown_id_tears_down() {
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        let mut close = vec![0x19u8];
        close.extend_from_slice(&42u32.to_le_bytes());
        client.write_all(&packet(0, &close)).await.unwrap();
        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    #[tokio::test]
    async fn stmt_long_data_known_id_relays_and_session_continues() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t").await;

        let mut long_data = vec![0x18u8];
        long_data.extend_from_slice(&7u32.to_le_bytes());
        long_data.extend_from_slice(&0u16.to_le_bytes()); // param 0
        long_data.extend_from_slice(b"blobchunk");
        client.write_all(&packet(0, &long_data)).await.unwrap();
        assert_eq!(read_packet(&mut up).await, long_data);

        // No response was owed; the next command still works.
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_long_data_unknown_id_tears_down() {
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        let mut long_data = vec![0x18u8];
        long_data.extend_from_slice(&42u32.to_le_bytes());
        long_data.extend_from_slice(&0u16.to_le_bytes());
        client.write_all(&packet(0, &long_data)).await.unwrap();
        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    #[tokio::test]
    async fn stmt_reset_known_id_relays_response() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t").await;

        let mut reset = vec![0x1Au8];
        reset.extend_from_slice(&7u32.to_le_bytes());
        client.write_all(&packet(0, &reset)).await.unwrap();
        assert_eq!(read_packet(&mut up).await, reset);
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_reset_unknown_id_gets_synthetic_err() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        let mut reset = vec![0x1Au8];
        reset.extend_from_slice(&42u32.to_le_bytes());
        client.write_all(&packet(0, &reset)).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1243);

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "unknown-id reset leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_fetch_rejected() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t").await;

        // COM_STMT_FETCH is cursor-only; cursors are never permitted.
        let mut fetch = vec![0x1Cu8];
        fetch.extend_from_slice(&7u32.to_le_bytes());
        fetch.extend_from_slice(&10u32.to_le_bytes());
        client.write_all(&packet(0, &fetch)).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("COM_STMT_FETCH"));

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn reset_connection_clears_prepared_statements() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t").await;

        // COM_RESET_CONNECTION: scripted like the existing guard test.
        client.write_all(&packet(0, b"\x1F")).await.unwrap();
        let _ = read_packet(&mut up).await; // relayed reset
        upstream_ok(&mut up).await;
        let _ = read_packet(&mut up).await; // guard SET
        upstream_ok(&mut up).await;
        let _ = read_packet(&mut up).await; // guard read-back
        upstream_resultset(&mut up, &["1", "15000"]).await;
        let _ = read_packet(&mut up).await; // SELECT DATABASE()
        upstream_resultset(&mut up, &["app"]).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // The server deallocated all prepared statements; so did we.
        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1243);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::session stmt_ && cargo test --lib mysql::proxy::session reset_connection_clears`
Expected: FAIL — 0x18/0x19 currently tear down unconditionally (so the known-id tests fail), 0x1A falls into `reject_command` with 1235 (not 1243), and `reset_connection_clears_prepared_statements` gets a relayed execute instead of the 1243 ERR.

- [x] **Step 3: Implement the lifecycle handlers**

In `run()`'s dispatch, **replace** the `0x18 | 0x19` teardown arm with:

```rust
                0x19 => self.handle_stmt_close(&cmd).await?, // COM_STMT_CLOSE
                0x18 => self.handle_stmt_long_data(&cmd).await?, // COM_STMT_SEND_LONG_DATA
                0x1A => self.handle_stmt_reset(reply_seq, &cmd).await?, // COM_STMT_RESET
```

(0x1C `COM_STMT_FETCH` stays in the default `reject_command` arm.)

Add the handlers (after `handle_stmt_execute`):

```rust
    /// Shared gate for the no-response stmt commands (CLOSE, SEND_LONG_DATA):
    /// a policy ERR is impossible without desyncing the client, so an id we
    /// never prepared tears the session down instead (fail closed).
    fn no_response_stmt_id(&self, cmd: &[u8], name: &str) -> Result<u32> {
        if cmd.len() < 5 {
            bail!("malformed {name} ({} bytes)", cmd.len());
        }
        let stmt_id = u32::from_le_bytes(cmd[1..5].try_into().unwrap());
        if !self.stmts.contains_key(&stmt_id) {
            let mut ev = self.event("rejected_command");
            ev.reason = Some(format!("{name} for unknown prepared statement id {stmt_id}"));
            self.shared.audit.emit(ev);
            bail!("{name} for unknown stmt id {stmt_id}; tearing down");
        }
        Ok(stmt_id)
    }

    async fn handle_stmt_close(&mut self, cmd: &[u8]) -> Result<()> {
        let stmt_id = self.no_response_stmt_id(cmd, "COM_STMT_CLOSE")?;
        self.upstream.writer.write_payload(0, cmd).await?;
        self.stmts.remove(&stmt_id);
        Ok(())
    }

    /// Parameter data only — it cannot change the prepared SQL, so relaying
    /// is safe for any statement this session prepared through policy.
    async fn handle_stmt_long_data(&mut self, cmd: &[u8]) -> Result<()> {
        self.no_response_stmt_id(cmd, "COM_STMT_SEND_LONG_DATA")?;
        self.upstream.writer.write_payload(0, cmd).await?;
        Ok(())
    }

    async fn handle_stmt_reset(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        if cmd.len() < 5 {
            bail!("malformed COM_STMT_RESET ({} bytes)", cmd.len());
        }
        let stmt_id = u32::from_le_bytes(cmd[1..5].try_into().unwrap());
        if !self.stmts.contains_key(&stmt_id) {
            let mut ev = self.event("rejected");
            ev.kind = Some("stmt_reset".into());
            ev.reason = Some(format!("unknown prepared statement id {stmt_id}"));
            self.shared.audit.emit(ev);
            let err = build_err(1243, "HY000", "agent-shieldr: unknown prepared statement id");
            self.client_w.write_payload(reply_seq, &err).await?;
            return Ok(());
        }
        self.upstream.writer.write_payload(0, cmd).await?;
        let p = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on COM_STMT_RESET")?;
        self.client_w.forward(&p).await
    }
```

In `handle_reset_connection`, inside the `if ok { ... }` block (with the guard re-apply and db re-sync), add:

```rust
            // The server deallocates all prepared statements on reset; a
            // stale table entry could later collide with a reused server id
            // for a statement we never classified (fail-open) — clear it.
            self.stmts.clear();
```

- [x] **Step 4: Run to verify pass**

Run: `cargo test --lib mysql::proxy::session && just lint`
Expected: PASS (including all pre-existing session tests — the old unconditional 0x18/0x19 teardown test `run()` arm is gone, but the M1 test asserting that behavior was written against *unknown* ids, which still tears down; if a pre-existing test asserted teardown wording, update its expectation to the new audit reason), clean lint.

- [x] **Step 5: Commit**

```bash
git add src/mysql/proxy/session.rs
git commit -m "feat: COM_STMT_CLOSE/RESET/SEND_LONG_DATA lifecycle keyed to stmt-id table"
```

---

### Task 5: Integration — mysql_async binary protocol end-to-end (M3 gate)

The milestone gate from the spec: `mysql_async` (which drives PREPARE/EXECUTE natively via `exec*`) passes the read path against both real servers; a prepared `INSERT` is rejected at `COM_STMT_PREPARE` and provably never executes.

**Files:**
- Modify: `tests/integration_mysql.rs` (one engine-parametrized scenario + two wrappers)

**Interfaces:**
- Consumes: existing harness (`start_env`, `direct`, `through_proxy`, `read_audit`, `Server`).
- Produces: the M3 gate evidence.

- [x] **Step 1: Write the scenario**

Add after `scenario_reset_connection_guard_durability`:

```rust
async fn scenario_prepared_statement_read_path(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (1, 'a@x.io'), (2, 'b@x.io')")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;

    // .exec() drives COM_STMT_PREPARE / COM_STMT_EXECUTE — the binary
    // protocol, M3's surface.
    let rows: Vec<(i64, String)> = agent
        .exec("SELECT id, email FROM users WHERE id > ? ORDER BY id", (0,))
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![(1, "a@x.io".to_string()), (2, "b@x.io".to_string())]
    );

    // Re-execute through mysql_async's statement cache with new params.
    let rows: Vec<(i64, String)> = agent
        .exec("SELECT id, email FROM users WHERE id > ? ORDER BY id", (1,))
        .await
        .unwrap();
    assert_eq!(rows, vec![(2, "b@x.io".to_string())]);

    // A prepared write dies at COM_STMT_PREPARE with a agent-shieldr error.
    let err = agent
        .exec_drop("INSERT INTO users VALUES (?, ?)", (3, "evil@x.io"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("agent-shieldr"), "got: {err}");

    // …and provably never executed.
    let n: Vec<i64> = admin.query("SELECT COUNT(*) FROM users").await.unwrap();
    assert_eq!(n, vec![2]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "prepare"
            && e.kind.as_deref() == Some("select")
            && e.engine.is_some()),
        "prepare event missing: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.kind.as_deref() == Some("select")
            && e.rows == Some(2)),
        "execute statement event with rows=2 missing: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.event == "rejected"
            && e
                .sql
                .as_deref()
                .map(|s| s.starts_with("INSERT"))
                .unwrap_or(false)),
        "rejected prepare event missing: {events:?}"
    );
}
```

And the wrappers (next to the existing `#[tokio::test]` pairs):

```rust
#[tokio::test]
async fn mysql_prepared_statement_read_path() {
    scenario_prepared_statement_read_path(Server::MySql).await
}

#[tokio::test]
async fn mariadb_prepared_statement_read_path() {
    scenario_prepared_statement_read_path(Server::MariaDb).await
}
```

- [x] **Step 2: Run the new tests (Docker required)**

Run: `cargo test --test integration_mysql prepared_statement -- --test-threads=1`
Expected: PASS on both images. If `exec` fails mid-relay, debug against the wire facts in the header before touching the relay — framing mistakes are the highest-risk failure mode; add temporary `eprintln!` tracing in the test (not the proxy) first.

- [x] **Step 3: Run the full integration + unit suites**

Run: `just lint && just test-unit && cargo test --test integration_mysql -- --test-threads=1`
Expected: everything green.

- [x] **Step 4: Commit**

```bash
git add tests/integration_mysql.rs
git commit -m "test: M3 gate — mysql_async binary read path; prepared INSERT rejected"
```

---

### Task 6: Record M3 decisions + module docs + full-suite gate

**Files:**
- Modify: `DECISIONS.md` (new "MySQL engine (M3)" section, before "Roadmap: next database targets")
- Modify: `src/mysql/mod.rs` (module doc line listing what is still out of scope)
- Modify: `docs/superpowers/plans/2026-07-14-mysql-m3-prepared-statements.md` (check off completed tasks)

**Interfaces:** none — documentation and the milestone gate.

- [x] **Step 1: Add the DECISIONS.md section**

Insert before `## Roadmap: next database targets (survey, 2026-07-14)`:

```markdown
## MySQL engine (M3)

- **Preparable surface = verbatim-forward verdicts only.** COM_STMT_PREPARE
  runs the same classifier as COM_QUERY; verdicts that rewrite
  (`BEGIN` → `START TRANSACTION READ ONLY`) or track state (`USE`) are
  rejected at prepare — honoring them through PREPARE/EXECUTE would mean
  forwarding bytes the policy did not approve. The server refuses to prepare
  most of these anyway; we reject first (fail closed).
- **Cursors are refused.** COM_STMT_EXECUTE requires cursor flags 0x00;
  COM_STMT_FETCH stays rejected. Every EXECUTE response is therefore an
  immediate OK/ERR/resultset, which the existing relay state machine handles
  for binary rows unchanged (binary row packets always start 0x00, so
  EOF/ERR detection and row counting stay sound). PARAMETER_COUNT_AVAILABLE
  (0x08) never appears because CLIENT_QUERY_ATTRIBUTES is never negotiated.
- **Unknown stmt ids**: no-response commands (COM_STMT_CLOSE,
  COM_STMT_SEND_LONG_DATA) tear the session down — a synthetic ERR would
  desync the client; response-expecting commands (COM_STMT_EXECUTE,
  COM_STMT_RESET) get the authentic ER_UNKNOWN_STMT_HANDLER (1243). Entries
  exist only for statements the classifier allowed AND the server confirmed,
  so the table is bounded by the server's max_prepared_stmt_count.
- **COM_RESET_CONNECTION clears the stmt-id table** (the server deallocates
  all prepared statements on reset; a stale entry could collide with a
  reused server id for a statement we never classified — fail-open).
- **COM_STMT_SEND_LONG_DATA relays for known ids**: it carries parameter
  data, which cannot alter the prepared SQL. Assembled client payloads stay
  capped at MAX_COMMAND_LEN (16 MiB) — larger blob chunks are refused, an
  acceptable false-restriction for read-path parameters.
- **Audit**: each allowed prepare emits a `prepare` event (sql, kind); each
  execute emits the same `statement` event as the text path (sql from the
  stmt table, kind, rows, duration_ms), so `agent-shieldr log` shows one line per
  execution on either protocol.
```

- [x] **Step 2: Update the mysql module doc**

In `src/mysql/mod.rs`, the module doc currently reads "read-only guard, audit. No masking/deny-tables/row caps/prepared" (M1 wording; deny-tables landed in M2). Update the scope line to:

```rust
//! read-only guard, deny-tables, prepared statements (COM_STMT_*), audit.
//! No masking (M4) or row caps / KILL cancel (M5) yet.
```

(Adjust to the file's actual surrounding sentence so it reads naturally — the requirement is that the doc no longer claims deny-tables or prepared statements are missing.)

- [x] **Step 3: Full-suite gate**

Run: `just lint && just test`
Expected: unit + classifier + both engines' integration suites all green. This is the M3 gate.

- [x] **Step 4: Check off this plan's tasks and commit**

```bash
git add DECISIONS.md src/mysql/mod.rs docs/superpowers/plans/2026-07-14-mysql-m3-prepared-statements.md
git commit -m "docs: record M3 prepared-statement decisions; update module scope docs"
```
