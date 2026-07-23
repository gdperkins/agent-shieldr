# MySQL/MariaDB M5 — Row Caps + Cancellation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The MySQL engine enforces the two-layer row cap — LIMIT injection into unbounded top-level SELECTs (layer A) and a runtime row counter that cancels the upstream query via a side-connection `KILL QUERY` on overflow (layer B) — plus client cancel translation (`KILL QUERY <proxy-issued-id>` mapped to the real upstream thread), completing the last security milestone before M6 polish.

**Architecture:** Layer A lives in `src/mysql/classify.rs` (the classifier already returns `forward_sql` for the BEGIN rewrite; LIMIT injection reuses that channel, and the M3 prepare fence is relaxed to admit exactly the select-rewrite case). Layer B lives in the two relay loops in `src/mysql/proxy/session.rs` (`relay_response` verbatim Rows state, `relay_masked_rows`): on overflow the session opens a fresh upstream connection, kills its own thread's query, drains the in-flight response without forwarding, and answers the client with one synthetic ERR — the session survives. Client cancel translation adds a process-wide `cancel_map` on `Shared` (synthetic HandshakeV10 thread id → real upstream thread id, RAII-deregistered) and a `KILL QUERY <id>` classification that the session translates onto a fresh side connection. M4's deferred masked-relay unit tests and the catalog-refresh-failure audit ride along as one test-debt task.

**Tech Stack:** Rust, tokio, sqlparser 0.62 (already pinned). No new dependencies. `mysql_async::Conn::id()` (returns the HandshakeV10 thread id) drives the integration cancel test.

**Spec:** `docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md` — "Row caps & cancellation": Layer A "sqlparser-rs AST rewrite injects `LIMIT max_rows` into unbounded top-level SELECTs; deparse via the AST's `Display`"; Layer B "a row counter on relayed rows; on overflow the proxy cancels the upstream query and synthesizes an ERR to the client"; cancellation is "a side connection issuing `KILL QUERY <thread-id>`"; "the proxy hands each client a synthetic connection id in HandshakeV10 and maps it to the upstream's real thread id. The one non-rejected form of `KILL` is `KILL QUERY <an-id-the-proxy-issued>`, translated and executed on a fresh upstream connection… `KILL` of arbitrary ids and `KILL CONNECTION` are rejected." M5 gate: "cap invariants green" (runtime cap + KILL cancel; injected LIMIT; client cancel translation), both images.

**Verified facts** (checked against the vendored crates and the current tree — trust these over intuition):

- sqlparser 0.62: `Query.limit_clause: Option<LimitClause>` (`ast/query.rs:48`); `LimitClause::LimitOffset { limit: Option<Expr>, offset: Option<Offset>, limit_by: Vec<Expr> }` (`ast/query.rs:3055-3066`). `Expr::value(impl Into<ValueWithSpan>)` exists (`ast/mod.rs:1378`) and `impl From<Value> for ValueWithSpan` exists (`ast/value.rs:109`), so `Expr::value(Value::Number(n.to_string(), false))` builds a numeric literal. `Statement::Kill { modifier: Option<KillType>, id: u64 }` (`ast/mod.rs:4574-4580`); `KillType::{Connection, Query, Mutation}` (`ast/mod.rs:8514-8521`). The `id` is a bare `u64` — non-literal KILL arguments do not parse and therefore fail closed as parse errors.
- `?` placeholders deparse unchanged (`Expr::Value(Value::Placeholder)` Displays as `?`) — a rewritten prepared statement keeps its parameter markers.
- `Settings.max_rows: i64`, validated `> 0` at resolve time (`src/config.rs:218,287-288`). The M5 startup warning to remove: `src/config.rs:345` (`tracing::warn!("MySQL engine: row caps are not enforced yet (spec milestone M5)")`); no test pins it.
- PG parity strings: client ERR "agent-shieldr: result exceeded the row cap…" is PG-specific wording; the **audit reason** to reuse verbatim is `"row cap exceeded; upstream canceled"` (`src/pg/proxy/session.rs:1017`). PG's cancel map is `Mutex<HashMap<..>>` on the proxy-wide shared struct (`src/pg/proxy/mod.rs:232`) — std `Mutex`, lock scopes kept synchronous.
- `mysql_common` capability plumbing: `Upstream { thread_id: u32, effective_caps: CapabilityFlags, .. }` (`src/mysql/proxy/upstream.rs:37-43`); `upstream::connect(cfg, desired_caps) -> Result<Upstream>` (`upstream.rs:202`) is reusable for side connections; `Upstream::query_rows` treats an OK-only response as `Ok(vec![])` and a server ERR as `Err` (`upstream.rs:354-371`) — so it can execute `KILL QUERY` but loses the raw OK/ERR packet; Task 2 adds `exec_ok` to preserve it for client-relay.
- `mysql_async 0.37`: `Conn::id() -> u32` returns the connection id from the server handshake (`conn/mod.rs:207-209`) — through the proxy that is the **synthetic** id `client_side.rs` already generates (`NEXT_THREAD_ID`, `src/mysql/proxy/client_side.rs:17,54-56`) and sends in HandshakeV10. Nothing maps it to the upstream thread id yet — that map is this milestone's `cancel_map`.
- Current seams this plan touches: `Allowed { kind, forward_sql, use_db }` with `allow()` helper (`src/mysql/classify.rs:21-43`); `Statement::Query(_) => allow("select")` (`classify.rs:117`); KILL currently rejected via the `other =>` arm with `kind_name` "KILL" (`classify.rs:632`); the prepare fence rejects every `forward_sql`/`use_db` verdict (`session.rs:329-336`); `Relayed { rows, server_err, masked }` (`session.rs:30-38`); `relay_masked_rows(...) -> Result<(u64, bool)>` threads proxy seqs (`session.rs:770-819`); `ClassifyCtx { deny_tables, current_db }` built at `session.rs:305-311` and `session.rs:326-331` and in `tests/classifier_mysql.rs::classify_with`.
- MySQL error codes used: 1317 `ER_QUERY_INTERRUPTED` (SQLSTATE `70100`) for the cap ERR — the authentic code a killed query produces; 1094 `ER_NO_SUCH_THREAD` (SQLSTATE `HY000`) for an unknown KILL id.
- `KILL QUERY <id>` against a connection with no running statement is a **no-op OK** on MySQL and MariaDB (the thread exists; there is just nothing to interrupt) — this makes the integration cancel-translation test deterministic without racing a slow query.

## Global Constraints

- `pg_query` for **PostgreSQL** classification; `sqlparser-rs` is permitted **only** in `src/mysql/` (scoped exception, DECISIONS.md "MySQL engine (M1)").
- `postgres-protocol` never touches the MySQL path; `mysql_async` is a dev-dependency test client only — never on the data path.
- Data path streams raw frames/packets; no buffering of full result sets. Only masked resultsets reassemble rows (M4, capped); the cap drain consumes packets without buffering them.
- No network calls other than to the upstream database. The side connection for KILL QUERY targets the same configured upstream. No telemetry.
- Deny-by-default: only `KILL QUERY <integer>` with a proxy-issued id translates; every other KILL form is rejected; unknown ids get a synthetic ERR and never reach upstream. Row-cap side-connection failure tears the session down (a runaway query must never be left running). Client-initiated KILL side-connection failure answers ERR and keeps the session (the target query is the client's own concern; nothing agent-shieldr owes interruption to is left running).
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` at every commit.
- Keep the full existing suite green at every commit: unit tasks gate on `just lint && just test-unit`; tasks touching the session/relay/integration surface also run `cargo test --test integration_mysql -- --test-threads=1` (Docker with `mysql:8.0` + `mariadb:10.6` pre-pulled); the final task runs `just lint && just test`.
- Conventional commits (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- M5 scope fence: M6 polish (README/ARCHITECTURE, engine-aware `check`/`init`, demo script, musl matrix) stays out. Cursor support stays out (M3 decision). LIMIT injection touches only top-level unbounded SELECTs — bounded SELECTs (any existing LIMIT, however large) are layer B's job.

---

### Task 1: Layer A — LIMIT injection + prepare-fence relaxation

Unbounded top-level SELECTs get `LIMIT max_rows` injected at classification (deparse via `Display`), flowing through the existing `forward_sql` channel. The M3 prepare fence — which rejects every `forward_sql` verdict — is relaxed to admit exactly this case: a `select` verdict with `forward_sql` is preparable, and the proxy prepares the REWRITTEN bytes. BEGIN/USE stay non-preparable.

**Files:**
- Modify: `src/mysql/classify.rs` (`ClassifyCtx` + the `Statement::Query` arm)
- Modify: `src/mysql/proxy/session.rs` (ClassifyCtx sites, prepare fence + rewritten-prepare relay, test updates)
- Modify: `tests/classifier_mysql.rs` (`classify_with` + new tests)

**Interfaces:**
- Consumes: `Settings.max_rows: i64`; existing `Allowed.forward_sql` channel.
- Produces: `ClassifyCtx { deny_tables, current_db, max_rows: i64 }` — every later task and test constructs it with this third field. Verdict for an unbounded SELECT: `Allow { kind: "select", forward_sql: Some("<sql> LIMIT <max_rows>"), use_db: None }`. Prepare fence rule consumed by Task 5's integration tests: select-with-forward_sql prepares the rewritten text; everything else with `forward_sql`/`use_db` still rejects "not preparable".

- [x] **Step 1: Write the failing classifier tests**

In `tests/classifier_mysql.rs`, extend `classify_with` (all existing call sites compile unchanged because the helpers wrap it):

```rust
fn classify_with(sql: &str, deny: &[&str], current_db: &str) -> Verdict {
    let rules: Vec<DenyTable> = deny.iter().map(|d| DenyTable::parse(d)).collect();
    classify(
        sql,
        &ClassifyCtx {
            deny_tables: &rules,
            current_db,
            max_rows: 1000,
        },
    )
}
```

Add the tests:

```rust
#[test]
fn unbounded_select_gets_limit_injected() {
    let a = allowed("SELECT id FROM users");
    assert_eq!(a.kind, "select");
    assert_eq!(a.forward_sql.as_deref(), Some("SELECT id FROM users LIMIT 1000"));

    // Placeholders survive the deparse untouched.
    let a = allowed("SELECT id FROM users WHERE id > ?");
    assert_eq!(
        a.forward_sql.as_deref(),
        Some("SELECT id FROM users WHERE id > ? LIMIT 1000")
    );

    // The LIMIT applies to the whole set operation, not a branch.
    let a = allowed("SELECT id FROM a UNION SELECT id FROM b");
    assert_eq!(
        a.forward_sql.as_deref(),
        Some("SELECT id FROM a UNION SELECT id FROM b LIMIT 1000")
    );
}

#[test]
fn bounded_selects_and_non_selects_are_not_rewritten() {
    // Any existing LIMIT — even far above the cap — is layer B's job.
    for sql in [
        "SELECT id FROM users LIMIT 10",
        "SELECT id FROM users LIMIT 999999",
        "SELECT id FROM users LIMIT 5, 10",
        "SELECT id FROM users LIMIT 10 OFFSET 20",
        "SELECT id FROM users WHERE id > ? LIMIT ?",
    ] {
        assert_eq!(allowed(sql).forward_sql, None, "{sql}");
    }
    // SHOW / EXPLAIN / SET are never rewritten.
    assert_eq!(allowed("SHOW TABLES").forward_sql, None);
    assert_eq!(allowed("EXPLAIN SELECT id FROM users").forward_sql, None);
    assert_eq!(allowed("SET autocommit = 1").forward_sql, None);
}
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mysql`
Expected: compile FAILURE — `ClassifyCtx` has no field `max_rows`. (That compile error is the RED for the ctx change; the two new tests then fail on `forward_sql == None`.)

- [x] **Step 3: Implement the classifier change**

In `src/mysql/classify.rs`:

1. Extend the imports with the LIMIT AST types:

```rust
use sqlparser::ast::{
    BinaryOperator, ContextModifier, Expr, Function, FunctionArguments, LimitClause, ObjectName,
    ObjectNamePart, Query, Set, SetExpr, Statement, TableFactor, TransactionAccessMode,
    TransactionMode, Use, Value, Visit, Visitor,
};
```

2. Extend `ClassifyCtx`:

```rust
pub struct ClassifyCtx<'a> {
    pub deny_tables: &'a [DenyTable],
    /// The session's tracked current database: qualifies unqualified
    /// relation references for deny-table matching.
    pub current_db: &'a str,
    /// Row cap for layer-A LIMIT injection (`Settings.max_rows`, always > 0).
    pub max_rows: i64,
}
```

3. Replace the `Statement::Query(_) => allow("select")` arm:

```rust
        // An unbounded top-level SELECT gets `LIMIT max_rows` injected
        // (layer A). A bounded SELECT — any existing LIMIT, however large —
        // is left to the runtime cap (layer B), mirroring the PG engine's
        // split. Deparse via Display; placeholders survive unchanged.
        Statement::Query(q) => {
            if q.limit_clause.is_none() {
                let mut q2 = q.clone();
                q2.limit_clause = Some(LimitClause::LimitOffset {
                    limit: Some(Expr::value(Value::Number(
                        ctx.max_rows.to_string(),
                        false,
                    ))),
                    offset: None,
                    limit_by: vec![],
                });
                Verdict::Allow(Allowed {
                    kind: "select",
                    forward_sql: Some(Statement::Query(q2).to_string()),
                    use_db: None,
                })
            } else {
                allow("select")
            }
        }
```

- [x] **Step 4: Update the session's ClassifyCtx sites and the prepare fence**

In `src/mysql/proxy/session.rs`:

1. Both `ClassifyCtx` literals (in `handle_query` and `handle_stmt_prepare`) gain:

```rust
                    max_rows: self.shared.settings.max_rows,
```

2. Relax the prepare fence. The current match arm rejects every `forward_sql`/`use_db` verdict; only the non-select ones must keep rejecting:

```rust
                Verdict::Allow(a)
                    if a.use_db.is_some()
                        || (a.forward_sql.is_some() && a.kind != "select") =>
                {
                    Verdict::Reject {
                        kind: a.kind.to_string(),
                        reason: format!("{} is not preparable", a.kind),
                    }
                }
                v => v,
```

3. In `handle_stmt_prepare`'s Allow path, prepare the rewritten bytes when a select was rewritten (mirroring `handle_query`'s COM_QUERY construction) — replace the single `self.upstream.writer.write_payload(0, cmd).await?;` with:

```rust
        match &allowed.forward_sql {
            Some(fwd) => {
                // A LIMIT-injected SELECT: prepare the rewritten text, so the
                // statement the server compiles is the one policy approved.
                let mut cmd2 = Vec::with_capacity(1 + fwd.len());
                cmd2.push(0x16);
                cmd2.extend_from_slice(fwd.as_bytes());
                self.upstream.writer.write_payload(0, &cmd2).await?;
            }
            None => {
                self.upstream.writer.write_payload(0, cmd).await?;
            }
        }
```

4. In the `PrepareRelay::Prepared` arm, record the forwarded text on the audit event (keep `PreparedStmt.sql` as the ORIGINAL client text — execute audits stay client-recognizable):

```rust
                ev.sql_forwarded = allowed.forward_sql.clone();
```

(add the same line to the `PrepareRelay::ServerErr` audit arm).

- [x] **Step 5: Update the session tests that pin forwarded SELECT bytes**

`test_settings()` uses `max_rows: 1000`, so every unbounded SELECT a session test forwards now carries ` LIMIT 1000`. Update the exact-byte assertions:

- `allowed_select_relays_upstream_response`: expects `b"\x03SELECT 1"` → `b"\x03SELECT 1 LIMIT 1000"`.
- `stmt_prepare_relays_ok_head_and_metadata_blocks`: expects `b"\x16SELECT id FROM t WHERE id > ?"` → `b"\x16SELECT id FROM t WHERE id > ? LIMIT 1000"`.
- Run `cargo test --lib mysql::proxy::session` and fix any remaining assertion that pins forwarded bytes of an unbounded SELECT the same way (tests that only read-and-discard the forwarded packet, or use bounded/non-SELECT statements, need no change). Do NOT weaken assertions to prefix matches — pin the full rewritten text.
- `prepare_scripted` (the shared helper) sends `"SELECT id FROM t"`-style text and only asserts `fwd[0] == 0x16` — change its statement text to a **bounded** select `"SELECT id FROM t LIMIT 5"` so downstream tests using the helper stay byte-stable, and adjust the two tests that pass explicit SQL into it accordingly (`stmt_execute` / Task-4 lifecycle tests pass `"SELECT id FROM t"` → make them `"SELECT id FROM t LIMIT 5"`).

Add the two new fence tests:

```rust
    #[tokio::test]
    async fn prepared_unbounded_select_is_prepared_rewritten() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16SELECT id FROM t"))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x16SELECT id FROM t LIMIT 1000");
        let head = [0x00u8, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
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

    #[tokio::test]
    async fn prepared_begin_still_rejected_after_fence_relaxation() {
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x16BEGIN")).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("not preparable"));

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
```

- [x] **Step 6: Run to verify pass**

Run: `cargo test --test classifier_mysql && cargo test --lib && just lint`
Expected: PASS, clean lint.

- [x] **Step 7: Run the MySQL integration suite (relay surface touched)**

Run: `cargo test --test integration_mysql -- --test-threads=1`
Expected: all pass. Note two behavior shifts the existing scenarios absorb: unbounded SELECTs now carry `LIMIT 1000` server-side (all seeded tables are far smaller), and the M3 prepared-statement scenario's unbounded `SELECT … WHERE id > ? ORDER BY id` is now prepared with ` LIMIT 1000` appended (mysql_async is indifferent). If a scenario pins `sql_forwarded == None` for a select, update it to expect the injected text.

- [x] **Step 8: Commit**

```bash
git add src/mysql/classify.rs src/mysql/proxy/session.rs tests/classifier_mysql.rs tests/integration_mysql.rs
git commit -m "feat: layer-A LIMIT injection for unbounded SELECTs; prepare fence admits the select rewrite"
```

---

### Task 2: Cancel map + `KILL QUERY` translation

The synthetic thread id each client already receives in HandshakeV10 becomes meaningful: a process-wide `cancel_map` (synthetic id → upstream thread id) is registered per connection (RAII-deregistered), `KILL QUERY <integer>` classifies to a verdict carrying the id, and the session translates it onto a fresh side connection. Every other KILL form stays rejected; unknown ids never reach upstream.

**Files:**
- Modify: `src/mysql/classify.rs` (`Allowed.kill_query`, KILL arms, construction sites)
- Modify: `src/mysql/proxy/mod.rs` (`Shared.cancel_map`, `CancelRegistration`)
- Modify: `src/mysql/proxy/client_side.rs` (register the mapping)
- Modify: `src/mysql/proxy/upstream.rs` (`exec_ok`)
- Modify: `src/mysql/proxy/session.rs` (intercept + `handle_kill_query`, harness `Shared` literals)
- Modify: `tests/classifier_mysql.rs` (KILL classification tests)

**Interfaces:**
- Consumes: `upstream::connect(cfg, caps)`, `Upstream.thread_id`, `Upstream.effective_caps`, the synthetic id from `client_side.rs`.
- Produces: `Allowed.kill_query: Option<u64>` (every construction site sets it; only the new KILL arm sets `Some`). `Shared.cancel_map: std::sync::Mutex<HashMap<u32, u32>>`. `CancelRegistration` RAII guard. `Upstream::exec_ok(&mut self, sql: &str) -> Result<Packet>` — one COM_QUERY, exactly one OK/ERR packet back (protocol violation otherwise). Audit event: `statement` with kind `kill_query`.

- [x] **Step 1: Write the failing classifier tests**

In `tests/classifier_mysql.rs`:

```rust
#[test]
fn kill_query_with_id_is_allowed_for_translation() {
    let a = allowed("KILL QUERY 42");
    assert_eq!(a.kind, "kill_query");
    assert_eq!(a.kill_query, Some(42));
    assert_eq!(a.forward_sql, None);
}

#[test]
fn other_kill_forms_are_rejected() {
    rejected("KILL 42");
    rejected("KILL CONNECTION 42");
    // Non-literal ids do not parse → rejected as parse errors (fail closed).
    rejected("KILL QUERY (SELECT 1)");
    rejected("KILL QUERY @id");
}
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mysql kill`
Expected: compile FAILURE — no field `kill_query` on `Allowed`; after adding the field, `KILL QUERY 42` still rejects via the `other =>` arm.

- [x] **Step 3: Implement the classification**

In `src/mysql/classify.rs`:

1. Import `KillType` (extend the `sqlparser::ast` import list).
2. Extend `Allowed` and `allow()`:

```rust
#[derive(Debug, Clone)]
pub struct Allowed {
    pub kind: &'static str,
    /// SQL to forward instead of the client's text (BEGIN is forced to
    /// START TRANSACTION READ ONLY; unbounded SELECTs gain LIMIT max_rows).
    /// None → forward the original bytes.
    pub forward_sql: Option<String>,
    /// `USE <db>`: the session updates its tracked current database with
    /// this value once the server confirms the switch.
    pub use_db: Option<String>,
    /// `KILL QUERY <id>`: the session translates this proxy-issued id to the
    /// real upstream thread id and executes the kill on a side connection.
    /// The statement is NEVER forwarded as-is.
    pub kill_query: Option<u64>,
}

fn allow(kind: &'static str) -> Verdict {
    Verdict::Allow(Allowed {
        kind,
        forward_sql: None,
        use_db: None,
        kill_query: None,
    })
}
```

3. Add `kill_query: None` to the other two `Allowed` literals in this file (the USE arm and the BEGIN arm), and to the LIMIT-injection literal from Task 1.
4. Add the KILL arms immediately before the `other =>` reject arm:

```rust
        // ---- cancel translation ----------------------------------------------
        // The one permitted KILL form. The id is the proxy-issued synthetic
        // connection id; the session maps it to the real upstream thread and
        // executes the kill on a fresh side connection — the client's text
        // never reaches the upstream.
        Statement::Kill {
            modifier: Some(KillType::Query),
            id,
        } => Verdict::Allow(Allowed {
            kind: "kill_query",
            forward_sql: None,
            use_db: None,
            kill_query: Some(*id),
        }),
        Statement::Kill { .. } => reject(
            "kill",
            "only KILL QUERY <proxy-issued-connection-id> is permitted",
        ),
```

5. In `src/mysql/proxy/session.rs`, the two `Allowed` literals in the layer1-off paths gain `kill_query: None`.

- [x] **Step 4: Implement the cancel map, RAII registration, and `exec_ok`**

1. `src/mysql/proxy/mod.rs` — add to `Shared`:

```rust
    /// Synthetic client connection id (HandshakeV10) → real upstream thread
    /// id, for KILL QUERY translation. Registered per connection, removed on
    /// disconnect (RAII).
    pub cancel_map: std::sync::Mutex<std::collections::HashMap<u32, u32>>,
```

and initialize `cancel_map: std::sync::Mutex::new(std::collections::HashMap::new()),` in `Proxy::bind`'s `Shared` literal. Add the guard type:

```rust
/// Removes a cancel-map entry when the connection ends, whatever the exit
/// path (clean QUIT, teardown, guard failure after registration).
pub(crate) struct CancelRegistration {
    shared: Arc<Shared>,
    client_id: u32,
}

impl CancelRegistration {
    pub(crate) fn register(shared: &Arc<Shared>, client_id: u32, upstream_thread: u32) -> Self {
        shared
            .cancel_map
            .lock()
            .expect("cancel_map poisoned")
            .insert(client_id, upstream_thread);
        CancelRegistration {
            shared: shared.clone(),
            client_id,
        }
    }
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        self.shared
            .cancel_map
            .lock()
            .expect("cancel_map poisoned")
            .remove(&self.client_id);
    }
}
```

2. `src/mysql/proxy/client_side.rs` — in `serve_connection`, right after the successful `upstream::connect` match (before `setup_guards`):

```rust
    let _cancel_registration = super::CancelRegistration::register(&shared, thread_id, up.thread_id);
```

3. `src/mysql/proxy/upstream.rs` — add to `impl Upstream` (near `query_rows`):

```rust
    /// Sends one COM_QUERY that must answer with a bare OK or ERR (KILL
    /// QUERY). Returns the response packet so the caller can relay the
    /// authentic bytes; anything else is a protocol violation.
    pub async fn exec_ok(&mut self, sql: &str) -> Result<Packet> {
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(0x03);
        cmd.extend_from_slice(sql.as_bytes());
        self.writer.write_payload(0, &cmd).await?;
        let p = self
            .reader
            .next_packet()
            .await?
            .context("upstream closed on exec_ok")?;
        match p.payload.first() {
            Some(0x00) | Some(0xFF) => Ok(p),
            other => bail!("unexpected exec_ok response tag {other:?}"),
        }
    }
```

- [x] **Step 5: Implement the session-side translation**

In `src/mysql/proxy/session.rs`, at the top of `handle_query`'s `Verdict::Allow(allowed)` arm (before any forwarding):

```rust
                if let Some(client_id) = allowed.kill_query {
                    return self.handle_kill_query(reply_seq, &sql, client_id).await;
                }
```

Add the handler (after `handle_query`):

```rust
    /// KILL QUERY <proxy-issued-id>: translate to the real upstream thread id
    /// and execute on a fresh side connection. The client's statement text is
    /// never forwarded. Unknown ids answer the authentic ER_NO_SUCH_THREAD.
    /// A side-connection failure answers ERR but keeps the session — unlike
    /// the row-cap kill, nothing agent-shieldr owes an interruption to is running.
    async fn handle_kill_query(&mut self, reply_seq: u8, sql: &str, client_id: u64) -> Result<()> {
        let target = u32::try_from(client_id)
            .ok()
            .and_then(|id| {
                self.shared
                    .cancel_map
                    .lock()
                    .expect("cancel_map poisoned")
                    .get(&id)
                    .copied()
            });
        let Some(thread) = target else {
            let mut ev = self.event("rejected");
            ev.sql = Some(sql.to_string());
            ev.kind = Some("kill_query".into());
            ev.reason = Some(format!("unknown connection id {client_id}"));
            self.shared.audit.emit(ev);
            let err = build_err(1094, "HY000", "agent-shieldr: unknown connection id");
            self.client_w.write_payload(reply_seq, &err).await?;
            return Ok(());
        };

        let started = Instant::now();
        let response = async {
            let mut side =
                upstream::connect(&self.shared.settings.upstream, self.upstream.effective_caps)
                    .await?;
            let p = side.exec_ok(&format!("KILL QUERY {thread}")).await?;
            side.quit().await;
            anyhow::Ok(p)
        }
        .await;

        match response {
            Ok(p) => {
                self.client_w.write_payload(reply_seq, &p.payload).await?;
                let mut ev = self.event("statement");
                ev.sql = Some(sql.to_string());
                ev.kind = Some("kill_query".into());
                ev.decision = Some("allow".into());
                ev.reason = Some(format!(
                    "translated client id {client_id} to upstream thread {thread}"
                ));
                ev.duration_ms = Some(started.elapsed().as_millis() as u64);
                self.shared.audit.emit(ev);
                Ok(())
            }
            Err(e) => {
                let mut ev = self.event("rejected");
                ev.sql = Some(sql.to_string());
                ev.kind = Some("kill_query".into());
                ev.reason = Some(format!("cancel side connection failed: {e:#}"));
                self.shared.audit.emit(ev);
                let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
                self.client_w.write_payload(reply_seq, &err).await?;
                Ok(())
            }
        }
    }
```

Add `use super::upstream;` if not already imported in session.rs (check the existing imports — `Upstream` is imported as a type; the module path for `connect` may need `super::upstream`).

Update the two `Shared` test literals in session.rs (`shared_settings_layer1_off_for_test` and `harness_with`) plus the `Shared` literal in `src/mysql/proxy/mod.rs` tests with `cancel_map: std::sync::Mutex::new(std::collections::HashMap::new()),`.

- [x] **Step 6: Write the failing session tests**

```rust
    #[tokio::test]
    async fn kill_query_unknown_id_gets_synthetic_err() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03KILL QUERY 424242"))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1094);

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "unknown-id KILL leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn kill_connection_rejected() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03KILL CONNECTION 42"))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("agent-shieldr"));

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "rejected KILL leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
```

(The known-id translation path opens a real TCP connection to the configured upstream, so it is exercised by Task 5's integration scenario, not the in-memory harness — the audit trail there closes the loop.)

Add an `exec_ok` unit test in `src/mysql/proxy/upstream.rs`'s tests module if one can be built from the existing test scaffolding there; otherwise pin `exec_ok` behavior through a session-level duplex test constructing `Upstream` directly (the session tests already build `Upstream { reader, writer, info, thread_id, effective_caps }` literals):

```rust
    #[tokio::test]
    async fn exec_ok_relays_ok_and_rejects_resultsets() {
        let (mine, mut theirs) = tokio::io::duplex(1 << 16);
        let (r, w) = tokio::io::split(Box::new(mine) as BoxedStream);
        let mut up = Upstream {
            reader: PacketReader::new(r),
            writer: PacketWriter::new(w),
            info: info(),
            thread_id: 9,
            effective_caps: CapabilityFlags::CLIENT_PROTOCOL_41,
        };
        let task = tokio::spawn(async move {
            let cmd = read_packet(&mut theirs).await;
            assert_eq!(&cmd[..], b"\x03KILL QUERY 7");
            theirs
                .write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
                .await
                .unwrap();
        });
        let p = up.exec_ok("KILL QUERY 7").await.unwrap();
        assert_eq!(p.payload[0], 0x00);
        task.await.unwrap();
    }
```

- [x] **Step 7: Run to verify pass**

Run: `cargo test --lib && cargo test --test classifier_mysql && just lint`
Expected: PASS, clean lint.
Then (session surface touched): `cargo test --test integration_mysql -- --test-threads=1`
Expected: all pass (KILL is a new path; existing scenarios never issue it).

- [x] **Step 8: Commit**

```bash
git add src/mysql/classify.rs src/mysql/proxy/mod.rs src/mysql/proxy/client_side.rs src/mysql/proxy/upstream.rs src/mysql/proxy/session.rs tests/classifier_mysql.rs
git commit -m "feat: cancel map + KILL QUERY translation on a side connection"
```

---

### Task 3: Layer B — runtime row cap in both relay paths

A row counter in both relay loops: when a row would exceed `max_rows`, the session kills its own upstream query on a side connection, drains the in-flight response without forwarding, answers the client with one synthetic ERR (1317, `70100`), and survives. Side-connection failure tears down (a runaway query is never left unattended). The M5 startup warning leaves config.rs.

**Files:**
- Modify: `src/mysql/proxy/session.rs` (`Relayed.capped`, cap checks in both loops, `cap_overflow`, audit reason, test-only side-kill skip, tests)
- Modify: `src/config.rs` (remove the M5 `tracing::warn!`)

**Interfaces:**
- Consumes: `upstream::connect`, `Upstream::query_rows` (OK-only aware), `Upstream.thread_id`, `Settings.max_rows`.
- Produces: `Relayed { rows, server_err, masked, capped: bool }`; `relay_masked_rows(...) -> Result<(u64, bool, bool)>` (rows, server_err, capped). Audit: capped statements carry `reason: "row cap exceeded; upstream canceled"` (PG-parity string) with `rows` = the cap. Client ERR: code 1317, SQLSTATE `70100`, message `agent-shieldr: row cap (<max>) exceeded; upstream query canceled`.

- [x] **Step 1: Write the failing tests**

Add a settings/harness variant and the tests to session.rs's tests module:

```rust
    /// Like `harness()`, but with a small row cap and the side-kill skipped
    /// (the in-memory harness has no real upstream to open a side connection
    /// to; the drain + synthetic-ERR mechanics are what these tests pin).
    fn harness_with_cap(max_rows: i64) -> (Session, DuplexStream, DuplexStream) {
        let mut settings = test_settings();
        settings.max_rows = max_rows;
        let (mut session, client, up) = harness_with(settings, AuditHandle::disabled());
        session.skip_side_kill_for_test();
        (session, client, up)
    }

    #[tokio::test]
    async fn runtime_cap_stops_rows_and_errs_with_correct_seq() {
        let (session, mut client, mut up) = harness_with_cap(2);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT id FROM t LIMIT 5"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        for (i, r) in [b"a", b"b", b"c", b"d"].iter().enumerate() {
            up.write_all(&packet(4 + i as u8, &[0x01, r[0]])).await.unwrap();
        }
        up.write_all(&packet(8, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, vec![0x01, b'a']);
        assert_eq!(read_packet(&mut client).await, vec![0x01, b'b']);
        // Row 3 hits the cap: the client gets ONE synthetic ERR at the seq it
        // expects next (the packet that was not forwarded carried seq 6).
        let (seq, err) = read_packet_with_seq(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1317);
        assert!(String::from_utf8_lossy(&err).contains("row cap"));
        assert_eq!(seq, 6);

        // The session survives and serves the next statement.
        client
            .write_all(&packet(0, b"\x03SELECT 1 LIMIT 1"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn runtime_cap_drains_split_overflow_row() {
        let (session, mut client, mut up) = harness_with_cap(1);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT id FROM t LIMIT 5"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &[0x01, b'a'])).await.unwrap();
        // Row 2 overflows AND is split: its continuation must be drained, not
        // mistaken for the terminating EOF.
        let big = vec![0x30u8; MAX_PAYLOAD];
        up.write_all(&packet(5, &big)).await.unwrap();
        up.write_all(&packet(6, &[0x30, 0x30])).await.unwrap(); // continuation
        up.write_all(&packet(7, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, vec![0x01, b'a']);
        let (_, err) = read_packet_with_seq(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1317);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn masked_resultset_cap_never_leaks_and_errs() {
        // Masked + capped: rows under the cap are rewritten, the overflowing
        // row is discarded (never forwarded in any form), then one ERR.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let mut settings = test_settings();
        settings.max_rows = 1;
        settings.masks = crate::masking::MaskRule::parse_list("t.email:redact").unwrap();
        let (mut session, mut client, mut up) = harness_with(settings, audit.clone());
        session.skip_side_kill_for_test();
        session.catalog_known_relation_for_test("d", "t");
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM t LIMIT 5"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(2, &coldef_payload("d", "t", "email", "email")))
            .await
            .unwrap();
        up.write_all(&packet(3, &[0xFE, 0, 0, 0x02, 0])).await.unwrap();
        up.write_all(&packet(4, &[0x05, b'a', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(5, &[0x05, b'b', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(6, &[0xFE, 0, 0, 0x02, 0])).await.unwrap();

        let _ = read_packet(&mut client).await; // colcount
        let _ = read_packet(&mut client).await; // coldef
        let _ = read_packet(&mut client).await; // eof
        let row1 = read_packet(&mut client).await;
        assert_eq!(&row1[1..], b"[MASKED]");
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1317);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let stmt = contents
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap())
            .find(|e| e.event == "statement")
            .expect("statement event");
        assert_eq!(
            stmt.reason.as_deref(),
            Some("row cap exceeded; upstream canceled")
        );
        assert_eq!(stmt.rows, Some(1));
        assert!(stmt.masked.is_some());
    }
```

NOTE for the implementer: `coldef_payload(...)` and `catalog_known_relation_for_test(...)` are the M4 test helpers already present in this tests module (they were added by the M4 masked-relay tests — reuse them exactly; if the names differ, adapt these tests to the existing helpers rather than inventing new ones).

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::session cap`
Expected: compile FAILURE first (`skip_side_kill_for_test` missing), then behavioral failures — rows 3+ are forwarded and no ERR arrives (tests hang/assert-fail).

- [x] **Step 3: Implement the cap**

In `src/mysql/proxy/session.rs`:

1. `Relayed` gains `capped: bool`; every existing `Relayed { ... }` literal gains `capped: false` except the two new cap returns below.
2. `Session` gains the test seam:

```rust
    /// Test-only: the in-memory harness has no real upstream for the cap's
    /// side connection; the drain/ERR mechanics are testable without it.
    #[cfg(test)]
    skip_side_kill: bool,
```

initialize `#[cfg(test)] skip_side_kill: false` in `Session::new` (use a struct-update-free literal: add the field under `#[cfg(test)]` in the constructor too), and:

```rust
    #[cfg(test)]
    fn skip_side_kill_for_test(&mut self) {
        self.skip_side_kill = true;
    }

    fn should_side_kill(&self) -> bool {
        #[cfg(test)]
        {
            !self.skip_side_kill
        }
        #[cfg(not(test))]
        {
            true
        }
    }
```

3. The overflow routine:

```rust
    /// Row cap hit: kill our own upstream query on a fresh side connection,
    /// drain the in-flight response without forwarding (the query may also
    /// have completed naturally — the drain handles both), and answer the
    /// client with one synthetic ERR. The session survives. Side-connection
    /// failure tears down: a runaway query is never left running (fail
    /// closed). `mid_split` seeds the drain when the overflowing row's own
    /// continuation packets are still in flight.
    async fn cap_overflow(&mut self, err_seq: u8, mid_split: bool) -> Result<()> {
        if self.should_side_kill() {
            let thread = self.upstream.thread_id;
            let mut side =
                upstream::connect(&self.shared.settings.upstream, self.upstream.effective_caps)
                    .await
                    .context("row-cap cancel connection")?;
            side.query_rows(&format!("KILL QUERY {thread}"))
                .await
                .context("row-cap KILL QUERY")?;
            side.quit().await;
        }
        let mut continued = mid_split;
        loop {
            let p = self
                .upstream
                .reader
                .next_packet()
                .await?
                .context("upstream closed during cap drain")?;
            let was_continuation = continued;
            continued = p.payload.len() == MAX_PAYLOAD;
            if was_continuation {
                continue;
            }
            if is_eof(&p.payload) {
                if eof_status(&p.payload) & SERVER_MORE_RESULTS_EXISTS != 0 {
                    bail!("unexpected multi-result response");
                }
                break;
            }
            if p.payload.first() == Some(&0xFF) {
                break; // the interrupted query's own ERR — consumed, not relayed
            }
        }
        let max = self.shared.settings.max_rows;
        let err = build_err(
            1317,
            "70100",
            &format!("agent-shieldr: row cap ({max}) exceeded; upstream query canceled"),
        );
        self.client_w.write_payload(err_seq, &err).await?;
        Ok(())
    }
```

4. Verbatim Rows arm — before `rows += 1; self.client_w.forward(&p).await?;`:

```rust
                    if rows >= self.shared.settings.max_rows as u64 {
                        // `p` (the overflowing row) is consumed, not forwarded;
                        // the client's next expected seq is exactly p.seq.
                        self.cap_overflow(p.seq, p.payload.len() == MAX_PAYLOAD)
                            .await?;
                        return Ok(Relayed {
                            rows,
                            server_err: false,
                            masked: None,
                            capped: true,
                        });
                    }
```

5. Masked path — change `relay_masked_rows`'s signature to `-> Result<(u64, bool, bool)>` (rows, server_err, capped); its two existing returns become `(rows, false, false)` / `(rows, true, false)`; before `rows += 1`:

```rust
            if rows >= self.shared.settings.max_rows as u64 {
                // The overflowing logical row is fully reassembled (no split
                // state) and discarded unrewritten — it never reaches the wire.
                self.cap_overflow(seq, false).await?;
                return Ok((rows, false, true));
            }
```

and the caller in `relay_response` unpacks the third element into `Relayed { capped, .. }`:

```rust
                                let (rows, server_err, capped) =
                                    self.relay_masked_rows(&set, &enc, next_seq).await?;
                                return Ok(Relayed {
                                    rows,
                                    server_err,
                                    masked: Some(masked_columns(&set, rows)),
                                    capped,
                                });
```

6. Audit: in `handle_query`'s and `handle_stmt_execute`'s success arms, after `ev.rows = ...`:

```rust
                        if relayed.capped {
                            ev.reason = Some("row cap exceeded; upstream canceled".into());
                        }
```

7. Import `upstream` module if Task 2 didn't already (`use super::upstream;`).
8. `src/config.rs`: delete the `tracing::warn!("MySQL engine: row caps are not enforced yet (spec milestone M5)");` line (keep the `allow_copy_to` bail and the `if engine == Engine::MySql` block if the bail remains its only content).

- [x] **Step 4: Run to verify pass**

Run: `cargo test --lib && just lint`
Expected: PASS (all pre-existing session tests unaffected: default `test_settings` cap is 1000, far above any scripted resultset), clean lint.

- [x] **Step 5: Run the MySQL integration suite (relay surface touched)**

Run: `cargo test --test integration_mysql -- --test-threads=1`
Expected: all pass (seeded tables are far below 1000 rows; the M3/M4 scenarios never hit the cap).

- [x] **Step 6: Commit**

```bash
git add src/mysql/proxy/session.rs src/config.rs
git commit -m "feat: runtime row cap with side-connection KILL and drain on both relay paths"
```

---

### Task 4: M4 test-debt — masked-relay unit coverage + catalog-refresh-failure audit

The M4 final review deferred masked-path unit tests to this milestone (the cap work just touched the same loop) and asked for an audit event when the between-commands catalog refresh fails (today it tears down silently).

**Files:**
- Modify: `src/mysql/proxy/session.rs` (one audit wrap + tests only)

**Interfaces:**
- Consumes: existing M4 helpers in the tests module (`coldef_payload`, `catalog_known_relation_for_test`, masked-scenario scaffolding — reuse, do not reinvent).
- Produces: an `event: "protocol_violation"` audit with `reason` containing `"catalog refresh failed"` on refresh failure, before teardown.

- [x] **Step 1: Wire the refresh-failure audit**

In `Session::run`, the between-commands refresh currently propagates errors bare (`super::populate_catalog(...).await?`). Wrap it:

```rust
                if let Err(e) = super::populate_catalog(&mut self.upstream, &self.shared.catalog).await
                {
                    let mut ev = self.event("protocol_violation");
                    ev.reason = Some(format!("catalog refresh failed: {e:#}"));
                    self.shared.audit.emit(ev);
                    return Err(e);
                }
```

(Adapt to the exact call shape at the refresh site — only the error path changes; success behavior is untouched.)

- [x] **Step 2: Write the tests**

Four masked-relay tests + one refresh-failure test. Reuse the M4 masked-test scaffolding (mask rule `t.email:redact`, known relation `d.t`, `coldef_payload`). All are structured like the existing masked tests; the new assertions are the point:

1. `masked_split_row_is_reassembled_and_rewritten`: one text row whose payload is `MAX_PAYLOAD` bytes (a lenenc string filling the packet) + a continuation packet; assert the client receives ONE rewritten row (`[MASKED]`) followed by the EOF — and, via `read_packet_with_seq`, that the row and EOF seqs are consecutive.
2. `masked_row_over_command_cap_tears_down`: script a row split into two `MAX_PAYLOAD` packets + remainder (total > `MAX_COMMAND_LEN`); assert the session task returns `Err` (teardown) and the client never receives a row.
3. `masked_multi_row_seq_continuity`: three maskable rows; read every client packet with `read_packet_with_seq` and assert the full sequence (colcount, coldef, EOF, 3 rewritten rows, EOF) is gapless.
4. `masked_mid_resultset_err_forwarded_and_session_survives`: two rows then a mid-resultset ERR packet from upstream; assert both rewritten rows arrive, then the ERR (first byte 0xFF, its seq continues the sequence), and the session serves a following statement.
5. `catalog_refresh_failure_audits_then_tears_down`: masked scenario against an UNKNOWN relation (sets the refresh flag; the resultset masks by-name), then send a second command; script the upstream to answer the refresh's first snapshot query with an ERR packet; assert the session task returns `Err` and the audit file contains a `protocol_violation` event whose reason contains `"catalog refresh failed"`.

Write each test in full in the file (they follow the masked-cap test in Task 3 structurally; every scripted packet and assertion explicit — no helpers beyond the existing ones).

- [x] **Step 3: Run to verify (RED for the audit test, GREEN after Step 1; the four relay tests should pass against existing M4 code — if any fails, STOP: that is a real M4 bug, report it rather than adjusting the test)**

Run: `cargo test --lib mysql::proxy::session masked && cargo test --lib mysql::proxy::session catalog_refresh`
Expected: PASS after Step 1. Then `just lint && just test-unit` — PASS.

- [x] **Step 4: Commit**

```bash
git add src/mysql/proxy/session.rs
git commit -m "test: masked-relay seq/split/cap/mid-ERR coverage; audit catalog-refresh failure"
```

---

### Task 5: Integration gate — cap invariants + cancel translation (both images)

The M5 milestone gate: runtime cap, injected LIMIT, and client cancel translation proven against real MySQL 8.0 and MariaDB 10.6 on both protocols.

**Files:**
- Modify: `tests/integration_mysql.rs`

**Interfaces:**
- Consumes: existing harness (`start_env(server, mutate)`, `direct`, `through_proxy`, `read_audit`); `mysql_async::Conn::id()`.
- Produces: the M5 gate evidence.

- [x] **Step 1: Write the scenarios**

```rust
async fn seed_big_table(admin: &mut mysql_async::Conn, rows: usize) {
    admin
        .query_drop("CREATE TABLE big (id INT PRIMARY KEY, email TEXT)")
        .await
        .unwrap();
    // Batched inserts keep container round-trips low.
    for chunk in (0..rows).collect::<Vec<_>>().chunks(100) {
        let values: Vec<String> = chunk
            .iter()
            .map(|i| format!("({i}, 'u{i}@x.io')"))
            .collect();
        admin
            .query_drop(format!("INSERT INTO big VALUES {}", values.join(",")))
            .await
            .unwrap();
    }
}

async fn scenario_row_cap(server: Server) {
    let env = start_env(server, |s| s.max_rows = 50).await;
    let mut admin = direct(&env).await;
    seed_big_table(&mut admin, 300).await;

    let mut agent = through_proxy(&env).await;

    // Unbounded SELECT: layer A injects LIMIT 50 → exactly 50 rows, no error.
    let rows: Vec<i64> = agent.query("SELECT id FROM big ORDER BY id").await.unwrap();
    assert_eq!(rows.len(), 50);

    // Bounded under the cap: untouched.
    let rows: Vec<i64> = agent
        .query("SELECT id FROM big ORDER BY id LIMIT 10")
        .await
        .unwrap();
    assert_eq!(rows.len(), 10);

    // Bounded ABOVE the cap: layer B fires — the query errors with the cap
    // message and the session survives.
    let err = agent
        .query_drop("SELECT id FROM big ORDER BY id LIMIT 200")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("row cap"), "got: {err}");
    let one: Vec<i64> = agent.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.sql_forwarded
                .as_deref()
                .map(|s| s.ends_with("LIMIT 50"))
                .unwrap_or(false)),
        "layer-A injected LIMIT missing from audit: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.reason.as_deref() == Some("row cap exceeded; upstream canceled")
            && e.rows == Some(50)),
        "capped statement audit missing: {events:?}"
    );
}

async fn scenario_prepared_row_cap(server: Server) {
    let env = start_env(server, |s| s.max_rows = 50).await;
    let mut admin = direct(&env).await;
    seed_big_table(&mut admin, 300).await;

    let mut agent = through_proxy(&env).await;

    // Prepared unbounded SELECT: rewritten at COM_STMT_PREPARE → 50 rows.
    let rows: Vec<i64> = agent
        .exec("SELECT id FROM big WHERE id >= ? ORDER BY id", (0,))
        .await
        .unwrap();
    assert_eq!(rows.len(), 50);

    // Prepared bounded-above-cap: the runtime cap fires on the binary path.
    let err = agent
        .exec_drop("SELECT id FROM big WHERE id >= ? ORDER BY id LIMIT 200", (0,))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("row cap"), "got: {err}");
    let one: Vec<i64> = agent.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "prepare"
            && e.sql_forwarded
                .as_deref()
                .map(|s| s.ends_with("LIMIT 50"))
                .unwrap_or(false)),
        "rewritten prepare audit missing: {events:?}"
    );
}

async fn scenario_masked_and_capped(server: Server) {
    let env = start_env(server, |s| {
        s.max_rows = 50;
        s.masks = agent_shieldr::masking::MaskRule::parse_list("big.email:redact").unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    seed_big_table(&mut admin, 300).await;

    let mut agent = through_proxy(&env).await;
    let err = agent
        .query_drop("SELECT id, email FROM big ORDER BY id LIMIT 200")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("row cap"), "got: {err}");

    let events = read_audit(&env).await;
    let capped = events
        .iter()
        .find(|e| e.event == "statement"
            && e.reason.as_deref() == Some("row cap exceeded; upstream canceled"))
        .expect("capped statement event");
    assert_eq!(capped.rows, Some(50));
    let masked = capped.masked.as_ref().expect("masked columns on capped stmt");
    assert!(masked.iter().any(|c| c.column.ends_with("big.email")
        && c.strategy == "redact"
        && c.fields == 50));
}

async fn scenario_kill_translation(server: Server) {
    let env = start_env(server, |_| {}).await;

    let conn1 = through_proxy(&env).await;
    let conn1_id = conn1.id(); // the proxy's synthetic HandshakeV10 id
    let mut conn2 = through_proxy(&env).await;

    // Known id: translated onto a side connection. Killing an idle query is
    // a no-op OK on both servers — deterministic without racing a slow query.
    conn2
        .query_drop(format!("KILL QUERY {conn1_id}"))
        .await
        .unwrap();

    // conn1 is unharmed (KILL QUERY interrupts a statement, not the session).
    let mut conn1 = conn1;
    let one: Vec<i64> = conn1.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);

    // Unknown id → authentic ER_NO_SUCH_THREAD-style refusal, never forwarded.
    let err = conn2.query_drop("KILL QUERY 999999999").await.unwrap_err();
    assert!(err.to_string().contains("unknown connection id"), "got: {err}");

    // Every other KILL form is rejected.
    for sql in [
        format!("KILL CONNECTION {conn1_id}"),
        format!("KILL {conn1_id}"),
    ] {
        let err = conn2.query_drop(sql.as_str()).await.unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{sql}: {err}");
    }

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.kind.as_deref() == Some("kill_query")
            && e.reason
                .as_deref()
                .map(|r| r.contains("translated client id"))
                .unwrap_or(false)),
        "kill_query translation audit missing: {events:?}"
    );
}
```

Wrappers (next to the existing pairs): `mysql_row_cap` / `mariadb_row_cap`, `mysql_prepared_row_cap` / `mariadb_prepared_row_cap`, `mysql_masked_and_capped` / `mariadb_masked_and_capped`, `mysql_kill_translation` / `mariadb_kill_translation` — each `#[tokio::test]` calling the scenario with `Server::MySql` / `Server::MariaDb`.

Check the harness's `mutate` signature: `start_env(server, |s| ...)` mutates `Settings` — `s.masks` is `Vec<MaskRule>` (M4 established the construction; follow the M4 masking scenarios' exact style for the masks line and imports).

- [x] **Step 2: Run the new scenarios (Docker required)**

Run: `cargo test --test integration_mysql row_cap -- --test-threads=1 && cargo test --test integration_mysql kill_translation -- --test-threads=1 && cargo test --test integration_mysql masked_and_capped -- --test-threads=1`
Expected: 8/8 PASS across both images. If `kill_translation` fails on the no-op-OK assumption for either server, capture the exact server error and STOP (report; do not weaken the assertion silently).

- [x] **Step 3: Full non-doc gate**

Run: `just lint && just test-unit && cargo test --test integration_mysql -- --test-threads=1`
Expected: everything green, no regressions.

- [x] **Step 4: Commit**

```bash
git add tests/integration_mysql.rs
git commit -m "test: M5 gate — runtime cap, injected LIMIT, masked+capped, KILL translation"
```

---

### Task 6: Record M5 decisions + module docs + full-suite gate

**Files:**
- Modify: `DECISIONS.md` (new "MySQL engine (M5)" section after the M4 section, before "Roadmap: next database targets")
- Modify: `src/mysql/mod.rs` (module-doc scope line)
- Modify: `docs/superpowers/plans/2026-07-14-mysql-m5-row-caps-cancel.md` (check off tasks)

- [x] **Step 1: Add the DECISIONS.md section**

Insert after the "## MySQL engine (M4)" section:

```markdown
## MySQL engine (M5)

- **LIMIT injection covers exactly the unbounded top-level SELECT.** Any
  existing LIMIT — however large, including `LIMIT <offset>, <count>` and
  parameterized `LIMIT ?` — is left untouched and enforced by the runtime
  cap instead (PG-engine split carried over). The rewrite deparses the whole
  statement via sqlparser's Display; `?` placeholders survive unchanged.
- **The prepare fence admits exactly the select rewrite.** M3 rejected every
  rewritten verdict at COM_STMT_PREPARE; a LIMIT-injected SELECT is now
  prepared with the REWRITTEN text (the statement the server compiles is the
  one policy approved). BEGIN/USE remain non-preparable — their rewrite and
  state-tracking semantics cannot be honored through PREPARE/EXECUTE.
- **Cancel translation is a strict allowlist of one form.**
  `KILL QUERY <integer>` where the integer is a proxy-issued HandshakeV10
  connection id, looked up in a process-wide cancel map (synthetic id →
  upstream thread id, registered per connection, RAII-removed on
  disconnect). Unknown ids answer ER_NO_SUCH_THREAD (1094) and never reach
  upstream. `KILL <id>`, `KILL CONNECTION <id>`, and non-literal arguments
  are rejected. The translated kill executes on a fresh side connection that
  runs exactly one proxy-built statement (no session guards needed — no
  client bytes ever touch it).
- **Runtime cap semantics: kill, drain, one ERR, session survives.** On
  overflow the session kills its own upstream thread's query on a side
  connection, drains the in-flight response to its terminating EOF/ERR
  without forwarding (the query may equally have completed naturally — the
  drain absorbs both outcomes, including the overflowing row's own split
  continuations), then answers the client with one synthetic ERR 1317
  (`70100`, the authentic ER_QUERY_INTERRUPTED). The audit statement carries
  the PG-parity reason `row cap exceeded; upstream canceled` with rows = the
  cap. Masked resultsets discard the overflowing row unrewritten — it never
  reaches the wire in any form.
- **Side-connection failure is asymmetric by design.** The row-cap kill
  fails closed (session teardown — a runaway query agent-shieldr started
  streaming must never be left unattended); a client-initiated KILL QUERY
  failure answers ERR and keeps the session (the target query is the
  client's own, and nothing agent-shieldr owes an interruption to is running).
- **Catalog-refresh failure now audits** (`protocol_violation`, reason
  `catalog refresh failed: …`) before the fail-closed teardown recorded in
  the M4 section.
```

- [x] **Step 2: Update the module doc**

`src/mysql/mod.rs` scope line becomes:

```rust
//! M5 scope: full classifier, session read-only guard, deny-tables, prepared
//! statements (COM_STMT_*), column masking (text + binary resultsets),
//! two-layer row caps + KILL QUERY cancel translation, audit. Remaining:
//! M6 polish (docs, engine-aware check/init, demo, release matrix).
```

(Adjust surrounding sentence flow to match the file.)

- [x] **Step 3: Full-suite gate (the M5 gate)**

Run: `just lint && just test`
Expected: all suites green (supabase_live ignored as always). This is the M5 milestone gate.

- [x] **Step 4: Check off this plan's tasks and commit**

```bash
git add DECISIONS.md src/mysql/mod.rs docs/superpowers/plans/2026-07-14-mysql-m5-row-caps-cancel.md
git commit -m "docs: record M5 row-cap and cancellation decisions; update module scope docs"
```
