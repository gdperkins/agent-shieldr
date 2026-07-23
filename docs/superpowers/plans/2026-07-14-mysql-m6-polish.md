# MySQL/MariaDB M6 — Polish + Final Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the MySQL/MariaDB parity project (M1→M6). Unify the audit vocabulary so `agent-shieldr log` colorizes MySQL events, harden cross-session KILL ids, document the engine in README + ARCHITECTURE at parity with PostgreSQL, ship a MySQL demo, and gate the full three-database matrix in CI — leaving the engine shippable with no new capability surface.

**Architecture:** Almost entirely polish. Two small code changes: (1) the MySQL engine's audit `decision` strings move from present-tense (`"allow"/"reject"`) to the past-tense vocabulary the shared `audit/viewer.rs` and the PG engine already use (`"allowed"/"rewritten"/"rejected"`), and every MySQL reject path sets `decision`; a shared `degraded_to_null` suffix is reworded to be protocol-accurate in both engines. (2) The synthetic MySQL connection id handed to clients in HandshakeV10 becomes a random nonzero `u32` instead of a sequential counter, so a client cannot cancel another client's query by enumerating ids. Everything else is docs, a demo script, and CI config. `agent-shieldr check`/`init` are **already** engine-aware (verified) — that work is test coverage + docs only.

**Tech Stack:** Rust, tokio. No new dependencies (`rand` 0.8 already a dep; the flate2 `zlib-rs` pin for musl already in Cargo.toml).

**Spec:** `docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md` — M6 milestone (line 353-355): "polish — README/ARCHITECTURE updates (per-engine sections), DECISIONS.md entries, check/init engine-awareness, demo script variant, musl build, full three-database matrix green." Deferred-items context: the project memory `mysql-m6-deferred-items` enumerates the audit-polish batch and the cross-session KILL hardening this plan implements.

**Verified current-state facts** (checked against the codebase at merge-base `813b876`; trust these):

- **`agent-shieldr check` is already engine-aware** — `src/main.rs:148-244` has both `Engine::MySql` (dispatches to `mysql::proxy::preflight::snapshot`) and `Engine::Postgres` branches. `agent-shieldr run` likewise (`main.rs:46-70`). No wiring needed; M6 adds test coverage + docs.
- **`agent-shieldr init`** (`main.rs:244-257`) writes the static `config::INIT_TEMPLATE` (`src/config.rs`), which is PostgreSQL-flavored. Engine-agnostic file write; M6 adds a MySQL example line to the template's comments.
- **Audit vocabulary mismatch (confirmed):** `src/audit/viewer.rs:45-56` `format_event` colorizes `decision` values `"allowed"`→green, `"rewritten"`→yellow, `"rejected"`→red; anything else falls through to an event-name match (only `connect`/`disconnect`/`mask_summary` are special) then `other.normal()` (uncolored). The PG engine emits `"allowed"/"rewritten"/"rejected"` (`src/pg/proxy/session.rs:364,1005-1008,1079-1082,1149,1170,1228`). The MySQL engine emits `"allow"` (statement/prepare/execute/kill success: `src/mysql/proxy/session.rs:252,287,378,445,561,570,683`) and `"reject"` (`session.rs:345,523`), and several MySQL reject paths set no `decision` at all (`session.rs:231` non-UTF-8 init_db, `session.rs:293` `reject_command`, `session.rs:418` unknown KILL id, `session.rs:454` KILL side-conn failure, plus other `self.event("rejected")` sites). So all MySQL events render uncolored today.
- **PG rewritten-vs-allowed rule** (`pg/proxy/session.rs:1005-1008`): `decision = if rewritten { "rewritten" } else { "allowed" }`. The MySQL statement/prepare paths set `ev.sql_forwarded = allowed.forward_sql.clone()` (may be `None`), so `forward_sql.is_some()` is the exact "was rewritten" signal (BEGIN→START TRANSACTION READ ONLY; layer-A LIMIT injection).
- **`degraded_to_null` suffix** is the byte-identical string `" (degraded_to_null: non-text binary column)"` in both `src/mysql/proxy/session.rs:1079` and `src/pg/proxy/session.rs:1131`. No test asserts it (grep-verified). It is inaccurate on the text protocol (a degraded column is non-*string*, not necessarily "binary").
- **`mask_summary` on abnormal teardown:** both engines emit it only on clean exit (MySQL `session.rs:170,197`; PG `session.rs:198`). Kept as-is (see Task 1 note — deferred, deny-by-default toward less scope; per-statement `masked` entries preserve the trail up to a failure).
- **Synthetic connection id:** `src/mysql/proxy/client_side.rs:17` `static NEXT_THREAD_ID: AtomicU32 = AtomicU32::new(1000)`, `:54` `NEXT_THREAD_ID.fetch_add(1, Ordering::Relaxed)`. Used only here (grep-verified: lines 13,17,54 in this file only). `rand::Rng` already imported (`:11`). The id is passed to `build_server_handshake` (`:56`) and `CancelRegistration::register` (`:91`, `src/mysql/proxy/mod.rs:71`). The integration KILL scenario reads the real handshake id via `mysql_async` `Conn::id()`, so it is robust to the id scheme.
- **CI** (`.github/workflows/ci.yml`): the `test` job pre-pulls `postgres:16-alpine` + pooler + supabase images and runs `cargo test --lib`, `--test classifier`, `--test integration`, `--test pooler`, `--test supabase_engine` — **no** `mysql:8.0`/`mariadb:10.6` pull and **no** `classifier_mysql`/`integration_mysql`. `build-musl` job exists and builds the whole crate (engine-agnostic, MySQL included).
- **Demo:** `scripts/demo.sh` is PostgreSQL-only; `just demo` runs it. `just build-musl` exists.
- **README.md / ARCHITECTURE.md** are PostgreSQL-only (README line 3 banner, line 209 "PostgreSQL only" limitation; ARCHITECTURE is pg_query/extended-protocol centric). No per-engine sections.

## Global Constraints

- `pg_query` for **PostgreSQL** classification; `sqlparser-rs` only in `src/mysql/` (scoped exception, DECISIONS.md "MySQL engine (M1)").
- `postgres-protocol` never touches the MySQL path; `mysql_async` is a dev-dependency test client only.
- No new dependencies. No telemetry, no network calls other than to the upstream database.
- Deny-by-default: this is the FINAL milestone — resist new capability. Where research shows a scope item is already satisfied, the task is tests + docs only.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` at every commit.
- Keep the full suite green at every commit: code tasks gate on `just lint && just test-unit`; tasks touching audit/relay also run `cargo test --test integration_mysql -- --test-threads=1` (Docker with `mysql:8.0` + `mariadb:10.6` pre-pulled); the final task runs `just lint && just test`.
- Conventional commits (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- Any audit-string change must keep MySQL and PostgreSQL emitting the SAME shared vocabulary (the viewer is one shared consumer).

---

### Task 1: Unify the audit `decision` vocabulary + reject-decision + degraded wording

Move the MySQL engine onto the shared past-tense `decision` vocabulary (`"allowed"`/`"rewritten"`/`"rejected"`) so `agent-shieldr log` colorizes MySQL events identically to PG, ensure every MySQL reject path sets `decision`, and reword the shared `degraded_to_null` suffix to be protocol-accurate in both engines. `mask_summary`-on-teardown stays deferred (PG parity; documented in Task 7's DECISIONS entry).

**Files:**
- Modify: `src/mysql/proxy/session.rs` (all `decision` emit sites + the degraded suffix + unit-test assertions)
- Modify: `src/pg/proxy/session.rs` (degraded suffix wording only)
- Modify: `tests/integration_mysql.rs` (one assertion: `Some("allow")` → `Some("allowed")`)

**Interfaces:**
- Consumes: `AuditEvent.decision: Option<String>`, the viewer's `format_event`.
- Produces: MySQL audit events whose `decision` is one of `"allowed"`/`"rewritten"`/`"rejected"` — no behavioral change beyond the audit-string values.

- [x] **Step 1: Write/adjust the failing unit test for statement decision strings**

Add to the `tests` module in `src/mysql/proxy/session.rs` (near the other audit-reading tests):

```rust
    #[tokio::test]
    async fn statement_decisions_use_shared_vocabulary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) = harness_with_audit(audit.clone());
        let handle = tokio::spawn(session.run());

        // An unbounded SELECT is LIMIT-injected → forward_sql set → "rewritten".
        client.write_all(&packet(0, b"\x03SELECT id FROM t")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03SELECT id FROM t LIMIT 1000");
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // A rejected write → "rejected".
        client
            .write_all(&packet(0, b"\x03INSERT INTO t VALUES (1)"))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let events: Vec<AuditEvent> = contents
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let stmt = events
            .iter()
            .find(|e| e.event == "statement" && e.sql.as_deref() == Some("SELECT id FROM t"))
            .expect("statement event");
        assert_eq!(stmt.decision.as_deref(), Some("rewritten"));
        let rej = events
            .iter()
            .find(|e| e.event == "rejected" && e.sql.as_deref().map(|s| s.starts_with("INSERT")).unwrap_or(false))
            .expect("rejected event");
        assert_eq!(rej.decision.as_deref(), Some("rejected"));
    }
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::session::tests::statement_decisions_use_shared_vocabulary`
Expected: FAIL — the statement decision is `"allow"` (not `"rewritten"`) and the rejected event's `decision` is `None`.

- [x] **Step 3: Apply the vocabulary transform in `src/mysql/proxy/session.rs`**

Change every statement/prepare/execute/kill-success audit emit from the fixed `ev.decision = Some("allow".into());` to the rewritten-aware form where `forward_sql` exists, and the plain `"allowed"` form otherwise. Concretely:

- `handle_init_db` (currently line ~252): replace `ev.decision = Some("allow".into());` with `ev.decision = Some("allowed".into());` (no forward_sql on this path).
- `handle_reset_connection` (~287): replace with `ev.decision = Some("allowed".into());`.
- `handle_query` statement success (~378): replace `ev.decision = Some("allow".into());` with:

```rust
                        ev.decision = Some(if allowed.forward_sql.is_some() {
                            "rewritten".into()
                        } else {
                            "allowed".into()
                        });
```

- `handle_stmt_prepare` `Prepared` arm (~561) and `ServerErr` arm (~570): replace each `ev.decision = Some("allow".into());` with the same `if allowed.forward_sql.is_some() { "rewritten" } else { "allowed" }` form shown above.
- `handle_stmt_execute` statement success (~683): replace with `ev.decision = Some("allowed".into());` (execute forwards the already-prepared statement; no per-execute rewrite).
- `handle_kill_query` success (~445): replace with `ev.decision = Some("allowed".into());`.

Then set `decision` on every reject path that lacks it, and change the two `"reject"` sites to `"rejected"`:

- `handle_init_db` non-UTF-8 (~231): after `ev.reason = Some(...)`, add `ev.decision = Some("rejected".into());`.
- `reject_command` (~293): after `ev.reason = Some(...)`, add `ev.decision = Some("rejected".into());`.
- `handle_query` reject (~345): change `ev.decision = Some("reject".into());` to `ev.decision = Some("rejected".into());`.
- `handle_stmt_prepare` reject (~523): change `ev.decision = Some("reject".into());` to `ev.decision = Some("rejected".into());`.
- `handle_kill_query` unknown-id (~418) and side-conn-failure (~454): add `ev.decision = Some("rejected".into());` after each `ev.reason = ...`.
- Any remaining `self.event("rejected")` site in this file that sets `reason` but not `decision`: add `ev.decision = Some("rejected".into());`. Find them all with: `grep -n 'event("rejected")' src/mysql/proxy/session.rs` and confirm each subsequent emit sets `decision`.

- [x] **Step 4: Reword the shared degraded suffix in BOTH engines**

In `src/mysql/proxy/session.rs:1079` and `src/pg/proxy/session.rs:1131`, change:

```rust
                strategy.push_str(" (degraded_to_null: non-text binary column)");
```

to:

```rust
                strategy.push_str(" (degraded_to_null: non-string column)");
```

- [x] **Step 5: Update the integration assertion**

In `tests/integration_mysql.rs` (the assertion at ~line 181), change `e.decision.as_deref() == Some("allow")` to `e.decision.as_deref() == Some("allowed")`.

- [x] **Step 6: Run to verify pass + lint + integration**

Run: `cargo test --lib mysql::proxy::session && just lint`
Expected: PASS, clean lint.
Run: `cargo test --test integration_mysql -- --test-threads=1`
Expected: all green on both images (the retargeted `Some("allowed")` assertion now matches).

- [x] **Step 7: Commit**

```bash
git add src/mysql/proxy/session.rs src/pg/proxy/session.rs tests/integration_mysql.rs
git commit -m "fix: unify MySQL audit decision vocabulary with the viewer; reword degraded suffix"
```

---

### Task 2: Unguessable synthetic connection ids (cross-session KILL hardening)

Replace the sequential `NEXT_THREAD_ID` counter with a random nonzero `u32`, so a proxy client cannot cancel another client's in-flight query by enumerating ids. The change is confined to id generation; `CancelRegistration`, the handshake, and `Conn::id()`-based self-cancel are unaffected.

**Files:**
- Modify: `src/mysql/proxy/client_side.rs` (id generation + imports)

**Interfaces:**
- Consumes: `rand::Rng` (already imported), `build_server_handshake`, `CancelRegistration::register`.
- Produces: a random nonzero `u32` synthetic id per session; no signature changes.

- [x] **Step 1: Write the failing test**

Add to the `tests` module in `src/mysql/proxy/client_side.rs` (create a `#[cfg(test)] mod tests` block if none exists; if one exists, add the test there). If the id generator is currently an inline `NEXT_THREAD_ID.fetch_add`, first extract it to a testable function (Step 3 does this), then:

```rust
    #[test]
    fn synthetic_ids_are_nonzero_and_not_sequential() {
        // Random ids: nonzero, and (with overwhelming probability) not the
        // old sequential 1000,1001,... pattern. Sample a batch.
        let ids: Vec<u32> = (0..64).map(|_| super::alloc_synthetic_id()).collect();
        assert!(ids.iter().all(|&id| id != 0), "ids must be nonzero");
        // Not a contiguous run (the old counter produced id+1 each call).
        let sequential = ids.windows(2).all(|w| w[1] == w[0].wrapping_add(1));
        assert!(!sequential, "ids must not be sequential: {ids:?}");
    }
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::client_side`
Expected: FAIL to compile — `alloc_synthetic_id` does not exist yet.

- [x] **Step 3: Implement the random id generator**

In `src/mysql/proxy/client_side.rs`, remove the atomic counter and its import. Delete:

```rust
use std::sync::atomic::{AtomicU32, Ordering};
```
```rust
static NEXT_THREAD_ID: AtomicU32 = AtomicU32::new(1000);
```

Add a small generator function (near the top of the module, after the imports):

```rust
/// A per-session synthetic connection id handed to the client in HandshakeV10
/// and mapped to the real upstream thread id in the cancel map. Random and
/// nonzero so a client cannot cancel another client's query by enumerating
/// ids (the sequential predecessor was trivially guessable). A u32 collision
/// between two live sessions is ~N/2^32 (astronomically unlikely on a
/// loopback proxy with a handful of agents); a same-instant collision would
/// at worst let two sessions share a cancel-map slot — bounded to same-trust
/// query cancel, no worse than the guessable-id behavior this replaces.
fn alloc_synthetic_id() -> u32 {
    rand::thread_rng().gen_range(1..=u32::MAX)
}
```

Replace the id assignment (was `let thread_id = NEXT_THREAD_ID.fetch_add(1, Ordering::Relaxed);`) with:

```rust
    let thread_id = alloc_synthetic_id();
```

- [x] **Step 4: Run to verify pass + lint**

Run: `cargo test --lib mysql::proxy::client_side && just lint`
Expected: PASS, clean lint (no unused-import warning for the removed atomic import).

- [x] **Step 5: Confirm the integration KILL scenario is id-scheme-agnostic**

Run: `cargo test --test integration_mysql kill_translation -- --test-threads=1`
Expected: both images green — `scenario_kill_translation` reads the real handshake id via `Conn::id()`, so random ids work unchanged.

- [x] **Step 6: Commit**

```bash
git add src/mysql/proxy/client_side.rs
git commit -m "fix: randomize MySQL synthetic connection ids (cross-session KILL hardening)"
```

---

### Task 3: `check`/`init` MySQL test coverage + init template example

`agent-shieldr check` is already engine-aware; this task pins the MySQL check path with an integration test and adds a MySQL example to the `init` template comments so the shipped scaffold documents both engines.

**Files:**
- Modify: `tests/integration_mysql.rs` (a `agent-shieldr check` scenario)
- Modify: `src/config.rs` (`INIT_TEMPLATE` comment — add a MySQL example line; adjust the `init_template_parses` test if it asserts exact contents)

**Interfaces:**
- Consumes: `agent_shieldr::mysql::proxy::preflight::snapshot` (already public), the `check`-equivalent preflight the CLI calls.
- Produces: test coverage; no product behavior change.

- [x] **Step 1: Write the `check` integration scenario**

Add to `tests/integration_mysql.rs` (engine-parametrized, both images):

```rust
async fn scenario_check_preflight_succeeds(server: Server) {
    let env = start_env(server, |_| {}).await;
    // `agent-shieldr check` runs the same preflight snapshot against the upstream;
    // drive it directly (the CLI wrapper is a thin println shell over this).
    let cfg = agent_shieldr::config::UpstreamConfig {
        host: "127.0.0.1".into(),
        port: env.db_port,
        user: "root".into(),
        password: "shield".into(),
        database: "app".into(),
        sslmode: match server {
            Server::MySql => agent_shieldr::config::SslMode::Require,
            Server::MariaDb => agent_shieldr::config::SslMode::Prefer,
        },
    };
    let info = agent_shieldr::mysql::proxy::preflight::snapshot(
        &cfg,
        std::time::Duration::from_secs(15),
        agent_shieldr::mysql::proxy::preflight::DEFAULT_PROBE_ITERATIONS,
    )
    .await
    .expect("check preflight should succeed against a direct upstream");
    assert!(!info.version.is_empty());
}

#[tokio::test]
async fn mysql_check_preflight_succeeds() {
    scenario_check_preflight_succeeds(Server::MySql).await
}

#[tokio::test]
async fn mariadb_check_preflight_succeeds() {
    scenario_check_preflight_succeeds(Server::MariaDb).await
}
```

(If `env.db_port` or the `UpstreamConfig`/`SslMode` field names differ, match the file's existing `start_env`/`direct` helpers — the harness already constructs an `UpstreamConfig` there; reuse that shape.)

- [x] **Step 2: Add the MySQL example to the init template**

In `src/config.rs`, find `INIT_TEMPLATE` and add a commented MySQL example line beside the existing postgres `upstream = ` line, e.g.:

```rust
# upstream = "postgres://user:${DB_PASSWORD}@db.internal:5432/app?sslmode=require"
# For MySQL/MariaDB, use the mysql:// (or mariadb://) scheme and ssl-mode= values:
# upstream = "mysql://user:${DB_PASSWORD}@db.internal:3306/app?ssl-mode=REQUIRED"
```

(Preserve whichever line is currently uncommented as the active default; only add the MySQL line as a comment. If `init_template_parses` asserts the template parses as valid TOML, adding comment lines keeps it valid — re-run it.)

- [x] **Step 3: Run**

Run: `cargo test --lib config && just lint`
Expected: PASS (including `init_template_parses`), clean lint.
Run: `cargo test --test integration_mysql check_preflight -- --test-threads=1`
Expected: both images green.

- [x] **Step 4: Commit**

```bash
git add tests/integration_mysql.rs src/config.rs
git commit -m "test: cover MySQL check preflight; document mysql:// in the init template"
```

---

### Task 4: README — MySQL/MariaDB engine section

Document the MySQL/MariaDB engine at parity with PostgreSQL and drop the "PostgreSQL only" limitation.

**Files:**
- Modify: `README.md`

**Interfaces:** none — documentation.

- [x] **Step 1: Update the banner and intro**

In `README.md`, change the opening description (line ~3) from "A single-binary read-only PostgreSQL proxy" to note both engines, e.g. "A single-binary read-only **PostgreSQL and MySQL/MariaDB** proxy for AI coding agents." Update the ASCII data-flow diagram (line ~11) to mention the MySQL wire path alongside the postgres one, or add a second line for it.

- [x] **Step 2: Add a "MySQL / MariaDB" section**

Add a new `## MySQL / MariaDB` section (after the `## Supabase` section, before `## Development`) covering, in prose parity with the PG material already present:

```markdown
## MySQL / MariaDB

Point agent-shieldr at a `mysql://` or `mariadb://` upstream and it serves the same
read-only, masked, row-capped, audited view over the MySQL classic protocol:

```
agent-shieldr "mysql://user:pass@db.internal:3306/app?ssl-mode=REQUIRED" \
  --mask 'users.email:redact' --deny-table payments
```

Supported servers: **MySQL 8.0+** and **MariaDB 10.6+** (older versions may
work but are untested). The same three independent layers apply:

1. **SQL classification** — an allowlist over `sqlparser-rs` (MySQL dialect):
   `SELECT`/`SHOW`/`EXPLAIN`/`USE`/`SET`/transaction control only; DML/DDL,
   `LOAD DATA`, `INTO OUTFILE`, a function blocklist (`SLEEP`, `LOAD_FILE`,
   advisory locks, …), and multi-statement batches are rejected. Anything the
   parser cannot parse is rejected (fail closed). `pg_query` remains the only
   parser on the PostgreSQL path; the sqlparser exception is scoped to the
   MySQL engine (see DECISIONS.md).
2. **Session read-only guard** — `SET SESSION transaction_read_only = ON`
   (MySQL) / `tx_read_only = ON` (MariaDB) plus a statement-timeout guard,
   re-applied on `COM_RESET_CONNECTION` and verified via read-back.
3. **Restricted upstream role** (documentation) — grant the proxy user
   `SELECT` only.

Prepared statements (`COM_STMT_*`, the binary protocol every modern driver
uses) are classified and relayed with no bypass. Column **masking** works over
both text and binary resultsets, resolving base columns through
`information_schema` view definitions; non-string columns degrade to `NULL`.
**Row caps** inject `LIMIT` into unbounded `SELECT`s and enforce a runtime
counter that cancels an over-limit query via a side-connection `KILL QUERY`.
Client cancellation (`KILL QUERY <proxy-issued-id>`, e.g. Ctrl-C in the
`mysql` CLI) is translated to the real upstream thread; `KILL CONNECTION` and
arbitrary ids are rejected.

TLS uses MySQL-convention `ssl-mode=` values (`DISABLED`, `PREFERRED`,
`REQUIRED`, `VERIFY_CA`, `VERIFY_IDENTITY`), mapped onto the same rustls
plumbing as the PG engine (the stricter-than-libmysql hostname verification for
`VERIFY_CA` is documented under Config).

`agent-shieldr check "mysql://…"` runs the MySQL preflight (connectivity, auth,
guard verification, multiplexing-pooler probe) standalone.
```

- [x] **Step 3: Drop the "PostgreSQL only" limitation**

In the `## Limitations (v1)` section, remove or rewrite the `- PostgreSQL only.` bullet (line ~209) — e.g. replace with a note that both engines are supported and any remaining engine-specific caveats (X Protocol / mysqlx out of scope, caching_sha2 full auth needs TLS, etc.).

- [x] **Step 4: Verify + commit**

Run: `just lint` (docs-only, but keep the habit; no code changed so tests are unaffected).
Skim the rendered README for broken markdown.

```bash
git add README.md
git commit -m "docs: README MySQL/MariaDB engine section; drop PostgreSQL-only limitation"
```

---

### Task 5: ARCHITECTURE — MySQL engine section

Add a per-engine ARCHITECTURE section describing the MySQL stack, mirroring the depth of the existing PG sections.

**Files:**
- Modify: `ARCHITECTURE.md`

**Interfaces:** none — documentation.

- [x] **Step 1: Add the MySQL engine section**

Add a new top-level section (e.g. `## 13. MySQL / MariaDB engine`, after the existing threat-model section, or interleaved as a per-engine subsection under the module map — match the document's structure) covering:

```markdown
## 13. MySQL / MariaDB engine

Selected by the `mysql://` / `mariadb://` upstream scheme (`main.rs` dispatch).
The classic protocol shares nothing with Postgres framing, auth, or result
encoding, so `src/mysql/` is a parallel stack beside `src/pg/`; the
engine-agnostic layers (`src/config.rs`, `src/audit/`, `src/masking.rs`,
`src/rules.rs`, `src/net.rs`) are shared.

- **Framing** (`mysql/packets.rs`): `[len: u24 LE][seq: u8][payload]`, with
  `0xFFFFFF`-length continuation and a 16 MiB assembly cap (fail closed).
- **Auth & capability pinning** (`mysql/proxy/{client_side,upstream}.rs`):
  `mysql_native_password` and `caching_sha2_password` (full auth over TLS);
  one effective capability set is pinned on both connections;
  `CLIENT_MULTI_STATEMENTS`/`CLIENT_LOCAL_FILES` are never advertised.
- **Classification** (`mysql/classify.rs`): sqlparser (MySQL dialect)
  allowlist; a single exhaustive AST visitor enforces read-only shape, the
  function blocklist, `:=` rejection, and deny-tables; unparseable → reject.
- **Prepared statements** (`mysql/proxy/session.rs`): `COM_STMT_PREPARE`
  classified like `COM_QUERY`; a stmt-id table keys `COM_STMT_EXECUTE/CLOSE/
  RESET/SEND_LONG_DATA`; cursors refused; binary resultsets relay through the
  same streaming state machine.
- **Masking** (`mysql/columns.rs`, `mysql/resultset.rs`): base columns
  resolved from `ColumnDefinition41` wire metadata (no OID catalog) with
  `information_schema.VIEWS` view resolution; text and binary rows rewritten
  in place; non-string columns degrade to `NULL`.
- **Row caps & cancel** (`mysql/classify.rs` layer A, `mysql/proxy/session.rs`
  layer B): `LIMIT` injection into unbounded top-level SELECTs, plus a runtime
  counter that cancels via a fresh side-connection `KILL QUERY <thread-id>` and
  drains the original connection to a clean boundary. Client `KILL QUERY
  <proxy-id>` is translated through a process-wide cancel map (synthetic
  connection ids are random and nonzero).
- **Preflight** (`mysql/proxy/preflight.rs`): connectivity, flavor/version
  detection, capability snapshot, session-persistence (multiplexing-pooler)
  probe, view snapshot for masking. `agent-shieldr check` runs it standalone.

Audit events use the shared JSONL schema plus an `engine` field
(`"mysql"`/`"mariadb"`) and the shared `decision` vocabulary
(`allowed`/`rewritten`/`rejected`), so `agent-shieldr log` renders both engines
identically.
```

- [x] **Step 2: Commit**

```bash
git add ARCHITECTURE.md
git commit -m "docs: ARCHITECTURE MySQL/MariaDB engine section"
```

---

### Task 6: MySQL demo script + three-database CI matrix

Add a MySQL demo mirroring the PG demo, and extend CI to pull the MySQL/MariaDB images and run the MySQL test suites.

**Files:**
- Create: `scripts/demo-mysql.sh`
- Modify: `justfile` (a `demo-mysql` recipe)
- Modify: `.github/workflows/ci.yml` (MySQL image pulls + test steps)

**Interfaces:** none — tooling/CI.

- [x] **Step 1: Create the MySQL demo script**

Create `scripts/demo-mysql.sh`, structurally mirroring `scripts/demo.sh` (read it first for the exact style/flow) but for MySQL: spin up `mysql:8.0`, seed a `users`/`payments` schema with sensitive data, start `agent-shieldr` against `mysql://root:secret@127.0.0.1:<port>/app`, and drive a `mysql` CLI session showing a blocked write, a masked SELECT, a deny-listed table, and the audit tail. Use the same `set -euo pipefail`, `cleanup`/`trap`, and `AGENT_SHIELDR_BIN` conventions. Gate on `command -v mysql` (the MySQL CLI) instead of `psql`. Make it executable (`chmod +x`).

The script's exact commands mirror `demo.sh`'s postgres flow; key differences: `docker run ... -e MYSQL_ROOT_PASSWORD=secret -e MYSQL_DATABASE=app -p <port>:3306 mysql:8.0`, wait via `mysqladmin ping`, seed with `docker exec ... mysql -uroot -psecret app -e "..."`, and connect the demo client with `mysql -h 127.0.0.1 -P <proxy_port> -u agent app`.

- [x] **Step 2: Add the justfile recipe**

In `justfile`, after the existing `demo` recipe, add:

```make
# Run the interactive MySQL demo (needs Docker + the mysql CLI).
demo-mysql:
    ./scripts/demo-mysql.sh
```

- [x] **Step 3: Extend CI for the three-database matrix**

In `.github/workflows/ci.yml`, in the `test` job:
- Add `docker pull mysql:8.0` and `docker pull mariadb:10.6` to the "Pre-pull test images" step.
- Add a classifier step run: extend the existing unit/classifier step (or add one) with `cargo test --test classifier_mysql`.
- Add an integration step: `cargo test --test integration_mysql -- --test-threads=1`.

```yaml
      - name: Pre-pull test images
        run: |
          docker pull postgres:16-alpine
          docker pull bitnamilegacy/pgbouncer:1.23.1
          docker pull supabase/postgres:15.8.1.085
          docker pull mysql:8.0
          docker pull mariadb:10.6
```
```yaml
      - name: MySQL classifier + integration tests
        run: |
          cargo test --test classifier_mysql
          cargo test --test integration_mysql -- --test-threads=1
```

- [x] **Step 4: Verify the musl build still includes the MySQL engine**

The `build-musl` job already builds the whole crate (MySQL included) and the `flate2`/`zlib-rs` pin exists precisely so `mysql_common` builds without a C toolchain. Confirm locally if the target is installed:

Run: `just build-musl`
Expected: a static binary at `target/x86_64-unknown-linux-musl/release/agent-shieldr`. If the musl target/toolchain isn't available in this environment, note that in the report — CI's `build-musl` job covers it — and do not block on it.

- [x] **Step 5: Commit**

```bash
git add scripts/demo-mysql.sh justfile .github/workflows/ci.yml
git commit -m "chore: MySQL demo script + three-database CI matrix"
```

---

### Task 7: DECISIONS.md M6 section, module scope, checkboxes, final gate

Record the M6 decisions, flip the module doc + design-doc + plan to complete, and run the full three-database gate that closes the parity project.

**Files:**
- Modify: `DECISIONS.md` (new "MySQL engine (M6)" section)
- Modify: `src/mysql/mod.rs` (scope line → full parity)
- Modify: `docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md` (mark M6 milestone done, if it carries status markers)
- Modify: `docs/superpowers/plans/2026-07-14-mysql-m6-polish.md` (check off tasks)

- [x] **Step 1: Add the DECISIONS.md section**

Insert after the existing "## MySQL engine (M5)" section (before "## Roadmap: next database targets"):

```markdown
## MySQL engine (M6)

- **Audit vocabulary is unified across engines.** The MySQL engine now emits
  `decision` values `allowed`/`rewritten`/`rejected` (past tense), matching the
  PostgreSQL engine and the shared `audit/viewer.rs` colorizer — previously it
  emitted `allow`/`reject`, which rendered uncolored in `agent-shieldr log`. Every
  MySQL reject path (including protocol-command rejects and the two client-KILL
  reject paths) sets `decision = "rejected"`. Statements with a `forward_sql`
  rewrite (BEGIN→START TRANSACTION READ ONLY; layer-A LIMIT injection) report
  `rewritten`; everything else allowed reports `allowed`.
- **`degraded_to_null` suffix reworded** from "non-text binary column" to
  "non-string column" in both engines — a masked column degraded to NULL is
  non-string (numeric/date/binary), and "binary column" was inaccurate on the
  text protocol. Shared user-facing string; changed in both `session.rs` files.
- **`mask_summary` on abnormal teardown: deferred (kept PG parity).** Both
  engines emit the per-session `mask_summary` only on clean exit; an abnormal
  teardown still records per-statement `masked` entries up to the failure, so
  no masking activity is lost from the audit trail. Adding a teardown-path
  emission would diverge from the PG engine for no audit-completeness gain —
  out of scope for a polish milestone (deny-by-default toward less scope).
- **Synthetic connection ids are random and nonzero.** The id handed to a
  client in HandshakeV10 (and mapped to the real upstream thread in the cancel
  map) was a sequential counter from 1000 — trivially guessable, so a client
  could cancel another client's in-flight query by enumerating ids. It is now a
  random nonzero `u32`. A u32 collision between two live sessions is ~N/2^32
  (negligible on a loopback proxy); a same-instant collision is bounded to
  same-trust query cancel, no worse than the guessable-id behavior it replaces.
  `KILL` remains confined to `KILL QUERY` of proxy-issued ids (never
  `KILL CONNECTION`, never a raw upstream thread id).
- **`agent-shieldr check`/`init` were already engine-aware** (since the earlier
  milestones' `main.rs` dispatch); M6 added MySQL `check`-preflight test
  coverage and a `mysql://` example in the `init` template. No wiring change.
- **CI runs the full three-database matrix** (`postgres:16-alpine` +
  `mysql:8.0` + `mariadb:10.6`): unit, both classifier suites, and all
  integration suites. The musl static build already includes the MySQL engine
  (the `flate2`/`zlib-rs` pin keeps `mysql_common` C-toolchain-free).

**MySQL/MariaDB parity project complete (M1–M6).**
```

- [x] **Step 2: Update the module scope line**

In `src/mysql/mod.rs`, update the scope doc line to reflect full parity, e.g.:

```rust
//! Full parity with the PostgreSQL engine (M1–M6 complete): classifier,
//! session read-only guard, deny-tables, prepared statements (COM_STMT_*),
//! column masking (text + binary resultsets), two-layer row caps + KILL QUERY
//! cancel translation, unified audit. See DECISIONS.md "MySQL engine (M1..M6)".
```

(Read the current line first and match its surrounding sentence style.)

- [x] **Step 3: Mark the design doc + this plan complete**

If the design doc's Milestones section carries status markers, mark M6 done. Flip all `- [ ]` to `- [x]` in this plan file (every step of every task was executed).

- [x] **Step 4: Final full gate**

Run: `just lint && just test`
Expected: unit + both classifier suites + all integration suites (PG + MySQL + MariaDB) + pooler + supabase green; only `supabase_live` ignored (needs a live URL). This is the M6 gate and the close-out of the parity project. If a container-readiness flake occurs, re-run the single flaking test in isolation, then re-run the full gate clean and report the clean run.

Run (if the musl target is available locally): `just build-musl` — note in the report whether it ran or is CI-only.

- [x] **Step 5: Commit**

```bash
git add DECISIONS.md src/mysql/mod.rs docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md docs/superpowers/plans/2026-07-14-mysql-m6-polish.md
git commit -m "docs: record M6 decisions; MySQL engine reaches full parity (M1-M6 complete)"
```

---

## Self-Review (completed inline by plan author)

- **Spec coverage vs M6 definition** (design doc line 353-355): README/ARCHITECTURE per-engine sections → Tasks 4, 5. DECISIONS.md entries → Task 7. check/init engine-awareness → Task 3 (already wired; tests + docs). demo script variant → Task 6. musl build → Task 6 Step 4 (verify; already works). three-database matrix green → Task 6 (CI) + Task 7 (final gate). Every M6 sub-item maps to a task.
- **Deferred-items memory coverage:** audit vocabulary + reject-decision + degraded wording → Task 1. Cross-session KILL hardening → Task 2. `mask_summary`-on-teardown → explicitly deferred with a recorded reason (Task 1 note + Task 7 DECISIONS). KILL-efficacy and side-connection-auth-churn Minors → not addressed (accepted tradeoffs, documented in M5; no new scope on a polish milestone).
- **Placeholder scan:** the two docs tasks (4, 5) supply the full section prose; the demo script (Task 6) references `scripts/demo.sh` as the exact template to mirror rather than reproducing ~80 lines verbatim — acceptable since it is a mechanical port of an existing file, and the key MySQL-specific command differences are spelled out. All code changes give exact old→new strings with line anchors.
- **Type/name consistency:** `decision` values are the three shared strings throughout; `alloc_synthetic_id` is defined in Task 2 and used once; the degraded suffix string is changed identically in both engines.
- **Scope check:** one focused code change per task; docs and CI separated so each commit is independently green. This is the terminal milestone — no new capability is introduced.
