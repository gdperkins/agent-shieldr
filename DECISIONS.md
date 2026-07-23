# DECISIONS

Ambiguities resolved during implementation, following the PRD's deny-by-default
rule (§17): when genuinely ambiguous, choose the more restrictive option.

## Architecture

- **`src/lib.rs` added** (not in the PRD layout): integration tests drive the
  proxy in-process (bind on an ephemeral port, read back the bound address).
  `main.rs` is a thin CLI dispatcher over the library.
- **`Settings.layer1_enforce`** (internal, not a CLI flag): lets the
  integration suite disable the SQL classifier to prove **layer 2**
  (`default_transaction_read_only`) alone blocks writes (PRD §13.7 / §16 M1
  gate). Always `true` on every production path.
- **Backend-message routing via an `Expect` queue**: rather than a mode flag,
  the session keeps an in-order queue of expected upstream responses. This is
  the one structure that makes simple protocol, extended protocol, and
  pipelined batches share the same masking / row-cap / audit logic, and keeps
  mid-pipeline rejections server-identical (error → discard-until-Sync →
  ReadyForQuery). Policy rejections are queued as synthetic errors so ordering
  matches a real server exactly.

## Policy (deny-by-default choices)

- **The classifier is an allowlist.** Any statement kind not explicitly allowed
  is rejected, so unknown/future parse-tree node types fail closed.
- **AST fact-gathering walks the serde-JSON form of the parse tree**, not
  pg_query's built-in `nodes()` iterator. That iterator intentionally skips
  node types it doesn't care about (e.g. it doesn't descend into `values_lists`
  or `limit_count`), which would be a blocklist bypass —
  `VALUES (pg_read_file('…'))` and `LIMIT nextval('s')` are caught only by the
  exhaustive JSON walk. Tests cover both positions.
- **Function blocklist additions** beyond the PRD list, same families:
  `pg_try_advisory_lock*`, `pg_try_advisory_xact_lock*`, `pg_advisory_unlock*`
  (same lock space as the listed advisory functions). `txid_current` stays
  allowed per the PRD (read-only).
- **Fastpath function-call messages (`F`) are rejected** — they invoke a
  function by OID with no SQL for the classifier to inspect.
- **Plain `EXPLAIN` still enforces deny-tables and the function blocklist.**
  Although plain EXPLAIN doesn't execute, surfacing a deny-listed table's plan
  (row estimates, column names) leaks information, so it's blocked too. Only
  `EXPLAIN ANALYZE` executes, so its inner statement is fully classified.
- **`COPY … TO STDOUT` is blocked whenever mask rules are configured**, even
  with `--allow-copy-to`. `CopyData` streams can't be masked (PRD §3), so
  allowing COPY would be a masking bypass / exfiltration path.
- **SQL-level `PREPARE`/`EXECUTE`/`DEALLOCATE` are blocked** including
  read-only ones (e.g. `PREPARE s AS SELECT 1`) — some drivers use SQL-level
  PREPARE to smuggle statements past Parse inspection, so the whole family is
  denied. Protocol-level prepared statements (Parse/Bind/Execute) are the
  supported path and are inspected normally.
- **Two-phase commit** (`PREPARE TRANSACTION` / `COMMIT PREPARED` /
  `ROLLBACK PREPARED`) is blocked — it persists transaction state on the
  server.

## Masking

- **Masking replaces DataRow bytes in-place and does NOT rewrite the `Bind`
  result format** — a deliberate deviation from PRD §9/§13.13, which prescribe
  forcing all result columns to text. That prescription is unsafe: in the
  extended protocol a client chooses result formats in `Bind` and decodes rows
  by the format *it* requested, not by what `RowDescription` reports. Drivers
  like `tokio-postgres` therefore decode a force-rewritten binary column as
  garbage (`error deserializing column`), corrupting every non-masked binary
  column in a masked row. Instead: `text`/`varchar`/`bpchar`/`name`/`json`/
  `xml`/`unknown`/`cstring` have byte-identical binary and text encodings, so a
  text mask is substituted directly with no format change — correct for every
  client. A masked **non-text** column requested in binary format can't carry a
  text placeholder, so its strategy degrades to `NULL` (value still hidden;
  audit notes `degraded_to_null`). The observable §13.13 goal — "masked column
  requested in binary format → value masked" — holds for the intended text
  columns; the mechanism is just correct. Regression-covered by a mixed
  int+text+float+bool row in `tests/integration.rs`.
- **View columns are resolved to base columns by parsing `pg_get_viewdef`.**
  PostgreSQL reports the *view's* own OID + column number in RowDescription for
  a view column, not the base table's — so `(view_oid, attnum)` would resolve
  to the view's column name and a base-table rule (`users.email`) wouldn't
  match. On catalog snapshot agent-shieldr parses each view/matview definition and,
  for output columns that are plain base-column references, overrides the
  `(view_oid, attnum)` entry with the resolved base column. Complex view
  outputs (expressions, functions) fall back to name-matching or aren't masked
  — the documented v1 limit.
- **`possibly_masked` is conservative.** With non-wildcard mask rules, any
  statement referencing *any* relation flags as possibly-masked (forcing Bind
  result formats to text), because a referenced relation could be a view over a
  masked base table whose name doesn't match the rule. The real decision is
  made later by OID resolution against the actual RowDescription; the extra
  Bind rewrites are cheap and only happen while masking is enabled.
- **Unknown-OID fields fall through to name-matching (fail closed).** A field
  whose table OID isn't in the catalog triggers a one-time catalog refresh; if
  still unresolved, it's matched by field name and audited as `masked_by_name`,
  never left unexamined.
- **`partial` on values ≤4 chars returns all stars** (`****`) rather than
  revealing the short value.

## Config / TLS

- **`sslmode=require`/`prefer` encrypt but don't verify the certificate**
  (matches libpq semantics); `verify-ca`/`verify-full` load native roots and
  verify. Client→proxy is always plaintext trust auth on loopback only;
  non-loopback binds are refused without `--allow-remote`.
- **`verify-ca` also verifies the hostname** (rustls's webpki verifier checks
  the SAN/CN against the connection host, which libpq's `verify-ca` does not —
  only `verify-full` does). This is stricter than libpq and fails *closed*
  (a valid chain with a mismatched hostname is rejected). Deny-by-default: use
  `require` if you want encryption without any certificate checking, or ensure
  the server certificate covers the host you connect to.

## Session guards / read-only durability

- **`DISCARD ALL` re-applies the session guards on both protocols.** `DISCARD
  ALL` runs `RESET ALL`, which reverts `default_transaction_read_only` to the
  server default (typically `off`) — dropping layer 2 for the rest of the
  session. The simple-protocol path re-applied guards at ReadyForQuery; the
  extended protocol (Parse/Bind/Execute) did **not**, so an agent could issue
  `DISCARD ALL` as a prepared statement and silently disable read-only
  enforcement. Fixed: `finish_execute` sets a `pending_reapply` flag honored by
  the shared ReadyForQuery handler, so both protocols re-apply guards
  identically. Regression: `discard_all_extended_reapplies_guards` in
  `tests/integration.rs`.
- **Pipelining past `DISCARD ALL`'s Sync fails closed.** Guard re-application
  issues the guard SQL out-of-band and consumes upstream responses up to the
  next ReadyForQuery. That is correct for clients that serialize around
  `DISCARD ALL` (wait for its ReadyForQuery before sending more — what every
  standard driver does in normal use). A client that pipelines another batch
  past `DISCARD ALL`'s Sync would have that batch's responses swallowed by the
  guard reader, desyncing response routing — a later masked SELECT could be
  relayed with stale mask state. The ReadyForQuery handler refuses that
  interleaving instead: if the response-routing queue is non-empty when guard
  re-application is due, the client receives SQLSTATE 08P01
  (protocol_violation) and the session is torn down. Deny-by-default: refuse
  the rare interleaving rather than serve with possibly-degraded masking.
  Regression: `discard_all_pipelined_batch_is_refused` in
  `tests/integration.rs`.

## Operational / production

- **Graceful shutdown drains the audit log.** On SIGINT/SIGTERM the proxy stops
  accepting new connections and the audit channel is drained + fsynced before
  the process exits (`AuditHandle::flush`, a FIFO barrier through the writer
  channel), so the tail of the audit trail is never lost on a clean stop.
  In-flight connections are not forcibly awaited; their already-emitted events
  are still flushed because they were queued before the barrier.
- **The audit writer batches fsyncs.** It writes the event that woke it, drains
  everything already queued, then fsyncs once — per-statement durability when
  idle, without an fsync per line under load.
- **A failed `accept()` no longer kills the proxy.** Transient per-connection
  accept errors (`EMFILE`/`ENFILE` under fd pressure, `ECONNABORTED`, …) are
  logged and skipped after a short pause instead of propagating out of the
  listener loop and terminating the whole proxy.

## Known limitations (post-audit, not yet addressed)

- **No connection cap or idle timeout.** Every accepted client gets one
  dedicated upstream connection held for the session's lifetime. The listener
  now survives fd exhaustion (above), but there is no upper bound on concurrent
  sessions and no idle-session reaper. Acceptable for the intended single-agent
  loopback deployment; a multi-tenant deployment should add a `Semaphore` cap
  and a read/idle timeout.
- **The audit filename's date is fixed at startup.** `agent-shieldr-YYYY-MM-DD.jsonl`
  is resolved once; a proxy left running across midnight keeps writing to the
  start day's file. Use an external rotator (logrotate with `copytruncate`) or
  restart daily if calendar-based files matter.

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
- **Test-only images**: `bitnamilegacy/pgbouncer:1.23.1` (`bitnamilegacy` is Bitnami's free legacy mirror; the primary `bitnami` repository became paid-only) (pooler stand-in, both
  modes) and `supabase/postgres:15.8.1.085` (engine-delta suite). Runtime
  dependencies unchanged.

## MySQL engine (M1)

- **`parse_mysql_url` rejects unknown URL query parameters** (deny-by-default),
  unlike `parse_pg_url`, which ignores them (pre-existing behavior, unchanged).
  A typo'd `ssl-mode` key must fail loudly rather than silently downgrade TLS.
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
  *(Superseded in M2: the full allowlist — SHOW, USE, SET allowlist,
  transaction control, EXPLAIN — landed with deny-tables and the function
  blocklist; see "MySQL engine (M2)".)*
- **The classifier walks the full query tree to enforce read-only-ness of
  every nested query body — locking clauses, `SELECT ... INTO`, and DML in
  CTE/subquery positions**, not just the top-level query, via a sqlparser
  `Visitor`. A `FOR UPDATE`/`FOR SHARE` in a subquery, derived table, or CTE
  acquires locks the server honors, and an `INSERT`/`UPDATE`/`DELETE` used as a
  CTE body is a write — so a shallow top-level check would let a write
  side-effect reach the upstream (fail-open). The visitor's `pre_visit_query`
  fires on every nested `Query` (CTE definitions, derived tables, and
  expression subqueries), enforcing on each that `locks` is empty and the body
  is an exclusively read shape (plain `SELECT` without `INTO`, `VALUES`, or a
  set operation over such; any other `SetExpr` variant fails closed). This
  makes lock/INTO/DML detection exhaustive by construction.
- **`mysql_common` (`default-features = false`) provides auth scrambles and
  protocol constants** — the `postgres-protocol` analog. It is not a client;
  framing is hand-rolled in `src/mysql/packets.rs` (repo style) and the data
  path relays raw packets. Turning off default features drops the `derive`
  feature (the `mysql-common-derive` proc-macro crate) and the forced
  C-linked `zlib` backend for its mandatory `flate2` dependency; an explicit
  `flate2 = { features = ["zlib-rs"] }` pins the pure-Rust, memory-safe
  zlib-format backend instead, eliminating the C toolchain / system zlib
  (`libz-sys`/`vcpkg`) path. Net effect measured via `cargo tree -e normal`
  against the committed `Cargo.lock`: 13 crates removed, 1 added (`zlib-rs`)
  — **-12 net crates**, including `mysql-common-derive`, `libz-sys`,
  `vcpkg`, and `winapi-util`. The `darling`/`darling_core`/`darling_macro`/
  `ident_case` chain is *not* among them — those remain, pulled in
  transitively by other dependencies. `uuid`, `num-bigint`, and `sha1` are
  also *not* removed by this — they are unconditional (non-optional)
  `mysql_common` dependencies in every feature configuration, confirmed via
  `cargo metadata`.
- **caching_sha2_password full authentication requires TLS.** Over plaintext
  it needs an RSA key exchange agent-shieldr deliberately does not implement (v1);
  startup fails with an actionable message. Fast-path auth (server-side cached
  credentials) works on any channel.
- **Capability pinning**: both connections speak one effective set
  (client ∩ upstream ∩ proxy). Never advertised: `CLIENT_MULTI_STATEMENTS`,
  `CLIENT_LOCAL_FILES`, `CLIENT_COMPRESS`, client-side `CLIENT_SSL`,
  `CLIENT_DEPRECATE_EOF` (M1), `CLIENT_QUERY_ATTRIBUTES`,
  `CLIENT_SESSION_TRACK`, `CLIENT_CONNECT_ATTRS`. Rationale in
  `src/mysql/proxy/mod.rs`.
- **Test-only additions**: `mysql_async` as the integration client (the
  `tokio-postgres` analog — never on the data path), testcontainers images
  `mysql:8.0` and `mariadb:10.6` (the oldest supported lines, so the matrix
  exercises the floor). MySQL runs with ssl-mode=REQUIRED against the
  container's auto-generated certs, exercising TLS + caching_sha2 full auth;
  MariaDB runs plaintext + mysql_native_password. `testcontainers-modules`
  0.11.6 (already pinned for the Postgres suite) already exposes both `mysql`
  and `mariadb` feature-gated modules, so no version bump was needed — just
  adding the features. `mysql_async` defaults (no `rustls-tls` feature) are
  sufficient: it only ever dials loopback (the proxy, or the container
  directly for seeding), never the encrypted upstream leg — that TLS is
  entirely inside agent-shieldr's own MySQL client. One test-harness-only wrinkle:
  `testcontainers`'s Docker client (via `bollard`) links `rustls` with the
  `ring` crypto backend, while agent-shieldr's own `rustls` default is `aws-lc-rs`;
  Cargo unifies both features onto the single `rustls` instance the test
  binary links, so `rustls`'s automatic per-process `CryptoProvider`
  auto-detection refuses to guess and panics. `tests/integration_mysql.rs`
  installs the `aws-lc-rs` provider explicitly (once, via `std::sync::Once`)
  before starting any container. This never affects the production binary —
  `testcontainers` is a dev-dependency, absent from the `[[bin]]` build.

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
- **COM_RESET_CONNECTION answers the client only after layer 2 is restored
  and read-back-verified** (a guard failure tears the session down — the
  `DISCARD ALL` posture ported). The tracked current database is re-synced
  from the server (`SELECT DATABASE()`) instead of trusting reset semantics
  across MySQL/MariaDB versions: a wrong assumption in either direction
  could mis-qualify unqualified names for deny-table matching (fail-open).
  `COM_INIT_DB` is relayed and updates tracking only on server-confirmed OK.
- **The MySQL preflight probe detects connection multiplexing** the way the
  PG probe detects transaction pooling: apply the guards on the preflight
  connection, then read `@@session` guard values and `CONNECTION_ID()` back
  across N statements while a churn connection competes for backends. On a
  pinned connection these are constant by definition → no false positives;
  false negatives possible (idle pool), which is why the per-session guard
  read-back stays. Churn-connection failure degrades the probe rather than
  refusing (max_connections pressure is legitimate); probe-connection errors
  fail closed.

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

## MySQL engine (M4)

- **String-typed = string type byte AND non-binary collation.** MySQL's wire
  metadata distinguishes VARBINARY/BLOB from VARCHAR/TEXT only by collation
  id 63 (`binary`), not by column type. A masked column is text-maskable iff
  its type is in the string family (STRING/VAR_STRING/VARCHAR/BLOB family/
  JSON/ENUM/SET) and its collation is not 63; anything else degrades a
  non-null strategy to NULL (`degraded_to_null` audit) on BOTH protocols —
  the text protocol could technically carry a text placeholder in any
  column, but typed client decoders would choke on it (same reasoning as
  the PG binary-format decision).
- **No OID layer: rules match wire names, views via a definition snapshot.**
  ColumnDefinition41 reports real `(schema, org_table, org_name)` per
  column, so base-table rules match directly (aliases can't dodge them).
  Views report the view's own name, so `information_schema.VIEWS`
  definitions (canonicalized by the server to fully-qualified refs) are
  parsed with sqlparser and plain-column outputs mapped to base columns,
  chased transitively through view-on-view up to 4 hops. Expression
  outputs, unparseable definitions, and over-deep chases fall back to
  matching the column's alias NAME — and, when the wire carries one, its
  real `org_name` (an alias must not dodge a `*.column` rule; strictly
  mask-tightening) — against the rules (`masked_by_name`), never left
  unexamined (fail closed).
- **Unknown relations refresh the catalog BETWEEN commands.** A resultset
  referencing a relation the snapshot doesn't know is masked by-name (fail
  closed) and flags a re-snapshot that runs before the next command is
  relayed (the classic protocol is strictly request-response — there is no
  safe mid-command out-of-band window, unlike PG's extended protocol), at
  most once per session (PG parity).
- **Masked resultsets are re-framed; unmasked ones stay byte-identical.**
  Row rewrites change packet sizes, so a resultset with a masked column has
  its rows reassembled (split rows capped at MAX_COMMAND_LEN, 16 MiB —
  larger masked rows tear the session down, fail closed), rewritten, and
  re-framed with proxy-assigned sequence ids. Resultsets with no masked
  column — and all traffic without mask rules — keep the pure streaming
  relay untouched (PRD: only statements with masked columns may be
  frame-rewritten).
- **Coldef parse failures in masking sessions tear down.** Masking cannot
  be guaranteed over metadata agent-shieldr cannot read. Unknown binary column
  types in a masked resultset likewise fail closed (a width guess would
  silently corrupt every later column).
- **Audit parity with PG**: per-statement `masked` entries (strategy string
  suffixed `(masked_by_name)` / `(degraded_to_null: non-text binary
  column)`), plus a session-end `mask_summary` aggregate.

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

## MongoDB engine (M1)

- **Classification is a command-name allowlist over BSON — no parser
  dependency.** The command is the first key of the OP_MSG kind-0 document;
  unknown or future command names reject (fail closed). The `bson` crate is
  the codec (the `postgres-protocol`/`mysql_common` analog — not a client);
  the data path relays raw frames. (Spec: 2026-07-15 design, Decisions §4.)
- **The JavaScript deny-walk, transaction-field rejection, and tailable
  rejection ship in M1**, not M2: `find` is allowed in M1, and `$where` in a
  find filter is a server-side JavaScript escape hatch — the classifier walks
  every key at every depth of every command document before allowing it.
- **M1 allowlist is find/getMore + protocol commands** (hello/isMaster
  proxy-answered; ping/buildInfo/endSessions relayed). aggregate, count,
  distinct, listCollections/listIndexes/listDatabases, explain, dbStats,
  collStats, killCursors arrive with the full allowlist in M2; until then
  they are rejected (false-restrictive by design).
- **SCRAM is hand-assembled from RustCrypto primitives** (`hmac`, `pbkdf2`,
  `md-5` new; `sha1`/`sha2`/`base64`/`stringprep` already in-tree) rather
  than a scram crate: MongoDB needs both SHA-1 and SHA-256 mechanisms, the
  SHA-1 variant uses MongoDB's `md5(user:mongo:password)` credential rule no
  generic crate implements, and the PG engine's SCRAM (postgres-protocol) is
  PG-flavored. Verified against the RFC 5802/7677 test vectors in unit tests.
- **`crc32c` validates OP_MSG checksums** before they are stripped;
  validate-then-strip (not reject) because conforming drivers may send
  checksums and agent-shieldr rewrites frames in later milestones anyway.
- **The privilege verifier is an allowlist of action names** (`READ_ACTIONS`),
  not a write-action blocklist: an action name the list does not know refuses
  startup, so a future server's new write-capable action fails closed. The
  cost is false refusals when MongoDB adds benign read actions to the `read`
  role — the error names the action, and adding it is a deliberate one-line
  change. `changeStream` is in the allowlist (the built-in `read` role grants
  it) even though the classifier rejects `$changeStream` — holding the
  privilege is harmless; exercising it is what's blocked.
- **Upstream wire-version floor 17** (MongoDB 6.0-era protocol): below it,
  refuse; 17–20 warn (DocumentDB-class documented-compatible targets);
  tested targets are 21 (7.0) and 25 (8.0).
- **Test-only additions**: the official `mongodb` Rust driver as the
  integration client (the `tokio-postgres`/`mysql_async` analog — never on
  the data path), testcontainers `GenericImage` `mongo:7.0` + `mongo:8.0`
  started with root credentials so the image enables `--auth`, exercising
  SCRAM and the privilege preflight for real. The driver links `rustls`;
  the existing `ensure_crypto_provider` pattern from the MySQL suite
  resolves the dual-crypto-backend panic.
- **CI runs the full four-database matrix** (`postgres:16-alpine` +
  `mysql:8.0` + `mariadb:10.6` + `mongo:7.0` + `mongo:8.0`): the MongoDB
  classifier and integration suites are wired into `.github/workflows/ci.yml`
  (image pre-pull + `cargo test --test classifier_mongo` +
  `--test integration_mongo`), so the layer-1 allowlist and the real-server
  two-layer write-block proofs run in the gate, not just under `just test`
  locally. `mongodb` is a dev-dependency only (it transitively pulls
  `mongocrypt-sys`, a C `-sys` crate, into the test build; the musl release
  binary compiles no dev-deps and stays C-toolchain-free).

## MongoDB engine (M2)

- **Deny-collections match `(db, collection)` off each command's own `$db`.**
  MongoDB drivers attach `$db` to every command, so — unlike the MySQL
  engine's `USE`/session-tracked current database — there is no state to
  track: the reference database is always in the command. `rules::DenyTable`
  is reused (schema = database); its case-insensitive matcher is strictly
  more-denying than MongoDB's case-sensitive names (deny-by-default).
- **The aggregate stage list is an allowlist**, walked through `$facet`,
  `$lookup.pipeline`, and `$unionWith.pipeline`. `$out`/`$merge` (writes),
  `$changeStream`, `$currentOp`/`$listSessions`/`$listLocalSessions`/
  `$planCacheStats`, and the `$collStats`/`$indexStats` stages are rejected;
  an unknown stage fails closed. A pipeline element that is not a
  single-key document is rejected.
- **`maxTimeMS` is injected/clamped on time-bounded reads** (find, aggregate,
  count, distinct, list*/*Stats, explain) — the per-command statement-timeout
  analog, since MongoDB has no session-level timeout. A client value at or
  under the bound is forwarded unchanged; a larger value or absence triggers
  a rewrite (audited `rewritten`). This is the engine's first request
  re-encode; result-set frames still stream verbatim. `getMore` is
  deliberately excluded — the server only accepts `maxTimeMS` on a getMore
  against an awaitData (tailable) cursor and rejects it with `BadValue:
  cannot set maxTimeMS on getMore command for a non-awaitData cursor`
  otherwise, and this engine rejects all tailable/awaitData cursors, so
  injecting it would break every multi-batch read.
- **`explain` classifies its inner command** (find/count/distinct/aggregate
  only) as if top-level — deny-collections and the stage allowlist apply to
  the inner command, and plain explain of a write/DDL/unknown inner command
  is rejected (information-hiding parity with the SQL engines' plain-EXPLAIN
  policy).
- **`listCollections` replies are filtered** to drop deny-listed collections
  (existence-hiding on top of access-denial) — the engine's first reply-side
  rewrite; M4's masking generalizes the mechanism.
- **listCollections deny-filtering covers all batches via a per-session
  cursor registry (`lc_cursors`) pulled forward from M3** — a listCollections
  cursor is tracked so its getMore `nextBatch` replies are filtered too; an
  unparseable tracked reply fails closed. M3 generalizes this into the full
  cursor registry (known-id policy, all cursor kinds).
- **Integration proof**: `tests/integration_mongo.rs` exercises the full M2
  surface against both `mongo:7.0` and `mongo:8.0` — an aggregate pipeline
  returns real grouped results and `listCollections` works
  (`m2_aggregate_and_metadata_reads_work`, which also proves `$out` is
  rejected with the synthetic `agent-shieldr` error), a deny-listed collection's
  `find` is rejected and the collection is absent from `listCollections`
  (`m2_deny_collection_blocks_access_and_hides_it`), and a `find` under a
  short configured timeout is audited `decision == "rewritten"`
  (`m2_max_time_ms_is_injected`, proving maxTimeMS injection end-to-end).

## MongoDB engine (M3)

- **Per-session cursor registry** (`src/mongo/cursors.rs`): every
  cursor-creating reply's nonzero `cursor.id` is registered with its `db` and
  `kind` (`Data` for find/aggregate/listIndexes, `ListCollections` for
  listCollections). Registration is always-on (independent of
  deny-collections) because the known-id policy applies to every session.
  One upstream connection serves one client, so ids are connection-scoped and
  the registry is authoritative. M4 adds a mask-context field; M5 adds a
  per-cursor row counter.
- **`getMore` known-id policy (load-bearing).** A `getMore` whose cursor id is
  not in the registry is refused with a synthetic `{ok:0, code:43,
  codeName:"CursorNotFound"}` **without contacting the upstream** — the proxy
  never fetches data from a cursor it did not create through an approved
  command (a forged/replayed/other-session id, or a cursor from a rejected
  query, cannot be continued). A known getMore is relayed; its cursor is
  unregistered when the reply reports exhaustion (`cursor.id: 0`).
- **`cursor.id` is read streaming-safe via `bson::RawDocument`** — a zero-copy
  lazy scan that never materializes `firstBatch`/`nextBatch`, so registration
  and exhaustion tracking do not buffer result batches (the no-buffering
  rule). Full `parse_op_msg` is used only for the small id-array `killCursors`
  reply and the deny-active listCollections *metadata* batches.
- **`killCursors` is relayed and the registry reconciled from the reply's
  `cursorsKilled`, not the request, and not refused for unknown ids** (the
  spec's stricter "proxy-known only" reading) — the registry drops the ids
  the server reports in `cursorsKilled`, not the ids the client asked to
  kill, so a client cannot make agent-shieldr forget a cursor the server kept
  alive. Sound because killCursors carries no result batch (no data-exposure
  channel) and the registry is per-session-private (no cross-session
  corruption); the load-bearing strict known-id refusal stays on `getMore`,
  the data-read vector. Residual is a bounded, non-exploitable DoS requiring
  a foreign high-entropy cursor id agent-shieldr never surfaces.
- **Deny-collections getMore filtering is kind-gated** to `ListCollections`
  cursors only — a find/aggregate cursor's `getMore` result documents are
  never dropped even if a field value coincides with a denied collection name
  (fixes the M2 over-filter edge, now impossible since Task 2 registers those
  cursors as `Data`).
- **`explain` propagates the outer `$db` into its inner command** before
  deny-matching, fixing an M2 over-denial where a qualified deny rule
  (`app.payments`) wrongly fired for `explain{find: payments}` in *any*
  database.
- **All fail-closed teardowns are audited** — the lazy-dial failure/timeout
  and upstream-closed-mid-command paths now emit a `protocol_violation` before
  tearing down, so no silent teardown remains (carried M1 minor).
- **Integration proof**: `tests/integration_mongo.rs` proves the full M3
  surface against both `mongo:7.0` and `mongo:8.0` — a `find` and an
  `aggregate` cursor each page through several registry-tracked `getMore`
  round-trips to return all 250 seeded docs
  (`m3_multi_batch_reads_work_through_cursor_registry`), a raw `getMore` for a
  cursor id the proxy never issued is refused
  (`m3_getmore_on_forged_cursor_is_refused`), and with a `payments` deny-rule
  active, a `find` cursor's `getMore` batches are not deny-filtered even
  though one seeded document's `name` field equals `"payments"` — proving the
  kind-gate applies to `Data` cursors, not just the command's own target
  collection (`m3_deny_getmore_filters_only_listcollections_not_data`).

## MongoDB engine (M4)

- **View catalog (`src/mongo/catalog.rs`), snapshotted once at preflight**
  (`listCollections` on `settings.upstream.database`): a query on a **known
  view** masks the SOURCE collection's rules (view chains flattened
  transitively, 4-hop cap), a query on a **known plain collection** masks its
  own collection-scoped + wildcard rules, and a namespace **absent** from the
  snapshot (created after preflight, possibly an unseen view) is masked
  **by field name, document-wide** — deny-by-default over-mask, never a leak.
  An **empty catalog** (preflight `listCollections` failed — logged via
  `tracing::warn!` — or a genuinely-empty database) masks **by-name** the
  same as any other unknown namespace — fail closed. An earlier carve-out
  treated an empty catalog as "everything known" to skip by-name masking,
  but that could leak a view's source fields in degraded mode (a view falls
  through to its own, non-matching, collection-scoped rules); deny-by-default
  chooses over-masking instead, visible via the warn-log.
- **`distinct` on a masked-field `key` is refused** (session-side, not in
  `classify()`): `distinct` returns `{values: [...]}` inline — the field's
  raw values, no cursor — so forwarding it bypasses name-based masking. The
  refusal resolves the target collection through the view catalog: a view of
  a masked collection is refused, and an unknown/post-preflight namespace
  fails closed by name.
- **Field masking (`src/mongo/documents.rs::mask_document`) matches by field
  name at any depth** — top-level fields, subdocuments, arrays of documents
  (including nested arrays), and a `JavaScriptCodeWithScope`'s scope document
  — mirroring the PG/MySQL "masking survives structural nesting" invariant in
  BSON's document-shaped world instead of SQL's flat row shape. A matched
  **string** value is rewritten through the shared `masking::Strategy`
  machinery (`redact`/`partial`/`email`/`hash`/`null`); a matched **non-string**
  value (int, date, bool, …) has no text placeholder to substitute, so it
  degrades to BSON `null` — audited as `<strategy> (degraded_to_null:
  non-string)`, the same wording PG/MySQL use for their own non-text
  degradation case.
- **The streaming exception is gated on a non-empty resolved `MaskPlan`,
  decided from a zero-copy `cursor.ns` read (`extract_ns`, `RawDocument`)
  BEFORE any full parse.** A Data reply (find/aggregate/listIndexes/getMore)
  with no applicable mask rule is never `parse_op_msg`'d — it streams
  verbatim, M3 behavior. Only once the namespace resolves to a non-empty plan
  does `masked_reply_frame` pay for a full parse + in-place mask + re-encode.
  This is the same "only replies with a masked field are frame-rewritten"
  exception PG/MySQL document for their own paths, restated for the
  namespace-then-parse control flow BSON commands require.
- **`$lookup`/`$graphLookup`/`$unionWith` mask document-wide, unioned into the
  aggregate's own plan.** An aggregate's resolved `MaskPlan` is the target
  collection's own rules UNIONED with the plan for every collection its
  pipeline reads via a join stage (`lookup_referenced_plan`, walking nested
  pipelines the same way `classify.rs`'s deny-walk does) — because a `$lookup`
  embeds the *foreign* collection's documents inside the *local* document, and
  provenance of which sub-field came from which collection is not preserved
  in the reply. This is a deliberate, safe over-mask: if `payments.card` is
  masked and an `orders` aggregate embeds `payments` via `$lookup`, `card` is
  masked wherever it appears in the joined document, even under a field name
  that also exists (unmasked) natively on `orders`. A same-named field that
  legitimately means something different on the two collections is masked
  too — the documented cost of name-based, provenance-free masking.
- **The stored per-cursor `MaskPlan` (`CursorEntry.mask`), not a
  per-`getMore` re-resolution, is what a `getMore` reply is masked against.**
  `account_cursor` resolves the SAME plan `masked_reply_frame` used for
  `firstBatch` (via the shared `resolve_data_plan`, including the `$lookup`
  union above) and stores it on the cursor entry at creation time; every
  later `getMore` reuses that stored plan verbatim. This is what guarantees a
  continuation batch can never mask *less* than the first — masking
  determinism across `getMore`, the BSON analog of PG/MySQL's per-statement
  masking plan staying fixed for the life of a portal/resultset.
- **Audit parity reconciliation (Task 7): one `statement` event per relayed
  command, carrying `masked` when a reply was masked, plus one session-end
  `mask_summary`** — matching the PG/MySQL shape exactly (verified against
  `src/mysql/proxy/session.rs`'s `note_masked`/`emit_mask_summary`), replacing
  an earlier draft that emitted a SEPARATE `masked` statement event per masked
  reply (a double-emission bug caught before M4 shipped, not a behavior
  change to masking itself — only to the audit record shape).
  `masked_reply_frame` no longer emits any event itself: it folds the
  reply's per-field tallies into the session-wide `mask_totals`
  (`MaskCounts::merge`) and stages the rendered `MaskedColumn` list on
  `Session::last_masked`, which the relay tail's masked-frame arm `take()`s
  into the `RelayOutcome` that `audit_statement` turns into the ONE
  `statement` event's `masked` field. `emit_mask_summary` (mirroring MySQL's)
  rolls `mask_totals` into a single `mask_summary` event at clean disconnect.
- **Known limitation, honestly recorded: name-based masking has no column
  provenance, so a pipeline stage that renames or recomputes a masked field's
  *value* into a new field name can surface it unmasked.**
  `{$project: {x: "$ssn"}}` or `{$group: {_id: "$ssn"}}` copies `ssn`'s raw
  value into a field named `x`/`_id`, which carries no mask rule of its own —
  BSON replies carry no equivalent of PostgreSQL's RowDescription OID/attnum
  or MySQL's `ColumnDefinition41 org_name` to trace `x` back to `ssn`, so
  there is no provenance signal masking could use to catch the rename. `M4`
  closes the most direct version of this gap by refusing `distinct` on a
  masked key outright (no rename possible — the value comes back under its
  own field name, `values`, so it is refused rather than left to leak); the
  `$group`/`$project` rename/recompute class is accepted as a known
  limitation, matching the project's careless-agent threat model (masking
  guards against the ordinary allowed read surface accidentally exposing a
  sensitive field) rather than a hardened defense against a user who
  deliberately writes a pipeline to exfiltrate a masked value under a new
  name. Parallel to the PG decision (above) that a view's expression/function
  output columns fall back to name-matching or go unmasked — both are the
  same class of "a value-transforming layer breaks provenance-based masking"
  limitation, in their respective engines' idiom.
- **Deferred, non-blocking optimization: post-preflight-namespace refresh.**
  A view/collection created after agent-shieldr's preflight snapshot is masked
  fail-closed by name (case above) rather than resolved to its precise
  view-source rules — safe (never a leak) but can over-mask a same-named
  field that isn't actually masked on the real source. A one-time
  between-commands catalog re-snapshot (PG/MySQL parity: see "Unknown
  relations refresh the catalog BETWEEN commands" above) would upgrade this
  from over-mask to precise resolution. M4 ships the fail-closed by-name
  behavior (the safety requirement); the refresh is recorded here as a
  follow-up optimization, not a gate requirement — the `*.field` wildcard
  rule form is the escape hatch for a user who wants guaranteed masking of a
  relation created after startup.
- **Integration proof** (`tests/integration_mongo.rs`, both `mongo:7.0` and
  `mongo:8.0`): a field masked at top level and nested inside a subdocument
  stays masked across `find` + `getMore` continuation batches
  (`m4_masks_fields_top_level_nested_and_across_getmore`); a masked
  non-string value comes back `null` while sibling fields are untouched
  (`m4_non_string_field_degrades_to_null`); a query against a view masks its
  source collection's rule (`m4_masks_through_a_view`); an `aggregate` with a
  real `$lookup` (`orders` joined to `payments` on `pid`) masks every
  looked-up `payments.card` across every `getMore` batch of a 250-document,
  `batch_size(50)` cursor (`m4_masks_aggregate_lookup_across_getmore`) —
  closing the gap the unit-only `getmore_aggregate_lookup_is_masked_from_stored_plan`
  test could not, by driving the real wire path end-to-end instead of calling
  `resolve_data_plan`/`masked_reply_frame` directly.

## MongoDB engine (M5)

- **Two-layer caps, PG/MySQL split.** Layer A injects `limit: max_rows` into
  an unbounded `find` and appends a trailing `{$limit: max_rows}` to an
  `aggregate` not already bounded by a trailing `$limit <= max_rows`; an
  existing client bound is left for Layer B. Composed on top of the
  `maxTimeMS` rewrite (both may rewrite one command). Audited `rewritten`.
- **Only a trailing `$limit` counts as bounded** — an earlier `$limit` can be
  re-expanded by a later `$unwind`/`$lookup`, so only the last stage is
  inspected; an above-cap or fractional/non-numeric `$limit` is treated as
  unbounded (fail closed).
- **Layer B runtime accounting** on the per-cursor `CursorEntry.rows`, fed by
  a zero-copy `count_batch` (`RawDocument`), across `firstBatch` + every
  `nextBatch`. Overflow when `total > max_rows`, or `total == max_rows` with a
  nonzero upstream cursor id (close now, avoid an empty getMore). Applies to
  Data cursors (find/aggregate/listIndexes); listCollections metadata and
  inline `count`/`distinct` are not capped.
- **Truncate + close + kill, one parse.** The overflowing batch is truncated
  to `keep`, the client `cursor.id` forced to 0, and — sharing the M4 parse —
  masked if a mask plan applies (truncate first, so only forwarded docs are
  masked/counted). Audit reason `row cap exceeded; upstream canceled`,
  `rows == cap`.
- **Upstream cancellation on the session's own connection** (the MySQL M5
  asymmetry: request-response means the connection is idle post-reply, so no
  side connection). A single-batch overflow (`cursor.id == 0`) needs no kill.
  **A failed upstream `killCursors` tears the session down (fail closed)**;
  `maxTimeMS` + server cursor timeout are the backstop. killCursors targets
  the cursor's real `cursor.ns`; a collectionless-aggregate namespace that the
  server refuses to kill therefore fails closed (rare, safe).
- **The layer1-disabled test harness does not cap** (Layer B keys off the
  classified command name, which is `"unclassified"` when
  `layer1_enforce == false`); production always enforces layer 1.
- **Integration proof** (`tests/integration_mongo.rs`, both `mongo:7.0` and
  `mongo:8.0`): a client `limit(200)` above a `max_rows = 5` cap, read at
  `batch_size(2)` (forcing several `getMore` round-trips), truncates to
  exactly 5 client-visible documents and audits `row cap exceeded; upstream
  canceled` with `rows == 5`
  (`m5_runtime_cap_truncates_across_getmore_and_kills_upstream`) — the
  authoritative kill-proof is this audit assertion (emitted only if
  `kill_upstream_cursor` returned `Ok`) plus `n == cap`; a `serverStatus`
  open-cursor check is included only as best-effort corroboration
  (`eprintln!`s a note if nonzero, never a hard assert — server-global cursor
  counts are timing-sensitive on a slow host). A read under the cap returns
  every document with no cap event (`m5_read_under_cap_is_untouched`). An
  unbounded `find` under a `max_rows = 10` cap is bounded server-side by Layer
  A alone — the client gets exactly 10 documents and the forwarded command is
  audited `rewritten` with an injected `limit`
  (`m5_layer_a_injects_limit_on_unbounded_find`). Cap and masking compose: a
  `max_rows = 5` cap with `users.email:redact` configured and a client
  `limit(100)` still truncates to 5 documents, every one masked
  (`m5_cap_and_masking_compose`).

## MongoDB engine (M6)

- **Audit `decision` vocabulary already unified and in parity — verified, not
  changed.** The MongoDB engine emits the unified `allowed`/`rewritten`/`rejected`
  decisions the shared `audit/viewer.rs` colorizer renders, and `rewritten`
  already reflects a **request-side** rewrite (maxTimeMS clamping + `limit`/
  `$limit` injection) — matching the spec's "M6-unified" definition ("`rewritten`
  covers `maxTimeMS` clamping and limit injection", spec ~line 343) and the PG
  (`decision` from `info.rewritten`) and MySQL (`decision` from
  `forward_sql.is_some()`) engines exactly. A reply-only row-cap truncation or
  field masking does NOT flip the decision: it is conveyed by the statement
  event's `reason`/`rows`/`masked` fields, and the event stays `allowed` unless
  the request was also rewritten — so a `getMore` cap-hit audits `allowed` (with
  `reason`/`rows` set), and a `find`/`aggregate` cap-hit usually audits
  `rewritten` — an unbounded read gets `maxTimeMS`/`limit` injected (a request
  rewrite) — but a read that already carries a client `maxTimeMS` (at or under
  the timeout) AND a client `limit` is left un-rewritten and audits `allowed`
  even on a cap-hit (the cap conveyed by `reason`/`rows`). This mirrors PG/MySQL,
  whose `decision` likewise reflects only the request-side rewrite. No code
  change; M6 records this parity.
- **The row cap counts documents, not bytes (volume-vs-count limitation).** The
  runtime cap counts result documents across `firstBatch`/`nextBatch`; a
  `$group`/`$facet` accumulator that collects many rows into ONE document (e.g.
  `{$push: "$$ROOT"}`) returns a single document under the cap regardless of how
  many source rows it aggregated. This is backstopped by MongoDB's own 16 MB BSON
  document limit — the cap bounds the count of the shapes the wire exposes, not
  the total volume a single shape can carry. Same provenance-limitation class as
  name-based masking (M4) and `distinct`-not-cursor: honestly recorded, matching
  the careless-agent threat model rather than a hardened defense against a
  deliberately volume-maximizing pipeline.
- **`agent-shieldr check`/`init` engine-awareness.** `check` was already MongoDB-aware
  (the `main.rs` dispatch since M1: connect/auth, server version,
  privilege-verified read-only, view-catalog snapshot with a degraded-mode
  warning), and `Proxy::bind` runs the same preflight, so the write-capable-user
  refusal was already proven
  (`preflight_refuses_write_capable_upstream_user`). M6 adds the missing
  standalone `check`-preflight SUCCESS test
  (`check_preflight_succeeds_for_read_only_user`, mirroring MySQL M6's
  `scenario_check_preflight_succeeds`) and a `mongodb://` example in the `init`
  template (guarded by `init_template_documents_every_engine_scheme`). No runtime
  wiring change.
- **ARCHITECTURE.md gains the MongoDB engine section** (§14), paralleling the PG
  (§1–§12) and MySQL (§13) sections: OP_MSG framing + flag policy, hello
  termination + SCRAM auth, the command/stage allowlist + JS deny-walk +
  deny-collections + maxTimeMS, the session state machine + cursor registry,
  name-based masking + view catalog + `$lookup` tightening, the two-layer caps +
  upstream `killCursors`, the privilege-verification preflight, and audit parity.
- **Demo, CI, and musl.** `scripts/demo-mongo.sh` (+ `just demo-mongo`) mirrors
  `demo-mysql.sh`, with the MongoDB twist that the upstream user must be a
  verified `read`-role user (root is refused by preflight). The four-database CI
  matrix already runs both mongo images (`.github/workflows/ci.yml` pre-pulls
  `mongo:7.0` + `mongo:8.0` and runs `classifier_mongo` + `integration_mongo`,
  wired in M1). The musl static build already includes the MongoDB engine: `bson`
  is pure Rust and the `mongodb` driver is a dev-dependency only (its optional C
  `mongocrypt-sys` backend is not enabled under default features, and is absent
  from the `[[bin]]` release build regardless), so the static binary stays
  C-toolchain-free — the same posture the MySQL engine's
  `flate2`/`zlib-rs` pin achieves for `mysql_common`.

**MongoDB parity project complete (M1–M6). agent-shieldr now enforces read-only,
deny-collections, field masking, and result caps across PostgreSQL,
MySQL/MariaDB, and MongoDB, behind one binary, config, and audit log.**

## Redis engine (M1–M6)

The fourth engine, built as one continuous plan under the same M1→M6 gate
discipline (spec: `docs/superpowers/specs/2026-07-22-redis-engine-design.md`).
One section because one plan; grouped below.

### Scope and the roadmap reversal

- **The 2026-07-14 survey's deprioritization of Redis is reversed.** The
  survey's observation — native ACLs (`+@read`) already solve read-only — was
  true but incomplete: ACLs solve read-only, not deny-keys, masking, result
  caps, or the audit log, and agent-shieldr's pitch is one uniform read-only tool
  an agent can be pointed at any of the four databases. The ACL observation
  survives inverted: a `+@read`-style ACL user is *required* and
  startup-verified as layer 2 (below). The roadmap bullet now points here.
- **Tested targets are Redis 7 and 8** (`redis:7-alpine` + `redis:8-alpine` —
  the ACL-era floor plus current). Valkey, KeyDB, ElastiCache, and Upstash
  speak the same protocol and are expected-compatible but untested and
  unpromised; managed-service quirks (restricted `INFO`/`ACL`, RESP proxies)
  fail closed at preflight. Standalone only: a cluster-enabled upstream
  (`INFO` `cluster_enabled:1`) is refused — MOVED/ASK redirects can never
  reach a client through agent-shieldr; Sentinel discovery is out of scope.
  Replica upstreams are allowed (`role` reported honestly in the proxy-built
  `HELLO` reply).

### Wire and session model

- **RESP2 only, both sides.** The proxy never sends `HELLO 3` upstream and
  answers a client's `HELLO 3` with `-NOPROTO` — the standard downgrade path
  every mainstream client follows to RESP2 (integration-proven with the
  `redis` crate client). This halves the reply-type surface (no maps/sets/
  doubles/big numbers/push frames) and structurally eliminates pub/sub push
  and client-tracking invalidation — the `OP_COMPRESSED`-refusal analog.
  Inline (non-RESP plaintext) commands are refused.
- **No new runtime dependency.** RESP2 is five length-/line-delimited types;
  `src/redis/wire.rs` hand-rolls it (the `postgres-protocol`/`mysql_common`/
  `bson` analog). Considered and rejected: a `redis`-crate data path (buffers
  whole replies, violating the raw-frame rule) and the `redis-protocol` crate
  (a runtime dependency to avoid ~400 lines of trivial framing). The glob
  matcher is likewise hand-rolled (Redis glob ≠ regex; no crate).
- **Trust on loopback; `AUTH`/`HELLO`/`RESET`/`QUIT` are proxy-terminated,
  never relayed.** A client `AUTH` gets `+OK` without comparison or relay
  (the same trust posture as every engine's client side); `HELLO`/`HELLO 2`
  gets a proxy-built reply from the preflight snapshot (honest `role`,
  `proto:2` — never relayed upstream, so no upstream identity/topology
  leak); `RESET` answers `+RESET` and clears session-local state (db index
  and the scan registry). Each session opens its own upstream connection and
  authenticates with the URL credentials.
- **Proxy-terminated verbs emit NO audit events — recorded stance.**
  Connect/disconnect events bracket the session and every classified command
  (relayed or refused) is audited, but `AUTH`/`HELLO`/`RESET`/`QUIT` —
  including a client's `HELLO 3` attempt — leave no per-command trace. A
  `HELLO 3` probe is therefore forensically invisible today. If that
  visibility is ever wanted, these should get their own event kind — they
  succeed from the client's view, so labeling them `rejected` would be
  wrong. Two adjacent audit gaps, same honesty: a command whose relay fails
  mid-reply tears the session down without its `statement` event
  (forwarded-yet-unlogged), and Redis `statement` events carry no
  `duration_ms` (PG/MySQL/Mongo populate it) — both candidates for a later
  audit-polish pass, neither hides a *policy* decision (refusals always
  audit before any relay).
- **`rediss://` is a TLS floor, not a hint.** Query parameters that would
  downgrade it (`tls=false`, `sslmode=disable`/`sslmode=prefer`) are
  rejected at URL parse — deny-by-default reject, not a silent clamp.
- **The `timeout` setting is a per-command reply deadline that fails
  closed.** Redis has no way to cancel an in-flight command (no
  `maxTimeMS`/`KILL QUERY`/`killCursors` analog), so an overdue reply tears
  the session down rather than leave an unbounded command owning the
  connection.

### Preflight (layer 2): behavioral verification by inversion

- **No `ACL GETUSER` output parsing — verification is behavioral.** Parsing
  was considered during planning and rejected twice over: ACL syntax and
  default-permission semantics have shifted across Redis versions (a parser
  is one more thing to drift), and a properly restricted user is not
  permitted to run `ACL GETUSER` at all (admin-gated) — so the verification
  *inverts*: an admin command SUCCEEDING is the failure signal. Preflight
  runs `ACL GETUSER <user>` and `CONFIG GET maxmemory` (both must **fail**;
  success proves admin privilege → refuse startup), `DEL` and `EXPIRE` of a
  random 128-bit hex key (both must fail `NOPERM`, or `READONLY` on a
  replica — two independent `@write`-category probes that are no-ops on a
  nonexistent key even if they slipped through), and one `GET` of a random
  key (must **succeed**, proving the read grant works). All five must pass;
  no opt-out — the MongoDB `connectionStatus`-preflight posture. Behavioral
  checks hold identically on 7, 8, and managed offerings.
- **One canonical ACL recipe, drift-guarded.** `READ_ONLY_ACL_RECIPE`
  (`src/redis/proxy/preflight.rs`) is referenced by every preflight bail
  message and embedded verbatim in the `init` template and README; a test
  asserts the template contains the const verbatim, so the documented recipe
  cannot drift from the one the errors name.

### Classifier (layer 1) and deny-keys

- **Command-name allowlist with per-command key-position specs**; unknown or
  unlisted commands refuse with `-NOPERM agent-shieldr: …` (the error class SDKs
  already handle as a normal ACL denial) and audit `rejected`. Notable
  denies, each with its recorded reason: `KEYS` (O(N) over the keyspace with
  no per-command timeout to inject; `SCAN` is the strictly better,
  cap-accountable path — the rejection message says "use SCAN");
  `SORT`/`SORT_RO` (`BY`/`GET` patterns dereference arbitrary keys — a
  deny-keys bypass); `DUMP` (opaque serialization bypasses masking);
  `RANDOMKEY`/`SRANDMEMBER`/`ZRANDMEMBER`/`HRANDFIELD` (uncontrolled
  key/field disclosure; random sampling defeats deterministic policy);
  `XREAD` (blocking mode; ranges are covered by `XRANGE`); the `MULTI`
  family (queues server-side state; read-only MULTI/EXEC is a named
  follow-up spec); all scripting (`EVAL*`/`FCALL*` — opaque code, the
  `$where`/JS-deny-walk analog); `OBJECT`/`DEBUG`/`MONITOR`/`CONFIG`/`ACL`/
  `CLIENT LIST|KILL|…` (introspection/admin); `TOUCH` (mutates access
  clocks); `GETEX`/`GETDEL` (read-shaped writes); all pub/sub (denied
  explicitly, and structurally impossible under RESP2 anyway); all writes.
- **Deny-keys are RAW Redis globs carried in the existing `--deny-table`
  flag** — `rules::DenyTable` is deliberately NOT reused (unlike the Mongo
  engine, which shares it): its `schema.table` dot-split would corrupt any
  glob containing `.`, a perfectly ordinary key character. One hand-rolled
  matcher (`masks::glob_match`) serves both deny-keys and mask-rule key
  globs. Matching is db-agnostic — globs apply in every `SELECT`-ed db —
  and runs on every key argument of every allowed command, plus on `SCAN`
  discovery replies (existence-hiding, the `listCollections`-filter analog).
- **The glob matcher is an iterative O(n·m) single-backtrack matcher, not a
  byte-port of Redis's `stringmatchlen`.** The first implementation was a
  clean recursive matcher with an exponential worst case (~72 s on a crafted
  pattern — a DoS on the classify path); the rewrite is iterative with one
  `*` backtrack point (~209 ns on the same input) and was differential-fuzzed
  clean over 36.5 M cases.
- **`MEMORY USAGE` refuses a denied key even with `layer1_enforce = false`.**
  The `MEMORY`/`COMMAND`/`CLIENT` subcommand families are validated before
  the test-only layer-1 bypass (their gating is not part of the
  read-vs-write allowlist that flag exists to toggle), so a denied key's
  size is never disclosed under any configuration — more restrictive than
  strictly required; kept.

### Caps

- **Layer A clamps via a per-family option-grammar walk, not token
  scanning.** `walk_options` knows each command family's option grammar
  (`MATCH pat`, `COUNT n`, `LIMIT off n`, `WITHSCORES`, `NOVALUES`, …) and
  steps by declared arity, so a key or pattern argument literally spelled
  `COUNT`/`LIMIT` can never be misread as an option keyword and rewritten —
  a real rewrite-corruption bug caught in review and closed with
  full-args-equality regression tests. Unrecognized or malformed grammars
  leave the args untouched (Layer B still truncates the reply). Index
  ranges (`LRANGE`/`ZRANGE`-family) get their stop rewritten to
  `start + max_rows − 1`; a missing `COUNT` on SCAN defaults to 10
  server-side and is left alone.
- **Scan-family option denial (deny-by-default).** The scan family
  (SCAN/SSCAN/HSCAN/ZSCAN) refuses any option token the proxy doesn't
  recognize — unknown options are rejected rather than relayed. This closes
  a masking-bypass where an unrecognized option like `NOSCORES` (Redis 8)
  changes the reply shape (ZSCAN returns members-only instead of
  member/score pairs), and the mask engine assumes the documented reply
  shape.
- **`COUNT`/`LIMIT` values of `-1` are treated as unbounded and clamped.**
  For the `ZRANGEBYSCORE`/`ZRANGEBYLEX` `LIMIT` families `-1` legitimately
  means "all" upstream; for `XRANGE`/`XREVRANGE` `COUNT`, `-1` is an
  upstream *error* — so the clamp deliberately turns a would-be error reply
  into a successful capped read. Recorded because it is the one place the
  proxy is more permissive than the server about a malformed input.
- **Positional requests are refused, never truncated.**
  `MGET`/`HMGET`/`SMISMEMBER`/`ZMSCORE` replies map 1:1 to the requested
  keys/fields/members; naming more than `max_rows` of them refuses at
  classify time, because a truncated reply would silently misalign values
  against what was asked for.
- **Metadata (`Opaque`-shaped) replies are exempt from caps and masks.**
  Scalar and metadata replies (`TTL`, `HKEYS`, `INFO`, `COMMAND DOCS`, …)
  relay verbatim; the row cap counts *logical rows* on data-bearing array
  shapes only — pairs for `HGETALL`/`HSCAN`/`WITHSCORES` (truncation is
  pair-aligned, never splitting a field/value or member/score pair), keys
  for `SCAN`, elements otherwise. This is the plan-level sharpening of the
  spec's "non-positional array replies" wording. Single values
  (`GET`/`GETRANGE`) are never capped — the cap counts rows, not bytes, on
  every engine.
- **`ScanRegistry`: known-cursor policy, per-cursor budget, cursor
  zeroing.** Per session, fingerprinted by (db, command, key/keyspace): a
  cursor argument that is neither `0` nor one the proxy itself returned for
  that fingerprint is refused *without contacting the upstream* (a
  fabricated cursor would otherwise skip accounting — the Mongo `getMore`
  known-id policy transplanted); each iteration carries a cumulative
  `max_rows` budget; on exhaustion the returned cursor is rewritten to `0`,
  cleanly ending the iteration (SCAN cursors are stateless server-side, so
  there is no `killCursors` analog to run). The registry is bounded (fixed
  capacity, oldest evicted); eviction or capacity pressure can only cause a
  *refusal* of a since-forgotten cursor, never an accounting bypass — the
  refusal-only failure mode, accepted as restrictive-by-design.
- **An exactly-exhausted SCAN budget costs one empty round-trip.** When
  earlier batches consume the budget exactly, the cursor is still returned
  live; the next `SCAN` is admitted with `remaining = 0`, its batch
  truncates to empty, and *that* reply carries the zeroed cursor. One wasted
  round-trip; never an over-delivery.
- **Volume-vs-count caveat (cap truncation).** Layer B truncation
  read-and-discards over-cap elements to stay frame-synced, so discarded
  elements still cross the upstream→proxy link even though the client never
  sees them (the discard path reuses the same streaming parser as the
  forward path — one consumer, two sinks). The cap bounds what the client
  receives, not what the upstream transmits — the same caveat as the Mongo
  cap, in RESP form. Layer A clamps keep the common cases (explicit ranges,
  SCAN `COUNT`) from over-fetching at all.

### Masking

- **Mask rules get a Redis-aware parser** (`glob[.field][:strategy]`): the
  strategy is split off the *last* `:` only when the suffix is a known
  strategy name (conventional key names contain `:`); then `glob.field`
  masks a hash field on matching keys and a bare `glob` (or `glob.*`) masks
  the whole value. Documented caveat: a key glob containing `.` parses as a
  field rule — write `glob.*` to force whole-value semantics. One
  sharp-edge note: the known-strategy check is alphabetic-suffix-only, so a
  typo'd `:bogus2` suffix folds into the glob silently rather than erroring.
- **Field rules are INERT on `Values`-shaped replies (streams) — pinned by
  test, not a bug.** `XRANGE`/`XREVRANGE` replies are flat
  `[id, [field, value, …]]` entry arrays with no per-field attribution in
  the reply walk, so a hash-field rule (`stream:*.email`) does nothing
  there; a *whole-value* rule on the stream key masks every bulk string in
  the entry — over-masking entry IDs and field names along with values
  (recursive over-mask, ratified fail-closed). The integration probe
  `stream_field_rule_inert_probe` pins both halves: use whole-value rules
  for streams.
- **`HVALS` over-masks.** A key with *any* matching field rule has every
  `HVALS` value masked (whole-rule-else-first-field-rule) — field names are
  not present in the reply to attribute against, the `plan_by_name`
  fail-closed precedent. `HKEYS`/`HEXISTS`/`HSTRLEN` are field-name/metadata
  reads, not values: unmasked.
- **`HSCAN` replies are always processed with `Pairs` semantics — NOVALUES
  is deliberately not sniffed from the request.** An `HSCAN … NOVALUES`
  reply (field names only) may get odd-position *names* over-masked as if
  they were values. Sniffing `NOVALUES` out of the raw args to special-case
  it could be spoofed by a `MATCH` pattern of the same spelling, and
  under-masking is the failure mode that matters — fail closed.
- **Other ratified fail-closed masking calls**: field-rule-over-whole-rule
  precedence per field; a positional anomaly (more reply elements than
  requested keys/fields — an upstream protocol surprise) suppresses the
  unattributable element to `NullBulk` rather than forwarding it;
  `Error` replies pass unmasked (they carry no data value); integer replies
  for masked values degrade to null bulk (`$-1`), the
  non-string-degrades-to-null analog. A single-value reply that must be
  masked but exceeds the 16 MiB buffered-read cap tears the session down —
  a value that cannot be masked is never forwarded.
- **Masking is output-only — the oracle limitation, as on every engine.**
  Predicate/membership reads against masked values (`SISMEMBER`, `ZSCORE`,
  `ZRANK`, `LPOS`, `BITCOUNT`-derived reads) remain possible for allowed
  keys, the same documented limitation as filtering on a masked column in
  the SQL engines.

### Dependencies and testing

- **Runtime: none added.** Dev-dependencies: `redis` 1.4.1 (`tokio-comp`) as
  the integration-test client only — the
  `tokio-postgres`/`mysql_async`/`mongodb` analog, never on the data path —
  plus testcontainers images `redis:7-alpine` and `redis:8-alpine`, pinned
  and pre-pulled. During M5 testing the crate's
  `StreamId::from_array_value` was found to double-consume via `first_mut`
  (verified against vendored source); the stream tests work around it by
  walking raw `redis::Value` replies instead — a candidate for an upstream
  report, no effect on agent-shieldr's own code.
- **The full five-database CI matrix** runs both Redis images through
  `cargo test --test classifier_redis` and `--test integration_redis`
  alongside the PG/MySQL/MariaDB/Mongo suites (wired into
  `.github/workflows/ci.yml` in this final milestone — the plan had left CI
  untouched; caught in the docs audit); the musl static build includes the
  Redis engine with no C-toolchain impact (the engine adds no runtime
  dependency at all).

**Redis parity project complete (M1–M6). agent-shieldr now enforces read-only,
deny-keys, masking, and result caps across PostgreSQL, MySQL/MariaDB,
MongoDB, and Redis, behind one binary, config, and audit log.**

## Roadmap: next database targets (survey, 2026-07-14)

Surveyed candidates for extending engine compatibility. Conclusions recorded
here; the MySQL parity plan that gated this work is now complete (M1–M6), so
these next-engine candidates are unblocked.

- **Tier 0 — wire-compatible services on existing engines (do anytime).**
  Many hosted databases speak the PG or MySQL wire protocol verbatim; what
  is missing is a test matrix and a documented compatibility list, not code.
  PG wire: Supabase (design doc exists), Neon, RDS/Aurora Postgres, AlloyDB,
  CockroachDB, YugabyteDB, TimescaleDB. MySQL wire: PlanetScale/Vitess, TiDB,
  RDS/Aurora MySQL (the session-persistence preflight probe is load-bearing
  here — these multiplex). Best compatibility-per-effort available.
- **Tier 1 — MongoDB is the chosen third engine.** One engine also covers
  Amazon DocumentDB, Cosmos DB (Mongo API), and FerretDB. Tractable because
  there is no SQL: `OP_MSG` framing carries commands as structured BSON, so
  classification is a command-name allowlist (`find`, `aggregate`, `count`,
  `distinct`, `getMore`, `listCollections`, …) plus a deny-walk for
  write-capable escape hatches (`$out`/`$merge` stages, `$where`,
  `mapReduce`, `$function`/`$accumulator`) — unknown command names reject,
  failing closed with no parser dependency. Masking is field-name based on
  BSON reply documents (no catalog/OID layer); row caps translate to
  `limit`/`batchSize` injection plus cursor accounting across `getMore`;
  auth is SCRAM-SHA-256/SHA-1 (family already implemented for PG).
  Deny-by-default leanings for the eventual design: refuse `OP_COMPRESSED`
  and legacy opcodes; cursor/session tracking is the main design question.
- **Tier 2 — SQL Server (TDS): real enterprise demand, deferred.** Largest
  lift of the candidates (TDS framing, NTLM/Kerberos/Entra auth) and
  sqlparser-rs T-SQL coverage is weaker than its MySQL dialect.
- **Deprioritized:** Redis (native ACLs `+@read` already solve read-only;
  proxy adds little beyond audit) — **reversed 2026-07-22**: ACLs solve
  read-only but not deny-keys, masking, result caps, or audit, and the
  pitch is one uniform read-only tool across all four databases; Redis is
  now the shipped fourth engine — see "Redis engine (M1–M6)" above.
  SQLite/DuckDB (embedded, no wire protocol — a network proxy is the wrong
  shape) and Oracle (proprietary, undocumented protocol) remain
  deprioritized.

## Dependencies

No dependencies beyond the PRD list plus the utility crates it permits
(`sha2`, `rand`, `time`, `colored`) and obvious ones (`bytes`, `hex`,
`serde_json`, `tokio-rustls`, `rustls-native-certs`, `tracing-subscriber`;
`tempfile` as a dev-dependency). `time` is used instead of `chrono` (the PRD
allows either).

- **HTTP secret broker (`src/broker/`)**: `hyper` 1.x + `hyper-util` +
  `hyper-rustls` 0.27 + `http-body-util` (+ `http-body` directly, once
  `MeteredBody`'s `impl Body` needed the trait imported outside the
  `http_body_util` re-export path) for the loopback relay server and its
  upstream client, `http` for URI/header types shared with `net.rs`'s
  existing dependency. `hyper-rustls` is configured with the `aws-lc-rs`
  crypto feature to match `rustls`'s default provider (already used by
  `crate::net`'s upstream-DB TLS path), so exactly one `CryptoProvider` is
  compiled into the binary and `rustls`'s `ClientConfig::builder()` selects
  it unambiguously — no process-wide `install_default` is needed and no
  dual-backend detection panic can occur. (Enabling `hyper-rustls`'s `ring`
  feature instead would link a second provider alongside `aws-lc-rs` and make
  `builder()` ambiguous.)

## HTTP secret broker

- **"No network calls other than the upstream database" is deliberately
  extended.** The PRD's rule exists to keep agent-shieldr from becoming a general
  egress path; the broker's entire purpose is to *be* one, but only for
  connections an operator explicitly configured. Scope is limited to the
  `[[broker.upstream]]` allowlist in `agent-shieldr.toml` — a name not in that list
  404s before any outbound connection is attempted — and there is still no
  telemetry and no other implicit network access. Nothing changes for the
  PG/MySQL/MongoDB data paths, which remain upstream-database-only.
- **Secrets are env-only and fail closed.** The `secret` field in
  `[[broker.upstream]]` must be a single, whole-field `${ENV_VAR}` reference;
  `resolve_broker` rejects at startup any value that is a literal
  (`secret = "sk-..."`) or a partial/templated reference
  (`secret = "pre-${VAR}"`) rather than silently treating it as a literal —
  stricter than the original plan text, which only implied env-sourcing. A
  managed on-disk secret store was considered and rejected: a plaintext file
  is readable by the same OS user the agent runs as, which defeats "the agent
  can use the key but can't read it," and an OS keychain adds a dependency
  and doesn't work headlessly on Linux (the primary deployment target).
  Env-only keeps the secret out of every file agent-shieldr controls; the
  resolved `HeaderValue` is also marked `set_sensitive(true)` so it can't leak
  into `Debug`/log output.
- **Audit-only enforcement in v1, with one deny-by-default exception.**
  Unlike the SQL/Mongo engines' allowlist classifiers, the broker does not
  restrict method, path, or request/response content on a configured
  upstream — every request is logged (method, path, status, byte counts,
  duration; query string and headers are not persisted) but not filtered.
  Method/path allowlisting, response redaction, and rate/byte caps are named
  as future milestones, not implemented. The one point that *is*
  deny-by-default, consistent with the rest of the project: routing. An
  upstream name absent from `[[broker.upstream]]` is refused (404) without
  contacting any upstream.
- **Full TLS verification to broker upstreams.** The broker's `hyper-rustls`
  client uses native root certificates with standard certificate- and
  hostname-verification; there is no `sslmode=prefer`-style relaxed mode as
  on the DB paths, because these are real third-party internet endpoints
  (`api.openai.com`, etc.), not an operator-controlled database host.
