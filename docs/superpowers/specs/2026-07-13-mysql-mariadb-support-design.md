# MySQL / MariaDB support — design

Date: 2026-07-13
Status: approved (brainstorm complete, pending implementation plan)

## Summary

Add a MySQL/MariaDB engine to agent-shieldr with full feature parity to the
Postgres engine: statement-allowlist classification, a session-level read-only
guard, deny-tables, column masking, two-layer row caps, and the same audit
log — behind the same CLI and config. One binary; the upstream URL scheme
(`mysql://`, alias `mariadb://`) selects the engine. Supported servers:
**MySQL 8.0+ and MariaDB 10.6+** (older versions may work but are not tested
or promised).

The MySQL classic protocol shares nothing with Postgres framing, auth, or
result encoding, so this is a new protocol stack beside the existing one —
not an increment on it. The engine-agnostic layers (config, audit, masking
strategies, policy verdicts, deny-table rules, row-cap accounting) are shared;
everything wire- or grammar-specific is per-engine.

## Decisions (made during brainstorm)

1. **SQL parser**: `sqlparser-rs` with `MySqlDialect`. There is no extractable
   "real MySQL parser" library (no libpg_query equivalent), so the PRD's ban
   on sqlparser-rs — written for the Postgres path, where pg_query is strictly
   better — gets a **scoped exception for the MySQL engine only**, recorded in
   DECISIONS.md. The ban stays absolute for Postgres classification. Dialect
   gaps fail closed: any statement sqlparser cannot parse is rejected, so
   parser gaps become false rejections, never bypasses.
2. **Scope**: full parity in one plan, built milestone-by-milestone (M1→M6
   discipline), ending with the same guarantees on all three databases.
3. **Versions**: MySQL 8.0+ / MariaDB 10.6+. Both auth plugins are implemented
   (`caching_sha2_password` is mandatory — MySQL 8.4 disables
   `mysql_native_password` by default; MariaDB still defaults to native
   password), so 5.7 largely works but is untested and unpromised.
4. **Architecture**: shared core + per-engine stacks in one binary. PG-specific
   code moves under `src/pg/`; the MySQL stack lands in `src/mysql/`; shared
   layers stay at the top level. `main.rs` dispatches on the upstream scheme.

## Goals

- An agent given `mysql://agent@127.0.0.1:6432/app` gets a read-only, masked,
  row-capped, audited view of a MySQL 8 or MariaDB 10.6+ database, with the
  same three-independent-layers guarantee as the Postgres engine.
- Both the text protocol (`COM_QUERY`) and server-side prepared statements
  (`COM_STMT_*`) are enforced — no prepared-statement bypass.
- Every security invariant in the README has a MySQL translation with a test.
- Existing Postgres behavior is unchanged; the full existing suite stays green
  through the restructure.

## Non-goals

- Client-side TLS or non-trust client auth (unchanged from PG engine:
  plaintext trust on loopback, `--allow-remote` gate).
- MySQL replication/binlog commands, X Protocol (mysqlx, port 33060), or the
  compressed protocol.
- Write approval workflows.
- Serving both engines from one running instance (one upstream per proxy,
  as today).

## Architecture

### Module layout

```
src/
  config.rs, errors.rs         shared (config grows engine detection + ssl-mode)
  audit/                       shared (+ `engine` field)
  policy/
    verdict.rs, rules.rs       shared: verdict types, deny-table rules, caps
  masking/
    strategies.rs              shared: null/redact/partial/email/hash
  pg/                          existing code, moved (git mv), behavior frozen
    proxy/{session,upstream,client_side,preflight}
    classify.rs, rewrite.rs    (pg_query)
    catalog.rs, datarow.rs
  mysql/                       new engine
    proxy/{session,upstream,client_side,preflight}
    classify.rs, rewrite.rs    (sqlparser-rs)
    columns.rs                 ColumnDefinition41 → mask resolution
    resultset.rs               text + binary row rewrite
main.rs                        scheme → engine dispatch
```

The restructure is `git mv` + import-path churn, pinned by the existing test
suite; no PG logic changes ride along with the move.

### Engine selection & CLI

- `mysql://` / `mariadb://` upstream → MySQL engine; `postgres://` /
  `postgresql://` → PG engine. Same default listen (`127.0.0.1:6432`).
- `--mask` (`db.table.column`, `*.column`), `--deny-table`, `--max-rows`,
  `--timeout`, `--audit`, profiles, and `${ENV_VAR}` interpolation work
  unchanged. In MySQL terms "schema" and "database" are the same level; the
  three-part mask form is `database.table.column`.
- Upstream TLS accepts MySQL-convention `?ssl-mode=` values (`DISABLED`,
  `PREFERRED`, `REQUIRED`, `VERIFY_CA`, `VERIFY_IDENTITY`) mapped onto the
  existing rustls plumbing, keeping the stricter-than-libpq/libmysql
  hostname-verification semantics already documented for `verify-ca`.
- `agent-shieldr check` and `agent-shieldr init` become engine-aware; `agent-shieldr log` is
  engine-neutral already.

### Wire protocol & auth (mysql/proxy)

MySQL packets: 3-byte little-endian length + 1-byte sequence id; payloads of
16MB−1 or more split across packets. New frame reader/writer with sequence-id
tracking; statements above 16MB are rejected (deny-by-default; no legitimate
agent query needs more).

**Capability pinning.** Resultset framing depends on negotiated capabilities
(`CLIENT_DEPRECATE_EOF` changes terminator packets), and agent-shieldr streams raw
frames. Therefore both connections are pinned to one identical effective
capability set: the proxy advertises to the client only
`client-supported ∩ upstream-advertised ∩ proxy-supported` (upstream
capabilities are known from the startup preflight), then requests exactly the
client's chosen set upstream. Never advertised, ever:

- `CLIENT_MULTI_STATEMENTS` — kills `SELECT 1; DROP TABLE ...` at the protocol
  level before the classifier even runs (defense in depth; the classifier also
  rejects multi-statement text).
- `CLIENT_LOCAL_FILES` — `LOAD DATA LOCAL INFILE` is a client-file
  exfiltration vector.
- `CLIENT_COMPRESS` / `CLIENT_SSL` client-side — plaintext loopback only.

**Client-side handshake**: proxy sends HandshakeV10 with a synthetic thread id
and salt, accepts any credentials (trust on loopback, as PG), replies OK.

**Upstream auth**: `mysql_native_password` (SHA1 scramble) and
`caching_sha2_password` (fast path + full auth over TLS), plus
`AuthSwitchRequest`. caching_sha2 **full** auth over plaintext requires an RSA
key exchange — v1 fails closed at startup with an actionable error ("use
ssl-mode=REQUIRED or a mysql_native_password user"). MariaDB's default native
password works over plaintext.

**Server identity**: the upstream handshake's server-version string
distinguishes MariaDB from MySQL and drives version-dependent SQL (guard
variable names, timeout variable names).

### Read-only: three independent layers

1. **Classifier allowlist** (`sqlparser-rs` + `MySqlDialect`; parse failure →
   reject). Allowed:
   - `SELECT` — rejected if it carries `INTO OUTFILE` / `INTO DUMPFILE`
     (server-filesystem write), `INTO @var`, or locking clauses
     (`FOR UPDATE` / `FOR SHARE` / `LOCK IN SHARE MODE`).
   - `SHOW ...`, `EXPLAIN` / `DESCRIBE`. `EXPLAIN ANALYZE` *executes* the
     statement on MySQL, so its inner statement is fully classified
     (SELECT-only in practice).
   - `USE db` / `COM_INIT_DB` — allowed and *tracked*: the session's current
     database resolves unqualified names for deny-table matching and mask
     rules.
   - Transaction control: `BEGIN` / `START TRANSACTION` rewritten to
     `START TRANSACTION READ ONLY`; `COMMIT`, `ROLLBACK`, `SAVEPOINT` allowed.
   - A short `SET` allowlist drivers actually need: `SET NAMES`,
     `character_set_*`, `collation_*`, `time_zone`, `autocommit`. Charset
     values are themselves allowlisted to ASCII-transparent encodings
     (`utf8`, `utf8mb4`, `ascii`, `latin1`, `binary`): a non-ASCII-transparent
     multibyte charset (gbk, sjis, big5, ucs2, …) could make query bytes parse
     differently on the server than in the UTF-8-reading classifier.
     Explicitly rejected: `sql_mode` (values like `ANSI_QUOTES` and
     `PIPES_AS_CONCAT` change server-side SQL parsing — a
     classifier/server-disagreement smuggling vector), guard variables
     (`transaction_read_only`, `tx_read_only`, `max_execution_time`,
     `max_statement_time`, `sql_log_bin`), and every `SET GLOBAL`.

   Rejected (not exhaustive — it's an allowlist): all DML/DDL, `CALL`, `DO`,
   `HANDLER`, SQL-level `PREPARE`/`EXECUTE`/`DEALLOCATE`, `XA ...` (the
   two-phase-commit analog), `LOCK TABLES`/`UNLOCK TABLES`,
   `CREATE TEMPORARY TABLE` (temp tables are writable even inside read-only
   transactions — on MySQL and Postgres both — so layer 2 would not catch it),
   `LOAD DATA`, `ANALYZE`/`OPTIMIZE`/`REPAIR`/`FLUSH`/`RESET`, `GRANT`-family,
   `KILL` (except the translated cancel case below).

   Function blocklist (walked over the full AST, including subqueries and
   `LIMIT` expressions, mirroring the exhaustive-JSON-walk lesson from the PG
   engine): `LOAD_FILE` (server-file read/exfiltration), `GET_LOCK` /
   `RELEASE_LOCK` / `RELEASE_ALL_LOCKS` / `IS_FREE_LOCK` / `IS_USED_LOCK`
   (advisory-lock family), `SLEEP`, `MASTER_POS_WAIT` /
   `SOURCE_POS_WAIT`, `LAST_INSERT_ID(expr)` (the with-argument form sets
   session state), `SETVAL`/`NEXTVAL` (MariaDB sequences).

2. **Session guard**, applied once per upstream session and re-applied on
   reset: `SET SESSION transaction_read_only = ON` (MySQL) /
   `SET SESSION tx_read_only = ON` (MariaDB), plus the statement-timeout guard
   (`max_execution_time`, milliseconds, MySQL / `max_statement_time`, seconds,
   MariaDB). Autocommit statements are transactions, so this blocks any write
   the classifier forwards — including DML inside stored functions
   (`ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION`).

   Guard durability:
   - `COM_RESET_CONNECTION` (the `DISCARD ALL` analog) → relay, then re-apply
     guards before the next command is accepted.
   - `COM_CHANGE_USER` → rejected outright (re-auth as another user).
   - `COM_SET_OPTION` → rejected (can re-enable multi-statements).
   - Per-session guard read-back verification after setup (audit event
     `guard_verification_failed`, session refused) and a startup
     session-persistence probe — both ported from the Supabase pooler work —
     catch ProxySQL-style connection multiplexing the way the existing probe
     catches PgBouncer transaction mode.

3. **Optional restricted upstream user** with only `SELECT` grants
   (documentation, not enforcement).

### Session state machine (mysql/proxy/session)

The classic protocol is strictly request-response — no pipelining, no
Sync/discard semantics — so the PG Expect-queue generalizes to "one command,
one response set." Per-command policy at the protocol level (fail closed on
anything unlisted):

| Command | Policy |
|---|---|
| `COM_QUERY` | classify → rewrite → relay (or synthetic ERR) |
| `COM_STMT_PREPARE` | classify; on allow, relay; stmt-id table records verdict + mask/cap metadata |
| `COM_STMT_EXECUTE` / `_CLOSE` / `_RESET` / `_SEND_LONG_DATA` | relay, keyed to prepared stmt-id state |
| `COM_INIT_DB` | track current database, relay |
| `COM_PING`, `COM_QUIT` | relay |
| `COM_RESET_CONNECTION` | relay + guard re-apply |
| everything else (`COM_CHANGE_USER`, `COM_SET_OPTION`, `COM_FIELD_LIST`, `COM_STATISTICS`, admin/replication/debug) | synthetic ERR, audited |

`COM_FIELD_LIST` is deprecated (MySQL 8.0) and leaks column metadata outside
the classified-SQL path; modern drivers use `SHOW COLUMNS`. Rejected.

An unexpected `SERVER_MORE_RESULTS_EXISTS` flag (multi-resultset without
multi-statements or `CALL`, both of which we exclude) is treated as a protocol
violation → synthetic ERR + session teardown, same spirit as the
pipelined-`DISCARD ALL` refusal on the PG side.

Synthetic errors use ERR packets with appropriate MySQL error codes/SQLSTATEs
(e.g. 1235 `ER_NOT_SUPPORTED_YET`-style messaging for policy rejections, 1064
for parse-rejects), so drivers surface them cleanly.

### Masking (mysql/columns, mysql/resultset)

`ColumnDefinition41` carries `schema`, `table` (alias), `org_table` (real
table), `name` (alias), and `org_name` (real column) on every resultset — so
base-table mask rules match directly off wire metadata. No OID catalog map.

Views still report the view's own name in `org_table`, so the
`pg_get_viewdef` technique ports over: on startup (and one-time refresh on
miss), snapshot view definitions from `information_schema.VIEWS`, parse with
sqlparser-rs, and resolve output columns that are plain base-column references
to their base `(table, column)`. Complex outputs (expressions, functions) fall
back to name-matching (`masked_by_name` audit), never left unexamined — same
fail-closed posture as the PG resolver.

Row rewriting, keyed off the column's wire type (`column_type` + charset):

- **Text resultsets** (`COM_QUERY`): every value is a length-encoded string.
  String-typed columns (VARCHAR/VAR_STRING/STRING, TEXT/BLOB with a non-binary
  charset, JSON, ENUM, SET) take the mask text directly. Non-string types
  (ints, decimals, floats, dates, binary blobs) cannot carry a text
  placeholder the client's driver will parse — they degrade to `NULL` (0xFB),
  audited as `degraded_to_null`. Identical rule to the PG binary-format
  decision.
- **Binary resultsets** (`COM_STMT_EXECUTE`): string-typed columns get a
  length-encoded replacement value; non-string columns flip their null-bitmap
  bit and drop the value bytes.

Mask strategies come from shared `masking/strategies.rs` unchanged —
deterministic and join-safe across engines. `NULL` inputs stay `NULL`.

### Row caps & cancellation

- **Layer A (rewrite)**: sqlparser-rs AST rewrite injects `LIMIT max_rows`
  into unbounded top-level `SELECT`s; deparse via the AST's `Display`.
- **Layer B (runtime)**: a row counter on relayed rows; on overflow the proxy
  cancels the upstream query and synthesizes an ERR to the client.

MySQL has no CancelRequest packet — cancellation is a *side connection*
issuing `KILL QUERY <thread-id>`. The PG `cancel_map` becomes: the proxy hands
each client a synthetic connection id in HandshakeV10 and maps it to the
upstream's real thread id. The one non-rejected form of `KILL` is
`KILL QUERY <an-id-the-proxy-issued>`, translated and executed on a fresh
upstream connection — so Ctrl-C in the `mysql` CLI works. `KILL` of arbitrary
ids and `KILL CONNECTION` are rejected.

### Audit

Same JSONL schema plus:

- `engine`: `"postgres"` | `"mysql"` | `"mariadb"`.
- `command`: the `COM_*` name for protocol-level rejections.

Existing events (`degraded_to_null`, `masked_by_name`,
`guard_verification_failed`, verdicts) carry over with identical meanings.

### Preflight (mysql/proxy/preflight)

At startup, on the upstream: connectivity check; server version + flavor
detection (drives guard variable names); capability snapshot (drives the
client-side advertisement); session-persistence probe (set a sentinel session
variable, churn a second connection, read back — refuse multiplexing poolers);
view-definition snapshot for masking. `agent-shieldr check mysql://...` runs the
same preflight standalone.

## Dependencies (to be justified in DECISIONS.md)

- `sqlparser` (MySQL dialect) — the scoped parser exception above.
- `mysql_common` (default-features off) — packet/auth primitives
  (length-encoded integers, ColumnDefinition41, auth scrambles): the analog of
  `postgres-protocol`. Not a client; the data path still streams raw frames.
  Fallback if its API fights the streaming model: hand-rolled packet structs
  plus a `sha1` crate (the scramble math is small).
- Dev-only: `mysql_async` as the integration-test client (the
  `tokio-postgres` analog; drives the binary protocol natively),
  `testcontainers-modules` `mysql` + `mariadb` features, pinned images
  `mysql:8.0` and `mariadb:10.6` (the oldest supported lines, so the test
  matrix exercises the floor).

## Testing

- `tests/classifier_mysql.rs` — unit, no Docker: the full allowlist/blocklist
  matrix, LIMIT injection, deny-tables through alias/join/subquery/CTE,
  guard-variable / `sql_mode` / non-ASCII-transparent-charset SET rejection,
  `INTO OUTFILE`, `EXPLAIN ANALYZE UPDATE`,
  multi-statement text, function blocklist in every expression position.
- `tests/integration_mysql.rs` — testcontainers against **both** `mysql:8.0`
  and `mariadb:10.6`, run with `--test-threads=1` like the PG suite:
  - Writes blocked by each layer independently (classifier off → guard still
    blocks; mirrors the PG `layer1_enforce` proof).
  - Prepared-statement `INSERT` rejected at `COM_STMT_PREPARE`.
  - Masking via text and binary resultsets, through aliases, joins, and views;
    non-string degradation to NULL.
  - Runtime row cap with `KILL QUERY` cancel; injected LIMIT.
  - `COM_RESET_CONNECTION` guard re-apply; guard read-back refusal path.
  - `LOAD DATA LOCAL INFILE` fails (capability withheld).
  - Client cancel (`KILL QUERY <proxy-id>`) translation.
- README security-invariant list gains a MySQL column/translation; every
  invariant listed has a corresponding test, as today.

## Milestones

- **M1 — wire core + read-only floor**: framing, client trust handshake,
  upstream auth (both plugins, TLS), capability pinning, `COM_QUERY`
  passthrough with a minimal SELECT-only allowlist + session guard, audit.
  Gate: SELECTs work via `mysql` CLI against both containers; a write is
  blocked by layer 1 and (with layer 1 disabled) independently by layer 2.
- **M2 — classifier parity + guard durability**: full allowlist/blocklist,
  transaction rewrite, SET allowlist, deny-tables with USE tracking,
  protocol-command policy table, `COM_RESET_CONNECTION` re-apply,
  guard read-back, preflight probe. Gate: `classifier_mysql` suite green;
  invariant tests for guard durability green.
- **M3 — prepared statements**: `COM_STMT_*` lifecycle, stmt-id table,
  binary resultset relay. Gate: `mysql_async` (binary protocol) passes the
  read path; prepared `INSERT` rejected.
- **M4 — masking**: column-metadata matching, view snapshot + resolution,
  text- and binary-row rewriting, degradation rules. Gate: masking invariants
  green on both images, both protocols.
- **M5 — row caps + cancel**: LIMIT injection, runtime cap, upstream
  `KILL QUERY` cancel, client cancel translation. Gate: cap invariants green.
- **M6 — polish**: README/ARCHITECTURE updates (per-engine sections),
  DECISIONS.md entries, `check`/`init` engine-awareness, demo script variant,
  musl build, full three-database matrix green.

**Status: M1–M6 complete.**

The PG-tree restructure (`src/pg/` move) lands as milestone 0 of the plan: a
pure-move commit with the full existing suite green before any MySQL code.

## Risks & mitigations

- **sqlparser-rs dialect gaps** → false rejections only (fail closed). Known
  acceptable; rejections are audited with the parse error so gaps are
  diagnosable.
- **Capability drift between client and upstream framing** → prevented
  structurally by pinning one effective set on both sides; unexpected
  `SERVER_MORE_RESULTS_EXISTS` tears the session down.
- **caching_sha2 over plaintext** → refused at startup with an actionable
  message (v1); RSA key exchange is a possible follow-up.
- **MariaDB/MySQL divergence** (guard/timeout variable names, auth defaults,
  version strings) → isolated in one `ServerFlavor` abstraction chosen at
  preflight; both flavors in the CI matrix.
- **Restructure churn** → milestone 0 is a pure `git mv` commit gated on the
  untouched existing test suite.

## Out-of-scope follow-ups (future specs)

- RSA public-key exchange for caching_sha2 over plaintext.
- X Protocol / mysqlx.
- MySQL 5.7 as a promised (tested) target.
- Masking inside multi-resultset flows if `CALL` is ever reconsidered.
