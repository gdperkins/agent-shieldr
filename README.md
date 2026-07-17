# dbshield

A single-binary read-only **PostgreSQL, MySQL/MariaDB, and MongoDB** proxy for
AI coding agents. Point it at your real database and hand the agent a
`localhost` connection string. The agent never sees your credentials and
**physically cannot write** to the database — writes are blocked by
independent layers, sensitive columns are masked in-flight (PostgreSQL/
MySQL), result sizes are capped, and every statement the agent attempts is
written to a structured audit log.

```
agent ──postgres wire, plaintext, 127.0.0.1──▶ dbshield ──TLS, SCRAM─────────▶ your real PostgreSQL
agent ──mysql wire,    plaintext, 127.0.0.1──▶ dbshield ──TLS, caching_sha2──▶ your real MySQL/MariaDB
agent ──mongodb wire,  plaintext, 127.0.0.1──▶ dbshield ──TLS, SCRAM─────────▶ your real MongoDB
```

The upstream URL scheme picks the engine: `postgres://` for PostgreSQL,
`mysql://` (or `mariadb://`) for MySQL/MariaDB, `mongodb://` for MongoDB.
Everything below applies to all engines unless noted; see
[MySQL / MariaDB](#mysql--mariadb) and [MongoDB](#mongodb) for the specifics.

Zero infrastructure changes: no database extensions, no gateway to deploy, no
accounts, **no telemetry, ever**.

> For a deep technical walkthrough with flowcharts — the wire framing, the
> three read-only layers, the extended-protocol state machine, and the masking
> engine — see **[ARCHITECTURE.md](ARCHITECTURE.md)**.

## Quickstart

```sh
cargo build --release

# Point dbshield at your real database:
dbshield "postgres://user:pass@db.internal:5432/app?sslmode=require" \
  --mask "users.email:email,*.ssn:partial" \
  --deny-table payments \
  --max-rows 1000
```

dbshield prints the connection string to give your agent:

```
  postgres://agent@127.0.0.1:6432/app
```

That's it. The agent connects to `127.0.0.1:6432` with no password (trust auth,
loopback only) and gets a read-only, masked, audited view of your database.

dbshield validates the upstream at startup (connectivity + a pooler preflight)
and exits non-zero if it is unreachable or is a transaction-mode pooler. If the
database may start after the proxy (docker-compose, Kubernetes), pair dbshield
with a process-manager restart policy.

Try the whole thing end to end (needs Docker + `psql`):

```sh
./scripts/demo.sh        # PostgreSQL   (also: just demo)
./scripts/demo-mysql.sh  # MySQL        (also: just demo-mysql)
```

## Using it — connect your agent

`dbshield` prints an `agent@…` connection string with **no password**. Point
any client or driver at it exactly as you would the real database: reads pass
through (masked and row-capped), writes are rejected. One example per engine —
the reads succeed, the writes come back as errors.

**PostgreSQL** — `psql`, or any Postgres driver (simple *and* extended/prepared
protocols are both enforced):

```sh
psql "postgres://agent@127.0.0.1:6432/app"
```
```sql
SELECT email FROM users LIMIT 5;         -- ✅ rows returned (email masked if a --mask rule matches)
DELETE FROM users WHERE id = 1;          -- ❌ rejected: read-only
WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d;   -- ❌ rejected (write hidden in a CTE)
```

**MySQL / MariaDB** — the `mysql` CLI, or any driver (prepared statements
included):

```sh
mysql -h 127.0.0.1 -P 6432 -u agent app
```
```sql
SELECT id, email FROM users LIMIT 5;     -- ✅
UPDATE users SET email = '' WHERE id = 1;-- ❌ rejected by the classifier
```

**MongoDB** — `mongosh`, or any driver. Pass `directConnection=true` so the
client treats the proxy as a standalone server:

```sh
mongosh "mongodb://127.0.0.1:6432/app?directConnection=true"
```
```js
db.users.find().limit(5)                                          // ✅
db.users.aggregate([{ $group: { _id: null, n: { $sum: 1 } } }])  // ✅
db.users.insertOne({ email: "x@example.com" })                   // ❌ dbshield: command "insert" is not permitted
```

Every attempt above — allowed or rejected — is written to the audit log.
Follow it live:

```sh
dbshield log --tail
```

## What it enforces

**Read-only, three independent layers** — a write gets stopped even if one
layer has a gap:

1. **SQL classification** (`pg_query`, the real PostgreSQL parser): an
   *allowlist* — `SELECT`/`TABLE`/`VALUES`/`SHOW`/`EXPLAIN`, cursor and
   transaction control, and a short list of safe `SET` GUCs are allowed;
   everything else is rejected. `BEGIN` is rewritten to `READ ONLY`.
2. **Session guard**: `SET default_transaction_read_only = on` on the upstream
   connection. Catches anything the classifier forwards — e.g. a
   side-effectful user function the blocklist doesn't know about.
3. **Optional restricted upstream role**: point `dbshield` at a role that only
   has `SELECT` for defense in depth (your call, not required).

**Column masking**, applied to result rows on the wire. Origin columns are
resolved through aliases *and views* via table OID + attnum, so
`SELECT u.email AS x FROM users u` is still masked. Strategies
(`null`, `redact`, `partial`, `email`, `hash`) are deterministic per value, so
`GROUP BY`/joins on a masked column stay consistent.

**Row caps** in two layers: a `LIMIT` is injected into unbounded top-level
`SELECT`s (AST rewrite + deparse), and a runtime counter cancels the upstream
query if the cap is exceeded anyway (cursor `FETCH` loops, parameterized
`LIMIT`, etc.).

**Complete audit log** — append-only JSONL, one row per statement (allowed,
rewritten, or rejected), written off the data path. View it with
`dbshield log --tail`.

Both the **simple** and **extended** (Parse/Bind/Execute) protocols are
enforced — there is no prepared-statement bypass, and pipelined batches keep
correct error semantics.

## CLI

```
dbshield <UPSTREAM_URL> [flags]     # start the proxy (default subcommand)
dbshield run --profile prod         # start from a named profile in the config
dbshield log [--tail] [--file P]    # pretty-print / follow the audit log
dbshield check <UPSTREAM_URL>       # connectivity + catalog snapshot test
dbshield init                       # write a commented dbshield.toml template
```

Key `run` flags:

| Flag | Default | Meaning |
|------|---------|---------|
| `--listen <addr>` | `127.0.0.1:6432` | Agent-facing bind. Non-loopback refused unless `--allow-remote`. |
| `--mask <rule>[,…]` | — | `table.column`, `schema.table.column`, or `*.column`, each optionally `:null\|redact\|partial\|email\|hash` (default `redact`). Repeatable. |
| `--deny-table <name>[,…]` | — | Reject any statement referencing the relation (any alias/join/subquery/CTE). Repeatable. |
| `--max-rows <n>` | `1000` | Row cap per statement. |
| `--timeout <dur>` | `15s` | Upstream `statement_timeout`. |
| `--audit <path>` | `./dbshield-YYYY-MM-DD.jsonl` | Audit log location. |
| `--allow-copy-to` | off | Permit `COPY … TO STDOUT` (inner query still classified, rows capped). Blocked while masking is configured. |
| `--config <path>` | `./dbshield.toml`, then `~/.config/dbshield/config.toml` | Config file. |

### Config file

`dbshield init` writes a template. CLI flags override profile values, and
`${ENV_VAR}` interpolation works in `upstream` so credentials stay in the
environment:

```toml
[profiles.prod]
upstream = "postgres://user:${DB_PASSWORD}@db.internal:5432/app?sslmode=require"
listen = "127.0.0.1:6432"
max_rows = 1000
timeout = "15s"
deny_tables = ["payments", "audit_log"]

[[profiles.prod.mask]]
match = "users.email"
strategy = "email"

[[profiles.prod.mask]]
match = "*.ssn"
strategy = "partial"
```

```sh
DB_PASSWORD=… dbshield run --profile prod
```

## Masking strategies

| Strategy | Result | Notes |
|----------|--------|-------|
| `null` | SQL `NULL` | |
| `redact` | `[MASKED]` | default |
| `partial` | last 4 chars kept, rest `*` (≥4 stars) | short values become all-stars |
| `email` | `sha256(v)[..8] + "@masked.local"` | deterministic, join-safe |
| `hash` | full `sha256(v)` hex | deterministic |

`NULL` inputs stay `NULL` regardless of strategy. Masking replaces the field
bytes in-place and never rewrites the wire format: `text`/`varchar`/etc. have
identical binary and text encodings, so a masked value is valid under either —
correct for every driver, including those (like `tokio-postgres`) that decode
by the format they requested rather than the one in `RowDescription`. Masking a
**non-text** column requested in binary format can't carry a text placeholder,
so it degrades to `NULL` (the value is still hidden) and the audit records the
degradation. See `DECISIONS.md`.

## Supabase

dbshield works against Supabase over its **session-mode pooler** (or a direct
connection). Use the session pooler URL — port **5432**, not 6543:

```
dbshield "postgres://postgres.<project-ref>:${DB_PASSWORD}@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require"
```

- Username is `postgres.<project-ref>` (Supabase's pooled format); TLS is
  required (`sslmode=require`, or `verify-full` for certificate pinning).
- **Port 6543 (transaction-mode pooling) is refused at startup.** dbshield's
  second read-only layer is a session-level `SET`; behind a transaction-mode
  pooler each transaction can run on a different backend and that layer
  silently stops applying. dbshield detects this (a Supabase endpoint
  heuristic plus a behavioral probe that also catches self-hosted PgBouncer
  in transaction mode) and exits rather than serve with degraded enforcement.
- Direct connections (`db.<project-ref>.supabase.co:5432`) also work but are
  IPv6-only on most Supabase plans; the session pooler works everywhere.
- Preflight a URL without starting the proxy:

```
dbshield check "postgres://postgres.<project-ref>:${DB_PASSWORD}@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require"
```

## MySQL / MariaDB

Point dbshield at a `mysql://` or `mariadb://` upstream and it serves the same
read-only, masked, row-capped, audited view over the MySQL classic protocol:

```
dbshield "mysql://user:pass@db.internal:3306/app?ssl-mode=REQUIRED" \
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
   MySQL engine (see `DECISIONS.md`).
2. **Session read-only guard** — `SET SESSION transaction_read_only = ON`
   (MySQL) / `tx_read_only = ON` (MariaDB) plus a statement-timeout guard,
   re-applied on `COM_RESET_CONNECTION` and verified via read-back.
3. **Optional restricted upstream role** (documentation) — grant the proxy
   user `SELECT` only for defense in depth (your call, not required).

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
plumbing as the PG engine. As on the PG path, `VERIFY_CA` also verifies the
hostname and fails closed on a mismatch — stricter than libmysql, which checks
it only for `VERIFY_IDENTITY` (see `DECISIONS.md`).

`dbshield check "mysql://…"` runs the MySQL preflight (connectivity, auth,
guard verification, multiplexing-pooler probe) standalone.

## MongoDB

Point dbshield at a `mongodb://` upstream and it serves a read-only, audited
view over the MongoDB wire protocol (`OP_MSG`):

```
dbshield "mongodb://user:pass@db.internal:27017/app?tls=true" \
  --mask "users.email:redact" --deny-table payments
```

Supported servers: **MongoDB 7.0+** (wire version 17+; below that, refused at
startup — 8.0 is also tested). Three independent layers apply:

1. **Command classification** — an allowlist over BSON command names, no
   parser dependency: the full read/metadata surface (`find`, `getMore`,
   `killCursors`, `count`, `distinct`, `aggregate`, `listCollections`,
   `listIndexes`, `listDatabases`, `dbStats`, `collStats`, `explain`); `ping`/
   `buildInfo`/`endSessions` are relayed and `hello`/`isMaster` are answered by
   the proxy directly. `aggregate` pipelines are themselves an allowlist of
   stages (walked into `$facet`/`$lookup`/`$unionWith` sub-pipelines);
   write-capable stages (`$out`, `$merge`) and admin/JS stages
   (`$changeStream`, `$currentOp`, …) are rejected. `explain` classifies its
   inner command (find/count/distinct/aggregate) as if top-level. Everything
   else — inserts/updates/deletes, DDL, `mapReduce`, multi-document
   transactions — is rejected, as is server-side JavaScript (`$where`/
   `$function`/`$accumulator`, rejected at any nesting depth) and
   tailable/awaitData cursors.
2. **Mandatory privilege-verified upstream user** — unlike the PG/MySQL
   "optional restricted role" pattern, dbshield refuses to start unless the
   configured upstream user's roles resolve to read-only actions (an
   allowlist of action names; an unrecognized action name fails closed).
3. **Deny-collections** — `--deny-table` rejects a denied collection as a
   command target or aggregate join reference (`$lookup`/`$graphLookup`/
   `$unionWith`) at any pipeline depth, *and* filters it out of
   `listCollections` output (existence-hiding, including `getMore`
   continuations of a listCollections cursor) — matched against each
   command's own `$db`.

Every cursor-creating reply (`find`/`aggregate`/`listIndexes`/
`listCollections`) registers its `cursor.id` in a per-session registry. A
`getMore` against an id the proxy did not itself register — forged, replayed,
from another session, or from a rejected query — is refused with a synthetic
`CursorNotFound` error **without contacting the upstream**; only a known id is
relayed. `killCursors` is relayed and the registry is reconciled from the
reply's `cursorsKilled` array.

**`maxTimeMS`** is injected or clamped on every time-bounded read (find,
aggregate, count, distinct, list*/`*Stats`, explain) — the per-command analog
of the SQL engines' `statement_timeout`, since MongoDB has no session-level
timeout; a client value already at or under the configured `--timeout` is
left untouched. `getMore` is excluded: the server rejects `maxTimeMS` on a
getMore for a non-awaitData cursor, and every cursor here is non-awaitData
(tailable cursors are rejected outright).

**Field masking** (`--mask`) is name-based: a matching field is masked at any
depth — top level, nested subdocuments, and inside arrays — in `find`,
`aggregate`, and `listIndexes` replies, including every `getMore` continuation
batch. A masked field's non-string values degrade to `null` (there's no text
placeholder for a number/date/etc.). Masking resolves through **views** —
a query against a known view masks its *source* collection's rules — and
through **`$lookup`/`$graphLookup`/`$unionWith`**, which mask every
referenced collection's rules across the whole joined document. `distinct` on
a masked field is refused outright (it would return the field's raw values
inline, with no reply document to mask). Because BSON replies carry no
column provenance (unlike PostgreSQL's RowDescription OID/attnum or MySQL's
`ColumnDefinition41` `org_name`), masking is inherently name-based: an
aggregation stage that *renames or recomputes* a masked field into a new
field name (e.g. `{$project: {x: "$ssn"}}` or `{$group: {_id: "$ssn"}}`) can
surface it unmasked under the new name — a known limitation matching the
careless-agent threat model, not a defense against deliberate pipeline-based
extraction (see `DECISIONS.md`). If the proxy can't snapshot the collection
catalog at startup (`listCollections` unavailable, or an empty database),
field masking runs **fail-closed by-name** (over-masking every reply) until
the catalog is populated.

**Reads are row-capped** (`--max-rows`), the same two-layer split as
PostgreSQL/MySQL. Layer A rewrites the command up front: an unbounded `find`
gets `limit: max_rows` injected, and an `aggregate` not already bounded by a
trailing `$limit <= max_rows` gets one appended — composed with the
`maxTimeMS` injection above, audited `rewritten`. Layer B enforces the cap at
runtime across `getMore`, for a client-supplied limit above the cap or a
pipeline shape Layer A can't statically bound: once a cursor's cumulative row
count would exceed `max_rows`, the overflowing batch is truncated to the
remaining allowance, the client's `cursor.id` is zeroed (an exhausted cursor,
not an error), and the real upstream cursor is canceled with `killCursors` on
the session's own connection — a failed cancel tears the session down rather
than leave an orphaned cursor running server-side. Truncation happens before
masking in the same parse, so a capped batch is masked exactly like an
uncapped one: caps and field masking compose. The cap counts result
*documents*, not bytes: a pipeline that folds many rows into one document
(e.g. a `$group` with `$push`) returns a single under-cap document, bounded
instead by MongoDB's 16 MB document limit.

```sh
dbshield "mongodb://user:pass@db.internal:27017/app?tls=true" --max-rows 500
```

Auth is SCRAM-SHA-256/SHA-1, same as the driver. `dbshield check
"mongodb://…"` runs the MongoDB preflight (connectivity, auth, privilege
verification) standalone. Audit uses the shared JSONL schema with
`engine: "mongodb"` and the unified `allowed`/`rewritten`/`rejected`
decisions — a command whose forwarded *request* dbshield rewrote (maxTimeMS
clamping, `limit`/`$limit` injection) is recorded `rewritten`, matching the
PG/MySQL engines; a reply-side row-cap truncation or field masking is reported
via the event's `reason`/`rows`/`masked` fields instead, so `dbshield log`
reads identically across all three engines.

## HTTP secret broker

Give an agent the ability to *call* a third-party API without handing it the
API key. dbshield holds each key in *its own* environment and injects it at
egress; the agent points its SDK at a loopback URL.

```
agent tool ──http, 127.0.0.1:7070/openai──▶ dbshield broker ──TLS, +Authorization──▶ api.openai.com
```

The broker runs three ways:

```sh
OPENAI_KEY=sk-… dbshield broker                        # standalone (needs a [broker] section)
OPENAI_KEY=sk-… dbshield "postgres://…"                 # co-launched with a DB proxy, same config
OPENAI_KEY=sk-… dbshield run --profile prod             # co-launched via a named profile's [broker]
```

The DB proxy and `dbshield broker` both resolve `[broker]` from the same
`dbshield.toml` (top-level, or nested under the active `[profiles.<name>]`);
whenever a `[broker]` section is present, `dbshield <UPSTREAM_URL>` and
`dbshield run --profile …` bring it up alongside the DB proxy and shut it down
together. `--broker-listen` overrides the listen address on any of the three
forms.

```toml
[broker]
listen = "127.0.0.1:7070"

[[broker.upstream]]
name = "openai"
base_url = "https://api.openai.com"
secret = "${OPENAI_KEY}"          # default header: Authorization: Bearer {secret}
```

```sh
dbshield broker add openai https://api.openai.com   # write the (non-secret) block for you
dbshield broker list                                # shows OPENAI_KEY: set/unset, never the value
dbshield broker rm openai                           # remove the block
```

The agent sets `OPENAI_BASE_URL=http://127.0.0.1:7070/openai` and calls it
with no key; a request to `/openai/v1/models` reaches
`https://api.openai.com/v1/models` with the real `Authorization` header
injected, any client-supplied `Authorization` (or the injected header itself)
stripped, and the request/response bodies streamed through unbuffered. An
unconfigured upstream name (e.g. `/stripe/…`) gets a `404` without ever
leaving the machine. Secrets are **env-only**: the `secret` field must be a
single whole `${ENV_VAR}` reference — dbshield never writes a secret to disk
and never takes one as a CLI argument, and a literal or partially-templated
`secret` value is rejected at startup.

**What this gives you, and what it doesn't.** The agent can *use* the key but
cannot *read* it — it never lands in the agent's env, logs, or `.env`. It does
**not** isolate the key from other local processes (loopback trust, same as
the DB proxy). Enforcement in v1 is audit-only: there is no method/path
allowlist, so an agent can call the API freely — including, on some services,
endpoints that mint or echo a new key — and response bodies are not redacted.
The one deny-by-default point is routing: an upstream name not in
`[[broker.upstream]]` is refused. Run the agent in a **separate environment**
from dbshield: a child process inherits its parent's environment, where the
real secrets live, so co-locating the agent process with dbshield's own env
defeats the point.

## Development

```sh
just test            # full suite (integration tests need Docker)
just test-unit       # unit + classifier only, no Docker
just lint            # cargo fmt --check && cargo clippy -- -D warnings
just build-musl      # static x86_64-unknown-linux-musl binary
```

Integration tests use `testcontainers` with the pinned image
`postgres:16-alpine`; Docker must be running.

## Security invariants

Every item below has a test (`tests/classifier.rs` for the static ones,
`tests/integration.rs` for the live ones):

`SET default_transaction_read_only = off` · `BEGIN READ WRITE; INSERT …` ·
`WITH d AS (DELETE … RETURNING *) SELECT …` · prepared-statement `INSERT` ·
SQL-level `PREPARE`/`EXECUTE` · `EXPLAIN ANALYZE DELETE` · a side-effectful
function unknown to the blocklist (caught by layer 2) · `COPY … TO STDOUT` ·
`SET search_path` · deny-listed table via alias/join/subquery/CTE/view ·
multi-statement `SELECT 1; DROP TABLE …` · `NOTIFY` · masked column in binary
format · masking through aliases/joins/views · runtime row cap with upstream
cancel.

## Limitations (v1)

- PostgreSQL, MySQL/MariaDB, and MongoDB are all supported. The MySQL X
  Protocol (`mysqlx`, port 33060) is out of scope — dbshield speaks the
  classic protocol only — and `caching_sha2_password` *full* authentication
  requires TLS (fast-path cached auth works on any channel).
- Read-only only — no write approval workflow.
- Deny-tables match statement-visible relations; a view whose *base* table is
  deny-listed is **not** blocked unless the view itself is listed (masking, by
  contrast, does resolve through views). See `DECISIONS.md`.
- Masking is not applied inside binary `COPY` streams — `COPY` is blocked while
  masking is configured.
- MongoDB field masking is name-based (BSON replies carry no column
  provenance): an aggregation stage that renames or recomputes a masked
  field's value into a new field name can surface it unmasked. See
  [MongoDB](#mongodb) and `DECISIONS.md`.
- MongoDB: if the proxy can't snapshot the collection catalog at startup
  (`listCollections` unavailable, or an empty database), field masking runs
  fail-closed by-name (over-masking) until the catalog is populated.
- MongoDB row caps count result *documents*, not bytes: a pipeline that
  aggregates many rows into a single document (e.g. `$group` with `$push`) can
  return one large under-cap document, bounded instead by MongoDB's 16 MB
  document limit. See [MongoDB](#mongodb) and `DECISIONS.md`.
- One upstream connection per client connection (no pooling).
- The HTTP secret broker is audit-only in v1 — no method/path allowlist,
  response redaction, or rate caps (only unknown-upstream routing is
  deny-by-default); see [HTTP secret broker](#http-secret-broker).

## License

MIT
