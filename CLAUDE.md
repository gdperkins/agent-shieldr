# agent-shieldr — agent guide

Read-only PostgreSQL wire-protocol proxy for AI agents. Rust, tokio, single binary.
The authoritative spec is the PRD (see README + DECISIONS.md for deltas). Build
strictly milestone by milestone (M1→M6); do not start M(n+1) until M(n)'s gate passes.

## Commands

```sh
just test          # full suite (unit + integration; integration needs Docker)
just test-unit     # unit tests only (no Docker required)
just lint          # cargo fmt --check && cargo clippy --all-targets -- -D warnings
just build-musl    # x86_64-unknown-linux-musl release build (Linux/CI)
cargo test --test classifier            # classifier unit tests only
cargo test --test integration -- --test-threads=1   # integration (testcontainers, postgres:16-alpine)
```

- Integration tests use `testcontainers` with the pinned image `postgres:16-alpine`.
  Docker must be running. The image is expected to be pre-pulled locally.
- Keep the full test suite green at every commit. Commit at least once per milestone,
  conventional-commit style (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
- Never add any AI/Claude attribution lines to commit messages.

## Hard rules (from the PRD — do not violate)

- `pg_query` (libpg_query) for **PostgreSQL** SQL classification/rewriting —
  NEVER `sqlparser-rs` on the PostgreSQL path. The MySQL engine (`src/mysql/`)
  uses `sqlparser-rs` (MySQL dialect) under a scoped exception; see
  DECISIONS.md "MySQL engine (M1)".
- `postgres-protocol` for framing/SCRAM. NEVER `tokio-postgres` on the data path
  (it is fine as a dev-dependency test client).
- Data path streams raw frames; only statements with masked columns may be
  frame-rewritten. No buffering of full result sets.
- No network calls other than to the upstream database. No telemetry.
- Must pass `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`.
- New dependencies beyond the PRD list + obvious utility crates must be justified
  in DECISIONS.md.

## Decision rule

When a design decision is genuinely ambiguous, choose the more restrictive
(deny-by-default) option, record it in DECISIONS.md, and continue. Do not stop to ask.
The policy engine is an allowlist: statement kinds not explicitly allowed are rejected.

## Protocol references

When wire-protocol details are unclear, consult the official PostgreSQL
Frontend/Backend Protocol v3 docs rather than guessing:
https://www.postgresql.org/docs/current/protocol.html
Message framing mistakes are the highest-risk failure mode in this project.
Highest-risk areas: extended-protocol pipeline error semantics (discard-until-Sync)
and Bind result-format rewriting for masking. Verify those against a real
tokio-postgres client (it uses the extended protocol natively).

## Layout

Per-engine stacks under `src/pg/` (PostgreSQL), `src/mysql/` (MySQL/MariaDB),
`src/mongo/` (MongoDB), and `src/redis/` (Redis), selected by the upstream URL
scheme in `main.rs`.
`src/pg/proxy/` connection
lifecycle + session state machine; `src/pg/policy/` classify + rewrite (pg_query);
`src/pg/masking/` rules, catalog OID map, DataRow rewrite. `src/mysql/` mirrors it:
`packets.rs` framing, `classify.rs` (sqlparser allowlist: SELECT/SHOW/EXPLAIN/
USE/SET/transactions, function blocklist, deny-tables), `columns.rs`
ColumnDefinition41 → mask resolution + view catalog, `resultset.rs` text +
binary row rewrite, `proxy/` upstream auth + client handshake + session relay.
`src/mongo/` is command-based (no SQL): `wire.rs` OP_MSG framing,
`classify.rs` command allowlist (full read/metadata surface) + aggregate
stage allowlist + deny-collections + maxTimeMS injection + `limit`/`$limit`
injection (Layer A row cap: an unbounded find/aggregate gets `max_rows`
injected, composed on top of the maxTimeMS rewrite) + JS deny-walk,
`cursors.rs` the per-session cursor registry (`CursorRegistry`) + known-id
policy (a `getMore` against an id the proxy never registered is refused
without contacting the upstream) + `CursorEntry`'s per-cursor row counter
(Layer B's cross-batch row-cap accounting), `catalog.rs` the
preflight-snapshotted view catalog (`ViewCatalog`) resolving a view to its
source collection (transitive, 4-hop cap) for both deny-matching and
mask-rule resolution, `documents.rs` stateless reply-filter helpers
(listCollections deny-filtering) + field masking (`mask_document`,
name-based, any depth — subdocuments, arrays, `$lookup`-referenced
collections unioned document-wide; non-string matches degrade to null;
`MaskCounts`/`MaskFieldCount` the per-field audit tallies) + `count_batch`
(zero-copy, `RawDocument`-based row counting for the runtime cap) +
`truncate_batch_and_close` (truncates an overflowing batch to the remaining
allowance and zeroes the client cursor id) + the streaming-safe
`cursor.id`/namespace extractors, `scram.rs` upstream auth core, `proxy/`
preflight (privilege-verified read-only upstream user — the layer-2 analog)
+ hello-terminating session relay, with the per-session
`cursors: CursorRegistry` field (masking plans are stored per cursor entry
for `getMore` parity) on `Session` in `proxy/session.rs`, which also enforces
the Layer B runtime row cap (truncate + mask in one parse) and cancels the
real upstream cursor with `killCursors` on the session's own connection when
the cap fires, failing the session closed if the kill itself fails.
`src/redis/` is likewise command-based (RESP2, no SQL — and no parser or
runtime dependency): `wire.rs` hand-rolled RESP2 codec (streaming
reader/writer, request parser, reply value model), `classify.rs` command
allowlist + per-command key-position specs + deny-key glob refusal + the
reasoned deny table (KEYS/SORT/DUMP/randoms/XREAD/MULTI/scripting/pub-sub/
admin) + Layer A clamps via `walk_options`, a per-family option-grammar
walker (so a key literally named COUNT/LIMIT can never be rewritten;
positional reads — MGET/HMGET/SMISMEMBER/ZMSCORE — over the cap are refused,
never truncated), `masks.rs` the iterative O(n·m) glob matcher (shared by
deny-keys and mask rules) + Redis mask-rule parsing
(`keyglob[.field][:strategy]`, strategy split off the last `:`) + per-key
mask-plan resolution (`plan_for_key`/`KeyMaskPlan`), `reply.rs` SCAN reply
split/filter/rebuild + pair-stride math (`row_stride`/`allowed_elements` —
truncation never splits a field/value or member/score pair) + per-shape
`mask_element`/`mask_single` application (HVALS over-mask; field rules
inert on stream `Values` shapes; HSCAN always Pairs) + `MaskTally` audit
tallies, `proxy/` behavioral preflight (admin probes must FAIL — the
inversion — write probes must fail NOPERM, one read must succeed; cluster
refusal; `READ_ONLY_ACL_RECIPE`) + trust-on-loopback session
(`proxy/session.rs`) that proxy-terminates AUTH/HELLO/RESET/QUIT (HELLO 3 →
-NOPROTO), streams replies with Layer B truncation via read-and-discard
(frame-synced), and keeps the per-session `ScanRegistry` (known-cursor
policy: a cursor the proxy never returned is refused without contacting the
upstream; cumulative `max_rows` budget; cursor rewritten to 0 on
exhaustion).
Engine-agnostic layers stay at the crate root: `src/net.rs` shared TLS
connector + stream types; `src/masking.rs` mask strategies (all engines) + the
`table.column` rule form (PG/MySQL/Mongo; Redis rules live in
`src/redis/masks.rs`); `src/rules.rs` deny-table rules; `src/audit/`
JSONL writer + `agent-shieldr log` viewer; `src/config.rs` TOML + flags + profiles +
engine detection. `src/broker/` HTTP secret broker (hyper reverse proxy):
`config.rs` env-only secret resolution + upstream validation, `router.rs`
name→upstream match + header injection/hygiene, `body.rs` metered streaming
body, `serve.rs` hyper serve loop + client relay, `manage.rs` `broker
add|list|rm` config editing. Runs standalone (`agent-shieldr broker`) or
co-launched with a DB proxy. `src/lib.rs` exposes the crate so integration
tests can drive the proxy in-process.
