# Redis support — design

Date: 2026-07-22
Status: approved (brainstorm complete, pending implementation plan)

## Summary

Add a Redis engine to agent-shieldr as the fourth engine, with full feature parity
to the PostgreSQL, MySQL, and MongoDB engines: command-allowlist
classification, verified read-only enforcement, deny-keys, masking, two-layer
result caps, and the same audit log — behind the same CLI and config. One
binary; the upstream URL scheme (`redis://` / `rediss://`) selects the engine.
Tested targets: **Redis 7 and 8** (testcontainers `redis:7-alpine` +
`redis:8-alpine`, the ACL-era floor plus current). Valkey, KeyDB, ElastiCache,
and Upstash speak the same protocol and are documented as expected-compatible
but untested and unpromised.

Redis shares nothing with the existing engines' framing or auth, so this is a
new protocol stack beside the existing three. There is no SQL and no schema:
RESP2 frames carry commands as arrays of bulk strings, so classification is a
command-name allowlist plus a per-command key-position table — **no parser
dependency and no new runtime dependency at all** (RESP2 is five length- or
line-delimited types; `wire.rs` hand-rolls it, the `postgres-protocol` /
`mysql_common` / `bson` analog). The engine-agnostic layers (config, audit,
masking strategies, TLS plumbing) are shared; everything wire-specific is
per-engine under `src/redis/`.

This **reverses the 2026-07-14 roadmap survey's deprioritization of Redis**
("native ACLs already solve read-only; proxy adds little beyond audit").
Rationale for the reversal, to be recorded in DECISIONS.md: ACLs solve
read-only but not deny-keys, masking, row caps, or audit, and agent-shieldr's pitch
is one uniform read-only tool an agent can be pointed at any of the four
databases. The ACL observation survives in the design: a `+@read`-style ACL
user is *required* and *verified* as layer 2.

## Decisions (made during brainstorm)

1. **Scope**: full parity in one plan, built milestone-by-milestone (M1→M6
   discipline), ending with the same guarantees on all four databases.
   Masking is in scope at full depth (hash-field masks + whole-value key-glob
   masks), per explicit user choice over a deny-keys-only v1.
2. **Topology: standalone only.** Preflight refuses a cluster-enabled
   upstream (`INFO` `cluster_enabled:1`) — MOVED/ASK redirects can never
   reach a client through agent-shieldr. Sentinel discovery is out of scope.
   Replica upstreams are allowed (reads are valid there; `role` is reported
   honestly in the proxy-built `HELLO` reply).
3. **Read-only layer 2 is a mandatory, startup-verified read-only ACL user —
   no opt-out** (same posture as MongoDB's `connectionStatus` preflight).
   Redis has no session read-only mode. `ACL GETUSER` output *parsing* was
   considered and rejected during planning: a properly restricted user is not
   permitted to run `ACL GETUSER` at all (admin-gated), so the verification
   inverts — admin commands *succeeding* is the failure signal. Preflight
   runs four negative probes and one positive check, all must pass:
   - `ACL GETUSER <user>` must **fail** — success proves admin privilege →
     refuse startup.
   - `CONFIG GET maxmemory` must **fail** — same inversion for the admin
     escape hatch.
   - `DEL <random 128-bit hex key>` must fail with `NOPERM` (or `READONLY`
     on a replica) — a successful `DEL` of a nonexistent key mutates nothing
     but proves write privilege → refuse.
   - `EXPIRE <random key> 100` must fail likewise (second, independent
     `@write`-category probe; also a no-op on a nonexistent key).
   - `GET <random key>` must **succeed** (null reply) — proves the read
     grant actually works so sessions won't hit upstream `NOPERM` later.
   The documented upstream-user recipe (README, demo, tests):
   `ACL SETUSER shield_ro on >PASSWORD ~* resetchannels -@all +@read
   +@connection +info +command +select +dbsize +time +memory|usage
   +client|setname +client|getname +client|setinfo` — `+@read` for data,
   the explicit adds covering the proxy's metadata allowlist.
4. **RESP2 only, both sides.** The proxy never sends `HELLO 3` upstream and
   answers a client's `HELLO 3` with `-NOPROTO` — the standard downgrade path
   every mainstream client follows to RESP2. This halves the reply-type
   surface (no maps/sets/doubles/big-numbers/push frames) and structurally
   eliminates pub/sub push and client-tracking invalidation. The
   `OP_COMPRESSED`-refusal analog. Inline (non-RESP plaintext) commands are
   refused.
5. **Approach: raw-frame man-in-the-middle with dual auth termination** (the
   established shape). Trust on loopback client-side: a client `AUTH` gets
   `+OK` without comparison or relay; `HELLO` gets a proxy-built reply from
   the preflight snapshot (honest `role` and `proto:2`; never relayed — no
   upstream identity/topology leak). Each session opens its own upstream
   connection and authenticates with the URL credentials (`AUTH` /
   `AUTH user pass`), over TLS when configured. Considered and rejected: a
   `redis`-crate data path (buffers, violates raw-frame rule) and the
   `redis-protocol` crate (a runtime dependency to avoid ~400 lines of
   trivial framing).
6. **`KEYS` is denied** even though it is read-only: it is O(N) over the
   keyspace, Redis offers no per-command timeout to inject (no `maxTimeMS`
   analog), and `SCAN` is the strictly better, cap-accountable path. The
   rejection message says "use SCAN".
7. **Mask rules get a Redis-aware parser** — the existing `table.column:strategy`
   syntax collides with `:` in conventional key names. Strategy is split on
   the *last* `:` only when the suffix is a known strategy name; then
   `glob.field` masks hash fields on matching keys, `*.field` masks that
   field on any key, and a bare `glob` (or `glob.*`) masks the whole value.
   Documented caveat: a key glob containing `.` parses as a field rule — use
   `glob.*` to force whole-value semantics.

## Goals

- An agent given `redis://127.0.0.1:6432/0` gets a read-only, masked,
  result-capped, audited view of a Redis 7/8 keyspace, with independent
  enforcement layers: proxy allowlist (layer 1) and verified read-only ACL
  upstream user (layer 2).
- Deny-keys (glob) checked on every key argument *and* enforced on discovery
  replies (`SCAN` family filtering — the `listCollections` analog).
- Two-layer caps: request-side clamps where the protocol allows (Layer A) and
  reply-side truncation with cross-batch `SCAN` accounting (Layer B).
- Same CLI, config file, profiles, audit JSONL, and `agent-shieldr check`/`init`
  behavior as the other engines; broker co-launch unaffected.

## Non-goals

- Redis Cluster (MOVED/ASK following) and Sentinel discovery.
- RESP3 (maps/sets/push), pub/sub, client-side caching/tracking.
- `MULTI`/`EXEC`/`WATCH` (even read-only pipelines queue server-side state;
  deferred), Lua/functions (`EVAL*`, `FCALL*` — opaque code, the
  `$where`/JS-deny-walk analog), consumer groups (`XREADGROUP` writes).
- Module command families (RedisJSON, RediSearch, …): denied by the unknown-
  command rule; a follow-up spec could allowlist read-safe subsets.
- Client authentication at the proxy (trust on loopback, as everywhere).

## Architecture

### Layout

```
src/redis/
  wire.rs        RESP2 codec: streaming value reader/writer, request
                 (array-of-bulk-strings) parser, reply value model
  classify.rs    command allowlist + per-command key-position specs +
                 deny-key glob matching + Layer A request clamps
  masks.rs       Redis mask-rule parsing (glob[.field][:strategy]) +
                 key-glob matching + per-key mask plan resolution
  reply.rs       reply rewrite pipeline: array truncation (Layer B),
                 SCAN-family deny-filtering, whole-value + hash-field
                 masking, cursor-id rewrite, MaskCounts tallies
  proxy/
    mod.rs       listener wiring (mirrors mongo/proxy/mod.rs)
    preflight.rs INFO snapshot, cluster refusal, admin-succeeds-refuse
                 inversion checks, NOPERM write probes, read check
    upstream.rs  connect + TLS + AUTH, per-session and preflight
    client_side.rs  trust-on-loopback accept, proxy-terminated
                    HELLO/AUTH/PING-before-state, session hand-off
    session.rs   per-session relay loop, SELECT/db tracking, scan-cursor
                 registry, timeout enforcement, audit emission
```

`Engine::Redis` joins the enum; `parse_upstream_url` gains
`redis://`/`rediss://` → `parse_redis_url` (default port 6379, path = db
index 0–15, `rediss` or `?tls=` → TLS, pg-style `?sslmode=` accepted like the
MySQL mapping). `main.rs` dispatches at its three engine points; `check` and
`init` grow Redis awareness (template example + preflight check command).

### Wire / data path

Requests are fully parsed (RESP2 arrays of bulk strings only; anything else
is a protocol error). Replies are parsed *structurally* but streamed:

- RESP2 arrays declare their element count in the header, so the session
  reads the header first. Count ≤ cap → forward header and stream elements
  through one at a time (masking rewrites individual bulk strings in flight;
  element count is unchanged by masking). Count > cap → emit a rewritten
  header (`*cap`), stream the first `cap` elements, then read-and-discard the
  remainder to stay frame-synced (upstream still transmits the overflow —
  the same volume-vs-count caveat as the Mongo cap; documented).
- `SCAN`-family replies (`*2` of `[cursor, inner-array]`) are the exception:
  deny-filtering changes the inner count, so the inner array is buffered
  before forwarding. Bounded in practice by the clamped `COUNT` hint
  (`COUNT` is approximate — small-encoding collections can return a full
  batch regardless — but Layer B truncation still caps what is forwarded).
  No other reply is buffered; no full result set is ever held.
- Big bulk strings stream through in chunks unless a mask strategy must
  rewrite them.

The existing `timeout` setting is enforced as a per-command reply deadline:
if the upstream reply doesn't complete in time, the session fails closed
(connection torn down — Redis has no way to cancel an in-flight command).

### Classifier (layer 1)

Command-name allowlist; unknown or unlisted commands are refused with
`-NOPERM agent-shieldr: command not allowed` (the error class SDKs already handle
as a normal ACL denial) and audited. Allowed surface:

- **Strings/keys**: `GET`, `MGET`, `STRLEN`, `GETRANGE`, `EXISTS`, `TYPE`,
  `TTL`, `PTTL`, `EXPIRETIME`, `PEXPIRETIME`, `MEMORY USAGE`
- **Hashes**: `HGET`, `HMGET`, `HGETALL`, `HKEYS`, `HVALS`, `HLEN`,
  `HEXISTS`, `HSTRLEN`, `HSCAN`
- **Lists**: `LRANGE`, `LLEN`, `LINDEX`, `LPOS`
- **Sets**: `SMEMBERS`, `SCARD`, `SISMEMBER`, `SMISMEMBER`, `SSCAN`
- **Sorted sets**: `ZRANGE`, `ZRANGEBYSCORE`, `ZRANGEBYLEX`, `ZREVRANGE`,
  `ZSCORE`, `ZMSCORE`, `ZCARD`, `ZCOUNT`, `ZRANK`, `ZREVRANK`, `ZSCAN`
- **Streams (read-only, non-blocking)**: `XRANGE`, `XREVRANGE`, `XLEN`
- **Bitmaps**: `BITCOUNT`, `GETBIT`, `BITPOS`
- **Discovery**: `SCAN`
- **Connection/metadata**: `PING`, `ECHO`, `SELECT`, `DBSIZE`, `INFO`,
  `TIME`, `COMMAND` (+ read subcommands `DOCS`/`INFO`/`COUNT`/`LIST`),
  `CLIENT SETNAME|GETNAME|SETINFO`
- **Proxy-terminated** (never relayed): `AUTH` (+OK), `HELLO`/`HELLO 2`
  (snapshot-built reply), `HELLO 3` (−NOPROTO), `RESET` (+RESET; clears
  session-local state — db index and scan registry).

Notable denies, each with a recorded reason: `KEYS` (decision 6), `SORT` /
`SORT_RO` (`BY`/`GET` patterns dereference arbitrary keys — a deny-keys
bypass), `DUMP` (opaque serialization bypasses masking), `RANDOMKEY` /
`SRANDMEMBER` / `ZRANDMEMBER` / `HRANDFIELD` (uncontrolled key/field
disclosure; random sampling defeats deterministic policy), `XREAD` (blocking
mode; ranges are covered by `XRANGE`), `OBJECT` / `DEBUG` / `MONITOR` /
`CONFIG` / `ACL` / `CLIENT LIST|KILL|…` (introspection/admin), `WAIT` /
`FAILOVER` / replication, `TOUCH` (mutates access clocks), `GETEX` / `GETDEL`
(read-shaped writes), all writes, all pub/sub, all scripting, `MULTI` family.

**Deny-keys**: the existing deny-tables setting holds key globs for Redis.
`classify.rs` keeps a per-command key-position spec for the (finite) allowlist
and refuses any command whose key argument matches a deny glob. Glob dialect:
Redis-style `*`, `?`, `[...]` — one matcher shared by deny-keys and mask-rule
globs. Matching is db-agnostic (globs apply in every `SELECT`-ed db).

### Caps

- **Layer A (request clamps)**: `LRANGE`/`ZRANGE`-family explicit element
  ranges with unbounded or over-cap spans get their stop rewritten to
  `start + max_rows − 1` (the `limit`-injection analog); `SCAN`-family
  `COUNT` hints are clamped to `max_rows` (a missing `COUNT` defaults to 10
  server-side and is left alone). Byte-range reads (`GETRANGE`) are not
  clamped — the cap counts rows/elements, not bytes, and a single value is
  never capped on any engine. **Positional requests** (`MGET`, `HMGET`,
  `SMISMEMBER`, `ZMSCORE`) naming more than `max_rows` keys/fields are
  refused at classify time instead — their replies map positionally to the
  request and must never be truncated (a shortened reply would silently
  misalign values against requested keys).
- **Layer B (reply truncation)**: non-positional array replies are capped at
  `max_rows` *logical rows*: pairs for `HGETALL`/`HSCAN`/`WITHSCORES`
  replies (truncate on pair boundaries), keys for `SCAN`, elements
  otherwise. Cap hits emit an audit event.
- **`SCAN`-family cursor registry** (the Mongo `CursorRegistry` analog),
  per-session, keyed by (db index, command, key-or-keyspace, returned cursor
  id): known-cursor policy — a cursor argument that is neither `0` nor one
  the proxy returned is refused *without contacting the upstream* (a
  fabricated cursor would otherwise skip accounting); per-cursor cumulative
  row budget of `max_rows`; on exhaustion the proxy rewrites the returned
  cursor to `0`, cleanly terminating the iteration (the cursor-zeroing
  analog — no server-side state exists to kill, so no `killCursors`
  equivalent is needed). Registry is bounded (small fixed capacity, oldest
  entry evicted; eviction can only cause a refusal, never a bypass).

### Masking

`masks.rs` parses the shared `--mask` flag with Redis semantics (decision 7)
into whole-value rules (key glob) and hash-field rules (key glob + field
name). `reply.rs` applies them:

- **Whole-value**: the value is rewritten by the strategy wherever it
  appears — `GET`, `MGET` (positional by requested key), `GETRANGE`,
  list/set/zset element replies for a masked key (each element masked;
  `WITHSCORES` scores left intact, members masked).
- **Hash-field**: `HGETALL` field/value pairs (mask value when field
  matches), `HGET`/`HMGET` by requested-field position, `HSCAN` pairs.
  `HVALS` on a key with any matching field rule **over-masks every value**
  (fields are not identifiable in the reply — the `plan_by_name` fail-closed
  precedent). `HKEYS`/`HEXISTS`/`HSTRLEN` are field-name/metadata reads,
  not values: unmasked.
- Masking is output-only. Predicate/membership oracles (`SISMEMBER` with a
  masked value, `ZSCORE`, `ZRANK`, `LPOS`, `BITCOUNT`-style derived reads)
  remain possible for allowed keys — the same documented limitation as
  filtering on a masked column in the SQL engines.
- Strategies are the shared five (`null|redact|partial|email|hash`) applied
  to bulk strings; integer replies for masked values degrade to null bulk
  (`$-1`), the non-string-degrades-to-null analog.
- Per-field/per-key `MaskCounts`-style tallies flow into the audit events.

### Audit

Per-command JSONL events with `engine:"redis"`: command name, db index,
key(s) (capped list), decision (allowed / denied+reason), logical rows
returned, cap-truncation flag, mask tallies. Connect/disconnect events as in
`client_side.rs` today. `agent-shieldr log` renders them with no changes beyond
the engine tag.

## Dependencies (to be justified in DECISIONS.md)

- **Runtime: none.** RESP2 framing is hand-rolled in `wire.rs`; glob
  matching is a small hand-rolled matcher (Redis glob ≠ regex; no crate).
- **Dev-dependencies**: `redis` (the standard Rust client, tokio features)
  as the integration-test client only — the `tokio-postgres` / `mongodb`
  analog. testcontainers images `redis:7-alpine` + `redis:8-alpine`, pinned
  and pre-pulled.

## Testing

- `tests/classifier_redis.rs` — unit: allowlist decisions (every allowed and
  every notable denied command), key-spec extraction, deny-glob matching,
  mask-rule parsing (incl. the `:`/`.` edge cases), Layer A clamps, RESP2
  codec round-trips, truncation/pair-boundary math.
- `tests/integration_redis.rs` — testcontainers, `--test-threads=1`:
  - Preflight: refuses default (privileged) user; refuses cluster-enabled
    node; accepts a `+@read` ACL user (configured via container command
    args); NOPERM probe behavior.
  - E2E through the `redis` crate client: reads work; every write family
    refused; `HELLO 3` downgrade path (client falls back to RESP2
    transparently); deny-keys refusal + `SCAN` filtering; Layer A/B caps
    incl. `SCAN` budget exhaustion → cursor `0`; fabricated-cursor refusal;
    whole-value + hash-field masking incl. `HVALS` over-mask; audit lines.
  - Both image versions (7 + 8) for the preflight + core-relay subset;
    full matrix on one.
- Full suite green at every milestone commit; `just lint` clean.

## Milestones

- **M1 — wire + classify (no proxy).** `wire.rs`, `classify.rs`, `masks.rs`
  unit-complete. Gate: `cargo test --test classifier_redis`.
- **M2 — proxy end-to-end.** Preflight (snapshot, cluster refusal, ACL
  verify, probe), upstream auth/TLS, client trust-on-loopback +
  HELLO/AUTH/RESET termination, session relay with layer-1 enforcement,
  timeout, audit. Gate: integration basics (read allowed, write refused,
  privileged preflight refused).
- **M3 — deny-keys + discovery filtering.** Key-arg refusal E2E, `SCAN`
  family reply filtering, scan-cursor registry with known-cursor policy.
  Gate: integration deny/filter tests.
- **M4 — caps.** Layer A clamps, Layer B truncation (pair semantics),
  per-cursor budget + cursor zeroing. Gate: integration cap tests.
- **M5 — masking.** Whole-value + hash-field + `HVALS` over-mask +
  MaskCounts audit. Gate: integration masking tests.
- **M6 — polish.** `check`/`init` engine-awareness, `scripts/demo-redis.sh`
  + justfile recipe, README, DECISIONS.md sections (incl. the roadmap
  reversal + dependency note), limitation docs (volume-vs-count, oracle
  reads, dot-in-glob caveat). Gate: full suite + lint + docs audit.

## Risks & mitigations

- **ACL verification robustness**: no `ACL GETUSER` output parsing exists to
  drift across versions — verification is behavioral (admin commands must
  fail, write probes must fail, a read must succeed), which holds identically
  on 7, 8, and managed offerings.
- **Pair-boundary truncation bugs** (`HGETALL`, `WITHSCORES`): dedicated
  unit tests; truncate only on even boundaries.
- **Managed-Redis quirks** (Upstash/ElastiCache RESP proxies, restricted
  `ACL`/`INFO`): fail closed; documented as expected-compatible, unpromised.
- **Registry eviction refusing a live SCAN**: acceptable-by-design
  (restrictive direction); capacity chosen generously per session.
- **Frame desync on discard paths** (cap overflow read-and-discard): the
  discard path reuses the same streaming parser as the forward path — one
  code path for consuming a value, two sinks.

## Out-of-scope follow-ups (future specs)

- RESP3 end-to-end (maps/push; enables client tracking policies).
- Read-only `MULTI`/`EXEC` (classify every queued command, relay atomically).
- Redis Cluster (MOVED/ASK following, per-node connections).
- Module read surfaces (`JSON.GET`, `FT.SEARCH`) as opt-in allowlist packs.
- Sentinel master discovery.
