# MongoDB M6 (Polish) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete MongoDB parity with the PostgreSQL and MySQL engines — the FINAL milestone. M6 is *polish*: the per-engine docs (README/ARCHITECTURE/DECISIONS), the `check`/`init` engine-awareness, the demo script, the CI matrix, and the musl build are brought to full parity. **M6 has NO functional code behavior change** — every task is documentation, a demo script, an additive CLI-ergonomics example + test, or verify-already-done. In particular the audit `decision` vocabulary is already unified and already in parity with PG/MySQL and the spec (see Global Constraints), so it is a verify-only item, not a change.

**Architecture:** MongoDB is the third engine (`src/mongo/`), a command-based OP_MSG stack selected by the `mongodb://` upstream scheme, sharing the engine-agnostic config/audit/masking/rules/net layers with the PG/MySQL stacks. M1–M5 are complete and merged: wire core + privilege-verified read-only preflight (M1), the full command/stage allowlist + deny-collections + maxTimeMS injection (M2), the per-session cursor registry + known-id policy (M3), name-based field masking with a view catalog + `$lookup` document-wide tightening (M4), and two-layer result caps with upstream `killCursors` cancellation (M5). M6 makes the engine's *surface* — docs and CLI ergonomics — match the other two; the runtime behavior (including the audit `decision` vocabulary) is already at parity and is only verified and documented here.

**Tech Stack:** Rust, tokio, `bson` (codec) — **no new dependencies**. There is **no product-source code change**: the only non-doc edits are additive — a `mongodb://` example in the `INIT_TEMPLATE` string plus two additive tests (a config-template guard test and a standalone `check`-preflight success test) — and they change no existing behavior. Everything else is Markdown (`README.md`, `ARCHITECTURE.md`, `DECISIONS.md`), a shell script (`scripts/demo-mongo.sh`), and the `justfile`.

**Spec:** `docs/superpowers/specs/2026-07-15-mongodb-support-design.md` — "M6 — polish" (~line 434): "README/ARCHITECTURE per-engine sections, DECISIONS.md entries consolidated, check/init engine-awareness + tests, demo script (scripts/demo-mongo.sh), four-database CI matrix, musl build (bson is pure Rust — no C-toolchain risk). Gate: full matrix green." Plus spec ~line 343: the decision vocabulary `allowed`/`rewritten`/`rejected` is "M6-unified". Mirror the MySQL engine's own M6 polish: `DECISIONS.md` "## MySQL engine (M6)" (~line 457), `ARCHITECTURE.md` §13, `scripts/demo-mysql.sh`, and the MySQL `check`-preflight test (`tests/integration_mysql.rs::scenario_check_preflight_succeeds`).

## Global Constraints

- **No behavior regressions — M6 is polish with NO functional code behavior change.** Classification, masking, caps, cursor policy, preflight, and the audit `decision` vocabulary are all byte-for-byte unchanged from M5. The only non-documentation edits are additive (a `mongodb://` `init`-template example + two additive tests) and change no existing behavior.
- **`bson` is the only codec on the mongo path — NEVER `sqlparser-rs` here.** No new dependencies; the data path still streams raw frames (only masked/cap-truncated replies are re-encoded, the documented exception).
- **Docs must not overstate guarantees.** Every honest limitation carried from M1–M5 stays honest and is reflected wherever the engine is described:
  - **Name-based masking has no column provenance** — a `$project`/`$group` rename or recompute of a masked field into a new name can surface it unmasked (M4 limitation).
  - **The row cap counts documents, not bytes** — a `$group`/`$facet` accumulator (`{$push: "$$ROOT"}`) returns ONE large document under the cap; a volume-vs-count limitation backstopped by MongoDB's 16 MB BSON document limit (the deferred note folded in here).
  - **`distinct` on a masked key is refused** (no reply document to mask), not silently allowed.
  - **A degraded (empty) view catalog masks fail-closed by-name** (over-masking), never a leak.
- **Audit decision vocabulary is ALREADY the unified `allowed`/`rewritten`/`rejected`** (matching PG/MySQL and the shared `audit/viewer.rs` colorizer) and ALREADY in parity — this is a VERIFY-ONLY item, not a change. `rewritten` reflects a **request-side** rewrite (maxTimeMS clamping + `limit`/`$limit` injection), exactly as the spec's "M6-unified" definition states (spec ~line 343: "`rewritten` covers `maxTimeMS` clamping and limit injection") and exactly as PG (`src/pg/proxy/session.rs`: `decision` set from `info.rewritten`) and MySQL (`src/mysql/proxy/session.rs`: `decision` set from `forward_sql.is_some()`) already do. A reply-only row-cap truncation or field masking does **not** flip the decision — it is conveyed by the statement event's `reason`/`rows`/`masked` fields, and the event stays `allowed` unless the request was also rewritten. (A `find` cap-hit reads `rewritten` only because a find always carries a maxTimeMS/`limit` request rewrite; a `getMore` cap-hit reads `allowed` — identical to how PG/MySQL audit their own reply-side caps.) M6 documents this; it changes nothing.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.
- Keep the full suite green at every commit. **Per-task no-Docker gate: `cargo test --lib && cargo test --test classifier_mongo && just lint`.** The task that adds integration coverage (Task 3, the `check`-preflight success test) plus the final gate (Task 5) additionally require Docker with `mongo:7.0` + `mongo:8.0` pre-pulled: `cargo test --test integration_mongo -- --test-threads=1`.
- Conventional commits (`docs:`/`feat:`/`fix:`/`test:`/`chore:`). **NEVER add AI/Claude attribution lines.**
- **M6 gate = the full suite green on both mongo images**, plus `just lint`, plus the musl build claim verified (Task 5).

## File Structure

- `ARCHITECTURE.md` — Task 1: add §14 "MongoDB engine" (paralleling §13 MySQL); extend the §1 lead-in and the §12 boundaries line.
- `scripts/demo-mongo.sh` (new) + `justfile` — Task 2: the interactive MongoDB demo + a `just demo-mongo` recipe.
- `src/config.rs` — Task 3: add a `mongodb://` example to `INIT_TEMPLATE`; add a guard test that the template documents every engine scheme.
- `tests/integration_mongo.rs` — Task 3: add the standalone `check`-preflight success test.
- `DECISIONS.md` — Task 4: add "## MongoDB engine (M6)" (audit-vocabulary already-in-parity note, cap volume-vs-count note, check/init note, ARCHITECTURE/demo/CI/musl note) + the "parity complete" marker.
- `README.md` — Task 4: fold the cap volume-vs-count limitation + an audit-parity sentence into the MongoDB section and Limitations list.
- All files — Task 5: musl/CI verification + full-suite M6 gate + final parity confirmation.

---

### Task 1: ARCHITECTURE.md — add the MongoDB engine section (§14)

`ARCHITECTURE.md` documents the PG engine (§1–§12) and the MySQL engine (§13) but has **no MongoDB section**. Add §14 paralleling §13's shape (a module-map diagram + numbered subsections for framing, auth, classification, session state, masking, caps, preflight, audit), and extend the two cross-references in §1 and §12 that currently name only PG + MySQL. Content is prose only; the milestone gate for a doc task is `just lint` still passing (Markdown does not affect fmt/clippy) plus the section being complete and accurate against the code.

**Files:**
- Modify: `ARCHITECTURE.md` (append §14; edit the §1 lead-in paragraph and the §12 boundaries bullet)

- [ ] **Step 1: Extend the §1 lead-in**

In `ARCHITECTURE.md` §1, the opening paragraph currently reads "… the PostgreSQL v3 wire protocol (and, via a parallel per-engine stack, the MySQL/MariaDB classic protocol — see §13; the upstream URL scheme selects the engine)." Replace that parenthetical with one that names all three:

Replace:

```
agent-shieldr is a man-in-the-middle for the PostgreSQL v3 wire protocol (and, via
a parallel per-engine stack, the MySQL/MariaDB classic protocol — see §13; the
upstream URL scheme selects the engine). The agent speaks plaintext to
```

with:

```
agent-shieldr is a man-in-the-middle for the PostgreSQL v3 wire protocol (and, via
parallel per-engine stacks, the MySQL/MariaDB classic protocol — see §13 — and
the MongoDB `OP_MSG` protocol — see §14; the upstream URL scheme selects the
engine). The agent speaks plaintext to
```

- [ ] **Step 2: Extend the §12 boundaries bullet**

In §12 "Boundaries", the first bullet names only PostgreSQL and MySQL/MariaDB — it must add MongoDB (§14). **Do NOT trust a literal quoted `old_string` here: the current text wraps across two source lines** (`… PostgreSQL and` / `  MySQL/MariaDB engines (see §13), one upstream per proxy instance.`), so a single-line match will fail. RE-READ the actual §12 first-bullet text in `ARCHITECTURE.md` at execution time, then edit it in place to read:

```
- Read-only only (no write-approval workflow); PostgreSQL, MySQL/MariaDB
  (see §13), and MongoDB (see §14) engines, one upstream per proxy instance.
```

(Match the exact wrapped source lines you read — the replacement's meaning is fixed; its line breaks should match the surrounding markdown.)

- [ ] **Step 3: Append §14**

Append the following section to the end of `ARCHITECTURE.md`:

```markdown

---

## 14. MongoDB engine

Selected by the `mongodb://` upstream scheme (`main.rs` dispatch,
`config::parse_upstream_url` → `parse_mongo_url`). MongoDB shares nothing with
the SQL engines' framing, auth, or result encoding, so `src/mongo/` is a third
parallel stack; the engine-agnostic layers (`src/config.rs`, `src/audit/`,
`src/masking.rs`, `src/rules.rs`, `src/net.rs`) are shared — audit events, the
mask-rule grammar/strategies, deny rules, and the TLS connector are implemented
once and driven by all three engines. There is **no SQL and no parser
dependency**: `OP_MSG` frames carry commands as structured BSON, so
classification is a command-name allowlist plus fail-closed BSON walks. The
`bson` crate is the codec (the `postgres-protocol`/`mysql_common` analog — not
a client); the data path relays raw frames, re-encoding only replies that must
be masked or cap-truncated.

```mermaid
flowchart TD
    main["main.rs<br/>scheme dispatch"] --> config["config.rs<br/>flags · TOML · profiles"]
    main --> proxymod

    subgraph proxy["src/mongo/proxy"]
        proxymod["mod.rs<br/>Shared · listener · preflight snapshot"]
        client["client_side.rs<br/>hello termination · trust auth"]
        upstream["upstream.rs<br/>SCRAM · TLS · run_command"]
        preflight["preflight.rs<br/>connect · privilege verify · view snapshot"]
        session["session.rs<br/>OP_MSG relay · cursor accounting · cap · mask"]
        proxymod --> client --> session
        client --> upstream
        session --> upstream
        proxymod --> preflight --> upstream
    end

    wire["wire.rs<br/>OP_MSG framing · flags · checksum"] --> proxy
    classify["classify.rs<br/>command + stage allowlist · JS deny-walk"] --> session
    cursors["cursors.rs<br/>per-session cursor registry"] --> session
    documents["documents.rs<br/>reply rewrite: mask · truncate · filter"] --> session
    catalog["catalog.rs<br/>view definitions → source resolution"] --> session

    subgraph shared["engine-agnostic (crate root)"]
        masking["masking.rs<br/>strategies"]
        rules["rules.rs<br/>DenyTable"]
        audit["audit/<br/>JSONL writer + viewer"]
        net["net.rs<br/>TLS connector"]
    end

    classify --> rules
    documents --> masking
    catalog --> masking
    client --> audit
    upstream --> net
```

### 14.1 Wire framing & flag policy (`mongo/wire.rs`)

Only `OP_MSG` (opcode 2013): a 16-byte header (length, requestID, responseTo,
opCode, all little-endian), 4 flag-bit bytes, then sections — kind 0 (a single
BSON document) and kind 1 (a document sequence) — with an optional CRC-32C
trailer when `checksumPresent` is set. `MessageReader` reads one length-framed
message at a time, capped at the upstream's advertised `maxMessageSizeBytes`
(oversized client messages are refused). The framing policy is deny-by-default:

- **One legacy carve-out** — a client-side `OP_QUERY` is accepted *iff* it
  carries an `isMaster`/`hello` handshake command (answered with `OP_REPLY`),
  because drivers send the initial handshake as `OP_QUERY` before they learn the
  server version (the MongoDB 5.1+ server posture). Every other legacy opcode
  (`OP_QUERY` otherwise, `OP_GET_MORE`, `OP_KILL_CURSORS`, `OP_INSERT`,
  `OP_UPDATE`, `OP_DELETE`) is refused.
- **`OP_COMPRESSED` is refused**; compression is never advertised in the
  proxy's `hello` and never requested upstream, so conforming peers never send
  it.
- **Request flags:** `moreToCome` on a client request (fire-and-forget, no
  reply — a write-oriented mode) is rejected; `exhaustAllowed` is stripped so
  the relay stays strictly request-response. A client checksum is validated,
  then dropped; upstream messages are sent without checksums. A reply that
  arrives with `moreToCome` set (exhaust was never negotiated) is a protocol
  violation — fail closed.

### 14.2 Handshake termination & auth (`mongo/proxy/client_side.rs`, `mongo/proxy/upstream.rs`)

agent-shieldr answers the client's `hello` itself (it terminates auth): it advertises
`isWritablePrimary: true`, `readOnly: true` (honestly a read-only node), the
wire-version range pinned to `client ∩ upstream ∩ proxy` (the capability-pinning
analog — never above what it implements or what the upstream offers), and the
upstream's size/session limits (`maxBsonObjectSize`, `maxMessageSizeBytes`,
`maxWriteBatchSize`, `logicalSessionTimeoutMinutes`) snapshotted at preflight.
It advertises no `compression` and no `saslSupportedMechs`, so a client
connecting without credentials on loopback never starts SASL — trust auth, as
the other engines. Upstream, `upstream.rs` runs **SCRAM-SHA-256** (default) or
**SCRAM-SHA-1** (DocumentDB-compat) inside `saslStart`/`saslContinue`, hand
-assembled from RustCrypto primitives (MongoDB's SHA-1 mechanism uses its own
`md5(user:mongo:password)` credential rule that no generic SCRAM crate
implements), with TLS before auth when `tls=true`.

### 14.3 Classification (`mongo/classify.rs`)

The command is the first key of the section-0 BSON document. `classify()`
matches it against an **allowlist** and, for allowed commands, runs fail-closed
BSON walks before relaying:

- **Command allowlist** — reads (`find`, `aggregate`, `count`, `distinct`,
  `getMore`, `killCursors`, `explain`), metadata (`listCollections`,
  `listIndexes`, `listDatabases`, `dbStats`, `collStats`), and protocol/session
  (`hello`/`isMaster` proxy-answered, `ping`, `buildInfo`, `endSessions`).
  Everything else — every write/DDL command, `mapReduce`, admin/ops commands,
  and any **unknown or future command name** — is rejected with a synthetic
  `{ok: 0, code: 13 (Unauthorized)}` reply and audited. Fail closed, no parser.
- **Aggregate stage allowlist** (not a blocklist — a future write-capable stage
  fails closed), walked into `$facet`, `$lookup.pipeline`, and
  `$unionWith.pipeline`. `$out`/`$merge` (writes), `$changeStream`,
  `$currentOp`/`$listSessions`/`$listLocalSessions`/`$planCacheStats`, and the
  `$collStats`/`$indexStats` stages are rejected; an unknown stage rejects; a
  pipeline element that is not a single-key document rejects.
- **Recursive JavaScript deny-walk** over every key at every depth:
  `$where`, `$function`, `$accumulator` (server-side JavaScript) reject wherever
  they appear.
- **Transaction/cursor-mode surface:** any command carrying `txnNumber` or
  `startTransaction` is rejected (multi-document transactions); `tailable`/
  `awaitData` cursor options on `find` are rejected (change-stream-adjacent).
  `lsid` is relayed transparently; `endSessions` is allowed.
- **`explain` classifies its inner command** (find/count/distinct/aggregate) as
  if top-level — deny-collections and the stage allowlist apply to it, and plain
  explain of a write/DDL/unknown inner command is rejected (information-hiding
  parity with the SQL engines' plain-EXPLAIN policy). The outer `$db` is
  propagated into the inner command before deny-matching.
- **`maxTimeMS = --timeout` is injected/clamped** on every time-bounded read
  (find, aggregate, count, distinct, list*/`*Stats`, explain) — the
  `statement_timeout` analog, necessarily per-command because MongoDB has no
  session-level setting. A client value already at or under the bound is left
  untouched; a larger value or absence triggers a rewrite (audited `rewritten`).
  `getMore` is excluded (the server rejects `maxTimeMS` on a non-awaitData
  getMore, and all cursors here are non-awaitData).

**Deny-collections** (`--deny-table` denotes *collections* on this engine):
a denied name is rejected as the target of `find`/`aggregate`/`count`/
`distinct`/`listIndexes`/`collStats`, as a `$lookup.from`/`$graphLookup.from`/
`$unionWith.coll` reference at any pipeline depth, and is filtered out of
`listCollections` replies (existence-hiding). Matched against each command's own
`$db` (drivers attach `$db` to every command, so there is no session-tracked
current database to maintain — unlike the MySQL engine's `USE`).

### 14.4 Session state machine (`mongo/proxy/session.rs`, `mongo/cursors.rs`)

The relay is strictly request-response (`moreToCome`/exhaust refused above), so
the loop is: read client message → frame policy → classify → rewrite
(`maxTimeMS`, limits) → relay or synthetic error → read upstream reply → cursor
accounting → mask/cap rewrite if needed → forward. Per-message opcode policy,
fail closed on anything unlisted:

| Client message | Policy |
|---|---|
| `OP_QUERY` w/ `isMaster`/`hello` | answered by the proxy (`OP_REPLY`), never relayed |
| `OP_MSG` `hello`/`isMaster`/`ping`/`buildInfo` | answered by the proxy from the preflight snapshot |
| `OP_MSG` data command | classify → rewrite → relay (or synthetic `ok:0` error) |
| `OP_MSG` `getMore` | proxy-known cursor ids only; an unknown id → synthetic `CursorNotFound`, never relayed |
| `OP_MSG` `killCursors` | always relayed; the registry is reconciled from the reply's `cursorsKilled` (no known-id refusal) |
| `OP_MSG` `endSessions` | relayed |
| `OP_COMPRESSED`, other legacy opcodes | synthetic error + session teardown, audited |

**Cursor registry** (`cursors.rs`, per-session): every cursor-creating reply's
nonzero `cursor.id` is registered with its `db`, a `kind` (`Data` for
find/aggregate/listIndexes, `ListCollections` for listCollections), the resolved
mask plan (§14.5), and a cumulative row counter (§14.6). Registration is
always-on (independent of deny/mask config). The **`getMore` known-id policy is
load-bearing**: a `getMore` for an id the proxy never registered is refused with
a synthetic `CursorNotFound` **without contacting the upstream** — a forged,
replayed, cross-session, or rejected-query cursor cannot be continued. `cursor.id`
is read streaming-safe via `bson::RawDocument` (a zero-copy scan that never
materializes the batch). `killCursors` is relayed and the registry reconciled
from the reply's `cursorsKilled` array (not the request), so a client cannot make
agent-shieldr forget a cursor the server kept alive.

### 14.5 Masking (`mongo/documents.rs`, `mongo/catalog.rs`)

Field-name based on the reply BSON — there is no OID/catalog layer as in
PostgreSQL. `mask_document` matches a rule's field name **at any depth** — top
-level fields, subdocuments, arrays of documents (including nested arrays), and a
`JavaScriptCodeWithScope` scope document — the BSON analog of the PG/MySQL
"masking survives structural nesting" invariant. A matched **string** value is
rewritten through the shared `masking::Strategy` machinery
(`null`/`redact`/`partial`/`email`/`hash`, deterministic and join-safe); a
matched **non-string** value (int, date, ObjectId, bool, …) has no text
placeholder to substitute, so it degrades to BSON `null` — audited
`<strategy> (degraded_to_null: non-string)`, the same wording the PG/MySQL
engines use.

- **Views** (`catalog.rs`, snapshotted once at preflight from `listCollections`):
  a query on a known **view** masks its *source* collection's rules (view chains
  flattened transitively, 4-hop cap); a query on a known **plain collection**
  masks its own collection-scoped + wildcard rules; a namespace **absent** from
  the snapshot (created after preflight, possibly an unseen view) is masked
  **fail-closed by field name, document-wide**. An **empty catalog** (preflight
  `listCollections` failed, logged via `tracing::warn!`, or a genuinely empty
  database) masks by-name too — deny-by-default over-mask, never a leak.
- **`$lookup`/`$graphLookup`/`$unionWith` mask document-wide**, unioned into the
  aggregate's own plan: a join embeds the foreign collection's documents inside
  the local document with no provenance in the reply, so a referenced masked
  collection's rules are applied wherever those field names appear — a
  deliberate, safe over-mask.
- **`distinct` on a masked-field `key` is refused** (session-side): `distinct`
  returns `{values: [...]}` inline — the field's raw values, no reply document to
  mask — so it is refused rather than left to leak (resolving the target through
  the view catalog).
- **The stored per-cursor `MaskPlan`** (resolved at cursor creation and reused
  verbatim for every `getMore`) guarantees a continuation batch never masks
  *less* than the first — masking determinism across `getMore`.
- **Streaming exception:** a Data reply's namespace is read zero-copy
  (`extract_ns` via `RawDocument`) *before* any full parse; a reply with no
  applicable mask plan and no cap hit is never `parse_op_msg`'d — it streams
  verbatim. Only a reply that must be masked and/or truncated is parsed once,
  rewritten in place, and re-encoded (PRD: only rewritten replies are
  frame-rewritten).
- **Known limitation (name-based, provenance-free):** a `$project`/`$group`
  stage that renames or recomputes a masked field's *value* into a new field
  name (`{$project: {x: "$ssn"}}`) can surface it unmasked — BSON replies carry
  no RowDescription-OID/`org_name` equivalent to trace `x` back to `ssn`. This
  matches the careless-agent threat model, parallel to the PG/MySQL
  view-expression fallback; the direct `distinct` version of the gap is closed
  by the refusal above.

### 14.6 Result caps & cancellation (`mongo/classify.rs`, `mongo/documents.rs`, `mongo/proxy/session.rs`)

Two layers, matching the PG/MySQL split:

- **Layer A — request rewrite** (`classify.rs`): a `find` with no client `limit`
  gets `limit: max_rows` injected; an `aggregate` not already bounded by a
  trailing `$limit <= max_rows` gets a trailing `{$limit: max_rows}` appended.
  Only a *trailing* `$limit` counts as bounded (an earlier one can be re-expanded
  by a later `$unwind`/`$lookup`); an above-cap or non-integer `$limit` is
  treated as unbounded (fail closed). Composed on top of the `maxTimeMS` rewrite,
  audited `rewritten`. A client bound at or under the cap is left for Layer B.
- **Layer B — runtime accounting** (`session.rs`): a per-cursor cumulative
  counter (`CursorEntry.rows`) is fed by a zero-copy `count_batch`
  (`RawDocument`) across `firstBatch` + every `nextBatch`. Overflow when the
  running total exceeds `max_rows` (or equals it with a nonzero upstream cursor
  id — close now, avoid an empty getMore). On overflow the batch is truncated to
  the remaining allowance, the client's `cursor.id` is forced to 0 (an exhausted
  cursor, not an error), and the real upstream cursor is canceled with a
  `killCursors` issued **on the session's own connection** in the
  between-commands window — MongoDB is request-response, so the connection is
  idle post-reply and no side connection is needed (the MySQL M5 asymmetry
  restated). Truncation runs before masking in the same parse, so caps and
  masking compose. A **failed** upstream `killCursors` tears the session down
  (fail closed); `maxTimeMS` and the server cursor timeout are the backstop.
  Applies to Data cursors only — `listCollections` metadata and inline
  `count`/`distinct` are not row-capped.

**The cap counts documents, not bytes.** A `$group`/`$facet` accumulator that
collects many rows into one document (`{$push: "$$ROOT"}`) returns a single
under-cap document regardless of how many source rows it aggregated — a
volume-vs-count limitation, backstopped by MongoDB's 16 MB BSON document limit.
Same provenance-limitation class as name-based masking: the cap bounds the count
of the shapes the wire exposes, not the total volume a single shape can carry.

### 14.7 Preflight (`mongo/proxy/preflight.rs`)

`snapshot()` runs once before the listener binds (and standalone via `agent-shieldr
check`): TCP/TLS connectivity; the upstream `hello` snapshot (wire versions,
size limits, `logicalSessionTimeoutMinutes`, `saslSupportedMechs`); SCRAM auth;
**privilege verification** — `connectionStatus {showPrivileges: true}` requires
every granted action to be within a read-action allowlist (`READ_ACTIONS`), and
**any write-capable OR unknown action refuses startup** with an actionable
message ("create a user with the built-in `read` role"). This is the mandatory,
no-opt-out layer 2: MongoDB has no session-level read-only setting, so the
verified read-only upstream user is promoted to a required, startup-verified
layer that catches anything the allowlist misses (server-enforced). Preflight
also snapshots view definitions for masking (§14.5). There is no
session-persistence probe — the privilege check is connection-independent by
construction, so there is no session-level guard to lose.

### 14.8 Audit parity

Audit events use the shared JSONL schema and writer (`src/audit/`) with
`engine: "mongodb"`. The statement field carries `<command> <db>.<collection>`
plus the command document as canonical JSON, truncated. The `decision`
vocabulary is the unified `allowed`/`rewritten`/`rejected` the viewer colors —
`agent-shieldr log` renders all three engines identically. `rewritten` reflects a
**request-side** rewrite: maxTimeMS clamping and/or `limit`/`$limit` injection —
the same definition the spec gives ("`rewritten` covers `maxTimeMS` clamping and
limit injection") and the same rule PG (`decision` from `info.rewritten`) and
MySQL (`decision` from `forward_sql.is_some()`) apply. A reply-only row-cap
truncation or field masking does **not** flip the decision; it is conveyed by the
statement event's `reason`/`rows`/`masked` fields, so a `getMore` cap-hit stays
`allowed` (with `reason`/`rows` set) exactly as PG/MySQL audit their own
reply-side caps. The `masked`/`masked_by_name`/`degraded_to_null`/`mask_summary`
fields and preflight events carry the same meanings as on the SQL engines.
```

- [ ] **Step 4: Verify the section renders and the suite is unaffected**

Run: `just lint`
Expected: PASS (Markdown does not affect fmt/clippy; this confirms nothing else regressed). Manually confirm the two mermaid blocks are well-formed (balanced `subgraph`/`end`, no stray backticks) and every cross-reference (§13, §14) resolves. Spot-check three claims against the code: the opcode-policy table matches `session.rs`'s dispatch (`getMore` known-id-refused, `killCursors` always relayed + reconciled), the `READ_ACTIONS` allowlist name matches `preflight.rs`, and the §14.8 audit claim matches `session.rs` (decision set from the request-side rewrite; reply-side cap/mask carried in `reason`/`rows`/`masked`).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "docs: ARCHITECTURE §14 — MongoDB engine section (framing, auth, classify, cursors, mask, caps, preflight, audit)"
```

---

### Task 2: `scripts/demo-mongo.sh` + a `just demo-mongo` recipe

`scripts/demo.sh` (Postgres) and `scripts/demo-mysql.sh` exist; there is no
MongoDB demo, and the `justfile` has `demo`/`demo-mysql` recipes but no
`demo-mongo`. Add a demo mirroring `demo-mysql.sh`'s structure (spin up a
throwaway MongoDB, seed sensitive data, start the proxy, drive a client session
showing a masked read, a blocked write, a deny-listed collection, and a row cap,
then print the audit tail and prove the upstream is untouched) — with the one
MongoDB-specific twist: the upstream user **must be a verified read-only user**
(agent-shieldr's preflight refuses to start against a write-capable user like
`root`), so the demo creates a `read`-role user and points agent-shieldr at it.

**Files:**
- Create: `scripts/demo-mongo.sh` (executable, `chmod +x`)
- Modify: `justfile` (add the `demo-mongo` recipe)

- [ ] **Step 1: Write `scripts/demo-mongo.sh`**

Create `scripts/demo-mongo.sh` with exactly:

```bash
#!/usr/bin/env bash
# agent-shieldr demo: spins up a throwaway MongoDB, seeds sensitive data, starts
# the proxy, and drives a mongosh session showing a masked find, a blocked
# write, a deny-listed collection, a row cap, and the audit tail.
#
# Requirements: docker, mongosh, and a release build (`cargo build --release`).
set -euo pipefail

BIN="${AGENT_SHIELDR_BIN:-target/release/agent-shieldr}"
DB_PORT=55327
PROXY_PORT=56327
CONTAINER=agent-shieldr-demo-mongo
AUDIT="$(mktemp -t agent-shieldr-demo-mongo.XXXX.jsonl)"

cleanup() {
  set +e
  [[ -n "${PROXY_PID:-}" ]] && kill "$PROXY_PID" 2>/dev/null
  docker rm -f "$CONTAINER" >/dev/null 2>&1
}
trap cleanup EXIT

command -v mongosh >/dev/null || { echo "mongosh is required"; exit 1; }
[[ -x "$BIN" ]] || { echo "build first: cargo build --release"; exit 1; }

echo "== starting mongo:8.0 =="
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" \
  -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=secret \
  -p "$DB_PORT:27017" mongo:8.0 >/dev/null
# Wait for the auth-enabled mongod to accept authenticated connections.
for _ in $(seq 1 60); do
  docker exec "$CONTAINER" mongosh --quiet \
    -u root -p secret --authenticationDatabase admin \
    --eval 'db.adminCommand({ping:1})' >/dev/null 2>&1 && break
  sleep 1
done

echo "== seeding sensitive data + a read-only proxy user =="
# agent-shieldr's MongoDB preflight REFUSES to start unless its upstream user is
# verified read-only, so the proxy connects as a built-in `read`-role user
# (NOT root). root is used here only to seed and to prove the data upstream.
docker exec "$CONTAINER" mongosh --quiet \
  -u root -p secret --authenticationDatabase admin app --eval '
    db.users.insertMany([
      {_id: 1, email: "alice@example.com", ssn: "123-45-6789"},
      {_id: 2, email: "bob@example.com",   ssn: "987-65-4321"},
      {_id: 3, email: "carol@example.com", ssn: "555-11-2222"},
      {_id: 4, email: "dave@example.com",  ssn: "444-33-1111"},
      {_id: 5, email: "erin@example.com",  ssn: "333-22-9999"},
    ]);
    db.payments.insertOne({_id: 1, amount: 42.0});
    db.getSiblingDB("admin").createUser({
      user: "shield_ro", pwd: "ro_pw",
      roles: [{role: "read", db: "app"}],
    });
  '

echo "== starting agent-shieldr =="
"$BIN" "mongodb://shield_ro:ro_pw@127.0.0.1:$DB_PORT/app?authSource=admin" \
  --listen "127.0.0.1:$PROXY_PORT" \
  --mask "users.email:email,*.ssn:partial" \
  --deny-table payments \
  --max-rows 3 \
  --audit "$AUDIT" &
PROXY_PID=$!
sleep 2

# The agent connects with NO credentials (loopback trust); directConnection=true
# makes the driver treat the proxy as a standalone server.
URI="mongodb://127.0.0.1:$PROXY_PORT/app?directConnection=true"
run() { echo; echo "agent> $1"; mongosh "$URI" --quiet --eval "$1" || true; }

echo; echo "########## agent session (through agent-shieldr) ##########"
run 'db.users.find({}, {email: 1, ssn: 1}).sort({_id: 1}).toArray()'  # masked + capped at 3 of 5
run 'db.users.insertOne({_id: 99, email: "mallory@evil.com"})'         # blocked (read-only)
run 'db.payments.find({}).toArray()'                                   # deny-listed collection

echo; echo "########## audit tail ##########"
"$BIN" log --file "$AUDIT"

echo; echo "real data upstream is untouched:"
docker exec "$CONTAINER" mongosh --quiet \
  -u root -p secret --authenticationDatabase admin app \
  --eval 'print(db.users.findOne({_id: 1}).email)'
```

Then make it executable:

```bash
chmod +x scripts/demo-mongo.sh
```

- [ ] **Step 2: Add the `just demo-mongo` recipe**

In `justfile`, after the existing `demo-mysql` recipe, add:

```
# Run the interactive MongoDB demo (needs Docker + mongosh).
demo-mongo:
    ./scripts/demo-mongo.sh
```

- [ ] **Step 3: Verify the script**

Run: `bash -n scripts/demo-mongo.sh` (syntax check — passes with no output).
Run: `just --list | grep demo-mongo` (confirms the recipe is registered).
If Docker + `mongosh` are available in this environment, run `just demo-mongo`
end-to-end and confirm: the `find` returns exactly 3 documents with `email`
`email`-masked (sha8@masked.local) and `ssn` `partial`-masked (`****6789`);
`insertOne` is rejected read-only; `payments.find` is rejected as deny-listed;
the audit tail shows a `rewritten` find (limit injected) and two `rejected`
statements; and the upstream `email` print shows the real `alice@example.com`
(untouched). If Docker/mongosh are unavailable, the `bash -n` + recipe checks are
the gate and a live run is deferred to a machine with the tools (mirrors how
`demo-mysql.sh` is validated).

- [ ] **Step 4: Verify lint is unaffected + commit**

Run: `just lint`
Expected: PASS.

```bash
git add -A
git commit -m "chore: MongoDB demo script (scripts/demo-mongo.sh) + just demo-mongo recipe"
```

---

### Task 3: `check`/`init` MongoDB-awareness completion + tests

The runtime `check` path is **already** MongoDB-aware (`src/main.rs` has a
complete `Engine::MongoDb` arm in `check()` — connect/auth, server version,
privilege-verified read-only, view-catalog snapshot with a degraded-mode
warning, "all checks passed"), and `Proxy::bind` runs the same preflight (so the
negative case — a write-capable `root` user refused at startup — is already
covered by `preflight_refuses_write_capable_upstream_user`). Two real gaps
remain: (a) `agent-shieldr init`'s `INIT_TEMPLATE` documents `postgres://` and
`mysql://` examples but **no `mongodb://` example**, and (b) there is no
standalone `check`-preflight **success** test for MongoDB (MySQL M6 added
`scenario_check_preflight_succeeds`; the MongoDB equivalent is missing). Close
both.

**Files:**
- Modify: `src/config.rs` (`INIT_TEMPLATE` + a guard test)
- Modify: `tests/integration_mongo.rs` (a standalone `check`-preflight success test)

**Interfaces:**
- Consumes: `agent_shieldr::mongo::proxy::preflight::snapshot(cfg: &UpstreamConfig) -> Result<(ServerSnapshot, ViewCatalog)>` (the exact call the `check()` CLI arm makes), the existing `start_env` harness (which creates the `shield_ro` `read`-role user).
- Produces: an `init` template that documents all three engine schemes (guarded by a config unit test) and a MongoDB `check`-preflight success test.

- [ ] **Step 1: Add the `mongodb://` example to `INIT_TEMPLATE`**

In `src/config.rs`, the `INIT_TEMPLATE` currently has, after the postgres
`upstream = …` line, a two-line MySQL comment. Add a MongoDB comment beside it.
Replace:

```
# For MySQL/MariaDB, use the mysql:// (or mariadb://) scheme and ssl-mode= values:
# upstream = "mysql://user:${DB_PASSWORD}@db.internal:3306/app?ssl-mode=REQUIRED"
```

with:

```
# For MySQL/MariaDB, use the mysql:// (or mariadb://) scheme and ssl-mode= values:
# upstream = "mysql://user:${DB_PASSWORD}@db.internal:3306/app?ssl-mode=REQUIRED"
# For MongoDB, use the mongodb:// scheme (?tls= and ?authSource= supported); the
# upstream user must be verified read-only — a built-in `read` role, not root:
# upstream = "mongodb://user:${DB_PASSWORD}@db.internal:27017/app?tls=true&authSource=admin"
```

(This is a comment, so `INIT_TEMPLATE` still parses as TOML — the existing
`init_template_parses` test is unaffected.)

- [ ] **Step 2: Write the failing template guard test**

In `src/config.rs`'s `#[cfg(test)] mod tests`, add beside `init_template_parses`:

```rust
    #[test]
    fn init_template_documents_every_engine_scheme() {
        // `agent-shieldr init` must hand the user a starting point for all three
        // engines. The postgres line is live; mysql:// and mongodb:// are
        // commented examples (uncomment + edit to switch engines).
        assert!(INIT_TEMPLATE.contains("postgres://"));
        assert!(INIT_TEMPLATE.contains("mysql://"));
        assert!(
            INIT_TEMPLATE.contains("mongodb://"),
            "init template must document a mongodb:// example (M6 engine-awareness)"
        );
    }
```

- [ ] **Step 3: Run the template tests**

Run: `cargo test --lib config::tests::init_template`
Expected: `init_template_documents_every_engine_scheme` PASSES with the Step-1
edit (and FAILS if the edit is reverted — it is the guard); `init_template_parses`
still PASSES (comment lines don't change the parsed TOML).

- [ ] **Step 4: Add the MongoDB `check`-preflight success test**

In `tests/integration_mongo.rs`, add (mirroring `scenario_check_preflight_succeeds`
in `tests/integration_mysql.rs` — `agent-shieldr check` is a thin `println` shell over
`preflight::snapshot`, so drive the snapshot directly against the read-only user
`start_env` provisions):

```rust
#[tokio::test]
async fn check_preflight_succeeds_for_read_only_user() {
    for tag in TAGS {
        // `agent-shieldr check mongodb://…` runs exactly this preflight snapshot
        // (main.rs check() is a println shell over it). It must SUCCEED against
        // the verified read-only `shield_ro` user start_env creates — the
        // negative case (a write-capable root refused) is covered by
        // preflight_refuses_write_capable_upstream_user.
        let env = start_env(tag, |_| {}).await;
        let cfg = agent_shieldr::config::UpstreamConfig {
            host: "127.0.0.1".into(),
            port: env.db_port,
            user: "shield_ro".into(),
            password: "ro_pw".into(),
            database: "app".into(),
            auth_database: Some("admin".into()),
            sslmode: agent_shieldr::config::SslMode::Disable,
        };
        let (snapshot, _catalog) = agent_shieldr::mongo::proxy::preflight::snapshot(&cfg)
            .await
            .expect("check preflight should succeed against a read-only upstream");
        assert!(
            !snapshot.version.is_empty(),
            "[{tag}] preflight must report the server version"
        );
        assert!(
            snapshot.max_wire >= 17,
            "[{tag}] tested images are wire 21 (7.0) / 25 (8.0), above the floor of 17"
        );
    }
}
```

- [ ] **Step 5: Run the tests**

Run (no Docker): `cargo test --lib && just lint` → PASS (the template guard + lint).
Run (Docker): `cargo test --test integration_mongo check_preflight_succeeds_for_read_only_user -- --test-threads=1`
Expected: PASS on both `mongo:7.0` and `mongo:8.0`. (Defer the Docker run to the
Task 5 full gate if Docker is unavailable here; the template test is the
no-Docker portion.)

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: MongoDB M6 — init mongodb:// example + standalone check-preflight success test"
```

---

### Task 4: DECISIONS.md consolidation (M6 section + cap volume note) + README polish

Record the M6 decisions and fold in the deferred cap volume-vs-count note,
mirroring how the MySQL engine's `DECISIONS.md` reads post-M6 (per-milestone
sections preserved, an M6 section added, a "parity complete" marker line) — do
NOT rewrite or merge the M1–M5 sections (that would lose the milestone history
MySQL kept and risk dropping information). Then polish the README's MongoDB
section: fold in the cap volume-vs-count limitation and an audit-parity sentence,
and add the matching Limitations bullet. The gate for a doc task is `just lint`
still green plus the prose being complete and accurate.

**Files:**
- Modify: `DECISIONS.md` (append "## MongoDB engine (M6)" after the "## MongoDB engine (M5)" section, before "## Roadmap: next database targets")
- Modify: `README.md` (MongoDB section cap paragraph + audit sentence; Limitations list)

- [ ] **Step 1: Append the DECISIONS.md M6 section**

In `DECISIONS.md`, immediately after the "## MongoDB engine (M5)" section (it
ends with the "Integration proof" bullet, just before "## Roadmap: next database
targets"), insert:

```markdown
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
  `reason`/`rows` set) and a `find` cap-hit audits `rewritten` only because a find
  always carries a maxTimeMS/`limit` request rewrite, identical to how PG/MySQL
  audit their own reply-side caps. No code change; M6 records this parity.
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
  is pure Rust and the `mongodb` driver is a dev-dependency only (it transitively
  pulls the C `mongocrypt-sys`, absent from the `[[bin]]` release build), so the
  static binary stays C-toolchain-free — the same posture the MySQL engine's
  `flate2`/`zlib-rs` pin achieves for `mysql_common`.

**MongoDB parity project complete (M1–M6). agent-shieldr now enforces read-only,
deny-collections, field masking, and result caps across PostgreSQL,
MySQL/MariaDB, and MongoDB, behind one binary, config, and audit log.**
```

- [ ] **Step 2: Fold the cap volume note + audit sentence into the README**

In `README.md`'s MongoDB section, the cap paragraph ends "… so a capped batch is
masked exactly like an uncapped one: caps and field masking compose." Append one
honest sentence:

Replace:

```
masking in the same parse, so a capped batch is masked exactly like an
uncapped one: caps and field masking compose.
```

with:

```
masking in the same parse, so a capped batch is masked exactly like an
uncapped one: caps and field masking compose. The cap counts result
*documents*, not bytes: a pipeline that folds many rows into one document
(e.g. a `$group` with `$push`) returns a single under-cap document, bounded
instead by MongoDB's 16 MB document limit.
```

Then, the section's final paragraph reads "Auth is SCRAM-SHA-256/SHA-1, same as
the driver. `agent-shieldr check "mongodb://…"` runs the MongoDB preflight
(connectivity, auth, privilege verification) standalone." Append an audit-parity
sentence:

Replace:

```
Auth is SCRAM-SHA-256/SHA-1, same as the driver. `agent-shieldr check
"mongodb://…"` runs the MongoDB preflight (connectivity, auth, privilege
verification) standalone.
```

with:

```
Auth is SCRAM-SHA-256/SHA-1, same as the driver. `agent-shieldr check
"mongodb://…"` runs the MongoDB preflight (connectivity, auth, privilege
verification) standalone. Audit uses the shared JSONL schema with
`engine: "mongodb"` and the unified `allowed`/`rewritten`/`rejected`
decisions — a command whose forwarded *request* agent-shieldr rewrote (maxTimeMS
clamping, `limit`/`$limit` injection) is recorded `rewritten`, matching the
PG/MySQL engines; a reply-side row-cap truncation or field masking is reported
via the event's `reason`/`rows`/`masked` fields instead, so `agent-shieldr log`
reads identically across all three engines.
```

- [ ] **Step 3: Add the cap-limitation Limitations bullet**

In `README.md`'s "## Limitations (v1)" list, immediately after the existing
"MongoDB field masking is name-based …" bullet (and its degraded-catalog
follow-up bullet), add:

```
- MongoDB row caps count result *documents*, not bytes: a pipeline that
  aggregates many rows into a single document (e.g. `$group` with `$push`) can
  return one large under-cap document, bounded instead by MongoDB's 16 MB
  document limit. See [MongoDB](#mongodb) and `DECISIONS.md`.
```

- [ ] **Step 4: Verify + commit**

Run: `just lint`
Expected: PASS. Manually confirm: the DECISIONS M6 section sits between the M5
section and the Roadmap section; no M1–M5 information was deleted; the README
edits render (no broken Markdown, the `#mongodb` anchor still resolves).

```bash
git add -A
git commit -m "docs: MongoDB M6 — DECISIONS M6 section + cap volume-vs-count note; README audit + cap limitation"
```

---

### Task 5: musl/CI verification + M6 gate (full suite, both mongo images) + parity confirmation

The final milestone gate. Verify the musl build includes the C-free MongoDB
engine, confirm the four-database CI matrix already runs both mongo images, then
run the full suite green on `mongo:7.0` + `mongo:8.0` and confirm every M6 spec
bullet is satisfied. No code changes — verification + the gate.

**Files:**
- No modifications (verification + gate). Any doc/comment nit surfaced here is a
  one-line fix folded into the relevant prior task's commit or a trailing
  `docs:` commit.

- [ ] **Step 1: Verify the musl build claim**

The MongoDB driver is a dev-dependency (`mongocrypt-sys` is a C `-sys` crate, in
the test build only); `bson` is pure Rust; the release `[[bin]]` compiles no
dev-deps. Confirm the release binary — which includes the mongo engine —
compiles C-free:

Run: `cargo build --release` (host; must succeed — this compiles `src/mongo/`
into the binary).
If the `x86_64-unknown-linux-musl` target + `musl-tools` are available, run
`just build-musl` and confirm it succeeds. If the cross toolchain is NOT
available in this environment, do NOT add a task that requires it — the CI
`build-musl` job (`.github/workflows/ci.yml`) already builds the full static
binary (mongo engine included) on every push, and DECISIONS records the C-free
claim; note "musl verified via CI `build-musl` job (full binary incl. mongo)"
here rather than blocking.

- [ ] **Step 2: Confirm the CI matrix already covers both mongo images**

Run: `grep -n "mongo" .github/workflows/ci.yml`
Expected: the `Pre-pull test images` step pulls `mongo:7.0` and `mongo:8.0`, and
the `MongoDB classifier + integration tests` step runs `cargo test --test
classifier_mongo` + `cargo test --test integration_mongo -- --test-threads=1`.
This is the "four-database CI matrix" (postgres + mysql + mariadb + mongo) M6
requires — already present since M1; this step is verify-only.

- [ ] **Step 3: Run the no-Docker portion + lint**

```bash
just lint
cargo test --lib
cargo test --test classifier
cargo test --test classifier_mysql
cargo test --test classifier_mongo
```

Expected: all green (`init_template_documents_every_engine_scheme` passes;
nothing else regressed — M6 makes no product-source change, only an additive
`init`-template example + two additive tests).

- [ ] **Step 4: Run the FULL suite (Docker, every engine)**

CLAUDE.md requires the **full** suite green at every commit — the M6 gate is the
whole matrix, not just MongoDB, since the MongoDB additions must not have
regressed any engine. Run:

```bash
just test    # cargo test: unit + all classifier + ALL integration suites
             # (integration, pooler, supabase_engine, integration_mysql, integration_mongo)
```

Expected: all green, including both mongo images (`mongo:7.0` + `mongo:8.0`) and
the one additive MongoDB test this plan added — `check_preflight_succeeds_for_read_only_user`.
If running the entire cross-engine matrix in one environment is impractical, at
minimum run every suite explicitly and confirm each green:

```bash
cargo test --lib
for t in classifier classifier_mysql classifier_mongo; do cargo test --test "$t"; done
for t in integration integration_mysql integration_mongo; do cargo test --test "$t" -- --test-threads=1; done
```

- [ ] **Step 5: Confirm every M6 spec bullet is satisfied**

Walk the spec's "M6 — polish" gate against the delivered work:

- README per-engine section — present pre-M6, polished in Task 4 (cap volume note + audit sentence + limitation bullet). ✓
- ARCHITECTURE per-engine section — added in Task 1 (§14). ✓
- DECISIONS entries consolidated — M6 section + "parity complete" marker added in Task 4; M1–M5 sections preserved (MySQL post-M6 shape). ✓
- `check`/`init` engine-awareness + tests — `check` already wired; `init` mongodb example + both tests added in Task 3. ✓
- Demo script `scripts/demo-mongo.sh` — added in Task 2 (+ `just demo-mongo`). ✓
- Four-database CI matrix — already present (Step 2), verified. ✓
- musl build (bson pure Rust, no C toolchain) — verified in Step 1. ✓
- Decisions vocabulary "M6-unified" (`allowed`/`rewritten`/`rejected`) — VERIFY-ONLY, already in parity: `rewritten` = request-side rewrite (maxTimeMS/limit injection), reply-side cap/mask carried in `reason`/`rows`/`masked`, matching PG/MySQL and the spec's own definition. No code change; documented in Task 4 (DECISIONS) + Task 1 (ARCHITECTURE §14.8). ✓
- Gate: full matrix green — Steps 3–4. ✓

- [ ] **Step 6: Final commit**

```bash
git add -A
git commit -m "chore: MongoDB M6 gate — full suite green on mongo:7.0 + 8.0; parity complete (M1-M6)"
```

(If Steps 1–5 required no file changes, this commit may be empty; use it only to
mark the gate, or fold the gate confirmation into Task 4's commit. Prefer a real
commit only if a nit fix was applied.)

---

## Execution notes

- **M6 has NO functional code behavior change.** Task order is 1 → 5. Tasks 1
  (ARCHITECTURE §14), 2 (demo script + `just` recipe), and 4 (DECISIONS + README)
  are docs/script (gate: `just lint` + accuracy). Task 3 is additive only — a
  `mongodb://` `init`-template example plus two additive tests (a config-template
  guard test and a `check`-preflight success test) — changing no existing
  behavior. Task 5 is verification + the gate. Tasks 1/2/4 are independent of each
  other and could be parallelized; Task 5 must run last.
- **No new dependencies, no product-source change, no behavior regression.** The
  audit `decision` vocabulary is deliberately NOT touched: MongoDB already emits
  the unified `allowed`/`rewritten`/`rejected` with `rewritten` reflecting a
  request-side rewrite only — verified against `src/pg/proxy/session.rs`
  (`decision` from `info.rewritten`) and `src/mysql/proxy/session.rs` (`decision`
  from `forward_sql.is_some()`) and the spec's "M6-unified" definition. A prior
  draft proposed folding reply-side cap/mask into the decision; that was dropped
  because it would have CREATED a cross-engine divergence, not removed one (PG and
  MySQL both keep a reply-side-capped statement `allowed`, conveying the cap via
  `reason`/`rows`).
- **Honest limitations are carried, not softened.** Every doc surface repeats
  the same four: name-based masking has no provenance (`$project`/`$group`
  rename gap), the row cap counts documents not bytes (volume-vs-count),
  `distinct`-on-a-masked-key is refused, and a degraded/empty view catalog
  masks fail-closed by-name. The plan adds the cap volume-vs-count note (the
  deferred item) as a first-class limitation in DECISIONS + README + ARCHITECTURE.
- **The sharpest reviewer focus is Task 1's §14 prose accuracy against the code**
  — particularly §14.4 (`getMore` known-id-refused vs. `killCursors` always
  relayed + reconciled from `cursorsKilled`), §14.6 (the two-layer caps + the
  documents-not-bytes note), and §14.8 (the audit `decision` is request-side; the
  reply-side cap/mask is carried in `reason`/`rows`/`masked`, matching PG/MySQL).
- Docker with `mongo:7.0` + `mongo:8.0` pre-pulled is required for the
  `check`-preflight test in Task 3 and the full-suite gate in Task 5; everything
  else runs under `cargo test --lib` + the classifier suites with no Docker.

## Execution Handoff

Plan complete and saved to `docs/superpowers/plans/2026-07-17-mongodb-m6-polish.md`. Two execution options:

**1. Subagent-Driven (recommended)** — dispatch a fresh subagent per task, review between tasks, fast iteration.

**2. Inline Execution** — execute tasks in this session using executing-plans, batch execution with checkpoints.

Which approach?
