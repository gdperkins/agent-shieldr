# MongoDB support — design

Date: 2026-07-15
Status: approved (brainstorm complete, pending implementation plan)

## Summary

Add a MongoDB engine to agent-shieldr as the third engine, with full feature parity
to the PostgreSQL and MySQL engines: command-allowlist classification, verified
read-only enforcement, deny-collections, field masking, two-layer result caps,
and the same audit log — behind the same CLI and config. One binary; the
upstream URL scheme (`mongodb://`) selects the engine. Tested targets:
**MongoDB 7.0 and 8.0** (testcontainers `mongo:7.0` + `mongo:8.0`, the oldest
supported line plus current — the mysql/mariadb "floor" approach). Amazon
DocumentDB, Azure Cosmos DB (Mongo API), and FerretDB are documented as
expected-compatible but untested and unpromised.

MongoDB shares nothing with the SQL engines' framing, auth, or result
encoding, so this is a new protocol stack beside the existing two. There is no
SQL: `OP_MSG` frames carry commands as structured BSON, so classification is a
command-name allowlist plus fail-closed BSON walks — **no parser dependency at
all**. The engine-agnostic layers (config, audit, masking strategies,
deny rules, TLS plumbing) are shared; everything wire-specific is per-engine
under `src/mongo/`.

Chosen from the 2026-07-14 next-engine survey (DECISIONS.md "Roadmap"); this
spec resolves the survey's open design question (cursor/session tracking) and
confirms its deny-by-default leanings (refuse `OP_COMPRESSED` and legacy
opcodes).

## Decisions (made during brainstorm)

1. **Scope**: full parity in one plan, built milestone-by-milestone (M1→M6
   discipline), ending with the same guarantees on all four databases.
2. **Tested targets**: MongoDB 7.0 + 8.0 in the CI matrix, auth-enabled.
   DocumentDB / Cosmos DB (Mongo API) / FerretDB: documented, unpromised.
3. **Read-only layer 2 is a mandatory, startup-verified read-only upstream
   user — no opt-out.** MongoDB has no session-level read-only setting (no
   `default_transaction_read_only` analog), so the optional-restricted-role
   layer is promoted to a required, verified layer: the preflight runs
   `connectionStatus {showPrivileges: true}` and refuses startup unless every
   granted action is within a known read-action allowlist. Same no-opt-out
   posture as the transaction-pooler refusal.
4. **Approach: raw-frame man-in-the-middle with dual auth termination**
   (the PG/MySQL shape). agent-shieldr answers the client's handshake itself
   (trust on loopback), authenticates upstream via SCRAM over TLS, and relays
   raw `OP_MSG` frames after classification; only replies needing masking or
   cap-truncation are re-encoded. The `bson` crate is the codec (the
   `postgres-protocol`/`mysql_common` analog — not a client); the official
   `mongodb` driver appears only as a dev-dependency test client.
   Considered and rejected: a driver-based data path (violates the raw-frame
   hard rule, buffers results) and SCRAM passthrough (agent would hold real
   credentials, defeating the core pitch).

## Goals

- An agent given `mongodb://127.0.0.1:6432/app` gets a read-only, masked,
  result-capped, audited view of a MongoDB 7.0/8.0 database, with three
  independent enforcement layers.
- Both the modern command surface (`find`/`aggregate`/…) and the stateful
  cursor surface (`getMore`/`killCursors`) are enforced — no cursor bypass.
- Every security invariant in the README has a MongoDB translation with a
  test.
- Existing PostgreSQL and MySQL behavior is unchanged; the full existing
  suite stays green throughout.

## Non-goals

- Client-side TLS or non-trust client auth (unchanged: plaintext trust on
  loopback, `--allow-remote` gate).
- `mongodb+srv://` URIs (DNS SRV/TXT resolution). Rejected at startup with an
  actionable message — Atlas and friends all display a standard `mongodb://`
  string. No DNS dependency in v1.
- Replica-set topology awareness. Single-host upstream, direct-connection
  semantics; the given host is the one agent-shieldr speaks to.
- Multi-document transactions (`txnNumber`/`startTransaction` rejected),
  change streams (`$changeStream`, tailable/`awaitData` cursors), and
  `mapReduce` (deprecated, runs JavaScript).
- `OP_COMPRESSED` and all legacy opcodes (one carve-out below), retryable
  writes (writes are rejected wholesale), write approval workflows.
- Serving multiple engines from one running instance (one upstream per proxy,
  as today).

## Architecture

### Module layout

```
src/
  config.rs                    shared (grows mongodb:// scheme + tls= options)
  audit/, masking.rs, rules.rs, net.rs   shared, reused unchanged
  pg/, mysql/                  existing engines, untouched
  mongo/                       new engine
    wire.rs                    OP_MSG framing: header, flags, sections, checksum
    classify.rs                command allowlist + stage allowlist + deny-walks
    cursors.rs                 cursor registry (id -> namespace, mask ctx, rows)
    documents.rs               reply-document rewrite (masking, cap truncation)
    catalog.rs                 view-definition snapshot + transitive resolution
    proxy/{mod,session,upstream,client_side,preflight}.rs
main.rs                        scheme -> engine dispatch (one new arm)
```

### Engine selection & CLI

- `mongodb://` upstream → MongoDB engine. Same default listen
  (`127.0.0.1:6432`). agent-shieldr prints `mongodb://127.0.0.1:6432/<db>` for the
  agent.
- `--mask`, `--deny-table`, `--max-rows`, `--timeout`, `--audit`, profiles,
  and `${ENV_VAR}` interpolation work unchanged. `--deny-table` denotes
  *collections* on this engine (documented; flag name kept for config
  compatibility). Mask rules read as `collection.field`,
  `db.collection.field`, or `*.field`.
- Upstream TLS: URI options `tls=true|false` (also accepts the legacy `ssl=`
  spelling) mapped onto the existing rustls plumbing — `tls=true` is
  verify-full against native roots. Unknown URI query parameters are rejected
  (the `parse_mysql_url` posture: a typo'd option must fail loudly, not
  silently downgrade).
- `agent-shieldr check mongodb://…` runs the preflight standalone; `init` gains a
  `mongodb://` example.

### Wire protocol (mongo/wire)

`OP_MSG` (opcode 2013) only: 16-byte header (length, requestID, responseTo,
opCode, all little-endian), 4 flag bits bytes, then sections — kind 0 (single
BSON document) and kind 1 (document sequence), optional CRC-32C trailer when
`checksumPresent` is set.

Deny-by-default framing policy:

- **One legacy carve-out**: client-side `OP_QUERY` is accepted iff it carries
  an `isMaster`/`hello` handshake command, answered with `OP_REPLY` — drivers
  send the *initial* handshake as `OP_QUERY` before they know the server
  version. This is exactly the MongoDB 5.1+ server posture. Every other
  legacy opcode (`OP_QUERY` otherwise, `OP_GET_MORE`, `OP_KILL_CURSORS`,
  `OP_INSERT`, `OP_UPDATE`, `OP_DELETE`) is refused.
- **`OP_COMPRESSED` refused**; compression is never advertised in the proxy's
  `hello` and never requested upstream, so conforming peers never send it.
- **Request flags**: `moreToCome` on a client request (fire-and-forget, no
  reply — a write-oriented mode) is rejected; `exhaustAllowed` is stripped so
  the relay stays strictly request-response. Client checksums are validated
  then dropped; upstream messages are sent without checksums.
- Message size is capped at the upstream's advertised `maxMessageSizeBytes`;
  oversized client messages are refused.

### Handshake termination & pinning (mongo/proxy/client_side)

agent-shieldr answers the client's `hello` itself (it must — it terminates auth):

- `isWritablePrimary: true`, `readOnly: true` (the proxy honestly advertises
  a read-only node), `ok: 1`.
- Wire-version range pinned to `client ∩ upstream ∩ proxy` — the
  capability-pinning analog; the proxy never advertises a wire version above
  what it implements or what the upstream offers.
- `maxBsonObjectSize`, `maxMessageSizeBytes`, `maxWriteBatchSize`,
  `logicalSessionTimeoutMinutes` relayed from the upstream's hello (snapshot
  at preflight).
- No `compression`, no `saslSupportedMechs`. A client connecting without
  credentials never starts SASL — `mongodb://127.0.0.1:6432/app` just works
  (trust on loopback, as the other engines).

### Upstream auth (mongo/proxy/upstream)

- **SCRAM-SHA-256** (MongoDB 4.0+ default) and **SCRAM-SHA-1** (all that
  DocumentDB supports), run inside `saslStart`/`saslContinue` commands.
  Mechanism selected from the upstream hello's `saslSupportedMechs` for the
  configured user (prefer SHA-256). SASLprep applied to credentials per RFC
  5802/4013.
- TLS before auth when `tls=true`, on the shared rustls connector.

### Read-only: three independent layers

1. **Command allowlist over BSON** (`mongo/classify.rs`; the command is the
   first key of the section-0 document). Allowed:

   - Reads: `find`, `aggregate`, `count`, `distinct`, `getMore`,
     `killCursors`, `explain` (inner command re-classified; read commands
     only).
   - Metadata: `listCollections`, `listIndexes`, `listDatabases`, `dbStats`,
     `collStats`.
   - Protocol/session: `hello`/`isMaster`, `ping`, `buildInfo`,
     `endSessions`.

   Everything else — every write and DDL command, `mapReduce`, admin/ops
   commands (`killOp`, `shutdown`, `setParameter`, `createUser`, …), and any
   **unknown or future command name** — is rejected with a synthetic
   `{ok: 0, code: 13 (Unauthorized)}` reply and audited. Fail closed with no
   parser dependency.

   Within allowed commands, two fail-closed walks:

   - **Aggregate pipeline stage allowlist** (an allowlist, not a blocklist —
     a future write-capable stage must fail closed): `$match`, `$project`,
     `$group`, `$sort`, `$limit`, `$skip`, `$lookup`, `$graphLookup`,
     `$unionWith`, `$unwind`, `$facet`, `$bucket`, `$bucketAuto`, `$count`,
     `$addFields`, `$set`, `$unset`, `$replaceRoot`, `$replaceWith`,
     `$sample`, `$sortByCount`, `$redact`, `$densify`, `$fill`,
     `$setWindowFields`, `$geoNear`, `$documents`. Explicitly out: `$out`,
     `$merge` (writes), `$changeStream` (non-goal), `$currentOp`,
     `$listSessions`, `$listLocalSessions`, `$planCacheStats`, and the
     `$collStats`/`$indexStats` stages (the `collStats` *command* covers the
     need; deny-by-default). Unknown stages reject. Stages nested inside `$facet`, `$lookup.pipeline`, and
     `$unionWith.pipeline` are walked with the same allowlist.
   - **Recursive expression deny-walk** over every key at every depth of the
     command document: `$where`, `$function`, `$accumulator` (server-side
     JavaScript) are rejected anywhere they appear — filters, projections,
     `let` bindings, nested pipelines. The exhaustive-JSON-walk lesson from
     the PG engine, applied to BSON.

   Session/transaction/cursor-mode surface:

   - `lsid` is relayed transparently (modern drivers attach implicit logical
     sessions to every command); `endSessions` is allowed.
   - Any command carrying `txnNumber` or `startTransaction` is rejected —
     multi-document transactions are a write-oriented surface;
     false-restrictive by design for v1.
   - `tailable` / `awaitData` cursor options on `find` are rejected
     (change-stream-adjacent, long-lived cursors).
   - **`maxTimeMS = --timeout` is injected into every data command**,
     clamping any client-supplied larger value — the `statement_timeout`
     analog, necessarily per-command because MongoDB has no session-level
     setting. Audited as `rewritten`.

2. **Verified read-only upstream user — mandatory, no opt-out.** The startup
   preflight runs `connectionStatus {showPrivileges: true}` and requires
   every granted action across all resources to be within a known
   read-action allowlist (`find`, `listCollections`, `listIndexes`,
   `listDatabases`, `listSearchIndexes`, `collStats`, `dbStats`, `dbHash`,
   `killCursors`, `changeStream` tolerated-but-unused, …). Any write-capable
   action (`insert`, `update`, `remove`, `createCollection`, `createIndex`,
   `dropCollection`, `bypassDocumentValidation`, …) **or any action name the
   allowlist does not know** refuses startup with an actionable message
   ("create a user with the built-in `read` role: `db.createUser(...)`").
   This layer catches anything layer 1 misses (an allowlist gap, a
   `$lookup`-smuggled write primitive in a future server), so it is
   load-bearing and lands in M1 exactly as the session guard did on the
   other engines. It is also re-verifiable: `agent-shieldr check` reports the
   effective privilege set.

3. **Scope narrowing (documentation).** Prefer the built-in `read` role on
   one database over `readAnyDatabase`; the narrower the grant, the smaller
   the metadata surface (`listDatabases` lists only visible databases).

**Deny-collections** (`--deny-table`): a denied name is rejected as the
target of `find`/`aggregate`/`count`/`distinct`/`listIndexes`/`collStats`,
as a `$lookup.from`, `$graphLookup.from`, or `$unionWith.coll` reference at
any pipeline depth, and is filtered out of `listCollections` replies.
Unqualified rules match the collection in any database; `db.collection`
rules match exactly. A denied *view* is denied by name like any namespace;
a view over a denied base collection is caught by the view catalog when
resolvable (mask-parity behavior; documented limit otherwise).

### Session state machine (mongo/proxy/session)

The relay is strictly request-response (`moreToCome`/exhaust refused above),
so the loop is: read client message → frame policy → classify → rewrite
(`maxTimeMS`, limits) → relay or synthetic error → read upstream reply →
cursor accounting → mask/cap rewrite if needed → forward. Per-message policy
at the opcode level (fail closed on anything unlisted):

| Client message | Policy |
|---|---|
| `OP_QUERY` w/ `isMaster`/`hello` | answered by proxy (`OP_REPLY`), never relayed |
| `OP_MSG` `hello`/`isMaster`/`ping`/`buildInfo` | answered by proxy from the preflight snapshot |
| `OP_MSG` data command | classify → rewrite → relay (or synthetic `ok:0` error) |
| `OP_MSG` `getMore`/`killCursors` | proxy-known cursor ids only; unknown → synthetic `CursorNotFound` |
| `OP_MSG` `endSessions` | relay |
| `OP_COMPRESSED`, other legacy opcodes | synthetic error + session teardown, audited |

Synthetic errors are well-formed `{ok: 0, errmsg, code, codeName}` replies
(code 13 `Unauthorized` for policy rejections, 43 `CursorNotFound` for
unknown cursors), so drivers surface them cleanly.

**Cursor registry** (`mongo/cursors.rs`): every reply's nonzero `cursor.id`
is registered with its namespace, mask context, and cumulative row count;
exhausted cursors (reply `cursor.id: 0`) and client-killed cursors are
unregistered. `getMore` on an id the proxy never registered is refused
without touching the upstream. The registry is per-session (cursors are
connection-scoped upstream since one upstream connection serves one client).

### Masking (mongo/documents, mongo/catalog)

Field-name based on reply BSON — there is no OID/catalog layer.

- **Rule matching is a recursive descent over every document in a reply
  batch**: a rule's field name matches at any nesting depth, inside
  subdocuments and arrays of subdocuments (mask-tightening: an embedded
  `ssn` is still an `ssn`). `*.field` rules apply to every reply;
  collection-scoped rules apply when the reply's namespace (or its resolved
  view source, below) matches.
- **Value handling**: string BSON values take the shared strategy output
  (`null`/`redact`/`partial`/`email`/`hash` from `src/masking.rs`,
  deterministic and join-safe, unchanged). Non-string BSON values (int32/64,
  double, decimal128, date, ObjectId, binary, bool, …) degrade to BSON
  `null`, audited with the shared `degraded_to_null` vocabulary. BSON `null`
  stays `null`.
- **Views**: preflight snapshots view definitions from `listCollections`
  (`type: "view"`, `viewOn` + pipeline), resolves view → source collection
  transitively with a hop cap (the MySQL M4 posture), and applies
  source-collection rules to view-namespace replies. A view the catalog
  cannot resolve gets rules applied by field name document-wide (fail
  closed, `masked_by_name`). Unknown namespaces trigger at most one
  between-commands catalog refresh per session (PG/MySQL parity).
- **`$lookup` provenance, fail closed**: a pipeline that references a
  mask-ruled collection via `$lookup`, `$graphLookup`, `$unionWith`, or
  `aggregate.from` at any depth gets that rule's field masking applied
  **document-wide, recursively** to the entire reply — provenance is not
  tracked through pipelines; over-masking is chosen over any bypass.
- **Re-encoding**: replies needing rewrite are parsed, rewritten, and
  re-serialized (a reply is one BSON document; sizes change, headers are
  rebuilt). Replies needing no rewrite — and all traffic without mask
  rules — stream through byte-identical (raw-frame rule).

### Result caps & cancellation

- **Layer A (rewrite)**: `find` with no client `limit` gets
  `limit: max_rows` injected; `aggregate` gets a final `$limit: max_rows`
  stage appended. A client limit at or under the cap is left untouched
  (PG/MySQL split: existing bounds are enforced by the runtime layer).
  Audited as `rewritten`.
- **Layer B (runtime)**: the cursor registry counts documents across
  `firstBatch` and every `nextBatch`. On overflow, the reply batch is
  truncated at the cap, the client-visible `cursor.id` is rewritten to 0,
  and a `killCursors` for the real cursor is issued upstream in the
  between-commands window on the session's own connection — the protocol is
  request-response, so no side connection is needed (unlike MySQL's
  `KILL QUERY`). Audit reason: `row cap exceeded; upstream canceled`, rows =
  cap. A failed upstream `killCursors` tears the session down (fail closed —
  same asymmetry rationale as MySQL M5); `maxTimeMS` bounds the orphaned
  cursor regardless, and server cursor timeouts are the backstop.
- **Client cancellation**: MongoDB drivers have no cancel packet; client
  `killCursors` on proxy-known cursors is the supported interruption, and
  injected `maxTimeMS` bounds runaway commands server-side.

### Audit

Same JSONL schema:

- `engine: "mongodb"`.
- The statement field carries `<command> <db>.<collection>` plus the command
  document rendered as canonical JSON, truncated — the SQL-text analog
  (filter values may embed data, exactly as SQL literals do on the other
  engines).
- Decisions `allowed`/`rewritten`/`rejected` (M6-unified vocabulary);
  `rewritten` covers `maxTimeMS` clamping and limit injection. `masked`,
  `masked_by_name`, `degraded_to_null`, `mask_summary`, and preflight events
  carry over with identical meanings.

### Preflight (mongo/proxy/preflight)

At startup (and standalone via `agent-shieldr check`): TCP/TLS connectivity;
upstream `hello` snapshot (wire versions, size limits,
`logicalSessionTimeoutMinutes`, `saslSupportedMechs`); SCRAM auth;
**privilege verification** (`connectionStatus {showPrivileges: true}` →
read-action allowlist, refuse on any write-capable or unknown action);
view-definition snapshot for masking. There is no
session-persistence probe — there is no session-level guard to lose; the
privilege check is connection-independent by construction.

## Dependencies (to be justified in DECISIONS.md)

- `bson` (official MongoDB BSON codec) — parse/serialize command and reply
  documents. The `postgres-protocol`/`mysql_common` analog: a codec, not a
  client; the data path still streams raw frames.
- SCRAM primitives: `hmac`, `pbkdf2`, `sha-1` (SCRAM-SHA-1 for DocumentDB
  compat; `sha2` and `base64` are already direct/in-tree, `stringprep` for
  SASLprep). Exact new-crate set confirmed against `cargo tree` at
  implementation; each addition recorded.
- `crc32c` (or equivalent) only if OP_MSG checksum validation can't be done
  with in-tree code — validate-then-strip needs it; confirm at
  implementation.
- Dev-only: `mongodb` (official Rust driver) as the integration-test client
  — the `tokio-postgres`/`mysql_async` analog, never on the data path;
  testcontainers images `mongo:7.0` and `mongo:8.0`, started with
  `--auth` and a root + a `read`-role user so SCRAM and privilege
  verification are exercised for real.

## Testing

- `tests/classifier_mongo.rs` — unit, no Docker: command allowlist/denylist
  matrix (every write/DDL/admin command rejected, unknown command rejected),
  stage allowlist (`$out`/`$merge`/`$changeStream`/unknown-stage rejected,
  nested `$facet`/`$lookup.pipeline` walked), `$where`/`$function`/
  `$accumulator` at depth, `txnNumber`/`startTransaction` rejection,
  tailable rejection, `maxTimeMS` injection + clamping, `limit`/`$limit`
  injection, deny-collection via target/`$lookup`/`$unionWith`/
  `$graphLookup`, OP_MSG framing policy (flags, checksum, legacy opcodes,
  size cap).
- `tests/integration_mongo.rs` — testcontainers against **both** `mongo:7.0`
  and `mongo:8.0` (auth enabled), `--test-threads=1`:
  - Writes rejected by layer 1; with layer 1 disabled (the `layer1_enforce`
    proof), the server refuses the write for the `read`-role user —
    layer 2 independently blocks.
  - Privilege preflight refuses a write-capable upstream user (root) with
    the actionable message; accepts the `read`-role user.
  - `mongosh` and driver end-to-end reads: `find`, `aggregate`, cursors
    over multiple `getMore` batches, `listCollections`/`listIndexes`.
  - Masking: top-level, nested subdocument, array-of-documents fields; via a
    view; via `$lookup` (document-wide tightening); non-string
    `degraded_to_null`; determinism across `getMore` batches.
  - Result caps: injected `limit`; runtime cap across `getMore` with
    truncation, client sees exhausted cursor, upstream cursor verified
    killed.
  - Unknown-cursor `getMore` refused without upstream traffic; `endSessions`
    relayed; `OP_COMPRESSED` and non-handshake `OP_QUERY` refused.
- README security-invariant list gains the MongoDB translations; every
  invariant listed has a corresponding test, as today.

## Milestones

- **M1 — wire core + read-only floor**: OP_MSG framing + flag policy, hello
  termination + OP_QUERY handshake carve-out, upstream SCRAM (both
  mechanisms) + TLS, **privilege-verification preflight**, minimal
  `find`/`getMore` allowlist, audit. Gate: reads work via `mongosh` against
  both images; a write is rejected by layer 1 and (layer 1 disabled)
  independently refused by the server for the read-role user; a
  write-capable upstream user refuses startup.
- **M2 — classifier parity**: full command allowlist, aggregate stage
  allowlist with nested-pipeline walking, expression deny-walk,
  transaction/tailable rejection, deny-collections (incl. `listCollections`
  filtering), `maxTimeMS` injection, `explain` inner classification. Gate:
  `classifier_mongo` suite green.
- **M3 — cursor & session surface**: cursor registry, `getMore`/
  `killCursors` known-id policy, lsid relay + `endSessions`,
  exhaust/`moreToCome`/`OP_COMPRESSED` refusal paths hardened. Gate: driver
  (implicit sessions, batched cursors) passes the read path; unknown-cursor
  probes refused.
- **M4 — masking**: recursive field rewrite (text + all BSON value types),
  view snapshot + transitive resolution + refresh-on-miss, `$lookup`
  document-wide tightening, degradation rules, audit parity. Gate: masking
  invariants green on both images.
- **M5 — result caps**: `limit`/`$limit` injection, cross-batch runtime
  accounting, truncate + upstream `killCursors`, fail-closed kill error
  path. Gate: cap invariants green.
- **M6 — polish**: README/ARCHITECTURE per-engine sections, DECISIONS.md
  entries consolidated, `check`/`init` engine-awareness + tests, demo script
  (`scripts/demo-mongo.sh`), four-database CI matrix, musl build (bson is
  pure Rust — no C-toolchain risk). Gate: full matrix green.

## Risks & mitigations

- **Allowlist gaps (unknown commands/stages/actions)** → reject by
  construction; false rejections are audited with the command name so gaps
  are diagnosable and cheap to allow deliberately.
- **A future server feature smuggles a write through an allowed command** →
  layer 2: the verified `read`-role user cannot write, server-enforced.
- **BSON re-encode correctness on masked/truncated replies** → only replies
  that need rewriting are re-encoded; round-tripped through the official
  driver in integration tests (the driver's own decoder is the oracle).
- **SCRAM subtleties (SASLprep, mechanism negotiation)** → auth-enabled
  containers in CI from M1; both mechanisms tested.
- **DocumentDB/FerretDB divergence** (partial command coverage, SHA-1-only
  auth) → documented as expected-compatible/unpromised; divergence surfaces
  as false-restrictive rejections, never bypasses.
- **Cursor state desync** (proxy registry vs server) → unknown ids answered
  `CursorNotFound` without upstream relay; registry entries only exist for
  server-confirmed cursor ids (the M3 stmt-id-table lesson).

## Out-of-scope follow-ups (future specs)

- `mongodb+srv://` resolution (DNS dependency).
- Change streams / tailable cursors (long-lived read surface with its own
  masking and cap semantics).
- Read-only multi-document transactions.
- Tested FerretDB / DocumentDB targets; Tier-0 wire-compat matrix for the
  SQL engines (Neon, PlanetScale, TiDB, …) from the survey.
- `OP_COMPRESSED` support (zstd/snappy) if agent traffic ever warrants it.
