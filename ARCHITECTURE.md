# agent-shieldr — Technical Architecture

How agent-shieldr works internally: the wire-protocol proxy, the three read-only
layers, statement classification, the extended-protocol state machine, the
masking engine, row caps, and the audit pipeline.

> Diagrams are [Mermaid](https://mermaid.js.org/) and render on GitHub. Read
> alongside the code; module paths are given throughout.

---

## 1. System context

agent-shieldr is a man-in-the-middle for the PostgreSQL v3 wire protocol (and, via
parallel per-engine stacks, the MySQL/MariaDB classic protocol — see §13 — and
the MongoDB `OP_MSG` protocol — see §14; the upstream URL scheme selects the
engine). The agent speaks plaintext to
`127.0.0.1`; agent-shieldr speaks TLS + SCRAM (PostgreSQL) or TLS + the native/
caching_sha2 handshake (MySQL) to the real database using credentials the agent
never sees. Every frame passes through a policy/masking/cap pipeline before it
is relayed. The diagram below shows the PostgreSQL path; the MySQL path is
structurally identical with MySQL framing and auth.

```mermaid
flowchart LR
    agent["AI agent<br/>(psql / driver / MCP pg server)"]
    subgraph proxy["agent-shieldr process"]
        pipe["frame pipeline<br/>policy · masking · row cap · audit"]
    end
    db[("real PostgreSQL")]
    audit[["agent-shieldr-YYYY-MM-DD.jsonl"]]

    agent -->|"pg wire · plaintext · 127.0.0.1"| pipe
    pipe -->|"pg wire · TLS · SCRAM"| db
    pipe -.->|"append-only"| audit
```

Design invariants:

- **No credentials downstream.** The agent authenticates with trust auth on
  loopback; real credentials live only in agent-shieldr's config/env.
- **Streaming, not buffering.** Frames are relayed as they arrive; result sets
  are never materialized. Only frames of statements with masked columns are
  rewritten.
- **Fail closed.** The classifier is an allowlist; unknown statement kinds and
  unresolvable masked columns are rejected/masked rather than passed through.

---

## 2. Module map

```mermaid
flowchart TD
    main["main.rs<br/>CLI dispatch"] --> config["config.rs<br/>flags · TOML · profiles"]
    main --> proxymod

    subgraph proxy["src/proxy"]
        proxymod["mod.rs<br/>Frame · FrameReader · Shared · listener"]
        client["client_side.rs<br/>startup · trust auth · guard SETs"]
        upstream["upstream.rs<br/>SCRAM · TLS · cancel · simple_query"]
        session["session.rs<br/>Expect-queue state machine"]
        proxymod --> client --> session
        client --> upstream
        session --> upstream
    end

    subgraph policy["src/policy"]
        pmod["mod.rs<br/>classify → Outcome"]
        prules["rules.rs<br/>AST walk · deny · blocklist"]
        prewrite["rewrite.rs<br/>BEGIN READ ONLY · LIMIT"]
        pmod --> prules
        pmod --> prewrite
    end

    subgraph masking["src/masking"]
        mmod["mod.rs<br/>rules · strategies · resolve_masks"]
        mcat["catalog.rs<br/>OID map · view expansion"]
        mrow["datarow.rs<br/>DataRow rewrite"]
        mmod --> mcat
        mmod --> mrow
    end

    subgraph audit["src/audit"]
        amod["mod.rs<br/>JSONL writer (async channel)"]
        aview["viewer.rs<br/>agent-shieldr log"]
    end

    session --> pmod
    session --> mmod
    session --> amod
    session --> mcat
```

The `Shared` struct (`proxy/mod.rs`) is the read-mostly state every connection
holds an `Arc` to: resolved `Settings`, the `PolicyEngine`, the `AuditHandle`,
the `SharedCatalog`, and the cancel-key `Mutex<HashMap<…>>`.

---

## 3. Wire framing

Every PostgreSQL v3 message after startup is `tag(1) · length(4) · payload`.
`FrameReader` (`proxy/mod.rs`) buffers bytes and yields one `Frame { tag,
payload }` at a time; writers re-encode with `Frame::to_bytes()`. Startup-phase
messages are untagged (`length · payload`) and read with `read_untagged`.

```mermaid
flowchart LR
    sock["socket bytes"] --> fr["FrameReader<br/>buffer + length-prefix split"]
    fr --> frame["Frame{ tag, payload }"]
    frame --> logic["session logic"]
    logic --> enc["Frame::to_bytes()"]
    enc --> out["socket bytes"]
```

Backpressure is implicit: writes are `await`ed and flushed, so a slow client
stalls the upstream read (and vice-versa) instead of buffering without bound.

---

## 4. Connection lifecycle

`serve_connection` (`client_side.rs`) negotiates startup, opens the upstream,
applies the guards, and hands off to `Session::run`.

```mermaid
sequenceDiagram
    participant A as Agent
    participant D as agent-shieldr
    participant P as PostgreSQL

    A->>D: TCP connect
    A->>D: SSLRequest / GSSENCRequest (optional)
    D-->>A: 'N' (no TLS on loopback)
    A->>D: StartupMessage(user, database, …)

    Note over D: accept any user/db<br/>only proxy the configured DB
    D->>P: TCP + SSLRequest → TLS handshake (rustls)
    D->>P: StartupMessage(real user/db)
    P-->>D: AuthenticationSASL (SCRAM-SHA-256)
    D->>P: SASLInitialResponse / SASLResponse
    P-->>D: AuthenticationOk + ParameterStatus* + BackendKeyData + ReadyForQuery

    Note over D,P: guard SETs (layer 2)
    D->>P: SET default_transaction_read_only=on<br/>SET statement_timeout=15s
    P-->>D: ReadyForQuery

    opt masking configured
        D->>P: catalog snapshot + pg_get_viewdef
        P-->>D: rows → SharedCatalog
    end

    D-->>A: AuthenticationOk
    D-->>A: replay upstream ParameterStatus*
    D-->>A: BackendKeyData(fake pid/key) + ReadyForQuery
    Note over D: map fake (pid,key) → real cancel key

    loop until disconnect
        A->>D: query / extended-protocol messages
        D->>P: (classified, rewritten, forwarded)
        P-->>D: results
        D-->>A: (masked, capped, relayed)
    end
```

Key points:

- **Fake BackendKeyData.** The agent gets a random `(pid, key)`; agent-shieldr stores
  the mapping to the upstream's real cancel key in `Shared.cancel_map`. A later
  `CancelRequest` connection is matched and forwarded with the real key
  (`upstream::send_cancel`).
- **One upstream connection per client connection** — no pooling in v1.
- **Guard SETs are layer 2** and are re-applied after `DISCARD ALL`.

---

## 5. Three-layer read-only enforcement

A write must pass **all three** independent gates to reach the database. Each is
sufficient on its own; together they cover each other's blind spots.

```mermaid
flowchart TD
    stmt["incoming SQL"] --> L1{"Layer 1<br/>classifier allowlist<br/>(pg_query AST)"}
    L1 -->|"not allowed"| rej["ErrorResponse 42501<br/>never forwarded"]
    L1 -->|"allowed / rewritten"| L2{"Layer 2<br/>default_transaction_read_only = on<br/>(session guard)"}
    L2 -->|"attempts a write"| pgerr["Postgres error 25006<br/>read_only_sql_transaction"]
    L2 -->|"read-only"| L3{"Layer 3 (optional)<br/>restricted upstream role<br/>SELECT-only grants"}
    L3 -->|"no privilege"| pgerr2["Postgres permission error"]
    L3 -->|"ok"| exec["executes read-only"]
```

The integration suite proves the layering by **disabling layer 1**
(`Settings.layer1_enforce = false`) and confirming an `INSERT` still fails with
Postgres's `25006` — i.e. layer 2 alone holds. A side-effectful user function
the blocklist doesn't know about (`SELECT delete_all()`) is the canonical case
layer 1 can't catch but layer 2 does.

---

## 6. Policy engine — classification

`PolicyEngine::evaluate` (`policy/mod.rs`) parses the SQL with `pg_query` (the
real PostgreSQL parser), classifies **each** statement against an allowlist, and
returns one of three outcomes. A multi-statement message is atomic: if any
statement is rejected, nothing is forwarded.

```mermaid
flowchart TD
    sql["SQL string"] --> parse{"pg_query::parse"}
    parse -->|"syntax error"| unp["Outcome::Unparseable<br/>forward as-is → Postgres errors<br/>(layer 2 still holds)"]
    parse -->|"ok"| loop["for each statement"]

    loop --> kind{"statement kind?"}
    kind -->|"SELECT / TABLE / VALUES"| chk["read-only checks"]
    kind -->|"SHOW / EXPLAIN / cursor / txn"| chk
    kind -->|"SET / RESET"| guc{"GUC in allowlist?"}
    kind -->|"INSERT/UPDATE/DELETE/MERGE<br/>DDL / COPY / DO / CALL / …"| reject

    guc -->|"no"| reject["Outcome::Reject{reason, detail}"]
    guc -->|"yes"| ok

    chk --> facts["walk AST (JSON) → AstFacts"]
    facts --> dml{"DML / locking<br/>in CTE or subquery?"}
    dml -->|"yes"| reject
    dml -->|"no"| deny{"references a<br/>deny-listed table?"}
    deny -->|"yes"| reject
    deny -->|"no"| fn{"calls a<br/>blocklisted function?"}
    fn -->|"yes"| reject
    fn -->|"no"| rw["apply rewrites<br/>(BEGIN READ ONLY, LIMIT)"]
    rw --> ok["Outcome::Allow{forward_sql, stmts}"]
```

### Why the AST is walked as JSON

`rules::collect_facts` recurses over the **serde-JSON form** of the parse tree,
not `pg_query`'s built-in `nodes()` iterator. That iterator intentionally skips
node types it doesn't care about (e.g. it doesn't descend into `values_lists` or
`limit_count`), which would be a blocklist bypass. The JSON walk visits every
node, so `VALUES (pg_read_file('…'))` and `LIMIT nextval('s')` are both caught.

### What gets rewritten

| Input | Rewrite (`policy/rewrite.rs`) |
|-------|-------------------------------|
| `BEGIN` / `START TRANSACTION [READ WRITE]` | strip read-write, append `READ ONLY` |
| top-level `SELECT` with no `LIMIT` or `LIMIT > max_rows` | inject/replace `LIMIT max_rows` |
| `DISCARD ALL` | forward, then re-apply guard SETs before `ReadyForQuery` |

Rewrites mutate the protobuf tree in place; the whole (possibly
multi-statement) tree is then `deparse`d back to SQL and forwarded.

---

## 7. Extended-protocol state machine

The hardest part. The simple protocol (`Query`) and extended protocol
(`Parse`/`Bind`/`Describe`/`Execute`/`Sync`) — including **pipelined** batches —
all share one mechanism: an in-order queue of expected upstream responses,
`VecDeque<Expect>` (`session.rs`).

Every frontend message that agent-shieldr forwards pushes an `Expect` describing the
backend reply it will produce. When a backend frame arrives, it is matched
against the front of the queue, which carries the context (statement info, mask
plan, row counters, audit timers) needed to mask, cap, and audit that specific
statement. Policy rejections are queued as `SyntheticError` / `SyntheticRfq` so
the client sees replies in exactly the order a real server would produce.

```mermaid
flowchart LR
    subgraph fe["frontend (client → upstream)"]
        Q["Query"] --> eSQ["push SimpleQuery"]
        Pm["Parse"] --> eP["classify → push ParseComplete<br/>(or SyntheticError, skip-until-Sync)"]
        Bm["Bind"] --> eB["push BindComplete<br/>(+inject Describe if masking probe)"]
        Em["Execute"] --> eE["push Execute(ctx)"]
        Sm["Sync"] --> eS["push Sync"]
    end
    subgraph be["backend (upstream → client)"]
        one["1 ParseComplete"] --> mone["pop ParseComplete → commit prepared"]
        two["2 BindComplete"] --> mtwo["pop BindComplete → commit portal"]
        T["T RowDescription"] --> mT["resolve mask plan"]
        Drow["D DataRow"] --> mD["count + mask"]
        C["C CommandComplete"] --> mC["finish → audit"]
        E["E ErrorResponse"] --> mE["discard queued until Sync"]
        Z["Z ReadyForQuery"] --> mZ["pop Sync / reapply guards"]
    end
    eE -. "queue" .-> mD
```

### Pipelined rejection semantics

When a `Parse` is rejected mid-pipeline, agent-shieldr must mirror PostgreSQL exactly:
emit the error, then **discard** every following frontend message until `Sync`,
then a single `ReadyForQuery`. The neighbours in the batch still succeed.

```mermaid
sequenceDiagram
    participant A as Agent
    participant D as agent-shieldr
    participant P as PostgreSQL

    Note over A,P: pipeline of 3 statements, middle one is a write
    A->>D: Parse "SELECT 10"
    A->>D: Parse "DELETE FROM t"
    A->>D: Parse "SELECT 30"
    A->>D: Bind/Execute ×3, Sync

    D->>P: Parse/Bind/Execute "SELECT 10"
    Note over D: classify "DELETE" → REJECT
    D-->>A: ErrorResponse 42501 (queued at its slot)
    Note over D: skip_until_sync = true<br/>drop the DELETE pipeline + everything until Sync
    D->>P: Parse/Bind/Execute "SELECT 30"
    D->>P: Sync

    P-->>D: results for SELECT 10
    D-->>A: rows for SELECT 10
    P-->>D: results for SELECT 30
    D-->>A: rows for SELECT 30
    P-->>D: ReadyForQuery
    D-->>A: ReadyForQuery
    Note over A: connection healthy, write never reached P
```

Two symmetric "discard-until" flags keep client and upstream aligned:

- `skip_until_sync` — agent-shieldr rejected a `Parse`; drop client frontend
  messages until its `Sync`.
- `upstream_errored` — upstream sent `ErrorResponse`; drop queued `Expect`s (and
  finish their audit) until the next `Sync`.

---

## 8. Masking engine

### 8.1 Catalog snapshot & OID resolution

On first connect (when masking is configured) agent-shieldr snapshots
`pg_class`/`pg_attribute` into `SharedCatalog` (`masking/catalog.rs`): a map
`(table_oid, attnum) → schema.table.column`. `RowDescription` fields carry the
origin table OID + attnum for columns that come from a table, so an aliased
column still resolves to its true origin.

**Views need extra work.** PostgreSQL reports the *view's* own OID and column
number in `RowDescription`, not the base table's. So agent-shieldr also runs
`pg_get_viewdef` for every view/matview, parses each definition, and — for
output columns that are plain base-column references — overrides the
`(view_oid, attnum)` entry with the resolved base column. A rule on
`users.email` then matches through `v_users.veml`.

```mermaid
flowchart TD
    conn["first client connect<br/>(masking on)"] --> snap["SNAPSHOT_SQL<br/>pg_class ⋈ pg_attribute"]
    snap --> byoid["by_oid: (oid,attnum) → column<br/>by_name / by_table_col indexes"]
    snap --> vdef["VIEWDEF_SQL<br/>pg_get_viewdef per view"]
    vdef --> parse["parse view SQL (pg_query)"]
    parse --> map["map view output col → base col<br/>via FROM aliases"]
    map --> override["override by_oid[(view_oid, attnum)]<br/>= base column"]
    byoid --> ready["catalog ready"]
    override --> ready
```

For each `RowDescription` field, `resolve_masks` (`masking/mod.rs`) produces a
per-field plan:

```mermaid
flowchart TD
    field["RowDescription field"] --> hasoid{"table_oid ≠ 0?"}
    hasoid -->|"yes"| lookup{"catalog lookup<br/>(oid, attnum)"}
    lookup -->|"hit"| rulem{"matches a<br/>mask rule?"}
    lookup -->|"miss"| unknown["mark unknown_oids<br/>(refresh once, then fall through)"]
    hasoid -->|"no (expression)"| byname{"field NAME matches<br/>a rule's column?"}
    unknown --> byname
    rulem -->|"yes"| eff["effective_strategy()"]
    rulem -->|"no"| none["no mask"]
    byname -->|"yes (masked_by_name)"| eff
    byname -->|"no"| none
    eff --> plan["MaskSet slot:<br/>strategy + metadata"]
```

### 8.2 Why masking never rewrites the wire format

This is a deliberate, important deviation from the original PRD (see
`DECISIONS.md`). The PRD said "force the `Bind` result formats to text". That is
**unsafe**: in the extended protocol a client decodes each column by the format
*it* requested in `Bind`, not by what `RowDescription` reports. Drivers like
`tokio-postgres` request binary and would decode a force-rewritten column as
garbage — corrupting every non-masked binary column in the row.

Instead, agent-shieldr **replaces DataRow bytes in place with no format change**.
`text`/`varchar`/`bpchar`/`name`/`json`/`xml`/`unknown`/`cstring` have identical
binary and text wire encodings, so a text mask is valid under either format for
every client. A masked **non-text** column requested in binary can't carry a
text placeholder, so its strategy degrades to `NULL` (value still hidden;
audited).

```mermaid
flowchart TD
    d["DataRow field"] --> masked{"masked?"}
    masked -->|"no"| pass["copy bytes unchanged"]
    masked -->|"yes"| null{"input NULL?"}
    null -->|"yes"| keepnull["stays NULL (len -1)"]
    null -->|"no"| safe{"text format<br/>OR text-safe type?"}
    safe -->|"yes"| apply["apply strategy → replace bytes<br/>recompute field + message length"]
    safe -->|"no (non-text binary)"| deg["degrade to NULL<br/>(len -1) + audit note"]
```

Strategies (`masking/mod.rs`), all deterministic per value within a session:

| Strategy | Output |
|----------|--------|
| `null` | SQL `NULL` |
| `redact` | `[MASKED]` |
| `partial` | last 4 chars, rest `*` (≥4 stars) |
| `email` | `sha256(v)[..8] + "@masked.local"` |
| `hash` | full `sha256(v)` hex |

Determinism means `GROUP BY` / joins on a masked column stay consistent.

---

## 9. Row cap

Two layers guarantee at most `max_rows` rows reach the agent.

```mermaid
flowchart TD
    subgraph L1["Layer 1 — AST rewrite (policy/rewrite.rs)"]
        s["top-level SELECT"] --> lim{"LIMIT?"}
        lim -->|"none / > max_rows"| inj["inject/replace LIMIT max_rows<br/>audit as rewritten"]
        lim -->|"≤ max_rows / parameter / expr"| keep["leave to runtime"]
    end

    subgraph L2["Layer 2 — runtime counter (session.rs)"]
        dr["each DataRow / CopyData"] --> cnt["increment per-statement<br/>(+ cursor cumulative)"]
        cnt --> over{"count > max_rows?"}
        over -->|"no"| relay["mask + relay"]
        over -->|"yes"| cap["trigger_cap"]
    end

    inj --> dr
    keep --> dr
    cap --> cancel["spawn CancelRequest upstream"]
    cap --> err["ErrorResponse 42501 'row cap'"]
    cap --> supp["suppress_until_rfq = true<br/>drop rest until ReadyForQuery"]
```

Layer 2 catches everything the AST rewrite can't: cursor `FETCH` loops (counted
cumulatively per cursor), parameterized `LIMIT $1`, `generate_series`, and
deparse edge cases. After the cap fires, agent-shieldr cancels the upstream query,
drains to `ReadyForQuery`, and the session stays healthy.

---

## 10. Audit pipeline

Audit never blocks the data path. Events are sent over an unbounded channel to a
dedicated writer task that serializes JSONL and flushes (`audit/mod.rs`).

```mermaid
flowchart LR
    sess["session events<br/>connect · statement · rejected<br/>rewritten · mask_summary · disconnect"] -->|"AuditHandle::emit"| ch(["mpsc channel"])
    ch --> task["writer task<br/>serde_json + append + flush"]
    task --> file[["agent-shieldr-YYYY-MM-DD.jsonl"]]
    file --> viewer["agent-shieldr log [--tail]<br/>colored pretty-print"]
```

One JSON object per event; a `statement`/`rejected`/`rewritten` row records the
SQL as received, the forwarded SQL when rewritten, decision, reason, kind,
duration, row count, masked-column summary, and client address.

```mermaid
sequenceDiagram
    participant S as Session
    participant C as channel
    participant W as writer task
    participant F as JSONL file

    S->>C: emit(connect)
    S->>C: emit(statement / rewritten / rejected)
    Note over S,C: data path continues without awaiting disk
    C->>W: recv()
    W->>F: append line + flush
    S->>C: emit(mask_summary) on close
    S->>C: emit(disconnect)
```

---

## 11. End-to-end request walkthrough

A masked, capped `SELECT` over the extended protocol, start to finish:

```mermaid
sequenceDiagram
    participant A as Agent (binary driver)
    participant D as agent-shieldr
    participant P as PostgreSQL

    A->>D: Parse "SELECT id, email FROM users"
    Note over D: classify allow, inject LIMIT max_rows<br/>possibly_masked = true
    D->>P: Parse "SELECT id, email FROM users LIMIT 1000"
    A->>D: Describe(statement) + Sync
    D->>P: Describe(statement) + Sync
    P-->>D: ParameterDescription + RowDescription
    Note over D: resolve OIDs → mask plan<br/>email = strategy email
    D-->>A: ParameterDescription + RowDescription + ReadyForQuery

    A->>D: Bind (binary result formats) + Execute + Sync
    D->>P: Bind + Execute + Sync (formats untouched)
    P-->>D: DataRow, DataRow, …
    loop each DataRow (≤ max_rows)
        Note over D: id copied unchanged (binary int)<br/>email bytes replaced with sha8@masked.local
        D-->>A: rewritten DataRow
    end
    P-->>D: CommandComplete + ReadyForQuery
    Note over D: audit allowed/rewritten, rows, masked[email]
    D-->>A: CommandComplete + ReadyForQuery
```

Note that `id` (an `int4` the driver requested in binary) is relayed untouched,
while `email` (text) has its bytes replaced — no format rewrite, correct for the
binary-decoding driver.

---

## 12. Threat model & boundaries

**Enforced**

- Read-only via three independent layers (§5).
- Deny-listed tables via any reference shape (alias, join, subquery, CTE, view
  base-table OID).
- Function blocklist (filesystem reads, backend kill, advisory locks, dblink,
  sequence writes, `set_config`, …) anywhere in the AST.
- No prepared-statement / multi-statement / fastpath bypass.
- Column masking resolved through aliases and views.
- Row caps (AST + runtime).
- Full audit of every attempt.

**Boundaries (v1, see README + DECISIONS)**

- Read-only only (no write-approval workflow); PostgreSQL, MySQL/MariaDB
  (see §13), and MongoDB (see §14) engines, one upstream per proxy instance.
- Deny-tables match *statement-visible* relations — a view over a deny-listed
  base table is not blocked unless the view itself is listed (masking, by
  contrast, does resolve through views).
- Masking targets text-typed columns; non-text binary columns degrade to NULL.
- `COPY` streams are not masked (COPY is blocked while masking is configured).
- Client→proxy is plaintext trust auth; safe only on loopback (non-loopback
  binds require `--allow-remote` and print a warning).
- One upstream connection per client; no pooling.

---

## 13. MySQL / MariaDB engine

Selected by the `mysql://` / `mariadb://` upstream scheme (`main.rs` dispatch,
`config::parse_upstream_url`). The classic protocol shares nothing with
Postgres framing, auth, or result encoding, so `src/mysql/` is a parallel
stack beside `src/pg/`; the engine-agnostic layers (`src/config.rs`,
`src/audit/`, `src/masking.rs`, `src/rules.rs`, `src/net.rs`) are shared —
audit events, the mask-rule grammar/strategies, and the TLS connector are
implemented once and driven by both engines.

```mermaid
flowchart TD
    main["main.rs<br/>scheme dispatch"] --> config["config.rs<br/>flags · TOML · profiles"]
    main --> proxymod

    subgraph proxy["src/mysql/proxy"]
        proxymod["mod.rs<br/>Shared · capability policy · listener"]
        client["client_side.rs<br/>synth handshake · trust auth · caps"]
        upstream["upstream.rs<br/>HandshakeV10 · auth plugins · guards"]
        preflight["preflight.rs<br/>connect · guards · persistence probe"]
        session["session.rs<br/>COM_* dispatch · row cap · cancel"]
        proxymod --> client --> session
        client --> upstream
        session --> upstream
        proxymod --> preflight --> upstream
    end

    packets["packets.rs<br/>u24-LE framing"] --> proxy
    classify["classify.rs<br/>sqlparser allowlist"] --> session
    columns["columns.rs<br/>ColumnDefinition41 → mask plan"] --> session
    resultset["resultset.rs<br/>text/binary row rewrite"] --> session

    subgraph shared["engine-agnostic (crate root)"]
        masking["masking.rs<br/>strategies"]
        rules["rules.rs<br/>DenyTable"]
        audit["audit/<br/>JSONL writer + viewer"]
        net["net.rs<br/>TLS connector"]
    end

    classify --> rules
    columns --> masking
    resultset --> masking
    client --> audit
    upstream --> net
```

### 13.1 Wire framing & capability pinning

Every MySQL/MariaDB packet is `len(3, LE) · seq(1) · payload`
(`mysql/packets.rs`). A payload of exactly `0xFFFFFF` bytes continues in the
next packet (same seq+1 rule as the spec); `PacketReader::next_payload`
reassembles continuations into one logical payload, capped at
`MAX_COMMAND_LEN` (16 MiB) — anything larger is a protocol violation, not a
silent truncation (fail closed). The relay path forwards packets verbatim
(`PacketWriter::forward`); reassembly is reserved for payloads agent-shieldr must
itself parse (client commands, handshakes).

Both connections are pinned to one *effective* capability set
(`mysql/proxy/mod.rs::proxy_caps() & client_caps & upstream_caps`), computed
once at connection setup, so resultset frames stream through without
re-framing. `proxy_caps()` deliberately never advertises
`CLIENT_MULTI_STATEMENTS` (a protocol-level `SELECT 1; DROP …` classifier
bypass), `CLIENT_LOCAL_FILES` (client-file exfiltration via `LOAD DATA
LOCAL`), `CLIENT_COMPRESS`, `CLIENT_SSL` on the client-facing side (loopback
plaintext trust, mirroring the PG engine), `CLIENT_DEPRECATE_EOF` (classic EOF
framing is pinned so the relay state machine has exactly one packet shape),
`CLIENT_QUERY_ATTRIBUTES`, `CLIENT_SESSION_TRACK`, or `CLIENT_CONNECT_ATTRS`.
`required_caps()` gates preflight: an upstream missing `PROTOCOL_41`,
`SECURE_CONNECTION`, `PLUGIN_AUTH`, or `CONNECT_WITH_DB` is refused before
agent-shieldr serves a single connection.

### 13.2 Auth

`mysql/proxy/upstream.rs` speaks both of MySQL/MariaDB's non-deprecated auth
plugins: `mysql_native_password` (`scramble_native`, always usable) and
`caching_sha2_password` (fast-auth over a cached hash, or full auth — a
cleartext password send — which agent-shieldr refuses unless the upstream
connection is already TLS-wrapped). An `AuthSwitchRequest` mid-handshake is
honored by re-scrambling with the plugin the server names. The client-facing
side never negotiates a plugin at all: `client_side.rs` runs loopback trust
auth (no password check; PRD §7.1 semantics carried over from the PG engine)
and rejects a client that demands `CLIENT_SSL` toward the proxy.

### 13.3 Classification (`mysql/classify.rs`)

`sqlparser-rs` with `MySqlDialect` under the scoped PRD exception recorded in
`DECISIONS.md` ("MySQL engine (M1)") — the PostgreSQL path's `pg_query`
requirement does not apply here. `classify()` parses the statement and, on
success, runs one exhaustive `Visitor` (`StatementGuard`) over the **whole**
tree in a single pass, enforcing in one walk: the read-only shape of every
nested `Query` (no locking clauses, no `SELECT ... INTO`, no DML/DDL body),
the function blocklist (`FUNCTION_BLOCKLIST`: `load_file`, the advisory-lock
family, `sleep`/`benchmark`, replication waits, MariaDB sequence functions,
plus a targeted `LAST_INSERT_ID(expr)` check) in every expression and
table-valued-function position, `@var := …` session-state assignment
anywhere, and deny-table matches on every visited relation (qualifying
unqualified names with the session's tracked current database). A statement
that fails to parse, is empty, or is a multi-statement batch is rejected —
**unparseable fails closed**, exactly like an unrecognized statement kind.
Recognized top-level kinds (`SELECT`, `SHOW *`, `EXPLAIN`, `USE`, transaction
control, the SET allowlist, `KILL QUERY`) are matched explicitly; everything
else is `not_allowed`.

### 13.4 Session state machine (`mysql/proxy/session.rs`)

The classic protocol is strictly request-response — no pipelining, no
extended-protocol Parse/Bind/Sync queue like the PG engine. `Session::run`
reads one command packet, dispatches on its first byte, and fully answers it
before reading the next:

| Command | Handling |
|---|---|
| `COM_QUERY` (0x03) | classify → forward/rewrite/reject → relay resultset |
| `COM_STMT_PREPARE` (0x16) | classified exactly like `COM_QUERY`; only a verbatim-forward or LIMIT-injected-SELECT verdict is preparable — a `BEGIN` rewrite or `USE` state-tracking verdict fails closed |
| `COM_STMT_EXECUTE` (0x17) | stmt-id table lookup (classified once, at PREPARE); cursor flags refused; relays through the same row-relay/masking machinery as `COM_QUERY`, binary-encoded |
| `COM_STMT_CLOSE` / `COM_STMT_SEND_LONG_DATA` (0x19/0x18) | stmt-id table lookup; these owe no response, so an unknown id tears the session down (a synthetic ERR would desync the client) |
| `COM_STMT_RESET` (0x1A) | stmt-id table lookup; a responding command, so an unknown id gets a synthetic ERR 1243 and the session continues |
| `COM_INIT_DB` (0x02) | relayed; on success updates the session's tracked current database (deny-table qualification) |
| `COM_RESET_CONNECTION` (0x1F) | relayed; re-applies and re-verifies the layer-2 guards (the command wipes upstream session variables) |
| `COM_PING` (0x0E) | relayed |
| `COM_QUIT` (0x01) | closes the session |
| `KILL QUERY <id>` (parsed as SQL via `COM_QUERY`) | never forwarded as text — translated through the cancel map (§13.6) |
| anything else (`COM_CHANGE_USER`, `COM_FIELD_LIST`, `COM_SHUTDOWN`, …) | rejected with a synthetic ERR |

A prepared statement is keyed by the server-assigned id from the
`COM_STMT_PREPARE` OK head (`parse_stmt_prepare_ok`); the table maps
`stmt_id → (sql, kind)` so `EXECUTE`/`CLOSE`/`RESET`/`SEND_LONG_DATA` can be
validated and audited without re-classifying.

### 13.5 Masking (`mysql/columns.rs`, `mysql/resultset.rs`)

The classic protocol's `ColumnDefinition41` reports `schema` /
`table`(alias) / `org_table`(real) / `name`(alias) / `org_name`(real column)
on every resultset field — base-table mask rules match directly off this wire
metadata, with no OID catalog to snapshot (unlike the PG engine). Views break
that: MySQL reports the *view's* own name in `org_table`, so a process-wide
`MySqlCatalog` snapshots `information_schema.TABLES` (full relation universe)
and `information_schema.VIEWS` (definitions, parsed with `sqlparser`) and maps
each plain-column view output to its base `(schema, table, column)`. A column
whose `org_table` isn't in the snapshot (a relation created after the
snapshot) falls back to matching the alias **name** against the rules
(`masked_by_name`, audited) rather than going unexamined — fail closed; the
session also flags itself for a one-time catalog refresh on the next idle
window.

A column can carry a text mask only if it is string-typed **and** its
collation isn't 63 (`binary`) — MySQL's type byte alone can't distinguish
`BLOB` from `TEXT` or `BINARY` from `CHAR`; collation is the only wire signal.
Text rows and binary rows are rewritten by separate pure functions
(`rewrite_text_row`, `rewrite_binary_row`) working off the reassembled
logical row payload; masked binary rows re-encode per MySQL's
type-dependent fixed/length-prefixed value widths, dropping value bytes and
flipping the null-bitmap bit for a `Null`-strategy slot. A masked non-string
column degrades to `NULL` (value hidden either way; audited), matching the
PG engine's binary-format-can't-carry-a-text-placeholder rule. NULL inputs
always stay NULL regardless of strategy.

### 13.6 Row caps & cancellation

Two layers, matching the PG engine's split:

- **Layer A — AST rewrite** (`classify.rs`): a top-level `SELECT` with no
  `LIMIT` and no `FETCH FIRST … ROWS ONLY` gets `LIMIT max_rows` injected
  before it is forwarded. A `SELECT` with any existing `LIMIT` — however
  large, or parameterized — is left to layer B.
- **Layer B — runtime counter** (`session.rs`): every relayed row (text or
  binary, masked or not) increments a per-statement counter. When it would
  exceed `max_rows`, agent-shieldr opens a fresh side connection, sends `KILL
  QUERY <upstream-thread-id>`, drains the original connection's in-flight
  response to its EOF/ERR boundary without forwarding the drained bytes, and
  answers the client with one synthetic ERR (1317, row cap exceeded). The
  session survives and continues serving.

`KILL QUERY <id>` from the client is never forwarded as literal SQL — a
proxy-issued synthetic connection id (random, nonzero; `HandshakeV10`'s
`thread_id`) is registered in a process-wide `cancel_map: id → real upstream
thread id` on connect and removed on disconnect. `handle_kill_query` looks the
id up and executes the kill on its own side connection; an unmapped id
answers the authentic `ER_NO_SUCH_THREAD`. Ids are randomized (not the
sequential counter M1 shipped with) so one session cannot guess another's id
and cancel its query.

### 13.7 Preflight (`mysql/proxy/preflight.rs`)

`preflight::snapshot()` runs once, before the listener binds: connect,
detect flavor/version (MariaDB's `5.5.5-`-prefixed replication-compat version
string is stripped and recognized), snapshot the upstream's capability
flags, apply the layer-2 guards, read them back, then run a
session-persistence probe — `probe_iterations` read-backs of the guard state
plus `CONNECTION_ID()`, with a competing churn connection running `SELECT 1`
in a loop, to catch a connection-multiplexing pooler (e.g. PgBouncer-style
poolers for MySQL, ProxySQL in multiplexing mode) that silently un-persists
session `SET`s between statements — fatal for layer 2, since a later
statement could then run without the read-only guard. Detection refuses to
start. `agent-shieldr check` runs this same `snapshot()` standalone. The
relation/view snapshot used for masking is a separate step
(`mysql/proxy/mod.rs::populate_catalog`), taken on the **first client
connection** once masks are configured — not part of preflight or `agent-shieldr
check` — with per-connection `setup_guards` (`mod.rs`, applying and reading
back the guards again on every new session) remaining the last line of
defense against pooling that preflight's one-time probe misses.

### 13.8 Audit parity

Audit events use the same JSONL schema and writer as the PG engine
(`src/audit/`), with an `engine` field (`"mysql"` / `"mariadb"`, set from the
detected `Flavor`) and the same `decision` vocabulary (`allowed` /
`rewritten` / `rejected`) the viewer colors — `agent-shieldr log` renders both
engines identically, including the row-count, masked-column, and duration
fields.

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
reply-side caps. The `masked`/`degraded_to_null`/`mask_summary` fields and
preflight events carry the same meanings as on the SQL engines — with one
difference: PG/MySQL tag a masked value `(masked_by_name)` when it falls back
from OID/catalog-resolved masking to name matching; MongoDB has no catalog-OID
layer to fall back *from*, so every match is by field name and no such tag
appears in its audit strategy strings.
