# dbshield — Technical Architecture

How dbshield works internally: the wire-protocol proxy, the three read-only
layers, statement classification, the extended-protocol state machine, the
masking engine, row caps, and the audit pipeline.

> Diagrams are [Mermaid](https://mermaid.js.org/) and render on GitHub. Read
> alongside the code; module paths are given throughout.

---

## 1. System context

dbshield is a man-in-the-middle for the PostgreSQL v3 wire protocol. The agent
speaks plaintext to `127.0.0.1`; dbshield speaks TLS + SCRAM to the real
database using credentials the agent never sees. Every frame passes through a
policy/masking/cap pipeline before it is relayed.

```mermaid
flowchart LR
    agent["AI agent<br/>(psql / driver / MCP pg server)"]
    subgraph proxy["dbshield process"]
        pipe["frame pipeline<br/>policy · masking · row cap · audit"]
    end
    db[("real PostgreSQL")]
    audit[["dbshield-YYYY-MM-DD.jsonl"]]

    agent -->|"pg wire · plaintext · 127.0.0.1"| pipe
    pipe -->|"pg wire · TLS · SCRAM"| db
    pipe -.->|"append-only"| audit
```

Design invariants:

- **No credentials downstream.** The agent authenticates with trust auth on
  loopback; real credentials live only in dbshield's config/env.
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
        aview["viewer.rs<br/>dbshield log"]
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
    participant D as dbshield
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

- **Fake BackendKeyData.** The agent gets a random `(pid, key)`; dbshield stores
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

Every frontend message that dbshield forwards pushes an `Expect` describing the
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

When a `Parse` is rejected mid-pipeline, dbshield must mirror PostgreSQL exactly:
emit the error, then **discard** every following frontend message until `Sync`,
then a single `ReadyForQuery`. The neighbours in the batch still succeed.

```mermaid
sequenceDiagram
    participant A as Agent
    participant D as dbshield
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

- `skip_until_sync` — dbshield rejected a `Parse`; drop client frontend
  messages until its `Sync`.
- `upstream_errored` — upstream sent `ErrorResponse`; drop queued `Expect`s (and
  finish their audit) until the next `Sync`.

---

## 8. Masking engine

### 8.1 Catalog snapshot & OID resolution

On first connect (when masking is configured) dbshield snapshots
`pg_class`/`pg_attribute` into `SharedCatalog` (`masking/catalog.rs`): a map
`(table_oid, attnum) → schema.table.column`. `RowDescription` fields carry the
origin table OID + attnum for columns that come from a table, so an aliased
column still resolves to its true origin.

**Views need extra work.** PostgreSQL reports the *view's* own OID and column
number in `RowDescription`, not the base table's. So dbshield also runs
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

Instead, dbshield **replaces DataRow bytes in place with no format change**.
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
deparse edge cases. After the cap fires, dbshield cancels the upstream query,
drains to `ReadyForQuery`, and the session stays healthy.

---

## 10. Audit pipeline

Audit never blocks the data path. Events are sent over an unbounded channel to a
dedicated writer task that serializes JSONL and flushes (`audit/mod.rs`).

```mermaid
flowchart LR
    sess["session events<br/>connect · statement · rejected<br/>rewritten · mask_summary · disconnect"] -->|"AuditHandle::emit"| ch(["mpsc channel"])
    ch --> task["writer task<br/>serde_json + append + flush"]
    task --> file[["dbshield-YYYY-MM-DD.jsonl"]]
    file --> viewer["dbshield log [--tail]<br/>colored pretty-print"]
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
    participant D as dbshield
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

- PostgreSQL only; read-only only (no write-approval workflow).
- Deny-tables match *statement-visible* relations — a view over a deny-listed
  base table is not blocked unless the view itself is listed (masking, by
  contrast, does resolve through views).
- Masking targets text-typed columns; non-text binary columns degrade to NULL.
- `COPY` streams are not masked (COPY is blocked while masking is configured).
- Client→proxy is plaintext trust auth; safe only on loopback (non-loopback
  binds require `--allow-remote` and print a warning).
- One upstream connection per client; no pooling.
```
