# MongoDB M2 (Classifier Parity) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Widen the M1 MongoDB engine from a `find`/`getMore`-only allowlist to the full read/metadata command surface — `aggregate` (with a stage allowlist and nested-pipeline walking), `count`, `distinct`, `killCursors`, `explain` (inner-command classified), `listCollections`/`listIndexes`/`listDatabases`, `dbStats`, `collStats` — plus deny-collections, and `maxTimeMS` injection on every time-bounded read.

**Architecture:** All new policy lives in `src/mongo/classify.rs`, which grows from a flat relay list into structured per-command handling: an allowlist table, an aggregate stage allowlist walked through `$facet`/`$lookup.pipeline`/`$unionWith.pipeline`, deny-collection matching over command targets and pipeline join references, and `explain` inner-command recursion. `classify` gains a `rewrite: Option<Document>` on its allow verdict (the MySQL engine's `forward_sql` pattern) that carries the `maxTimeMS`-injected command; the session re-encodes that command into a fresh request frame. Deny-collections also filters `listCollections` cursor replies. The M1 JS/transaction/tailable deny-walks are unchanged.

**Tech Stack:** Rust, tokio, `bson` (codec). No new dependencies — deny-collections reuses the shared `rules::DenyTable`.

**Spec:** `docs/superpowers/specs/2026-07-15-mongodb-support-design.md` (the M2 milestone, plus the "Read-only: three independent layers" command allowlist, the aggregate stage allowlist, deny-collections, and `maxTimeMS` sections). M1 is complete and merged (`src/mongo/`).

## Global Constraints

- No SQL parser on this path — classification is a command-name allowlist over BSON. `bson` is a codec, not a client; the official `mongodb` driver + `futures-util` stay dev-deps only, never on the data path.
- **The allowlist is deny-by-default.** Any command name, aggregate stage, or privilege action not explicitly allowed is rejected. Unknown/future names fail closed.
- The M1 fail-closed walks stay and apply to every command at any depth: `$where`/`$function`/`$accumulator` (including inside `Bson::JavaScriptCodeWithScope.scope`), `txnNumber`/`startTransaction`, and `tailable`/`awaitData` (rejected on any present non-`false` value, never `get_bool(...).unwrap_or(false)`).
- **Deny-collections match `(db, collection)` where `db` is the command's own `$db`** — MongoDB drivers attach `$db` to every command, so there is no `USE`/session-tracked current-database (unlike the MySQL engine). Reuse `rules::DenyTable` (`schema` = database, `name` = collection). Its matcher is case-insensitive; MongoDB names are case-sensitive, so this is strictly *more* denials — deny-by-default, acceptable.
- Data-path rule unchanged: result-set frames stream verbatim; only the request-command frame is re-encoded (a tiny control document) when `maxTimeMS` is injected, and `listCollections` replies are re-encoded to drop denied collections. No result-set buffering.
- `maxTimeMS` is injected only on commands that accept it; injecting it into a command that does not (`ping`, `buildInfo`, `endSessions`) would make the server error.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.
- Keep the full suite green at every commit: `cargo test --lib mongo:: && cargo test --test classifier_mongo` (no Docker) for Tasks 1-6; Task 7 adds `cargo test --test integration_mongo -- --test-threads=1` (needs Docker, `mongo:7.0` + `mongo:8.0` pre-pulled).
- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- Deny-by-default: ambiguous choices resolve to the more restrictive option and are recorded in DECISIONS.md.
- M2 scope fence: masking stays refused for MongoDB (the config `--mask` fence remains, milestone M4); result caps stay warn-only (M5). `maxTimeMS` bounds per-command server time but does not cap row volume.

---

### Task 1: Lift the deny-collections config fence; parse deny rules into `Shared`

**Files:**
- Modify: `src/config.rs` (remove the MongoDB `--deny-table` bail; keep the `--mask` bail)
- Modify: `src/mongo/proxy/mod.rs` (`Shared` gains `deny: Vec<rules::DenyTable>`, built in `Proxy::bind`)
- Modify: `src/mongo/proxy/session.rs` tests, `tests/integration_mongo.rs` — only if a `Shared` literal needs the new field (the session test builds `Shared` directly)

**Interfaces:**
- Consumes: `crate::rules::DenyTable`, `crate::config::{Engine, Settings}`.
- Produces:
  - `Shared.deny: Vec<crate::rules::DenyTable>` — parsed once at bind from `settings.deny_tables` (each via `DenyTable::parse`). Empty when no `--deny-table` is configured.

- [ ] **Step 1: Write the failing test**

Append to the `#[cfg(test)] mod tests` in `src/config.rs` (it already imports `RunArgs`, `resolve`, `Engine`):

```rust
#[test]
fn mongo_deny_table_is_now_accepted() {
    // M1 fenced --deny-table off for MongoDB; M2 accepts it.
    let mut args = RunArgs {
        upstream: Some("mongodb://u:p@h/app".into()),
        ..RunArgs::default()
    };
    args.deny_table = vec!["payments".into()];
    let settings = resolve(&args).expect("deny-table must be accepted for mongodb in M2");
    assert_eq!(settings.engine, Engine::MongoDb);
    assert_eq!(settings.deny_tables, vec!["payments".to_string()]);

    // masking is still fenced (M4).
    let mut masked = RunArgs {
        upstream: Some("mongodb://u:p@h/app".into()),
        ..RunArgs::default()
    };
    masked.mask = vec!["users.email".into()];
    assert!(resolve(&masked).unwrap_err().to_string().contains("M4"));
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib config::tests::mongo_deny_table_is_now_accepted`
Expected: FAIL — `resolve` bails with the "M2" deny-table message.

- [ ] **Step 3: Implement**

In `src/config.rs` `resolve()`, delete the MongoDB deny-table bail (the `if !deny_tables.is_empty()` block inside `if engine == Engine::MongoDb`). Keep the `--mask` bail and the result-caps `tracing::warn!`. The block becomes:

```rust
if engine == Engine::MongoDb {
    if !masks.is_empty() {
        bail!("field masking for MongoDB is not implemented yet (spec milestone M4); refusing to start rather than serve unmasked");
    }
    tracing::warn!("MongoDB engine: result caps are not enforced yet (spec milestone M5)");
}
```

In `src/mongo/proxy/mod.rs`: add the field to `Shared` and build it in `bind`:

```rust
pub struct Shared {
    pub settings: Settings,
    pub audit: AuditHandle,
    pub snapshot: upstream::ServerSnapshot,
    /// Deny-collection rules parsed once from settings.deny_tables. Matched
    /// against each command's (db, collection); reused from the shared
    /// rules::DenyTable (schema = database, name = collection).
    pub deny: Vec<crate::rules::DenyTable>,
}
```

In `Proxy::bind`, build it before constructing `Shared`:

```rust
let deny = settings
    .deny_tables
    .iter()
    .map(|e| crate::rules::DenyTable::parse(e))
    .collect();
let shared = Arc::new(Shared { settings, audit, snapshot, deny });
```

Add `deny: vec![]` to the `Shared` literal in `src/mongo/proxy/session.rs`'s `test_shared`.

- [ ] **Step 4: Verify**

Run: `cargo test --lib config::tests::mongo_deny_table_is_now_accepted && cargo test --lib mongo:: && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: accept --deny-table for MongoDB; parse deny-collection rules into Shared"
```

---

### Task 2: Full command allowlist + `explain` inner classification + rewrite plumbing

Grow the classifier from the flat M1 relay list to structured per-command handling. Add the read/metadata/protocol allowlist, `explain` inner-command recursion, and the `rewrite: Option<Document>` verdict field (always `None` here — populated with the `maxTimeMS` injection in Task 5). Deny-collections and the aggregate stage allowlist arrive in Tasks 3-4; here, `aggregate` is allowed structurally but its pipeline is not yet stage-checked, so this task keeps `aggregate` **rejected** until Task 3 to stay fail-closed. `classify`'s signature grows to `(doc, deny, timeout)` now so later tasks don't churn call sites.

**Files:**
- Modify: `src/mongo/classify.rs`, `tests/classifier_mongo.rs`
- Modify: `src/mongo/proxy/session.rs` (update the `classify(...)` call + handle `rewrite`)

**Interfaces:**
- Consumes: `bson::Document`, `crate::rules::DenyTable`, `std::time::Duration`, `crate::mongo::wire::command_name`.
- Produces:
  - `Verdict::AllowRelay { command: &'static str, rewrite: Option<bson::Document> }` (the `rewrite` field is new; `Some(d)` means "forward `d` re-encoded instead of the original frame").
  - `pub fn classify(doc: &Document, deny: &[DenyTable], timeout: Duration) -> Verdict`
  - `pub const MAX_TIME_MS_COMMANDS: &[&str]` — canonical names of commands that accept `maxTimeMS` (Task 5 reads this).
  - Session calls `classify(&parsed.doc, &self.shared.deny, self.shared.settings.timeout)` and, on `AllowRelay { rewrite: Some(d), .. }`, forwards a re-encoded frame (Task 2 wires the branch; it stays dormant until Task 5 sets `rewrite`).

- [ ] **Step 1: Write the failing tests**

Replace the M1 `m2_scope_commands_rejected_for_now` test in `tests/classifier_mongo.rs` and add coverage. First, the test helpers change signature — update the existing `relayed`/`rejected`/`proxy_handled` helpers to pass empty deny + a fixed timeout:

```rust
use std::time::Duration;

fn classify_t(d: &bson::Document) -> Verdict {
    classify(d, &[], Duration::from_secs(15))
}

fn relayed(d: bson::Document) {
    match classify_t(&d) {
        Verdict::AllowRelay { .. } => {}
        other => panic!("expected relay for {d:?}, got {other:?}"),
    }
}
fn proxy_handled(d: bson::Document) {
    match classify_t(&d) {
        Verdict::HandledByProxy { .. } => {}
        other => panic!("expected proxy-handled for {d:?}, got {other:?}"),
    }
}
fn rejected(d: bson::Document) -> String {
    match classify_t(&d) {
        Verdict::Reject { reason, .. } => reason,
        other => panic!("expected reject for {d:?}, got {other:?}"),
    }
}
```

Ensure the `use` line is `use agent_shieldr::mongo::classify::{classify, Verdict};` (the `DenyTable` import is added in Task 4, where it is first used — importing it earlier would fail `clippy --all-targets -D warnings` as unused). Then add:

```rust
#[test]
fn m2_read_and_metadata_commands_allowed() {
    relayed(doc! {"count": "users", "$db": "app"});
    relayed(doc! {"distinct": "users", "key": "country", "$db": "app"});
    relayed(doc! {"killCursors": "users", "cursors": [42i64], "$db": "app"});
    relayed(doc! {"listCollections": 1, "$db": "app"});
    relayed(doc! {"listIndexes": "users", "$db": "app"});
    relayed(doc! {"listDatabases": 1, "$db": "admin"});
    relayed(doc! {"dbStats": 1, "$db": "app"});
    relayed(doc! {"collStats": "users", "$db": "app"});
    // still from M1:
    relayed(doc! {"find": "users", "filter": {"a": 1}, "$db": "app"});
    relayed(doc! {"getMore": 42i64, "collection": "users", "$db": "app"});
}

#[test]
fn explain_inner_command_classified() {
    relayed(doc! {"explain": {"find": "users", "filter": {"a": 1}}, "$db": "app"});
    relayed(doc! {"explain": {"count": "users"}, "$db": "app"});
    relayed(doc! {"explain": {"distinct": "users", "key": "a"}, "$db": "app"});
    // explain of a write/DDL/unknown inner command is rejected.
    let r = rejected(doc! {"explain": {"insert": "users"}, "$db": "app"});
    assert!(r.contains("explain"), "got: {r}");
    rejected(doc! {"explain": {"dropDatabase": 1}, "$db": "app"});
    rejected(doc! {"explain": {"mapReduce": "users"}, "$db": "app"});
    // $where inside an explained find is still caught by the deny-walk.
    rejected(doc! {"explain": {"find": "u", "filter": {"$where": "1"}}, "$db": "app"});
    // explain with no inner command document is rejected.
    rejected(doc! {"explain": 1, "$db": "app"});
}

#[test]
fn writes_ddl_admin_and_unknown_still_rejected() {
    for d in [
        doc! {"insert": "users", "$db": "app"},
        doc! {"update": "users", "$db": "app"},
        doc! {"delete": "users", "$db": "app"},
        doc! {"findAndModify": "users", "$db": "app"},
        doc! {"create": "t", "$db": "app"},
        doc! {"drop": "users", "$db": "app"},
        doc! {"dropDatabase": 1, "$db": "app"},
        doc! {"createIndexes": "users", "$db": "app"},
        doc! {"renameCollection": "app.a", "$db": "admin"},
        doc! {"mapReduce": "users", "$db": "app"},
        doc! {"createUser": "eve", "$db": "admin"},
        doc! {"setParameter": 1, "$db": "admin"},
        doc! {"saslStart": 1, "$db": "admin"},
        doc! {"currentOp": 1, "$db": "admin"},
        doc! {"someFutureCommand": 1},
        doc! {},
    ] {
        rejected(d);
    }
    // aggregate is not yet stage-checked → still rejected in Task 2, allowed in Task 3.
    rejected(doc! {"aggregate": "users", "pipeline": [], "cursor": {}, "$db": "app"});
}
```

Keep the existing M1 tests (`m1_allowlist`, `javascript_escape_hatches_rejected_at_any_depth`, `transaction_and_tailable_surfaces_rejected`) — they must still pass. Delete only the now-obsolete `m2_scope_commands_rejected_for_now` (its commands are now allowed) and the `hello`/`ping`/`buildInfo`/`endSessions` cases stay valid.

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mongo`
Expected: COMPILE ERROR first (classify signature changed / helpers), then FAIL on the new commands once helpers compile.

- [ ] **Step 3: Implement**

Rewrite `src/mongo/classify.rs`. Keep `forbidden_operator`/`forbidden_in_value`/`flag_set` verbatim. Replace the `RELAY` table and `classify`:

```rust
use crate::mongo::wire::command_name;
use crate::rules::DenyTable;
use bson::{Bson, Document};
use std::time::Duration;

#[derive(Debug)]
pub enum Verdict {
    HandledByProxy { command: &'static str },
    AllowRelay {
        command: &'static str,
        /// Some(d): forward `d` re-encoded (maxTimeMS injected) instead of the
        /// original frame. None: forward the original frame verbatim.
        rewrite: Option<Document>,
    },
    Reject { command: String, reason: String },
}

fn reject(command: &str, reason: impl Into<String>) -> Verdict {
    Verdict::Reject { command: command.to_string(), reason: reason.into() }
}

fn allow(command: &'static str) -> Verdict {
    Verdict::AllowRelay { command, rewrite: None }
}

/// (wire name, canonical name). Case-sensitive match on the wire name — a
/// case variant fails closed (rejected). Aggregate is handled separately
/// (stage allowlist, Task 3). hello/isMaster are HandledByProxy, not here.
const RELAY: &[(&str, &str)] = &[
    ("ping", "ping"),
    ("buildInfo", "buildInfo"),
    ("buildinfo", "buildInfo"),
    ("endSessions", "endSessions"),
    ("find", "find"),
    ("getMore", "getMore"),
    ("killCursors", "killCursors"),
    ("count", "count"),
    ("distinct", "distinct"),
    ("listCollections", "listCollections"),
    ("listIndexes", "listIndexes"),
    ("listDatabases", "listDatabases"),
    ("dbStats", "dbStats"),
    ("collStats", "collStats"),
];

/// Canonical names of relayed commands that accept a server-side time bound.
/// Task 5 injects maxTimeMS into exactly these. ping/buildInfo/endSessions/
/// killCursors are excluded (instantaneous or don't accept it).
pub const MAX_TIME_MS_COMMANDS: &[&str] = &[
    "find", "aggregate", "count", "distinct", "getMore", "listCollections",
    "listIndexes", "listDatabases", "dbStats", "collStats", "explain",
];

pub fn classify(doc: &Document, deny: &[DenyTable], timeout: Duration) -> Verdict {
    // `deny` and `timeout` are consumed by classify_explain's recursion here in
    // Task 2, and by the deny-target check (Task 4) and maxTimeMS injection
    // (Task 5). No unused-param warning: both reach classify_explain below.
    let Some(name) = command_name(doc) else {
        return reject("(empty)", "empty command document");
    };
    if let Some(reason) = forbidden_operator(doc) {
        return reject(name, reason);
    }
    if doc.contains_key("txnNumber") || doc.contains_key("startTransaction") {
        return reject(name, "multi-document transactions are not permitted");
    }
    match name {
        "hello" | "isMaster" | "ismaster" => {
            return Verdict::HandledByProxy { command: "hello" }
        }
        _ => {}
    }
    if name == "find" && (flag_set(doc, "tailable") || flag_set(doc, "awaitData")) {
        return reject(name, "tailable/awaitData cursors are not permitted");
    }
    if name == "explain" {
        return classify_explain(doc, deny, timeout);
    }
    // aggregate: allowed only after the stage allowlist (Task 3). Until then,
    // fail closed.
    if name == "aggregate" {
        return reject(name, "aggregate is not permitted (stage allowlist pending)");
    }
    match RELAY.iter().find(|(n, _)| *n == name) {
        Some((_, canonical)) => allow(canonical),
        None => reject(
            name,
            format!("command {name:?} is not permitted (read/metadata commands only)"),
        ),
    }
}

/// explain wraps an inner command document. The inner command must itself be a
/// read command (find/count/distinct/aggregate); its target and pipeline are
/// classified as if top-level. explain never executes a write, but a
/// deny-listed target or a write inner command is rejected for defense +
/// information-hiding parity with the SQL engines' plain-EXPLAIN policy.
fn classify_explain(doc: &Document, deny: &[DenyTable], timeout: Duration) -> Verdict {
    let Some(inner) = doc.get_document("explain").ok() else {
        return reject("explain", "explain requires an inner command document");
    };
    let Some(inner_name) = command_name(inner) else {
        return reject("explain", "explain inner command is empty");
    };
    match inner_name {
        "find" | "count" | "distinct" | "aggregate" => match classify(inner, deny, timeout) {
            Verdict::AllowRelay { .. } => allow("explain"),
            Verdict::Reject { reason, .. } => {
                reject("explain", format!("explain inner command rejected: {reason}"))
            }
            Verdict::HandledByProxy { .. } => {
                reject("explain", "explain inner command not explainable")
            }
        },
        other => reject(
            "explain",
            format!("explain inner command {other:?} is not an explainable read command"),
        ),
    }
}
```

(`forbidden_operator`, `forbidden_in_value`, `flag_set` stay exactly as they are in the M1 file.)

In `src/mongo/proxy/session.rs` `handle_op_msg`, update the classify call and the `AllowRelay` arm to thread the rewrite. Change:

```rust
let verdict = if self.shared.settings.layer1_enforce {
    classify(&parsed.doc, &self.shared.deny, self.shared.settings.timeout)
} else {
    Verdict::AllowRelay { command: "unclassified", rewrite: None }
};
```

and the match arm:

```rust
Verdict::AllowRelay { command: canonical, rewrite } => {
    self.relay(&msg, canonical, &db, &parsed.doc, rewrite).await
}
```

Update `relay`'s signature to accept `rewrite: Option<bson::Document>` and, when `Some`, forward a re-encoded frame instead of the sanitized original (dormant until Task 5 supplies a rewrite):

```rust
async fn relay(
    &mut self,
    msg: &Message,
    command: &str,
    db: &str,
    doc: &bson::Document,
    rewrite: Option<bson::Document>,
) -> Result<()> {
    let started = Instant::now();
    // ... lazy-dial block unchanged ...
    let up = self.upstream.as_mut().expect("just dialed");
    let decision;
    if let Some(new_doc) = &rewrite {
        // Re-encode the (policy-modified) command into a fresh request frame,
        // preserving the client's request_id so the reply's responseTo still
        // correlates. The command name stays first (bson preserves order).
        let frame = crate::mongo::wire::build_op_msg(msg.request_id, 0, new_doc);
        up.writer.write_frame(&frame).await?;
        decision = "rewritten";
    } else {
        let clean = sanitize_for_upstream(msg)?;
        up.writer.forward(&clean).await?;
        decision = "allowed";
    }
    let reply = match up.reader.next_message(up.max_message_len()).await? {
        Some(r) => r,
        None => bail!("upstream closed mid-command"),
    };
    // ... exhaust/moreToCome-reply guard unchanged ...
    self.writer.forward(&reply).await?;
    self.audit_statement(command, db, doc, decision, None, started.elapsed().as_millis() as u64);
    Ok(())
}
```

Note: the M1 `relay` call in the `layer1_enforce == false` bypass path (if any test drives it) and the session test's expectations must still compile — the session's own `AllowRelay` construction now needs `rewrite: None`.

- [ ] **Step 4: Run tests**

Run: `cargo test --test classifier_mongo && cargo test --lib mongo:: && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB full read/metadata command allowlist + explain inner-command classification"
```

---

### Task 3: Aggregate stage allowlist with nested-pipeline walking

`aggregate` is the widest read surface and the one with write-capable escape hatches (`$out`, `$merge`). Allow it only when every stage — including stages nested inside `$facet`, `$lookup.pipeline`, and `$unionWith.pipeline` — is in the stage allowlist. Unknown stages fail closed.

**Files:**
- Modify: `src/mongo/classify.rs`, `tests/classifier_mongo.rs`

**Interfaces:**
- Consumes: the `classify` structure from Task 2.
- Produces: `aggregate` now returns `AllowRelay { command: "aggregate", .. }` when its pipeline passes the stage allowlist; `Reject` otherwise. Internal `fn pipeline_disallowed(pipeline: &[Bson]) -> Option<String>`.

- [ ] **Step 1: Write the failing tests**

Add to `tests/classifier_mongo.rs`:

```rust
#[test]
fn aggregate_stage_allowlist() {
    // Read-shaped pipelines pass.
    relayed(doc! {"aggregate": "users", "pipeline": [
        {"$match": {"country": "US"}},
        {"$group": {"_id": "$country", "n": {"$sum": 1}}},
        {"$sort": {"n": -1}},
        {"$limit": 10i64},
    ], "cursor": {}, "$db": "app"});
    relayed(doc! {"aggregate": "users", "pipeline": [
        {"$project": {"email": 1}},
        {"$lookup": {"from": "orders", "localField": "_id", "foreignField": "uid", "as": "o"}},
        {"$unwind": "$o"},
    ], "cursor": {}, "$db": "app"});
    // collection-less aggregate with $documents source.
    relayed(doc! {"aggregate": 1i32, "pipeline": [{"$documents": [{"a": 1}]}], "cursor": {}, "$db": "app"});

    // Write-capable / out-of-scope stages fail closed.
    let r = rejected(doc! {"aggregate": "users", "pipeline": [{"$out": "leak"}], "cursor": {}, "$db": "app"});
    assert!(r.contains("$out"), "got: {r}");
    rejected(doc! {"aggregate": "users", "pipeline": [{"$merge": {"into": "leak"}}], "cursor": {}, "$db": "app"});
    rejected(doc! {"aggregate": "users", "pipeline": [{"$changeStream": {}}], "cursor": {}, "$db": "app"});
    rejected(doc! {"aggregate": "users", "pipeline": [{"$currentOp": {}}], "cursor": {}, "$db": "app"});
    rejected(doc! {"aggregate": "users", "pipeline": [{"$someFutureStage": {}}], "cursor": {}, "$db": "app"});
}

#[test]
fn aggregate_nested_pipelines_walked() {
    // $out smuggled inside $facet.
    rejected(doc! {"aggregate": "users", "pipeline": [
        {"$facet": {"a": [{"$match": {}}], "b": [{"$out": "leak"}]}}
    ], "cursor": {}, "$db": "app"});
    // $merge smuggled inside $lookup.pipeline.
    rejected(doc! {"aggregate": "users", "pipeline": [
        {"$lookup": {"from": "orders", "pipeline": [{"$merge": {"into": "x"}}], "as": "o"}}
    ], "cursor": {}, "$db": "app"});
    // unknown stage inside $unionWith.pipeline.
    rejected(doc! {"aggregate": "users", "pipeline": [
        {"$unionWith": {"coll": "orders", "pipeline": [{"$evil": {}}]}}
    ], "cursor": {}, "$db": "app"});
    // legitimately nested read pipeline passes.
    relayed(doc! {"aggregate": "users", "pipeline": [
        {"$facet": {"a": [{"$match": {"x": 1}}, {"$count": "n"}]}}
    ], "cursor": {}, "$db": "app"});
    // a pipeline that is not an array is rejected.
    rejected(doc! {"aggregate": "users", "pipeline": "nope", "cursor": {}, "$db": "app"});
    // each pipeline element must be a single-key stage document.
    rejected(doc! {"aggregate": "users", "pipeline": [{"$match": {}, "$sort": {}}], "cursor": {}, "$db": "app"});
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mongo aggregate`
Expected: FAIL — aggregate is still hard-rejected from Task 2.

- [ ] **Step 3: Implement**

In `src/mongo/classify.rs`, replace the `aggregate` hard-reject in `classify` with a pipeline check:

```rust
    if name == "aggregate" {
        let pipeline = match doc.get_array("pipeline") {
            Ok(p) => p,
            Err(_) => return reject(name, "aggregate requires a pipeline array"),
        };
        if let Some(reason) = pipeline_disallowed(pipeline) {
            return reject(name, reason);
        }
        return allow("aggregate");
    }
```

Add the stage allowlist and walker:

```rust
/// Aggregation stages agent-shieldr permits. An ALLOWLIST, not a blocklist — a
/// future write-capable stage must fail closed. Excluded and rejected:
/// $out/$merge (writes), $changeStream (non-goal), $currentOp/$listSessions/
/// $listLocalSessions/$planCacheStats, $collStats/$indexStats (the collStats
/// command covers the need). Spec: 2026-07-15 design.
const ALLOWED_STAGES: &[&str] = &[
    "$match", "$project", "$group", "$sort", "$limit", "$skip", "$lookup",
    "$graphLookup", "$unionWith", "$unwind", "$facet", "$bucket", "$bucketAuto",
    "$count", "$addFields", "$set", "$unset", "$replaceRoot", "$replaceWith",
    "$sample", "$sortByCount", "$redact", "$densify", "$fill", "$setWindowFields",
    "$geoNear", "$documents",
];

/// Returns a rejection reason if any stage — at any nesting depth — is not in
/// the allowlist. Nested pipelines live in $facet (map of name -> pipeline),
/// $lookup.pipeline, and $unionWith.pipeline.
fn pipeline_disallowed(pipeline: &[Bson]) -> Option<String> {
    for element in pipeline {
        let stage = match element {
            Bson::Document(d) => d,
            _ => return Some("aggregate pipeline stage is not a document".into()),
        };
        if stage.len() != 1 {
            return Some(format!(
                "aggregate pipeline stage must have exactly one key, got {}",
                stage.len()
            ));
        }
        let (name, body) = stage.iter().next().expect("len checked == 1");
        if !ALLOWED_STAGES.contains(&name.as_str()) {
            return Some(format!("aggregate stage {name:?} is not permitted"));
        }
        // Walk nested pipelines.
        match name.as_str() {
            "$facet" => {
                if let Bson::Document(facets) = body {
                    for (_, sub) in facets {
                        if let Bson::Array(p) = sub {
                            if let Some(r) = pipeline_disallowed(p) {
                                return Some(r);
                            }
                        }
                    }
                }
            }
            "$lookup" | "$unionWith" => {
                if let Bson::Document(d) = body {
                    if let Ok(p) = d.get_array("pipeline") {
                        if let Some(r) = pipeline_disallowed(p) {
                            return Some(r);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}
```

- [ ] **Step 4: Run tests**

Run: `cargo test --test classifier_mongo && cargo test --lib mongo:: && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB aggregate stage allowlist with nested-pipeline walking ($facet/$lookup/$unionWith)"
```

---

### Task 4: Deny-collections (command targets + pipeline join references)

Reject any command targeting a denied collection, and any `$lookup.from` / `$graphLookup.from` / `$unionWith.coll` reference at any pipeline depth. The reference database is the command's own `$db`.

**Files:**
- Modify: `src/mongo/classify.rs`, `tests/classifier_mongo.rs`

**Interfaces:**
- Consumes: `classify`'s `deny: &[DenyTable]` parameter (threaded since Task 2), the command's `$db`.
- Produces: `classify` now rejects denied targets/refs. Internal `fn denied_target(...)`, and `pipeline_disallowed` grows a `deny`/`db` argument to also reject denied join refs.

- [ ] **Step 1: Write the failing tests**

Add to `tests/classifier_mongo.rs` (add `use agent_shieldr::rules::DenyTable;` to the file's imports — this is its first use — then the deny helpers):

```rust
fn classify_deny(d: &bson::Document, deny: &[DenyTable]) -> Verdict {
    classify(d, deny, std::time::Duration::from_secs(15))
}
fn relayed_deny(d: bson::Document, deny: &[DenyTable]) {
    match classify_deny(&d, deny) {
        Verdict::AllowRelay { .. } => {}
        other => panic!("expected relay for {d:?}, got {other:?}"),
    }
}
fn rejected_deny(d: bson::Document, deny: &[DenyTable]) -> String {
    match classify_deny(&d, deny) {
        Verdict::Reject { reason, .. } => reason,
        other => panic!("expected reject for {d:?}, got {other:?}"),
    }
}

#[test]
fn deny_collection_command_targets() {
    let deny = vec![DenyTable::parse("payments")];
    // Direct targets rejected.
    for d in [
        doc! {"find": "payments", "$db": "app"},
        doc! {"aggregate": "payments", "pipeline": [], "cursor": {}, "$db": "app"},
        doc! {"count": "payments", "$db": "app"},
        doc! {"distinct": "payments", "key": "amt", "$db": "app"},
        doc! {"listIndexes": "payments", "$db": "app"},
        doc! {"collStats": "payments", "$db": "app"},
        doc! {"explain": {"find": "payments"}, "$db": "app"},
    ] {
        let r = rejected_deny(d, &deny);
        assert!(r.contains("payments") || r.contains("deny"), "got: {r}");
    }
    // Other collections still allowed.
    relayed_deny(doc! {"find": "users", "$db": "app"}, &deny);
}

#[test]
fn deny_collection_qualified_and_pipeline_refs() {
    // Qualified rule fires only in its database.
    let deny = vec![DenyTable::parse("secret.payments")];
    rejected_deny(doc! {"find": "payments", "$db": "secret"}, &deny);
    relayed_deny(doc! {"find": "payments", "$db": "app"}, &deny);

    // Pipeline join references at any depth.
    let deny = vec![DenyTable::parse("payments")];
    rejected_deny(doc! {"aggregate": "users", "pipeline": [
        {"$lookup": {"from": "payments", "as": "p"}}
    ], "cursor": {}, "$db": "app"}, &deny);
    rejected_deny(doc! {"aggregate": "users", "pipeline": [
        {"$graphLookup": {"from": "payments", "startWith": "$x", "connectFromField": "a", "connectToField": "b", "as": "p"}}
    ], "cursor": {}, "$db": "app"}, &deny);
    rejected_deny(doc! {"aggregate": "users", "pipeline": [
        {"$unionWith": {"coll": "payments"}}
    ], "cursor": {}, "$db": "app"}, &deny);
    // nested inside $facet.
    rejected_deny(doc! {"aggregate": "users", "pipeline": [
        {"$facet": {"a": [{"$lookup": {"from": "payments", "as": "p"}}]}}
    ], "cursor": {}, "$db": "app"}, &deny);
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mongo deny_collection`
Expected: FAIL — deny is currently ignored (`let _ = (deny, timeout)`).

- [ ] **Step 3: Implement**

In `src/mongo/classify.rs`, add the deny-target check near the top of `classify`, after the `hello` match and before the per-command handling. The target collection is the command's string value for target-bearing commands:

```rust
    // Deny-collections: reject a denied target collection. The reference db is
    // the command's own $db (drivers attach it to every command).
    let db = doc.get_str("$db").unwrap_or("");
    if let Some(reason) = denied_target(name, doc, db, deny) {
        return reject(name, reason);
    }
```

Add the helper (target-bearing commands carry the collection as the command value):

```rust
/// If `name` is a collection-targeting read command and its target is denied,
/// return a reason. count/distinct/listIndexes/collStats/find/aggregate all
/// carry the collection as the command's string value.
fn denied_target(name: &str, doc: &Document, db: &str, deny: &[DenyTable]) -> Option<String> {
    if deny.is_empty() {
        return None;
    }
    const TARGETED: &[&str] = &[
        "find", "aggregate", "count", "distinct", "listIndexes", "collStats",
    ];
    if !TARGETED.contains(&name) {
        return None;
    }
    let coll = doc.get_str(name).ok()?; // aggregate: 1 (numeric) has no target
    if deny.iter().any(|d| d.matches(db, coll)) {
        return Some(format!("collection {db}.{coll} is deny-listed"));
    }
    None
}
```

Thread `deny` + `db` through the aggregate pipeline walk. Change the `aggregate` arm to pass them, and grow `pipeline_disallowed`:

```rust
    if name == "aggregate" {
        let pipeline = match doc.get_array("pipeline") {
            Ok(p) => p,
            Err(_) => return reject(name, "aggregate requires a pipeline array"),
        };
        if let Some(reason) = pipeline_disallowed(pipeline, db, deny) {
            return reject(name, reason);
        }
        return allow("aggregate");
    }
```

```rust
fn pipeline_disallowed(pipeline: &[Bson], db: &str, deny: &[DenyTable]) -> Option<String> {
    for element in pipeline {
        let stage = match element {
            Bson::Document(d) => d,
            _ => return Some("aggregate pipeline stage is not a document".into()),
        };
        if stage.len() != 1 {
            return Some(format!(
                "aggregate pipeline stage must have exactly one key, got {}",
                stage.len()
            ));
        }
        let (name, body) = stage.iter().next().expect("len checked == 1");
        if !ALLOWED_STAGES.contains(&name.as_str()) {
            return Some(format!("aggregate stage {name:?} is not permitted"));
        }
        // Deny-listed join references.
        if let Some(reason) = denied_join_ref(name, body, db, deny) {
            return Some(reason);
        }
        match name.as_str() {
            "$facet" => {
                if let Bson::Document(facets) = body {
                    for (_, sub) in facets {
                        if let Bson::Array(p) = sub {
                            if let Some(r) = pipeline_disallowed(p, db, deny) {
                                return Some(r);
                            }
                        }
                    }
                }
            }
            "$lookup" | "$unionWith" => {
                if let Bson::Document(d) = body {
                    if let Ok(p) = d.get_array("pipeline") {
                        if let Some(r) = pipeline_disallowed(p, db, deny) {
                            return Some(r);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// $lookup.from / $graphLookup.from / $unionWith.coll reference other
/// collections in the same db; reject a denied one.
fn denied_join_ref(stage: &str, body: &Bson, db: &str, deny: &[DenyTable]) -> Option<String> {
    if deny.is_empty() {
        return None;
    }
    let refd = match stage {
        "$lookup" | "$graphLookup" => body.as_document()?.get_str("from").ok()?,
        "$unionWith" => match body {
            Bson::String(s) => s.as_str(),         // {$unionWith: "coll"}
            Bson::Document(d) => d.get_str("coll").ok()?, // {$unionWith: {coll: ...}}
            _ => return None,
        },
        _ => return None,
    };
    if deny.iter().any(|d| d.matches(db, refd)) {
        Some(format!("collection {db}.{refd} (join reference) is deny-listed"))
    } else {
        None
    }
}
```

Note: `classify_explain` calls `classify(inner, deny, timeout)` recursively, so a denied target inside `explain` is already caught by the recursion — the `explain: {find: "payments"}` test passes via that path.

- [ ] **Step 4: Run tests**

Run: `cargo test --test classifier_mongo && cargo test --lib mongo:: && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB deny-collections (command targets + $lookup/$graphLookup/$unionWith refs at any depth)"
```

---

### Task 5: `maxTimeMS` injection (command rewrite + `rewritten` audit)

Inject `maxTimeMS = timeout` into every time-bounded read command, clamping any larger client-supplied value. This is the per-command statement-timeout analog (MongoDB has no session-level one) and the mitigation for M1's unbounded upstream read. `classify` populates the `rewrite` field with the injected command; the session (already wired in Task 2) re-encodes it and audits `rewritten`.

**Files:**
- Modify: `src/mongo/classify.rs`, `tests/classifier_mongo.rs`

**Interfaces:**
- Consumes: `classify`'s `timeout: Duration` parameter (threaded since Task 2), `MAX_TIME_MS_COMMANDS`.
- Produces: allowed time-bounded commands return `AllowRelay { rewrite: Some(doc_with_maxTimeMS), .. }`; others return `rewrite: None`.

- [ ] **Step 1: Write the failing tests**

Add to `tests/classifier_mongo.rs`:

```rust
fn allow_rewrite(d: &bson::Document, timeout_ms: i64) -> Option<bson::Document> {
    match classify(d, &[], std::time::Duration::from_millis(timeout_ms as u64)) {
        Verdict::AllowRelay { rewrite, .. } => rewrite,
        other => panic!("expected allow for {d:?}, got {other:?}"),
    }
}

#[test]
fn max_time_ms_injected_on_reads() {
    // No client maxTimeMS → injected at the configured timeout.
    let rw = allow_rewrite(&doc! {"find": "users", "$db": "app"}, 15000).expect("rewrite");
    assert_eq!(rw.get_i64("maxTimeMS").or_else(|_| rw.get_i32("maxTimeMS").map(|v| v as i64)).unwrap(), 15000);
    assert_eq!(rw.keys().next().unwrap(), "find", "command name stays first");

    // aggregate too.
    let rw = allow_rewrite(&doc! {"aggregate": "users", "pipeline": [], "cursor": {}, "$db": "app"}, 15000).expect("rewrite");
    assert!(rw.contains_key("maxTimeMS"));

    // A larger client value is clamped down to the configured bound.
    let rw = allow_rewrite(&doc! {"find": "users", "maxTimeMS": 999999i64, "$db": "app"}, 15000).expect("rewrite");
    let got = rw.get_i64("maxTimeMS").or_else(|_| rw.get_i32("maxTimeMS").map(|v| v as i64)).unwrap();
    assert_eq!(got, 15000, "client value above the bound must be clamped");

    // A smaller client value is left alone (no rewrite needed → may be None or unchanged).
    match classify(&doc! {"find": "users", "maxTimeMS": 500i64, "$db": "app"}, &[], std::time::Duration::from_millis(15000)) {
        Verdict::AllowRelay { rewrite, .. } => {
            if let Some(rw) = rewrite {
                let got = rw.get_i64("maxTimeMS").or_else(|_| rw.get_i32("maxTimeMS").map(|v| v as i64)).unwrap();
                assert_eq!(got, 500, "a smaller client value stays");
            }
        }
        other => panic!("expected allow, got {other:?}"),
    }
}

#[test]
fn max_time_ms_not_injected_where_unsupported() {
    // ping/buildInfo/endSessions/killCursors don't accept maxTimeMS → rewrite None.
    for d in [
        doc! {"ping": 1, "$db": "app"},
        doc! {"buildInfo": 1, "$db": "app"},
        doc! {"endSessions": [], "$db": "admin"},
        doc! {"killCursors": "users", "cursors": [1i64], "$db": "app"},
    ] {
        match classify(&d, &[], std::time::Duration::from_millis(15000)) {
            Verdict::AllowRelay { rewrite, .. } => assert!(rewrite.is_none(), "{d:?} must not be rewritten"),
            other => panic!("expected allow for {d:?}, got {other:?}"),
        }
    }
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mongo max_time_ms`
Expected: FAIL — timeout is ignored; every `rewrite` is `None`.

- [ ] **Step 3: Implement**

In `src/mongo/classify.rs`, replace the `allow` helper's use at time-bounded sites with a rewrite-producing path. Add a helper and route allowed commands through it:

```rust
/// Injects/clamps maxTimeMS for a time-bounded command. Returns Some(new_doc)
/// when a rewrite is needed (no client value, or a client value above the
/// bound), None when the command already carries a value at or under the
/// bound (forward verbatim). The command name is preserved as the first key.
fn inject_max_time_ms(doc: &Document, canonical: &str, timeout: Duration) -> Option<Document> {
    if !MAX_TIME_MS_COMMANDS.contains(&canonical) {
        return None;
    }
    let bound = timeout.as_millis().min(i64::MAX as u128) as i64;
    let client = doc
        .get_i64("maxTimeMS")
        .ok()
        .or_else(|| doc.get_i32("maxTimeMS").ok().map(|v| v as i64));
    match client {
        Some(v) if v > 0 && v <= bound => None, // already bounded; forward as-is
        _ => {
            let mut new = doc.clone();
            new.insert("maxTimeMS", bound);
            Some(new)
        }
    }
}

/// Allow with maxTimeMS injection applied.
fn allow_bounded(doc: &Document, canonical: &'static str, timeout: Duration) -> Verdict {
    Verdict::AllowRelay {
        command: canonical,
        rewrite: inject_max_time_ms(doc, canonical, timeout),
    }
}
```

Route the allow sites through `allow_bounded`:
- The final `RELAY` match arm: `Some((_, canonical)) => allow_bounded(doc, canonical, timeout)`.
- The `aggregate` allow: `return allow_bounded(doc, "aggregate", timeout);`.
- The `explain` allow (in `classify_explain`, which has `timeout` in scope): `Verdict::AllowRelay { .. } => allow_bounded(doc, "explain", timeout)` — note `doc` here is the outer explain document, so maxTimeMS is injected at the explain top level (correct — explain accepts maxTimeMS).

`inject_max_time_ms` uses `i64` — MongoDB's `maxTimeMS` is a 32-bit-ish int in practice but i64 is accepted and avoids overflow on a large `--timeout`. Keep `allow` (rewrite None) only for the non-bounded relay commands; since those go through the same `RELAY` arm, `allow_bounded` handles them (it returns `None` for names not in `MAX_TIME_MS_COMMANDS`). So the plain `allow` helper is now only used by `HandledByProxy`-adjacent paths — remove it if the compiler flags it as dead, or keep it if still referenced.

- [ ] **Step 4: Run tests**

Run: `cargo test --test classifier_mongo && cargo test --lib mongo:: && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB maxTimeMS injection on time-bounded reads (per-command statement-timeout analog)"
```

---

### Task 6: Filter deny-listed collections out of `listCollections` replies

Deny-collections rejects *access*; this hides *existence*. `listCollections` returns a cursor whose `firstBatch` lists collection metadata; drop denied entries before forwarding. This is the engine's first reply-side rewrite (M4's masking generalizes it).

> **Amendment (Task 6b, user-approved):** the first-batch filter leaks denied names via `getMore` when a database has more collections than one batch holds (`cursor.id != 0`). Rather than document this as an M2 limitation, the M3 cursor registry was pulled forward — a per-session `lc_cursors` map tracks a listCollections cursor's id so its `getMore` `nextBatch` replies are filtered too, and a parse failure on any tracked reply (deny active) fails closed. `filter_list_collections` was generalized to `filter_collections_batch` (firstBatch OR nextBatch). See `.superpowers/sdd/task-6b-brief.md` and the M3 note below.

**Files:**
- Modify: `src/mongo/proxy/session.rs`, `tests/classifier_mongo.rs` (a pure-function test for the filter) — the reply-path wiring is integration-tested in Task 7.
- Create: `src/mongo/documents.rs` (the reply-filter helper, so the session file stays focused; M4 grows this file)
- Modify: `src/mongo/mod.rs` (`pub mod documents;`)

**Interfaces:**
- Consumes: `bson::Document`, `crate::rules::DenyTable`.
- Produces:
  - `pub fn documents::filter_list_collections(reply: &Document, db: &str, deny: &[DenyTable]) -> Option<Document>` — returns `Some(new_reply)` with denied collections removed from `cursor.firstBatch` when any were removed, `None` when nothing changed (forward verbatim). A collection entry's name is its `name` field.
  - Session: for a `listCollections` reply, if `filter_list_collections` returns `Some`, re-encode and forward the filtered reply instead of the raw one.

- [ ] **Step 1: Write the failing test**

Add to `tests/classifier_mongo.rs` (it can test the pure filter directly):

```rust
#[test]
fn list_collections_filter_drops_denied() {
    use agent_shieldr::mongo::documents::filter_list_collections;
    let reply = doc! {
        "cursor": {
            "id": 0i64,
            "ns": "app.$cmd.listCollections",
            "firstBatch": [
                {"name": "users", "type": "collection"},
                {"name": "payments", "type": "collection"},
                {"name": "orders", "type": "collection"},
            ],
        },
        "ok": 1.0,
    };
    let deny = vec![DenyTable::parse("payments")];
    let filtered = filter_list_collections(&reply, "app", &deny).expect("payments removed");
    let batch = filtered.get_document("cursor").unwrap().get_array("firstBatch").unwrap();
    let names: Vec<&str> = batch.iter().filter_map(|b| b.as_document()?.get_str("name").ok()).collect();
    assert_eq!(names, vec!["users", "orders"]);

    // Nothing denied → None (forward verbatim).
    assert!(filter_list_collections(&reply, "app", &[]).is_none());
    // A qualified rule in another db does not filter here.
    let deny_other = vec![DenyTable::parse("other.payments")];
    assert!(filter_list_collections(&reply, "app", &deny_other).is_none());
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mongo list_collections_filter`
Expected: COMPILE ERROR — `documents::filter_list_collections` does not exist.

- [ ] **Step 3: Implement**

Create `src/mongo/documents.rs`:

```rust
//! Reply-document rewriting for the MongoDB engine. M2: filter deny-listed
//! collections out of listCollections cursor batches. M4 grows this with
//! field masking over reply documents.

use crate::rules::DenyTable;
use bson::{Bson, Document};

/// Removes deny-listed collections from a listCollections reply's
/// cursor.firstBatch. Returns Some(rewritten) if any entry was removed, None
/// if nothing changed (so the caller forwards the original frame verbatim).
pub fn filter_list_collections(reply: &Document, db: &str, deny: &[DenyTable]) -> Option<Document> {
    if deny.is_empty() {
        return None;
    }
    let cursor = reply.get_document("cursor").ok()?;
    let batch = cursor.get_array("firstBatch").ok()?;
    let mut kept: Vec<Bson> = Vec::with_capacity(batch.len());
    let mut removed = false;
    for entry in batch {
        let name = entry.as_document().and_then(|d| d.get_str("name").ok());
        match name {
            Some(n) if deny.iter().any(|d| d.matches(db, n)) => removed = true,
            _ => kept.push(entry.clone()),
        }
    }
    if !removed {
        return None;
    }
    let mut new_cursor = cursor.clone();
    new_cursor.insert("firstBatch", Bson::Array(kept));
    let mut new_reply = reply.clone();
    new_reply.insert("cursor", new_cursor);
    Some(new_reply)
}
```

Add `pub mod documents;` to `src/mongo/mod.rs`.

In `src/mongo/proxy/session.rs` `relay`, after reading the reply and passing the exhaust guard, before `self.writer.forward(&reply)`, add the filter for `listCollections`:

```rust
    // Deny-collections: hide denied collections from listCollections output.
    if command == "listCollections" && !self.shared.deny.is_empty() {
        if let Ok(parsed) = crate::mongo::wire::parse_op_msg(&reply) {
            if let Some(filtered) =
                crate::mongo::documents::filter_list_collections(&parsed.doc, db, &self.shared.deny)
            {
                let frame = crate::mongo::wire::build_op_msg(0, msg.request_id, &filtered);
                self.writer.write_frame(&frame).await?;
                self.audit_statement(command, db, doc, decision, None, started.elapsed().as_millis() as u64);
                return Ok(());
            }
        }
    }
    self.writer.forward(&reply).await?;
```

(Adjust so the existing `audit_statement` + `Ok(())` at the end of `relay` are not double-emitted — the filtered branch returns early with its own audit; the fall-through keeps the original single audit. Restructure `relay`'s tail so exactly one `audit_statement` fires per call.)

- [ ] **Step 4: Run tests**

Run: `cargo test --test classifier_mongo && cargo test --lib mongo:: && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB listCollections reply filtering for deny-collections"
```

---

### Task 7: Integration tests + M2 gate sweep

Prove the M2 surface end-to-end against real MongoDB 7.0 + 8.0, and update docs.

**Files:**
- Modify: `tests/integration_mongo.rs`
- Modify: `DECISIONS.md` (M2 decisions), `README.md` (MongoDB section — command surface), `CLAUDE.md` (only if the classify.rs responsibility note needs updating)

**Interfaces:**
- Consumes: the M2 engine; the existing `start_env`/`through_proxy`/`root_client`/`read_audit` harness from M1.

- [ ] **Step 1: Add integration tests**

Add to `tests/integration_mongo.rs` (reusing the M1 harness; every test loops `for tag in TAGS`):

```rust
#[tokio::test]
async fn m2_aggregate_and_metadata_reads_work() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        let db = client.database("app");
        // aggregate through the proxy returns grouped results.
        let mut cursor = db
            .collection::<mongodb::bson::Document>("users")
            .aggregate(vec![
                doc! {"$group": {"_id": null, "n": {"$sum": 1}}},
            ])
            .await
            .expect("aggregate");
        use futures_util::StreamExt;
        let first = cursor.next().await.expect("a row").expect("doc");
        assert_eq!(first.get_i32("n").unwrap_or(0), 250);
        // listCollections works.
        let names = db.list_collection_names().await.expect("listCollections");
        assert!(names.iter().any(|n| n == "users"), "[{tag}]");
        // $out is rejected (write-capable stage).
        let err = db
            .run_command(doc! {"aggregate": "users", "pipeline": [{"$out": "leak"}], "cursor": {}})
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("agent-shieldr"), "[{tag}]");
    }
}

#[tokio::test]
async fn m2_deny_collection_blocks_access_and_hides_it() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.deny_tables = vec!["payments".into()]).await;
        // seed a payments collection directly (root).
        let root = root_client(env.db_port).await;
        root.database("app")
            .collection::<mongodb::bson::Document>("payments")
            .insert_one(doc! {"amt": 100})
            .await
            .unwrap();
        let client = through_proxy(&env).await;
        let db = client.database("app");
        // find on the denied collection is rejected.
        let err = db.run_command(doc! {"find": "payments", "filter": {}}).await.unwrap_err();
        assert!(format!("{err}").contains("agent-shieldr"), "[{tag}] denied find");
        // payments is hidden from listCollections.
        let names = db.list_collection_names().await.expect("listCollections");
        assert!(!names.iter().any(|n| n == "payments"), "[{tag}] payments hidden");
        assert!(names.iter().any(|n| n == "users"), "[{tag}] users still listed");
    }
}

#[tokio::test]
async fn m2_max_time_ms_is_injected() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.timeout = std::time::Duration::from_millis(1234)).await;
        let client = through_proxy(&env).await;
        // A find succeeds (bound is generous); assert the audit shows a rewrite.
        let _ = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .await
            .unwrap()
            .next()
            .await;
        let events = read_audit(&env).await;
        assert!(
            events.iter().any(|e| e.decision.as_deref() == Some("rewritten")
                && e.kind.as_deref() == Some("find")),
            "[{tag}] find must be audited as rewritten (maxTimeMS injected)"
        );
    }
}
```

Add `use mongodb::bson::doc;` if not already imported, and `use futures_util::StreamExt;` where needed.

- [ ] **Step 2: Run integration tests**

Run: `cargo test --test integration_mongo -- --test-threads=1`
Expected: all pass against both images (run in the foreground; iterate on any driver-API/assertion mismatch against real behavior, never weakening a security assertion).

- [ ] **Step 3: Update docs**

Append to `DECISIONS.md` under a new `## MongoDB engine (M2)` heading:

```markdown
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
  count, distinct, list*/*Stats, explain) — the per-command
  statement-timeout analog, since MongoDB has no session-level timeout. A
  client value at or under the bound is forwarded unchanged; a larger value
  or absence triggers a rewrite (audited `rewritten`). This is the engine's
  first request re-encode; result-set frames still stream verbatim.
  **`getMore` is deliberately excluded** — MongoDB rejects `maxTimeMS` on a
  getMore for a non-awaitData cursor (`BadValue`), and the engine rejects all
  awaitData/tailable cursors, so injecting it would break every paginated
  read. (Caught by the M2 integration suite; the originating find/aggregate's
  `maxTimeMS` plus the server cursor timeout bound the operation instead.)
- **`explain` classifies its inner command** (find/count/distinct/aggregate
  only) as if top-level — deny-collections and the stage allowlist apply to
  the inner command, and plain explain of a write/DDL/unknown inner command
  is rejected (information-hiding parity with the SQL engines' plain-EXPLAIN
  policy).
- **`listCollections` replies are filtered** to drop deny-listed collections
  (existence-hiding on top of access-denial) — the engine's first reply-side
  rewrite; M4's masking generalizes the mechanism.
```

Update the `README.md` MongoDB section's command list (find/getMore → the full read/metadata surface) and note deny-collections + maxTimeMS. Update `CLAUDE.md`'s `src/mongo/` note only if `classify.rs` / `documents.rs` responsibilities changed materially (they did — mention the aggregate stage allowlist + deny-collections + `documents.rs` reply filtering).

- [ ] **Step 4: M2 gate**

Run the full mongo gate green:

```bash
just lint
cargo test --lib mongo::
cargo test --test classifier_mongo
cargo test --test integration_mongo -- --test-threads=1
```

Confirm against the spec's M2 gate ("classifier_mongo suite green") plus the integration proofs (aggregate works, `$out` rejected, deny-collection blocks + hides, maxTimeMS audited as rewritten).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "test: MongoDB M2 integration suite (aggregate, deny-collections, maxTimeMS); docs"
```

---

## Execution notes

- Tasks 1-6 need no Docker; Task 7 needs Docker with `mongo:7.0` + `mongo:8.0` pre-pulled.
- Task order is strict: 1 (config/Shared.deny) → 2 (allowlist + signature) → 3 (aggregate) → 4 (deny) → 5 (maxTimeMS) → 6 (listCollections filter) → 7 (integration). Each keeps `cargo test --lib mongo:: && cargo test --test classifier_mongo` green.
- **Carried M1 lesson:** the JS deny-walk already recurses into `Bson::JavaScriptCodeWithScope.scope`, and `tailable`/`awaitData` use `flag_set` (reject any present non-`false` value). Do not regress either when editing `classify.rs`.
- Scope note vs the spec: deny-collections `listCollections` filtering IS in M2 (Task 6), matching the approved spec. If Task 6 balloons, it can split without blocking Tasks 1-5's classifier gate — but the plan keeps it in M2.
- M3 (cursor & session surface: cursor registry, getMore/killCursors known-id policy, lsid relay + endSessions hardening) starts only after the M2 gate passes. **Note:** M2 pulled a *narrow* slice of the cursor registry forward (Task 6b) — a per-session `lc_cursors` map used only to filter listCollections `getMore` batches for deny-collections. M3 generalizes this into the full registry: known-id *policy* (reject getMore/killCursors on unregistered ids), all cursor kinds (not just listCollections), and lsid/endSessions handling. M3 should build on `lc_cursors`, not duplicate it.


