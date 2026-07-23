# MongoDB M5 (Result Caps) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bound every MongoDB read to `--max-rows` on the wire — a request-side layer injects `limit`/`$limit` into unbounded `find`/`aggregate` commands, and a runtime layer counts documents across `firstBatch` and every `nextBatch`, truncating the overflowing batch, closing the client-visible cursor, and canceling the real upstream cursor with a `killCursors` on the session's own connection (fail closed if that kill fails).

**Architecture:** Two independent layers mirroring the PostgreSQL/MySQL split. **Layer A** is a classifier rewrite (the existing `maxTimeMS` injection channel, `Verdict::AllowRelay { rewrite }`): a `find` with no client `limit` gets `limit: max_rows`; an `aggregate` whose pipeline is not already bounded gets a trailing `$limit: max_rows`. **Layer B** is runtime cursor accounting: a per-cursor cumulative row counter on `CursorEntry`, fed by a zero-copy batch-length read (`RawDocument`) on every Data reply. Only an *overflowing* batch is fully parsed, truncated, and re-encoded — the same documented streaming exception M4 uses for masking, now shared: a batch that is both over-cap and masked is parsed exactly once, with truncation applied first (so masking only touches forwarded docs). On overflow the client's `cursor.id` is forced to 0 and the real upstream cursor is killed with a `killCursors` issued on the session's own idle connection in the between-commands window — MongoDB is request-response, so no side connection is needed (the MySQL M5 asymmetry). A failed upstream `killCursors` tears the session down.

**Tech Stack:** Rust, tokio, `bson` (codec) — no new dependencies. Reuses the M2 `inject_max_time_ms` rewrite channel (`src/mongo/classify.rs`), the M3 cursor registry (`src/mongo/cursors.rs`), the M4 reply-parse path (`src/mongo/documents.rs`, `src/mongo/proxy/session.rs`), and `Upstream::run_command` (`src/mongo/proxy/upstream.rs`) for the upstream `killCursors`.

**Spec:** `docs/superpowers/specs/2026-07-15-mongodb-support-design.md` — the M5 milestone and the "Result caps & cancellation" section (Layer A rewrite, Layer B runtime, cancellation). M1–M4 are complete and merged (`src/mongo/`). Mirror the MySQL M5 runtime cap (`src/mysql/proxy/session.rs` `cap_overflow` + `DECISIONS.md` "MySQL engine (M5)"), adapting the SQL resultset model to the BSON cursor model.

## Global Constraints

- **`bson` is the only codec on the mongo path — NEVER `sqlparser-rs` here.** Classification, rewriting, and reply rewriting are BSON walks; the data path streams raw frames.
- **No result-set buffering except the documented rewrite exception, now covering cap-truncation as well as masking.** Row *counting* is zero-copy: read the batch length via `bson::RawDocument` (like `extract_cursor_id`/`extract_ns`), never materializing the batch. Only a batch that OVERFLOWS the cap (or has a non-empty mask plan) is `parse_op_msg`'d, rewritten, and re-encoded. A Data reply that neither overflows nor masks streams byte-for-byte (the M3/M4 verbatim path). A batch that is BOTH over-cap AND masked is parsed once, truncation applied before masking.
- **Layer A is the request-side rewrite channel** (`Verdict::AllowRelay { rewrite: Option<Document> }`). Limit injection COMPOSES with the existing `maxTimeMS` injection — layer it on top of `inject_max_time_ms`'s returned document, never clobbering it. A command that needs both carries both. Audited `rewritten` (the relay marks any `Some(rewrite)` as `decision = "rewritten"`).
- **Layer B keys off the classified command name.** It applies to Data cursors (`find`/`aggregate`/`listIndexes`) and getMore continuations of Data cursors. `listCollections` (metadata, deny-filtered) is not row-capped. Inline commands (`count`/`distinct`, no cursor) are not row-capped.
- **Deny-by-default / fail-closed:** a FAILED upstream `killCursors` tears the session down (audit `protocol_violation` + bail). A reply that must be truncated or masked but cannot be parsed also tears the session down. `maxTimeMS` (injected) and the server cursor timeout are the backstop for any orphaned cursor.
- **`max_rows` is always enforced** (a positive int, default 1000; `config::resolve` rejects `<= 0`). There is no "caps off" mode.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.
- Keep the full suite green at every commit: **per-task gate `cargo test --lib && cargo test --test classifier_mongo` (no Docker) for Tasks 1–5**; Task 6 adds `cargo test --test integration_mongo -- --test-threads=1` (Docker, `mongo:7.0` + `mongo:8.0` pre-pulled). **Run the FULL `cargo test --lib`, not filtered subsets.**
- Conventional commits (`feat:`/`fix:`/`test:`/`docs:`). NEVER add AI/Claude attribution lines.
- M5 scope fence: masking (M4), deny-collections/`maxTimeMS` (M2), the cursor registry + known-id policy (M3) are unchanged in behavior; M5 only adds the row-cap layers on top of them.

## File Structure

- `src/config.rs` — Task 1: drop the stale "result caps not enforced (M5)" warn.
- `src/mongo/classify.rs` — Task 2: Layer A. `classify` gains a `max_rows` parameter; `allow_capped` composes `maxTimeMS` + `limit`/`$limit` injection.
- `src/mongo/cursors.rs` — Task 3: `CursorEntry` gains `rows: u64`; `CursorRegistry` gains `get_mut`.
- `src/mongo/documents.rs` — Tasks 3–4: zero-copy `count_batch`; `truncate_batch_and_close`.
- `src/mongo/proxy/session.rs` — Tasks 2–5: pass `max_rows` to `classify`; `RowCap`/`CapHit`; `account_row_cap`; the merged `data_reply_frame` (mask + cap, one parse); `kill_upstream_cursor`; the relay-tail wiring; `RelayOutcome.rows`.
- `tests/classifier_mongo.rs` — Task 2: Layer A unit tests (helper signatures gain `max_rows`).
- `tests/integration_mongo.rs` — Task 6: end-to-end cap tests on `mongo:7.0` + `mongo:8.0`.
- `DECISIONS.md`, `README.md`, `CLAUDE.md` — Task 6: record M5; drop the "row-cap not implemented" caveats.

---

### Task 1: Drop the stale "result caps not enforced" warn (config)

M4 left a `tracing::warn!` in `resolve()` announcing MongoDB result caps are unenforced. M5 enforces them, so the warn is removed. `Settings.max_rows` already flows to every engine; this task only removes the misleading log line and locks in (guard test) that `max_rows` reaches `Settings` for a MongoDB upstream.

**Files:**
- Modify: `src/config.rs` (`resolve()`, the `if engine == Engine::MongoDb { … }` block)

**Interfaces:**
- Consumes: existing `resolve() -> Result<Settings>`, `Settings.max_rows: i64` (already parsed for all engines).
- Produces: `resolve()` for a `mongodb://` upstream no longer logs the M5 warn; `settings.max_rows` carries the configured value (unchanged behavior, now guarded by a test).

- [ ] **Step 1: Write the guard test**

Append to the `#[cfg(test)] mod tests` in `src/config.rs`:

```rust
    #[test]
    fn mongo_max_rows_resolves_and_no_longer_warns() {
        // M5 enforces --max-rows for MongoDB (Layer A + Layer B). This guards
        // that the configured cap reaches Settings for a mongodb:// upstream;
        // the stale "result caps not enforced (M5)" warn is removed in resolve().
        let mut args = RunArgs {
            upstream: Some("mongodb://u:p@h/app".into()),
            ..RunArgs::default()
        };
        args.max_rows = Some(25);
        let settings = resolve(&args).expect("mongodb resolves with a row cap");
        assert_eq!(settings.engine, Engine::MongoDb);
        assert_eq!(settings.max_rows, 25);
    }
```

- [ ] **Step 2: Run to verify it passes with the warn still present (characterization), then confirm the warn line exists**

Run: `cargo test --lib config::tests::mongo_max_rows_resolves_and_no_longer_warns`
Expected: PASS (`max_rows` already flows through). This is a guard test — the behavioral change (removing the warn) has no runtime assertion; the test locks in the `max_rows` plumbing M5 depends on.

- [ ] **Step 3: Remove the warn**

In `src/config.rs` `resolve()`, delete the entire MongoDB block:

```rust
    if engine == Engine::MongoDb {
        tracing::warn!("MongoDB engine: result caps are not enforced yet (spec milestone M5)");
    }
```

Do NOT touch the `--allow-copy-to` fence (`if engine != Engine::Postgres && allow_copy_to { bail!(...) }`) immediately above it, nor the PG/MySQL handling.

- [ ] **Step 4: Verify**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: green; no reference to the removed warn string remains (`! grep -rn "result caps are not enforced" src/` returns nothing).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "chore: MongoDB M5 — drop stale 'result caps not enforced' warn; enforcement lands this milestone"
```

---

### Task 2: Layer A — `limit`/`$limit` injection in the classifier

The classifier gains a `max_rows` parameter and injects a result-cap limit into unbounded reads, composed on top of the `maxTimeMS` rewrite. A `find` with no client `limit` gets `limit: max_rows`. An `aggregate` whose pipeline is not already bounded by a trailing `$limit <= max_rows` gets a trailing `{$limit: max_rows}` stage appended. An existing client bound (a `find` `limit`, a trailing `$limit` at or under the cap) is left untouched — the runtime layer (Task 3+) enforces it. `getMore`/`count`/`distinct`/metadata/`explain` are never limit-injected.

**Files:**
- Modify: `src/mongo/classify.rs`
- Modify: `src/mongo/proxy/session.rs` (the single `classify(...)` call site)
- Modify: `tests/classifier_mongo.rs` (helper signatures + new tests)

**Interfaces:**
- Consumes: existing `Verdict::AllowRelay { command, rewrite }`, `inject_max_time_ms`, `MAX_TIME_MS_COMMANDS`.
- Produces:
  - `pub fn classify(doc: &Document, deny: &[DenyTable], timeout: Duration, max_rows: i64) -> Verdict` — signature gains `max_rows`.
  - `fn allow_capped(doc, canonical: &'static str, timeout: Duration, max_rows: i64) -> Verdict` — replaces `allow_bounded`; composes `maxTimeMS` then (for `find`/`aggregate`) `limit`/`$limit` injection.
  - `fn inject_limit(doc: &Document, canonical: &str, max_rows: i64) -> Option<Document>` — `Some` when a limit/`$limit` was injected, else `None`.

- [ ] **Step 1: Write the failing tests**

In `tests/classifier_mongo.rs`, first update the existing helpers to pass a cap (add near the top, after the imports):

```rust
const CAP: i64 = 1000;
```

Change ALL FIVE `classify(...)` call sites in the test file to pass `CAP` (these are the only ones — `grep -n "classify(" tests/classifier_mongo.rs`):
- `classify_t` (line 10): `classify(d, &[], Duration::from_secs(15), CAP)`
- `classify_deny` (line 236): `classify(d, deny, std::time::Duration::from_secs(15), CAP)`
- `allow_rewrite` (line 327): `classify(d, &[], std::time::Duration::from_millis(timeout_ms as u64), CAP)`
- the "smaller client value left alone" inline `match classify(…)` inside `max_time_ms_injected_on_reads` (line 370): add `, CAP` before the closing `)`
- the inline `match classify(&d, &[], …)` inside `max_time_ms_not_injected_where_unsupported` (line 401): add `, CAP`

Then add the Layer A tests:

```rust
#[test]
fn m5_limit_injected_on_unbounded_find() {
    // A find with no client limit gets `limit: max_rows` injected, alongside
    // the maxTimeMS bound — both request-side rewrites compose.
    let rw = allow_rewrite(&doc! {"find": "users", "filter": {}, "$db": "app"}, 15000)
        .expect("rewrite (limit injected)");
    assert_eq!(rw.get_i64("limit").unwrap(), CAP);
    assert!(rw.contains_key("maxTimeMS"), "maxTimeMS still injected too");
    assert_eq!(rw.keys().next().unwrap(), "find", "command name stays first");
}

#[test]
fn m5_find_with_client_limit_left_untouched() {
    // An existing client `limit` (any value) is left for the runtime layer to
    // enforce — Layer A does not touch it. (maxTimeMS may still rewrite.)
    match classify(
        &doc! {"find": "users", "limit": 5000i64, "$db": "app"},
        &[],
        std::time::Duration::from_millis(15000),
        CAP,
    ) {
        Verdict::AllowRelay { rewrite, .. } => {
            // maxTimeMS is injected, but the client limit is preserved verbatim.
            let rw = rewrite.expect("maxTimeMS rewrite");
            assert_eq!(rw.get_i64("limit").unwrap(), 5000, "client limit untouched");
        }
        other => panic!("expected allow, got {other:?}"),
    }
}

#[test]
fn m5_limit_appended_to_unbounded_aggregate() {
    // An aggregate with no trailing bounded $limit gets one appended.
    let rw = allow_rewrite(
        &doc! {"aggregate": "users", "pipeline": [{"$match": {}}], "cursor": {}, "$db": "app"},
        15000,
    )
    .expect("rewrite (\\$limit appended)");
    let pipeline = rw.get_array("pipeline").unwrap();
    let last = pipeline.last().unwrap().as_document().unwrap();
    assert_eq!(last.get_i64("$limit").unwrap(), CAP, "trailing $limit at the cap");
    assert!(rw.contains_key("maxTimeMS"));
    assert_eq!(rw.keys().next().unwrap(), "aggregate", "command name stays first");
}

#[test]
fn m5_aggregate_already_bounded_is_left_untouched() {
    // A pipeline already ending in a $limit at or under the cap is not
    // re-bounded by Layer A (only maxTimeMS may rewrite, and the pipeline is
    // preserved verbatim).
    let d = doc! {
        "aggregate": "users",
        "pipeline": [{"$match": {}}, {"$limit": 10i64}],
        "cursor": {},
        "$db": "app",
    };
    match classify(&d, &[], std::time::Duration::from_millis(15000), CAP) {
        Verdict::AllowRelay { rewrite, .. } => {
            let rw = rewrite.expect("maxTimeMS rewrite");
            let pipeline = rw.get_array("pipeline").unwrap();
            assert_eq!(pipeline.len(), 2, "no $limit appended to an already-bounded pipeline");
            assert_eq!(
                pipeline.last().unwrap().as_document().unwrap().get_i64("$limit").unwrap(),
                10
            );
        }
        other => panic!("expected allow, got {other:?}"),
    }
}

#[test]
fn m5_aggregate_over_cap_limit_gets_bounded() {
    // A trailing $limit ABOVE the cap does NOT count as bounded — a cap-level
    // $limit is appended so the effective output is capped.
    let rw = allow_rewrite(
        &doc! {"aggregate": "users", "pipeline": [{"$limit": 100000i64}], "cursor": {}, "$db": "app"},
        15000,
    )
    .expect("rewrite (\\$limit appended over an above-cap limit)");
    let pipeline = rw.get_array("pipeline").unwrap();
    assert_eq!(pipeline.len(), 2, "cap-level $limit appended after the above-cap one");
    assert_eq!(
        pipeline.last().unwrap().as_document().unwrap().get_i64("$limit").unwrap(),
        CAP
    );
}

#[test]
fn m5_limit_not_injected_on_getmore_count_distinct() {
    // Only find/aggregate are limit-injected. getMore/count/distinct are not
    // (getMore continues an already-bounded cursor; count/distinct are inline).
    for d in [
        doc! {"getMore": 42i64, "collection": "users", "$db": "app"},
        doc! {"count": "users", "$db": "app"},
        doc! {"distinct": "users", "key": "country", "$db": "app"},
    ] {
        match classify(&d, &[], std::time::Duration::from_millis(15000), CAP) {
            Verdict::AllowRelay { rewrite, .. } => {
                if let Some(rw) = rewrite {
                    assert!(!rw.contains_key("limit"), "{d:?} must not be limit-injected");
                }
            }
            other => panic!("expected allow for {d:?}, got {other:?}"),
        }
    }
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mongo`
Expected: COMPILE ERROR — `classify` now takes 4 args but is called with 3 in `classify.rs`/`session.rs`; the new tests reference behavior not yet implemented.

- [ ] **Step 3: Implement**

In `src/mongo/classify.rs`, change `classify`'s signature and thread `max_rows`:

```rust
pub fn classify(doc: &Document, deny: &[DenyTable], timeout: Duration, max_rows: i64) -> Verdict {
```

**`classify_explain` must also thread `max_rows`** — it recurses into `classify` and calls `allow_capped`, both of which now need `max_rows`, so it cannot borrow it out of thin air. Change its signature and its single caller:
- signature (`classify.rs:175`): `fn classify_explain(doc: &Document, deny: &[DenyTable], timeout: Duration, max_rows: i64) -> Verdict`
- caller inside `classify` (`classify.rs:149`): `return classify_explain(doc, deny, timeout, max_rows);`

Replace every `allow_bounded(doc, <canonical>, timeout)` call inside `classify`/`classify_explain` with `allow_capped(doc, <canonical>, timeout, max_rows)`:
- the `aggregate` arm: `return allow_capped(doc, "aggregate", timeout, max_rows);`
- the `RELAY` match arm: `Some((_, canonical)) => allow_capped(doc, canonical, timeout, max_rows),`
- inside `classify_explain`, the recursion: `match classify(&inner_with_db, deny, timeout, max_rows) { … }` and the outer allow: `Verdict::AllowRelay { .. } => allow_capped(doc, "explain", timeout, max_rows),`

Replace the `allow_bounded` function with `allow_capped` and add `inject_limit` + helpers (put them next to `inject_max_time_ms`):

```rust
/// Allow with the composed request-side rewrites applied: maxTimeMS injection
/// (M2) first, then result-cap limit injection (M5) layered ON TOP of its
/// output, so a find/aggregate needing both carries both — neither clobbers
/// the other. Non-find/aggregate commands get only the maxTimeMS behavior.
fn allow_capped(doc: &Document, canonical: &'static str, timeout: Duration, max_rows: i64) -> Verdict {
    let timed = inject_max_time_ms(doc, canonical, timeout);
    let base = timed.as_ref().unwrap_or(doc);
    let capped = inject_limit(base, canonical, max_rows);
    // `capped` (if Some) already carries the maxTimeMS injection because it was
    // built from `base`; otherwise fall back to the maxTimeMS-only rewrite.
    let rewrite = capped.or(timed);
    Verdict::AllowRelay {
        command: canonical,
        rewrite,
    }
}

/// Injects a result-cap limit into an unbounded read. Returns Some(new_doc)
/// when a limit/$limit was added, None otherwise. Only find and aggregate are
/// capped this way; an existing client bound is left for the runtime layer.
fn inject_limit(doc: &Document, canonical: &str, max_rows: i64) -> Option<Document> {
    match canonical {
        "find" => {
            // A client `limit` (any value) is enforced by the runtime layer;
            // only an UNBOUNDED find gets a limit injected.
            if doc.contains_key("limit") {
                return None;
            }
            let mut new = doc.clone();
            new.insert("limit", max_rows);
            Some(new)
        }
        "aggregate" => {
            let pipeline = doc.get_array("pipeline").ok()?;
            if pipeline_bounded_at_or_under(pipeline, max_rows) {
                return None;
            }
            let mut new_pipeline = pipeline.clone();
            new_pipeline.push(bson::bson!({ "$limit": max_rows }));
            let mut new = doc.clone();
            new.insert("pipeline", new_pipeline);
            Some(new)
        }
        _ => None,
    }
}

/// True iff the pipeline's LAST stage is `{$limit: n}` with `0 < n <= max_rows`
/// — the output is already bounded at or under the cap, so no rewrite is
/// needed. Only a trailing $limit bounds the final document count (an earlier
/// $limit can be re-expanded by a later $unwind/$lookup), so only the last
/// stage is inspected.
fn pipeline_bounded_at_or_under(pipeline: &[Bson], max_rows: i64) -> bool {
    match pipeline.last().and_then(Bson::as_document) {
        Some(stage) if stage.len() == 1 => match stage.get("$limit") {
            Some(v) => bson_to_i64(v).map(|n| n > 0 && n <= max_rows).unwrap_or(false),
            None => false,
        },
        _ => false,
    }
}

/// A BSON numeric as i64 (int32/int64, or a whole-valued double). None for a
/// non-numeric or fractional value — such a `$limit` is malformed and treated
/// as "not bounded" so the cap is applied anyway (fail closed).
fn bson_to_i64(v: &Bson) -> Option<i64> {
    match v {
        Bson::Int32(n) => Some(*n as i64),
        Bson::Int64(n) => Some(*n),
        Bson::Double(f) if f.fract() == 0.0 => Some(*f as i64),
        _ => None,
    }
}
```

In `src/mongo/proxy/session.rs`, update the single `classify` call in `handle_op_msg`:

```rust
        let verdict = if self.shared.settings.layer1_enforce {
            classify(
                &parsed.doc,
                &self.shared.deny,
                self.shared.settings.timeout,
                self.shared.settings.max_rows,
            )
        } else {
            Verdict::AllowRelay {
                command: "unclassified",
                rewrite: None,
            }
        };
```

- [ ] **Step 4: Run tests**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: PASS. The existing `max_time_ms_injected_on_reads` still passes (its rewrites now also carry `limit`, which its assertions do not forbid); `max_time_ms_not_injected_where_unsupported` still passes (getMore/ping/etc. are not limit-injected).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB M5 Layer A — inject limit/\$limit into unbounded find/aggregate, composed with maxTimeMS"
```

---

### Task 3: Layer B accounting — per-cursor row counter + zero-copy batch count + overflow decision

Add the runtime accounting: a cumulative `rows` counter on `CursorEntry`, a zero-copy `count_batch` reader, and `account_row_cap` — the session method that counts a Data reply's batch, folds it into the cursor's running total, and returns a `RowCap` whose `hit` is Some exactly when the cap is reached with rows still available upstream. No truncation or killing yet (Task 4/5); this task delivers the decision and the counter, unit-tested directly.

**Files:**
- Modify: `src/mongo/cursors.rs` (`CursorEntry.rows`, `CursorRegistry::get_mut`)
- Modify: `src/mongo/documents.rs` (`count_batch`)
- Modify: `src/mongo/proxy/session.rs` (`RowCap`/`CapHit`, `account_row_cap`, seed `rows` in `account_cursor`, add `rows: 0`/`rows` to every `CursorEntry` construction)

**Interfaces:**
- Consumes: `documents::{extract_cursor_id, extract_ns}`, `cursors::{CursorEntry, CursorKind, cursor_kind_for}`, `Settings.max_rows`.
- Produces:
  - `CursorEntry` gains `pub rows: u64` (documents forwarded so far on this cursor; 0 for metadata cursors).
  - `CursorRegistry::get_mut(&mut self, id: i64) -> Option<&mut CursorEntry>`.
  - `pub fn documents::count_batch(reply: &Message) -> Option<u64>` — zero-copy length of `cursor.firstBatch` or `cursor.nextBatch`; `None` for an inline reply.
  - `struct session::RowCap { forwarded_total: u64, hit: Option<CapHit> }` and `struct session::CapHit { keep: u64, real_cursor_id: i64, ns_db: String, ns_collection: String }`.
  - `fn Session::account_row_cap(&mut self, command: &str, db: &str, doc: &Document, reply: &Message) -> Option<RowCap>`.

- [ ] **Step 1: Write the failing tests**

Add to `src/mongo/documents.rs` tests (reuses the module's `msg` + `build_op_msg` helpers):

```rust
    #[test]
    fn count_batch_counts_first_and_next_batch_zero_copy() {
        let find = doc! {
            "cursor": {"id": 7i64, "ns": "app.users",
                       "firstBatch": [{"x": 1}, {"x": 2}, {"x": 3}]},
            "ok": 1.0,
        };
        assert_eq!(count_batch(&msg(build_op_msg(1, 0, &find))), Some(3));
        let getmore = doc! {
            "cursor": {"id": 7i64, "ns": "app.users", "nextBatch": [{"x": 1}, {"x": 2}]},
            "ok": 1.0,
        };
        assert_eq!(count_batch(&msg(build_op_msg(1, 0, &getmore))), Some(2));
        let empty = doc! {"cursor": {"id": 0i64, "ns": "app.users", "nextBatch": []}, "ok": 1.0};
        assert_eq!(count_batch(&msg(build_op_msg(1, 0, &empty))), Some(0));
        // Inline reply (no cursor) → None.
        assert_eq!(count_batch(&msg(build_op_msg(1, 0, &doc! {"n": 5i32, "ok": 1.0}))), None);
    }
```

Add to `src/mongo/proxy/session.rs` tests — first a shared helper for a cap-configured session (place it beside `test_shared_with_masks`):

```rust
    /// `test_shared`, but with configurable field-masking rules AND a row cap
    /// (`max_rows`), for the M5 Layer B tests. Empty `masks` gives a cap-only
    /// session.
    fn test_shared_with_masks_and_cap(
        audit: crate::audit::AuditHandle,
        masks: Vec<String>,
        max_rows: i64,
    ) -> Arc<Shared> {
        let parsed_masks = masks
            .iter()
            .map(|m| crate::masking::MaskRule::parse(m).unwrap())
            .collect();
        Arc::new(Shared {
            settings: Settings {
                engine: Engine::MongoDb,
                upstream: UpstreamConfig {
                    host: "127.0.0.1".into(),
                    port: 1, // never dialed in these tests
                    user: "u".into(),
                    password: "p".into(),
                    database: "app".into(),
                    auth_database: None,
                    sslmode: SslMode::Disable,
                },
                listen: "127.0.0.1:0".parse().unwrap(),
                allow_remote: false,
                max_rows,
                timeout: std::time::Duration::from_secs(15),
                deny_tables: vec![],
                masks: parsed_masks,
                audit_path: "/dev/null".into(),
                allow_copy_to: false,
                layer1_enforce: true,
                probe_iterations: 1,
                broker_file: None,
            },
            audit,
            snapshot: ServerSnapshot {
                version: "8.0-test".into(),
                max_wire: 25,
                min_wire: 0,
                max_bson_object_size: 16777216,
                max_message_size_bytes: 48000000,
                max_write_batch_size: 100000,
                logical_session_timeout_minutes: Some(30),
                sasl_mechanisms: vec![],
            },
            deny: vec![],
            catalog: crate::mongo::catalog::ViewCatalog::default(),
        })
    }

    /// A result doc with an `_id` and an `email`, for cap/mask batch tests.
    fn row(i: i32) -> bson::Document {
        doc! {"_id": i, "email": "a@b.com"}
    }

    #[test]
    fn account_row_cap_first_batch_over_cap_returns_hit() {
        // cap 3, a single-batch find of 5 docs (cursor.id 0 → server already
        // exhausted, no upstream cursor to kill).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 3);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-first",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [row(0), row(1), row(2), row(3), row(4)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        let cap = session
            .account_row_cap("find", "app", &doc! {"find": "users"}, &reply)
            .expect("find is a Data reply");
        assert_eq!(cap.forwarded_total, 3, "clamped to the cap");
        let hit = cap.hit.expect("first batch overflows");
        assert_eq!(hit.keep, 3);
        assert_eq!(hit.real_cursor_id, 0, "single batch → no upstream cursor to kill");
        assert_eq!(hit.ns_collection, "users");
    }

    #[test]
    fn account_row_cap_getmore_over_cap_returns_hit_and_ns() {
        // cap 5; cursor 42 already forwarded 3; a getMore nextBatch of 4
        // (total 7 > 5). NOTE: the reply's cursor.id (99) is deliberately made
        // DIFFERENT from the getMore request/registry id (42) ONLY to prove
        // `real_cursor_id` is read from the REPLY (the id we killCursors
        // upstream), not from the registry key. In production a getMore reply
        // always echoes the same id (or 0 when exhausted) — 42 here — so the
        // two are identical; the mismatch is a test artifact, not a real case.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 5);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-gm",
        );
        session.cursors.register(
            42,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 3,
            },
        );
        let reply_doc = doc! {
            "cursor": {"id": 99i64, "ns": "app.users",
                       "nextBatch": [row(0), row(1), row(2), row(3)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 9, &reply_doc));
        let cap = session
            .account_row_cap("getMore", "app", &doc! {"getMore": 42i64}, &reply)
            .expect("getMore on a Data cursor is accounted");
        assert_eq!(cap.forwarded_total, 5);
        let hit = cap.hit.expect("overflow");
        assert_eq!(hit.keep, 2, "5 - 3 already forwarded");
        assert_eq!(hit.real_cursor_id, 99);
        assert_eq!((hit.ns_db.as_str(), hit.ns_collection.as_str()), ("app", "users"));
    }

    #[test]
    fn account_row_cap_under_cap_updates_running_total() {
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 1000);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-under",
        );
        session.cursors.register(
            42,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 3,
            },
        );
        let reply_doc = doc! {
            "cursor": {"id": 99i64, "ns": "app.users",
                       "nextBatch": [row(0), row(1), row(2), row(3)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 9, &reply_doc));
        let cap = session
            .account_row_cap("getMore", "app", &doc! {"getMore": 42i64}, &reply)
            .expect("accounted");
        assert!(cap.hit.is_none(), "under the cap → no overflow");
        assert_eq!(cap.forwarded_total, 7);
        assert_eq!(
            session.cursors.get(42).unwrap().rows,
            7,
            "running total advanced for the next getMore"
        );
    }

    #[test]
    fn account_row_cap_ignores_metadata_and_inline() {
        // listCollections getMore (metadata) and count (inline) are not capped.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 1);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-meta",
        );
        session.cursors.register(
            7,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::ListCollections,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        let lc = message_from(build_op_msg(
            0,
            1,
            &doc! {"cursor": {"id": 7i64, "ns": "app.$cmd.listCollections",
                              "nextBatch": [{"name": "a"}, {"name": "b"}]}, "ok": 1.0},
        ));
        assert!(
            session
                .account_row_cap("getMore", "app", &doc! {"getMore": 7i64}, &lc)
                .is_none(),
            "listCollections metadata is not row-capped"
        );
        let inline = message_from(build_op_msg(0, 1, &doc! {"n": 5i32, "ok": 1.0}));
        assert!(
            session
                .account_row_cap("count", "app", &doc! {"count": "users"}, &inline)
                .is_none(),
            "inline count is not row-capped"
        );
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::documents::tests::count_batch_counts_first_and_next_batch_zero_copy`
Expected: COMPILE ERROR — `count_batch` missing, `CursorEntry.rows`/`get_mut`/`account_row_cap`/`RowCap` missing.

- [ ] **Step 3: Implement**

In `src/mongo/cursors.rs`, add the `rows` field to `CursorEntry`:

```rust
#[derive(Debug, Clone)]
pub struct CursorEntry {
    /// The database the cursor was created against (deny-filtering + audit).
    pub db: String,
    pub kind: CursorKind,
    /// M4: the resolved masking plan for this Data cursor's batches (empty for
    /// listCollections cursors and for Data cursors no rule applies to). A
    /// getMore reuses this so continuation batches mask identically to the
    /// first batch, without re-resolving the namespace.
    pub mask: crate::mongo::documents::MaskPlan,
    /// M5: cumulative documents forwarded to the client on this cursor across
    /// firstBatch + every nextBatch. Fed by `Session::account_row_cap`; 0 for
    /// metadata (listCollections) cursors, which are not row-capped.
    pub rows: u64,
}
```

Add `get_mut` to `CursorRegistry` (below `get`):

```rust
    pub fn get_mut(&mut self, id: i64) -> Option<&mut CursorEntry> {
        self.cursors.get_mut(&id)
    }
```

Update the four `CursorEntry { db, kind, mask }` constructions in `cursors.rs`'s own tests (`register_get_remove`, `id_zero_is_never_registered`, `kinds_are_distinct` x2) to add `rows: 0` to each.

In `src/mongo/documents.rs`, add `count_batch` (next to `extract_ns`; it reuses the private `op_msg_kind0_slice`):

```rust
/// The reply's result-batch length (`cursor.firstBatch` or `cursor.nextBatch`),
/// read WITHOUT materializing the documents — a zero-copy `RawDocument` scan,
/// iterating the `RawArray` to count elements (each yields a borrowed
/// `RawBsonRef`, no allocation). `None` for an inline reply (no cursor batch),
/// an unparseable body, or a non-array batch. Iteration stops at the first
/// malformed element (fail-safe: never panics on a hostile reply).
pub fn count_batch(reply: &Message) -> Option<u64> {
    let doc_bytes = op_msg_kind0_slice(reply)?;
    let raw = bson::RawDocument::from_bytes(doc_bytes).ok()?;
    let cursor = raw.get("cursor").ok().flatten()?.as_document()?;
    let batch = match cursor.get("firstBatch").ok().flatten() {
        Some(b) => b,
        None => cursor.get("nextBatch").ok().flatten()?,
    };
    let arr = batch.as_array()?;
    let mut n: u64 = 0;
    for item in arr {
        if item.is_err() {
            break;
        }
        n += 1;
    }
    Some(n)
}
```

In `src/mongo/proxy/session.rs`, add the M5 decision structs (below the `RelayOutcome` struct definition):

```rust
/// One Data reply's row-cap decision (M5 Layer B). `forwarded_total` is the
/// cumulative document count forwarded on this cursor including this reply,
/// clamped to the cap — audited as `rows`. `hit` is Some exactly when this
/// reply reaches or exceeds the cap with rows still available upstream: the
/// caller truncates the batch, closes the client cursor, and kills the real
/// upstream one.
struct RowCap {
    forwarded_total: u64,
    hit: Option<CapHit>,
}

/// The truncate-close-kill instruction for an over-cap reply.
struct CapHit {
    /// Documents to retain in this reply's batch (`max_rows - prior`, capped
    /// at the batch length — equals the batch length when the cap is reached
    /// exactly and more rows remain upstream).
    keep: u64,
    /// The real upstream cursor id to cancel; 0 means the server already
    /// exhausted the cursor in a single batch (no upstream cursor to kill).
    real_cursor_id: i64,
    /// The cursor's real namespace (`cursor.ns`), the target of the upstream
    /// killCursors command.
    ns_db: String,
    ns_collection: String,
}
```

Add the `account_row_cap` method (place it next to `account_cursor` in the `impl Session`):

```rust
    /// Row-cap accounting for one Data reply (find/aggregate/listIndexes and
    /// their getMore continuations). Counts the reply's result batch zero-copy
    /// and folds it into the cursor's running total. Returns `None` for a
    /// non-Data reply (metadata getMore, inline command, unknown command —
    /// nothing to cap). For a Data reply it returns a `RowCap` whose `hit` is
    /// Some exactly when this reply reaches or exceeds the cap with rows still
    /// available upstream (`total > max_rows`, or `total == max_rows` with a
    /// nonzero upstream cursor id — closing it now avoids a needless empty
    /// getMore). On the non-overflow path it advances the per-cursor running
    /// total in place so the next getMore accounts from the right base.
    fn account_row_cap(
        &mut self,
        command: &str,
        db: &str,
        doc: &bson::Document,
        reply: &Message,
    ) -> Option<RowCap> {
        let prior = match command {
            "find" | "aggregate" | "listIndexes" => 0u64,
            "getMore" => {
                let cid = doc.get_i64("getMore").ok()?;
                let entry = self.cursors.get(cid)?;
                if entry.kind != CursorKind::Data {
                    return None; // listCollections metadata is not row-capped
                }
                entry.rows
            }
            _ => return None,
        };
        let batch_len = documents::count_batch(reply)?; // None = inline/no batch
        let max_rows = self.shared.settings.max_rows.max(0) as u64;
        let total = prior.saturating_add(batch_len);
        let real_cursor_id = documents::extract_cursor_id(reply).unwrap_or(0);
        let overflow = total > max_rows || (total == max_rows && real_cursor_id != 0);
        if overflow {
            let keep = max_rows.saturating_sub(prior).min(batch_len);
            let (ns_db, ns_collection) =
                documents::extract_ns(reply).unwrap_or((db.to_string(), String::new()));
            Some(RowCap {
                forwarded_total: max_rows,
                hit: Some(CapHit {
                    keep,
                    real_cursor_id,
                    ns_db,
                    ns_collection,
                }),
            })
        } else {
            if command == "getMore" {
                if let Some(cid) = doc.get_i64("getMore").ok() {
                    if let Some(entry) = self.cursors.get_mut(cid) {
                        entry.rows = total;
                    }
                }
            }
            Some(RowCap {
                forwarded_total: total,
                hit: None,
            })
        }
    }
```

Seed `rows` in `account_cursor` (add the `rows` computation and field; the rest of the method is unchanged):

```rust
    fn account_cursor(&mut self, command: &str, db: &str, doc: &bson::Document, reply: &Message) {
        if let Some(kind) = cursor_kind_for(command) {
            if let Some(cid) = documents::extract_cursor_id(reply) {
                let mask = if kind == CursorKind::Data && !self.shared.settings.masks.is_empty() {
                    self.resolve_data_plan(command, db, doc, reply)
                } else {
                    documents::MaskPlan::default()
                };
                // M5: seed the running row count from this first batch so a
                // later getMore accounts from the right base (Data cursors
                // only; metadata cursors are not row-capped).
                let rows = if kind == CursorKind::Data {
                    documents::count_batch(reply).unwrap_or(0)
                } else {
                    0
                };
                self.cursors.register(
                    cid,
                    CursorEntry {
                        db: db.to_string(),
                        kind,
                        mask,
                        rows,
                    },
                );
            }
        }
    }
```

Add `rows: 0` (or `rows: <value>`) to every OTHER `CursorEntry` construction in `session.rs`:
- `filtered_reply_frame`'s listCollections branch (`CursorEntry { db, kind: CursorKind::ListCollections, mask: … }`) → add `rows: 0`.
- Every `CursorEntry { … }` in `session.rs`'s test module (`data_cursor_getmore_is_not_deny_filtered`, `kill_cursors_reconciles_from_the_reply_not_the_request` x2, `kill_cursors_arm_removed_from_filtered_reply_frame`, `getmore_nextbatch_is_masked_from_stored_cursor_plan`, `getmore_aggregate_lookup_is_masked_from_stored_plan`) → add `rows: 0`.

- [ ] **Step 4: Run tests**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: PASS (existing M2/M3/M4 behavior preserved; the accounting decision + counter added).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB M5 Layer B accounting — per-cursor row counter + zero-copy batch count + overflow decision"
```

---

### Task 4: Overflow truncation — merge cap into the reply-rewrite path (parse once)

Wire the cap decision into the reply path. Rename the M4 `masked_reply_frame` to `data_reply_frame`, giving it a `cap: Option<&CapHit>` argument so masking AND truncation share a single parse: truncate first (so masking only touches forwarded docs), then mask. Add `truncate_batch_and_close` (truncate the batch, force `cursor.id` to 0). Wire `account_row_cap` + `data_reply_frame` into the relay tail, skipping cursor registration on a first-batch overflow, and audit the cap with reason `row cap exceeded; upstream canceled` and `rows = cap`. Upstream killing lands in Task 5.

**Files:**
- Modify: `src/mongo/documents.rs` (`truncate_batch_and_close`)
- Modify: `src/mongo/proxy/session.rs` (`data_reply_frame`, relay tail, `RelayOutcome.rows`, `audit_statement`; update M4 test call sites)

**Interfaces:**
- Consumes: `documents::{truncate_batch_and_close, mask_document, MaskCounts, extract_ns}`, `RowCap`/`CapHit`, `Session::{account_row_cap, resolve_data_plan}`.
- Produces:
  - `pub fn documents::truncate_batch_and_close(reply_doc: &mut Document, keep: u64)` — truncates whichever of `firstBatch`/`nextBatch` is present to `keep` docs and sets `cursor.id` to 0.
  - `fn Session::data_reply_frame(&mut self, command, db, doc, request_id, reply, cap: Option<&CapHit>) -> Result<Option<Bytes>>` — supersedes `masked_reply_frame`; `Ok(Some)` = send this rewritten frame (masked and/or truncated), `Ok(None)` = verbatim, `Err` = parse failure with mask/cap active (fail closed).
  - `RelayOutcome.rows: Option<u64>`.

- [ ] **Step 1: Write the failing tests**

Add to `src/mongo/documents.rs` tests:

```rust
    #[test]
    fn truncate_batch_and_close_drops_docs_and_zeroes_id() {
        let mut d = doc! {
            "cursor": {"id": 42i64, "ns": "app.users",
                       "firstBatch": [{"x": 0}, {"x": 1}, {"x": 2}, {"x": 3}, {"x": 4}]},
            "ok": 1.0,
        };
        truncate_batch_and_close(&mut d, 2);
        let cursor = d.get_document("cursor").unwrap();
        assert_eq!(cursor.get_array("firstBatch").unwrap().len(), 2);
        assert_eq!(cursor.get_i64("id").unwrap(), 0, "client cursor closed");

        // nextBatch variant, keep 0.
        let mut g = doc! {
            "cursor": {"id": 42i64, "ns": "app.users", "nextBatch": [{"x": 0}, {"x": 1}]},
            "ok": 1.0,
        };
        truncate_batch_and_close(&mut g, 0);
        let cursor = g.get_document("cursor").unwrap();
        assert!(cursor.get_array("nextBatch").unwrap().is_empty());
        assert_eq!(cursor.get_i64("id").unwrap(), 0);
    }
```

Add to `src/mongo/proxy/session.rs` tests:

```rust
    #[test]
    fn data_reply_frame_truncates_and_closes_on_cap_hit() {
        // cap 3, single-batch find of 5 (no mask). data_reply_frame must
        // truncate to 3 and zero the cursor id, in one pass.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 3);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-trunc",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [row(0), row(1), row(2), row(3), row(4)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        let cap = session
            .account_row_cap("find", "app", &doc! {"find": "users"}, &reply)
            .expect("data");
        let out = session
            .data_reply_frame(
                "find",
                "app",
                &doc! {"find": "users"},
                7,
                &reply,
                cap.hit.as_ref(),
            )
            .expect("ok")
            .expect("rewritten (truncated) frame");
        let parsed = crate::mongo::wire::parse_op_msg(&message_from(out)).unwrap().doc;
        let cursor = parsed.get_document("cursor").unwrap();
        assert_eq!(cursor.get_array("firstBatch").unwrap().len(), 3);
        assert_eq!(cursor.get_i64("id").unwrap(), 0);
    }

    #[test]
    fn data_reply_frame_applies_cap_and_mask_in_one_pass() {
        // cap 3 + users.email:redact. The 3 kept docs are masked; docs 4-5 are
        // dropped (never masked, never counted).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec!["users.email:redact".into()], 3);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-mask",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [row(0), row(1), row(2), row(3), row(4)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        let cap = session
            .account_row_cap("find", "app", &doc! {"find": "users"}, &reply)
            .expect("data");
        let out = session
            .data_reply_frame(
                "find",
                "app",
                &doc! {"find": "users"},
                7,
                &reply,
                cap.hit.as_ref(),
            )
            .expect("ok")
            .expect("rewritten frame");
        let parsed = crate::mongo::wire::parse_op_msg(&message_from(out)).unwrap().doc;
        let batch = parsed.get_document("cursor").unwrap().get_array("firstBatch").unwrap();
        assert_eq!(batch.len(), 3, "truncated to cap");
        for b in batch {
            assert_eq!(b.as_document().unwrap().get_str("email").unwrap(), "[MASKED]");
        }
        // Only the 3 forwarded docs were counted as masked.
        assert_eq!(session.last_masked.as_ref().unwrap()[0].fields, 3);
    }

    #[test]
    fn data_reply_frame_verbatim_when_no_cap_no_mask() {
        // No mask, under cap → Ok(None), the M3/M4 verbatim path.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 1000);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-verbatim",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users", "firstBatch": [row(0), row(1)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        assert!(
            session
                .data_reply_frame("find", "app", &doc! {"find": "users"}, 7, &reply, None)
                .unwrap()
                .is_none(),
            "no cap, no mask → verbatim"
        );
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::proxy::session::tests::data_reply_frame_truncates_and_closes_on_cap_hit`
Expected: COMPILE ERROR — `data_reply_frame`/`truncate_batch_and_close` missing; `RelayOutcome.rows` missing.

- [ ] **Step 3: Implement**

In `src/mongo/documents.rs`, add `truncate_batch_and_close` (next to `filter_collections_batch`):

```rust
/// Truncates a find/aggregate/getMore reply's result batch (whichever of
/// `cursor.firstBatch`/`cursor.nextBatch` is present) to `keep` documents and
/// forces `cursor.id` to 0 so the client sees an exhausted cursor and stops
/// paging. The real upstream cursor is canceled separately (session-side
/// killCursors). Only ever called on an overflowing batch — the documented
/// streaming exception (cap arm).
pub fn truncate_batch_and_close(reply_doc: &mut Document, keep: u64) {
    if let Ok(cursor) = reply_doc.get_document_mut("cursor") {
        for key in ["firstBatch", "nextBatch"] {
            if let Ok(batch) = cursor.get_array_mut(key) {
                batch.truncate(keep as usize);
            }
        }
        cursor.insert("id", 0i64);
    }
}
```

In `src/mongo/proxy/session.rs`, add `rows: Option<u64>` to `RelayOutcome`:

```rust
struct RelayOutcome<'a> {
    decision: &'a str,
    reason: Option<String>,
    duration_ms: u64,
    forwarded: Option<&'a bson::Document>,
    masked: Option<Vec<crate::audit::MaskedColumn>>,
    /// M5: cumulative documents forwarded on this cursor as of this reply
    /// (== the cap on an overflow). `None` on non-Data / non-cursor replies.
    rows: Option<u64>,
}
```

Set it in `audit_statement` (add one line):

```rust
        ev.masked = outcome.masked;
        ev.rows = outcome.rows;
        self.shared.audit.emit(ev);
```

Add `rows: None` to the `HandledByProxy` arm's `RelayOutcome { … }` construction in `handle_op_msg`.

Replace `masked_reply_frame` with `data_reply_frame` (the merged mask + cap method):

```rust
    /// Decides the outbound frame for a Data-cursor reply: field masking (M4)
    /// AND/OR row-cap truncation (M5), in a SINGLE parse. `Ok(Some(frame))`:
    /// send this rewritten frame. `Ok(None)`: forward the reply verbatim (no
    /// masks apply, no cap hit — the M3/M4 streaming path). `Err`: the reply
    /// had an applicable mask plan or a cap hit but could not be parsed — the
    /// caller fails closed.
    ///
    /// The namespace/count are read streaming-safe BEFORE any full parse
    /// (the caller passes the pre-computed `cap`); a Data reply that neither
    /// masks nor overflows is never materialized. When both apply, truncation
    /// runs first so masking only touches (and counts) the forwarded docs.
    fn data_reply_frame(
        &mut self,
        command: &str,
        db: &str,
        doc: &bson::Document,
        request_id: i32,
        reply: &Message,
        cap: Option<&CapHit>,
    ) -> Result<Option<bytes::Bytes>> {
        // Resolve the masking plan for this reply (empty = no masking).
        let plan = if self.shared.settings.masks.is_empty() {
            documents::MaskPlan::default()
        } else {
            match command {
                "find" | "aggregate" | "listIndexes" => {
                    if documents::extract_ns(reply).is_none() {
                        documents::MaskPlan::default()
                    } else {
                        self.resolve_data_plan(command, db, doc, reply)
                    }
                }
                "getMore" => match doc.get_i64("getMore").ok() {
                    Some(cid) => match self.cursors.get(cid) {
                        Some(entry) => entry.mask.clone(),
                        None => documents::MaskPlan::default(),
                    },
                    None => documents::MaskPlan::default(),
                },
                _ => documents::MaskPlan::default(),
            }
        };
        // Gate: nothing to rewrite — no mask plan and no cap hit — stream
        // verbatim (no parse_op_msg on this reply).
        if plan.is_empty() && cap.is_none() {
            return Ok(None);
        }
        // The documented streaming exception (mask and/or cap arm): a full
        // parse + in-place rewrite + re-encode of exactly this one reply. A
        // parse failure with masking or capping active fails closed.
        let parsed = parse_op_msg(reply)
            .map_err(|e| anyhow::anyhow!("data reply parse failed with mask/cap active: {e}"))?;
        let mut new_doc = parsed.doc;
        // Truncate FIRST so masking only touches the forwarded docs.
        if let Some(hit) = cap {
            documents::truncate_batch_and_close(&mut new_doc, hit.keep);
        }
        if !plan.is_empty() {
            let mut counts = documents::MaskCounts::default();
            if let Ok(cursor) = new_doc.get_document_mut("cursor") {
                for key in ["firstBatch", "nextBatch"] {
                    if let Ok(batch) = cursor.get_array_mut(key) {
                        for item in batch.iter_mut() {
                            if let bson::Bson::Document(d) = item {
                                documents::mask_document(d, &plan, &mut counts);
                            }
                        }
                    }
                }
            }
            if !counts.0.is_empty() {
                self.mask_totals.merge(&counts);
                self.last_masked = Some(masked_columns(&counts));
            }
        }
        Ok(Some(build_op_msg(0, request_id, &new_doc)))
    }
```

Update the SIX M4 test call sites in `session.rs`'s test module from `.masked_reply_frame(a, b, c, d, &reply)` to `.data_reply_frame(a, b, c, d, &reply, None)` (the tests: `data_reply_is_masked_when_a_rule_matches`, `data_reply_streams_verbatim_when_no_rule_matches`, `getmore_nextbatch_is_masked_from_stored_cursor_plan`, `getmore_aggregate_lookup_is_masked_from_stored_plan`, `getmore_untracked_cursor_forwards_verbatim`, `masked_reply_yields_one_statement_event_and_a_session_end_summary`). Their behavior is identical with `cap = None`.

Also update the ONE test that builds a `RelayOutcome` directly — `masked_reply_yields_one_statement_event_and_a_session_end_summary` — to add `rows: None` to its `RelayOutcome { … }` literal (the new required field). No other test constructs a `RelayOutcome`.

Now rewrite the relay tail. In `relay`, replace the block from `self.account_cursor(command, db, doc, &reply);` through the final `Ok(())` (the cursor-accounting + outbound-decision + audit block) with:

```rust
        // M5 Layer B — runtime row cap. Count this reply's result batch
        // (zero-copy) and fold it into the per-cursor running total; a reply
        // that reaches the cap with rows still upstream returns a CapHit
        // (truncate + close + kill). Non-Data replies return None.
        let cap = self.account_row_cap(command, db, doc, &reply);

        // Cursor accounting: register a Data/ListCollections cursor's id (mask
        // plan + initial row count). Skip ONLY on a first-batch cap HIT — the
        // client cursor is being closed and the real upstream one killed, so no
        // live entry should exist. An under-cap Data reply (cap = Some, hit =
        // None) MUST still register, or its getMore would be refused by the
        // known-id policy — so guard on the hit, not on `cap.is_some()`.
        if cap.as_ref().and_then(|c| c.hit.as_ref()).is_none() {
            self.account_cursor(command, db, doc, &reply);
        }

        let exhausted_getmore_id: Option<i64> =
            if command == "getMore" && documents::extract_cursor_id(&reply) == Some(0) {
                doc.get_i64("getMore").ok()
            } else {
                None
            };
        if command == "killCursors" {
            self.reconcile_killed_cursors(&reply);
        }

        // Reply rewrite: listCollections deny-filter (metadata; never capped),
        // else the Data-reply path (masking AND/OR cap truncation, one parse).
        let outbound = match self.filtered_reply_frame(command, db, doc, msg.request_id, &reply) {
            Ok(Some(f)) => Some(f),
            Ok(None) => match self.data_reply_frame(
                command,
                db,
                doc,
                msg.request_id,
                &reply,
                cap.as_ref().and_then(|c| c.hit.as_ref()),
            ) {
                Ok(m) => m,
                Err(e) => {
                    self.audit_violation(&e.to_string());
                    bail!("{e}");
                }
            },
            Err(e) => {
                self.audit_violation(&e.to_string());
                bail!("{e}");
            }
        };

        // Cap fired: cancel the real upstream cursor in the between-commands
        // window on the session's own connection (Task 5 implements
        // kill_upstream_cursor). Placed BEFORE the client write so a failed
        // kill fails closed (the client gets a torn connection, never a
        // response leaving an orphaned cursor). Drops the entry from the
        // registry on success.
        if let Some(hit) = cap.as_ref().and_then(|c| c.hit.as_ref()) {
            if let Err(e) = self.kill_upstream_cursor(hit).await {
                self.audit_violation(&format!("row-cap upstream killCursors failed: {e:#}"));
                bail!("row-cap upstream killCursors failed: {e:#}");
            }
            self.cursors.remove(hit.real_cursor_id);
        }

        let reason = cap
            .as_ref()
            .and_then(|c| c.hit.as_ref())
            .map(|_| "row cap exceeded; upstream canceled".to_string());
        let rows = cap.as_ref().map(|c| c.forwarded_total);
        match outbound {
            Some(frame) => {
                self.writer.write_frame(&frame).await?;
                let masked = self.last_masked.take();
                self.audit_statement(
                    command,
                    db,
                    doc,
                    RelayOutcome {
                        decision,
                        reason,
                        duration_ms: started.elapsed().as_millis() as u64,
                        forwarded: rewrite.as_ref(),
                        masked,
                        rows,
                    },
                );
            }
            None => {
                self.writer.forward(&reply).await?;
                self.audit_statement(
                    command,
                    db,
                    doc,
                    RelayOutcome {
                        decision,
                        reason,
                        duration_ms: started.elapsed().as_millis() as u64,
                        forwarded: rewrite.as_ref(),
                        masked: None,
                        rows,
                    },
                );
            }
        }
        if let Some(id) = exhausted_getmore_id {
            self.cursors.remove(id);
        }
        Ok(())
```

Note: `kill_upstream_cursor` is added in Task 5. To keep this task's suite green, add the method stub now (Task 5 fills it in and tests it):

```rust
    async fn kill_upstream_cursor(&mut self, _hit: &CapHit) -> Result<()> {
        Ok(()) // Task 5: issue killCursors on the session's own connection
    }
```

- [ ] **Step 4: Run tests**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: PASS. All M4 masking tests still pass (called with `cap = None`); the new truncation + cap-plus-mask tests pass.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB M5 overflow truncation — merge cap into the reply path (one parse: truncate then mask)"
```

---

### Task 5: Upstream cancellation — `killCursors` on the session's own connection, fail closed

Implement the real `kill_upstream_cursor`: on overflow, issue a `killCursors` for the real upstream cursor on the session's own connection in the between-commands window. A single-batch overflow (`real_cursor_id == 0`) has no upstream cursor and is a no-op. Any failure propagates so the relay tears the session down (fail closed) — mirroring the MySQL M5 asymmetry, but on the session connection rather than a side connection (MongoDB is request-response, so the connection is idle after the reply arrives).

**Files:**
- Modify: `src/mongo/proxy/session.rs` (`kill_upstream_cursor`; add `Context` to the anyhow import)

**Interfaces:**
- Consumes: `Upstream::run_command(&mut self, db: &str, cmd: Document) -> Result<Document>` (`src/mongo/proxy/upstream.rs`), `CapHit`.
- Produces: `fn Session::kill_upstream_cursor(&mut self, hit: &CapHit) -> Result<()>` — `Ok(())` when the cursor is gone (killed, already exhausted, or already expired server-side, all `ok: 1`); `Err` when the command errors or the connection breaks (caller fails closed).

- [ ] **Step 1: Write the failing tests**

Add to `src/mongo/proxy/session.rs` tests:

```rust
    #[tokio::test]
    async fn kill_upstream_cursor_noop_for_single_batch_overflow() {
        // real_cursor_id 0 → the server already exhausted the cursor; there is
        // nothing to kill, so it must succeed WITHOUT an upstream connection.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 3);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-kill-noop",
        );
        let hit = CapHit {
            keep: 3,
            real_cursor_id: 0,
            ns_db: "app".into(),
            ns_collection: "users".into(),
        };
        session
            .kill_upstream_cursor(&hit)
            .await
            .expect("no upstream cursor to kill → Ok");
    }

    #[tokio::test]
    async fn kill_upstream_cursor_requires_upstream_when_id_nonzero() {
        // A real upstream cursor needs the session's upstream connection; with
        // none dialed (unit harness), the kill fails — which the relay turns
        // into a fail-closed teardown. The live-kill success path is proven in
        // the integration suite (Task 6).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 5);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-kill-fail",
        );
        let hit = CapHit {
            keep: 2,
            real_cursor_id: 99,
            ns_db: "app".into(),
            ns_collection: "users".into(),
        };
        assert!(
            session.kill_upstream_cursor(&hit).await.is_err(),
            "a real upstream cursor requires the upstream connection; fail closed"
        );
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::proxy::session::tests::kill_upstream_cursor_requires_upstream_when_id_nonzero`
Expected: FAIL — the Task 4 stub returns `Ok(())` unconditionally, so the nonzero-id case does not error.

- [ ] **Step 3: Implement**

In `src/mongo/proxy/session.rs`, extend the anyhow import to bring in `Context`:

```rust
use anyhow::{bail, Context, Result};
```

Replace the Task 4 `kill_upstream_cursor` stub with the real implementation:

```rust
    /// Cancels the real upstream cursor for a capped read, on the session's own
    /// connection in the between-commands window. The MySQL M5 asymmetry
    /// restated for the request-response model: MySQL cannot cancel on a
    /// connection with a query in flight, so it opens a side connection; a
    /// MongoDB reply has fully arrived by the time the cap fires, so the
    /// session connection is idle and ready for the killCursors — no side
    /// connection needed. `real_cursor_id == 0` means the server already
    /// exhausted the cursor in a single batch (nothing to kill). Any failure
    /// propagates so the caller tears the session down (fail closed): a cursor
    /// agent-shieldr started reading must never be orphaned unacknowledged.
    /// `maxTimeMS` (injected) and the server cursor timeout are the backstop.
    async fn kill_upstream_cursor(&mut self, hit: &CapHit) -> Result<()> {
        if hit.real_cursor_id == 0 {
            return Ok(());
        }
        let up = self
            .upstream
            .as_mut()
            .context("row-cap killCursors: session has no upstream connection")?;
        // run_command appends $db and returns Err unless the reply is ok:1. A
        // cursor already gone (in cursorsNotFound) still yields ok:1 — the
        // desired end state; only a command/connection failure is an Err.
        up.run_command(
            &hit.ns_db,
            bson::doc! {
                "killCursors": hit.ns_collection.clone(),
                "cursors": [hit.real_cursor_id],
            },
        )
        .await
        .with_context(|| format!("row-cap killCursors for cursor {}", hit.real_cursor_id))?;
        Ok(())
    }
```

- [ ] **Step 4: Run tests**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: PASS — the no-op case succeeds, the nonzero-id-without-upstream case errors.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB M5 upstream cancellation — killCursors on the session connection, fail closed on failure"
```

---

### Task 6: Integration tests (mongo 7.0 + 8.0) + M5 gate + docs

Prove both cap layers end-to-end against real MongoDB 7.0 and 8.0, then update the docs and pass the milestone gate.

**Files:**
- Modify: `tests/integration_mongo.rs`, `DECISIONS.md`, `README.md`, `CLAUDE.md`

**Interfaces:**
- Consumes: the M5 pieces (Tasks 1–5), the existing `start_env`/`through_proxy`/`root_client`/`read_audit`/`TAGS` harness.
- Produces: the M5 gate evidence.

- [ ] **Step 1: Add an open-cursor probe helper**

Add near the other helpers in `tests/integration_mongo.rs`:

```rust
/// Total server-side open cursors, via `serverStatus` (root connection). Used
/// to prove the proxy's upstream killCursors reclaimed a capped cursor.
async fn open_cursors(root: &mongodb::Client) -> i64 {
    let ss = root
        .database("admin")
        .run_command(doc! {"serverStatus": 1})
        .await
        .expect("serverStatus");
    ss.get_document("metrics")
        .and_then(|m| m.get_document("cursor"))
        .and_then(|c| c.get_document("open"))
        .map(|o| {
            o.get_i64("total")
                .or_else(|_| o.get_i32("total").map(|v| v as i64))
                .unwrap_or(0)
        })
        .unwrap_or(0)
}
```

- [ ] **Step 2: Write the integration tests**

Add to `tests/integration_mongo.rs` (each iterates `for tag in TAGS`):

```rust
#[tokio::test]
async fn m5_runtime_cap_truncates_across_getmore_and_kills_upstream() {
    for tag in TAGS {
        // cap 5; the client supplies its own limit (200) ABOVE the cap, so
        // Layer A leaves it untouched and the RUNTIME layer must truncate
        // across getMore. batch_size 2 forces multiple getMore round-trips.
        let env = start_env(tag, |s| s.max_rows = 5).await;
        let root = root_client(env.db_port).await;
        // 250 seeded "users" already exist from start_env.
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .limit(200)
            .batch_size(2)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            d.expect("doc");
            n += 1;
        }
        assert_eq!(n, 5, "[{tag}] client sees exactly max_rows docs then an exhausted cursor");

        // Corroborating, BEST-EFFORT only (do NOT hard-assert): the server
        // should reclaim the open cursor quickly. `serverStatus` cursor counts
        // are server-global and timing-sensitive, so a slow/contended host can
        // lag them — a hard assert here would flake. The AUTHORITATIVE kill-proof
        // is the audit reason asserted below: `row cap exceeded; upstream
        // canceled` is emitted ONLY if `kill_upstream_cursor` returned Ok (the
        // relay tail bails with a `protocol_violation`, before `audit_statement`,
        // when the kill fails). n == cap above proves the client cursor was zeroed.
        let mut open = -1;
        for _ in 0..20 {
            open = open_cursors(&root).await;
            if open == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if open != 0 {
            eprintln!("[{tag}] note: serverStatus reports {open} open cursor(s) after 2s — best-effort corroboration only; the audit reason below is the authoritative kill-proof");
        }

        // The cap was audited PG/MySQL-style: reason + rows == cap. This is the
        // load-bearing kill-proof (see the note above).
        let events = read_audit(&env).await;
        assert!(
            events.iter().any(|e| e.event == "statement"
                && e.reason.as_deref() == Some("row cap exceeded; upstream canceled")
                && e.rows == Some(5)),
            "[{tag}] a statement must record the row cap with rows == cap, got: {events:?}"
        );
    }
}

#[tokio::test]
async fn m5_read_under_cap_is_untouched() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.max_rows = 1000).await;
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .batch_size(50)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            d.expect("doc");
            n += 1;
        }
        assert_eq!(n, 250, "[{tag}] all docs returned under the cap");
        let events = read_audit(&env).await;
        assert!(
            !events
                .iter()
                .any(|e| e.reason.as_deref() == Some("row cap exceeded; upstream canceled")),
            "[{tag}] no cap event when the read is under the cap"
        );
    }
}

#[tokio::test]
async fn m5_layer_a_injects_limit_on_unbounded_find() {
    for tag in TAGS {
        // cap 10; an UNBOUNDED find (no client limit) is limited server-side by
        // Layer A, so the client gets exactly the cap with no runtime truncation.
        let env = start_env(tag, |s| s.max_rows = 10).await;
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .batch_size(50)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            d.expect("doc");
            n += 1;
        }
        assert_eq!(n, 10, "[{tag}] Layer A limit injection bounds the unbounded find");
        let events = read_audit(&env).await;
        assert!(
            events.iter().any(|e| e.event == "statement"
                && e.kind.as_deref() == Some("find")
                && e.decision.as_deref() == Some("rewritten")
                && e.sql_forwarded.as_deref().map(|s| s.contains("limit")).unwrap_or(false)),
            "[{tag}] the forwarded find must carry the injected limit, got: {events:?}"
        );
    }
}

#[tokio::test]
async fn m5_cap_and_masking_compose() {
    for tag in TAGS {
        // cap 5 + users.email:redact; a client limit(100) forces the runtime
        // cap. Every forwarded doc is masked AND the total is capped.
        let env = start_env(tag, |s| {
            s.max_rows = 5;
            s.masks = vec![agent_shieldr::masking::MaskRule::parse("users.email:redact").unwrap()];
        })
        .await;
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .limit(100)
            .batch_size(2)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            let d = d.expect("doc");
            assert_eq!(d.get_str("email").unwrap(), "[MASKED]", "[{tag}] masked");
            n += 1;
        }
        assert_eq!(n, 5, "[{tag}] capped at max_rows, every forwarded doc masked");
    }
}
```

- [ ] **Step 3: Run integration tests**

Run: `cargo test --test integration_mongo -- --test-threads=1`
Expected: all pass on both images (foreground; iterate on driver/assertion mismatches, never weakening a security assertion). The authoritative kill-proof is the audit assertion (`row cap exceeded; upstream canceled` + `rows == cap`) plus `n == cap` (client cursor zeroed) — NOT the `open_cursors` serverStatus probe, which is best-effort corroboration only (it just `eprintln!`s a note if non-zero, never fails the test). If a genuine engine bug surfaces (e.g. a truncated reply the driver rejects, or a killCursors that errors on a real namespace), report it.

- [ ] **Step 4: Docs**

Append a `## MongoDB engine (M5)` section to `DECISIONS.md` recording:
- **Two-layer caps, PG/MySQL split.** Layer A injects `limit: max_rows` into an unbounded `find` and appends a trailing `{$limit: max_rows}` to an `aggregate` not already bounded by a trailing `$limit <= max_rows`; an existing client bound is left for Layer B. Composed on top of the `maxTimeMS` rewrite (both may rewrite one command). Audited `rewritten`.
- **Only a trailing `$limit` counts as bounded** — an earlier `$limit` can be re-expanded by a later `$unwind`/`$lookup`, so only the last stage is inspected; an above-cap or fractional/non-numeric `$limit` is treated as unbounded (fail closed).
- **Layer B runtime accounting** on the per-cursor `CursorEntry.rows`, fed by a zero-copy `count_batch` (`RawDocument`), across `firstBatch` + every `nextBatch`. Overflow when `total > max_rows`, or `total == max_rows` with a nonzero upstream cursor id (close now, avoid an empty getMore). Applies to Data cursors (find/aggregate/listIndexes); listCollections metadata and inline `count`/`distinct` are not capped.
- **Truncate + close + kill, one parse.** The overflowing batch is truncated to `keep`, the client `cursor.id` forced to 0, and — sharing the M4 parse — masked if a mask plan applies (truncate first, so only forwarded docs are masked/counted). Audit reason `row cap exceeded; upstream canceled`, `rows == cap`.
- **Upstream cancellation on the session's own connection** (the MySQL M5 asymmetry: request-response means the connection is idle post-reply, so no side connection). A single-batch overflow (`cursor.id == 0`) needs no kill. **A failed upstream `killCursors` tears the session down (fail closed)**; `maxTimeMS` + server cursor timeout are the backstop. killCursors targets the cursor's real `cursor.ns`; a collectionless-aggregate namespace that the server refuses to kill therefore fails closed (rare, safe).
- **The layer1-disabled test harness does not cap** (Layer B keys off the classified command name, which is `"unclassified"` when `layer1_enforce == false`); production always enforces layer 1.

Update `README.md`:
- Remove the "row-cap/cursor-accounting layer is not implemented yet (planned as M5)" sentence in the MongoDB section (around line 358) — state that reads are row-capped (Layer A limit injection + runtime cross-batch cap with upstream cursor cancellation).
- Remove the Limitations bullet "MongoDB has no row-cap/cursor-accounting layer yet …" (around line 463).

Update `CLAUDE.md`'s `src/mongo/` note: `cursors.rs` `CursorEntry` now carries a per-cursor row counter; `documents.rs` adds `count_batch` (zero-copy) + `truncate_batch_and_close`; `classify.rs` injects `limit`/`$limit`; `session.rs` enforces the runtime cap and cancels the upstream cursor with `killCursors`.

- [ ] **Step 5: M5 gate**

Run green:

```bash
just lint
cargo test --lib
cargo test --test classifier_mongo
cargo test --test integration_mongo -- --test-threads=1
```

Confirm against the spec's M5 gate ("cap invariants green"): `limit`/`$limit` injection, cross-batch runtime accounting, truncate + upstream `killCursors`, fail-closed kill error path.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "test: MongoDB M5 result-cap integration suite (Layer A limit, runtime cap + upstream kill, cap+mask); docs"
```

---

## Execution notes

- Tasks 1–5 need no Docker; Task 6 needs Docker with `mongo:7.0` + `mongo:8.0` pre-pulled.
- Task order is strict: 1 (config) → 2 (Layer A limit injection) → 3 (Layer B accounting + counter) → 4 (truncation merged into the reply path) → 5 (upstream killCursors) → 6 (integration + docs). Each keeps `cargo test --lib && cargo test --test classifier_mongo` green.
- **The streaming exception is the sharpest constraint, now shared by masking and capping.** Row *counting* is zero-copy (`count_batch` via `RawDocument`); a Data reply that neither overflows nor masks is never `parse_op_msg`'d (it streams verbatim). Only an overflowing and/or masked batch is parsed once — truncate first, then mask — so masking touches (and audits) only the forwarded docs. A reviewer of Task 4 must confirm the `plan.is_empty() && cap.is_none()` gate keeps every under-cap unmasked Data reply on the verbatim path.
- **Layer A composes with `maxTimeMS`, never clobbers it.** `allow_capped` layers `inject_limit` on top of `inject_max_time_ms`'s output; a find/aggregate needing both carries both, command name first. Reviewer of Task 2: confirm `capped.or(timed)` preserves the maxTimeMS injection when a limit is also injected.
- **Fail-closed on a failed upstream `killCursors`** (Task 5, mirroring MySQL M5's side-connection asymmetry rationale): the relay audits `protocol_violation` and bails, placed BEFORE the client write so no capped response is sent while the upstream cursor is unacknowledged. The live-kill success path is integration-only (needs a real server); unit tests cover the no-op (single-batch) and no-upstream-fails-closed cases.
- **M6 (polish) is next**: README/ARCHITECTURE per-engine sections, DECISIONS consolidation, `check`/`init` engine-awareness, `scripts/demo-mongo.sh`, the four-database CI matrix, and the musl build — completing MongoDB parity (M1–M6).

## Execution Handoff

Plan complete and saved to `docs/superpowers/plans/2026-07-17-mongodb-m5-result-caps.md`. Two execution options:

**1. Subagent-Driven (recommended)** — I dispatch a fresh subagent per task, review between tasks, fast iteration.

**2. Inline Execution** — Execute tasks in this session using executing-plans, batch execution with checkpoints.

Which approach?
