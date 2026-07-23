# MongoDB M4 (Field Masking) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mask sensitive fields in MongoDB result documents on the wire — a `--mask users.email:email` rule replaces the `email` field's value in every `find`/`aggregate` reply (and its `getMore` continuations) at any nesting depth, reusing the shared masking strategies, with non-string values degraded to `null` and unmasked traffic still streamed byte-for-byte.

**Architecture:** Masking requires parsing and re-encoding a reply document, which materializes its result batch — the deliberate, documented exception to M3's no-buffering rule ("only replies with a masked field are frame-rewritten"). It is gated: the reply's namespace (`cursor.ns`) is read streaming-safe via `bson::RawDocument`, the applicable rule set is resolved (collection-scoped rules + `*.field` wildcards + view sources + `$lookup` references), and the full parse + field rewrite happens only when that set is non-empty. The resolved rule set is stored on the `CursorEntry` (its M4 mask-context) so `getMore` `nextBatch` batches mask identically without re-resolving. Field masking is a recursive BSON walk (subdocuments + arrays); a string value takes the shared strategy output, any non-string value degrades to `null`.

**Tech Stack:** Rust, tokio, `bson` (codec). No new dependencies — reuses `src/masking.rs` (`MaskRule`, `apply_strategy`) and the M3 `documents.rs`/`cursors.rs` machinery.

**Spec:** `docs/superpowers/specs/2026-07-15-mongodb-support-design.md` (the M4 milestone + the "Masking (mongo/documents, mongo/catalog)" section). M1-M3 are complete and merged (`src/mongo/`). Mirror the MySQL M4 masking (`src/mysql/columns.rs` view catalog + `src/mysql/resultset.rs` row rewrite + degradation) where the patterns transfer.

## Global Constraints

- Masking is **field-name based on reply BSON** — no OID/catalog layer. A rule's field name matches at **any nesting depth**, inside subdocuments and arrays of subdocuments. `*.field` rules apply to every reply; collection-scoped `[db.]collection.field` rules apply when the reply's namespace (or its resolved view source) matches.
- **The reusable strategy code is `crate::masking::{MaskRule, Strategy, apply_strategy}`** — unchanged. `apply_strategy(strategy, &[u8]) -> Option<Vec<u8>>` returns `None` for the `Null` strategy (→ BSON `null`) and `Some(bytes)` otherwise, deterministic per value (join-safe).
- **Value handling:** a matched **string** BSON value takes the strategy output (or BSON `null` for the `Null` strategy). A matched **non-string** BSON value (int32/64, double, decimal128, date, ObjectId, binary, bool, document, array) degrades to BSON `null`, audited `degraded_to_null`. A BSON `null` stays `null` (not counted).
- **Streaming exception, gated:** with mask rules configured, read `cursor.ns` via `bson::RawDocument` (never materializing the batch); resolve applicable rules; only full-parse + rewrite + re-encode when the set is non-empty. `masks.is_empty()`, or an empty resolved set, → stream the reply byte-for-byte (the M3 verbatim path). Any reviewer of the reply path must confirm no `parse_op_msg` runs on a Data reply whose resolved rule set is empty.
- **Fail closed:** a view the catalog cannot resolve gets its rules applied **by field name document-wide** (`masked_by_name`), never left unexamined. An unknown namespace triggers at most **one** between-commands catalog refresh per session (PG/MySQL parity). A reply that must be masked but cannot be parsed (deny/mask active) tears the session down (the M3 fail-closed posture).
- **`$lookup` provenance is not tracked** — a pipeline referencing a mask-ruled collection via `$lookup`/`$graphLookup`/`$unionWith`/`aggregate.from` at any depth applies that rule's field masking **document-wide** to the entire reply. Over-masking is chosen over any bypass.
- The `getMore` known-id policy, deny-collections filtering, and single-audit-per-relay invariant (M2/M3) must all still hold. Masking composes with deny-filtering: a `listCollections` reply is deny-filtered, a `find`/`aggregate` reply is masked — different commands, at most one rewrite applies.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.
- Keep the full suite green at every commit: `cargo test --lib && cargo test --test classifier_mongo` (no Docker) for Tasks 1-6; Task 7 adds `cargo test --test integration_mongo -- --test-threads=1` (Docker, `mongo:7.0` + `mongo:8.0` pre-pulled). **Run the FULL `cargo test --lib`, not filtered subsets.**
- Conventional commits (`feat:`/`fix:`/`test:`/`docs:`). NEVER add AI/Claude attribution lines.
- M4 scope fence: the runtime row cap / cursor row accounting stays out (M5); this milestone adds masking only. `maxTimeMS` (M2) and deny-collections (M2) are unchanged.

---

### Task 1: Lift the mask config fence for MongoDB

**Files:**
- Modify: `src/config.rs` (remove the MongoDB `--mask` bail)

**Interfaces:**
- Consumes: existing `resolve()`, `Settings.masks: Vec<MaskRule>` (already parsed for all engines).
- Produces: a MongoDB upstream with `--mask` rules now resolves to `Settings` with `masks` populated (was a startup error). `Shared` already exposes `settings.masks`; no new field needed here.

- [ ] **Step 1: Write the failing test**

Append to the `#[cfg(test)] mod tests` in `src/config.rs`:

```rust
#[test]
fn mongo_mask_is_now_accepted() {
    // M4 lifts the M4-milestone mask fence for MongoDB.
    let mut args = RunArgs {
        upstream: Some("mongodb://u:p@h/app".into()),
        ..RunArgs::default()
    };
    args.mask = vec!["users.email:email".into()];
    let settings = resolve(&args).expect("--mask must be accepted for mongodb in M4");
    assert_eq!(settings.engine, Engine::MongoDb);
    assert_eq!(settings.masks.len(), 1);
    assert_eq!(settings.masks[0].column, "email");
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib config::tests::mongo_mask_is_now_accepted`
Expected: FAIL — `resolve` bails with the "field masking for MongoDB is not implemented yet (spec milestone M4)" message.

- [ ] **Step 3: Implement**

In `src/config.rs` `resolve()`, delete the MongoDB `--mask` bail. The `if engine == Engine::MongoDb { … }` block currently contains the masks bail and the result-caps `tracing::warn!`. Remove only the masks bail, leaving:

```rust
if engine == Engine::MongoDb {
    tracing::warn!("MongoDB engine: result caps are not enforced yet (spec milestone M5)");
}
```

(If the block would become just the warn, that is correct — keep it. Do NOT touch the PG/MySQL mask handling or the `--allow-copy-to` fence.)

- [ ] **Step 4: Verify**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: new test PASS, everything else green.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: accept --mask for MongoDB (lift the M4 config fence)"
```

---

### Task 2: Field-masking core — recursive BSON document rewrite (`documents.rs`)

The pure engine: given a resolved plan (field name → strategy), walk a BSON document at any depth, mask string values, degrade non-string values to `null`, and count what was masked for the audit.

**Files:**
- Modify: `src/mongo/documents.rs`

**Interfaces:**
- Consumes: `crate::masking::{Strategy, apply_strategy}`, `bson::{Bson, Document}`.
- Produces:
  - `#[derive(Debug, Clone, Default)] pub struct documents::MaskPlan { rules: Vec<(String, Strategy)> }` — resolved (field-name-lowercased, strategy) pairs in priority order (first match wins). `pub fn is_empty(&self) -> bool`, `pub fn push(&mut self, field: &str, s: Strategy)`, `pub fn strategy_for(&self, field: &str) -> Option<Strategy>` (case-insensitive; first matching rule).
  - `#[derive(Debug, Default)] pub struct documents::MaskCounts(pub std::collections::BTreeMap<String, MaskFieldCount>)` and `#[derive(Debug, Default, Clone)] pub struct MaskFieldCount { pub strategy: &'static str, pub masked: u64, pub degraded: u64 }` — per-field tallies for audit (BTreeMap for stable ordering).
  - `pub fn documents::mask_document(doc: &mut Document, plan: &MaskPlan, counts: &mut MaskCounts)` — masks in place, recursing into subdocuments and arrays of subdocuments; a matched string → strategy output (or `null` for `Null`); a matched non-string → `null` (degraded); a matched `null` stays `null` (uncounted). A matched field's value is NOT recursed into (it is replaced).

- [ ] **Step 1: Write the failing tests**

Add to `src/mongo/documents.rs`'s tests module:

```rust
    use crate::masking::Strategy;

    fn plan(rules: &[(&str, Strategy)]) -> MaskPlan {
        let mut p = MaskPlan::default();
        for (f, s) in rules {
            p.push(f, *s);
        }
        p
    }

    #[test]
    fn masks_top_level_string_field() {
        let mut d = doc! {"_id": 1i32, "email": "alice@example.com", "name": "Alice"};
        let mut counts = MaskCounts::default();
        mask_document(&mut d, &plan(&[("email", Strategy::Redact)]), &mut counts);
        assert_eq!(d.get_str("email").unwrap(), "[MASKED]");
        assert_eq!(d.get_str("name").unwrap(), "Alice"); // untouched
        assert_eq!(d.get_i32("_id").unwrap(), 1);
        assert_eq!(counts.0.get("email").unwrap().masked, 1);
    }

    #[test]
    fn null_strategy_sets_bson_null_and_bson_null_stays() {
        let mut d = doc! {"email": "x", "already": Bson::Null};
        let mut counts = MaskCounts::default();
        mask_document(&mut d, &plan(&[("email", Strategy::Null), ("already", Strategy::Redact)]), &mut counts);
        assert_eq!(d.get("email"), Some(&Bson::Null));   // Null strategy → null
        assert_eq!(d.get("already"), Some(&Bson::Null));  // was null, stays null
        assert_eq!(counts.0.get("email").unwrap().masked, 1);
        assert!(counts.0.get("already").map(|c| c.masked).unwrap_or(0) == 0); // null not counted
    }

    #[test]
    fn non_string_matched_field_degrades_to_null() {
        // ssn is an int, ObjectId, date, subdoc, array — all degrade to null.
        let mut d = doc! {
            "ssn": 123456789i64,
            "when": bson::DateTime::from_millis(0),
            "profile": {"inner": "x"},
            "tags": ["a", "b"],
        };
        let mut counts = MaskCounts::default();
        let p = plan(&[("ssn", Strategy::Partial), ("when", Strategy::Redact),
                       ("profile", Strategy::Redact), ("tags", Strategy::Redact)]);
        mask_document(&mut d, &p, &mut counts);
        assert_eq!(d.get("ssn"), Some(&Bson::Null));
        assert_eq!(d.get("when"), Some(&Bson::Null));
        assert_eq!(d.get("profile"), Some(&Bson::Null)); // whole subdoc degraded, not recursed
        assert_eq!(d.get("tags"), Some(&Bson::Null));
        assert_eq!(counts.0.get("ssn").unwrap().degraded, 1);
        assert_eq!(counts.0.get("profile").unwrap().degraded, 1);
    }

    #[test]
    fn masks_nested_and_array_fields_at_any_depth() {
        let mut d = doc! {
            "user": {"email": "a@b.com", "meta": {"email": "c@d.com"}},
            "contacts": [ {"email": "e@f.com"}, {"email": "g@h.com"} ],
        };
        let mut counts = MaskCounts::default();
        mask_document(&mut d, &plan(&[("email", Strategy::Redact)]), &mut counts);
        assert_eq!(d.get_document("user").unwrap().get_str("email").unwrap(), "[MASKED]");
        assert_eq!(d.get_document("user").unwrap().get_document("meta").unwrap().get_str("email").unwrap(), "[MASKED]");
        let contacts = d.get_array("contacts").unwrap();
        assert_eq!(contacts[0].as_document().unwrap().get_str("email").unwrap(), "[MASKED]");
        assert_eq!(contacts[1].as_document().unwrap().get_str("email").unwrap(), "[MASKED]");
        assert_eq!(counts.0.get("email").unwrap().masked, 4);
    }

    #[test]
    fn email_strategy_is_deterministic_and_join_safe() {
        let mut a = doc! {"email": "x@y.com"};
        let mut b = doc! {"email": "x@y.com"};
        let mut c = MaskCounts::default();
        mask_document(&mut a, &plan(&[("email", Strategy::Email)]), &mut c);
        mask_document(&mut b, &plan(&[("email", Strategy::Email)]), &mut MaskCounts::default());
        assert_eq!(a.get_str("email").unwrap(), b.get_str("email").unwrap());
        assert!(a.get_str("email").unwrap().ends_with("@masked.local"));
    }

    #[test]
    fn strategy_for_is_case_insensitive_first_match() {
        let p = plan(&[("Email", Strategy::Email), ("email", Strategy::Redact)]);
        assert_eq!(p.strategy_for("EMAIL"), Some(Strategy::Email)); // first match wins
        assert_eq!(p.strategy_for("other"), None);
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::documents`
Expected: COMPILE ERROR — `MaskPlan`/`MaskCounts`/`mask_document` missing.

- [ ] **Step 3: Implement**

In `src/mongo/documents.rs` add (above the tests):

```rust
use crate::masking::{apply_strategy, Strategy};
use std::collections::BTreeMap;

/// A resolved masking plan for one reply/cursor: (field-name-lowercased,
/// strategy) pairs in priority order (collection-scoped rules before
/// wildcards). The first pair whose field matches applies.
#[derive(Debug, Clone, Default)]
pub struct MaskPlan {
    rules: Vec<(String, Strategy)>,
}

impl MaskPlan {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn push(&mut self, field: &str, strategy: Strategy) {
        self.rules.push((field.to_ascii_lowercase(), strategy));
    }

    /// The strategy for a field name (case-insensitive), first match wins.
    pub fn strategy_for(&self, field: &str) -> Option<Strategy> {
        let lc = field.to_ascii_lowercase();
        self.rules.iter().find(|(f, _)| *f == lc).map(|(_, s)| *s)
    }
}

#[derive(Debug, Default, Clone)]
pub struct MaskFieldCount {
    pub strategy: &'static str,
    pub masked: u64,
    pub degraded: u64,
}

/// Per-field masking tallies for the audit trail. Keyed by field name
/// (BTreeMap for stable audit ordering).
#[derive(Debug, Default)]
pub struct MaskCounts(pub BTreeMap<String, MaskFieldCount>);

impl MaskCounts {
    fn record(&mut self, field: &str, strategy: Strategy, degraded: bool) {
        let e = self.0.entry(field.to_string()).or_default();
        e.strategy = strategy.name();
        if degraded {
            e.degraded += 1;
        } else {
            e.masked += 1;
        }
    }
}

/// Masks matching fields in `doc` in place, recursing into subdocuments and
/// arrays of subdocuments. A matched string → strategy output (or BSON null
/// for the Null strategy); a matched non-string → BSON null (degraded); a
/// matched BSON null stays null (uncounted). A matched field's value is
/// replaced, not recursed into.
pub fn mask_document(doc: &mut Document, plan: &MaskPlan, counts: &mut MaskCounts) {
    if plan.is_empty() {
        return;
    }
    for (key, value) in doc.iter_mut() {
        if let Some(strategy) = plan.strategy_for(key) {
            mask_value(value, strategy, key, counts);
        } else {
            match value {
                Bson::Document(d) => mask_document(d, plan, counts),
                Bson::Array(items) => {
                    for item in items.iter_mut() {
                        if let Bson::Document(d) = item {
                            mask_document(d, plan, counts);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn mask_value(value: &mut Bson, strategy: Strategy, key: &str, counts: &mut MaskCounts) {
    match value {
        Bson::Null => {} // stays null, uncounted
        Bson::String(s) => {
            *value = match apply_strategy(strategy, s.as_bytes()) {
                Some(bytes) => Bson::String(String::from_utf8_lossy(&bytes).into_owned()),
                None => Bson::Null,
            };
            counts.record(key, strategy, false);
        }
        _ => {
            *value = Bson::Null;
            counts.record(key, strategy, true);
        }
    }
}
```

API note: `bson::Document::iter_mut()` yields `(&String, &mut Bson)` in bson 2.x; `Bson::Array` is `Vec<Bson>`. If `iter_mut` on the pinned version differs, adapt the traversal but keep the in-place semantics.

- [ ] **Step 4: Run tests**

Run: `cargo test --lib mongo::documents && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB field-masking core (recursive BSON rewrite, degrade non-string to null)"
```

---

### Task 3: Namespace extraction + applicable-rule resolution

Given a reply's namespace (streaming-safe from `cursor.ns`) and the configured mask rules, resolve the `MaskPlan` — the fields to mask for that collection. Views and `$lookup` refinements come in Tasks 5-6; this task handles collection-scoped rules + `*.field` wildcards.

**Files:**
- Modify: `src/mongo/documents.rs`

**Interfaces:**
- Consumes: `crate::masking::MaskRule`, `MaskPlan` (Task 2), `wire::Message`.
- Produces:
  - `pub fn documents::extract_ns(reply: &Message) -> Option<(String, String)>` — the reply's `cursor.ns` split into `(db, collection)` via a zero-copy `RawDocument` scan (never materializing the batch). `None` for an inline reply / no `ns` / a malformed value. `ns` is `"db.collection"`; a `"db.$cmd.aggregate"` collectionless form yields `("db", "$cmd.aggregate")` (matched only by `*.field` rules, never a concrete collection rule).
  - `pub fn documents::plan_for_collection(masks: &[MaskRule], db: &str, collection: &str) -> MaskPlan` — collection-scoped rules (`matches_column(db, collection, <its own column>)`) first, then `*.field` wildcard rules (table `None`), in that priority order.

- [ ] **Step 1: Write the failing tests**

Add to `src/mongo/documents.rs` tests:

```rust
    use crate::masking::MaskRule;

    #[test]
    fn extract_ns_reads_db_and_collection() {
        let reply = doc! {
            "cursor": {"id": 1i64, "ns": "app.users", "firstBatch": [{"x": 1}]},
            "ok": 1.0,
        };
        assert_eq!(extract_ns(&msg(build_op_msg(1, 0, &reply))), Some(("app".into(), "users".into())));
        // collectionless aggregate
        let agg = doc! {"cursor": {"id": 1i64, "ns": "app.$cmd.aggregate", "firstBatch": []}, "ok": 1.0};
        assert_eq!(extract_ns(&msg(build_op_msg(1, 0, &agg))), Some(("app".into(), "$cmd.aggregate".into())));
        // no cursor / no ns
        assert_eq!(extract_ns(&msg(build_op_msg(1, 0, &doc! {"n": 1i32, "ok": 1.0}))), None);
    }

    #[test]
    fn plan_for_collection_scopes_and_wildcards() {
        let masks = vec![
            MaskRule::parse("app.users.email:email").unwrap(),
            MaskRule::parse("*.ssn:partial").unwrap(),
            MaskRule::parse("other.orders.total:redact").unwrap(),
        ];
        // users in app: the app.users.email rule + the *.ssn wildcard apply;
        // the other.orders rule does not.
        let p = plan_for_collection(&masks, "app", "users");
        assert_eq!(p.strategy_for("email"), Some(Strategy::Email));
        assert_eq!(p.strategy_for("ssn"), Some(Strategy::Partial));
        assert_eq!(p.strategy_for("total"), None);
        // a different collection in app: only the *.ssn wildcard applies.
        let p2 = plan_for_collection(&masks, "app", "logs");
        assert!(p2.strategy_for("email").is_none());
        assert_eq!(p2.strategy_for("ssn"), Some(Strategy::Partial));
        // no rules at all → empty plan
        assert!(plan_for_collection(&[], "app", "users").is_empty());
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::documents::tests::extract_ns_reads_db_and_collection mongo::documents::tests::plan_for_collection_scopes_and_wildcards`
Expected: COMPILE ERROR — `extract_ns`/`plan_for_collection` missing.

- [ ] **Step 3: Implement**

```rust
/// The reply's `cursor.ns` as `(db, collection)`, read WITHOUT materializing
/// the batch (zero-copy RawDocument). `None` for an inline reply, no ns, or a
/// value with no `.` separator.
pub fn extract_ns(reply: &Message) -> Option<(String, String)> {
    let doc_bytes = op_msg_kind0_slice(reply)?;
    let raw = bson::RawDocument::from_bytes(doc_bytes).ok()?;
    let cursor = raw.get("cursor").ok().flatten()?.as_document().ok()?;
    let ns = cursor.get("ns").ok().flatten()?.as_str().ok()?;
    let (db, coll) = ns.split_once('.')?;
    Some((db.to_string(), coll.to_string()))
}

/// The masking plan for a `(db, collection)` reply: collection-scoped rules
/// first (highest priority), then `*.field` wildcard rules. A rule is
/// collection-scoped iff it names a table; it matches via `matches_column`.
pub fn plan_for_collection(masks: &[MaskRule], db: &str, collection: &str) -> MaskPlan {
    let mut plan = MaskPlan::default();
    // Collection-scoped rules first (they win over wildcards on the same field).
    for rule in masks {
        if rule.table.is_some() && rule.matches_column(db, collection, &rule.column) {
            plan.push(&rule.column, rule.strategy);
        }
    }
    // Then `*.field` wildcard rules (table = None → apply to every collection).
    for rule in masks {
        if rule.table.is_none() {
            plan.push(&rule.column, rule.strategy);
        }
    }
    plan
}
```

Note: `matches_column(db, collection, &rule.column)` — passing the rule's own column asserts "does this rule, with its schema/table qualifiers, apply to this collection?" (the column always self-matches; the schema/table qualifiers do the scoping). This reuses the shared matcher without a new method.

API note: `RawBsonRef::as_str()` returns `Result<&str, _>` in bson 2.x; adjust the accessor to the pinned API but keep it zero-copy (no batch materialization).

- [ ] **Step 4: Run tests**

Run: `cargo test --lib mongo::documents && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB namespace extraction (streaming-safe) + collection/wildcard mask-rule resolution"
```

---

### Task 4: Reply masking + streaming-exception gating + cursor mask-context

Wire masking into the session relay: for a `find`/`aggregate` reply with mask rules configured, read the namespace streaming-safe, resolve the plan, and — only if non-empty — full-parse, mask `firstBatch`, re-encode, audit. Store the plan on the `CursorEntry` so `getMore` `nextBatch` batches mask identically. Unmasked replies stay verbatim.

**Files:**
- Modify: `src/mongo/cursors.rs` (`CursorEntry` gains a mask-context), `src/mongo/proxy/session.rs` (reply-path masking)

**Interfaces:**
- Consumes: `documents::{extract_ns, plan_for_collection, mask_document, MaskPlan, MaskCounts}` (Tasks 2-3), `cursors::CursorEntry`, `parse_op_msg`/`build_op_msg`.
- Produces:
  - `CursorEntry` gains `pub mask: documents::MaskPlan` (empty = no masking for this cursor's batches).
  - Session masks a Data reply's `firstBatch`/`nextBatch` when the plan is non-empty; audits a `masked` statement carrying the per-field counts.

- [ ] **Step 1: Write the failing tests**

Add to `src/mongo/proxy/session.rs` tests — a direct test of the reply-masking decision (the session's tests build `Session` directly, per M3):

```rust
    #[test]
    fn data_reply_is_masked_when_a_rule_matches() {
        // find on app.users with a users.email:redact rule → firstBatch masked.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks(audit, vec!["users.email:redact".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-mask",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [{"_id": 1i32, "email": "a@b.com"}]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        let out = session.masked_reply_frame("find", "app", &doc!{"find":"users"}, 7, &reply)
            .expect("mask ok")
            .expect("a rewritten frame");
        let parsed = crate::mongo::wire::parse_op_msg(&out).unwrap().doc;
        let batch = parsed.get_document("cursor").unwrap().get_array("firstBatch").unwrap();
        assert_eq!(batch[0].as_document().unwrap().get_str("email").unwrap(), "[MASKED]");
    }

    #[test]
    fn data_reply_streams_verbatim_when_no_rule_matches() {
        // find on app.logs with a users.email rule → no applicable rule → None (verbatim).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks(audit, vec!["users.email:redact".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-nomask",
        );
        let reply_doc = doc! {"cursor": {"id": 0i64, "ns": "app.logs",
                              "firstBatch": [{"email": "a@b.com"}]}, "ok": 1.0};
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        assert!(session.masked_reply_frame("find", "app", &doc!{"find":"logs"}, 7, &reply)
            .unwrap().is_none(), "no applicable rule → verbatim");
    }
```

Add the `test_shared_with_masks(audit, masks: Vec<String>)` helper to the tests module (clone `test_shared` but set `settings.masks` by parsing the strings via `crate::masking::MaskRule::parse`, and leave `deny` empty). Reuse the `message_from` helper (added in M3's Task 4 tests).

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::proxy::session::tests::data_reply_is_masked_when_a_rule_matches`
Expected: COMPILE ERROR — `masked_reply_frame` missing.

- [ ] **Step 3: Implement**

In `src/mongo/cursors.rs`, add the mask-context to `CursorEntry`:

```rust
#[derive(Debug, Clone)]
pub struct CursorEntry {
    pub db: String,
    pub kind: CursorKind,
    /// M4: the resolved masking plan for this Data cursor's batches (empty for
    /// listCollections cursors and for Data cursors no rule applies to). A
    /// getMore reuses this so continuation batches mask identically to the
    /// first batch, without re-resolving the namespace.
    pub mask: crate::mongo::documents::MaskPlan,
}
```

Fix the two existing `CursorEntry { db, kind }` construction sites (in `session.rs`'s `account_cursor` and `filtered_reply_frame` listCollections branch, and any test) to add `mask: <plan>`. For the listCollections branch use `mask: crate::mongo::documents::MaskPlan::default()`; for `account_cursor` (Data cursors) compute the plan from the reply's ns (see below).

In `src/mongo/proxy/session.rs`, add `masked_reply_frame` — the masking analog of `filtered_reply_frame`, gated and streaming-safe:

```rust
/// Decides the outbound frame for field masking of a Data-cursor reply,
/// fail-closed and streaming-gated. `Ok(Some(frame))`: send this masked frame.
/// `Ok(None)`: forward the reply verbatim (no masks configured, no applicable
/// rule, or the command produces no maskable batch). `Err`: the reply had an
/// applicable mask plan but could not be parsed — the caller must fail closed.
///
/// The namespace is read streaming-safe (RawDocument) BEFORE any full parse, so
/// a Data reply with no applicable rule is never materialized.
fn masked_reply_frame(
    &mut self,
    command: &str,
    _db: &str,
    doc: &bson::Document,
    request_id: i32,
    reply: &Message,
) -> Result<Option<bytes::Bytes>> {
    use crate::mongo::documents;
    if self.shared.settings.masks.is_empty() {
        return Ok(None);
    }
    // Determine the plan for this reply. find/aggregate/listIndexes: resolve
    // from the reply's own ns. getMore: reuse the cursor's stored plan.
    let plan = match command {
        "find" | "aggregate" | "listIndexes" => {
            let Some((ns_db, coll)) = documents::extract_ns(reply) else {
                return Ok(None); // inline / no cursor ns → nothing to mask
            };
            documents::plan_for_collection(&self.shared.settings.masks, &ns_db, &coll)
        }
        "getMore" => {
            let Ok(cid) = doc.get_i64("getMore") else {
                return Ok(None);
            };
            match self.cursors.get(cid) {
                Some(entry) if !entry.mask.is_empty() => entry.mask.clone(),
                _ => return Ok(None), // untracked, or a cursor with no masking
            }
        }
        _ => return Ok(None),
    };
    if plan.is_empty() {
        return Ok(None); // gated: no full parse for an unmasked Data reply
    }
    // Applicable rules exist → the documented streaming exception: parse +
    // mask + re-encode. A parse failure with masking active fails closed.
    let parsed = parse_op_msg(reply)
        .map_err(|e| anyhow::anyhow!("masked reply parse failed with mask rules active: {e}"))?;
    let mut new_doc = parsed.doc;
    let mut counts = documents::MaskCounts::default();
    // Mask whichever batch is present.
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
    self.emit_mask_audit(command, &counts);
    Ok(Some(build_op_msg(0, request_id, &new_doc)))
}
```

Add `emit_mask_audit` (a `masked` statement event carrying the per-field counts as `AuditEvent.masked`):

```rust
fn emit_mask_audit(&self, command: &str, counts: &crate::mongo::documents::MaskCounts) {
    if counts.0.is_empty() {
        return;
    }
    let masked: Vec<crate::audit::MaskedColumn> = counts
        .0
        .iter()
        .map(|(field, c)| crate::audit::MaskedColumn {
            column: field.clone(),
            strategy: if c.degraded > 0 && c.masked == 0 {
                format!("{} (degraded_to_null: non-string)", c.strategy)
            } else {
                c.strategy.to_string()
            },
            fields: c.masked + c.degraded,
        })
        .collect();
    let mut ev = crate::audit::AuditEvent::base(&self.session_id, "statement");
    ev.engine = Some("mongodb".into());
    ev.kind = Some(command.to_string());
    ev.masked = Some(masked);
    self.shared.audit.emit(ev);
}
```

Wire `masked_reply_frame` into `relay`'s reply tail alongside `filtered_reply_frame`. The reply-decision precedence: try deny-filtering first (listCollections), then masking (Data). They are mutually exclusive by command, so:

```rust
    // ... after the moreToCome-reply guard + account_cursor + exhausted_getmore_id compute ...
    let outbound = match self.filtered_reply_frame(command, db, doc, msg.request_id, &reply) {
        Ok(Some(f)) => Some(f),                        // listCollections deny-filter applied
        Ok(None) => self.masked_reply_frame(command, db, doc, msg.request_id, &reply)?, // masking (or None)
        Err(e) => {
            self.audit_violation(&e.to_string());
            bail!("{e}");
        }
    };
    match outbound {
        Some(frame) => {
            self.writer.write_frame(&frame).await?;
            self.audit_statement(command, db, doc, RelayOutcome { decision, reason: None,
                duration_ms: started.elapsed().as_millis() as u64, forwarded: rewrite.as_ref() });
        }
        None => {
            self.writer.forward(&reply).await?;
            self.audit_statement(command, db, doc, RelayOutcome { decision, reason: None,
                duration_ms: started.elapsed().as_millis() as u64, forwarded: rewrite.as_ref() });
        }
    }
    if let Some(id) = exhausted_getmore_id { self.cursors.remove(id); }
    Ok(())
```

(Adapt to the exact current shape of `relay`'s tail — the invariant is: exactly one `audit_statement` on the non-error path, `audit_violation` + bail on a mask/deny parse failure. `masked_reply_frame`'s own `emit_mask_audit` emits a SEPARATE `masked` statement event; that is intentional and additive — the `masked` event records what was masked, the normal `audit_statement` records the command. Confirm this double emission is acceptable, or fold the mask counts into the single `audit_statement` via `RelayOutcome`; the plan's Task 7 reconciles the exact audit shape. For this task, the separate `masked` event is fine.)

In `account_cursor`, compute and store the Data cursor's mask plan so getMore can reuse it:

```rust
fn account_cursor(&mut self, command: &str, db: &str, reply: &Message) {
    use crate::mongo::cursors::{cursor_kind_for, CursorEntry};
    if let Some(kind) = cursor_kind_for(command) {
        if let Some(cid) = crate::mongo::documents::extract_cursor_id(reply) {
            let mask = if kind == crate::mongo::cursors::CursorKind::Data
                && !self.shared.settings.masks.is_empty()
            {
                crate::mongo::documents::extract_ns(reply)
                    .map(|(ns_db, coll)| {
                        crate::mongo::documents::plan_for_collection(&self.shared.settings.masks, &ns_db, &coll)
                    })
                    .unwrap_or_default()
            } else {
                crate::mongo::documents::MaskPlan::default()
            };
            self.cursors.register(cid, CursorEntry { db: db.to_string(), kind, mask });
        }
    }
}
```

- [ ] **Step 4: Run tests**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: green (existing M2/M3 behavior preserved; masking added).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB reply field masking (streaming-gated) + cursor mask-context for getMore batches"
```

---

### Task 5: View resolution — mask through views (`catalog.rs`)

A `find`/`aggregate` on a **view** reports the view's namespace, but its documents come from the view's source collection. Snapshot view definitions at preflight (`listCollections` `type:"view"`, `viewOn`), resolve view → source transitively (hop cap), and apply the source collection's rules to view-namespace replies. A view the catalog can't resolve gets its rules applied by field name document-wide (fail closed).

**Files:**
- Create: `src/mongo/catalog.rs`
- Modify: `src/mongo/mod.rs` (`pub mod catalog;`), `src/mongo/proxy/mod.rs` (`Shared` gains a `catalog`; built at preflight), `src/mongo/proxy/preflight.rs` (snapshot views), `src/mongo/documents.rs` (`plan_for_collection` consults the catalog)

**Interfaces:**
- Consumes: `listCollections` reply parsing (a small metadata batch — full parse is fine), `MaskRule`.
- Produces:
  - `ViewCatalog` tracks two things from a `listCollections` snapshot: `views: HashMap<(db,view), (db,source)>` (resolved transitively) AND `known: HashSet<(db,name)>` of **every** relation seen (collections + views). The `known` set is what makes the miss fail-closed: a namespace absent from it is a relation created after preflight, so it is masked **by name** (over-mask) rather than trusted as a plain collection.
  - `pub fn catalog::ViewCatalog::from_list_collections(db: &str, reply: &bson::Document) -> (Vec<((String,String),(String,String))>, Vec<(String,String)>)` — returns `(view→viewOn pairs, all relation keys)` from a listCollections batch (view pairs from `type=="view"` entries; relation keys from every entry's `name`).
  - `pub fn ViewCatalog::insert_view(&mut self, view: Key, source: Key)`, `pub fn insert_known(&mut self, rel: Key)`, `pub fn finalize(&mut self)` (flatten view chains), `pub fn resolve(&self, db, collection) -> Option<Key>` (view source or None), `pub fn is_known(&self, db, collection) -> bool`.
  - `documents::plan_for_collection` grows a `catalog: &ViewCatalog` argument with three cases: (1) a **known view** → resolve to the source and use the source's rules; (2) a **known plain collection** → its own collection-scoped rules + wildcards; (3) an **unknown namespace** (not in `known` — a relation created post-preflight, possibly a view) → **fail-closed `plan_by_name`**: every mask rule's field, masked document-wide. `pub fn documents::plan_by_name(masks: &[MaskRule]) -> MaskPlan` builds case 3.

- [ ] **Step 1: Write the failing tests**

Create `src/mongo/catalog.rs` with tests:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    #[test]
    fn resolves_view_to_source_transitively_and_tracks_known() {
        let mut cat = ViewCatalog::default();
        // active_users → users ; recent_active → active_users
        let (views, rels) = ViewCatalog::from_list_collections("app", &doc! {
            "cursor": {"id": 0i64, "firstBatch": [
                {"name": "active_users", "type": "view", "options": {"viewOn": "users"}},
                {"name": "recent_active", "type": "view", "options": {"viewOn": "active_users"}},
                {"name": "users", "type": "collection"},
            ]},
        });
        for (v, src) in views {
            cat.insert_view(v, src);
        }
        for r in rels {
            cat.insert_known(r);
        }
        cat.finalize();
        assert_eq!(cat.resolve("app", "active_users"), Some(("app".into(), "users".into())));
        assert_eq!(cat.resolve("app", "recent_active"), Some(("app".into(), "users".into())));
        assert_eq!(cat.resolve("app", "users"), None); // plain collection, not a view
        // known-relation tracking: all three are known; an unseen one is not.
        assert!(cat.is_known("app", "users"));
        assert!(cat.is_known("app", "active_users"));
        assert!(!cat.is_known("app", "created_after_startup"));
    }
}
```

(Design `ViewCatalog` with `insert((db,view),(db,src))` raw pairs, then a `finalize()` that flattens each chain to its ultimate source with a 4-hop cap. `from_list_collections` returns the raw `(view,viewOn)` pairs; the catalog stores db-qualified keys.)

Add to `src/mongo/documents.rs` tests (the catalog-aware plan):

```rust
    #[test]
    fn plan_resolves_view_source_rules() {
        use crate::mongo::catalog::ViewCatalog;
        let mut cat = ViewCatalog::default();
        cat.insert(("app".into(), "active_users".into()), ("app".into(), "users".into()));
        cat.finalize();
        let masks = vec![MaskRule::parse("app.users.email:redact").unwrap()];
        // A query on the VIEW active_users masks users.email (the source rule).
        let p = plan_for_collection(&masks, "app", "active_users", &cat);
        assert_eq!(p.strategy_for("email"), Some(Strategy::Redact));
        // A plain collection is unaffected by the catalog.
        let p2 = plan_for_collection(&masks, "app", "users", &cat);
        assert_eq!(p2.strategy_for("email"), Some(Strategy::Redact));
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::catalog mongo::documents::tests::plan_resolves_view_source_rules`
Expected: COMPILE ERROR — `ViewCatalog` / the new `plan_for_collection` arg missing.

- [ ] **Step 3: Implement**

Create `src/mongo/catalog.rs`:

```rust
//! View catalog for masking: a view reports its own namespace in replies, so a
//! rule scoped to the source collection wouldn't match. At preflight (and on a
//! one-time refresh) agent-shieldr snapshots `listCollections` (`type: "view"` +
//! `options.viewOn`, and every relation name) and resolves view → source
//! collection transitively, so a query on a view masks the source's fields.
//! Mirrors the PG/MySQL view-catalog resolvers. A namespace ABSENT from the
//! snapshot (a relation created after preflight — possibly a view) is masked
//! by-name document-wide (fail closed, documents.rs::plan_by_name), never
//! trusted as a plain collection.

use std::collections::{HashMap, HashSet};

type Key = (String, String); // (db, collection)

#[derive(Debug, Default, Clone)]
pub struct ViewCatalog {
    /// (db, view) → ultimate (db, source_collection), after finalize().
    views: HashMap<Key, Key>,
    /// Raw (db, view) → (db, viewOn) pairs before flattening.
    raw: HashMap<Key, Key>,
    /// Every relation (collection AND view) seen in the snapshot. A namespace
    /// not here is post-preflight → fail-closed by-name masking.
    known: HashSet<Key>,
}

impl ViewCatalog {
    pub fn insert_view(&mut self, view: Key, source: Key) {
        self.raw.insert(view, source);
    }

    pub fn insert_known(&mut self, rel: Key) {
        self.known.insert(rel);
    }

    /// From a listCollections reply batch: `(view→viewOn pairs, all relation
    /// keys)`. View pairs come from `type=="view"` entries with an
    /// `options.viewOn`; relation keys from every entry's `name`.
    pub fn from_list_collections(db: &str, reply: &bson::Document) -> (Vec<(Key, Key)>, Vec<Key>) {
        let mut views = Vec::new();
        let mut rels = Vec::new();
        let Ok(cursor) = reply.get_document("cursor") else { return (views, rels) };
        let batch = cursor
            .get_array("firstBatch")
            .or_else(|_| cursor.get_array("nextBatch"));
        let Ok(batch) = batch else { return (views, rels) };
        for entry in batch {
            let Some(e) = entry.as_document() else { continue };
            let Ok(name) = e.get_str("name") else { continue };
            rels.push((db.to_string(), name.to_string()));
            if e.get_str("type").ok() == Some("view") {
                if let Some(view_on) =
                    e.get_document("options").ok().and_then(|o| o.get_str("viewOn").ok())
                {
                    views.push((
                        (db.to_string(), name.to_string()),
                        (db.to_string(), view_on.to_string()),
                    ));
                }
            }
        }
        (views, rels)
    }

    /// Flattens each view chain to its ultimate source collection (≤ 4 hops;
    /// a longer or cyclic chain stops at the 4th hop — over-resolution is
    /// harmless, the by-name fallback covers anything past it).
    pub fn finalize(&mut self) {
        for (view, _) in self.raw.iter() {
            let mut cur = view.clone();
            for _ in 0..4 {
                match self.raw.get(&cur) {
                    Some(next) => cur = next.clone(),
                    None => break,
                }
            }
            self.views.insert(view.clone(), cur);
        }
    }

    /// The ultimate source collection for a view, or `None` for a non-view.
    pub fn resolve(&self, db: &str, collection: &str) -> Option<Key> {
        self.views.get(&(db.to_string(), collection.to_string())).cloned()
    }

    /// Was this relation present in the snapshot? A `false` means post-preflight
    /// (fail-closed by-name masking applies).
    pub fn is_known(&self, db: &str, collection: &str) -> bool {
        self.known.contains(&(db.to_string(), collection.to_string()))
    }

    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }
}
```

Add `pub mod catalog;` to `src/mongo/mod.rs`. Update the Task 5 test to use `insert_view`/`insert_known`/`from_list_collections`'s two-tuple return (and `finalize`).

In `src/mongo/documents.rs`, grow `plan_for_collection` to take the catalog and resolve views:

```rust
pub fn plan_for_collection(
    masks: &[MaskRule],
    db: &str,
    collection: &str,
    catalog: &crate::mongo::catalog::ViewCatalog,
) -> MaskPlan {
    // Case 1: a known view → mask the SOURCE collection's rules.
    if let Some((src_db, src_coll)) = catalog.resolve(db, collection) {
        return collection_rules(masks, &src_db, &src_coll);
    }
    // Case 3: a namespace ABSENT from the preflight snapshot is a relation
    // created after startup — possibly a view whose source we can't see. Fail
    // closed: mask every rule's field by name, document-wide. (An empty catalog
    // — e.g. preflight listCollections failed — is treated as "everything
    // known" so we don't mask-by-name on every reply; direct + wildcard rules
    // still apply.)
    if !catalog.is_empty() && !catalog.is_known(db, collection) {
        return plan_by_name(masks);
    }
    // Case 2: a known plain collection → its own collection-scoped rules.
    collection_rules(masks, db, collection)
}

/// Collection-scoped rules first, then `*.field` wildcards.
fn collection_rules(masks: &[MaskRule], db: &str, collection: &str) -> MaskPlan {
    let mut plan = MaskPlan::default();
    for rule in masks {
        if rule.table.is_some() && rule.matches_column(db, collection, &rule.column) {
            plan.push(&rule.column, rule.strategy);
        }
    }
    for rule in masks {
        if rule.table.is_none() {
            plan.push(&rule.column, rule.strategy);
        }
    }
    plan
}

/// Fail-closed: every mask rule's field, masked by name document-wide,
/// regardless of collection — used for a namespace the catalog can't confirm
/// (a post-preflight view). Over-masks; never leaks.
pub fn plan_by_name(masks: &[MaskRule]) -> MaskPlan {
    let mut plan = MaskPlan::default();
    for rule in masks {
        plan.push(&rule.column, rule.strategy);
    }
    plan
}
```

Note: `matches_column(db, collection, &rule.column)` passes the rule's own column so it self-matches and the schema/table qualifiers do the scoping — reusing the shared matcher without a new method. The empty-catalog carve-out keeps the pre-Task-5 behavior when the preflight snapshot is unavailable.

Update the Task 3 `plan_for_collection` tests to pass `&ViewCatalog::default()`, and thread the catalog through `masked_reply_frame`/`account_cursor` in `session.rs` (`&self.shared.catalog`).

In `src/mongo/proxy/mod.rs`, add `pub catalog: crate::mongo::catalog::ViewCatalog` to `Shared`; in `src/mongo/proxy/preflight.rs`, after privilege verification, run `listCollections` on the configured database, build the catalog (`from_list_collections` → `insert_view`/`insert_known` for each pair/key → `finalize`), and return it alongside the snapshot (extend `snapshot` to return `(ServerSnapshot, ViewCatalog)`, or add a sibling `snapshot_with_catalog`). `Proxy::bind` stores it in `Shared`. A listCollections failure at preflight yields an empty catalog (`is_empty()` true → the carve-out above keeps direct + wildcard masking, logged).

The **`masked_by_name` fail-closed path is now complete in this task** via case 3 above (a post-preflight namespace masks by-name). The one-time between-commands **refresh** (to upgrade a by-name over-mask into precise view-source masking) is a Task 7 deliverable; case 3 already makes the miss SAFE (over-mask, never leak), so the refresh is an optimization, not a correctness requirement.

- [ ] **Step 4: Run tests**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: green.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB view catalog — mask through views to their source collection"
```

---

### Task 6: `$lookup` provenance — document-wide masking when a pipeline reads a masked collection

An `aggregate` whose pipeline pulls documents from a mask-ruled collection via `$lookup`/`$graphLookup`/`$unionWith` (at any depth) can surface that collection's fields under the aggregate's own namespace. Provenance isn't tracked through pipelines, so apply that collection's field masking **document-wide** to the entire reply — over-mask rather than leak.

**Files:**
- Modify: `src/mongo/documents.rs` (a pipeline-ref → extra mask plan), `src/mongo/proxy/session.rs` (fold the lookup plan into the aggregate's plan)

**Interfaces:**
- Consumes: the aggregate command document (its `pipeline`), `MaskRule`, `plan_for_collection`.
- Produces:
  - `pub fn documents::lookup_referenced_plan(masks: &[MaskRule], db: &str, pipeline: &[bson::Bson], catalog: &ViewCatalog) -> MaskPlan` — for every collection referenced by `$lookup.from`/`$graphLookup.from`/`$unionWith.coll`/`$unionWith` (string form) at any pipeline depth, union that collection's fields into one plan (applied document-wide).

- [ ] **Step 1: Write the failing test**

Add to `src/mongo/documents.rs` tests:

```rust
    #[test]
    fn lookup_referenced_collections_contribute_their_rules() {
        use crate::mongo::catalog::ViewCatalog;
        let cat = ViewCatalog::default();
        let masks = vec![
            MaskRule::parse("payments.card:redact").unwrap(),
            MaskRule::parse("secrets.token:hash").unwrap(),
        ];
        // aggregate on users, $lookup from payments, nested $unionWith secrets.
        let pipeline = vec![
            bson::bson!({"$match": {}}),
            bson::bson!({"$lookup": {"from": "payments", "as": "p"}}),
            bson::bson!({"$facet": {"a": [{"$unionWith": {"coll": "secrets"}}]}}),
        ];
        let p = lookup_referenced_plan(&masks, "app", &pipeline, &cat);
        assert_eq!(p.strategy_for("card"), Some(Strategy::Redact));   // from payments
        assert_eq!(p.strategy_for("token"), Some(Strategy::Hash));    // from secrets (nested)
        // a pipeline with no lookups → empty
        assert!(lookup_referenced_plan(&masks, "app", &[bson::bson!({"$match": {}})], &cat).is_empty());
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::documents::tests::lookup_referenced_collections_contribute_their_rules`
Expected: COMPILE ERROR — `lookup_referenced_plan` missing.

- [ ] **Step 3: Implement**

In `src/mongo/documents.rs`:

```rust
/// Fields to mask document-wide because the aggregate pipeline pulls documents
/// from a mask-ruled collection ($lookup/$graphLookup/$unionWith at any depth).
/// Provenance is not tracked through the pipeline, so every referenced
/// collection's fields are unioned and applied to the whole reply — over-mask,
/// never leak.
pub fn lookup_referenced_plan(
    masks: &[MaskRule],
    db: &str,
    pipeline: &[Bson],
    catalog: &crate::mongo::catalog::ViewCatalog,
) -> MaskPlan {
    let mut plan = MaskPlan::default();
    let mut refs: Vec<String> = Vec::new();
    collect_lookup_refs(pipeline, &mut refs);
    for coll in refs {
        let sub = plan_for_collection(masks, db, &coll, catalog);
        // union (dedup by field, first-seen priority)
        for (field, strat) in sub.into_pairs() {
            if plan.strategy_for(&field).is_none() {
                plan.push(&field, strat);
            }
        }
    }
    plan
}

fn collect_lookup_refs(pipeline: &[Bson], out: &mut Vec<String>) {
    for stage in pipeline {
        let Some(stage) = stage.as_document() else { continue };
        for (name, body) in stage {
            match name.as_str() {
                "$lookup" | "$graphLookup" => {
                    if let Some(from) = body.as_document().and_then(|d| d.get_str("from").ok()) {
                        out.push(from.to_string());
                    }
                    if let Some(sub) = body.as_document().and_then(|d| d.get_array("pipeline").ok()) {
                        collect_lookup_refs(sub, out);
                    }
                }
                "$unionWith" => match body {
                    Bson::String(s) => out.push(s.clone()),
                    Bson::Document(d) => {
                        if let Ok(coll) = d.get_str("coll") {
                            out.push(coll.to_string());
                        }
                        if let Ok(sub) = d.get_array("pipeline") {
                            collect_lookup_refs(sub, out);
                        }
                    }
                    _ => {}
                },
                "$facet" => {
                    if let Bson::Document(facets) = body {
                        for (_, sub) in facets {
                            if let Bson::Array(p) = sub {
                                collect_lookup_refs(p, out);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}
```

Add `pub fn into_pairs(self) -> Vec<(String, Strategy)>` to `MaskPlan` (returns the internal `rules`) so `lookup_referenced_plan` can union.

In `session.rs` `masked_reply_frame` and `account_cursor`, for the `aggregate` command, union the lookup-referenced plan into the collection plan before masking:

```rust
        "aggregate" => {
            let (ns_db, coll) = documents::extract_ns(reply).unwrap_or((db.to_string(), String::new()));
            let mut plan = documents::plan_for_collection(&self.shared.settings.masks, &ns_db, &coll, &self.shared.catalog);
            if let Ok(pipeline) = doc.get_array("pipeline") {
                let lookup = documents::lookup_referenced_plan(&self.shared.settings.masks, &ns_db, pipeline, &self.shared.catalog);
                for (field, strat) in lookup.into_pairs() {
                    if plan.strategy_for(&field).is_none() { plan.push(&field, strat); }
                }
            }
            plan
        }
```

(Merge this into the existing `command` match in `masked_reply_frame`; `find`/`listIndexes` keep the plain `plan_for_collection`. Store the unioned plan on the cursor in `account_cursor` for aggregate cursors so getMore batches mask document-wide too.)

- [ ] **Step 4: Run tests**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: green.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB \$lookup provenance — document-wide masking when a pipeline reads a masked collection"
```

---

### Task 7: Audit parity, refresh-on-miss, integration tests + M4 gate

Finalize the audit vocabulary (`masked`/`degraded_to_null`/`mask_summary`), prove masking end-to-end against real MongoDB 7.0 + 8.0, and update docs. (The post-preflight-view case is already fail-closed by-name from Task 5 case 3; a refresh-on-miss to convert that over-mask into precise view-source masking is a recorded optional optimization, not a milestone requirement — see the note at the end.)

**Files:**
- Modify: `src/mongo/proxy/session.rs` (session-end `mask_summary`), `tests/integration_mongo.rs`, `DECISIONS.md`, `README.md`, `CLAUDE.md`

**Interfaces:**
- Consumes: the M4 masking pieces (Tasks 2-6).
- Produces: the M4 gate evidence.

- [ ] **Step 1: Session-end `mask_summary`**

Give `Session` a session-wide tally field `mask_totals: crate::mongo::documents::MaskCounts` (init `Default::default()` in `Session::new`). In `emit_mask_audit`, before emitting the per-statement `masked` event, fold the per-statement counts into `self.mask_totals` (add `masked`/`degraded` per field). Add a session-end summary emitter and call it from `Session::run`'s clean-disconnect return (the `None => return Ok(())` arm), PG/MySQL parity:

```rust
fn emit_mask_summary(&self) {
    if self.mask_totals.0.is_empty() {
        return;
    }
    let masked: Vec<crate::audit::MaskedColumn> = self
        .mask_totals
        .0
        .iter()
        .map(|(field, c)| crate::audit::MaskedColumn {
            column: field.clone(),
            strategy: c.strategy.to_string(),
            fields: c.masked + c.degraded,
        })
        .collect();
    let mut ev = crate::audit::AuditEvent::base(&self.session_id, "mask_summary");
    ev.engine = Some("mongodb".into());
    ev.masked = Some(masked);
    self.shared.audit.emit(ev);
}
```

To fold counts, add a `merge(&mut self, other: &MaskCounts)` to `MaskCounts` in `documents.rs` (add each field's masked/degraded and keep the strategy string). `emit_mask_audit` calls `self.mask_totals.merge(counts)` (needs `&mut self` — make `emit_mask_audit` take `&mut self`). Confirm the single-audit invariant is unaffected: the `masked` per-statement event and the `mask_summary` end event are additive audit records, separate from the one `audit_statement` per relay (the same shape the PG/MySQL engines use).

- [ ] **Step 2: Integration tests**

Add to `tests/integration_mongo.rs` (both images, `for tag in TAGS`):

```rust
#[tokio::test]
async fn m4_masks_fields_top_level_nested_and_across_getmore() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.masks = vec![
            agent_shieldr::masking::MaskRule::parse("people.email:redact").unwrap(),
        ]).await;
        let root = root_client(env.db_port).await;
        // 250 docs so the read spans getMore batches; each has an email +
        // a nested contact.email.
        let docs: Vec<_> = (0..250).map(|i| doc! {
            "i": i as i32, "email": format!("u{i}@x.com"),
            "contact": {"email": format!("c{i}@x.com")},
        }).collect();
        root.database("app").collection::<mongodb::bson::Document>("people").insert_many(docs).await.unwrap();

        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client.database("app").collection::<mongodb::bson::Document>("people")
            .find(doc! {}).batch_size(50).await.expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            let d = d.expect("doc");
            assert_eq!(d.get_str("email").unwrap(), "[MASKED]", "[{tag}] top-level masked in every batch");
            assert_eq!(d.get_document("contact").unwrap().get_str("email").unwrap(), "[MASKED]", "[{tag}] nested masked");
            n += 1;
        }
        assert_eq!(n, 250, "[{tag}] all docs returned, all masked (incl. getMore batches)");
    }
}

#[tokio::test]
async fn m4_non_string_field_degrades_to_null() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.masks = vec![
            agent_shieldr::masking::MaskRule::parse("nums.secret:redact").unwrap(),
        ]).await;
        let root = root_client(env.db_port).await;
        root.database("app").collection::<mongodb::bson::Document>("nums")
            .insert_one(doc! {"secret": 42i64, "ok": "keep"}).await.unwrap();
        let client = through_proxy(&env).await;
        let d = client.database("app").collection::<mongodb::bson::Document>("nums")
            .find_one(doc! {}).await.unwrap().unwrap();
        assert!(matches!(d.get("secret"), Some(mongodb::bson::Bson::Null)), "[{tag}] non-string masked field → null");
        assert_eq!(d.get_str("ok").unwrap(), "keep", "[{tag}] other fields intact");
    }
}

#[tokio::test]
async fn m4_masks_through_a_view() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.masks = vec![
            agent_shieldr::masking::MaskRule::parse("app.users.email:redact").unwrap(),
        ]).await;
        let root = root_client(env.db_port).await;
        root.database("app").collection::<mongodb::bson::Document>("users")
            .insert_one(doc! {"email": "v@x.com", "n": 1i32}).await.unwrap();
        // create a view active_users on users
        root.database("app").run_command(doc! {"create": "active_users", "viewOn": "users", "pipeline": []}).await.unwrap();
        let client = through_proxy(&env).await;
        let d = client.database("app").collection::<mongodb::bson::Document>("active_users")
            .find_one(doc! {}).await.unwrap().unwrap();
        assert_eq!(d.get_str("email").unwrap(), "[MASKED]", "[{tag}] view masks the source collection's rule");
    }
}
```

(Add `use agent_shieldr::masking;` if needed. If `Settings.masks` mutation in `start_env`'s closure needs a helper, mirror the M2/M3 pattern.)

- [ ] **Step 3: Run integration tests**

Run: `cargo test --test integration_mongo -- --test-threads=1`
Expected: all pass on both images (foreground; iterate on driver/assertion mismatches, never weakening a security assertion). If a genuine engine bug surfaces (e.g. a masked reply that isn't re-encoded correctly), report it.

- [ ] **Step 4: Docs**

Append `## MongoDB engine (M4)` to `DECISIONS.md` (field-name masking at any depth; degrade non-string to null; the streaming exception gated on a non-empty resolved plan read via `cursor.ns`; cursor mask-context for getMore parity; view resolution + by-name fail-closed; `$lookup` document-wide over-masking). Update `README.md`'s MongoDB section: masking is now implemented (remove the "no column masking yet" caveat; show a `--mask users.email:redact` example against `mongodb://`). Update the Limitations section (drop MongoDB masking from the gaps; row caps remain M5). Update `CLAUDE.md`'s `src/mongo/` note: `documents.rs` now does field masking + `catalog.rs` view resolution.

- [ ] **Step 5: M4 gate**

Run green:

```bash
just lint
cargo test --lib
cargo test --test classifier_mongo
cargo test --test integration_mongo -- --test-threads=1
```

Confirm against the spec's M4 gate: "masking invariants green on both images, both protocols" — top-level/nested/array field masking, via view, via `$lookup`, non-string degradation, determinism across `getMore` batches.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "test: MongoDB M4 masking integration suite (fields/nested/view, degradation, getMore); audit + docs"
```

---

## Execution notes

- Tasks 1-6 need no Docker; Task 7 needs Docker with `mongo:7.0` + `mongo:8.0` pre-pulled.
- Task order is strict: 1 (fence) → 2 (mask core) → 3 (ns + resolution) → 4 (reply masking + cursor context) → 5 (views) → 6 ($lookup) → 7 (audit + integration). Each keeps `cargo test --lib && cargo test --test classifier_mongo` green.
- **The streaming exception is the sharpest constraint.** Masking DOES full-parse + re-encode a reply (materializing its batch) — but ONLY when the resolved `MaskPlan` is non-empty, decided after a zero-copy `extract_ns`/cursor-context lookup. Any reviewer of Tasks 4/6 must confirm a Data reply with no applicable rule is never `parse_op_msg`'d (it streams verbatim, M3 behavior). This is the documented exception ("only replies with a masked field are frame-rewritten"), not a blanket buffering.
- **Masking composes with deny-filtering and the getMore known-id policy**: a listCollections reply is deny-filtered (M2/M3), a find/aggregate reply is masked (M4); the reply-decision tries deny first, then masking, at most one applies. The single-audit-per-relay invariant must hold; the `masked` event is an additional per-statement record (reconciled in Task 7).
- **Scope decision (recorded, flagged for review): the post-preflight-view case is fail-closed by-name, not refreshed.** A view/collection created after agent-shieldr started is absent from the preflight `listCollections` snapshot, so Task 5 case 3 masks it **by name document-wide** (over-mask, never leak). The spec also describes a one-time between-commands catalog *refresh* to upgrade that over-mask into precise view-source masking. M4 ships the fail-closed by-name behavior (which is the *safety* requirement); the refresh is a pure optimization to reduce over-masking and is deferred (record it in DECISIONS as a known follow-up). The `*.field` wildcard rule form always masks regardless of collection/view, so users needing guaranteed precise masking of a post-startup relation have that escape hatch. The reviewer should confirm this trade-off (safe over-mask now) or send it back for the full refresh.
- M5 (result caps) is next: it adds the per-cursor row counter to `CursorEntry` and the runtime cap + upstream `killCursors`, building on the M3 registry and this milestone's reply-parse path.


