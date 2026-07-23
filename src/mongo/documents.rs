//! Reply-document rewriting for the MongoDB engine. M2: filter deny-listed
//! collections out of listCollections cursor batches — both the initial
//! reply's cursor.firstBatch and any getMore continuation's cursor.nextBatch
//! (Task 6b: the M3 cursor registry pulled forward, scoped to reply-batch
//! filtering; see `Session::cursors`). M4 grows this with field masking
//! over reply documents.

use crate::masking::{apply_strategy, MaskRule, Strategy};
use crate::mongo::wire::{Message, HEADER_LEN};
use crate::rules::DenyTable;
use bson::{Bson, Document};
use std::collections::BTreeMap;

/// Removes deny-listed collections from a listCollections/getMore reply's
/// cursor batch — whichever of `cursor.firstBatch` (listCollections) or
/// `cursor.nextBatch` (getMore) is present; a single reply carries only one.
/// Returns Some(rewritten) if any entry was removed, None if nothing changed
/// (so the caller forwards the original frame verbatim).
pub fn filter_collections_batch(
    reply: &Document,
    db: &str,
    deny: &[DenyTable],
) -> Option<Document> {
    if deny.is_empty() {
        return None;
    }
    let cursor = reply.get_document("cursor").ok()?;
    let (batch_key, batch) = if let Ok(b) = cursor.get_array("firstBatch") {
        ("firstBatch", b)
    } else if let Ok(b) = cursor.get_array("nextBatch") {
        ("nextBatch", b)
    } else {
        return None;
    };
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
    new_cursor.insert(batch_key, Bson::Array(kept));
    let mut new_reply = reply.clone();
    new_reply.insert("cursor", new_cursor);
    Some(new_reply)
}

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

/// Reads `cursor.id` from a listCollections/getMore reply: 0 if the cursor is
/// exhausted, absent, or the reply has no cursor field. Used to decide
/// whether to register a new listCollections cursor for getMore tracking, or
/// to unregister one whose continuation just exhausted.
pub fn reply_cursor_id(reply: &Document) -> i64 {
    reply
        .get_document("cursor")
        .ok()
        .and_then(|c| c.get_i64("id").ok())
        .unwrap_or(0)
}

/// The reply's `cursor.id`, read WITHOUT materializing `firstBatch`/
/// `nextBatch` — a zero-copy `RawDocument` scan, so a large find/getMore
/// result batch is never buffered (the streaming rule). `None` for an inline
/// reply (no cursor subdocument), an unparseable body, or a non-int64 id.
pub fn extract_cursor_id(reply: &Message) -> Option<i64> {
    let doc_bytes = op_msg_kind0_slice(reply)?;
    let raw = bson::RawDocument::from_bytes(doc_bytes).ok()?;
    let cursor = raw.get("cursor").ok().flatten()?.as_document()?;
    cursor.get("id").ok().flatten()?.as_i64()
}

/// The reply's `cursor.ns` as `(db, collection)`, read WITHOUT materializing
/// the batch (zero-copy RawDocument). `None` for an inline reply, no ns, or a
/// value with no `.` separator.
pub fn extract_ns(reply: &Message) -> Option<(String, String)> {
    let doc_bytes = op_msg_kind0_slice(reply)?;
    let raw = bson::RawDocument::from_bytes(doc_bytes).ok()?;
    let cursor = raw.get("cursor").ok().flatten()?.as_document()?;
    let ns = cursor.get("ns").ok().flatten()?.as_str()?;
    let (db, coll) = ns.split_once('.')?;
    Some((db.to_string(), coll.to_string()))
}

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

/// The masking plan for a `(db, collection)` reply, catalog-aware:
///
/// 1. A **known view** (present in `catalog`'s view map) → mask the SOURCE
///    collection's rules — the view reports its own namespace in replies, but
///    its documents come from the source.
/// 2. An **unknown namespace** (absent from `catalog.known`) — a relation
///    created after preflight, possibly a view whose source we can't see —
///    fails closed to `plan_by_name`: every mask rule's field, masked
///    document-wide, regardless of collection. An **empty catalog** (preflight
///    `listCollections` unavailable, or a genuinely-empty database) knows no
///    relation, so every namespace is unknown and masks **by-name** — fail
///    closed (over-masking) rather than risk leaking a view's source fields;
///    precise per-collection/view masking resumes once the catalog is
///    populated.
/// 3. A **known plain collection** → its own collection-scoped rules first
///    (highest priority), then `*.field` wildcard rules.
pub fn plan_for_collection(
    masks: &[MaskRule],
    db: &str,
    collection: &str,
    catalog: &crate::mongo::catalog::ViewCatalog,
) -> MaskPlan {
    if let Some((src_db, src_coll)) = catalog.resolve(db, collection) {
        return collection_rules(masks, &src_db, &src_coll);
    }
    if !catalog.is_known(db, collection) {
        return plan_by_name(masks);
    }
    collection_rules(masks, db, collection)
}

/// Collection-scoped rules first, then `*.field` wildcards.
fn collection_rules(masks: &[MaskRule], db: &str, collection: &str) -> MaskPlan {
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

/// Fail-closed: every mask rule's field, masked by name document-wide,
/// regardless of collection — used for a namespace the catalog can't confirm
/// (a post-preflight relation, possibly a view). Over-masks; never leaks.
pub fn plan_by_name(masks: &[MaskRule]) -> MaskPlan {
    let mut plan = MaskPlan::default();
    for rule in masks {
        plan.push(&rule.column, rule.strategy);
    }
    plan
}

/// Fields to mask document-wide because the aggregate pipeline pulls documents
/// from a mask-ruled collection ($lookup/$graphLookup/$unionWith at any
/// depth). Provenance is not tracked through the pipeline, so every referenced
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

/// Recursively collects every collection name referenced by
/// `$lookup`/`$graphLookup` (`.from`, plus any nested `.pipeline`),
/// `$unionWith` (string form, or `{coll, pipeline}`), and `$facet` (each
/// facet's nested pipeline), at any depth. Fail-safe: a non-document stage, a
/// `$lookup` without `from`, or a `$unionWith` without `coll`/`pipeline` are
/// skipped without panicking — these fields are pipeline-controlled (server-
/// or client-supplied) and must never be `.unwrap()`'d.
fn collect_lookup_refs(pipeline: &[Bson], out: &mut Vec<String>) {
    for stage in pipeline {
        let Some(stage) = stage.as_document() else {
            continue;
        };
        for (name, body) in stage {
            match name.as_str() {
                "$lookup" | "$graphLookup" => {
                    if let Some(from) = body.as_document().and_then(|d| d.get_str("from").ok()) {
                        out.push(from.to_string());
                    }
                    if let Some(sub) = body
                        .as_document()
                        .and_then(|d| d.get_array("pipeline").ok())
                    {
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

/// Returns the byte slice of the OP_MSG's kind-0 section document (the command
/// reply document), skipping flags and any optional checksum, WITHOUT parsing
/// it. `None` if the body is malformed or the first section is not kind 0.
fn op_msg_kind0_slice(reply: &Message) -> Option<&[u8]> {
    if reply.op_code != crate::mongo::wire::OP_MSG {
        return None; // body[4] is only a section-kind byte for OP_MSG
    }
    let body = reply.frame.get(HEADER_LEN..)?;
    if body.len() < 5 {
        return None;
    }
    // body = flags(4) + section-kind(1) + doc...  (agent-shieldr replies are built
    // with a single kind-0 section first; a checksum, if present, trails the
    // doc and is ignored by the RawDocument length prefix.)
    if body[4] != 0 {
        return None; // first section is not kind 0
    }
    let doc = &body[5..];
    if doc.len() < 4 {
        return None;
    }
    let dlen = i32::from_le_bytes(doc[..4].try_into().ok()?) as usize;
    if dlen < 5 || dlen > doc.len() {
        return None;
    }
    Some(&doc[..dlen])
}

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

    /// Consumes the plan, returning its (field, strategy) pairs in priority
    /// order — used by `lookup_referenced_plan` to union a referenced
    /// collection's plan into the aggregate's own.
    pub fn into_pairs(self) -> Vec<(String, Strategy)> {
        self.rules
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

    /// Folds another set of per-field counts into this one (session-wide
    /// accumulation for the `mask_summary` audit event). Mirrors MySQL's
    /// `note_masked`: adds each field's `masked`/`degraded` tallies,
    /// creating the entry if absent, and keeps the strategy name.
    pub fn merge(&mut self, other: &MaskCounts) {
        for (field, c) in other.0.iter() {
            let e = self.0.entry(field.clone()).or_default();
            e.strategy = c.strategy;
            e.masked += c.masked;
            e.degraded += c.degraded;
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
            recurse_value(value, plan, counts);
        }
    }
}

/// Recurses into a non-matched value to mask nested matching fields at any
/// depth: a document's fields, EVERY element of an array (including nested
/// arrays), and the scope of a JavaScript-code-with-scope. A non-container
/// value has nothing to recurse into.
fn recurse_value(value: &mut Bson, plan: &MaskPlan, counts: &mut MaskCounts) {
    match value {
        Bson::Document(d) => mask_document(d, plan, counts),
        Bson::Array(items) => {
            for item in items.iter_mut() {
                recurse_value(item, plan, counts);
            }
        }
        Bson::JavaScriptCodeWithScope(cws) => mask_document(&mut cws.scope, plan, counts),
        _ => {}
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mongo::wire::build_op_msg;
    use bson::doc;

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
        mask_document(
            &mut d,
            &plan(&[("email", Strategy::Null), ("already", Strategy::Redact)]),
            &mut counts,
        );
        assert_eq!(d.get("email"), Some(&Bson::Null)); // Null strategy → null
        assert_eq!(d.get("already"), Some(&Bson::Null)); // was null, stays null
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
        let p = plan(&[
            ("ssn", Strategy::Partial),
            ("when", Strategy::Redact),
            ("profile", Strategy::Redact),
            ("tags", Strategy::Redact),
        ]);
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
        assert_eq!(
            d.get_document("user").unwrap().get_str("email").unwrap(),
            "[MASKED]"
        );
        assert_eq!(
            d.get_document("user")
                .unwrap()
                .get_document("meta")
                .unwrap()
                .get_str("email")
                .unwrap(),
            "[MASKED]"
        );
        let contacts = d.get_array("contacts").unwrap();
        assert_eq!(
            contacts[0].as_document().unwrap().get_str("email").unwrap(),
            "[MASKED]"
        );
        assert_eq!(
            contacts[1].as_document().unwrap().get_str("email").unwrap(),
            "[MASKED]"
        );
        assert_eq!(counts.0.get("email").unwrap().masked, 4);
    }

    #[test]
    fn masks_field_in_nested_array_of_arrays() {
        // Leaking shape from the bug report: an array whose element is
        // itself an array (not directly a document) must still be
        // descended so the doubly-nested email is masked, not leaked.
        let mut d = doc! {
            "data": [ [ {"email": "x@y.com"} ] ],
        };
        let mut counts = MaskCounts::default();
        mask_document(&mut d, &plan(&[("email", Strategy::Redact)]), &mut counts);
        let outer = d.get_array("data").unwrap();
        let inner = outer[0].as_array().unwrap();
        assert_eq!(
            inner[0].as_document().unwrap().get_str("email").unwrap(),
            "[MASKED]"
        );
        assert_eq!(counts.0.get("email").unwrap().masked, 1);
    }

    #[test]
    fn masks_field_through_mixed_array_document_array_nesting() {
        // array -> document -> array -> document, alternating container
        // kinds, must still reach the innermost matching field.
        let mut d = doc! {
            "a": [ {"b": [ {"email": "z@z.com"} ]} ],
        };
        let mut counts = MaskCounts::default();
        mask_document(&mut d, &plan(&[("email", Strategy::Redact)]), &mut counts);
        let a = d.get_array("a").unwrap();
        let inner_doc = a[0].as_document().unwrap();
        let b = inner_doc.get_array("b").unwrap();
        assert_eq!(
            b[0].as_document().unwrap().get_str("email").unwrap(),
            "[MASKED]"
        );
        assert_eq!(counts.0.get("email").unwrap().masked, 1);
    }

    #[test]
    fn masks_field_in_javascript_code_with_scope() {
        // The `scope` document of a JavaScriptCodeWithScope value must be
        // recursed into just like any other subdocument.
        let mut d = doc! {
            "fn": Bson::JavaScriptCodeWithScope(bson::JavaScriptCodeWithScope {
                code: "f".to_string(),
                scope: doc! {"email": "j@j.com"},
            }),
        };
        let mut counts = MaskCounts::default();
        mask_document(&mut d, &plan(&[("email", Strategy::Redact)]), &mut counts);
        match d.get("fn").unwrap() {
            Bson::JavaScriptCodeWithScope(cws) => {
                assert_eq!(cws.scope.get_str("email").unwrap(), "[MASKED]");
            }
            other => panic!("expected JavaScriptCodeWithScope, got {other:?}"),
        }
        assert_eq!(counts.0.get("email").unwrap().masked, 1);
    }

    #[test]
    fn email_strategy_is_deterministic_and_join_safe() {
        let mut a = doc! {"email": "x@y.com"};
        let mut b = doc! {"email": "x@y.com"};
        let mut c = MaskCounts::default();
        mask_document(&mut a, &plan(&[("email", Strategy::Email)]), &mut c);
        mask_document(
            &mut b,
            &plan(&[("email", Strategy::Email)]),
            &mut MaskCounts::default(),
        );
        assert_eq!(a.get_str("email").unwrap(), b.get_str("email").unwrap());
        assert!(a.get_str("email").unwrap().ends_with("@masked.local"));
    }

    #[test]
    fn strategy_for_is_case_insensitive_first_match() {
        let p = plan(&[("Email", Strategy::Email), ("email", Strategy::Redact)]);
        assert_eq!(p.strategy_for("EMAIL"), Some(Strategy::Email)); // first match wins
        assert_eq!(p.strategy_for("other"), None);
    }

    /// Wraps a raw frame in a `Message`, reading the header fields the same
    /// way the real reader does. Shared by every test in this module that
    /// needs to hand `extract_cursor_id` a `Message`.
    fn msg(frame: bytes::Bytes) -> Message {
        Message {
            request_id: i32::from_le_bytes(frame[4..8].try_into().unwrap()),
            response_to: i32::from_le_bytes(frame[8..12].try_into().unwrap()),
            op_code: i32::from_le_bytes(frame[12..16].try_into().unwrap()),
            frame,
        }
    }

    #[test]
    fn empty_deny_list_returns_none() {
        let reply = doc! {
            "cursor": {"id": 0i64, "ns": "app.$cmd.listCollections", "firstBatch": []},
            "ok": 1.0,
        };
        assert!(filter_collections_batch(&reply, "app", &[]).is_none());
    }

    #[test]
    fn missing_cursor_returns_none() {
        let reply = doc! {"ok": 1.0};
        let deny = vec![DenyTable::parse("payments")];
        assert!(filter_collections_batch(&reply, "app", &deny).is_none());
    }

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

    #[test]
    fn extract_cursor_id_reads_without_materializing_batch() {
        // A find reply: cursor.id nonzero, firstBatch present.
        let reply = doc! {
            "cursor": { "id": 4242i64, "ns": "app.users",
                        "firstBatch": [ {"_id": 1, "x": "a"}, {"_id": 2, "x": "b"} ] },
            "ok": 1.0,
        };
        assert_eq!(
            extract_cursor_id(&msg(build_op_msg(1, 0, &reply))),
            Some(4242)
        );
        // Exhausted cursor.
        let done = doc! { "cursor": { "id": 0i64, "ns": "app.users", "nextBatch": [] }, "ok": 1.0 };
        assert_eq!(extract_cursor_id(&msg(build_op_msg(1, 0, &done))), Some(0));
        // Inline reply (no cursor) → None.
        let inline = doc! { "n": 5i32, "ok": 1.0 };
        assert_eq!(extract_cursor_id(&msg(build_op_msg(1, 0, &inline))), None);
    }

    // Fail-safe hardening: extract_cursor_id must never panic or return a
    // wrong value on a hostile/malformed reply — always None in that case.

    #[test]
    fn extract_cursor_id_non_int64_id_is_none() {
        // cursor.id as a double — MongoDB real cursor ids are always int64;
        // a double must not be misread as one.
        let double_id = doc! {
            "cursor": { "id": 4242.0f64, "ns": "app.users", "nextBatch": [] },
            "ok": 1.0,
        };
        assert_eq!(
            extract_cursor_id(&msg(build_op_msg(1, 0, &double_id))),
            None
        );

        // cursor.id as a string.
        let string_id = doc! {
            "cursor": { "id": "4242", "ns": "app.users", "nextBatch": [] },
            "ok": 1.0,
        };
        assert_eq!(
            extract_cursor_id(&msg(build_op_msg(1, 0, &string_id))),
            None
        );
    }

    #[test]
    fn extract_cursor_id_truncated_body_is_none_no_panic() {
        let reply = doc! {
            "cursor": { "id": 4242i64, "ns": "app.users", "nextBatch": [] },
            "ok": 1.0,
        };
        let full = build_op_msg(1, 0, &reply);
        // Truncate at every length from "just the header" up through "header
        // + a few section bytes" — well short of a complete kind-0 document.
        // None of these should panic; all must report None.
        for cut in HEADER_LEN..(HEADER_LEN + 5) {
            let truncated = full.slice(0..cut);
            assert_eq!(
                extract_cursor_id(&msg(truncated)),
                None,
                "truncated to {cut} bytes must be None, not a panic or a wrong value"
            );
        }
    }

    #[test]
    fn op_msg_kind0_slice_rejects_non_op_msg_opcode() {
        // A frame whose body would otherwise parse fine, but tagged with a
        // non-OP_MSG opcode: body[4] is only a valid section-kind byte for
        // OP_MSG, so extract_cursor_id must refuse it rather than
        // misinterpret arbitrary bytes from another wire format.
        let reply = doc! {
            "cursor": { "id": 4242i64, "ns": "app.users", "nextBatch": [] },
            "ok": 1.0,
        };
        let mut frame = build_op_msg(1, 0, &reply).to_vec();
        // opCode lives at bytes [12..16].
        frame[12..16].copy_from_slice(&crate::mongo::wire::OP_REPLY.to_le_bytes());
        assert_eq!(extract_cursor_id(&msg(frame.into())), None);
    }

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
        assert_eq!(
            count_batch(&msg(build_op_msg(1, 0, &doc! {"n": 5i32, "ok": 1.0}))),
            None
        );
    }

    #[test]
    fn extract_ns_reads_db_and_collection() {
        let reply = doc! {
            "cursor": {"id": 1i64, "ns": "app.users", "firstBatch": [{"x": 1}]},
            "ok": 1.0,
        };
        assert_eq!(
            extract_ns(&msg(build_op_msg(1, 0, &reply))),
            Some(("app".into(), "users".into()))
        );
        // collectionless aggregate
        let agg = doc! {
            "cursor": {"id": 1i64, "ns": "app.$cmd.aggregate", "firstBatch": []},
            "ok": 1.0
        };
        assert_eq!(
            extract_ns(&msg(build_op_msg(1, 0, &agg))),
            Some(("app".into(), "$cmd.aggregate".into()))
        );
        // no cursor / no ns
        assert_eq!(
            extract_ns(&msg(build_op_msg(1, 0, &doc! {"n": 1i32, "ok": 1.0}))),
            None
        );
    }

    #[test]
    fn plan_for_collection_scopes_and_wildcards() {
        let masks = vec![
            MaskRule::parse("app.users.email:email").unwrap(),
            MaskRule::parse("*.ssn:partial").unwrap(),
            MaskRule::parse("other.orders.total:redact").unwrap(),
        ];
        // A POPULATED catalog (both relations known, as a real preflight
        // snapshot would mark them) exercises `collection_rules`' scoping in
        // isolation from the empty-catalog fail-closed path, which the
        // `plan_empty_catalog_*` tests cover separately.
        let mut cat = crate::mongo::catalog::ViewCatalog::default();
        cat.insert_known(("app".into(), "users".into()));
        cat.insert_known(("app".into(), "logs".into()));
        // users in app: the app.users.email rule + the *.ssn wildcard apply;
        // the other.orders rule does not.
        let p = plan_for_collection(&masks, "app", "users", &cat);
        assert_eq!(p.strategy_for("email"), Some(Strategy::Email));
        assert_eq!(p.strategy_for("ssn"), Some(Strategy::Partial));
        assert_eq!(p.strategy_for("total"), None);
        // a different collection in app: only the *.ssn wildcard applies.
        let p2 = plan_for_collection(&masks, "app", "logs", &cat);
        assert!(p2.strategy_for("email").is_none());
        assert_eq!(p2.strategy_for("ssn"), Some(Strategy::Partial));
        // no rules at all → empty plan
        assert!(plan_for_collection(&[], "app", "users", &cat).is_empty());
    }

    #[test]
    fn plan_unknown_namespace_masks_by_name_when_catalog_nonempty() {
        // A non-empty catalog that knows about OTHER relations, but not this
        // one, means this namespace was created after preflight — possibly a
        // view. Fail closed: mask every rule's field by name, regardless of
        // collection.
        let mut cat = crate::mongo::catalog::ViewCatalog::default();
        cat.insert_known(("app".into(), "users".into()));
        let masks = vec![
            MaskRule::parse("app.users.email:redact").unwrap(),
            MaskRule::parse("other.orders.total:redact").unwrap(),
        ];
        let p = plan_for_collection(&masks, "app", "created_after_startup", &cat);
        // Both rules' fields are masked by name, even though neither is
        // scoped to app.created_after_startup.
        assert_eq!(p.strategy_for("email"), Some(Strategy::Redact));
        assert_eq!(p.strategy_for("total"), Some(Strategy::Redact));
    }

    #[test]
    fn plan_empty_catalog_masks_by_name_fail_closed() {
        // An empty catalog (preflight listCollections unavailable, or a
        // genuinely-empty DB) knows no relation, so EVERY namespace is unknown
        // and masks by-name — fail closed (over-masks) rather than risk leaking
        // a view's source fields.
        let empty_cat = crate::mongo::catalog::ViewCatalog::default();
        let masks = vec![MaskRule::parse("other.orders.total:redact").unwrap()];
        let p = plan_for_collection(&masks, "app", "anything", &empty_cat);
        assert_eq!(
            p.strategy_for("total"),
            Some(Strategy::Redact),
            "empty catalog masks every rule's field by name (fail closed)"
        );
    }

    #[test]
    fn plan_empty_catalog_masks_a_view_source_field_by_name() {
        // THE FINDING: with an empty catalog, a query on a view of a masked
        // collection must not leak the source field — by-name masking covers it.
        let empty_cat = crate::mongo::catalog::ViewCatalog::default();
        let masks = vec![MaskRule::parse("app.users.ssn:redact").unwrap()];
        // "active_users" is really a view on users, but the empty catalog can't
        // resolve it; by-name masking applies `ssn` regardless of collection.
        let p = plan_for_collection(&masks, "app", "active_users", &empty_cat);
        assert_eq!(
            p.strategy_for("ssn"),
            Some(Strategy::Redact),
            "view's source field masked by name (leak closed)"
        );
    }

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
        assert_eq!(p.strategy_for("card"), Some(Strategy::Redact)); // from payments
        assert_eq!(p.strategy_for("token"), Some(Strategy::Hash)); // from secrets (nested)
                                                                   // a pipeline with no lookups → empty
        assert!(
            lookup_referenced_plan(&masks, "app", &[bson::bson!({"$match": {}})], &cat).is_empty()
        );
    }

    #[test]
    fn plan_resolves_view_source_rules() {
        use crate::mongo::catalog::ViewCatalog;
        let mut cat = ViewCatalog::default();
        cat.insert_view(
            ("app".into(), "active_users".into()),
            ("app".into(), "users".into()),
        );
        cat.finalize();
        let masks = vec![MaskRule::parse("app.users.email:redact").unwrap()];
        // A query on the VIEW active_users masks users.email (the source rule).
        let p = plan_for_collection(&masks, "app", "active_users", &cat);
        assert_eq!(p.strategy_for("email"), Some(Strategy::Redact));
        // A plain collection is unaffected by the catalog.
        let p2 = plan_for_collection(&masks, "app", "users", &cat);
        assert_eq!(p2.strategy_for("email"), Some(Strategy::Redact));
    }
}
