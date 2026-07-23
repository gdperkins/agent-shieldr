//! Layer-1 command classification for the MongoDB engine. No parser
//! dependency: the command is the first key of the OP_MSG kind-0 document,
//! matched against an allowlist; unknown or future command names fail
//! closed. Three walks apply to every command regardless of allowlist
//! membership: server-side-JavaScript operators ($where/$function/
//! $accumulator) are rejected at any nesting depth, transaction fields
//! (txnNumber/startTransaction) are rejected, and tailable cursors are
//! rejected.
//!
//! M2 widens the M1 flat relay list to the full read/metadata/protocol
//! command surface, adds `explain` inner-command recursion, adds the
//! `aggregate` pipeline stage allowlist (walked recursively into
//! `$facet`/`$lookup.pipeline`/`$unionWith.pipeline` so a write-capable stage
//! cannot be smuggled at any depth), and rejects deny-listed collections —
//! both command targets and `$lookup.from`/`$graphLookup.from`/
//! `$unionWith.coll` join references at any pipeline depth. The reference
//! database is always the command's own `$db`.

use crate::mongo::wire::command_name;
use crate::rules::DenyTable;
use bson::{Bson, Document};
use std::time::Duration;

#[derive(Debug)]
pub enum Verdict {
    /// hello/isMaster: answered from the preflight snapshot, never relayed.
    HandledByProxy {
        command: &'static str,
    },
    AllowRelay {
        command: &'static str,
        /// Some(d): forward `d` re-encoded (maxTimeMS injected) instead of the
        /// original frame. None: forward the original frame verbatim.
        rewrite: Option<Document>,
    },
    Reject {
        command: String,
        reason: String,
    },
}

fn reject(command: &str, reason: impl Into<String>) -> Verdict {
    Verdict::Reject {
        command: command.to_string(),
        reason: reason.into(),
    }
}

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

/// Allow with the composed request-side rewrites applied: maxTimeMS injection
/// (M2) first, then result-cap limit injection (M5) layered ON TOP of its
/// output, so a find/aggregate needing both carries both — neither clobbers
/// the other. Non-find/aggregate commands get only the maxTimeMS behavior.
fn allow_capped(
    doc: &Document,
    canonical: &'static str,
    timeout: Duration,
    max_rows: i64,
) -> Verdict {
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
            // A client `limit` bounds the read ONLY when positive; MongoDB treats
            // `limit: 0` (and, defensively, a negative/malformed value) as UNLIMITED,
            // so those get the cap injected. A positive client limit is left for the
            // runtime layer (Layer B) to enforce. Mirrors pipeline_bounded_at_or_under
            // + inject_max_time_ms's `> 0` convention.
            let client_bounded = doc
                .get("limit")
                .and_then(bson_to_i64)
                .is_some_and(|n| n > 0);
            if client_bounded {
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
            Some(v) => bson_to_i64(v)
                .map(|n| n > 0 && n <= max_rows)
                .unwrap_or(false),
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
/// killCursors are excluded (instantaneous or don't accept it). `getMore` is
/// also excluded: the server only accepts maxTimeMS on a getMore against an
/// awaitData (tailable) cursor and rejects it with `BadValue: cannot set
/// maxTimeMS on getMore command for a non-awaitData cursor` otherwise; this
/// engine rejects all tailable/awaitData cursors (see the module doc above),
/// so every cursor reaching getMore is non-awaitData and injection would
/// break every multi-batch read.
pub const MAX_TIME_MS_COMMANDS: &[&str] = &[
    "find",
    "aggregate",
    "count",
    "distinct",
    "listCollections",
    "listIndexes",
    "listDatabases",
    "dbStats",
    "collStats",
    "explain",
];

pub fn classify(doc: &Document, deny: &[DenyTable], timeout: Duration, max_rows: i64) -> Verdict {
    // `timeout` is consumed by classify_explain's recursion and by maxTimeMS
    // injection (Task 5); `deny` gates target/join-ref rejection below and is
    // also threaded into classify_explain's recursive call. `max_rows` is the
    // result-cap threaded into allow_capped's limit/$limit injection (M5).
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
        "hello" | "isMaster" | "ismaster" => return Verdict::HandledByProxy { command: "hello" },
        _ => {}
    }
    if name == "find" && (flag_set(doc, "tailable") || flag_set(doc, "awaitData")) {
        return reject(name, "tailable/awaitData cursors are not permitted");
    }
    // Deny-collections: reject a denied target collection. The reference db is
    // the command's own $db (drivers attach it to every command).
    let db = doc.get_str("$db").unwrap_or("");
    if let Some(reason) = denied_target(name, doc, db, deny) {
        return reject(name, reason);
    }
    if name == "explain" {
        return classify_explain(doc, deny, timeout, max_rows);
    }
    if name == "aggregate" {
        let pipeline = match doc.get_array("pipeline") {
            Ok(p) => p,
            Err(_) => return reject(name, "aggregate requires a pipeline array"),
        };
        if let Some(reason) = pipeline_disallowed(pipeline, db, deny) {
            return reject(name, reason);
        }
        return allow_capped(doc, "aggregate", timeout, max_rows);
    }
    match RELAY.iter().find(|(n, _)| *n == name) {
        Some((_, canonical)) => allow_capped(doc, canonical, timeout, max_rows),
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
fn classify_explain(
    doc: &Document,
    deny: &[DenyTable],
    timeout: Duration,
    max_rows: i64,
) -> Verdict {
    let Some(inner) = doc.get_document("explain").ok() else {
        return reject("explain", "explain requires an inner command document");
    };
    let Some(inner_name) = command_name(inner) else {
        return reject("explain", "explain inner command is empty");
    };
    match inner_name {
        "find" | "count" | "distinct" | "aggregate" => {
            // Propagate the outer $db so the inner command's deny-collection
            // matching uses the real database (an explain carries $db only at
            // the top level). Without this, the inner sees db="" which matches
            // every qualified rule — a fail-closed over-denial, fixed here.
            let mut inner_with_db = inner.clone();
            if let Ok(db) = doc.get_str("$db") {
                inner_with_db.insert("$db", db);
            }
            match classify(&inner_with_db, deny, timeout, max_rows) {
                Verdict::AllowRelay { .. } => allow_capped(doc, "explain", timeout, max_rows),
                Verdict::Reject { reason, .. } => reject(
                    "explain",
                    format!("explain inner command rejected: {reason}"),
                ),
                Verdict::HandledByProxy { .. } => {
                    reject("explain", "explain inner command not explainable")
                }
            }
        }
        other => reject(
            "explain",
            format!("explain inner command {other:?} is not an explainable read command"),
        ),
    }
}

/// If `name` is a collection-targeting read command and its target is denied,
/// return a reason. count/distinct/listIndexes/collStats/find/aggregate all
/// carry the collection as the command's string value.
fn denied_target(name: &str, doc: &Document, db: &str, deny: &[DenyTable]) -> Option<String> {
    if deny.is_empty() {
        return None;
    }
    const TARGETED: &[&str] = &[
        "find",
        "aggregate",
        "count",
        "distinct",
        "listIndexes",
        "collStats",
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

/// Aggregation stages agent-shieldr permits. An ALLOWLIST, not a blocklist — a
/// future write-capable stage must fail closed. Excluded and rejected:
/// $out/$merge (writes), $changeStream (non-goal), $currentOp/$listSessions/
/// $listLocalSessions/$planCacheStats, $collStats/$indexStats (the collStats
/// command covers the need). Spec: 2026-07-15 design.
const ALLOWED_STAGES: &[&str] = &[
    "$match",
    "$project",
    "$group",
    "$sort",
    "$limit",
    "$skip",
    "$lookup",
    "$graphLookup",
    "$unionWith",
    "$unwind",
    "$facet",
    "$bucket",
    "$bucketAuto",
    "$count",
    "$addFields",
    "$set",
    "$unset",
    "$replaceRoot",
    "$replaceWith",
    "$sample",
    "$sortByCount",
    "$redact",
    "$densify",
    "$fill",
    "$setWindowFields",
    "$geoNear",
    "$documents",
];

/// Returns a rejection reason if any stage — at any nesting depth — is not in
/// the allowlist, or references a deny-listed collection ($lookup.from /
/// $graphLookup.from / $unionWith.coll). Nested pipelines live in $facet (map
/// of name -> pipeline), $lookup.pipeline, and $unionWith.pipeline.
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
        // Walk nested pipelines.
        match name.as_str() {
            "$facet" => {
                if let Bson::Document(facets) = body {
                    for (_, sub) in facets {
                        match sub {
                            Bson::Array(p) => {
                                if let Some(r) = pipeline_disallowed(p, db, deny) {
                                    return Some(r);
                                }
                            }
                            _ => return Some("$facet value is not a pipeline array".into()),
                        }
                    }
                } else {
                    return Some("$facet body is not a document".into());
                }
            }
            "$lookup" | "$unionWith" => {
                if let Bson::Document(d) = body {
                    match d.get("pipeline") {
                        None => {} // pipeline is optional; absent is fine
                        Some(Bson::Array(p)) => {
                            if let Some(r) = pipeline_disallowed(p, db, deny) {
                                return Some(r);
                            }
                        }
                        Some(_) => {
                            return Some(
                                "aggregate $lookup/$unionWith pipeline is not an array".into(),
                            )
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
            Bson::String(s) => s.as_str(),                // {$unionWith: "coll"}
            Bson::Document(d) => d.get_str("coll").ok()?, // {$unionWith: {coll: ...}}
            _ => return None,
        },
        _ => return None,
    };
    if deny.iter().any(|d| d.matches(db, refd)) {
        Some(format!(
            "collection {db}.{refd} (join reference) is deny-listed"
        ))
    } else {
        None
    }
}

/// True if `key` is present with any value other than boolean `false`.
/// Deny-by-default: a present-but-non-boolean value (e.g. `tailable: 1`) must
/// not slip past — `get_bool(...).unwrap_or(false)` would collapse the type
/// error to "absent". Absent or an explicit `false` is the only non-set case.
fn flag_set(doc: &Document, key: &str) -> bool {
    !matches!(doc.get(key), None | Some(Bson::Boolean(false)))
}

/// Recursive deny-walk over every key at every depth: server-side JavaScript
/// operators are rejected wherever they appear (the exhaustive-walk lesson
/// from the PG engine, applied to BSON).
fn forbidden_operator(doc: &Document) -> Option<String> {
    for (key, value) in doc {
        if matches!(key.as_str(), "$where" | "$function" | "$accumulator") {
            return Some(format!("{key} (server-side JavaScript) is not permitted"));
        }
        if let Some(r) = forbidden_in_value(value) {
            return Some(r);
        }
    }
    None
}

fn forbidden_in_value(value: &Bson) -> Option<String> {
    match value {
        Bson::Document(d) => forbidden_operator(d),
        Bson::Array(items) => items.iter().find_map(forbidden_in_value),
        Bson::JavaScriptCodeWithScope(cws) => forbidden_operator(&cws.scope),
        _ => None,
    }
}
