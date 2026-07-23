//! MongoDB classifier unit tests — no Docker required. M1 scope: minimal
//! allowlist; M2 extends this file to the full spec matrix.

use agent_shieldr::mongo::classify::{classify, Verdict};
use agent_shieldr::rules::DenyTable;
use bson::doc;
use std::time::Duration;

const CAP: i64 = 1000;

fn classify_t(d: &bson::Document) -> Verdict {
    classify(d, &[], Duration::from_secs(15), CAP)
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

#[test]
fn m1_allowlist() {
    proxy_handled(doc! {"hello": 1});
    proxy_handled(doc! {"isMaster": 1});
    proxy_handled(doc! {"ismaster": 1, "helloOk": true});
    relayed(doc! {"ping": 1});
    relayed(doc! {"buildInfo": 1});
    relayed(doc! {"buildinfo": 1});
    relayed(doc! {"find": "users", "filter": {"a": 1}, "$db": "app"});
    relayed(doc! {"getMore": 42i64, "collection": "users", "$db": "app"});
    relayed(doc! {"endSessions": [], "$db": "admin"});
}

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
    // empty-pipeline aggregate: no stage violates the allowlist, so it relays
    // (Task 3 stage allowlist; see aggregate_stage_allowlist for the real matrix).
    relayed(doc! {"aggregate": "users", "pipeline": [], "cursor": {}, "$db": "app"});
}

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
    relayed(
        doc! {"aggregate": 1i32, "pipeline": [{"$documents": [{"a": 1}]}], "cursor": {}, "$db": "app"},
    );

    // Write-capable / out-of-scope stages fail closed.
    let r = rejected(
        doc! {"aggregate": "users", "pipeline": [{"$out": "leak"}], "cursor": {}, "$db": "app"},
    );
    assert!(r.contains("$out"), "got: {r}");
    rejected(
        doc! {"aggregate": "users", "pipeline": [{"$merge": {"into": "leak"}}], "cursor": {}, "$db": "app"},
    );
    rejected(
        doc! {"aggregate": "users", "pipeline": [{"$changeStream": {}}], "cursor": {}, "$db": "app"},
    );
    rejected(
        doc! {"aggregate": "users", "pipeline": [{"$currentOp": {}}], "cursor": {}, "$db": "app"},
    );
    rejected(
        doc! {"aggregate": "users", "pipeline": [{"$someFutureStage": {}}], "cursor": {}, "$db": "app"},
    );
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
    rejected(
        doc! {"aggregate": "users", "pipeline": [{"$match": {}, "$sort": {}}], "cursor": {}, "$db": "app"},
    );
}

#[test]
fn nested_pipeline_present_but_non_array_tightening() {
    // $facet value present-but-non-array rejects (deny-by-default tightening).
    let r = rejected(
        doc! {"aggregate": "users", "pipeline": [{"$facet": {"a": "notarray"}}], "cursor": {}, "$db": "app"},
    );
    assert!(r.contains("$facet"), "got: {r}");

    // $lookup.pipeline present-but-non-array rejects.
    let r = rejected(
        doc! {"aggregate": "users", "pipeline": [{"$lookup": {"from": "orders", "pipeline": {"$out": "x"}, "as": "o"}}], "cursor": {}, "$db": "app"},
    );
    assert!(r.contains("$lookup"), "got: {r}");

    // absent $lookup.pipeline still relays (pipeline is optional).
    relayed(
        doc! {"aggregate": "users", "pipeline": [{"$lookup": {"from": "orders", "localField": "a", "foreignField": "b", "as": "o"}}], "cursor": {}, "$db": "app"},
    );

    // $unionWith string body (no pipeline) still relays.
    relayed(
        doc! {"aggregate": "users", "pipeline": [{"$unionWith": "orders"}], "cursor": {}, "$db": "app"},
    );
}

#[test]
fn security_kernel_edge_cases() {
    // The allowlist is case-sensitive — a case variant must fail closed.
    rejected(doc! {"Find": "users", "$db": "app"});
    rejected(doc! {"PING": 1, "$db": "app"});
    // explain: {explain: {...}} deep-nesting rejects — "explain" is not an
    // explainable inner command.
    rejected(doc! {"explain": {"explain": {"find": "u"}}, "$db": "app"});
    // tailable inside an explained find rejects: the recursive classify call
    // sees the inner command name as "find", so the same tailable check applies.
    rejected(doc! {"explain": {"find": "u", "tailable": true}, "$db": "app"});
    // Now that aggregate has a stage allowlist, explain-wrapped aggregate relays.
    relayed(
        doc! {"explain": {"aggregate": "users", "pipeline": [{"$match": {}}], "cursor": {}}, "$db": "app"},
    );
}

#[test]
fn javascript_escape_hatches_rejected_at_any_depth() {
    let r = rejected(doc! {"find": "users", "filter": {"$where": "true"}, "$db": "app"});
    assert!(r.contains("$where"), "got: {r}");
    rejected(doc! {"find": "u", "filter": {"a": {"$in": [1]}, "$or": [{"b": {"$where": "1"}}]}});
    rejected(
        doc! {"find": "u", "projection": {"x": {"$function": {"body": "f", "args": [], "lang": "js"}}}},
    );
    rejected(
        doc! {"find": "u", "filter": {"deep": {"deeper": [{"deepest": {"$accumulator": {}}}]}}},
    );
    // The walk applies to every command, including proxy-handled ones.
    rejected(doc! {"hello": 1, "weird": {"$where": "true"}});
    // $where nested inside a JavaScriptCodeWithScope's scope document must
    // also be caught — the deny-walk has to descend into `scope`, not just
    // plain Document/Array values.
    let mut scope = bson::Document::new();
    scope.insert("$where", "true");
    rejected(
        doc! {"find": "u", "filter": {"x": bson::Bson::JavaScriptCodeWithScope(
        bson::JavaScriptCodeWithScope { code: "f".into(), scope })}, "$db": "app"},
    );
}

fn classify_deny(d: &bson::Document, deny: &[DenyTable]) -> Verdict {
    classify(d, deny, std::time::Duration::from_secs(15), CAP)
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
    rejected_deny(
        doc! {"aggregate": "users", "pipeline": [
            {"$lookup": {"from": "payments", "as": "p"}}
        ], "cursor": {}, "$db": "app"},
        &deny,
    );
    rejected_deny(
        doc! {"aggregate": "users", "pipeline": [
            {"$graphLookup": {"from": "payments", "startWith": "$x", "connectFromField": "a", "connectToField": "b", "as": "p"}}
        ], "cursor": {}, "$db": "app"},
        &deny,
    );
    rejected_deny(
        doc! {"aggregate": "users", "pipeline": [
            {"$unionWith": {"coll": "payments"}}
        ], "cursor": {}, "$db": "app"},
        &deny,
    );
    // nested inside $facet.
    rejected_deny(
        doc! {"aggregate": "users", "pipeline": [
            {"$facet": {"a": [{"$lookup": {"from": "payments", "as": "p"}}]}}
        ], "cursor": {}, "$db": "app"},
        &deny,
    );
}

#[test]
fn transaction_and_tailable_surfaces_rejected() {
    let r = rejected(doc! {"find": "users", "txnNumber": 1i64, "$db": "app"});
    assert!(r.contains("transaction"), "got: {r}");
    rejected(doc! {"find": "users", "startTransaction": true, "lsid": {"id": 1}, "$db": "app"});
    rejected(doc! {"find": "oplog.rs", "tailable": true, "$db": "local"});
    rejected(doc! {"find": "oplog.rs", "tailable": true, "awaitData": true, "$db": "local"});
    // Non-boolean truthy values must reject too — get_bool(...).unwrap_or(false)
    // would otherwise collapse a type error to "absent" and let this slip past.
    rejected(doc! {"find": "oplog.rs", "tailable": 1i32, "$db": "local"});
    rejected(doc! {"find": "oplog.rs", "awaitData": 1i32, "$db": "local"});
    // An explicit `false` is still just a normal read.
    relayed(doc! {"find": "users", "tailable": false, "$db": "app"});
    // lsid alone is fine — drivers attach implicit sessions to everything.
    relayed(
        doc! {"find": "users", "lsid": {"id": bson::Binary { subtype: bson::spec::BinarySubtype::Uuid, bytes: vec![0; 16] }}, "$db": "app"},
    );
}

fn allow_rewrite(d: &bson::Document, timeout_ms: i64) -> Option<bson::Document> {
    match classify(
        d,
        &[],
        std::time::Duration::from_millis(timeout_ms as u64),
        CAP,
    ) {
        Verdict::AllowRelay { rewrite, .. } => rewrite,
        other => panic!("expected allow for {d:?}, got {other:?}"),
    }
}

#[test]
fn max_time_ms_injected_on_reads() {
    // No client maxTimeMS → injected at the configured timeout.
    let rw = allow_rewrite(&doc! {"find": "users", "$db": "app"}, 15000).expect("rewrite");
    assert_eq!(
        rw.get_i64("maxTimeMS")
            .or_else(|_| rw.get_i32("maxTimeMS").map(|v| v as i64))
            .unwrap(),
        15000
    );
    assert_eq!(
        rw.keys().next().unwrap(),
        "find",
        "command name stays first"
    );

    // aggregate too.
    let rw = allow_rewrite(
        &doc! {"aggregate": "users", "pipeline": [], "cursor": {}, "$db": "app"},
        15000,
    )
    .expect("rewrite");
    assert!(rw.contains_key("maxTimeMS"));

    // A larger client value is clamped down to the configured bound.
    let rw = allow_rewrite(
        &doc! {"find": "users", "maxTimeMS": 999999i64, "$db": "app"},
        15000,
    )
    .expect("rewrite");
    let got = rw
        .get_i64("maxTimeMS")
        .or_else(|_| rw.get_i32("maxTimeMS").map(|v| v as i64))
        .unwrap();
    assert_eq!(got, 15000, "client value above the bound must be clamped");

    // A smaller client value is left alone (no rewrite needed → may be None or unchanged).
    match classify(
        &doc! {"find": "users", "maxTimeMS": 500i64, "$db": "app"},
        &[],
        std::time::Duration::from_millis(15000),
        CAP,
    ) {
        Verdict::AllowRelay { rewrite, .. } => {
            if let Some(rw) = rewrite {
                let got = rw
                    .get_i64("maxTimeMS")
                    .or_else(|_| rw.get_i32("maxTimeMS").map(|v| v as i64))
                    .unwrap();
                assert_eq!(got, 500, "a smaller client value stays");
            }
        }
        other => panic!("expected allow, got {other:?}"),
    }
}

#[test]
fn max_time_ms_not_injected_where_unsupported() {
    // ping/buildInfo/endSessions/killCursors don't accept maxTimeMS → rewrite None.
    // getMore doesn't either: the server rejects maxTimeMS on a getMore for a
    // non-awaitData cursor, and every cursor here is non-awaitData (tailable
    // cursors are rejected outright).
    for d in [
        doc! {"ping": 1, "$db": "app"},
        doc! {"buildInfo": 1, "$db": "app"},
        doc! {"endSessions": [], "$db": "admin"},
        doc! {"killCursors": "users", "cursors": [1i64], "$db": "app"},
        doc! {"getMore": 42i64, "collection": "users", "$db": "app"},
    ] {
        match classify(&d, &[], std::time::Duration::from_millis(15000), CAP) {
            Verdict::AllowRelay { rewrite, .. } => {
                assert!(rewrite.is_none(), "{d:?} must not be rewritten")
            }
            other => panic!("expected allow for {d:?}, got {other:?}"),
        }
    }
}

#[test]
fn m5_limit_injected_on_unbounded_find() {
    // A find with no client limit gets `limit: max_rows` injected, alongside
    // the maxTimeMS bound — both request-side rewrites compose.
    let rw = allow_rewrite(&doc! {"find": "users", "filter": {}, "$db": "app"}, 15000)
        .expect("rewrite (limit injected)");
    assert_eq!(rw.get_i64("limit").unwrap(), CAP);
    assert!(rw.contains_key("maxTimeMS"), "maxTimeMS still injected too");
    assert_eq!(
        rw.keys().next().unwrap(),
        "find",
        "command name stays first"
    );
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
fn m5_find_limit_zero_is_capped() {
    // MongoDB `limit: 0` == no limit == unbounded → the cap must be injected,
    // overwriting the 0.
    let rw = allow_rewrite(
        &doc! {"find": "users", "filter": {}, "limit": 0i64, "$db": "app"},
        15000,
    )
    .expect("rewrite (limit injected over limit:0)");
    assert_eq!(
        rw.get_i64("limit").unwrap(),
        CAP,
        "limit:0 (unbounded) capped at max_rows"
    );
}

#[test]
fn m5_find_negative_limit_is_capped() {
    // A negative client limit is not a valid bound → cap injected (fail closed).
    let rw = allow_rewrite(
        &doc! {"find": "users", "filter": {}, "limit": -5i64, "$db": "app"},
        15000,
    )
    .expect("rewrite (limit injected over a negative limit)");
    assert_eq!(
        rw.get_i64("limit").unwrap(),
        CAP,
        "negative limit capped at max_rows"
    );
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
    assert_eq!(
        last.get_i64("$limit").unwrap(),
        CAP,
        "trailing $limit at the cap"
    );
    assert!(rw.contains_key("maxTimeMS"));
    assert_eq!(
        rw.keys().next().unwrap(),
        "aggregate",
        "command name stays first"
    );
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
            assert_eq!(
                pipeline.len(),
                2,
                "no $limit appended to an already-bounded pipeline"
            );
            assert_eq!(
                pipeline
                    .last()
                    .unwrap()
                    .as_document()
                    .unwrap()
                    .get_i64("$limit")
                    .unwrap(),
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
    assert_eq!(
        pipeline.len(),
        2,
        "cap-level $limit appended after the above-cap one"
    );
    assert_eq!(
        pipeline
            .last()
            .unwrap()
            .as_document()
            .unwrap()
            .get_i64("$limit")
            .unwrap(),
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
                    assert!(
                        !rw.contains_key("limit"),
                        "{d:?} must not be limit-injected"
                    );
                }
            }
            other => panic!("expected allow for {d:?}, got {other:?}"),
        }
    }
}

#[test]
fn list_collections_filter_drops_denied() {
    use agent_shieldr::mongo::documents::filter_collections_batch;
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
    let filtered = filter_collections_batch(&reply, "app", &deny).expect("payments removed");
    let batch = filtered
        .get_document("cursor")
        .unwrap()
        .get_array("firstBatch")
        .unwrap();
    let names: Vec<&str> = batch
        .iter()
        .filter_map(|b| b.as_document()?.get_str("name").ok())
        .collect();
    assert_eq!(names, vec!["users", "orders"]);

    // Nothing denied → None (forward verbatim).
    assert!(filter_collections_batch(&reply, "app", &[]).is_none());
    // A qualified rule in another db does not filter here.
    let deny_other = vec![DenyTable::parse("other.payments")];
    assert!(filter_collections_batch(&reply, "app", &deny_other).is_none());
}

#[test]
fn list_collections_filter_drops_denied_from_next_batch() {
    // Mirrors the firstBatch case above, but for a getMore reply's
    // cursor.nextBatch (a continuation of a listCollections cursor).
    use agent_shieldr::mongo::documents::filter_collections_batch;
    let reply = doc! {
        "cursor": {
            "id": 777i64,
            "ns": "app.$cmd.listCollections",
            "nextBatch": [
                {"name": "users", "type": "collection"},
                {"name": "payments", "type": "collection"},
                {"name": "orders", "type": "collection"},
            ],
        },
        "ok": 1.0,
    };
    let deny = vec![DenyTable::parse("payments")];
    let filtered = filter_collections_batch(&reply, "app", &deny).expect("payments removed");
    let batch = filtered
        .get_document("cursor")
        .unwrap()
        .get_array("nextBatch")
        .unwrap();
    let names: Vec<&str> = batch
        .iter()
        .filter_map(|b| b.as_document()?.get_str("name").ok())
        .collect();
    assert_eq!(names, vec!["users", "orders"]);

    // Nothing denied → None (forward verbatim).
    assert!(filter_collections_batch(&reply, "app", &[]).is_none());
    // A qualified rule in another db does not filter here.
    let deny_other = vec![DenyTable::parse("other.payments")];
    assert!(filter_collections_batch(&reply, "app", &deny_other).is_none());
}

#[test]
fn lsid_and_endsessions_relay() {
    // lsid is attached to every driver command; it must not be rejected.
    relayed(doc! {
        "find": "users",
        "lsid": {"id": bson::Binary { subtype: bson::spec::BinarySubtype::Uuid, bytes: vec![0u8; 16] }},
        "$db": "app",
    });
    relayed(
        doc! {"endSessions": [ {"id": bson::Binary { subtype: bson::spec::BinarySubtype::Uuid, bytes: vec![0u8; 16] }} ], "$db": "admin"},
    );
}

#[test]
fn explain_inner_uses_outer_db_for_deny() {
    use agent_shieldr::rules::DenyTable;
    // A qualified rule app.payments must fire for explain{find: payments} $db: app.
    let deny = vec![DenyTable::parse("app.payments")];
    let r = rejected_deny(doc! {"explain": {"find": "payments"}, "$db": "app"}, &deny);
    assert!(r.contains("payments") || r.contains("deny"), "got: {r}");
    // …and must NOT fire in a different db.
    relayed_deny(
        doc! {"explain": {"find": "payments"}, "$db": "other"},
        &deny,
    );
}

#[test]
fn reply_cursor_id_reads_the_cursor_id() {
    use agent_shieldr::mongo::documents::reply_cursor_id;

    let non_zero = doc! {
        "cursor": {"id": 4321i64, "ns": "app.$cmd.listCollections", "nextBatch": []},
        "ok": 1.0,
    };
    assert_eq!(reply_cursor_id(&non_zero), 4321);

    let exhausted = doc! {
        "cursor": {"id": 0i64, "ns": "app.$cmd.listCollections", "firstBatch": []},
        "ok": 1.0,
    };
    assert_eq!(reply_cursor_id(&exhausted), 0);

    let absent = doc! {"ok": 1.0};
    assert_eq!(reply_cursor_id(&absent), 0);
}
