//! MongoDB classifier unit tests — no Docker required. M1 scope: minimal
//! allowlist; M2 extends this file to the full spec matrix.

use bson::doc;
use dbshield::mongo::classify::{classify, Verdict};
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
    // aggregate is not yet stage-checked → still rejected in Task 2, allowed in Task 3.
    rejected(doc! {"aggregate": "users", "pipeline": [], "cursor": {}, "$db": "app"});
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
