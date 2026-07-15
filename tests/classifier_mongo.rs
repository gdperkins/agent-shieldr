//! MongoDB classifier unit tests — no Docker required. M1 scope: minimal
//! allowlist; M2 extends this file to the full spec matrix.

use bson::doc;
use dbshield::mongo::classify::{classify, Verdict};

fn relayed(d: bson::Document) {
    match classify(&d) {
        Verdict::AllowRelay { .. } => {}
        other => panic!("expected relay for {d:?}, got {other:?}"),
    }
}

fn proxy_handled(d: bson::Document) {
    match classify(&d) {
        Verdict::HandledByProxy { .. } => {}
        other => panic!("expected proxy-handled for {d:?}, got {other:?}"),
    }
}

fn rejected(d: bson::Document) -> String {
    match classify(&d) {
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
fn writes_ddl_admin_and_unknown_rejected() {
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
        doc! {"killOp": 1, "op": 1234, "$db": "admin"},
        doc! {"shutdown": 1, "$db": "admin"},
        doc! {"createUser": "eve", "$db": "admin"},
        doc! {"setParameter": 1, "$db": "admin"},
        doc! {"saslStart": 1, "$db": "admin"}, // client auth never reaches upstream
        doc! {"someFutureCommand": 1},         // unknown → fail closed
        doc! {},                               // empty → fail closed
    ] {
        rejected(d);
    }
}

#[test]
fn m2_scope_commands_rejected_for_now() {
    // Legitimate reads M2 will allow — M1 rejects (fail closed).
    for d in [
        doc! {"aggregate": "users", "pipeline": [], "cursor": {}, "$db": "app"},
        doc! {"count": "users", "$db": "app"},
        doc! {"distinct": "users", "key": "a", "$db": "app"},
        doc! {"listCollections": 1, "$db": "app"},
        doc! {"listIndexes": "users", "$db": "app"},
        doc! {"listDatabases": 1, "$db": "admin"},
        doc! {"explain": {"find": "users"}, "$db": "app"},
        doc! {"dbStats": 1, "$db": "app"},
        doc! {"collStats": "users", "$db": "app"},
        doc! {"killCursors": "users", "cursors": [42i64], "$db": "app"},
    ] {
        rejected(d);
    }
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
