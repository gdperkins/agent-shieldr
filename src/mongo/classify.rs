//! Layer-1 command classification for the MongoDB engine (M1: minimal
//! allowlist). No parser dependency: the command is the first key of the
//! OP_MSG kind-0 document, matched against an allowlist; unknown or future
//! command names fail closed. Three walks apply to every command even in M1:
//! server-side-JavaScript operators ($where/$function/$accumulator) are
//! rejected at any nesting depth, transaction fields (txnNumber/
//! startTransaction) are rejected, and tailable cursors are rejected.

use crate::mongo::wire::command_name;
use bson::{Bson, Document};

#[derive(Debug)]
pub enum Verdict {
    /// hello/isMaster: answered from the preflight snapshot, never relayed.
    HandledByProxy {
        command: &'static str,
    },
    AllowRelay {
        command: &'static str,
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

/// M1 relay allowlist. M2 widens this to the spec's full command surface.
const RELAY: &[(&str, &str)] = &[
    ("ping", "ping"),
    ("buildInfo", "buildInfo"),
    ("buildinfo", "buildInfo"),
    ("find", "find"),
    ("getMore", "getMore"),
    ("endSessions", "endSessions"),
];

pub fn classify(doc: &Document) -> Verdict {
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
    match RELAY.iter().find(|(n, _)| *n == name) {
        Some((_, canonical)) => Verdict::AllowRelay { command: canonical },
        None => reject(
            name,
            format!("command {name:?} is not permitted (M1 allows find/getMore and protocol commands only)"),
        ),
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
