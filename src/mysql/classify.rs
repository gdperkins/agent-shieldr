//! Layer-1 SQL classification for the MySQL engine (M2 allowlist).
//!
//! sqlparser-rs (MySqlDialect) under a scoped PRD exception — see DECISIONS.md
//! "MySQL engine (M1)". The allowlist principle from the PG engine carries
//! over exactly: anything not explicitly allowed — including anything the
//! parser cannot parse — is rejected. Parser gaps therefore fail closed.

use std::ops::ControlFlow;

use sqlparser::ast::{
    ContextModifier, Expr, ObjectName, ObjectNamePart, Query, Set, SetExpr, Statement,
    TransactionAccessMode, TransactionMode, Use, Value, Visit, Visitor,
};
use sqlparser::dialect::MySqlDialect;
use sqlparser::parser::Parser;

#[derive(Debug, Clone)]
pub struct Allowed {
    pub kind: &'static str,
    /// SQL to forward instead of the client's text (BEGIN is forced to
    /// START TRANSACTION READ ONLY). None → forward the original bytes.
    pub forward_sql: Option<String>,
    /// `USE <db>`: the session updates its tracked current database with
    /// this value once the server confirms the switch.
    pub use_db: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Verdict {
    Allow(Allowed),
    Reject { kind: String, reason: String },
}

fn allow(kind: &'static str) -> Verdict {
    Verdict::Allow(Allowed {
        kind,
        forward_sql: None,
        use_db: None,
    })
}

fn reject(kind: &str, reason: impl Into<String>) -> Verdict {
    Verdict::Reject {
        kind: kind.to_string(),
        reason: reason.into(),
    }
}

pub fn classify(sql: &str) -> Verdict {
    let statements = match Parser::parse_sql(&MySqlDialect {}, sql) {
        Ok(s) => s,
        Err(e) => {
            return reject(
                "parse_error",
                format!("statement not permitted (unparseable: {e})"),
            )
        }
    };
    match statements.len() {
        0 => reject("empty", "empty statement"),
        1 => classify_statement(&statements[0]),
        n => reject(
            "multi_statement",
            format!("multi-statement batches are not permitted ({n} statements)"),
        ),
    }
}

fn classify_statement(stmt: &Statement) -> Verdict {
    match stmt {
        Statement::Query(q) => classify_query(q),

        // ---- metadata reads -------------------------------------------------
        // SHOW is read-only on MySQL/MariaDB across all its forms; the
        // ShowVariable variant is sqlparser's catch-all for uncatalogued
        // SHOW statements (SHOW ENGINES, SHOW WARNINGS, SHOW GRANTS, …).
        Statement::ShowTables { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowVariable { .. }
        | Statement::ShowStatus { .. }
        | Statement::ShowCollation { .. }
        | Statement::ShowFunctions { .. }
        | Statement::ShowCreate { .. }
        | Statement::ShowProcessList { .. } => allow("show"),

        // DESCRIBE t / EXPLAIN t (its table_name IS visited as a relation,
        // so Task 5's deny-table walk covers it).
        Statement::ExplainTable { .. } => allow("describe"),

        Statement::Explain {
            analyze, statement, ..
        } => {
            if *analyze && !matches!(statement.as_ref(), Statement::Query(_)) {
                return reject(
                    "explain_analyze",
                    "EXPLAIN ANALYZE executes the inner statement; only SELECT is permitted",
                );
            }
            if let Statement::Query(q) = statement.as_ref() {
                // Inner SELECT must be a pure read (locks/INTO/DML at any
                // depth rejected) whether or not ANALYZE executes it.
                if let Verdict::Reject { kind, reason } = classify_query(q) {
                    return Verdict::Reject { kind, reason };
                }
            }
            // Plain EXPLAIN of DML never executes on MySQL — allowed, same
            // policy as the PG engine; deny-tables and the function
            // blocklist still apply to the inner statement (Task 5 walk).
            allow("explain")
        }

        // ---- session database ----------------------------------------------
        Statement::Use(u) => {
            let name = match u {
                Use::Object(name) | Use::Database(name) | Use::Schema(name) => name,
                _ => return reject("use", "unsupported USE form"),
            };
            match single_ident(name) {
                Some(db) => Verdict::Allow(Allowed {
                    kind: "use",
                    forward_sql: None,
                    use_db: Some(db),
                }),
                None => reject("use", "USE requires a single database name"),
            }
        }

        // ---- transaction control --------------------------------------------
        Statement::StartTransaction {
            modes,
            statements,
            exception,
            has_end_keyword,
            modifier,
            ..
        } => {
            if !statements.is_empty() || exception.is_some() || *has_end_keyword {
                return reject("begin", "BEGIN blocks are not permitted");
            }
            if modifier.is_some() {
                return reject("begin", "transaction modifiers are not permitted");
            }
            if modes.iter().any(|m| {
                matches!(
                    m,
                    TransactionMode::AccessMode(TransactionAccessMode::ReadWrite)
                )
            }) {
                return reject("begin", "READ WRITE transactions are not permitted");
            }
            if modes
                .iter()
                .any(|m| matches!(m, TransactionMode::IsolationLevel(_)))
            {
                // MySQL sets isolation via SET TRANSACTION, not START; an
                // isolation mode here is a dialect surprise — fail closed.
                return reject(
                    "begin",
                    "isolation level on START TRANSACTION is not permitted",
                );
            }
            // Force read-only regardless of what the client wrote (layer-1
            // independence from the layer-2 session guard).
            Verdict::Allow(Allowed {
                kind: "begin",
                forward_sql: Some("START TRANSACTION READ ONLY".to_string()),
                use_db: None,
            })
        }
        Statement::Commit { end: true, .. } => reject("commit", "END blocks are not permitted"),
        // AND CHAIN is safe: the chained transaction inherits the access
        // mode (READ ONLY) of the one just committed, and layer 2 pins the
        // session read-only besides.
        Statement::Commit { .. } => allow("commit"),
        Statement::Rollback { .. } => allow("rollback"),
        Statement::Savepoint { .. } => allow("savepoint"),
        Statement::ReleaseSavepoint { .. } => allow("release_savepoint"),

        // ---- SET allowlist ---------------------------------------------------
        Statement::Set(set) => classify_set(set),

        other => reject(
            "not_allowed",
            format!("statement kind not permitted: {}", kind_name(other)),
        ),
    }
}

fn classify_query(q: &Query) -> Verdict {
    // Walk the ENTIRE query tree, not just the top level. `pre_visit_query`
    // fires for every `Query` node the parser produced — the outer query, CTE
    // definitions (`Query.with`), derived tables (`TableFactor::Derived`), and
    // subqueries inside expressions (`Expr::Subquery`/`InSubquery`/`Exists`/
    // `Any`/`All`). Enforcing the read-only invariant in that one hook makes it
    // exhaustive by construction: a `FOR UPDATE`/`FOR SHARE`, a `SELECT ... INTO`,
    // or a DML body buried at any depth cannot slip past.
    match q.visit(&mut ReadOnlyGuard) {
        ControlFlow::Break(reason) => reject("select_side_channel", reason),
        ControlFlow::Continue(()) => allow("select"),
    }
}

/// Rejects any query in the tree that is not an exclusively read-only shape.
///
/// Invariant enforced on **every** `Query` node: its `locks` are empty and its
/// `body` is composed only of read shapes (plain `SELECT` without `INTO`,
/// `VALUES`, or a set operation / parenthesized subquery over such). Any lock
/// clause, `SELECT ... INTO`, or data-modifying / unknown `SetExpr` variant
/// (e.g. an `INSERT` in a CTE body) fails closed.
struct ReadOnlyGuard;

impl Visitor for ReadOnlyGuard {
    type Break = &'static str;

    fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<Self::Break> {
        if !q.locks.is_empty() {
            return ControlFlow::Break(
                "SELECT with a locking clause (FOR UPDATE/SHARE) is not permitted",
            );
        }
        if let Some(reason) = body_read_violation(&q.body) {
            return ControlFlow::Break(reason);
        }
        ControlFlow::Continue(())
    }
}

/// Checks that a single query's `body` is a pure-read shape. Walks only the
/// `SetOperation` branches (sibling positions at the same query level); it does
/// NOT descend into nested `SetExpr::Query` — each nested `Query` is visited on
/// its own by the visitor and gets this same check via `pre_visit_query`, so
/// descending here would be redundant. Every `Select` in the whole tree is
/// either some query's `body` or a `SetOperation` branch within one, so this
/// reaches every `Select` exactly once across the full traversal.
fn body_read_violation(body: &SetExpr) -> Option<&'static str> {
    match body {
        SetExpr::Select(s) => {
            if s.into.is_some() {
                Some("SELECT ... INTO is not permitted")
            } else {
                None
            }
        }
        SetExpr::SetOperation { left, right, .. } => {
            body_read_violation(left).or_else(|| body_read_violation(right))
        }
        // Parenthesized subquery: a `Query`, visited on its own — skip here.
        SetExpr::Query(_) => None,
        SetExpr::Values(_) => None,
        // Insert/Update/Delete/Merge/Table (e.g. a DML statement used as a CTE
        // body) and any future variant: not a read shape — fail closed.
        _ => Some("query body is not a read-only statement (DML/DDL not permitted)"),
    }
}

// ---------------------------------------------------------------------------
// SET: a short allowlist of variables drivers actually need. Everything else
// — sql_mode (server-side parse behavior), guard variables (layer 2), GLOBAL
// scope, user variables — is rejected. See spec §"Read-only: three layers".
// ---------------------------------------------------------------------------

/// Charsets whose encoding is ASCII-transparent: query bytes mean the same
/// thing to the server as to the UTF-8-reading classifier. Anything else
/// (gbk, sjis, big5, ucs2, …) is a smuggling vector — rejected.
fn charset_allowed(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "utf8" | "utf8mb3" | "utf8mb4" | "ascii" | "latin1" | "binary"
    )
}

fn collation_allowed(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l == "binary"
        || ["utf8_", "utf8mb3_", "utf8mb4_", "ascii_", "latin1_"]
            .iter()
            .any(|p| l.starts_with(p))
}

/// Guard variables get a targeted message; they would be rejected by the
/// allowlist anyway (defense in depth for audit readability).
const GUARD_VARIABLES: &[&str] = &[
    "transaction_read_only",
    "tx_read_only",
    "max_execution_time",
    "max_statement_time",
    "sql_log_bin",
];

fn classify_set(set: &Set) -> Verdict {
    match set {
        Set::SetNames {
            charset_name,
            collation_name,
        } => {
            if !charset_allowed(&charset_name.value) {
                return reject(
                    "set_charset",
                    format!(
                        "SET NAMES {:?} is not permitted (only ASCII-transparent charsets)",
                        charset_name.value
                    ),
                );
            }
            if let Some(c) = collation_name {
                if !collation_allowed(c) {
                    return reject("set_charset", format!("collation {c:?} is not permitted"));
                }
            }
            allow("set")
        }
        // The server's default charset is unknowable here — fail closed.
        Set::SetNamesDefault {} => reject("set_charset", "SET NAMES DEFAULT is not permitted"),

        Set::SingleAssignment {
            scope,
            hivevar: false,
            variable,
            values,
        } => check_assignment(scope, variable, values.first()),

        Set::MultipleAssignments { assignments } => {
            for a in assignments {
                if let v @ Verdict::Reject { .. } =
                    check_assignment(&a.scope, &a.name, Some(&a.value))
                {
                    return v;
                }
            }
            allow("set")
        }

        // SET TRANSACTION / SET ROLE / SESSION AUTHORIZATION / Hive vars /
        // tuple assignments / future variants: fail closed.
        _ => reject("set", "this SET form is not permitted"),
    }
}

fn check_assignment(
    scope: &Option<ContextModifier>,
    variable: &ObjectName,
    value: Option<&Expr>,
) -> Verdict {
    match scope {
        Some(ContextModifier::Global) => {
            return reject("set_global", "SET GLOBAL is not permitted")
        }
        Some(ContextModifier::Local) | Some(ContextModifier::Session) | None => {}
    }
    let raw = match ident_parts(variable) {
        Some(parts) => parts.join(".").to_ascii_lowercase(),
        None => return reject("set", "unsupported SET variable form"),
    };
    // Normalize @@-prefixed system variables; user variables stay @-prefixed.
    let name = if let Some(rest) = raw.strip_prefix("@@global.") {
        let _ = rest;
        return reject("set_global", "SET @@global is not permitted");
    } else if let Some(rest) = raw.strip_prefix("@@session.") {
        rest.to_string()
    } else if let Some(rest) = raw.strip_prefix("@@local.") {
        rest.to_string()
    } else if let Some(rest) = raw.strip_prefix("@@") {
        rest.to_string()
    } else {
        raw
    };
    if name.starts_with('@') {
        return reject(
            "set_user_variable",
            "user-defined variables are session state and are not permitted",
        );
    }
    if GUARD_VARIABLES.contains(&name.as_str()) {
        return reject(
            "set_guard_variable",
            format!("{name} protects the read-only guard and cannot be set"),
        );
    }
    let val = value.and_then(scalar_text);
    match name.as_str() {
        "autocommit" => match val.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("0" | "1" | "on" | "off" | "true" | "false") => allow("set"),
            _ => reject("set", "autocommit accepts only boolean literals"),
        },
        "time_zone" => match val {
            Some(_) => allow("set"),
            None => reject("set", "time_zone accepts only literal values"),
        },
        n if n.starts_with("character_set_") => match val {
            Some(v) if charset_allowed(&v) => allow("set"),
            _ => reject(
                "set_charset",
                format!("{n} accepts only ASCII-transparent charsets"),
            ),
        },
        n if n.starts_with("collation_") => match val {
            Some(v) if collation_allowed(&v) => allow("set"),
            _ => reject(
                "set_charset",
                format!("{n} accepts only collations of ASCII-transparent charsets"),
            ),
        },
        other => reject(
            "set",
            format!("SET {other:?} is not in the allowed variable list"),
        ),
    }
}

/// Literal-ish scalar: quoted string, number, or bare keyword identifier
/// (ON/OFF/utf8mb4). Anything else (expressions, subqueries) → None.
fn scalar_text(e: &Expr) -> Option<String> {
    match e {
        Expr::Value(v) => match &v.value {
            Value::SingleQuotedString(s) | Value::DoubleQuotedString(s) => Some(s.clone()),
            Value::Number(n, _) => Some(n.clone()),
            _ => None,
        },
        Expr::Identifier(i) => Some(i.value.clone()),
        _ => None,
    }
}

fn ident_parts(name: &ObjectName) -> Option<Vec<String>> {
    name.0
        .iter()
        .map(|p| match p {
            ObjectNamePart::Identifier(i) => Some(i.value.clone()),
            _ => None,
        })
        .collect()
}

fn single_ident(name: &ObjectName) -> Option<String> {
    match ident_parts(name) {
        Some(parts) if parts.len() == 1 => Some(parts.into_iter().next().unwrap()),
        _ => None,
    }
}

fn kind_name(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Insert { .. } => "INSERT",
        Statement::Update { .. } => "UPDATE",
        Statement::Delete { .. } => "DELETE",
        Statement::Drop { .. } => "DROP",
        Statement::Truncate { .. } => "TRUNCATE",
        Statement::CreateTable { .. } => "CREATE TABLE",
        Statement::AlterTable { .. } => "ALTER TABLE",
        Statement::ShowVariable { .. } | Statement::ShowTables { .. } => "SHOW",
        Statement::Use { .. } => "USE",
        Statement::StartTransaction { .. } => "BEGIN/START TRANSACTION",
        Statement::Commit { .. } => "COMMIT",
        Statement::Rollback { .. } => "ROLLBACK",
        Statement::Call { .. } => "CALL",
        Statement::Prepare { .. } => "PREPARE",
        Statement::Execute { .. } => "EXECUTE",
        Statement::Kill { .. } => "KILL",
        _ => "other",
    }
}
