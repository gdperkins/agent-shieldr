//! Layer-1 SQL classification for the MySQL engine (M1: SELECT-only).
//!
//! sqlparser-rs (MySqlDialect) under a scoped PRD exception — see DECISIONS.md
//! "MySQL engine (M1)". The allowlist principle from the PG engine carries
//! over exactly: anything not explicitly allowed — including anything the
//! parser cannot parse — is rejected. Parser gaps therefore fail closed.

use std::ops::ControlFlow;

use sqlparser::ast::{Query, SetExpr, Statement, Visit, Visitor};
use sqlparser::dialect::MySqlDialect;
use sqlparser::parser::Parser;

#[derive(Debug, Clone)]
pub enum Verdict {
    Allow { kind: &'static str },
    Reject { kind: String, reason: String },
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
        other => reject(
            "not_allowed",
            format!(
                "statement kind not permitted (M1 allows SELECT only): {}",
                kind_name(other)
            ),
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
        ControlFlow::Continue(()) => Verdict::Allow { kind: "select" },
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
