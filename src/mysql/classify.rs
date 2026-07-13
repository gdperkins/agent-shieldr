//! Layer-1 SQL classification for the MySQL engine (M1: SELECT-only).
//!
//! sqlparser-rs (MySqlDialect) under a scoped PRD exception — see DECISIONS.md
//! "MySQL engine (M1)". The allowlist principle from the PG engine carries
//! over exactly: anything not explicitly allowed — including anything the
//! parser cannot parse — is rejected. Parser gaps therefore fail closed.

use sqlparser::ast::{Query, SetExpr, Statement};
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
    if !q.locks.is_empty() {
        return reject(
            "locking_select",
            "SELECT with a locking clause (FOR UPDATE/SHARE) is not permitted",
        );
    }
    if let Some(reason) = body_disallowed(&q.body) {
        return reject("select_side_channel", reason);
    }
    Verdict::Allow { kind: "select" }
}

/// Walks the set-expression tree; returns a rejection reason for anything
/// that is not a plain read (SELECT INTO, nested DML, unknown node kinds).
fn body_disallowed(body: &SetExpr) -> Option<String> {
    match body {
        SetExpr::Select(s) => {
            if s.into.is_some() {
                return Some("SELECT ... INTO is not permitted".into());
            }
            None
        }
        SetExpr::Query(q) => {
            if !q.locks.is_empty() {
                return Some("nested SELECT with a locking clause is not permitted".into());
            }
            body_disallowed(&q.body)
        }
        SetExpr::SetOperation { left, right, .. } => {
            body_disallowed(left).or_else(|| body_disallowed(right))
        }
        SetExpr::Values(_) => None,
        // Insert/Update/Delete/Table and any future variants: fail closed.
        other => Some(format!(
            "query body not permitted: {}",
            set_expr_name(other)
        )),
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

fn set_expr_name(e: &SetExpr) -> &'static str {
    match e {
        SetExpr::Insert(_) => "INSERT",
        SetExpr::Update(_) => "UPDATE",
        SetExpr::Table(_) => "TABLE",
        _ => "other",
    }
}
