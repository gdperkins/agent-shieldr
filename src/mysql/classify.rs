//! Layer-1 SQL classification for the MySQL engine (M2 allowlist).
//!
//! sqlparser-rs (MySqlDialect) under a scoped PRD exception — see DECISIONS.md
//! "MySQL engine (M1)". The allowlist principle from the PG engine carries
//! over exactly: anything not explicitly allowed — including anything the
//! parser cannot parse — is rejected. Parser gaps therefore fail closed.

use std::ops::ControlFlow;

use sqlparser::ast::{
    BinaryOperator, ContextModifier, Expr, Function, FunctionArguments, KillType, LimitClause,
    ObjectName, ObjectNamePart, Query, Set, SetExpr, Statement, TableFactor, TransactionAccessMode,
    TransactionMode, Use, Value, Visit, Visitor,
};
use sqlparser::dialect::MySqlDialect;
use sqlparser::parser::Parser;

use crate::rules::DenyTable;

#[derive(Debug, Clone)]
pub struct Allowed {
    pub kind: &'static str,
    /// SQL to forward instead of the client's text (BEGIN is forced to
    /// START TRANSACTION READ ONLY; unbounded SELECTs gain LIMIT max_rows).
    /// None → forward the original bytes.
    pub forward_sql: Option<String>,
    /// `USE <db>`: the session updates its tracked current database with
    /// this value once the server confirms the switch.
    pub use_db: Option<String>,
    /// `KILL QUERY <id>`: the session translates this proxy-issued id to the
    /// real upstream thread id and executes the kill on a side connection.
    /// The statement is NEVER forwarded as-is.
    pub kill_query: Option<u64>,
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
        kill_query: None,
    })
}

fn reject(kind: &str, reason: impl Into<String>) -> Verdict {
    Verdict::Reject {
        kind: kind.to_string(),
        reason: reason.into(),
    }
}

pub struct ClassifyCtx<'a> {
    pub deny_tables: &'a [DenyTable],
    /// The session's tracked current database: qualifies unqualified
    /// relation references for deny-table matching.
    pub current_db: &'a str,
    /// Row cap for layer-A LIMIT injection (`Settings.max_rows`, always > 0).
    pub max_rows: i64,
}

/// Functions whose presence anywhere in a statement rejects it. Matching is
/// on the last segment of the (possibly qualified) name, case-insensitively.
/// `LAST_INSERT_ID` is special-cased in the visitor: only the with-argument
/// form (which writes session state) is blocked.
pub const FUNCTION_BLOCKLIST: &[&str] = &[
    // Server filesystem read → exfiltration of files readable by mysqld.
    "load_file",
    // Advisory locks: a "read-only" session could starve writers.
    "get_lock",
    "release_lock",
    "release_all_locks",
    "is_free_lock",
    "is_used_lock",
    // Time burners (DoS; SLEEP is spec-listed, BENCHMARK is the same family).
    "sleep",
    "benchmark",
    // Replication waits: block until a coordinate is reached (unbounded).
    "master_pos_wait",
    "source_pos_wait",
    // MariaDB sequence manipulation writes sequence state.
    "setval",
    "nextval",
];

fn function_blocked(last_segment: &str) -> bool {
    let l = last_segment.to_ascii_lowercase();
    FUNCTION_BLOCKLIST.contains(&l.as_str())
}

pub fn classify(sql: &str, ctx: &ClassifyCtx) -> Verdict {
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
        1 => classify_statement(&statements[0], ctx),
        n => reject(
            "multi_statement",
            format!("multi-statement batches are not permitted ({n} statements)"),
        ),
    }
}

fn classify_statement(stmt: &Statement, ctx: &ClassifyCtx) -> Verdict {
    // The positional walk runs over the WHOLE statement for every allowed
    // kind: functions in any expression position (including EXPLAIN's inner
    // statement and SET values), relations in any table position, `:=`
    // anywhere, and the read-only shape of every nested Query.
    if let ControlFlow::Break((kind, reason)) = stmt.visit(&mut StatementGuard { ctx }) {
        return reject(&kind, reason);
    }
    match stmt {
        // Shape checks (locking clauses, INTO, nested DML, …) live in
        // StatementGuard above. An unbounded top-level SELECT gets `LIMIT
        // max_rows` injected (layer A); a bounded SELECT — any existing
        // LIMIT, however large — is left to the runtime cap (layer B),
        // mirroring the PG engine's split. Deparse via Display; placeholders
        // survive unchanged.
        Statement::Query(q) => {
            // `FETCH FIRST n ROWS ONLY` lives in `Query.fetch`, not
            // `limit_clause` — it already bounds the query, and injecting a
            // LIMIT beside it is a syntax error on MariaDB.
            if q.limit_clause.is_none() && q.fetch.is_none() {
                let mut q2 = q.clone();
                q2.limit_clause = Some(LimitClause::LimitOffset {
                    limit: Some(Expr::value(Value::Number(ctx.max_rows.to_string(), false))),
                    offset: None,
                    limit_by: vec![],
                });
                Verdict::Allow(Allowed {
                    kind: "select",
                    forward_sql: Some(Statement::Query(q2).to_string()),
                    use_db: None,
                    kill_query: None,
                })
            } else {
                allow("select")
            }
        }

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
        | Statement::ShowProcessList { .. } => allow("show"),

        // SHOW CREATE TABLE's object name is NOT routed through
        // pre_visit_relation by sqlparser (empirically verified) — deny-check
        // it explicitly.
        Statement::ShowCreate { obj_name, .. } => {
            if let Some(reason) = deny_violation(obj_name, ctx) {
                return reject("deny_table", reason);
            }
            allow("show")
        }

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
            // Inner SELECT's read-only shape, deny-tables, and the function
            // blocklist are all enforced by the whole-statement StatementGuard
            // walk above (it descends into EXPLAIN's inner statement).
            // Plain EXPLAIN of DML never executes on MySQL — allowed, same
            // policy as the PG engine.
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
                    kill_query: None,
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
                kill_query: None,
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

        // ---- cancel translation ----------------------------------------------
        // The one permitted KILL form. The id is the proxy-issued synthetic
        // connection id; the session maps it to the real upstream thread and
        // executes the kill on a fresh side connection — the client's text
        // never reaches the upstream.
        Statement::Kill {
            modifier: Some(KillType::Query),
            id,
        } => Verdict::Allow(Allowed {
            kind: "kill_query",
            forward_sql: None,
            use_db: None,
            kill_query: Some(*id),
        }),
        Statement::Kill { .. } => reject(
            "kill",
            "only KILL QUERY <proxy-issued-connection-id> is permitted",
        ),

        other => reject(
            "not_allowed",
            format!("statement kind not permitted: {}", kind_name(other)),
        ),
    }
}

/// The single exhaustive walk over a whole statement. Runs for every allowed
/// statement kind and enforces, in one pass: the read-only shape of every
/// nested `Query` (existing `body_read_violation` logic, unchanged), the
/// function blocklist in every expression position (including EXPLAIN's
/// inner statement and SET values), table-valued functions in FROM, `:=`
/// session-state assignments anywhere, and deny-tables on every visited
/// relation. `Break` carries (reject-kind, reason). Unmatched/unknown AST
/// shapes are not specially handled here — they simply don't match any of
/// the guarded patterns and fall through to `ControlFlow::Continue`, which is
/// safe because non-guarded positions have no side channel of their own; the
/// guarded positions above are the exhaustive fail-closed inventory.
struct StatementGuard<'a, 'b> {
    ctx: &'a ClassifyCtx<'b>,
}

impl Visitor for StatementGuard<'_, '_> {
    type Break = (String, String);

    fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<Self::Break> {
        if !q.locks.is_empty() {
            return ControlFlow::Break((
                "select_side_channel".into(),
                "SELECT with a locking clause (FOR UPDATE/SHARE) is not permitted".into(),
            ));
        }
        if let Some(reason) = body_read_violation(&q.body) {
            return ControlFlow::Break(("select_side_channel".into(), reason.into()));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        if let Some(reason) = deny_violation(relation, self.ctx) {
            return ControlFlow::Break(("deny_table".into(), reason));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<Self::Break> {
        // A table-valued function in FROM is a function call in table
        // position, under either of two distinct sqlparser AST shapes:
        // `name(args)` (TableFactor::Table with args) and `[LATERAL]
        // name(args)` (TableFactor::Function — LATERAL is not valid
        // MySQL/MariaDB syntax, but the classifier must still fail closed on
        // it rather than silently miss the name). The function's ARGS are
        // separate `Expr`s already walked by `pre_visit_expr`, so only the
        // top-level NAME needs the blocklist check here. This is NOT a
        // deny-tables check — a table-valued function name is not a
        // relation.
        let name = match tf {
            TableFactor::Table {
                name,
                args: Some(_),
                ..
            } => Some(name),
            TableFactor::Function { name, .. } => Some(name),
            _ => None,
        };
        if let Some(name) = name {
            if let Some(reason) = table_function_blocklist_violation(name) {
                return ControlFlow::Break(("function_blocked".into(), reason));
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Function(f) => {
                if let Some(reason) = function_violation(f) {
                    return ControlFlow::Break(("function_blocked".into(), reason));
                }
            }
            Expr::BinaryOp {
                op: BinaryOperator::Assignment,
                ..
            } => {
                return ControlFlow::Break((
                    "session_state_write".into(),
                    "@var := … assignment writes session state and is not permitted".into(),
                ));
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

/// Blocklist check for a table-valued function's name in FROM position
/// (`name(args)` or `[LATERAL] name(args)`). Mirrors `function_violation`'s
/// name check, but table-valued functions have no `LAST_INSERT_ID`-style
/// nuance to special-case.
fn table_function_blocklist_violation(name: &ObjectName) -> Option<String> {
    // An unparseable/non-identifier name part (not reachable under MySqlDialect
    // today — only some other dialects, e.g. Snowflake, generate non-Identifier
    // ObjectNameParts) must fail closed, matching `function_violation`.
    let last = match ident_parts(name).and_then(|parts| parts.last().cloned()) {
        Some(last) => last,
        None => return Some("function with an unsupported name form is not permitted".into()),
    };
    if function_blocked(&last) {
        return Some(format!("function {last:?} is not permitted"));
    }
    None
}

fn function_violation(f: &Function) -> Option<String> {
    // An unparseable/non-identifier name part (not reachable under
    // MySqlDialect today — only some other dialects, e.g. Snowflake,
    // generate non-Identifier ObjectNameParts) must fail closed: treat it as
    // a violation, not a pass, for consistency with `deny_violation`.
    let last = match ident_parts(&f.name).and_then(|parts| parts.last().cloned()) {
        Some(last) => last,
        None => return Some("function with an unsupported name form is not permitted".into()),
    };
    if function_blocked(&last) {
        return Some(format!("function {last:?} is not permitted"));
    }
    // LAST_INSERT_ID(expr) writes the session's insert-id state; the
    // no-argument form only reads it.
    if last.eq_ignore_ascii_case("last_insert_id") {
        if let FunctionArguments::List(l) = &f.args {
            if !l.args.is_empty() {
                return Some(
                    "LAST_INSERT_ID with an argument sets session state and is not permitted"
                        .into(),
                );
            }
        }
    }
    None
}

/// Deny-tables check for one referenced relation. Unqualified references are
/// qualified with the session's tracked current database; references with
/// more than two parts don't exist in MySQL — fail closed.
fn deny_violation(relation: &ObjectName, ctx: &ClassifyCtx) -> Option<String> {
    if ctx.deny_tables.is_empty() {
        return None;
    }
    let parts = match ident_parts(relation) {
        Some(p) => p,
        None => return Some("unsupported relation name form".into()),
    };
    let (schema, name) = match parts.len() {
        1 => (ctx.current_db.to_string(), parts[0].clone()),
        2 => (parts[0].clone(), parts[1].clone()),
        _ => {
            return Some(format!(
                "relation {:?} has too many qualifiers",
                parts.join(".")
            ))
        }
    };
    for rule in ctx.deny_tables {
        if rule.matches(&schema, &name) {
            return Some(format!("table {schema}.{name} is deny-listed"));
        }
    }
    None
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
    let name = if raw.starts_with("@@global.") {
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
