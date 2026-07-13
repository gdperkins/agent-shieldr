//! Statement classification: every SQL string entering via simple `Query` or
//! extended `Parse` is parsed with pg_query (the real Postgres parser) and
//! classified per statement against an ALLOWLIST. Statement kinds not
//! explicitly allowed are rejected — unknown node types fail closed.

pub mod rewrite;
pub mod rules;

use crate::config::Settings;
use pg_query::protobuf::{self, node::Node as N};
use rules::{collect_facts, function_blocked, AstFacts, DenyTable};

/// GUCs the agent may SET/RESET. Everything else is rejected — this closes
/// `SET default_transaction_read_only = off`, `SET search_path`, `SET role`,
/// `SET session_authorization`, `SET transaction_read_only`, ...
pub const GUC_ALLOWLIST: &[&str] = &[
    "application_name",
    "client_encoding",
    "datestyle",
    "timezone",
    "extra_float_digits",
    "standard_conforming_strings",
    "intervalstyle",
    "bytea_output",
    "client_min_messages",
];

/// Per-statement metadata the session needs after a statement is allowed.
#[derive(Debug, Clone, Default)]
pub struct StmtInfo {
    pub kind: String,
    /// The statement's original text (for audit).
    pub sql: String,
    /// True when this specific statement was rewritten (BEGIN READ ONLY,
    /// LIMIT injection).
    pub rewritten: bool,
    /// The deparsed replacement SQL when rewritten (for audit sql_forwarded).
    pub forwarded_sql: Option<String>,
    /// Statement may return masked columns → force text formats on Bind.
    pub possibly_masked: bool,
    /// DISCARD ALL: guards must be re-applied before ReadyForQuery.
    pub reapply_guards: bool,
    pub declares_cursor: Option<String>,
    pub fetches_cursor: Option<String>,
    /// CLOSE <name>; empty string means CLOSE ALL.
    pub closes_cursor: Option<String>,
    pub is_copy_out: bool,
}

#[derive(Debug)]
pub enum Outcome {
    Allow {
        /// `Some` when any statement was rewritten: the full deparsed
        /// replacement for the message's SQL.
        forward_sql: Option<String>,
        stmts: Vec<StmtInfo>,
    },
    Reject {
        reason: String,
        detail: String,
    },
    /// Syntax error: forward as-is (upstream will error), audit as
    /// unparseable. Layer 2 (default_transaction_read_only) still holds.
    Unparseable,
}

pub struct PolicyEngine {
    deny_tables: Vec<DenyTable>,
    allow_copy_to: bool,
    max_rows: i64,
    has_wildcard_mask: bool,
    has_masks: bool,
    /// Test-only escape hatch proving layer 2 alone stops writes; always
    /// true in production paths.
    pub enforce: bool,
}

impl PolicyEngine {
    pub fn new(settings: &Settings) -> PolicyEngine {
        PolicyEngine {
            deny_tables: settings
                .deny_tables
                .iter()
                .map(|d| DenyTable::parse(d))
                .collect(),
            allow_copy_to: settings.allow_copy_to,
            max_rows: settings.max_rows,
            has_wildcard_mask: settings.masks.iter().any(|m| m.table.is_none()),
            has_masks: !settings.masks.is_empty(),
            enforce: settings.layer1_enforce,
        }
    }

    /// Classifies a full message's SQL (may contain multiple statements —
    /// simple protocol). If ANY statement is rejected the whole message is
    /// rejected and nothing is forwarded.
    pub fn evaluate(&self, sql: &str) -> Outcome {
        let parsed = match pg_query::parse(sql) {
            Ok(p) => p,
            Err(_) => return Outcome::Unparseable,
        };
        let originals = split_originals(sql, parsed.protobuf.stmts.len());
        let mut tree = parsed.protobuf;
        let mut stmts = Vec::with_capacity(tree.stmts.len());
        let mut changed = false;

        for (idx, raw) in tree.stmts.iter_mut().enumerate() {
            let Some(node) = raw.stmt.as_mut().and_then(|s| s.node.as_mut()) else {
                continue;
            };
            let original = originals
                .get(idx)
                .cloned()
                .unwrap_or_else(|| sql.to_string());
            match self.classify(node, &original) {
                Ok(mut info) => {
                    if !self.enforce {
                        info.rewritten = false;
                    }
                    changed |= info.rewritten;
                    stmts.push(info);
                }
                Err((reason, detail)) => {
                    if self.enforce {
                        return Outcome::Reject { reason, detail };
                    }
                    // enforcement off (layer-2 test mode): let it through
                    stmts.push(StmtInfo {
                        kind: detail,
                        sql: original,
                        ..StmtInfo::default()
                    });
                }
            }
        }

        let forward_sql = if changed {
            match tree.deparse() {
                Ok(s) => Some(s),
                Err(e) => {
                    // Never forward something we failed to regenerate.
                    return Outcome::Reject {
                        reason: format!("internal rewrite error: {e}"),
                        detail: "rewrite".into(),
                    };
                }
            }
        } else {
            None
        };
        Outcome::Allow { forward_sql, stmts }
    }

    /// Classifies the SQL of an extended-protocol Parse message, which must
    /// contain at most one statement.
    pub fn evaluate_parse(&self, sql: &str) -> Outcome {
        match pg_query::parse(sql) {
            Ok(p) if p.protobuf.stmts.len() > 1 && self.enforce => Outcome::Reject {
                reason: "cannot insert multiple commands into a prepared statement".into(),
                detail: "multi-statement".into(),
            },
            Ok(_) => self.evaluate(sql),
            Err(_) => Outcome::Unparseable,
        }
    }

    // -----------------------------------------------------------------
    // Per-statement classification (the allowlist)
    // -----------------------------------------------------------------

    fn classify(
        &self,
        node: &mut pg_query::NodeEnum,
        original: &str,
    ) -> Result<StmtInfo, (String, String)> {
        let reject = |reason: &str, detail: &str| Err((reason.to_string(), detail.to_string()));

        match node {
            N::SelectStmt(s) => {
                let mut info = self.check_select(s, original, true)?;
                info.sql = original.to_string();
                Ok(info)
            }

            N::ExplainStmt(e) => {
                let analyze = explain_is_analyze(&e.options);
                let Some(inner) = e.query.as_mut().and_then(|q| q.node.as_mut()) else {
                    return reject("EXPLAIN without a statement", "explain");
                };
                if analyze {
                    // EXPLAIN ANALYZE executes the statement: classify it.
                    match inner {
                        N::SelectStmt(s) => {
                            // No LIMIT injection: output rows are plan text.
                            self.check_select_readonly(s)?;
                        }
                        other => {
                            return reject(
                                &format!(
                                    "EXPLAIN ANALYZE executes the inner statement; {} is blocked \
                                     (policy: readonly)",
                                    node_kind_name(other)
                                ),
                                "explain_analyze",
                            );
                        }
                    }
                } else {
                    // Plain EXPLAIN never executes — but deny-listed tables
                    // and blocklisted functions stay off-limits even in
                    // plans (deny-by-default).
                    let facts = facts_of(inner);
                    self.check_deny_tables(&facts)?;
                    self.check_functions(&facts)?;
                }
                Ok(StmtInfo {
                    kind: "explain".into(),
                    sql: original.to_string(),
                    ..StmtInfo::default()
                })
            }

            N::VariableSetStmt(v) => {
                let kind = protobuf::VariableSetKind::try_from(v.kind)
                    .unwrap_or(protobuf::VariableSetKind::Undefined);
                use protobuf::VariableSetKind::*;
                let allowed = match kind {
                    VarSetValue | VarSetDefault | VarSetCurrent | VarReset => guc_allowed(&v.name),
                    VarSetMulti | VarResetAll | Undefined => false,
                };
                if !allowed {
                    let what = if matches!(kind, VarReset | VarResetAll) {
                        "RESET"
                    } else {
                        "SET"
                    };
                    return reject(
                        &format!(
                            "{what} {:?} is not in the allowed GUC list",
                            if v.name.is_empty() { "…" } else { &v.name }
                        ),
                        "set",
                    );
                }
                Ok(StmtInfo {
                    kind: "set".into(),
                    sql: original.to_string(),
                    ..StmtInfo::default()
                })
            }

            N::VariableShowStmt(_) => Ok(StmtInfo {
                kind: "show".into(),
                sql: original.to_string(),
                ..StmtInfo::default()
            }),

            N::TransactionStmt(t) => {
                use protobuf::TransactionStmtKind::*;
                let kind = protobuf::TransactionStmtKind::try_from(t.kind)
                    .unwrap_or(protobuf::TransactionStmtKind::Undefined);
                match kind {
                    TransStmtBegin | TransStmtStart => {
                        rewrite::force_begin_read_only(t);
                        Ok(StmtInfo {
                            kind: "begin".into(),
                            sql: original.to_string(),
                            rewritten: true,
                            ..StmtInfo::default()
                        })
                    }
                    TransStmtCommit => Ok(simple_info("commit", original)),
                    TransStmtRollback => Ok(simple_info("rollback", original)),
                    TransStmtSavepoint => Ok(simple_info("savepoint", original)),
                    TransStmtRelease => Ok(simple_info("release", original)),
                    TransStmtRollbackTo => Ok(simple_info("rollback_to", original)),
                    TransStmtPrepare | TransStmtCommitPrepared | TransStmtRollbackPrepared => {
                        reject("two-phase commit is blocked", "prepare_transaction")
                    }
                    Undefined => reject("unrecognized transaction statement", "transaction"),
                }
            }

            N::DeclareCursorStmt(d) => {
                let Some(N::SelectStmt(inner)) = d.query.as_mut().and_then(|q| q.node.as_mut())
                else {
                    return reject("DECLARE CURSOR over a non-SELECT statement", "declare");
                };
                // Row cap for cursors is enforced at runtime (FETCH
                // counting) — no LIMIT injection here.
                let select_info = self.check_select_readonly(inner)?;
                Ok(StmtInfo {
                    kind: "declare".into(),
                    sql: original.to_string(),
                    possibly_masked: select_info.possibly_masked,
                    declares_cursor: Some(d.portalname.clone()),
                    ..StmtInfo::default()
                })
            }

            N::FetchStmt(f) => {
                let is_move = f.ismove;
                Ok(StmtInfo {
                    kind: if is_move { "move" } else { "fetch" }.into(),
                    sql: original.to_string(),
                    fetches_cursor: (!is_move).then(|| f.portalname.clone()),
                    // Fetched rows may come from a cursor over masked tables.
                    possibly_masked: self.has_masks,
                    ..StmtInfo::default()
                })
            }

            N::ClosePortalStmt(c) => Ok(StmtInfo {
                kind: "close".into(),
                sql: original.to_string(),
                closes_cursor: Some(c.portalname.clone()),
                ..StmtInfo::default()
            }),

            N::CopyStmt(c) => {
                if !self.allow_copy_to {
                    return reject(
                        "COPY is blocked (enable COPY TO STDOUT with allow_copy_to)",
                        "copy",
                    );
                }
                if c.is_from {
                    return reject("COPY FROM writes to the database", "copy_from");
                }
                if !c.filename.is_empty() {
                    return reject("server-side COPY TO file is blocked", "copy_file");
                }
                if self.has_masks {
                    // CopyData streams cannot be masked (PRD §3) — with mask
                    // rules configured, COPY would be an exfiltration bypass.
                    return reject(
                        "COPY TO is blocked while mask rules are configured \
                         (COPY output cannot be masked)",
                        "copy",
                    );
                }
                if let Some(rel) = &c.relation {
                    let facts = AstFacts {
                        relations: vec![(rel.schemaname.clone(), rel.relname.clone())],
                        ..AstFacts::default()
                    };
                    self.check_deny_tables(&facts)?;
                }
                if let Some(inner) = c.query.as_mut().and_then(|q| q.node.as_mut()) {
                    match inner {
                        N::SelectStmt(s) => {
                            self.check_select_readonly(s)?;
                        }
                        other => {
                            return reject(
                                &format!("COPY ({}) is blocked", node_kind_name(other)),
                                "copy",
                            )
                        }
                    }
                }
                Ok(StmtInfo {
                    kind: "copy_to".into(),
                    sql: original.to_string(),
                    is_copy_out: true,
                    ..StmtInfo::default()
                })
            }

            N::DiscardStmt(d) => {
                let all = d.target == protobuf::DiscardMode::DiscardAll as i32;
                Ok(StmtInfo {
                    kind: "discard".into(),
                    sql: original.to_string(),
                    reapply_guards: all,
                    ..StmtInfo::default()
                })
            }

            // ---------------- explicit rejections with clear reasons -----
            N::InsertStmt(_) | N::UpdateStmt(_) | N::DeleteStmt(_) | N::MergeStmt(_) => reject(
                "write statements are blocked (policy: readonly)",
                node_kind_name(node),
            ),
            N::TruncateStmt(_) => reject("TRUNCATE is blocked (policy: readonly)", "truncate"),
            N::CreateTableAsStmt(_) => reject(
                "CREATE TABLE AS / SELECT INTO is blocked (policy: readonly)",
                "create_table_as",
            ),
            N::ListenStmt(_) | N::UnlistenStmt(_) | N::NotifyStmt(_) => {
                reject("LISTEN/NOTIFY is blocked", node_kind_name(node))
            }
            N::LockStmt(_) => reject("LOCK TABLE is blocked", "lock"),
            N::DoStmt(_) => reject("DO blocks are blocked", "do"),
            N::CallStmt(_) => reject("CALL is blocked (procedures may write)", "call"),
            N::PrepareStmt(_) | N::ExecuteStmt(_) | N::DeallocateStmt(_) => reject(
                "SQL-level PREPARE/EXECUTE/DEALLOCATE is blocked \
                 (protocol-level prepared statements are supported)",
                node_kind_name(node),
            ),
            N::VacuumStmt(_) => reject("VACUUM/ANALYZE is blocked", "vacuum"),

            // ---------------- allowlist catch-all: everything else -------
            other => reject(
                &format!(
                    "statement kind {} is not allowed (policy: readonly)",
                    node_kind_name(other)
                ),
                node_kind_name(other),
            ),
        }
    }

    /// Full checks for a top-level SELECT (incl. LIMIT injection).
    fn check_select(
        &self,
        s: &mut protobuf::SelectStmt,
        original: &str,
        cap_limit: bool,
    ) -> Result<StmtInfo, (String, String)> {
        let mut info = self.check_select_readonly(s)?;
        if cap_limit && self.enforce && rewrite::cap_select_limit(s, self.max_rows) {
            info.rewritten = true;
        }
        info.sql = original.to_string();
        Ok(info)
    }

    /// Read-only checks for a SELECT subtree (no LIMIT changes).
    fn check_select_readonly(
        &self,
        s: &mut protobuf::SelectStmt,
    ) -> Result<StmtInfo, (String, String)> {
        if s.into_clause.is_some() {
            return Err((
                "SELECT INTO creates a table (policy: readonly)".into(),
                "select_into".into(),
            ));
        }
        let facts = facts_of_select(s);
        if !s.locking_clause.is_empty() || facts.has_locking {
            return Err((
                "SELECT ... FOR UPDATE/SHARE takes row locks and is blocked".into(),
                "select_for_update".into(),
            ));
        }
        if facts.has_dml {
            return Err((
                "data-modifying statement inside CTE/subquery is blocked (policy: readonly)".into(),
                "cte_dml".into(),
            ));
        }
        self.check_deny_tables(&facts)?;
        self.check_functions(&facts)?;
        Ok(StmtInfo {
            kind: "select".into(),
            possibly_masked: self.possibly_masked(&facts),
            ..StmtInfo::default()
        })
    }

    fn check_deny_tables(&self, facts: &AstFacts) -> Result<(), (String, String)> {
        for (schema, name) in &facts.relations {
            for deny in &self.deny_tables {
                if deny.matches(schema, name) {
                    return Err((
                        format!("table \"{name}\" is deny-listed"),
                        "deny_table".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_functions(&self, facts: &AstFacts) -> Result<(), (String, String)> {
        for func in &facts.functions {
            if function_blocked(func) {
                return Err((
                    format!("function \"{func}\" is blocked"),
                    "blocked_function".into(),
                ));
            }
        }
        Ok(())
    }

    /// Whether this statement's result set might contain masked columns, used
    /// to decide if Bind result formats must be forced to text.
    ///
    /// A statement-visible relation name may be a VIEW whose columns resolve
    /// (via OID) to a masked base table — the view's name won't match any
    /// rule. So when non-wildcard rules exist we conservatively flag any
    /// statement that references a relation: the real decision is made later
    /// by OID resolution against the RowDescription. The extra Bind rewrites
    /// are cheap and only happen while masking is enabled.
    fn possibly_masked(&self, facts: &AstFacts) -> bool {
        if !self.has_masks {
            return false;
        }
        if self.has_wildcard_mask {
            return true;
        }
        !facts.relations.is_empty()
    }
}

fn simple_info(kind: &str, original: &str) -> StmtInfo {
    StmtInfo {
        kind: kind.into(),
        sql: original.to_string(),
        ..StmtInfo::default()
    }
}

/// Does this EXPLAIN option list turn on ANALYZE (i.e. actually execute the
/// statement)? Absent argument means true; explicit args may be booleans,
/// integers, or on/off strings.
fn explain_is_analyze(options: &[protobuf::Node]) -> bool {
    options.iter().any(|opt| {
        let Some(N::DefElem(d)) = &opt.node else {
            return false;
        };
        if !d.defname.eq_ignore_ascii_case("analyze") && !d.defname.eq_ignore_ascii_case("analyse")
        {
            return false;
        }
        match d.arg.as_ref().and_then(|a| a.node.as_ref()) {
            None => true, // EXPLAIN (ANALYZE)
            Some(N::Boolean(b)) => b.boolval,
            Some(N::Integer(i)) => i.ival != 0,
            Some(N::Float(f)) => f.fval.parse::<f64>().map(|v| v != 0.0).unwrap_or(true),
            Some(N::String(s)) => {
                matches!(
                    s.sval.to_ascii_lowercase().as_str(),
                    "true" | "on" | "yes" | "1"
                )
            }
            Some(N::AConst(c)) => match &c.val {
                Some(protobuf::a_const::Val::Boolval(b)) => b.boolval,
                Some(protobuf::a_const::Val::Ival(i)) => i.ival != 0,
                Some(protobuf::a_const::Val::Sval(s)) => matches!(
                    s.sval.to_ascii_lowercase().as_str(),
                    "true" | "on" | "yes" | "1"
                ),
                _ => true,
            },
            // Unknown shape: fail closed (treat as executing).
            Some(_) => true,
        }
    })
}

fn guc_allowed(name: &str) -> bool {
    GUC_ALLOWLIST.iter().any(|g| g.eq_ignore_ascii_case(name))
}

fn facts_of(node: &pg_query::NodeEnum) -> AstFacts {
    let mut facts = AstFacts::default();
    if let Ok(json) = serde_json::to_value(node) {
        collect_facts(&json, &mut facts);
    } else {
        // Serialization can't realistically fail, but fail closed if it does.
        facts.has_dml = true;
    }
    facts
}

fn facts_of_select(s: &protobuf::SelectStmt) -> AstFacts {
    let mut facts = AstFacts::default();
    match serde_json::to_value(s) {
        Ok(json) => collect_facts(&json, &mut facts),
        Err(_) => facts.has_dml = true,
    }
    facts
}

/// Human-readable node kind for error details and audit `kind` fields.
pub fn node_kind_name(node: &pg_query::NodeEnum) -> &'static str {
    match node {
        N::InsertStmt(_) => "insert",
        N::UpdateStmt(_) => "update",
        N::DeleteStmt(_) => "delete",
        N::MergeStmt(_) => "merge",
        N::SelectStmt(_) => "select",
        N::CreateStmt(_) => "create_table",
        N::IndexStmt(_) => "create_index",
        N::DropStmt(_) => "drop",
        N::AlterTableStmt(_) => "alter_table",
        N::GrantStmt(_) => "grant",
        N::CommentStmt(_) => "comment",
        N::SecLabelStmt(_) => "security_label",
        N::ReindexStmt(_) => "reindex",
        N::ClusterStmt(_) => "cluster",
        N::RefreshMatViewStmt(_) => "refresh_materialized_view",
        N::CreateFunctionStmt(_) => "create_function",
        N::CreatedbStmt(_) => "create_database",
        N::DropdbStmt(_) => "drop_database",
        N::CreateRoleStmt(_) => "create_role",
        N::AlterRoleStmt(_) => "alter_role",
        N::DropRoleStmt(_) => "drop_role",
        N::ListenStmt(_) => "listen",
        N::UnlistenStmt(_) => "unlisten",
        N::NotifyStmt(_) => "notify",
        N::PrepareStmt(_) => "prepare",
        N::ExecuteStmt(_) => "execute",
        N::DeallocateStmt(_) => "deallocate",
        N::CreateSchemaStmt(_) => "create_schema",
        N::ViewStmt(_) => "create_view",
        N::RuleStmt(_) => "create_rule",
        N::CreateTrigStmt(_) => "create_trigger",
        N::CreateSeqStmt(_) => "create_sequence",
        N::AlterSeqStmt(_) => "alter_sequence",
        N::CreateExtensionStmt(_) => "create_extension",
        N::AlterSystemStmt(_) => "alter_system",
        N::CreateTableSpaceStmt(_) => "create_tablespace",
        N::AlterOwnerStmt(_) => "alter_owner",
        N::RenameStmt(_) => "rename",
        N::CheckPointStmt(_) => "checkpoint",
        N::LoadStmt(_) => "load",
        N::CreatePolicyStmt(_) => "create_policy",
        N::CreateSubscriptionStmt(_) => "create_subscription",
        N::CreatePublicationStmt(_) => "create_publication",
        N::ImportForeignSchemaStmt(_) => "import_foreign_schema",
        _ => "unknown",
    }
}

/// Splits the original SQL into per-statement strings so audit events carry
/// each statement's own text. Falls back to `None` on count mismatch.
fn split_originals(sql: &str, expected: usize) -> Vec<String> {
    match pg_query::split_with_parser(sql) {
        Ok(parts) if parts.len() == expected => {
            parts.into_iter().map(|p| p.trim().to_string()).collect()
        }
        _ => Vec::new(),
    }
}
