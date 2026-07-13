//! Deny-tables matching, the function blocklist, and the exhaustive AST facts
//! walker.
//!
//! The walker operates on the serde-JSON form of the pg_query protobuf AST
//! rather than pg_query's own `nodes()` iterator: that iterator intentionally
//! skips node types it doesn't care about (e.g. it does not descend into
//! `values_lists` or `limit_count`), which would be a blocklist bypass. The
//! JSON walk visits every node by construction.

use serde_json::Value;

/// Functions whose mere presence anywhere in a statement rejects it.
/// Entries ending in `*` are prefix matches. Matching is on the last segment
/// of the (possibly schema-qualified) name, case-insensitively.
///
/// NOTE: `txid_current` is intentionally allowed (PRD §8) — it is read-only.
pub const FUNCTION_BLOCKLIST: &[&str] = &[
    // Server filesystem reads: leak files readable by the postgres user.
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    // Server administration: config reload affects the whole cluster.
    "pg_reload_conf",
    // Killing/cancelling arbitrary backends is a denial-of-service vector.
    "pg_terminate_backend",
    "pg_cancel_backend",
    // Advisory locks: a read-only session could starve writers indefinitely.
    "pg_advisory_lock*",
    "pg_advisory_xact_lock*",
    // Not in the PRD list but same family — try/unlock variants manipulate
    // the same lock space (deny-by-default, see DECISIONS.md).
    "pg_try_advisory_lock*",
    "pg_try_advisory_xact_lock*",
    "pg_advisory_unlock*",
    // Large-object server-side file I/O.
    "lo_import",
    "lo_export",
    // dblink escapes the proxy entirely (arbitrary outbound connections).
    "dblink*",
    // Sequence manipulation writes even in "read-only" transactions.
    "nextval",
    "setval",
    // set_config('default_transaction_read_only', 'off', false) would undo
    // layer 2; also covers search_path smuggling.
    "set_config",
    // Writes a WAL record despite looking innocuous.
    "pg_logical_emit_message",
];

pub fn function_blocked(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    FUNCTION_BLOCKLIST.iter().any(|entry| {
        if let Some(prefix) = entry.strip_suffix('*') {
            last.starts_with(prefix)
        } else {
            last == *entry
        }
    })
}

/// A deny-tables entry: optional schema qualifier + relation name.
#[derive(Debug, Clone)]
pub struct DenyTable {
    pub schema: Option<String>,
    pub name: String,
}

impl DenyTable {
    pub fn parse(entry: &str) -> DenyTable {
        match entry.split_once('.') {
            Some((s, n)) => DenyTable {
                schema: Some(s.to_string()),
                name: n.to_string(),
            },
            None => DenyTable {
                schema: None,
                name: entry.to_string(),
            },
        }
    }

    /// Matches a referenced relation. Unqualified references match
    /// schema-qualified rules (the reference *could* resolve there —
    /// deny-by-default).
    pub fn matches(&self, ref_schema: &str, ref_name: &str) -> bool {
        if !self.name.eq_ignore_ascii_case(ref_name) {
            return false;
        }
        match &self.schema {
            Some(s) => ref_schema.is_empty() || s.eq_ignore_ascii_case(ref_schema),
            None => true,
        }
    }
}

/// Everything the deep walk extracts from one statement's AST.
#[derive(Debug, Default)]
pub struct AstFacts {
    /// INSERT/UPDATE/DELETE/MERGE anywhere (e.g. inside a CTE).
    pub has_dml: bool,
    /// FOR UPDATE / FOR SHARE etc., at any depth.
    pub has_locking: bool,
    /// Relations referenced anywhere: (schema, relname); schema may be "".
    pub relations: Vec<(String, String)>,
    /// Function names called anywhere (dotted if qualified).
    pub functions: Vec<String>,
}

/// Recursively walks the JSON form of an AST subtree collecting facts.
pub fn collect_facts(value: &Value, facts: &mut AstFacts) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                match key.as_str() {
                    "InsertStmt" | "UpdateStmt" | "DeleteStmt" | "MergeStmt" => {
                        facts.has_dml = true;
                    }
                    "LockingClause" => facts.has_locking = true,
                    "RangeVar" => {
                        let schema = child
                            .get("schemaname")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let name = child.get("relname").and_then(Value::as_str).unwrap_or("");
                        if !name.is_empty() {
                            facts.relations.push((schema.to_string(), name.to_string()));
                        }
                    }
                    "FuncCall" => {
                        if let Some(name) = extract_dotted_name(child.get("funcname")) {
                            facts.functions.push(name);
                        }
                    }
                    _ => {}
                }
                collect_facts(child, facts);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_facts(item, facts);
            }
        }
        _ => {}
    }
}

/// Extracts `a.b.c` from a funcname list: [{"String":{"sval":"a"}}, ...]
/// (possibly nested under "node" keys depending on serialization shape).
fn extract_dotted_name(value: Option<&Value>) -> Option<String> {
    let items = value?.as_array()?;
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let s = find_sval(item)?;
        parts.push(s);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

fn find_sval(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            if let Some(Value::Object(inner)) = map.get("String") {
                return inner
                    .get("sval")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
            for child in map.values() {
                if let Some(found) = find_sval(child) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts_for(sql: &str) -> AstFacts {
        let parsed = pg_query::parse(sql).unwrap();
        let json = serde_json::to_value(&parsed.protobuf).unwrap();
        let mut facts = AstFacts::default();
        collect_facts(&json, &mut facts);
        facts
    }

    #[test]
    fn blocklist_matching() {
        assert!(function_blocked("pg_read_file"));
        assert!(function_blocked("PG_READ_FILE"));
        assert!(function_blocked("pg_catalog.pg_read_file"));
        assert!(function_blocked("pg_advisory_lock_shared"));
        assert!(function_blocked("pg_try_advisory_lock"));
        assert!(function_blocked("dblink_connect"));
        assert!(function_blocked("nextval"));
        assert!(!function_blocked("txid_current"));
        assert!(!function_blocked("lower"));
        assert!(!function_blocked("count"));
    }

    #[test]
    fn deny_table_matching() {
        let d = DenyTable::parse("payments");
        assert!(d.matches("", "payments"));
        assert!(d.matches("public", "payments"));
        assert!(!d.matches("", "users"));

        let d = DenyTable::parse("secret.payments");
        assert!(d.matches("secret", "payments"));
        assert!(d.matches("", "payments")); // unqualified could resolve there
        assert!(!d.matches("public", "payments"));
    }

    #[test]
    fn finds_dml_inside_cte() {
        let f = facts_for("WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d");
        assert!(f.has_dml);
    }

    #[test]
    fn finds_locking_in_subquery() {
        let f = facts_for("SELECT * FROM (SELECT * FROM t FOR UPDATE) x");
        assert!(f.has_locking);
        assert!(!facts_for("SELECT * FROM t").has_locking);
    }

    #[test]
    fn finds_relations_in_joins_subqueries_ctes() {
        let f = facts_for(
            "WITH c AS (SELECT * FROM cte_src) \
             SELECT * FROM a JOIN b ON a.id = b.id \
             WHERE a.x IN (SELECT y FROM sub) ",
        );
        let names: Vec<&str> = f.relations.iter().map(|(_, n)| n.as_str()).collect();
        for expected in ["cte_src", "a", "b", "sub"] {
            assert!(names.contains(&expected), "missing {expected} in {names:?}");
        }
    }

    #[test]
    fn finds_functions_in_values_and_limit() {
        // These positions are NOT covered by pg_query's own nodes() iterator.
        let f = facts_for("VALUES (pg_read_file('/etc/passwd'))");
        assert!(f.functions.iter().any(|n| function_blocked(n)), "{f:?}");

        let f = facts_for("SELECT 1 LIMIT nextval('s')");
        assert!(f.functions.iter().any(|n| function_blocked(n)), "{f:?}");
    }

    #[test]
    fn finds_qualified_functions() {
        let f = facts_for("SELECT pg_catalog.pg_read_file('x')");
        assert!(f.functions.iter().any(|n| function_blocked(n)));
    }

    #[test]
    fn finds_relations_in_from_functions() {
        let f = facts_for("SELECT * FROM pg_ls_dir('.')");
        assert!(f.functions.iter().any(|n| function_blocked(n)));
    }
}
