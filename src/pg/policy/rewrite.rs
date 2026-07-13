//! AST rewrites: forcing `BEGIN ... READ ONLY` and LIMIT injection.
//! Both mutate the protobuf parse tree in place; the caller deparses the
//! whole (possibly multi-statement) tree afterwards.

use pg_query::protobuf::{self, a_const, node, AConst, DefElem, Integer, Node};

fn int_const(value: i64) -> Node {
    Node {
        node: Some(node::Node::AConst(AConst {
            isnull: false,
            location: -1,
            val: Some(a_const::Val::Ival(Integer { ival: value as i32 })),
        })),
    }
}

fn def_elem(name: &str, arg: Node) -> Node {
    Node {
        node: Some(node::Node::DefElem(Box::new(DefElem {
            defnamespace: String::new(),
            defname: name.to_string(),
            arg: Some(Box::new(arg)),
            defaction: protobuf::DefElemAction::DefelemUnspec as i32,
            location: -1,
        }))),
    }
}

/// Rewrites BEGIN/START TRANSACTION options: keeps isolation level and
/// deferrable flags, strips any READ WRITE / READ ONLY, appends READ ONLY.
pub fn force_begin_read_only(stmt: &mut protobuf::TransactionStmt) {
    stmt.options.retain(|opt| match &opt.node {
        Some(node::Node::DefElem(d)) => {
            d.defname == "transaction_isolation" || d.defname == "transaction_deferrable"
        }
        _ => false,
    });
    stmt.options
        .push(def_elem("transaction_read_only", int_const(1)));
}

/// Injects/replaces LIMIT on a top-level SELECT so at most `max_rows` rows
/// come back. Returns true if the statement was modified.
///
/// - No LIMIT → inject `LIMIT max_rows`.
/// - Constant LIMIT > max_rows → replace with max_rows.
/// - Constant LIMIT <= max_rows → untouched.
/// - Non-constant LIMIT (parameter, expression) → untouched; the runtime
///   row counter still enforces the cap.
pub fn cap_select_limit(select: &mut protobuf::SelectStmt, max_rows: i64) -> bool {
    match &select.limit_count {
        None => {
            select.limit_count = Some(Box::new(int_const(max_rows)));
            if select.limit_option == protobuf::LimitOption::Default as i32
                || select.limit_option == protobuf::LimitOption::Undefined as i32
            {
                select.limit_option = protobuf::LimitOption::Count as i32;
            }
            true
        }
        Some(existing) => {
            let current = existing.node.as_ref().and_then(|n| match n {
                node::Node::AConst(c) => match &c.val {
                    Some(a_const::Val::Ival(i)) => Some(i.ival as i64),
                    None if c.isnull => Some(i64::MAX), // LIMIT NULL == no limit
                    _ => None,
                },
                _ => None,
            });
            match current {
                Some(n) if n > max_rows => {
                    select.limit_count = Some(Box::new(int_const(max_rows)));
                    if select.limit_option == protobuf::LimitOption::Default as i32
                        || select.limit_option == protobuf::LimitOption::Undefined as i32
                    {
                        select.limit_option = protobuf::LimitOption::Count as i32;
                    }
                    true
                }
                _ => false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pg_query::protobuf::node::Node as N;

    fn rewrite_sql(sql: &str, f: impl Fn(&mut protobuf::RawStmt)) -> String {
        let parsed = pg_query::parse(sql).unwrap();
        let mut tree = parsed.protobuf;
        for stmt in &mut tree.stmts {
            f(stmt);
        }
        tree.deparse().unwrap()
    }

    #[test]
    fn begin_becomes_read_only() {
        let out = rewrite_sql("BEGIN", |raw| {
            if let Some(N::TransactionStmt(t)) = raw.stmt.as_mut().and_then(|s| s.node.as_mut()) {
                force_begin_read_only(t);
            }
        });
        assert_eq!(out, "BEGIN READ ONLY");
    }

    #[test]
    fn begin_read_write_flipped() {
        let out = rewrite_sql("BEGIN READ WRITE", |raw| {
            if let Some(N::TransactionStmt(t)) = raw.stmt.as_mut().and_then(|s| s.node.as_mut()) {
                force_begin_read_only(t);
            }
        });
        assert_eq!(out, "BEGIN READ ONLY");
    }

    #[test]
    fn begin_keeps_isolation_level() {
        let out = rewrite_sql(
            "START TRANSACTION ISOLATION LEVEL SERIALIZABLE READ WRITE",
            |raw| {
                if let Some(N::TransactionStmt(t)) = raw.stmt.as_mut().and_then(|s| s.node.as_mut())
                {
                    force_begin_read_only(t);
                }
            },
        );
        assert!(out.contains("ISOLATION LEVEL SERIALIZABLE"), "{out}");
        assert!(out.contains("READ ONLY"), "{out}");
        assert!(!out.contains("READ WRITE"), "{out}");
    }

    fn cap(sql: &str, max: i64) -> (String, bool) {
        let parsed = pg_query::parse(sql).unwrap();
        let mut tree = parsed.protobuf;
        let mut changed = false;
        for stmt in &mut tree.stmts {
            if let Some(N::SelectStmt(s)) = stmt.stmt.as_mut().and_then(|s| s.node.as_mut()) {
                changed |= cap_select_limit(s, max);
            }
        }
        (tree.deparse().unwrap(), changed)
    }

    #[test]
    fn injects_limit_when_absent() {
        let (out, changed) = cap("SELECT * FROM t", 1000);
        assert!(changed);
        assert_eq!(out, "SELECT * FROM t LIMIT 1000");
    }

    #[test]
    fn replaces_oversized_limit() {
        let (out, changed) = cap("SELECT * FROM t LIMIT 5000", 1000);
        assert!(changed);
        assert_eq!(out, "SELECT * FROM t LIMIT 1000");
    }

    #[test]
    fn keeps_small_limit() {
        let (out, changed) = cap("SELECT * FROM t LIMIT 5", 1000);
        assert!(!changed);
        assert_eq!(out, "SELECT * FROM t LIMIT 5");
    }

    #[test]
    fn caps_limit_null() {
        let (out, changed) = cap("SELECT * FROM t LIMIT NULL", 10);
        assert!(changed, "{out}");
        assert_eq!(out, "SELECT * FROM t LIMIT 10");
    }

    #[test]
    fn leaves_parameter_limit_to_runtime() {
        let parsed = pg_query::parse("SELECT * FROM t LIMIT $1").unwrap();
        let mut tree = parsed.protobuf;
        let mut changed = false;
        for stmt in &mut tree.stmts {
            if let Some(N::SelectStmt(s)) = stmt.stmt.as_mut().and_then(|s| s.node.as_mut()) {
                changed |= cap_select_limit(s, 1000);
            }
        }
        assert!(!changed);
    }

    #[test]
    fn caps_union_at_top_level() {
        let (out, changed) = cap("SELECT a FROM t UNION SELECT b FROM u", 100);
        assert!(changed);
        assert!(out.ends_with("LIMIT 100"), "{out}");
    }

    #[test]
    fn caps_fetch_first_syntax() {
        let (out, changed) = cap("SELECT * FROM t FETCH FIRST 9999 ROWS ONLY", 1000);
        assert!(changed);
        assert!(out.contains("1000"), "{out}");
    }
}
