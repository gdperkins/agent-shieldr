//! MySQL classifier unit tests — no Docker required. M1 scope: SELECT-only
//! allowlist; M2 extends this file to the full spec matrix.

use dbshield::mysql::classify::{classify, Verdict};

fn allowed(sql: &str) {
    match classify(sql) {
        Verdict::Allow { .. } => {}
        Verdict::Reject { reason, .. } => panic!("expected allow for {sql:?}, got: {reason}"),
    }
}

fn rejected(sql: &str) {
    if let Verdict::Allow { kind } = classify(sql) {
        panic!("expected reject for {sql:?}, got allow ({kind})");
    }
}

#[test]
fn plain_selects_allowed() {
    allowed("SELECT 1");
    allowed("SELECT * FROM users WHERE id = 1");
    allowed("SELECT u.name FROM users u JOIN orders o ON o.user_id = u.id");
    allowed("SELECT (SELECT MAX(id) FROM orders)");
    allowed("WITH recent AS (SELECT * FROM orders) SELECT COUNT(*) FROM recent");
    allowed("SELECT a FROM t UNION SELECT b FROM u");
    allowed("VALUES ROW(1,2)");
    allowed("SELECT @@version_comment LIMIT 1"); // mysql CLI banner query
    allowed("select 1 -- trailing comment");
}

#[test]
fn dml_and_ddl_rejected() {
    rejected("INSERT INTO t VALUES (1)");
    rejected("UPDATE t SET a = 1");
    rejected("DELETE FROM t");
    rejected("REPLACE INTO t VALUES (1)");
    rejected("DROP TABLE t");
    rejected("CREATE TABLE t (a INT)");
    rejected("CREATE TEMPORARY TABLE t (a INT)"); // writable even in RO txns
    rejected("TRUNCATE TABLE t");
    rejected("ALTER TABLE t ADD COLUMN b INT");
    rejected("GRANT SELECT ON *.* TO 'x'@'%'");
    rejected("LOAD DATA INFILE '/tmp/x' INTO TABLE t");
}

#[test]
fn m1_scope_statements_rejected_for_now() {
    // Legitimate statements that M2 will allow — M1 rejects (fail closed).
    rejected("SHOW TABLES");
    rejected("USE app");
    rejected("SET NAMES utf8mb4");
    rejected("BEGIN");
    rejected("START TRANSACTION");
    rejected("COMMIT");
    rejected("EXPLAIN SELECT 1");
}

#[test]
fn side_channels_rejected() {
    rejected("SELECT * FROM t FOR UPDATE");
    rejected("SELECT * FROM t FOR SHARE");
    rejected("SELECT * FROM t LOCK IN SHARE MODE");
    rejected("SELECT * FROM t INTO OUTFILE '/tmp/leak'");
    rejected("SELECT * FROM t INTO DUMPFILE '/tmp/leak'");
    rejected("SELECT 1 INTO @v");
    rejected("CALL some_proc()");
    rejected("DO SLEEP(1)");
    rejected("HANDLER t OPEN");
    rejected("PREPARE s FROM 'SELECT 1'");
    rejected("EXECUTE s");
    rejected("KILL 42");
    rejected("XA START 'x'");
    rejected("LOCK TABLES t READ");
    rejected("SET GLOBAL max_connections = 1");
    rejected("SET SESSION transaction_read_only = OFF");
}

#[test]
fn nested_side_channels_rejected() {
    // Locking clauses and SELECT ... INTO must be rejected ANYWHERE in the
    // query tree, not just at the top level. MySQL honors a nested FOR UPDATE
    // (it acquires row locks), so a shallow top-level check is fail-open.

    // Derived tables.
    rejected("SELECT * FROM (SELECT * FROM t FOR UPDATE) x");
    rejected("SELECT * FROM (SELECT 1 INTO @v) x");
    // Subquery in a WHERE IN predicate.
    rejected("SELECT * FROM t WHERE id IN (SELECT id FROM u FOR UPDATE)");
    // Scalar subquery in the projection.
    rejected("SELECT (SELECT id FROM u FOR UPDATE) AS c");
    // CTE definitions (Query.with).
    rejected("WITH c AS (SELECT * FROM t FOR UPDATE) SELECT * FROM c");
    rejected("WITH c AS (SELECT * FROM t FOR SHARE) SELECT * FROM c");
    rejected("WITH c AS (SELECT 1 INTO @v) SELECT * FROM c");
    // Derived table inside a UNION branch.
    rejected("SELECT a FROM t UNION SELECT b FROM (SELECT * FROM u FOR UPDATE) z");
    // EXISTS subquery.
    rejected("SELECT * FROM t WHERE EXISTS (SELECT 1 FROM u FOR UPDATE)");
    // LATERAL derived table.
    rejected("SELECT * FROM t, LATERAL (SELECT * FROM u FOR UPDATE) l");

    // Additional nesting positions (exhaustiveness beyond the reviewer list).
    rejected("SELECT * FROM t JOIN (SELECT * FROM u FOR UPDATE) x ON x.id = t.id");
    rejected("SELECT * FROM t WHERE x = ANY (SELECT id FROM u FOR UPDATE)");
    rejected("SELECT * FROM t GROUP BY id HAVING MAX(id) < (SELECT id FROM u FOR UPDATE)");
    rejected("SELECT CASE WHEN EXISTS (SELECT 1 FROM u FOR UPDATE) THEN 1 END");
    rejected("SELECT * FROM t WHERE id IN (SELECT id FROM (SELECT id FROM v FOR UPDATE) w)");
    // LOCK IN SHARE MODE nested in a scalar subquery. (If sqlparser 0.62 does
    // not parse this, it is a parse error -> still a reject.)
    rejected("SELECT * FROM t WHERE id = (SELECT id FROM u LOCK IN SHARE MODE)");
}

#[test]
fn cte_and_nested_dml_rejected() {
    // A data-modifying statement hidden in a CTE body (or any nested query
    // position) parses as SetExpr::Insert/Update/Delete inside the CTE's
    // inner query body. It must be rejected: every nested Query body must be
    // an exclusively read shape.
    rejected("WITH x AS (INSERT INTO t VALUES (1)) SELECT 1");
    rejected("WITH x AS (UPDATE t SET a = 1) SELECT 1");
    rejected("WITH x AS (DELETE FROM t) SELECT 1");
    // DML in the second of multiple CTEs.
    rejected("WITH a AS (SELECT 1), b AS (INSERT INTO t VALUES (1)) SELECT * FROM a");
    // Lock double-nested inside a CTE.
    rejected("WITH x AS (SELECT * FROM (SELECT 1 FROM u FOR UPDATE) y) SELECT * FROM x");
}

#[test]
fn multi_statement_and_garbage_rejected() {
    rejected("SELECT 1; SELECT 2");
    rejected("SELECT 1; DROP TABLE users");
    rejected("");
    rejected("   ");
    rejected("SELEC 1");
    rejected("SELECT * FROM"); // parse error → fail closed
}
