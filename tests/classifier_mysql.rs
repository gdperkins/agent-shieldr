//! MySQL classifier tests — no Docker required. M2 scope: the full spec
//! allowlist (SELECT/SHOW/EXPLAIN/USE/SET/transaction control), everything
//! else rejected. Deny-tables and the function blocklist are covered in the
//! Task 5 sections below.

use dbshield::mysql::classify::{classify, Allowed, Verdict};

fn allowed(sql: &str) -> Allowed {
    match classify(sql) {
        Verdict::Allow(a) => a,
        Verdict::Reject { reason, .. } => panic!("expected allow for {sql:?}, got: {reason}"),
    }
}

fn rejected(sql: &str) {
    if let Verdict::Allow(a) = classify(sql) {
        panic!("expected reject for {sql:?}, got allow ({})", a.kind);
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
fn show_family_allowed() {
    for sql in [
        "SHOW TABLES",
        "SHOW FULL TABLES",
        "SHOW DATABASES",
        "SHOW COLUMNS FROM users",
        "SHOW VARIABLES LIKE 'char%'",
        "SHOW SESSION VARIABLES",
        "SHOW STATUS",
        "SHOW CREATE TABLE users",
        "SHOW COLLATION",
        "SHOW ENGINES", // ShowVariable catch-all
        "SHOW FULL PROCESSLIST",
        "SHOW WARNINGS", // catch-all; drivers issue this after errors
    ] {
        assert_eq!(allowed(sql).kind, "show", "{sql}");
    }
}

#[test]
fn use_allowed_and_tracked() {
    let a = allowed("USE app2");
    assert_eq!(a.kind, "use");
    assert_eq!(a.use_db.as_deref(), Some("app2"));
    let a = allowed("USE `app2`");
    assert_eq!(a.use_db.as_deref(), Some("app2"));
    rejected("USE a.b"); // multi-part: not a MySQL database name
}

#[test]
fn transaction_control() {
    for sql in [
        "BEGIN",
        "BEGIN WORK",
        "START TRANSACTION",
        "START TRANSACTION READ ONLY",
    ] {
        let a = allowed(sql);
        assert_eq!(a.kind, "begin", "{sql}");
        assert_eq!(
            a.forward_sql.as_deref(),
            Some("START TRANSACTION READ ONLY"),
            "{sql} must be forced read-only"
        );
    }
    rejected("START TRANSACTION READ WRITE"); // explicit write intent
    assert_eq!(allowed("COMMIT").kind, "commit");
    assert_eq!(allowed("COMMIT AND CHAIN").kind, "commit"); // chains inherit access mode
    assert_eq!(allowed("ROLLBACK").kind, "rollback");
    assert_eq!(allowed("ROLLBACK TO SAVEPOINT sp1").kind, "rollback");
    assert_eq!(allowed("SAVEPOINT sp1").kind, "savepoint");
    assert_eq!(allowed("RELEASE SAVEPOINT sp1").kind, "release_savepoint");
    // Plain reads never carry a rewrite.
    assert!(allowed("SELECT 1").forward_sql.is_none());
}

#[test]
fn set_allowlist() {
    for sql in [
        "SET NAMES utf8mb4",
        "SET NAMES utf8mb4 COLLATE 'utf8mb4_general_ci'",
        "SET NAMES 'utf8'",
        "SET NAMES binary",
        "SET autocommit = 1",
        "SET autocommit = ON",
        "SET SESSION autocommit = 0",
        "SET @@session.autocommit = 1",
        "SET time_zone = '+00:00'",
        "SET character_set_results = utf8mb4",
        "SET character_set_client = 'utf8mb4'",
        "SET collation_connection = 'utf8mb4_unicode_ci'",
        "SET autocommit = 1, time_zone = 'UTC'", // MySQL comma form
    ] {
        assert_eq!(allowed(sql).kind, "set", "{sql}");
    }
}

#[test]
fn set_rejections() {
    for sql in [
        // Parser-smuggling vectors: server-side SQL dialect changes.
        "SET sql_mode = 'ANSI_QUOTES'",
        "SET SESSION sql_mode = ''",
        // Non-ASCII-transparent charsets: classifier/server disagreement.
        "SET NAMES gbk",
        "SET NAMES DEFAULT",
        "SET character_set_client = gbk",
        "SET collation_connection = 'gbk_chinese_ci'",
        // Guard variables: would undo layer 2.
        "SET SESSION transaction_read_only = OFF",
        "SET tx_read_only = OFF",
        "SET max_execution_time = 0",
        "SET SESSION max_statement_time = 0",
        "SET sql_log_bin = 0",
        // Scope + side channels.
        "SET GLOBAL max_connections = 1",
        "SET @@global.autocommit = 1",
        "SET @v = 1", // user variables are session state
        "SET @v = (SELECT secret FROM t)",
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET SESSION wait_timeout = 10", // not on the allowlist
        // A mixed batch is rejected wholesale if any member is.
        "SET autocommit = 1, sql_mode = ''",
    ] {
        rejected(sql);
    }
}

#[test]
fn explain_and_describe() {
    assert_eq!(allowed("EXPLAIN SELECT 1").kind, "explain");
    assert_eq!(
        allowed("EXPLAIN FORMAT=JSON SELECT * FROM t").kind,
        "explain"
    );
    assert_eq!(allowed("DESCRIBE users").kind, "describe");
    assert_eq!(allowed("DESC users").kind, "describe");
    assert_eq!(allowed("EXPLAIN ANALYZE SELECT 1").kind, "explain");
    // Plain EXPLAIN of DML never executes on MySQL: allowed (PG parity);
    // deny-tables/blocklist still apply via the Task 5 walk.
    assert_eq!(allowed("EXPLAIN UPDATE t SET a = 1").kind, "explain");
    // EXPLAIN ANALYZE executes the inner statement: SELECT only.
    rejected("EXPLAIN ANALYZE UPDATE t SET a = 1");
    rejected("EXPLAIN ANALYZE DELETE FROM t");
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
