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
fn multi_statement_and_garbage_rejected() {
    rejected("SELECT 1; SELECT 2");
    rejected("SELECT 1; DROP TABLE users");
    rejected("");
    rejected("   ");
    rejected("SELEC 1");
    rejected("SELECT * FROM"); // parse error → fail closed
}
