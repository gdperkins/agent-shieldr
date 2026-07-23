//! MySQL classifier tests — no Docker required. M2 scope: the full spec
//! allowlist (SELECT/SHOW/EXPLAIN/USE/SET/transaction control), everything
//! else rejected. Deny-tables and the function blocklist are covered in the
//! Task 5 sections below.

use agent_shieldr::mysql::classify::{classify, Allowed, ClassifyCtx, Verdict};
use agent_shieldr::rules::DenyTable;

fn classify_with(sql: &str, deny: &[&str], current_db: &str) -> Verdict {
    let rules: Vec<DenyTable> = deny.iter().map(|d| DenyTable::parse(d)).collect();
    classify(
        sql,
        &ClassifyCtx {
            deny_tables: &rules,
            current_db,
            max_rows: 1000,
        },
    )
}

fn allowed(sql: &str) -> Allowed {
    match classify_with(sql, &[], "app") {
        Verdict::Allow(a) => a,
        Verdict::Reject { reason, .. } => panic!("expected allow for {sql:?}, got: {reason}"),
    }
}

fn rejected(sql: &str) {
    if let Verdict::Allow(a) = classify_with(sql, &[], "app") {
        panic!("expected reject for {sql:?}, got allow ({})", a.kind);
    }
}

fn denied(sql: &str, deny: &[&str], current_db: &str) {
    match classify_with(sql, deny, current_db) {
        Verdict::Reject { kind, .. } => assert_eq!(kind, "deny_table", "{sql}"),
        Verdict::Allow(a) => panic!("expected deny for {sql:?}, got allow ({})", a.kind),
    }
}

fn passes(sql: &str, deny: &[&str], current_db: &str) {
    if let Verdict::Reject { reason, .. } = classify_with(sql, deny, current_db) {
        panic!("expected allow for {sql:?}, got: {reason}");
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
fn select_with_placeholders_is_allowed() {
    // Prepared-statement texts arrive with `?` placeholders; sqlparser
    // parses them as Value::Placeholder in any expression position.
    for sql in [
        "SELECT id FROM users WHERE id > ?",
        "SELECT id FROM users WHERE id > ? ORDER BY id LIMIT ?",
        "SELECT * FROM a JOIN b ON a.id = b.id WHERE b.x IN (?, ?, ?)",
    ] {
        assert_eq!(allowed(sql).kind, "select", "{sql}");
    }
}

#[test]
fn unbounded_select_gets_limit_injected() {
    let a = allowed("SELECT id FROM users");
    assert_eq!(a.kind, "select");
    assert_eq!(
        a.forward_sql.as_deref(),
        Some("SELECT id FROM users LIMIT 1000")
    );

    // Placeholders survive the deparse untouched.
    let a = allowed("SELECT id FROM users WHERE id > ?");
    assert_eq!(
        a.forward_sql.as_deref(),
        Some("SELECT id FROM users WHERE id > ? LIMIT 1000")
    );

    // The LIMIT applies to the whole set operation, not a branch.
    let a = allowed("SELECT id FROM a UNION SELECT id FROM b");
    assert_eq!(
        a.forward_sql.as_deref(),
        Some("SELECT id FROM a UNION SELECT id FROM b LIMIT 1000")
    );
}

#[test]
fn bounded_selects_and_non_selects_are_not_rewritten() {
    // Any existing LIMIT — even far above the cap — is layer B's job.
    for sql in [
        "SELECT id FROM users LIMIT 10",
        "SELECT id FROM users LIMIT 999999",
        "SELECT id FROM users LIMIT 5, 10",
        "SELECT id FROM users LIMIT 10 OFFSET 20",
        "SELECT id FROM users WHERE id > ? LIMIT ?",
        // FETCH FIRST bounds via Query.fetch, not limit_clause; injecting a
        // LIMIT beside it is a MariaDB syntax error.
        "SELECT id FROM users FETCH FIRST 5 ROWS ONLY",
    ] {
        assert_eq!(allowed(sql).forward_sql, None, "{sql}");
    }
    // SHOW / EXPLAIN / SET are never rewritten.
    assert_eq!(allowed("SHOW TABLES").forward_sql, None);
    assert_eq!(allowed("EXPLAIN SELECT id FROM users").forward_sql, None);
    assert_eq!(allowed("SET autocommit = 1").forward_sql, None);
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
    // A bounded read never carries a rewrite (unlike BEGIN, which is always
    // forced read-only). Unbounded SELECTs DO carry a rewrite — that's layer
    // A's LIMIT injection, covered by `unbounded_select_gets_limit_injected`.
    assert!(allowed("SELECT 1 LIMIT 1").forward_sql.is_none());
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

#[test]
fn function_blocklist_every_position() {
    // Spec list: server-file reads, advisory locks, time burners,
    // replication waits, session-state writers, MariaDB sequences.
    rejected("SELECT LOAD_FILE('/etc/passwd')");
    rejected("SELECT GET_LOCK('x', 10)");
    rejected("SELECT RELEASE_LOCK('x')");
    rejected("SELECT RELEASE_ALL_LOCKS()");
    rejected("SELECT IS_FREE_LOCK('x')");
    rejected("SELECT IS_USED_LOCK('x')");
    rejected("SELECT SLEEP(1)");
    rejected("SELECT BENCHMARK(100000000, MD5('x'))");
    rejected("SELECT MASTER_POS_WAIT('f', 4)");
    rejected("SELECT SOURCE_POS_WAIT('f', 4)");
    rejected("SELECT SETVAL(seq, 100)");
    rejected("SELECT NEXTVAL(seq)");
    // Positions beyond the select list — the walk must be exhaustive.
    rejected("SELECT * FROM t WHERE SLEEP(1)");
    rejected("SELECT * FROM t ORDER BY SLEEP(1)");
    rejected("SELECT * FROM t GROUP BY x HAVING MAX(y) > SLEEP(1)");
    rejected("SELECT 1 LIMIT 1 OFFSET SLEEP(1)");
    rejected("SELECT (SELECT SLEEP(1))");
    rejected("WITH x AS (SELECT SLEEP(1)) SELECT * FROM x");
    rejected("SELECT * FROM (SELECT SLEEP(1)) d");
    rejected("SELECT CASE WHEN SLEEP(1) THEN 1 ELSE 2 END");
    rejected("EXPLAIN UPDATE t SET a = SLEEP(1)"); // inner AST is walked too
                                                   // Qualified spelling doesn't bypass.
    rejected("SELECT mysql.SLEEP(1)");
    // LAST_INSERT_ID: the no-arg form reads; the with-arg form writes.
    allowed("SELECT LAST_INSERT_ID()");
    rejected("SELECT LAST_INSERT_ID(5)");
    // Benign functions stay allowed.
    allowed("SELECT COUNT(*), MAX(id), LOWER(name) FROM t GROUP BY name");
    allowed("SELECT DATABASE(), VERSION(), NOW()");
}

// Regression: `[LATERAL] name(args)` in FROM parses to sqlparser's
// TableFactor::Function variant, which is a SEPARATE AST shape from
// `TableFactor::Table { name, args: Some(_), .. }`. The blocklist walk must
// cover both, or a blocklisted function called this way reaches Allow.
#[test]
fn function_blocklist_table_factor_function_variant() {
    rejected("SELECT * FROM LATERAL sleep(1) AS x");
    rejected("SELECT * FROM t JOIN LATERAL sleep(1) AS x ON true");
    rejected("SELECT * FROM t, LATERAL get_lock('x', 10) AS y");
}

#[test]
fn session_state_assignment_rejected() {
    rejected("SELECT @a := 1");
    rejected("SELECT @a := id FROM t");
}

#[test]
fn kill_query_with_id_is_allowed_for_translation() {
    let a = allowed("KILL QUERY 42");
    assert_eq!(a.kind, "kill_query");
    assert_eq!(a.kill_query, Some(42));
    assert_eq!(a.forward_sql, None);
}

#[test]
fn other_kill_forms_are_rejected() {
    rejected("KILL 42");
    rejected("KILL CONNECTION 42");
    // Non-literal ids do not parse → rejected as parse errors (fail closed).
    rejected("KILL QUERY (SELECT 1)");
    rejected("KILL QUERY @id");
}

#[test]
fn deny_tables_positions() {
    let deny = &["app.payments"];
    denied("SELECT * FROM payments", deny, "app");
    denied("SELECT * FROM app.payments", deny, "other");
    denied("SELECT p.x FROM payments p", deny, "app"); // alias
    denied(
        "SELECT * FROM users u JOIN payments p ON p.uid = u.id",
        deny,
        "app",
    );
    denied(
        "SELECT * FROM users WHERE id IN (SELECT uid FROM payments)",
        deny,
        "app",
    );
    denied(
        "WITH p AS (SELECT * FROM payments) SELECT * FROM p",
        deny,
        "app",
    );
    denied("SELECT * FROM (SELECT * FROM payments) d", deny, "app");
    denied("DESCRIBE payments", deny, "app");
    denied("SHOW COLUMNS FROM payments", deny, "app");
    denied("SHOW CREATE TABLE payments", deny, "app"); // NOT visitor-visited: explicit check
    denied("SHOW CREATE TABLE app.payments", deny, "other");
    denied("EXPLAIN SELECT * FROM payments", deny, "app"); // plans leak schema
                                                           // USE tracking: the same unqualified name in another database is fine.
    passes("SELECT * FROM payments", deny, "app2");
    passes("SHOW CREATE TABLE payments", deny, "app2");
    // Unqualified rule denies the name in every database.
    denied("SELECT * FROM payments", &["payments"], "app2");
    // Case-insensitive (MySQL names are case-insensitive on default setups).
    denied("SELECT * FROM PAYMENTS", deny, "app");
    // Non-denied tables are unaffected.
    passes("SELECT * FROM users", deny, "app");
}
