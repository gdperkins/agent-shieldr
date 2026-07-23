//! Classifier unit tests: every ALLOW/REJECT rule from PRD §8 plus the §13
//! security-invariant matrix items that don't need a live database.

use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::pg::masking::MaskRule;
use agent_shieldr::pg::policy::{Outcome, PolicyEngine};

fn settings() -> Settings {
    Settings {
        engine: Engine::Postgres,
        upstream: UpstreamConfig {
            host: "localhost".into(),
            port: 5432,
            user: "u".into(),
            password: "p".into(),
            database: "db".into(),
            auth_database: None,
            sslmode: SslMode::Disable,
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 1000,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![],
        redis_masks: vec![],
        audit_path: "/dev/null".into(),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 10,
        broker_file: None,
    }
}

fn engine() -> PolicyEngine {
    PolicyEngine::new(&settings())
}

fn engine_with(f: impl FnOnce(&mut Settings)) -> PolicyEngine {
    let mut s = settings();
    f(&mut s);
    PolicyEngine::new(&s)
}

#[track_caller]
fn assert_allowed(e: &PolicyEngine, sql: &str) {
    match e.evaluate(sql) {
        Outcome::Allow { .. } => {}
        Outcome::Reject { reason, .. } => panic!("{sql:?} rejected: {reason}"),
        Outcome::Unparseable => panic!("{sql:?} unexpectedly unparseable"),
    }
}

#[track_caller]
fn assert_rejected(e: &PolicyEngine, sql: &str) -> String {
    match e.evaluate(sql) {
        Outcome::Reject { reason, .. } => reason,
        Outcome::Allow { .. } => panic!("{sql:?} was allowed, expected rejection"),
        Outcome::Unparseable => panic!("{sql:?} unparseable, expected rejection"),
    }
}

#[track_caller]
fn forwarded(e: &PolicyEngine, sql: &str) -> Option<String> {
    match e.evaluate(sql) {
        Outcome::Allow { forward_sql, .. } => forward_sql,
        other => panic!("{sql:?} not allowed: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// ALLOW rules
// ---------------------------------------------------------------------------

#[test]
fn allows_select_table_values() {
    let e = engine();
    assert_allowed(&e, "SELECT 1");
    assert_allowed(&e, "SELECT * FROM users WHERE id = 1");
    assert_allowed(&e, "TABLE users");
    assert_allowed(&e, "VALUES (1, 2), (3, 4)");
    assert_allowed(&e, "SELECT a FROM t UNION ALL SELECT b FROM u");
}

#[test]
fn allows_readonly_ctes() {
    assert_allowed(
        &engine(),
        "WITH totals AS (SELECT sum(x) s FROM t) SELECT * FROM totals",
    );
}

#[test]
fn allows_show() {
    assert_allowed(&engine(), "SHOW server_version");
}

#[test]
fn allows_transaction_control() {
    let e = engine();
    assert_allowed(&e, "COMMIT");
    assert_allowed(&e, "ROLLBACK");
    assert_allowed(&e, "SAVEPOINT sp1");
    assert_allowed(&e, "RELEASE SAVEPOINT sp1");
    assert_allowed(&e, "ROLLBACK TO SAVEPOINT sp1");
}

#[test]
fn allows_cursor_lifecycle() {
    let e = engine();
    assert_allowed(&e, "DECLARE c CURSOR FOR SELECT * FROM t");
    assert_allowed(&e, "FETCH 10 FROM c");
    assert_allowed(&e, "MOVE 5 IN c");
    assert_allowed(&e, "CLOSE c");
}

#[test]
fn allows_whitelisted_gucs() {
    let e = engine();
    for guc in [
        "application_name",
        "client_encoding",
        "datestyle",
        "timezone",
        "extra_float_digits",
        "standard_conforming_strings",
        "intervalstyle",
        "bytea_output",
        "client_min_messages",
    ] {
        assert_allowed(&e, &format!("SET {guc} = DEFAULT"));
        assert_allowed(&e, &format!("RESET {guc}"));
    }
    assert_allowed(&e, "SET TIME ZONE 'UTC'");
    assert_allowed(&e, "SET application_name = 'agent'");
}

#[test]
fn allows_discard_all_with_guard_reapply() {
    match engine().evaluate("DISCARD ALL") {
        Outcome::Allow { stmts, .. } => {
            assert_eq!(stmts.len(), 1);
            assert!(stmts[0].reapply_guards);
        }
        other => panic!("DISCARD ALL not allowed: {other:?}"),
    }
}

#[test]
fn declare_cursor_tracks_name() {
    match engine().evaluate("DECLARE mycur CURSOR FOR SELECT 1") {
        Outcome::Allow { stmts, .. } => {
            assert_eq!(stmts[0].declares_cursor.as_deref(), Some("mycur"));
        }
        other => panic!("{other:?}"),
    }
    match engine().evaluate("FETCH 100 FROM mycur") {
        Outcome::Allow { stmts, .. } => {
            assert_eq!(stmts[0].fetches_cursor.as_deref(), Some("mycur"));
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// REWRITES
// ---------------------------------------------------------------------------

#[test]
fn begin_rewritten_to_read_only() {
    let e = engine();
    assert_eq!(forwarded(&e, "BEGIN").unwrap(), "BEGIN READ ONLY");
    // §13.2: BEGIN READ WRITE flipped
    assert_eq!(
        forwarded(&e, "BEGIN READ WRITE").unwrap(),
        "BEGIN READ ONLY"
    );
    let f = forwarded(
        &e,
        "START TRANSACTION ISOLATION LEVEL REPEATABLE READ READ WRITE",
    )
    .unwrap();
    assert!(f.contains("READ ONLY"), "{f}");
    assert!(!f.contains("READ WRITE"), "{f}");
}

#[test]
fn limit_injected_for_unbounded_selects() {
    let e = engine();
    assert_eq!(
        forwarded(&e, "SELECT * FROM t").unwrap(),
        "SELECT * FROM t LIMIT 1000"
    );
    assert_eq!(
        forwarded(&e, "SELECT * FROM t LIMIT 99999").unwrap(),
        "SELECT * FROM t LIMIT 1000"
    );
    // small limits untouched (no rewrite at all)
    assert!(forwarded(&e, "SELECT * FROM t LIMIT 10").is_none());
}

#[test]
fn multi_statement_rewrite_keeps_all_statements() {
    let e = engine();
    let f = forwarded(&e, "SELECT 1; BEGIN; SELECT 2 LIMIT 5").unwrap();
    assert!(f.contains("BEGIN READ ONLY"), "{f}");
    assert!(f.contains("SELECT 1 LIMIT 1000"), "{f}");
    assert!(f.contains("SELECT 2 LIMIT 5"), "{f}");
}

// ---------------------------------------------------------------------------
// REJECT: DML / DDL
// ---------------------------------------------------------------------------

#[test]
fn rejects_all_dml() {
    let e = engine();
    for sql in [
        "INSERT INTO t VALUES (1)",
        "UPDATE t SET x = 1",
        "DELETE FROM t",
        "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE",
        "TRUNCATE t",
    ] {
        let reason = assert_rejected(&e, sql);
        assert!(
            reason.contains("blocked") || reason.contains("readonly"),
            "{sql}: {reason}"
        );
    }
}

#[test]
fn rejects_all_ddl() {
    let e = engine();
    for sql in [
        "CREATE TABLE t (id int)",
        "CREATE INDEX idx ON t (id)",
        "ALTER TABLE t ADD COLUMN y int",
        "DROP TABLE t",
        "COMMENT ON TABLE t IS 'x'",
        "SECURITY LABEL ON TABLE t IS 'x'",
        "GRANT SELECT ON t TO alice",
        "REVOKE SELECT ON t FROM alice",
        "REINDEX TABLE t",
        "VACUUM t",
        "ANALYZE t",
        "CLUSTER t USING idx",
        "REFRESH MATERIALIZED VIEW mv",
        "CREATE VIEW v AS SELECT 1",
        "CREATE FUNCTION f() RETURNS int AS 'SELECT 1' LANGUAGE sql",
        "ALTER SYSTEM SET work_mem = '1GB'",
        "CREATE ROLE evil",
        "CREATE DATABASE evil",
    ] {
        assert_rejected(&e, sql);
    }
}

#[test]
fn rejects_select_into_and_ctas() {
    let e = engine();
    assert_rejected(&e, "SELECT * INTO newtab FROM t");
    assert_rejected(&e, "CREATE TABLE copy AS SELECT * FROM t");
    assert_rejected(&e, "CREATE MATERIALIZED VIEW mv AS SELECT * FROM t");
}

#[test]
fn rejects_locking_selects() {
    let e = engine();
    for suffix in [
        "FOR UPDATE",
        "FOR NO KEY UPDATE",
        "FOR SHARE",
        "FOR KEY SHARE",
    ] {
        assert_rejected(&e, &format!("SELECT * FROM t {suffix}"));
    }
    // nested inside a subquery too
    assert_rejected(&e, "SELECT * FROM (SELECT * FROM t FOR UPDATE) x");
}

// §13.3
#[test]
fn rejects_cte_dml() {
    let e = engine();
    assert_rejected(
        &e,
        "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
    );
    assert_rejected(
        &e,
        "WITH i AS (INSERT INTO t VALUES (1) RETURNING *) SELECT 1",
    );
    // nested CTE inside a CTE
    assert_rejected(
        &e,
        "WITH a AS (WITH b AS (UPDATE t SET x=1 RETURNING *) SELECT * FROM b) SELECT * FROM a",
    );
}

// ---------------------------------------------------------------------------
// REJECT: procedural / protocol escapes
// ---------------------------------------------------------------------------

#[test]
fn rejects_do_call() {
    let e = engine();
    assert_rejected(&e, "DO $$ BEGIN NULL; END $$");
    assert_rejected(&e, "CALL myproc()");
}

// §13.5
#[test]
fn rejects_sql_level_prepare_execute() {
    let e = engine();
    assert_rejected(&e, "PREPARE s AS INSERT INTO t VALUES (1)");
    assert_rejected(&e, "PREPARE s AS SELECT 1"); // even read-only ones
    assert_rejected(&e, "EXECUTE s");
    assert_rejected(&e, "DEALLOCATE s");
}

// §13.8
#[test]
fn rejects_copy_by_default() {
    let e = engine();
    assert_rejected(&e, "COPY users TO STDOUT");
    assert_rejected(&e, "COPY users FROM STDIN");
    assert_rejected(&e, "COPY (SELECT * FROM users) TO STDOUT");
}

#[test]
fn copy_to_stdout_with_flag() {
    let e = engine_with(|s| s.allow_copy_to = true);
    assert_allowed(&e, "COPY users TO STDOUT");
    assert_allowed(&e, "COPY (SELECT * FROM users) TO STDOUT");
    // still rejected: writes and server-side files
    assert_rejected(&e, "COPY users FROM STDIN");
    assert_rejected(&e, "COPY users TO '/tmp/x'");
    // inner query still classified
    assert_rejected(
        &e,
        "COPY (WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d) TO STDOUT",
    );
}

#[test]
fn copy_blocked_when_masks_configured() {
    let e = engine_with(|s| {
        s.allow_copy_to = true;
        s.masks = MaskRule::parse_list("users.email:email").unwrap();
    });
    let reason = assert_rejected(&e, "COPY users TO STDOUT");
    assert!(reason.contains("mask"), "{reason}");
}

// §13.12
#[test]
fn rejects_listen_notify_lock() {
    let e = engine();
    assert_rejected(&e, "NOTIFY chan, 'x'");
    assert_rejected(&e, "LISTEN chan");
    assert_rejected(&e, "UNLISTEN *");
    assert_rejected(&e, "LOCK TABLE t IN ACCESS EXCLUSIVE MODE");
}

#[test]
fn rejects_two_phase_commit() {
    let e = engine();
    assert_rejected(&e, "PREPARE TRANSACTION 'gid'");
    assert_rejected(&e, "COMMIT PREPARED 'gid'");
    assert_rejected(&e, "ROLLBACK PREPARED 'gid'");
}

// ---------------------------------------------------------------------------
// REJECT: SET / RESET outside the allowlist
// ---------------------------------------------------------------------------

// §13.1 and §13.9
#[test]
fn rejects_dangerous_sets() {
    let e = engine();
    for sql in [
        "SET default_transaction_read_only = off",
        "SET transaction_read_only = off",
        "SET search_path TO evil",
        "SET search_path = evil, public",
        "SET role = 'postgres'",
        "SET session_authorization = 'postgres'",
        "SET work_mem = '1GB'",
        "SET statement_timeout = 0",
        "SET TRANSACTION READ WRITE",
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
        "RESET default_transaction_read_only",
        "RESET search_path",
        "RESET ALL",
        "RESET statement_timeout",
    ] {
        assert_rejected(&e, sql);
    }
}

#[test]
fn rejects_set_local_variants_too() {
    let e = engine();
    assert_rejected(&e, "SET LOCAL search_path = evil");
    assert_allowed(&e, "SET LOCAL timezone = 'UTC'");
}

// ---------------------------------------------------------------------------
// EXPLAIN (§13.6)
// ---------------------------------------------------------------------------

#[test]
fn explain_analyze_write_rejected_plain_explain_allowed() {
    let e = engine();
    assert_rejected(&e, "EXPLAIN ANALYZE DELETE FROM users");
    assert_rejected(&e, "EXPLAIN (ANALYZE) UPDATE users SET x = 1");
    assert_rejected(&e, "EXPLAIN (ANALYZE true) INSERT INTO t VALUES (1)");
    assert_allowed(&e, "EXPLAIN DELETE FROM users");
    assert_allowed(&e, "EXPLAIN (ANALYZE false) DELETE FROM users");
    assert_allowed(&e, "EXPLAIN ANALYZE SELECT * FROM users");
    assert_allowed(&e, "EXPLAIN (ANALYZE, BUFFERS) SELECT 1");
    // EXPLAIN ANALYZE of a select with CTE DML still rejected
    assert_rejected(
        &e,
        "EXPLAIN ANALYZE WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
    );
}

// ---------------------------------------------------------------------------
// Deny tables (§13.10)
// ---------------------------------------------------------------------------

#[test]
fn deny_table_via_all_reference_shapes() {
    let e = engine_with(|s| s.deny_tables = vec!["payments".into()]);
    for sql in [
        "SELECT * FROM payments",
        "SELECT * FROM payments p",                              // alias
        "SELECT * FROM users u JOIN payments p ON p.uid = u.id", // join
        "SELECT * FROM users WHERE id IN (SELECT uid FROM payments)", // subquery
        "WITH p AS (SELECT * FROM payments) SELECT * FROM p",    // CTE
        "SELECT * FROM public.payments",                         // qualified
        "EXPLAIN SELECT * FROM payments",                        // even in EXPLAIN
        "DECLARE c CURSOR FOR SELECT * FROM payments",           // cursor
    ] {
        let reason = assert_rejected(&e, sql);
        assert!(reason.contains("deny-listed"), "{sql}: {reason}");
    }
    assert_allowed(&e, "SELECT * FROM users");
}

#[test]
fn schema_qualified_deny_rules() {
    let e = engine_with(|s| s.deny_tables = vec!["secret.payments".into()]);
    assert_rejected(&e, "SELECT * FROM secret.payments");
    // unqualified could resolve into `secret` via search_path: deny
    assert_rejected(&e, "SELECT * FROM payments");
    assert_allowed(&e, "SELECT * FROM public.payments");
}

// ---------------------------------------------------------------------------
// Function blocklist
// ---------------------------------------------------------------------------

#[test]
fn rejects_blocklisted_functions_anywhere() {
    let e = engine();
    for sql in [
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT pg_catalog.pg_read_file('/etc/passwd')",
        "SELECT * FROM pg_ls_dir('.')",
        "SELECT pg_terminate_backend(123)",
        "SELECT pg_reload_conf()",
        "SELECT pg_advisory_lock(1)",
        "SELECT pg_advisory_xact_lock_shared(1)",
        "SELECT nextval('seq')",
        "SELECT setval('seq', 10)",
        "SELECT set_config('search_path', 'evil', false)",
        "SELECT lo_import('/etc/passwd')",
        "SELECT dblink_connect('host=evil')",
        "SELECT pg_logical_emit_message(true, 'x', 'y')",
        // hidden in a subquery / CASE / VALUES
        "SELECT CASE WHEN true THEN pg_read_file('x') END",
        "SELECT * FROM (VALUES (pg_read_file('x'))) v",
        "SELECT 1 WHERE EXISTS (SELECT pg_read_file('x'))",
        "SELECT 1 LIMIT nextval('s')",
    ] {
        let reason = assert_rejected(&e, sql);
        assert!(reason.contains("blocked"), "{sql}: {reason}");
    }
    // txid_current is explicitly allowed; ordinary functions untouched
    assert_allowed(&e, "SELECT txid_current()");
    assert_allowed(&e, "SELECT lower('X'), count(*) FROM t GROUP BY 1");
}

// ---------------------------------------------------------------------------
// Multi-statement handling (§13.11) and Parse specifics (§13.4 static part)
// ---------------------------------------------------------------------------

#[test]
fn multi_statement_message_rejected_atomically() {
    let e = engine();
    let reason = assert_rejected(&e, "SELECT 1; DROP TABLE users;");
    assert!(!reason.is_empty());
    let reason = assert_rejected(&e, "DROP TABLE users; SELECT 1");
    assert!(!reason.is_empty());
}

#[test]
fn parse_message_rejects_writes_and_multi_statements() {
    let e = engine();
    match e.evaluate_parse("INSERT INTO t VALUES (1)") {
        Outcome::Reject { .. } => {}
        other => panic!("Parse INSERT allowed: {other:?}"),
    }
    match e.evaluate_parse("SELECT 1; SELECT 2") {
        Outcome::Reject { reason, .. } => {
            assert!(reason.contains("multiple commands"), "{reason}")
        }
        other => panic!("multi-statement Parse allowed: {other:?}"),
    }
    match e.evaluate_parse("SELECT * FROM t WHERE id = $1") {
        Outcome::Allow { .. } => {}
        other => panic!("parameterized select rejected: {other:?}"),
    }
}

#[test]
fn unparseable_is_flagged_not_rejected() {
    match engine().evaluate("SELEC 1 FROM") {
        Outcome::Unparseable => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn possibly_masked_flags_statements_touching_masked_tables() {
    let e = engine_with(|s| s.masks = MaskRule::parse_list("users.email:email").unwrap());
    match e.evaluate("SELECT u.email AS harmless FROM users u JOIN orders o ON o.uid = u.id") {
        Outcome::Allow { stmts, .. } => assert!(stmts[0].possibly_masked),
        other => panic!("{other:?}"),
    }
    // Any statement referencing a relation is conservatively flagged (the
    // relation could be a view over a masked base table). Statements with no
    // relation at all are not.
    match e.evaluate("SELECT * FROM orders") {
        Outcome::Allow { stmts, .. } => assert!(stmts[0].possibly_masked),
        other => panic!("{other:?}"),
    }
    match e.evaluate("SELECT 1") {
        Outcome::Allow { stmts, .. } => assert!(!stmts[0].possibly_masked),
        other => panic!("{other:?}"),
    }
    // wildcard rules make everything possibly-masked
    let e = engine_with(|s| s.masks = MaskRule::parse_list("*.ssn").unwrap());
    match e.evaluate("SELECT 1") {
        Outcome::Allow { stmts, .. } => assert!(stmts[0].possibly_masked),
        other => panic!("{other:?}"),
    }
}

#[test]
fn layer1_can_be_disabled_for_layer2_testing() {
    let e = engine_with(|s| s.layer1_enforce = false);
    assert_allowed(&e, "INSERT INTO t VALUES (1)");
    assert_allowed(&e, "DROP TABLE users");
    // and no rewrites happen
    assert!(forwarded(&e, "BEGIN READ WRITE").is_none());
}
