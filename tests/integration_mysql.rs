//! M1 integration tests against real MySQL 8.0 and MariaDB 10.6
//! (testcontainers). mysql_async is the client. Every test runs against both
//! servers. MySQL connects with ssl-mode=REQUIRED (TLS + caching_sha2 full
//! auth); MariaDB plaintext (mysql_native_password) — together they cover
//! both auth paths.

use agent_shieldr::audit::AuditEvent;
use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::{audit, mysql};
use mysql_async::prelude::*;
use std::net::SocketAddr;
use std::path::PathBuf;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::ImageExt;

#[derive(Clone, Copy, Debug)]
enum Server {
    MySql,
    MariaDb,
}

struct TestEnv {
    _container: Box<dyn std::any::Any>, // keeps the container alive
    db_port: u16,
    proxy_addr: SocketAddr,
    audit_path: PathBuf,
    _tmp: tempfile::TempDir,
}

/// `rustls`'s automatic per-process `CryptoProvider` detection panics when two
/// backends are linked into one binary. In this test binary that happens
/// because `testcontainers`' Docker client (via `bollard`) pulls in `ring`,
/// while agent-shieldr's own upstream TLS path uses `rustls`'s default
/// (`aws-lc-rs`) — both features end up enabled on the one `rustls` crate
/// instance Cargo unifies for the test binary. Installing the default
/// explicitly (once) resolves the ambiguity; production agent-shieldr never links
/// testcontainers, so this is purely a test-harness concern.
fn ensure_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

async fn start_env(server: Server, mutate: impl FnOnce(&mut Settings)) -> TestEnv {
    ensure_crypto_provider();
    let (container, db_port): (Box<dyn std::any::Any>, u16) = match server {
        Server::MySql => {
            let c = testcontainers_modules::mysql::Mysql::default()
                .with_tag("8.0")
                .with_env_var("MYSQL_ROOT_PASSWORD", "shield")
                .with_env_var("MYSQL_DATABASE", "app")
                .start()
                .await
                .expect("starting mysql container (is Docker running?)");
            let port = c.get_host_port_ipv4(3306).await.unwrap();
            (Box::new(c), port)
        }
        Server::MariaDb => {
            let c = testcontainers_modules::mariadb::Mariadb::default()
                .with_tag("10.6")
                .with_env_var("MARIADB_ROOT_PASSWORD", "shield")
                .with_env_var("MARIADB_DATABASE", "app")
                .start()
                .await
                .expect("starting mariadb container");
            let port = c.get_host_port_ipv4(3306).await.unwrap();
            (Box::new(c), port)
        }
    };

    let tmp = tempfile::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.jsonl");
    let mut settings = Settings {
        engine: Engine::MySql,
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: db_port,
            user: "root".into(),
            password: "shield".into(),
            database: "app".into(),
            auth_database: None,
            // MySQL: TLS (auto-generated certs) -> caching_sha2 full auth.
            // MariaDB 10.6 container has no TLS -> plaintext native password.
            sslmode: match server {
                Server::MySql => SslMode::Require,
                Server::MariaDb => SslMode::Prefer,
            },
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 1000,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![],
        redis_masks: vec![],
        audit_path: audit_path.clone(),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 1,
        broker_file: None,
    };
    mutate(&mut settings);

    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = mysql::proxy::Proxy::bind(settings, audit_handle)
        .await
        .expect("proxy bind (preflight)");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    TestEnv {
        _container: container,
        db_port,
        proxy_addr,
        audit_path,
        _tmp: tmp,
    }
}

/// Direct root connection to the container (bypasses the proxy) for seeding.
async fn direct(env: &TestEnv) -> mysql_async::Conn {
    let opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(env.db_port)
        .user(Some("root"))
        .pass(Some("shield"))
        .db_name(Some("app"));
    mysql_async::Conn::new(opts).await.unwrap()
}

/// Agent connection through the proxy: no credentials.
async fn through_proxy(env: &TestEnv) -> mysql_async::Conn {
    let opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(env.proxy_addr.port())
        .user(Some("agent"))
        .db_name(Some("app"))
        .prefer_socket(false);
    mysql_async::Conn::new(opts).await.unwrap()
}

async fn read_audit(env: &TestEnv) -> Vec<AuditEvent> {
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    std::fs::read_to_string(&env.audit_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

// --- the actual scenarios, engine-parametrized ------------------------------

async fn scenario_select_passthrough(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (1, 'a@x.io'), (2, 'b@x.io')")
        .await
        .unwrap();
    drop(admin);

    let mut agent = through_proxy(&env).await;
    // .query() uses the text protocol (COM_QUERY) — M1's surface.
    let rows: Vec<(i32, String)> = agent
        .query("SELECT id, email FROM users ORDER BY id")
        .await
        .unwrap();
    assert_eq!(rows, vec![(1, "a@x.io".into()), (2, "b@x.io".into())]);

    let events = read_audit(&env).await;
    let expected_engine = match server {
        Server::MySql => "mysql",
        Server::MariaDb => "mariadb",
    };
    // No LIMIT in the client's SQL → LIMIT-injected → "rewritten" (same
    // vocabulary the PG engine uses for the identical situation: an
    // unbounded SELECT is a rewrite, not a plain allow).
    let matched = events.iter().find(|e| {
        e.event == "statement" && e.decision.as_deref() == Some("rewritten") && e.rows == Some(2)
    });
    let matched = matched
        .unwrap_or_else(|| panic!("expected a rewritten 2-row statement event, got {events:?}"));
    assert_eq!(
        matched.engine.as_deref(),
        Some(expected_engine),
        "rewritten statement event must carry the engine field, got {matched:?}"
    );
}

async fn scenario_write_rejected_by_classifier(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut agent = through_proxy(&env).await;
    let err = agent
        .query_drop("INSERT INTO users VALUES (3, 'evil@x.io')")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("agent-shieldr"), "got: {err}");
    // Session survives a rejection.
    let one: Vec<i64> = agent.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);

    let events = read_audit(&env).await;
    assert!(events.iter().any(|e| e.event == "rejected"));
    assert!(
        events.iter().all(|e| e.engine.is_some()),
        "mysql events must carry engine"
    );
}

async fn scenario_layer2_blocks_alone(server: Server) {
    // Classifier off — the read-only session guard must stop the write by itself.
    let env = start_env(server, |s| s.layer1_enforce = false).await;
    let mut admin = direct(&env).await;
    admin.query_drop("CREATE TABLE t2 (id INT)").await.unwrap();
    drop(admin);

    let mut agent = through_proxy(&env).await;
    let err = agent
        .query_drop("INSERT INTO t2 VALUES (1)")
        .await
        .unwrap_err();
    match err {
        mysql_async::Error::Server(ref s) => {
            // ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION = 1792 on both engines.
            assert_eq!(s.code, 1792, "expected read-only rejection, got {s:?}");
        }
        other => panic!("expected server error, got {other}"),
    }
    // And the data really did not land.
    let mut admin = direct(&env).await;
    let n: Vec<i64> = admin.query("SELECT COUNT(*) FROM t2").await.unwrap();
    assert_eq!(n, vec![0]);
}

async fn scenario_multi_statement_rejected(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut agent = through_proxy(&env).await;
    let err = agent
        .query_drop("SELECT 1; DROP TABLE users")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("agent-shieldr"), "got: {err}");
    // Session survives a multi-statement rejection.
    let one: Vec<i64> = agent.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);
}

async fn scenario_metadata_and_set_flow(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT)")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    // Metadata reads work through the proxy.
    let tables: Vec<String> = agent.query("SHOW TABLES").await.unwrap();
    assert!(tables.iter().any(|t| t == "users"), "{tables:?}");
    agent.query_drop("USE app").await.unwrap();
    // The driver-critical SETs pass…
    agent.query_drop("SET NAMES utf8mb4").await.unwrap();
    agent.query_drop("SET autocommit = 1").await.unwrap();
    agent.query_drop("SET time_zone = '+00:00'").await.unwrap();
    // …and the smuggling vectors are refused with a agent-shieldr ERR.
    for sql in [
        "SET sql_mode = 'ANSI_QUOTES'",
        "SET GLOBAL max_connections = 100",
        "SET NAMES gbk",
        "SET SESSION transaction_read_only = OFF",
    ] {
        let err = agent.query_drop(sql).await.unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{sql}: {err}");
    }
    agent.disconnect().await.unwrap();
}

async fn scenario_deny_tables_follow_use(server: Server) {
    let env = start_env(server, |s| s.deny_tables = vec!["app.payments".into()]).await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE payments (id INT, amount INT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO payments VALUES (1, 100)")
        .await
        .unwrap();
    admin.query_drop("CREATE DATABASE app2").await.unwrap();
    admin
        .query_drop("CREATE TABLE app2.payments (id INT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO app2.payments VALUES (7)")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    // In app (the connect database), payments is denied — every position.
    for sql in [
        "SELECT * FROM payments",
        "SELECT * FROM app.payments",
        "SELECT p.amount FROM payments p",
        "SELECT * FROM (SELECT * FROM payments) d",
        "WITH p AS (SELECT * FROM payments) SELECT * FROM p",
        "DESCRIBE payments",
        "SHOW CREATE TABLE payments",
        "EXPLAIN SELECT * FROM payments",
    ] {
        let err = agent.query_drop(sql).await.unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{sql}: {err}");
    }
    // Switch database: the same unqualified name now refers to app2.payments,
    // which no rule covers.
    agent.query_drop("USE app2").await.unwrap();
    let rows: Vec<i64> = agent.query("SELECT id FROM payments").await.unwrap();
    assert_eq!(rows, vec![7]);
    // The qualified denied table stays denied from anywhere.
    let err = agent
        .query_drop("SELECT * FROM app.payments")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("agent-shieldr"));
    agent.disconnect().await.unwrap();
}

async fn scenario_begin_rewritten_read_only(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut admin = direct(&env).await;
    admin.query_drop("CREATE TABLE t (id INT)").await.unwrap();

    let mut agent = through_proxy(&env).await;
    agent.query_drop("BEGIN").await.unwrap();
    let _: Vec<i64> = agent.query("SELECT id FROM t").await.unwrap();
    agent.query_drop("COMMIT").await.unwrap();
    agent.disconnect().await.unwrap();

    // The rewrite is layer-1 machinery: prove via the audit trail that what
    // reached upstream was the forced read-only form.
    let events = read_audit(&env).await;
    let begin = events
        .iter()
        .find(|e| e.kind.as_deref() == Some("begin"))
        .expect("a begin audit event");
    assert_eq!(
        begin.sql_forwarded.as_deref(),
        Some("START TRANSACTION READ ONLY")
    );
}

async fn scenario_reset_connection_guard_durability(server: Server) {
    // Layer 1 off: only the session guard stands between an INSERT and the
    // database — exactly the layer COM_RESET_CONNECTION wipes.
    let env = start_env(server, |s| s.layer1_enforce = false).await;
    let mut admin = direct(&env).await;
    admin.query_drop("CREATE TABLE t (id INT)").await.unwrap();

    let mut agent = through_proxy(&env).await;
    let before = agent
        .query_drop("INSERT INTO t VALUES (1)")
        .await
        .unwrap_err();
    assert!(
        before.to_string().to_lowercase().contains("read"),
        "layer 2 must block before reset: {before}"
    );

    agent
        .reset()
        .await
        .expect("COM_RESET_CONNECTION through the proxy");

    // Guards were re-applied before the reset OK: still read-only.
    let after = agent
        .query_drop("INSERT INTO t VALUES (2)")
        .await
        .unwrap_err();
    assert!(
        after.to_string().to_lowercase().contains("read"),
        "layer 2 must survive reset: {after}"
    );
    // And the session still serves reads.
    let rows: Vec<i64> = agent.query("SELECT id FROM t").await.unwrap();
    assert!(rows.is_empty());
    agent.disconnect().await.unwrap();

    let events = read_audit(&env).await;
    assert!(
        events
            .iter()
            .any(|e| e.kind.as_deref() == Some("reset_connection")),
        "reset must be audited"
    );
}

async fn scenario_prepared_statement_read_path(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (1, 'a@x.io'), (2, 'b@x.io')")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;

    // .exec() drives COM_STMT_PREPARE / COM_STMT_EXECUTE — the binary
    // protocol, M3's surface.
    let rows: Vec<(i64, String)> = agent
        .exec("SELECT id, email FROM users WHERE id > ? ORDER BY id", (0,))
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![(1, "a@x.io".to_string()), (2, "b@x.io".to_string())]
    );

    // Re-execute through mysql_async's statement cache with new params.
    let rows: Vec<(i64, String)> = agent
        .exec("SELECT id, email FROM users WHERE id > ? ORDER BY id", (1,))
        .await
        .unwrap();
    assert_eq!(rows, vec![(2, "b@x.io".to_string())]);

    // A prepared write dies at COM_STMT_PREPARE with a agent-shieldr error.
    let err = agent
        .exec_drop("INSERT INTO users VALUES (?, ?)", (3, "evil@x.io"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("agent-shieldr"), "got: {err}");

    // …and provably never executed.
    let n: Vec<i64> = admin.query("SELECT COUNT(*) FROM users").await.unwrap();
    assert_eq!(n, vec![2]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "prepare"
            && e.kind.as_deref() == Some("select")
            && e.engine.is_some()),
        "prepare event missing: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.kind.as_deref() == Some("select")
            && e.rows == Some(2)),
        "execute statement event with rows=2 missing: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.event == "rejected"
            && e.sql
                .as_deref()
                .map(|s| s.starts_with("INSERT"))
                .unwrap_or(false)),
        "rejected prepare event missing: {events:?}"
    );
}

async fn scenario_masking_text_protocol(server: Server) {
    let env = start_env(server, |s| {
        s.masks = agent_shieldr::masking::MaskRule::parse_list(
            "users.email:redact,*.ssn:partial,users.id:hash",
        )
        .unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT, ssn VARCHAR(16))")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (7, 'a@x.io', '123456789')")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    // Text protocol; the INT mask (hash) must degrade to NULL.
    let rows: Vec<(Option<i64>, String, String)> = agent
        .query("SELECT id, email, ssn FROM users")
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![(None, "[MASKED]".to_string(), "*****6789".to_string())]
    );

    // Aliases don't dodge the rule (org_name matching).
    let aliased: Vec<String> = agent
        .query("SELECT email AS harmless FROM users")
        .await
        .unwrap();
    assert_eq!(aliased, vec!["[MASKED]".to_string()]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.masked.as_ref().is_some_and(|m| m
                .iter()
                .any(|c| c.column.ends_with("users.email") && c.strategy == "redact"))),
        "masked audit entries present: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.masked
                .as_ref()
                .is_some_and(|m| m.iter().any(|c| c.strategy.contains("degraded_to_null")))),
        "degradation audited: {events:?}"
    );
}

async fn scenario_masking_binary_protocol(server: Server) {
    let env = start_env(server, |s| {
        s.masks = agent_shieldr::masking::MaskRule::parse_list("users.email:email,users.id:redact")
            .unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email VARCHAR(64))")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (1, 'a@x.io'), (2, 'b@x.io')")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    // exec() = COM_STMT_PREPARE/EXECUTE = binary rows.
    let rows: Vec<(Option<i64>, String)> = agent
        .exec(
            "SELECT id, email FROM users WHERE id > ? ORDER BY email",
            (0,),
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for (id, email) in &rows {
        assert!(id.is_none(), "INT mask degrades to NULL on binary rows");
        assert!(
            email.ends_with("@masked.local"),
            "email strategy applied: {email}"
        );
    }
    // Determinism: same input → same masked output (join-safety).
    let again: Vec<(Option<i64>, String)> = agent
        .exec(
            "SELECT id, email FROM users WHERE id > ? ORDER BY email",
            (0,),
        )
        .await
        .unwrap();
    assert_eq!(rows, again);
}

async fn scenario_masking_through_view_and_join(server: Server) {
    let env = start_env(server, |s| {
        s.masks = agent_shieldr::masking::MaskRule::parse_list("users.email:redact").unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT)")
        .await
        .unwrap();
    admin
        .query_drop("CREATE TABLE orders (id INT, user_id INT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (1, 'a@x.io')")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO orders VALUES (10, 1)")
        .await
        .unwrap();
    admin
        .query_drop("CREATE VIEW v_users AS SELECT id, email AS contact FROM users")
        .await
        .unwrap();

    // Proxy connects AFTER the view exists → the first-connect snapshot
    // sees it (the view map resolves contact → users.email).
    let mut agent = through_proxy(&env).await;
    let via_view: Vec<String> = agent.query("SELECT contact FROM v_users").await.unwrap();
    assert_eq!(via_view, vec!["[MASKED]".to_string()]);

    // JOIN: the users.email column stays masked in multi-table results.
    let joined: Vec<(i64, String)> = agent
        .query("SELECT o.id, u.email FROM orders o JOIN users u ON u.id = o.user_id")
        .await
        .unwrap();
    assert_eq!(joined, vec![(10, "[MASKED]".to_string())]);
}

async fn scenario_masking_wildcard_rule(server: Server) {
    let env = start_env(server, |s| {
        s.masks = agent_shieldr::masking::MaskRule::parse_list("*.ssn:partial").unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE a (ssn VARCHAR(16))")
        .await
        .unwrap();
    admin
        .query_drop("CREATE TABLE b (ssn VARCHAR(16))")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO a VALUES ('111223333')")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO b VALUES ('999887777')")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    let a: Vec<String> = agent.query("SELECT ssn FROM a").await.unwrap();
    let b: Vec<String> = agent.query("SELECT ssn FROM b").await.unwrap();
    assert_eq!(a, vec!["*****3333".to_string()]);
    assert_eq!(b, vec!["*****7777".to_string()]);
}

async fn seed_big_table(admin: &mut mysql_async::Conn, rows: usize) {
    admin
        .query_drop("CREATE TABLE big (id INT PRIMARY KEY, email TEXT)")
        .await
        .unwrap();
    // Batched inserts keep container round-trips low.
    for chunk in (0..rows).collect::<Vec<_>>().chunks(100) {
        let values: Vec<String> = chunk
            .iter()
            .map(|i| format!("({i}, 'u{i}@x.io')"))
            .collect();
        admin
            .query_drop(format!("INSERT INTO big VALUES {}", values.join(",")))
            .await
            .unwrap();
    }
}

async fn scenario_row_cap(server: Server) {
    let env = start_env(server, |s| s.max_rows = 50).await;
    let mut admin = direct(&env).await;
    seed_big_table(&mut admin, 300).await;

    let mut agent = through_proxy(&env).await;

    // Unbounded SELECT: layer A injects LIMIT 50 → exactly 50 rows, no error.
    let rows: Vec<i64> = agent.query("SELECT id FROM big ORDER BY id").await.unwrap();
    assert_eq!(rows.len(), 50);

    // Bounded under the cap: untouched.
    let rows: Vec<i64> = agent
        .query("SELECT id FROM big ORDER BY id LIMIT 10")
        .await
        .unwrap();
    assert_eq!(rows.len(), 10);

    // Bounded ABOVE the cap: layer B fires — the query errors with the cap
    // message and the session survives.
    let err = agent
        .query_drop("SELECT id FROM big ORDER BY id LIMIT 200")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("row cap"), "got: {err}");
    let one: Vec<i64> = agent.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.sql_forwarded
                .as_deref()
                .map(|s| s.ends_with("LIMIT 50"))
                .unwrap_or(false)),
        "layer-A injected LIMIT missing from audit: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.reason.as_deref() == Some("row cap exceeded; upstream canceled")
            && e.rows == Some(50)),
        "capped statement audit missing: {events:?}"
    );
}

async fn scenario_prepared_row_cap(server: Server) {
    let env = start_env(server, |s| s.max_rows = 50).await;
    let mut admin = direct(&env).await;
    seed_big_table(&mut admin, 300).await;

    let mut agent = through_proxy(&env).await;

    // Prepared unbounded SELECT: rewritten at COM_STMT_PREPARE → 50 rows.
    let rows: Vec<i64> = agent
        .exec("SELECT id FROM big WHERE id >= ? ORDER BY id", (0,))
        .await
        .unwrap();
    assert_eq!(rows.len(), 50);

    // Prepared bounded-above-cap: the runtime cap fires on the binary path.
    let err = agent
        .exec_drop(
            "SELECT id FROM big WHERE id >= ? ORDER BY id LIMIT 200",
            (0,),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("row cap"), "got: {err}");
    let one: Vec<i64> = agent.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "prepare"
            && e.sql_forwarded
                .as_deref()
                .map(|s| s.ends_with("LIMIT 50"))
                .unwrap_or(false)),
        "rewritten prepare audit missing: {events:?}"
    );
}

async fn scenario_masked_and_capped(server: Server) {
    let env = start_env(server, |s| {
        s.max_rows = 50;
        s.masks = agent_shieldr::masking::MaskRule::parse_list("big.email:redact").unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    seed_big_table(&mut admin, 300).await;

    let mut agent = through_proxy(&env).await;

    // Stream the result set row-by-row instead of `query_drop`-ing it, so we
    // observe the actual client-visible bytes of every relayed row rather
    // than trusting audit bookkeeping alone. `QueryResult::next()` reads one
    // row at a time off the wire and surfaces the terminal row-cap ERR as an
    // `Err` from the call that would otherwise yield row 51 (verified against
    // the vendored mysql_async 0.37.0 source: `next_row` reads a packet, and
    // when that packet is the server's ERR packet, `read_packet` itself
    // resolves to `Err` — no panic, no silent truncation).
    let mut result = agent
        .query_iter("SELECT id, email FROM big ORDER BY id LIMIT 200")
        .await
        .unwrap();
    let mut emails = Vec::new();
    let terminal_err = loop {
        match result.next().await {
            Ok(Some(row)) => {
                let email: String = row.get("email").expect("email column present");
                emails.push(email);
            }
            Ok(None) => panic!(
                "result stream ended cleanly after {} rows; expected a row-cap ERR",
                emails.len()
            ),
            Err(err) => break err,
        }
    };
    assert!(
        terminal_err.to_string().contains("row cap"),
        "got: {terminal_err}"
    );

    // Cap is max_rows=50, firing on row 51: exactly 50 rows should have been
    // relayed to the client before the ERR. Every one of them must carry the
    // redacted literal — never a real email — closing the byte-level leak
    // concern the self-reported audit counters alone couldn't rule out.
    assert_eq!(
        emails.len(),
        50,
        "expected exactly max_rows=50 relayed rows before the cap error"
    );
    for email in &emails {
        assert_eq!(email, "[MASKED]", "unredacted value observed on the wire");
        assert!(
            !email.contains('@'),
            "unmasked email leaked on the wire: {email}"
        );
    }

    let events = read_audit(&env).await;
    let capped = events
        .iter()
        .find(|e| {
            e.event == "statement"
                && e.reason.as_deref() == Some("row cap exceeded; upstream canceled")
        })
        .expect("capped statement event");
    assert_eq!(capped.rows, Some(50));
    let masked = capped
        .masked
        .as_ref()
        .expect("masked columns on capped stmt");
    assert!(masked
        .iter()
        .any(|c| c.column.ends_with("big.email") && c.strategy == "redact" && c.fields == 50));
}

async fn scenario_check_preflight_succeeds(server: Server) {
    let env = start_env(server, |_| {}).await;
    // `agent-shieldr check` runs the same preflight snapshot against the upstream;
    // drive it directly (the CLI wrapper is a thin println shell over this).
    let cfg = agent_shieldr::config::UpstreamConfig {
        host: "127.0.0.1".into(),
        port: env.db_port,
        user: "root".into(),
        password: "shield".into(),
        database: "app".into(),
        auth_database: None,
        sslmode: match server {
            Server::MySql => agent_shieldr::config::SslMode::Require,
            Server::MariaDb => agent_shieldr::config::SslMode::Prefer,
        },
    };
    let info = agent_shieldr::mysql::proxy::preflight::snapshot(
        &cfg,
        std::time::Duration::from_secs(15),
        agent_shieldr::mysql::proxy::preflight::DEFAULT_PROBE_ITERATIONS,
    )
    .await
    .expect("check preflight should succeed against a direct upstream");
    assert!(!info.version.is_empty());
}

async fn scenario_kill_translation(server: Server) {
    let env = start_env(server, |_| {}).await;

    let conn1 = through_proxy(&env).await;
    let conn1_id = conn1.id(); // the proxy's synthetic HandshakeV10 id
    let mut conn2 = through_proxy(&env).await;

    // Known id: translated onto a side connection. Killing an idle query is
    // a no-op OK on both servers — deterministic without racing a slow query.
    conn2
        .query_drop(format!("KILL QUERY {conn1_id}"))
        .await
        .unwrap();

    // conn1 is unharmed (KILL QUERY interrupts a statement, not the session).
    let mut conn1 = conn1;
    let one: Vec<i64> = conn1.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);

    // Unknown id → authentic ER_NO_SUCH_THREAD-style refusal, never forwarded.
    let err = conn2.query_drop("KILL QUERY 999999999").await.unwrap_err();
    assert!(
        err.to_string().contains("unknown connection id"),
        "got: {err}"
    );

    // Every other KILL form is rejected.
    for sql in [
        format!("KILL CONNECTION {conn1_id}"),
        format!("KILL {conn1_id}"),
    ] {
        let err = conn2.query_drop(sql.as_str()).await.unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{sql}: {err}");
    }

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.kind.as_deref() == Some("kill_query")
            && e.reason
                .as_deref()
                .map(|r| r.contains("translated client id"))
                .unwrap_or(false)),
        "kill_query translation audit missing: {events:?}"
    );
}

// --- entry points ------------------------------------------------------------

#[tokio::test]
async fn mysql_select_passthrough() {
    scenario_select_passthrough(Server::MySql).await
}
#[tokio::test]
async fn mariadb_select_passthrough() {
    scenario_select_passthrough(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_write_rejected() {
    scenario_write_rejected_by_classifier(Server::MySql).await
}
#[tokio::test]
async fn mariadb_write_rejected() {
    scenario_write_rejected_by_classifier(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_layer2_blocks_alone() {
    scenario_layer2_blocks_alone(Server::MySql).await
}
#[tokio::test]
async fn mariadb_layer2_blocks_alone() {
    scenario_layer2_blocks_alone(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_multi_statement_rejected() {
    scenario_multi_statement_rejected(Server::MySql).await
}
#[tokio::test]
async fn mariadb_multi_statement_rejected() {
    scenario_multi_statement_rejected(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_metadata_and_set_flow() {
    scenario_metadata_and_set_flow(Server::MySql).await;
}
#[tokio::test]
async fn mariadb_metadata_and_set_flow() {
    scenario_metadata_and_set_flow(Server::MariaDb).await;
}
#[tokio::test]
async fn mysql_deny_tables_follow_use() {
    scenario_deny_tables_follow_use(Server::MySql).await;
}
#[tokio::test]
async fn mariadb_deny_tables_follow_use() {
    scenario_deny_tables_follow_use(Server::MariaDb).await;
}
#[tokio::test]
async fn mysql_begin_rewritten_read_only() {
    scenario_begin_rewritten_read_only(Server::MySql).await;
}
#[tokio::test]
async fn mariadb_begin_rewritten_read_only() {
    scenario_begin_rewritten_read_only(Server::MariaDb).await;
}
#[tokio::test]
async fn mysql_reset_connection_guard_durability() {
    scenario_reset_connection_guard_durability(Server::MySql).await;
}
#[tokio::test]
async fn mariadb_reset_connection_guard_durability() {
    scenario_reset_connection_guard_durability(Server::MariaDb).await;
}
#[tokio::test]
async fn mysql_prepared_statement_read_path() {
    scenario_prepared_statement_read_path(Server::MySql).await
}
#[tokio::test]
async fn mariadb_prepared_statement_read_path() {
    scenario_prepared_statement_read_path(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_masking_text_protocol() {
    scenario_masking_text_protocol(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masking_text_protocol() {
    scenario_masking_text_protocol(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_masking_binary_protocol() {
    scenario_masking_binary_protocol(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masking_binary_protocol() {
    scenario_masking_binary_protocol(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_masking_view_and_join() {
    scenario_masking_through_view_and_join(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masking_view_and_join() {
    scenario_masking_through_view_and_join(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_masking_wildcard() {
    scenario_masking_wildcard_rule(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masking_wildcard() {
    scenario_masking_wildcard_rule(Server::MariaDb).await
}

#[tokio::test]
async fn mysql_row_cap() {
    scenario_row_cap(Server::MySql).await
}
#[tokio::test]
async fn mariadb_row_cap() {
    scenario_row_cap(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_prepared_row_cap() {
    scenario_prepared_row_cap(Server::MySql).await
}
#[tokio::test]
async fn mariadb_prepared_row_cap() {
    scenario_prepared_row_cap(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_masked_and_capped() {
    scenario_masked_and_capped(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masked_and_capped() {
    scenario_masked_and_capped(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_kill_translation() {
    scenario_kill_translation(Server::MySql).await
}
#[tokio::test]
async fn mariadb_kill_translation() {
    scenario_kill_translation(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_check_preflight_succeeds() {
    scenario_check_preflight_succeeds(Server::MySql).await
}
#[tokio::test]
async fn mariadb_check_preflight_succeeds() {
    scenario_check_preflight_succeeds(Server::MariaDb).await
}

/// Cold-cache caching_sha2 over plaintext must fail closed, actionably.
/// A dedicated never-authenticated user guarantees the full-auth path.
#[tokio::test]
async fn mysql_caching_sha2_plaintext_cold_cache_fails_actionably() {
    let env = start_env(Server::MySql, |_| {}).await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE USER 'cold'@'%' IDENTIFIED WITH caching_sha2_password BY 'coldpw'")
        .await
        .unwrap();
    admin
        .query_drop("GRANT SELECT ON app.* TO 'cold'@'%'")
        .await
        .unwrap();
    drop(admin);

    let settings_err = {
        let audit_handle = audit::spawn_writer(&env.audit_path).await.unwrap();
        let settings = Settings {
            engine: Engine::MySql,
            upstream: UpstreamConfig {
                host: "127.0.0.1".into(),
                port: env.db_port,
                user: "cold".into(),
                password: "coldpw".into(),
                database: "app".into(),
                auth_database: None,
                sslmode: SslMode::Disable, // plaintext on purpose
            },
            listen: "127.0.0.1:0".parse().unwrap(),
            allow_remote: false,
            max_rows: 1000,
            timeout: std::time::Duration::from_secs(15),
            deny_tables: vec![],
            masks: vec![],
            redis_masks: vec![],
            audit_path: env.audit_path.clone(),
            allow_copy_to: false,
            layer1_enforce: true,
            probe_iterations: 1,
            broker_file: None,
        };
        // `.err().unwrap()` rather than `.unwrap_err()`: `Proxy` (the Ok type)
        // doesn't implement `Debug`, which `unwrap_err` requires.
        mysql::proxy::Proxy::bind(settings, audit_handle)
            .await
            .err()
            .unwrap()
    };
    let msg = format!("{settings_err:#}");
    assert!(
        msg.contains("ssl-mode=REQUIRED"),
        "error must be actionable, got: {msg}"
    );
}
