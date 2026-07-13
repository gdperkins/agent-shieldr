//! M1 integration tests against real MySQL 8.0 and MariaDB 10.6
//! (testcontainers). mysql_async is the client. Every test runs against both
//! servers. MySQL connects with ssl-mode=REQUIRED (TLS + caching_sha2 full
//! auth); MariaDB plaintext (mysql_native_password) — together they cover
//! both auth paths.

use dbshield::audit::AuditEvent;
use dbshield::config::{Engine, Settings, SslMode, UpstreamConfig};
use dbshield::{audit, mysql};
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
/// while dbshield's own upstream TLS path uses `rustls`'s default
/// (`aws-lc-rs`) — both features end up enabled on the one `rustls` crate
/// instance Cargo unifies for the test binary. Installing the default
/// explicitly (once) resolves the ambiguity; production dbshield never links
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
        audit_path: audit_path.clone(),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 1,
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
    let matched = events.iter().find(|e| {
        e.event == "statement" && e.decision.as_deref() == Some("allow") && e.rows == Some(2)
    });
    let matched = matched
        .unwrap_or_else(|| panic!("expected an allowed 2-row statement event, got {events:?}"));
    assert_eq!(
        matched.engine.as_deref(),
        Some(expected_engine),
        "allowed statement event must carry the engine field, got {matched:?}"
    );
}

async fn scenario_write_rejected_by_classifier(server: Server) {
    let env = start_env(server, |_| {}).await;
    let mut agent = through_proxy(&env).await;
    let err = agent
        .query_drop("INSERT INTO users VALUES (3, 'evil@x.io')")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("dbshield"), "got: {err}");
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
    assert!(err.to_string().contains("dbshield"), "got: {err}");
    // Session survives a multi-statement rejection.
    let one: Vec<i64> = agent.query("SELECT 1").await.unwrap();
    assert_eq!(one, vec![1]);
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
                sslmode: SslMode::Disable, // plaintext on purpose
            },
            listen: "127.0.0.1:0".parse().unwrap(),
            allow_remote: false,
            max_rows: 1000,
            timeout: std::time::Duration::from_secs(15),
            deny_tables: vec![],
            masks: vec![],
            audit_path: env.audit_path.clone(),
            allow_copy_to: false,
            layer1_enforce: true,
            probe_iterations: 1,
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
