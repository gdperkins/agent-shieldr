//! Engine-delta checks against the pinned supabase/postgres image: the same
//! core behaviors tests/integration.rs proves against vanilla postgres —
//! guard application, catalog snapshot (incl. view resolution), masked
//! SELECT, classifier write-rejection.
//!
//! Requires Docker. Image: supabase/postgres:15.8.1.085 (pinned).

use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::pg::masking::MaskRule;
use agent_shieldr::{audit, Proxy};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use tokio_postgres::NoTls;

const SUPABASE_TAG: &str = "15.8.1.085";

/// The image restarts postgres during init; retry until a query round-trips.
async fn connect_retry(port: u16) -> tokio_postgres::Client {
    for _ in 0..120 {
        if let Ok((client, conn)) = tokio_postgres::connect(
            &format!("host=127.0.0.1 port={port} user=postgres password=postgres dbname=postgres"),
            NoTls,
        )
        .await
        {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            if client.simple_query("SELECT 1").await.is_ok() {
                return client;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("supabase/postgres did not become ready within 60s");
}

#[tokio::test]
async fn engine_delta_supabase_postgres() {
    let container = GenericImage::new("supabase/postgres", SUPABASE_TAG)
        .with_exposed_port(5432.tcp())
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        .with_env_var("POSTGRES_PASSWORD", "postgres")
        .start()
        .await
        .expect("starting supabase/postgres (is Docker running?)");
    let pg_port = container.get_host_port_ipv4(5432).await.unwrap();

    let seed = connect_retry(pg_port).await;
    seed.batch_execute(
        "CREATE TABLE users (id int, email text, ssn text); \
         INSERT INTO users VALUES (1, 'alice@example.com', '123-45-6789'); \
         CREATE VIEW user_emails AS SELECT id, email FROM users;",
    )
    .await
    .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let settings = Settings {
        engine: Engine::Postgres,
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: pg_port,
            user: "postgres".into(),
            password: "postgres".into(),
            database: "postgres".into(),
            auth_database: None,
            sslmode: SslMode::Prefer,
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 1000,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![
            MaskRule::parse("users.email:email").unwrap(),
            MaskRule::parse("*.ssn:partial").unwrap(),
        ],
        redis_masks: vec![],
        audit_path: tmp.path().join("audit.jsonl"),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 10,
        broker_file: None,
    };
    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = Proxy::bind(settings, audit_handle)
        .await
        .expect("preflight must pass against supabase/postgres");
    let addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    let (agent, conn) = tokio_postgres::connect(
        &format!(
            "host=127.0.0.1 port={} user=agent dbname=anything",
            addr.port()
        ),
        NoTls,
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Layer-2 guard applied and persisted on this engine.
    let ro = agent
        .query_one(
            "SELECT current_setting('default_transaction_read_only')",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(ro.get::<_, &str>(0), "on");

    // Base-table masking.
    let row = agent
        .query_one("SELECT email, ssn FROM users", &[])
        .await
        .unwrap();
    assert_ne!(row.get::<_, &str>(0), "alice@example.com");
    assert_ne!(row.get::<_, &str>(1), "123-45-6789");

    // View-column resolution masks through the view.
    let row = agent
        .query_one("SELECT email FROM user_emails", &[])
        .await
        .unwrap();
    assert_ne!(row.get::<_, &str>(0), "alice@example.com");

    // Classifier rejects writes.
    let err = agent
        .execute("UPDATE users SET email = 'x' WHERE id = 1", &[])
        .await
        .expect_err("writes must be rejected");
    assert!(
        err.as_db_error().is_some(),
        "expected a policy rejection: {err}"
    );
}
