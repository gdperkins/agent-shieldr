//! Pooler integration tests: agent-shieldr behind PgBouncer (stand-in for
//! Supabase's Supavisor). Session mode must work end-to-end; transaction
//! mode must be refused at startup by the behavioral probe.
//!
//! Requires Docker. Images: postgres:16-alpine, bitnamilegacy/pgbouncer:1.23.1.
//! (`bitnami/pgbouncer` is now a paid "Bitnami Secure Image" with no free
//! tags; `bitnamilegacy/pgbouncer` is Bitnami's own free continuation of the
//! same image content, including the identical `1.23.1` tag. See
//! DECISIONS.md.)

use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::pg::masking::MaskRule;
use agent_shieldr::{audit, Proxy};
use std::sync::atomic::{AtomicU32, Ordering};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use testcontainers_modules::postgres::Postgres;
use tokio_postgres::NoTls;

const PGBOUNCER_TAG: &str = "1.23.1";
const NETWORK: &str = "agent-shieldr-pooler-test";

static NAME_SEQ: AtomicU32 = AtomicU32::new(0);

/// Unique container name per test invocation: pgbouncer must address the
/// postgres container by name on the shared docker network.
fn unique(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        NAME_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

struct PoolerEnv {
    _pg: ContainerAsync<Postgres>,
    _bouncer: ContainerAsync<GenericImage>,
    /// Direct host port to postgres (seeding, bypasses pgbouncer).
    pg_port: u16,
    /// Host port to pgbouncer (agent-shieldr's upstream).
    bouncer_port: u16,
}

async fn start_pooler_env(pool_mode: &str) -> PoolerEnv {
    let pg_name = unique("agent-shieldr-pg");
    let pg = Postgres::default()
        .with_tag("16-alpine")
        .with_network(NETWORK)
        .with_container_name(&pg_name)
        .start()
        .await
        .expect("starting postgres container (is Docker running?)");
    let pg_port = pg.get_host_port_ipv4(5432).await.unwrap();

    let bouncer = GenericImage::new("bitnamilegacy/pgbouncer", PGBOUNCER_TAG)
        .with_exposed_port(6432.tcp())
        .with_wait_for(WaitFor::seconds(2))
        .with_network(NETWORK)
        .with_env_var("POSTGRESQL_HOST", &pg_name)
        .with_env_var("POSTGRESQL_PORT_NUMBER", "5432")
        .with_env_var("POSTGRESQL_USERNAME", "postgres")
        .with_env_var("POSTGRESQL_PASSWORD", "postgres")
        .with_env_var("POSTGRESQL_DATABASE", "postgres")
        .with_env_var("PGBOUNCER_DATABASE", "postgres")
        .with_env_var("PGBOUNCER_AUTH_TYPE", "trust")
        .with_env_var("PGBOUNCER_POOL_MODE", pool_mode)
        .with_env_var("PGBOUNCER_DEFAULT_POOL_SIZE", "4")
        .with_env_var("PGBOUNCER_IGNORE_STARTUP_PARAMETERS", "application_name")
        .start()
        .await
        .expect("starting pgbouncer container");
    let bouncer_port = bouncer.get_host_port_ipv4(6432).await.unwrap();

    let env = PoolerEnv {
        _pg: pg,
        _bouncer: bouncer,
        pg_port,
        bouncer_port,
    };
    wait_for_pgbouncer(&env).await;
    env
}

/// pgbouncer readiness is only observable by connecting through it.
async fn wait_for_pgbouncer(env: &PoolerEnv) {
    for _ in 0..60 {
        if let Ok((client, conn)) = tokio_postgres::connect(
            &format!(
                "host=127.0.0.1 port={} user=postgres dbname=postgres",
                env.bouncer_port
            ),
            NoTls,
        )
        .await
        {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            if client.simple_query("SELECT 1").await.is_ok() {
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("pgbouncer did not become ready within 30s");
}

fn pooler_settings(env: &PoolerEnv, audit_path: std::path::PathBuf) -> Settings {
    Settings {
        engine: Engine::Postgres,
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: env.bouncer_port,
            user: "postgres".into(),
            password: "postgres".into(),
            database: "postgres".into(),
            auth_database: None,
            sslmode: SslMode::Disable,
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 1000,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![MaskRule::parse("users.email:email").unwrap()],
        redis_masks: vec![],
        audit_path,
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 40,
        broker_file: None,
    }
}

async fn seed(env: &PoolerEnv) {
    let (client, conn) = tokio_postgres::connect(
        &format!(
            "host=127.0.0.1 port={} user=postgres password=postgres dbname=postgres",
            env.pg_port
        ),
        NoTls,
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
        .batch_execute(
            "CREATE TABLE users (id int, email text); \
             INSERT INTO users VALUES (1, 'alice@example.com');",
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn session_mode_pooler_works_end_to_end() {
    let env = start_pooler_env("session").await;
    seed(&env).await;

    let tmp = tempfile::tempdir().unwrap();
    let settings = pooler_settings(&env, tmp.path().join("audit.jsonl"));
    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = Proxy::bind(settings, audit_handle)
        .await
        .expect("session-mode pooling must pass the startup preflight");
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
    .expect("agent connects through proxy via session-mode pooler");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Masking works through the pooler.
    let rows = agent.query("SELECT email FROM users", &[]).await.unwrap();
    let email: &str = rows[0].get(0);
    assert_ne!(email, "alice@example.com", "email must be masked");

    // Writes are rejected through the pooler.
    let err = agent
        .execute("INSERT INTO users VALUES (2, 'bob@example.com')", &[])
        .await
        .expect_err("writes must be rejected");
    assert!(
        err.as_db_error().is_some(),
        "expected a policy rejection: {err}"
    );
}

#[tokio::test]
async fn transaction_mode_pooler_refused_at_startup() {
    let env = start_pooler_env("transaction").await;

    let tmp = tempfile::tempdir().unwrap();
    let settings = pooler_settings(&env, tmp.path().join("audit.jsonl"));
    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    // `Proxy` does not derive `Debug`, so `Result::expect_err` (which
    // requires `T: Debug`) does not compile here; `.err().expect(..)` is
    // behaviorally identical and needs no such bound.
    let err = Proxy::bind(settings, audit_handle)
        .await
        .err()
        .expect("transaction-mode pooling must be refused at startup");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("transaction-mode pooling detected"),
        "unexpected refusal message: {msg}"
    );
}
