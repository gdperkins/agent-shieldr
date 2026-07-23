//! Live smoke test against a real Supabase project. Ignored by default;
//! gated on AGENT_SHIELDR_SUPABASE_URL (a SESSION-pooler URL, port 5432):
//!   postgres://postgres.<ref>:<pw>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require
//! Run: just test-supabase
//!
//! Seeding uses agent-shieldr's own upstream client (TLS-capable) rather than a
//! new TLS-enabled tokio-postgres dev-dependency.

use agent_shieldr::config::{parse_pg_url, Engine, Settings};
use agent_shieldr::pg::proxy::{preflight, upstream};
use agent_shieldr::{audit, Proxy};
use tokio_postgres::NoTls;

const SMOKE_TABLE: &str = "agent_shieldr_smoke_test";

#[tokio::test]
#[ignore = "live test; needs AGENT_SHIELDR_SUPABASE_URL (Supabase session-pooler URL)"]
async fn live_supabase_smoke() {
    let Ok(url) = std::env::var("AGENT_SHIELDR_SUPABASE_URL") else {
        eprintln!("AGENT_SHIELDR_SUPABASE_URL not set; skipping live smoke test");
        return;
    };
    let cfg = parse_pg_url(&url).expect("AGENT_SHIELDR_SUPABASE_URL must be a valid postgres URL");
    assert_ne!(cfg.port, 6543, "use the SESSION pooler URL (port 5432)");

    // 1. Preflight passes against the real session pooler (TLS + SCRAM here).
    preflight::ensure_session_safe(&cfg, preflight::DEFAULT_PROBE_ITERATIONS)
        .await
        .expect("session-pooler preflight must pass");
    println!("✓ preflight passed (TLS + SCRAM + no transaction pooling)");

    // 2. The same host on port 6543 is refused by the heuristic (pure, no I/O).
    let mut txn_cfg = cfg.clone();
    txn_cfg.port = 6543;
    assert!(
        preflight::known_transaction_pooler(&txn_cfg).is_some(),
        "transaction-pooler heuristic must fire for {}:6543",
        txn_cfg.host
    );
    println!("✓ port-6543 variant refused by heuristic");

    // 3. Seed via agent-shieldr's own upstream client (no guards applied here).
    let mut seed = upstream::connect(&cfg)
        .await
        .expect("direct seed connection");
    seed.simple_query(&format!(
        "DROP TABLE IF EXISTS {SMOKE_TABLE}; \
         CREATE TABLE {SMOKE_TABLE} (id int, email text); \
         INSERT INTO {SMOKE_TABLE} VALUES (1, 'alice@example.com');"
    ))
    .await
    .expect("seeding");

    // 4. Proxy in front of Supabase, with masking.
    let tmp = tempfile::tempdir().unwrap();
    let settings = Settings {
        engine: Engine::Postgres,
        upstream: cfg.clone(),
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 100,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![agent_shieldr::pg::masking::MaskRule::parse(&format!(
            "{SMOKE_TABLE}.email:email"
        ))
        .unwrap()],
        redis_masks: vec![],
        audit_path: tmp.path().join("audit.jsonl"),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: preflight::DEFAULT_PROBE_ITERATIONS,
        broker_file: None,
    };
    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = Proxy::bind(settings, audit_handle)
        .await
        .expect("proxy binds");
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
    .expect("agent connects through proxy");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // 5. Masked SELECT through the real pooler.
    let row = agent
        .query_one(&format!("SELECT email FROM {SMOKE_TABLE}"), &[])
        .await
        .unwrap();
    assert_ne!(
        row.get::<_, &str>(0),
        "alice@example.com",
        "email must be masked"
    );
    println!("✓ masked SELECT");

    // 6. Writes rejected.
    let err = agent
        .execute(&format!("DELETE FROM {SMOKE_TABLE}"), &[])
        .await
        .expect_err("writes must be rejected");
    assert!(
        err.as_db_error().is_some(),
        "expected policy rejection: {err}"
    );
    println!("✓ write rejected");

    // 7. CancelRequest observation (informational — Supavisor may not
    //    forward cancels; that degrades row-cap latency, not safety).
    let token = agent.cancel_token();
    let sleeper = tokio::spawn(async move { agent.query("SELECT pg_sleep(8)", &[]).await });
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    token
        .cancel_query(NoTls)
        .await
        .expect("sending CancelRequest to proxy");
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(12), sleeper)
        .await
        .expect("pg_sleep query must return within 12s")
        .unwrap();
    match outcome {
        Err(_) => println!("✓ CancelRequest forwarded (query canceled)"),
        Ok(_) => println!("⚠ CancelRequest NOT forwarded (query ran to completion)"),
    }
    conn_task.abort();

    // 8. Cleanup.
    seed.simple_query(&format!("DROP TABLE IF EXISTS {SMOKE_TABLE}"))
        .await
        .expect("cleanup");
}
