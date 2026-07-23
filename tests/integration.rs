//! Integration tests against a real PostgreSQL (testcontainers,
//! postgres:16-alpine). tokio-postgres is the client — it speaks the
//! extended protocol natively, and its simple_query API covers the simple
//! protocol. The upstream container authenticates via SCRAM-SHA-256, so
//! every test exercises the SCRAM path.

use agent_shieldr::audit::AuditEvent;
use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::pg::masking::MaskRule;
use agent_shieldr::{audit, Proxy};
use std::net::SocketAddr;
use std::path::PathBuf;
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};
use tokio_postgres::error::SqlState;
use tokio_postgres::NoTls;

struct TestEnv {
    _container: ContainerAsync<Postgres>,
    pg_port: u16,
    proxy_addr: SocketAddr,
    audit_path: PathBuf,
    _tmp: tempfile::TempDir,
}

async fn start_env(mutate: impl FnOnce(&mut Settings)) -> TestEnv {
    let container = Postgres::default()
        .with_tag("16-alpine")
        .start()
        .await
        .expect("starting postgres container (is Docker running?)");
    let pg_port = container.get_host_port_ipv4(5432).await.unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.jsonl");

    let mut settings = Settings {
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
        masks: vec![],
        redis_masks: vec![],
        audit_path: audit_path.clone(),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 40,
        broker_file: None,
    };
    mutate(&mut settings);

    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = Proxy::bind(settings, audit_handle).await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    TestEnv {
        _container: container,
        pg_port,
        proxy_addr,
        audit_path,
        _tmp: tmp,
    }
}

/// Direct admin connection to the container (bypasses the proxy) for seeding.
async fn direct(env: &TestEnv) -> tokio_postgres::Client {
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
}

/// Agent connection through the proxy (no real credentials).
async fn through_proxy(env: &TestEnv) -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(
        &format!(
            "host={} port={} user=agent dbname=anything",
            env.proxy_addr.ip(),
            env.proxy_addr.port()
        ),
        NoTls,
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

/// tokio-postgres `Error::to_string()` is the generic "db error"; the useful
/// text lives in the DbError. Extract it for content assertions.
fn db_msg(err: &tokio_postgres::Error) -> String {
    err.as_db_error()
        .map(|d| d.message().to_string())
        .unwrap_or_else(|| err.to_string())
}

async fn read_audit(env: &TestEnv) -> Vec<AuditEvent> {
    // audit writes are async — let the channel drain
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let raw = std::fs::read_to_string(&env.audit_path).unwrap_or_default();
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid audit JSONL"))
        .collect()
}

// ===========================================================================
// M1: transparent proxy + layer 2 alone
// ===========================================================================

#[tokio::test]
async fn m1_transparent_proxy_and_layer2_alone() {
    // Layer 1 (classifier) OFF: only the session guards protect the DB.
    let env = start_env(|s| s.layer1_enforce = false).await;
    let admin = direct(&env).await;
    admin
        .batch_execute("CREATE TABLE m1 (x int); INSERT INTO m1 VALUES (42);")
        .await
        .unwrap();

    let client = through_proxy(&env).await;

    // Extended-protocol round trip with parameters.
    let rows = client
        .query("SELECT x + $1 FROM m1", &[&1i32])
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, i32>(0), 43);

    // Simple protocol, multi-statement.
    let msgs = client.simple_query("SELECT 1; SELECT 'two'").await.unwrap();
    let rows: Vec<_> = msgs
        .iter()
        .filter_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].get(0), Some("two"));

    // §16 M1 gate: INSERT fails with a read-only error FROM POSTGRES
    // (layer 2 alone — the classifier is off).
    let err = client
        .execute("INSERT INTO m1 VALUES (1)", &[])
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        Some(&SqlState::READ_ONLY_SQL_TRANSACTION),
        "expected layer-2 read-only error, got: {err}"
    );

    // DDL blocked by layer 2 as well.
    let err = client
        .simple_query("CREATE TABLE evil (x int)")
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(&SqlState::READ_ONLY_SQL_TRANSACTION));

    // Data unchanged.
    let n: i64 = admin
        .query_one("SELECT count(*) FROM m1", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 1);

    // CancelRequest mapping: cancel a long sleep through the proxy.
    let cancel = client.cancel_token();
    let sleeper = tokio::spawn(async move { client.simple_query("SELECT pg_sleep(30)").await });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    cancel.cancel_query(NoTls).await.unwrap();
    let res = tokio::time::timeout(std::time::Duration::from_secs(5), sleeper)
        .await
        .expect("cancel must interrupt the query")
        .unwrap();
    let err = res.unwrap_err();
    assert_eq!(
        err.code(),
        Some(&SqlState::QUERY_CANCELED),
        "expected query_canceled after CancelRequest, got: {err:?}"
    );
}

// ===========================================================================
// M2: policy engine end to end
// ===========================================================================

#[tokio::test]
async fn m2_policy_end_to_end() {
    let env = start_env(|s| s.deny_tables = vec!["payments".into()]).await;
    let admin = direct(&env).await;
    admin
        .batch_execute(
            "CREATE TABLE tt (x int); INSERT INTO tt VALUES (1);
             CREATE TABLE payments (id int);
             CREATE FUNCTION delete_all() RETURNS void LANGUAGE sql
               AS 'DELETE FROM tt';",
        )
        .await
        .unwrap();

    let client = through_proxy(&env).await;

    // §13.4: prepared-statement bypass — Parse of INSERT rejected at Parse.
    let err = client
        .prepare("INSERT INTO tt VALUES (99)")
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE), "{err}");
    assert!(db_msg(&err).contains("agent-shieldr"), "{}", db_msg(&err));

    // Pipeline error semantics: the connection recovers cleanly.
    let one: i32 = client.query_one("SELECT 1", &[]).await.unwrap().get(0);
    assert_eq!(one, 1);

    // §13.11: multi-statement Query rejected atomically, nothing forwarded.
    let err = client
        .simple_query("SELECT 1; DROP TABLE tt;")
        .await
        .unwrap_err();
    assert!(db_msg(&err).contains("agent-shieldr"), "{}", db_msg(&err));
    // table still exists
    assert_eq!(
        admin
            .query_one("SELECT count(*) FROM tt", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );

    // §13.2: BEGIN READ WRITE is rewritten; INSERT inside rejected.
    client.simple_query("BEGIN READ WRITE").await.unwrap();
    let err = client
        .simple_query("INSERT INTO tt VALUES (2)")
        .await
        .unwrap_err();
    assert!(db_msg(&err).contains("agent-shieldr"), "{}", db_msg(&err));
    client.simple_query("ROLLBACK").await.unwrap();

    // §13.7: side-effectful function unknown to the blocklist is forwarded
    // and fails AT THE DATABASE (layer 2 catches what layer 1 cannot).
    let err = client.query("SELECT delete_all()", &[]).await.unwrap_err();
    assert_eq!(
        err.code(),
        Some(&SqlState::READ_ONLY_SQL_TRANSACTION),
        "expected layer-2 error, got: {err}"
    );
    assert_eq!(
        admin
            .query_one("SELECT count(*) FROM tt", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );

    // Deny-listed table via extended protocol.
    let err = client.prepare("SELECT * FROM payments").await.unwrap_err();
    assert!(db_msg(&err).contains("deny-listed"), "{}", db_msg(&err));

    // §13.9 / §13.1 through the wire.
    for sql in [
        "SET search_path TO evil",
        "SET default_transaction_read_only = off",
    ] {
        let err = client.simple_query(sql).await.unwrap_err();
        assert!(
            db_msg(&err).contains("agent-shieldr"),
            "{sql}: {}",
            db_msg(&err)
        );
    }

    // Pipelined batch with a rejected statement in the middle: neighbors
    // succeed, the rejected one errors, states stay aligned.
    let (r1, r2, r3) = tokio::join!(
        client.query("SELECT 10", &[]),
        client.prepare("DELETE FROM tt"),
        client.query("SELECT 30", &[]),
    );
    assert_eq!(r1.unwrap()[0].get::<_, i32>(0), 10);
    assert!(db_msg(&r2.unwrap_err()).contains("agent-shieldr"));
    assert_eq!(r3.unwrap()[0].get::<_, i32>(0), 30);

    // And the connection is still healthy afterwards.
    assert_eq!(
        client
            .query_one("SELECT 99", &[])
            .await
            .unwrap()
            .get::<_, i32>(0),
        99
    );

    // DISCARD ALL: allowed, guards re-applied afterwards.
    client.simple_query("DISCARD ALL").await.unwrap();
    let err = client
        .simple_query("INSERT INTO tt VALUES (3)")
        .await
        .unwrap_err();
    assert!(db_msg(&err).contains("agent-shieldr"), "{}", db_msg(&err));
    // Even with layer 1 bypassed hypothetically, guards were re-applied:
    let row = client
        .simple_query("SHOW default_transaction_read_only")
        .await
        .unwrap();
    let val = row
        .iter()
        .find_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => r.get(0),
            _ => None,
        })
        .unwrap();
    assert_eq!(val, "on");
}

// Regression: DISCARD ALL run through the *extended* protocol must re-apply
// the session guards, just as the simple-protocol path does. DISCARD ALL runs
// RESET ALL, which reverts default_transaction_read_only to the server default
// (off) — if guards are not re-applied, layer 2 is silently disabled for the
// rest of the session, so a side-effectful function the classifier can't see
// would no longer be caught.
#[tokio::test]
async fn discard_all_extended_reapplies_guards() {
    let env = start_env(|_s| {}).await;
    let admin = direct(&env).await;
    admin
        .batch_execute(
            "CREATE TABLE dd (x int); INSERT INTO dd VALUES (1);
             CREATE FUNCTION del_dd() RETURNS void LANGUAGE sql AS 'DELETE FROM dd';",
        )
        .await
        .unwrap();

    let client = through_proxy(&env).await;

    // DISCARD ALL via the extended protocol (Parse/Bind/Execute).
    client.execute("DISCARD ALL", &[]).await.unwrap();

    // Layer 2 must still be in force.
    let val: String = client
        .query_one("SHOW default_transaction_read_only", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(val, "on", "guard lost after extended DISCARD ALL");

    // And a side-effectful function unknown to the blocklist is still stopped
    // by layer 2 (would silently DELETE if the guard had been lost).
    let err = client.query("SELECT del_dd()", &[]).await.unwrap_err();
    assert_eq!(
        err.code(),
        Some(&SqlState::READ_ONLY_SQL_TRANSACTION),
        "expected layer-2 error after DISCARD ALL, got: {err}"
    );
    assert_eq!(
        admin
            .query_one("SELECT count(*) FROM dd", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1,
        "row was deleted — layer 2 was disabled by DISCARD ALL"
    );
}

// A client that pipelines a second batch past DISCARD ALL's Sync — without
// waiting for DISCARD ALL's ReadyForQuery — must be refused, not silently
// desynced. Guard re-application reads upstream out-of-band until the next
// ReadyForQuery; a pipelined batch already in flight would have its responses
// swallowed by that reader, desyncing response routing (a later masked SELECT
// could be relayed with stale mask state). Deny-by-default: the pipelined
// statement gets a protocol_violation error and the session is torn down.
#[tokio::test]
async fn discard_all_pipelined_batch_is_refused() {
    let env = start_env(|_s| {}).await;

    // Extended protocol: prepare both statements first (serialized), then
    // poll both executions concurrently — tokio-postgres enqueues both
    // Bind/Execute/Sync batches in the same poll cycle, so the SELECT's
    // batch is flushed behind DISCARD ALL's Sync before DISCARD ALL's
    // ReadyForQuery can come back.
    let client = through_proxy(&env).await;
    let discard_stmt = client.prepare("DISCARD ALL").await.unwrap();
    let select_stmt = client.prepare("SELECT 1").await.unwrap();
    let (discard, pipelined) = tokio::join!(
        client.execute(&discard_stmt, &[]),
        client.query_one(&select_stmt, &[]),
    );
    // DISCARD ALL itself completed upstream; the pipelined statement is the
    // one refused.
    discard.expect("DISCARD ALL itself should complete");
    let err = pipelined.expect_err("pipelined statement must be refused");
    assert_eq!(
        err.code(),
        Some(&SqlState::PROTOCOL_VIOLATION),
        "expected fail-closed protocol_violation, got: {err:?}"
    );
    assert!(db_msg(&err).contains("DISCARD ALL"), "{}", db_msg(&err));
    // The session is torn down (fail closed), not left desynced.
    assert!(
        client.query_one("SELECT 2", &[]).await.is_err(),
        "session must be torn down after a pipelined DISCARD ALL batch"
    );

    // Same gate through the simple protocol (two Query messages in one flush).
    let client2 = through_proxy(&env).await;
    let (discard, pipelined) = tokio::join!(
        client2.simple_query("DISCARD ALL"),
        client2.simple_query("SELECT 1"),
    );
    discard.expect("DISCARD ALL itself should complete");
    let err = pipelined.expect_err("pipelined statement must be refused");
    assert_eq!(
        err.code(),
        Some(&SqlState::PROTOCOL_VIOLATION),
        "expected fail-closed protocol_violation, got: {err:?}"
    );
    assert!(
        client2.simple_query("SELECT 2").await.is_err(),
        "session must be torn down after a pipelined DISCARD ALL batch"
    );
}

// ===========================================================================
// M3: audit log — every statement exactly once
// ===========================================================================

#[tokio::test]
async fn m3_audit_exactly_once() {
    let env = start_env(|s| s.deny_tables = vec![]).await;
    let admin = direct(&env).await;
    admin
        .batch_execute("CREATE TABLE audit_t (x int); INSERT INTO audit_t VALUES (7);")
        .await
        .unwrap();

    {
        let client = through_proxy(&env).await;
        // one extended statement (has LIMIT → no rewrite)
        client
            .query("SELECT x FROM audit_t LIMIT 5", &[])
            .await
            .unwrap();
        // one simple statement without LIMIT (→ rewritten with LIMIT cap)
        client.simple_query("SELECT x FROM audit_t").await.unwrap();
        // one rejection
        let _ = client
            .execute("DELETE FROM audit_t", &[])
            .await
            .unwrap_err();
        // one BEGIN (rewritten) + rollback
        client.simple_query("BEGIN").await.unwrap();
        client.simple_query("ROLLBACK").await.unwrap();
        drop(client);
    }

    let events = read_audit(&env).await;

    let count = |f: &dyn Fn(&&AuditEvent) -> bool| events.iter().filter(f).count();

    assert_eq!(
        count(&|e| e.event == "connect"),
        1,
        "connect events: {events:#?}"
    );
    assert_eq!(count(&|e| e.event == "disconnect"), 1);

    // extended select: exactly once, allowed
    assert_eq!(
        count(
            &|e| e.sql.as_deref() == Some("SELECT x FROM audit_t LIMIT 5")
                && e.decision.as_deref() == Some("allowed")
        ),
        1,
        "{events:#?}"
    );

    // simple select: exactly once, rewritten with forwarded SQL
    let rewritten: Vec<_> = events
        .iter()
        .filter(|e| e.sql.as_deref() == Some("SELECT x FROM audit_t"))
        .collect();
    assert_eq!(rewritten.len(), 1, "{events:#?}");
    assert_eq!(rewritten[0].decision.as_deref(), Some("rewritten"));
    assert_eq!(
        rewritten[0].sql_forwarded.as_deref(),
        Some("SELECT x FROM audit_t LIMIT 1000")
    );
    assert_eq!(rewritten[0].rows, Some(1));

    // rejection: exactly once with reason
    let rejected: Vec<_> = events.iter().filter(|e| e.event == "rejected").collect();
    assert_eq!(rejected.len(), 1, "{events:#?}");
    assert_eq!(rejected[0].sql.as_deref(), Some("DELETE FROM audit_t"));
    assert!(rejected[0].reason.as_deref().unwrap().contains("blocked"));

    // BEGIN: exactly once, rewritten to READ ONLY
    let begins: Vec<_> = events
        .iter()
        .filter(|e| e.sql.as_deref() == Some("BEGIN"))
        .collect();
    assert_eq!(begins.len(), 1);
    assert_eq!(begins[0].decision.as_deref(), Some("rewritten"));
    assert_eq!(begins[0].sql_forwarded.as_deref(), Some("BEGIN READ ONLY"));

    // ROLLBACK exactly once
    assert_eq!(count(&|e| e.sql.as_deref() == Some("ROLLBACK")), 1);

    // no statement event lacks a decision
    assert!(events
        .iter()
        .filter(|e| e.event == "statement" || e.event == "rejected")
        .all(|e| e.decision.is_some()));
}

// ===========================================================================
// M4: masking
// ===========================================================================

#[tokio::test]
async fn m4_masking_oid_resolution_binary_and_views() {
    let env = start_env(|s| {
        s.masks = MaskRule::parse_list("users.email:email,*.ssn:partial").unwrap();
    })
    .await;
    let admin = direct(&env).await;
    admin
        .batch_execute(
            "CREATE TABLE users (id int, email text, ssn text);
             INSERT INTO users VALUES
               (1, 'alice@example.com', '123456789'),
               (2, 'bob@example.com',   '987654321'),
               (3, NULL,                NULL);
             CREATE TABLE orders (id int, uid int);
             INSERT INTO orders VALUES (10, 1), (11, 2);
             CREATE VIEW v_users AS SELECT id AS vid, email AS veml FROM users;",
        )
        .await
        .unwrap();

    let client = through_proxy(&env).await;

    // §13.13 + §13.14: extended protocol (tokio-postgres requests BINARY
    // results), aliased column — value masked via OID resolution while the
    // wire format is left untouched (text and binary encodings of `text` are
    // identical). The row mixes an int column so a regression to the old
    // "force all columns to text" behavior would corrupt `id` here.
    let rows = client
        .query("SELECT id, email AS harmless FROM users ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(
        rows[0].get::<_, i32>(0),
        1,
        "int column must decode as binary"
    );
    assert_eq!(rows[1].get::<_, i32>(0), 2);
    let a: String = rows[0].get(1);
    let b: String = rows[1].get(1);
    assert!(a.ends_with("@masked.local"), "not masked: {a}");
    assert!(b.ends_with("@masked.local"), "not masked: {b}");
    assert_ne!(a, b, "email strategy must be per-value deterministic");
    // NULL stays NULL
    assert_eq!(rows[2].get::<_, Option<String>>(1), None);

    // A full mixed-type row through the proxy: every non-text column must
    // still decode from its binary wire form.
    let mixed = client
        .query(
            "SELECT id, email, ssn, id * 10 AS computed FROM users WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(mixed[0].get::<_, i32>(0), 1);
    assert!(mixed[0].get::<_, String>(1).ends_with("@masked.local"));
    assert_eq!(mixed[0].get::<_, String>(2), "*****6789");
    assert_eq!(mixed[0].get::<_, i32>(3), 10);

    // determinism: same value → same mask
    let again = client
        .query("SELECT email AS harmless FROM users ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(again[0].get::<_, String>(0), a);

    // §13.14: mask survives joins + table aliases
    let rows = client
        .query(
            "SELECT u.email FROM users u JOIN orders o ON o.uid = u.id ORDER BY o.id",
            &[],
        )
        .await
        .unwrap();
    assert!(rows[0].get::<_, String>(0).ends_with("@masked.local"));

    // wildcard *.ssn with partial strategy
    let rows = client
        .query("SELECT ssn FROM users WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, String>(0), "*****6789");

    // masking through a view (RowDescription resolves to base-table OIDs)
    let rows = client
        .query("SELECT veml FROM v_users WHERE vid = 1", &[])
        .await
        .unwrap();
    assert!(
        rows[0].get::<_, String>(0).ends_with("@masked.local"),
        "view column not masked"
    );

    // simple protocol path
    let msgs = client
        .simple_query("SELECT email FROM users WHERE id = 2")
        .await
        .unwrap();
    let row = msgs
        .iter()
        .find_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert!(row.get(0).unwrap().ends_with("@masked.local"));

    // the real data is untouched upstream
    let real: String = admin
        .query_one("SELECT email FROM users WHERE id = 1", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(real, "alice@example.com");

    // audit records masked columns
    drop(client);
    let events = read_audit(&env).await;
    let masked_events: Vec<_> = events
        .iter()
        .filter(|e| e.masked.as_ref().is_some_and(|m| !m.is_empty()))
        .collect();
    assert!(!masked_events.is_empty(), "no masked audit events");
    assert!(masked_events.iter().any(|e| e
        .masked
        .as_ref()
        .unwrap()
        .iter()
        .any(|m| m.column == "public.users.email" && m.strategy == "email")));
}

// ===========================================================================
// M5: row cap
// ===========================================================================

#[tokio::test]
async fn m5_row_cap_ast_and_runtime() {
    let env = start_env(|s| s.max_rows = 50).await;
    let client = through_proxy(&env).await;

    // Layer 1 (AST): LIMIT injected — client gets exactly max_rows rows.
    let rows = client
        .query("SELECT * FROM generate_series(1, 1000000)", &[])
        .await
        .unwrap();
    assert_eq!(rows.len(), 50);

    // §13.15 runtime layer: parameterized LIMIT dodges the AST rewrite; the
    // runtime counter cancels upstream and errors clearly.
    let err = client
        .query(
            "SELECT * FROM generate_series(1, 1000000) LIMIT $1",
            &[&1000000i64],
        )
        .await
        .unwrap_err();
    assert!(
        db_msg(&err).contains("row cap"),
        "expected row-cap error, got: {}",
        db_msg(&err)
    );

    // The session survives the cancel.
    assert_eq!(
        client
            .query_one("SELECT 1", &[])
            .await
            .unwrap()
            .get::<_, i32>(0),
        1
    );

    // Cursor FETCH loops: cumulative count crosses the cap on the 2nd fetch.
    client.simple_query("BEGIN").await.unwrap();
    client
        .simple_query("DECLARE c CURSOR FOR SELECT * FROM generate_series(1, 1000)")
        .await
        .unwrap();
    let first = client.simple_query("FETCH 40 FROM c").await.unwrap();
    let n = first
        .iter()
        .filter(|m| matches!(m, tokio_postgres::SimpleQueryMessage::Row(_)))
        .count();
    assert_eq!(n, 40);
    let err = client.simple_query("FETCH 40 FROM c").await.unwrap_err();
    assert!(
        db_msg(&err).contains("row cap"),
        "expected cursor row-cap error, got: {}",
        db_msg(&err)
    );
    client.simple_query("ROLLBACK").await.unwrap();

    // Audit trail shows the rewrite of the first query.
    drop(client);
    let events = read_audit(&env).await;
    assert!(events.iter().any(|e| {
        e.decision.as_deref() == Some("rewritten")
            && e.sql_forwarded
                .as_deref()
                .is_some_and(|s| s.contains("LIMIT 50"))
    }));
}

// ===========================================================================
// M7: Supabase / pooler preflight
// ===========================================================================

/// Direct (unpooled) postgres must pass the startup preflight — this guards
/// the probe's no-false-positive property against a real server.
#[tokio::test]
async fn preflight_passes_direct_postgres() {
    let env = start_env(|_| {}).await;
    let client = through_proxy(&env).await;
    let rows = client.simple_query("SELECT 1").await.unwrap();
    assert!(!rows.is_empty());
}
