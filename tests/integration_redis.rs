//! M2 integration tests against real Redis 7 and 8 (testcontainers, ACL user).
//! The official `redis` crate is the client. Every test runs against both
//! images. Proves the M2 gate end-to-end: reads flow, writes are refused by
//! layer 1, the upstream ACL user (layer 2) refuses writes on its own, the
//! privileged-user preflight bails, HELLO 3 is downgraded, and the audit trail
//! records connect/statement/rejected events.

use dbshield::audit::AuditEvent;
use dbshield::config::{Engine, Settings, SslMode, UpstreamConfig};
use dbshield::{audit, redis as redis_engine};
use redis::AsyncCommands;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};

const TAGS: &[&str] = &["7-alpine", "8-alpine"];

/// The read-only proxy user recipe (preflight's `READ_ONLY_ACL_RECIPE`, minus
/// the `ACL SETUSER shield_ro` prefix and with the real password). Fed to the
/// container verbatim so the behavioral preflight passes.
const ACL_SETUSER: &str = "on >ro_pw ~* resetchannels -@all +@read +@connection +info +command +select +dbsize +time +memory|usage +client|setname +client|getname +client|setinfo";

struct TestEnv {
    _container: testcontainers::ContainerAsync<GenericImage>,
    proxy_addr: SocketAddr,
    audit_path: PathBuf,
    _tmp: tempfile::TempDir,
}

/// Root connection straight to the container (bypasses the proxy) for ACL user
/// management and seeding. Retries until the server answers PING — the
/// `WaitFor` log gate is usually enough, but a short retry absorbs any slack.
async fn root_conn(db_port: u16) -> redis::aio::MultiplexedConnection {
    let client = redis::Client::open(format!("redis://:rootpw@127.0.0.1:{db_port}/")).unwrap();
    for attempt in 0.. {
        match client.get_multiplexed_async_connection().await {
            Ok(mut conn) => match redis::cmd("PING").query_async::<String>(&mut conn).await {
                Ok(_) => return conn,
                Err(_) if attempt < 50 => tokio::time::sleep(Duration::from_millis(200)).await,
                Err(e) => panic!("redis container never answered PING: {e}"),
            },
            Err(_) if attempt < 50 => tokio::time::sleep(Duration::from_millis(200)).await,
            Err(e) => panic!("redis container never accepted a connection: {e}"),
        }
    }
    unreachable!()
}

/// Starts a `redis:<tag>` container (password `rootpw`), creates the read-only
/// `shield_ro` ACL user, and seeds the keyspace. Returns the container (kept
/// alive by the caller) and the mapped host port.
async fn start_container(tag: &str) -> (testcontainers::ContainerAsync<GenericImage>, u16) {
    let container = GenericImage::new("redis", tag)
        .with_exposed_port(6379.tcp())
        .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
        .with_cmd(["redis-server", "--requirepass", "rootpw"])
        .start()
        .await
        .expect("starting redis container (Docker running? image pre-pulled?)");
    let db_port = container.get_host_port_ipv4(6379).await.unwrap();

    let mut root = root_conn(db_port).await;
    // Read-only proxy user (recipe verbatim) + seed data.
    let mut cmd = redis::cmd("ACL");
    cmd.arg("SETUSER").arg("shield_ro");
    for tok in ACL_SETUSER.split(' ') {
        cmd.arg(tok);
    }
    let _: String = cmd.query_async(&mut root).await.expect("ACL SETUSER");
    let _: () = root.set("greeting", "hello").await.unwrap();
    let _: () = root.set("secret:1", "s3cr3t").await.unwrap();
    for i in 0..50i32 {
        let _: () = root.rpush("biglist", format!("item{i}")).await.unwrap();
    }
    let _: () = root
        .hset_multiple(
            "user:1",
            &[
                ("email", "a@x.com"),
                ("name", "Ada"),
                ("ssn", "123-45-6789"),
            ],
        )
        .await
        .unwrap();
    for i in 0..300i32 {
        let _: () = root.set(format!("bulk:{i}"), "v").await.unwrap();
    }

    (container, db_port)
}

/// Settings for the in-process proxy against the seeded container. `user`
/// selects the upstream identity: `shield_ro` for the read-only path, `default`
/// for the privileged-user preflight test.
fn settings_for(db_port: u16, user: &str, password: &str, audit_path: PathBuf) -> Settings {
    Settings {
        engine: Engine::Redis,
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: db_port,
            user: user.into(),
            password: password.into(),
            database: "0".into(),
            auth_database: None,
            sslmode: SslMode::Disable,
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 100,
        timeout: Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![],
        redis_masks: vec![],
        audit_path,
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 1,
        broker_file: None,
    }
}

/// Starts a container + seeds it, then binds the proxy in-process against the
/// `shield_ro` read-only user. `mutate` adjusts Settings (e.g.
/// `layer1_enforce`). Panics if preflight/bind fails — for the negative
/// preflight case, drive `Proxy::bind` directly instead.
async fn start_env(tag: &str, mutate: impl FnOnce(&mut Settings)) -> TestEnv {
    let (container, db_port) = start_container(tag).await;

    let tmp = tempfile::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.jsonl");
    let mut settings = settings_for(db_port, "shield_ro", "ro_pw", audit_path.clone());
    mutate(&mut settings);

    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = redis_engine::proxy::Proxy::bind(settings, audit_handle)
        .await
        .expect("proxy bind (preflight)");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    TestEnv {
        _container: container,
        proxy_addr,
        audit_path,
        _tmp: tmp,
    }
}

/// Agent connection through the proxy: no credentials (trust on loopback).
async fn through_proxy(env: &TestEnv) -> redis::aio::MultiplexedConnection {
    let client =
        redis::Client::open(format!("redis://127.0.0.1:{}/", env.proxy_addr.port())).unwrap();
    client.get_multiplexed_async_connection().await.unwrap()
}

async fn read_audit(env: &TestEnv) -> Vec<AuditEvent> {
    tokio::time::sleep(Duration::from_millis(300)).await;
    std::fs::read_to_string(&env.audit_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[tokio::test]
async fn reads_flow_writes_refused() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let mut c = through_proxy(&env).await;

        // Reads pass through and return the seeded values.
        let v: String = c.get("greeting").await.unwrap();
        assert_eq!(v, "hello");
        let n: i64 = c.llen("biglist").await.unwrap();
        assert_eq!(n, 50);

        // Writes are refused by layer 1 (never reach the upstream).
        let err = redis::cmd("SET")
            .arg("k")
            .arg("v")
            .query_async::<String>(&mut c)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("dbshield"), "{err}");
        let err = redis::cmd("FLUSHALL")
            .query_async::<String>(&mut c)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("dbshield"), "{err}");
    }
}

#[tokio::test]
async fn preflight_refuses_privileged_user() {
    for &tag in TAGS {
        // Hand-rolled: bind against the privileged `default` user (full
        // permissions via `requirepass`). The behavioral preflight must bail
        // — ACL GETUSER succeeds, i.e. the user holds admin reach.
        let (_container, db_port) = start_container(tag).await;
        let tmp = tempfile::tempdir().unwrap();
        let settings = settings_for(db_port, "default", "rootpw", tmp.path().join("audit.jsonl"));
        let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();

        let err = match redis_engine::proxy::Proxy::bind(settings, audit_handle).await {
            Ok(_) => panic!("preflight must refuse a privileged user"),
            Err(e) => e,
        };
        // Full chain: the bind wraps preflight, whose bail names the failure.
        let msg = format!("{err:#}");
        let low = msg.to_ascii_lowercase();
        assert!(
            low.contains("admin") || low.contains("can write"),
            "expected an admin/write-capability bail, got: {msg}"
        );
    }
}

#[tokio::test]
async fn layer2_alone_stops_writes() {
    for &tag in TAGS {
        // Layer 1 disabled: the classifier relays everything best-effort, so a
        // SET reaches the upstream and only the ACL user (layer 2) can refuse
        // it. Proves the two layers are independent.
        let env = start_env(tag, |s| s.layer1_enforce = false).await;
        let mut c = through_proxy(&env).await;
        let err = redis::cmd("SET")
            .arg("k")
            .arg("v")
            .query_async::<String>(&mut c)
            .await
            .unwrap_err();
        assert!(
            err.to_string().to_uppercase().contains("NOPERM"),
            "upstream ACL must refuse: {err}"
        );
    }
}

#[tokio::test]
async fn hello3_downgrade_and_audit_events() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let mut c = through_proxy(&env).await;

        // HELLO 3 (RESP3) is refused with -NOPROTO: the proxy only speaks RESP2.
        let err = redis::cmd("HELLO")
            .arg("3")
            .query_async::<redis::Value>(&mut c)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("NOPROTO"), "{err}");

        // The connection stays healthy after the downgrade refusal.
        let v: String = c.get("greeting").await.unwrap();
        assert_eq!(v, "hello");

        // A refused write drives a `rejected` audit event (HELLO downgrade is a
        // protocol negotiation, not a policy rejection — it is not audited).
        let _ = redis::cmd("SET")
            .arg("k")
            .arg("v")
            .query_async::<String>(&mut c)
            .await;

        let events = read_audit(&env).await;
        assert!(
            events
                .iter()
                .any(|e| e.event == "connect" && e.engine.as_deref() == Some("redis")),
            "missing redis connect event"
        );
        assert!(
            events
                .iter()
                .any(|e| e.event == "statement" && e.kind.as_deref() == Some("get")),
            "missing get statement event"
        );
        assert!(
            events.iter().any(|e| e.event == "rejected"),
            "missing rejected event"
        );
    }
}
