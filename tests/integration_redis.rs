//! M2 integration tests against real Redis 7 and 8 (testcontainers, ACL user).
//! The official `redis` crate is the client. Every test runs against both
//! images. Proves the M2 gate end-to-end: reads flow, writes are refused by
//! layer 1, the upstream ACL user (layer 2) refuses writes on its own, the
//! privileged-user preflight bails, HELLO 3 is downgraded, and the audit trail
//! records connect/statement/rejected events.
//!
//! M5 (masking) tests live at the bottom of this file: field/whole-value
//! masking end to end against a real server, HVALS over-mask, cap+mask
//! composition, the audit `masked` tally, and a probe pinning the documented
//! (Task 13 review) inertness of hash-field rules on stream (`Values`-shape)
//! replies.

use agent_shieldr::audit::AuditEvent;
use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::redis::masks::RedisMaskRule;
use agent_shieldr::{audit, redis as redis_engine};
use redis::AsyncCommands;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};

const TAGS: &[&str] = &["7-alpine", "8-alpine"];

/// The M5 mask rule set shared by most masking tests: an `email` field rule
/// and a `partial` field rule on `user:*` hashes, plus a whole-value
/// `redact` rule on `session:*` keys.
const BASE_MASKS: &str = "user:*.email:email,user:*.ssn:partial,session:*:redact";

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
        assert!(err.to_string().contains("agent-shieldr"), "{err}");
        let err = redis::cmd("FLUSHALL")
            .query_async::<String>(&mut c)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{err}");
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

/// Drives a raw `SCAN <cursor> COUNT <count>` loop to completion (cursor `0`)
/// over `conn`, collecting every key returned across all batches. Raw
/// `redis::cmd` (not the crate's `scan`/`Iter` helpers, which manage cursors
/// internally) so the caller controls the exact cursor value sent each round
/// — required both to prove the proxy's rewritten cursors round-trip and, in
/// the fabricated-cursor test, to present an arbitrary one. Returns the
/// collected keys and the number of round-trips the loop took (a >1 count
/// proves the known-cursor admit path was actually exercised across
/// batches, not just on a single-shot reply).
async fn scan_all(
    conn: &mut redis::aio::MultiplexedConnection,
    count: &str,
) -> (Vec<String>, usize) {
    let mut cursor: u64 = 0;
    let mut keys = Vec::new();
    let mut iterations = 0usize;
    loop {
        let (next, batch): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("COUNT")
            .arg(count)
            .query_async(conn)
            .await
            .expect("SCAN must succeed");
        keys.extend(batch);
        iterations += 1;
        assert!(
            iterations < 1000,
            "SCAN-family iteration did not terminate (possible cursor regression)"
        );
        cursor = next;
        if cursor == 0 {
            break;
        }
    }
    (keys, iterations)
}

#[tokio::test]
async fn deny_keys_refuse_and_filter() {
    for &tag in TAGS {
        // Raise the row cap above the whole seeded keyspace: this test scans
        // it end to end to prove deny-filtering and multi-batch admit, which
        // the Layer B cumulative SCAN budget (default 100) would otherwise cut
        // short before `bulk:0`/`greeting` are guaranteed to appear. The cap
        // itself is exercised by `scan_budget_zeroes_cursor`.
        let env = start_env(tag, |s| {
            s.deny_tables = vec!["secret:*".into()];
            s.max_rows = 10_000;
        })
        .await;
        let mut c = through_proxy(&env).await;

        // A direct GET of a denied key is refused in-proxy.
        let err = redis::cmd("GET")
            .arg("secret:1")
            .query_async::<String>(&mut c)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{err}");

        // Full SCAN iteration through the proxy: 300+ `bulk:*` keys plus
        // `greeting`/`biglist`/`user:1`/`secret:1` guarantee COUNT 10 takes
        // many round-trips, so this genuinely exercises the known-cursor
        // admit path across batches, not a single-shot reply.
        let (keys, iterations) = scan_all(&mut c, "10").await;
        assert!(
            iterations > 1,
            "expected a multi-batch SCAN iteration, got {iterations} (tag {tag})"
        );
        assert!(
            keys.iter().any(|k| k == "bulk:0"),
            "missing non-denied key bulk:0 (tag {tag})"
        );
        assert!(
            keys.iter().any(|k| k == "greeting"),
            "missing non-denied key greeting (tag {tag})"
        );
        assert!(
            !keys.iter().any(|k| k.starts_with("secret:")),
            "denied key leaked through proxy SCAN: {keys:?} (tag {tag})"
        );

        // Control: the root connection (bypassing the proxy) sees `secret:1`
        // in its own SCAN — proving the key genuinely exists and it is only
        // the proxy that filters it out.
        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let (root_keys, _) = scan_all(&mut root, "10").await;
        assert!(
            root_keys.iter().any(|k| k == "secret:1"),
            "control failed: root scan should see secret:1 (tag {tag})"
        );
    }
}

#[tokio::test]
async fn fabricated_scan_cursor_refused() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let mut c = through_proxy(&env).await;

        // A cursor the proxy never handed out is refused, with no upstream
        // contact — the registry rejects it outright.
        let err = redis::cmd("SCAN")
            .arg(12345)
            .query_async::<redis::Value>(&mut c)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unknown SCAN cursor"), "{err}");

        // A legitimate iteration: SCAN 0 COUNT 10 admits (cursor 0 is always
        // New) and returns a cursor the proxy itself registered. With 300+
        // seeded keys this is not expected to finish in one round-trip.
        let (cursor1, _batch1): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(0)
            .arg("COUNT")
            .arg("10")
            .query_async(&mut c)
            .await
            .expect("first SCAN must succeed");
        assert_ne!(
            cursor1, 0,
            "expected a multi-batch iteration given 300+ seeded keys (tag {tag})"
        );

        // Presenting the proxy's own cursor back is admitted (Known) and
        // succeeds.
        let (_cursor2, _batch2): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor1)
            .arg("COUNT")
            .arg("10")
            .query_async(&mut c)
            .await
            .expect("continuing with the proxy's own cursor must succeed");

        // Replaying the same cursor a second time must be refused:
        // `admit()` consumes (removes) the entry on the first match, so a
        // repeat presentation is indistinguishable from a fabricated one.
        // Sequential on the same connection — no concurrency, no race.
        let err = redis::cmd("SCAN")
            .arg(cursor1)
            .arg("COUNT")
            .arg("10")
            .query_async::<redis::Value>(&mut c)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("unknown SCAN cursor"),
            "replay of a consumed cursor must be refused: {err} (tag {tag})"
        );
    }
}

#[tokio::test]
async fn hscan_sscan_relay_intact() {
    for &tag in TAGS {
        let env = start_env(tag, |s| s.deny_tables = vec!["secret:*".into()]).await;

        // Seed a set alongside the existing `user:1` hash (root, bypassing
        // the proxy — write commands are not relayed).
        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let _: i64 = redis::cmd("SADD")
            .arg("tags")
            .arg("a")
            .arg("b")
            .arg("c")
            .arg("d")
            .arg("e")
            .query_async(&mut root)
            .await
            .unwrap();

        let mut c = through_proxy(&env).await;

        // Full HSCAN iteration over `user:1` returns all 3 field/value
        // pairs, despite deny_tables being set (element scans of a
        // non-denied key are untouched — HSCAN's inner elements are fields,
        // not keys, so the SCAN deny-filter does not apply to them).
        let mut cursor: u64 = 0;
        let mut flat: Vec<String> = Vec::new();
        let mut hscan_iterations = 0usize;
        loop {
            let (next, batch): (u64, Vec<String>) = redis::cmd("HSCAN")
                .arg("user:1")
                .arg(cursor)
                .query_async(&mut c)
                .await
                .expect("HSCAN must succeed");
            flat.extend(batch);
            hscan_iterations += 1;
            assert!(
                hscan_iterations < 1000,
                "SCAN-family iteration did not terminate (possible cursor regression)"
            );
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
        assert_eq!(flat.len(), 6, "expected 3 field/value pairs (tag {tag})");
        let mut fields = std::collections::HashMap::new();
        for pair in flat.chunks(2) {
            fields.insert(pair[0].clone(), pair[1].clone());
        }
        assert_eq!(fields.len(), 3, "tag {tag}");
        assert_eq!(fields.get("email").map(String::as_str), Some("a@x.com"));
        assert_eq!(fields.get("name").map(String::as_str), Some("Ada"));
        assert_eq!(fields.get("ssn").map(String::as_str), Some("123-45-6789"));

        // Full SSCAN iteration over `tags` returns all 5 members.
        let mut cursor: u64 = 0;
        let mut members: Vec<String> = Vec::new();
        let mut sscan_iterations = 0usize;
        loop {
            let (next, batch): (u64, Vec<String>) = redis::cmd("SSCAN")
                .arg("tags")
                .arg(cursor)
                .query_async(&mut c)
                .await
                .expect("SSCAN must succeed");
            members.extend(batch);
            sscan_iterations += 1;
            assert!(
                sscan_iterations < 1000,
                "SCAN-family iteration did not terminate (possible cursor regression)"
            );
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
        assert_eq!(members.len(), 5, "tag {tag}");
        for m in ["a", "b", "c", "d", "e"] {
            assert!(
                members.iter().any(|x| x == m),
                "missing member {m} (tag {tag})"
            );
        }
    }
}

/// Layer A path: an over-cap `LRANGE` whose window is clampable is rewritten
/// down to `0..max_rows-1` before relaying, so the upstream never streams more
/// than the cap. The client asks for 201 elements and gets exactly 100 (Layer
/// A clamped `0 200` to `0 99`); no Layer B truncation is even needed.
#[tokio::test]
async fn lrange_capped() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;

        // Root seeds a 500-element list (bypassing the proxy — writes are
        // never relayed). One RPUSH with all values keeps the seed fast.
        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let vals: Vec<String> = (0..500).map(|i| format!("e{i}")).collect();
        let _: () = root.rpush("l", vals).await.unwrap();

        let mut c = through_proxy(&env).await;
        let got: Vec<String> = c.lrange("l", 0, 200).await.unwrap();
        assert_eq!(
            got.len(),
            100,
            "LRANGE l 0 200 must be Layer-A clamped to 100 elements (tag {tag})"
        );
        // Clamped from the head: the first 100 list elements, in order.
        assert_eq!(got[0], "e0", "tag {tag}");
        assert_eq!(got[99], "e99", "tag {tag}");
    }
}

/// Layer B path: `SMEMBERS` has no range/COUNT clause for Layer A to clamp, so
/// an over-cap reply must be truncated in flight. A 300-member set comes back
/// as exactly 100 members, and a `rewritten`/"row cap" audit event is emitted
/// alongside the statement.
#[tokio::test]
async fn layer_b_truncates_unclampable() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;

        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let members: Vec<String> = (0..300).map(|i| format!("m{i}")).collect();
        let _: () = root.sadd("bigset", members).await.unwrap();

        let mut c = through_proxy(&env).await;
        let got: Vec<String> = c.smembers("bigset").await.unwrap();
        assert_eq!(
            got.len(),
            100,
            "SMEMBERS of a 300-member set must be Layer-B truncated to the cap (tag {tag})"
        );

        let events = read_audit(&env).await;
        assert!(
            events.iter().any(|e| e.event == "statement"
                && e.kind.as_deref() == Some("smembers")
                && e.rows == Some(100)),
            "statement event must record 100 kept rows (tag {tag}): {events:?}"
        );
        assert!(
            events.iter().any(|e| e.event == "rewritten"
                && e.reason.as_deref() == Some("row cap")
                && e.kind.as_deref() == Some("smembers")
                && e.rows == Some(100)),
            "a row-cap rewritten event must accompany the truncated reply (tag {tag}): {events:?}"
        );
    }
}

/// Layer B pair alignment: `HGETALL` returns flat field,value pairs (stride
/// 2). A 150-field hash (300 array elements) is truncated to exactly 100
/// *pairs* (200 elements) — never a dangling half-pair — so the redis crate
/// parses it cleanly into a 100-entry map.
#[tokio::test]
async fn hgetall_pair_boundary() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;

        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let fields: Vec<(String, String)> = (0..150)
            .map(|i| (format!("f{i}"), format!("v{i}")))
            .collect();
        let _: () = root.hset_multiple("bighash", &fields).await.unwrap();

        let mut c = through_proxy(&env).await;
        // Parsing into a HashMap requires an even, pair-aligned element count:
        // a dangling half-pair would make this decode fail.
        let map: std::collections::HashMap<String, String> = c.hgetall("bighash").await.unwrap();
        assert_eq!(
            map.len(),
            100,
            "HGETALL of a 150-field hash must truncate to exactly 100 pairs (tag {tag})"
        );
        // Every kept entry is a genuine field/value pair from the hash.
        for (k, v) in &map {
            let idx = k.strip_prefix('f').expect("field name shape");
            assert_eq!(v, &format!("v{idx}"), "pair misaligned for {k} (tag {tag})");
        }

        // Frame sync: a second command on the same connection succeeds right
        // after the truncated reply (proof the discard left no stray bytes).
        let pong: String = redis::cmd("PING").query_async(&mut c).await.unwrap();
        assert_eq!(
            pong, "PONG",
            "session desynced after truncated HGETALL (tag {tag})"
        );
    }
}

/// SCAN budget: the cumulative row cap applies across the whole iteration.
/// Iterating `SCAN COUNT 10` over a keyspace far larger than the cap collects
/// exactly `max_rows` keys and then terminates because the proxy zeroed the
/// cursor — even though the root user's own scan sees the full keyspace.
#[tokio::test]
async fn scan_budget_zeroes_cursor() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let mut c = through_proxy(&env).await;

        // The seeded db 0 holds 300 `bulk:*` keys plus greeting/secret:1/
        // biglist/user:1 — well over the 100-row cap. The iteration must stop
        // at exactly 100 with a zeroed cursor, regardless of which 100.
        let (keys, iterations) = scan_all(&mut c, "10").await;
        assert_eq!(
            keys.len(),
            100,
            "cumulative SCAN budget must cap the iteration at max_rows keys (tag {tag})"
        );
        assert!(
            iterations > 1,
            "expected a multi-batch iteration before the cap fired (tag {tag})"
        );

        // Control: the root connection (no proxy, no cap) sees far more than
        // 100 keys — proving the cap, not a small keyspace, ended the loop.
        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let (root_keys, _) = scan_all(&mut root, "10").await;
        assert!(
            root_keys.len() > 100,
            "control: root scan should see the full (>100-key) keyspace (tag {tag})"
        );
    }
}

/// Final-review Finding 1: `ZSCAN key 0 NOSCORES` (a Redis 8 option that makes
/// the inner array members-only instead of member/score pairs) is refused at
/// classify — an unrecognized SCAN-family option is deny-by-default, closing
/// the masking-stride bypass where odd-index members would be forwarded
/// plaintext. The refusal is in-proxy (never reaches the upstream), so the
/// error names `agent-shieldr` and the connection stays healthy for a plain ZSCAN.
#[tokio::test]
async fn zscan_noscores_refused_no_leak() {
    for &tag in TAGS {
        // Whole-value redact rule on the zset key: were NOSCORES to slip
        // through, the members (odd indexes under the pairs assumption) would
        // be forwarded UNMASKED — this is exactly the leak the refusal closes.
        let env = start_env(tag, |s| {
            s.redis_masks = RedisMaskRule::parse_list("z:redact").unwrap();
        })
        .await;

        // Seed a real sorted set (root, bypassing the proxy).
        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let _: i64 = redis::cmd("ZADD")
            .arg("z")
            .arg(1)
            .arg("m1")
            .arg(2)
            .arg("m2")
            .arg(3)
            .arg("m3")
            .query_async(&mut root)
            .await
            .unwrap();

        let mut c = through_proxy(&env).await;
        let err = redis::cmd("ZSCAN")
            .arg("z")
            .arg(0)
            .arg("NOSCORES")
            .query_async::<redis::Value>(&mut c)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("agent-shieldr"),
            "ZSCAN NOSCORES must be refused in-proxy (tag {tag}): {err}"
        );

        // The connection survived the refusal: a plain ZSCAN still succeeds and
        // its members come back masked (whole-value redact), never plaintext.
        let (_cur, batch): (u64, Vec<String>) = redis::cmd("ZSCAN")
            .arg("z")
            .arg(0)
            .query_async(&mut c)
            .await
            .expect("plain ZSCAN must still succeed after the refusal");
        assert!(
            !batch.iter().any(|x| x == "m1" || x == "m2" || x == "m3"),
            "members must be masked, not plaintext (tag {tag}): {batch:?}"
        );
    }
}

/// Final-review Finding 3: a SCAN-family command that draws an upstream error
/// (here `SSCAN` on a string key → WRONGTYPE) has that error RELAYED verbatim
/// to the client instead of tearing the session down — the reply is a
/// non-array, so the scan path forwards it without splitting. A subsequent GET
/// on the same connection proves the session survived.
#[tokio::test]
async fn sscan_wrongtype_relayed_session_survives() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let mut c = through_proxy(&env).await;

        // `greeting` is a STRING key; SSCAN expects a set → upstream WRONGTYPE.
        let err = redis::cmd("SSCAN")
            .arg("greeting")
            .arg(0)
            .query_async::<redis::Value>(&mut c)
            .await
            .unwrap_err();
        assert!(
            err.to_string().to_uppercase().contains("WRONGTYPE"),
            "upstream WRONGTYPE must be relayed, not swallowed (tag {tag}): {err}"
        );

        // Session survived the relayed error: the next command still works.
        let g: String = redis::cmd("GET")
            .arg("greeting")
            .query_async(&mut c)
            .await
            .expect("session must survive a relayed SCAN-family error");
        assert_eq!(g, "hello", "tag {tag}");
    }
}

/// Final-review Finding 2: `RESET` drops the live upstream connection so the
/// next command lazily re-dials and returns to the URL's initial db (0) —
/// resetting only `self.db` would leave the still-open connection on whatever
/// db a prior `SELECT` set. Proven by SELECTing db 3 (where a distinct key was
/// seeded), RESETting, then confirming the db-0 key is visible and the
/// db-3-only key reads as null (we are genuinely back on db 0).
#[tokio::test]
async fn reset_restores_initial_db() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;

        // Seed a key that exists ONLY in db 3 (dedicated root client on db 3).
        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let client3 =
            redis::Client::open(format!("redis://:rootpw@127.0.0.1:{db_port}/3")).unwrap();
        let mut root3 = client3.get_multiplexed_async_connection().await.unwrap();
        let _: () = root3.set("db3only", "v3").await.unwrap();

        let mut c = through_proxy(&env).await;

        // SELECT 3 is relayed; the session now tracks db 3 and sees its key.
        let ok: String = redis::cmd("SELECT")
            .arg(3)
            .query_async(&mut c)
            .await
            .expect("SELECT 3 must succeed");
        assert_eq!(ok, "OK", "tag {tag}");
        let seen: Option<String> = redis::cmd("GET")
            .arg("db3only")
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(
            seen.as_deref(),
            Some("v3"),
            "db-3 key must be visible while on db 3 (tag {tag})"
        );

        // RESET drops the upstream; the re-dial restores db 0.
        let reset: String = redis::cmd("RESET")
            .query_async(&mut c)
            .await
            .expect("RESET must reply +RESET");
        assert_eq!(reset, "RESET", "tag {tag}");

        // Back on db 0: the db-0 key is visible, the db-3-only key is not.
        let g: Option<String> = redis::cmd("GET")
            .arg("greeting")
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(
            g.as_deref(),
            Some("hello"),
            "db-0 key must be visible after RESET (tag {tag})"
        );
        let gone: Option<String> = redis::cmd("GET")
            .arg("db3only")
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(
            gone, None,
            "after RESET the session must be back on db 0, not db 3 (tag {tag})"
        );
    }
}

/// Final-review Finding 4: audit parity with the sibling engines. A Layer A
/// clamp (`LRANGE l 0 -1` rewritten to `0 99` under the 100-row cap) produces a
/// statement event with decision "rewritten", the ORIGINAL request in `sql`,
/// and the forwarded (clamped) form in `sql_forwarded`; an unclamped GET
/// carries decision "allowed" and no `sql_forwarded`.
#[tokio::test]
async fn audit_decision_and_forwarded_parity() {
    for &tag in TAGS {
        let env = start_env(tag, |_| {}).await;

        // Seed a list long enough that the clamped `0 99` returns a full 100
        // elements (so no Layer B truncation muddies the statement event).
        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let vals: Vec<String> = (0..150).map(|i| format!("e{i}")).collect();
        let _: () = root.rpush("l", vals).await.unwrap();

        let mut c = through_proxy(&env).await;
        let _: Vec<String> = redis::cmd("LRANGE")
            .arg("l")
            .arg(0)
            .arg(-1)
            .query_async(&mut c)
            .await
            .expect("LRANGE must succeed");
        let _: String = redis::cmd("GET")
            .arg("greeting")
            .query_async(&mut c)
            .await
            .unwrap();

        let events = read_audit(&env).await;
        let lrange = events
            .iter()
            .find(|e| e.event == "statement" && e.kind.as_deref() == Some("lrange"))
            .unwrap_or_else(|| panic!("missing lrange statement event (tag {tag}): {events:?}"));
        assert_eq!(
            lrange.decision.as_deref(),
            Some("rewritten"),
            "a Layer A clamp must decision=rewritten (tag {tag}): {lrange:?}"
        );
        assert!(
            lrange.sql.as_deref().unwrap_or_default().contains("0 -1"),
            "sql must log the ORIGINAL request (tag {tag}): {:?}",
            lrange.sql
        );
        assert!(
            lrange
                .sql_forwarded
                .as_deref()
                .unwrap_or_default()
                .contains("0 99"),
            "sql_forwarded must log the clamped request (tag {tag}): {:?}",
            lrange.sql_forwarded
        );

        let get = events
            .iter()
            .find(|e| e.event == "statement" && e.kind.as_deref() == Some("get"))
            .unwrap_or_else(|| panic!("missing get statement event (tag {tag}): {events:?}"));
        assert_eq!(
            get.decision.as_deref(),
            Some("allowed"),
            "an unclamped read must decision=allowed (tag {tag}): {get:?}"
        );
        assert!(
            get.sql_forwarded.is_none(),
            "an unclamped command carries no sql_forwarded (tag {tag}): {get:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// M5: masking, live against a real server.
// ---------------------------------------------------------------------------

/// Shape-checks an `email` strategy result — 8 lowercase hex chars followed
/// by `@masked.local`. Deliberately does not check the hash's exact value
/// (it is content-derived and varies per input); only the shape is pinned,
/// per the M5 brief.
fn is_email_masked(s: &str) -> bool {
    match s.strip_suffix("@masked.local") {
        Some(prefix) => {
            prefix.len() == 8
                && prefix
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        None => false,
    }
}

/// Recursively collects every bulk-string leaf's UTF-8 (lossy) text from a raw
/// `redis::Value` tree. Used by the stream probe below instead of the crate's
/// typed `StreamRangeReply`/`xrange` helpers, which require the `streams`
/// cargo feature (not enabled here — `Cargo.toml` only turns on `tokio-comp`)
/// and, in the pinned `redis` 1.4.1, parse a stream entry's field map from the
/// wrong array slot. Raw `redis::cmd("XRANGE"/"XADD")` sidesteps both issues
/// and is also the more faithful "what did the wire actually carry" check for
/// a masking probe.
fn collect_bulk_strings(v: &redis::Value, out: &mut Vec<String>) {
    match v {
        redis::Value::BulkString(b) => out.push(String::from_utf8_lossy(b).into_owned()),
        redis::Value::Array(items) | redis::Value::Set(items) => {
            for item in items {
                collect_bulk_strings(item, out);
            }
        }
        redis::Value::Map(pairs) => {
            for (k, val) in pairs {
                collect_bulk_strings(k, out);
                collect_bulk_strings(val, out);
            }
        }
        _ => {}
    }
}

/// Hash-field masking: `HGETALL`/`HGET`/`HMGET` over `user:1` mask `email`
/// (shape-checked — the hash varies per value) and `ssn` (deterministic
/// `partial` output given the fixed seed), while `name` is untouched — no
/// rule targets it and there is no whole-value rule on `user:*`.
#[tokio::test]
async fn hash_field_masking() {
    for &tag in TAGS {
        let env = start_env(tag, |s| {
            s.redis_masks = RedisMaskRule::parse_list(BASE_MASKS).unwrap();
        })
        .await;
        let mut c = through_proxy(&env).await;

        let map: std::collections::HashMap<String, String> = c.hgetall("user:1").await.unwrap();
        assert_eq!(map.len(), 3, "tag {tag}: {map:?}");
        assert_eq!(
            map.get("name").map(String::as_str),
            Some("Ada"),
            "name must be untouched (tag {tag})"
        );
        let email = map.get("email").expect("email field present");
        assert!(
            is_email_masked(email),
            "email not shaped as masked: {email} (tag {tag})"
        );
        let ssn = map.get("ssn").expect("ssn field present");
        // "123-45-6789" is 11 chars: 7 stars + the last 4 ("6789").
        assert_eq!(ssn, "*******6789", "tag {tag}");

        let hget_email: String = c.hget("user:1", "email").await.unwrap();
        assert!(is_email_masked(&hget_email), "tag {tag}: {hget_email}");

        let hmget: Vec<String> = c.hmget("user:1", &["name", "email"]).await.unwrap();
        assert_eq!(hmget.len(), 2, "tag {tag}: {hmget:?}");
        assert_eq!(hmget[0], "Ada", "HMGET position 0 (name) tag {tag}");
        assert!(
            is_email_masked(&hmget[1]),
            "HMGET position 1 (email) not masked: {} (tag {tag})",
            hmget[1]
        );
    }
}

/// Whole-value masking: `GET`/`MGET` over `session:*` keys are fully
/// redacted, and `MGET`'s positional mapping survives — the untouched
/// `greeting` key stays plaintext at its own position.
#[tokio::test]
async fn whole_value_masking() {
    for &tag in TAGS {
        let env = start_env(tag, |s| {
            s.redis_masks = RedisMaskRule::parse_list(BASE_MASKS).unwrap();
        })
        .await;
        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let _: () = root.set("session:tok1", "opaque-token").await.unwrap();

        let mut c = through_proxy(&env).await;
        let v: String = c.get("session:tok1").await.unwrap();
        assert_eq!(v, "[MASKED]", "tag {tag}");

        let mget: Vec<Option<String>> = c.mget(&["greeting", "session:tok1"]).await.unwrap();
        assert_eq!(
            mget,
            vec![Some("hello".to_string()), Some("[MASKED]".to_string())],
            "MGET positional integrity (tag {tag})"
        );
    }
}

/// `HVALS` fail-closed over-mask: with no whole-value rule on `user:*` but
/// two field rules (`email`, `ssn`), every value comes back masked —
/// including `name`, which has no rule of its own — because an `HVALS` reply
/// carries no field names to attribute a value to.
#[tokio::test]
async fn hvals_overmask() {
    for &tag in TAGS {
        let env = start_env(tag, |s| {
            s.redis_masks = RedisMaskRule::parse_list(BASE_MASKS).unwrap();
        })
        .await;
        let mut c = through_proxy(&env).await;

        let vals: Vec<String> = c.hvals("user:1").await.unwrap();
        assert_eq!(vals.len(), 3, "tag {tag}: {vals:?}");
        for v in &vals {
            assert_ne!(v, "Ada", "plaintext name leaked via HVALS (tag {tag})");
            assert_ne!(v, "a@x.com", "plaintext email leaked via HVALS (tag {tag})");
            assert_ne!(
                v, "123-45-6789",
                "plaintext ssn leaked via HVALS (tag {tag})"
            );
        }
    }
}

/// Cap + mask composition: a 300-element list under a `session:*`-matching
/// key is both capped to `max_rows` (Layer A clamps the open-ended `LRANGE
/// 0 -1` to `0 99` before relaying) AND every surviving element is masked —
/// proving the two mechanisms compose in one pass rather than one silently
/// undoing the other.
#[tokio::test]
async fn masking_survives_caps() {
    for &tag in TAGS {
        let env = start_env(tag, |s| {
            s.redis_masks = RedisMaskRule::parse_list(BASE_MASKS).unwrap();
        })
        .await;

        let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
        let mut root = root_conn(db_port).await;
        let vals: Vec<String> = (0..300).map(|i| format!("v{i}")).collect();
        let _: () = root.rpush("session:biglist", vals).await.unwrap();

        let mut c = through_proxy(&env).await;
        let got: Vec<String> = c.lrange("session:biglist", 0, -1).await.unwrap();
        assert_eq!(
            got.len(),
            100,
            "max_rows cap must apply to the masked reply (tag {tag}): got {} elements",
            got.len()
        );
        assert!(
            got.iter().all(|v| v == "[MASKED]"),
            "every capped element must also be masked (tag {tag}): {got:?}"
        );
    }
}

/// Audit tally: the `HGETALL` statement event carries `masked` entries keyed
/// by rule label (`key_glob.field`), one per matching field, each counting
/// the single value it masked in this 3-field hash.
#[tokio::test]
async fn mask_audit_tally() {
    for &tag in TAGS {
        let env = start_env(tag, |s| {
            s.redis_masks = RedisMaskRule::parse_list(BASE_MASKS).unwrap();
        })
        .await;
        let mut c = through_proxy(&env).await;

        let _: std::collections::HashMap<String, String> = c.hgetall("user:1").await.unwrap();

        let events = read_audit(&env).await;
        let stmt = events
            .iter()
            .find(|e| e.event == "statement" && e.kind.as_deref() == Some("hgetall"))
            .unwrap_or_else(|| panic!("missing hgetall statement event (tag {tag}): {events:?}"));
        let masked = stmt
            .masked
            .as_ref()
            .unwrap_or_else(|| panic!("hgetall statement missing masked tallies (tag {tag})"));

        let email_col = masked
            .iter()
            .find(|m| m.column == "user:*.email")
            .unwrap_or_else(|| panic!("missing user:*.email tally (tag {tag}): {masked:?}"));
        assert_eq!(email_col.fields, 1, "tag {tag}: {masked:?}");

        let ssn_col = masked
            .iter()
            .find(|m| m.column == "user:*.ssn")
            .unwrap_or_else(|| panic!("missing user:*.ssn tally (tag {tag}): {masked:?}"));
        assert_eq!(ssn_col.fields, 1, "tag {tag}: {masked:?}");
    }
}

/// Reviewer-mandated probe (Task 13 self-review): a hash-FIELD rule on a
/// stream key is inert on `XRANGE` — its reply shape is `Values` (a flat
/// array of `[id, [field, value, …]]` entries), and `mask_element`'s
/// `Values` arm only ever consults a key's WHOLE-value rule, never its field
/// rules (there is no per-field attribution for a stream entry's flattened
/// field/value list). This test PINS that documented behavior rather than
/// treating it as a bug: part 1 proves the field rule does nothing (the
/// seeded plaintext survives); part 2 proves a whole-value rule on the same
/// glob DOES mask the entry (over-masking the id/field names along with it
/// is acceptable — only the absence of the plaintext value is asserted).
#[tokio::test]
async fn stream_field_rule_inert_probe() {
    for &tag in TAGS {
        // Part 1: field rule only — inert.
        {
            let env = start_env(tag, |s| {
                let rule_list = format!("{BASE_MASKS},stream:*.email:redact");
                s.redis_masks = RedisMaskRule::parse_list(&rule_list).unwrap();
            })
            .await;
            let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
            let mut root = root_conn(db_port).await;
            let _id: String = redis::cmd("XADD")
                .arg("stream:s1")
                .arg("*")
                .arg("email")
                .arg("x")
                .query_async(&mut root)
                .await
                .unwrap();

            let mut c = through_proxy(&env).await;
            let reply: redis::Value = redis::cmd("XRANGE")
                .arg("stream:s1")
                .arg("-")
                .arg("+")
                .query_async(&mut c)
                .await
                .unwrap();
            let mut strings = Vec::new();
            collect_bulk_strings(&reply, &mut strings);
            assert!(
                strings.iter().any(|s| s == "x"),
                "a hash-field rule must be inert on XRANGE's Values shape — expected \
                 plaintext 'x' to survive somewhere in the reply, got {strings:?} (tag {tag})"
            );
        }

        // Part 2: whole-value rule on the same key glob — over-masks.
        {
            let env = start_env(tag, |s| {
                let rule_list = format!("{BASE_MASKS},stream:*:redact");
                s.redis_masks = RedisMaskRule::parse_list(&rule_list).unwrap();
            })
            .await;
            let db_port = env._container.get_host_port_ipv4(6379).await.unwrap();
            let mut root = root_conn(db_port).await;
            let _id: String = redis::cmd("XADD")
                .arg("stream:s1")
                .arg("*")
                .arg("email")
                .arg("x")
                .query_async(&mut root)
                .await
                .unwrap();

            let mut c = through_proxy(&env).await;
            let reply: redis::Value = redis::cmd("XRANGE")
                .arg("stream:s1")
                .arg("-")
                .arg("+")
                .query_async(&mut c)
                .await
                .unwrap();
            let mut strings = Vec::new();
            collect_bulk_strings(&reply, &mut strings);
            assert!(
                !strings.iter().any(|s| s == "x"),
                "a whole-value rule must mask the email value (over-masking the id/field \
                 name is acceptable): got {strings:?} (tag {tag})"
            );
        }
    }
}
