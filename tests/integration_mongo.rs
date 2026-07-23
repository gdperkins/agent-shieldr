//! M1 integration tests against real MongoDB 7.0 and 8.0 (testcontainers,
//! auth enabled). The official mongodb driver is the client. Every test runs
//! against both images.

use agent_shieldr::audit::AuditEvent;
use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::{audit, mongo};
use mongodb::bson::doc;
use std::net::SocketAddr;
use std::path::PathBuf;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};

const TAGS: &[&str] = &["7.0", "8.0"];

struct TestEnv {
    _container: testcontainers::ContainerAsync<GenericImage>,
    db_port: u16,
    proxy_addr: SocketAddr,
    audit_path: PathBuf,
    _tmp: tempfile::TempDir,
}

fn ensure_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Root client straight to the container (bypasses the proxy) for seeding
/// and user management.
async fn root_client(db_port: u16) -> mongodb::Client {
    let uri = format!("mongodb://root:shield@127.0.0.1:{db_port}/?authSource=admin");
    mongodb::Client::with_uri_str(&uri).await.unwrap()
}

/// Starts a container, creates the read-only proxy user + seed data, binds
/// the proxy in-process. `mutate` adjusts Settings (e.g. layer1_enforce).
async fn start_env(tag: &str, mutate: impl FnOnce(&mut Settings)) -> TestEnv {
    ensure_crypto_provider();
    let container = GenericImage::new("mongo", tag)
        .with_exposed_port(27017.tcp())
        .with_wait_for(WaitFor::message_on_stdout("Waiting for connections"))
        .with_env_var("MONGO_INITDB_ROOT_USERNAME", "root")
        .with_env_var("MONGO_INITDB_ROOT_PASSWORD", "shield")
        .start()
        .await
        .expect("starting mongo container (is Docker running? image pre-pulled?)");
    let db_port = container.get_host_port_ipv4(27017).await.unwrap();

    // The image restarts mongod during init; retry until auth works.
    let root = root_client(db_port).await;
    for attempt in 0.. {
        match root.database("admin").run_command(doc! {"ping": 1}).await {
            Ok(_) => break,
            Err(_) if attempt < 50 => {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await
            }
            Err(e) => panic!("mongo container never became ready: {e}"),
        }
    }

    // Read-only proxy user + seed documents.
    root.database("admin")
        .run_command(doc! {
            "createUser": "shield_ro", "pwd": "ro_pw",
            "roles": [{"role": "read", "db": "app"}],
        })
        .await
        .expect("createUser");
    let users = root
        .database("app")
        .collection::<mongodb::bson::Document>("users");
    users
        .insert_many((0..250i32).map(|i| doc! {"i": i, "email": format!("u{i}@x.com")}))
        .await
        .expect("seeding");

    let tmp = tempfile::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.jsonl");
    let mut settings = Settings {
        engine: Engine::MongoDb,
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: db_port,
            user: "shield_ro".into(),
            password: "ro_pw".into(),
            database: "app".into(),
            auth_database: Some("admin".into()),
            sslmode: SslMode::Disable,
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
    let proxy = mongo::proxy::Proxy::bind(settings, audit_handle)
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

/// Agent connection through the proxy: no credentials, direct connection
/// (the proxy presents as a standalone server).
async fn through_proxy(env: &TestEnv) -> mongodb::Client {
    let uri = format!(
        "mongodb://127.0.0.1:{}/app?directConnection=true",
        env.proxy_addr.port()
    );
    mongodb::Client::with_uri_str(&uri).await.unwrap()
}

async fn read_audit(env: &TestEnv) -> Vec<AuditEvent> {
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    std::fs::read_to_string(&env.audit_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Total server-side open cursors, via `serverStatus` (root connection). Used
/// to prove the proxy's upstream killCursors reclaimed a capped cursor.
async fn open_cursors(root: &mongodb::Client) -> i64 {
    let ss = root
        .database("admin")
        .run_command(doc! {"serverStatus": 1})
        .await
        .expect("serverStatus");
    ss.get_document("metrics")
        .and_then(|m| m.get_document("cursor"))
        .and_then(|c| c.get_document("open"))
        .map(|o| {
            o.get_i64("total")
                .or_else(|_| o.get_i32("total").map(|v| v as i64))
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

/// Sends one OP_MSG command frame over a fresh raw TCP connection to the
/// proxy and returns the reply document, bypassing the official driver's
/// connection pool entirely.
///
/// Only `layer2_alone_blocks_writes` needs this. With `layer1_enforce=false`
/// the classifier — including its "hello is answered locally, never
/// relayed" special case — is bypassed wholesale (this is a test-only knob;
/// production always enforces layer 1). A real `mongodb::Client` opens a
/// second physical connection for the operation itself (distinct from its
/// background monitor connection); that connection's own legitimate
/// handshake hello (carrying client metadata, as the protocol requires on a
/// connection's first hello) then gets relayed upstream instead of
/// intercepted, landing as the *second* hello on the upstream socket agent-shieldr
/// already handshook internally during its own lazy dial — which real
/// MongoDB rejects with error 186 (`ClientMetadataCannotBeMutated`). That
/// collision is purely an artifact of disabling layer 1's hello interception
/// for this one test; driving the wire directly sidesteps it while still
/// exercising the real proxy and real upstream server end-to-end (the
/// assertion below only ever passes if the upstream SERVER itself refuses
/// the write).
async fn raw_command(env: &TestEnv, cmd: mongodb::bson::Document) -> mongodb::bson::Document {
    use agent_shieldr::mongo::wire::{build_op_msg, parse_op_msg, MessageReader, MessageWriter};
    let stream = tokio::net::TcpStream::connect(env.proxy_addr)
        .await
        .unwrap();
    let (r, w) = tokio::io::split(stream);
    let mut reader = MessageReader::new(r);
    let mut writer = MessageWriter::new(w);
    writer.write_frame(&build_op_msg(1, 0, &cmd)).await.unwrap();
    let reply = reader
        .next_message(agent_shieldr::mongo::wire::DEFAULT_MAX_MESSAGE_LEN)
        .await
        .unwrap()
        .expect("a reply");
    parse_op_msg(&reply).unwrap().doc
}

#[tokio::test]
async fn finds_work_and_writes_are_rejected_by_layer1() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        let users = client
            .database("app")
            .collection::<mongodb::bson::Document>("users");

        // Reads, including getMore batching (250 docs > the 101 first batch).
        let mut cursor = users.find(doc! {}).batch_size(50).await.expect("find");
        let mut n = 0;
        use futures_util::StreamExt;
        while let Some(d) = cursor.next().await {
            d.expect("cursor doc");
            n += 1;
        }
        assert_eq!(n, 250, "[{tag}] all seeded docs via find+getMore");

        // A write is rejected with the synthetic Unauthorized error.
        let err = users.insert_one(doc! {"i": -1}).await.unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("agent-shieldr"), "[{tag}] got: {msg}");
        // (count through the proxy is M2 scope — assert via a direct root
        // connection that the document never landed.)
        let root = root_client(env.db_port).await;
        let direct = root
            .database("app")
            .collection::<mongodb::bson::Document>("users");
        assert_eq!(direct.count_documents(doc! {"i": -1}).await.unwrap(), 0);

        let events = read_audit(&env).await;
        assert!(events
            .iter()
            .any(|e| e.decision.as_deref() == Some("rejected")
                && e.kind.as_deref() == Some("insert")));
        // "rewritten", not "allowed": the client sends no maxTimeMS, so M2's
        // injection (Task 5) always rewrites this find before relaying it.
        assert!(events
            .iter()
            .any(|e| e.decision.as_deref() == Some("rewritten")
                && e.kind.as_deref() == Some("find")
                && e.engine.as_deref() == Some("mongodb")));
    }
}

#[tokio::test]
async fn layer2_alone_blocks_writes() {
    // The layer1_enforce=false proof: the classifier is bypassed, the write
    // reaches the server, and the read-role user cannot perform it. Driven
    // over a raw wire connection (see `raw_command`'s doc comment for why the
    // official driver can't be used for this specific probe).
    for tag in TAGS {
        let env = start_env(tag, |s| s.layer1_enforce = false).await;
        let reply = raw_command(
            &env,
            doc! {"insert": "users", "documents": [{"i": -2}], "$db": "app"},
        )
        .await;
        let ok = reply.get_f64("ok").unwrap_or(1.0);
        assert_eq!(ok, 0.0, "[{tag}] expected the write to fail, got {reply:?}");
        let errmsg = reply.get_str("errmsg").unwrap_or("");
        assert!(
            errmsg.contains("not authorized") || errmsg.contains("Unauthorized"),
            "[{tag}] the SERVER must refuse (layer 2), got: {reply:?}"
        );
        let root = root_client(env.db_port).await;
        let direct = root
            .database("app")
            .collection::<mongodb::bson::Document>("users");
        assert_eq!(direct.count_documents(doc! {"i": -2}).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn preflight_refuses_write_capable_upstream_user() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await; // brings up the container
        let settings = Settings {
            engine: Engine::MongoDb,
            upstream: UpstreamConfig {
                host: "127.0.0.1".into(),
                port: env.db_port,
                user: "root".into(),
                password: "shield".into(),
                database: "app".into(),
                auth_database: Some("admin".into()),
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
            probe_iterations: 1,
            broker_file: None,
        };
        // `.err().unwrap()` rather than `.unwrap_err()`/`.expect_err()`: `Proxy`
        // (the Ok type) doesn't implement `Debug`, which both require.
        let err = mongo::proxy::Proxy::bind(settings, audit::AuditHandle::disabled())
            .await
            .err()
            .expect("root must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("read-only"), "[{tag}] got: {msg}");
    }
}

#[tokio::test]
async fn check_preflight_succeeds_for_read_only_user() {
    for tag in TAGS {
        // `agent-shieldr check mongodb://…` runs exactly this preflight snapshot
        // (main.rs check() is a println shell over it). It must SUCCEED against
        // the verified read-only `shield_ro` user start_env creates — the
        // negative case (a write-capable root refused) is covered by
        // preflight_refuses_write_capable_upstream_user.
        let env = start_env(tag, |_| {}).await;
        let cfg = agent_shieldr::config::UpstreamConfig {
            host: "127.0.0.1".into(),
            port: env.db_port,
            user: "shield_ro".into(),
            password: "ro_pw".into(),
            database: "app".into(),
            auth_database: Some("admin".into()),
            sslmode: agent_shieldr::config::SslMode::Disable,
        };
        let (snapshot, _catalog) = agent_shieldr::mongo::proxy::preflight::snapshot(&cfg)
            .await
            .expect("check preflight should succeed against a read-only upstream");
        assert!(
            !snapshot.version.is_empty(),
            "[{tag}] preflight must report the server version"
        );
        assert!(
            snapshot.max_wire >= 17,
            "[{tag}] tested images are wire 21 (7.0) / 25 (8.0), above the floor of 17"
        );
    }
}

#[tokio::test]
async fn js_operators_are_rejected_in_allowed_commands() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        let db = client.database("app");
        // $where in an allowed command is rejected by the deny-walk.
        let err = db
            .run_command(doc! {"find": "users", "filter": {"$where": "true"}})
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("$where"), "[{tag}]");
    }
}

#[tokio::test]
async fn m2_aggregate_and_metadata_reads_work() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        let db = client.database("app");
        // aggregate through the proxy returns grouped results.
        let mut cursor = db
            .collection::<mongodb::bson::Document>("users")
            .aggregate(vec![doc! {"$group": {"_id": null, "n": {"$sum": 1}}}])
            .await
            .expect("aggregate");
        use futures_util::StreamExt;
        let first = cursor.next().await.expect("a row").expect("doc");
        assert_eq!(first.get_i32("n").unwrap_or(0), 250);
        // listCollections works.
        let names = db.list_collection_names().await.expect("listCollections");
        assert!(names.iter().any(|n| n == "users"), "[{tag}]");
        // $out is rejected (write-capable stage).
        let err = db
            .run_command(doc! {"aggregate": "users", "pipeline": [{"$out": "leak"}], "cursor": {}})
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("agent-shieldr"), "[{tag}]");
    }
}

#[tokio::test]
async fn m2_deny_collection_blocks_access_and_hides_it() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.deny_tables = vec!["payments".into()]).await;
        // seed a payments collection directly (root).
        let root = root_client(env.db_port).await;
        root.database("app")
            .collection::<mongodb::bson::Document>("payments")
            .insert_one(doc! {"amt": 100})
            .await
            .unwrap();
        let client = through_proxy(&env).await;
        let db = client.database("app");
        // find on the denied collection is rejected.
        let err = db
            .run_command(doc! {"find": "payments", "filter": {}})
            .await
            .unwrap_err();
        assert!(
            format!("{err}").contains("agent-shieldr"),
            "[{tag}] denied find"
        );
        // payments is hidden from listCollections.
        let names = db.list_collection_names().await.expect("listCollections");
        assert!(
            !names.iter().any(|n| n == "payments"),
            "[{tag}] payments hidden"
        );
        assert!(
            names.iter().any(|n| n == "users"),
            "[{tag}] users still listed"
        );
    }
}

#[tokio::test]
async fn m2_max_time_ms_is_injected() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.timeout = std::time::Duration::from_millis(1234)).await;
        let client = through_proxy(&env).await;
        // A find succeeds (bound is generous); assert the audit shows a rewrite.
        use futures_util::StreamExt;
        let _ = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .await
            .unwrap()
            .next()
            .await;
        let events = read_audit(&env).await;
        let find_event = events
            .iter()
            .find(|e| {
                e.decision.as_deref() == Some("rewritten") && e.kind.as_deref() == Some("find")
            })
            .unwrap_or_else(|| {
                panic!("[{tag}] find must be audited as rewritten (maxTimeMS injected)")
            });
        // Prove the *configured* timeout (1234ms) was the value actually
        // threaded into the injection and forwarded upstream, not just that
        // some rewrite happened.
        let forwarded = find_event
            .sql_forwarded
            .as_deref()
            .unwrap_or_else(|| panic!("[{tag}] rewritten find must record sql_forwarded"));
        assert!(
            forwarded.contains("maxTimeMS") && forwarded.contains("1234"),
            "[{tag}] sql_forwarded must show the injected maxTimeMS bound (1234), got: {forwarded}"
        );
    }
}

#[tokio::test]
async fn m3_multi_batch_reads_work_through_cursor_registry() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        let coll = client
            .database("app")
            .collection::<mongodb::bson::Document>("users");
        // 250 seeded docs; batch_size 50 forces ≥4 getMore round-trips, each a
        // registry hit. If the known-id policy or registration were wrong, the
        // second batch's getMore would be refused with CursorNotFound.
        use futures_util::StreamExt;
        let mut cursor = coll.find(doc! {}).batch_size(50).await.expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            d.expect("doc");
            n += 1;
        }
        assert_eq!(
            n, 250,
            "[{tag}] all docs via find + registry-tracked getMore"
        );

        // An aggregate cursor paginates too.
        let mut agg = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .aggregate(vec![doc! {"$match": {}}])
            .batch_size(40)
            .await
            .expect("aggregate");
        let mut m = 0;
        while let Some(d) = agg.next().await {
            d.expect("doc");
            m += 1;
        }
        assert_eq!(m, 250, "[{tag}] all docs via aggregate + getMore");
    }
}

#[tokio::test]
async fn m3_getmore_on_forged_cursor_is_refused() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        // A raw getMore for a cursor id the proxy never issued → CursorNotFound,
        // and (by construction) the proxy never asks the upstream.
        let err = client
            .database("app")
            .run_command(doc! {"getMore": 123456789i64, "collection": "users"})
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("agent-shieldr")
                || msg.contains("CursorNotFound")
                || msg.contains("not recognized"),
            "[{tag}] forged getMore must be refused, got: {msg}"
        );
        // Belt and suspenders: real MongoDB also returns CursorNotFound for
        // any unknown cursor id, so the error message alone doesn't prove
        // the PROXY refused locally without contacting the upstream. Assert
        // against the audit log instead — refuse_unknown_cursor (in
        // src/mongo/proxy/session.rs) is the only path that audits this
        // exact decision/reason pair; a relay-then-upstream-denied path
        // would audit `decision == "allowed"` instead.
        let events = read_audit(&env).await;
        assert!(
            events.iter().any(|e| e.event == "statement"
                && e.kind.as_deref() == Some("getMore")
                && e.decision.as_deref() == Some("rejected")
                && e.reason.as_deref() == Some("unknown cursor id")),
            "[{tag}] forged getMore must be audited as rejected by the proxy \
             (unknown cursor id), got: {events:?}"
        );
    }
}

#[tokio::test]
async fn m3_deny_getmore_filters_only_listcollections_not_data() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.deny_tables = vec!["payments".into()]).await;
        // Seed many docs, one of which has a field literally named like a
        // denied collection, to prove Data cursor getMore batches are NOT
        // deny-filtered (the M2 over-filter edge stays fixed).
        let root = root_client(env.db_port).await;
        let docs: Vec<_> = (0..250)
            .map(|i| doc! {"i": i, "name": if i == 200 { "payments" } else { "ok" }})
            .collect();
        root.database("app")
            .collection::<mongodb::bson::Document>("things")
            .insert_many(docs)
            .await
            .unwrap();
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("things")
            .find(doc! {})
            .batch_size(50)
            .await
            .expect("find");
        let mut n = 0;
        let mut saw_named_payments = false;
        while let Some(d) = cursor.next().await {
            let d = d.expect("doc");
            if d.get_str("name").ok() == Some("payments") {
                saw_named_payments = true;
            }
            n += 1;
        }
        assert_eq!(n, 250, "[{tag}] no Data doc dropped by deny-filtering");
        assert!(
            saw_named_payments,
            "[{tag}] the doc with name='payments' must survive (Data, not listCollections)"
        );
    }
}

#[tokio::test]
async fn m4_masks_fields_top_level_nested_and_across_getmore() {
    for tag in TAGS {
        let env = start_env(tag, |s| {
            s.masks = vec![agent_shieldr::masking::MaskRule::parse("people.email:redact").unwrap()];
        })
        .await;
        let root = root_client(env.db_port).await;
        // 250 docs so the read spans getMore batches; each has an email +
        // a nested contact.email.
        let docs: Vec<_> = (0..250)
            .map(|i| {
                doc! {
                    "i": i, "email": format!("u{i}@x.com"),
                    "contact": {"email": format!("c{i}@x.com")},
                }
            })
            .collect();
        root.database("app")
            .collection::<mongodb::bson::Document>("people")
            .insert_many(docs)
            .await
            .unwrap();

        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("people")
            .find(doc! {})
            .batch_size(50)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            let d = d.expect("doc");
            assert_eq!(
                d.get_str("email").unwrap(),
                "[MASKED]",
                "[{tag}] top-level masked in every batch"
            );
            assert_eq!(
                d.get_document("contact").unwrap().get_str("email").unwrap(),
                "[MASKED]",
                "[{tag}] nested masked"
            );
            n += 1;
        }
        assert_eq!(
            n, 250,
            "[{tag}] all docs returned, all masked (incl. getMore batches)"
        );
    }
}

#[tokio::test]
async fn m4_non_string_field_degrades_to_null() {
    for tag in TAGS {
        let env = start_env(tag, |s| {
            s.masks = vec![agent_shieldr::masking::MaskRule::parse("nums.secret:redact").unwrap()];
        })
        .await;
        let root = root_client(env.db_port).await;
        root.database("app")
            .collection::<mongodb::bson::Document>("nums")
            .insert_one(doc! {"secret": 42i64, "ok": "keep"})
            .await
            .unwrap();
        let client = through_proxy(&env).await;
        let d = client
            .database("app")
            .collection::<mongodb::bson::Document>("nums")
            .find_one(doc! {})
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(d.get("secret"), Some(mongodb::bson::Bson::Null)),
            "[{tag}] non-string masked field -> null"
        );
        assert_eq!(
            d.get_str("ok").unwrap(),
            "keep",
            "[{tag}] other fields intact"
        );
    }
}

#[tokio::test]
async fn m4_masks_through_a_view() {
    for tag in TAGS {
        let env = start_env(tag, |s| {
            s.masks =
                vec![agent_shieldr::masking::MaskRule::parse("app.users.email:redact").unwrap()];
        })
        .await;
        let root = root_client(env.db_port).await;
        root.database("app")
            .collection::<mongodb::bson::Document>("users")
            .insert_one(doc! {"email": "v@x.com", "n": 1i32})
            .await
            .unwrap();
        // create a view active_users on users
        root.database("app")
            .run_command(doc! {"create": "active_users", "viewOn": "users", "pipeline": []})
            .await
            .unwrap();
        let client = through_proxy(&env).await;
        let d = client
            .database("app")
            .collection::<mongodb::bson::Document>("active_users")
            .find_one(doc! {})
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            d.get_str("email").unwrap(),
            "[MASKED]",
            "[{tag}] view masks the source collection's rule"
        );
    }
}

/// Closes a Task-6 regression-guard gap: drives the REAL `aggregate` +
/// `$lookup` + `getMore` path end-to-end against a real server (the unit
/// test `getmore_aggregate_lookup_is_masked_from_stored_plan` proves the
/// resolver logic alone; this proves the full wire path — including that
/// `account_cursor` stores the SAME lookup-unioned plan the first batch used,
/// so every later getMore batch masks identically).
#[tokio::test]
async fn m4_masks_aggregate_lookup_across_getmore() {
    for tag in TAGS {
        let env = start_env(tag, |s| {
            s.masks =
                vec![agent_shieldr::masking::MaskRule::parse("payments.card:redact").unwrap()];
        })
        .await;
        let root = root_client(env.db_port).await;

        // ~250 payment docs, each with a card field, keyed by pid.
        let payments: Vec<_> = (0..250)
            .map(|i| doc! {"pid": i, "card": format!("4111-{i:04}")})
            .collect();
        root.database("app")
            .collection::<mongodb::bson::Document>("payments")
            .insert_many(payments)
            .await
            .unwrap();
        // One order per payment, so $lookup returns exactly one match each —
        // 250 orders forces the aggregate cursor across multiple getMore
        // batches at batch_size(50).
        let orders: Vec<_> = (0..250).map(|i| doc! {"oid": i, "pid": i}).collect();
        root.database("app")
            .collection::<mongodb::bson::Document>("orders")
            .insert_many(orders)
            .await
            .unwrap();

        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("orders")
            .aggregate(vec![doc! {
                "$lookup": {
                    "from": "payments",
                    "localField": "pid",
                    "foreignField": "pid",
                    "as": "pmts",
                },
            }])
            .batch_size(50)
            .await
            .expect("aggregate");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            let d = d.expect("doc");
            let pmts = d.get_array("pmts").expect("pmts array");
            assert_eq!(
                pmts.len(),
                1,
                "[{tag}] exactly one looked-up payment per order"
            );
            for p in pmts {
                let card = p
                    .as_document()
                    .expect("pmts entry is a document")
                    .get_str("card")
                    .expect("card field present");
                assert_eq!(
                    card, "[MASKED]",
                    "[{tag}] every $lookup-ed payment.card must be masked, incl. across getMore"
                );
            }
            n += 1;
        }
        assert_eq!(
            n, 250,
            "[{tag}] all orders returned, all $lookup-ed cards masked (incl. getMore batches)"
        );
    }
}

#[tokio::test]
async fn m5_runtime_cap_truncates_across_getmore_and_kills_upstream() {
    for tag in TAGS {
        // cap 5; the client supplies its own limit (200) ABOVE the cap, so
        // Layer A leaves it untouched and the RUNTIME layer must truncate
        // across getMore. batch_size 2 forces multiple getMore round-trips.
        let env = start_env(tag, |s| s.max_rows = 5).await;
        let root = root_client(env.db_port).await;
        // 250 seeded "users" already exist from start_env.
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .limit(200)
            .batch_size(2)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            d.expect("doc");
            n += 1;
        }
        assert_eq!(
            n, 5,
            "[{tag}] client sees exactly max_rows docs then an exhausted cursor"
        );

        // Corroborating, BEST-EFFORT only (do NOT hard-assert): the server
        // should reclaim the open cursor quickly. `serverStatus` cursor counts
        // are server-global and timing-sensitive, so a slow/contended host can
        // lag them — a hard assert here would flake. The AUTHORITATIVE kill-proof
        // is the audit reason asserted below: `row cap exceeded; upstream
        // canceled` is emitted ONLY if `kill_upstream_cursor` returned Ok (the
        // relay tail bails with a `protocol_violation`, before `audit_statement`,
        // when the kill fails). n == cap above proves the client cursor was zeroed.
        let mut open = -1;
        for _ in 0..20 {
            open = open_cursors(&root).await;
            if open == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if open != 0 {
            eprintln!("[{tag}] note: serverStatus reports {open} open cursor(s) after 2s — best-effort corroboration only; the audit reason below is the authoritative kill-proof");
        }

        // The cap was audited PG/MySQL-style: reason + rows == cap. This is the
        // load-bearing kill-proof (see the note above).
        let events = read_audit(&env).await;
        assert!(
            events.iter().any(|e| e.event == "statement"
                && e.reason.as_deref() == Some("row cap exceeded; upstream canceled")
                && e.rows == Some(5)),
            "[{tag}] a statement must record the row cap with rows == cap, got: {events:?}"
        );
    }
}

#[tokio::test]
async fn m5_read_under_cap_is_untouched() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.max_rows = 1000).await;
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .batch_size(50)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            d.expect("doc");
            n += 1;
        }
        assert_eq!(n, 250, "[{tag}] all docs returned under the cap");
        let events = read_audit(&env).await;
        assert!(
            !events
                .iter()
                .any(|e| e.reason.as_deref() == Some("row cap exceeded; upstream canceled")),
            "[{tag}] no cap event when the read is under the cap"
        );
    }
}

#[tokio::test]
async fn m5_layer_a_injects_limit_on_unbounded_find() {
    for tag in TAGS {
        // cap 10; an UNBOUNDED find (no client limit) is limited server-side by
        // Layer A, so the client gets exactly the cap with no runtime truncation.
        let env = start_env(tag, |s| s.max_rows = 10).await;
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .batch_size(50)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            d.expect("doc");
            n += 1;
        }
        assert_eq!(
            n, 10,
            "[{tag}] Layer A limit injection bounds the unbounded find"
        );
        let events = read_audit(&env).await;
        assert!(
            events.iter().any(|e| e.event == "statement"
                && e.kind.as_deref() == Some("find")
                && e.decision.as_deref() == Some("rewritten")
                && e.sql_forwarded
                    .as_deref()
                    .map(|s| s.contains("limit"))
                    .unwrap_or(false)),
            "[{tag}] the forwarded find must carry the injected limit, got: {events:?}"
        );
    }
}

#[tokio::test]
async fn m5_cap_and_masking_compose() {
    for tag in TAGS {
        // cap 5 + users.email:redact; a client limit(100) forces the runtime
        // cap. Every forwarded doc is masked AND the total is capped.
        let env = start_env(tag, |s| {
            s.max_rows = 5;
            s.masks = vec![agent_shieldr::masking::MaskRule::parse("users.email:redact").unwrap()];
        })
        .await;
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client
            .database("app")
            .collection::<mongodb::bson::Document>("users")
            .find(doc! {})
            .limit(100)
            .batch_size(2)
            .await
            .expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await {
            let d = d.expect("doc");
            assert_eq!(d.get_str("email").unwrap(), "[MASKED]", "[{tag}] masked");
            n += 1;
        }
        assert_eq!(
            n, 5,
            "[{tag}] capped at max_rows, every forwarded doc masked"
        );
    }
}
