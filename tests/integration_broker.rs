//! End-to-end broker tests against a local mock upstream (plain HTTP, no
//! Docker). Proves: the injected header reaches the upstream with the real
//! secret; the agent-side request carries no key (and any key it sends is
//! stripped); body/method/query forward intact; an audit row is written with
//! no secret; unknown upstream -> 404.

use agent_shieldr::audit::AuditHandle;
use agent_shieldr::broker::config::{BrokerFileConfig, UpstreamDef};
use agent_shieldr::broker::serve::Broker;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use tokio::net::TcpListener;

/// A mock upstream that echoes, as JSON, the method, path, and the
/// `authorization` header it actually received.
async fn spawn_mock_upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<Incoming>| async move {
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("<none>")
                                .to_string();
                            let method = req.method().to_string();
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let json = format!(
                                "{{\"method\":\"{method}\",\"path\":\"{path}\",\"auth\":\"{auth}\",\"body_len\":{}}}",
                                body.len()
                            );
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(json))))
                        }),
                    )
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

/// The production binary compiles exactly one `rustls` crypto provider
/// (`aws-lc-rs`, matching `rustls`'s default), so `Broker::bind` needs no
/// provider install — see `DECISIONS.md`. This *test binary*, however, also
/// links dev-only deps (`mongodb`, `bollard` via `testcontainers`) that pull
/// `rustls`'s `ring` provider feature, so feature unification compiles two
/// providers into the test build and `ClientConfig::builder()`'s auto-
/// detection is ambiguous. Installing a default once (as the MySQL/MongoDB
/// integration suites already do) resolves it. Test-harness only; the shipped
/// broker never hits this path.
fn ensure_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

async fn start_broker(base_url: &str) -> String {
    start_broker_with_audit(base_url, AuditHandle::disabled()).await
}

async fn start_broker_with_audit(base_url: &str, audit: AuditHandle) -> String {
    ensure_crypto_provider();
    std::env::set_var("DBS_IT_SECRET", "sk-real-999");
    let file = BrokerFileConfig {
        listen: Some("127.0.0.1:0".into()),
        upstream: vec![UpstreamDef {
            name: "svc".into(),
            base_url: base_url.into(),
            header: None,
            secret: Some("${DBS_IT_SECRET}".into()),
        }],
    };
    let settings = agent_shieldr::broker::config::resolve_broker(&file, false).unwrap();
    let broker = Broker::bind(settings, audit).await.unwrap();
    let addr = broker.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = broker.run().await;
    });
    format!("http://{addr}")
}

/// Flush + bounded-retry read of the audit file until an `http_request` row
/// appears, returning the last one. The broker emits that row from the
/// response body's `on_end`, which fires on the broker task slightly *after*
/// the client finishes collecting the response — so this polls (flush + read,
/// no fixed sleep) rather than guessing a delay. `flush()` makes every
/// already-emitted event durable, so once `on_end` has run the row is present
/// on the next iteration; the loop budget only bounds the cross-task lag.
async fn await_http_request_audit(
    audit: &AuditHandle,
    path: &std::path::Path,
) -> agent_shieldr::audit::AuditEvent {
    for _ in 0..20 {
        audit.flush().await;
        let contents = std::fs::read_to_string(path).unwrap_or_default();
        if let Some(ev) = contents
            .lines()
            .filter(|l| !l.is_empty())
            .filter_map(|l| serde_json::from_str::<agent_shieldr::audit::AuditEvent>(l).ok())
            .rfind(|e| e.event == "http_request")
        {
            return ev;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("no http_request audit row appeared within retry budget (20 x 25ms)");
}

fn client() -> hyper_util::client::legacy::Client<
    hyper_util::client::legacy::connect::HttpConnector,
    Full<Bytes>,
> {
    hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build_http()
}

#[tokio::test]
async fn injects_secret_and_forwards_request() {
    let upstream = spawn_mock_upstream().await;
    let broker = start_broker(&upstream).await;

    let req = Request::builder()
        .method("POST")
        .uri(format!("{broker}/svc/v1/things?q=1"))
        // Agent supplies a bogus key; the broker must strip it.
        .header("authorization", "Bearer AGENT-BOGUS")
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();

    assert!(text.contains("\"method\":\"POST\""), "got {text}");
    assert!(text.contains("\"path\":\"/v1/things\""), "got {text}");
    // The real secret reached the upstream; the agent's bogus key did not.
    assert!(
        text.contains("\"auth\":\"Bearer sk-real-999\""),
        "got {text}"
    );
    assert!(!text.contains("AGENT-BOGUS"), "got {text}");
    assert!(text.contains("\"body_len\":7"), "got {text}");
}

#[tokio::test]
async fn unknown_upstream_is_404() {
    let upstream = spawn_mock_upstream().await;
    let broker = start_broker(&upstream).await;
    let req = Request::builder()
        .uri(format!("{broker}/nope/x"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// Exercises the REAL audit path (not `AuditHandle::disabled()`): a request
/// flows through the broker to the mock upstream, and the metered audit row is
/// written to a temp JSONL file. Asserts the emitted byte counts / status /
/// query-stripped path exactly, and that no secret leaks into the log.
#[tokio::test]
async fn emits_audit_row_with_metered_byte_counts() {
    let upstream = spawn_mock_upstream().await;

    // Real audit handle backed by a temp file.
    let tmp = tempfile::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.jsonl");
    let audit = agent_shieldr::audit::spawn_writer(&audit_path)
        .await
        .unwrap();
    let broker = start_broker_with_audit(&upstream, audit.clone()).await;

    // Known request body length; the mock's response size is measured from the
    // bytes the client actually receives, so both counts are exact.
    let req_body = Bytes::from_static(b"hello-body"); // 10 bytes
    let expected_req_bytes = req_body.len() as u64;

    let req = Request::builder()
        .method("POST")
        // A query string with an alarming value: it must forward to the
        // upstream but never land in the audit `path` (query-stripped).
        .uri(format!("{broker}/svc/v1/echo?token=leaky-query-value"))
        .body(Full::new(req_body))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_body = resp.into_body().collect().await.unwrap().to_bytes();
    let expected_resp_bytes = resp_body.len() as u64;
    assert!(
        expected_resp_bytes > 0,
        "mock upstream returned an empty body"
    );

    let ev = await_http_request_audit(&audit, &audit_path).await;

    assert_eq!(ev.event, "http_request");
    assert_eq!(ev.engine.as_deref(), Some("broker"));
    assert_eq!(ev.upstream.as_deref(), Some("svc"));
    assert_eq!(ev.method.as_deref(), Some("POST"));
    // Query-stripped inbound path — no `?...`, no query value.
    assert_eq!(ev.path.as_deref(), Some("/svc/v1/echo"));
    let path = ev.path.as_deref().unwrap();
    assert!(
        !path.contains('?'),
        "audit path retained a query string: {path}"
    );
    assert!(
        !path.contains("leaky-query-value"),
        "audit path leaked the query value: {path}"
    );
    assert_eq!(ev.status, Some(200));
    assert_eq!(
        ev.req_bytes,
        Some(expected_req_bytes),
        "req_bytes must equal the known request body length"
    );
    assert_eq!(
        ev.resp_bytes,
        Some(expected_resp_bytes),
        "resp_bytes must equal the response body length the client received"
    );
    assert!(
        ev.duration_ms.is_some(),
        "success path must record duration_ms"
    );

    // The serialized audit content carries no secret, neither the raw value
    // nor the injected bearer header.
    let contents = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        !contents.contains("sk-real-999"),
        "audit log leaked the secret value"
    );
    assert!(
        !contents.contains("Bearer sk-real-999"),
        "audit log leaked the injected bearer header"
    );
    // The forwarded query value must not have leaked into the log anywhere.
    assert!(
        !contents.contains("leaky-query-value"),
        "audit log leaked the forwarded query value"
    );
}

/// Config-wiring smoke test for Task 5: a broker-only `BrokerFileConfig`
/// resolves and binds exactly like it would under `agent-shieldr broker` (no DB
/// upstream involved), proving the standalone run mode's dependency chain
/// (`resolve_broker` -> `Broker::bind`) works end to end.
#[tokio::test]
async fn broker_only_resolution_roundtrips() {
    // See `ensure_crypto_provider`'s doc comment above: the test binary links
    // a second rustls crypto provider via dev-only deps, so `Broker::bind`
    // (which builds a `hyper_rustls` HTTPS connector) needs the provider
    // installed explicitly here, unlike the production binary.
    ensure_crypto_provider();
    std::env::set_var("DBS_IT_SMOKE", "s3cr3t");
    let file = agent_shieldr::broker::config::BrokerFileConfig {
        listen: Some("127.0.0.1:0".into()),
        upstream: vec![agent_shieldr::broker::config::UpstreamDef {
            name: "svc".into(),
            base_url: "https://example.com".into(),
            header: None,
            secret: Some("${DBS_IT_SMOKE}".into()),
        }],
    };
    let settings = agent_shieldr::broker::config::resolve_broker(&file, false).unwrap();
    let broker = agent_shieldr::broker::Broker::bind(
        settings,
        agent_shieldr::audit::AuditHandle::disabled(),
    )
    .await
    .unwrap();
    assert!(broker.local_addr().unwrap().port() > 0);
}
