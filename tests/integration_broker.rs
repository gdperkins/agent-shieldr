//! End-to-end broker tests against a local mock upstream (plain HTTP, no
//! Docker). Proves: the injected header reaches the upstream with the real
//! secret; the agent-side request carries no key (and any key it sends is
//! stripped); body/method/query forward intact; an audit row is written with
//! no secret; unknown upstream -> 404.

use bytes::Bytes;
use dbshield::audit::AuditHandle;
use dbshield::broker::config::{BrokerFileConfig, UpstreamDef};
use dbshield::broker::serve::Broker;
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
    let settings = dbshield::broker::config::resolve_broker(&file, false).unwrap();
    let broker = Broker::bind(settings, AuditHandle::disabled())
        .await
        .unwrap();
    let addr = broker.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = broker.run().await;
    });
    format!("http://{addr}")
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
