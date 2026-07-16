//! Broker server: accepts loopback HTTP connections, routes each request to a
//! configured upstream, injects the secret header, and streams the exchange
//! over verified TLS. One audit row per request, emitted after the response
//! body finishes streaming.

use crate::audit::{AuditEvent, AuditHandle};
use crate::broker::body::MeteredBody;
use crate::broker::config::BrokerSettings;
use crate::broker::router;
use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;

type ResBody = BoxBody<Bytes, hyper::Error>;
type HttpClient = Client<HttpsConnector<HttpConnector>, BoxBody<Bytes, hyper::Error>>;

pub struct BrokerShared {
    pub settings: BrokerSettings,
    pub audit: AuditHandle,
    pub client: HttpClient,
}

pub struct Broker {
    listener: TcpListener,
    shared: Arc<BrokerShared>,
}

impl Broker {
    pub async fn bind(settings: BrokerSettings, audit: AuditHandle) -> Result<Broker> {
        ensure_crypto_provider();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .context("loading native root certificates for broker TLS")?
            .https_or_http() // https for real APIs; http allowed for local mock upstreams/tests
            .enable_http1()
            .build();
        let client: HttpClient = Client::builder(TokioExecutor::new()).build(https);
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding broker {}", settings.listen))?;
        let shared = Arc::new(BrokerShared {
            settings,
            audit,
            client,
        });
        Ok(Broker { listener, shared })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        self.run_until(std::future::pending::<()>()).await
    }

    pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok((socket, peer)) => {
                        let shared = self.shared.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(socket);
                            let service = service_fn(move |req| {
                                handle(req, peer, shared.clone())
                            });
                            if let Err(e) = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, service)
                                .await
                            {
                                tracing::debug!(%peer, error = %e, "broker connection ended");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "broker accept failed; continuing");
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                },
                _ = &mut shutdown => {
                    tracing::info!("broker shutdown signal received");
                    return Ok(());
                }
            }
        }
    }
}

/// `rustls`'s automatic per-process `CryptoProvider` detection panics when
/// two backends are linked into one binary. dbshield's own dependency graph
/// now does exactly that: `rustls`'s crate default is `aws-lc-rs` (used by
/// `crate::net`'s upstream-DB TLS path), while `hyper-rustls` here is pinned
/// to its `ring` feature; Cargo unifies both features onto the single
/// `rustls` build the binary links. This is a production concern, not just a
/// test-harness one (unlike the pre-existing `ensure_crypto_provider` in the
/// MySQL/MongoDB integration suites, which is a Docker-client artifact).
/// Installing a default explicitly (once, idempotently) resolves the
/// ambiguity; which backend wins is immaterial since both are compiled in —
/// `aws-lc-rs` is picked to match `crate::net`'s existing behavior.
fn ensure_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn json_status(status: StatusCode, msg: &str) -> Response<ResBody> {
    let body = Full::new(Bytes::from(format!("{{\"error\":\"{msg}\"}}")))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    resp
}

async fn handle(
    req: Request<Incoming>,
    peer: SocketAddr,
    shared: Arc<BrokerShared>,
) -> Result<Response<ResBody>, hyper::Error> {
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|s| s.to_string());

    let (up, rest) = match router::match_upstream(&shared.settings.upstreams, &path) {
        Some(m) => m,
        None => {
            let mut e = AuditEvent::http_request(&session_id(peer), "-", method.as_str(), &path);
            e.status = Some(404);
            e.client_addr = Some(peer.to_string());
            shared.audit.emit(e);
            return Ok(json_status(
                StatusCode::NOT_FOUND,
                "no such broker upstream",
            ));
        }
    };
    let up_name = up.name.clone();

    let (uri, headers) = match router::build_outbound(up, &rest, query.as_deref(), req.headers()) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::debug!(%err, "broker outbound build failed");
            let mut e =
                AuditEvent::http_request(&session_id(peer), &up_name, method.as_str(), &path);
            e.status = Some(502);
            e.client_addr = Some(peer.to_string());
            shared.audit.emit(e);
            return Ok(json_status(StatusCode::BAD_GATEWAY, "bad upstream request"));
        }
    };

    // Meter the request body as it streams upstream.
    let req_counter = Arc::new(AtomicU64::new(0));
    let (mut parts, incoming) = req.into_parts();
    parts.uri = uri;
    parts.headers = headers;
    let metered_req_body = MeteredBody::new(incoming, req_counter.clone()).boxed();
    let outbound = Request::from_parts(parts, metered_req_body);

    let upstream_resp = match shared.client.request(outbound).await {
        Ok(r) => r,
        Err(err) => {
            tracing::debug!(%err, upstream = %up_name, "broker upstream request failed");
            let mut e =
                AuditEvent::http_request(&session_id(peer), &up_name, method.as_str(), &path);
            e.status = Some(502);
            e.duration_ms = Some(started.elapsed().as_millis() as u64);
            e.client_addr = Some(peer.to_string());
            shared.audit.emit(e);
            return Ok(json_status(
                StatusCode::BAD_GATEWAY,
                "upstream request failed",
            ));
        }
    };

    // Meter the response body; emit the audit row when it finishes (or drops).
    let status = upstream_resp.status();
    let resp_counter = Arc::new(AtomicU64::new(0));
    let audit = shared.audit.clone();
    let session = session_id(peer);
    let peer_s = peer.to_string();
    let method_s = method.as_str().to_string();
    let path_s = path.clone();
    let req_counter_for_end = req_counter.clone();
    let resp_counter_for_end = resp_counter.clone();
    let on_end: Box<dyn FnOnce() + Send> = Box::new(move || {
        let mut e = AuditEvent::http_request(&session, &up_name, &method_s, &path_s);
        e.status = Some(status.as_u16());
        e.req_bytes = Some(req_counter_for_end.load(Ordering::Relaxed));
        e.resp_bytes = Some(resp_counter_for_end.load(Ordering::Relaxed));
        e.duration_ms = Some(started.elapsed().as_millis() as u64);
        e.client_addr = Some(peer_s);
        audit.emit(e);
    });

    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let metered = MeteredBody::with_on_end(resp_body, resp_counter, on_end).boxed();
    Ok(Response::from_parts(resp_parts, metered))
}

/// Per-request session id derived from the peer; the broker has no long-lived
/// session state, so the peer address is a sufficient correlator in the log.
fn session_id(peer: SocketAddr) -> String {
    format!("broker-{peer}")
}
