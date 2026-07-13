//! Listener, connection lifecycle, and wire-frame primitives shared by the
//! client-facing and upstream-facing sides.

pub mod client_side;
pub mod preflight;
pub mod session;
pub mod upstream;

use crate::audit::AuditHandle;
use crate::config::Settings;
use crate::pg::masking::catalog::SharedCatalog;
use crate::pg::policy::PolicyEngine;
use anyhow::{bail, Context, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

/// Upper bound on a single wire message. Postgres itself limits messages to
/// 1GB; anything bigger is a framing error, not a legitimate message.
const MAX_FRAME_LEN: usize = 1 << 30;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxedStream = Box<dyn AsyncStream>;

/// One tagged protocol message: `tag` byte + payload (length word stripped).
#[derive(Debug, Clone)]
pub struct Frame {
    pub tag: u8,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(tag: u8, payload: impl Into<Bytes>) -> Frame {
        Frame {
            tag,
            payload: payload.into(),
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.reserve(5 + self.payload.len());
        out.put_u8(self.tag);
        out.put_i32(self.payload.len() as i32 + 4);
        out.put_slice(&self.payload);
    }

    pub fn to_bytes(&self) -> Bytes {
        let mut b = BytesMut::with_capacity(5 + self.payload.len());
        self.encode(&mut b);
        b.freeze()
    }
}

/// Buffered reader that yields complete tagged frames.
pub struct FrameReader<R> {
    inner: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> FrameReader<R> {
        FrameReader {
            inner,
            buf: BytesMut::with_capacity(16 * 1024),
        }
    }

    /// Reads the next frame. `Ok(None)` on clean EOF at a frame boundary.
    pub async fn next_frame(&mut self) -> Result<Option<Frame>> {
        loop {
            if self.buf.len() >= 5 {
                let len = i32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]);
                if len < 4 || (len as usize) > MAX_FRAME_LEN {
                    bail!("invalid frame length {len}");
                }
                let total = 1 + len as usize;
                if self.buf.len() >= total {
                    let mut frame = self.buf.split_to(total);
                    let tag = frame[0];
                    frame.advance(5);
                    return Ok(Some(Frame {
                        tag,
                        payload: frame.freeze(),
                    }));
                }
            }
            let n = self.inner.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!("connection closed mid-frame");
            }
        }
    }
}

/// Reads one *untagged* startup-style message (used before auth on both
/// sides): 4-byte length, then payload. Returns `None` on clean EOF.
pub async fn read_untagged<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Bytes>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = i32::from_be_bytes(len_buf);
    if !(4..=10_000_000).contains(&len) {
        bail!("invalid startup message length {len}");
    }
    let mut payload = vec![0u8; len as usize - 4];
    r.read_exact(&mut payload).await?;
    Ok(Some(Bytes::from(payload)))
}

pub async fn write_all<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> Result<()> {
    w.write_all(bytes).await?;
    w.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Message builders (backend-side messages we synthesize toward the client)
// ---------------------------------------------------------------------------

pub fn build_error_response(sqlstate: &str, message: &str, detail: Option<&str>) -> Bytes {
    let mut payload = BytesMut::new();
    for (code, value) in [
        (b'S', "ERROR"),
        (b'V', "ERROR"),
        (b'C', sqlstate),
        (b'M', message),
    ] {
        payload.put_u8(code);
        payload.put_slice(value.as_bytes());
        payload.put_u8(0);
    }
    if let Some(d) = detail {
        payload.put_u8(b'D');
        payload.put_slice(d.as_bytes());
        payload.put_u8(0);
    }
    payload.put_u8(0);
    Frame::new(b'E', payload.freeze()).to_bytes()
}

pub fn build_ready_for_query(status: u8) -> Bytes {
    Frame::new(b'Z', Bytes::copy_from_slice(&[status])).to_bytes()
}

pub fn build_auth_ok() -> Bytes {
    Frame::new(b'R', Bytes::copy_from_slice(&0i32.to_be_bytes())).to_bytes()
}

pub fn build_parameter_status(key: &str, value: &str) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_slice(key.as_bytes());
    payload.put_u8(0);
    payload.put_slice(value.as_bytes());
    payload.put_u8(0);
    Frame::new(b'S', payload.freeze()).to_bytes()
}

pub fn build_backend_key_data(pid: i32, key: i32) -> Bytes {
    let mut payload = BytesMut::with_capacity(8);
    payload.put_i32(pid);
    payload.put_i32(key);
    Frame::new(b'K', payload.freeze()).to_bytes()
}

/// Renders an upstream ErrorResponse payload into "SEVERITY: message" form.
pub fn format_error_payload(payload: &[u8]) -> String {
    let mut severity = String::new();
    let mut code = String::new();
    let mut message = String::new();
    let mut i = 0;
    while i < payload.len() && payload[i] != 0 {
        let field = payload[i];
        i += 1;
        let start = i;
        while i < payload.len() && payload[i] != 0 {
            i += 1;
        }
        let value = String::from_utf8_lossy(&payload[start..i]).to_string();
        i += 1;
        match field {
            b'S' => severity = value,
            b'C' => code = value,
            b'M' => message = value,
            _ => {}
        }
    }
    format!("{severity}: {message} (SQLSTATE {code})")
}

/// Reads a NUL-terminated string from `buf`, advancing past the terminator.
pub fn read_cstr(buf: &mut impl Buf) -> Result<String> {
    let mut out = Vec::new();
    loop {
        if !buf.has_remaining() {
            bail!("unterminated string in message");
        }
        let b = buf.get_u8();
        if b == 0 {
            break;
        }
        out.push(b);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

// ---------------------------------------------------------------------------
// Shared per-proxy state + listener
// ---------------------------------------------------------------------------

pub struct CancelTarget {
    pub upstream: crate::config::UpstreamConfig,
    pub pid: i32,
    pub key: i32,
}

pub struct Shared {
    pub settings: Settings,
    pub policy: PolicyEngine,
    pub audit: AuditHandle,
    pub catalog: SharedCatalog,
    /// Maps the fake (pid, key) we hand each client to the upstream's real
    /// cancel credentials.
    pub cancel_map: Mutex<HashMap<(i32, i32), CancelTarget>>,
}

pub struct Proxy {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl Proxy {
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy> {
        // Refuse transaction-mode pooling before serving a single client:
        // layer 2 (default_transaction_read_only) cannot be enforced there.
        // Side effect: the upstream must be reachable at startup, which
        // surfaces misconfiguration immediately (see DECISIONS.md).
        preflight::ensure_session_safe(&settings.upstream, settings.probe_iterations)
            .await
            .context("upstream preflight")?;
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding {}", settings.listen))?;
        let policy = PolicyEngine::new(&settings);
        let shared = Arc::new(Shared {
            policy,
            audit,
            catalog: SharedCatalog::default(),
            cancel_map: Mutex::new(HashMap::new()),
            settings,
        });
        Ok(Proxy { listener, shared })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub fn shared(&self) -> Arc<Shared> {
        self.shared.clone()
    }

    /// Accepts connections until the listener fails fatally. Equivalent to
    /// `run_until` with a future that never resolves.
    pub async fn run(self) -> Result<()> {
        self.run_until(std::future::pending::<()>()).await
    }

    /// Accepts connections until `shutdown` resolves, then stops accepting and
    /// returns. In-flight connections are left to finish on their own tasks.
    pub async fn run_until(self, shutdown: impl std::future::Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok((socket, peer)) => {
                        let shared = self.shared.clone();
                        tokio::spawn(async move {
                            if let Err(e) = client_side::serve_connection(socket, peer, shared).await
                            {
                                tracing::debug!(%peer, error = %e, "connection ended with error");
                            }
                        });
                    }
                    Err(e) => {
                        // A per-connection accept error (EMFILE/ENFILE from fd
                        // exhaustion, ECONNABORTED, ...) must not tear down the
                        // whole proxy. Log it, pause briefly to avoid a hot spin
                        // on a persistent error, and keep serving.
                        tracing::warn!(error = %e, "accept failed; continuing to listen");
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                },
                _ = &mut shutdown => {
                    tracing::info!("shutdown signal received; no longer accepting connections");
                    return Ok(());
                }
            }
        }
    }
}
