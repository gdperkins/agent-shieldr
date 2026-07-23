//! Upstream connection: TCP + optional TLS (rustls), SCRAM-SHA-256 / md5 /
//! cleartext auth, guard `SET`s, simple-query helper, and cancel forwarding.

use super::{format_error_payload, read_cstr, read_untagged, BoxedStream, Frame, FrameReader};
use crate::config::{SslMode, UpstreamConfig};
use crate::errors::AgentShieldrError;
use anyhow::{bail, Context, Result};
use bytes::{Buf, Bytes, BytesMut};
use postgres_protocol::authentication;
use postgres_protocol::authentication::sasl::{ChannelBinding, ScramSha256};
use postgres_protocol::message::frontend;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

pub struct Upstream {
    pub reader: FrameReader<ReadHalf<BoxedStream>>,
    pub writer: WriteHalf<BoxedStream>,
    /// ParameterStatus values collected during startup, replayed to clients.
    pub parameters: Vec<(String, String)>,
    pub backend_pid: i32,
    pub backend_key: i32,
}

/// The guard statements applied on connect and re-applied after DISCARD ALL.
/// Layer 2 of read-only enforcement lives here.
pub fn guard_sql(timeout: Duration) -> String {
    format!(
        "SET default_transaction_read_only = on; SET statement_timeout = {};",
        timeout.as_millis()
    )
}

pub async fn connect(cfg: &UpstreamConfig) -> Result<Upstream> {
    let stream = open_stream(cfg).await?;
    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half);

    // StartupMessage
    let mut buf = BytesMut::new();
    frontend::startup_message(
        [
            ("user", cfg.user.as_str()),
            ("database", cfg.database.as_str()),
            ("application_name", "agent-shieldr"),
        ],
        &mut buf,
    )?;
    writer.write_all(&buf).await?;
    writer.flush().await?;

    // Authentication loop
    let mut scram: Option<ScramSha256> = None;
    loop {
        let frame = match reader.next_frame().await? {
            Some(f) => f,
            None => bail!(AgentShieldrError::UpstreamProtocol(
                "connection closed during authentication".into()
            )),
        };
        match frame.tag {
            b'R' => {
                let mut p = frame.payload.clone();
                if p.remaining() < 4 {
                    bail!(AgentShieldrError::UpstreamProtocol(
                        "short auth message".into()
                    ));
                }
                let code = p.get_i32();
                match code {
                    0 => break, // AuthenticationOk
                    3 => {
                        let mut out = BytesMut::new();
                        frontend::password_message(cfg.password.as_bytes(), &mut out)?;
                        writer.write_all(&out).await?;
                        writer.flush().await?;
                    }
                    5 => {
                        if p.remaining() < 4 {
                            bail!(AgentShieldrError::UpstreamProtocol("short md5 salt".into()));
                        }
                        let mut salt = [0u8; 4];
                        p.copy_to_slice(&mut salt);
                        let hashed = authentication::md5_hash(
                            cfg.user.as_bytes(),
                            cfg.password.as_bytes(),
                            salt,
                        );
                        let mut out = BytesMut::new();
                        frontend::password_message(hashed.as_bytes(), &mut out)?;
                        writer.write_all(&out).await?;
                        writer.flush().await?;
                    }
                    10 => {
                        // AuthenticationSASL: NUL-separated mechanism list
                        let mut mechanisms = Vec::new();
                        while p.has_remaining() && p.chunk()[0] != 0 {
                            mechanisms.push(read_cstr(&mut p)?);
                        }
                        if !mechanisms.iter().any(|m| m == "SCRAM-SHA-256") {
                            bail!(AgentShieldrError::UpstreamAuth(format!(
                                "server offers {mechanisms:?}, only SCRAM-SHA-256 is supported"
                            )));
                        }
                        let s = ScramSha256::new(
                            cfg.password.as_bytes(),
                            ChannelBinding::unsupported(),
                        );
                        let mut out = BytesMut::new();
                        frontend::sasl_initial_response("SCRAM-SHA-256", s.message(), &mut out)?;
                        writer.write_all(&out).await?;
                        writer.flush().await?;
                        scram = Some(s);
                    }
                    11 => {
                        let s = scram.as_mut().ok_or_else(|| {
                            AgentShieldrError::UpstreamProtocol("SASLContinue before SASL".into())
                        })?;
                        s.update(&frame.payload[4..])
                            .map_err(|e| AgentShieldrError::UpstreamAuth(e.to_string()))?;
                        let mut out = BytesMut::new();
                        frontend::sasl_response(s.message(), &mut out)?;
                        writer.write_all(&out).await?;
                        writer.flush().await?;
                    }
                    12 => {
                        let s = scram.as_mut().ok_or_else(|| {
                            AgentShieldrError::UpstreamProtocol("SASLFinal before SASL".into())
                        })?;
                        s.finish(&frame.payload[4..])
                            .map_err(|e| AgentShieldrError::UpstreamAuth(e.to_string()))?;
                    }
                    other => bail!(AgentShieldrError::UpstreamAuth(format!(
                        "unsupported authentication method {other}"
                    ))),
                }
            }
            b'E' => bail!(AgentShieldrError::UpstreamAuth(format_error_payload(
                &frame.payload
            ))),
            b'N' | b'S' => {} // NoticeResponse / ParameterStatus during startup
            other => bail!(AgentShieldrError::UpstreamProtocol(format!(
                "unexpected message {:?} during authentication",
                other as char
            ))),
        }
    }

    // Collect ParameterStatus + BackendKeyData until ReadyForQuery.
    let mut parameters = Vec::new();
    let mut backend_pid = 0;
    let mut backend_key = 0;
    loop {
        let frame = match reader.next_frame().await? {
            Some(f) => f,
            None => bail!(AgentShieldrError::UpstreamProtocol(
                "connection closed during startup".into()
            )),
        };
        match frame.tag {
            b'S' => {
                let mut p = frame.payload.clone();
                let k = read_cstr(&mut p)?;
                let v = read_cstr(&mut p)?;
                parameters.push((k, v));
            }
            b'K' => {
                let mut p = frame.payload.clone();
                if p.remaining() < 8 {
                    bail!(AgentShieldrError::UpstreamProtocol(
                        "short BackendKeyData".into()
                    ));
                }
                backend_pid = p.get_i32();
                backend_key = p.get_i32();
            }
            b'Z' => break,
            b'N' => {}
            b'E' => bail!(AgentShieldrError::UpstreamProtocol(format_error_payload(
                &frame.payload
            ))),
            other => bail!(AgentShieldrError::UpstreamProtocol(format!(
                "unexpected message {:?} during startup",
                other as char
            ))),
        }
    }

    Ok(Upstream {
        reader,
        writer,
        parameters,
        backend_pid,
        backend_key,
    })
}

impl Upstream {
    /// Runs a simple-protocol query, returning text-format rows. Used only
    /// for agent-shieldr's own control statements (guard SETs, catalog snapshot),
    /// never for agent traffic.
    pub async fn simple_query(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>> {
        let mut buf = BytesMut::new();
        frontend::query(sql, &mut buf)?;
        self.writer.write_all(&buf).await?;
        self.writer.flush().await?;

        let mut rows = Vec::new();
        let mut error: Option<String> = None;
        loop {
            let frame = match self.reader.next_frame().await? {
                Some(f) => f,
                None => bail!(AgentShieldrError::UpstreamProtocol(
                    "connection closed during query".into()
                )),
            };
            match frame.tag {
                b'D' => {
                    let mut p = frame.payload.clone();
                    let nfields = p.get_i16();
                    let mut row = Vec::with_capacity(nfields as usize);
                    for _ in 0..nfields {
                        let len = p.get_i32();
                        if len < 0 {
                            row.push(None);
                        } else {
                            let mut v = vec![0u8; len as usize];
                            p.copy_to_slice(&mut v);
                            row.push(Some(String::from_utf8_lossy(&v).into_owned()));
                        }
                    }
                    rows.push(row);
                }
                b'E' => error = Some(format_error_payload(&frame.payload)),
                b'Z' => break,
                _ => {} // RowDescription, CommandComplete, notices, ...
            }
        }
        match error {
            Some(e) => bail!(AgentShieldrError::UpstreamProtocol(format!(
                "control query failed: {e}"
            ))),
            None => Ok(rows),
        }
    }

    /// Applies the read-only + timeout guards (layer 2). Called on connect
    /// and re-applied after DISCARD ALL.
    pub async fn apply_guards(&mut self, timeout: Duration) -> Result<()> {
        self.simple_query(&guard_sql(timeout))
            .await
            .context("applying session guards")?;
        Ok(())
    }

    /// Confirms the read-only guard actually persisted — the per-session
    /// safety net against transaction-mode pooling that appeared after the
    /// startup preflight (or evaded it). Runs as its own statement so a
    /// pooler reassignment between apply_guards and here is observable.
    pub async fn verify_guards(&mut self) -> Result<()> {
        let rows = self
            .simple_query("SELECT current_setting('default_transaction_read_only')")
            .await
            .context("guard read-back query")?;
        let got = rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| v.as_deref());
        if got != Some("on") {
            bail!(AgentShieldrError::TransactionPooling(format!(
                "read-only guard did not persist (default_transaction_read_only = {:?}); \
                 transaction-mode pooling suspected. Use a direct connection or \
                 session-mode pooling — for Supabase, port 5432 instead of 6543.",
                got.unwrap_or("<missing>")
            )));
        }
        Ok(())
    }

    /// Forwards a raw frame upstream.
    pub async fn send_frame(&mut self, frame: &Frame) -> Result<()> {
        let bytes = frame.to_bytes();
        self.writer.write_all(&bytes).await?;
        self.writer.flush().await?;
        Ok(())
    }
}

/// Opens a TCP connection to the upstream and performs the SSLRequest dance
/// according to sslmode.
async fn open_stream(cfg: &UpstreamConfig) -> Result<BoxedStream> {
    let tcp = TcpStream::connect((cfg.host.as_str(), cfg.port))
        .await
        .with_context(|| format!("connecting to {}:{}", cfg.host, cfg.port))?;
    tcp.set_nodelay(true)?;

    if cfg.sslmode == SslMode::Disable {
        return Ok(Box::new(tcp));
    }

    let mut tcp = tcp;
    let mut buf = BytesMut::new();
    frontend::ssl_request(&mut buf);
    tcp.write_all(&buf).await?;
    tcp.flush().await?;
    let mut answer = [0u8; 1];
    tcp.read_exact(&mut answer).await?;
    match answer[0] {
        b'S' => crate::net::wrap_tls(tcp, &cfg.host, cfg.sslmode).await,
        b'N' => {
            if cfg.sslmode == SslMode::Prefer {
                Ok(Box::new(tcp))
            } else {
                bail!(AgentShieldrError::UpstreamProtocol(
                    "server refused TLS but sslmode requires it".into()
                ))
            }
        }
        other => bail!(AgentShieldrError::UpstreamProtocol(format!(
            "unexpected SSLRequest response {other:#x}"
        ))),
    }
}

/// Sends a CancelRequest to the upstream over a fresh connection using the
/// upstream's real cancel key. Used both for client-initiated cancels and for
/// agent-shieldr's own row-cap cancels.
pub async fn send_cancel(cfg: &UpstreamConfig, pid: i32, key: i32) -> Result<()> {
    let mut stream = open_stream(cfg).await?;
    let mut buf = BytesMut::new();
    frontend::cancel_request(pid, key, &mut buf);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    // Server closes the connection without a reply.
    let _ = stream.shutdown().await;
    Ok(())
}

/// Reads the payload of a startup-style message and dispatches on its code.
pub enum StartupKind {
    Ssl,
    GssEnc,
    Cancel { pid: i32, key: i32 },
    Startup { params: Vec<(String, String)> },
}

pub fn classify_startup(payload: &Bytes) -> Result<StartupKind> {
    let mut p = payload.clone();
    if p.remaining() < 4 {
        bail!("short startup message");
    }
    let code = p.get_i32();
    match code {
        80877103 => Ok(StartupKind::Ssl),
        80877104 => Ok(StartupKind::GssEnc),
        80877102 => {
            if p.remaining() < 8 {
                bail!("short CancelRequest");
            }
            Ok(StartupKind::Cancel {
                pid: p.get_i32(),
                key: p.get_i32(),
            })
        }
        196608 => {
            let mut params = Vec::new();
            while p.has_remaining() && p.chunk()[0] != 0 {
                let k = read_cstr(&mut p)?;
                let v = read_cstr(&mut p)?;
                params.push((k, v));
            }
            Ok(StartupKind::Startup { params })
        }
        other => bail!("unsupported protocol version/code {other}"),
    }
}

pub async fn read_untagged_from<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<Bytes>> {
    read_untagged(r).await
}
