//! Upstream Redis connection: TCP/TLS transport, ACL-era (Redis 6+) `AUTH`,
//! `SELECT`, and the buffered request/reply primitive used only for
//! preflight and connection setup — never the data path, which streams
//! frames without buffering full values.

use crate::config::{SslMode, UpstreamConfig};
use crate::errors::AgentShieldrError;
use crate::net::{wrap_tls, BoxedStream};
use crate::redis::wire;
use anyhow::{bail, Context, Result};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

pub struct UpstreamConn {
    pub rd: wire::RespReader<ReadHalf<BoxedStream>>,
    pub wr: WriteHalf<BoxedStream>,
}

impl UpstreamConn {
    /// Buffered request/reply — preflight + connection setup (AUTH/SELECT)
    /// only, never the data path: it holds the whole reply value in memory
    /// (bounded by `wire::MAX_BUFFERED_BULK`/`MAX_DEPTH`), unlike the
    /// streaming relay used for real client traffic.
    pub async fn command(&mut self, args: &[&[u8]]) -> Result<wire::RespValue> {
        let owned: Vec<Vec<u8>> = args.iter().map(|a| a.to_vec()).collect();
        let bytes = wire::encode_command(&owned);
        self.wr
            .write_all(&bytes)
            .await
            .context("writing upstream command")?;
        self.wr.flush().await.context("flushing upstream command")?;
        self.rd.read_value().await.context("reading upstream reply")
    }
}

/// TCP → optional TLS → AUTH (iff password set) → SELECT (iff db != "0").
/// Every await is wrapped in `timeout` so a hung upstream cannot hang
/// startup.
pub async fn connect(cfg: &UpstreamConfig, timeout: Duration) -> Result<UpstreamConn> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((cfg.host.as_str(), cfg.port)))
        .await
        .context("connecting to upstream timed out")?
        .with_context(|| format!("connecting to {}:{}", cfg.host, cfg.port))?;
    tcp.set_nodelay(true)?;

    // Redis has no protocol-level STARTTLS — TLS wraps from byte 0.
    let stream: BoxedStream = match cfg.sslmode {
        SslMode::Disable => Box::new(tcp),
        mode => tokio::time::timeout(timeout, wrap_tls(tcp, &cfg.host, mode))
            .await
            .context("upstream TLS handshake timed out")??,
    };
    let (rd, wr) = tokio::io::split(stream);
    let mut conn = UpstreamConn {
        rd: wire::RespReader::new(rd),
        wr,
    };

    if !cfg.password.is_empty() {
        // Always the ACL-era (Redis 6+) two-argument form. No fallback to
        // legacy one-argument AUTH — an upstream that rejects this with
        // "wrong number of arguments" is a pre-6 server, which agent-shieldr
        // does not support.
        let reply = tokio::time::timeout(
            timeout,
            conn.command(&[b"AUTH", cfg.user.as_bytes(), cfg.password.as_bytes()]),
        )
        .await
        .context("upstream AUTH timed out")??;
        match reply {
            wire::RespValue::Simple(ref s) if s == b"OK" => {}
            wire::RespValue::Error(e) => {
                let msg = String::from_utf8_lossy(&e).into_owned();
                if msg
                    .to_ascii_lowercase()
                    .contains("wrong number of arguments")
                {
                    bail!(AgentShieldrError::UpstreamAuth(format!(
                        "AUTH rejected ({msg}) — the server may be pre-Redis-6 and not \
                         support ACL-era two-argument AUTH, which agent-shieldr requires"
                    )));
                }
                bail!(AgentShieldrError::UpstreamAuth(format!(
                    "AUTH failed ({msg}) — check the configured user/password"
                )));
            }
            other => bail!(AgentShieldrError::UpstreamAuth(format!(
                "AUTH returned an unexpected reply ({other:?}) — check the configured \
                 user/password"
            ))),
        }
    }

    if cfg.database != "0" {
        let reply =
            tokio::time::timeout(timeout, conn.command(&[b"SELECT", cfg.database.as_bytes()]))
                .await
                .context("upstream SELECT timed out")??;
        match reply {
            wire::RespValue::Simple(ref s) if s == b"OK" => {}
            wire::RespValue::Error(e) => bail!(
                "SELECT {} failed ({}) — check the configured database index",
                cfg.database,
                String::from_utf8_lossy(&e)
            ),
            other => bail!(
                "SELECT {} returned an unexpected reply ({other:?})",
                cfg.database
            ),
        }
    }

    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn command_frames_and_parses() {
        let (client, mut server) = tokio::io::duplex(4096);
        let boxed: crate::net::BoxedStream = Box::new(client);
        let (rd, wr) = tokio::io::split(boxed);
        let mut conn = UpstreamConn {
            rd: wire::RespReader::new(rd),
            wr,
        };
        let t = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = vec![0u8; 64];
            let n = server.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"*1\r\n$4\r\nPING\r\n");
            server.write_all(b"+PONG\r\n").await.unwrap();
        });
        let v = conn.command(&[b"PING"]).await.unwrap();
        assert_eq!(v, wire::RespValue::Simple(b"PONG".to_vec()));
        t.await.unwrap();
    }

    #[tokio::test]
    async fn command_surfaces_error_value_as_ok_result() {
        // Errors are protocol values here, not Rust errors — the caller
        // (AUTH/SELECT handling in `connect`, or a future session layer)
        // decides what an Error reply means.
        let (client, mut server) = tokio::io::duplex(4096);
        let boxed: crate::net::BoxedStream = Box::new(client);
        let (rd, wr) = tokio::io::split(boxed);
        let mut conn = UpstreamConn {
            rd: wire::RespReader::new(rd),
            wr,
        };
        let t = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = vec![0u8; 64];
            let n = server.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"*1\r\n$4\r\nPING\r\n");
            server.write_all(b"-ERR bad thing\r\n").await.unwrap();
        });
        let v = conn.command(&[b"PING"]).await.unwrap();
        assert_eq!(v, wire::RespValue::Error(b"ERR bad thing".to_vec()));
        t.await.unwrap();
    }

    #[tokio::test]
    async fn connect_respects_timeout_on_hung_upstream() {
        // A listener that accepts and reads whatever the client sends (the
        // AUTH command) but never replies — `connect` must not hang past
        // its timeout.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 256];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue, // swallow, never respond
                }
            }
        });
        let cfg = UpstreamConfig {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            user: "default".to_string(),
            password: "secret".to_string(),
            database: "0".to_string(),
            auth_database: None,
            sslmode: SslMode::Disable,
        };
        let result = connect(&cfg, Duration::from_millis(50)).await;
        assert!(result.is_err(), "expected connect to time out");
    }
}
