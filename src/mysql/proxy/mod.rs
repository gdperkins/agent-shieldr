//! MySQL engine: listener, connection lifecycle, capability policy.

pub mod client_side;
pub mod preflight;
pub mod session;
pub mod upstream;

use crate::audit::{AuditEvent, AuditHandle};
use crate::config::Settings;
use crate::mysql::columns::MySqlCatalog;
use anyhow::{Context, Result};
use mysql_common::constants::CapabilityFlags;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

/// Everything agent-shieldr is willing to speak, on either side. Both connections
/// are pinned to (client ∩ upstream ∩ this), so resultset frames stream
/// through without re-framing. Deliberately excluded — never advertised,
/// never requested (see spec §"Wire protocol & auth" and DECISIONS.md):
/// MULTI_STATEMENTS (protocol-level `SELECT 1; DROP ...` bypass),
/// LOCAL_FILES (client-file exfiltration), COMPRESS, SSL (client side is
/// loopback plaintext), DEPRECATE_EOF (M1 pins classic EOF framing so the
/// relay state machine has exactly one shape), QUERY_ATTRIBUTES (changes
/// COM_QUERY layout), SESSION_TRACK (changes OK layout), CONNECT_ATTRS.
pub fn proxy_caps() -> CapabilityFlags {
    CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB
        | CapabilityFlags::CLIENT_TRANSACTIONS
        | CapabilityFlags::CLIENT_FOUND_ROWS
        | CapabilityFlags::CLIENT_IGNORE_SPACE
        | CapabilityFlags::CLIENT_MULTI_RESULTS
        | CapabilityFlags::CLIENT_PS_MULTI_RESULTS
}

/// The upstream must offer at least these or agent-shieldr refuses at preflight.
pub fn required_caps() -> CapabilityFlags {
    CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB
}

pub struct Shared {
    pub settings: Settings,
    pub audit: AuditHandle,
    /// Snapshotted at preflight; drives the client-side capability
    /// advertisement and flavor-specific guard SQL.
    pub server: upstream::ServerInfo,
    /// Relation/view snapshot for mask resolution. Populated on the first
    /// client connection when masks are configured; refreshed per-session
    /// (once) when a resultset references a post-snapshot relation.
    pub catalog: MySqlCatalog,
    /// Synthetic client connection id (HandshakeV10) → real upstream thread
    /// id, for KILL QUERY translation. Registered per connection, removed on
    /// disconnect (RAII).
    pub cancel_map: std::sync::Mutex<std::collections::HashMap<u32, u32>>,
}

/// Removes a cancel-map entry when the connection ends, whatever the exit
/// path (clean QUIT, teardown, guard failure after registration).
pub(crate) struct CancelRegistration {
    shared: Arc<Shared>,
    client_id: u32,
}

impl CancelRegistration {
    pub(crate) fn register(shared: &Arc<Shared>, client_id: u32, upstream_thread: u32) -> Self {
        shared
            .cancel_map
            .lock()
            .expect("cancel_map poisoned")
            .insert(client_id, upstream_thread);
        CancelRegistration {
            shared: shared.clone(),
            client_id,
        }
    }
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        self.shared
            .cancel_map
            .lock()
            .expect("cancel_map poisoned")
            .remove(&self.client_id);
    }
}

/// Applies then read-back-verifies the layer-2 session guards, auditing
/// either failure. Used at connection setup and after COM_RESET_CONNECTION
/// (which wipes session variables upstream). Failure means the session must
/// not serve — callers propagate the error.
pub(crate) async fn setup_guards(
    up: &mut upstream::Upstream,
    shared: &Shared,
    session_id: &str,
    client_addr: Option<&str>,
) -> Result<()> {
    let emit = |event: &str, e: &anyhow::Error| {
        let mut ev = AuditEvent::base(session_id, event);
        ev.client_addr = client_addr.map(str::to_string);
        ev.reason = Some(format!("{e:#}"));
        ev.engine = Some(shared.server.flavor.as_str().into());
        shared.audit.emit(ev);
    };
    if let Err(e) = up.apply_guards(shared.settings.timeout).await {
        emit("guard_apply_failed", &e);
        return Err(e.context("applying session guards"));
    }
    if let Err(e) = up.verify_guards().await {
        emit("guard_verification_failed", &e);
        return Err(e.context("verifying session guards"));
    }
    Ok(())
}

/// Snapshots the relation universe + view definitions for mask resolution.
/// Runs only between commands (or before the session starts) — the classic
/// protocol is strictly request-response, so the upstream is idle here.
pub(crate) async fn populate_catalog(
    up: &mut upstream::Upstream,
    catalog: &MySqlCatalog,
) -> Result<()> {
    let tables = up.query_rows(crate::mysql::columns::TABLES_SQL).await?;
    let views = up.query_rows(crate::mysql::columns::VIEWS_SQL).await?;
    catalog.install(&tables, &views);
    Ok(())
}

pub struct Proxy {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl Proxy {
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy> {
        let server = preflight::snapshot(
            &settings.upstream,
            settings.timeout,
            settings.probe_iterations,
        )
        .await
        .context("upstream preflight")?;
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding {}", settings.listen))?;
        let shared = Arc::new(Shared {
            settings,
            audit,
            server,
            catalog: MySqlCatalog::default(),
            cancel_map: std::sync::Mutex::new(std::collections::HashMap::new()),
        });
        Ok(Proxy { listener, shared })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        self.run_until(std::future::pending::<()>()).await
    }

    pub async fn run_until(self, shutdown: impl std::future::Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok((socket, peer)) => {
                        let shared = self.shared.clone();
                        tokio::spawn(async move {
                            if let Err(e) = client_side::serve_connection(socket, peer, shared).await {
                                tracing::debug!(%peer, error = %e, "connection ended with error");
                            }
                        });
                    }
                    Err(e) => {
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

#[cfg(test)]
mod tests {
    use super::upstream::{Flavor, ServerInfo, Upstream};
    use super::{setup_guards, Shared};
    use crate::audit::{spawn_writer, AuditEvent};
    use crate::config::{Engine, Settings, SslMode, UpstreamConfig};
    use crate::mysql::packets::{PacketReader, PacketWriter};
    use crate::net::BoxedStream;
    use mysql_common::constants::CapabilityFlags;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn test_shared(audit: crate::audit::AuditHandle) -> Shared {
        Shared {
            settings: Settings {
                engine: Engine::MySql,
                upstream: UpstreamConfig {
                    host: "127.0.0.1".into(),
                    port: 3306,
                    user: "u".into(),
                    password: "p".into(),
                    database: "d".into(),
                    auth_database: None,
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
            },
            audit,
            server: ServerInfo {
                version: "8.0-test".into(),
                flavor: Flavor::MySql,
                capabilities: CapabilityFlags::CLIENT_PROTOCOL_41,
            },
            catalog: crate::mysql::columns::MySqlCatalog::default(),
            cancel_map: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn test_upstream(mine: DuplexStream) -> Upstream {
        let (r, w) = tokio::io::split(Box::new(mine) as BoxedStream);
        Upstream {
            reader: PacketReader::new(r),
            writer: PacketWriter::new(w),
            info: ServerInfo {
                version: "8.0-test".into(),
                flavor: Flavor::MySql,
                capabilities: CapabilityFlags::CLIENT_PROTOCOL_41,
            },
            thread_id: 1,
            effective_caps: CapabilityFlags::CLIENT_PROTOCOL_41,
        }
    }

    fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
        v.push(seq);
        v.extend_from_slice(payload);
        v
    }

    /// Reads one command off the scripted upstream side (header + payload).
    async fn read_command(s: &mut DuplexStream) -> Vec<u8> {
        let mut header = [0u8; 4];
        s.read_exact(&mut header).await.unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        payload
    }

    async fn events(path: &std::path::Path, audit: &crate::audit::AuditHandle) -> Vec<AuditEvent> {
        audit.flush().await;
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn failed_guard_apply_is_audited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = spawn_writer(&path).await.unwrap();
        let shared = test_shared(audit.clone());
        let (mine, mut theirs) = tokio::io::duplex(1 << 16);
        let mut up = test_upstream(mine);

        let script = tokio::spawn(async move {
            let cmd = read_command(&mut theirs).await;
            assert_eq!(cmd[0], 0x03, "guard must arrive as COM_QUERY");
            assert!(String::from_utf8_lossy(&cmd[1..]).contains("transaction_read_only"));
            // ERR: e.g. the variable does not exist on this server.
            let err = crate::mysql::packets::build_err(1193, "HY000", "unknown system variable");
            theirs.write_all(&packet(1, &err)).await.unwrap();
        });

        let result = setup_guards(&mut up, &shared, "sess-1", Some("127.0.0.1:9")).await;
        script.await.unwrap();
        assert!(result.is_err(), "guard apply failure must propagate");

        let evs = events(&path, &audit).await;
        let ev = evs
            .iter()
            .find(|e| e.event == "guard_apply_failed")
            .expect("guard_apply_failed audit event");
        assert_eq!(ev.engine.as_deref(), Some("mysql"));
        assert_eq!(ev.client_addr.as_deref(), Some("127.0.0.1:9"));
        assert!(ev
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("unknown system variable"));
    }

    #[tokio::test]
    async fn failed_guard_readback_is_audited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = spawn_writer(&path).await.unwrap();
        let shared = test_shared(audit.clone());
        let (mine, mut theirs) = tokio::io::duplex(1 << 16);
        let mut up = test_upstream(mine);

        let script = tokio::spawn(async move {
            // Guard SET succeeds…
            let _ = read_command(&mut theirs).await;
            theirs
                .write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
                .await
                .unwrap();
            // …but the read-back says read-only did NOT stick ("0").
            let _ = read_command(&mut theirs).await;
            // Text resultset: 2 columns, 2 dummy coldefs, EOF, one row, EOF.
            theirs.write_all(&packet(1, &[0x02])).await.unwrap();
            theirs
                .write_all(&packet(2, &[0x03, b'd', b'e', b'f']))
                .await
                .unwrap();
            theirs
                .write_all(&packet(3, &[0x03, b'd', b'e', b'f']))
                .await
                .unwrap();
            theirs
                .write_all(&packet(4, &[0xFE, 0, 0, 0x02, 0]))
                .await
                .unwrap();
            theirs
                .write_all(&packet(
                    5,
                    &[0x01, b'0', 0x05, b'1', b'5', b'0', b'0', b'0'],
                ))
                .await
                .unwrap();
            theirs
                .write_all(&packet(6, &[0xFE, 0, 0, 0x02, 0]))
                .await
                .unwrap();
        });

        let result = setup_guards(&mut up, &shared, "sess-2", None).await;
        script.await.unwrap();
        assert!(result.is_err(), "guard read-back mismatch must propagate");

        let evs = events(&path, &audit).await;
        assert!(
            evs.iter().any(|e| e.event == "guard_verification_failed"),
            "guard_verification_failed audit event, got: {evs:?}"
        );
    }
}
