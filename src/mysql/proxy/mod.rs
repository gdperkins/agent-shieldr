//! MySQL engine: listener, connection lifecycle, capability policy.

pub mod client_side;
pub mod preflight;
pub mod session;
pub mod upstream;

use crate::audit::AuditHandle;
use crate::config::Settings;
use anyhow::{Context, Result};
use mysql_common::constants::CapabilityFlags;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

/// Everything dbshield is willing to speak, on either side. Both connections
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

/// The upstream must offer at least these or dbshield refuses at preflight.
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
}

pub struct Proxy {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl Proxy {
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy> {
        let server = preflight::snapshot(&settings.upstream, settings.timeout)
            .await
            .context("upstream preflight")?;
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding {}", settings.listen))?;
        let shared = Arc::new(Shared {
            settings,
            audit,
            server,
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
