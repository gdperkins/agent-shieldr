//! Redis engine: listener, connection lifecycle, layer-2 policy.

pub mod client_side;
pub mod preflight;
pub mod session;
pub mod upstream;

use crate::audit::AuditHandle;
use crate::config::Settings;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

pub struct Shared {
    pub settings: Settings,
    pub audit: AuditHandle,
    /// Snapshotted at preflight; drives the proxy-terminated HELLO (version +
    /// role). The preflight also verified the upstream user is read-only
    /// (layer 2) — `Proxy::bind` fails otherwise.
    pub snapshot: preflight::ServerSnapshot,
    // Deny-keys are read RAW from `settings.deny_tables` (Redis keys are a
    // single flat namespace, so there is no schema/name split to parse — a
    // `DenyTable::parse` would corrupt a glob containing '.').
}

pub struct Proxy {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl Proxy {
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy> {
        let snapshot = preflight::snapshot(&settings.upstream, settings.timeout)
            .await
            .context("upstream preflight")?;
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding {}", settings.listen))?;
        let shared = Arc::new(Shared {
            settings,
            audit,
            snapshot,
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
        // Copied verbatim from mongo::proxy::Proxy::run_until (accept loop,
        // transient-error tolerance, shutdown select) with the one difference:
        // client_side::serve_connection is this engine's.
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
