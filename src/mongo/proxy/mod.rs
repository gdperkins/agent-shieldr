//! MongoDB engine: listener, connection lifecycle, privilege policy.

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
    /// Snapshotted at preflight; drives the proxy-terminated hello and the
    /// message-size cap. The preflight also verified the upstream user is
    /// read-only (layer 2) — Proxy::bind fails otherwise.
    pub snapshot: upstream::ServerSnapshot,
    /// Deny-collection rules parsed once from settings.deny_tables. Matched
    /// against each command's (db, collection); reused from the shared
    /// rules::DenyTable (schema = database, name = collection).
    pub deny: Vec<crate::rules::DenyTable>,
    /// View catalog snapshotted at preflight (`listCollections` on
    /// `settings.upstream.database`): resolves a query on a view to its
    /// source collection's masking rules. Empty if the preflight
    /// `listCollections` failed (degraded mode — see preflight::snapshot).
    pub catalog: crate::mongo::catalog::ViewCatalog,
}

pub struct Proxy {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl Proxy {
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy> {
        let (snapshot, catalog) = preflight::snapshot(&settings.upstream)
            .await
            .context("upstream preflight")?;
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding {}", settings.listen))?;
        let deny = settings
            .deny_tables
            .iter()
            .map(|e| crate::rules::DenyTable::parse(e))
            .collect();
        let shared = Arc::new(Shared {
            settings,
            audit,
            snapshot,
            deny,
            catalog,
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
        // Copied verbatim from mysql::proxy::Proxy::run_until (accept loop,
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
