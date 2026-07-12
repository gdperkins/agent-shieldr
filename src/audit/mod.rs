//! Append-only JSONL audit log, written via a buffered async channel so the
//! data path never blocks on disk I/O.

pub mod viewer;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaskedColumn {
    pub column: String,
    pub strategy: String,
    /// Number of masked field values in the result set.
    pub fields: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: String,
    pub session: String,
    /// statement | rejected | rewritten | connect | disconnect | mask_summary
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql_forwarded: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masked: Option<Vec<MaskedColumn>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
}

fn now_rfc3339() -> String {
    let now = time::OffsetDateTime::now_utc();
    let ms = now.nanosecond() / 1_000_000 * 1_000_000;
    let now = now.replace_nanosecond(ms).unwrap_or(now);
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

impl AuditEvent {
    pub fn base(session: &str, event: &str) -> AuditEvent {
        AuditEvent {
            ts: now_rfc3339(),
            session: session.to_string(),
            event: event.to_string(),
            sql: None,
            sql_forwarded: None,
            decision: None,
            reason: None,
            kind: None,
            duration_ms: None,
            rows: None,
            masked: None,
            client_addr: None,
        }
    }

    pub fn connect(session: &str, peer: SocketAddr) -> AuditEvent {
        let mut e = AuditEvent::base(session, "connect");
        e.client_addr = Some(peer.to_string());
        e
    }

    pub fn disconnect(session: &str, peer: SocketAddr) -> AuditEvent {
        let mut e = AuditEvent::base(session, "disconnect");
        e.client_addr = Some(peer.to_string());
        e
    }
}

#[derive(Clone)]
pub struct AuditHandle {
    tx: Option<mpsc::UnboundedSender<AuditEvent>>,
}

impl AuditHandle {
    /// A handle that drops all events (used by `check` and unit tests).
    pub fn disabled() -> AuditHandle {
        AuditHandle { tx: None }
    }

    pub fn emit(&self, event: AuditEvent) {
        if let Some(tx) = &self.tx {
            // A closed channel means shutdown is in progress; dropping the
            // event is the correct behavior then.
            let _ = tx.send(event);
        }
    }
}

/// Spawns the writer task. Returns the cloneable handle used by sessions.
pub async fn spawn_writer(path: &Path) -> Result<AuditHandle> {
    let file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
        .with_context(|| format!("opening audit log {}", path.display()))?;
    let (tx, mut rx) = mpsc::unbounded_channel::<AuditEvent>();
    tokio::spawn(async move {
        let mut file = file;
        while let Some(event) = rx.recv().await {
            match serde_json::to_string(&event) {
                Ok(mut line) => {
                    line.push('\n');
                    if let Err(e) = file.write_all(line.as_bytes()).await {
                        tracing::error!(error = %e, "audit write failed");
                    }
                    let _ = file.flush().await;
                }
                Err(e) => tracing::error!(error = %e, "audit serialization failed"),
            }
        }
    });
    Ok(AuditHandle { tx: Some(tx) })
}
