//! Append-only JSONL audit log, written via a buffered async channel so the
//! data path never blocks on disk I/O.

pub mod viewer;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};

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
    /// Engine that produced the event ("mysql" | "mariadb"); absent for the
    /// PostgreSQL engine (pre-existing log format unchanged).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub engine: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resp_bytes: Option<u64>,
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
            engine: None,
            upstream: None,
            method: None,
            path: None,
            status: None,
            req_bytes: None,
            resp_bytes: None,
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

    pub fn http_request(session: &str, upstream: &str, method: &str, path: &str) -> AuditEvent {
        let mut e = AuditEvent::base(session, "http_request");
        e.engine = Some("broker".to_string());
        e.upstream = Some(upstream.to_string());
        e.method = Some(method.to_string());
        e.path = Some(path.to_string());
        e
    }
}

/// Messages to the writer task: audit events, or a flush barrier used to
/// drain the queue durably on shutdown.
enum WriterMsg {
    Event(Box<AuditEvent>),
    /// Flush everything written so far, then signal completion.
    Flush(oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct AuditHandle {
    tx: Option<mpsc::UnboundedSender<WriterMsg>>,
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
            let _ = tx.send(WriterMsg::Event(Box::new(event)));
        }
    }

    /// Drains and fsyncs every event queued so far. Used at shutdown so the
    /// tail of the audit log is not lost when the process exits. The mpsc
    /// channel is FIFO, so awaiting this guarantees all previously-emitted
    /// events are on disk. Returns immediately for a disabled handle or if
    /// the writer task has already stopped.
    pub async fn flush(&self) {
        let Some(tx) = &self.tx else { return };
        let (ack_tx, ack_rx) = oneshot::channel();
        if tx.send(WriterMsg::Flush(ack_tx)).is_err() {
            return;
        }
        let _ = ack_rx.await;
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
    let (tx, mut rx) = mpsc::unbounded_channel::<WriterMsg>();
    tokio::spawn(async move {
        let mut file = file;
        // Batch a burst of events into one flush: write the event that woke
        // us, then drain everything else already queued before fsyncing once.
        // This keeps per-statement durability when idle (each event is
        // flushed within its batch) while avoiding an fsync per line under
        // load.
        while let Some(msg) = rx.recv().await {
            let mut acks: Vec<oneshot::Sender<()>> = Vec::new();
            let mut msg = Some(msg);
            loop {
                match msg.take() {
                    Some(WriterMsg::Event(event)) => write_event(&mut file, &event).await,
                    Some(WriterMsg::Flush(ack)) => acks.push(ack),
                    None => {}
                }
                match rx.try_recv() {
                    Ok(next) => msg = Some(next),
                    Err(_) => break,
                }
            }
            match file.flush().await {
                Err(e) => tracing::error!(error = %e, "audit flush failed"),
                // flush() only moves buffered bytes into the OS; sync_data()
                // is the durability barrier. Data + size suffices for an
                // append-only log (sync_all's extra metadata buys nothing),
                // and it stays one sync per drained burst.
                Ok(()) => {
                    if let Err(e) = file.sync_data().await {
                        tracing::error!(error = %e, "audit fsync failed");
                    }
                }
            }
            for ack in acks {
                let _ = ack.send(());
            }
        }
    });
    Ok(AuditHandle { tx: Some(tx) })
}

async fn write_event(file: &mut tokio::fs::File, event: &AuditEvent) {
    match serde_json::to_string(event) {
        Ok(mut line) => {
            line.push('\n');
            if let Err(e) = file.write_all(line.as_bytes()).await {
                tracing::error!(error = %e, "audit write failed");
            }
        }
        Err(e) => tracing::error!(error = %e, "audit serialization failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn flush_drains_all_queued_events_to_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let handle = spawn_writer(&path).await.unwrap();

        // Emit a burst without yielding, then flush — every event must be on
        // disk once flush() returns (FIFO drain barrier).
        for i in 0..500 {
            let mut ev = AuditEvent::base("sess", "statement");
            ev.sql = Some(format!("SELECT {i}"));
            handle.emit(ev);
        }
        handle.flush().await;

        let contents = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = contents.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 500, "flush() must drain every queued event");
        // Each line is valid JSONL and order is preserved.
        let first: AuditEvent = serde_json::from_str(lines[0]).unwrap();
        let last: AuditEvent = serde_json::from_str(lines[499]).unwrap();
        assert_eq!(first.sql.as_deref(), Some("SELECT 0"));
        assert_eq!(last.sql.as_deref(), Some("SELECT 499"));
    }

    #[tokio::test]
    async fn flush_on_disabled_handle_is_a_noop() {
        AuditHandle::disabled().flush().await; // must not hang or panic
    }

    #[test]
    fn http_request_event_serializes_expected_fields() {
        let mut e = AuditEvent::http_request("sess1", "openai", "POST", "/v1/chat/completions");
        e.status = Some(200);
        e.req_bytes = Some(42);
        e.resp_bytes = Some(1024);
        e.duration_ms = Some(87);
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"event\":\"http_request\""));
        assert!(json.contains("\"engine\":\"broker\""));
        assert!(json.contains("\"upstream\":\"openai\""));
        assert!(json.contains("\"method\":\"POST\""));
        assert!(json.contains("\"path\":\"/v1/chat/completions\""));
        assert!(json.contains("\"status\":200"));
        // Secrets/headers are never part of the event shape:
        assert!(!json.contains("Bearer"));
        // Unset SQL fields stay omitted:
        assert!(!json.contains("\"sql\""));
    }
}
