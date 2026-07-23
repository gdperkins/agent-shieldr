//! Client-facing connection handling: startup negotiation, trust auth
//! (loopback only), upstream connect + guard SETs, parameter replay, then
//! hand-off to the session state machine.

use super::upstream::{classify_startup, StartupKind};
use super::{
    build_auth_ok, build_backend_key_data, build_parameter_status, build_ready_for_query,
    read_untagged, write_all, CancelTarget, Shared,
};
use crate::audit::AuditEvent;
use anyhow::{bail, Result};
use rand::Rng;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub async fn serve_connection(
    mut socket: TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
) -> Result<()> {
    socket.set_nodelay(true)?;

    // Startup negotiation: deny SSL/GSS (loopback plaintext), handle
    // CancelRequest connections, accept StartupMessage.
    let _client_params = loop {
        let payload = match read_untagged(&mut socket).await? {
            Some(p) => p,
            None => return Ok(()), // client probed and left
        };
        match classify_startup(&payload)? {
            StartupKind::Ssl | StartupKind::GssEnc => {
                socket.write_all(b"N").await?;
                socket.flush().await?;
            }
            StartupKind::Cancel { pid, key } => {
                let target = {
                    let map = shared.cancel_map.lock().await;
                    map.get(&(pid, key))
                        .map(|t| (t.upstream.clone(), t.pid, t.key))
                };
                if let Some((cfg, real_pid, real_key)) = target {
                    if let Err(e) = super::upstream::send_cancel(&cfg, real_pid, real_key).await {
                        tracing::debug!(error = %e, "cancel forwarding failed");
                    }
                } else {
                    tracing::debug!("cancel request with unknown key ignored");
                }
                return Ok(());
            }
            StartupKind::Startup { params } => break params,
        }
    };

    // Per PRD §7.1: accept whatever user/database the client sends, but only
    // ever proxy to the configured upstream database with real credentials.
    let session_id = new_session_id();
    let mut upstream = match super::upstream::connect(&shared.settings.upstream).await {
        Ok(u) => u,
        Err(e) => {
            let err = super::build_error_response(
                "08001",
                &format!("agent-shieldr: upstream connection failed: {e:#}"),
                None,
            );
            let _ = write_all(&mut socket, &err).await;
            bail!(e);
        }
    };
    upstream.apply_guards(shared.settings.timeout).await?;
    if let Err(e) = upstream.verify_guards().await {
        let mut ev = AuditEvent::base(&session_id, "guard_verification_failed");
        ev.client_addr = Some(peer.to_string());
        ev.reason = Some(format!("{e:#}"));
        shared.audit.emit(ev);
        let err = super::build_error_response("08004", &format!("agent-shieldr: {e:#}"), None);
        let _ = write_all(&mut socket, &err).await;
        bail!(e);
    }

    // Snapshot the catalog on first connect so masking can resolve OIDs.
    if !shared.settings.masks.is_empty() && !shared.catalog.is_populated() {
        let rows = upstream
            .simple_query(crate::pg::masking::catalog::SNAPSHOT_SQL)
            .await?;
        shared.catalog.install(&rows);
        // Expand views so base-table rules mask through them.
        if let Ok(views) = upstream
            .simple_query(crate::pg::masking::catalog::VIEWDEF_SQL)
            .await
        {
            shared.catalog.install_views(&views);
        }
    }

    // Complete the client handshake.
    let mut hello = Vec::new();
    hello.extend_from_slice(&build_auth_ok());
    for (k, v) in &upstream.parameters {
        hello.extend_from_slice(&build_parameter_status(k, v));
    }
    let fake_pid: i32 = rand::thread_rng().gen_range(1..i32::MAX);
    let fake_key: i32 = rand::thread_rng().gen();
    hello.extend_from_slice(&build_backend_key_data(fake_pid, fake_key));
    hello.extend_from_slice(&build_ready_for_query(b'I'));
    write_all(&mut socket, &hello).await?;

    shared.cancel_map.lock().await.insert(
        (fake_pid, fake_key),
        CancelTarget {
            upstream: shared.settings.upstream.clone(),
            pid: upstream.backend_pid,
            key: upstream.backend_key,
        },
    );

    shared.audit.emit(AuditEvent::connect(&session_id, peer));
    let result = super::session::Session::new(socket, peer, upstream, shared.clone(), &session_id)
        .run()
        .await;
    shared.audit.emit(AuditEvent::disconnect(&session_id, peer));

    shared.cancel_map.lock().await.remove(&(fake_pid, fake_key));
    result
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill(&mut bytes);
    hex::encode(bytes)
}
