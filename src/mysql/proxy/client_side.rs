//! Client-facing side: synthesized HandshakeV10, trust auth (loopback only),
//! capability pinning, upstream connect + guards, hand-off to the session.

use super::upstream::{self, build_server_handshake};
use super::Shared;
use crate::audit::AuditEvent;
use crate::mysql::packets::{build_err, build_handshake_ok, PacketReader, PacketWriter};
use crate::net::BoxedStream;
use anyhow::{bail, Result};
use mysql_common::constants::CapabilityFlags;
use rand::Rng;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

/// A per-session synthetic connection id handed to the client in HandshakeV10
/// and mapped to the real upstream thread id in the cancel map. Random and
/// nonzero so a client cannot cancel another client's query by enumerating
/// ids (the sequential predecessor was trivially guessable). A u32 collision
/// between two live sessions is ~N/2^32 (astronomically unlikely on a
/// loopback proxy with a handful of agents), and the map does not detect it:
/// the second registration overwrites the first's entry, so until one of the
/// two disconnects a self-cancel could target the other session's upstream
/// thread, and the first teardown removes the shared key from under the
/// survivor. Both effects stay within the same same-trust query-cancel blast
/// radius as the guessable scheme this replaces (KILL QUERY only, never KILL
/// CONNECTION; session always survives), so we accept the collision rather
/// than reserve ids under the map lock.
fn alloc_synthetic_id() -> u32 {
    rand::thread_rng().gen_range(1..=u32::MAX)
}

/// Minimal HandshakeResponse41 parse: we only need the capability flags —
/// username/database are ignored (trust auth; we always proxy to the
/// configured upstream, PRD §7.1 semantics carried over).
pub(crate) fn parse_client_response(payload: &[u8]) -> Result<CapabilityFlags> {
    if payload.len() < 32 {
        bail!("handshake response truncated");
    }
    let raw = u32::from_le_bytes(payload[..4].try_into().unwrap());
    let caps = CapabilityFlags::from_bits_truncate(raw);
    if !caps.contains(CapabilityFlags::CLIENT_PROTOCOL_41) {
        bail!("client does not speak protocol 4.1");
    }
    if caps.contains(CapabilityFlags::CLIENT_SSL) {
        // Never advertised; a client demanding TLS to the proxy is misconfigured.
        bail!("TLS between agent and agent-shieldr is not supported (loopback plaintext trust)");
    }
    Ok(caps)
}

pub async fn serve_connection(
    socket: TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let stream: BoxedStream = Box::new(socket);
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = PacketReader::new(read_half);
    let mut writer = PacketWriter::new(write_half);

    // Server speaks first.
    let mut salt = [0u8; 20];
    for b in salt.iter_mut() {
        *b = rand::thread_rng().gen_range(1..=125); // printable-ish, never NUL
    }
    let thread_id = alloc_synthetic_id();
    let advertised = super::proxy_caps() & shared.server.capabilities;
    let hello = build_server_handshake(&shared.server.version, thread_id, &salt, advertised);
    writer.write_payload(0, &hello).await?;

    let (reply_seq, resp) = match reader.next_payload().await? {
        Some(p) => p,
        None => return Ok(()), // client probed and left
    };
    let client_caps = match parse_client_response(&resp) {
        Ok(c) => c,
        Err(e) => {
            let err = build_err(1043, "08S01", &format!("agent-shieldr: {e}"));
            let _ = writer.write_payload(reply_seq, &err).await;
            bail!(e);
        }
    };
    let effective = client_caps & advertised;
    writer
        .write_payload(reply_seq, &build_handshake_ok())
        .await?;

    // Per-connection upstream, pinned to the same effective capability set.
    let session_id = new_session_id();
    let mut up = match upstream::connect(&shared.settings.upstream, effective).await {
        Ok(u) => u,
        Err(e) => {
            let err = build_err(
                2003,
                "08S01",
                &format!("agent-shieldr: upstream connection failed: {e:#}"),
            );
            let _ = writer.write_payload(0, &err).await;
            bail!(e);
        }
    };
    let _cancel_registration =
        super::CancelRegistration::register(&shared, thread_id, up.thread_id);
    if let Err(e) =
        super::setup_guards(&mut up, &shared, &session_id, Some(&peer.to_string())).await
    {
        let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
        let _ = writer.write_payload(0, &err).await;
        bail!(e);
    }

    // Mask resolution needs the relation/view snapshot before the first
    // statement can be relayed. Failure refuses the connection (fail closed:
    // no snapshot → masking cannot be guaranteed).
    if !shared.settings.masks.is_empty() && !shared.catalog.is_populated() {
        if let Err(e) = super::populate_catalog(&mut up, &shared.catalog).await {
            let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
            let _ = writer.write_payload(0, &err).await;
            bail!(e);
        }
    }

    let mut connect_ev = AuditEvent::connect(&session_id, peer);
    connect_ev.engine = Some(shared.server.flavor.as_str().into());
    shared.audit.emit(connect_ev);

    let result = super::session::Session::new(reader, writer, up, shared.clone(), &session_id)
        .run()
        .await;

    let mut disc_ev = AuditEvent::disconnect(&session_id, peer);
    disc_ev.engine = Some(shared.server.flavor.as_str().into());
    shared.audit.emit(disc_ev);
    result
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};
    use mysql_common::constants::CapabilityFlags;

    fn response(caps: u32) -> Vec<u8> {
        let mut b = BytesMut::new();
        b.put_u32_le(caps);
        b.put_u32_le(1 << 24);
        b.put_u8(45);
        b.put_slice(&[0u8; 23]);
        b.put_slice(b"agent\0");
        b.put_u8(0); // empty auth response
        b.to_vec()
    }

    #[test]
    fn accepts_protocol41_client() {
        let caps =
            (CapabilityFlags::CLIENT_PROTOCOL_41 | CapabilityFlags::CLIENT_PLUGIN_AUTH).bits();
        let got = parse_client_response(&response(caps)).unwrap();
        assert!(got.contains(CapabilityFlags::CLIENT_PROTOCOL_41));
    }

    #[test]
    fn rejects_pre41_and_ssl_clients() {
        assert!(parse_client_response(&response(0)).is_err()); // no PROTOCOL_41
        let ssl = (CapabilityFlags::CLIENT_PROTOCOL_41 | CapabilityFlags::CLIENT_SSL).bits();
        assert!(parse_client_response(&response(ssl)).is_err());
        assert!(parse_client_response(&[0x01, 0x02]).is_err()); // truncated
    }

    #[test]
    fn synthetic_ids_are_nonzero_and_not_sequential() {
        // Random ids: nonzero, and (with overwhelming probability) not the
        // old sequential 1000,1001,... pattern. Sample a batch.
        let ids: Vec<u32> = (0..64).map(|_| super::alloc_synthetic_id()).collect();
        assert!(ids.iter().all(|&id| id != 0), "ids must be nonzero");
        // Not a contiguous run (the old counter produced id+1 each call).
        let sequential = ids.windows(2).all(|w| w[1] == w[0].wrapping_add(1));
        assert!(!sequential, "ids must not be sequential: {ids:?}");
    }
}
