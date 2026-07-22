//! Client-facing side: trust on loopback (no client auth — a client's own
//! `AUTH` is answered `+OK` without ever comparing credentials), audit the
//! connect/disconnect, and hand the socket to the session state machine.

use super::Shared;
use crate::audit::AuditEvent;
use crate::net::BoxedStream;
use anyhow::Result;
use rand::Rng;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

pub async fn serve_connection(
    socket: TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let stream: BoxedStream = Box::new(socket);
    let session_id = new_session_id();

    let mut connect_ev = AuditEvent::connect(&session_id, peer);
    connect_ev.engine = Some("redis".into());
    shared.audit.emit(connect_ev);

    let result = super::session::Session::new(stream, shared.clone(), &session_id)
        .run()
        .await;

    let mut disc_ev = AuditEvent::disconnect(&session_id, peer);
    disc_ev.engine = Some("redis".into());
    shared.audit.emit(disc_ev);
    result
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill(&mut bytes);
    hex::encode(bytes)
}
