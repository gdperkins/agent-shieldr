//! Client-facing side: trust on loopback (no client auth — a client
//! connecting without credentials never starts SASL), proxy-terminated
//! hello, lazy upstream, hand-off to the session.

use super::upstream::{ServerSnapshot, PROXY_MAX_WIRE};
use super::Shared;
use crate::audit::AuditEvent;
use crate::net::BoxedStream;
use anyhow::Result;
use bson::Document;
use rand::Rng;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

/// The reply agent-shieldr gives every client hello/isMaster — from the preflight
/// snapshot, never relayed (a relayed hello would leak upstream topology and
/// saslSupportedMechs). Wire range pinned to client ∩ upstream ∩ proxy;
/// `readOnly: true` because that is the truth.
pub fn build_hello_doc(
    snapshot: &ServerSnapshot,
    legacy_style: bool,
    _client_req: &Document,
) -> Document {
    let mut d = Document::new();
    if legacy_style {
        d.insert("ismaster", true);
    } else {
        d.insert("isWritablePrimary", true);
    }
    d.insert("helloOk", true);
    d.insert("readOnly", true);
    d.insert("maxBsonObjectSize", snapshot.max_bson_object_size);
    d.insert("maxMessageSizeBytes", snapshot.max_message_size_bytes);
    d.insert("maxWriteBatchSize", snapshot.max_write_batch_size);
    d.insert("localTime", bson::DateTime::now());
    if let Some(mins) = snapshot.logical_session_timeout_minutes {
        d.insert("logicalSessionTimeoutMinutes", mins);
    }
    d.insert("minWireVersion", 0);
    d.insert("maxWireVersion", snapshot.max_wire.min(PROXY_MAX_WIRE));
    d.insert("connectionId", rand::thread_rng().gen_range(1..=i32::MAX));
    d.insert("ok", 1.0);
    d
}

pub async fn serve_connection(
    socket: TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let stream: BoxedStream = Box::new(socket);
    let session_id = new_session_id();

    let mut connect_ev = AuditEvent::connect(&session_id, peer);
    connect_ev.engine = Some("mongodb".into());
    shared.audit.emit(connect_ev);

    let result = super::session::Session::new(stream, shared.clone(), &session_id)
        .run()
        .await;

    let mut disc_ev = AuditEvent::disconnect(&session_id, peer);
    disc_ev.engine = Some("mongodb".into());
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
    use crate::mongo::proxy::upstream::ServerSnapshot;
    use bson::doc;

    fn snap() -> ServerSnapshot {
        ServerSnapshot {
            version: "8.0-test".into(),
            max_wire: 25,
            min_wire: 0,
            max_bson_object_size: 16777216,
            max_message_size_bytes: 48000000,
            max_write_batch_size: 100000,
            logical_session_timeout_minutes: Some(30),
            sasl_mechanisms: vec!["SCRAM-SHA-256".into()],
        }
    }

    #[test]
    fn hello_reply_shape() {
        let d = build_hello_doc(&snap(), false, &doc! {"hello": 1});
        assert!(d.get_bool("isWritablePrimary").unwrap());
        assert!(
            d.get_bool("readOnly").unwrap(),
            "the proxy is honest: readOnly"
        );
        assert_eq!(d.get_i32("maxWireVersion").unwrap(), 25);
        assert_eq!(d.get_i32("minWireVersion").unwrap(), 0);
        assert_eq!(d.get_i32("logicalSessionTimeoutMinutes").unwrap(), 30);
        assert_eq!(d.get_f64("ok").unwrap(), 1.0);
        assert!(d.get_bool("helloOk").unwrap());
        // Never advertised: auth mechanisms (trust on loopback) or compression.
        assert!(!d.contains_key("saslSupportedMechs"));
        assert!(!d.contains_key("compression"));
        assert!(d.get_datetime("localTime").is_ok());
    }

    #[test]
    fn hello_reply_pins_wire_version_and_legacy_key() {
        let mut s = snap();
        s.max_wire = 99; // hypothetical future upstream
        let d = build_hello_doc(&s, false, &doc! {"hello": 1});
        // client ∩ upstream ∩ proxy: never advertise above what we implement.
        assert_eq!(
            d.get_i32("maxWireVersion").unwrap(),
            crate::mongo::proxy::upstream::PROXY_MAX_WIRE
        );
        // Legacy isMaster spelling gets the legacy key; hello does not.
        let legacy = build_hello_doc(&snap(), true, &doc! {"isMaster": 1});
        assert!(legacy.get_bool("ismaster").unwrap());
        assert!(!legacy.contains_key("isWritablePrimary"));
        // Session timeout absent upstream → absent in the reply (never invent).
        let mut s = snap();
        s.logical_session_timeout_minutes = None;
        let d = build_hello_doc(&s, false, &doc! {"hello": 1});
        assert!(!d.contains_key("logicalSessionTimeoutMinutes"));
    }
}
