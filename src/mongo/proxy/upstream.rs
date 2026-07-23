//! Upstream MongoDB connection: transport TLS, hello snapshot, SCRAM auth,
//! and the one-command-one-reply primitive (`run_command`).

use crate::config::{SslMode, UpstreamConfig};
use crate::errors::AgentShieldrError;
use crate::mongo::scram::{Mechanism, ScramClient};
use crate::mongo::wire::{
    build_op_msg, parse_op_msg, MessageReader, MessageWriter, DEFAULT_MAX_MESSAGE_LEN,
};
use crate::net::BoxedStream;
use anyhow::{bail, Context, Result};
use bson::{doc, Bson, Document};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;

/// Upstreams below wire version 17 (MongoDB 6.0-era protocol) are refused;
/// 17..=20 are documented-compatible-but-untested (DocumentDB-class) and
/// warned about. Tested targets: 21 (7.0) and 25 (8.0).
pub const WIRE_FLOOR: i32 = 17;
/// The highest wire version this proxy implements/advertises.
pub const PROXY_MAX_WIRE: i32 = 25;

#[derive(Debug, Clone)]
pub struct ServerSnapshot {
    pub version: String,
    pub max_wire: i32,
    pub min_wire: i32,
    pub max_bson_object_size: i32,
    pub max_message_size_bytes: i32,
    pub max_write_batch_size: i32,
    pub logical_session_timeout_minutes: Option<i32>,
    pub sasl_mechanisms: Vec<String>,
}

pub fn snapshot_from_hello(hello: &Document) -> Result<ServerSnapshot> {
    let max_wire = hello.get_i32("maxWireVersion").unwrap_or(0);
    if max_wire < WIRE_FLOOR {
        bail!(
            "upstream wire version {max_wire} is below agent-shieldr's floor ({WIRE_FLOOR}); \
             MongoDB 7.0+ is supported"
        );
    }
    if max_wire < 21 {
        tracing::warn!(
            max_wire,
            "upstream reports a pre-7.0 wire version — expected-compatible but untested"
        );
    }
    let sasl_mechanisms = hello
        .get_array("saslSupportedMechs")
        .map(|a| {
            a.iter()
                .filter_map(|b| b.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(ServerSnapshot {
        version: String::new(), // filled from buildInfo after auth
        max_wire,
        min_wire: hello.get_i32("minWireVersion").unwrap_or(0),
        max_bson_object_size: hello
            .get_i32("maxBsonObjectSize")
            .unwrap_or(16 * 1024 * 1024),
        max_message_size_bytes: hello
            .get_i32("maxMessageSizeBytes")
            .unwrap_or(DEFAULT_MAX_MESSAGE_LEN as i32),
        max_write_batch_size: hello.get_i32("maxWriteBatchSize").unwrap_or(100_000),
        logical_session_timeout_minutes: hello.get_i32("logicalSessionTimeoutMinutes").ok(),
        sasl_mechanisms,
    })
}

pub fn choose_mechanism(mechs: &[String]) -> Result<Mechanism> {
    if mechs.iter().any(|m| m == "SCRAM-SHA-256") {
        Ok(Mechanism::Sha256)
    } else if mechs.iter().any(|m| m == "SCRAM-SHA-1") {
        Ok(Mechanism::Sha1)
    } else if mechs.is_empty() {
        bail!(AgentShieldrError::UpstreamAuth(
            "server offered no SASL mechanisms for this user — the user may not exist \
             in the auth database (check ?authSource=)"
                .into()
        ))
    } else {
        bail!(AgentShieldrError::UpstreamAuth(format!(
            "no supported SASL mechanism (server offers {mechs:?}; agent-shieldr speaks \
             SCRAM-SHA-256 and SCRAM-SHA-1)"
        )))
    }
}

pub struct Upstream {
    pub reader: MessageReader<ReadHalf<BoxedStream>>,
    pub writer: MessageWriter<WriteHalf<BoxedStream>>,
    pub snapshot: ServerSnapshot,
    request_id: i32,
}

impl Upstream {
    pub fn max_message_len(&self) -> usize {
        self.snapshot.max_message_size_bytes.max(1) as usize
    }

    fn next_request_id(&mut self) -> i32 {
        self.request_id = self.request_id.wrapping_add(1).max(1);
        self.request_id
    }

    /// One command, one reply. Appends `$db`; returns the reply document if
    /// `ok: 1`, else an error carrying errmsg/code.
    pub async fn run_command(&mut self, db: &str, mut cmd: Document) -> Result<Document> {
        cmd.insert("$db", db);
        let id = self.next_request_id();
        self.writer.write_frame(&build_op_msg(id, 0, &cmd)).await?;
        let reply = self
            .reader
            .next_message(self.max_message_len())
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!(AgentShieldrError::UpstreamProtocol(
                    "upstream closed mid-command".into()
                ))
            })?;
        let parsed = parse_op_msg(&reply).context("parsing upstream command reply")?;
        expect_ok(parsed.doc)
    }
}

fn expect_ok(doc: Document) -> Result<Document> {
    let ok = match doc.get("ok") {
        Some(Bson::Double(v)) => *v == 1.0,
        Some(Bson::Int32(v)) => *v == 1,
        Some(Bson::Int64(v)) => *v == 1,
        _ => false,
    };
    if ok {
        Ok(doc)
    } else {
        let errmsg = doc.get_str("errmsg").unwrap_or("(no errmsg)");
        let code = doc.get_i32("code").unwrap_or(0);
        bail!("server error {code}: {errmsg}")
    }
}

pub async fn connect(cfg: &UpstreamConfig) -> Result<Upstream> {
    let tcp = TcpStream::connect((cfg.host.as_str(), cfg.port))
        .await
        .with_context(|| format!("connecting to {}:{}", cfg.host, cfg.port))?;
    tcp.set_nodelay(true)?;
    // MongoDB TLS is transport-level: wrap before any protocol bytes.
    let stream: BoxedStream = match cfg.sslmode {
        SslMode::Disable => Box::new(tcp),
        mode => crate::net::wrap_tls(tcp, &cfg.host, mode).await?,
    };
    let (r, w) = tokio::io::split(stream);
    let mut up = Upstream {
        reader: MessageReader::new(r),
        writer: MessageWriter::new(w),
        snapshot: ServerSnapshot {
            version: String::new(),
            max_wire: 0,
            min_wire: 0,
            max_bson_object_size: 16 * 1024 * 1024,
            max_message_size_bytes: DEFAULT_MAX_MESSAGE_LEN as i32,
            max_write_batch_size: 100_000,
            logical_session_timeout_minutes: None,
            sasl_mechanisms: vec![],
        },
        request_id: 0,
    };
    let auth_db = cfg
        .auth_database
        .clone()
        .unwrap_or_else(|| cfg.database.clone());

    // Handshake hello, asking which SASL mechanisms this user may use.
    let hello = up
        .run_command(
            "admin",
            doc! { "hello": 1, "saslSupportedMechs": format!("{auth_db}.{}", cfg.user) },
        )
        .await
        .context("upstream hello")?;
    up.snapshot = snapshot_from_hello(&hello)?;

    // SCRAM conversation.
    let mechanism = choose_mechanism(&up.snapshot.sasl_mechanisms)?;
    let mut scram = ScramClient::new(mechanism, &cfg.user, &cfg.password)?;
    let first = up
        .run_command(
            &auth_db,
            doc! {
                "saslStart": 1,
                "mechanism": mechanism.as_str(),
                "payload": bson::Binary { subtype: bson::spec::BinarySubtype::Generic,
                                          bytes: scram.client_first().into_bytes() },
            },
        )
        .await
        .map_err(|e| AgentShieldrError::UpstreamAuth(format!("saslStart: {e:#}")))?;
    let conversation_id = first.get_i32("conversationId").unwrap_or(1);
    let server_first = sasl_payload(&first)?;
    let client_final = scram.handle_server_first(&server_first)?;
    let mut reply = up
        .run_command(
            &auth_db,
            doc! {
                "saslContinue": 1,
                "conversationId": conversation_id,
                "payload": bson::Binary { subtype: bson::spec::BinarySubtype::Generic,
                                          bytes: client_final.into_bytes() },
            },
        )
        .await
        .map_err(|e| AgentShieldrError::UpstreamAuth(format!("saslContinue: {e:#}")))?;
    scram.verify_server_final(&sasl_payload(&reply)?)?;
    // verify_server_final already settled authenticity; this only drains the
    // conversation to `done`. Cap it: a conformant server needs zero or one
    // extra empty-payload round. Anything more is a misbehaving (though
    // already-verified) peer — fail closed rather than spin.
    let mut rounds = 0;
    while !reply.get_bool("done").unwrap_or(false) {
        rounds += 1;
        if rounds > 3 {
            bail!(AgentShieldrError::UpstreamAuth(
                "SCRAM conversation did not complete within the expected number of rounds".into()
            ));
        }
        reply = up
            .run_command(
                &auth_db,
                doc! {
                    "saslContinue": 1,
                    "conversationId": conversation_id,
                    "payload": bson::Binary { subtype: bson::spec::BinarySubtype::Generic,
                                              bytes: vec![] },
                },
            )
            .await
            .map_err(|e| AgentShieldrError::UpstreamAuth(format!("final saslContinue: {e:#}")))?;
    }

    // Server version for the banner/check output (post-auth; buildInfo may be
    // restricted pre-auth on hardened deployments).
    if let Ok(build) = up.run_command("admin", doc! { "buildInfo": 1 }).await {
        up.snapshot.version = build.get_str("version").unwrap_or("unknown").to_string();
    }
    Ok(up)
}

fn sasl_payload(reply: &Document) -> Result<String> {
    match reply.get("payload") {
        Some(Bson::Binary(b)) => {
            String::from_utf8(b.bytes.clone()).context("SASL payload is not UTF-8")
        }
        _ => bail!("SASL reply carries no payload"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    fn hello_doc(max_wire: i32) -> bson::Document {
        doc! {
            "isWritablePrimary": true,
            "maxBsonObjectSize": 16777216,
            "maxMessageSizeBytes": 48000000,
            "maxWriteBatchSize": 100000,
            "logicalSessionTimeoutMinutes": 30,
            "minWireVersion": 0,
            "maxWireVersion": max_wire,
            "saslSupportedMechs": ["SCRAM-SHA-1", "SCRAM-SHA-256"],
            "ok": 1.0,
        }
    }

    #[test]
    fn snapshot_parses_and_enforces_wire_floor() {
        let s = snapshot_from_hello(&hello_doc(25)).unwrap();
        assert_eq!(s.max_wire, 25);
        assert_eq!(s.max_message_size_bytes, 48000000);
        assert_eq!(s.logical_session_timeout_minutes, Some(30));
        assert_eq!(s.sasl_mechanisms, vec!["SCRAM-SHA-1", "SCRAM-SHA-256"]);
        // Wire floor: < 17 refused (fail closed).
        let err = snapshot_from_hello(&hello_doc(9)).unwrap_err().to_string();
        assert!(err.contains("wire version"), "got: {err}");
        // 17..=20 allowed (documented-compatible targets), just warned.
        assert!(snapshot_from_hello(&hello_doc(17)).is_ok());
    }

    #[test]
    fn snapshot_defaults_absent_size_fields() {
        let mut d = hello_doc(21);
        d.remove("maxMessageSizeBytes");
        d.remove("logicalSessionTimeoutMinutes");
        d.remove("saslSupportedMechs");
        let s = snapshot_from_hello(&d).unwrap();
        assert_eq!(s.max_message_size_bytes, 48000000);
        assert_eq!(s.logical_session_timeout_minutes, None);
        assert!(s.sasl_mechanisms.is_empty());
    }

    #[test]
    fn mechanism_choice_prefers_sha256() {
        use crate::mongo::scram::Mechanism;
        let m = choose_mechanism(&["SCRAM-SHA-1".into(), "SCRAM-SHA-256".into()]).unwrap();
        assert_eq!(m, Mechanism::Sha256);
        let m = choose_mechanism(&["SCRAM-SHA-1".into()]).unwrap();
        assert_eq!(m, Mechanism::Sha1);
        let err = choose_mechanism(&[]).unwrap_err().to_string();
        assert!(err.contains("user"), "must hint at a missing user: {err}");
        assert!(choose_mechanism(&["MONGODB-X509".into()]).is_err());
    }
}
