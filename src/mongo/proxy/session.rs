//! MongoDB session relay: one command, one reply. Layer 1 (command
//! allowlist) runs here; layer 2 is the preflight-verified read-only
//! upstream user. The data path forwards raw frames — only proxy-answered
//! hellos and synthetic errors are proxy-built in M1.

use super::client_side::build_hello_doc;
use super::upstream::{self, Upstream};
use super::Shared;
use crate::audit::AuditEvent;
use crate::mongo::classify::{classify, Verdict};
use crate::mongo::documents::filter_list_collections;
use crate::mongo::wire::{
    build_error_doc, build_op_msg, build_op_reply, parse_op_msg, parse_op_query_handshake,
    sanitize_for_upstream, Message, MessageReader, MessageWriter, FLAG_MORE_TO_COME, OP_MSG,
    OP_QUERY,
};
use crate::net::BoxedStream;
use anyhow::{bail, Result};
use std::sync::Arc;
use std::time::Instant;

pub struct Session {
    reader: MessageReader<tokio::io::ReadHalf<BoxedStream>>,
    writer: MessageWriter<tokio::io::WriteHalf<BoxedStream>>,
    upstream: Option<Upstream>,
    shared: Arc<Shared>,
    session_id: String,
}

impl Session {
    pub fn new(stream: BoxedStream, shared: Arc<Shared>, session_id: &str) -> Session {
        let (r, w) = tokio::io::split(stream);
        Session {
            reader: MessageReader::new(r),
            writer: MessageWriter::new(w),
            upstream: None,
            shared,
            session_id: session_id.to_string(),
        }
    }

    fn max_len(&self) -> usize {
        self.shared.snapshot.max_message_size_bytes.max(1) as usize
    }

    pub async fn run(mut self) -> Result<()> {
        loop {
            let msg = match self.reader.next_message(self.max_len()).await? {
                Some(m) => m,
                None => return Ok(()), // clean disconnect
            };
            match msg.op_code {
                OP_QUERY => match parse_op_query_handshake(&msg)? {
                    Some(query) => {
                        let reply =
                            build_hello_doc(&self.shared.snapshot, is_legacy(&query), &query);
                        self.writer
                            .write_frame(&build_op_reply(msg.request_id, &reply))
                            .await?;
                    }
                    None => {
                        self.audit_violation("legacy OP_QUERY outside the handshake carve-out");
                        bail!("legacy OP_QUERY outside the handshake carve-out");
                    }
                },
                OP_MSG => self.handle_op_msg(msg).await?,
                other => {
                    let what = if other == crate::mongo::wire::OP_COMPRESSED {
                        "OP_COMPRESSED (compression is never negotiated)".to_string()
                    } else {
                        format!("unsupported opcode {other}")
                    };
                    self.audit_violation(&what);
                    bail!("{what}");
                }
            }
        }
    }

    async fn handle_op_msg(&mut self, msg: Message) -> Result<()> {
        let parsed = parse_op_msg(&msg)?;
        if parsed.flags & FLAG_MORE_TO_COME != 0 {
            // Fire-and-forget: the client expects no reply, so a synthetic
            // error would desync framing. Refuse the session (audited).
            self.audit_violation("moreToCome (fire-and-forget) request");
            bail!("moreToCome (fire-and-forget) requests are not permitted");
        }
        let command = crate::mongo::wire::command_name(&parsed.doc)
            .unwrap_or("(empty)")
            .to_string();
        let db = parsed.doc.get_str("$db").unwrap_or("").to_string();
        if parsed.kind1_count > 0 {
            self.reject(
                &msg,
                &command,
                &db,
                "document-sequence (kind-1) sections are not permitted",
            )
            .await?;
            return Ok(());
        }

        // layer1_enforce=false is the test-only proof that layer 2 (the
        // read-only upstream user) blocks writes alone — the PG/MySQL pattern.
        let verdict = if self.shared.settings.layer1_enforce {
            classify(&parsed.doc, &self.shared.deny, self.shared.settings.timeout)
        } else {
            Verdict::AllowRelay {
                command: "unclassified",
                rewrite: None,
            }
        };
        match verdict {
            Verdict::HandledByProxy { .. } => {
                let reply =
                    build_hello_doc(&self.shared.snapshot, is_legacy(&parsed.doc), &parsed.doc);
                self.writer
                    .write_frame(&build_op_msg(0, msg.request_id, &reply))
                    .await?;
                self.audit_statement(&command, &db, &parsed.doc, "allowed", None, 0);
                Ok(())
            }
            Verdict::AllowRelay {
                command: canonical,
                rewrite,
            } => self.relay(&msg, canonical, &db, &parsed.doc, rewrite).await,
            Verdict::Reject { reason, .. } => {
                let reason_owned = reason.clone();
                self.reject(&msg, &command, &db, &reason_owned).await
            }
        }
    }

    async fn relay(
        &mut self,
        msg: &Message,
        command: &str,
        db: &str,
        doc: &bson::Document,
        rewrite: Option<bson::Document>,
    ) -> Result<()> {
        let started = Instant::now();
        if self.upstream.is_none() {
            // Lazy dial: monitor connections (hello-only) never reach here.
            // Bounded the same way the preflight bounds its own connect (30s)
            // so a hung/stalling upstream cannot hang the client forever.
            match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                upstream::connect(&self.shared.settings.upstream),
            )
            .await
            {
                Ok(Ok(up)) => self.upstream = Some(up),
                Ok(Err(e)) => {
                    let err = build_error_doc(
                        6, // HostUnreachable
                        "HostUnreachable",
                        &format!("dbshield: upstream connection failed: {e:#}"),
                    );
                    self.writer
                        .write_frame(&build_op_msg(0, msg.request_id, &err))
                        .await?;
                    bail!(e.context("lazy upstream dial"));
                }
                Err(_elapsed) => {
                    let err = build_error_doc(
                        6, // HostUnreachable
                        "HostUnreachable",
                        "dbshield: upstream connection timed out",
                    );
                    self.writer
                        .write_frame(&build_op_msg(0, msg.request_id, &err))
                        .await?;
                    bail!("lazy upstream dial: upstream connection timed out");
                }
            }
        }
        let up = self.upstream.as_mut().expect("just dialed");
        let decision;
        if let Some(new_doc) = &rewrite {
            // Re-encode the (policy-modified) command into a fresh request frame,
            // preserving the client's request_id so the reply's responseTo still
            // correlates. The command name stays first (bson preserves order).
            let frame = build_op_msg(msg.request_id, 0, new_doc);
            up.writer.write_frame(&frame).await?;
            decision = "rewritten";
        } else {
            let clean = sanitize_for_upstream(msg)?;
            up.writer.forward(&clean).await?;
            decision = "allowed";
        }
        let reply = match up.reader.next_message(up.max_message_len()).await? {
            Some(r) => r,
            None => bail!("upstream closed mid-command"),
        };
        // Exhaust was never negotiated (exhaustAllowed stripped): a
        // moreToCome reply is a protocol violation — fail closed.
        let reply_flags = reply
            .body()
            .get(..4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0);
        if reply.op_code == OP_MSG && reply_flags & FLAG_MORE_TO_COME != 0 {
            self.audit_violation("upstream reply with moreToCome (exhaust never negotiated)");
            bail!("upstream reply with moreToCome");
        }
        // Deny-collections: hide denied collections from listCollections
        // output. A separate reply-side rewrite from the request-side
        // maxTimeMS injection above — both may apply to one command.
        if command == "listCollections" && !self.shared.deny.is_empty() {
            let parsed_reply = match parse_op_msg(&reply) {
                Ok(p) => p,
                Err(e) => {
                    self.audit_violation(&format!(
                        "listCollections reply parse failed with deny-collections active: {e}"
                    ));
                    bail!("listCollections reply parse failed (fail closed): {e}");
                }
            };
            if let Some(filtered) =
                filter_list_collections(&parsed_reply.doc, db, &self.shared.deny)
            {
                let frame = build_op_msg(0, msg.request_id, &filtered);
                self.writer.write_frame(&frame).await?;
                self.audit_statement(
                    command,
                    db,
                    doc,
                    decision,
                    None,
                    started.elapsed().as_millis() as u64,
                );
                return Ok(());
            }
        }
        self.writer.forward(&reply).await?;
        self.audit_statement(
            command,
            db,
            doc,
            decision,
            None,
            started.elapsed().as_millis() as u64,
        );
        Ok(())
    }

    async fn reject(&mut self, msg: &Message, command: &str, db: &str, reason: &str) -> Result<()> {
        let err = build_error_doc(13, "Unauthorized", &format!("dbshield: {reason}"));
        self.writer
            .write_frame(&build_op_msg(0, msg.request_id, &err))
            .await?;
        let mut ev = AuditEvent::base(&self.session_id, "statement");
        ev.engine = Some("mongodb".into());
        ev.kind = Some(command.to_string());
        ev.sql = Some(format!("{command} {db}"));
        ev.decision = Some("rejected".into());
        ev.reason = Some(reason.to_string());
        self.shared.audit.emit(ev);
        Ok(())
    }

    fn audit_statement(
        &self,
        command: &str,
        db: &str,
        doc: &bson::Document,
        decision: &str,
        reason: Option<String>,
        duration_ms: u64,
    ) {
        let mut ev = AuditEvent::base(&self.session_id, "statement");
        ev.engine = Some("mongodb".into());
        ev.kind = Some(command.to_string());
        ev.sql = Some(render_command(command, db, doc));
        ev.decision = Some(decision.to_string());
        ev.reason = reason;
        ev.duration_ms = Some(duration_ms);
        self.shared.audit.emit(ev);
    }

    fn audit_violation(&self, what: &str) {
        let mut ev = AuditEvent::base(&self.session_id, "protocol_violation");
        ev.engine = Some("mongodb".into());
        ev.reason = Some(what.to_string());
        self.shared.audit.emit(ev);
    }
}

fn is_legacy(doc: &bson::Document) -> bool {
    matches!(
        crate::mongo::wire::command_name(doc),
        Some("isMaster") | Some("ismaster")
    )
}

/// The SQL-text analog: command + namespace + the command document as
/// relaxed JSON, truncated. Filter values may embed data — exactly as SQL
/// literals do on the other engines.
fn render_command(command: &str, db: &str, doc: &bson::Document) -> String {
    const MAX: usize = 2048;
    let target = doc
        .get_str(command)
        .map(|coll| format!("{db}.{coll}"))
        .unwrap_or_else(|_| db.to_string());
    let mut json = bson::Bson::Document(doc.clone())
        .into_relaxed_extjson()
        .to_string();
    if json.len() > MAX {
        let mut cut = MAX;
        while !json.is_char_boundary(cut) {
            cut -= 1;
        }
        json.truncate(cut);
        json.push('…');
    }
    format!("{command} {target} {json}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Engine, Settings, SslMode, UpstreamConfig};
    use crate::mongo::proxy::upstream::ServerSnapshot;
    use crate::mongo::wire::{build_op_msg, MessageReader, DEFAULT_MAX_MESSAGE_LEN, OP_MSG};
    use bson::doc;

    fn test_shared(audit: crate::audit::AuditHandle) -> Arc<Shared> {
        Arc::new(Shared {
            settings: Settings {
                engine: Engine::MongoDb,
                upstream: UpstreamConfig {
                    host: "127.0.0.1".into(),
                    port: 1, // never dialed in these tests
                    user: "u".into(),
                    password: "p".into(),
                    database: "app".into(),
                    auth_database: None,
                    sslmode: SslMode::Disable,
                },
                listen: "127.0.0.1:0".parse().unwrap(),
                allow_remote: false,
                max_rows: 1000,
                timeout: std::time::Duration::from_secs(15),
                deny_tables: vec![],
                masks: vec![],
                audit_path: "/dev/null".into(),
                allow_copy_to: false,
                layer1_enforce: true,
                probe_iterations: 1,
            },
            audit,
            snapshot: ServerSnapshot {
                version: "8.0-test".into(),
                max_wire: 25,
                min_wire: 0,
                max_bson_object_size: 16777216,
                max_message_size_bytes: 48000000,
                max_write_batch_size: 100000,
                logical_session_timeout_minutes: Some(30),
                sasl_mechanisms: vec![],
            },
            deny: vec![],
        })
    }

    /// Drives one client frame through a session; returns the reply doc.
    async fn one_exchange(frame: bytes::Bytes) -> bson::Document {
        let audit = crate::audit::AuditHandle::disabled();
        let (client, server) = tokio::io::duplex(1 << 20);
        let shared = test_shared(audit);
        let session = Session::new(Box::new(server) as crate::net::BoxedStream, shared, "s1");
        let task = tokio::spawn(session.run());
        let (r, mut w) = tokio::io::split(client);
        use tokio::io::AsyncWriteExt;
        w.write_all(&frame).await.unwrap();
        let mut reader = MessageReader::new(r);
        let reply = reader
            .next_message(DEFAULT_MAX_MESSAGE_LEN)
            .await
            .unwrap()
            .expect("a reply");
        // Shut the write half down (not just drop it): under tokio::io::split
        // the underlying duplex stays open while the read half `r` lives, so a
        // bare `drop(w)` never delivers EOF and the session's next_message —
        // hence task.await — blocks forever. shutdown() closes the client→server
        // direction so the session sees a clean disconnect and returns.
        w.shutdown().await.unwrap();
        let _ = task.await;
        assert_eq!(reply.op_code, OP_MSG);
        crate::mongo::wire::parse_op_msg(&reply).unwrap().doc
    }

    #[tokio::test]
    async fn hello_is_answered_by_the_proxy() {
        let d = one_exchange(build_op_msg(1, 0, &doc! {"hello": 1, "$db": "admin"})).await;
        assert!(d.get_bool("isWritablePrimary").unwrap());
        assert!(d.get_bool("readOnly").unwrap());
    }

    #[tokio::test]
    async fn write_command_is_rejected_synthetically() {
        let d = one_exchange(build_op_msg(
            1,
            0,
            &doc! {"insert": "users", "documents": [{"a": 1}], "$db": "app"},
        ))
        .await;
        assert_eq!(d.get_f64("ok").unwrap(), 0.0);
        assert_eq!(d.get_i32("code").unwrap(), 13);
        assert!(d.get_str("errmsg").unwrap().contains("dbshield"));
    }

    #[tokio::test]
    async fn compressed_frame_tears_down() {
        for frame in [
            // OP_COMPRESSED header with an empty body
            {
                let mut f = 16i32.to_le_bytes().to_vec();
                f.extend_from_slice(&1i32.to_le_bytes());
                f.extend_from_slice(&0i32.to_le_bytes());
                f.extend_from_slice(&crate::mongo::wire::OP_COMPRESSED.to_le_bytes());
                f
            },
        ] {
            let audit = crate::audit::AuditHandle::disabled();
            let (client, server) = tokio::io::duplex(1 << 16);
            let session = Session::new(
                Box::new(server) as crate::net::BoxedStream,
                test_shared(audit),
                "s2",
            );
            let task = tokio::spawn(session.run());
            use tokio::io::AsyncWriteExt;
            let (_r, mut w) = tokio::io::split(client);
            w.write_all(&frame).await.unwrap();
            let err = task.await.unwrap().unwrap_err();
            assert!(err.to_string().contains("OP_COMPRESSED"), "got: {err}");
        }
    }
}
