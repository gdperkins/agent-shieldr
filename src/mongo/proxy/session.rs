//! MongoDB session relay: one command, one reply. Layer 1 (command
//! allowlist) runs here; layer 2 is the preflight-verified read-only
//! upstream user. The data path forwards raw frames — only proxy-answered
//! hellos and synthetic errors are proxy-built in M1.

use super::client_side::build_hello_doc;
use super::upstream::{self, Upstream};
use super::Shared;
use crate::audit::AuditEvent;
use crate::mongo::classify::{classify, Verdict};
use crate::mongo::cursors::{cursor_kind_for, CursorEntry, CursorKind, CursorRegistry};
use crate::mongo::documents;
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
    /// Per-session cursor registry: tracks every live cursor id created by a
    /// cursor-creating reply (find/aggregate/listIndexes/listCollections)
    /// against the db it was issued under and its kind, for reply-side
    /// deny-filtering and the getMore known-id policy.
    cursors: CursorRegistry,
}

/// Outcome fields for `audit_statement`, bundled to keep its argument count
/// under the clippy threshold. `forwarded`: the rewritten command actually
/// sent upstream, when the relay path applied one (maxTimeMS injection) —
/// populates the audit event's `sql_forwarded` (parity with the PG/MySQL
/// engines). `None` on the non-rewritten path and for the reply-only
/// listCollections/getMore filter (that rewrite happens on the response, not
/// the forwarded request, so `sql` alone already reflects what was sent
/// upstream).
struct RelayOutcome<'a> {
    decision: &'a str,
    reason: Option<String>,
    duration_ms: u64,
    forwarded: Option<&'a bson::Document>,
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
            cursors: CursorRegistry::default(),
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
                self.audit_statement(
                    &command,
                    &db,
                    &parsed.doc,
                    RelayOutcome {
                        decision: "allowed",
                        reason: None,
                        duration_ms: 0,
                        forwarded: None,
                    },
                );
                Ok(())
            }
            Verdict::AllowRelay {
                command: canonical,
                rewrite,
            } => {
                // Known-id policy: a getMore for a cursor the proxy never
                // registered is refused here, before any upstream contact —
                // the proxy never fetches data from a cursor it didn't create
                // through an approved command.
                if canonical == "getMore" {
                    let known = parsed
                        .doc
                        .get_i64("getMore")
                        .map(|id| self.cursors.contains(id))
                        .unwrap_or(false);
                    if !known {
                        return self.refuse_unknown_cursor(&msg, &command, &db).await;
                    }
                }
                self.relay(&msg, canonical, &db, &parsed.doc, rewrite).await
            }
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
        // Cursor accounting (always-on, streaming-safe): register a
        // cursor-creating reply's cursor id so the getMore known-id policy (and
        // M4 masking / M5 caps) can find it later. Reads only cursor.id via
        // RawDocument — the result batch is never buffered.
        self.account_cursor(command, db, &reply);
        // Determine (streaming-safe, via extract_cursor_id — never
        // parse_op_msg on a getMore reply, whose nextBatch is the result set
        // and must not be buffered) whether this getMore just exhausted its
        // cursor. Do NOT remove yet: filtered_reply_frame below still needs
        // the entry present to decide listCollections filtering. Removed
        // after the reply is sent, so this single site covers every getMore
        // exit path uniformly (Data and ListCollections cursors alike).
        let exhausted_getmore_id: Option<i64> =
            if command == "getMore" && documents::extract_cursor_id(&reply) == Some(0) {
                doc.get_i64("getMore").ok()
            } else {
                None
            };
        // Deny-collections: hide denied collections from listCollections
        // output — including subsequent getMore batches of a tracked
        // listCollections cursor. A separate reply-side rewrite from the
        // request-side maxTimeMS injection above — both may apply to one
        // command. Fail closed on parse failure while a deny-list is active;
        // never forward an unparsed reply in that case.
        match self.filtered_reply_frame(command, db, doc, msg.request_id, &reply) {
            Ok(Some(frame)) => {
                self.writer.write_frame(&frame).await?;
                self.audit_statement(
                    command,
                    db,
                    doc,
                    RelayOutcome {
                        decision,
                        reason: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                        forwarded: rewrite.as_ref(),
                    },
                );
            }
            Ok(None) => {
                self.writer.forward(&reply).await?;
                self.audit_statement(
                    command,
                    db,
                    doc,
                    RelayOutcome {
                        decision,
                        reason: None,
                        duration_ms: started.elapsed().as_millis() as u64,
                        forwarded: rewrite.as_ref(),
                    },
                );
            }
            Err(e) => {
                self.audit_violation(&e.to_string());
                bail!("{e}");
            }
        }
        if let Some(id) = exhausted_getmore_id {
            self.cursors.remove(id);
        }
        Ok(())
    }

    /// Registers a cursor-creating reply's cursor id in the registry, always
    /// (independent of deny-collections) so the getMore known-id policy can find
    /// it. Uses the zero-copy extractor — a find/aggregate result batch is never
    /// materialized here. getMore exhaustion-unregister happens in `relay`;
    /// killCursors removal happens in `filtered_reply_frame`; other commands
    /// create no cursor.
    fn account_cursor(&mut self, command: &str, db: &str, reply: &Message) {
        if let Some(kind) = cursor_kind_for(command) {
            if let Some(cid) = documents::extract_cursor_id(reply) {
                self.cursors.register(
                    cid,
                    CursorEntry {
                        db: db.to_string(),
                        kind,
                    },
                );
            }
        }
    }

    /// Decides the outbound reply frame for deny-collections filtering,
    /// fail-closed. `Ok(Some(frame))`: send this rewritten frame instead of
    /// the upstream reply. `Ok(None)`: forward the reply verbatim (no
    /// deny-list active, command untracked, or nothing was filtered).
    /// `Err`: the reply could not be trusted while a deny-list is active —
    /// the caller must audit the violation and tear the session down rather
    /// than forward it.
    ///
    /// listCollections: registers a non-zero `cursor.id` against `db` (a
    /// later getMore batch from the same cursor may hold denied names the
    /// first batch never saw — see `cursors`) and filters
    /// `cursor.firstBatch`. getMore: if the request's cursor id is a tracked
    /// listCollections cursor, filters `cursor.nextBatch` against the db it
    /// was registered under (the registry, not the getMore command's `$db`,
    /// is authoritative — they should always match); exhaustion-unregister is
    /// NOT done here — `relay`'s reply tail does it once, uniformly, for
    /// every getMore (Data and ListCollections cursors alike), streaming-safe
    /// via `extract_cursor_id`. killCursors: drops killed ids from the
    /// registry — best-effort hygiene; the registry is dropped at session end
    /// regardless.
    fn filtered_reply_frame(
        &mut self,
        command: &str,
        db: &str,
        doc: &bson::Document,
        request_id: i32,
        reply: &Message,
    ) -> Result<Option<bytes::Bytes>> {
        if self.shared.deny.is_empty() {
            return Ok(None);
        }
        match command {
            "listCollections" => {
                let parsed_reply = parse_op_msg(reply).map_err(|e| {
                    anyhow::anyhow!(
                        "listCollections reply parse failed with deny-collections active: {e}"
                    )
                })?;
                let cid = documents::reply_cursor_id(&parsed_reply.doc);
                self.cursors.register(
                    cid,
                    CursorEntry {
                        db: db.to_string(),
                        kind: CursorKind::ListCollections,
                    },
                );
                Ok(
                    documents::filter_collections_batch(&parsed_reply.doc, db, &self.shared.deny)
                        .map(|filtered| build_op_msg(0, request_id, &filtered)),
                )
            }
            "getMore" => {
                let Some(cid) = doc.get_i64("getMore").ok() else {
                    return Ok(None);
                };
                let Some(entry) = self.cursors.get(cid) else {
                    return Ok(None);
                };
                if entry.kind != CursorKind::ListCollections {
                    return Ok(None);
                }
                let reg_db = entry.db.clone();
                let parsed_reply = parse_op_msg(reply).map_err(|e| {
                    anyhow::anyhow!(
                        "tracked listCollections getMore reply parse failed with deny-collections active: {e}"
                    )
                })?;
                // Exhaustion-unregister lives solely in `relay` now (streaming-
                // safe via extract_cursor_id, covers Data cursors too) — not
                // here.
                Ok(documents::filter_collections_batch(
                    &parsed_reply.doc,
                    &reg_db,
                    &self.shared.deny,
                )
                .map(|filtered| build_op_msg(0, request_id, &filtered)))
            }
            "killCursors" => {
                if let Ok(ids) = doc.get_array("cursors") {
                    for id in ids {
                        if let Some(v) = id.as_i64() {
                            self.cursors.remove(v);
                        }
                    }
                }
                Ok(None)
            }
            _ => Ok(None),
        }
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

    /// Synthesizes a CursorNotFound (43) reply for a getMore on a cursor the
    /// proxy never registered. No upstream contact — the proxy never fetches
    /// data from a cursor it didn't create through an approved command.
    /// Audited as a rejected statement so the attempt is on the record.
    async fn refuse_unknown_cursor(
        &mut self,
        msg: &Message,
        command: &str,
        db: &str,
    ) -> Result<()> {
        let err = build_error_doc(
            43,
            "CursorNotFound",
            "dbshield: cursor id not recognized (unknown to this session)",
        );
        self.writer
            .write_frame(&build_op_msg(0, msg.request_id, &err))
            .await?;
        let mut ev = AuditEvent::base(&self.session_id, "statement");
        ev.engine = Some("mongodb".into());
        ev.kind = Some(command.to_string());
        ev.sql = Some(format!("{command} {db}"));
        ev.decision = Some("rejected".into());
        ev.reason = Some("unknown cursor id".into());
        self.shared.audit.emit(ev);
        Ok(())
    }

    fn audit_statement(
        &self,
        command: &str,
        db: &str,
        doc: &bson::Document,
        outcome: RelayOutcome,
    ) {
        let mut ev = AuditEvent::base(&self.session_id, "statement");
        ev.engine = Some("mongodb".into());
        ev.kind = Some(command.to_string());
        ev.sql = Some(render_command(command, db, doc));
        ev.sql_forwarded = outcome.forwarded.map(|d| render_command(command, db, d));
        ev.decision = Some(outcome.decision.to_string());
        ev.reason = outcome.reason;
        ev.duration_ms = Some(outcome.duration_ms);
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
    async fn getmore_on_unknown_cursor_is_refused_without_upstream() {
        // Fresh session, empty registry: a getMore for any id must be refused
        // with CursorNotFound (43) and must NOT dial the upstream (the test
        // shared config points at port 1, which would fail to connect if
        // dialed — so a clean CursorNotFound reply proves no upstream contact).
        let d = one_exchange(build_op_msg(
            1,
            0,
            &doc! {"getMore": 999i64, "collection": "users", "$db": "app"},
        ))
        .await;
        assert_eq!(d.get_f64("ok").unwrap(), 0.0);
        assert_eq!(d.get_i32("code").unwrap(), 43);
        assert_eq!(d.get_str("codeName").unwrap(), "CursorNotFound");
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
