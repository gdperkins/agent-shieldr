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
use anyhow::{bail, Context, Result};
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
    /// Session-wide accumulator for the final `mask_summary` event — PG/MySQL
    /// parity. Folded from each masked reply's per-field counts via
    /// `MaskCounts::merge`.
    mask_totals: documents::MaskCounts,
    /// The masked-column audit entries for the reply currently being sent,
    /// set by `data_reply_frame` and consumed (`take`n) by the relay tail's
    /// masked-frame arm so `audit_statement` can attach them to the single
    /// per-command `statement` event (no separate masked event).
    last_masked: Option<Vec<crate::audit::MaskedColumn>>,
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
    /// Masked-column tallies for this reply, when field masking rewrote it
    /// (PG/MySQL parity: one `statement` event carries `masked`, rather than
    /// a separate per-statement masked event). `None` on every non-masked
    /// path.
    masked: Option<Vec<crate::audit::MaskedColumn>>,
    /// M5: cumulative documents forwarded on this cursor as of this reply
    /// (== the cap on an overflow). `None` on non-Data / non-cursor replies.
    rows: Option<u64>,
}

/// One Data reply's row-cap decision (M5 Layer B). `forwarded_total` is the
/// cumulative document count forwarded on this cursor including this reply,
/// clamped to the cap — audited as `rows`. `hit` is Some exactly when this
/// reply reaches or exceeds the cap with rows still available upstream: the
/// caller truncates the batch, closes the client cursor, and kills the real
/// upstream one.
struct RowCap {
    forwarded_total: u64,
    hit: Option<CapHit>,
}

/// The truncate-close-kill instruction for an over-cap reply.
struct CapHit {
    /// Documents to retain in this reply's batch (`max_rows - prior`, capped
    /// at the batch length — equals the batch length when the cap is reached
    /// exactly and more rows remain upstream).
    keep: u64,
    /// The real upstream cursor id to cancel; 0 means the server already
    /// exhausted the cursor in a single batch (no upstream cursor to kill).
    real_cursor_id: i64,
    /// The cursor's real namespace (`cursor.ns`), the target of the upstream
    /// killCursors command.
    ns_db: String,
    ns_collection: String,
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
            mask_totals: documents::MaskCounts::default(),
            last_masked: None,
        }
    }

    fn max_len(&self) -> usize {
        self.shared.snapshot.max_message_size_bytes.max(1) as usize
    }

    pub async fn run(mut self) -> Result<()> {
        loop {
            let msg = match self.reader.next_message(self.max_len()).await? {
                Some(m) => m,
                None => {
                    self.emit_mask_summary();
                    return Ok(()); // clean disconnect
                }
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
            classify(
                &parsed.doc,
                &self.shared.deny,
                self.shared.settings.timeout,
                self.shared.settings.max_rows,
            )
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
                        masked: None,
                        rows: None,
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
                // distinct returns {values: [...]} inline (no cursor) — the raw
                // values of `key` for the target collection — so it bypasses
                // name-based field masking unless refused here. Only classify()
                // sees the allowlist; only the session has the mask rules + view
                // catalog needed to resolve `key` to a masking decision.
                if canonical == "distinct" {
                    if let Some(reason) = self.distinct_refusal_reason(&db, &parsed.doc) {
                        return self.reject(&msg, &command, &db, &reason).await;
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
                    self.audit_violation(&format!("upstream connection failed: {e:#}"));
                    let err = build_error_doc(
                        6, // HostUnreachable
                        "HostUnreachable",
                        &format!("agent-shieldr: upstream connection failed: {e:#}"),
                    );
                    self.writer
                        .write_frame(&build_op_msg(0, msg.request_id, &err))
                        .await?;
                    bail!(e.context("lazy upstream dial"));
                }
                Err(_elapsed) => {
                    self.audit_violation("upstream connection timed out");
                    let err = build_error_doc(
                        6, // HostUnreachable
                        "HostUnreachable",
                        "agent-shieldr: upstream connection timed out",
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
            None => {
                self.audit_violation("upstream closed mid-command");
                bail!("upstream closed mid-command");
            }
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
        // M5 Layer B — runtime row cap. Count this reply's result batch
        // (zero-copy) and fold it into the per-cursor running total; a reply
        // that reaches the cap with rows still upstream returns a CapHit
        // (truncate + close + kill). Non-Data replies return None.
        let cap = self.account_row_cap(command, db, doc, &reply);

        // Cursor accounting: register a Data/ListCollections cursor's id (mask
        // plan + initial row count). Skip ONLY on a first-batch cap HIT — the
        // client cursor is being closed and the real upstream one killed, so no
        // live entry should exist. An under-cap Data reply (cap = Some, hit =
        // None) MUST still register, or its getMore would be refused by the
        // known-id policy — so guard on the hit, not on `cap.is_some()`.
        if cap.as_ref().and_then(|c| c.hit.as_ref()).is_none() {
            self.account_cursor(command, db, doc, &reply);
        }

        let exhausted_getmore_id: Option<i64> =
            if command == "getMore" && documents::extract_cursor_id(&reply) == Some(0) {
                doc.get_i64("getMore").ok()
            } else {
                None
            };
        if command == "killCursors" {
            self.reconcile_killed_cursors(&reply);
        }

        // Reply rewrite: listCollections deny-filter (metadata; never capped),
        // else the Data-reply path (masking AND/OR cap truncation, one parse).
        let outbound = match self.filtered_reply_frame(command, db, doc, msg.request_id, &reply) {
            Ok(Some(f)) => Some(f),
            Ok(None) => match self.data_reply_frame(
                command,
                db,
                doc,
                msg.request_id,
                &reply,
                cap.as_ref().and_then(|c| c.hit.as_ref()),
            ) {
                Ok(m) => m,
                Err(e) => {
                    self.audit_violation(&e.to_string());
                    bail!("{e}");
                }
            },
            Err(e) => {
                self.audit_violation(&e.to_string());
                bail!("{e}");
            }
        };

        // Cap fired: cancel the real upstream cursor in the between-commands
        // window on the session's own connection (Task 5 implements
        // kill_upstream_cursor). Placed BEFORE the client write so a failed
        // kill fails closed (the client gets a torn connection, never a
        // response leaving an orphaned cursor). Drops the entry from the
        // registry on success.
        if let Some(hit) = cap.as_ref().and_then(|c| c.hit.as_ref()) {
            if let Err(e) = self.kill_upstream_cursor(hit).await {
                self.audit_violation(&format!("row-cap upstream killCursors failed: {e:#}"));
                bail!("row-cap upstream killCursors failed: {e:#}");
            }
            self.cursors.remove(hit.real_cursor_id);
        }

        let reason = cap
            .as_ref()
            .and_then(|c| c.hit.as_ref())
            .map(|_| "row cap exceeded; upstream canceled".to_string());
        let rows = cap.as_ref().map(|c| c.forwarded_total);
        match outbound {
            Some(frame) => {
                self.writer.write_frame(&frame).await?;
                let masked = self.last_masked.take();
                self.audit_statement(
                    command,
                    db,
                    doc,
                    RelayOutcome {
                        decision,
                        reason,
                        duration_ms: started.elapsed().as_millis() as u64,
                        forwarded: rewrite.as_ref(),
                        masked,
                        rows,
                    },
                );
            }
            None => {
                self.writer.forward(&reply).await?;
                self.audit_statement(
                    command,
                    db,
                    doc,
                    RelayOutcome {
                        decision,
                        reason,
                        duration_ms: started.elapsed().as_millis() as u64,
                        forwarded: rewrite.as_ref(),
                        masked: None,
                        rows,
                    },
                );
            }
        }
        if let Some(id) = exhausted_getmore_id {
            self.cursors.remove(id);
        }
        Ok(())
    }

    /// Cancels the real upstream cursor for a capped read, on the session's own
    /// connection in the between-commands window. The MySQL M5 asymmetry
    /// restated for the request-response model: MySQL cannot cancel on a
    /// connection with a query in flight, so it opens a side connection; a
    /// MongoDB reply has fully arrived by the time the cap fires, so the
    /// session connection is idle and ready for the killCursors — no side
    /// connection needed. `real_cursor_id == 0` means the server already
    /// exhausted the cursor in a single batch (nothing to kill). Any failure
    /// propagates so the caller tears the session down (fail closed): a cursor
    /// agent-shieldr started reading must never be orphaned unacknowledged.
    /// `maxTimeMS` (injected) and the server cursor timeout are the backstop.
    async fn kill_upstream_cursor(&mut self, hit: &CapHit) -> Result<()> {
        if hit.real_cursor_id == 0 {
            return Ok(());
        }
        let up = self
            .upstream
            .as_mut()
            .context("row-cap killCursors: session has no upstream connection")?;
        // run_command appends $db and returns Err unless the reply is ok:1. A
        // cursor already gone (in cursorsNotFound) still yields ok:1 — the
        // desired end state; only a command/connection failure is an Err.
        up.run_command(
            &hit.ns_db,
            bson::doc! {
                "killCursors": hit.ns_collection.clone(),
                "cursors": [hit.real_cursor_id],
            },
        )
        .await
        .with_context(|| format!("row-cap killCursors for cursor {}", hit.real_cursor_id))?;
        Ok(())
    }

    /// Registers a cursor-creating reply's cursor id in the registry, always
    /// (independent of deny-collections) so the getMore known-id policy can find
    /// it. Uses the zero-copy extractor — a find/aggregate result batch is never
    /// materialized here. getMore exhaustion-unregister and killCursors
    /// removal both happen in `relay`, from the reply; other commands create
    /// no cursor.
    ///
    /// M4: a Data cursor also gets its masking plan resolved here (via
    /// `resolve_data_plan`, streaming-safe) and stored on the entry, so a
    /// later getMore reuses it in `data_reply_frame` rather than
    /// re-resolving the namespace — and, for an aggregate, re-collecting its
    /// `$lookup`-referenced collections — from each continuation reply. Using
    /// the SAME resolver `data_reply_frame` uses for firstBatch is what
    /// guarantees a getMore batch can never mask less than the first.
    fn account_cursor(&mut self, command: &str, db: &str, doc: &bson::Document, reply: &Message) {
        if let Some(kind) = cursor_kind_for(command) {
            if let Some(cid) = documents::extract_cursor_id(reply) {
                let mask = if kind == CursorKind::Data && !self.shared.settings.masks.is_empty() {
                    self.resolve_data_plan(command, db, doc, reply)
                } else {
                    documents::MaskPlan::default()
                };
                // M5: seed the running row count from this first batch so a
                // later getMore accounts from the right base (Data cursors
                // only; metadata cursors are not row-capped).
                let rows = if kind == CursorKind::Data {
                    documents::count_batch(reply).unwrap_or(0)
                } else {
                    0
                };
                self.cursors.register(
                    cid,
                    CursorEntry {
                        db: db.to_string(),
                        kind,
                        mask,
                        rows,
                    },
                );
            }
        }
    }

    /// Row-cap accounting for one Data reply (find/aggregate/listIndexes and
    /// their getMore continuations). Counts the reply's result batch zero-copy
    /// and folds it into the cursor's running total. Returns `None` for a
    /// non-Data reply (metadata getMore, inline command, unknown command —
    /// nothing to cap). For a Data reply it returns a `RowCap` whose `hit` is
    /// Some exactly when this reply reaches or exceeds the cap with rows still
    /// available upstream (`total > max_rows`, or `total == max_rows` with a
    /// nonzero upstream cursor id — closing it now avoids a needless empty
    /// getMore). On the non-overflow path it advances the per-cursor running
    /// total in place so the next getMore accounts from the right base.
    fn account_row_cap(
        &mut self,
        command: &str,
        db: &str,
        doc: &bson::Document,
        reply: &Message,
    ) -> Option<RowCap> {
        let prior = match command {
            "find" | "aggregate" | "listIndexes" => 0u64,
            "getMore" => {
                let cid = doc.get_i64("getMore").ok()?;
                let entry = self.cursors.get(cid)?;
                if entry.kind != CursorKind::Data {
                    return None; // listCollections metadata is not row-capped
                }
                entry.rows
            }
            _ => return None,
        };
        let batch_len = documents::count_batch(reply)?; // None = inline/no batch
        let max_rows = self.shared.settings.max_rows.max(0) as u64;
        let total = prior.saturating_add(batch_len);
        let real_cursor_id = documents::extract_cursor_id(reply).unwrap_or(0);
        let overflow = total > max_rows || (total == max_rows && real_cursor_id != 0);
        if overflow {
            let keep = max_rows.saturating_sub(prior).min(batch_len);
            let (ns_db, ns_collection) =
                documents::extract_ns(reply).unwrap_or((db.to_string(), String::new()));
            Some(RowCap {
                forwarded_total: max_rows,
                hit: Some(CapHit {
                    keep,
                    real_cursor_id,
                    ns_db,
                    ns_collection,
                }),
            })
        } else {
            if command == "getMore" {
                if let Ok(cid) = doc.get_i64("getMore") {
                    if let Some(entry) = self.cursors.get_mut(cid) {
                        entry.rows = total;
                    }
                }
            }
            Some(RowCap {
                forwarded_total: total,
                hit: None,
            })
        }
    }

    /// The masking plan for a Data-cursor reply (find/aggregate/listIndexes),
    /// resolved from the reply's namespace via the view catalog, UNIONED —
    /// for an aggregate — with every collection its pipeline reads via
    /// `$lookup`/`$graphLookup`/`$unionWith` (document-wide over-mask,
    /// provenance untracked). Used identically by `data_reply_frame`
    /// (firstBatch) and `account_cursor` (the plan getMore reuses), so
    /// continuation batches can never mask less than the first.
    fn resolve_data_plan(
        &self,
        command: &str,
        db: &str,
        doc: &bson::Document,
        reply: &Message,
    ) -> documents::MaskPlan {
        match command {
            "find" | "listIndexes" => documents::extract_ns(reply)
                .map(|(ns_db, coll)| {
                    documents::plan_for_collection(
                        &self.shared.settings.masks,
                        &ns_db,
                        &coll,
                        &self.shared.catalog,
                    )
                })
                .unwrap_or_default(),
            "aggregate" => {
                let mut plan = documents::extract_ns(reply)
                    .map(|(ns_db, coll)| {
                        documents::plan_for_collection(
                            &self.shared.settings.masks,
                            &ns_db,
                            &coll,
                            &self.shared.catalog,
                        )
                    })
                    .unwrap_or_default();
                // Union the $lookup-referenced plan EVEN IF ns extraction
                // failed — lookup masking must not depend on ns extraction.
                if let Ok(pipeline) = doc.get_array("pipeline") {
                    let ns_db = documents::extract_ns(reply)
                        .map(|(d, _)| d)
                        .unwrap_or_else(|| db.to_string());
                    let lookup = documents::lookup_referenced_plan(
                        &self.shared.settings.masks,
                        &ns_db,
                        pipeline,
                        &self.shared.catalog,
                    );
                    for (field, strat) in lookup.into_pairs() {
                        if plan.strategy_for(&field).is_none() {
                            plan.push(&field, strat);
                        }
                    }
                }
                plan
            }
            _ => documents::MaskPlan::default(),
        }
    }

    /// Reconciles the cursor registry against a killCursors reply's
    /// `cursorsKilled` array — the SERVER's account of which ids it actually
    /// killed, not the ids the client's request asked to kill. A client
    /// can't force agent-shieldr to forget a cursor the server kept alive (e.g. an
    /// unknown id, or one it declines to kill for any reason), so the
    /// registry only drops what `cursorsKilled` confirms. The reply is a
    /// small id-array document (`{cursorsKilled, cursorsNotFound,
    /// cursorsAlive, ok}`, no result batch), so a full parse is fine here;
    /// a parse failure is not fatal — it just means no ids are reconciled
    /// this round (best-effort hygiene; the registry is dropped wholesale at
    /// session end regardless).
    fn reconcile_killed_cursors(&mut self, reply: &Message) {
        let Ok(parsed) = parse_op_msg(reply) else {
            return;
        };
        let Ok(killed) = parsed.doc.get_array("cursorsKilled") else {
            return;
        };
        for id in killed {
            if let Some(v) = id.as_i64() {
                self.cursors.remove(v);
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
    /// via `extract_cursor_id`. killCursors is not deny-filtered (falls to
    /// `_ => Ok(None)`); its registry reconciliation happens in `relay`, from
    /// the reply's `cursorsKilled` array, not here.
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
                        mask: documents::MaskPlan::default(),
                        rows: 0,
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
            _ => Ok(None),
        }
    }

    /// Decides the outbound frame for a Data-cursor reply: field masking (M4)
    /// AND/OR row-cap truncation (M5), in a SINGLE parse. `Ok(Some(frame))`:
    /// send this rewritten frame. `Ok(None)`: forward the reply verbatim (no
    /// masks apply, no cap hit — the M3/M4 streaming path). `Err`: the reply
    /// had an applicable mask plan or a cap hit but could not be parsed — the
    /// caller fails closed.
    ///
    /// The namespace/count are read streaming-safe BEFORE any full parse
    /// (the caller passes the pre-computed `cap`); a Data reply that neither
    /// masks nor overflows is never materialized. When both apply, truncation
    /// runs first so masking only touches (and counts) the forwarded docs.
    fn data_reply_frame(
        &mut self,
        command: &str,
        db: &str,
        doc: &bson::Document,
        request_id: i32,
        reply: &Message,
        cap: Option<&CapHit>,
    ) -> Result<Option<bytes::Bytes>> {
        // Resolve the masking plan for this reply (empty = no masking).
        let plan = if self.shared.settings.masks.is_empty() {
            documents::MaskPlan::default()
        } else {
            match command {
                "find" | "aggregate" | "listIndexes" => {
                    if documents::extract_ns(reply).is_none() {
                        documents::MaskPlan::default()
                    } else {
                        self.resolve_data_plan(command, db, doc, reply)
                    }
                }
                "getMore" => match doc.get_i64("getMore").ok() {
                    Some(cid) => match self.cursors.get(cid) {
                        Some(entry) => entry.mask.clone(),
                        None => documents::MaskPlan::default(),
                    },
                    None => documents::MaskPlan::default(),
                },
                _ => documents::MaskPlan::default(),
            }
        };
        // Gate: nothing to rewrite — no mask plan and no cap hit — stream
        // verbatim (no parse_op_msg on this reply).
        if plan.is_empty() && cap.is_none() {
            return Ok(None);
        }
        // The documented streaming exception (mask and/or cap arm): a full
        // parse + in-place rewrite + re-encode of exactly this one reply. A
        // parse failure with masking or capping active fails closed.
        let parsed = parse_op_msg(reply)
            .map_err(|e| anyhow::anyhow!("data reply parse failed with mask/cap active: {e}"))?;
        let mut new_doc = parsed.doc;
        // Truncate FIRST so masking only touches the forwarded docs.
        if let Some(hit) = cap {
            documents::truncate_batch_and_close(&mut new_doc, hit.keep);
        }
        if !plan.is_empty() {
            let mut counts = documents::MaskCounts::default();
            if let Ok(cursor) = new_doc.get_document_mut("cursor") {
                for key in ["firstBatch", "nextBatch"] {
                    if let Ok(batch) = cursor.get_array_mut(key) {
                        for item in batch.iter_mut() {
                            if let bson::Bson::Document(d) = item {
                                documents::mask_document(d, &plan, &mut counts);
                            }
                        }
                    }
                }
            }
            if !counts.0.is_empty() {
                self.mask_totals.merge(&counts);
                self.last_masked = Some(masked_columns(&counts));
            }
        }
        Ok(Some(build_op_msg(0, request_id, &new_doc)))
    }

    /// Session-end aggregate, PG/MySQL parity: one event listing every
    /// masked field and its total tallies across the whole session, emitted
    /// once at clean disconnect.
    fn emit_mask_summary(&self) {
        if self.mask_totals.0.is_empty() {
            return;
        }
        let mut masked = masked_columns(&self.mask_totals);
        masked.sort_by(|a, b| a.column.cmp(&b.column));
        let mut ev = AuditEvent::base(&self.session_id, "mask_summary");
        ev.engine = Some("mongodb".into());
        ev.masked = Some(masked);
        self.shared.audit.emit(ev);
    }

    async fn reject(&mut self, msg: &Message, command: &str, db: &str, reason: &str) -> Result<()> {
        let err = build_error_doc(13, "Unauthorized", &format!("agent-shieldr: {reason}"));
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
            "agent-shieldr: cursor id not recognized (unknown to this session)",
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

    /// Refuses a `distinct` whose `key` resolves to a masked field for the
    /// target collection (via the view catalog + mask rules), because
    /// distinct returns the raw values of `key` inline — forwarding it would
    /// bypass field masking. Returns `Some(reason)` to refuse, `None` to
    /// allow. `distinct` on a non-masked field, or with masking off, is
    /// allowed. A malformed `distinct` (missing `distinct` or `key`) is also
    /// allowed to relay — the upstream errors on it, so no values leak.
    fn distinct_refusal_reason(&self, db: &str, doc: &bson::Document) -> Option<String> {
        if self.shared.settings.masks.is_empty() {
            return None;
        }
        let coll = doc.get_str("distinct").ok()?;
        let key = doc.get_str("key").ok()?;
        let plan = crate::mongo::documents::plan_for_collection(
            &self.shared.settings.masks,
            db,
            coll,
            &self.shared.catalog,
        );
        plan.strategy_for(key).map(|_| {
            format!(
                "distinct on masked field '{key}' is refused: it would return the field's raw values, bypassing field masking"
            )
        })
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
        ev.masked = outcome.masked;
        ev.rows = outcome.rows;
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

/// Converts per-field mask tallies into audit entries. A field whose only
/// activity was degradation (non-string values forced to null, no string
/// ever matched) gets the `degraded_to_null` suffix; otherwise the strategy
/// name alone. `fields` is the total count of values touched (masked +
/// degraded). Shared by the per-statement `masked` event
/// (`data_reply_frame`) and the session-end `mask_summary`
/// (`emit_mask_summary`) so both report identical wording for the same
/// tallies.
fn masked_columns(counts: &documents::MaskCounts) -> Vec<crate::audit::MaskedColumn> {
    counts
        .0
        .iter()
        .map(|(field, c)| crate::audit::MaskedColumn {
            column: field.clone(),
            strategy: if c.degraded > 0 && c.masked == 0 {
                format!("{} (degraded_to_null: non-string)", c.strategy)
            } else {
                c.strategy.to_string()
            },
            fields: c.masked + c.degraded,
        })
        .collect()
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
                redis_masks: vec![],
                audit_path: "/dev/null".into(),
                allow_copy_to: false,
                layer1_enforce: true,
                probe_iterations: 1,
                broker_file: None,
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
            catalog: crate::mongo::catalog::ViewCatalog::default(),
        })
    }

    /// `test_shared`, but with a deny-collections list built the same way
    /// `Proxy::bind` builds `Shared::deny` from `settings.deny_tables`.
    fn test_shared_with_deny(audit: crate::audit::AuditHandle, deny: Vec<String>) -> Arc<Shared> {
        let parsed_deny = deny
            .iter()
            .map(|e| crate::rules::DenyTable::parse(e))
            .collect();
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
                deny_tables: deny,
                masks: vec![],
                redis_masks: vec![],
                audit_path: "/dev/null".into(),
                allow_copy_to: false,
                layer1_enforce: true,
                probe_iterations: 1,
                broker_file: None,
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
            deny: parsed_deny,
            catalog: crate::mongo::catalog::ViewCatalog::default(),
        })
    }

    /// `test_shared`, but with a field-masking rule list parsed the same way
    /// `Proxy::bind` builds `Shared`'s masks from `settings.masks` strings.
    fn test_shared_with_masks(audit: crate::audit::AuditHandle, masks: Vec<String>) -> Arc<Shared> {
        let parsed_masks = masks
            .iter()
            .map(|m| crate::masking::MaskRule::parse(m).unwrap())
            .collect();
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
                masks: parsed_masks,
                redis_masks: vec![],
                audit_path: "/dev/null".into(),
                allow_copy_to: false,
                layer1_enforce: true,
                probe_iterations: 1,
                broker_file: None,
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
            catalog: crate::mongo::catalog::ViewCatalog::default(),
        })
    }

    /// `test_shared`, but with configurable field-masking rules AND a row cap
    /// (`max_rows`), for the M5 Layer B tests. Empty `masks` gives a cap-only
    /// session.
    fn test_shared_with_masks_and_cap(
        audit: crate::audit::AuditHandle,
        masks: Vec<String>,
        max_rows: i64,
    ) -> Arc<Shared> {
        let parsed_masks = masks
            .iter()
            .map(|m| crate::masking::MaskRule::parse(m).unwrap())
            .collect();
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
                max_rows,
                timeout: std::time::Duration::from_secs(15),
                deny_tables: vec![],
                masks: parsed_masks,
                redis_masks: vec![],
                audit_path: "/dev/null".into(),
                allow_copy_to: false,
                layer1_enforce: true,
                probe_iterations: 1,
                broker_file: None,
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
            catalog: crate::mongo::catalog::ViewCatalog::default(),
        })
    }

    /// A result doc with an `_id` and an `email`, for cap/mask batch tests.
    fn row(i: i32) -> bson::Document {
        doc! {"_id": i, "email": "a@b.com"}
    }

    /// Wraps a raw frame in a `Message`, reading the header fields the same
    /// way the real reader does — the same pattern as
    /// `documents::tests::msg`. Used to hand `filtered_reply_frame` /
    /// `reconcile_killed_cursors` a reply directly, without a live upstream.
    fn message_from(frame: bytes::Bytes) -> Message {
        Message {
            request_id: i32::from_le_bytes(frame[4..8].try_into().unwrap()),
            response_to: i32::from_le_bytes(frame[8..12].try_into().unwrap()),
            op_code: i32::from_le_bytes(frame[12..16].try_into().unwrap()),
            frame,
        }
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
        assert!(d.get_str("errmsg").unwrap().contains("agent-shieldr"));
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

    #[test]
    fn data_cursor_getmore_is_not_deny_filtered() {
        // A Data cursor's getMore must never be deny-filtered, even under an
        // active deny-list — its nextBatch is result data, not collection
        // metadata. (The M2 over-filter edge.)
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_deny(audit, vec!["payments".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-kind",
        );
        // Register cursor 77 as a Data cursor in db "app".
        session.cursors.register(
            77,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        // A getMore reply whose nextBatch has a doc named "payments".
        let reply_doc = doc! {
            "cursor": { "id": 77i64, "ns": "app.users",
                        "nextBatch": [ {"name": "payments", "amount": 5} ] },
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 1, &reply_doc));
        let out = session
            .filtered_reply_frame("getMore", "app", &doc! {"getMore": 77i64}, 1, &reply)
            .unwrap();
        assert!(
            out.is_none(),
            "a Data cursor getMore must be forwarded verbatim, not filtered"
        );
    }

    #[test]
    fn distinct_on_masked_field_is_refused() {
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks(audit, vec!["users.ssn:redact".into()]);
        let session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-d",
        );
        let reason =
            session.distinct_refusal_reason("app", &doc! {"distinct": "users", "key": "ssn"});
        assert!(
            reason.is_some(),
            "distinct on a masked field must be refused"
        );
    }

    #[test]
    fn distinct_on_unmasked_field_is_allowed() {
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks(audit, vec!["users.ssn:redact".into()]);
        let session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-d2",
        );
        assert!(
            session
                .distinct_refusal_reason("app", &doc! {"distinct": "users", "key": "country"})
                .is_none(),
            "distinct on a non-masked field is allowed"
        );
    }

    #[test]
    fn distinct_allowed_when_masking_off() {
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared(audit); // no masks
        let session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-d3",
        );
        assert!(
            session
                .distinct_refusal_reason("app", &doc! {"distinct": "users", "key": "ssn"})
                .is_none(),
            "no mask rules → distinct always allowed"
        );
    }

    #[test]
    fn kill_cursors_reconciles_from_the_reply_not_the_request() {
        // The registry must drop only the ids the SERVER's cursorsKilled
        // array confirms — a cursor the server kept alive (cursorsAlive, or
        // simply absent from cursorsKilled) must survive, even though the
        // client's killCursors request asked for it. Proves the fix isn't
        // "trust the request's cursors array" (the M2 behavior this task
        // replaces).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared(audit);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-killcursors",
        );
        session.cursors.register(
            10,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        session.cursors.register(
            20,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        // The client asked to kill both 10 and 20, but the server's reply
        // only confirms 10; 20 comes back in cursorsAlive (kept alive).
        let reply_doc = doc! {
            "cursorsKilled": [10i64],
            "cursorsNotFound": [],
            "cursorsAlive": [20i64],
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 1, &reply_doc));
        session.reconcile_killed_cursors(&reply);
        assert!(
            !session.cursors.contains(10),
            "cursorsKilled ids must be dropped from the registry"
        );
        assert!(
            session.cursors.contains(20),
            "a cursor the server kept alive (cursorsAlive) must survive reconciliation, \
             even though the client's request asked to kill it"
        );
    }

    #[test]
    fn kill_cursors_arm_removed_from_filtered_reply_frame() {
        // killCursors is not deny-filtered — filtered_reply_frame must fall
        // to `_ => Ok(None)` for it (registry reconciliation now lives in
        // `relay`, driven by the reply, not here).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_deny(audit, vec!["payments".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-kc-noop",
        );
        session.cursors.register(
            10,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        let reply_doc = doc! { "cursorsKilled": [10i64], "ok": 1.0 };
        let reply = message_from(build_op_msg(0, 1, &reply_doc));
        let out = session
            .filtered_reply_frame("killCursors", "app", &doc! {"cursors": [10i64]}, 1, &reply)
            .unwrap();
        assert!(out.is_none());
        // And it must not have reconciled the registry either — that's
        // relay's job now, not filtered_reply_frame's.
        assert!(session.cursors.contains(10));
    }

    #[test]
    fn data_reply_is_masked_when_a_rule_matches() {
        // find on app.users with a users.email:redact rule → firstBatch masked.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks(audit, vec!["users.email:redact".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-mask",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [{"_id": 1i32, "email": "a@b.com"}]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        let out = session
            .data_reply_frame("find", "app", &doc! {"find":"users"}, 7, &reply, None)
            .expect("mask ok")
            .expect("a rewritten frame");
        let parsed = crate::mongo::wire::parse_op_msg(&message_from(out))
            .unwrap()
            .doc;
        let batch = parsed
            .get_document("cursor")
            .unwrap()
            .get_array("firstBatch")
            .unwrap();
        assert_eq!(
            batch[0].as_document().unwrap().get_str("email").unwrap(),
            "[MASKED]"
        );
    }

    #[test]
    fn data_reply_streams_verbatim_when_no_rule_matches() {
        // find on app.logs with a users.email rule → no applicable rule → None (verbatim).
        // app.logs is marked known in the catalog (as a real preflight snapshot
        // would) so this exercises `collection_rules` scoping, not the
        // empty-catalog fail-closed-by-name path (covered separately).
        let audit = crate::audit::AuditHandle::disabled();
        let mut shared = test_shared_with_masks(audit, vec!["users.email:redact".into()]);
        Arc::get_mut(&mut shared)
            .unwrap()
            .catalog
            .insert_known(("app".into(), "logs".into()));
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-nomask",
        );
        let reply_doc = doc! {"cursor": {"id": 0i64, "ns": "app.logs",
        "firstBatch": [{"email": "a@b.com"}]}, "ok": 1.0};
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        assert!(
            session
                .data_reply_frame("find", "app", &doc! {"find":"logs"}, 7, &reply, None)
                .unwrap()
                .is_none(),
            "no applicable rule → verbatim"
        );
    }

    #[test]
    fn getmore_nextbatch_is_masked_from_stored_cursor_plan() {
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks(audit, vec!["users.email:redact".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-gm",
        );
        // A Data cursor on app.users with the email:redact plan, as account_cursor would store.
        let plan = crate::mongo::documents::plan_for_collection(
            &session.shared.settings.masks,
            "app",
            "users",
            &session.shared.catalog,
        );
        assert!(
            !plan.is_empty(),
            "precondition: the rule resolves to a non-empty plan"
        );
        session.cursors.register(
            42,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: plan,
                rows: 0,
            },
        );
        // A getMore continuation reply carrying nextBatch (NOT firstBatch).
        let reply_doc = doc! {
            "cursor": {"id": 42i64, "ns": "app.users", "nextBatch": [{"_id": 2i32, "email": "c@d.com"}]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 9, &reply_doc));
        let out = session
            .data_reply_frame("getMore", "app", &doc! {"getMore": 42i64}, 9, &reply, None)
            .expect("mask ok")
            .expect("a rewritten frame (stored plan is non-empty)");
        let parsed = crate::mongo::wire::parse_op_msg(&message_from(out))
            .unwrap()
            .doc;
        let batch = parsed
            .get_document("cursor")
            .unwrap()
            .get_array("nextBatch")
            .unwrap();
        assert_eq!(
            batch[0].as_document().unwrap().get_str("email").unwrap(),
            "[MASKED]"
        );
    }

    #[test]
    fn getmore_aggregate_lookup_is_masked_from_stored_plan() {
        // An aggregate on app.orders whose pipeline reads payments via
        // $lookup must mask payments.card document-wide, INCLUDING in getMore
        // continuation batches — the plan stored on the cursor (as
        // account_cursor would compute it, via resolve_data_plan) must be the
        // SAME plan firstBatch is masked with, not merely
        // plan_for_collection("orders") alone. This must FAIL if the stored
        // plan omitted the $lookup union (the getMore-leak class this task
        // fixes).
        use crate::masking::Strategy;
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks(audit, vec!["payments.card:redact".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-gm-lookup",
        );
        let agg_doc = doc! {
            "aggregate": "orders",
            "pipeline": [ {"$lookup": {"from": "payments", "as": "p"}} ],
            "$db": "app",
        };
        // The firstBatch reply (ns = app.orders) — resolve_data_plan reads
        // its ns exactly as account_cursor would from the real reply.
        let first_reply_doc = doc! {
            "cursor": {"id": 55i64, "ns": "app.orders", "firstBatch": []},
            "ok": 1.0,
        };
        let first_reply = message_from(build_op_msg(0, 5, &first_reply_doc));
        let plan = session.resolve_data_plan("aggregate", "app", &agg_doc, &first_reply);
        assert_eq!(
            plan.strategy_for("card"),
            Some(Strategy::Redact),
            "precondition: the resolved plan includes the $lookup-referenced field"
        );
        session.cursors.register(
            55,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: plan,
                rows: 0,
            },
        );
        // A getMore nextBatch containing a "card" field (looked up from
        // payments, not orders' own rules) must be masked.
        let getmore_reply_doc = doc! {
            "cursor": {"id": 55i64, "ns": "app.orders",
                       "nextBatch": [{"_id": 2i32, "card": "4111111111111111"}]},
            "ok": 1.0,
        };
        let getmore_reply = message_from(build_op_msg(0, 9, &getmore_reply_doc));
        let out = session
            .data_reply_frame(
                "getMore",
                "app",
                &doc! {"getMore": 55i64},
                9,
                &getmore_reply,
                None,
            )
            .expect("mask ok")
            .expect("a rewritten frame (stored plan is non-empty)");
        let parsed = crate::mongo::wire::parse_op_msg(&message_from(out))
            .unwrap()
            .doc;
        let batch = parsed
            .get_document("cursor")
            .unwrap()
            .get_array("nextBatch")
            .unwrap();
        assert_eq!(
            batch[0].as_document().unwrap().get_str("card").unwrap(),
            "[MASKED]"
        );
    }

    #[test]
    fn getmore_untracked_cursor_forwards_verbatim() {
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks(audit, vec!["users.email:redact".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-gm2",
        );
        // Cursor 999 was never registered.
        let reply_doc = doc! {
            "cursor": {"id": 999i64, "ns": "app.users", "nextBatch": [{"email": "c@d.com"}]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 9, &reply_doc));
        assert!(
            session
                .data_reply_frame("getMore", "app", &doc! {"getMore": 999i64}, 9, &reply, None)
                .unwrap()
                .is_none(),
            "an untracked cursor's getMore must forward verbatim (Ok(None))"
        );
    }

    #[tokio::test]
    async fn masked_reply_yields_one_statement_event_and_a_session_end_summary() {
        // Audit parity (Task 7): masking a reply must NOT emit its own audit
        // event. It only populates `last_masked` + `mask_totals`, which
        // `audit_statement` folds into the SAME `statement` event `relay`
        // already emits for the command, and `emit_mask_summary` rolls up at
        // session end. Proves the old double-emission (a separate `masked`
        // statement event per masked reply) is gone.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let shared = test_shared_with_masks(audit.clone(), vec!["users.email:redact".into()]);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-audit-mask",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [{"_id": 1i32, "email": "a@b.com"}]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        session
            .data_reply_frame("find", "app", &doc! {"find": "users"}, 7, &reply, None)
            .expect("mask ok")
            .expect("a rewritten frame");
        // No event emitted yet by data_reply_frame itself.
        let masked = session.last_masked.take();
        assert!(
            masked.is_some(),
            "masked columns staged for audit_statement"
        );
        session.audit_statement(
            "find",
            "app",
            &doc! {"find": "users"},
            RelayOutcome {
                decision: "allowed",
                reason: None,
                duration_ms: 0,
                forwarded: None,
                masked,
                rows: None,
            },
        );
        session.emit_mask_summary();
        audit.flush().await;

        let contents = std::fs::read_to_string(&path).unwrap();
        let events: Vec<crate::audit::AuditEvent> = contents
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let statements: Vec<_> = events.iter().filter(|e| e.event == "statement").collect();
        assert_eq!(
            statements.len(),
            1,
            "exactly one statement event per relayed command — no separate masked event"
        );
        let masked = statements[0]
            .masked
            .as_ref()
            .expect("masked columns recorded on the statement event");
        assert_eq!(masked[0].column, "email");
        assert_eq!(masked[0].strategy, "redact");
        assert_eq!(masked[0].fields, 1);

        let summaries: Vec<_> = events
            .iter()
            .filter(|e| e.event == "mask_summary")
            .collect();
        assert_eq!(summaries.len(), 1, "one session-end mask_summary");
        let summary_masked = summaries[0].masked.as_ref().expect("mask_summary columns");
        assert_eq!(summary_masked[0].column, "email");
        assert_eq!(summary_masked[0].fields, 1);
    }

    #[tokio::test]
    async fn kill_upstream_cursor_noop_for_single_batch_overflow() {
        // real_cursor_id 0 → the server already exhausted the cursor; there is
        // nothing to kill, so it must succeed WITHOUT an upstream connection.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 3);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-kill-noop",
        );
        let hit = CapHit {
            keep: 3,
            real_cursor_id: 0,
            ns_db: "app".into(),
            ns_collection: "users".into(),
        };
        session
            .kill_upstream_cursor(&hit)
            .await
            .expect("no upstream cursor to kill → Ok");
    }

    #[tokio::test]
    async fn kill_upstream_cursor_requires_upstream_when_id_nonzero() {
        // A real upstream cursor needs the session's upstream connection; with
        // none dialed (unit harness), the kill fails — which the relay turns
        // into a fail-closed teardown. The live-kill success path is proven in
        // the integration suite (Task 6).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 5);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-kill-fail",
        );
        let hit = CapHit {
            keep: 2,
            real_cursor_id: 99,
            ns_db: "app".into(),
            ns_collection: "users".into(),
        };
        assert!(
            session.kill_upstream_cursor(&hit).await.is_err(),
            "a real upstream cursor requires the upstream connection; fail closed"
        );
    }

    #[test]
    fn account_row_cap_first_batch_over_cap_returns_hit() {
        // cap 3, a single-batch find of 5 docs (cursor.id 0 → server already
        // exhausted, no upstream cursor to kill).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 3);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-first",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [row(0), row(1), row(2), row(3), row(4)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        let cap = session
            .account_row_cap("find", "app", &doc! {"find": "users"}, &reply)
            .expect("find is a Data reply");
        assert_eq!(cap.forwarded_total, 3, "clamped to the cap");
        let hit = cap.hit.expect("first batch overflows");
        assert_eq!(hit.keep, 3);
        assert_eq!(
            hit.real_cursor_id, 0,
            "single batch → no upstream cursor to kill"
        );
        assert_eq!(hit.ns_collection, "users");
    }

    #[test]
    fn account_row_cap_getmore_over_cap_returns_hit_and_ns() {
        // cap 5; cursor 42 already forwarded 3; a getMore nextBatch of 4
        // (total 7 > 5). NOTE: the reply's cursor.id (99) is deliberately made
        // DIFFERENT from the getMore request/registry id (42) ONLY to prove
        // `real_cursor_id` is read from the REPLY (the id we killCursors
        // upstream), not from the registry key. In production a getMore reply
        // always echoes the same id (or 0 when exhausted) — 42 here — so the
        // two are identical; the mismatch is a test artifact, not a real case.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 5);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-gm",
        );
        session.cursors.register(
            42,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 3,
            },
        );
        let reply_doc = doc! {
            "cursor": {"id": 99i64, "ns": "app.users",
                       "nextBatch": [row(0), row(1), row(2), row(3)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 9, &reply_doc));
        let cap = session
            .account_row_cap("getMore", "app", &doc! {"getMore": 42i64}, &reply)
            .expect("getMore on a Data cursor is accounted");
        assert_eq!(cap.forwarded_total, 5);
        let hit = cap.hit.expect("overflow");
        assert_eq!(hit.keep, 2, "5 - 3 already forwarded");
        assert_eq!(hit.real_cursor_id, 99);
        assert_eq!(
            (hit.ns_db.as_str(), hit.ns_collection.as_str()),
            ("app", "users")
        );
    }

    #[test]
    fn account_row_cap_under_cap_updates_running_total() {
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 1000);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-under",
        );
        session.cursors.register(
            42,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 3,
            },
        );
        let reply_doc = doc! {
            "cursor": {"id": 99i64, "ns": "app.users",
                       "nextBatch": [row(0), row(1), row(2), row(3)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 9, &reply_doc));
        let cap = session
            .account_row_cap("getMore", "app", &doc! {"getMore": 42i64}, &reply)
            .expect("accounted");
        assert!(cap.hit.is_none(), "under the cap → no overflow");
        assert_eq!(cap.forwarded_total, 7);
        assert_eq!(
            session.cursors.get(42).unwrap().rows,
            7,
            "running total advanced for the next getMore"
        );
    }

    #[test]
    fn account_row_cap_exact_cap_with_more_upstream_is_a_hit() {
        // total == max_rows AND a nonzero upstream cursor id → HIT (close now,
        // avoid a needless empty getMore).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 5);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-eq-hit",
        );
        let reply_doc = doc! {
            "cursor": {"id": 77i64, "ns": "app.users",
                       "nextBatch": [row(0), row(1), row(2), row(3), row(4)]},
            "ok": 1.0,
        };
        session.cursors.register(
            77,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        let reply = message_from(build_op_msg(0, 9, &reply_doc));
        let cap = session
            .account_row_cap("getMore", "app", &doc! {"getMore": 77i64}, &reply)
            .expect("data cursor accounted");
        let hit = cap.hit.expect("exact cap + more upstream is a hit");
        assert_eq!(hit.keep, 5);
        assert_eq!(cap.forwarded_total, 5);
    }

    #[test]
    fn account_row_cap_exact_cap_exhausted_is_not_a_hit() {
        // total == max_rows but the cursor is already exhausted (id 0) → NO hit
        // (nothing left upstream to cancel).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 5);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-eq-done",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [row(0), row(1), row(2), row(3), row(4)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 9, &reply_doc));
        let cap = session
            .account_row_cap("find", "app", &doc! {"find": "users"}, &reply)
            .expect("data cursor accounted");
        assert!(
            cap.hit.is_none(),
            "exact cap on an exhausted cursor is not a hit"
        );
        assert_eq!(cap.forwarded_total, 5);
    }

    #[test]
    fn data_reply_frame_truncates_and_closes_on_cap_hit() {
        // cap 3, single-batch find of 5 (no mask). data_reply_frame must
        // truncate to 3 and zero the cursor id, in one pass.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 3);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-trunc",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [row(0), row(1), row(2), row(3), row(4)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        let cap = session
            .account_row_cap("find", "app", &doc! {"find": "users"}, &reply)
            .expect("data");
        let out = session
            .data_reply_frame(
                "find",
                "app",
                &doc! {"find": "users"},
                7,
                &reply,
                cap.hit.as_ref(),
            )
            .expect("ok")
            .expect("rewritten (truncated) frame");
        let parsed = crate::mongo::wire::parse_op_msg(&message_from(out))
            .unwrap()
            .doc;
        let cursor = parsed.get_document("cursor").unwrap();
        assert_eq!(cursor.get_array("firstBatch").unwrap().len(), 3);
        assert_eq!(cursor.get_i64("id").unwrap(), 0);
    }

    #[test]
    fn data_reply_frame_applies_cap_and_mask_in_one_pass() {
        // cap 3 + users.email:redact. The 3 kept docs are masked; docs 4-5 are
        // dropped (never masked, never counted).
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec!["users.email:redact".into()], 3);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-mask",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users",
                       "firstBatch": [row(0), row(1), row(2), row(3), row(4)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        let cap = session
            .account_row_cap("find", "app", &doc! {"find": "users"}, &reply)
            .expect("data");
        let out = session
            .data_reply_frame(
                "find",
                "app",
                &doc! {"find": "users"},
                7,
                &reply,
                cap.hit.as_ref(),
            )
            .expect("ok")
            .expect("rewritten frame");
        let parsed = crate::mongo::wire::parse_op_msg(&message_from(out))
            .unwrap()
            .doc;
        let batch = parsed
            .get_document("cursor")
            .unwrap()
            .get_array("firstBatch")
            .unwrap();
        assert_eq!(batch.len(), 3, "truncated to cap");
        for b in batch {
            assert_eq!(
                b.as_document().unwrap().get_str("email").unwrap(),
                "[MASKED]"
            );
        }
        // Only the 3 forwarded docs were counted as masked.
        assert_eq!(session.last_masked.as_ref().unwrap()[0].fields, 3);
    }

    #[test]
    fn data_reply_frame_verbatim_when_no_cap_no_mask() {
        // No mask, under cap → Ok(None), the M3/M4 verbatim path.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 1000);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-verbatim",
        );
        let reply_doc = doc! {
            "cursor": {"id": 0i64, "ns": "app.users", "firstBatch": [row(0), row(1)]},
            "ok": 1.0,
        };
        let reply = message_from(build_op_msg(0, 7, &reply_doc));
        assert!(
            session
                .data_reply_frame("find", "app", &doc! {"find": "users"}, 7, &reply, None)
                .unwrap()
                .is_none(),
            "no cap, no mask → verbatim"
        );
    }

    #[test]
    fn account_row_cap_ignores_metadata_and_inline() {
        // listCollections getMore (metadata) and count (inline) are not capped.
        let audit = crate::audit::AuditHandle::disabled();
        let shared = test_shared_with_masks_and_cap(audit, vec![], 1);
        let mut session = Session::new(
            Box::new(tokio::io::duplex(1 << 16).0) as crate::net::BoxedStream,
            shared,
            "s-cap-meta",
        );
        session.cursors.register(
            7,
            crate::mongo::cursors::CursorEntry {
                db: "app".into(),
                kind: crate::mongo::cursors::CursorKind::ListCollections,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        let lc = message_from(build_op_msg(
            0,
            1,
            &doc! {"cursor": {"id": 7i64, "ns": "app.$cmd.listCollections",
            "nextBatch": [{"name": "a"}, {"name": "b"}]}, "ok": 1.0},
        ));
        assert!(
            session
                .account_row_cap("getMore", "app", &doc! {"getMore": 7i64}, &lc)
                .is_none(),
            "listCollections metadata is not row-capped"
        );
        let inline = message_from(build_op_msg(0, 1, &doc! {"n": 5i32, "ok": 1.0}));
        assert!(
            session
                .account_row_cap("count", "app", &doc! {"count": "users"}, &inline)
                .is_none(),
            "inline count is not row-capped"
        );
    }
}
