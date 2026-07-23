//! Per-connection session: strictly request-response (the classic protocol
//! has no pipelining), so the state machine is "one command, one response
//! set". Commands are allowlisted; COM_QUERY and COM_STMT_PREPARE go through
//! the classifier. Anything outside the allowlisted command surface gets a
//! synthetic ERR (or a teardown where answering would desync the client —
//! see the command table in the spec).

use super::upstream::{self, Upstream};
use super::Shared;
use crate::audit::AuditEvent;
use crate::audit::MaskedColumn;
use crate::mysql::classify::{classify, Allowed, ClassifyCtx, Verdict};
use crate::mysql::columns::{parse_column_def, resolve_mysql_masks, ColMeta, MySqlMaskSet};
use crate::mysql::packets::{
    build_err, eof_status, is_eof, ok_status, parse_stmt_prepare_ok, read_lenenc_int, Packet,
    PacketReader, PacketWriter, StmtPrepareOk, MAX_COMMAND_LEN, MAX_PAYLOAD,
};
use crate::mysql::resultset::{rewrite_binary_row, rewrite_text_row};
use crate::net::BoxedStream;
use crate::rules::DenyTable;
use anyhow::{bail, Context, Result};
use bytes::BytesMut;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{ReadHalf, WriteHalf};

const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;

/// What one relayed response amounted to.
struct Relayed {
    rows: u64,
    /// The response was a server ERR packet (head or mid-resultset). A
    /// state-changing command (USE) must not update tracked state on error.
    server_err: bool,
    /// Masked-column audit entries for this resultset (None = nothing masked).
    masked: Option<Vec<MaskedColumn>>,
    /// The row cap fired: forwarding stopped, the upstream query was
    /// canceled, and the client got a synthetic ERR instead of the rest of
    /// the resultset.
    capped: bool,
}

/// Which row encoding this response carries (COM_QUERY vs COM_STMT_EXECUTE).
enum RowEncoding {
    Text,
    Binary,
}

/// One server-side prepared statement this session prepared through policy.
/// Records what a COM_STMT_EXECUTE needs from the statement classified at
/// PREPARE time: the original `sql` (for audit) and its `kind`. Entries exist
/// only for statements the classifier allowed and the server confirmed, so the
/// table is bounded by the server's own max_prepared_stmt_count. Resultset
/// column metadata is re-read from each EXECUTE response, not cached here.
struct PreparedStmt {
    sql: String,
    kind: &'static str,
}

/// Outcome of relaying a COM_STMT_PREPARE response.
enum PrepareRelay {
    /// Server answered ERR; already forwarded to the client verbatim.
    ServerErr(String),
    Prepared(StmtPrepareOk),
}

pub struct Session {
    client_r: PacketReader<ReadHalf<BoxedStream>>,
    client_w: PacketWriter<WriteHalf<BoxedStream>>,
    upstream: Upstream,
    shared: Arc<Shared>,
    session_id: String,
    /// The session's current database — starts as the configured upstream
    /// database, follows successful `USE` (and, from Task 6, COM_INIT_DB).
    /// Qualifies unqualified relation names for deny-table matching.
    current_db: String,
    /// Parsed once from `shared.settings.deny_tables` (Task 3's `DenyTable`).
    deny_tables: Vec<DenyTable>,
    /// Prepared statements by server-assigned id (COM_STMT_PREPARE OK head).
    stmts: HashMap<u32, PreparedStmt>,
    /// A resultset referenced a relation the catalog snapshot doesn't know;
    /// re-snapshot before relaying the next command (at most once/session).
    refresh_catalog: bool,
    refreshed_catalog: bool,
    /// Session-wide accumulator for the final `mask_summary` event, keyed by
    /// (column, strategy) — PG parity.
    mask_totals: HashMap<(String, String), u64>,
    /// Test-only: the in-memory harness has no real upstream for the cap's
    /// side connection; the drain/ERR mechanics are testable without it.
    #[cfg(test)]
    skip_side_kill: bool,
}

impl Session {
    pub fn new(
        client_r: PacketReader<ReadHalf<BoxedStream>>,
        client_w: PacketWriter<WriteHalf<BoxedStream>>,
        upstream: Upstream,
        shared: Arc<Shared>,
        session_id: &str,
    ) -> Session {
        let current_db = shared.settings.upstream.database.clone();
        let deny_tables = shared
            .settings
            .deny_tables
            .iter()
            .map(|d| DenyTable::parse(d))
            .collect();
        Session {
            client_r,
            client_w,
            upstream,
            shared,
            session_id: session_id.into(),
            current_db,
            deny_tables,
            stmts: HashMap::new(),
            refresh_catalog: false,
            refreshed_catalog: false,
            mask_totals: HashMap::new(),
            #[cfg(test)]
            skip_side_kill: false,
        }
    }

    fn event(&self, kind: &str) -> AuditEvent {
        let mut ev = AuditEvent::base(&self.session_id, kind);
        ev.engine = Some(self.upstream.info.flavor.as_str().into());
        ev
    }

    fn note_masked(&mut self, masked: &Option<Vec<MaskedColumn>>) {
        if let Some(cols) = masked {
            for m in cols {
                *self
                    .mask_totals
                    .entry((m.column.clone(), m.strategy.clone()))
                    .or_insert(0) += m.fields;
            }
        }
    }

    /// Session-end aggregate, PG parity: one event listing every masked
    /// column and its total field count.
    fn emit_mask_summary(&self) {
        if self.mask_totals.is_empty() {
            return;
        }
        let mut cols: Vec<MaskedColumn> = self
            .mask_totals
            .iter()
            .map(|((column, strategy), fields)| MaskedColumn {
                column: column.clone(),
                strategy: strategy.clone(),
                fields: *fields,
            })
            .collect();
        cols.sort_by(|a, b| a.column.cmp(&b.column));
        let mut ev = self.event("mask_summary");
        ev.masked = Some(cols);
        self.shared.audit.emit(ev);
    }

    pub async fn run(mut self) -> Result<()> {
        loop {
            let Some((reply_seq, cmd)) = self.client_r.next_payload().await? else {
                self.emit_mask_summary();
                return Ok(());
            };
            let Some(&op) = cmd.first() else {
                bail!("empty command packet");
            };

            // Between-commands catalog refresh: the previous resultset saw a
            // post-snapshot relation (its columns were masked by-name, fail
            // closed). The upstream is idle between commands, so this is the
            // one safe re-snapshot window. Once per session (PG parity).
            if self.refresh_catalog {
                self.refresh_catalog = false;
                if !self.refreshed_catalog && !self.shared.settings.masks.is_empty() {
                    self.refreshed_catalog = true;
                    if let Err(e) =
                        super::populate_catalog(&mut self.upstream, &self.shared.catalog).await
                    {
                        let mut ev = self.event("protocol_violation");
                        ev.reason = Some(format!("catalog refresh failed: {e:#}"));
                        self.shared.audit.emit(ev);
                        return Err(e);
                    }
                }
            }
            match op {
                0x01 => {
                    self.emit_mask_summary();
                    return Ok(());
                } // COM_QUIT
                0x0E => self.relay_ping(&cmd).await?, // COM_PING
                0x03 => self.handle_query(reply_seq, &cmd).await?, // COM_QUERY
                0x02 => self.handle_init_db(reply_seq, &cmd).await?, // COM_INIT_DB
                0x1F => self.handle_reset_connection(&cmd).await?, // COM_RESET_CONNECTION
                0x16 => self.handle_stmt_prepare(reply_seq, &cmd).await?, // COM_STMT_PREPARE
                0x17 => self.handle_stmt_execute(reply_seq, &cmd).await?, // COM_STMT_EXECUTE
                0x19 => self.handle_stmt_close(&cmd).await?, // COM_STMT_CLOSE
                0x18 => self.handle_stmt_long_data(&cmd).await?, // COM_STMT_SEND_LONG_DATA
                0x1A => self.handle_stmt_reset(reply_seq, &cmd).await?, // COM_STMT_RESET
                other => self.reject_command(reply_seq, other).await?,
            }
        }
    }

    async fn relay_ping(&mut self, cmd: &[u8]) -> Result<()> {
        self.upstream.writer.write_payload(0, cmd).await?;
        let p = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on ping")?;
        self.client_w.forward(&p).await
    }

    /// COM_INIT_DB: relay, and follow the session's database on success —
    /// the tracked database qualifies unqualified names for deny-tables.
    async fn handle_init_db(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        let Ok(db) = std::str::from_utf8(&cmd[1..]) else {
            let err = build_err(
                1064,
                "42000",
                "agent-shieldr: database name must be valid UTF-8",
            );
            self.client_w.write_payload(reply_seq, &err).await?;
            let mut ev = self.event("rejected");
            ev.reason = Some("non-UTF-8 COM_INIT_DB".into());
            ev.decision = Some("rejected".into());
            self.shared.audit.emit(ev);
            return Ok(());
        };
        let db = db.trim().to_string();
        self.upstream.writer.write_payload(0, cmd).await?;
        let p = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on COM_INIT_DB")?;
        let ok = p.payload.first() == Some(&0x00);
        self.client_w.forward(&p).await?;
        if ok {
            self.current_db = db.clone();
        }
        let mut ev = self.event("statement");
        ev.kind = Some("init_db".into());
        ev.sql = Some(format!("USE {db}"));
        ev.decision = Some("allowed".into());
        self.shared.audit.emit(ev);
        Ok(())
    }

    /// COM_RESET_CONNECTION wipes upstream session variables — including
    /// layer 2. Restore and re-verify the guards BEFORE answering the client
    /// (so no command can race into an unguarded window), and re-sync the
    /// tracked database from the server instead of assuming reset semantics.
    async fn handle_reset_connection(&mut self, cmd: &[u8]) -> Result<()> {
        self.upstream.writer.write_payload(0, cmd).await?;
        let p = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on COM_RESET_CONNECTION")?;
        let ok = p.payload.first() == Some(&0x00);
        if ok {
            super::setup_guards(&mut self.upstream, &self.shared, &self.session_id, None).await?;
            let rows = self.upstream.query_rows("SELECT DATABASE()").await?;
            self.current_db = rows
                .first()
                .and_then(|r| r.first())
                .cloned()
                .flatten()
                .unwrap_or_default();
            // The server deallocates all prepared statements on reset; a
            // stale table entry could later collide with a reused server id
            // for a statement we never classified (fail-open) — clear it.
            self.stmts.clear();
        }
        self.client_w.forward(&p).await?;
        let mut ev = self.event("statement");
        ev.kind = Some("reset_connection".into());
        ev.decision = Some("allowed".into());
        self.shared.audit.emit(ev);
        Ok(())
    }

    async fn reject_command(&mut self, reply_seq: u8, op: u8) -> Result<()> {
        let name = command_name(op);
        let mut ev = self.event("rejected_command");
        ev.reason = Some(format!("command {name} is not permitted"));
        ev.decision = Some("rejected".into());
        self.shared.audit.emit(ev);
        let err = build_err(
            1235,
            "42000",
            &format!("agent-shieldr: command {name} is not permitted"),
        );
        self.client_w.write_payload(reply_seq, &err).await?;
        Ok(())
    }

    async fn handle_query(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        // Charset note: both sides are pinned to utf8mb4 in the handshakes;
        // non-UTF-8 bytes here mean a client we refuse to classify for
        // (fail closed — ASCII-transparency is a classifier soundness
        // precondition, see spec).
        let Ok(sql) = std::str::from_utf8(&cmd[1..]) else {
            let err = build_err(1064, "42000", "agent-shieldr: query must be valid UTF-8");
            self.client_w.write_payload(reply_seq, &err).await?;
            let mut ev = self.event("rejected");
            ev.reason = Some("non-UTF-8 query bytes".into());
            ev.decision = Some("rejected".into());
            self.shared.audit.emit(ev);
            return Ok(());
        };
        let sql = sql.trim().to_string();

        let verdict = if self.shared.settings.layer1_enforce {
            classify(
                &sql,
                &ClassifyCtx {
                    deny_tables: &self.deny_tables,
                    current_db: &self.current_db,
                    max_rows: self.shared.settings.max_rows,
                },
            )
        } else {
            Verdict::Allow(Allowed {
                kind: "unclassified",
                forward_sql: None,
                use_db: None,
                kill_query: None,
            })
        };

        match verdict {
            Verdict::Reject { kind, reason } => {
                let mut ev = self.event("rejected");
                ev.sql = Some(sql);
                ev.kind = Some(kind);
                ev.reason = Some(reason.clone());
                ev.decision = Some("rejected".into());
                self.shared.audit.emit(ev);
                let err = build_err(1235, "42000", &format!("agent-shieldr: {reason}"));
                self.client_w.write_payload(reply_seq, &err).await?;
                Ok(())
            }
            Verdict::Allow(allowed) => {
                if let Some(client_id) = allowed.kill_query {
                    return self.handle_kill_query(reply_seq, &sql, client_id).await;
                }
                let started = Instant::now();
                match &allowed.forward_sql {
                    Some(fwd) => {
                        let mut cmd2 = Vec::with_capacity(1 + fwd.len());
                        cmd2.push(0x03);
                        cmd2.extend_from_slice(fwd.as_bytes());
                        self.upstream.writer.write_payload(0, &cmd2).await?;
                    }
                    None => {
                        self.upstream.writer.write_payload(0, cmd).await?;
                    }
                }
                match self.relay_response(RowEncoding::Text).await {
                    Ok(relayed) => {
                        if !relayed.server_err {
                            if let Some(db) = &allowed.use_db {
                                self.current_db = db.clone();
                            }
                        }
                        self.note_masked(&relayed.masked);
                        let mut ev = self.event("statement");
                        ev.sql = Some(sql);
                        ev.sql_forwarded = allowed.forward_sql.clone();
                        ev.kind = Some(allowed.kind.into());
                        ev.decision = Some(if allowed.forward_sql.is_some() {
                            "rewritten".into()
                        } else {
                            "allowed".into()
                        });
                        ev.rows = Some(relayed.rows);
                        if relayed.capped {
                            ev.reason = Some("row cap exceeded; upstream canceled".into());
                        }
                        ev.duration_ms = Some(started.elapsed().as_millis() as u64);
                        ev.masked = relayed.masked;
                        self.shared.audit.emit(ev);
                        Ok(())
                    }
                    Err(e) => {
                        let mut ev = self.event("protocol_violation");
                        ev.sql = Some(sql);
                        ev.reason = Some(format!("{e:#}"));
                        self.shared.audit.emit(ev);
                        let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
                        let _ = self.client_w.write_payload(reply_seq, &err).await;
                        Err(e)
                    }
                }
            }
        }
    }

    /// KILL QUERY <proxy-issued-id>: translate to the real upstream thread id
    /// and execute on a fresh side connection. The client's statement text is
    /// never forwarded. Unknown ids answer the authentic ER_NO_SUCH_THREAD.
    /// A side-connection failure answers ERR but keeps the session — unlike
    /// the row-cap kill, nothing agent-shieldr owes an interruption to is running.
    async fn handle_kill_query(&mut self, reply_seq: u8, sql: &str, client_id: u64) -> Result<()> {
        let target = u32::try_from(client_id).ok().and_then(|id| {
            self.shared
                .cancel_map
                .lock()
                .expect("cancel_map poisoned")
                .get(&id)
                .copied()
        });
        let Some(thread) = target else {
            let mut ev = self.event("rejected");
            ev.sql = Some(sql.to_string());
            ev.kind = Some("kill_query".into());
            ev.reason = Some(format!("unknown connection id {client_id}"));
            ev.decision = Some("rejected".into());
            self.shared.audit.emit(ev);
            let err = build_err(1094, "HY000", "agent-shieldr: unknown connection id");
            self.client_w.write_payload(reply_seq, &err).await?;
            return Ok(());
        };

        let started = Instant::now();
        let response = async {
            let mut side =
                upstream::connect(&self.shared.settings.upstream, self.upstream.effective_caps)
                    .await?;
            let p = side.exec_ok(&format!("KILL QUERY {thread}")).await?;
            side.quit().await;
            anyhow::Ok(p)
        }
        .await;

        match response {
            Ok(p) => {
                self.client_w.write_payload(reply_seq, &p.payload).await?;
                let mut ev = self.event("statement");
                ev.sql = Some(sql.to_string());
                ev.kind = Some("kill_query".into());
                ev.decision = Some("allowed".into());
                ev.reason = Some(format!(
                    "translated client id {client_id} to upstream thread {thread}"
                ));
                ev.duration_ms = Some(started.elapsed().as_millis() as u64);
                self.shared.audit.emit(ev);
                Ok(())
            }
            Err(e) => {
                let mut ev = self.event("rejected");
                ev.sql = Some(sql.to_string());
                ev.kind = Some("kill_query".into());
                ev.reason = Some(format!("cancel side connection failed: {e:#}"));
                ev.decision = Some("rejected".into());
                self.shared.audit.emit(ev);
                let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
                self.client_w.write_payload(reply_seq, &err).await?;
                Ok(())
            }
        }
    }

    /// COM_STMT_PREPARE: classified like COM_QUERY, with one extra fence —
    /// only verdicts that forward the client's bytes verbatim, OR a
    /// LIMIT-injected SELECT rewrite, are preparable. A non-select rewrite
    /// verdict (BEGIN) or state-tracking verdict (USE) cannot be honored
    /// through PREPARE/EXECUTE, so those fail closed.
    async fn handle_stmt_prepare(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        let Ok(sql) = std::str::from_utf8(&cmd[1..]) else {
            let err = build_err(
                1064,
                "42000",
                "agent-shieldr: statement must be valid UTF-8",
            );
            self.client_w.write_payload(reply_seq, &err).await?;
            let mut ev = self.event("rejected");
            ev.reason = Some("non-UTF-8 prepare bytes".into());
            ev.decision = Some("rejected".into());
            self.shared.audit.emit(ev);
            return Ok(());
        };
        let sql = sql.trim().to_string();

        let verdict = if self.shared.settings.layer1_enforce {
            match classify(
                &sql,
                &ClassifyCtx {
                    deny_tables: &self.deny_tables,
                    current_db: &self.current_db,
                    max_rows: self.shared.settings.max_rows,
                },
            ) {
                // Only the LIMIT-injection select rewrite is preparable.
                // `kill_query` verdicts carry no forward_sql/use_db, so they
                // would otherwise slip through as "preparable" and forward the
                // raw `KILL QUERY <id>` bytes upstream untranslated — reject
                // them here so KILL is only ever handled via handle_kill_query.
                Verdict::Allow(a)
                    if a.use_db.is_some()
                        || a.kill_query.is_some()
                        || (a.forward_sql.is_some() && a.kind != "select") =>
                {
                    Verdict::Reject {
                        kind: a.kind.to_string(),
                        reason: format!("{} is not preparable", a.kind),
                    }
                }
                v => v,
            }
        } else {
            Verdict::Allow(Allowed {
                kind: "unclassified",
                forward_sql: None,
                use_db: None,
                kill_query: None,
            })
        };

        let allowed = match verdict {
            Verdict::Reject { kind, reason } => {
                let mut ev = self.event("rejected");
                ev.sql = Some(sql);
                ev.kind = Some(kind);
                ev.reason = Some(reason.clone());
                ev.decision = Some("rejected".into());
                self.shared.audit.emit(ev);
                let err = build_err(1235, "42000", &format!("agent-shieldr: {reason}"));
                self.client_w.write_payload(reply_seq, &err).await?;
                return Ok(());
            }
            Verdict::Allow(a) => a,
        };

        match &allowed.forward_sql {
            Some(fwd) => {
                // A LIMIT-injected SELECT: prepare the rewritten text, so the
                // statement the server compiles is the one policy approved.
                let mut cmd2 = Vec::with_capacity(1 + fwd.len());
                cmd2.push(0x16);
                cmd2.extend_from_slice(fwd.as_bytes());
                self.upstream.writer.write_payload(0, &cmd2).await?;
            }
            None => {
                self.upstream.writer.write_payload(0, cmd).await?;
            }
        }
        match self.relay_prepare_response().await {
            Ok(PrepareRelay::Prepared(head)) => {
                self.stmts.insert(
                    head.stmt_id,
                    PreparedStmt {
                        sql: sql.clone(),
                        kind: allowed.kind,
                    },
                );
                let mut ev = self.event("prepare");
                ev.sql = Some(sql);
                ev.sql_forwarded = allowed.forward_sql.clone();
                ev.kind = Some(allowed.kind.into());
                ev.decision = Some(if allowed.forward_sql.is_some() {
                    "rewritten".into()
                } else {
                    "allowed".into()
                });
                self.shared.audit.emit(ev);
                Ok(())
            }
            Ok(PrepareRelay::ServerErr(server_err)) => {
                let mut ev = self.event("prepare");
                ev.sql = Some(sql);
                ev.sql_forwarded = allowed.forward_sql.clone();
                ev.kind = Some(allowed.kind.into());
                ev.decision = Some(if allowed.forward_sql.is_some() {
                    "rewritten".into()
                } else {
                    "allowed".into()
                });
                ev.reason = Some(server_err);
                self.shared.audit.emit(ev);
                Ok(())
            }
            Err(e) => {
                let mut ev = self.event("protocol_violation");
                ev.sql = Some(sql);
                ev.reason = Some(format!("{e:#}"));
                self.shared.audit.emit(ev);
                let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
                let _ = self.client_w.write_payload(reply_seq, &err).await;
                Err(e)
            }
        }
    }

    /// Relays one COM_STMT_PREPARE response: the ERR or OK head, then (on OK)
    /// the parameter- and column-definition blocks. Classic framing — each
    /// non-empty block is `count` ColumnDefinition41 packets plus an EOF.
    async fn relay_prepare_response(&mut self) -> Result<PrepareRelay> {
        let head = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on COM_STMT_PREPARE")?;
        if head.payload.first() == Some(&0xFF) {
            let msg = crate::mysql::packets::format_err(&head.payload);
            self.client_w.forward(&head).await?;
            return Ok(PrepareRelay::ServerErr(msg));
        }
        let Some(ok) = parse_stmt_prepare_ok(&head.payload) else {
            bail!("malformed COM_STMT_PREPARE response head");
        };
        self.client_w.forward(&head).await?;
        if ok.num_params > 0 {
            self.relay_metadata_block(ok.num_params).await?;
        }
        if ok.num_columns > 0 {
            self.relay_metadata_block(ok.num_columns).await?;
        }
        Ok(PrepareRelay::Prepared(ok))
    }

    /// Relays `count` definition packets plus the terminating EOF, tolerating
    /// 0xFFFFFF continuations. Anything else is a protocol violation.
    async fn relay_metadata_block(&mut self, count: u16) -> Result<()> {
        let mut remaining = u32::from(count);
        let mut continued = false;
        loop {
            let p = self
                .upstream
                .reader
                .next_packet()
                .await?
                .context("upstream closed in prepare metadata")?;
            let was_continuation = continued;
            continued = p.payload.len() == MAX_PAYLOAD;
            if was_continuation {
                self.client_w.forward(&p).await?;
                continue;
            }
            if remaining == 0 {
                if !is_eof(&p.payload) {
                    bail!("expected EOF terminating prepare metadata");
                }
                return self.client_w.forward(&p).await;
            }
            remaining -= 1;
            self.client_w.forward(&p).await?;
        }
    }

    /// COM_STMT_EXECUTE: `[0x17][stmt_id: u32][flags: u8][iteration: u32]…`.
    /// The SQL was classified at PREPARE; execute is table lookup + relay.
    /// Cursor flags are refused (cursors are never negotiated, so every
    /// response is an immediate OK/ERR/resultset — binary rows start 0x00,
    /// which is what keeps relay_response's EOF/ERR detection sound here).
    async fn handle_stmt_execute(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        if cmd.len() < 10 {
            bail!("malformed COM_STMT_EXECUTE ({} bytes)", cmd.len());
        }
        let stmt_id = u32::from_le_bytes(cmd[1..5].try_into().unwrap());
        let flags = cmd[5];
        let Some(stmt) = self.stmts.get(&stmt_id) else {
            let mut ev = self.event("rejected");
            ev.kind = Some("stmt_execute".into());
            ev.reason = Some(format!("unknown prepared statement id {stmt_id}"));
            ev.decision = Some("rejected".into());
            self.shared.audit.emit(ev);
            let err = build_err(
                1243,
                "HY000",
                "agent-shieldr: unknown prepared statement id",
            );
            self.client_w.write_payload(reply_seq, &err).await?;
            return Ok(());
        };
        let (sql, kind) = (stmt.sql.clone(), stmt.kind);
        if flags != 0 {
            let mut ev = self.event("rejected");
            ev.sql = Some(sql);
            ev.kind = Some("stmt_execute".into());
            ev.reason = Some(format!("cursor flags {flags:#04x} are not permitted"));
            ev.decision = Some("rejected".into());
            self.shared.audit.emit(ev);
            let err = build_err(1235, "42000", "agent-shieldr: cursors are not permitted");
            self.client_w.write_payload(reply_seq, &err).await?;
            return Ok(());
        }

        let started = Instant::now();
        self.upstream.writer.write_payload(0, cmd).await?;
        match self.relay_response(RowEncoding::Binary).await {
            Ok(relayed) => {
                self.note_masked(&relayed.masked);
                let mut ev = self.event("statement");
                ev.sql = Some(sql);
                ev.kind = Some(kind.into());
                ev.decision = Some("allowed".into());
                ev.rows = Some(relayed.rows);
                if relayed.capped {
                    ev.reason = Some("row cap exceeded; upstream canceled".into());
                }
                ev.duration_ms = Some(started.elapsed().as_millis() as u64);
                ev.masked = relayed.masked;
                self.shared.audit.emit(ev);
                Ok(())
            }
            Err(e) => {
                let mut ev = self.event("protocol_violation");
                ev.sql = Some(sql);
                ev.reason = Some(format!("{e:#}"));
                self.shared.audit.emit(ev);
                let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
                let _ = self.client_w.write_payload(reply_seq, &err).await;
                Err(e)
            }
        }
    }

    /// Shared gate for the no-response stmt commands (CLOSE, SEND_LONG_DATA):
    /// a policy ERR is impossible without desyncing the client, so an id we
    /// never prepared tears the session down instead (fail closed).
    fn no_response_stmt_id(&self, cmd: &[u8], name: &str) -> Result<u32> {
        if cmd.len() < 5 {
            bail!("malformed {name} ({} bytes)", cmd.len());
        }
        let stmt_id = u32::from_le_bytes(cmd[1..5].try_into().unwrap());
        if !self.stmts.contains_key(&stmt_id) {
            let mut ev = self.event("rejected_command");
            ev.reason = Some(format!(
                "{name} for unknown prepared statement id {stmt_id}"
            ));
            ev.decision = Some("rejected".into());
            self.shared.audit.emit(ev);
            bail!("{name} for unknown stmt id {stmt_id}; tearing down");
        }
        Ok(stmt_id)
    }

    async fn handle_stmt_close(&mut self, cmd: &[u8]) -> Result<()> {
        let stmt_id = self.no_response_stmt_id(cmd, "COM_STMT_CLOSE")?;
        self.upstream.writer.write_payload(0, cmd).await?;
        self.stmts.remove(&stmt_id);
        Ok(())
    }

    /// Parameter data only — it cannot change the prepared SQL, so relaying
    /// is safe for any statement this session prepared through policy.
    async fn handle_stmt_long_data(&mut self, cmd: &[u8]) -> Result<()> {
        self.no_response_stmt_id(cmd, "COM_STMT_SEND_LONG_DATA")?;
        self.upstream.writer.write_payload(0, cmd).await?;
        Ok(())
    }

    async fn handle_stmt_reset(&mut self, reply_seq: u8, cmd: &[u8]) -> Result<()> {
        if cmd.len() < 5 {
            bail!("malformed COM_STMT_RESET ({} bytes)", cmd.len());
        }
        let stmt_id = u32::from_le_bytes(cmd[1..5].try_into().unwrap());
        if !self.stmts.contains_key(&stmt_id) {
            let mut ev = self.event("rejected");
            ev.kind = Some("stmt_reset".into());
            ev.reason = Some(format!("unknown prepared statement id {stmt_id}"));
            ev.decision = Some("rejected".into());
            self.shared.audit.emit(ev);
            let err = build_err(
                1243,
                "HY000",
                "agent-shieldr: unknown prepared statement id",
            );
            self.client_w.write_payload(reply_seq, &err).await?;
            return Ok(());
        }
        self.upstream.writer.write_payload(0, cmd).await?;
        let p = self
            .upstream
            .reader
            .next_packet()
            .await?
            .context("upstream closed on COM_STMT_RESET")?;
        self.client_w.forward(&p).await
    }

    /// Relays one response set packet-by-packet (classic EOF framing —
    /// DEPRECATE_EOF is never negotiated). With masks configured, column
    /// definitions are parsed as they relay; a resultset with a masked
    /// column switches to the reassemble-rewrite-reframe row loop. Errors
    /// are protocol violations → the caller tears down.
    async fn relay_response(&mut self, enc: RowEncoding) -> Result<Relayed> {
        enum St {
            Head,
            Cols,
            Rows,
        }
        let masking = !self.shared.settings.masks.is_empty();
        let mut st = St::Head;
        let mut rows: u64 = 0;
        let mut continued = false; // previous packet was a 0xFFFFFF split
        let mut cols: Vec<ColMeta> = Vec::new();
        loop {
            let p: Packet = self
                .upstream
                .reader
                .next_packet()
                .await?
                .context("upstream closed mid-response")?;
            let was_continuation = continued;
            continued = p.payload.len() == MAX_PAYLOAD;
            if was_continuation {
                self.client_w.forward(&p).await?; // middle of a split row
                continue;
            }
            match st {
                St::Head => match p.payload.first() {
                    Some(0xFF) => {
                        self.client_w.forward(&p).await?;
                        return Ok(Relayed {
                            rows,
                            server_err: true,
                            masked: None,
                            capped: false,
                        });
                    }
                    Some(0x00) => {
                        if ok_status(&p.payload).unwrap_or(0) & SERVER_MORE_RESULTS_EXISTS != 0 {
                            bail!("unexpected multi-result response (CALL/multi-statements are never negotiated)");
                        }
                        self.client_w.forward(&p).await?;
                        return Ok(Relayed {
                            rows,
                            server_err: false,
                            masked: None,
                            capped: false,
                        });
                    }
                    Some(0xFB) => bail!("upstream requested LOCAL INFILE (never negotiated)"),
                    _ => {
                        let mut b = &p.payload[..];
                        read_lenenc_int(&mut b).context("malformed column count")?;
                        st = St::Cols;
                        self.client_w.forward(&p).await?;
                    }
                },
                St::Cols => {
                    if is_eof(&p.payload) {
                        if masking {
                            let resolved = resolve_mysql_masks(
                                &cols,
                                &self.shared.catalog,
                                &self.shared.settings.masks,
                                &self.current_db,
                            );
                            if resolved.saw_unknown_relation {
                                self.refresh_catalog = true;
                            }
                            if let Some(set) = resolved.set {
                                // Hand the Rows phase to the masked loop; the
                                // next proxy seq continues after this EOF.
                                self.client_w.forward(&p).await?;
                                let next_seq = p.seq.wrapping_add(1);
                                let (rows, server_err, capped) =
                                    self.relay_masked_rows(&set, &enc, next_seq).await?;
                                return Ok(Relayed {
                                    rows,
                                    server_err,
                                    masked: Some(masked_columns(&set, rows)),
                                    capped,
                                });
                            }
                        }
                        st = St::Rows;
                        self.client_w.forward(&p).await?;
                        continue;
                    }
                    if masking {
                        // Masking cannot be guaranteed over metadata we
                        // cannot read — parse failure is a teardown.
                        cols.push(parse_column_def(&p.payload)?);
                    }
                    self.client_w.forward(&p).await?;
                }
                St::Rows => {
                    if is_eof(&p.payload) {
                        if eof_status(&p.payload) & SERVER_MORE_RESULTS_EXISTS != 0 {
                            bail!("unexpected multi-result response");
                        }
                        self.client_w.forward(&p).await?;
                        return Ok(Relayed {
                            rows,
                            server_err: false,
                            masked: None,
                            capped: false,
                        });
                    }
                    if p.payload.first() == Some(&0xFF) {
                        self.client_w.forward(&p).await?; // mid-resultset server error
                        return Ok(Relayed {
                            rows,
                            server_err: true,
                            masked: None,
                            capped: false,
                        });
                    }
                    if rows >= self.shared.settings.max_rows as u64 {
                        // `p` (the overflowing row) is consumed, not forwarded;
                        // the client's next expected seq is exactly p.seq.
                        self.cap_overflow(p.seq, p.payload.len() == MAX_PAYLOAD)
                            .await?;
                        return Ok(Relayed {
                            rows,
                            server_err: false,
                            masked: None,
                            capped: true,
                        });
                    }
                    rows += 1;
                    self.client_w.forward(&p).await?;
                }
            }
        }
    }

    /// Rows phase of a resultset with masked columns. Logical rows are
    /// reassembled (split rows capped at MAX_COMMAND_LEN — fail closed),
    /// rewritten, and re-framed with proxy-assigned sequence ids: rewrites
    /// change packet sizes and counts, so upstream seqs cannot be preserved.
    /// EOF and mid-resultset ERR pass through the same renumbering.
    async fn relay_masked_rows(
        &mut self,
        set: &MySqlMaskSet,
        enc: &RowEncoding,
        mut seq: u8,
    ) -> Result<(u64, bool, bool)> {
        let mut rows: u64 = 0;
        loop {
            let mut logical = BytesMut::new();
            loop {
                let p = self
                    .upstream
                    .reader
                    .next_packet()
                    .await?
                    .context("upstream closed mid-resultset")?;
                logical.extend_from_slice(&p.payload);
                if logical.len() > MAX_COMMAND_LEN {
                    bail!("masked resultset row exceeds {MAX_COMMAND_LEN} bytes");
                }
                if p.payload.len() < MAX_PAYLOAD {
                    break;
                }
            }
            let payload = logical.freeze();
            if is_eof(&payload) {
                if eof_status(&payload) & SERVER_MORE_RESULTS_EXISTS != 0 {
                    bail!("unexpected multi-result response");
                }
                self.client_w.write_payload(seq, &payload).await?;
                return Ok((rows, false, false));
            }
            if payload.first() == Some(&0xFF) {
                self.client_w.write_payload(seq, &payload).await?;
                return Ok((rows, true, false));
            }
            if rows >= self.shared.settings.max_rows as u64 {
                // The overflowing logical row is fully reassembled (no split
                // state) and discarded unrewritten — it never reaches the wire.
                self.cap_overflow(seq, false).await?;
                return Ok((rows, false, true));
            }
            rows += 1;
            let rewritten = match enc {
                RowEncoding::Text => rewrite_text_row(&payload, &set.vec)?,
                RowEncoding::Binary => rewrite_binary_row(&payload, &set.vec, &set.column_types)?,
            };
            // A masked set always carries at least one masked slot, so the
            // rewriters must produce a rewritten row here; `None` would mean
            // the set/slot invariant broke. Never forward the original bytes.
            let Some(r) = &rewritten else {
                bail!("masked resultset produced an unrewritten row");
            };
            seq = self.client_w.write_payload(seq, r).await?;
        }
    }

    #[cfg(test)]
    fn skip_side_kill_for_test(&mut self) {
        self.skip_side_kill = true;
    }

    fn should_side_kill(&self) -> bool {
        #[cfg(test)]
        {
            !self.skip_side_kill
        }
        #[cfg(not(test))]
        {
            true
        }
    }

    /// Row cap hit: kill our own upstream query on a fresh side connection,
    /// drain the in-flight response without forwarding (the query may also
    /// have completed naturally — the drain handles both), and answer the
    /// client with one synthetic ERR. The session survives. Side-connection
    /// failure tears down: a runaway query is never left running (fail
    /// closed). `mid_split` seeds the drain when the overflowing row's own
    /// continuation packets are still in flight.
    async fn cap_overflow(&mut self, err_seq: u8, mid_split: bool) -> Result<()> {
        if self.should_side_kill() {
            let thread = self.upstream.thread_id;
            let mut side =
                upstream::connect(&self.shared.settings.upstream, self.upstream.effective_caps)
                    .await
                    .context("row-cap cancel connection")?;
            side.query_rows(&format!("KILL QUERY {thread}"))
                .await
                .context("row-cap KILL QUERY")?;
            side.quit().await;
        }
        let mut continued = mid_split;
        loop {
            let p = self
                .upstream
                .reader
                .next_packet()
                .await?
                .context("upstream closed during cap drain")?;
            let was_continuation = continued;
            continued = p.payload.len() == MAX_PAYLOAD;
            if was_continuation {
                continue;
            }
            if is_eof(&p.payload) {
                if eof_status(&p.payload) & SERVER_MORE_RESULTS_EXISTS != 0 {
                    bail!("unexpected multi-result response");
                }
                break;
            }
            if p.payload.first() == Some(&0xFF) {
                break; // the interrupted query's own ERR — consumed, not relayed
            }
        }
        let max = self.shared.settings.max_rows;
        let err = build_err(
            1317,
            "70100",
            &format!("agent-shieldr: row cap ({max}) exceeded; upstream query canceled"),
        );
        self.client_w.write_payload(err_seq, &err).await?;
        Ok(())
    }

    #[cfg(test)]
    fn shared_settings_layer1_off_for_test(&mut self) {
        let mut settings = self.shared.settings.clone();
        settings.layer1_enforce = false;
        self.shared = Arc::new(Shared {
            settings,
            audit: crate::audit::AuditHandle::disabled(),
            server: self.shared.server.clone(),
            catalog: crate::mysql::columns::MySqlCatalog::default(),
            cancel_map: std::sync::Mutex::new(std::collections::HashMap::new()),
        });
    }
}

fn command_name(op: u8) -> &'static str {
    match op {
        0x02 => "COM_INIT_DB",
        0x04 => "COM_FIELD_LIST",
        0x05 => "COM_CREATE_DB",
        0x06 => "COM_DROP_DB",
        0x08 => "COM_SHUTDOWN",
        0x09 => "COM_STATISTICS",
        0x0C => "COM_PROCESS_KILL",
        0x0D => "COM_DEBUG",
        0x11 => "COM_CHANGE_USER",
        0x16 => "COM_STMT_PREPARE",
        0x17 => "COM_STMT_EXECUTE",
        0x1A => "COM_STMT_RESET",
        0x1B => "COM_SET_OPTION",
        0x1C => "COM_STMT_FETCH",
        0x1F => "COM_RESET_CONNECTION",
        _ => "unknown",
    }
}

/// Converts one resultset's resolved mask slots into audit entries. PG
/// wording exactly: strategy suffixes flag heuristic resolution and
/// non-text degradation.
fn masked_columns(set: &MySqlMaskSet, rows: u64) -> Vec<MaskedColumn> {
    set.slots
        .iter()
        .map(|s| {
            let mut strategy = s.strategy.name().to_string();
            if s.by_name {
                strategy.push_str(" (masked_by_name)");
            }
            if s.degraded_to_null {
                strategy.push_str(" (degraded_to_null: non-string column)");
            }
            MaskedColumn {
                column: s.column.clone(),
                strategy,
                fields: rows,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditEvent, AuditHandle};
    use crate::config::{Engine, Settings, SslMode, UpstreamConfig};
    use crate::mysql::packets::{PacketReader, PacketWriter};
    use crate::mysql::proxy::upstream::{Flavor, ServerInfo, Upstream};
    use crate::net::BoxedStream;
    use mysql_common::constants::CapabilityFlags;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn test_settings() -> Settings {
        Settings {
            engine: Engine::MySql,
            upstream: UpstreamConfig {
                host: "127.0.0.1".into(),
                port: 3306,
                user: "u".into(),
                password: "p".into(),
                database: "d".into(),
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
        }
    }

    fn info() -> ServerInfo {
        ServerInfo {
            version: "8.0-test".into(),
            flavor: Flavor::MySql,
            capabilities: CapabilityFlags::CLIENT_PROTOCOL_41,
        }
    }

    /// Shared harness body: builds a session wired to two in-memory duplex
    /// pipes (client-side, upstream-side) over caller-supplied settings and
    /// audit handle. All the `harness*` variants below just pick settings.
    fn harness_with(
        settings: Settings,
        audit: AuditHandle,
    ) -> (Session, DuplexStream, DuplexStream) {
        let (client_mine, client_theirs) = tokio::io::duplex(1 << 20);
        let (up_mine, up_theirs) = tokio::io::duplex(1 << 20);
        let (cr, cw) = tokio::io::split(Box::new(client_mine) as BoxedStream);
        let (ur, uw) = tokio::io::split(Box::new(up_mine) as BoxedStream);
        let upstream = Upstream {
            reader: PacketReader::new(ur),
            writer: PacketWriter::new(uw),
            info: info(),
            thread_id: 1,
            effective_caps: CapabilityFlags::CLIENT_PROTOCOL_41,
        };
        let shared = std::sync::Arc::new(crate::mysql::proxy::Shared {
            settings,
            audit,
            server: info(),
            catalog: crate::mysql::columns::MySqlCatalog::default(),
            cancel_map: std::sync::Mutex::new(std::collections::HashMap::new()),
        });
        let session = Session::new(
            PacketReader::new(cr),
            PacketWriter::new(cw),
            upstream,
            shared,
            "test",
        );
        (session, client_theirs, up_theirs)
    }

    /// (session under test, client test-side, upstream test-side)
    fn harness() -> (Session, DuplexStream, DuplexStream) {
        harness_with(test_settings(), AuditHandle::disabled())
    }

    /// Like `harness()`, but with a caller-supplied audit handle so tests
    /// can inspect emitted events (`harness()` always wires a disabled
    /// handle).
    fn harness_with_audit(audit: AuditHandle) -> (Session, DuplexStream, DuplexStream) {
        harness_with(test_settings(), audit)
    }

    /// Like `harness()`, but with deny-table rules configured, so a session
    /// test can prove `current_db` tracking feeds deny-table qualification
    /// end-to-end.
    fn harness_with_deny(deny: &[&str]) -> (Session, DuplexStream, DuplexStream) {
        let mut settings = test_settings();
        settings.deny_tables = deny.iter().map(|d| d.to_string()).collect();
        harness_with(settings, AuditHandle::disabled())
    }

    /// Like `harness()`, but with a small row cap and the side-kill skipped
    /// (the in-memory harness has no real upstream to open a side connection
    /// to; the drain + synthetic-ERR mechanics are what these tests pin).
    fn harness_with_cap(max_rows: i64) -> (Session, DuplexStream, DuplexStream) {
        let mut settings = test_settings();
        settings.max_rows = max_rows;
        let (mut session, client, up) = harness_with(settings, AuditHandle::disabled());
        session.skip_side_kill_for_test();
        (session, client, up)
    }

    fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
        v.push(seq);
        v.extend_from_slice(payload);
        v
    }

    async fn read_packet(s: &mut DuplexStream) -> Vec<u8> {
        let mut header = [0u8; 4];
        s.read_exact(&mut header).await.unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        payload
    }

    #[tokio::test]
    async fn insert_is_rejected_and_never_reaches_upstream() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03INSERT INTO t VALUES (1)"))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("agent-shieldr"));

        // Upstream must have seen nothing.
        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "rejected statement leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap(); // COM_QUIT
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn allowed_select_relays_upstream_response() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03SELECT 1 LIMIT 1000");
        // Upstream answers OK.
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        let ok = read_packet(&mut client).await;
        assert_eq!(ok[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unknown_command_rejected_and_more_results_tears_down() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        // COM_CHANGE_USER (0x11): rejected (re-auth as another user).
        client.write_all(&packet(0, b"\x11")).await.unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        // SELECT answered with OK carrying SERVER_MORE_RESULTS_EXISTS → teardown.
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await;
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    #[tokio::test]
    async fn layer1_disabled_forwards_unclassified() {
        let (mut session, mut client, mut up) = {
            let (s, c, u) = harness();
            (s, c, u)
        };
        session.shared_settings_layer1_off_for_test();
        let handle = tokio::spawn(session.run());
        client
            .write_all(&packet(0, b"\x03INSERT INTO t VALUES (1)"))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd[0], 0x03); // reached upstream — layer 2's job now
        up.write_all(&packet(
            1,
            &[0xFF, 0x00, 0x07, b'#', b'2', b'5', b'0', b'0', b'6'],
        ))
        .await
        .unwrap();
        let _ = read_packet(&mut client).await;
        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn full_resultset_relays_all_rows_and_audits_row_count() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) = harness_with_audit(audit.clone());
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await; // forwarded query

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f']; // content is irrelevant to the relay
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        let row1 = vec![0x01u8, b'a'];
        let row2 = vec![0x01u8, b'b'];

        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &row1)).await.unwrap();
        up.write_all(&packet(5, &row2)).await.unwrap();
        up.write_all(&packet(6, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, row1);
        assert_eq!(read_packet(&mut client).await, row2);
        assert_eq!(read_packet(&mut client).await, eof);

        client.write_all(&packet(0, b"\x01")).await.unwrap(); // COM_QUIT
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let stmt = contents
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap())
            .find(|e| e.event == "statement")
            .expect("a statement audit event was recorded");
        assert_eq!(stmt.rows, Some(2));
    }

    #[tokio::test]
    async fn statement_decisions_use_shared_vocabulary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) = harness_with_audit(audit.clone());
        let handle = tokio::spawn(session.run());

        // An unbounded SELECT is LIMIT-injected → forward_sql set → "rewritten".
        client
            .write_all(&packet(0, b"\x03SELECT id FROM t"))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03SELECT id FROM t LIMIT 1000");
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // A rejected write → "rejected".
        client
            .write_all(&packet(0, b"\x03INSERT INTO t VALUES (1)"))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let events: Vec<AuditEvent> = contents
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let stmt = events
            .iter()
            .find(|e| e.event == "statement" && e.sql.as_deref() == Some("SELECT id FROM t"))
            .expect("statement event");
        assert_eq!(stmt.decision.as_deref(), Some("rewritten"));
        let rej = events
            .iter()
            .find(|e| {
                e.event == "rejected"
                    && e.sql
                        .as_deref()
                        .map(|s| s.starts_with("INSERT"))
                        .unwrap_or(false)
            })
            .expect("rejected event");
        assert_eq!(rej.decision.as_deref(), Some("rejected"));
    }

    #[tokio::test]
    async fn split_packet_continuation_forwarded_verbatim() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await; // forwarded query

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        // A row whose payload is exactly MAX_PAYLOAD bytes must be split on
        // the wire and continue in the next packet.
        let big_row = vec![0x01u8; MAX_PAYLOAD];
        let continuation = vec![b'z'];

        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &big_row)).await.unwrap();
        up.write_all(&packet(5, &continuation)).await.unwrap();
        up.write_all(&packet(6, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, big_row);
        assert_eq!(read_packet(&mut client).await, continuation);
        assert_eq!(read_packet(&mut client).await, eof);

        client.write_all(&packet(0, b"\x01")).await.unwrap(); // COM_QUIT
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn mid_resultset_server_err_is_forwarded_and_session_continues() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await; // forwarded query

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        // A runtime error mid-resultset (e.g. a division-by-zero raised
        // while streaming rows) — a legitimate server error, not a protocol
        // violation.
        let err = vec![
            0xFFu8, 0x51, 0x04, b'#', b'H', b'Y', b'0', b'0', b'0', b'e', b'r', b'r',
        ];

        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &err)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, err);

        // The session must not tear down: it keeps accepting commands.
        client.write_all(&packet(0, b"\x01")).await.unwrap(); // COM_QUIT
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rows_eof_more_results_tears_down() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await; // forwarded query

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        let row1 = vec![0x01u8, b'a'];
        // Terminating EOF carrying SERVER_MORE_RESULTS_EXISTS: a
        // multi-resultset we never negotiated.
        let more_results_eof = vec![0xFEu8, 0, 0, 0x08, 0];

        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &row1)).await.unwrap();
        up.write_all(&packet(5, &more_results_eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, row1);
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);

        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    async fn read_packet_with_seq(s: &mut DuplexStream) -> (u8, Vec<u8>) {
        let mut header = [0u8; 4];
        s.read_exact(&mut header).await.unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        (header[3], payload)
    }

    #[tokio::test]
    async fn runtime_cap_stops_rows_and_errs_with_correct_seq() {
        let (session, mut client, mut up) = harness_with_cap(2);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT id FROM t LIMIT 5"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        for (i, r) in [b"a", b"b", b"c", b"d"].iter().enumerate() {
            up.write_all(&packet(4 + i as u8, &[0x01, r[0]]))
                .await
                .unwrap();
        }
        up.write_all(&packet(8, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, vec![0x01, b'a']);
        assert_eq!(read_packet(&mut client).await, vec![0x01, b'b']);
        // Row 3 hits the cap: the client gets ONE synthetic ERR at the seq it
        // expects next (the packet that was not forwarded carried seq 6).
        let (seq, err) = read_packet_with_seq(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1317);
        assert!(String::from_utf8_lossy(&err).contains("row cap"));
        assert_eq!(seq, 6);

        // The session survives and serves the next statement.
        client
            .write_all(&packet(0, b"\x03SELECT 1 LIMIT 1"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn runtime_cap_drains_split_overflow_row() {
        let (session, mut client, mut up) = harness_with_cap(1);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT id FROM t LIMIT 5"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &[0x01, b'a'])).await.unwrap();
        // Row 2 overflows AND is split: its continuation must be drained, not
        // mistaken for the terminating EOF.
        let big = vec![0x30u8; MAX_PAYLOAD];
        up.write_all(&packet(5, &big)).await.unwrap();
        up.write_all(&packet(6, &[0x30, 0x30])).await.unwrap(); // continuation
        up.write_all(&packet(7, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, vec![0x01, b'a']);
        let (_, err) = read_packet_with_seq(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1317);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn split_rejected_command_gets_correctly_sequenced_err() {
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        // One logical COM_QUERY of exactly MAX_PAYLOAD + 1 bytes (the cap):
        // 0x03, then spaces, with "INSERT INTO t VALUES (1)" at the very end
        // so the final ')' lands alone in the second wire packet (seq 1).
        let sql_tail = b"INSERT INTO t VALUES (1)";
        let mut logical = vec![b' '; MAX_PAYLOAD + 1];
        logical[0] = 0x03;
        let tail_start = logical.len() - sql_tail.len();
        logical[tail_start..].copy_from_slice(sql_tail);

        let first: Vec<u8> = packet(0, &logical[..MAX_PAYLOAD]);
        let second: Vec<u8> = packet(1, &logical[MAX_PAYLOAD..]);
        client.write_all(&first).await.unwrap();
        client.write_all(&second).await.unwrap();

        let (seq, err) = read_packet_with_seq(&mut client).await;
        assert_eq!(err[0], 0xFF, "must be a synthetic ERR");
        assert_eq!(
            seq, 2,
            "reply to a request ending at seq 1 must carry seq 2"
        );

        client.write_all(&packet(0, b"\x01")).await.unwrap(); // COM_QUIT
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn com_ping_relays_and_session_continues() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x0E")).await.unwrap(); // COM_PING
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd, vec![0x0Eu8]);

        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        let ok = read_packet(&mut client).await;
        assert_eq!(ok[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap(); // COM_QUIT
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn kill_query_unknown_id_gets_synthetic_err() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03KILL QUERY 424242"))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1094);

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "unknown-id KILL leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn kill_connection_rejected() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03KILL CONNECTION 42"))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("agent-shieldr"));

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "rejected KILL leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn begin_is_forwarded_as_start_transaction_read_only() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03BEGIN")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03START TRANSACTION READ ONLY");
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn use_is_relayed_and_ok_updates_tracking() {
        // Tracking is observable end-to-end in Task 5 (deny-tables); here we
        // pin the wire behavior: USE relays verbatim and expects one OK.
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x03USE app2")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03USE app2");
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn use_switch_changes_deny_table_qualification() {
        let (session, mut client, mut up) = harness_with_deny(&["app2.secret"]);
        let handle = tokio::spawn(session.run());

        // Session db is "d": unqualified `secret` = d.secret → not denied.
        client
            .write_all(&packet(0, b"\x03SELECT * FROM secret"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // Switch to app2 (server confirms) …
        client.write_all(&packet(0, b"\x03USE app2")).await.unwrap();
        let _ = read_packet(&mut up).await;
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // … now the same text is app2.secret → denied, never reaches upstream.
        client
            .write_all(&packet(0, b"\x03SELECT * FROM secret"))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);
        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "denied statement leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// Scripted OK packet (seq 1) from the upstream side.
    async fn upstream_ok(up: &mut DuplexStream) {
        up.write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
            .await
            .unwrap();
    }

    /// Scripted single-row text resultset from the upstream side.
    async fn upstream_resultset(up: &mut DuplexStream, row: &[&str]) {
        let mut seq = 1u8;
        up.write_all(&packet(seq, &[row.len() as u8]))
            .await
            .unwrap();
        seq += 1;
        for _ in row {
            up.write_all(&packet(seq, &[0x03, b'd', b'e', b'f']))
                .await
                .unwrap();
            seq += 1;
        }
        up.write_all(&packet(seq, &[0xFE, 0, 0, 0x02, 0]))
            .await
            .unwrap();
        seq += 1;
        let mut r = Vec::new();
        for cell in row {
            r.push(cell.len() as u8);
            r.extend_from_slice(cell.as_bytes());
        }
        up.write_all(&packet(seq, &r)).await.unwrap();
        seq += 1;
        up.write_all(&packet(seq, &[0xFE, 0, 0, 0x02, 0]))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn init_db_relays_and_switches_deny_qualification() {
        let (session, mut client, mut up) = harness_with_deny(&["app2.secret"]);
        let handle = tokio::spawn(session.run());

        // COM_INIT_DB app2 → relayed verbatim, OK → tracking updated.
        client.write_all(&packet(0, b"\x02app2")).await.unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x02app2");
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // Unqualified `secret` is now app2.secret → denied at layer 1.
        client
            .write_all(&packet(0, b"\x03SELECT * FROM secret"))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn reset_connection_reapplies_guards_and_resyncs_db() {
        let (session, mut client, mut up) = harness_with_deny(&["app2.secret"]);
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x1F")).await.unwrap();

        // Upstream: OK to the reset itself…
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd, vec![0x1Fu8]);
        upstream_ok(&mut up).await;
        // …then the session re-applies layer 2: guard SET → OK…
        let guard = read_packet(&mut up).await;
        assert_eq!(guard[0], 0x03);
        assert!(String::from_utf8_lossy(&guard[1..]).contains("transaction_read_only"));
        upstream_ok(&mut up).await;
        // …read-back → resultset proving the guards stuck…
        let readback = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&readback[1..]).contains("@@session"));
        upstream_resultset(&mut up, &["1", "15000"]).await;
        // …and re-syncs the tracked database from the server.
        let dbq = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&dbq[1..]).contains("DATABASE()"));
        upstream_resultset(&mut up, &["app2"]).await;

        // Only now does the client get its OK.
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // The re-synced db drives deny-tables: `secret` = app2.secret → denied.
        client
            .write_all(&packet(0, b"\x03SELECT * FROM secret"))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn reset_connection_guard_failure_tears_down() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x1F")).await.unwrap();
        let _ = read_packet(&mut up).await; // relayed reset
        upstream_ok(&mut up).await;
        let _ = read_packet(&mut up).await; // guard SET arrives…
                                            // …but fails: session must tear down, not serve unguarded.
        let err = crate::mysql::packets::build_err(1105, "HY000", "nope");
        up.write_all(&packet(1, &err)).await.unwrap();

        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    #[tokio::test]
    async fn prepared_insert_rejected_never_reaches_upstream() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16INSERT INTO t VALUES (?)"))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("agent-shieldr"));

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "rejected prepare leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn prepared_begin_rejected_not_preparable() {
        // BEGIN classifies as a rewrite (forward_sql) — not honorable through
        // PREPARE/EXECUTE, so it fails closed at prepare time.
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x16BEGIN")).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("not preparable"));

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn prepared_kill_rejected_and_never_reaches_upstream() {
        // KILL QUERY has no forward_sql/use_db, so it must be explicitly
        // fenced out of PREPARE — otherwise the raw `KILL QUERY <id>` bytes
        // would reach the upstream untranslated (bypassing the cancel map).
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16KILL QUERY 42"))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("not preparable"));

        // Nothing may have been forwarded to the upstream.
        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "KILL via prepare leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn prepared_unbounded_select_is_prepared_rewritten() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16SELECT id FROM t"))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x16SELECT id FROM t LIMIT 1000");
        let head = [0x00u8, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let coldef = [0x03u8, b'd', b'e', b'f'];
        let eof = [0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        assert_eq!(read_packet(&mut client).await, head.to_vec());
        assert_eq!(read_packet(&mut client).await, coldef.to_vec());
        assert_eq!(read_packet(&mut client).await, eof.to_vec());

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn prepared_begin_still_rejected_after_fence_relaxation() {
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        client.write_all(&packet(0, b"\x16BEGIN")).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("not preparable"));

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_prepare_relays_ok_head_and_metadata_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) = harness_with_audit(audit.clone());
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16SELECT id FROM t WHERE id > ?"))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x16SELECT id FROM t WHERE id > ? LIMIT 1000");

        // OK head: stmt_id=7, num_columns=1, num_params=1.
        let head = [0x00u8, 7, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        let coldef = [0x03u8, b'd', b'e', b'f'];
        let eof = [0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap(); // param definition
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &coldef)).await.unwrap(); // column definition
        up.write_all(&packet(5, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, head.to_vec());
        assert_eq!(read_packet(&mut client).await, coldef.to_vec());
        assert_eq!(read_packet(&mut client).await, eof.to_vec());
        assert_eq!(read_packet(&mut client).await, coldef.to_vec());
        assert_eq!(read_packet(&mut client).await, eof.to_vec());

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let prep = contents
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap())
            .find(|e| e.event == "prepare")
            .expect("a prepare audit event was recorded");
        assert_eq!(prep.kind.as_deref(), Some("select"));
        assert!(prep.sql.as_deref().unwrap().contains("SELECT id FROM t"));
    }

    #[tokio::test]
    async fn stmt_prepare_zero_params_zero_columns_relays_head_only() {
        // SET is preparable (forwarded verbatim) and prepares with no
        // parameter or column metadata: the response is the bare OK head.
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16SET autocommit = 1"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        let head = [0x00u8, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        assert_eq!(read_packet(&mut client).await, head.to_vec());

        // Session still serves the next command.
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_prepare_server_err_forwarded_session_continues() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16SELECT missing_col FROM t"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        let err = [
            0xFFu8, 0x36, 0x04, b'#', b'4', b'2', b'S', b'2', b'2', b'b', b'a', b'd',
        ];
        up.write_all(&packet(1, &err)).await.unwrap();
        assert_eq!(read_packet(&mut client).await[0], 0xFF);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_prepare_layer1_off_forwards_unclassified() {
        let (mut session, mut client, mut up) = harness();
        session.shared_settings_layer1_off_for_test();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x16INSERT INTO t VALUES (?)"))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd[0], 0x16); // reached upstream — layer 2's job at execute
        let head = [0x00u8, 3, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let coldef = [0x03u8, b'd', b'e', b'f'];
        let eof = [0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        assert_eq!(read_packet(&mut client).await, head.to_vec());
        assert_eq!(read_packet(&mut client).await, coldef.to_vec());
        assert_eq!(read_packet(&mut client).await, eof.to_vec());

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// Drives a scripted COM_STMT_PREPARE of `sql` (stmt_id 7, one column,
    /// no params) through a running session and consumes the client-side
    /// response, leaving the session ready for follow-up COM_STMT_* tests.
    async fn prepare_scripted(client: &mut DuplexStream, up: &mut DuplexStream, sql: &str) {
        let mut cmd = vec![0x16u8];
        cmd.extend_from_slice(sql.as_bytes());
        client.write_all(&packet(0, &cmd)).await.unwrap();
        let fwd = read_packet(up).await;
        assert_eq!(fwd[0], 0x16);
        let head = [0x00u8, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let coldef = [0x03u8, b'd', b'e', b'f'];
        let eof = [0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &head)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        assert_eq!(read_packet(client).await, head.to_vec());
        assert_eq!(read_packet(client).await, coldef.to_vec());
        assert_eq!(read_packet(client).await, eof.to_vec());
    }

    /// COM_STMT_EXECUTE for stmt_id 7, no cursor, iteration_count 1.
    fn execute_cmd(stmt_id: u32, flags: u8) -> Vec<u8> {
        let mut v = vec![0x17u8];
        v.extend_from_slice(&stmt_id.to_le_bytes());
        v.push(flags);
        v.extend_from_slice(&1u32.to_le_bytes());
        v
    }

    #[tokio::test]
    async fn stmt_execute_unknown_id_gets_synthetic_err() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, &execute_cmd(42, 0)))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1243);

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "unknown-id execute leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_execute_cursor_flags_rejected() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t LIMIT 5").await;

        client
            .write_all(&packet(0, &execute_cmd(7, 0x01))) // READ_ONLY cursor
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("cursor"));

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "cursor execute leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_execute_relays_binary_resultset_and_audits_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) = harness_with_audit(audit.clone());
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t LIMIT 5").await;

        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let fwd = read_packet(&mut up).await;
        assert_eq!(fwd, execute_cmd(7, 0));

        let colcount = vec![0x01u8];
        let coldef = vec![0x03u8, b'd', b'e', b'f'];
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        // Binary rows: 0x00 header, NULL bitmap, then values — opaque to the
        // relay; what matters is the 0x00 first byte.
        let brow1 = vec![0x00u8, 0x00, 0x01, b'a'];
        let brow2 = vec![0x00u8, 0x00, 0x01, b'b'];

        up.write_all(&packet(1, &colcount)).await.unwrap();
        up.write_all(&packet(2, &coldef)).await.unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &brow1)).await.unwrap();
        up.write_all(&packet(5, &brow2)).await.unwrap();
        up.write_all(&packet(6, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, colcount);
        assert_eq!(read_packet(&mut client).await, coldef);
        assert_eq!(read_packet(&mut client).await, eof);
        assert_eq!(read_packet(&mut client).await, brow1);
        assert_eq!(read_packet(&mut client).await, brow2);
        assert_eq!(read_packet(&mut client).await, eof);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let stmt = contents
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap())
            .find(|e| e.event == "statement")
            .expect("an execute statement event was recorded");
        assert_eq!(stmt.rows, Some(2));
        assert_eq!(stmt.kind.as_deref(), Some("select"));
        assert!(stmt.sql.as_deref().unwrap().contains("SELECT id FROM t"));
    }

    #[tokio::test]
    async fn stmt_execute_ok_only_response_relays() {
        // A prepared statement with no resultset (e.g. SET) answers a bare OK.
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SET autocommit = 1").await;

        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_close_relays_and_forgets_id() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t LIMIT 5").await;

        // CLOSE stmt 7: relayed verbatim, no response expected.
        let mut close = vec![0x19u8];
        close.extend_from_slice(&7u32.to_le_bytes());
        client.write_all(&packet(0, &close)).await.unwrap();
        assert_eq!(read_packet(&mut up).await, close);

        // The id is gone: executing it now yields ER_UNKNOWN_STMT_HANDLER.
        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1243);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_close_unknown_id_tears_down() {
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        let mut close = vec![0x19u8];
        close.extend_from_slice(&42u32.to_le_bytes());
        client.write_all(&packet(0, &close)).await.unwrap();
        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    #[tokio::test]
    async fn stmt_long_data_known_id_relays_and_session_continues() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t LIMIT 5").await;

        let mut long_data = vec![0x18u8];
        long_data.extend_from_slice(&7u32.to_le_bytes());
        long_data.extend_from_slice(&0u16.to_le_bytes()); // param 0
        long_data.extend_from_slice(b"blobchunk");
        client.write_all(&packet(0, &long_data)).await.unwrap();
        assert_eq!(read_packet(&mut up).await, long_data);

        // No response was owed; the next command still works.
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_long_data_unknown_id_tears_down() {
        let (session, mut client, _up) = harness();
        let handle = tokio::spawn(session.run());

        let mut long_data = vec![0x18u8];
        long_data.extend_from_slice(&42u32.to_le_bytes());
        long_data.extend_from_slice(&0u16.to_le_bytes());
        client.write_all(&packet(0, &long_data)).await.unwrap();
        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    #[tokio::test]
    async fn stmt_reset_known_id_relays_response() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t LIMIT 5").await;

        let mut reset = vec![0x1Au8];
        reset.extend_from_slice(&7u32.to_le_bytes());
        client.write_all(&packet(0, &reset)).await.unwrap();
        assert_eq!(read_packet(&mut up).await, reset);
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_reset_unknown_id_gets_synthetic_err() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());

        let mut reset = vec![0x1Au8];
        reset.extend_from_slice(&42u32.to_le_bytes());
        client.write_all(&packet(0, &reset)).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1243);

        let mut probe = [0u8; 1];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(50), up.read(&mut probe)).await;
        assert!(got.is_err(), "unknown-id reset leaked to upstream");

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stmt_fetch_rejected() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t LIMIT 5").await;

        // COM_STMT_FETCH is cursor-only; cursors are never permitted.
        let mut fetch = vec![0x1Cu8];
        fetch.extend_from_slice(&7u32.to_le_bytes());
        fetch.extend_from_slice(&10u32.to_le_bytes());
        client.write_all(&packet(0, &fetch)).await.unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert!(String::from_utf8_lossy(&err).contains("COM_STMT_FETCH"));

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn reset_connection_clears_prepared_statements() {
        let (session, mut client, mut up) = harness();
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id FROM t LIMIT 5").await;

        // COM_RESET_CONNECTION: scripted like the existing guard test.
        client.write_all(&packet(0, b"\x1F")).await.unwrap();
        let _ = read_packet(&mut up).await; // relayed reset
        upstream_ok(&mut up).await;
        let _ = read_packet(&mut up).await; // guard SET
        upstream_ok(&mut up).await;
        let _ = read_packet(&mut up).await; // guard read-back
        upstream_resultset(&mut up, &["1", "15000"]).await;
        let _ = read_packet(&mut up).await; // SELECT DATABASE()
        upstream_resultset(&mut up, &["app"]).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        // The server deallocated all prepared statements; so did we.
        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1243);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn refresh_catalog_flag_resnapshots_between_commands() {
        let (mut session, mut client, mut up) = {
            let mut settings = test_settings();
            settings.masks = crate::masking::MaskRule::parse_list("users.email").unwrap();
            harness_with(settings, AuditHandle::disabled())
        };
        session.refresh_catalog = true;
        let handle = tokio::spawn(session.run());

        // Next command triggers the re-snapshot FIRST: TABLES_SQL…
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let q1 = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&q1[1..]).contains("information_schema.TABLES"));
        upstream_resultset(&mut up, &["app", "users"]).await;
        // …then VIEWS_SQL…
        let q2 = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&q2[1..]).contains("information_schema.VIEWS"));
        upstream_resultset(&mut up, &["app", "v", "select 1"]).await;
        // …and only then the client's command.
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03SELECT 1 LIMIT 1000");
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    /// Wire-accurate ColumnDefinition41 payload (mirror of columns.rs tests).
    fn coldef41(
        schema: &str,
        table: &str,
        org_table: &str,
        name: &str,
        org_name: &str,
        ctype: u8,
        charset: u16,
    ) -> Vec<u8> {
        fn ls(out: &mut Vec<u8>, s: &str) {
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        }
        let mut v = Vec::new();
        ls(&mut v, "def");
        ls(&mut v, schema);
        ls(&mut v, table);
        ls(&mut v, org_table);
        ls(&mut v, name);
        ls(&mut v, org_name);
        v.push(0x0c);
        v.extend_from_slice(&charset.to_le_bytes());
        v.extend_from_slice(&255u32.to_le_bytes());
        v.push(ctype);
        v.extend_from_slice(&0u16.to_le_bytes());
        v.push(0);
        v.extend_from_slice(&[0, 0]);
        v
    }

    fn masked_settings(rules: &str) -> Settings {
        let mut settings = test_settings();
        settings.masks = crate::masking::MaskRule::parse_list(rules).unwrap();
        settings
    }

    /// Populates the harness catalog so `users` resolves as a base table in
    /// database `d` (the harness default).
    fn populate_test_catalog(session: &Session) {
        session.shared.catalog.install(
            &[vec![Some("d".to_string()), Some("users".to_string())]],
            &[],
        );
    }

    #[tokio::test]
    async fn text_resultset_masks_matching_column() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) =
            harness_with(masked_settings("users.email:redact"), audit.clone());
        populate_test_catalog(&session);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT id, email FROM users"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x02])).await.unwrap(); // 2 columns
        up.write_all(&packet(
            2,
            &coldef41("d", "users", "users", "id", "id", 3, 63),
        ))
        .await
        .unwrap();
        up.write_all(&packet(
            3,
            &coldef41("d", "users", "users", "email", "email", 253, 45),
        ))
        .await
        .unwrap();
        up.write_all(&packet(4, &eof)).await.unwrap();
        // Row: id="1", email="a@x.io".
        up.write_all(&packet(
            5,
            &[1, b'1', 6, b'a', b'@', b'x', b'.', b'i', b'o'],
        ))
        .await
        .unwrap();
        up.write_all(&packet(6, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, vec![0x02]);
        let _ = read_packet(&mut client).await; // coldef id (verbatim)
        let _ = read_packet(&mut client).await; // coldef email (verbatim)
        assert_eq!(read_packet(&mut client).await, eof);
        let row = read_packet(&mut client).await;
        let mut expected = vec![1u8, b'1', 8u8];
        expected.extend_from_slice(b"[MASKED]");
        assert_eq!(row, expected);
        assert_eq!(read_packet(&mut client).await, eof);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let events: Vec<AuditEvent> = contents
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let stmt = events
            .iter()
            .find(|e| e.event == "statement")
            .expect("statement event");
        let masked = stmt.masked.as_ref().expect("masked columns recorded");
        assert_eq!(masked[0].column, "d.users.email");
        assert_eq!(masked[0].strategy, "redact");
        assert_eq!(masked[0].fields, 1);
        assert!(
            events.iter().any(|e| e.event == "mask_summary"),
            "session-end mask_summary present"
        );
    }

    #[tokio::test]
    async fn binary_resultset_masks_and_degrades() {
        let (session, mut client, mut up) = harness_with(
            masked_settings("users.email:redact,users.id:redact"),
            AuditHandle::disabled(),
        );
        populate_test_catalog(&session);
        let handle = tokio::spawn(session.run());
        prepare_scripted(&mut client, &mut up, "SELECT id, email FROM users").await;

        client
            .write_all(&packet(0, &execute_cmd(7, 0)))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x02])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "users", "users", "id", "id", 3, 63),
        ))
        .await
        .unwrap(); // MYSQL_TYPE_LONG
        up.write_all(&packet(
            3,
            &coldef41("d", "users", "users", "email", "email", 253, 45),
        ))
        .await
        .unwrap(); // VAR_STRING utf8mb4
        up.write_all(&packet(4, &eof)).await.unwrap();
        // Binary row: header 0x00, bitmap 0x00, id=7 (LONG), email "a@x.io".
        up.write_all(&packet(
            5,
            &[
                0x00, 0x00, 7, 0, 0, 0, 6, b'a', b'@', b'x', b'.', b'i', b'o',
            ],
        ))
        .await
        .unwrap();
        up.write_all(&packet(6, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, vec![0x02]);
        let _ = read_packet(&mut client).await;
        let _ = read_packet(&mut client).await;
        assert_eq!(read_packet(&mut client).await, eof);
        let row = read_packet(&mut client).await;
        // id (int) masked → degraded to NULL: bit (0+2)%8=2 → bitmap 0x04,
        // value bytes gone; email replaced with lenenc "[MASKED]".
        let mut expected = vec![0x00u8, 0x04, 8];
        expected.extend_from_slice(b"[MASKED]");
        assert_eq!(row, expected);
        assert_eq!(read_packet(&mut client).await, eof);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unmasked_resultset_stays_byte_identical_with_masks_configured() {
        // Masks configured but this resultset matches nothing: relay must be
        // the pre-M4 pure streaming path, seqs and bytes untouched.
        let (session, mut client, mut up) = harness_with(
            masked_settings("users.email:redact"),
            AuditHandle::disabled(),
        );
        populate_test_catalog(&session);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT id FROM users"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "users", "users", "id", "id", 3, 63),
        ))
        .await
        .unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &[1, b'9'])).await.unwrap();
        up.write_all(&packet(5, &eof)).await.unwrap();

        let (s1, p1) = read_packet_with_seq(&mut client).await;
        assert_eq!((s1, p1), (1, vec![0x01]));
        let _ = read_packet(&mut client).await;
        let _ = read_packet(&mut client).await;
        let (s4, p4) = read_packet_with_seq(&mut client).await;
        assert_eq!((s4, p4), (4, vec![1, b'9'])); // upstream seq preserved
        let _ = read_packet(&mut client).await;

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unknown_relation_masks_by_name_and_flags_refresh() {
        // Catalog knows nothing about `users` → fail closed: the alias name
        // still matches the rule, and the next command re-snapshots.
        let (session, mut client, mut up) =
            harness_with(masked_settings("*.email:redact"), AuditHandle::disabled());
        session.shared.catalog.install(&[], &[]); // populated but empty
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM users"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "users", "users", "email", "email", 253, 45),
        ))
        .await
        .unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &[3, b'x', b'@', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(5, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, vec![0x01]);
        let _ = read_packet(&mut client).await;
        assert_eq!(read_packet(&mut client).await, eof);
        let row = read_packet(&mut client).await;
        let mut expected = vec![8u8];
        expected.extend_from_slice(b"[MASKED]");
        assert_eq!(row, expected);
        assert_eq!(read_packet(&mut client).await, eof);

        // Next command triggers the between-commands re-snapshot.
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let q = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&q[1..]).contains("information_schema.TABLES"));
        upstream_resultset(&mut up, &["d", "users"]).await;
        let q = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&q[1..]).contains("information_schema.VIEWS"));
        upstream_resultset(&mut up, &["d", "v", "select 1"]).await;
        let fwd = read_packet(&mut up).await;
        assert_eq!(&fwd[..], b"\x03SELECT 1 LIMIT 1000");
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn malformed_coldef_in_masked_session_tears_down() {
        let (session, mut client, mut up) = harness_with(
            masked_settings("users.email:redact"),
            AuditHandle::disabled(),
        );
        populate_test_catalog(&session);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM users"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        // Garbage instead of a ColumnDefinition41 → masking can't be
        // guaranteed → teardown.
        up.write_all(&packet(2, &[0x03, b'd', b'e', b'f']))
            .await
            .unwrap();
        assert!(handle.await.unwrap().is_err(), "session must tear down");
        let _ = client;
    }

    #[tokio::test]
    async fn masked_resultset_cap_never_leaks_and_errs() {
        // Masked + capped: rows under the cap are rewritten, the overflowing
        // row is discarded (never forwarded in any form), then one ERR.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let mut settings = test_settings();
        settings.max_rows = 1;
        settings.masks = crate::masking::MaskRule::parse_list("t.email:redact").unwrap();
        let (mut session, mut client, mut up) = harness_with(settings, audit.clone());
        session.skip_side_kill_for_test();
        session
            .shared
            .catalog
            .install(&[vec![Some("d".to_string()), Some("t".to_string())]], &[]);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM t LIMIT 5"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "t", "t", "email", "email", 253, 45),
        ))
        .await
        .unwrap();
        up.write_all(&packet(3, &[0xFE, 0, 0, 0x02, 0]))
            .await
            .unwrap();
        up.write_all(&packet(4, &[0x05, b'a', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(5, &[0x05, b'b', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(6, &[0xFE, 0, 0, 0x02, 0]))
            .await
            .unwrap();

        let _ = read_packet(&mut client).await; // colcount
        let _ = read_packet(&mut client).await; // coldef
        let _ = read_packet(&mut client).await; // eof
        let row1 = read_packet(&mut client).await;
        assert_eq!(&row1[1..], b"[MASKED]");
        let err = read_packet(&mut client).await;
        assert_eq!(err[0], 0xFF);
        assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1317);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let stmt = contents
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap())
            .find(|e| e.event == "statement")
            .expect("statement event");
        assert_eq!(
            stmt.reason.as_deref(),
            Some("row cap exceeded; upstream canceled")
        );
        assert_eq!(stmt.rows, Some(1));
        assert!(stmt.masked.is_some());
    }

    #[tokio::test]
    async fn masked_split_row_is_reassembled_and_rewritten() {
        // One masked text row whose logical payload exceeds MAX_PAYLOAD: the
        // wire splits it into a full MAX_PAYLOAD packet + a short
        // continuation. The masked-rows loop must reassemble before
        // rewriting — the client sees ONE rewritten row, not raw fragments.
        let (session, mut client, mut up) =
            harness_with(masked_settings("t.email:redact"), AuditHandle::disabled());
        session
            .shared
            .catalog
            .install(&[vec![Some("d".to_string()), Some("t".to_string())]], &[]);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM t"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "t", "t", "email", "email", 253, 45),
        ))
        .await
        .unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();

        // A single lenenc-string field (0xFD + 3-byte length + content)
        // whose logical size exceeds MAX_PAYLOAD (forcing a wire split) but
        // lands exactly at MAX_COMMAND_LEN (MAX_PAYLOAD + 1) — under the cap.
        let content_len = MAX_COMMAND_LEN - 4;
        let mut field = Vec::with_capacity(content_len + 4);
        field.push(0xFD);
        field.extend_from_slice(&(content_len as u32).to_le_bytes()[..3]);
        field.extend(std::iter::repeat_n(b'a', content_len));
        assert_eq!(field.len(), MAX_COMMAND_LEN);
        up.write_all(&packet(4, &field[..MAX_PAYLOAD]))
            .await
            .unwrap();
        up.write_all(&packet(5, &field[MAX_PAYLOAD..]))
            .await
            .unwrap();
        up.write_all(&packet(6, &eof)).await.unwrap();

        let _ = read_packet(&mut client).await; // colcount
        let _ = read_packet(&mut client).await; // coldef
        let _ = read_packet(&mut client).await; // cols eof
        let (row_seq, row) = read_packet_with_seq(&mut client).await;
        let mut expected = vec![8u8];
        expected.extend_from_slice(b"[MASKED]");
        assert_eq!(row, expected);
        let (eof_seq, got_eof) = read_packet_with_seq(&mut client).await;
        assert_eq!(got_eof, eof);
        assert_eq!(
            eof_seq,
            row_seq.wrapping_add(1),
            "row and terminating EOF seqs must be consecutive"
        );

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn masked_row_over_command_cap_tears_down() {
        // A logical row split across two full MAX_PAYLOAD packets + a
        // remainder: its reassembled length exceeds MAX_COMMAND_LEN before
        // the row is ever complete — fail closed, never buffer past the cap.
        let (session, mut client, mut up) =
            harness_with(masked_settings("t.email:redact"), AuditHandle::disabled());
        session
            .shared
            .catalog
            .install(&[vec![Some("d".to_string()), Some("t".to_string())]], &[]);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM t"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "t", "t", "email", "email", 253, 45),
        ))
        .await
        .unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();

        let chunk = vec![0x61u8; MAX_PAYLOAD];
        up.write_all(&packet(4, &chunk)).await.unwrap();
        up.write_all(&packet(5, &chunk)).await.unwrap();
        up.write_all(&packet(6, &[0x62, 0x62, 0x62])).await.unwrap();

        let _ = read_packet(&mut client).await; // colcount
        let _ = read_packet(&mut client).await; // coldef
        let _ = read_packet(&mut client).await; // cols eof

        // The teardown path's generic error handler (shared with every other
        // relay-error teardown, e.g. `rows_eof_more_results_tears_down`)
        // still answers with a synthetic agent-shieldr ERR — that is not row
        // data. What must never happen is the over-cap row (or any
        // fragment/rewrite of it) reaching the client.
        let (_, next) = read_packet_with_seq(&mut client).await;
        assert_eq!(next[0], 0xFF, "must not be a masked/unmasked row");

        assert!(handle.await.unwrap().is_err(), "session must tear down");
    }

    #[tokio::test]
    async fn masked_multi_row_seq_continuity() {
        // Three maskable rows: every client-visible packet (colcount,
        // coldef, EOF, three rewritten rows, EOF) must carry a gapless seq.
        let (session, mut client, mut up) =
            harness_with(masked_settings("t.email:redact"), AuditHandle::disabled());
        session
            .shared
            .catalog
            .install(&[vec![Some("d".to_string()), Some("t".to_string())]], &[]);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM t"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "t", "t", "email", "email", 253, 45),
        ))
        .await
        .unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &[0x05, b'a', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(5, &[0x05, b'b', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(6, &[0x05, b'c', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(7, &eof)).await.unwrap();

        let mut expected_row = vec![8u8];
        expected_row.extend_from_slice(b"[MASKED]");

        let (s1, p1) = read_packet_with_seq(&mut client).await; // colcount
        assert_eq!(p1, vec![0x01]);
        let (s2, _) = read_packet_with_seq(&mut client).await; // coldef
        let (s3, p3) = read_packet_with_seq(&mut client).await; // cols eof
        assert_eq!(p3, eof);
        let (s4, p4) = read_packet_with_seq(&mut client).await; // row 1
        assert_eq!(p4, expected_row);
        let (s5, p5) = read_packet_with_seq(&mut client).await; // row 2
        assert_eq!(p5, expected_row);
        let (s6, p6) = read_packet_with_seq(&mut client).await; // row 3
        assert_eq!(p6, expected_row);
        let (s7, p7) = read_packet_with_seq(&mut client).await; // terminating eof
        assert_eq!(p7, eof);

        let seqs = [s1, s2, s3, s4, s5, s6, s7];
        for w in seqs.windows(2) {
            assert_eq!(w[1], w[0].wrapping_add(1), "seqs must be gapless: {seqs:?}");
        }

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn masked_mid_resultset_err_forwarded_and_session_survives() {
        // Two rewritten rows then a mid-resultset ERR from upstream: both
        // rows arrive, then the ERR, seq continuing the sequence — and the
        // session survives to serve a following statement.
        let (session, mut client, mut up) =
            harness_with(masked_settings("t.email:redact"), AuditHandle::disabled());
        session
            .shared
            .catalog
            .install(&[vec![Some("d".to_string()), Some("t".to_string())]], &[]);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM t"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;

        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "t", "t", "email", "email", 253, 45),
        ))
        .await
        .unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &[0x05, b'a', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(5, &[0x05, b'b', b'@', b'x', b'.', b'y']))
            .await
            .unwrap();
        let server_err = vec![
            0xFFu8, 0x51, 0x04, b'#', b'H', b'Y', b'0', b'0', b'0', b'e', b'r', b'r',
        ];
        up.write_all(&packet(6, &server_err)).await.unwrap();

        let _ = read_packet(&mut client).await; // colcount
        let _ = read_packet(&mut client).await; // coldef
        let _ = read_packet(&mut client).await; // cols eof
        let mut expected_row = vec![8u8];
        expected_row.extend_from_slice(b"[MASKED]");
        let (row1_seq, row1) = read_packet_with_seq(&mut client).await;
        assert_eq!(row1, expected_row);
        let (row2_seq, row2) = read_packet_with_seq(&mut client).await;
        assert_eq!(row2, expected_row);
        assert_eq!(row2_seq, row1_seq.wrapping_add(1));
        let (err_seq, got_err) = read_packet_with_seq(&mut client).await;
        assert_eq!(got_err[0], 0xFF);
        assert_eq!(got_err, server_err);
        assert_eq!(
            err_seq,
            row2_seq.wrapping_add(1),
            "ERR seq must continue the row sequence"
        );

        // The session must not tear down: it keeps accepting commands.
        client
            .write_all(&packet(0, b"\x03SELECT 1 LIMIT 1"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn catalog_refresh_failure_audits_then_tears_down() {
        // Catalog knows nothing about `users` → fail closed masking + the
        // refresh flag is set (mirrors
        // `unknown_relation_masks_by_name_and_flags_refresh`). This time the
        // refresh's first snapshot query itself errors: the session must
        // audit a protocol_violation with the refresh-failure reason before
        // tearing down — not disappear silently.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = crate::audit::spawn_writer(&path).await.unwrap();
        let (session, mut client, mut up) =
            harness_with(masked_settings("*.email:redact"), audit.clone());
        session.shared.catalog.install(&[], &[]); // populated but empty
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT email FROM users"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(
            2,
            &coldef41("d", "users", "users", "email", "email", 253, 45),
        ))
        .await
        .unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &[3, b'x', b'@', b'y']))
            .await
            .unwrap();
        up.write_all(&packet(5, &eof)).await.unwrap();

        assert_eq!(read_packet(&mut client).await, vec![0x01]);
        let _ = read_packet(&mut client).await;
        assert_eq!(read_packet(&mut client).await, eof);
        let row = read_packet(&mut client).await;
        let mut expected = vec![8u8];
        expected.extend_from_slice(b"[MASKED]");
        assert_eq!(row, expected);
        assert_eq!(read_packet(&mut client).await, eof);

        // Next command triggers the between-commands re-snapshot; script the
        // refresh's first query (TABLES) to fail.
        client.write_all(&packet(0, b"\x03SELECT 1")).await.unwrap();
        let q = read_packet(&mut up).await;
        assert!(String::from_utf8_lossy(&q[1..]).contains("information_schema.TABLES"));
        let err = vec![
            0xFFu8, 0x84, 0x03, b'#', b'0', b'8', b'S', b'0', b'1', b'g', b'o', b'n', b'e',
        ];
        up.write_all(&packet(1, &err)).await.unwrap();

        assert!(handle.await.unwrap().is_err(), "session must tear down");

        audit.flush().await;
        let contents = std::fs::read_to_string(&path).unwrap();
        let ev = contents
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap())
            .find(|e| e.event == "protocol_violation")
            .expect("protocol_violation audit event");
        assert!(
            ev.reason
                .as_deref()
                .unwrap()
                .contains("catalog refresh failed"),
            "reason was: {:?}",
            ev.reason
        );

        let _ = client;
    }
}
