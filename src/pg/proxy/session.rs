//! The per-connection session state machine.
//!
//! Frontend messages are classified/rewritten and forwarded; backend messages
//! are matched against an in-order queue of expected responses (`Expect`) so
//! masking, row caps, and audit events attach to the right statement — for
//! the simple protocol, the extended protocol, and pipelined batches alike.
//!
//! Policy rejections are emitted through the same queue (`SyntheticError`) so
//! the client sees responses in exactly the order a real server would produce
//! them, including mid-pipeline rejections (error, discard until Sync,
//! ReadyForQuery).

use super::upstream::{self, Upstream};
use super::{build_error_response, build_ready_for_query, BoxedStream, Frame, FrameReader, Shared};
use crate::audit::{AuditEvent, MaskedColumn};
use crate::pg::masking::datarow::{parse_row_description, rewrite_data_row};
use crate::pg::masking::{resolve_masks, MaskSet};
use crate::pg::policy::{Outcome, StmtInfo};
use anyhow::{bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

/// SQLSTATE for policy rejections (insufficient_privilege, PRD §11).
const POLICY_SQLSTATE: &str = "42501";

#[derive(Debug, Clone)]
struct PreparedInfo {
    info: StmtInfo,
    masks: Option<Arc<MaskSet>>,
}

#[derive(Debug, Clone)]
struct PortalState {
    #[allow(dead_code)]
    stmt_name: String,
    info: StmtInfo,
    masks: Option<Arc<MaskSet>>,
    /// Rows produced across this portal's lifetime (Execute may be chunked).
    rows_total: u64,
}

#[derive(Debug)]
struct ExecCtx {
    portal: String,
    info: StmtInfo,
    started: Instant,
    rows: u64,
    /// Lazily cached portal mask plan (Some(None) = cached "no masks").
    masks: Option<Option<Arc<MaskSet>>>,
    slot_counts: Vec<u64>,
    capped: bool,
}

#[derive(Debug)]
struct SimpleCtx {
    stmts: VecDeque<StmtInfo>,
    forwarded_sql: Option<String>,
    unparseable_sql: Option<String>,
    started: Instant,
    cycle_masks: Option<Arc<MaskSet>>,
    cycle_slot_counts: Vec<u64>,
    cycle_rows: u64,
    errored: bool,
    capped: bool,
    /// A completed DISCARD ALL requires guard re-application at RFQ.
    reapply_guards_flag: bool,
}

impl SimpleCtx {
    fn new(stmts: VecDeque<StmtInfo>, forwarded_sql: Option<String>) -> SimpleCtx {
        SimpleCtx {
            stmts,
            forwarded_sql,
            unparseable_sql: None,
            started: Instant::now(),
            cycle_masks: None,
            cycle_slot_counts: Vec::new(),
            cycle_rows: 0,
            errored: false,
            capped: false,
            reapply_guards_flag: false,
        }
    }
}

#[derive(Debug)]
enum Expect {
    ParseComplete {
        name: String,
        prepared: PreparedInfo,
    },
    BindComplete {
        portal: String,
        state: PortalState,
    },
    DescribeStmt {
        name: String,
    },
    DescribePortal {
        name: String,
        injected: bool,
    },
    Execute(ExecCtx),
    CloseComplete {
        kind: u8,
        name: String,
    },
    SimpleQuery(SimpleCtx),
    Sync,
    /// Pre-encoded ErrorResponse emitted to the client when it reaches the
    /// front of the queue (keeps rejection ordering server-identical).
    SyntheticError(Bytes),
    /// ReadyForQuery synthesized with the current transaction status.
    SyntheticRfq,
}

enum Inbound {
    Client(Option<Frame>),
    Upstream(Option<Frame>),
}

pub struct Session {
    client_r: FrameReader<tokio::net::tcp::OwnedReadHalf>,
    client_w: tokio::net::tcp::OwnedWriteHalf,
    up_r: FrameReader<ReadHalf<BoxedStream>>,
    up_w: WriteHalf<BoxedStream>,
    shared: Arc<Shared>,
    session_id: String,
    #[allow(dead_code)]
    peer: SocketAddr,
    upstream_pid: i32,
    upstream_key: i32,

    prepared: HashMap<String, PreparedInfo>,
    portals: HashMap<String, PortalState>,
    /// Cumulative rows fetched per SQL cursor name.
    cursors: HashMap<String, u64>,

    expect: VecDeque<Expect>,
    /// Client-side pipeline rejection: drop frontend messages until Sync.
    skip_until_sync: bool,
    /// Upstream sent ErrorResponse: it discards until Sync; so do we.
    upstream_errored: bool,
    /// After a row-cap error we drop backend messages until ReadyForQuery.
    suppress_until_rfq: bool,
    txn_status: u8,
    /// Aggregated per-session mask counts for the mask_summary event.
    mask_totals: HashMap<(String, String), u64>,
    /// The catalog was already refreshed once this session.
    refreshed_catalog: bool,
    /// A DISCARD ALL executed via the extended protocol wiped the session
    /// state upstream; guards must be re-applied at the next ReadyForQuery.
    /// (The simple-protocol path carries this on `SimpleCtx` instead.)
    pending_reapply: bool,
}

impl Session {
    pub fn new(
        client: TcpStream,
        peer: SocketAddr,
        upstream: Upstream,
        shared: Arc<Shared>,
        session_id: &str,
    ) -> Session {
        let (client_read, client_w) = client.into_split();
        Session {
            client_r: FrameReader::new(client_read),
            client_w,
            upstream_pid: upstream.backend_pid,
            upstream_key: upstream.backend_key,
            up_r: upstream.reader,
            up_w: upstream.writer,
            shared,
            session_id: session_id.to_string(),
            peer,
            prepared: HashMap::new(),
            portals: HashMap::new(),
            cursors: HashMap::new(),
            expect: VecDeque::new(),
            skip_until_sync: false,
            upstream_errored: false,
            suppress_until_rfq: false,
            txn_status: b'I',
            mask_totals: HashMap::new(),
            refreshed_catalog: false,
            pending_reapply: false,
        }
    }

    pub async fn run(mut self) -> Result<()> {
        let result = self.run_inner().await;
        if !self.mask_totals.is_empty() {
            let mut ev = AuditEvent::base(&self.session_id, "mask_summary");
            ev.masked = Some(
                self.mask_totals
                    .iter()
                    .map(|((column, strategy), fields)| MaskedColumn {
                        column: column.clone(),
                        strategy: strategy.clone(),
                        fields: *fields,
                    })
                    .collect(),
            );
            self.shared.audit.emit(ev);
        }
        result
    }

    async fn run_inner(&mut self) -> Result<()> {
        loop {
            let inbound = tokio::select! {
                f = self.client_r.next_frame() => Inbound::Client(f?),
                f = self.up_r.next_frame() => Inbound::Upstream(f?),
            };
            match inbound {
                Inbound::Client(None) => {
                    let _ = self.send_upstream_terminate().await;
                    return Ok(());
                }
                Inbound::Client(Some(f)) if f.tag == b'X' => {
                    let _ = self.send_upstream_terminate().await;
                    return Ok(());
                }
                Inbound::Client(Some(f)) => self.on_client(f).await?,
                Inbound::Upstream(None) => {
                    let err = build_error_response(
                        "08006",
                        "agent-shieldr: upstream closed the connection",
                        None,
                    );
                    let _ = self.client_w.write_all(&err).await;
                    let _ = self.client_w.flush().await;
                    return Ok(());
                }
                Inbound::Upstream(Some(f)) => self.on_backend(f).await?,
            }
        }
    }

    async fn send_upstream_terminate(&mut self) -> Result<()> {
        let mut buf = BytesMut::new();
        postgres_protocol::message::frontend::terminate(&mut buf);
        self.up_w.write_all(&buf).await?;
        self.up_w.flush().await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Frontend (client → upstream)
    // ------------------------------------------------------------------

    async fn on_client(&mut self, frame: Frame) -> Result<()> {
        match frame.tag {
            b'Q' => self.on_query(frame).await,
            b'P' => self.on_parse(frame).await,
            b'B' => self.on_bind(frame).await,
            b'D' => self.on_describe(frame).await,
            b'E' => self.on_execute(frame).await,
            b'C' => self.on_close(frame).await,
            b'S' => self.on_sync(frame).await,
            b'H' => {
                if self.skip_until_sync || self.upstream_errored {
                    return Ok(());
                }
                self.forward_upstream(&frame).await
            }
            b'F' => {
                // Fastpath function calls bypass SQL inspection — reject.
                self.push_synthetic_error(build_error_response(
                    POLICY_SQLSTATE,
                    "agent-shieldr: fastpath function calls are blocked",
                    Some("function_call"),
                ));
                self.expect.push_back(Expect::SyntheticRfq);
                self.pump_synthetics().await
            }
            b'd' | b'c' | b'f' => Ok(()), // COPY-in data: COPY FROM is blocked
            other => {
                bail!("unsupported frontend message {:?}", other as char)
            }
        }
    }

    async fn on_query(&mut self, frame: Frame) -> Result<()> {
        let mut p = frame.payload.clone();
        let sql = super::read_cstr(&mut p)?;

        if self.skip_until_sync || self.upstream_errored {
            // A real server discards this until Sync; synthesizing an error +
            // RFQ avoids hanging simple-protocol clients that never Sync.
            self.push_synthetic_error(build_error_response(
                POLICY_SQLSTATE,
                "agent-shieldr: pipeline is in a failed state, message discarded",
                None,
            ));
            self.expect.push_back(Expect::SyntheticRfq);
            return self.pump_synthetics().await;
        }

        match self.shared.policy.evaluate(&sql) {
            Outcome::Reject { reason, detail } => {
                self.audit_rejected(&sql, &detail, &reason);
                self.push_synthetic_error(build_error_response(
                    POLICY_SQLSTATE,
                    &format!("agent-shieldr: {reason}"),
                    Some(&detail),
                ));
                self.expect.push_back(Expect::SyntheticRfq);
                self.pump_synthetics().await
            }
            Outcome::Unparseable => {
                let mut ctx = SimpleCtx::new(VecDeque::new(), None);
                ctx.unparseable_sql = Some(sql);
                self.expect.push_back(Expect::SimpleQuery(ctx));
                self.forward_upstream(&frame).await
            }
            Outcome::Allow { forward_sql, stmts } => {
                let ctx = SimpleCtx::new(stmts.into(), forward_sql.clone());
                self.expect.push_back(Expect::SimpleQuery(ctx));
                match forward_sql {
                    Some(rewritten) => {
                        let mut buf = BytesMut::new();
                        postgres_protocol::message::frontend::query(&rewritten, &mut buf)?;
                        self.up_w.write_all(&buf).await?;
                        self.up_w.flush().await?;
                        Ok(())
                    }
                    None => self.forward_upstream(&frame).await,
                }
            }
        }
    }

    async fn on_parse(&mut self, frame: Frame) -> Result<()> {
        if self.skip_until_sync || self.upstream_errored {
            return Ok(());
        }
        let mut p = frame.payload.clone();
        let name = super::read_cstr(&mut p)?;
        let sql = super::read_cstr(&mut p)?;
        let param_section = p.copy_to_bytes(p.remaining());

        match self.shared.policy.evaluate_parse(&sql) {
            Outcome::Reject { reason, detail } => {
                self.audit_rejected(&sql, &detail, &reason);
                self.push_synthetic_error(build_error_response(
                    POLICY_SQLSTATE,
                    &format!("agent-shieldr: {reason}"),
                    Some(&detail),
                ));
                self.skip_until_sync = true;
                self.pump_synthetics().await
            }
            Outcome::Unparseable => {
                // Forward: upstream produces the real syntax error (with
                // position info). Audit here — it will never execute.
                let mut ev = AuditEvent::base(&self.session_id, "statement");
                ev.sql = Some(sql.clone());
                ev.decision = Some("allowed".into());
                ev.reason = Some("unparseable".into());
                ev.kind = Some("unknown".into());
                self.shared.audit.emit(ev);
                let prepared = PreparedInfo {
                    info: StmtInfo {
                        kind: "unknown".into(),
                        sql,
                        ..StmtInfo::default()
                    },
                    masks: None,
                };
                self.expect
                    .push_back(Expect::ParseComplete { name, prepared });
                self.forward_upstream(&frame).await
            }
            Outcome::Allow { forward_sql, stmts } => {
                let mut info = stmts.into_iter().next().unwrap_or_default();
                if info.rewritten {
                    info.forwarded_sql = forward_sql.clone();
                }
                let prepared = PreparedInfo { info, masks: None };
                let out_frame = match &forward_sql {
                    Some(rewritten) => {
                        // Rebuild Parse: same name and parameter types,
                        // rewritten SQL.
                        let mut payload = BytesMut::new();
                        payload.put_slice(name.as_bytes());
                        payload.put_u8(0);
                        payload.put_slice(rewritten.as_bytes());
                        payload.put_u8(0);
                        payload.put_slice(&param_section);
                        Frame::new(b'P', payload.freeze())
                    }
                    None => frame,
                };
                self.expect
                    .push_back(Expect::ParseComplete { name, prepared });
                self.forward_upstream(&out_frame).await
            }
        }
    }

    async fn on_bind(&mut self, frame: Frame) -> Result<()> {
        if self.skip_until_sync || self.upstream_errored {
            return Ok(());
        }
        let mut p = frame.payload.clone();
        let portal = super::read_cstr(&mut p)?;
        let stmt_name = super::read_cstr(&mut p)?;

        let (info, stmt_masks) = match self.lookup_prepared(&stmt_name) {
            Some(pi) => (pi.info.clone(), pi.masks.clone()),
            None => (
                StmtInfo {
                    kind: "unknown".into(),
                    ..StmtInfo::default()
                },
                None,
            ),
        };

        // Masking never rewrites the Bind message or its result formats:
        // masked columns are text-typed, whose binary and text wire encodings
        // are identical, so bytes are replaced in-place downstream. We only
        // need the portal's RowDescription to resolve OIDs.
        let probe = info.possibly_masked && stmt_masks.is_none();

        let state = PortalState {
            stmt_name: stmt_name.clone(),
            info,
            masks: stmt_masks,
            rows_total: 0,
        };
        self.expect.push_back(Expect::BindComplete {
            portal: portal.clone(),
            state,
        });
        self.forward_upstream(&frame).await?;

        if probe {
            // The client never Described the statement, so we haven't seen a
            // RowDescription for it. Inject our own Describe(portal) to learn
            // the column→OID mapping; its RowDescription is consumed here,
            // never relayed to the client.
            let mut payload = BytesMut::new();
            payload.put_u8(b'P');
            payload.put_slice(portal.as_bytes());
            payload.put_u8(0);
            let describe = Frame::new(b'D', payload.freeze());
            self.expect.push_back(Expect::DescribePortal {
                name: portal,
                injected: true,
            });
            self.forward_upstream(&describe).await?;
        }
        Ok(())
    }

    async fn on_describe(&mut self, frame: Frame) -> Result<()> {
        if self.skip_until_sync || self.upstream_errored {
            return Ok(());
        }
        let mut p = frame.payload.clone();
        if !p.has_remaining() {
            bail!("short Describe");
        }
        let kind = p.get_u8();
        let name = super::read_cstr(&mut p)?;
        match kind {
            b'S' => self.expect.push_back(Expect::DescribeStmt { name }),
            _ => self.expect.push_back(Expect::DescribePortal {
                name,
                injected: false,
            }),
        }
        self.forward_upstream(&frame).await
    }

    async fn on_execute(&mut self, frame: Frame) -> Result<()> {
        if self.skip_until_sync || self.upstream_errored {
            return Ok(());
        }
        let mut p = frame.payload.clone();
        let portal = super::read_cstr(&mut p)?;
        let info = match self.lookup_portal(&portal) {
            Some(state) => state.info.clone(),
            None => StmtInfo {
                kind: "unknown".into(),
                ..StmtInfo::default()
            },
        };
        self.expect.push_back(Expect::Execute(ExecCtx {
            portal,
            info,
            started: Instant::now(),
            rows: 0,
            masks: None,
            slot_counts: Vec::new(),
            capped: false,
        }));
        self.forward_upstream(&frame).await
    }

    async fn on_close(&mut self, frame: Frame) -> Result<()> {
        if self.skip_until_sync || self.upstream_errored {
            return Ok(());
        }
        let mut p = frame.payload.clone();
        if !p.has_remaining() {
            bail!("short Close");
        }
        let kind = p.get_u8();
        let name = super::read_cstr(&mut p)?;
        self.expect.push_back(Expect::CloseComplete { kind, name });
        self.forward_upstream(&frame).await
    }

    async fn on_sync(&mut self, frame: Frame) -> Result<()> {
        self.skip_until_sync = false;
        self.expect.push_back(Expect::Sync);
        self.forward_upstream(&frame).await
    }

    fn lookup_prepared(&self, name: &str) -> Option<&PreparedInfo> {
        // Pending Parse (pipelined, ParseComplete not yet seen) wins over
        // the committed map.
        for entry in self.expect.iter().rev() {
            if let Expect::ParseComplete { name: n, prepared } = entry {
                if n == name {
                    return Some(prepared);
                }
            }
        }
        self.prepared.get(name)
    }

    fn lookup_portal(&self, name: &str) -> Option<&PortalState> {
        for entry in self.expect.iter().rev() {
            if let Expect::BindComplete { portal, state } = entry {
                if portal == name {
                    return Some(state);
                }
            }
        }
        self.portals.get(name)
    }

    async fn forward_upstream(&mut self, frame: &Frame) -> Result<()> {
        let bytes = frame.to_bytes();
        self.up_w.write_all(&bytes).await?;
        self.up_w.flush().await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Backend (upstream → client)
    // ------------------------------------------------------------------

    async fn on_backend(&mut self, frame: Frame) -> Result<()> {
        match frame.tag {
            b'1' => {
                if matches!(self.expect.front(), Some(Expect::ParseComplete { .. })) {
                    if let Some(Expect::ParseComplete { name, prepared }) = self.expect.pop_front()
                    {
                        self.prepared.insert(name, prepared);
                    }
                }
                self.relay(frame).await?;
                self.pump_synthetics().await
            }
            b'2' => {
                if matches!(self.expect.front(), Some(Expect::BindComplete { .. })) {
                    if let Some(Expect::BindComplete { portal, state }) = self.expect.pop_front() {
                        self.portals.insert(portal, state);
                    }
                }
                self.relay(frame).await?;
                self.pump_synthetics().await
            }
            b't' => self.relay(frame).await, // ParameterDescription
            b'T' => self.on_row_description(frame).await,
            b'n' => self.on_no_data(frame).await,
            b'D' => self.on_data_row(frame).await,
            b'C' => self.on_command_complete(frame).await,
            b's' => self.on_portal_suspended(frame).await,
            b'I' => self.on_empty_query(frame).await,
            b'3' => {
                if matches!(self.expect.front(), Some(Expect::CloseComplete { .. })) {
                    if let Some(Expect::CloseComplete { kind, name }) = self.expect.pop_front() {
                        if kind == b'S' {
                            self.prepared.remove(&name);
                        } else {
                            self.portals.remove(&name);
                        }
                    }
                }
                self.relay(frame).await?;
                self.pump_synthetics().await
            }
            b'E' => self.on_upstream_error(frame).await,
            b'Z' => self.on_ready_for_query(frame).await,
            // Async messages relay unconditionally.
            b'S' | b'N' | b'A' => self.send_client(&frame.to_bytes()).await,
            b'd' => self.on_copy_data(frame).await,
            // COPY OUT control (only reachable with allow_copy_to) + anything
            // unrecognized: relay transparently.
            _ => self.relay(frame).await,
        }
    }

    async fn relay(&mut self, frame: Frame) -> Result<()> {
        if self.suppress_until_rfq {
            return Ok(());
        }
        self.send_client(&frame.to_bytes()).await
    }

    async fn send_client(&mut self, bytes: &[u8]) -> Result<()> {
        self.client_w.write_all(bytes).await?;
        self.client_w.flush().await?;
        Ok(())
    }

    fn push_synthetic_error(&mut self, bytes: Bytes) {
        self.expect.push_back(Expect::SyntheticError(bytes));
    }

    /// Emits queued synthetic messages that have reached the queue front.
    async fn pump_synthetics(&mut self) -> Result<()> {
        loop {
            let action = match self.expect.front() {
                Some(Expect::SyntheticError(_)) => 1,
                Some(Expect::SyntheticRfq) => 2,
                _ => return Ok(()),
            };
            match self.expect.pop_front() {
                Some(Expect::SyntheticError(bytes)) if action == 1 => {
                    self.send_client(&bytes).await?;
                }
                Some(Expect::SyntheticRfq) => {
                    let rfq = build_ready_for_query(self.txn_status);
                    self.send_client(&rfq).await?;
                }
                _ => return Ok(()),
            }
        }
    }

    async fn on_row_description(&mut self, frame: Frame) -> Result<()> {
        let masks = if self.shared.settings.masks.is_empty() {
            None
        } else {
            let fields = parse_row_description(&frame.payload)?;
            self.resolve_with_refresh(&fields).await?
        };

        enum Target {
            Stmt(String),
            Portal(String, bool),
            Simple,
            Other,
        }
        let target = match self.expect.front() {
            Some(Expect::DescribeStmt { name }) => Target::Stmt(name.clone()),
            Some(Expect::DescribePortal { name, injected }) => {
                Target::Portal(name.clone(), *injected)
            }
            Some(Expect::SimpleQuery(_)) => Target::Simple,
            _ => Target::Other,
        };

        match target {
            Target::Stmt(name) => {
                self.expect.pop_front();
                if let Some(pi) = self.prepared.get_mut(&name) {
                    pi.masks = masks.clone();
                }
                for entry in self.expect.iter_mut() {
                    if let Expect::ParseComplete { name: n, prepared } = entry {
                        if *n == name {
                            prepared.masks = masks.clone();
                        }
                    }
                }
                self.relay(frame).await?;
                self.pump_synthetics().await
            }
            Target::Portal(name, injected) => {
                self.expect.pop_front();
                if let Some(portal) = self.portals.get_mut(&name) {
                    portal.masks = masks.clone();
                }
                for entry in self.expect.iter_mut() {
                    match entry {
                        Expect::BindComplete { portal, state } if *portal == name => {
                            state.masks = masks.clone();
                        }
                        // Invalidate the lazy cache of pending Executes.
                        Expect::Execute(ctx) if ctx.portal == name => {
                            ctx.masks = Some(masks.clone());
                            let n = masks.as_ref().map(|m| m.slots.len()).unwrap_or(0);
                            ctx.slot_counts = vec![0; n];
                        }
                        _ => {}
                    }
                }
                if !injected {
                    self.relay(frame).await?;
                }
                self.pump_synthetics().await
            }
            Target::Simple => {
                if let Some(Expect::SimpleQuery(ctx)) = self.expect.front_mut() {
                    let n = masks.as_ref().map(|m| m.slots.len()).unwrap_or(0);
                    ctx.cycle_masks = masks;
                    ctx.cycle_rows = 0;
                    ctx.cycle_slot_counts = vec![0; n];
                }
                self.relay(frame).await
            }
            Target::Other => self.relay(frame).await,
        }
    }

    async fn on_no_data(&mut self, frame: Frame) -> Result<()> {
        let injected = match self.expect.front() {
            Some(Expect::DescribeStmt { .. }) => {
                self.expect.pop_front();
                false
            }
            Some(Expect::DescribePortal { injected, .. }) => {
                let injected = *injected;
                self.expect.pop_front();
                injected
            }
            _ => false,
        };
        if !injected {
            self.relay(frame).await?;
        }
        self.pump_synthetics().await
    }

    async fn resolve_with_refresh(
        &mut self,
        fields: &[crate::pg::masking::datarow::FieldDesc],
    ) -> Result<Option<Arc<MaskSet>>> {
        let rules = &self.shared.settings.masks;
        let mut resolved = resolve_masks(fields, &self.shared.catalog, rules);
        if resolved.unknown_oids && !self.refreshed_catalog {
            // Schema changed mid-session: re-snapshot once, then proceed.
            self.refreshed_catalog = true;
            match upstream::connect(&self.shared.settings.upstream).await {
                Ok(mut conn) => {
                    if let Ok(rows) = conn
                        .simple_query(crate::pg::masking::catalog::SNAPSHOT_SQL)
                        .await
                    {
                        self.shared.catalog.install(&rows);
                        if let Ok(views) = conn
                            .simple_query(crate::pg::masking::catalog::VIEWDEF_SQL)
                            .await
                        {
                            self.shared.catalog.install_views(&views);
                        }
                        resolved = resolve_masks(fields, &self.shared.catalog, rules);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "catalog refresh failed; using by-name fallback");
                }
            }
        }
        Ok(resolved.set.map(Arc::new))
    }

    async fn on_data_row(&mut self, frame: Frame) -> Result<()> {
        enum RowPlan {
            Relay,
            Masked(Arc<MaskSet>),
            AlreadyCapped,
            TriggerCap,
        }
        let max_rows = self.shared.settings.max_rows as u64;

        // Stage 1: ensure a pending Execute has its mask plan cached.
        let need_masks = match self.expect.front() {
            Some(Expect::Execute(ctx)) if ctx.masks.is_none() => Some(ctx.portal.clone()),
            _ => None,
        };
        if let Some(portal_name) = need_masks {
            let masks = self.portals.get(&portal_name).and_then(|p| p.masks.clone());
            let n = masks.as_ref().map(|m| m.slots.len()).unwrap_or(0);
            if let Some(Expect::Execute(ctx)) = self.expect.front_mut() {
                ctx.masks = Some(masks);
                ctx.slot_counts = vec![0; n];
            }
        }

        // Stage 2: row-count bases that need immutable lookups.
        let (prior_rows, cursor_base) = match self.expect.front() {
            Some(Expect::Execute(ctx)) => (
                self.portals
                    .get(&ctx.portal)
                    .map(|p| p.rows_total)
                    .unwrap_or(0),
                ctx.info
                    .fetches_cursor
                    .as_ref()
                    .and_then(|c| self.cursors.get(c).copied())
                    .unwrap_or(0),
            ),
            Some(Expect::SimpleQuery(ctx)) => (
                0,
                ctx.stmts
                    .front()
                    .and_then(|s| s.fetches_cursor.as_ref())
                    .and_then(|c| self.cursors.get(c).copied())
                    .unwrap_or(0),
            ),
            _ => (0, 0),
        };

        // Stage 3: count, decide.
        let plan = match self.expect.front_mut() {
            Some(Expect::Execute(ctx)) => {
                ctx.rows += 1;
                if ctx.capped {
                    RowPlan::AlreadyCapped
                } else if prior_rows + cursor_base + ctx.rows > max_rows {
                    ctx.capped = true;
                    RowPlan::TriggerCap
                } else {
                    match ctx.masks.clone().flatten() {
                        Some(set) => {
                            for c in ctx.slot_counts.iter_mut() {
                                *c += 1;
                            }
                            RowPlan::Masked(set)
                        }
                        None => RowPlan::Relay,
                    }
                }
            }
            Some(Expect::SimpleQuery(ctx)) => {
                ctx.cycle_rows += 1;
                if ctx.capped {
                    RowPlan::AlreadyCapped
                } else if cursor_base + ctx.cycle_rows > max_rows {
                    ctx.capped = true;
                    RowPlan::TriggerCap
                } else {
                    match &ctx.cycle_masks {
                        Some(set) => {
                            let set = set.clone();
                            for c in ctx.cycle_slot_counts.iter_mut() {
                                *c += 1;
                            }
                            RowPlan::Masked(set)
                        }
                        None => RowPlan::Relay,
                    }
                }
            }
            _ => RowPlan::Relay,
        };

        match plan {
            RowPlan::Relay => self.relay(frame).await,
            RowPlan::Masked(set) => match rewrite_data_row(&frame.payload, &set.vec)? {
                Some(new_payload) => self.relay(Frame::new(b'D', new_payload)).await,
                None => self.relay(frame).await,
            },
            RowPlan::AlreadyCapped => Ok(()),
            RowPlan::TriggerCap => {
                if !self.suppress_until_rfq {
                    self.trigger_cap().await?;
                }
                Ok(())
            }
        }
    }

    /// Row cap exceeded at runtime: cancel upstream, error the client, and
    /// suppress the rest of this result until ReadyForQuery.
    async fn trigger_cap(&mut self) -> Result<()> {
        let cfg = self.shared.settings.upstream.clone();
        let (pid, key) = (self.upstream_pid, self.upstream_key);
        tokio::spawn(async move {
            if let Err(e) = upstream::send_cancel(&cfg, pid, key).await {
                tracing::debug!(error = %e, "row-cap cancel failed");
            }
        });
        let max = self.shared.settings.max_rows;
        let err = build_error_response(
            POLICY_SQLSTATE,
            &format!("agent-shieldr: result exceeded the row cap ({max} rows); query canceled"),
            Some("row_cap"),
        );
        self.send_client(&err).await?;
        self.suppress_until_rfq = true;
        Ok(())
    }

    async fn on_command_complete(&mut self, frame: Frame) -> Result<()> {
        match self.expect.front() {
            Some(Expect::Execute(_)) => {
                if let Some(Expect::Execute(ctx)) = self.expect.pop_front() {
                    self.finish_execute(ctx, None).await?;
                }
                self.relay(frame).await?;
                self.pump_synthetics().await
            }
            Some(Expect::SimpleQuery(_)) => {
                self.finish_simple_cycle(None).await?;
                self.relay(frame).await
            }
            _ => self.relay(frame).await,
        }
    }

    async fn on_portal_suspended(&mut self, frame: Frame) -> Result<()> {
        if matches!(self.expect.front(), Some(Expect::Execute(_))) {
            if let Some(Expect::Execute(ctx)) = self.expect.pop_front() {
                self.finish_execute(ctx, None).await?;
            }
        }
        self.relay(frame).await?;
        self.pump_synthetics().await
    }

    async fn on_empty_query(&mut self, frame: Frame) -> Result<()> {
        if matches!(self.expect.front(), Some(Expect::Execute(_))) {
            self.expect.pop_front();
        }
        self.relay(frame).await?;
        self.pump_synthetics().await
    }

    async fn on_copy_data(&mut self, frame: Frame) -> Result<()> {
        // COPY TO STDOUT rows count against the cap (allow_copy_to only).
        let max_rows = self.shared.settings.max_rows as u64;
        let trigger = match self.expect.front_mut() {
            Some(Expect::SimpleQuery(ctx)) => {
                ctx.cycle_rows += 1;
                if ctx.capped {
                    return Ok(());
                }
                if ctx.cycle_rows > max_rows {
                    ctx.capped = true;
                    true
                } else {
                    false
                }
            }
            Some(Expect::Execute(ctx)) => {
                ctx.rows += 1;
                if ctx.capped {
                    return Ok(());
                }
                if ctx.rows > max_rows {
                    ctx.capped = true;
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        if trigger {
            if !self.suppress_until_rfq {
                self.trigger_cap().await?;
            }
            return Ok(());
        }
        self.relay(frame).await
    }

    /// Bookkeeping + audit when an Execute finishes ('C', 's', or error).
    async fn finish_execute(&mut self, ctx: ExecCtx, failure: Option<&str>) -> Result<()> {
        if let Some(portal) = self.portals.get_mut(&ctx.portal) {
            portal.rows_total += ctx.rows;
        }
        // A DISCARD ALL run through the extended protocol resets the upstream
        // session (including default_transaction_read_only): re-apply guards
        // at the next ReadyForQuery, exactly as the simple-protocol path does.
        if ctx.info.reapply_guards && failure.is_none() {
            self.pending_reapply = true;
        }
        self.apply_cursor_bookkeeping(&ctx.info, ctx.rows);

        let masks = ctx.masks.clone().flatten();
        let masked = self.masked_columns(masks.as_deref(), &ctx.slot_counts);
        let mut ev = AuditEvent::base(&self.session_id, "statement");
        ev.sql = Some(ctx.info.sql.clone());
        ev.kind = Some(if ctx.info.kind.is_empty() {
            "unknown".into()
        } else {
            ctx.info.kind.clone()
        });
        ev.decision = Some(if ctx.info.rewritten {
            "rewritten".into()
        } else {
            "allowed".into()
        });
        if ctx.info.rewritten {
            ev.sql_forwarded = ctx.info.forwarded_sql.clone();
        }
        if let Some(f) = failure {
            ev.reason = Some(f.to_string());
        }
        if ctx.capped {
            ev.reason = Some("row cap exceeded; upstream canceled".into());
        }
        ev.rows = Some(ctx.rows);
        ev.duration_ms = Some(ctx.started.elapsed().as_millis() as u64);
        ev.masked = masked;
        self.shared.audit.emit(ev);
        Ok(())
    }

    /// Audit + bookkeeping when one simple-query statement cycle completes.
    async fn finish_simple_cycle(&mut self, failure: Option<&str>) -> Result<()> {
        struct CycleData {
            info: Option<StmtInfo>,
            unparseable: Option<String>,
            rows: u64,
            capped: bool,
            started: Instant,
            forwarded: Option<String>,
            masks: Option<Arc<MaskSet>>,
            slot_counts: Vec<u64>,
        }
        let data = {
            let Some(Expect::SimpleQuery(ctx)) = self.expect.front_mut() else {
                return Ok(());
            };
            let info = ctx.stmts.pop_front();
            if let Some(i) = &info {
                if i.reapply_guards {
                    ctx.reapply_guards_flag = true;
                }
            }
            let data = CycleData {
                info,
                unparseable: ctx.unparseable_sql.take(),
                rows: ctx.cycle_rows,
                capped: ctx.capped,
                started: ctx.started,
                forwarded: ctx.forwarded_sql.clone(),
                masks: ctx.cycle_masks.take(),
                slot_counts: std::mem::take(&mut ctx.cycle_slot_counts),
            };
            ctx.cycle_rows = 0;
            ctx.capped = false;
            data
        };

        let info = match (data.info, data.unparseable) {
            (Some(i), _) => i,
            (None, Some(sql)) => StmtInfo {
                kind: "unknown".into(),
                sql,
                ..StmtInfo::default()
            },
            (None, None) => return Ok(()),
        };

        self.apply_cursor_bookkeeping(&info, data.rows);

        let masked = self.masked_columns(data.masks.as_deref(), &data.slot_counts);
        let mut ev = AuditEvent::base(&self.session_id, "statement");
        ev.sql = Some(info.sql.clone());
        ev.kind = Some(info.kind.clone());
        ev.decision = Some(if info.rewritten {
            "rewritten".into()
        } else {
            "allowed".into()
        });
        if info.rewritten {
            ev.sql_forwarded = data.forwarded;
            ev.reason = Some("rewritten by policy".into());
        }
        if let Some(f) = failure {
            ev.reason = Some(f.to_string());
        }
        if data.capped {
            ev.reason = Some("row cap exceeded; upstream canceled".into());
        }
        ev.rows = Some(data.rows);
        ev.duration_ms = Some(data.started.elapsed().as_millis() as u64);
        ev.masked = masked;
        self.shared.audit.emit(ev);
        Ok(())
    }

    fn apply_cursor_bookkeeping(&mut self, info: &StmtInfo, rows: u64) {
        if let Some(name) = &info.declares_cursor {
            self.cursors.insert(name.clone(), 0);
        }
        if let Some(name) = &info.fetches_cursor {
            *self.cursors.entry(name.clone()).or_insert(0) += rows;
        }
        if let Some(name) = &info.closes_cursor {
            if name.is_empty() {
                self.cursors.clear(); // CLOSE ALL
            } else {
                self.cursors.remove(name);
            }
        }
    }

    fn masked_columns(
        &mut self,
        masks: Option<&MaskSet>,
        counts: &[u64],
    ) -> Option<Vec<MaskedColumn>> {
        let set = masks?;
        let mut out = Vec::with_capacity(set.slots.len());
        for (i, slot) in set.slots.iter().enumerate() {
            let fields = counts.get(i).copied().unwrap_or(0);
            let mut strategy = slot.strategy.name().to_string();
            if slot.by_name {
                strategy.push_str(" (masked_by_name)");
            }
            if slot.degraded_to_null {
                strategy.push_str(" (degraded_to_null: non-string column)");
            }
            *self
                .mask_totals
                .entry((slot.column.clone(), strategy.clone()))
                .or_insert(0) += fields;
            out.push(MaskedColumn {
                column: slot.column.clone(),
                strategy,
                fields,
            });
        }
        Some(out)
    }

    fn audit_rejected(&self, sql: &str, kind: &str, reason: &str) {
        let mut ev = AuditEvent::base(&self.session_id, "rejected");
        ev.sql = Some(sql.to_string());
        ev.decision = Some("rejected".into());
        ev.reason = Some(reason.to_string());
        ev.kind = Some(kind.to_string());
        self.shared.audit.emit(ev);
    }

    async fn on_upstream_error(&mut self, frame: Frame) -> Result<()> {
        let is_simple = matches!(self.expect.front(), Some(Expect::SimpleQuery(_)));
        if is_simple {
            // The in-flight statement failed; the server skips the rest of
            // this message's statements.
            self.finish_simple_cycle(Some("failed upstream")).await?;
            let mut leftover: Vec<StmtInfo> = Vec::new();
            if let Some(Expect::SimpleQuery(ctx)) = self.expect.front_mut() {
                ctx.errored = true;
                leftover = ctx.stmts.drain(..).collect();
            }
            for info in leftover {
                let mut ev = AuditEvent::base(&self.session_id, "statement");
                ev.sql = Some(info.sql.clone());
                ev.kind = Some(info.kind.clone());
                ev.decision = Some("allowed".into());
                ev.reason = Some("skipped: earlier statement failed".into());
                self.shared.audit.emit(ev);
            }
            self.relay(frame).await
        } else {
            // Extended protocol: upstream discards until Sync. Drop queued
            // expectations before the next Sync — their responses will never
            // come. Synthetic errors owed to the client are still delivered.
            self.upstream_errored = true;
            let mut kept = VecDeque::new();
            let mut dropping = true;
            while let Some(entry) = self.expect.pop_front() {
                if !dropping {
                    kept.push_back(entry);
                    continue;
                }
                match entry {
                    Expect::Sync => {
                        dropping = false;
                        kept.push_back(Expect::Sync);
                    }
                    Expect::Execute(ctx) => {
                        self.finish_execute(ctx, Some("failed upstream")).await?;
                    }
                    Expect::SyntheticError(b) => {
                        self.send_client(&b).await?;
                    }
                    _ => {}
                }
            }
            self.expect = kept;
            self.relay(frame).await
        }
    }

    async fn on_ready_for_query(&mut self, frame: Frame) -> Result<()> {
        let status = frame.payload.first().copied().unwrap_or(b'I');
        self.txn_status = status;
        self.upstream_errored = false;

        // An extended-protocol DISCARD ALL sets this when its Execute finished.
        let mut reapply = std::mem::take(&mut self.pending_reapply);
        match self.expect.front() {
            Some(Expect::Sync) => {
                self.expect.pop_front();
            }
            Some(Expect::SimpleQuery(_)) => {
                if let Some(Expect::SimpleQuery(mut ctx)) = self.expect.pop_front() {
                    reapply |= ctx.reapply_guards_flag;
                    if !ctx.errored {
                        // Statements that never produced CommandComplete
                        // (e.g. an empty query string).
                        for info in ctx.stmts.drain(..) {
                            reapply |= info.reapply_guards;
                            let mut ev = AuditEvent::base(&self.session_id, "statement");
                            ev.sql = Some(info.sql.clone());
                            ev.kind = Some(info.kind.clone());
                            ev.decision = Some("allowed".into());
                            self.shared.audit.emit(ev);
                        }
                    }
                }
            }
            _ => {}
        }

        if reapply {
            // Guard re-application reads upstream out-of-band until the next
            // ReadyForQuery. A well-behaved client serializes around DISCARD
            // ALL (waits for this ReadyForQuery before sending more), so the
            // expect queue is empty here. If it is NOT empty, the client
            // pipelined another batch past DISCARD ALL's Sync — that batch is
            // already in flight upstream and its responses would be swallowed
            // by the guard reader, desyncing response routing (a later masked
            // SELECT could be relayed with stale mask state). Fail closed:
            // complete the DISCARD ALL (relay its ReadyForQuery), refuse the
            // pipelined work with an error, and tear the session down.
            //
            // SQLSTATE 08P01 protocol_violation: the client broke a wire-level
            // requirement of the proxy, and class 08 (connection exception)
            // matches the connection being closed — this is not a statement
            // policy rejection (42501) or a transaction-state error (25xxx).
            if !self.expect.is_empty() {
                self.send_client(&frame.to_bytes()).await?;
                let err = build_error_response(
                    "08P01",
                    "agent-shieldr: pipelining statements immediately after DISCARD ALL is not \
                     supported; wait for its ReadyForQuery before sending more",
                    None,
                );
                self.send_client(&err).await?;
                self.audit_rejected(
                    "<pipelined batch after DISCARD ALL>",
                    "Pipeline",
                    "statements pipelined past DISCARD ALL's Sync; session closed (fail closed)",
                );
                bail!("client pipelined past DISCARD ALL's Sync; failing closed");
            }
            self.reapply_guards().await?;
        }

        // ReadyForQuery always reaches the client and ends suppression.
        let bytes = frame.to_bytes();
        self.send_client(&bytes).await?;
        self.suppress_until_rfq = false;
        self.pump_synthetics().await
    }

    /// DISCARD ALL wiped the session state upstream: re-apply the guard SETs
    /// before the client sees ReadyForQuery, and clear our own maps to match.
    async fn reapply_guards(&mut self) -> Result<()> {
        self.prepared.clear();
        self.portals.clear();
        self.cursors.clear();
        let sql = upstream::guard_sql(self.shared.settings.timeout);
        let mut buf = BytesMut::new();
        postgres_protocol::message::frontend::query(&sql, &mut buf)?;
        self.up_w.write_all(&buf).await?;
        self.up_w.flush().await?;
        // Swallow everything up to the guards' own ReadyForQuery.
        loop {
            match self.up_r.next_frame().await? {
                None => bail!("upstream closed while re-applying guards"),
                Some(f) if f.tag == b'Z' => break,
                Some(f) if f.tag == b'E' => {
                    bail!(
                        "guard re-application failed: {}",
                        super::format_error_payload(&f.payload)
                    );
                }
                Some(_) => {}
            }
        }
        Ok(())
    }
}
