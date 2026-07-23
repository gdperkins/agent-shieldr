//! Redis per-session state machine: read a client request, classify it,
//! and either answer it in-proxy (the proxy-terminated verbs
//! HELLO/AUTH/RESET/QUIT), refuse it (`-NOPERM`), or relay it to the
//! upstream and stream the reply back. Layer 1 (the command allowlist) runs
//! in `classify`; layer 2 is the preflight-verified read-only upstream user.
//!
//! The data path never buffers a full result set. Scalar/metadata shapes
//! (`Opaque`/`Value`/`FieldValue`) are streamed verbatim (`relay_raw`);
//! array shapes are streamed element-by-element through `forward_array_capped`,
//! which truncates the reply to `max_rows` in flight (Layer B) — keeping the
//! leading `allowed_elements` verbatim and discarding the overflow via
//! `read_value_discard`, so the frame stays byte-synced without ever holding
//! the array in memory. Two shapes are read buffered by design: a `SELECT`
//! reply (tiny) so the session can learn the new db index once the upstream
//! accepts it, and a SCAN-family reply (`ReplyShape::Scan`) so its cursor can
//! be checked against the per-session `ScanRegistry`, its keys deny-filtered,
//! and the cross-batch row budget enforced (truncate + zero the cursor when
//! the cap is reached).
//!
//! Masking: `relay` resolves one `KeyMaskPlan` per command key
//! (`plan_for_key` over `settings.redis_masks`). When every plan is empty —
//! the common case, and always when no masks are configured — the streaming
//! paths above run untouched (the fast path: no per-element buffering). When
//! any plan is non-empty, the affected reply is read value-by-value (each
//! element buffered individually, never the whole array), rewritten through
//! `reply::mask_element`/`mask_single`, and re-encoded — still honoring the
//! Layer B keep/discard truncation, with the `MaskTally` of forwarded masked
//! values landing on the statement audit event's `masked` field.

use super::preflight::ServerSnapshot;
use super::upstream::{self, UpstreamConn};
use super::Shared;
use crate::audit::{AuditEvent, MaskedColumn};
use crate::config::Settings;
use crate::net::BoxedStream;
use crate::redis::classify::{self, RelayPlan, ReplyShape, Verdict};
use crate::redis::masks::{plan_for_key, KeyMaskPlan};
use crate::redis::reply;
use crate::redis::wire::{self, RespValue};
use anyhow::{bail, Context, Result};
use rand::Rng;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

/// Max entries `ScanRegistry` retains before evicting the oldest on
/// `register` — bounds memory for a session that opens many SCAN iterations
/// without ever finishing them.
const SCAN_REGISTRY_CAPACITY: usize = 128;

/// One in-flight SCAN-family iteration: the cursor the proxy handed the
/// client, which db/command-shape it belongs to, and the row count
/// accumulated across prior batches (Layer B's cross-batch accounting, used
/// to enforce the `max_rows` budget over the whole iteration in
/// `forward_scan_reply`).
#[derive(Debug, Clone)]
struct ScanEntry {
    db: u32,
    fingerprint: Vec<u8>,
    cursor: u64,
    rows_so_far: i64,
}

/// The per-session registry of outstanding SCAN-family cursors: a proxy-side
/// allowlist of "cursors we actually handed out". A `getMore`-style replay
/// with a cursor the proxy never registered — for this db, this exact
/// command shape — is refused before the upstream is ever contacted (mirrors
/// the Mongo engine's `CursorRegistry` known-id policy). Vec-based (no
/// hashing needed at this scale); bounded at `SCAN_REGISTRY_CAPACITY`,
/// evicting the oldest entry once full.
#[derive(Debug, Default)]
pub struct ScanRegistry {
    entries: Vec<ScanEntry>,
}

/// The result of checking a client-presented SCAN cursor against the
/// registry.
#[derive(Debug, PartialEq)]
pub enum Admit {
    /// Cursor `0`: a fresh iteration: always admitted, nothing to consume.
    New,
    /// A registered cursor the client is continuing; the entry is consumed
    /// (removed) — presenting the same cursor again is a replay and refuses.
    Known { rows_so_far: i64 },
    /// No matching entry: never registered, already consumed (replay),
    /// wrong db, or a fingerprint mismatch (a different command reusing
    /// another iteration's cursor value).
    Unknown,
}

impl ScanRegistry {
    /// `cursor == 0` is always `New` (the start of a fresh iteration; there
    /// is nothing to look up). Otherwise the entry matching `db` and
    /// `fingerprint` and `cursor` exactly is removed and its row count
    /// returned as `Known`; no match is `Unknown`.
    pub fn admit(&mut self, db: u32, fingerprint: &[u8], cursor: u64) -> Admit {
        if cursor == 0 {
            return Admit::New;
        }
        match self
            .entries
            .iter()
            .position(|e| e.db == db && e.fingerprint == fingerprint && e.cursor == cursor)
        {
            Some(idx) => {
                let entry = self.entries.remove(idx);
                Admit::Known {
                    rows_so_far: entry.rows_so_far,
                }
            }
            None => Admit::Unknown,
        }
    }

    /// Registers the cursor a reply just handed the client as continuable.
    /// A no-op for `cursor == 0` (iteration complete — nothing to track).
    /// Evicts the oldest entry once at `SCAN_REGISTRY_CAPACITY`.
    pub fn register(&mut self, db: u32, fingerprint: &[u8], cursor: u64, rows: i64) {
        if cursor == 0 {
            return;
        }
        if self.entries.len() >= SCAN_REGISTRY_CAPACITY {
            self.entries.remove(0);
        }
        self.entries.push(ScanEntry {
            db,
            fingerprint: fingerprint.to_vec(),
            cursor,
            rows_so_far: rows,
        });
    }

    /// Drops every outstanding cursor — called on `RESET` (a fresh logical
    /// connection) and would be called on session teardown if the registry
    /// ever needed to release non-memory resources (it doesn't).
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Identifies which SCAN-family iteration a cursor belongs to: the command
/// name plus the key it scans (empty for plain `SCAN`, which has no key).
/// Prevents a cursor minted for one `SSCAN user:1 ...` from being replayed
/// against a different key or command shape.
pub fn scan_fingerprint(plan: &RelayPlan) -> Vec<u8> {
    let mut fp = plan.name.clone().into_bytes();
    fp.push(0u8);
    if let Some(key) = plan.keys.first() {
        fp.extend_from_slice(key);
    }
    fp
}

/// The cursor argument's index within a SCAN-family request. `SCAN` has no
/// key, so its cursor is `args[1]`; `SSCAN`/`HSCAN`/`ZSCAN` have the key at
/// index 1 and the cursor at index 2.
fn scan_cursor_index(name: &str) -> usize {
    if name == "scan" {
        1
    } else {
        2
    }
}

/// Parses the decimal cursor at `args[idx]`; `None` on a missing/non-UTF8/
/// non-numeric argument (a fabricated or malformed cursor — fail closed).
fn parse_scan_cursor(args: &[Vec<u8>], idx: usize) -> Option<u64> {
    args.get(idx)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse::<u64>().ok())
}

/// What forwarding one reply produced, for the audit tail. `rows` is the
/// logical rows delivered to the client (array elements / stride) for
/// row-accounted shapes, `None` for scalar/metadata shapes that carry no row
/// count. `truncated` is set when Layer B dropped over-cap elements (or the
/// SCAN budget zeroed the cursor), driving the extra `rewritten`/"row cap"
/// audit event. `masked` is the `MaskTally` audit form — per-rule counts of
/// the masked values actually forwarded — for the statement event.
#[derive(Debug, Clone)]
struct ReplyOutcome {
    rows: Option<i64>,
    truncated: bool,
    masked: Option<Vec<MaskedColumn>>,
}

impl ReplyOutcome {
    /// A verbatim relay with no row accounting, no truncation, no masking.
    fn passthrough() -> ReplyOutcome {
        ReplyOutcome {
            rows: None,
            truncated: false,
            masked: None,
        }
    }
}

pub struct Session {
    /// RESP request reader over the client stream's read half.
    client_rd: wire::RespReader<ReadHalf<BoxedStream>>,
    /// The client stream's write half — every reply (proxy-built or relayed)
    /// goes here.
    client_wr: WriteHalf<BoxedStream>,
    shared: Arc<Shared>,
    session_id: String,
    /// Reported to the client in the HELLO reply's `id` field. Random per
    /// session; never the real upstream connection id (which we never expose).
    connection_id: i64,
    /// The db index this session is currently on. Seeded from the upstream
    /// URL's db, advanced by a `SELECT` the upstream accepts, and reset by
    /// `RESET`. Read by `scans` admission/registration so a SCAN cursor
    /// cannot be replayed against a different logical db.
    db: u32,
    /// Lazily dialed on the first relayed command (mirrors the Mongo engine):
    /// refusals and the proxy-terminated verbs must all work without ever
    /// touching the upstream.
    upstream: Option<UpstreamConn>,
    /// Outstanding SCAN-family cursors this session has handed out. Cleared
    /// on `RESET` (a fresh logical connection).
    scans: ScanRegistry,
}

impl Session {
    pub fn new(stream: BoxedStream, shared: Arc<Shared>, session_id: &str) -> Session {
        let (rd, wr) = tokio::io::split(stream);
        let db = initial_db(&shared.settings);
        let connection_id = rand::thread_rng().gen_range(1..=i32::MAX) as i64;
        Session {
            client_rd: wire::RespReader::new(rd),
            client_wr: wr,
            shared,
            session_id: session_id.to_string(),
            connection_id,
            db,
            upstream: None,
            scans: ScanRegistry::default(),
        }
    }

    pub async fn run(mut self) -> Result<()> {
        loop {
            let args = match self.client_rd.read_request().await? {
                Some(args) => args,
                None => return Ok(()), // clean disconnect between requests
            };
            // Policy borrows `self.shared`; classify returns an owned Verdict,
            // so the borrow is released before the match arms touch `self`.
            let verdict = {
                let policy = classify::Policy {
                    deny_keys: &self.shared.settings.deny_tables,
                    max_rows: self.shared.settings.max_rows,
                    layer1_enforce: self.shared.settings.layer1_enforce,
                };
                classify::classify(&args, &policy)
            };
            match verdict {
                Verdict::Refuse(reason) => self.refuse(&args, &reason).await?,
                // Trust on loopback: AUTH is answered +OK, never relayed or
                // compared — the upstream credentials are the proxy's, not the
                // client's.
                Verdict::Auth => self.reply_raw(wire::encode_simple("OK")).await?,
                Verdict::Quit => {
                    self.reply_raw(wire::encode_simple("OK")).await?;
                    return Ok(());
                }
                Verdict::Reset => {
                    self.db = initial_db(&self.shared.settings);
                    // Drop the live upstream so the next relayed command lazily
                    // re-dials and AUTH+SELECTs the URL's initial db. Resetting
                    // only `self.db` would leave the still-open connection on
                    // whatever db a prior `SELECT` last set, so subsequent reads
                    // would hit the wrong database while the session believed it
                    // was back on the initial one.
                    self.upstream = None;
                    self.scans.clear();
                    self.reply_raw(wire::encode_simple("RESET")).await?;
                }
                Verdict::Hello { protover } => match protover {
                    None | Some(2) => {
                        let reply = build_hello_reply(&self.shared.snapshot, self.connection_id);
                        self.reply_value(&reply).await?;
                    }
                    // RESP3 (or any other version) is not supported: the proxy
                    // only speaks RESP2.
                    Some(_) => {
                        self.reply_raw(wire::encode_error("NOPROTO unsupported protocol version"))
                            .await?;
                    }
                },
                Verdict::Relay(plan) => self.relay(plan, &args).await?,
            }
        }
    }

    /// Relays one allowed command upstream and streams its reply back to the
    /// client. Dials the upstream lazily on first use. The entire reply
    /// handling is bounded by `settings.timeout`; on elapse the client gets a
    /// synthetic `-ERR` and the session is torn down (a partially-read reply
    /// leaves the frame boundary unknowable — fail closed).
    ///
    /// `ReplyShape::Scan` is handled separately (`relay_scan`): its cursor is
    /// proxy-managed state that must be checked *before* the upstream is
    /// contacted, unlike every other shape here, which streams verbatim.
    async fn relay(&mut self, plan: RelayPlan, orig_args: &[Vec<u8>]) -> Result<()> {
        // One mask plan per command key, resolved once per command. All-empty
        // (the usual case) keeps every reply on the streaming fast path.
        let key_plans: Vec<KeyMaskPlan> = plan
            .keys
            .iter()
            .map(|k| plan_for_key(&self.shared.settings.redis_masks, k))
            .collect();

        if plan.shape == ReplyShape::Scan {
            return self.relay_scan(plan, key_plans, orig_args).await;
        }

        self.ensure_upstream().await?;

        // Write the (possibly Layer-A-rewritten, identical for now) command.
        let command = wire::encode_command(&plan.args);
        {
            let up = self.upstream.as_mut().expect("ensure_upstream just dialed");
            up.wr
                .write_all(&command)
                .await
                .context("writing command upstream")?;
            up.wr.flush().await.context("flushing command upstream")?;
        }

        let timeout = self.shared.settings.timeout;
        let is_select = plan.name == "select";
        let outcome =
            match tokio::time::timeout(timeout, self.forward_reply(is_select, &plan, &key_plans))
                .await
            {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(e)) => return Err(e), // upstream/frame error — tear down
                Err(_elapsed) => {
                    // Best-effort notice; the frame boundary is unknowable, so we
                    // cannot keep the session alive regardless of the write result.
                    let _ = self
                        .reply_raw(wire::encode_error("ERR agent-shieldr: upstream timeout"))
                        .await;
                    bail!("upstream reply timed out for command '{}'", plan.name);
                }
            };

        self.audit_reply(orig_args, &plan, outcome);
        Ok(())
    }

    /// Forwards one upstream reply to the client, dispatching on the command's
    /// `ReplyShape`:
    ///   - `SELECT` (checked first, before the shape match): buffered — its
    ///     reply is tiny and the session must inspect it to advance `self.db`
    ///     only when the upstream accepts the switch (`+OK`).
    ///   - `Opaque`: verbatim `relay_raw` — metadata is never capped or masked.
    ///   - `Value`/`FieldValue`: verbatim `relay_raw` when the key's mask plan
    ///     is empty (never row-capped, a DECISIONS-noted design); with a
    ///     non-empty plan the value is read buffered, rewritten via
    ///     `mask_single`, and re-encoded.
    ///   - array shapes (`Values`, `PositionalValues`, `PositionalFieldValues`,
    ///     `Pairs`, `HashValues`): streamed with Layer B truncation and
    ///     per-element masking (`forward_array_capped`).
    ///
    /// `Scan` never reaches here — it is routed to `relay_scan` in `relay`.
    async fn forward_reply(
        &mut self,
        is_select: bool,
        plan: &RelayPlan,
        key_plans: &[KeyMaskPlan],
    ) -> Result<ReplyOutcome> {
        if is_select {
            let up = self.upstream.as_mut().expect("upstream dialed by relay");
            let reply = up
                .rd
                .read_value()
                .await
                .context("reading SELECT reply upstream")?;
            // Forward the reply verbatim, then act on it.
            let mut buf = Vec::new();
            wire::encode_value(&reply, &mut buf);
            self.client_wr
                .write_all(&buf)
                .await
                .context("forwarding SELECT reply")?;
            self.client_wr
                .flush()
                .await
                .context("flushing SELECT reply")?;
            if let RespValue::Simple(s) = &reply {
                if s == b"OK" {
                    if let Some(db) = select_db_from_args(&plan.args) {
                        self.db = db;
                    }
                }
            }
            return Ok(ReplyOutcome::passthrough());
        }

        // Single-value shapes with a non-empty mask plan: read buffered,
        // rewrite, re-encode. (A >MAX_BUFFERED_BULK value fails the read and
        // tears the session down — a value that cannot be masked is never
        // forwarded. Fail closed.)
        if matches!(plan.shape, ReplyShape::Value | ReplyShape::FieldValue) {
            if let Some(kp) = key_plans.first().filter(|kp| !kp.is_empty()) {
                let up = self.upstream.as_mut().expect("upstream dialed by relay");
                let v = up
                    .rd
                    .read_value()
                    .await
                    .context("reading single-value reply for masking")?;
                let mut tally = reply::MaskTally::new();
                let v = reply::mask_single(plan, kp, v, &mut tally);
                let mut buf = Vec::new();
                wire::encode_value(&v, &mut buf);
                self.client_wr
                    .write_all(&buf)
                    .await
                    .context("writing masked reply")?;
                self.client_wr
                    .flush()
                    .await
                    .context("flushing masked reply")?;
                return Ok(ReplyOutcome {
                    rows: None,
                    truncated: false,
                    masked: tally.into_audit(),
                });
            }
        }

        match plan.shape {
            ReplyShape::Opaque | ReplyShape::Value | ReplyShape::FieldValue => {
                let up = self.upstream.as_mut().expect("upstream dialed by relay");
                up.rd
                    .relay_raw(&mut self.client_wr)
                    .await
                    .context("relaying reply to client")?;
                self.client_wr
                    .flush()
                    .await
                    .context("flushing relayed reply")?;
                Ok(ReplyOutcome::passthrough())
            }
            ReplyShape::Values
            | ReplyShape::PositionalValues
            | ReplyShape::PositionalFieldValues
            | ReplyShape::Pairs
            | ReplyShape::HashValues => self.forward_array_capped(plan, key_plans).await,
            // Scan is intercepted by `relay` and handled in `relay_scan`.
            ReplyShape::Scan => unreachable!("Scan shape is handled by relay_scan"),
        }
    }

    /// Streams an array-shaped reply to the client, truncating it to the row
    /// cap in flight without ever buffering the result set. Reads the reply
    /// header: a non-`Array` header (an error, a null, or a scalar surprise)
    /// is forwarded verbatim and never capped. For `Array(n)`, at most
    /// `allowed_elements(n, stride, max_rows)` leading elements are relayed
    /// (pair-aligned via `stride` so a `field,value`/`member,score` pair is
    /// never split), the remainder discarded through `read_value_discard` so
    /// the frame stays byte-synced for the next command. A truncation is
    /// reported back so the caller can emit the `rewritten`/"row cap" audit
    /// event.
    ///
    /// Masking: with all-empty `key_plans` the kept elements are relayed
    /// verbatim (`relay_raw`, the fast path — no per-element buffering).
    /// Otherwise each KEPT element is read buffered individually, rewritten
    /// through `reply::mask_element`, and re-encoded (an unmasked element
    /// round-trips byte-identically — wire.rs's encode/decode invariant);
    /// discarded over-cap elements are never masked or tallied.
    async fn forward_array_capped(
        &mut self,
        plan: &RelayPlan,
        key_plans: &[KeyMaskPlan],
    ) -> Result<ReplyOutcome> {
        let stride = reply::row_stride(plan.shape, &plan.name, plan.withscores);
        let stride_i = stride as i64;
        let max_rows = self.shared.settings.max_rows;
        let up = self.upstream.as_mut().expect("upstream dialed by relay");

        let header = up
            .rd
            .read_header()
            .await
            .context("reading array reply header")?;
        let n = match header {
            wire::RespHeader::Array(n) if n >= 0 => n,
            // Errors (e.g. WRONGTYPE), null bulk/array, or an unexpected scalar
            // for a shape we expected to be an array: forward verbatim, never
            // capped. The header line is already consumed, so re-encode it and
            // stream a bulk body if one follows; every other header has none.
            other => {
                let mut buf = Vec::new();
                wire::encode_header(&other, &mut buf);
                self.client_wr
                    .write_all(&buf)
                    .await
                    .context("forwarding non-array reply header")?;
                if let wire::RespHeader::Bulk(len) = other {
                    if len >= 0 {
                        up.rd
                            .copy_bulk_body(len as usize, &mut self.client_wr)
                            .await
                            .context("forwarding non-array bulk body")?;
                    }
                }
                self.client_wr
                    .flush()
                    .await
                    .context("flushing non-array reply")?;
                return Ok(ReplyOutcome::passthrough());
            }
        };

        let keep = reply::allowed_elements(n, stride, max_rows);
        debug_assert!((0..=n).contains(&keep), "keep {keep} out of 0..={n}");
        // Positional shapes (MGET/HMGET) map each reply element to a request
        // arg 1:1; an over-cap request is refused at classify (Layer A), so
        // truncation here would be a bug (it would desync the mapping).
        if matches!(
            plan.shape,
            ReplyShape::PositionalValues | ReplyShape::PositionalFieldValues
        ) {
            debug_assert!(
                keep == n,
                "positional shape must be refused over-cap at classify, never truncated here"
            );
        }

        // Truncated (or not) array header, then `keep` elements (verbatim on
        // the fast path, masked otherwise), then discard the overflow — one
        // contiguous frame to the client.
        let mut buf = Vec::new();
        wire::encode_array_header(keep, &mut buf);
        self.client_wr
            .write_all(&buf)
            .await
            .context("writing array reply header")?;
        let any_masks = key_plans.iter().any(|kp| !kp.is_empty());
        let mut masked = None;
        if any_masks {
            let mut tally = reply::MaskTally::new();
            let mut pairs = reply::PairCursor::new();
            for i in 0..keep {
                let v = up
                    .rd
                    .read_value()
                    .await
                    .context("reading array element for masking")?;
                let v = reply::mask_element(plan, key_plans, i, v, &mut tally, &mut pairs);
                let mut ebuf = Vec::new();
                wire::encode_value(&v, &mut ebuf);
                self.client_wr
                    .write_all(&ebuf)
                    .await
                    .context("writing masked array element")?;
            }
            masked = tally.into_audit();
        } else {
            for _ in 0..keep {
                up.rd
                    .relay_raw(&mut self.client_wr)
                    .await
                    .context("relaying array element")?;
            }
        }
        for _ in keep..n {
            up.rd
                .read_value_discard()
                .await
                .context("discarding over-cap array element")?;
        }
        self.client_wr
            .flush()
            .await
            .context("flushing array reply")?;

        Ok(ReplyOutcome {
            rows: Some(keep / stride_i),
            truncated: keep < n,
            masked,
        })
    }

    /// Relays one SCAN-family command (`SCAN`/`SSCAN`/`HSCAN`/`ZSCAN`). The
    /// cursor is proxy-managed state, not opaque pass-through: it is parsed
    /// and checked against `self.scans` *before* the upstream is ever
    /// contacted, so a fabricated/replayed/cross-db/wrong-shape cursor is
    /// refused with no upstream side effect at all. An admitted cursor is
    /// relayed; the reply is read buffered so it can be deny-filtered
    /// (plain `SCAN` only), budget-truncated, masked (`SSCAN`/`HSCAN`/`ZSCAN`
    /// inners, per `reply::mask_element`'s Scan semantics), and its returned
    /// cursor re-registered with the accumulated row count.
    async fn relay_scan(
        &mut self,
        plan: RelayPlan,
        key_plans: Vec<KeyMaskPlan>,
        orig_args: &[Vec<u8>],
    ) -> Result<()> {
        let fingerprint = scan_fingerprint(&plan);
        let cursor_idx = scan_cursor_index(&plan.name);
        let Some(cursor) = parse_scan_cursor(&plan.args, cursor_idx) else {
            return self.refuse(&plan.args, "malformed SCAN cursor").await;
        };

        let rows_so_far = match self.scans.admit(self.db, &fingerprint, cursor) {
            Admit::Unknown => return self.refuse(&plan.args, "unknown SCAN cursor").await,
            Admit::New => 0,
            Admit::Known { rows_so_far } => rows_so_far,
        };

        self.ensure_upstream().await?;

        let command = wire::encode_command(&plan.args);
        {
            let up = self.upstream.as_mut().expect("ensure_upstream just dialed");
            up.wr
                .write_all(&command)
                .await
                .context("writing command upstream")?;
            up.wr.flush().await.context("flushing command upstream")?;
        }

        let timeout = self.shared.settings.timeout;
        let outcome = match tokio::time::timeout(
            timeout,
            self.forward_scan_reply(&fingerprint, rows_so_far, &plan, &key_plans),
        )
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => return Err(e), // upstream/frame error — tear down
            Err(_elapsed) => {
                let _ = self
                    .reply_raw(wire::encode_error("ERR agent-shieldr: upstream timeout"))
                    .await;
                bail!("upstream reply timed out for command '{}'", plan.name);
            }
        };

        self.audit_reply(orig_args, &plan, outcome);
        Ok(())
    }

    /// Reads the buffered SCAN-family reply, deny-filters plain `SCAN`'s inner
    /// keys, applies the Layer B row budget, masks the surviving inner
    /// elements (after truncation, so the tally counts only forwarded
    /// values; a no-op for all-empty plans and for plain `SCAN`, whose
    /// elements are key names), and forwards the rebuilt reply.
    ///
    /// The budget is `max_rows` *total* logical rows across the whole
    /// iteration: `remaining = max_rows - rows_so_far`. Rows are counted
    /// stride-correctly — `HSCAN`/`ZSCAN` inner arrays are field,value /
    /// member,score PAIRS (stride 2), so their element count is halved (the
    /// M2 accounting counted flat elements and double-counted these). When
    /// this batch's rows would push the total over the cap, the inner array is
    /// truncated to the remaining allowance (pair-aligned via
    /// `allowed_elements`, so a pair is never split) AND the returned cursor is
    /// rewritten to `0` and NOT registered — the client's iteration ends
    /// exactly at the cap, unable to ask for more. Otherwise the returned
    /// cursor is registered (a no-op if it is already `0`) with the
    /// accumulated total.
    async fn forward_scan_reply(
        &mut self,
        fingerprint: &[u8],
        rows_so_far: i64,
        plan: &RelayPlan,
        key_plans: &[KeyMaskPlan],
    ) -> Result<ReplyOutcome> {
        let stride = reply::row_stride(ReplyShape::Scan, &plan.name, false);
        let stride_i = stride as i64;
        let max_rows = self.shared.settings.max_rows;

        let up = self
            .upstream
            .as_mut()
            .expect("upstream dialed by relay_scan");
        let reply = up
            .rd
            .read_value()
            .await
            .context("reading SCAN reply upstream")?;
        // A non-array reply is an upstream error or scalar surprise — most
        // commonly a WRONGTYPE (`SSCAN` on a string key), or a null. It carries
        // no cursor+inner to account for, so forward it verbatim and return
        // without splitting, registering, or truncating — mirroring how
        // `forward_array_capped` passes a non-array header straight through.
        // Tearing the session down here (as `split_scan_reply`'s bail would)
        // would needlessly kill a healthy connection over a client-side type
        // error.
        if !matches!(reply, RespValue::Array(_)) {
            let mut buf = Vec::new();
            wire::encode_value(&reply, &mut buf);
            self.client_wr
                .write_all(&buf)
                .await
                .context("forwarding non-array SCAN reply")?;
            self.client_wr
                .flush()
                .await
                .context("flushing non-array SCAN reply")?;
            return Ok(ReplyOutcome::passthrough());
        }
        let (new_cursor, inner) = reply::split_scan_reply(reply)?;

        // Plain SCAN: drop denied keys BEFORE any accounting/truncation, so
        // the budget is spent only on keys the client actually receives.
        let mut kept = if plan.name == "scan" {
            let (kept, _dropped) =
                reply::filter_scan_keys(inner, &self.shared.settings.deny_tables);
            kept
        } else {
            inner
        };

        let remaining = (max_rows - rows_so_far).max(0);
        let keep_elems = reply::allowed_elements(kept.len() as i64, stride, remaining);
        let truncated = keep_elems < kept.len() as i64;
        let batch_rows = keep_elems / stride_i;

        let out_cursor = if truncated {
            // Cap reached: truncate to the remaining allowance and end the
            // iteration — zero the cursor, do NOT register it.
            kept.truncate(keep_elems as usize);
            0
        } else {
            if new_cursor != 0 {
                self.scans
                    .register(self.db, fingerprint, new_cursor, rows_so_far + batch_rows);
            }
            new_cursor
        };

        // Mask AFTER truncation so only forwarded values are rewritten and
        // tallied. All-empty plans (always the case for plain SCAN, which has
        // no key) skip the pass entirely.
        let mut masked = None;
        if key_plans.iter().any(|kp| !kp.is_empty()) {
            let mut tally = reply::MaskTally::new();
            let mut pairs = reply::PairCursor::new();
            kept = kept
                .into_iter()
                .enumerate()
                .map(|(i, v)| {
                    reply::mask_element(plan, key_plans, i as i64, v, &mut tally, &mut pairs)
                })
                .collect();
            masked = tally.into_audit();
        }

        let rebuilt = reply::rebuild_scan_reply(out_cursor, kept);
        let mut buf = Vec::new();
        wire::encode_value(&rebuilt, &mut buf);
        self.client_wr
            .write_all(&buf)
            .await
            .context("forwarding SCAN reply")?;
        self.client_wr
            .flush()
            .await
            .context("flushing SCAN reply")?;

        Ok(ReplyOutcome {
            rows: Some(batch_rows),
            truncated,
            masked,
        })
    }

    /// Dials the upstream on first use (lazy, mirroring the Mongo engine).
    /// `upstream::connect` already bounds each of its own awaits by `timeout`,
    /// so no extra wrapper is needed here. On failure the client gets a
    /// synthetic `-ERR` and the session is torn down.
    async fn ensure_upstream(&mut self) -> Result<()> {
        if self.upstream.is_some() {
            return Ok(());
        }
        match upstream::connect(&self.shared.settings.upstream, self.shared.settings.timeout).await
        {
            Ok(conn) => {
                self.upstream = Some(conn);
                Ok(())
            }
            Err(e) => {
                let _ = self
                    .reply_raw(wire::encode_error(&format!(
                        "ERR agent-shieldr: upstream connection failed: {e:#}"
                    )))
                    .await;
                Err(e.context("lazy upstream dial"))
            }
        }
    }

    /// Refuses a command in-proxy: `-NOPERM agent-shieldr: {reason}`, no upstream
    /// contact, and a `rejected` audit event. The connection stays healthy —
    /// the client can issue further commands.
    async fn refuse(&mut self, args: &[Vec<u8>], reason: &str) -> Result<()> {
        self.reply_raw(wire::encode_error(&format!(
            "NOPERM agent-shieldr: {reason}"
        )))
        .await?;
        let mut ev = AuditEvent::base(&self.session_id, "rejected");
        ev.engine = Some("redis".into());
        ev.kind = Some(command_name(args));
        ev.sql = Some(render(args));
        ev.decision = Some("rejected".into());
        ev.reason = Some(reason.to_string());
        self.shared.audit.emit(ev);
        Ok(())
    }

    /// Audits one relayed command. Always emits the allowed `statement` event
    /// (carrying the logical rows delivered, for row-accounted shapes, and
    /// the per-rule mask tallies when any value was masked); when Layer B
    /// truncated the reply it ALSO emits a `rewritten`/"row cap" event —
    /// mirroring how the PG/MySQL engines record a cap firing alongside, not
    /// instead of, the statement.
    fn audit_reply(&self, orig_args: &[Vec<u8>], plan: &RelayPlan, outcome: ReplyOutcome) {
        let rows = outcome.rows.map(|r| r.max(0) as u64);
        let mut ev = AuditEvent::base(&self.session_id, "statement");
        ev.engine = Some("redis".into());
        ev.kind = Some(plan.name.clone());
        // `decision` drives the audit viewer's per-line color/label, shared with
        // the PG/MySQL/Mongo engines ("allowed"/"rewritten"/"rejected"). Layer A
        // clamp parity: when the request was rewritten (a range/COUNT clamped
        // down to the row cap) log the ORIGINAL client request in `sql` and the
        // forwarded (clamped) form in `sql_forwarded`, decision "rewritten" —
        // otherwise decision "allowed" with just the (identical) request in
        // `sql` and no `sql_forwarded`.
        ev.sql = Some(render(orig_args));
        if plan.clamped {
            ev.sql_forwarded = Some(render(&plan.args));
            ev.decision = Some("rewritten".into());
        } else {
            ev.decision = Some("allowed".into());
        }
        ev.rows = rows;
        ev.masked = outcome.masked;
        self.shared.audit.emit(ev);

        if outcome.truncated {
            let mut cap = AuditEvent::base(&self.session_id, "rewritten");
            cap.engine = Some("redis".into());
            cap.kind = Some(plan.name.clone());
            cap.sql = Some(render(orig_args));
            cap.decision = Some("rewritten".into());
            cap.reason = Some("row cap".into());
            cap.rows = rows;
            self.shared.audit.emit(cap);
        }
    }

    async fn reply_value(&mut self, value: &RespValue) -> Result<()> {
        let mut buf = Vec::new();
        wire::encode_value(value, &mut buf);
        self.reply_raw(buf).await
    }

    async fn reply_raw(&mut self, bytes: Vec<u8>) -> Result<()> {
        self.client_wr
            .write_all(&bytes)
            .await
            .context("writing reply to client")?;
        self.client_wr
            .flush()
            .await
            .context("flushing client reply")?;
        Ok(())
    }
}

/// The initial db index for a fresh (or `RESET`) session: the upstream URL's
/// db, or 0 if it is absent/unparseable (the URL parser already validated
/// 0-15, so `unwrap_or(0)` is defensive).
fn initial_db(settings: &Settings) -> u32 {
    settings.upstream.database.parse().unwrap_or(0)
}

/// The requested db index from a `SELECT <n>` command, if `args[1]` parses.
/// `None` on a malformed SELECT — the session then leaves `self.db` unchanged
/// (the upstream already accepted the switch, so this is best-effort tracking).
fn select_db_from_args(args: &[Vec<u8>]) -> Option<u32> {
    std::str::from_utf8(args.get(1)?).ok()?.parse::<u32>().ok()
}

/// The lowercase command name for audit `kind` — `args[0]`, lossily decoded.
/// Empty for an empty request (which `classify` already refused as malformed).
fn command_name(args: &[Vec<u8>]) -> String {
    args.first()
        .map(|a| String::from_utf8_lossy(a).to_ascii_lowercase())
        .unwrap_or_default()
}

/// The audit `sql` analog: the command's args joined with spaces, lossily
/// decoded, truncated to 512 bytes at a char boundary. Values may embed data
/// (a key name, a member) exactly as SQL literals do on the other engines.
fn render(args: &[Vec<u8>]) -> String {
    const MAX: usize = 512;
    let mut s = args
        .iter()
        .map(|a| String::from_utf8_lossy(a))
        .collect::<Vec<_>>()
        .join(" ");
    if s.len() > MAX {
        let mut cut = MAX;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// The proxy-built RESP2 HELLO reply: a flat array of `field, value` pairs
/// (RESP2 has no map type), honest about what agent-shieldr is. Never relayed — a
/// relayed HELLO would leak the upstream's real topology, auth mechanisms, and
/// module list. `role` and `version` come from the preflight snapshot; `id` is
/// this session's random connection id; `mode` is always `standalone` (cluster
/// upstreams are refused at preflight); `modules` is always empty.
pub fn build_hello_reply(snapshot: &ServerSnapshot, connection_id: i64) -> RespValue {
    RespValue::Array(vec![
        RespValue::Bulk(b"server".to_vec()),
        RespValue::Bulk(b"redis".to_vec()),
        RespValue::Bulk(b"version".to_vec()),
        RespValue::Bulk(snapshot.version.clone().into_bytes()),
        RespValue::Bulk(b"proto".to_vec()),
        RespValue::Int(2),
        RespValue::Bulk(b"id".to_vec()),
        RespValue::Int(connection_id),
        RespValue::Bulk(b"mode".to_vec()),
        RespValue::Bulk(b"standalone".to_vec()),
        RespValue::Bulk(b"role".to_vec()),
        RespValue::Bulk(snapshot.role.clone().into_bytes()),
        RespValue::Bulk(b"modules".to_vec()),
        RespValue::Array(Vec::new()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_reply_is_resp2_and_honest() {
        let snap = ServerSnapshot {
            version: "7.4.1".into(),
            role: "master".into(),
        };
        let v = build_hello_reply(&snap, 7);
        let wire::RespValue::Array(items) = v else {
            panic!()
        };
        // pairs: server redis, version <snap>, proto 2, id 7, mode standalone,
        // role master, modules []. RESP2 has no map type, so the reply is a
        // flat 7-pair array (14 items). (The brief's `format!("{i:?}").contains`
        // smoke check does not work here: a Bulk key debug-renders as a byte
        // array, not text — so presence is asserted via `position` below.)
        assert_eq!(items.len(), 14);
        // proto value must be Int(2): the proxy only speaks RESP2.
        let idx = items
            .iter()
            .position(|i| i == &wire::RespValue::Bulk(b"proto".to_vec()))
            .unwrap();
        assert_eq!(items[idx + 1], wire::RespValue::Int(2));
        // honest identity: server → "redis".
        assert_eq!(items[0], wire::RespValue::Bulk(b"server".to_vec()));
        assert_eq!(items[1], wire::RespValue::Bulk(b"redis".to_vec()));
    }

    #[test]
    fn hello_reply_reflects_snapshot_and_connection_id() {
        let snap = ServerSnapshot {
            version: "7.2.0".into(),
            role: "slave".into(),
        };
        let wire::RespValue::Array(items) = build_hello_reply(&snap, 4242) else {
            panic!()
        };
        // version pair reflects the snapshot, not a hard-coded string
        let vi = items
            .iter()
            .position(|i| i == &wire::RespValue::Bulk(b"version".to_vec()))
            .unwrap();
        assert_eq!(items[vi + 1], wire::RespValue::Bulk(b"7.2.0".to_vec()));
        // role pair reflects the snapshot (honest about a replica upstream)
        let ri = items
            .iter()
            .position(|i| i == &wire::RespValue::Bulk(b"role".to_vec()))
            .unwrap();
        assert_eq!(items[ri + 1], wire::RespValue::Bulk(b"slave".to_vec()));
        // id pair reflects the session's connection id
        let ii = items
            .iter()
            .position(|i| i == &wire::RespValue::Bulk(b"id".to_vec()))
            .unwrap();
        assert_eq!(items[ii + 1], wire::RespValue::Int(4242));
    }

    #[test]
    fn render_joins_and_truncates_to_512_bytes() {
        // Small command renders verbatim, space-joined.
        assert_eq!(render(&[b"GET".to_vec(), b"user:1".to_vec()]), "GET user:1");
        // An oversized arg is truncated to at most 512 bytes.
        let big = render(&[b"GET".to_vec(), vec![b'x'; 1000]]);
        assert!(
            big.len() <= 512,
            "render must cap at 512 bytes, got {}",
            big.len()
        );
        // Empty args render to the empty string (classify already refuses these).
        assert_eq!(render(&[]), "");
    }

    #[test]
    fn select_db_parses_index_argument() {
        assert_eq!(
            select_db_from_args(&[b"SELECT".to_vec(), b"3".to_vec()]),
            Some(3)
        );
        assert_eq!(
            select_db_from_args(&[b"SELECT".to_vec(), b"0".to_vec()]),
            Some(0)
        );
        // Malformed / missing index → None (session leaves db unchanged).
        assert_eq!(select_db_from_args(&[b"SELECT".to_vec()]), None);
        assert_eq!(
            select_db_from_args(&[b"SELECT".to_vec(), b"abc".to_vec()]),
            None
        );
    }

    #[test]
    fn command_name_is_lowercased() {
        assert_eq!(command_name(&[b"GET".to_vec(), b"k".to_vec()]), "get");
        assert_eq!(command_name(&[b"Hello".to_vec()]), "hello");
        assert_eq!(command_name(&[]), "");
    }

    #[test]
    fn scan_fingerprints_derive_from_real_plans() {
        let policy = classify::Policy {
            deny_keys: &[],
            max_rows: 1000,
            layer1_enforce: true,
        };

        // Test SCAN (no key).
        let scan_args = vec![b"SCAN".to_vec(), b"0".to_vec()];
        let scan_verdict = classify::classify(&scan_args, &policy);
        if let classify::Verdict::Relay(plan) = scan_verdict {
            let fp = scan_fingerprint(&plan);
            assert_eq!(fp, b"scan\0".to_vec());
        } else {
            panic!("Expected Relay verdict for SCAN");
        }

        // Test SSCAN (key at position 1, cursor at position 2).
        let sscan_args = vec![b"SSCAN".to_vec(), b"s".to_vec(), b"0".to_vec()];
        let sscan_verdict = classify::classify(&sscan_args, &policy);
        if let classify::Verdict::Relay(plan) = sscan_verdict {
            let fp = scan_fingerprint(&plan);
            assert_eq!(fp, b"sscan\0s".to_vec());
        } else {
            panic!("Expected Relay verdict for SSCAN");
        }

        // Test HSCAN (key at position 1, cursor at position 2).
        let hscan_args = vec![b"HSCAN".to_vec(), b"h".to_vec(), b"0".to_vec()];
        let hscan_verdict = classify::classify(&hscan_args, &policy);
        if let classify::Verdict::Relay(plan) = hscan_verdict {
            let fp = scan_fingerprint(&plan);
            assert_eq!(fp, b"hscan\0h".to_vec());
        } else {
            panic!("Expected Relay verdict for HSCAN");
        }

        // Test ZSCAN (key at position 1, cursor at position 2).
        let zscan_args = vec![b"ZSCAN".to_vec(), b"z".to_vec(), b"0".to_vec()];
        let zscan_verdict = classify::classify(&zscan_args, &policy);
        if let classify::Verdict::Relay(plan) = zscan_verdict {
            let fp = scan_fingerprint(&plan);
            assert_eq!(fp, b"zscan\0z".to_vec());
        } else {
            panic!("Expected Relay verdict for ZSCAN");
        }
    }

    #[test]
    fn scan_cursor_index_matches_command_table() {
        let policy = classify::Policy {
            deny_keys: &[],
            max_rows: 1000,
            layer1_enforce: true,
        };

        // SCAN: cursor at index 1.
        let scan_args = vec![b"SCAN".to_vec(), b"0".to_vec()];
        let scan_verdict = classify::classify(&scan_args, &policy);
        if let classify::Verdict::Relay(plan) = scan_verdict {
            assert_eq!(scan_cursor_index(&plan.name), 1);
            assert_eq!(plan.args[1], b"0".to_vec());
        } else {
            panic!("Expected Relay verdict for SCAN");
        }

        // SSCAN: cursor at index 2.
        let sscan_args = vec![b"SSCAN".to_vec(), b"s".to_vec(), b"0".to_vec()];
        let sscan_verdict = classify::classify(&sscan_args, &policy);
        if let classify::Verdict::Relay(plan) = sscan_verdict {
            assert_eq!(scan_cursor_index(&plan.name), 2);
            assert_eq!(plan.args[2], b"0".to_vec());
        } else {
            panic!("Expected Relay verdict for SSCAN");
        }

        // HSCAN: cursor at index 2.
        let hscan_args = vec![b"HSCAN".to_vec(), b"h".to_vec(), b"0".to_vec()];
        let hscan_verdict = classify::classify(&hscan_args, &policy);
        if let classify::Verdict::Relay(plan) = hscan_verdict {
            assert_eq!(scan_cursor_index(&plan.name), 2);
            assert_eq!(plan.args[2], b"0".to_vec());
        } else {
            panic!("Expected Relay verdict for HSCAN");
        }

        // ZSCAN: cursor at index 2.
        let zscan_args = vec![b"ZSCAN".to_vec(), b"z".to_vec(), b"0".to_vec()];
        let zscan_verdict = classify::classify(&zscan_args, &policy);
        if let classify::Verdict::Relay(plan) = zscan_verdict {
            assert_eq!(scan_cursor_index(&plan.name), 2);
            assert_eq!(plan.args[2], b"0".to_vec());
        } else {
            panic!("Expected Relay verdict for ZSCAN");
        }
    }

    #[test]
    fn parse_scan_cursor_rejects_garbage() {
        // Valid cursor 0.
        assert_eq!(parse_scan_cursor(&[b"0".to_vec()], 0), Some(0));

        // Valid max u64 cursor.
        assert_eq!(
            parse_scan_cursor(&[b"18446744073709551615".to_vec()], 0),
            Some(18446744073709551615)
        );

        // Negative number: cannot parse as u64.
        assert_eq!(parse_scan_cursor(&[b"-1".to_vec()], 0), None);

        // Non-numeric.
        assert_eq!(parse_scan_cursor(&[b"abc".to_vec()], 0), None);

        // Overflow: exceeds u64::MAX.
        assert_eq!(
            parse_scan_cursor(&[b"18446744073709551616".to_vec()], 0),
            None
        );

        // Empty string.
        assert_eq!(parse_scan_cursor(&[b"".to_vec()], 0), None);

        // Non-UTF8 (0xff, 0xfe).
        assert_eq!(parse_scan_cursor(&[vec![0xff, 0xfe]], 0), None);

        // Index out of bounds.
        assert_eq!(parse_scan_cursor(&[b"0".to_vec()], 5), None);
    }

    #[test]
    fn registry_clear_forgets_everything() {
        let mut registry = ScanRegistry::default();

        // Register two entries with different fingerprints.
        registry.register(0, b"scan\0", 123, 10);
        registry.register(0, b"sscan\0key", 456, 20);

        // Both entries are registered: admit with correct cursor returns Known.
        assert_eq!(
            registry.admit(0, b"scan\0", 123),
            Admit::Known { rows_so_far: 10 }
        );

        // Recreate registry with both entries (since previous admit consumed one).
        registry = ScanRegistry::default();
        registry.register(0, b"scan\0", 123, 10);
        registry.register(0, b"sscan\0key", 456, 20);

        // Clear all entries.
        registry.clear();

        // Both admit calls now return Unknown (no entries in registry).
        assert_eq!(registry.admit(0, b"scan\0", 123), Admit::Unknown);
        assert_eq!(registry.admit(0, b"sscan\0key", 456), Admit::Unknown);
    }
}
