//! Redis per-session state machine: read a client request, classify it,
//! and either answer it in-proxy (the proxy-terminated verbs
//! HELLO/AUTH/RESET/QUIT), refuse it (`-NOPERM`), or relay it to the
//! upstream and stream the reply back. Layer 1 (the command allowlist) runs
//! in `classify`; layer 2 is the preflight-verified read-only upstream user.
//!
//! The data path streams reply frames verbatim (`relay_raw`) — no result set
//! is ever buffered — with two deliberate exceptions: a `SELECT` reply is
//! read buffered (it is tiny) so the session can learn the new db index
//! after the upstream accepts it, and a SCAN-family reply (`ReplyShape::Scan`)
//! is read buffered so its cursor can be checked against the per-session
//! `ScanRegistry` and its keys deny-filtered. Masking and the runtime row cap
//! (beyond SCAN's row *accounting*) arrive in later tasks.

use super::preflight::ServerSnapshot;
use super::upstream::{self, UpstreamConn};
use super::Shared;
use crate::audit::AuditEvent;
use crate::config::Settings;
use crate::net::BoxedStream;
use crate::redis::classify::{self, RelayPlan, ReplyShape, Verdict};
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
/// accumulated across prior batches (Layer B's cross-batch accounting; the
/// cap itself is enforced starting Task 12).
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
                Verdict::Relay(plan) => self.relay(plan).await?,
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
    async fn relay(&mut self, plan: RelayPlan) -> Result<()> {
        if plan.shape == ReplyShape::Scan {
            return self.relay_scan(plan).await;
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
        match tokio::time::timeout(timeout, self.forward_reply(is_select, &plan)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e), // upstream/frame error — tear down
            Err(_elapsed) => {
                // Best-effort notice; the frame boundary is unknowable, so we
                // cannot keep the session alive regardless of the write result.
                let _ = self
                    .reply_raw(wire::encode_error("ERR dbshield: upstream timeout"))
                    .await;
                bail!("upstream reply timed out for command '{}'", plan.name);
            }
        }

        self.audit_statement(&plan);
        Ok(())
    }

    /// Streams (or, for `SELECT`, buffers) one upstream reply to the client.
    /// For every command except `SELECT` this is a verbatim `relay_raw` — no
    /// result set is buffered. `SELECT` is the one exception: its reply is
    /// tiny, and the session must inspect it to advance `self.db` only when the
    /// upstream actually accepts the switch (`+OK`).
    async fn forward_reply(&mut self, is_select: bool, plan: &RelayPlan) -> Result<()> {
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
        } else {
            let up = self.upstream.as_mut().expect("upstream dialed by relay");
            up.rd
                .relay_raw(&mut self.client_wr)
                .await
                .context("relaying reply to client")?;
            self.client_wr
                .flush()
                .await
                .context("flushing relayed reply")?;
        }
        Ok(())
    }

    /// Relays one SCAN-family command (`SCAN`/`SSCAN`/`HSCAN`/`ZSCAN`). The
    /// cursor is proxy-managed state, not opaque pass-through: it is parsed
    /// and checked against `self.scans` *before* the upstream is ever
    /// contacted, so a fabricated/replayed/cross-db/wrong-shape cursor is
    /// refused with no upstream side effect at all. An admitted cursor is
    /// relayed, the reply is read buffered so it can be deny-filtered
    /// (plain `SCAN` only) and its returned cursor re-registered with the
    /// accumulated row count (row-cap *enforcement* is a later task — this
    /// only accounts rows so far).
    async fn relay_scan(&mut self, plan: RelayPlan) -> Result<()> {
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
        match tokio::time::timeout(
            timeout,
            self.forward_scan_reply(&fingerprint, rows_so_far, &plan),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e), // upstream/frame error — tear down
            Err(_elapsed) => {
                let _ = self
                    .reply_raw(wire::encode_error("ERR dbshield: upstream timeout"))
                    .await;
                bail!("upstream reply timed out for command '{}'", plan.name);
            }
        }

        self.audit_statement(&plan);
        Ok(())
    }

    /// Reads the buffered SCAN-family reply, deny-filters plain `SCAN`'s
    /// inner keys, registers the returned cursor (a no-op if it is `0` —
    /// iteration complete) with the accumulated row count, and forwards the
    /// rebuilt reply to the client.
    async fn forward_scan_reply(
        &mut self,
        fingerprint: &[u8],
        rows_so_far: i64,
        plan: &RelayPlan,
    ) -> Result<()> {
        let up = self
            .upstream
            .as_mut()
            .expect("upstream dialed by relay_scan");
        let reply = up
            .rd
            .read_value()
            .await
            .context("reading SCAN reply upstream")?;
        let (new_cursor, inner) = reply::split_scan_reply(reply)?;
        let kept = if plan.name == "scan" {
            let (kept, _dropped) =
                reply::filter_scan_keys(inner, &self.shared.settings.deny_tables);
            kept
        } else {
            inner
        };
        if new_cursor != 0 {
            let rows = rows_so_far + kept.len() as i64;
            self.scans.register(self.db, fingerprint, new_cursor, rows);
        }
        let rebuilt = reply::rebuild_scan_reply(new_cursor, kept);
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
        Ok(())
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
                        "ERR dbshield: upstream connection failed: {e:#}"
                    )))
                    .await;
                Err(e.context("lazy upstream dial"))
            }
        }
    }

    /// Refuses a command in-proxy: `-NOPERM dbshield: {reason}`, no upstream
    /// contact, and a `rejected` audit event. The connection stays healthy —
    /// the client can issue further commands.
    async fn refuse(&mut self, args: &[Vec<u8>], reason: &str) -> Result<()> {
        self.reply_raw(wire::encode_error(&format!("NOPERM dbshield: {reason}")))
            .await?;
        let mut ev = AuditEvent::base(&self.session_id, "rejected");
        ev.engine = Some("redis".into());
        ev.kind = Some(command_name(args));
        ev.sql = Some(render(args));
        ev.reason = Some(reason.to_string());
        self.shared.audit.emit(ev);
        Ok(())
    }

    /// Audits one relayed command as an allowed `statement`. Row/mask tallies
    /// are added by later tasks.
    fn audit_statement(&self, plan: &RelayPlan) {
        let mut ev = AuditEvent::base(&self.session_id, "statement");
        ev.engine = Some("redis".into());
        ev.kind = Some(plan.name.clone());
        ev.sql = Some(render(&plan.args));
        self.shared.audit.emit(ev);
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
/// (RESP2 has no map type), honest about what dbshield is. Never relayed — a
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
