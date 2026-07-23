# MongoDB M3 (Cursor & Session Surface) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Generalize M2's narrow `lc_cursors` (listCollections-only) map into a full per-session cursor registry, and enforce a `getMore` known-id policy — a `getMore` for a cursor the proxy never registered is refused with a synthetic `CursorNotFound` without touching the upstream — while relaying `killCursors`, `lsid`, and `endSessions` correctly.

**Architecture:** A new `src/mongo/cursors.rs` holds a per-session `CursorRegistry` (cursor id → `{db, kind}`). The session registers every cursor-creating reply's nonzero `cursor.id` (find/aggregate/listCollections/listIndexes) regardless of whether deny-collections is active, updates the entry on each `getMore` (unregistering on exhaustion), and reconciles it from `killCursors` replies. `getMore` gains a pre-relay known-id check (unknown → `CursorNotFound`, no upstream). The M2 deny-filtering is re-keyed on the registry's cursor *kind* so only listCollections cursors are filtered — fixing the M2 over-filter edge. The classifier is unchanged except a small `explain` `$db`-propagation fix.

**Tech Stack:** Rust, tokio, `bson` (codec). No new dependencies.

**Spec:** `docs/superpowers/specs/2026-07-15-mongodb-support-design.md` (the M3 milestone, the session state-machine table, and the "Cursor registry" paragraph). M1 + M2 are complete and merged (`src/mongo/`).

## Global Constraints

- No SQL parser — classification is a command-name allowlist over BSON. `bson` is a codec; the `mongodb` driver + `futures-util` stay dev-deps only, never on the data path.
- **The `getMore` known-id policy is load-bearing and lives in the session, not the classifier** (the classifier is stateless; only the session holds the registry). A `getMore` whose cursor id is not in the registry gets a synthetic `{ok:0, code:43, codeName:"CursorNotFound"}` reply and MUST NOT reach the upstream.
- Cursor registration is **always-on** (independent of deny-collections) — the known-id policy applies to every session, not only masked/denied ones. (M2 registered only under an active deny-list; M3 moves registration out of the deny-gated path.)
- Deny-by-default: an unknown/unparseable cursor reply while deny-collections is active still fails closed (the M2 posture, preserved). A `getMore` for an unregistered cursor fails closed (refused).
- The data path streams result frames verbatim; only listCollections/getMore replies of a *listCollections-kind* cursor are re-encoded to drop denied collections (M2 behavior, now kind-gated). No result-set buffering.
- Single-audit-per-relay invariant (from M2) MUST hold across the new getMore-refusal and killCursors paths: every allowed/rewritten/filtered/forwarded reply → exactly one `audit_statement`; every teardown/refusal → its own single audit event (a `rejected` statement for the CursorNotFound refusal; `protocol_violation` for teardowns).
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.
- Keep the full suite green at every commit: `cargo test --lib && cargo test --test classifier_mongo` (no Docker) for Tasks 1-5; Task 6 adds `cargo test --test integration_mongo -- --test-threads=1` (needs Docker, `mongo:7.0` + `mongo:8.0` pre-pulled). **Run the FULL `cargo test --lib`, not filtered subsets.**
- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- M3 scope fence: masking (mask context on cursor entries) stays refused (M4); row-count accounting + runtime caps stay out (M5). The registry carries `{db, kind}` now; M4 adds a mask-context field and M5 adds a row counter — leave hooks obvious but do not implement them.

---

### Task 1: The `CursorRegistry` (`src/mongo/cursors.rs`) + migrate M2 listCollections filtering onto it

Introduce the registry as a typed structure and move the M2 `lc_cursors` behavior onto it with no behavior change (kind is always `ListCollections` for now — Task 2 registers the other kinds). This isolates the data-structure change from the policy changes.

**Files:**
- Create: `src/mongo/cursors.rs`
- Modify: `src/mongo/mod.rs` (`pub mod cursors;`), `src/mongo/proxy/session.rs` (replace the `lc_cursors: HashMap<i64, String>` field + its uses)

**Interfaces:**
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum cursors::CursorKind { ListCollections, Data }` — `Data` = find/aggregate/listIndexes (cursors whose batches are result data, not collection metadata). Only `ListCollections` cursors are deny-filtered.
  - `#[derive(Debug, Clone)] pub struct cursors::CursorEntry { pub db: String, pub kind: CursorKind }`
  - `#[derive(Debug, Default)] pub struct cursors::CursorRegistry { … }` with:
    - `pub fn register(&mut self, id: i64, entry: CursorEntry)` (ignores id 0)
    - `pub fn get(&self, id: i64) -> Option<&CursorEntry>`
    - `pub fn contains(&self, id: i64) -> bool`
    - `pub fn remove(&mut self, id: i64)`
    - `pub fn len(&self) -> usize` / `pub fn is_empty(&self) -> bool`
  - Session field becomes `cursors: cursors::CursorRegistry` (was `lc_cursors: HashMap<i64, String>`).

- [ ] **Step 1: Write the failing test**

Create `src/mongo/cursors.rs` with the tests module:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_get_remove() {
        let mut r = CursorRegistry::default();
        assert!(!r.contains(5));
        r.register(5, CursorEntry { db: "app".into(), kind: CursorKind::ListCollections });
        assert!(r.contains(5));
        assert_eq!(r.get(5).unwrap().db, "app");
        assert_eq!(r.get(5).unwrap().kind, CursorKind::ListCollections);
        r.remove(5);
        assert!(!r.contains(5));
    }

    #[test]
    fn id_zero_is_never_registered() {
        // cursor.id 0 means "exhausted / no cursor" — never a real entry.
        let mut r = CursorRegistry::default();
        r.register(0, CursorEntry { db: "app".into(), kind: CursorKind::Data });
        assert!(!r.contains(0));
        assert!(r.is_empty());
    }

    #[test]
    fn kinds_are_distinct() {
        let mut r = CursorRegistry::default();
        r.register(1, CursorEntry { db: "app".into(), kind: CursorKind::Data });
        r.register(2, CursorEntry { db: "app".into(), kind: CursorKind::ListCollections });
        assert_eq!(r.get(1).unwrap().kind, CursorKind::Data);
        assert_eq!(r.get(2).unwrap().kind, CursorKind::ListCollections);
        assert_eq!(r.len(), 2);
    }
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::cursors`
Expected: COMPILE ERROR — items missing.

- [ ] **Step 3: Implement**

Above the tests in `src/mongo/cursors.rs`:

```rust
//! Per-session cursor registry. One upstream connection serves one client, so
//! cursor ids are connection-scoped and the registry is authoritative: an id
//! it does not hold was never created by a proxy-approved command, so a
//! getMore against it is refused without touching the upstream (the known-id
//! policy in proxy/session.rs). M4 adds a mask-context field per entry; M5
//! adds a per-cursor row counter for the runtime cap.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorKind {
    /// A listCollections cursor — its batches are collection metadata and are
    /// deny-filtered to hide denied collection names.
    ListCollections,
    /// A find/aggregate/listIndexes cursor — its batches are result data,
    /// forwarded verbatim (M4 will mask them).
    Data,
}

#[derive(Debug, Clone)]
pub struct CursorEntry {
    /// The database the cursor was created against (deny-filtering + audit).
    pub db: String,
    pub kind: CursorKind,
}

#[derive(Debug, Default)]
pub struct CursorRegistry {
    cursors: HashMap<i64, CursorEntry>,
}

impl CursorRegistry {
    /// Registers a cursor. Id 0 (exhausted / no cursor) is ignored.
    pub fn register(&mut self, id: i64, entry: CursorEntry) {
        if id != 0 {
            self.cursors.insert(id, entry);
        }
    }

    pub fn get(&self, id: i64) -> Option<&CursorEntry> {
        self.cursors.get(&id)
    }

    pub fn contains(&self, id: i64) -> bool {
        self.cursors.contains_key(&id)
    }

    pub fn remove(&mut self, id: i64) {
        self.cursors.remove(&id);
    }

    pub fn len(&self) -> usize {
        self.cursors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cursors.is_empty()
    }
}
```

Add `pub mod cursors;` to `src/mongo/mod.rs`.

- [ ] **Step 4: Migrate the session field**

In `src/mongo/proxy/session.rs`:
1. Replace the field: `cursors: crate::mongo::cursors::CursorRegistry,` (delete `lc_cursors: HashMap<i64, String>`). Initialize `cursors: crate::mongo::cursors::CursorRegistry::default(),` in `Session::new`. Remove the now-unused `use std::collections::HashMap;` if nothing else uses it.
2. In `filtered_reply_frame`, migrate the three arms to the registry, preserving M2 behavior exactly (kind = `ListCollections` on register):
   - listCollections register: `self.cursors.register(cid, crate::mongo::cursors::CursorEntry { db: db.to_string(), kind: crate::mongo::cursors::CursorKind::ListCollections });`
   - getMore lookup: `let Some(entry) = self.cursors.get(cid) else { return Ok(None); };` then use `entry.db.clone()` as `reg_db` — **but** only proceed to filter when `entry.kind == CursorKind::ListCollections` (Task 4 makes this gate load-bearing; for now every registered cursor is ListCollections, so behavior is unchanged). Keep the exhaustion unregister (`if reply_cursor_id == 0 { self.cursors.remove(cid) }`).
   - killCursors: `for id in ids { if let Some(v) = id.as_i64() { self.cursors.remove(v); } }` (unchanged semantics).

Update the field doc comment to describe the registry (drop the "listCollections only" framing — it's now a general registry that M3 fills).

- [ ] **Step 5: Verify**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: all green (M2 behavior preserved; the registry is a drop-in).

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "refactor: introduce CursorRegistry, migrate listCollections filtering onto it (no behavior change)"
```

---

### Task 2: Streaming-safe cursor.id extraction + always-on cursor registration

Register every nonzero `cursor.id` from a cursor-creating command's reply — find/aggregate/listIndexes as `Data`, listCollections as `ListCollections` — **independent of deny-collections**. The accounting layer the known-id policy (Task 3) reads.

**The streaming constraint that shapes this task:** a `find`/`aggregate` reply's `cursor.firstBatch` is the *result set*. Reading `cursor.id` with a full `parse_op_msg` (→ `bson::Document`) would materialize that batch into memory — a violation of the no-buffering rule and a needless copy of every row. Use `bson::RawDocument` (zero-copy, lazy): navigating to `cursor.id` reads only length prefixes and skips the batch array without allocating it. This is the M3 streaming-preservation mechanism.

**Files:**
- Modify: `src/mongo/documents.rs` (add `extract_cursor_id`), `src/mongo/proxy/session.rs`

**Interfaces:**
- Consumes: `cursors::{CursorRegistry, CursorEntry, CursorKind, cursor_kind_for}` (Task 1 + this task), `wire::Message`.
- Produces:
  - `pub fn documents::extract_cursor_id(reply: &wire::Message) -> Option<i64>` — the reply's `cursor.id` via a zero-copy `RawDocument` scan (never materializes `firstBatch`/`nextBatch`); `None` for an inline reply (no cursor), an unparseable body, or a non-i64 id.
  - `pub fn cursors::cursor_kind_for(command: &str) -> Option<CursorKind>` — the kind a cursor-creating command produces, else `None`.
  - Session helper `fn account_cursor(&mut self, command, db, reply)` registering the cursor after a relayed cursor-creating reply.

- [ ] **Step 1: Write the failing tests**

Add to `src/mongo/cursors.rs` (the `cursor_kind_for` helper + test):

```rust
/// The cursor kind a cursor-creating command produces, or None if the command
/// returns results inline (count/distinct/dbStats/collStats/listDatabases) or
/// merely continues one (getMore).
pub fn cursor_kind_for(command: &str) -> Option<CursorKind> {
    match command {
        "find" | "aggregate" | "listIndexes" => Some(CursorKind::Data),
        "listCollections" => Some(CursorKind::ListCollections),
        _ => None,
    }
}
```

```rust
    #[test]
    fn cursor_kind_mapping() {
        assert_eq!(cursor_kind_for("find"), Some(CursorKind::Data));
        assert_eq!(cursor_kind_for("aggregate"), Some(CursorKind::Data));
        assert_eq!(cursor_kind_for("listIndexes"), Some(CursorKind::Data));
        assert_eq!(cursor_kind_for("listCollections"), Some(CursorKind::ListCollections));
        assert_eq!(cursor_kind_for("count"), None);
        assert_eq!(cursor_kind_for("distinct"), None);
        assert_eq!(cursor_kind_for("getMore"), None);
        assert_eq!(cursor_kind_for("listDatabases"), None);
    }
```

Add to `src/mongo/documents.rs` a test for the streaming-safe extractor (build a real find-reply OP_MSG frame with a nonzero cursor.id and a firstBatch, and one with `cursor.id: 0`):

```rust
    #[test]
    fn extract_cursor_id_reads_without_materializing_batch() {
        use crate::mongo::wire::{build_op_msg, Message, OP_MSG};
        fn msg(frame: bytes::Bytes) -> Message {
            Message {
                request_id: i32::from_le_bytes(frame[4..8].try_into().unwrap()),
                response_to: i32::from_le_bytes(frame[8..12].try_into().unwrap()),
                op_code: i32::from_le_bytes(frame[12..16].try_into().unwrap()),
                frame,
            }
        }
        // A find reply: cursor.id nonzero, firstBatch present.
        let reply = doc! {
            "cursor": { "id": 4242i64, "ns": "app.users",
                        "firstBatch": [ {"_id": 1, "x": "a"}, {"_id": 2, "x": "b"} ] },
            "ok": 1.0,
        };
        assert_eq!(extract_cursor_id(&msg(build_op_msg(1, 0, &reply))), Some(4242));
        // Exhausted cursor.
        let done = doc! { "cursor": { "id": 0i64, "ns": "app.users", "nextBatch": [] }, "ok": 1.0 };
        assert_eq!(extract_cursor_id(&msg(build_op_msg(1, 0, &done))), Some(0));
        // Inline reply (no cursor) → None.
        let inline = doc! { "n": 5i32, "ok": 1.0 };
        assert_eq!(extract_cursor_id(&msg(build_op_msg(1, 0, &inline))), None);
        let _ = OP_MSG;
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::cursors::tests::cursor_kind_mapping mongo::documents`
Expected: COMPILE ERROR — `cursor_kind_for` / `extract_cursor_id` missing.

- [ ] **Step 3: Implement**

`cursor_kind_for` (shown above) in `src/mongo/cursors.rs`.

In `src/mongo/documents.rs`, add the streaming-safe extractor. It locates the OP_MSG kind-0 section doc slice, then uses `bson::RawDocument` to read `cursor.id` lazily:

```rust
use crate::mongo::wire::{Message, HEADER_LEN};

/// The reply's `cursor.id`, read WITHOUT materializing `firstBatch`/`nextBatch`
/// — a zero-copy `RawDocument` scan, so a large find/getMore result batch is
/// never buffered (the streaming rule). `None` for an inline reply (no cursor
/// subdocument), an unshallow-readable body, or a non-int64 id.
pub fn extract_cursor_id(reply: &Message) -> Option<i64> {
    let doc_bytes = op_msg_kind0_slice(reply)?;
    let raw = bson::RawDocument::from_bytes(doc_bytes).ok()?;
    let cursor = raw.get("cursor").ok().flatten()?.as_document().ok()?;
    cursor.get("id").ok().flatten()?.as_i64()
}

/// Returns the byte slice of the OP_MSG's kind-0 section document (the command
/// reply document), skipping flags and any optional checksum, WITHOUT parsing
/// it. `None` if the body is malformed or the first section is not kind 0.
fn op_msg_kind0_slice(reply: &Message) -> Option<&[u8]> {
    let body = reply.frame.get(HEADER_LEN..)?;
    if body.len() < 5 {
        return None;
    }
    // body = flags(4) + section-kind(1) + doc...  (agent-shieldr replies are built
    // with a single kind-0 section first; a checksum, if present, trails the
    // doc and is ignored by the RawDocument length prefix.)
    if body[4] != 0 {
        return None; // first section is not kind 0
    }
    let doc = &body[5..];
    if doc.len() < 4 {
        return None;
    }
    let dlen = i32::from_le_bytes(doc[..4].try_into().ok()?) as usize;
    if dlen < 5 || dlen > doc.len() {
        return None;
    }
    Some(&doc[..dlen])
}
```

API note for the implementer: the exact `bson::RawDocument` accessor names may differ across bson 2.x patch versions (`get` returning `RawResult<Option<RawBsonRef>>`; `.as_document()` / `.as_i64()` on `RawBsonRef`). Adjust the accessor chain to the pinned API — the invariant is *do not call `parse_op_msg`/`Document::from_reader` here* (that materializes the batch). Confirm `bson::RawDocument` is available in the pinned `bson = 2` (it is, since 2.0). If `HEADER_LEN` is not already `pub` in `wire.rs`, make it so.

In `src/mongo/proxy/session.rs`, add `account_cursor` and call it on the relay reply path, always (independent of deny), using the streaming-safe extractor — NEVER `parse_op_msg` for this:

```rust
/// Registers a cursor-creating reply's cursor id in the registry, always
/// (independent of deny-collections) so the getMore known-id policy can find
/// it. Uses the zero-copy extractor — a find/aggregate result batch is never
/// materialized here. getMore/killCursors lifecycle is handled at their call
/// sites (Tasks 3-4); other commands create no cursor.
fn account_cursor(&mut self, command: &str, db: &str, reply: &Message) {
    use crate::mongo::cursors::{cursor_kind_for, CursorEntry};
    if let Some(kind) = cursor_kind_for(command) {
        if let Some(cid) = crate::mongo::documents::extract_cursor_id(reply) {
            self.cursors.register(cid, CursorEntry { db: db.to_string(), kind });
        }
    }
}
```

Call it in `relay`, after the moreToCome-reply guard, before `filtered_reply_frame`:

```rust
    // Cursor accounting (always-on, streaming-safe): register a
    // cursor-creating reply's cursor id so the getMore known-id policy (and
    // M4 masking / M5 caps) can find it later. Reads only cursor.id via
    // RawDocument — the result batch is never buffered.
    self.account_cursor(command, db, &reply);
```

(`account_cursor` is a no-op for non-cursor-creating commands, so calling it unconditionally is fine and cheap.)

- [ ] **Step 4: Verify**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: green (registration is additive; Task 3 is the first reader of `Data` cursors).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: streaming-safe cursor.id extraction (RawDocument) + always-on cursor registration"
```

---

### Task 3: `getMore` known-id policy + cursor exhaustion tracking

The load-bearing control: a `getMore` whose cursor id is not in the registry is refused with a synthetic `CursorNotFound` **without touching the upstream** — the proxy never fetches data from a cursor it did not create through an approved command. A known `getMore` is relayed; when its reply reports the cursor exhausted (`cursor.id: 0`, read streaming-safe), the entry is unregistered.

**Files:**
- Modify: `src/mongo/proxy/session.rs`

**Interfaces:**
- Consumes: `cursors::CursorRegistry` (Task 1), `documents::extract_cursor_id` (Task 2).
- Produces: session-level `getMore` gating in `handle_op_msg`; a `refuse_unknown_cursor` helper; exhaustion-unregister in `relay`.

- [ ] **Step 1: Write the failing test**

The getMore refusal is driven over `tokio::io::duplex` like the M1 session tests. Add to `src/mongo/proxy/session.rs`'s tests module (it already has `one_exchange` from M1 — reuse it; it drives one client frame and returns the reply doc):

```rust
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
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::proxy::session::tests::getmore_on_unknown_cursor_is_refused_without_upstream`
Expected: FAIL — currently the getMore is relayed (tries to dial the unreachable upstream and errors), not refused with code 43.

- [ ] **Step 3: Implement**

In `src/mongo/proxy/session.rs` `handle_op_msg`, intercept `getMore` in the `AllowRelay` arm before `relay`:

```rust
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
```

Add the refusal helper (mirrors `reject` but with the CursorNotFound code/codeName and a `rejected` audit):

```rust
/// Synthesizes a CursorNotFound (43) reply for a getMore/killCursors on a
/// cursor the proxy never registered. No upstream contact. Audited as a
/// rejected statement so the attempt is on the record.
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
```

In `relay`, consolidate getMore exhaustion-unregister to a single site (streaming-safe via `extract_cursor_id`). **Ordering matters:** `filtered_reply_frame` needs the cursor entry present to decide filtering, so compute *which* id to unregister BEFORE the filter, and remove it AFTER the reply has been sent. Also **delete the M2 exhaustion-removal from `filtered_reply_frame`'s getMore branch** (Task 1 migrated it there; it now lives here so it covers Data cursors and every exit path uniformly).

Restructure the reply tail of `relay` so exactly one removal runs on every getMore path:

```rust
    self.account_cursor(command, db, &reply);

    // Determine (streaming-safe) whether this getMore exhausted its cursor —
    // but do NOT remove yet: filtered_reply_frame below still needs the entry
    // to decide listCollections filtering. Remove after the reply is sent.
    let exhausted_getmore_id: Option<i64> = if command == "getMore"
        && crate::mongo::documents::extract_cursor_id(&reply) == Some(0)
    {
        doc.get_i64("getMore").ok()
    } else {
        None
    };

    match self.filtered_reply_frame(command, db, doc, msg.request_id, &reply) {
        Ok(Some(frame)) => {
            self.writer.write_frame(&frame).await?;
            self.audit_statement(command, db, doc, RelayOutcome {
                decision, reason: None,
                duration_ms: started.elapsed().as_millis() as u64,
                forwarded: rewrite.as_ref(),
            });
        }
        Ok(None) => {
            self.writer.forward(&reply).await?;
            self.audit_statement(command, db, doc, RelayOutcome {
                decision, reason: None,
                duration_ms: started.elapsed().as_millis() as u64,
                forwarded: rewrite.as_ref(),
            });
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
```

This replaces the M2 two-exit structure (which early-returned from the filtered branch) with one that always reaches the post-send removal, preserving the single-audit invariant (exactly one `audit_statement` per non-error path; `audit_violation` + bail on error).

- [ ] **Step 4: Verify**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: green, including the new refusal test.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: getMore known-id policy (unknown cursor → CursorNotFound, no upstream) + exhaustion unregister"
```

---

### Task 4: `killCursors` reply reconciliation + deny-filter kind gate

Two M2-triaged fixes land here. (1) `killCursors` unregisters based on the server's reply (`cursorsKilled`) rather than blindly dropping the request ids — accurate registry hygiene. (2) A regression test locks the **kind-gate** the Task 1 migration already put in `filtered_reply_frame` (only a `ListCollections` cursor's batches are filtered), now that Task 2 makes `Data` cursors exist — proving a `find`/`aggregate` cursor's `getMore` result documents are never dropped (the M2 over-filter edge).

**Decision flagged for review (deviates from the spec's literal reading):** the spec's session table lists `getMore`/`killCursors` together as "proxy-known cursor ids only; unknown → CursorNotFound." This plan applies the strict known-id *refusal* to `getMore` only (Task 3), and relays `killCursors` (reconciling the registry from its reply) rather than refusing unknown ids. Rationale: `killCursors` returns no result data and can only affect the proxy's own upstream connection's cursors, so relaying is safe; a strict refusal risks breaking a driver's benign cleanup if the registry ever loses track, for no data-exposure gain (the load-bearing control is `getMore`, which fetches data). The reviewer should confirm this trade-off or send it back for the stricter form (filter the request's `cursors` array to known ids + synthesize the reply).

**Files:**
- Modify: `src/mongo/proxy/session.rs`

**Interfaces:**
- Consumes: `cursors::{CursorRegistry, CursorKind}`, `documents::filter_collections_batch` (M2), `parse_op_msg` (killCursors replies are small id-array docs — full parse is fine, no batch).

- [ ] **Step 1: Write the failing test**

Add to `src/mongo/proxy/session.rs` tests. First, confirm the kind gate: with a deny-list active and a **Data** cursor registered, a getMore whose reply's `nextBatch` contains a document with a `name` field equal to a denied collection is forwarded UNCHANGED (not filtered). This needs a scripted upstream; if the existing test harness only supports `one_exchange` without a live upstream, assert the gate at the `filtered_reply_frame` level via a direct unit call instead:

```rust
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
        session.cursors.register(77, crate::mongo::cursors::CursorEntry {
            db: "app".into(),
            kind: crate::mongo::cursors::CursorKind::Data,
        });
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
        assert!(out.is_none(), "a Data cursor getMore must be forwarded verbatim, not filtered");
    }
```

Add the small helpers this test needs to the tests module if absent: `test_shared_with_deny(audit, deny: Vec<String>)` (clone `test_shared` but set `settings.deny_tables` and build `deny`), and `message_from(frame: bytes::Bytes) -> Message` (the same `msg(...)` constructor used elsewhere). If `filtered_reply_frame` is private, the test is in the same module so it can call it.

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::proxy::session::tests::data_cursor_getmore_is_not_deny_filtered`
Expected: FAIL if the getMore branch of `filtered_reply_frame` does not check `entry.kind == ListCollections` (it would filter the Data cursor and return `Some`).

- [ ] **Step 3: Confirm the kind gate + implement killCursors reconciliation**

The kind gate is already in `filtered_reply_frame`'s getMore branch from Task 1's migration + Task 3's cleanup — confirm the branch looks like this (only a `ListCollections` cursor is filtered; a `Data` cursor returns `Ok(None)` = forward verbatim; no `self.cursors.remove` here — exhaustion lives in `relay` from Task 3):

```rust
            "getMore" => {
                let Ok(cid) = doc.get_i64("getMore") else {
                    return Ok(None);
                };
                let Some(entry) = self.cursors.get(cid) else {
                    return Ok(None);
                };
                if entry.kind != crate::mongo::cursors::CursorKind::ListCollections {
                    return Ok(None); // Data cursor batches are never deny-filtered
                }
                let reg_db = entry.db.clone();
                let parsed_reply = parse_op_msg(reply).map_err(|e| {
                    anyhow::anyhow!(
                        "tracked listCollections getMore reply parse failed with deny-collections active: {e}"
                    )
                })?;
                Ok(documents::filter_collections_batch(&parsed_reply.doc, &reg_db, &self.shared.deny)
                    .map(|filtered| build_op_msg(0, request_id, &filtered)))
            }
```

If the branch as inherited from Task 1 still has a `self.cursors.remove(cid)` or lacks the `entry.kind != ListCollections` gate, fix it to match the above (Task 3 owns exhaustion; the gate is load-bearing now that Data cursors exist).

For `killCursors`, replace the M2 "drop request ids" logic with reply-based reconciliation. `killCursors` is not deny-filtered, so `filtered_reply_frame` returns `Ok(None)` for it; do the registry reconciliation in `relay` after the reply instead (the reply is a small id-array doc — a full parse is fine). Add near the getMore-lifecycle block in `relay`:

```rust
    // killCursors registry reconciliation: drop the ids the SERVER reports as
    // actually killed (cursorsKilled), not the ids the client asked to kill —
    // a client can't force us to forget a cursor the server kept alive. The
    // reply is a small id-array document (no result batch), so a full parse is
    // fine here.
    if command == "killCursors" {
        if let Ok(parsed) = parse_op_msg(&reply) {
            if let Ok(killed) = parsed.doc.get_array("cursorsKilled") {
                for id in killed {
                    if let Some(v) = id.as_i64() {
                        self.cursors.remove(v);
                    }
                }
            }
        }
    }
```

Delete the M2 `"killCursors"` arm from `filtered_reply_frame` (its registry-removal is now reply-based in `relay`); the arm becomes unnecessary, so `filtered_reply_frame` falls to `_ => Ok(None)` for killCursors.

- [ ] **Step 4: Verify**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: green, including the kind-gate test.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: killCursors reply reconciliation + kind-gate deny-filter to listCollections cursors only"
```

---

### Task 5: `lsid`/`endSessions` confirmation, opcode/teardown audit hardening, explain `$db` fix

The remaining M3 surface + two carried minors. `lsid` (drivers attach an implicit logical session to every command) must pass through untouched and `endSessions` must relay — confirm with tests. Harden the teardown paths so `moreToCome`/`OP_COMPRESSED`/legacy-opcode/upstream-closed failures are **audited** (the carried M1 minor: some teardowns emit no audit event). Fix the M2 `explain` `$db`-propagation over-denial.

**Files:**
- Modify: `src/mongo/proxy/session.rs`, `src/mongo/classify.rs`, `tests/classifier_mongo.rs`

**Interfaces:**
- Consumes: existing session teardown paths, `classify_explain` (M2).
- Produces: audited teardowns; `lsid`/`endSessions` regression tests; correct `$db` for `explain` inner classification.

- [ ] **Step 1: Write the failing tests**

Classifier: `lsid` relays, `endSessions` relays, and `explain`'s inner command is deny-checked against the OUTER `$db`. Add to `tests/classifier_mongo.rs`:

```rust
#[test]
fn lsid_and_endsessions_relay() {
    // lsid is attached to every driver command; it must not be rejected.
    relayed(doc! {
        "find": "users",
        "lsid": {"id": bson::Binary { subtype: bson::spec::BinarySubtype::Uuid, bytes: vec![0u8; 16] }},
        "$db": "app",
    });
    relayed(doc! {"endSessions": [ {"id": bson::Binary { subtype: bson::spec::BinarySubtype::Uuid, bytes: vec![0u8; 16] }} ], "$db": "admin"});
}

#[test]
fn explain_inner_uses_outer_db_for_deny() {
    use agent_shieldr::rules::DenyTable;
    // A qualified rule app.payments must fire for explain{find: payments} $db: app.
    let deny = vec![DenyTable::parse("app.payments")];
    let r = rejected_deny(doc! {"explain": {"find": "payments"}, "$db": "app"}, &deny);
    assert!(r.contains("payments") || r.contains("deny"), "got: {r}");
    // …and must NOT fire in a different db.
    relayed_deny(doc! {"explain": {"find": "payments"}, "$db": "other"}, &deny);
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mongo lsid_and_endsessions_relay explain_inner_uses_outer_db_for_deny`
Expected: `lsid_and_endsessions_relay` likely passes already (confirm); `explain_inner_uses_outer_db_for_deny`'s second assertion FAILS — M2's `classify_explain` recurses with the inner doc which has no `$db`, so `denied_target` sees `db=""`, which matches the qualified rule in *every* db (over-denial): the `relayed_deny(... $db: "other")` case is wrongly rejected.

- [ ] **Step 3: Implement the explain `$db` fix**

In `src/mongo/classify.rs` `classify_explain`, propagate the outer command's `$db` into the inner document before recursing, so the inner command's deny-matching uses the real database:

```rust
fn classify_explain(doc: &Document, deny: &[DenyTable], timeout: Duration) -> Verdict {
    let Some(inner) = doc.get_document("explain").ok() else {
        return reject("explain", "explain requires an inner command document");
    };
    let Some(inner_name) = command_name(inner) else {
        return reject("explain", "explain inner command is empty");
    };
    match inner_name {
        "find" | "count" | "distinct" | "aggregate" => {
            // Propagate the outer $db so the inner command's deny-collection
            // matching uses the real database (an explain carries $db only at
            // the top level). Without this, the inner sees db="" which matches
            // every qualified rule — a fail-closed over-denial, fixed here.
            let mut inner_with_db = inner.clone();
            if let Ok(db) = doc.get_str("$db") {
                inner_with_db.insert("$db", db);
            }
            match classify(&inner_with_db, deny, timeout) {
                Verdict::AllowRelay { .. } => allow_bounded(doc, "explain", timeout),
                Verdict::Reject { reason, .. } => {
                    reject("explain", format!("explain inner command rejected: {reason}"))
                }
                Verdict::HandledByProxy { .. } => {
                    reject("explain", "explain inner command not explainable")
                }
            }
        }
        other => reject(
            "explain",
            format!("explain inner command {other:?} is not an explainable read command"),
        ),
    }
}
```

(The exact current shape of `classify_explain` may differ slightly — read it first and preserve its allow/reject wiring; the only change is cloning the inner doc and inserting the outer `$db` before the recursive `classify`.)

- [ ] **Step 4: Audit the un-audited teardowns**

In `src/mongo/proxy/session.rs`, find every `bail!` teardown in `run`/`handle_op_msg`/`relay` that is NOT preceded by an audit call and add an `audit_violation` first, so no fail-closed teardown is silent. Specifically the lazy-dial failure/timeout branches (they currently `bail!` after writing the client error but emit no audit) and the `upstream closed mid-command` branch:

```rust
                Ok(Err(e)) => {
                    self.audit_violation(&format!("upstream connection failed: {e:#}"));
                    let err = build_error_doc(6, "HostUnreachable",
                        &format!("agent-shieldr: upstream connection failed: {e:#}"));
                    self.writer.write_frame(&build_op_msg(0, msg.request_id, &err)).await?;
                    bail!(e.context("lazy upstream dial"));
                }
                Err(_elapsed) => {
                    self.audit_violation("upstream connection timed out");
                    let err = build_error_doc(6, "HostUnreachable",
                        "agent-shieldr: upstream connection timed out");
                    self.writer.write_frame(&build_op_msg(0, msg.request_id, &err)).await?;
                    bail!("lazy upstream dial: upstream connection timed out");
                }
```

and the mid-command close:

```rust
        let reply = match up.reader.next_message(up.max_message_len()).await? {
            Some(r) => r,
            None => {
                self.audit_violation("upstream closed mid-command");
                bail!("upstream closed mid-command");
            }
        };
```

(Confirm `audit_violation` exists — it does, used by the moreToCome-reply and OP_COMPRESSED paths. This makes teardown auditing uniform.)

- [ ] **Step 5: Verify**

Run: `cargo test --lib && cargo test --test classifier_mongo && just lint`
Expected: green.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "fix: propagate explain outer \$db to inner deny-check; audit all fail-closed teardowns; lsid/endSessions tests"
```

---

### Task 6: Integration tests + M3 gate sweep + docs

Prove the cursor & session surface end-to-end against real MongoDB 7.0 + 8.0, and update docs.

**Files:**
- Modify: `tests/integration_mongo.rs`, `DECISIONS.md` (M3 section), `README.md` (note cursor known-id policy), `CLAUDE.md` (mongo note)

**Interfaces:**
- Consumes: the M3 engine; the existing M1/M2 harness (`start_env`/`through_proxy`/`root_client`/`read_audit`).

- [ ] **Step 1: Add integration tests**

Add to `tests/integration_mongo.rs` (every test loops `for tag in TAGS`):

```rust
#[tokio::test]
async fn m3_multi_batch_reads_work_through_cursor_registry() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        let coll = client.database("app").collection::<mongodb::bson::Document>("users");
        // 250 seeded docs; batch_size 50 forces ≥4 getMore round-trips, each a
        // registry hit. If the known-id policy or registration were wrong, the
        // second batch's getMore would be refused with CursorNotFound.
        use futures_util::StreamExt;
        let mut cursor = coll.find(doc! {}).batch_size(50).await.expect("find");
        let mut n = 0;
        while let Some(d) = cursor.next().await { d.expect("doc"); n += 1; }
        assert_eq!(n, 250, "[{tag}] all docs via find + registry-tracked getMore");

        // An aggregate cursor paginates too.
        let mut agg = client.database("app")
            .collection::<mongodb::bson::Document>("users")
            .aggregate(vec![doc! {"$match": {}}])
            .batch_size(40)
            .await
            .expect("aggregate");
        let mut m = 0;
        while let Some(d) = agg.next().await { d.expect("doc"); m += 1; }
        assert_eq!(m, 250, "[{tag}] all docs via aggregate + getMore");
    }
}

#[tokio::test]
async fn m3_getmore_on_forged_cursor_is_refused() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        // A raw getMore for a cursor id the proxy never issued → CursorNotFound,
        // and (by construction) the proxy never asks the upstream.
        let err = client
            .database("app")
            .run_command(doc! {"getMore": 123456789i64, "collection": "users"})
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("agent-shieldr") || msg.contains("CursorNotFound") || msg.contains("not recognized"),
            "[{tag}] forged getMore must be refused, got: {msg}"
        );
    }
}

#[tokio::test]
async fn m3_deny_getmore_filters_only_listcollections_not_data() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.deny_tables = vec!["payments".into()]).await;
        // Seed many docs, one of which has a field literally named like a
        // denied collection, to prove Data cursor getMore batches are NOT
        // deny-filtered (the M2 over-filter edge stays fixed).
        let root = root_client(env.db_port).await;
        let docs: Vec<_> = (0..250)
            .map(|i| doc! {"i": i as i32, "name": if i == 200 { "payments" } else { "ok" }})
            .collect();
        root.database("app").collection::<mongodb::bson::Document>("things")
            .insert_many(docs).await.unwrap();
        let client = through_proxy(&env).await;
        use futures_util::StreamExt;
        let mut cursor = client.database("app")
            .collection::<mongodb::bson::Document>("things")
            .find(doc! {}).batch_size(50).await.expect("find");
        let mut n = 0;
        let mut saw_named_payments = false;
        while let Some(d) = cursor.next().await {
            let d = d.expect("doc");
            if d.get_str("name").ok() == Some("payments") { saw_named_payments = true; }
            n += 1;
        }
        assert_eq!(n, 250, "[{tag}] no Data doc dropped by deny-filtering");
        assert!(saw_named_payments, "[{tag}] the doc with name='payments' must survive (Data, not listCollections)");
    }
}
```

Add `use futures_util::StreamExt;` where needed (already a dev-dep).

- [ ] **Step 2: Run integration tests**

Run: `cargo test --test integration_mongo -- --test-threads=1`
Expected: all pass on both images (run in the foreground; iterate on any driver-API/assertion mismatch, never weakening a security assertion). If a genuine engine bug surfaces, report it rather than masking.

- [ ] **Step 3: Update docs**

Append to `DECISIONS.md` under a new `## MongoDB engine (M3)` heading:

```markdown
## MongoDB engine (M3)

- **Per-session cursor registry** (`src/mongo/cursors.rs`): every
  cursor-creating reply's nonzero `cursor.id` is registered with its `db` and
  `kind` (`Data` for find/aggregate/listIndexes, `ListCollections` for
  listCollections). Registration is always-on (independent of
  deny-collections) because the known-id policy applies to every session.
  One upstream connection serves one client, so ids are connection-scoped and
  the registry is authoritative. M4 adds a mask-context field; M5 adds a
  per-cursor row counter.
- **`getMore` known-id policy (load-bearing).** A `getMore` whose cursor id is
  not in the registry is refused with a synthetic `{ok:0, code:43,
  codeName:"CursorNotFound"}` **without contacting the upstream** — the proxy
  never fetches data from a cursor it did not create through an approved
  command (a forged/replayed/other-session id, or a cursor from a rejected
  query, cannot be continued). A known getMore is relayed; its cursor is
  unregistered when the reply reports exhaustion (`cursor.id: 0`).
- **`cursor.id` is read streaming-safe via `bson::RawDocument`** — a zero-copy
  lazy scan that never materializes `firstBatch`/`nextBatch`, so registration
  and exhaustion tracking do not buffer result batches (the no-buffering
  rule). Full `parse_op_msg` is used only for the small id-array `killCursors`
  reply and the deny-active listCollections *metadata* batches.
- **`killCursors` reconciles from the reply, not the request** — the registry
  drops the ids the server reports in `cursorsKilled`, not the ids the client
  asked to kill, so a client cannot make agent-shieldr forget a cursor the server
  kept alive. killCursors is relayed (killing returns no data and only affects
  the proxy's own connection); it is not subjected to the getMore known-id
  refusal.
- **Deny-collections getMore filtering is kind-gated** to `ListCollections`
  cursors only — a find/aggregate cursor's `getMore` result documents are
  never dropped even if a field value coincides with a denied collection name
  (fixes the M2 over-filter edge, now impossible since Task 2 registers those
  cursors as `Data`).
- **`explain` propagates the outer `$db` into its inner command** before
  deny-matching, fixing an M2 over-denial where a qualified deny rule
  (`app.payments`) wrongly fired for `explain{find: payments}` in *any*
  database.
- **All fail-closed teardowns are audited** — the lazy-dial failure/timeout
  and upstream-closed-mid-command paths now emit a `protocol_violation` before
  tearing down, so no silent teardown remains (carried M1 minor).
```

Update `README.md`'s MongoDB section to note the cursor known-id policy (a forged/unknown `getMore` is refused). Update `CLAUDE.md`'s `src/mongo/` note: add `cursors.rs` (per-session cursor registry + known-id policy) and keep `documents.rs` as the stateless reply-filter + streaming-safe cursor.id extractor.

- [ ] **Step 4: M3 gate**

Run the full mongo gate green:

```bash
just lint
cargo test --lib
cargo test --test classifier_mongo
cargo test --test integration_mongo -- --test-threads=1
```

Confirm against the spec's M3 gate: "driver (implicit sessions, batched cursors) passes the read path; unknown-cursor probes refused."

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "test: MongoDB M3 integration suite (multi-batch cursors, forged-getMore refusal, kind-gated filtering); docs"
```

---

## Execution notes

- Tasks 1-5 need no Docker; Task 6 needs Docker with `mongo:7.0` + `mongo:8.0` pre-pulled.
- Task order is strict: 1 (registry struct) → 2 (streaming-safe extraction + registration) → 3 (known-id policy) → 4 (killCursors reconcile + kind gate) → 5 (lsid/endSessions/teardown/explain) → 6 (integration). Each keeps `cargo test --lib && cargo test --test classifier_mongo` green.
- **The streaming rule is the sharpest constraint:** `cursor.id` extraction for registration/known-id MUST use `bson::RawDocument` (Task 2), never `parse_op_msg`, or a large find/aggregate first batch gets buffered. Any reviewer of Tasks 2-3 must confirm no `parse_op_msg`/`Document::from_reader` runs on a data-cursor reply's happy path.
- **Carried M1/M2 minors folded in here:** stale-cursor over-filter (fixed by kind-gating, Task 4); getMore.collection/cursor-id not checked (subsumed by the known-id policy, Task 3); killCursors ignoring cursorsKilled (Task 4); explain `$db` over-denial (Task 5); un-audited teardowns (Task 5). Record any that remain in the ledger for M4/M5.
- M4 (masking) starts only after the M3 gate passes; it adds a mask-context field to `CursorEntry` and reuses the `documents.rs` reply-rewrite + `RawDocument` machinery.
