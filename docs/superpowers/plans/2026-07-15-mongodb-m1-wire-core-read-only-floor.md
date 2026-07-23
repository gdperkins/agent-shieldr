# MongoDB Support — M1 (Wire Core + Read-Only Floor) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A MongoDB engine inside the agent-shieldr binary: an agent given `mongodb://127.0.0.1:6432/app` can run `find` queries (with `getMore` batching) against MongoDB 7.0/8.0, with writes blocked independently by a command allowlist (layer 1) and a startup-verified read-only upstream user (layer 2), every command audited.

**Architecture:** A new `src/mongo/` stack beside `src/pg/` and `src/mysql/`: OP_MSG framing with a deny-by-default flag/opcode policy (one OP_QUERY handshake carve-out), proxy-terminated `hello`, upstream SCRAM-SHA-256/SHA-1 auth over optional TLS, a minimal command allowlist with a recursive `$where`/`$function`/`$accumulator` deny-walk, and a privilege-verification preflight that refuses any write-capable upstream user. The data path relays raw frames; `bson` is a codec, never a client. `main.rs` dispatches on the `mongodb://` scheme.

**Tech Stack:** Rust, tokio, rustls (existing). New: `bson` (BSON codec), `crc32c` (OP_MSG checksum validation), `hmac`/`pbkdf2`/`md-5` (SCRAM primitives; `sha1`/`sha2`/`base64`/`stringprep` already in-tree). Dev-only: `mongodb` official driver as test client, testcontainers images `mongo:7.0` and `mongo:8.0`.

**Spec:** `docs/superpowers/specs/2026-07-15-mongodb-support-design.md` (M1 section; later milestones get their own plans as each gate passes).

## Global Constraints

- No SQL parser on this path at all — classification is a command-name allowlist over BSON. `pg_query` stays PostgreSQL-only; `sqlparser-rs` stays MySQL-only.
- `bson` is a codec, not a client. The official `mongodb` driver is a dev-dependency test client only — never on the data path (same rule as `tokio-postgres`/`mysql_async`).
- Data path streams raw frames; only proxy-answered replies (hello) and synthetic errors are proxy-built in M1. No buffering of result sets.
- No network calls other than to the upstream database. No telemetry. `mongodb+srv://` is rejected (no DNS dependency).
- Deny-by-default: ambiguous choices resolve to the more restrictive option and are recorded in DECISIONS.md.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` at every commit.
- Keep the full existing suite green at every commit: `just test` (Docker needed; `postgres:16-alpine` etc. pre-pulled; Task 9 also needs `docker pull mongo:7.0` and `docker pull mongo:8.0`).
- Conventional commits (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `chore:`). NEVER add AI/Claude attribution lines.
- Tested servers: MongoDB 7.0 (maxWireVersion 21) and 8.0 (maxWireVersion 25). Upstreams reporting maxWireVersion < 17 are refused; 17–20 get a "untested server" warning (DocumentDB-class targets).
- M1 scope fence: masking, deny-collections, result caps, `maxTimeMS` injection, the cursor registry, and the full command allowlist are **not** in M1. Where a v1 feature is absent, agent-shieldr must refuse or reject (fail closed), never silently skip (Task 1 refuses mask/deny-table config for the MongoDB engine; Tasks 3/8 reject unlisted commands).
- Protocol reference: https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/ — consult it rather than guessing; OP_MSG framing and SCRAM conversation mistakes are this milestone's highest-risk areas.

---

### Task 1: Engine detection in config (`mongodb://` URLs, tls/authSource options, M1 scope fences)

**Files:**
- Modify: `src/config.rs`
- Modify: `src/main.rs` (scheme string, temporary run/check arms)
- Modify: every `UpstreamConfig`/`Settings` literal the compiler flags (`tests/integration.rs`, `tests/pooler.rs`, `tests/supabase_engine.rs`, `tests/integration_mysql.rs`, `src/mysql/proxy/mod.rs` tests)

**Interfaces:**
- Consumes: existing `UpstreamConfig`, `SslMode`, `Settings`, `resolve()`, `parse_upstream_url`.
- Produces:
  - `Engine::MongoDb` variant on the existing `config::Engine` enum.
  - `UpstreamConfig.auth_database: Option<String>` (new field; `None` everywhere except MongoDB URLs carrying `?authSource=`; MongoDB auth defaults to the path database when `None`).
  - `pub fn config::parse_mongo_url(url: &str) -> Result<UpstreamConfig>` — default port **27017**; query params `tls=true|false` (alias `ssl=`) mapping to `SslMode::VerifyFull`/`SslMode::Disable` (default `Disable`); `authSource=<db>`; unknown query keys rejected.
  - `parse_upstream_url` dispatches `mongodb` → `parse_mongo_url`; `mongodb+srv` → actionable error.
  - `resolve()` fails closed for MongoDB + not-yet-implemented features: any `--mask` (M4) or `--deny-table` (M2) with a MongoDB upstream is a startup error naming the milestone; row caps log a warning (M5). The existing `--allow-copy-to` fence becomes engine-generic (`engine != Engine::Postgres`).

- [ ] **Step 1: Write the failing unit tests**

Append to the existing `#[cfg(test)] mod tests` in `src/config.rs`:

```rust
#[test]
fn mongo_url_basic() {
    let (engine, cfg) = parse_upstream_url("mongodb://shield:pw@db.internal:27018/app").unwrap();
    assert_eq!(engine, Engine::MongoDb);
    assert_eq!(cfg.host, "db.internal");
    assert_eq!(cfg.port, 27018);
    assert_eq!(cfg.user, "shield");
    assert_eq!(cfg.password, "pw");
    assert_eq!(cfg.database, "app");
    assert_eq!(cfg.auth_database, None);
    assert_eq!(cfg.sslmode, SslMode::Disable);
}

#[test]
fn mongo_url_default_port_tls_and_auth_source() {
    let (_, cfg) =
        parse_upstream_url("mongodb://u:p@h/app?tls=true&authSource=admin").unwrap();
    assert_eq!(cfg.port, 27017);
    assert_eq!(cfg.sslmode, SslMode::VerifyFull);
    assert_eq!(cfg.auth_database.as_deref(), Some("admin"));
    let (_, cfg) = parse_upstream_url("mongodb://u:p@h/app?ssl=false").unwrap();
    assert_eq!(cfg.sslmode, SslMode::Disable);
    assert!(parse_upstream_url("mongodb://u:p@h/app?tls=maybe").is_err());
}

#[test]
fn mongo_url_unknown_param_and_srv_rejected() {
    // deny-by-default: a typo'd option must fail loudly, not silently downgrade
    assert!(parse_upstream_url("mongodb://u:p@h/app?tlsInsecure=true").is_err());
    let err = parse_upstream_url("mongodb+srv://u:p@cluster0.x.mongodb.net/app")
        .unwrap_err()
        .to_string();
    assert!(err.contains("standard mongodb:// connection string"), "got: {err}");
}

#[test]
fn mongo_url_requires_database_and_percent_decodes() {
    assert!(parse_upstream_url("mongodb://u:p@h").is_err());
    let (_, cfg) = parse_upstream_url("mongodb://u:p%40ss@h/app").unwrap();
    assert_eq!(cfg.password, "p@ss");
}

#[test]
fn mongo_engine_m1_scope_fences() {
    let base = RunArgs {
        upstream: Some("mongodb://u:p@h/app".into()),
        ..RunArgs::default()
    };
    let mut with_mask = base.clone();
    with_mask.mask = vec!["users.email".into()];
    assert!(resolve(&with_mask).unwrap_err().to_string().contains("M4"));
    let mut with_deny = base.clone();
    with_deny.deny_table = vec!["payments".into()];
    assert!(resolve(&with_deny).unwrap_err().to_string().contains("M2"));
    let mut with_copy = base;
    with_copy.allow_copy_to = true;
    assert!(resolve(&with_copy).is_err());
}
```

If `RunArgs` does not implement `Clone`/`Default`, derive them (`#[derive(Clone, Default)]` alongside its existing derives) — check the struct first; the clap derives coexist with both.

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib config`
Expected: COMPILE ERROR — `Engine::MongoDb`, `auth_database`, `parse_mongo_url` not found.

- [ ] **Step 3: Implement**

In `src/config.rs`:

1. Add the variant (existing enum at ~line 196):

```rust
pub enum Engine {
    Postgres,
    MySql,
    MongoDb,
}
```

2. Add to `UpstreamConfig` (after `database`):

```rust
    /// MongoDB only: the database SCRAM authenticates against (`?authSource=`).
    /// `None` means the path database. Always `None` for PG/MySQL.
    pub auth_database: Option<String>,
```

3. `parse_mongo_url` mirrors `parse_mysql_url`'s structure (read it first — reuse its percent-decoding helper and host/port/db splitting). The distinct parts:

```rust
pub fn parse_mongo_url(url: &str) -> Result<UpstreamConfig> {
    // ... same scheme/userinfo/hostport/db/query split as parse_mysql_url ...
    // default port 27017; database segment required (it names the data db).
    let mut sslmode = SslMode::Disable;
    let mut auth_database = None;
    for (key, value) in query_pairs {
        match key.to_ascii_lowercase().as_str() {
            "tls" | "ssl" => {
                sslmode = match value.to_ascii_lowercase().as_str() {
                    "true" => SslMode::VerifyFull,
                    "false" => SslMode::Disable,
                    other => bail!(AgentShieldrError::InvalidUrl(format!(
                        "tls must be true or false, got {other:?}"
                    ))),
                }
            }
            "authsource" => auth_database = Some(value.to_string()),
            other => bail!(AgentShieldrError::InvalidUrl(format!(
                "unsupported mongodb URL parameter {other:?} (agent-shieldr supports tls/ssl and authSource)"
            ))),
        }
    }
    // ...
}
```

4. In `parse_upstream_url` (~line 587) add arms **before** the catch-all:

```rust
"mongodb" => Ok((Engine::MongoDb, parse_mongo_url(url)?)),
"mongodb+srv" => bail!(AgentShieldrError::InvalidUrl(
    "mongodb+srv:// (DNS seed lists) is not supported; use the standard \
     mongodb:// connection string (Atlas: Connect → Drivers → \
     'standard connection string')"
        .into()
)),
```

5. In `resolve()`: replace the `engine == Engine::MySql && allow_copy_to` check (~line 341) with `engine != Engine::Postgres && allow_copy_to` (same message), and add after it:

```rust
if engine == Engine::MongoDb {
    if !masks.is_empty() {
        bail!("field masking for MongoDB is not implemented yet (spec milestone M4); refusing to start rather than serve unmasked");
    }
    if !deny_tables.is_empty() {
        bail!("--deny-table for MongoDB is not implemented yet (spec milestone M2)");
    }
    tracing::warn!("MongoDB engine: result caps are not enforced yet (spec milestone M5)");
}
```

6. Add `auth_database: None,` to every `UpstreamConfig` literal the compiler flags (in `parse_pg_url`, `parse_mysql_url`, and the test files listed above — mechanical, no logic changes).

7. In `src/main.rs`: add `config::Engine::MongoDb => "mongodb"` to the `scheme` match, and temporary arms (replaced in Task 8):

```rust
// in run()'s engine match:
config::Engine::MongoDb => {
    anyhow::bail!("mongodb engine wiring lands later in this plan (Task 8)")
}
// in check()'s engine match:
config::Engine::MongoDb => {
    anyhow::bail!("mongodb check lands later in this plan (Task 8)")
}
```

- [ ] **Step 4: Verify**

Run: `cargo test --lib config && just lint && just test-unit`
Expected: new tests PASS, everything else green.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: engine detection for mongodb:// upstreams (tls/authSource, srv rejected, M1 fences)"
```

---

### Task 2: OP_MSG wire framing (`src/mongo/wire.rs`)

MongoDB framing: every message starts with a 16-byte header — `messageLength: i32 LE` (includes the header), `requestID: i32`, `responseTo: i32`, `opCode: i32`. OP_MSG (2013) body: `flagBits: u32 LE`, then sections (kind byte `0` = one BSON document; kind `1` = `size: i32` + cstring identifier + documents), then an optional CRC-32C checksum (4 bytes) when flag bit 0 is set. Flag bits: `checksumPresent` (bit 0), `moreToCome` (bit 1), `exhaustAllowed` (bit 16). Legacy OP_QUERY (2004) is parsed **only** to detect the drivers' initial `isMaster`/`hello` handshake; OP_REPLY (1) answers it. Reference: https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/

**Files:**
- Create: `src/mongo/mod.rs`, `src/mongo/wire.rs`
- Modify: `src/lib.rs` (add `pub mod mongo;`), `Cargo.toml` (add `bson`, `crc32c`)

**Interfaces:**
- Consumes: `bytes`, `tokio::io`, `bson::Document`.
- Produces (used by every later task):
  - `pub const OP_REPLY: i32 = 1; pub const OP_QUERY: i32 = 2004; pub const OP_COMPRESSED: i32 = 2012; pub const OP_MSG: i32 = 2013;`
  - `pub const HEADER_LEN: usize = 16;` `pub const DEFAULT_MAX_MESSAGE_LEN: usize = 48_000_000;` (the server-spec default for `maxMessageSizeBytes`; Task 4's snapshot supplies the real upstream value)
  - `pub const FLAG_CHECKSUM_PRESENT: u32 = 1; pub const FLAG_MORE_TO_COME: u32 = 1 << 1; pub const FLAG_EXHAUST_ALLOWED: u32 = 1 << 16;`
  - `#[derive(Debug, Clone)] pub struct Message { pub request_id: i32, pub response_to: i32, pub op_code: i32, pub frame: Bytes }` — `frame` is the **entire** message including header; `pub fn body(&self) -> &[u8]` returns `&frame[HEADER_LEN..]`.
  - `pub struct MessageReader<R> { pub fn new(R) -> Self; pub async fn next_message(&mut self, max_len: usize) -> Result<Option<Message>> }` — `Ok(None)` on clean EOF at a message boundary; errors on mid-message EOF, `messageLength < HEADER_LEN`, or `messageLength > max_len`.
  - `pub struct MessageWriter<W> { pub fn new(W) -> Self; pub async fn forward(&mut self, m: &Message) -> Result<()>; pub async fn write_frame(&mut self, frame: &[u8]) -> Result<()> }` — both write-then-flush; `forward` emits `m.frame` verbatim.
  - `#[derive(Debug)] pub struct ParsedOpMsg { pub flags: u32, pub doc: bson::Document, pub kind1_count: usize }`
  - `pub fn parse_op_msg(m: &Message) -> Result<ParsedOpMsg>` — validates the CRC-32C when `checksumPresent` (error on mismatch), parses the single kind-0 section into a `Document` (error on zero or multiple kind-0 sections), counts kind-1 sections without parsing them.
  - `pub fn sanitize_for_upstream(m: &Message) -> Result<Message>` — errors on `moreToCome` (fire-and-forget; a write-oriented mode); returns a frame with `exhaustAllowed` cleared and any checksum stripped (bit cleared, 4 trailing bytes dropped, `messageLength` fixed up). If nothing needs changing, returns a cheap clone of the original frame.
  - `pub fn parse_op_query_handshake(m: &Message) -> Result<Option<bson::Document>>` — `Some(query_doc)` iff the OP_QUERY targets a `*.$cmd` collection **and** its query document's first key is `hello`/`isMaster`/`ismaster`; `Ok(None)` for any other OP_QUERY (the caller rejects those); `Err` on malformed bodies.
  - `pub fn build_op_msg(request_id: i32, response_to: i32, doc: &bson::Document) -> Bytes` (flags 0, one kind-0 section, no checksum)
  - `pub fn build_op_reply(response_to: i32, doc: &bson::Document) -> Bytes` (responseFlags 8 /AwaitCapable/, cursorID 0, startingFrom 0, numberReturned 1)
  - `pub fn build_error_doc(code: i32, code_name: &str, errmsg: &str) -> bson::Document` — `{ok: 0.0, errmsg, code, codeName}`
  - `pub fn command_name(doc: &bson::Document) -> Option<&str>` — the first key, or `None` for an empty document.

- [ ] **Step 1: Add the dependencies**

`Cargo.toml` `[dependencies]`:

```toml
bson = "2"
crc32c = "0.6"
```

Run: `cargo build` — must compile (crates unused so far).

- [ ] **Step 2: Write the failing unit tests**

Create `src/mongo/mod.rs`:

```rust
//! The MongoDB engine. Spec:
//! docs/superpowers/specs/2026-07-15-mongodb-support-design.md
//! M1 scope: OP_MSG relay, proxy-terminated hello, minimal command allowlist
//! (find/getMore + protocol commands), SCRAM upstream auth, privilege-verified
//! read-only upstream user. No masking/deny-collections/result caps/cursor
//! registry yet — those are refused or rejected, never silently skipped.

pub mod wire;
```

Add `pub mod mongo;` to `src/lib.rs` (alphabetical, before `mysql`). Create `src/mongo/wire.rs` with only the tests module:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    /// Builds a raw OP_MSG frame by hand (independent of build_op_msg).
    fn raw_op_msg(request_id: i32, flags: u32, doc: &bson::Document, checksum: bool) -> Vec<u8> {
        let mut body = flags.to_le_bytes().to_vec();
        body.push(0); // section kind 0
        let mut docbytes = Vec::new();
        doc.to_writer(&mut docbytes).unwrap();
        body.extend_from_slice(&docbytes);
        let total = 16 + body.len() + if checksum { 4 } else { 0 };
        let mut frame = Vec::new();
        frame.extend_from_slice(&(total as i32).to_le_bytes());
        frame.extend_from_slice(&request_id.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes());
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&body);
        if checksum {
            let crc = crc32c::crc32c(&frame);
            frame.extend_from_slice(&crc.to_le_bytes());
        }
        frame
    }

    fn msg(frame: Vec<u8>) -> Message {
        Message {
            request_id: i32::from_le_bytes(frame[4..8].try_into().unwrap()),
            response_to: i32::from_le_bytes(frame[8..12].try_into().unwrap()),
            op_code: i32::from_le_bytes(frame[12..16].try_into().unwrap()),
            frame: frame.into(),
        }
    }

    #[tokio::test]
    async fn reads_messages_and_clean_eof() {
        let f1 = raw_op_msg(7, 0, &doc! {"ping": 1}, false);
        let f2 = raw_op_msg(8, 0, &doc! {"find": "users"}, false);
        let data = [f1.clone(), f2].concat();
        let mut r = MessageReader::new(&data[..]);
        let m = r.next_message(DEFAULT_MAX_MESSAGE_LEN).await.unwrap().unwrap();
        assert_eq!(m.request_id, 7);
        assert_eq!(m.op_code, OP_MSG);
        assert_eq!(m.frame.len(), f1.len());
        let m2 = r.next_message(DEFAULT_MAX_MESSAGE_LEN).await.unwrap().unwrap();
        assert_eq!(m2.request_id, 8);
        assert!(r.next_message(DEFAULT_MAX_MESSAGE_LEN).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn mid_message_eof_and_oversize_are_errors() {
        let mut data = raw_op_msg(1, 0, &doc! {"ping": 1}, false);
        data.truncate(20);
        let mut r = MessageReader::new(&data[..]);
        assert!(r.next_message(DEFAULT_MAX_MESSAGE_LEN).await.is_err());

        let data = raw_op_msg(1, 0, &doc! {"ping": 1}, false);
        let mut r = MessageReader::new(&data[..]);
        assert!(r.next_message(20).await.is_err(), "over max_len must be refused");
    }

    #[test]
    fn parses_kind0_section_and_validates_checksum() {
        let m = msg(raw_op_msg(1, FLAG_CHECKSUM_PRESENT, &doc! {"find": "users"}, true));
        let parsed = parse_op_msg(&m).unwrap();
        assert_eq!(command_name(&parsed.doc), Some("find"));
        assert_eq!(parsed.kind1_count, 0);

        // Corrupt the checksum → parse must fail.
        let mut bad = m.frame.to_vec();
        let n = bad.len();
        bad[n - 1] ^= 0xFF;
        assert!(parse_op_msg(&msg(bad)).is_err());
    }

    #[test]
    fn counts_kind1_sections() {
        // Hand-build: kind-0 {insert:"t"} + kind-1 "documents" with one doc.
        let mut body = 0u32.to_le_bytes().to_vec();
        body.push(0);
        doc! {"insert": "t"}.to_writer(&mut body).unwrap();
        let mut seq = Vec::new();
        doc! {"a": 1}.to_writer(&mut seq).unwrap();
        let sec1_size = 4 + "documents".len() + 1 + seq.len();
        body.push(1);
        body.extend_from_slice(&(sec1_size as i32).to_le_bytes());
        body.extend_from_slice(b"documents\0");
        body.extend_from_slice(&seq);
        let mut frame = ((16 + body.len()) as i32).to_le_bytes().to_vec();
        frame.extend_from_slice(&1i32.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes());
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&body);
        let parsed = parse_op_msg(&msg(frame)).unwrap();
        assert_eq!(parsed.kind1_count, 1);
    }

    #[test]
    fn sanitize_strips_exhaust_and_checksum_rejects_more_to_come() {
        let m = msg(raw_op_msg(
            5,
            FLAG_CHECKSUM_PRESENT | FLAG_EXHAUST_ALLOWED,
            &doc! {"find": "users"},
            true,
        ));
        let clean = sanitize_for_upstream(&m).unwrap();
        let parsed = parse_op_msg(&clean).unwrap();
        assert_eq!(parsed.flags & (FLAG_CHECKSUM_PRESENT | FLAG_EXHAUST_ALLOWED), 0);
        assert_eq!(clean.frame.len(), m.frame.len() - 4);
        // length prefix must match the new frame size
        assert_eq!(
            i32::from_le_bytes(clean.frame[..4].try_into().unwrap()) as usize,
            clean.frame.len()
        );
        assert_eq!(command_name(&parsed.doc), Some("find"));

        let mtc = msg(raw_op_msg(6, FLAG_MORE_TO_COME, &doc! {"insert": "t"}, false));
        assert!(sanitize_for_upstream(&mtc).is_err());

        // Untouched message passes through byte-identical.
        let plain = msg(raw_op_msg(7, 0, &doc! {"find": "users"}, false));
        assert_eq!(sanitize_for_upstream(&plain).unwrap().frame, plain.frame);
    }

    #[test]
    fn op_msg_and_op_reply_builders_round_trip() {
        let b = build_op_msg(3, 9, &doc! {"ok": 1.0});
        let m = msg(b.to_vec());
        assert_eq!(m.op_code, OP_MSG);
        assert_eq!(m.request_id, 3);
        assert_eq!(m.response_to, 9);
        let parsed = parse_op_msg(&m).unwrap();
        assert_eq!(parsed.doc.get_f64("ok").unwrap(), 1.0);

        let r = build_op_reply(41, &doc! {"ok": 1.0, "ismaster": true});
        assert_eq!(i32::from_le_bytes(r[12..16].try_into().unwrap()), OP_REPLY);
        assert_eq!(i32::from_le_bytes(r[8..12].try_into().unwrap()), 41);
        // body: flags(4) + cursorId(8) + startingFrom(4) + numberReturned(4) + doc
        assert_eq!(i32::from_le_bytes(r[32..36].try_into().unwrap()), 1); // numberReturned
        let doc = bson::Document::from_reader(&r[36..]).unwrap();
        assert!(doc.get_bool("ismaster").unwrap());
    }

    #[test]
    fn op_query_handshake_detection() {
        // Hand-build OP_QUERY: flags + cstring collection + skip + return + doc
        fn op_query(coll: &str, q: &bson::Document) -> Message {
            let mut body = 0i32.to_le_bytes().to_vec();
            body.extend_from_slice(coll.as_bytes());
            body.push(0);
            body.extend_from_slice(&0i32.to_le_bytes());
            body.extend_from_slice(&(-1i32).to_le_bytes());
            q.to_writer(&mut body).unwrap();
            let mut frame = ((16 + body.len()) as i32).to_le_bytes().to_vec();
            frame.extend_from_slice(&11i32.to_le_bytes());
            frame.extend_from_slice(&0i32.to_le_bytes());
            frame.extend_from_slice(&OP_QUERY.to_le_bytes());
            frame.extend_from_slice(&body);
            msg(frame)
        }
        let hs = op_query("admin.$cmd", &doc! {"isMaster": 1, "helloOk": true});
        let q = parse_op_query_handshake(&hs).unwrap().unwrap();
        assert!(q.get_bool("helloOk").unwrap_or(false));

        assert!(parse_op_query_handshake(&op_query("admin.$cmd", &doc! {"hello": 1}))
            .unwrap()
            .is_some());
        // Non-handshake OP_QUERY forms are None (caller rejects).
        assert!(parse_op_query_handshake(&op_query("app.users", &doc! {"a": 1}))
            .unwrap()
            .is_none());
        assert!(parse_op_query_handshake(&op_query("admin.$cmd", &doc! {"find": "x"}))
            .unwrap()
            .is_none());
    }

    #[test]
    fn error_doc_shape() {
        let d = build_error_doc(13, "Unauthorized", "agent-shieldr: not permitted");
        assert_eq!(d.get_f64("ok").unwrap(), 0.0);
        assert_eq!(d.get_i32("code").unwrap(), 13);
        assert_eq!(d.get_str("codeName").unwrap(), "Unauthorized");
        assert!(d.get_str("errmsg").unwrap().contains("agent-shieldr"));
        assert_eq!(command_name(&doc! {}), None);
    }
}
```

- [ ] **Step 3: Run to verify failure**

Run: `cargo test --lib mongo::wire`
Expected: COMPILE ERROR — none of the items exist.

- [ ] **Step 4: Implement**

Above the tests module in `src/mongo/wire.rs`:

```rust
//! MongoDB wire framing. Every message: 16-byte header (length incl. header,
//! requestID, responseTo, opCode; all i32 LE) + body. agent-shieldr speaks OP_MSG
//! only, with one carve-out: client-side OP_QUERY carrying the drivers'
//! initial isMaster/hello handshake (answered with OP_REPLY) — the MongoDB
//! 5.1+ server posture. OP_COMPRESSED and every other legacy opcode are
//! refused by the session. The relay path forwards frames verbatim
//! (`MessageWriter::forward`); parsing is only for messages agent-shieldr itself
//! must read — client commands and proxy-built replies.

use anyhow::{bail, Context, Result};
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const OP_REPLY: i32 = 1;
pub const OP_QUERY: i32 = 2004;
pub const OP_COMPRESSED: i32 = 2012;
pub const OP_MSG: i32 = 2013;

pub const HEADER_LEN: usize = 16;
/// Server-spec default for maxMessageSizeBytes; the preflight snapshot
/// (Task 4) supplies the upstream's real advertised value.
pub const DEFAULT_MAX_MESSAGE_LEN: usize = 48_000_000;

pub const FLAG_CHECKSUM_PRESENT: u32 = 1;
pub const FLAG_MORE_TO_COME: u32 = 1 << 1;
pub const FLAG_EXHAUST_ALLOWED: u32 = 1 << 16;

#[derive(Debug, Clone)]
pub struct Message {
    pub request_id: i32,
    pub response_to: i32,
    pub op_code: i32,
    /// The entire message, header included — forwarded verbatim on relay.
    pub frame: Bytes,
}

impl Message {
    pub fn body(&self) -> &[u8] {
        &self.frame[HEADER_LEN..]
    }
}

pub struct MessageReader<R> {
    inner: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> MessageReader<R> {
    pub fn new(inner: R) -> MessageReader<R> {
        MessageReader { inner, buf: BytesMut::with_capacity(16 * 1024) }
    }

    /// Next wire message. `Ok(None)` on clean EOF at a message boundary.
    /// Refuses frames over `max_len` (deny-by-default size cap).
    pub async fn next_message(&mut self, max_len: usize) -> Result<Option<Message>> {
        loop {
            if self.buf.len() >= 4 {
                let len = i32::from_le_bytes(self.buf[..4].try_into().unwrap());
                if (len as usize) < HEADER_LEN || len < 0 {
                    bail!("malformed message length {len}");
                }
                let len = len as usize;
                if len > max_len {
                    bail!("message of {len} bytes exceeds the {max_len}-byte limit");
                }
                if self.buf.len() >= len {
                    let frame = self.buf.split_to(len).freeze();
                    return Ok(Some(Message {
                        request_id: i32::from_le_bytes(frame[4..8].try_into().unwrap()),
                        response_to: i32::from_le_bytes(frame[8..12].try_into().unwrap()),
                        op_code: i32::from_le_bytes(frame[12..16].try_into().unwrap()),
                        frame,
                    }));
                }
            }
            let n = self.inner.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!("connection closed mid-message");
            }
        }
    }
}

pub struct MessageWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> MessageWriter<W> {
    pub fn new(inner: W) -> MessageWriter<W> {
        MessageWriter { inner }
    }

    /// Relays a message verbatim.
    pub async fn forward(&mut self, m: &Message) -> Result<()> {
        self.write_frame(&m.frame).await
    }

    pub async fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        self.inner.write_all(frame).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct ParsedOpMsg {
    pub flags: u32,
    pub doc: bson::Document,
    pub kind1_count: usize,
}

/// Parses an OP_MSG body: exactly one kind-0 section (the command document),
/// counting kind-1 document sequences without decoding them. Validates the
/// CRC-32C trailer when `checksumPresent` is set (mismatch = error).
pub fn parse_op_msg(m: &Message) -> Result<ParsedOpMsg> {
    let body = m.body();
    if body.len() < 4 {
        bail!("OP_MSG body truncated");
    }
    let flags = u32::from_le_bytes(body[..4].try_into().unwrap());
    let mut sections = &body[4..];
    if flags & FLAG_CHECKSUM_PRESENT != 0 {
        if sections.len() < 4 {
            bail!("OP_MSG checksum flag set but no checksum present");
        }
        let (payload, trailer) = m.frame.split_at(m.frame.len() - 4);
        let want = u32::from_le_bytes(trailer.try_into().unwrap());
        let got = crc32c::crc32c(payload);
        if want != got {
            bail!("OP_MSG checksum mismatch (got {got:#x}, want {want:#x})");
        }
        sections = &sections[..sections.len() - 4];
    }
    let mut doc: Option<bson::Document> = None;
    let mut kind1_count = 0usize;
    while !sections.is_empty() {
        let kind = sections[0];
        sections = &sections[1..];
        match kind {
            0 => {
                if sections.len() < 4 {
                    bail!("kind-0 section truncated");
                }
                let dlen = i32::from_le_bytes(sections[..4].try_into().unwrap()) as usize;
                if dlen < 5 || dlen > sections.len() {
                    bail!("kind-0 section document length {dlen} out of bounds");
                }
                let d = bson::Document::from_reader(&sections[..dlen])
                    .context("parsing OP_MSG command document")?;
                if doc.replace(d).is_some() {
                    bail!("OP_MSG carries more than one kind-0 section");
                }
                sections = &sections[dlen..];
            }
            1 => {
                if sections.len() < 4 {
                    bail!("kind-1 section truncated");
                }
                let slen = i32::from_le_bytes(sections[..4].try_into().unwrap()) as usize;
                if slen < 4 || slen > sections.len() {
                    bail!("kind-1 section length {slen} out of bounds");
                }
                kind1_count += 1;
                sections = &sections[slen..];
            }
            other => bail!("unknown OP_MSG section kind {other}"),
        }
    }
    let doc = doc.ok_or_else(|| anyhow::anyhow!("OP_MSG has no kind-0 section"))?;
    Ok(ParsedOpMsg { flags, doc, kind1_count })
}

/// Prepares a client OP_MSG for upstream relay, deny-by-default:
/// - `moreToCome` (fire-and-forget, no reply — a write-oriented mode) → error;
/// - `exhaustAllowed` is cleared so the relay stays strictly request-response;
/// - a validated checksum is stripped (agent-shieldr may rewrite frames in later
///   milestones and never negotiates checksums upstream).
pub fn sanitize_for_upstream(m: &Message) -> Result<Message> {
    let body = m.body();
    if body.len() < 4 {
        bail!("OP_MSG body truncated");
    }
    let flags = u32::from_le_bytes(body[..4].try_into().unwrap());
    if flags & FLAG_MORE_TO_COME != 0 {
        bail!("moreToCome (fire-and-forget) requests are not permitted");
    }
    if flags & (FLAG_CHECKSUM_PRESENT | FLAG_EXHAUST_ALLOWED) == 0 {
        return Ok(m.clone());
    }
    // Checksum was validated by parse_op_msg (the session parses before it
    // sanitizes); rebuild the frame without it and with the flags cleared.
    let new_flags = flags & !(FLAG_CHECKSUM_PRESENT | FLAG_EXHAUST_ALLOWED);
    let strip = if flags & FLAG_CHECKSUM_PRESENT != 0 { 4 } else { 0 };
    let mut frame = BytesMut::from(&m.frame[..m.frame.len() - strip]);
    let new_len = frame.len() as i32;
    frame[..4].copy_from_slice(&new_len.to_le_bytes());
    frame[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&new_flags.to_le_bytes());
    Ok(Message { frame: frame.freeze(), ..*m })
}

/// The one legacy carve-out: OP_QUERY on a `*.$cmd` collection whose query's
/// first key is a handshake command. Everything else returns `Ok(None)` and
/// the session refuses it.
pub fn parse_op_query_handshake(m: &Message) -> Result<Option<bson::Document>> {
    if m.op_code != OP_QUERY {
        bail!("not an OP_QUERY");
    }
    let body = m.body();
    if body.len() < 4 {
        bail!("OP_QUERY body truncated");
    }
    let rest = &body[4..]; // skip flags
    let nul = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow::anyhow!("OP_QUERY collection name unterminated"))?;
    let coll = std::str::from_utf8(&rest[..nul]).context("OP_QUERY collection name")?;
    let rest = &rest[nul + 1..];
    if rest.len() < 8 + 5 {
        bail!("OP_QUERY body truncated after collection name");
    }
    if !coll.ends_with(".$cmd") {
        return Ok(None);
    }
    let doc = bson::Document::from_reader(&rest[8..]).context("OP_QUERY query document")?;
    match command_name(&doc) {
        Some("hello") | Some("isMaster") | Some("ismaster") => Ok(Some(doc)),
        _ => Ok(None),
    }
}

pub fn build_op_msg(request_id: i32, response_to: i32, doc: &bson::Document) -> Bytes {
    let mut docbytes = Vec::new();
    doc.to_writer(&mut docbytes).expect("BSON serialization cannot fail in-memory");
    let len = HEADER_LEN + 4 + 1 + docbytes.len();
    let mut frame = BytesMut::with_capacity(len);
    frame.extend_from_slice(&(len as i32).to_le_bytes());
    frame.extend_from_slice(&request_id.to_le_bytes());
    frame.extend_from_slice(&response_to.to_le_bytes());
    frame.extend_from_slice(&OP_MSG.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes()); // flags
    frame.extend_from_slice(&[0]); // section kind 0
    frame.extend_from_slice(&docbytes);
    frame.freeze()
}

/// OP_REPLY answering the legacy OP_QUERY handshake. responseFlags 8
/// (AwaitCapable, what real servers set), cursorID 0, one document.
pub fn build_op_reply(response_to: i32, doc: &bson::Document) -> Bytes {
    let mut docbytes = Vec::new();
    doc.to_writer(&mut docbytes).expect("BSON serialization cannot fail in-memory");
    let len = HEADER_LEN + 4 + 8 + 4 + 4 + docbytes.len();
    let mut frame = BytesMut::with_capacity(len);
    frame.extend_from_slice(&(len as i32).to_le_bytes());
    frame.extend_from_slice(&0i32.to_le_bytes()); // requestID (proxy-built)
    frame.extend_from_slice(&response_to.to_le_bytes());
    frame.extend_from_slice(&OP_REPLY.to_le_bytes());
    frame.extend_from_slice(&8i32.to_le_bytes()); // responseFlags: AwaitCapable
    frame.extend_from_slice(&0i64.to_le_bytes()); // cursorID
    frame.extend_from_slice(&0i32.to_le_bytes()); // startingFrom
    frame.extend_from_slice(&1i32.to_le_bytes()); // numberReturned
    frame.extend_from_slice(&docbytes);
    frame.freeze()
}

/// Well-formed command error, the shape drivers surface cleanly.
pub fn build_error_doc(code: i32, code_name: &str, errmsg: &str) -> bson::Document {
    bson::doc! { "ok": 0.0, "errmsg": errmsg, "code": code, "codeName": code_name }
}

/// A command document's name is its first key.
pub fn command_name(doc: &bson::Document) -> Option<&str> {
    doc.keys().next().map(|k| k.as_str())
}
```

- [ ] **Step 5: Run tests**

Run: `cargo test --lib mongo::wire && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: MongoDB OP_MSG wire framing (reader/writer, checksum, sanitize, handshake carve-out)"
```

---

### Task 3: M1 classifier (`src/mongo/classify.rs`)

M1 allowlist: `hello`/`isMaster`/`ismaster` (answered by the proxy, never relayed); `ping`, `buildInfo`/`buildinfo`, `find`, `getMore`, `endSessions` (relayed). Everything else — every write/DDL/admin command and every unknown command name — is rejected. Even in M1, three fail-closed walks apply to every command: the recursive `$where`/`$function`/`$accumulator` deny-walk (find is allowed, so JavaScript escape hatches must already be shut), transaction-field rejection (`txnNumber`/`startTransaction`), and tailable-cursor rejection. M2 widens the allowlist to spec parity; rejections today are false-restrictive, never permissive.

**Files:**
- Create: `src/mongo/classify.rs`, `tests/classifier_mongo.rs`
- Modify: `src/mongo/mod.rs` (`pub mod classify;`), `justfile` (add the suite to `test-unit`), `DECISIONS.md`

**Interfaces:**
- Consumes: `bson::Document`, `wire::command_name`.
- Produces:
  - `#[derive(Debug)] pub enum classify::Verdict { HandledByProxy { command: &'static str }, AllowRelay { command: &'static str }, Reject { command: String, reason: String } }`
  - `pub fn classify::classify(doc: &bson::Document) -> Verdict`
  - Task 7's session calls `classify` for every OP_MSG command; audit uses `command`/`reason` strings.

- [ ] **Step 1: Write the failing tests**

Create `tests/classifier_mongo.rs`:

```rust
//! MongoDB classifier unit tests — no Docker required. M1 scope: minimal
//! allowlist; M2 extends this file to the full spec matrix.

use bson::doc;
use agent_shieldr::mongo::classify::{classify, Verdict};

fn relayed(d: bson::Document) {
    match classify(&d) {
        Verdict::AllowRelay { .. } => {}
        other => panic!("expected relay for {d:?}, got {other:?}"),
    }
}

fn proxy_handled(d: bson::Document) {
    match classify(&d) {
        Verdict::HandledByProxy { .. } => {}
        other => panic!("expected proxy-handled for {d:?}, got {other:?}"),
    }
}

fn rejected(d: bson::Document) -> String {
    match classify(&d) {
        Verdict::Reject { reason, .. } => reason,
        other => panic!("expected reject for {d:?}, got {other:?}"),
    }
}

#[test]
fn m1_allowlist() {
    proxy_handled(doc! {"hello": 1});
    proxy_handled(doc! {"isMaster": 1});
    proxy_handled(doc! {"ismaster": 1, "helloOk": true});
    relayed(doc! {"ping": 1});
    relayed(doc! {"buildInfo": 1});
    relayed(doc! {"buildinfo": 1});
    relayed(doc! {"find": "users", "filter": {"a": 1}, "$db": "app"});
    relayed(doc! {"getMore": 42i64, "collection": "users", "$db": "app"});
    relayed(doc! {"endSessions": [], "$db": "admin"});
}

#[test]
fn writes_ddl_admin_and_unknown_rejected() {
    for d in [
        doc! {"insert": "users", "$db": "app"},
        doc! {"update": "users", "$db": "app"},
        doc! {"delete": "users", "$db": "app"},
        doc! {"findAndModify": "users", "$db": "app"},
        doc! {"create": "t", "$db": "app"},
        doc! {"drop": "users", "$db": "app"},
        doc! {"dropDatabase": 1, "$db": "app"},
        doc! {"createIndexes": "users", "$db": "app"},
        doc! {"renameCollection": "app.a", "$db": "admin"},
        doc! {"mapReduce": "users", "$db": "app"},
        doc! {"killOp": 1, "op": 1234, "$db": "admin"},
        doc! {"shutdown": 1, "$db": "admin"},
        doc! {"createUser": "eve", "$db": "admin"},
        doc! {"setParameter": 1, "$db": "admin"},
        doc! {"saslStart": 1, "$db": "admin"}, // client auth never reaches upstream
        doc! {"someFutureCommand": 1},          // unknown → fail closed
        doc! {},                                 // empty → fail closed
    ] {
        rejected(d);
    }
}

#[test]
fn m2_scope_commands_rejected_for_now() {
    // Legitimate reads M2 will allow — M1 rejects (fail closed).
    for d in [
        doc! {"aggregate": "users", "pipeline": [], "cursor": {}, "$db": "app"},
        doc! {"count": "users", "$db": "app"},
        doc! {"distinct": "users", "key": "a", "$db": "app"},
        doc! {"listCollections": 1, "$db": "app"},
        doc! {"listIndexes": "users", "$db": "app"},
        doc! {"listDatabases": 1, "$db": "admin"},
        doc! {"explain": {"find": "users"}, "$db": "app"},
        doc! {"dbStats": 1, "$db": "app"},
        doc! {"collStats": "users", "$db": "app"},
        doc! {"killCursors": "users", "cursors": [42i64], "$db": "app"},
    ] {
        rejected(d);
    }
}

#[test]
fn javascript_escape_hatches_rejected_at_any_depth() {
    let r = rejected(doc! {"find": "users", "filter": {"$where": "true"}, "$db": "app"});
    assert!(r.contains("$where"), "got: {r}");
    rejected(doc! {"find": "u", "filter": {"a": {"$in": [1]}, "$or": [{"b": {"$where": "1"}}]}});
    rejected(doc! {"find": "u", "projection": {"x": {"$function": {"body": "f", "args": [], "lang": "js"}}}});
    rejected(doc! {"find": "u", "filter": {"deep": {"deeper": [{"deepest": {"$accumulator": {}}}]}}});
    // The walk applies to every command, including proxy-handled ones.
    rejected(doc! {"hello": 1, "weird": {"$where": "true"}});
}

#[test]
fn transaction_and_tailable_surfaces_rejected() {
    let r = rejected(doc! {"find": "users", "txnNumber": 1i64, "$db": "app"});
    assert!(r.contains("transaction"), "got: {r}");
    rejected(doc! {"find": "users", "startTransaction": true, "lsid": {"id": 1}, "$db": "app"});
    rejected(doc! {"find": "oplog.rs", "tailable": true, "$db": "local"});
    rejected(doc! {"find": "oplog.rs", "tailable": true, "awaitData": true, "$db": "local"});
    // lsid alone is fine — drivers attach implicit sessions to everything.
    relayed(doc! {"find": "users", "lsid": {"id": bson::Binary { subtype: bson::spec::BinarySubtype::Uuid, bytes: vec![0; 16] }}, "$db": "app"});
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --test classifier_mongo`
Expected: COMPILE ERROR — `agent_shieldr::mongo::classify` does not exist.

- [ ] **Step 3: Implement**

Create `src/mongo/classify.rs` (add `pub mod classify;` to `src/mongo/mod.rs`):

```rust
//! Layer-1 command classification for the MongoDB engine (M1: minimal
//! allowlist). No parser dependency: the command is the first key of the
//! OP_MSG kind-0 document, matched against an allowlist; unknown or future
//! command names fail closed. Three walks apply to every command even in M1:
//! server-side-JavaScript operators ($where/$function/$accumulator) are
//! rejected at any nesting depth, transaction fields (txnNumber/
//! startTransaction) are rejected, and tailable cursors are rejected.

use crate::mongo::wire::command_name;
use bson::{Bson, Document};

#[derive(Debug)]
pub enum Verdict {
    /// hello/isMaster: answered from the preflight snapshot, never relayed.
    HandledByProxy { command: &'static str },
    AllowRelay { command: &'static str },
    Reject { command: String, reason: String },
}

fn reject(command: &str, reason: impl Into<String>) -> Verdict {
    Verdict::Reject { command: command.to_string(), reason: reason.into() }
}

/// M1 relay allowlist. M2 widens this to the spec's full command surface.
const RELAY: &[(&str, &str)] = &[
    ("ping", "ping"),
    ("buildInfo", "buildInfo"),
    ("buildinfo", "buildInfo"),
    ("find", "find"),
    ("getMore", "getMore"),
    ("endSessions", "endSessions"),
];

pub fn classify(doc: &Document) -> Verdict {
    let Some(name) = command_name(doc) else {
        return reject("(empty)", "empty command document");
    };
    if let Some(reason) = forbidden_operator(doc) {
        return reject(name, reason);
    }
    if doc.contains_key("txnNumber") || doc.contains_key("startTransaction") {
        return reject(name, "multi-document transactions are not permitted");
    }
    match name {
        "hello" | "isMaster" | "ismaster" => {
            return Verdict::HandledByProxy { command: "hello" }
        }
        _ => {}
    }
    if name == "find"
        && (doc.get_bool("tailable").unwrap_or(false)
            || doc.get_bool("awaitData").unwrap_or(false))
    {
        return reject(name, "tailable/awaitData cursors are not permitted");
    }
    match RELAY.iter().find(|(n, _)| *n == name) {
        Some((_, canonical)) => Verdict::AllowRelay { command: canonical },
        None => reject(
            name,
            format!("command {name:?} is not permitted (M1 allows find/getMore and protocol commands only)"),
        ),
    }
}

/// Recursive deny-walk over every key at every depth: server-side JavaScript
/// operators are rejected wherever they appear (the exhaustive-walk lesson
/// from the PG engine, applied to BSON).
fn forbidden_operator(doc: &Document) -> Option<String> {
    for (key, value) in doc {
        if matches!(key.as_str(), "$where" | "$function" | "$accumulator") {
            return Some(format!("{key} (server-side JavaScript) is not permitted"));
        }
        if let Some(r) = forbidden_in_value(value) {
            return Some(r);
        }
    }
    None
}

fn forbidden_in_value(value: &Bson) -> Option<String> {
    match value {
        Bson::Document(d) => forbidden_operator(d),
        Bson::Array(items) => items.iter().find_map(forbidden_in_value),
        _ => None,
    }
}
```

Append to `DECISIONS.md` under a new `## MongoDB engine (M1)` heading:

```markdown
## MongoDB engine (M1)

- **Classification is a command-name allowlist over BSON — no parser
  dependency.** The command is the first key of the OP_MSG kind-0 document;
  unknown or future command names reject (fail closed). The `bson` crate is
  the codec (the `postgres-protocol`/`mysql_common` analog — not a client);
  the data path relays raw frames. (Spec: 2026-07-15 design, Decisions §4.)
- **The JavaScript deny-walk, transaction-field rejection, and tailable
  rejection ship in M1**, not M2: `find` is allowed in M1, and `$where` in a
  find filter is a server-side JavaScript escape hatch — the classifier walks
  every key at every depth of every command document before allowing it.
- **M1 allowlist is find/getMore + protocol commands** (hello/isMaster
  proxy-answered; ping/buildInfo/endSessions relayed). aggregate, count,
  distinct, listCollections/listIndexes/listDatabases, explain, dbStats,
  collStats, killCursors arrive with the full allowlist in M2; until then
  they are rejected (false-restrictive by design).
```

- [ ] **Step 4: Run tests**

Run: `cargo test --test classifier_mongo && just lint`
Expected: PASS. Update the `justfile` `test-unit` recipe:

```make
test-unit:
    cargo test --lib
    cargo test --test classifier
    cargo test --test classifier_mysql
    cargo test --test classifier_mongo
```

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: minimal MongoDB command classifier (allowlist + JS deny-walk, no parser dependency)"
```

---

### Task 4: SCRAM authentication core (`src/mongo/scram.rs`)

RFC 5802 SCRAM client, both mechanisms MongoDB supports: SCRAM-SHA-256 (4.0+ default; password is SASLprepped) and SCRAM-SHA-1 (all DocumentDB supports; MongoDB derives the SCRAM password as `md5("{user}:mongo:{password}")` hex — a MongoDB-specific credential rule). No channel binding (gs2 header `n,,` — MongoDB does not use it). This task is pure computation with RFC test vectors; the wire conversation (saslStart/saslContinue) is Task 5's `upstream.rs`.

**Files:**
- Create: `src/mongo/scram.rs`
- Modify: `src/mongo/mod.rs` (`pub mod scram;`), `Cargo.toml`, `DECISIONS.md`

**Interfaces:**
- Consumes: `hmac`, `pbkdf2`, `sha1`, `sha2`, `md-5`, `base64`, `stringprep`, `rand`.
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum scram::Mechanism { Sha1, Sha256 }` with `pub fn as_str(&self) -> &'static str` (`"SCRAM-SHA-1"` / `"SCRAM-SHA-256"`)
  - `pub struct scram::ScramClient` with:
    - `pub fn new(mechanism: Mechanism, user: &str, password: &str) -> Result<ScramClient>` (applies the mechanism's credential rule; random nonce)
    - `#[cfg(test)] fn with_nonce(..., nonce: &str) -> Result<ScramClient>` (deterministic tests)
    - `pub fn client_first(&self) -> String` — `n,,n=<user>,r=<nonce>`
    - `pub fn handle_server_first(&mut self, server_first: &str) -> Result<String>` — parses `r=`,`s=`,`i=`; returns the client-final message (with proof)
    - `pub fn verify_server_final(&self, server_final: &str) -> Result<()>` — checks `v=<ServerSignature>`; error on mismatch or `e=`

- [ ] **Step 1: Add the dependencies + record them**

`Cargo.toml` `[dependencies]` (versions: `sha1`, `base64`, `stringprep` are already in the dependency tree transitively — adding them as direct deps costs no new crates; `hmac`, `pbkdf2`, `md-5` are new):

```toml
hmac = "0.12"
pbkdf2 = { version = "0.12", default-features = false }
md-5 = "0.10"
sha1 = "0.10"
base64 = "0.22"
stringprep = "0.1"
```

Run: `cargo build`, then verify the net-new crate count with `cargo tree -e normal | grep -cE '^\S'` before/after — expect roughly +3 (`hmac`, `pbkdf2`, `md-5`). Append to the `## MongoDB engine (M1)` DECISIONS.md section:

```markdown
- **SCRAM is hand-assembled from RustCrypto primitives** (`hmac`, `pbkdf2`,
  `md-5` new; `sha1`/`sha2`/`base64`/`stringprep` already in-tree) rather
  than a scram crate: MongoDB needs both SHA-1 and SHA-256 mechanisms, the
  SHA-1 variant uses MongoDB's `md5(user:mongo:password)` credential rule no
  generic crate implements, and the PG engine's SCRAM (postgres-protocol) is
  PG-flavored. Verified against the RFC 5802/7677 test vectors in unit tests.
- **`crc32c` validates OP_MSG checksums** before they are stripped;
  validate-then-strip (not reject) because conforming drivers may send
  checksums and agent-shieldr rewrites frames in later milestones anyway.
```

- [ ] **Step 2: Write the failing unit tests**

Create `src/mongo/scram.rs` with only the tests module (add `pub mod scram;` to `src/mongo/mod.rs`):

```rust
#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5802 §5 example (SCRAM-SHA-1, user "user", pass "pencil").
    /// MongoDB's SHA-1 credential rule is bypassed via raw_password below —
    /// the RFC vector exercises the SCRAM core itself.
    #[test]
    fn rfc5802_sha1_vector() {
        let mut c = ScramClient::with_nonce_raw_password(
            Mechanism::Sha1,
            "user",
            "pencil",
            "fyko+d2lbbFgONRv9qkxdawL",
        )
        .unwrap();
        assert_eq!(c.client_first(), "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL");
        let final_msg = c
            .handle_server_first(
                "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096",
            )
            .unwrap();
        assert_eq!(
            final_msg,
            "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="
        );
        c.verify_server_final("v=rmF9pqV8S7suAoZWja4dJRkFsKQ=").unwrap();
        assert!(c.verify_server_final("v=AAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_err());
        assert!(c.verify_server_final("e=other-error").is_err());
    }

    /// RFC 7677 §3 example (SCRAM-SHA-256, user "user", pass "pencil").
    #[test]
    fn rfc7677_sha256_vector() {
        let mut c = ScramClient::with_nonce_raw_password(
            Mechanism::Sha256,
            "user",
            "pencil",
            "rOprNGfwEbeRWgbNEkqO",
        )
        .unwrap();
        assert_eq!(c.client_first(), "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        let final_msg = c
            .handle_server_first(
                "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            )
            .unwrap();
        assert_eq!(
            final_msg,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        c.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
    }

    /// MongoDB's SHA-1 credential rule: password := hex(md5("user:mongo:pass")).
    #[test]
    fn mongodb_sha1_credential_rule() {
        assert_eq!(
            mongo_sha1_password("user", "pencil"),
            "1c33006ec1ffd90f9cadcbcc0e118200" // md5("user:mongo:pencil")
        );
    }

    #[test]
    fn username_escaping_and_nonce_rules() {
        // '=' and ',' in usernames are escaped per RFC 5802 §5.1.
        let c = ScramClient::with_nonce_raw_password(Mechanism::Sha256, "a=b,c", "x", "NONCE")
            .unwrap();
        assert_eq!(c.client_first(), "n,,n=a=3Db=2Cc,r=NONCE");
        // Server nonce must extend the client nonce (prefix check).
        let mut c =
            ScramClient::with_nonce_raw_password(Mechanism::Sha256, "u", "x", "abc").unwrap();
        assert!(c.handle_server_first("r=zzz-not-a-prefix,s=QSXCR+Q6sek8bf92,i=4096").is_err());
        // Random nonces differ across clients.
        let a = ScramClient::new(Mechanism::Sha256, "u", "x").unwrap().client_first();
        let b = ScramClient::new(Mechanism::Sha256, "u", "x").unwrap().client_first();
        assert_ne!(a, b);
    }
}
```

- [ ] **Step 3: Run to verify failure**

Run: `cargo test --lib mongo::scram`
Expected: COMPILE ERROR — items missing.

- [ ] **Step 4: Implement**

Above the tests in `src/mongo/scram.rs`:

```rust
//! RFC 5802 SCRAM client for MongoDB upstream auth (SCRAM-SHA-256 and
//! SCRAM-SHA-1). No channel binding (gs2 "n,,"). Mechanism-specific
//! credential rules: SHA-256 SASLpreps the password (RFC 4013); SHA-1 uses
//! MongoDB's md5("user:mongo:password") hex digest as the password.
//! Verified against the RFC 5802/7677 test vectors in the tests below.

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    Sha1,
    Sha256,
}

impl Mechanism {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mechanism::Sha1 => "SCRAM-SHA-1",
            Mechanism::Sha256 => "SCRAM-SHA-256",
        }
    }
}

/// MongoDB's SCRAM-SHA-1 credential rule.
pub(crate) fn mongo_sha1_password(user: &str, password: &str) -> String {
    let mut h = Md5::new();
    h.update(format!("{user}:mongo:{password}").as_bytes());
    hex::encode(h.finalize())
}

pub struct ScramClient {
    mechanism: Mechanism,
    user_escaped: String,
    password: String,
    client_nonce: String,
    /// Set by handle_server_first; consumed by verify_server_final.
    server_signature_b64: Option<String>,
}

impl ScramClient {
    pub fn new(mechanism: Mechanism, user: &str, password: &str) -> Result<ScramClient> {
        let nonce: String = {
            use rand::Rng;
            let mut rng = rand::thread_rng();
            (0..24)
                .map(|_| {
                    // printable, excluding ',' per RFC 5802
                    let c = rng.gen_range(0x21u8..=0x7E);
                    if c == b',' { '-' } else { c as char }
                })
                .collect()
        };
        Self::build(mechanism, user, password, nonce, true)
    }

    #[cfg(test)]
    fn with_nonce_raw_password(
        mechanism: Mechanism,
        user: &str,
        password: &str,
        nonce: &str,
    ) -> Result<ScramClient> {
        // Raw: skip the mechanism credential rule so RFC vectors apply as-is.
        Self::build(mechanism, user, password, nonce.to_string(), false)
    }

    fn build(
        mechanism: Mechanism,
        user: &str,
        password: &str,
        client_nonce: String,
        apply_credential_rule: bool,
    ) -> Result<ScramClient> {
        let password = if !apply_credential_rule {
            password.to_string()
        } else {
            match mechanism {
                Mechanism::Sha1 => mongo_sha1_password(user, password),
                Mechanism::Sha256 => stringprep::saslprep(password)
                    .context("password fails SASLprep")?
                    .into_owned(),
            }
        };
        let user_escaped = user.replace('=', "=3D").replace(',', "=2C");
        Ok(ScramClient {
            mechanism,
            user_escaped,
            password,
            client_nonce,
            server_signature_b64: None,
        })
    }

    pub fn client_first(&self) -> String {
        format!("n,,{}", self.client_first_bare())
    }

    fn client_first_bare(&self) -> String {
        format!("n={},r={}", self.user_escaped, self.client_nonce)
    }

    pub fn handle_server_first(&mut self, server_first: &str) -> Result<String> {
        let mut r = None;
        let mut s = None;
        let mut i = None;
        for part in server_first.split(',') {
            match part.split_once('=') {
                Some(("r", v)) => r = Some(v.to_string()),
                Some(("s", v)) => s = Some(v.to_string()),
                Some(("i", v)) => i = Some(v.to_string()),
                _ => {} // extensions ignored per RFC
            }
        }
        let (combined_nonce, salt_b64, iter_str) = match (r, s, i) {
            (Some(r), Some(s), Some(i)) => (r, s, i),
            _ => bail!("malformed server-first message {server_first:?}"),
        };
        if !combined_nonce.starts_with(&self.client_nonce) {
            bail!("server nonce does not extend the client nonce");
        }
        let salt = B64.decode(&salt_b64).context("server salt is not base64")?;
        let iterations: u32 = iter_str.parse().context("iteration count")?;
        if iterations < 4096 {
            bail!("server iteration count {iterations} below the RFC 5802 minimum");
        }

        let client_final_no_proof = format!("c=biws,r={combined_nonce}");
        let auth_message = format!(
            "{},{server_first},{client_final_no_proof}",
            self.client_first_bare()
        );

        let (proof, server_sig) = match self.mechanism {
            Mechanism::Sha1 => {
                scram_proof::<Sha1, Hmac<Sha1>>(&self.password, &salt, iterations, &auth_message, 20)
            }
            Mechanism::Sha256 => scram_proof::<Sha256, Hmac<Sha256>>(
                &self.password,
                &salt,
                iterations,
                &auth_message,
                32,
            ),
        };
        self.server_signature_b64 = Some(B64.encode(server_sig));
        Ok(format!("{client_final_no_proof},p={}", B64.encode(proof)))
    }

    pub fn verify_server_final(&self, server_final: &str) -> Result<()> {
        if let Some(err) = server_final.strip_prefix("e=") {
            bail!("server rejected SCRAM authentication: {err}");
        }
        let v = server_final
            .split(',')
            .find_map(|p| p.strip_prefix("v="))
            .ok_or_else(|| anyhow::anyhow!("server-final has no verifier"))?;
        let expected = self
            .server_signature_b64
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("verify called before handle_server_first"))?;
        if v != expected {
            bail!("server signature mismatch — the upstream is not who it claims to be");
        }
        Ok(())
    }
}

/// The RFC 5802 dance: SaltedPassword = Hi(password, salt, i);
/// ClientKey = HMAC(SaltedPassword, "Client Key"); StoredKey = H(ClientKey);
/// ClientProof = ClientKey XOR HMAC(StoredKey, AuthMessage);
/// ServerSignature = HMAC(HMAC(SaltedPassword, "Server Key"), AuthMessage).
fn scram_proof<D, M>(
    password: &str,
    salt: &[u8],
    iterations: u32,
    auth_message: &str,
    key_len: usize,
) -> (Vec<u8>, Vec<u8>)
where
    D: Digest,
    M: Mac + hmac::digest::KeyInit,
{
    let mut salted = vec![0u8; key_len];
    pbkdf2::pbkdf2::<M>(password.as_bytes(), salt, iterations, &mut salted)
        .expect("pbkdf2 output length is fixed");
    let hmac_over = |key: &[u8], data: &[u8]| -> Vec<u8> {
        let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    };
    let client_key = hmac_over(&salted, b"Client Key");
    let stored_key = D::digest(&client_key).to_vec();
    let client_sig = hmac_over(&stored_key, auth_message.as_bytes());
    let proof: Vec<u8> = client_key
        .iter()
        .zip(client_sig.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let server_key = hmac_over(&salted, b"Server Key");
    let server_sig = hmac_over(&server_key, auth_message.as_bytes());
    (proof, server_sig)
}
```

API notes for the implementer: `pbkdf2::pbkdf2::<Hmac<Sha256>>` with `default-features = false` returns `Result` in pbkdf2 0.12 — if the pinned version's signature differs (some releases return `()`), adjust the call, never the algorithm. `md-5`'s crate name is `md-5` but its lib name is `md5`. If the RFC-vector tests fail, the bug is real — do not adjust the expected strings; they are canonical.

- [ ] **Step 5: Run tests**

Run: `cargo test --lib mongo::scram && just lint`
Expected: PASS (both RFC vectors), clippy clean.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: SCRAM-SHA-1/SHA-256 client core with RFC 5802/7677 vectors (MongoDB credential rules)"
```

---

### Task 5: Upstream connection + auth (`src/mongo/proxy/upstream.rs`)

Connects to MongoDB: TCP → optional TLS (before any protocol bytes, unlike PG/MySQL — MongoDB TLS is transport-level with no negotiation packet) → `hello` with `saslSupportedMechs` → SCRAM conversation via `saslStart`/`saslContinue` → server snapshot. Provides the `run_command` primitive every later component uses (preflight, proxy-injected commands).

**Files:**
- Create: `src/mongo/proxy/mod.rs` (module declarations only for now; `Shared`/`Proxy` land in Task 7), `src/mongo/proxy/upstream.rs`
- Modify: `src/mongo/mod.rs` (`pub mod proxy;`)

**Interfaces:**
- Consumes: `wire::*` (Task 2), `scram::*` (Task 4), `net::wrap_tls` (existing), `config::{UpstreamConfig, SslMode}`.
- Produces:
  - `pub const WIRE_FLOOR: i32 = 17;` `pub const PROXY_MAX_WIRE: i32 = 25;`
  - `#[derive(Debug, Clone)] pub struct upstream::ServerSnapshot { pub version: String, pub max_wire: i32, pub min_wire: i32, pub max_bson_object_size: i32, pub max_message_size_bytes: i32, pub max_write_batch_size: i32, pub logical_session_timeout_minutes: Option<i32>, pub sasl_mechanisms: Vec<String> }`
  - `pub fn upstream::snapshot_from_hello(hello: &bson::Document) -> Result<ServerSnapshot>` — pure parse + wire-floor enforcement (`max_wire < WIRE_FLOOR` → error; `< 21` → `tracing::warn!` untested server), spec-default fallbacks for absent size fields.
  - `pub fn upstream::choose_mechanism(mechs: &[String]) -> Result<scram::Mechanism>` — prefers SCRAM-SHA-256, falls back to SCRAM-SHA-1, errors if neither (an empty list means the user does not exist or hello predates SCRAM — the error message says both).
  - `pub struct upstream::Upstream { pub reader: MessageReader<ReadHalf<BoxedStream>>, pub writer: MessageWriter<WriteHalf<BoxedStream>>, pub snapshot: ServerSnapshot, request_id: i32 }`
  - `pub async fn upstream::connect(cfg: &UpstreamConfig) -> Result<Upstream>` — full connect + auth; the SCRAM auth database is `cfg.auth_database.clone().unwrap_or_else(|| cfg.database.clone())`.
  - `impl Upstream`: `pub async fn run_command(&mut self, db: &str, cmd: bson::Document) -> Result<bson::Document>` (appends `$db`, sends one OP_MSG, reads one reply, parses kind-0, returns the doc if `ok: 1`, else an error carrying `errmsg`/`code`); `pub fn max_message_len(&self) -> usize`.

- [ ] **Step 1: Write the failing unit tests**

Create `src/mongo/proxy/mod.rs`:

```rust
//! MongoDB engine: listener, connection lifecycle, privilege policy.

pub mod upstream;
```

Add `pub mod proxy;` to `src/mongo/mod.rs`. Create `src/mongo/proxy/upstream.rs` with only the tests module:

```rust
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
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::proxy::upstream`
Expected: COMPILE ERROR.

- [ ] **Step 3: Implement**

```rust
//! Upstream MongoDB connection: transport TLS, hello snapshot, SCRAM auth,
//! and the one-command-one-reply primitive (`run_command`).

use crate::config::{SslMode, UpstreamConfig};
use crate::errors::AgentShieldrError;
use crate::mongo::scram::{Mechanism, ScramClient};
use crate::mongo::wire::{
    build_op_msg, parse_op_msg, Message, MessageReader, MessageWriter, DEFAULT_MAX_MESSAGE_LEN,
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
        max_bson_object_size: hello.get_i32("maxBsonObjectSize").unwrap_or(16 * 1024 * 1024),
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
    let auth_db = cfg.auth_database.clone().unwrap_or_else(|| cfg.database.clone());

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
    // Some servers need one empty saslContinue to mark the conversation done.
    while !reply.get_bool("done").unwrap_or(false) {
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
```

- [ ] **Step 4: Run tests**

Run: `cargo test --lib mongo::proxy && just lint`
Expected: PASS (the pure functions; `connect` is exercised live in Task 10), clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB upstream connection (transport TLS, hello snapshot, SCRAM conversation)"
```

---

### Task 6: Privilege-verification preflight (`src/mongo/proxy/preflight.rs`)

The layer-2 replacement: MongoDB has no session read-only setting, so agent-shieldr **requires** a read-only upstream user, verified at startup and refused otherwise — no opt-out (the transaction-pooler posture). `connectionStatus {showPrivileges: true}` lists every granted action; any action outside a known read-action allowlist — including action names the allowlist does not know — refuses startup with an actionable message.

**Files:**
- Create: `src/mongo/proxy/preflight.rs`
- Modify: `src/mongo/proxy/mod.rs` (`pub mod preflight;`), `DECISIONS.md`

**Interfaces:**
- Consumes: `upstream::{connect, Upstream, ServerSnapshot}`, `config::UpstreamConfig`.
- Produces:
  - `pub const READ_ACTIONS: &[&str]` — the verified-read action allowlist.
  - `pub fn preflight::verify_privileges(status: &bson::Document) -> Result<()>` — pure; errors name the offending action + resource and say how to create a `read`-role user.
  - `pub async fn preflight::snapshot(cfg: &UpstreamConfig) -> Result<ServerSnapshot>` — connect + auth + privilege verification + snapshot, wrapped in a 30s timeout (the PG/MySQL preflight shape). Used by `Proxy::bind` (Task 7) and `agent-shieldr check` (Task 9).

- [ ] **Step 1: Write the failing unit tests**

Create `src/mongo/proxy/preflight.rs` with only the tests module (add `pub mod preflight;` to `src/mongo/proxy/mod.rs`):

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    fn status(privileges: Vec<bson::Document>) -> bson::Document {
        doc! {
            "authInfo": {
                "authenticatedUsers": [{"user": "shield", "db": "admin"}],
                "authenticatedUserRoles": [{"role": "read", "db": "app"}],
                "authenticatedUserPrivileges": privileges,
            },
            "ok": 1.0,
        }
    }

    #[test]
    fn read_role_privileges_pass() {
        // The action set MongoDB's built-in `read` role grants.
        let s = status(vec![doc! {
            "resource": {"db": "app", "collection": ""},
            "actions": ["changeStream", "collStats", "dbHash", "dbStats", "find",
                        "killCursors", "listCollections", "listIndexes",
                        "listSearchIndexes", "planCacheRead"],
        }]);
        verify_privileges(&s).unwrap();
    }

    #[test]
    fn write_capable_actions_refuse() {
        for action in ["insert", "update", "remove", "createCollection",
                       "createIndex", "dropCollection", "bypassDocumentValidation"] {
            let s = status(vec![doc! {
                "resource": {"db": "app", "collection": ""},
                "actions": ["find", action],
            }]);
            let err = verify_privileges(&s).unwrap_err().to_string();
            assert!(err.contains(action), "must name the action, got: {err}");
            assert!(err.contains("read"), "must suggest the read role, got: {err}");
        }
    }

    #[test]
    fn unknown_action_names_refuse() {
        // Fail closed: a future write-capable action must not slip through.
        let s = status(vec![doc! {
            "resource": {"db": "app", "collection": ""},
            "actions": ["find", "someFutureAction"],
        }]);
        assert!(verify_privileges(&s).is_err());
    }

    #[test]
    fn missing_or_empty_auth_info_refuses() {
        assert!(verify_privileges(&doc! {"ok": 1.0}).is_err());
        let mut s = status(vec![]);
        // No authenticated user at all → refuse (unauthenticated upstream
        // would mean everyone with network reach can write).
        s.get_document_mut("authInfo")
            .unwrap()
            .insert("authenticatedUsers", bson::Array::new());
        assert!(verify_privileges(&s).is_err());
        // Authenticated with zero privileges: pass (can't write with nothing).
        verify_privileges(&status(vec![])).unwrap();
    }
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::proxy::preflight`
Expected: COMPILE ERROR.

- [ ] **Step 3: Implement**

```rust
//! Startup preflight — the layer-2 anchor. MongoDB has no session-level
//! read-only guard, so the "optional restricted role" of the SQL engines is
//! mandatory here: connectionStatus {showPrivileges: true} must show every
//! granted action inside a known read-action allowlist, or agent-shieldr refuses
//! to start. Unknown action names refuse too (a future write-capable action
//! must fail closed). No opt-out, same posture as the transaction-pooler
//! refusal. Spec: 2026-07-15 design, Decisions §3.

use super::upstream::{self, ServerSnapshot};
use crate::config::UpstreamConfig;
use crate::errors::AgentShieldrError;
use anyhow::{bail, Context, Result};
use bson::{doc, Document};
use std::time::Duration;

/// Actions a read-only user may hold. The built-in `read` role grants a
/// subset of these; `changeStream` is tolerated-but-unused (the classifier
/// rejects $changeStream) because `read` includes it. Anything else —
/// including names this list does not know — refuses startup.
pub const READ_ACTIONS: &[&str] = &[
    "changeStream",
    "collStats",
    "dbHash",
    "dbStats",
    "find",
    "killCursors",
    "listCollections",
    "listDatabases",
    "listIndexes",
    "listSearchIndexes",
    "planCacheRead",
];

pub fn verify_privileges(status: &Document) -> Result<()> {
    let auth_info = status
        .get_document("authInfo")
        .context("connectionStatus reply has no authInfo")?;
    let users = auth_info
        .get_array("authenticatedUsers")
        .context("authInfo has no authenticatedUsers")?;
    if users.is_empty() {
        bail!(
            "the upstream connection is not authenticated — agent-shieldr requires a \
             read-only user (auth disabled upstream means anyone can write)"
        );
    }
    let privileges = auth_info
        .get_array("authenticatedUserPrivileges")
        .context("authInfo has no authenticatedUserPrivileges (is showPrivileges supported?)")?;
    for privilege in privileges {
        let Some(p) = privilege.as_document() else {
            bail!("malformed privilege entry {privilege:?}");
        };
        let resource = p.get_document("resource").cloned().unwrap_or_default();
        let actions = p.get_array("actions").cloned().unwrap_or_default();
        for action in &actions {
            let name = action.as_str().unwrap_or("(non-string action)");
            if !READ_ACTIONS.contains(&name) {
                bail!(
                    "upstream user holds the {name:?} action on {resource:?} — agent-shieldr \
                     requires a read-only upstream user and refuses to start otherwise \
                     (no opt-out). Create one:\n  use admin\n  db.createUser({{user: \
                     \"agent-shieldr\", pwd: \"...\", roles: [{{role: \"read\", db: \"<your-db>\"}}]}})"
                );
            }
        }
    }
    Ok(())
}

pub async fn snapshot(cfg: &UpstreamConfig) -> Result<ServerSnapshot> {
    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        let mut up = upstream::connect(cfg).await.context("upstream connection")?;
        let status = up
            .run_command("admin", doc! { "connectionStatus": 1, "showPrivileges": true })
            .await
            .context("connectionStatus (privilege verification)")?;
        verify_privileges(&status).map_err(|e| {
            anyhow::Error::from(AgentShieldrError::Config(format!("{e:#}")))
        })?;
        Ok(up.snapshot.clone())
    })
    .await
    .context("upstream preflight timed out after 30s")?;
    outcome
}
```

Append to the `## MongoDB engine (M1)` DECISIONS.md section:

```markdown
- **The privilege verifier is an allowlist of action names** (`READ_ACTIONS`),
  not a write-action blocklist: an action name the list does not know refuses
  startup, so a future server's new write-capable action fails closed. The
  cost is false refusals when MongoDB adds benign read actions to the `read`
  role — the error names the action, and adding it is a deliberate one-line
  change. `changeStream` is in the allowlist (the built-in `read` role grants
  it) even though the classifier rejects `$changeStream` — holding the
  privilege is harmless; exercising it is what's blocked.
- **Upstream wire-version floor 17** (MongoDB 6.0-era protocol): below it,
  refuse; 17–20 warn (DocumentDB-class documented-compatible targets);
  tested targets are 21 (7.0) and 25 (8.0).
```

- [ ] **Step 4: Run tests**

Run: `cargo test --lib mongo::proxy::preflight && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: MongoDB privilege-verification preflight (mandatory read-only upstream user)"
```

---

### Task 7: Client side + listener (`client_side.rs`, `Shared`/`Proxy` in `proxy/mod.rs`)

Unlike MySQL, the MongoDB **client speaks first**, and drivers open extra monitoring connections that only ever send `hello` — so the upstream connection is dialed **lazily**, on the first relayed command, not at accept time (a monitor socket must not burn an upstream connection). `client_side.rs` therefore only wraps the socket, allocates the session id, emits connect/disconnect audit, and hands off to the session; the hello answer itself lives here as a pure builder the session calls.

**Files:**
- Create: `src/mongo/proxy/client_side.rs`
- Modify: `src/mongo/proxy/mod.rs` (add `Shared`, `Proxy`, `pub mod client_side; pub mod session;` — create `src/mongo/proxy/session.rs` as an empty stub `//! Task 8` so the module compiles)

**Interfaces:**
- Consumes: `preflight::snapshot`, `upstream::{ServerSnapshot, PROXY_MAX_WIRE}`, `wire::*`, `audit::{AuditEvent, AuditHandle}`, `config::Settings`.
- Produces:
  - `pub struct Shared { pub settings: Settings, pub audit: AuditHandle, pub snapshot: upstream::ServerSnapshot }`
  - `pub struct Proxy` with `pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy>`, `pub fn local_addr(&self) -> Result<SocketAddr>`, `pub async fn run(self) -> Result<()>`, `pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> Result<()>` — same shape as `mysql::proxy::Proxy` (copy `run`/`run_until` verbatim; only the `serve_connection` call differs).
  - `pub fn client_side::build_hello_doc(snapshot: &ServerSnapshot, legacy_style: bool, client_req: &bson::Document) -> bson::Document` — the proxy-terminated handshake reply.
  - `pub async fn client_side::serve_connection(socket: TcpStream, peer: SocketAddr, shared: Arc<Shared>) -> Result<()>`

- [ ] **Step 1: Write the failing unit tests**

Create `src/mongo/proxy/client_side.rs` with the tests module:

```rust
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
        assert!(d.get_bool("readOnly").unwrap(), "the proxy is honest: readOnly");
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
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test --lib mongo::proxy::client_side` — COMPILE ERROR. Create the `src/mongo/proxy/session.rs` stub and add both `pub mod` lines first so only the missing items fail.

- [ ] **Step 3: Implement `client_side.rs`**

```rust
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
```

- [ ] **Step 4: Add `Shared` + `Proxy` to `src/mongo/proxy/mod.rs`**

```rust
//! MongoDB engine: listener, connection lifecycle, privilege policy.

pub mod client_side;
pub mod preflight;
pub mod session;
pub mod upstream;

use crate::audit::AuditHandle;
use crate::config::Settings;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

pub struct Shared {
    pub settings: Settings,
    pub audit: AuditHandle,
    /// Snapshotted at preflight; drives the proxy-terminated hello and the
    /// message-size cap. The preflight also verified the upstream user is
    /// read-only (layer 2) — Proxy::bind fails otherwise.
    pub snapshot: upstream::ServerSnapshot,
}

pub struct Proxy {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl Proxy {
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy> {
        let snapshot = preflight::snapshot(&settings.upstream)
            .await
            .context("upstream preflight")?;
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding {}", settings.listen))?;
        let shared = Arc::new(Shared { settings, audit, snapshot });
        Ok(Proxy { listener, shared })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        self.run_until(std::future::pending::<()>()).await
    }

    pub async fn run_until(self, shutdown: impl std::future::Future<Output = ()>) -> Result<()> {
        // Copied verbatim from mysql::proxy::Proxy::run_until (accept loop,
        // transient-error tolerance, shutdown select) with the one difference:
        // client_side::serve_connection is this engine's.
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok((socket, peer)) => {
                        let shared = self.shared.clone();
                        tokio::spawn(async move {
                            if let Err(e) = client_side::serve_connection(socket, peer, shared).await {
                                tracing::debug!(%peer, error = %e, "connection ended with error");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed; continuing to listen");
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                },
                _ = &mut shutdown => {
                    tracing::info!("shutdown signal received; no longer accepting connections");
                    return Ok(());
                }
            }
        }
    }
}
```

For this task's commit, `src/mongo/proxy/session.rs` contains a compilable placeholder that Task 8 replaces:

```rust
//! Session relay loop — implemented in Task 8.

use super::Shared;
use crate::net::BoxedStream;
use std::sync::Arc;

pub struct Session {
    stream: BoxedStream,
    shared: Arc<Shared>,
    session_id: String,
}

impl Session {
    pub fn new(stream: BoxedStream, shared: Arc<Shared>, session_id: &str) -> Session {
        Session { stream, shared, session_id: session_id.to_string() }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let _ = (self.stream, self.shared, self.session_id);
        anyhow::bail!("mongodb session loop lands in Task 8")
    }
}
```

- [ ] **Step 5: Run tests + verify**

Run: `cargo test --lib mongo:: && just lint`
Expected: all `mongo::` unit tests PASS, clippy clean (the stub's fields are consumed by the `let _`).

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "feat: MongoDB listener + proxy-terminated hello (trust client side, lazy upstream)"
```

---

### Task 8: Session loop (`src/mongo/proxy/session.rs`)

The relay is strictly request-response: read one client message → opcode policy → classify → relay (sanitized) or answer from the proxy → read exactly one upstream reply → forward verbatim. The upstream is dialed on the first relayed command (monitor connections never trigger it). Every command is audited. `layer1_enforce = false` (test-only, the PG/MySQL pattern) skips the classifier so the integration suite can prove layer 2 — the read-only upstream user — blocks writes on its own.

**Files:**
- Modify: `src/mongo/proxy/session.rs` (replace the Task 7 stub)

**Interfaces:**
- Consumes: `wire::*`, `classify::{classify, Verdict}`, `client_side::build_hello_doc`, `upstream::{connect, Upstream}`, `Shared`, `AuditEvent`.
- Produces: `pub struct Session { pub fn new(stream: BoxedStream, shared: Arc<Shared>, session_id: &str) -> Session; pub async fn run(self) -> Result<()> }` (same signature the Task 7 stub declared).

**Message policy (fail closed on anything unlisted):**

| Client message | Policy |
|---|---|
| OP_QUERY carrying `isMaster`/`hello` on `*.$cmd` | answered by proxy (OP_REPLY), never relayed |
| OP_QUERY anything else, OP_COMPRESSED, unknown opcodes | audited `protocol_violation`, session teardown |
| OP_MSG with `moreToCome` | teardown (client expects no reply; a synthetic error would desync) |
| OP_MSG with kind-1 sections | synthetic error 13, audited, session survives (bulk-write shape; no allowed M1 command uses them) |
| OP_MSG, classify → `HandledByProxy` | proxy-built hello reply (OP_MSG) |
| OP_MSG, classify → `AllowRelay` | sanitize → lazy-dial upstream if needed → forward frame → forward one reply verbatim |
| OP_MSG, classify → `Reject` | synthetic error doc `{ok:0, code:13, codeName:"Unauthorized"}`, audited `rejected` |
| upstream reply with `moreToCome` set | teardown (exhaust was never negotiated — protocol violation, fail closed) |

- [ ] **Step 1: Replace the stub**

```rust
//! MongoDB session relay: one command, one reply. Layer 1 (command
//! allowlist) runs here; layer 2 is the preflight-verified read-only
//! upstream user. The data path forwards raw frames — only proxy-answered
//! hellos and synthetic errors are proxy-built in M1.

use super::client_side::build_hello_doc;
use super::upstream::{self, Upstream};
use super::Shared;
use crate::audit::AuditEvent;
use crate::mongo::classify::{classify, Verdict};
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
            self.reject(&msg, &command, &db, "document-sequence (kind-1) sections are not permitted")
                .await?;
            return Ok(());
        }

        // layer1_enforce=false is the test-only proof that layer 2 (the
        // read-only upstream user) blocks writes alone — the PG/MySQL pattern.
        let verdict = if self.shared.settings.layer1_enforce {
            classify(&parsed.doc)
        } else {
            Verdict::AllowRelay { command: "unclassified" }
        };
        match verdict {
            Verdict::HandledByProxy { .. } => {
                let reply = build_hello_doc(
                    &self.shared.snapshot,
                    is_legacy(&parsed.doc),
                    &parsed.doc,
                );
                self.writer
                    .write_frame(&build_op_msg(0, msg.request_id, &reply))
                    .await?;
                self.audit_statement(&command, &db, &parsed.doc, "allowed", None, 0);
                Ok(())
            }
            Verdict::AllowRelay { command: canonical } => {
                self.relay(&msg, canonical, &db, &parsed.doc).await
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
    ) -> Result<()> {
        let started = Instant::now();
        if self.upstream.is_none() {
            // Lazy dial: monitor connections (hello-only) never reach here.
            match upstream::connect(&self.shared.settings.upstream).await {
                Ok(up) => self.upstream = Some(up),
                Err(e) => {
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
            }
        }
        let up = self.upstream.as_mut().expect("just dialed");
        let clean = sanitize_for_upstream(msg)?;
        up.writer.forward(&clean).await?;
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
        self.writer.forward(&reply).await?;
        self.audit_statement(
            command,
            db,
            doc,
            "allowed",
            None,
            started.elapsed().as_millis() as u64,
        );
        Ok(())
    }

    async fn reject(
        &mut self,
        msg: &Message,
        command: &str,
        db: &str,
        reason: &str,
    ) -> Result<()> {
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
    let mut json = bson::Bson::Document(doc.clone()).into_relaxed_extjson().to_string();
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
```

- [ ] **Step 2: Write session unit tests**

Append a `#[cfg(test)] mod tests` to `session.rs`, driving the session over `tokio::io::duplex` the way `mysql/proxy/mod.rs`'s tests do (scripted peer). Test setup:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::spawn_writer;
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
        drop(w);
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
            let session =
                Session::new(Box::new(server) as crate::net::BoxedStream, test_shared(audit), "s2");
            let task = tokio::spawn(session.run());
            use tokio::io::AsyncWriteExt;
            let (_r, mut w) = tokio::io::split(client);
            w.write_all(&frame).await.unwrap();
            let err = task.await.unwrap().unwrap_err();
            assert!(err.to_string().contains("OP_COMPRESSED"), "got: {err}");
        }
    }
}
```

- [ ] **Step 3: Run tests**

Run: `cargo test --lib mongo:: && just lint`
Expected: PASS, clippy clean.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "feat: MongoDB session relay (opcode policy, classify, lazy upstream, synthetic errors, audit)"
```

---

### Task 9: CLI dispatch — `run` and `check` for the MongoDB engine

**Files:**
- Modify: `src/main.rs` (replace both Task 1 temporary arms)

**Interfaces:**
- Consumes: `agent_shieldr::mongo::proxy::{Proxy, preflight}`, existing `run`/`check` plumbing.
- Produces: `agent-shieldr "mongodb://…"` serves; `agent-shieldr check "mongodb://…"` runs the preflight standalone.

- [ ] **Step 1: Wire `run()`**

Replace the `Engine::MongoDb` bail arm in `run()` with the same shape as the MySQL arm:

```rust
config::Engine::MongoDb => {
    let proxy = agent_shieldr::mongo::proxy::Proxy::bind(settings, audit).await?;
    let addr = proxy.local_addr()?;
    print_agent_url(scheme, listen.ip(), addr.port(), &dbname);
    let result = proxy.run_until(shutdown_signal()).await;
    // Drain buffered audit events to disk before exiting, so a graceful
    // shutdown never loses the tail of the audit trail.
    audit_drain.flush().await;
    result
}
```

- [ ] **Step 2: Wire `check()`**

Replace the temporary `check()` arm:

```rust
config::Engine::MongoDb => {
    println!(
        "connecting to {}:{}/{} as {} ...",
        cfg.host, cfg.port, cfg.database, cfg.user
    );
    let snapshot = agent_shieldr::mongo::proxy::preflight::snapshot(&cfg)
        .await
        .context("MongoDB preflight failed")?;
    println!("✓ connected + authenticated (SCRAM)");
    println!(
        "✓ server {} (wire version {})",
        snapshot.version, snapshot.max_wire
    );
    println!("✓ upstream user verified read-only (privilege allowlist)");
    println!("all checks passed");
    Ok(())
}
```

- [ ] **Step 3: Verify by hand**

Run: `cargo build && ./target/debug/agent-shieldr check "mongodb://nouser:nopass@127.0.0.1:1/app"`
Expected: a clean connection-refused error (no panic, no hang). Then `just lint && just test-unit`.

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "feat: CLI run/check dispatch for the MongoDB engine"
```

---

### Task 10: Integration tests against real MongoDB 7.0 and 8.0

Auth-enabled containers (root user via `MONGO_INITDB_ROOT_USERNAME`/`_PASSWORD` — the image adds `--auth`), a `read`-role user created per test run, the official `mongodb` Rust driver as the client. Every test runs against both images. Pre-pull: `docker pull mongo:7.0` and `docker pull mongo:8.0`.

**Files:**
- Create: `tests/integration_mongo.rs`
- Modify: `Cargo.toml` (dev-deps), `justfile` (`test-integration`), `DECISIONS.md`

**Interfaces:**
- Consumes: `agent_shieldr::mongo::proxy::Proxy` in-process (the `lib.rs` pattern), `testcontainers` `GenericImage`, `mongodb` driver.
- Produces: the M1 gate evidence.

- [ ] **Step 1: Add dev-dependencies**

`Cargo.toml` `[dev-dependencies]`:

```toml
mongodb = "3"
```

(`testcontainers` is already present; use `GenericImage` directly — the `testcontainers-modules` mongo module does not model auth env vars.) Append to the `## MongoDB engine (M1)` DECISIONS.md section:

```markdown
- **Test-only additions**: the official `mongodb` Rust driver as the
  integration client (the `tokio-postgres`/`mysql_async` analog — never on
  the data path), testcontainers `GenericImage` `mongo:7.0` + `mongo:8.0`
  started with root credentials so the image enables `--auth`, exercising
  SCRAM and the privilege preflight for real. The driver links `rustls`;
  the existing `ensure_crypto_provider` pattern from the MySQL suite
  resolves the dual-crypto-backend panic.
```

- [ ] **Step 2: Write the harness + tests**

Create `tests/integration_mongo.rs`:

```rust
//! M1 integration tests against real MongoDB 7.0 and 8.0 (testcontainers,
//! auth enabled). The official mongodb driver is the client. Every test runs
//! against both images.

use agent_shieldr::audit::AuditEvent;
use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::{audit, mongo};
use mongodb::bson::doc;
use std::net::SocketAddr;
use std::path::PathBuf;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};

const TAGS: &[&str] = &["7.0", "8.0"];

struct TestEnv {
    _container: testcontainers::ContainerAsync<GenericImage>,
    db_port: u16,
    proxy_addr: SocketAddr,
    audit_path: PathBuf,
    _tmp: tempfile::TempDir,
}

fn ensure_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Root client straight to the container (bypasses the proxy) for seeding
/// and user management.
async fn root_client(db_port: u16) -> mongodb::Client {
    let uri = format!("mongodb://root:shield@127.0.0.1:{db_port}/?authSource=admin");
    mongodb::Client::with_uri_str(&uri).await.unwrap()
}

/// Starts a container, creates the read-only proxy user + seed data, binds
/// the proxy in-process. `mutate` adjusts Settings (e.g. layer1_enforce).
async fn start_env(tag: &str, mutate: impl FnOnce(&mut Settings)) -> TestEnv {
    ensure_crypto_provider();
    let container = GenericImage::new("mongo", tag)
        .with_exposed_port(27017.tcp())
        .with_wait_for(WaitFor::message_on_stdout("Waiting for connections"))
        .with_env_var("MONGO_INITDB_ROOT_USERNAME", "root")
        .with_env_var("MONGO_INITDB_ROOT_PASSWORD", "shield")
        .start()
        .await
        .expect("starting mongo container (is Docker running? image pre-pulled?)");
    let db_port = container.get_host_port_ipv4(27017).await.unwrap();

    // The image restarts mongod during init; retry until auth works.
    let root = root_client(db_port).await;
    for attempt in 0.. {
        match root.database("admin").run_command(doc! {"ping": 1}).await {
            Ok(_) => break,
            Err(_) if attempt < 50 => {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await
            }
            Err(e) => panic!("mongo container never became ready: {e}"),
        }
    }

    // Read-only proxy user + seed documents.
    root.database("admin")
        .run_command(doc! {
            "createUser": "shield_ro", "pwd": "ro_pw",
            "roles": [{"role": "read", "db": "app"}],
        })
        .await
        .expect("createUser");
    let users = root.database("app").collection::<mongodb::bson::Document>("users");
    users
        .insert_many((0..250).map(|i| doc! {"i": i as i32, "email": format!("u{i}@x.com")}))
        .await
        .expect("seeding");

    let tmp = tempfile::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.jsonl");
    let mut settings = Settings {
        engine: Engine::MongoDb,
        upstream: UpstreamConfig {
            host: "127.0.0.1".into(),
            port: db_port,
            user: "shield_ro".into(),
            password: "ro_pw".into(),
            database: "app".into(),
            auth_database: Some("admin".into()),
            sslmode: SslMode::Disable,
        },
        listen: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        max_rows: 1000,
        timeout: std::time::Duration::from_secs(15),
        deny_tables: vec![],
        masks: vec![],
        audit_path: audit_path.clone(),
        allow_copy_to: false,
        layer1_enforce: true,
        probe_iterations: 1,
    };
    mutate(&mut settings);

    let audit_handle = audit::spawn_writer(&settings.audit_path).await.unwrap();
    let proxy = mongo::proxy::Proxy::bind(settings, audit_handle)
        .await
        .expect("proxy bind (preflight)");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });

    TestEnv { _container: container, db_port, proxy_addr, audit_path, _tmp: tmp }
}

/// Agent connection through the proxy: no credentials, direct connection
/// (the proxy presents as a standalone server).
async fn through_proxy(env: &TestEnv) -> mongodb::Client {
    let uri = format!(
        "mongodb://127.0.0.1:{}/app?directConnection=true",
        env.proxy_addr.port()
    );
    mongodb::Client::with_uri_str(&uri).await.unwrap()
}

async fn read_audit(env: &TestEnv) -> Vec<AuditEvent> {
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    std::fs::read_to_string(&env.audit_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[tokio::test]
async fn finds_work_and_writes_are_rejected_by_layer1() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        let users = client.database("app").collection::<mongodb::bson::Document>("users");

        // Reads, including getMore batching (250 docs > the 101 first batch).
        let mut cursor = users.find(doc! {}).batch_size(50).await.expect("find");
        let mut n = 0;
        use futures_util::StreamExt;
        while let Some(d) = cursor.next().await {
            d.expect("cursor doc");
            n += 1;
        }
        assert_eq!(n, 250, "[{tag}] all seeded docs via find+getMore");

        // A write is rejected with the synthetic Unauthorized error.
        let err = users.insert_one(doc! {"i": -1}).await.unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("agent-shieldr"), "[{tag}] got: {msg}");
        // (count through the proxy is M2 scope — assert via a direct root
        // connection that the document never landed.)
        let root = root_client(env.db_port).await;
        let direct = root.database("app").collection::<mongodb::bson::Document>("users");
        assert_eq!(direct.count_documents(doc! {"i": -1}).await.unwrap(), 0);

        let events = read_audit(&env).await;
        assert!(events.iter().any(|e| e.decision.as_deref() == Some("rejected")
            && e.kind.as_deref() == Some("insert")));
        assert!(events.iter().any(|e| e.decision.as_deref() == Some("allowed")
            && e.kind.as_deref() == Some("find")
            && e.engine.as_deref() == Some("mongodb")));
    }
}

#[tokio::test]
async fn layer2_alone_blocks_writes() {
    // The layer1_enforce=false proof: the classifier is bypassed, the write
    // reaches the server, and the read-role user cannot perform it.
    for tag in TAGS {
        let env = start_env(tag, |s| s.layer1_enforce = false).await;
        let client = through_proxy(&env).await;
        let users = client.database("app").collection::<mongodb::bson::Document>("users");
        let err = users.insert_one(doc! {"i": -2}).await.unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("not authorized") || msg.contains("Unauthorized"),
            "[{tag}] the SERVER must refuse (layer 2), got: {msg}"
        );
        let root = root_client(env.db_port).await;
        let direct = root.database("app").collection::<mongodb::bson::Document>("users");
        assert_eq!(direct.count_documents(doc! {"i": -2}).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn preflight_refuses_write_capable_upstream_user() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await; // brings up the container
        let settings = Settings {
            engine: Engine::MongoDb,
            upstream: UpstreamConfig {
                host: "127.0.0.1".into(),
                port: env.db_port,
                user: "root".into(),
                password: "shield".into(),
                database: "app".into(),
                auth_database: Some("admin".into()),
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
        };
        let err = mongo::proxy::Proxy::bind(settings, audit::AuditHandle::disabled())
            .await
            .expect_err("root must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("read-only"), "[{tag}] got: {msg}");
    }
}

#[tokio::test]
async fn m2_scope_reads_and_js_operators_are_rejected() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let client = through_proxy(&env).await;
        let db = client.database("app");
        // aggregate is M2 scope: rejected today, never silently misbehaving.
        let err = db
            .run_command(doc! {"aggregate": "users", "pipeline": [], "cursor": {}})
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("agent-shieldr"), "[{tag}]");
        // $where in an allowed command is rejected by the deny-walk.
        let err = db
            .run_command(doc! {"find": "users", "filter": {"$where": "true"}})
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("$where"), "[{tag}]");
    }
}
```

Add `futures-util = "0.3"` to `[dev-dependencies]` if the driver's cursor `StreamExt` requires it (mongodb 3.x cursors implement `futures_util::Stream`; the crate is already in the tree via tokio-postgres — a dev-dep line adds no new crate).

- [ ] **Step 3: Run**

Run: `cargo test --test integration_mongo -- --test-threads=1`
Expected: all tests PASS against both images (first run pulls layers; pre-pull to avoid timeouts). Update `justfile` `test-integration`:

```make
test-integration:
    cargo test --test integration -- --test-threads=1
    cargo test --test pooler -- --test-threads=1
    cargo test --test supabase_engine -- --test-threads=1
    cargo test --test integration_mysql -- --test-threads=1
    cargo test --test integration_mongo -- --test-threads=1
```

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "test: MongoDB M1 integration suite (mongo:7.0 + 8.0, layer proofs, preflight refusal)"
```

---

### Task 11: M1 gate — verification sweep

**Files:**
- Modify: `CLAUDE.md` (layout paragraph), `DECISIONS.md` (only if the sweep surfaces new decisions)

- [ ] **Step 1: Full suite + lint**

Run, in order, each expected green:

```bash
just lint
just test-unit
just test          # full matrix: postgres, pgbouncer, supabase, mysql, mariadb, mongo x2
```

- [ ] **Step 2: Manual gate check with mongosh (optional but recommended)**

```bash
docker run -d --name m1gate -p 27017:27017 \
  -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=shield mongo:8.0
mongosh "mongodb://root:shield@127.0.0.1:27017/admin" --eval \
  'db.createUser({user:"ro",pwd:"ro",roles:[{role:"read",db:"app"}]}); db.getSiblingDB("app").users.insertOne({a:1})'
cargo run -- "mongodb://ro:ro@127.0.0.1:27017/app?authSource=admin" --listen 127.0.0.1:6499 &
mongosh "mongodb://127.0.0.1:6499/app?directConnection=true" --eval \
  'db.users.find().toArray(); try { db.users.insertOne({a:2}) } catch (e) { print("BLOCKED: " + e) }'
# expect: the find returns the doc; the insert prints BLOCKED with a agent-shieldr message
kill %1; docker rm -f m1gate
```

- [ ] **Step 3: Update `CLAUDE.md` layout paragraph**

In the "Layout" section, change the first sentence to name all three engines and append the mongo summary:

```markdown
Per-engine stacks under `src/pg/` (PostgreSQL), `src/mysql/` (MySQL/MariaDB),
and `src/mongo/` (MongoDB), selected by the upstream URL scheme in `main.rs`.
```

and after the mysql sentence:

```markdown
`src/mongo/` is command-based (no SQL): `wire.rs` OP_MSG framing,
`classify.rs` command allowlist + JS deny-walk, `scram.rs` upstream auth
core, `proxy/` preflight (privilege-verified read-only upstream user —
the layer-2 analog) + hello-terminating session relay.
```

- [ ] **Step 4: Gate review**

Confirm against the spec's M1 gate: reads work via mongosh/driver on both images; a write is rejected by layer 1; with layer 1 disabled the server refuses it for the read-role user; a write-capable upstream user refuses startup. All four are Task 10/11 evidence.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "docs: M1 gate sweep — layout notes, three-engine CLAUDE.md"
```

---

## Execution notes

- Tasks 1–8 need no Docker; Tasks 10–11 need Docker with `mongo:7.0` and `mongo:8.0` pre-pulled.
- Task order is strict: 2 (wire) and 4 (scram) are prerequisites of 5; 5 of 6; 6 of 7; 7 of 8; 8 of 9; 9 of 10.
- If a `bson`/`pbkdf2` API signature differs from the pinned version's, adjust names only — never weaken a deny-by-default structure to satisfy the compiler.
- M2 planning starts only after the Task 11 gate passes (milestone discipline per CLAUDE.md).





