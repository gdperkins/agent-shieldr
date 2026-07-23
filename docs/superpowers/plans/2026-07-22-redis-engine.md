# Redis Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a fourth engine to agent-shieldr: a read-only, masked, capped, audited RESP2 proxy for Redis 7/8, selected by `redis://`/`rediss://` upstream URLs.

**Architecture:** Raw-frame man-in-the-middle with dual auth termination, mirroring the MongoDB engine (`src/mongo/`): hand-rolled RESP2 framing in `src/redis/wire.rs`, a command-name allowlist + per-command key-spec table in `classify.rs`, Redis-aware mask rules in `masks.rs`, reply rewriting (deny-filtering, truncation, masking) in `reply.rs`, and a `proxy/` stack (preflight, upstream, client_side, session). Layer 1 is the proxy allowlist; layer 2 is a startup-verified read-only ACL upstream user (verified behaviorally — admin commands must FAIL, no-op write probes must FAIL, a read must SUCCEED).

**Tech Stack:** Rust, tokio, rustls (existing `net.rs` helpers). **No new runtime dependencies.** Dev-dependency: `redis` crate (tokio) as integration-test client; testcontainers images `redis:7-alpine` + `redis:8-alpine`.

**Authoritative spec:** `docs/superpowers/specs/2026-07-22-redis-engine-design.md`. Read it before starting any task.

## Global Constraints

- No new **runtime** dependencies. RESP2 framing and glob matching are hand-rolled. The `redis` crate is a **dev-dependency only**.
- `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` must pass at every commit; full test suite green at every milestone commit.
- Conventional-commit style (`feat:`, `fix:`, `test:`, `docs:`, `chore:`). **Never add AI/Claude attribution lines to commit messages.**
- Deny by default: unknown commands, unknown SCAN cursors, unparseable anything → refuse. When a call is ambiguous, pick the restrictive option and note it for the M6 DECISIONS.md entry.
- RESP2 only, both sides. The proxy never sends `HELLO 3` upstream; a client `HELLO 3` gets `-NOPROTO`.
- Data path: stream; never buffer a full result set. Only `SCAN`-family replies (bounded by the clamped `COUNT` hint) and single elements being rewritten are buffered.
- Do not modify PG/MySQL/Mongo engine behavior. Shared-file edits (`config.rs`, `main.rs`, `lib.rs`, justfile) must keep all existing tests passing.
- Integration tests: testcontainers, images pinned `redis:7-alpine` + `redis:8-alpine` (pre-pulled), `-- --test-threads=1`.

## File Structure

- Create: `src/redis/mod.rs`, `src/redis/wire.rs`, `src/redis/classify.rs`, `src/redis/masks.rs`, `src/redis/reply.rs`, `src/redis/proxy/mod.rs`, `src/redis/proxy/preflight.rs`, `src/redis/proxy/upstream.rs`, `src/redis/proxy/client_side.rs`, `src/redis/proxy/session.rs`
- Create: `tests/classifier_redis.rs`, `tests/integration_redis.rs`, `scripts/demo-redis.sh`
- Modify: `src/config.rs`, `src/main.rs`, `src/lib.rs`, `Cargo.toml`, `justfile`, `README.md`, `DECISIONS.md`, `CLAUDE.md`
- Modify (mechanical, new `Settings` field): `tests/integration.rs`, `tests/integration_mysql.rs`, `tests/integration_mongo.rs`, `tests/pooler.rs`, `tests/supabase_engine.rs`, `tests/supabase_live.rs` (wherever `Settings { .. }` is constructed literally)

---

# Milestone 1 — wire + classify + masks (no proxy)

### Task 1: `Engine::Redis` + `parse_redis_url` + `Settings.redis_masks`

**Files:**
- Modify: `src/config.rs` (Engine enum ~line 268, `parse_upstream_url` ~line 800, `Settings` ~line 288, mask parsing inside `resolve`, `INIT_TEMPLATE`)
- Modify: `src/main.rs` (scheme match ~line 42, run dispatch ~line 78, check dispatch ~line 197 — temporary `bail!` arms until Tasks 7/15)
- Modify: `src/lib.rs` (add `pub mod redis;`)
- Create: `src/redis/mod.rs`, `src/redis/masks.rs` (parse-only stub — full matching logic lands in Task 3)
- Modify: `tests/integration.rs`, `tests/integration_mysql.rs`, `tests/integration_mongo.rs`, `tests/pooler.rs`, `tests/supabase_engine.rs`, `tests/supabase_live.rs` (add `redis_masks: vec![]` to `Settings` literals — let the compiler find every site)

**Interfaces:**
- Produces: `Engine::Redis`; `config::parse_redis_url(url: &str) -> Result<UpstreamConfig>`; `Settings.redis_masks: Vec<crate::redis::masks::RedisMaskRule>`; `redis::masks::RedisMaskRule { key_glob: String, field: Option<String>, strategy: crate::masking::Strategy }` with `parse`, `parse_list`, `display`.

- [ ] **Step 1: Write failing config unit tests** (in `src/config.rs` `#[cfg(test)]`, next to the existing URL-parsing tests):

```rust
#[test]
fn parses_redis_url() {
    let (engine, cfg) = parse_upstream_url("redis://shield:pw@db.example.com:6380/2").unwrap();
    assert_eq!(engine, Engine::Redis);
    assert_eq!(cfg.host, "db.example.com");
    assert_eq!(cfg.port, 6380);
    assert_eq!(cfg.user, "shield");
    assert_eq!(cfg.password, "pw");
    assert_eq!(cfg.database, "2");
    assert_eq!(cfg.sslmode, SslMode::Disable);
}

#[test]
fn redis_url_defaults() {
    let (_, cfg) = parse_upstream_url("redis://localhost").unwrap();
    assert_eq!(cfg.port, 6379);
    assert_eq!(cfg.user, "default");
    assert_eq!(cfg.password, "");
    assert_eq!(cfg.database, "0");
}

#[test]
fn rediss_scheme_requires_tls() {
    let (_, cfg) = parse_upstream_url("rediss://u:p@host/0").unwrap();
    assert_eq!(cfg.sslmode, SslMode::Require);
    let (_, cfg) = parse_upstream_url("redis://u:p@host/0?tls=true").unwrap();
    assert_eq!(cfg.sslmode, SslMode::Require);
}

#[test]
fn redis_url_rejects_bad_db_index() {
    assert!(parse_upstream_url("redis://h/xyz").is_err());
    assert!(parse_upstream_url("redis://h/16").is_err());
}
```

- [ ] **Step 2: Run to verify failure**: `cargo test --lib parses_redis_url` → FAIL (no `Engine::Redis`, no parser).

- [ ] **Step 3: Implement.** In `src/config.rs`:
  - Add `Redis` to `enum Engine`.
  - Add to `parse_upstream_url`'s match: `"redis" | "rediss" => Ok((Engine::Redis, parse_redis_url(url)?)),` and update the final error string to mention all four scheme families.
  - Add `parse_redis_url`, mirroring `parse_mysql_url`'s shape (userinfo split, `[ipv6]` handling, `percent_decode`) with these deltas:

```rust
/// Parses `redis://[user[:pass]@]host[:port][/db][?tls=...|sslmode=...]`.
/// `rediss://` implies TLS (sslmode=require unless a stricter verify-* is given).
pub fn parse_redis_url(url: &str) -> Result<UpstreamConfig> {
    let invalid = |reason: &str| AgentShieldrError::InvalidUrl(format!("{reason} (in {url:?})"));
    let (secure, rest) = if let Some(r) = url.strip_prefix("rediss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("redis://") {
        (false, r)
    } else {
        return Err(invalid("must start with redis:// or rediss://").into());
    };
    let (main, query) = match rest.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (rest, None),
    };
    let (userinfo, hostpart) = match main.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, main),
    };
    // db index path is OPTIONAL (default "0"), unlike mysql/mongo.
    let (hostport, database) = match hostpart.split_once('/') {
        Some((hp, db)) if !db.is_empty() => (hp, db.to_string()),
        Some((hp, _)) => (hp, "0".to_string()),
        None => (hostpart, "0".to_string()),
    };
    if !database.chars().all(|c| c.is_ascii_digit())
        || database.parse::<u32>().map(|n| n > 15).unwrap_or(true)
    {
        return Err(invalid("db path must be an index 0-15").into());
    }
    // host/port: same [ipv6] + rsplit_once(':') logic as parse_mysql_url, default port 6379.
    // user/password: same percent_decode logic; DEFAULT USER IS "default" (no $USER fallback).
    // query params: "tls" (true|false), "sslmode"/"ssl-mode" via mysql_ssl_mode; anything else → invalid.
    // sslmode default: Disable; rediss:// → at least Require (keep verify-* if query asks).
    // Return UpstreamConfig { host, port, user, password, database, auth_database: None, sslmode }.
}
```

  - Add `pub redis_masks: Vec<crate::redis::masks::RedisMaskRule>` to `Settings`. In `resolve()`, find where `MaskRule::parse_list` is called on the raw mask string and branch: `Engine::Redis` → `redis_masks = RedisMaskRule::parse_list(&raw)?`, `masks = vec![]`; other engines unchanged with `redis_masks: vec![]`.
  - Add a `redis://` example line to `INIT_TEMPLATE` next to the mongo one (the existing test `init_template_documents_every_engine_scheme` at ~line 1000 asserts each scheme appears — extend it to assert `"redis://"`).
  - Create `src/redis/mod.rs`:

```rust
//! Redis engine: RESP2 read-only proxy. See docs/superpowers/specs/2026-07-22-redis-engine-design.md.
pub mod classify;
pub mod masks;
pub mod proxy;
pub mod reply;
pub mod wire;
```

  (Create empty `classify.rs`, `reply.rs`, `wire.rs`, `proxy/mod.rs` files with a `//!` doc line each so the crate compiles; they fill in over Tasks 2–8.)
  - Create `src/redis/masks.rs` with `RedisMaskRule` + `parse`/`parse_list`/`display` (full code in Task 3 Step 3 — implement it there; for this task a compiling struct + `parse` returning `Err` for empty input and the real split logic is required because config tests in Step 1 don't exercise it yet).
  - `src/lib.rs`: add `pub mod redis;` (alphabetical, after `pub mod pg;` per existing ordering — actually between `net` and `rules`; match sorted order).
  - `src/main.rs`: scheme match gets `config::Engine::Redis => "redis",`; the `run` match and `check` match get arms `config::Engine::Redis => anyhow::bail!("redis engine wired in a later task"),` (replaced in Tasks 7 and 15).
  - Add `redis_masks: vec![]` to every `Settings` literal the compiler flags in `tests/*.rs`.

- [ ] **Step 4: Verify**: `cargo test --lib` → PASS (all config tests incl. new ones). `cargo clippy --all-targets -- -D warnings && cargo fmt --check` → clean. `cargo test --test integration_mongo -- --test-threads=1` compiles (run one test to confirm the Settings-literal fix, or at minimum `cargo build --tests`).

- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis engine scaffolding — Engine::Redis, redis:// URL parsing, redis_masks settings"`

---

### Task 2: RESP2 codec (`wire.rs`)

**Files:**
- Create: `src/redis/wire.rs` (tests in-module `#[cfg(test)]`)

**Interfaces:**
- Produces (consumed by every later task):

```rust
pub const MAX_BUFFERED_BULK: usize = 16 * 1024 * 1024; // buffered reads only; raw relay is unbounded+chunked
pub const MAX_DEPTH: usize = 32;
pub const MAX_REQUEST_ARGS: usize = 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum RespValue { Simple(Vec<u8>), Error(Vec<u8>), Int(i64), Bulk(Vec<u8>), NullBulk, Array(Vec<RespValue>), NullArray }

#[derive(Debug)]
pub enum RespHeader { Simple(Vec<u8>), Error(Vec<u8>), Int(i64), Bulk(i64), Array(i64) } // Bulk(-1)/Array(-1) = null

pub struct RespReader<R> { /* tokio::io::BufReader<R> */ }
impl<R: tokio::io::AsyncRead + Unpin + Send> RespReader<R> {
    pub fn new(inner: R) -> Self;
    pub async fn read_header(&mut self) -> anyhow::Result<RespHeader>;          // one type byte + line
    pub async fn read_bulk_body(&mut self, len: usize) -> anyhow::Result<Vec<u8>>; // len bytes + CRLF, cap MAX_BUFFERED_BULK
    pub async fn read_value(&mut self) -> anyhow::Result<RespValue>;            // recursive, depth/size-capped
    pub async fn read_request(&mut self) -> anyhow::Result<Option<Vec<Vec<u8>>>>; // None = clean EOF before type byte
    pub async fn copy_bulk_body<W: tokio::io::AsyncWrite + Unpin>(&mut self, len: usize, out: &mut W) -> anyhow::Result<()>; // chunked, 8 KiB buffer
    pub async fn relay_raw<W: tokio::io::AsyncWrite + Unpin>(&mut self, out: &mut W) -> anyhow::Result<()>; // one full value, streamed, recursive
}

pub fn encode_value(v: &RespValue, out: &mut Vec<u8>);
pub fn encode_command(args: &[Vec<u8>]) -> Vec<u8>;     // *N + $len args
pub fn encode_error(msg: &str) -> Vec<u8>;              // "-msg\r\n" (msg must not contain CR/LF)
pub fn encode_simple(s: &str) -> Vec<u8>;
pub fn encode_array_header(n: i64, out: &mut Vec<u8>);
```

- [ ] **Step 1: Write failing tests** in `src/redis/wire.rs` `#[cfg(test)]` (RespReader over `&[u8]` slices works because `&[u8]: AsyncRead`):

```rust
#[tokio::test]
async fn parses_request_array() {
    let mut r = RespReader::new(&b"*2\r\n$3\r\nGET\r\n$4\r\nuser\r\n"[..]);
    assert_eq!(r.read_request().await.unwrap(), Some(vec![b"GET".to_vec(), b"user".to_vec()]));
    assert_eq!(r.read_request().await.unwrap(), None); // clean EOF
}

#[tokio::test]
async fn rejects_inline_commands() {
    let mut r = RespReader::new(&b"PING\r\n"[..]);
    assert!(r.read_request().await.is_err());
}

#[tokio::test]
async fn reads_all_reply_types() {
    let wire = b"+OK\r\n-ERR boom\r\n:42\r\n$5\r\nhello\r\n$-1\r\n*-1\r\n*2\r\n$1\r\na\r\n:1\r\n";
    let mut r = RespReader::new(&wire[..]);
    assert_eq!(r.read_value().await.unwrap(), RespValue::Simple(b"OK".to_vec()));
    assert_eq!(r.read_value().await.unwrap(), RespValue::Error(b"ERR boom".to_vec()));
    assert_eq!(r.read_value().await.unwrap(), RespValue::Int(42));
    assert_eq!(r.read_value().await.unwrap(), RespValue::Bulk(b"hello".to_vec()));
    assert_eq!(r.read_value().await.unwrap(), RespValue::NullBulk);
    assert_eq!(r.read_value().await.unwrap(), RespValue::NullArray);
    assert_eq!(r.read_value().await.unwrap(),
        RespValue::Array(vec![RespValue::Bulk(b"a".to_vec()), RespValue::Int(1)]));
}

#[tokio::test]
async fn encode_roundtrip() {
    let v = RespValue::Array(vec![RespValue::Bulk(b"x".to_vec()), RespValue::NullBulk, RespValue::Int(-7)]);
    let mut out = Vec::new();
    encode_value(&v, &mut out);
    let mut r = RespReader::new(&out[..]);
    assert_eq!(r.read_value().await.unwrap(), v);
}

#[tokio::test]
async fn relay_raw_streams_nested_value_verbatim() {
    let wire = b"*3\r\n$3\r\nfoo\r\n*2\r\n:1\r\n+OK\r\n$-1\r\n";
    let mut r = RespReader::new(&wire[..]);
    let mut out = Vec::new();
    r.relay_raw(&mut out).await.unwrap();
    assert_eq!(out, wire);
}

#[tokio::test]
async fn depth_and_size_limits_fail_closed() {
    let mut deep = Vec::new();
    for _ in 0..40 { deep.extend_from_slice(b"*1\r\n"); }
    deep.extend_from_slice(b":1\r\n");
    assert!(RespReader::new(&deep[..]).read_value().await.is_err());
    // oversized bulk header
    assert!(RespReader::new(&b"$99999999999\r\nx"[..]).read_value().await.is_err());
}
```

Also test: `encode_command` output bytes exactly; malformed CRLF (`$3\r\nabcXY`) errors; `read_request` rejects >`MAX_REQUEST_ARGS` args and non-bulk elements.

- [ ] **Step 2: Run to verify failure**: `cargo test --lib redis::wire` → FAIL (unimplemented).

- [ ] **Step 3: Implement.** Notes for the implementation:
  - `read_line`: read until `\n` via `BufReader::read_until`, require trailing `\r\n`, cap line length at 64 KiB, strip terminator.
  - `read_header`: first byte selects variant; `+`/`-` → rest of line; `:` → parse i64; `$`/`*` → parse i64 (≥ −1; `Bulk(n)` cap `n <= MAX_BUFFERED_BULK as i64` is enforced by *buffered* readers, not by `read_header` itself, so `relay_raw`/`copy_bulk_body` can stream bigger).
  - `read_value`: `read_header` then recurse; track depth (`fn read_value_depth(&mut self, depth: usize)`), error if `depth > MAX_DEPTH`; `Bulk(n)` → `read_bulk_body` (cap applies).
  - `read_request`: peek EOF (`read` of type byte returning 0 bytes → `Ok(None)`); first byte must be `*`; elements must all be `$` bulks.
  - `relay_raw`: `read_header`, re-encode the header line to `out`, then: Bulk(n≥0) → `copy_bulk_body`; Array(n≥0) → recurse n times (depth-capped); others done. Flush is the caller's job.
  - `encode_error` must replace any `\r`/`\n` in `msg` with space (protocol injection guard).

- [ ] **Step 4: Verify**: `cargo test --lib redis::wire` → PASS. `just lint` → clean.

- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis RESP2 codec — streaming reader, encoders, raw relay"`

---

### Task 3: glob matching + Redis mask rules (`masks.rs`)

**Files:**
- Modify: `src/redis/masks.rs`
- Create: `tests/classifier_redis.rs` (mask + glob sections; classify sections arrive in Task 4)

**Interfaces:**
- Consumes: `crate::masking::{Strategy, apply_strategy}` (`apply_strategy(Strategy, &[u8]) -> Option<Vec<u8>>`, `None` = null), `crate::errors::AgentShieldrError`.
- Produces:

```rust
pub fn glob_match(pattern: &[u8], text: &[u8]) -> bool;      // Redis stringmatchlen: * ? [a-e] [^a] \x
pub struct RedisMaskRule { pub key_glob: String, pub field: Option<String>, pub strategy: Strategy }
impl RedisMaskRule {
    pub fn parse(rule: &str) -> Result<RedisMaskRule, AgentShieldrError>;
    pub fn parse_list(list: &str) -> Result<Vec<RedisMaskRule>, AgentShieldrError>;
    pub fn display(&self) -> String;                          // for the startup banner
}
#[derive(Debug, Clone, Default)]
pub struct KeyMaskPlan { pub whole: Option<Strategy>, pub fields: Vec<(String, Strategy)> }
impl KeyMaskPlan { pub fn is_empty(&self) -> bool; pub fn field_strategy(&self, field: &[u8]) -> Option<Strategy>; }
pub fn plan_for_key(rules: &[RedisMaskRule], key: &[u8]) -> KeyMaskPlan;
pub fn mask_value(strategy: Strategy, v: &RespValue) -> RespValue; // Bulk→apply_strategy (None→NullBulk); Int/Simple degrade to NullBulk; NullBulk stays; Array→map elements
```

- [ ] **Step 1: Write failing tests** in `tests/classifier_redis.rs`:

```rust
use agent_shieldr::masking::Strategy;
use agent_shieldr::redis::masks::{glob_match, plan_for_key, RedisMaskRule};

#[test]
fn glob_semantics() {
    assert!(glob_match(b"user:*", b"user:42"));
    assert!(glob_match(b"*", b"anything"));
    assert!(glob_match(b"h?llo", b"hallo"));
    assert!(glob_match(b"h[ae]llo", b"hello"));
    assert!(!glob_match(b"h[^e]llo", b"hello"));
    assert!(glob_match(b"a\\*b", b"a*b"));      // escaped star is literal
    assert!(!glob_match(b"user:*", b"session:42"));
    assert!(glob_match(b"user:*:profile", b"user:42:profile"));
}

#[test]
fn parses_whole_value_rule() {
    let r = RedisMaskRule::parse("session:*").unwrap();
    assert_eq!(r.key_glob, "session:*");
    assert_eq!(r.field, None);
    assert_eq!(r.strategy, Strategy::Redact);   // default
    let r = RedisMaskRule::parse("session:*:redact").unwrap(); // strategy suffix
    assert_eq!(r.key_glob, "session:*");
    let r = RedisMaskRule::parse("cache.v2:*.*:hash").unwrap(); // glob.* forces whole-value
    assert_eq!(r.key_glob, "cache.v2:*");
    assert_eq!(r.field, None);
    assert_eq!(r.strategy, Strategy::Hash);
}

#[test]
fn parses_field_rule() {
    let r = RedisMaskRule::parse("user:*.email:partial").unwrap();
    assert_eq!(r.key_glob, "user:*");
    assert_eq!(r.field.as_deref(), Some("email"));
    assert_eq!(r.strategy, Strategy::Partial);
    let r = RedisMaskRule::parse("*.ssn").unwrap();  // any key, field ssn
    assert_eq!(r.key_glob, "*");
    assert_eq!(r.field.as_deref(), Some("ssn"));
}

#[test]
fn rejects_bad_rules() {
    assert!(RedisMaskRule::parse("").is_err());
    assert!(RedisMaskRule::parse(":redact").is_err());
    assert!(RedisMaskRule::parse("user:*.email:bogus").is_err()); // unknown strategy = error, not field
    assert!(RedisMaskRule::parse(".email").is_err());             // empty glob
}

#[test]
fn plan_resolution_first_whole_all_fields() {
    let rules = RedisMaskRule::parse_list("user:*.email:email,user:*.ssn:partial,session:*:null").unwrap();
    let p = plan_for_key(&rules, b"user:7");
    assert!(p.whole.is_none());
    assert_eq!(p.fields.len(), 2);
    assert_eq!(p.field_strategy(b"email"), Some(Strategy::Email));
    assert_eq!(p.field_strategy(b"EMAIL"), Some(Strategy::Email)); // case-insensitive like MaskRule
    let p = plan_for_key(&rules, b"session:abc");
    assert_eq!(p.whole, Some(Strategy::Null));
    let p = plan_for_key(&rules, b"other");
    assert!(p.is_empty());
}
```

- [ ] **Step 2: Run to verify failure**: `cargo test --test classifier_redis` → FAIL.

- [ ] **Step 3: Implement.**
  - `glob_match`: iterative/recursive port of Redis `stringmatchlen` (pattern chars `*` greedy-with-backtrack, `?`, `[` classes with leading `^` negation and `a-b` ranges, `\` escapes next byte literally; unterminated `[` treats rest literally). Bytes, not chars.
  - `RedisMaskRule::parse`:
    1. Strategy split: `rule.rsplit_once(':')` — if the suffix parses via `Strategy::parse`, use it and keep the prefix as target; **an unknown suffix that is alphabetic-only and the target contains a `.` field separator → error** (catches `:bogus` typos) — concretely: after the field split below, if the ORIGINAL rule ended in `:<word>` where `<word>` is not a strategy AND `<word>` contains no glob metachars (`*?[]`), reject with "unknown strategy". Otherwise no strategy suffix (globs like `session:*` keep their `:`), default `Strategy::Redact`.
    2. Field split: `target.rsplit_once('.')` — `Some((glob, field))` with `field == "*"` → whole-value on `glob`; `Some((glob, field))` non-empty both → field rule; `None` → whole-value on target. Empty glob or empty field → error.
  - `plan_for_key`: `whole` = first whole-value rule whose glob matches the key; `fields` = every field rule whose glob matches (later duplicates of the same field name ignored — first wins, matching `MaskRule` precedence).
  - `field_strategy`: `eq_ignore_ascii_case` on the field name.
  - `mask_value`: `Bulk(b)` → `apply_strategy(strategy, &b)` mapping `None`→`NullBulk`, `Some(v)`→`Bulk(v)`; `Int`/`Simple` → `NullBulk` (non-string degrades to null, the Mongo precedent); `NullBulk`/`NullArray` unchanged; `Array(els)` → `Array(map mask_value)`.
  - Ensure Task 1's `resolve()` branch now compiles against the real `parse_list`.

- [ ] **Step 4: Verify**: `cargo test --test classifier_redis` → PASS; `cargo test --lib` still green; `just lint`.

- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis glob matcher + redis-aware mask rules (whole-value and hash-field)"`

---

### Task 4: command classifier (`classify.rs`) — M1 gate

**Files:**
- Modify: `src/redis/classify.rs`
- Modify: `tests/classifier_redis.rs` (classify section)
- Modify: `justfile` (test-unit gains `cargo test --test classifier_redis`)

**Interfaces:**
- Consumes: `masks::glob_match`.
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyShape {
    Opaque,                // metadata/scalars: relay raw, no cap, no mask (PING, TTL, INFO, COMMAND, …)
    Value,                 // one value of keys[0]: GET, GETRANGE, LINDEX
    Values,                // element array of keys[0]: LRANGE, SMEMBERS, ZRANGE… (withscores ⇒ stride 2)
    PositionalValues,      // MGET: element i ↔ keys[i]
    FieldValue,            // HGET: value of fields[0]
    PositionalFieldValues, // HMGET: element i ↔ fields[i]
    Pairs,                 // HGETALL: flat field,value pairs
    HashValues,            // HVALS: values only (over-mask if any field rule matches key)
    Scan,                  // SCAN/SSCAN/HSCAN/ZSCAN: [cursor, inner]
}

#[derive(Debug, Clone)]
pub struct RelayPlan {
    pub args: Vec<Vec<u8>>,       // possibly Layer A-rewritten (Task 11)
    pub name: String,             // canonical lowercase, subcommand joined: "memory usage"
    pub keys: Vec<Vec<u8>>,
    pub fields: Vec<Vec<u8>>,     // HGET/HMGET requested fields
    pub shape: ReplyShape,
    pub withscores: bool,
    pub clamped: bool,            // Layer A rewrote something (Task 11)
}

#[derive(Debug)]
pub enum Verdict {
    Relay(RelayPlan),
    Refuse(String),               // session sends "-NOPERM agent-shieldr: {reason}"
    Hello { protover: Option<i64> },
    Auth,
    Reset,
    Quit,
}

pub struct Policy<'a> { pub deny_keys: &'a [String], pub max_rows: i64, pub layer1_enforce: bool }
pub fn classify(args: &[Vec<u8>], policy: &Policy) -> Verdict;
```

- [ ] **Step 1: Write failing tests** in `tests/classifier_redis.rs` (representative excerpts — write the full matrix):

```rust
use agent_shieldr::redis::classify::{classify, Policy, ReplyShape, Verdict};

fn pol(deny: &[String]) -> Policy<'_> { Policy { deny_keys: deny, max_rows: 1000, layer1_enforce: true } }
fn cmd(parts: &[&str]) -> Vec<Vec<u8>> { parts.iter().map(|p| p.as_bytes().to_vec()).collect() }

#[test]
fn allows_reads_with_shapes() {
    for (c, shape) in [
        (vec!["GET", "user:1"], ReplyShape::Value),
        (vec!["MGET", "a", "b"], ReplyShape::PositionalValues),
        (vec!["HGETALL", "user:1"], ReplyShape::Pairs),
        (vec!["HGET", "user:1", "email"], ReplyShape::FieldValue),
        (vec!["HVALS", "user:1"], ReplyShape::HashValues),
        (vec!["LRANGE", "log", "0", "-1"], ReplyShape::Values),
        (vec!["SCAN", "0"], ReplyShape::Scan),
        (vec!["TTL", "user:1"], ReplyShape::Opaque),
        (vec!["INFO"], ReplyShape::Opaque),
        (vec!["MEMORY", "USAGE", "user:1"], ReplyShape::Opaque),
    ] {
        match classify(&cmd(&c), &pol(&[])) {
            Verdict::Relay(p) => assert_eq!(p.shape, shape, "{c:?}"),
            v => panic!("{c:?} → {v:?}"),
        }
    }
}

#[test]
fn zrange_withscores_flag() {
    match classify(&cmd(&["ZRANGE", "z", "0", "-1", "WITHSCORES"]), &pol(&[])) {
        Verdict::Relay(p) => { assert_eq!(p.shape, ReplyShape::Values); assert!(p.withscores); }
        v => panic!("{v:?}"),
    }
}

#[test]
fn denies_writes_admin_and_footguns() {
    for c in [
        vec!["SET", "k", "v"], vec!["DEL", "k"], vec!["FLUSHALL"], vec!["KEYS", "*"],
        vec!["SORT", "l"], vec!["SORT_RO", "l"], vec!["DUMP", "k"], vec!["RANDOMKEY"],
        vec!["SRANDMEMBER", "s"], vec!["EVAL", "return 1", "0"], vec!["SUBSCRIBE", "ch"],
        vec!["MULTI"], vec!["CONFIG", "GET", "maxmemory"], vec!["ACL", "WHOAMI"],
        vec!["GETEX", "k"], vec!["GETDEL", "k"], vec!["TOUCH", "k"], vec!["XREAD", "COUNT", "1", "STREAMS", "s", "0"],
        vec!["CLIENT", "LIST"], vec!["OBJECT", "ENCODING", "k"], vec!["WAIT", "0", "0"],
        vec!["NOTACOMMAND"],
    ] {
        assert!(matches!(classify(&cmd(&c), &pol(&[])), Verdict::Refuse(_)), "{c:?} must refuse");
    }
}

#[test]
fn deny_keys_match_every_key_position() {
    let deny = vec!["secret:*".to_string()];
    assert!(matches!(classify(&cmd(&["GET", "secret:1"]), &pol(&deny)), Verdict::Refuse(_)));
    assert!(matches!(classify(&cmd(&["MGET", "ok", "secret:1"]), &pol(&deny)), Verdict::Refuse(_)));
    assert!(matches!(classify(&cmd(&["HGETALL", "secret:1"]), &pol(&deny)), Verdict::Refuse(_)));
    assert!(matches!(classify(&cmd(&["GET", "public:1"]), &pol(&deny)), Verdict::Relay(_)));
}

#[test]
fn connection_commands_terminate_at_proxy() {
    assert!(matches!(classify(&cmd(&["AUTH", "x", "y"]), &pol(&[])), Verdict::Auth));
    assert!(matches!(classify(&cmd(&["HELLO"]), &pol(&[])), Verdict::Hello { protover: None }));
    assert!(matches!(classify(&cmd(&["HELLO", "3"]), &pol(&[])), Verdict::Hello { protover: Some(3) }));
    assert!(matches!(classify(&cmd(&["RESET"]), &pol(&[])), Verdict::Reset));
    assert!(matches!(classify(&cmd(&["QUIT"]), &pol(&[])), Verdict::Quit));
}

#[test]
fn subcommand_gating() {
    assert!(matches!(classify(&cmd(&["CLIENT", "SETNAME", "app"]), &pol(&[])), Verdict::Relay(_)));
    assert!(matches!(classify(&cmd(&["COMMAND", "DOCS", "get"]), &pol(&[])), Verdict::Relay(_)));
    assert!(matches!(classify(&cmd(&["COMMAND", "GETKEYS", "get", "k"]), &pol(&[])), Verdict::Refuse(_)));
    assert!(matches!(classify(&cmd(&["MEMORY", "DOCTOR"]), &pol(&[])), Verdict::Refuse(_)));
}

#[test]
fn arity_violations_refuse() {
    assert!(matches!(classify(&cmd(&["GET"]), &pol(&[])), Verdict::Refuse(_)));
    assert!(matches!(classify(&cmd(&["HGET", "k"]), &pol(&[])), Verdict::Refuse(_)));
    assert!(matches!(classify(&cmd(&[]), &pol(&[])), Verdict::Refuse(_)));
}

#[test]
fn layer1_disabled_still_blocks_nothing_extra() {
    // layer1_enforce=false relays even a write (integration proves layer 2 stops it).
    let p = Policy { deny_keys: &[], max_rows: 1000, layer1_enforce: false };
    assert!(matches!(classify(&cmd(&["SET", "k", "v"]), &p), Verdict::Relay(_)));
}
```

- [ ] **Step 2: Run to verify failure**: `cargo test --test classifier_redis` → FAIL.

- [ ] **Step 3: Implement.** Structure:

```rust
enum KeySpec { None, Single(usize), AllFrom(usize), UpTo2 } // UpTo2: XRANGE key start end → Single(1); keep only variants actually used
struct CommandSpec { name: &'static str, min_args: usize, keys: KeySpec, shape: ReplyShape }

const COMMANDS: &[CommandSpec] = &[
    // strings/keys
    spec("get", 2, Single(1), Value), spec("mget", 2, AllFrom(1), PositionalValues),
    spec("strlen", 2, Single(1), Opaque), spec("getrange", 4, Single(1), Value),
    spec("exists", 2, AllFrom(1), Opaque), spec("type", 2, Single(1), Opaque),
    spec("ttl", 2, Single(1), Opaque), spec("pttl", 2, Single(1), Opaque),
    spec("expiretime", 2, Single(1), Opaque), spec("pexpiretime", 2, Single(1), Opaque),
    // hashes
    spec("hget", 3, Single(1), FieldValue), spec("hmget", 3, Single(1), PositionalFieldValues),
    spec("hgetall", 2, Single(1), Pairs), spec("hkeys", 2, Single(1), Opaque),
    spec("hvals", 2, Single(1), HashValues), spec("hlen", 2, Single(1), Opaque),
    spec("hexists", 3, Single(1), Opaque), spec("hstrlen", 3, Single(1), Opaque),
    spec("hscan", 3, Single(1), Scan),
    // lists
    spec("lrange", 4, Single(1), Values), spec("llen", 2, Single(1), Opaque),
    spec("lindex", 3, Single(1), Value), spec("lpos", 3, Single(1), Opaque),
    // sets
    spec("smembers", 2, Single(1), Values), spec("scard", 2, Single(1), Opaque),
    spec("sismember", 3, Single(1), Opaque), spec("smismember", 3, Single(1), Opaque),
    spec("sscan", 3, Single(1), Scan),
    // sorted sets
    spec("zrange", 4, Single(1), Values), spec("zrangebyscore", 4, Single(1), Values),
    spec("zrangebylex", 4, Single(1), Values), spec("zrevrange", 4, Single(1), Values),
    spec("zscore", 3, Single(1), Opaque), spec("zmscore", 3, Single(1), Opaque),
    spec("zcard", 2, Single(1), Opaque), spec("zcount", 4, Single(1), Opaque),
    spec("zrank", 3, Single(1), Opaque), spec("zrevrank", 3, Single(1), Opaque),
    spec("zscan", 3, Single(1), Scan),
    // streams / bitmaps
    spec("xrange", 4, Single(1), Values), spec("xrevrange", 4, Single(1), Values),
    spec("xlen", 2, Single(1), Opaque),
    spec("bitcount", 2, Single(1), Opaque), spec("getbit", 3, Single(1), Opaque),
    spec("bitpos", 3, Single(1), Opaque),
    // discovery + metadata
    spec("scan", 2, None, Scan),
    spec("ping", 1, None, Opaque), spec("echo", 2, None, Opaque),
    spec("select", 2, None, Opaque), spec("dbsize", 1, None, Opaque),
    spec("info", 1, None, Opaque), spec("time", 1, None, Opaque),
];
```

  `classify` flow:
  1. Empty args or non-UTF8 command name → Refuse("malformed command").
  2. Uppercase-insensitive name; match `auth`/`hello`/`reset`/`quit` → terminal verdicts (`hello` parses `args[1]` as i64 protover when present; unparseable → `Refuse`).
  3. Subcommand families handled explicitly before the table: `memory` (only `usage` + key at args[2] → Opaque, keys=[args[2]]), `command` (no-arg, or subcommand ∈ {docs, info, count, list} → Opaque, no keys), `client` (subcommand ∈ {setname, getname, setinfo} → Opaque).
  4. If `!policy.layer1_enforce` → `Relay` with best-effort plan (shape Opaque, no keys) — the integration suite uses this to prove layer 2 alone stops writes.
  5. Table lookup; miss → `Refuse(format!("command '{name}' is not allowed (read-only proxy)"))`. `keys` special-case: refuse with "use SCAN" for `keys`, dedicated reasons for `sort`/`sort_ro`, `dump`, randoms, `xread`, scripting, `multi`/`exec`/`watch`/`discard`, pub/sub verbs — a `DENIED_WITH_REASON: &[(&str, &str)]` table checked before the generic miss.
  6. Arity: `args.len() < min_args` → Refuse.
  7. Extract keys per `KeySpec`; `hget`/`hmget` also fill `fields` (args[2..]); `zrange`-family scans trailing args case-insensitively for `WITHSCORES` → `withscores`.
  8. Deny-keys: any key ∨ any glob → `Refuse(format!("key '{}' is denied by policy", …))` (lossy UTF-8 for display).
  9. `Relay(RelayPlan { args: args.to_vec(), … , clamped: false })`.

- [ ] **Step 4: Verify (M1 gate)**: `cargo test --test classifier_redis` → PASS; `cargo test --lib` → PASS; `just lint` → clean. Add to justfile `test-unit`: `cargo test --test classifier_redis`.

- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis command classifier — allowlist, key specs, deny-keys, proxy-terminated verbs (M1)"`

---

# Milestone 2 — proxy end-to-end

### Task 5: upstream connection (`proxy/upstream.rs`)

**Files:**
- Create: `src/redis/proxy/upstream.rs`; modify `src/redis/proxy/mod.rs` to declare modules (full body in Task 7):

```rust
//! Redis engine: listener, connection lifecycle, layer-2 policy.
pub mod client_side;
pub mod preflight;
pub mod session;
pub mod upstream;
```
(with empty stub files for the not-yet-built modules so it compiles)

**Interfaces:**
- Consumes: `crate::net::{wrap_tls, BoxedStream}`, `crate::config::{SslMode, UpstreamConfig}`, `wire::*`.
- Produces:

```rust
pub struct UpstreamConn {
    pub rd: wire::RespReader<tokio::io::ReadHalf<BoxedStream>>,
    pub wr: tokio::io::WriteHalf<BoxedStream>,
}
impl UpstreamConn {
    /// Buffered request/reply — preflight + auth only, never the data path.
    pub async fn command(&mut self, args: &[&[u8]]) -> anyhow::Result<wire::RespValue>;
}
/// TCP → optional TLS → AUTH (iff password set) → SELECT (iff db != "0").
pub async fn connect(cfg: &UpstreamConfig, timeout: std::time::Duration) -> anyhow::Result<UpstreamConn>;
```

- [ ] **Step 1: Write the failing test.** No live server at unit level — test `UpstreamConn::command` framing against an in-memory duplex: `tokio::io::duplex(1024)`, boxed as `BoxedStream`, with a test task scripting the server side (assert received `*2\r\n$4\r\nAUTH…`, reply `+OK\r\n`). Place in-module:

```rust
#[tokio::test]
async fn command_frames_and_parses() {
    let (client, mut server) = tokio::io::duplex(4096);
    let boxed: crate::net::BoxedStream = Box::new(client);
    let (rd, wr) = tokio::io::split(boxed);
    let mut conn = UpstreamConn { rd: wire::RespReader::new(rd), wr };
    let t = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = vec![0u8; 64];
        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"*1\r\n$4\r\nPING\r\n");
        server.write_all(b"+PONG\r\n").await.unwrap();
    });
    let v = conn.command(&[b"PING"]).await.unwrap();
    assert_eq!(v, wire::RespValue::Simple(b"PONG".to_vec()));
    t.await.unwrap();
}
```

- [ ] **Step 2: Run**: `cargo test --lib redis::proxy::upstream` → FAIL.

- [ ] **Step 3: Implement.** `connect`: `tokio::time::timeout` wraps each await; `TcpStream::connect((host, port))`; `set_nodelay(true)`; `SslMode::Disable` → `Box::new(tcp)`, else `net::wrap_tls(tcp, &cfg.host, cfg.sslmode)` (Redis has no protocol-level STARTTLS — TLS from byte 0, so `wrap_tls` directly is correct). `tokio::io::split`. If `!cfg.password.is_empty()`: `command(&[b"AUTH", cfg.user.as_bytes(), cfg.password.as_bytes()])` must return `Simple("OK")`, else bail with the server error text (actionable: mentions checking user/password). If `cfg.database != "0"`: `SELECT <db>` must return `Simple("OK")`. `command`: `encode_command` (build `Vec<Vec<u8>>` from refs), `write_all` + `flush`, `read_value`.

- [ ] **Step 4: Verify**: `cargo test --lib redis::proxy` → PASS; `just lint`.

- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis upstream connect — TLS, AUTH, SELECT, buffered command helper"`

---

### Task 6: preflight (`proxy/preflight.rs`)

**Files:**
- Create: `src/redis/proxy/preflight.rs`

**Interfaces:**
- Consumes: `upstream::{connect, UpstreamConn}`.
- Produces:

```rust
#[derive(Debug, Clone)]
pub struct ServerSnapshot { pub version: String, pub role: String }
/// Layer-2 gate. Startup fails unless every check passes (see spec decision 3).
pub async fn snapshot(cfg: &UpstreamConfig, timeout: Duration) -> anyhow::Result<ServerSnapshot>;
/// Split out for unit testing: INFO text → (version, cluster_enabled, role).
pub fn parse_info(info: &str) -> (Option<String>, bool, Option<String>);
/// Split out for unit testing: probe evaluation.
pub fn write_probe_ok(reply: &wire::RespValue) -> bool;  // Error containing NOPERM/READONLY → true; anything else → false
pub fn admin_probe_ok(reply: &wire::RespValue) -> bool;  // Error(_) → true (denied = good); success → false
```

- [ ] **Step 1: Failing unit tests** (in-module) for the pure parts:

```rust
#[test]
fn info_parsing() {
    let info = "# Server\r\nredis_version:7.4.1\r\ncluster_enabled:0\r\n# Replication\r\nrole:master\r\n";
    let (v, cl, role) = parse_info(info);
    assert_eq!(v.as_deref(), Some("7.4.1"));
    assert!(!cl);
    assert_eq!(role.as_deref(), Some("master"));
    let (_, cl, _) = parse_info("cluster_enabled:1\r\n");
    assert!(cl);
}

#[test]
fn probe_evaluation_fails_closed() {
    use wire::RespValue as V;
    assert!(write_probe_ok(&V::Error(b"NOPERM this user has no permissions to run the 'del' command".to_vec())));
    assert!(write_probe_ok(&V::Error(b"READONLY You can't write against a read only replica.".to_vec())));
    assert!(!write_probe_ok(&V::Int(0)));                    // DEL succeeded → privileged
    assert!(!write_probe_ok(&V::Error(b"ERR weird".to_vec()))); // unknown error → not proof of denial
    assert!(admin_probe_ok(&V::Error(b"NOPERM ...".to_vec())));
    assert!(!admin_probe_ok(&V::Array(vec![])));             // ACL GETUSER succeeded → admin → fail
}
```

- [ ] **Step 2: Run**: `cargo test --lib redis::proxy::preflight` → FAIL.

- [ ] **Step 3: Implement `snapshot`** — sequence, each step with an actionable error naming the documented ACL recipe (`ACL SETUSER shield_ro on >PASSWORD ~* resetchannels -@all +@read +@connection +info +command +select +dbsize +time +memory|usage +client|setname +client|getname +client|setinfo`):
  1. `connect(cfg, timeout)` (authenticates + selects).
  2. `INFO` → must be `Bulk`; `parse_info`; missing version → bail; `cluster_enabled` → bail "Redis Cluster upstreams are not supported (standalone only)"; role defaults `"master"` if absent.
  3. Random suffix: `let k = format!("agent-shieldr:probe:{}", hex::encode(rand::random::<[u8; 16]>()));`
  4. `ACL GETUSER <cfg.user>` → `admin_probe_ok` must be true, else bail "upstream user holds admin privileges".
  5. `CONFIG GET maxmemory` → `admin_probe_ok` must be true.
  6. `DEL <k>` → `write_probe_ok` must be true, else bail "upstream user can write (DEL was not denied)".
  7. `EXPIRE <k> 100` → `write_probe_ok` must be true.
  8. `GET <k>` → must be `NullBulk` (or `Bulk`) — an `Error` here means reads are not granted → bail "upstream user cannot read".
  9. Return `ServerSnapshot { version, role }`.
  `parse_info`: split lines on `\r\n`/`\n`, `key:value` pairs; `write_probe_ok`: uppercase error text starts with/contains `NOPERM` or `READONLY`.

- [ ] **Step 4: Verify**: `cargo test --lib redis::proxy` → PASS; `just lint`.

- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis preflight — INFO snapshot, cluster refusal, behavioral read-only verification"`

---

### Task 7: listener + client side + session relay core + CLI wiring

**Files:**
- Create: `src/redis/proxy/mod.rs` (real body), `src/redis/proxy/client_side.rs`, `src/redis/proxy/session.rs`
- Modify: `src/main.rs` (replace the Task 1 `bail!` in `run`'s match; `check` still bails until Task 15)

**Interfaces:**
- Consumes: everything above.
- Produces:

```rust
// proxy/mod.rs — mirror src/mongo/proxy/mod.rs lines 15-97 exactly, with:
pub struct Shared {
    pub settings: Settings,
    pub audit: AuditHandle,
    pub snapshot: preflight::ServerSnapshot,
    // deny_keys used directly from settings.deny_tables (raw globs — no DenyTable parse;
    // Redis keys are single-level, the schema split would corrupt globs containing '.')
}
pub struct Proxy { /* listener + Arc<Shared> */ }
impl Proxy {
    pub async fn bind(settings: Settings, audit: AuditHandle) -> Result<Proxy>; // runs preflight::snapshot
    pub fn local_addr(&self) -> Result<SocketAddr>;
    pub async fn run(self) -> Result<()>;
    pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> Result<()>;
}
// client_side.rs — mirror src/mongo/proxy/client_side.rs serve_connection/new_session_id with engine "redis"
pub async fn serve_connection(socket: TcpStream, peer: SocketAddr, shared: Arc<Shared>) -> Result<()>;
// session.rs
pub struct Session { /* client rd/wr halves, shared, session_id, db: u32, upstream: Option<UpstreamConn>, scans: ScanRegistry (Task 9) */ }
impl Session {
    pub fn new(stream: BoxedStream, shared: Arc<Shared>, session_id: &str) -> Session;
    pub async fn run(mut self) -> Result<()>;
}
pub fn build_hello_reply(snapshot: &ServerSnapshot, connection_id: i64) -> wire::RespValue; // RESP2 flat array
```

- [ ] **Step 1: Failing unit test** for the hello reply (in `session.rs`):

```rust
#[test]
fn hello_reply_is_resp2_and_honest() {
    let snap = preflight::ServerSnapshot { version: "7.4.1".into(), role: "master".into() };
    let v = build_hello_reply(&snap, 7);
    let wire::RespValue::Array(items) = v else { panic!() };
    let flat: Vec<String> = items.iter().map(|i| format!("{i:?}")).collect();
    // pairs: server redis, version <snap>, proto 2, id 7, mode standalone, role master, modules []
    assert!(flat.iter().any(|s| s.contains("proto")));
    assert_eq!(items.len(), 14);
    // proto value must be Int(2)
    let idx = items.iter().position(|i| i == &wire::RespValue::Bulk(b"proto".to_vec())).unwrap();
    assert_eq!(items[idx + 1], wire::RespValue::Int(2));
}
```

- [ ] **Step 2: Run**: `cargo test --lib redis::proxy::session` → FAIL.

- [ ] **Step 3: Implement.**
  - `proxy/mod.rs`: copy the mongo listener verbatim (per its own "copied verbatim" precedent), swapping preflight/session types. `Shared` as above.
  - `client_side.rs`: same shape as mongo's — audit `connect`/`disconnect` events with `engine = Some("redis".into())`, hand off to `Session::new(...).run()`.
  - `session.rs` core loop:

```rust
pub async fn run(mut self) -> Result<()> {
    loop {
        let Some(args) = self.client_rd.read_request().await? else { return Ok(()) };
        let policy = classify::Policy {
            deny_keys: &self.shared.settings.deny_tables,
            max_rows: self.shared.settings.max_rows,
            layer1_enforce: self.shared.settings.layer1_enforce,
        };
        match classify::classify(&args, &policy) {
            classify::Verdict::Refuse(reason) => self.refuse(&args, &reason).await?,       // -NOPERM agent-shieldr: reason + audit "rejected"
            classify::Verdict::Auth => self.reply_raw(wire::encode_simple("OK")).await?,   // trust on loopback: never relayed
            classify::Verdict::Quit => { self.reply_raw(wire::encode_simple("OK")).await?; return Ok(()); }
            classify::Verdict::Reset => {
                self.db = initial_db(&self.shared.settings);
                self.scans.clear();
                self.reply_raw(wire::encode_simple("RESET")).await?;
            }
            classify::Verdict::Hello { protover } => match protover {
                None | Some(2) => { let r = build_hello_reply(&self.shared.snapshot, self.connection_id); self.reply_value(&r).await? }
                Some(_) => self.reply_raw(wire::encode_error("NOPROTO unsupported protocol version")).await?,
            },
            classify::Verdict::Relay(plan) => self.relay(plan).await?,
        }
    }
}
```

  - `relay(plan)`: `ensure_upstream()` (lazy `upstream::connect`, same laziness as mongo); write `wire::encode_command(&plan.args)`; the whole reply handling is wrapped in `tokio::time::timeout(self.shared.settings.timeout, …)` — on elapsed: send `-ERR agent-shieldr: upstream timeout` to the client and `bail!` (fail the session closed; frame sync is unknowable). M2 reply handling is simply `self.upstream_rd.relay_raw(&mut self.client_wr)` for every shape (shaped handling arrives Tasks 9/12/13); then flush. On `SELECT` with a `Simple("OK")` reply, update `self.db` (relay the reply first, parse `plan.args[1]`). Emit an audit event per command: `event: "statement"` (allowed) with `kind: Some(plan.name)`, `sql: Some(render(&plan.args))` (args joined with spaces, lossy UTF-8, truncated at 512 bytes), `rows`/`masked` added in later tasks; `event: "rejected"` with `reason` for refusals.
  - `main.rs`: `config::Engine::Redis => { let proxy = agent_shieldr::redis::proxy::Proxy::bind(settings, audit).await?; … }` exactly parallel to the mongo arm (lines 91-96).
  - `print_banner` in `main.rs`: masking line must show `settings.redis_masks` when engine is Redis (`RedisMaskRule::display`), and label the deny list `deny-keys` for Redis.

- [ ] **Step 4: Verify**: `cargo test --lib` → PASS; `cargo build` → clean; `just lint`.

- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis proxy — listener, trust-on-loopback client side, session relay core, CLI wiring"`

---

### Task 8: integration harness + M2 gate tests

**Files:**
- Modify: `Cargo.toml` (dev-dependency: run `cargo add redis --dev --features tokio-comp`; pin whatever minor it resolves)
- Create: `tests/integration_redis.rs`
- Modify: `justfile` (`test-integration` gains `cargo test --test integration_redis -- --test-threads=1`; header comment gains the redis images)

**Interfaces:**
- Produces: `start_env(tag, mutate) -> TestEnv` used by all later integration tasks.

- [ ] **Step 1: Write the harness + failing M2 tests.** Mirror `tests/integration_mongo.rs` lines 1-144 structurally:

```rust
//! Integration tests against real Redis 7 and 8 (testcontainers, ACL user).
use agent_shieldr::audit::AuditEvent;
use agent_shieldr::config::{Engine, Settings, SslMode, UpstreamConfig};
use agent_shieldr::{audit, redis as redis_engine};
use redis::AsyncCommands;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};

const TAGS: &[&str] = &["7-alpine", "8-alpine"];
const ACL_SETUSER: &str = "on >ro_pw ~* resetchannels -@all +@read +@connection +info +command +select +dbsize +time +memory|usage +client|setname +client|getname +client|setinfo";

async fn root_conn(db_port: u16) -> redis::aio::MultiplexedConnection {
    let client = redis::Client::open(format!("redis://:rootpw@127.0.0.1:{db_port}/")).unwrap();
    client.get_multiplexed_async_connection().await.unwrap()
}

async fn start_env(tag: &str, mutate: impl FnOnce(&mut Settings)) -> TestEnv {
    let container = GenericImage::new("redis", tag)
        .with_exposed_port(6379.tcp())
        .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
        .with_cmd(["redis-server", "--requirepass", "rootpw"])
        .start().await.expect("starting redis container (Docker running? image pre-pulled?)");
    let db_port = container.get_host_port_ipv4(6379).await.unwrap();
    let mut root = root_conn(db_port).await;
    // read-only proxy user + seed data
    let mut cmd = redis::cmd("ACL");
    cmd.arg("SETUSER").arg("shield_ro");
    for tok in ACL_SETUSER.split(' ') { cmd.arg(tok); }
    let _: String = cmd.query_async(&mut root).await.expect("ACL SETUSER");
    let _: () = root.set("greeting", "hello").await.unwrap();
    let _: () = root.set("secret:1", "s3cr3t").await.unwrap();
    for i in 0..50i32 { let _: () = root.rpush("biglist", format!("item{i}")).await.unwrap(); }
    let _: () = root.hset_multiple("user:1", &[("email", "a@x.com"), ("name", "Ada"), ("ssn", "123-45-6789")]).await.unwrap();
    for i in 0..300i32 { let _: () = root.set(format!("bulk:{i}"), "v").await.unwrap(); }
    // Settings + in-process proxy — same shape as integration_mongo start_env
    // (UpstreamConfig { user: "shield_ro", password: "ro_pw", database: "0", auth_database: None, sslmode: Disable },
    //  engine: Engine::Redis, max_rows: 100, redis_masks: vec![], …)
    // audit::spawn_writer + redis_engine::proxy::Proxy::bind + tokio::spawn(run) as in mongo.
}

async fn through_proxy(env: &TestEnv) -> redis::aio::MultiplexedConnection {
    // No credentials — trust on loopback.
    let client = redis::Client::open(format!("redis://127.0.0.1:{}/", env.proxy_addr.port())).unwrap();
    client.get_multiplexed_async_connection().await.unwrap()
}
```

M2 tests (each looping `for tag in TAGS`):

```rust
#[tokio::test]
async fn reads_flow_writes_refused() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        let mut c = through_proxy(&env).await;
        let v: String = c.get("greeting").await.unwrap();
        assert_eq!(v, "hello");
        let n: i64 = c.llen("biglist").await.unwrap();
        assert_eq!(n, 50);
        let err = redis::cmd("SET").arg("k").arg("v")
            .query_async::<String>(&mut c).await.unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"), "{err}");
        let err = redis::cmd("FLUSHALL").query_async::<String>(&mut c).await.unwrap_err();
        assert!(err.to_string().contains("agent-shieldr"));
    }
}

#[tokio::test]
async fn preflight_refuses_privileged_user() {
    for tag in TAGS {
        // mutate settings to user=default/password=rootpw → Proxy::bind must Err mentioning privilege.
        // Build the container + settings inline (start_env panics on bind failure, so hand-roll:
        // duplicate start_env's container/seed part or give start_env a try_bind variant).
        // Assert: bind error string contains "admin" or "can write".
    }
}

#[tokio::test]
async fn layer2_alone_stops_writes() {
    for tag in TAGS {
        let env = start_env(tag, |s| s.layer1_enforce = false).await;
        let mut c = through_proxy(&env).await;
        let err = redis::cmd("SET").arg("k").arg("v").query_async::<String>(&mut c).await.unwrap_err();
        assert!(err.to_string().to_uppercase().contains("NOPERM"), "upstream ACL must refuse: {err}");
    }
}

#[tokio::test]
async fn hello3_downgrade_and_audit_events() {
    for tag in TAGS {
        let env = start_env(tag, |_| {}).await;
        // redis crate RESP3 mode sends HELLO 3; use protocol config or raw cmd("HELLO").arg("3")
        let mut c = through_proxy(&env).await;
        let err = redis::cmd("HELLO").arg("3").query_async::<redis::Value>(&mut c).await.unwrap_err();
        assert!(err.to_string().contains("NOPROTO"));
        let _: String = c.get("greeting").await.unwrap();
        let events = read_audit(&env).await; // same helper as integration_mongo
        assert!(events.iter().any(|e| e.event == "connect" && e.engine.as_deref() == Some("redis")));
        assert!(events.iter().any(|e| e.event == "statement" && e.kind.as_deref() == Some("get")));
        assert!(events.iter().any(|e| e.event == "rejected"));
    }
}
```

- [ ] **Step 2: Run to verify failure states are real**: `cargo test --test integration_redis -- --test-threads=1` → the harness compiles and tests FAIL only where behavior is missing (they should mostly PASS if Tasks 5-7 are correct — a passing suite here is the M2 gate, not a failure requirement).

- [ ] **Step 3: Fix whatever the suite exposes** (typical: AUTH form against `requirepass`+ACL combos, wait-message variance between 7/8 images, `redis` crate error-string shapes). Keep fixes minimal and in-engine.

- [ ] **Step 4: Verify (M2 gate)**: `cargo test --test integration_redis -- --test-threads=1` → PASS on both tags; `just test-unit` → PASS; `just lint` → clean.

- [ ] **Step 5: Commit**: `git add -A && git commit -m "test: redis integration harness + M2 end-to-end gate (reads, refusals, layer-2, HELLO downgrade, audit)"`

---

# Milestone 3 — deny-key discovery filtering + scan registry

### Task 9: SCAN reply filtering (`reply.rs`) + `ScanRegistry` (session)

**Files:**
- Modify: `src/redis/reply.rs`, `src/redis/proxy/session.rs`
- Modify: `tests/classifier_redis.rs` (registry + filter unit tests)

**Interfaces:**
- Produces:

```rust
// reply.rs
/// SCAN replies only (cursor over the KEYSPACE): drop keys matching deny globs.
pub fn filter_scan_keys(inner: Vec<RespValue>, deny: &[String]) -> (Vec<RespValue>, u64 /*dropped*/);
/// Extract [cursor, inner] from a buffered scan reply; Err on shape surprise (fail closed).
pub fn split_scan_reply(v: RespValue) -> anyhow::Result<(u64, Vec<RespValue>)>;
pub fn rebuild_scan_reply(cursor: u64, inner: Vec<RespValue>) -> RespValue;

// session.rs
pub struct ScanRegistry { /* Vec<ScanEntry>, capacity 128 */ }
pub enum Admit { New, Known { rows_so_far: i64 }, Unknown }
impl ScanRegistry {
    pub fn admit(&mut self, db: u32, fingerprint: &[u8], cursor: u64) -> Admit;   // cursor 0 → New; match → Known (entry consumed); miss → Unknown
    pub fn register(&mut self, db: u32, fingerprint: &[u8], cursor: u64, rows: i64); // no-op for cursor 0; evicts oldest at capacity
    pub fn clear(&mut self);
}
pub fn scan_fingerprint(plan: &classify::RelayPlan) -> Vec<u8>;  // name + 0x00 + first key (empty for SCAN)
```

- [ ] **Step 1: Failing unit tests** (`tests/classifier_redis.rs` — `ScanRegistry` re-exported or tested via `agent_shieldr::redis::proxy::session::{ScanRegistry, Admit}`):

```rust
use agent_shieldr::redis::proxy::session::{Admit, ScanRegistry};
use agent_shieldr::redis::reply::{filter_scan_keys, rebuild_scan_reply, split_scan_reply};
use agent_shieldr::redis::wire::RespValue as V;

#[test]
fn scan_filtering_drops_denied_keys() {
    let inner = vec![V::Bulk(b"user:1".to_vec()), V::Bulk(b"secret:1".to_vec()), V::Bulk(b"user:2".to_vec())];
    let (kept, dropped) = filter_scan_keys(inner, &["secret:*".to_string()]);
    assert_eq!(dropped, 1);
    assert_eq!(kept, vec![V::Bulk(b"user:1".to_vec()), V::Bulk(b"user:2".to_vec())]);
}

#[test]
fn scan_reply_split_and_rebuild() {
    let reply = V::Array(vec![V::Bulk(b"42".to_vec()), V::Array(vec![V::Bulk(b"k".to_vec())])]);
    let (cursor, inner) = split_scan_reply(reply).unwrap();
    assert_eq!(cursor, 42);
    assert_eq!(inner.len(), 1);
    let rebuilt = rebuild_scan_reply(0, inner);
    assert_eq!(split_scan_reply(rebuilt).unwrap().0, 0);
    assert!(split_scan_reply(V::Int(1)).is_err()); // shape surprise fails closed
}

#[test]
fn registry_known_cursor_policy() {
    let mut r = ScanRegistry::default();
    assert!(matches!(r.admit(0, b"scan\0", 0), Admit::New));
    r.register(0, b"scan\0", 42, 10);
    assert!(matches!(r.admit(0, b"scan\0", 42), Admit::Known { rows_so_far: 10 }));
    assert!(matches!(r.admit(0, b"scan\0", 42), Admit::Unknown));   // consumed — replay refused
    r.register(0, b"scan\0", 43, 10);
    assert!(matches!(r.admit(1, b"scan\0", 43), Admit::Unknown));   // db mismatch
    assert!(matches!(r.admit(0, b"sscan\0s", 43), Admit::Unknown)); // fingerprint mismatch
    assert!(matches!(r.admit(0, b"scan\0", 777), Admit::Unknown));  // fabricated
}

#[test]
fn registry_capacity_evicts_oldest() {
    let mut r = ScanRegistry::default();
    for i in 0..200u64 { r.register(0, b"scan\0", 1000 + i, 1); }
    assert!(matches!(r.admit(0, b"scan\0", 1000), Admit::Unknown)); // evicted
    assert!(matches!(r.admit(0, b"scan\0", 1199), Admit::Known { .. }));
}
```

- [ ] **Step 2: Run**: `cargo test --test classifier_redis` → FAIL.

- [ ] **Step 3: Implement**, then wire into `Session::relay` for `ReplyShape::Scan`: buffer via `read_value()` (inside the timeout), `split_scan_reply`; `admit` first (before contacting upstream — an `Unknown` cursor refuses with `-NOPERM agent-shieldr: unknown SCAN cursor` and does NOT forward the command); after the reply: for plain `scan` run `filter_scan_keys`; `register` the returned cursor with accumulated rows (budget enforcement lands in Task 12 — for now `rows` accumulates, no zeroing); `rebuild_scan_reply` → `encode_value` → client. `RESET`/session-end clears the registry (already stubbed in Task 7).

  Ordering note: `admit` must run at classify-relay boundary *before* `ensure_upstream()` writes anything upstream.

- [ ] **Step 4: Verify**: `cargo test --test classifier_redis` → PASS; `just lint`.

- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis SCAN deny-filtering + per-session cursor registry with known-cursor policy (M3)"`

---

### Task 10: M3 integration tests

**Files:**
- Modify: `tests/integration_redis.rs`

- [ ] **Step 1: Write the tests** (per tag, `start_env` with `s.deny_tables = vec!["secret:*".into()]`):
  - `deny_keys_refuse_and_filter`: `GET secret:1` through proxy → error containing `agent-shieldr`; full `SCAN` iteration (loop cursor until 0, `COUNT 10`) → collected keys contain no `secret:*` but do contain `bulk:0`; root connection sees `secret:1` exists (control).
  - `fabricated_scan_cursor_refused`: raw `redis::cmd("SCAN").arg("12345")` → error containing `unknown SCAN cursor`; a legitimate iteration (cursor from a real reply) succeeds.
  - `hscan_sscan_relay_intact`: seed a hash + set; `HSCAN user:1 0` / `SSCAN` return complete data through the proxy (no keyspace filtering applied to element scans).
- [ ] **Step 2: Run**: `cargo test --test integration_redis -- --test-threads=1` → new tests FAIL if wiring is wrong, PASS when correct.
- [ ] **Step 3: Fix exposures** (typical: the redis crate's `scan` helper manages cursors itself — drive raw `redis::cmd("SCAN")` loops to control cursor values).
- [ ] **Step 4: Verify (M3 gate)**: full `cargo test --test integration_redis -- --test-threads=1` + `just test-unit` + `just lint` all green.
- [ ] **Step 5: Commit**: `git add -A && git commit -m "test: redis M3 gate — deny-key refusal, SCAN filtering, cursor policy end-to-end"`

---

# Milestone 4 — caps (Layer A + Layer B)

### Task 11: Layer A request clamps (classify)

**Files:**
- Modify: `src/redis/classify.rs`, `tests/classifier_redis.rs`

**Interfaces:**
- Consumes/extends `RelayPlan.args`/`clamped` (already present).

- [ ] **Step 1: Failing tests**:

```rust
#[test]
fn layer_a_clamps_ranges_and_counts() {
    let p = Policy { deny_keys: &[], max_rows: 100, layer1_enforce: true };
    // LRANGE 0 -1 → stop becomes 99
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "0", "-1"]), &p) else { panic!() };
    assert!(plan.clamped);
    assert_eq!(plan.args[3], b"99".to_vec());
    // in-cap ranges untouched
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "10", "50"]), &p) else { panic!() };
    assert!(!plan.clamped);
    // ZRANGE index form clamps; negative starts clamp conservatively to full-cap window
    let Verdict::Relay(plan) = classify(&cmd(&["ZRANGE", "z", "0", "5000"]), &p) else { panic!() };
    assert_eq!(plan.args[3], b"99".to_vec());
    // SCAN COUNT clamps down, small COUNT untouched
    let Verdict::Relay(plan) = classify(&cmd(&["SCAN", "0", "COUNT", "100000"]), &p) else { panic!() };
    assert_eq!(plan.args[3], b"100".to_vec());
    let Verdict::Relay(plan) = classify(&cmd(&["SCAN", "0", "COUNT", "10"]), &p) else { panic!() };
    assert!(!plan.clamped);
}

#[test]
fn positional_overcap_refused_not_truncated() {
    let p = Policy { deny_keys: &[], max_rows: 3, layer1_enforce: true };
    let mut args = vec!["MGET".to_string()];
    args.extend((0..5).map(|i| format!("k{i}")));
    let args: Vec<Vec<u8>> = args.iter().map(|s| s.as_bytes().to_vec()).collect();
    assert!(matches!(classify(&args, &p), Verdict::Refuse(_)));
    // HMGET fields count likewise; SMISMEMBER/ZMSCORE member count likewise.
}
```

- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** in `classify` after key extraction:
  - `lrange`/`zrange` (index form: detect BYSCORE/BYLEX absence)/`zrevrange`: parse `start`,`stop` as i64; clamp rule: if `stop < 0` (open-ended) or `stop - max(start,0) + 1 > max_rows` → `stop = max(start,0) + max_rows - 1`, rewrite `args`, `clamped = true`. Negative `start` (tail windows): if `stop` also negative and window size `stop-start+1 > max_rows` → `stop = start + max_rows - 1`. Unparseable numbers → leave for upstream to reject (Layer B still caps).
  - `zrangebyscore`/`zrangebylex`/`xrange`/`xrevrange`: if a `LIMIT offset count`/`COUNT n` clause exists with `count` > `max_rows` (or count == -1) → rewrite to `max_rows`; if absent → leave (Layer B truncates).
  - `scan`/`sscan`/`hscan`/`zscan`: find `COUNT` token (case-insensitive), clamp its value to `max_rows`.
  - Positional refusal: `mget` keys, `hmget` fields, `smismember`/`zmscore` members counts > `max_rows` → `Refuse("… exceeds the row cap; request fewer keys")`.
- [ ] **Step 4: Verify**: `cargo test --test classifier_redis` → PASS; `just lint`.
- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis Layer A clamps — range/COUNT rewrite, positional over-cap refusal"`

---

### Task 12: Layer B reply truncation + scan budget

**Files:**
- Modify: `src/redis/reply.rs`, `src/redis/proxy/session.rs`, `tests/classifier_redis.rs`, `tests/integration_redis.rs`

**Interfaces:**
- Produces in `reply.rs`:

```rust
/// Rows-per-array-element stride for cap accounting: 2 for Pairs and
/// withscores Values and HSCAN/ZSCAN inners; 1 otherwise.
pub fn row_stride(shape: ReplyShape, name: &str, withscores: bool) -> usize;
/// How many leading elements of an n-element array fit `budget_rows` (pair-aligned).
pub fn allowed_elements(n: i64, stride: usize, budget_rows: i64) -> i64;
```

- [ ] **Step 1: Failing unit tests**: `row_stride(Pairs, "hgetall", false) == 2`; `row_stride(Values, "zrange", true) == 2`; `row_stride(Scan, "hscan", false) == 2`; `row_stride(Scan, "scan", false) == 1`; `allowed_elements(500, 1, 100) == 100`; `allowed_elements(500, 2, 100) == 200`; `allowed_elements(7, 2, 100) == 7`; `allowed_elements(7, 2, 3) == 6` (pair boundary).
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement + wire the session streaming relay.** Replace the M2 `relay_raw`-for-everything with shape dispatch:
  - `Opaque` → `relay_raw` (metadata is never capped/masked — DECISIONS note).
  - `Value`/`FieldValue` → `relay_raw` in M4 (masking replaces this in Task 13).
  - Array shapes (`Values`, `PositionalValues`, `PositionalFieldValues`, `Pairs`, `HashValues`): `read_header()`; non-Array headers (errors, nulls) → re-encode + relay raw remainder. `Array(n)`: `let keep = allowed_elements(n, stride, max_rows);` write `encode_array_header(keep)`; relay `keep` elements via `relay_raw`; then **discard** `n - keep` elements by `read_value()`-ing them into the void (reuse `read_value` — the discard path shares the forward parser; bulk cap doesn't apply to discards → add `read_value_discard()` that skips via `copy_bulk_body` into `tokio::io::sink()`); if truncated: audit event `event: "rewritten"`, `reason: Some("row cap")`, `rows: Some(kept_rows)`.
  - `Scan`: extend Task 9's buffered path — budget: `rows_so_far` from `admit` + this batch's kept rows; if `rows_so_far + batch > max_rows` → truncate inner to the remaining allowance (pair-aligned via `allowed_elements`) and **rewrite cursor to 0** (do not `register`); else register accumulated total. Positional shapes are never truncated (Layer A refused instead) — `debug_assert` the invariant.
  - `rows` audit field: kept logical rows for all shapes (elements/stride).
- [ ] **Step 4: Integration tests** (`tests/integration_redis.rs`, `max_rows: 100` from the harness):
  - `lrange_capped`: root seeds 500-element list (bypass proxy); `LRANGE l 0 200` through proxy returns ≤ 100 elements (Layer A clamped to 0..99 → exactly 100).
  - `layer_b_truncates_unclampable`: `SMEMBERS` of a 300-member set → exactly 100 members; audit has a `rewritten`/`row cap` event.
  - `hgetall_pair_boundary`: hash with 150 fields → HGETALL returns exactly 100 field/value *pairs* (200 array entries) and the redis crate parses it cleanly (even boundary).
  - `scan_budget_zeroes_cursor`: iterate `SCAN COUNT 10` over the 300 `bulk:*` keys → iteration terminates with cursor 0 after exactly 100 total keys.
  Run: `cargo test --test integration_redis -- --test-threads=1` → PASS both tags.
- [ ] **Step 5 (M4 gate + commit)**: `just test-unit && just lint` green. `git add -A && git commit -m "feat: redis Layer B — streamed array truncation, scan budget with cursor zeroing (M4)"`

---

# Milestone 5 — masking

### Task 13: mask application in the reply path

**Files:**
- Modify: `src/redis/reply.rs`, `src/redis/proxy/session.rs`, `tests/classifier_redis.rs`

**Interfaces:**
- Produces in `reply.rs`:

```rust
pub struct MaskTally { /* per (label, strategy) counts */ }
impl MaskTally { pub fn into_audit(self) -> Option<Vec<crate::audit::MaskedColumn>>; pub fn bump(&mut self, label: &str, strategy: Strategy); }
/// Element rewriter for the streaming relay: given the plan, per-key mask plans,
/// and the element index, return the (possibly rewritten) element + tally updates.
pub fn mask_element(
    plan: &classify::RelayPlan,
    key_plans: &[masks::KeyMaskPlan],   // parallel to plan.keys (len 1 except MGET)
    index: i64,                          // element index within the reply array
    element: RespValue,
    tally: &mut MaskTally,
) -> RespValue;
/// Single-value replies (GET / GETRANGE / LINDEX / HGET).
pub fn mask_single(plan: &classify::RelayPlan, key_plan: &masks::KeyMaskPlan, v: RespValue, tally: &mut MaskTally) -> RespValue;
```

  Semantics `mask_element` must implement (unit-test each):
  - `Values` + whole-value plan → mask every element (withscores: even indexes = members masked, odd = scores untouched).
  - `PositionalValues` (MGET) → element i masked iff `key_plans[i].whole` set.
  - `PositionalFieldValues` (HMGET) → element i masked iff `key_plans[0].field_strategy(plan.fields[i])` (whole-value plan on the key masks all).
  - `Pairs` (HGETALL, HSCAN inner) → odd indexes (values) masked when `field_strategy(preceding field bytes)` matches — the session hands `mask_element` the elements in order; it must remember the last seen field (keep that state in a small `PairCursor` struct owned by the session loop, passed via `&mut`), or simpler: give `mask_element` the previous element as context — implement whichever, but HGETALL of `{email:x, name:y}` with rule `user:*.email` masks exactly x. Whole-value plan on the key masks every value position.
  - `HashValues` (HVALS) → any field rule OR whole rule on the key ⇒ mask every element (over-mask, fail closed).
  - `Scan` inners: `sscan` → whole-value mask on the key masks members; `hscan` → Pairs semantics; `zscan` → member positions masked under whole-value; plain `scan` → never masked (keys are names, not values).
  - Tally labels: `key_glob` for whole-value masks, `key_glob + "." + field` for field masks.

- [ ] **Step 1: Write the failing unit tests** for every bullet above in `tests/classifier_redis.rs` (build `RelayPlan`s via `classify(...)` — not by hand — so shapes stay honest).
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** `reply.rs` + session wiring: session computes `key_plans` once per command (`plan.keys.iter().map(|k| masks::plan_for_key(&shared.settings.redis_masks, k)).collect()`); if all plans empty AND no cap can apply → fall back to raw relay (fast path); else element loop: `read_value()` per element (buffered — masked elements must be), `mask_element`, `encode_value` out. `Value`/`FieldValue`: `read_value()` + `mask_single` + encode. Audit: `masked: tally.into_audit()` on the statement event (shape matches the existing `MaskedColumn { column, strategy, fields }`).
- [ ] **Step 4: Verify**: `cargo test --test classifier_redis` → PASS; `just lint`.
- [ ] **Step 5: Commit**: `git add -A && git commit -m "feat: redis masking — whole-value + hash-field reply rewriting with audit tallies"`

---

### Task 14: M5 integration tests

**Files:**
- Modify: `tests/integration_redis.rs`

- [ ] **Step 1: Write tests** (harness `mutate`: `s.redis_masks = RedisMaskRule::parse_list("user:*.email:email,user:*.ssn:partial,session:*:redact").unwrap()`; root seeds `session:tok1 = "opaque-token"`):
  - `hash_field_masking`: `HGETALL user:1` → email is `????????@masked.local`-shaped (8 hex + domain), ssn ends in `6789` with stars, name untouched; `HGET user:1 email` masked; `HMGET user:1 name email` masks only position 1.
  - `whole_value_masking`: `GET session:tok1` → `[MASKED]`; `MGET greeting session:tok1` → position 0 real, position 1 masked.
  - `hvals_overmask`: `HVALS user:1` → every value masked (including name).
  - `masking_survives_caps`: list under a `session:*`-matching key with 300 masked elements → 100 elements, all masked (cap + mask compose in one pass).
  - `mask_audit_tally`: audit statement event for the HGETALL carries `masked` with `user:*.email` count 1.
- [ ] **Step 2-3: Run + fix** until green on both tags.
- [ ] **Step 4: Verify (M5 gate)**: `cargo test --test integration_redis -- --test-threads=1` + `just test-unit` + `just lint` green.
- [ ] **Step 5: Commit**: `git add -A && git commit -m "test: redis M5 gate — field/whole-value masking end-to-end incl. HVALS over-mask"`

---

# Milestone 6 — polish

### Task 15: `agent-shieldr check` + init template + banner

**Files:**
- Modify: `src/main.rs` (check arm), `src/config.rs` (INIT_TEMPLATE polish if Task 1's line was minimal)

- [ ] **Step 1:** Replace the check `bail!` arm, mirroring the mongo arm (main.rs:286-311):

```rust
config::Engine::Redis => {
    println!("connecting to {}:{}/db{} as {} ...", cfg.host, cfg.port, cfg.database, cfg.user);
    let snapshot = agent_shieldr::redis::proxy::preflight::snapshot(&cfg, std::time::Duration::from_secs(15))
        .await
        .context("Redis preflight failed")?;
    println!("✓ connected + authenticated");
    println!("✓ server {} (role {}, standalone)", snapshot.version, snapshot.role);
    println!("✓ upstream user verified read-only (admin refused, write probes denied, read allowed)");
    println!("all checks passed");
    Ok(())
}
```

  INIT_TEMPLATE: ensure the redis example documents the ACL recipe one-liner and `rediss://`.
- [ ] **Step 2: Verify manually**: `cargo run -- check --upstream redis://default:rootpw@127.0.0.1:6379/0` against a scratch privileged container → must FAIL with the privilege message; against an ACL user → all green. Also `cargo run -- init /tmp/scratch-agent-shieldr.toml` renders the redis lines. `cargo test --lib` (init-template test) green.
- [ ] **Step 3: Commit**: `git add -A && git commit -m "feat: redis check preflight + init template engine-awareness"`

---

### Task 16: demo script + justfile

**Files:**
- Create: `scripts/demo-redis.sh` (mode 0755 — copy the structure of `scripts/demo-mongo.sh`: docker-run a `redis:7-alpine` with requirepass, ACL SETUSER via `redis-cli`, seed `user:1000` hash + `session:*` string + a big list, launch agent-shieldr with `--mask 'user:*.email:email' --deny-tables 'secret:*'`, then an interactive `redis-cli -p <proxy>` walk-through: GET works, SET refused, HGETALL masked, SCAN filtered, LRANGE capped; cleanup trap kills container)
- Modify: `justfile` (recipe `demo-redis: ./scripts/demo-redis.sh` with a comment "needs Docker + redis-cli")

- [ ] **Step 1:** Write the script, mirroring `demo-mongo.sh` section-for-section.
- [ ] **Step 2: Verify**: run `just demo-redis` end-to-end once locally (Docker running).
- [ ] **Step 3: Commit**: `git add -A && git commit -m "chore: redis demo script + just demo-redis recipe"`

---

### Task 17: docs — README, DECISIONS.md, CLAUDE.md; final gate

**Files:**
- Modify: `README.md`, `DECISIONS.md`, `CLAUDE.md`

- [ ] **Step 1: DECISIONS.md** — add `## Redis engine (M1-M6)` section (after the mongo M6 section) recording, at minimum: the roadmap-deprioritization reversal rationale; RESP2-only + `-NOPROTO` downgrade; trust-on-loopback + proxy-terminated `AUTH`/`HELLO`/`RESET`; the behavioral layer-2 verification (admin-succeeds-refuse inversion — and why `ACL GETUSER` parsing was rejected); the documented ACL recipe; `KEYS`/`SORT`/`DUMP`/randoms/`XREAD`/`MULTI`/scripting/`OBJECT`/pub-sub denial reasons; deny-keys as raw globs (no `DenyTable` reuse — dot-split would corrupt globs); metadata (`Opaque`) replies exempt from caps/masks; positional-refusal-instead-of-truncation; cap volume-vs-count caveat (discarded elements still cross the upstream link); scan-registry capacity/eviction (refusal-only failure mode); mask-rule grammar + the dot-in-glob caveat; `redis` crate as dev-dependency (the `tokio-postgres`/`mongodb` analog); Valkey/ElastiCache/Upstash expected-compatible-unpromised. Update the `## Roadmap` survey's "Deprioritized" bullet with a pointer to the new section.
- [ ] **Step 2: README** — engines list/matrix gains Redis (targets 7/8; standalone only; RESP2; the ACL recipe; limitations: no cluster/sentinel, no pub/sub, no MULTI, `KEYS` denied — use SCAN, oracle-reads limitation, volume-vs-count cap note). Quickstart snippet: `agent-shieldr run --upstream redis://shield_ro:pw@host:6379/0 --mask 'user:*.email:email' --deny-tables 'secret:*'`.
- [ ] **Step 3: CLAUDE.md** — extend the Layout paragraph with a `src/redis/` sentence (mirror the mongo one's altitude: wire/classify/masks/reply/proxy responsibilities, scan registry, behavioral preflight).
- [ ] **Step 4: Final gate**: `just lint && just test` (full suite, Docker up, all five integration targets + new one) → all green. `git log --oneline` shows one+ commit per milestone.
- [ ] **Step 5: Commit**: `git add -A && git commit -m "docs: Redis engine — README matrix, DECISIONS M1-M6 record, CLAUDE.md layout"`

---

## Plan self-review notes (already applied)

- Spec §caps "positional refusal" is Task 11; §masking `HVALS` over-mask is Task 13/14; §preflight behavioral inversion matches the spec as amended 2026-07-22; `RESET` clears the scan registry (Task 7 + 9); `Opaque` cap/mask exemption is a plan-level clarification of the spec's "non-positional array replies" — record it in DECISIONS (Task 17).
- Type-consistency: `RelayPlan`/`Verdict`/`ReplyShape` defined once (Task 4) and consumed by Tasks 7/9/11/12/13 under those exact names; `ScanRegistry`/`Admit` (Task 9) consumed by Task 12; `ServerSnapshot { version, role }` (Task 6) consumed by Tasks 7/15.
- `deny_tables` reuse for key globs is deliberate (flag surface unchanged); `DenyTable::parse` is NOT used for Redis.
