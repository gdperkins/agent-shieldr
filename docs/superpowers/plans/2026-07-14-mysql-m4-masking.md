# MySQL/MariaDB M4 — Column Masking Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The MySQL engine masks configured columns on both wire protocols — text resultsets (`COM_QUERY`) and binary resultsets (`COM_STMT_EXECUTE`) — matching rules directly off `ColumnDefinition41` metadata (no OID catalog), resolving view columns to base columns via an `information_schema.VIEWS` snapshot, degrading non-string columns to NULL, and auditing per-statement `masked` columns plus a session-end `mask_summary`, with PG-parity semantics throughout.

**Architecture:** The engine-agnostic masking core (`Strategy`, `apply_strategy`, `MaskRule`) moves from `src/pg/masking/mod.rs` to crate-root `src/masking.rs` (pure move, PG re-exports — the M2 `DenyTable` precedent). Two new MySQL modules per the design doc layout: `src/mysql/columns.rs` (ColumnDefinition41 parse via `mysql_common::packets::Column`, view catalog, rule resolution → `MySqlMaskSet`) and `src/mysql/resultset.rs` (pure text- and binary-row rewrite functions). `src/mysql/proxy/session.rs`'s `relay_response` gains a row-encoding parameter and, when masks are configured, parses column definitions while forwarding them, resolves the mask plan at the Cols→Rows transition, and — only for resultsets with a masked column — switches to a reassemble-rewrite-reframe row loop with proxy-assigned sequence ids. Unmasked resultsets keep the existing byte-identical streaming path. The config fence that refuses `--mask` on MySQL is removed **last**, after the engine actually masks.

**Tech Stack:** Rust, tokio, `mysql_common` 0.37 (`packets::Column`, `io::ParseBuf`, `proto::MyDeserialize` — all available with `default-features = false`, verified against the vendored crate), sqlparser 0.62 `MySqlDialect` (view-definition parsing; already pinned). No new dependencies.

**Spec:** `docs/superpowers/specs/2026-07-13-mysql-mariadb-support-design.md` — "Masking (mysql/columns, mysql/resultset)" section + M4 milestone: "column-metadata matching, view snapshot + resolution, text- and binary-row rewriting, degradation rules. Gate: masking invariants green on both images, both protocols."

**Verified facts** (checked against the vendored `mysql_common-0.37.3` source and the current tree — trust these over intuition):

- `mysql_common::packets::Column` implements `MyDeserialize<'de>` with `Ctx = ()`: `Column::deserialize((), &mut ParseBuf(payload))` parses a ColumnDefinition41 payload. `ParseBuf` is `pub struct ParseBuf<'a>(pub &'a [u8])` in `mysql_common::io`; the trait lives at `mysql_common::proto::MyDeserialize`. Accessors: `schema_str()`, `table_str()`, `org_table_str()`, `name_str()`, `org_name_str()` (all `Cow<str>`), `column_type() -> ColumnType`, `character_set() -> u16`, `flags() -> ColumnFlags`.
- ColumnDefinition41 wire layout (what `Column::deserialize` consumes): lenenc `"def"`, lenenc schema, lenenc table (alias), lenenc org_table (real table; empty for expressions), lenenc name (alias), lenenc org_name (real column), lenenc `0x0c`, charset `u16 LE` (this is a **collation id**), column_length `u32 LE`, type `u8`, flags `u16 LE`, decimals `u8`, filler 2 bytes.
- `ColumnType::is_character_type()` covers ONLY `MYSQL_TYPE_STRING | VAR_STRING | VARCHAR | BLOB` (constants.rs:734-740) — the maskable-string check must additionally include `TINY_BLOB`(249)/`MEDIUM_BLOB`(250)/`LONG_BLOB`(251)/`JSON`(245)/`ENUM`(247)/`SET`(248) manually.
- MySQL overloads string types between text and binary via **collation, not type byte**: `character_set == 63` (binary collation) means BINARY/VARBINARY/BLOB — never text-maskable. TEXT columns are BLOB-family with a non-63 collation.
- Views report the **view's own name** in `org_table` and the view's column name in `org_name` — indistinguishable on the wire from a base table. MySQL/MariaDB canonicalize `information_schema.VIEWS.VIEW_DEFINITION` to fully-qualified backticked refs with aliases (``select `app`.`users`.`email` AS `email` from `app`.`users` ``), which sqlparser's `MySqlDialect` parses (backticks → `Ident.value`).
- Binary row wire format: `[0x00 header][NULL bitmap, offset 2][values for non-NULL columns in order]`. Bitmap: column *i* is NULL iff `bitmap[(i+2)/8] & (1 << ((i+2)%8))`. Value widths: TINY 1; SHORT/YEAR 2; LONG/INT24/FLOAT 4; LONGLONG/DOUBLE 8; DATE/DATETIME/TIMESTAMP length-prefixed (1 length byte ∈ {0,4,7,11}); TIME length-prefixed (∈ {0,8,12}); DECIMAL/NEWDECIMAL/BIT/JSON/BLOB-family/VAR_STRING/VARCHAR/STRING/GEOMETRY/ENUM/SET are lenenc strings.
- Text row wire format: per column, `0xFB` (NULL) or a lenenc string. All values are strings in the text protocol.
- `COM_STMT_EXECUTE` responses re-send full column definitions (`CLIENT_OPTIONAL_RESULTSET_METADATA` is never negotiated), so mask resolution reads coldefs from the response itself on BOTH protocols — `PreparedStmt.num_columns` stays untouched (M5's).
- Masked rows change size when rewritten, so a masked resultset cannot preserve upstream packet boundaries/sequence ids — the session re-frames rows with proxy-assigned seqs (`PacketWriter::write_payload(seq, payload) -> next_seq` already handles splitting). Unmasked resultsets keep `forward()` (byte-identical).
- Current tree facts: `Settings.masks: Vec<MaskRule>` (src/config.rs:221); the MySQL fence is src/config.rs:342-344 (`bail!("column masking for MySQL/MariaDB is not implemented yet …")`) with test `mysql_upstream_refuses_masks` (src/config.rs:856); config.rs imports `MaskRule` from `crate::pg::masking` (src/config.rs:8); PG-internal users import via `super::` (src/pg/masking/datarow.rs:13) so a re-export keeps them compiling; `Upstream::query_rows(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>>` (src/mysql/proxy/upstream.rs:354); mysql proxy `Shared { settings, audit, server }` (src/mysql/proxy/mod.rs:46-52); `AuditEvent.masked: Option<Vec<MaskedColumn>>`, `MaskedColumn { column, strategy, fields }` (src/audit/mod.rs); PG audit strategy-string suffixes are `" (masked_by_name)"` and `" (degraded_to_null: non-text binary column)"` (src/pg/proxy/session.rs `masked_columns`).

## Global Constraints

- `pg_query` for **PostgreSQL** classification; `sqlparser-rs` is permitted **only** in `src/mysql/` (scoped exception, DECISIONS.md "MySQL engine (M1)").
- `postgres-protocol` never touches the MySQL path; `mysql_async` is a dev-dependency test client only — never on the data path.
- Data path streams raw frames; **only statements with masked columns may be frame-rewritten**. Resultsets with no masked column must keep the existing byte-identical packet-by-packet relay. No buffering of full result sets — masked rows are rewritten one logical row at a time (bounded by `MAX_COMMAND_LEN`).
- No network calls other than to the upstream database. No telemetry.
- Deny-by-default: unresolvable columns are never left unexamined (name-fallback + audit, PG parity); coldef parse failure or malformed row in a masking-enabled resultset → teardown; unknown relations trigger name-fallback now + catalog refresh before the next command.
- Must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` at every commit.
- Keep the full existing suite green at every commit: unit tasks gate on `just lint && just test-unit`; tasks touching the session/relay/integration surface also run `cargo test --test integration_mysql -- --test-threads=1` (Docker, `mysql:8.0` + `mariadb:10.6` pre-pulled); the final task runs `just lint && just test`.
- Conventional commits. NEVER add AI/Claude attribution lines.
- M4 scope fence: row caps + `KILL` cancel translation (M5) stay out. The config fence (src/config.rs:342-344) is removed ONLY in Task 7 — never ship a state where `--mask` is accepted on MySQL but not enforced. `PreparedStmt.num_params`/`num_columns` keep their `#[allow(dead_code)]` (M5).

---

### Task 1: Move the engine-agnostic masking core to crate root

Pure move, M2 `DenyTable` precedent: `Strategy`, `apply_strategy`, `partial_mask`, `MaskRule` and their unit tests relocate from `src/pg/masking/mod.rs` to a new `src/masking.rs`; the PG module re-exports them so every existing import keeps compiling. Zero behavior change; the full unit suite is the pin. The MySQL fence in config.rs is NOT touched here.

**Files:**
- Create: `src/masking.rs`
- Modify: `src/lib.rs` (add `pub mod masking;`)
- Modify: `src/pg/masking/mod.rs` (delete moved items, add re-export)
- Modify: `src/config.rs:8` (import from `crate::masking`)

**Interfaces:**
- Consumes: nothing new.
- Produces: `crate::masking::{Strategy, MaskRule, apply_strategy}` — exact same signatures as today (`Strategy::parse/name`, `MaskRule::parse/parse_list/matches_column/matches_field_name/display`, `apply_strategy(Strategy, &[u8]) -> Option<Vec<u8>>`). All later tasks import from `crate::masking`.

- [x] **Step 1: Create `src/masking.rs`**

Move these items VERBATIM (byte-identical bodies) from `src/pg/masking/mod.rs` into a new `src/masking.rs`:

- the module doc (lines 1-5: "Mask rule grammar and value-masking strategies…") — without the `pub mod catalog; pub mod datarow;` lines,
- `use crate::errors::AgentShieldrError;`, `use serde::{Deserialize, Serialize};`, `use sha2::{Digest, Sha256};`,
- `pub enum Strategy` + `impl Strategy` (parse, name) — src/pg/masking/mod.rs:14-45,
- `pub struct MaskRule` + `impl MaskRule` (parse, parse_list, matches_column, matches_field_name, display) — mod.rs:47-146,
- `pub fn apply_strategy` — mod.rs:148-164,
- `fn partial_mask` — mod.rs:166-182 (stays private; only `apply_strategy` calls it),
- from the `tests` module, exactly these tests (they exercise only moved items): `parses_table_column`, `parses_schema_table_column_with_strategy`, `parses_wildcard_table`, `rejects_bad_rules`, `parses_list`, `matching_respects_wildcards_and_case`, `strategy_null`, `strategy_redact`, `strategy_partial`, `strategy_email_is_deterministic`, `strategy_hash_is_full_sha256_hex` — wrapped in a fresh `#[cfg(test)] mod tests { use super::*; … }`.

- [x] **Step 2: Update `src/lib.rs`**

Add `pub mod masking;` (alphabetical position, after `pub mod errors;`).

- [x] **Step 3: Shrink `src/pg/masking/mod.rs`**

Delete the moved items (including the 11 moved tests) and add, directly under the `pub mod catalog; pub mod datarow;` lines:

```rust
pub use crate::masking::{apply_strategy, MaskRule, Strategy};
```

Everything remaining (`MaskSet`, `SlotMeta`, `effective_strategy`, `ResolvedMasks`, `resolve_masks`, and the PG-specific tests `resolves_masks_by_oid_despite_alias` … `non_text_column_binary_format_degrades_to_null`) stays put — `use super::*` in its tests and `use super::{apply_strategy, Strategy}` in `datarow.rs` now resolve through the re-export.

- [x] **Step 4: Update `src/config.rs:8`**

`use crate::pg::masking::MaskRule;` → `use crate::masking::MaskRule;`

- [x] **Step 5: Pin with the full unit suite**

Run: `just lint && just test-unit`
Expected: identical pass counts to before the move (127 lib + 34 + 17 at the time of writing; the 11 moved tests now run under `masking::tests` instead of `pg::masking::tests`), zero failures. If anything fails, the move was not pure — fix the move, never the callers.

- [x] **Step 6: Commit**

```bash
git add src/masking.rs src/lib.rs src/pg/masking/mod.rs src/config.rs
git commit -m "refactor: move engine-agnostic masking core (Strategy/MaskRule/apply_strategy) to crate root"
```

---

### Task 2: `src/mysql/columns.rs` — ColumnDefinition41 parse + mask resolution

Pure module: parse coldef payloads with `mysql_common`, decide text-maskability (type family + collation 63 rule), and resolve columns against `MaskRule`s through a view catalog (defined here, populated in Task 3). Mirrors PG's `resolve_masks` fail-closed shape: unresolvable columns fall back to name matching, never unexamined.

**Files:**
- Create: `src/mysql/columns.rs`
- Modify: `src/mysql/mod.rs` (add `pub mod columns;`)

**Interfaces:**
- Consumes: `crate::masking::{MaskRule, Strategy}` (Task 1).
- Produces (Tasks 3/5/6 rely on these exact names):
  - `pub struct ColMeta { pub schema: String, pub table: String, pub org_table: String, pub name: String, pub org_name: String, pub column_type: ColumnType, pub charset: u16 }`
  - `pub fn parse_column_def(payload: &[u8]) -> Result<ColMeta>`
  - `pub const BINARY_COLLATION: u16 = 63;`
  - `pub fn is_text_maskable(column_type: ColumnType, charset: u16) -> bool`
  - `pub struct MySqlCatalog` (`Default`) with `is_populated() -> bool`, `install(&self, tables: &[Vec<Option<String>>], views: &[Vec<Option<String>>])`, plus internal lookup used by resolution
  - `pub const TABLES_SQL: &str`, `pub const VIEWS_SQL: &str`
  - `pub struct MySqlSlot { pub field_idx: usize, pub column: String, pub strategy: Strategy, pub by_name: bool, pub degraded_to_null: bool }`
  - `pub struct MySqlMaskSet { pub vec: Vec<Option<Strategy>>, pub slots: Vec<MySqlSlot>, pub column_types: Vec<ColumnType> }`
  - `pub struct ResolvedMySqlMasks { pub set: Option<MySqlMaskSet>, pub saw_unknown_relation: bool }`
  - `pub fn resolve_mysql_masks(cols: &[ColMeta], catalog: &MySqlCatalog, rules: &[MaskRule], default_db: &str) -> ResolvedMySqlMasks`

- [x] **Step 1: Write the failing tests**

Create `src/mysql/columns.rs` with the module skeleton and this `tests` module (the test helper builds REAL ColumnDefinition41 payloads — Task 6's session tests reuse the same shape):

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::masking::MaskRule;

    /// A wire-accurate ColumnDefinition41 payload.
    pub(crate) fn coldef_payload(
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
        v.push(0x0c); // length of fixed-length fields
        v.extend_from_slice(&charset.to_le_bytes());
        v.extend_from_slice(&255u32.to_le_bytes()); // column_length
        v.push(ctype);
        v.extend_from_slice(&0u16.to_le_bytes()); // flags
        v.push(0); // decimals
        v.extend_from_slice(&[0, 0]); // filler
        v
    }

    #[test]
    fn parses_column_definition() {
        let p = coldef_payload("app", "u", "users", "mail", "email", 253, 45);
        let c = parse_column_def(&p).unwrap();
        assert_eq!(c.schema, "app");
        assert_eq!(c.table, "u");
        assert_eq!(c.org_table, "users");
        assert_eq!(c.name, "mail");
        assert_eq!(c.org_name, "email");
        assert_eq!(c.column_type, ColumnType::MYSQL_TYPE_VAR_STRING);
        assert_eq!(c.charset, 45);
        assert!(parse_column_def(&[0x01, 0x02]).is_err()); // truncated
    }

    #[test]
    fn text_maskability_follows_type_and_collation() {
        use ColumnType::*;
        // VARCHAR/TEXT (BLOB family, utf8mb4) are maskable…
        assert!(is_text_maskable(MYSQL_TYPE_VAR_STRING, 45));
        assert!(is_text_maskable(MYSQL_TYPE_BLOB, 45));
        assert!(is_text_maskable(MYSQL_TYPE_STRING, 45));
        assert!(is_text_maskable(MYSQL_TYPE_JSON, 45));
        assert!(is_text_maskable(MYSQL_TYPE_ENUM, 45));
        // …but the same type bytes with the binary collation are VARBINARY/BLOB.
        assert!(!is_text_maskable(MYSQL_TYPE_VAR_STRING, BINARY_COLLATION));
        assert!(!is_text_maskable(MYSQL_TYPE_BLOB, BINARY_COLLATION));
        // Non-string types are never text-maskable.
        assert!(!is_text_maskable(MYSQL_TYPE_LONG, 45));
        assert!(!is_text_maskable(MYSQL_TYPE_NEWDECIMAL, 45));
        assert!(!is_text_maskable(MYSQL_TYPE_DATETIME, 45));
    }

    fn col(
        schema: &str,
        table: &str,
        org_table: &str,
        name: &str,
        org_name: &str,
        ctype: ColumnType,
        charset: u16,
    ) -> ColMeta {
        ColMeta {
            schema: schema.into(),
            table: table.into(),
            org_table: org_table.into(),
            name: name.into(),
            org_name: org_name.into(),
            column_type: ctype,
            charset,
        }
    }

    fn catalog_with_view() -> MySqlCatalog {
        let cat = MySqlCatalog::default();
        let tables = vec![
            vec![Some("app".to_string()), Some("users".to_string())],
            vec![Some("app".to_string()), Some("v_users".to_string())],
        ];
        let views = vec![vec![
            Some("app".to_string()),
            Some("v_users".to_string()),
            Some("select `app`.`users`.`id` AS `id`,`app`.`users`.`email` AS `contact` from `app`.`users`".to_string()),
        ]];
        cat.install(&tables, &views);
        cat
    }

    #[test]
    fn base_table_column_matches_rule_despite_alias() {
        let cat = catalog_with_view();
        let rules = MaskRule::parse_list("users.email:redact").unwrap();
        let cols = [
            col("app", "u", "users", "harmless", "email", ColumnType::MYSQL_TYPE_VAR_STRING, 45),
            col("app", "u", "users", "id", "id", ColumnType::MYSQL_TYPE_LONG, 63),
        ];
        let r = resolve_mysql_masks(&cols, &cat, &rules, "app");
        assert!(!r.saw_unknown_relation);
        let set = r.set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Redact));
        assert_eq!(set.vec[1], None);
        assert_eq!(set.slots[0].column, "app.users.email");
        assert!(!set.slots[0].by_name);
        assert!(!set.slots[0].degraded_to_null);
    }

    #[test]
    fn view_column_resolves_to_base_table() {
        let cat = catalog_with_view();
        let rules = MaskRule::parse_list("users.email:hash").unwrap();
        // Selecting from the view: org_table is the VIEW's name, org_name the
        // view's output column ("contact") — the map resolves it to users.email.
        let cols = [col(
            "app", "v_users", "v_users", "contact", "contact",
            ColumnType::MYSQL_TYPE_VAR_STRING, 45,
        )];
        let set = resolve_mysql_masks(&cols, &cat, &rules, "app").set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Hash));
        assert_eq!(set.slots[0].column, "app.users.email");
        assert!(!set.slots[0].by_name);
    }

    #[test]
    fn expression_and_unknown_relation_fall_back_by_name() {
        let cat = catalog_with_view();
        let rules = MaskRule::parse_list("*.ssn:partial").unwrap();
        // Expression column: empty org_table, alias name "ssn" → by_name.
        let expr = [col("", "", "", "ssn", "", ColumnType::MYSQL_TYPE_VAR_STRING, 45)];
        let r = resolve_mysql_masks(&expr, &cat, &rules, "app");
        assert!(!r.saw_unknown_relation);
        let set = r.set.unwrap();
        assert!(set.slots[0].by_name);

        // Unknown relation (created after snapshot): fail closed by name AND
        // flag for refresh.
        let unknown = [col("app", "t2", "t2", "ssn", "ssn", ColumnType::MYSQL_TYPE_VAR_STRING, 45)];
        let r = resolve_mysql_masks(&unknown, &cat, &rules, "app");
        assert!(r.saw_unknown_relation);
        assert!(r.set.unwrap().slots[0].by_name);
    }

    #[test]
    fn non_string_masked_column_degrades_to_null() {
        let cat = catalog_with_view();
        let rules = MaskRule::parse_list("users.id:redact").unwrap();
        let cols = [col("app", "users", "users", "id", "id", ColumnType::MYSQL_TYPE_LONG, 63)];
        let set = resolve_mysql_masks(&cols, &cat, &rules, "app").set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Null)); // effective strategy
        assert!(set.slots[0].degraded_to_null);
        assert_eq!(set.column_types[0], ColumnType::MYSQL_TYPE_LONG);
    }

    #[test]
    fn view_expression_output_falls_back_by_name() {
        // v2 exposes an expression output (no map entry for it) — the alias
        // name is the only handle; a rule matching it fires by_name.
        let cat = MySqlCatalog::default();
        let tables = vec![
            vec![Some("app".to_string()), Some("users".to_string())],
            vec![Some("app".to_string()), Some("v2".to_string())],
        ];
        let views = vec![vec![
            Some("app".to_string()),
            Some("v2".to_string()),
            Some("select upper(`app`.`users`.`email`) AS `email` from `app`.`users`".to_string()),
        ]];
        cat.install(&tables, &views);
        let rules = MaskRule::parse_list("*.email:redact").unwrap();
        let cols = [col("app", "v2", "v2", "email", "email", ColumnType::MYSQL_TYPE_VAR_STRING, 45)];
        let r = resolve_mysql_masks(&cols, &cat, &rules, "app");
        assert!(!r.saw_unknown_relation); // v2 IS known; its column just isn't a plain ref
        let set = r.set.unwrap();
        assert!(set.slots[0].by_name);
    }

    #[test]
    fn no_set_when_nothing_matches() {
        let cat = catalog_with_view();
        let rules = MaskRule::parse_list("users.email").unwrap();
        let cols = [col("app", "users", "users", "id", "id", ColumnType::MYSQL_TYPE_LONG, 63)];
        assert!(resolve_mysql_masks(&cols, &cat, &rules, "app").set.is_none());
    }
}
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::columns`
Expected: FAIL to compile — none of the items exist yet.

- [x] **Step 3: Implement the module**

`src/mysql/columns.rs` body (above the tests module):

```rust
//! ColumnDefinition41 → mask resolution for the MySQL engine.
//!
//! The classic protocol reports `schema`/`table`(alias)/`org_table`(real)/
//! `name`(alias)/`org_name`(real column) on every resultset column, so base-
//! table mask rules match directly off wire metadata — no OID catalog. Views
//! report the view's own name in `org_table`, so a startup snapshot of
//! `information_schema.VIEWS` (parsed with sqlparser) maps plain-column view
//! outputs to their base `(schema, table, column)`. Anything unresolvable
//! falls back to matching the column's alias NAME against the rules
//! (`masked_by_name` audit) — never left unexamined (fail closed).

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use anyhow::{Context, Result};
use mysql_common::constants::ColumnType;
use mysql_common::io::ParseBuf;
use mysql_common::packets::Column;
use mysql_common::proto::MyDeserialize;
use sqlparser::ast::{Expr, Select, SelectItem, SetExpr, Statement, TableFactor};
use sqlparser::dialect::MySqlDialect;
use sqlparser::parser::Parser;

use crate::masking::{MaskRule, Strategy};

/// The one wire signal distinguishing BINARY/VARBINARY/BLOB from
/// CHAR/VARCHAR/TEXT: the column's collation id. 63 = `binary`.
pub const BINARY_COLLATION: u16 = 63;

#[derive(Debug, Clone)]
pub struct ColMeta {
    pub schema: String,
    /// Table alias as reported to the client.
    pub table: String,
    /// Real table (or view) name; empty for expression columns.
    pub org_table: String,
    /// Column alias as reported to the client.
    pub name: String,
    /// Real column name; empty for expression columns.
    pub org_name: String,
    pub column_type: ColumnType,
    pub charset: u16,
}

/// Parses one ColumnDefinition41 payload. Any parse failure is a protocol
/// violation for a masking-enabled session (the caller tears down — masking
/// cannot be guaranteed over metadata we cannot read).
pub fn parse_column_def(payload: &[u8]) -> Result<ColMeta> {
    let col = Column::deserialize((), &mut ParseBuf(payload))
        .context("malformed ColumnDefinition41")?;
    Ok(ColMeta {
        schema: col.schema_str().into_owned(),
        table: col.table_str().into_owned(),
        org_table: col.org_table_str().into_owned(),
        name: col.name_str().into_owned(),
        org_name: col.org_name_str().into_owned(),
        column_type: col.column_type(),
        charset: col.character_set(),
    })
}

/// A column can carry a text mask iff it is a string-typed column in a
/// non-binary collation. MySQL's type byte alone is insufficient: BLOB vs
/// TEXT and BINARY vs CHAR differ only by collation 63.
pub fn is_text_maskable(column_type: ColumnType, charset: u16) -> bool {
    use ColumnType::*;
    let stringy = matches!(
        column_type,
        MYSQL_TYPE_STRING
            | MYSQL_TYPE_VAR_STRING
            | MYSQL_TYPE_VARCHAR
            | MYSQL_TYPE_BLOB
            | MYSQL_TYPE_TINY_BLOB
            | MYSQL_TYPE_MEDIUM_BLOB
            | MYSQL_TYPE_LONG_BLOB
            | MYSQL_TYPE_JSON
            | MYSQL_TYPE_ENUM
            | MYSQL_TYPE_SET
    );
    stringy && charset != BINARY_COLLATION
}

/// Snapshot SQL. TABLES gives the full relation universe (base tables AND
/// views) so an org_table absent from it is provably post-snapshot; VIEWS
/// gives the definitions the resolver maps through.
pub const TABLES_SQL: &str =
    "SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES";
pub const VIEWS_SQL: &str =
    "SELECT TABLE_SCHEMA, TABLE_NAME, VIEW_DEFINITION FROM information_schema.VIEWS";

type Key2 = (String, String);
type Key3 = (String, String, String);

#[derive(Default)]
struct CatalogInner {
    populated: bool,
    /// Every relation (table or view) as (schema_lc, name_lc).
    relations: HashSet<Key2>,
    /// Views as (schema_lc, name_lc).
    views: HashSet<Key2>,
    /// (schema_lc, view_lc, out_col_lc) → base (schema, table, column)
    /// for plain-column view outputs. Expression outputs have no entry.
    view_cols: HashMap<Key3, (String, String, String)>,
}

/// Process-wide relation/view snapshot, shared across sessions (PG's
/// SharedCatalog analog, keyed by names instead of OIDs).
#[derive(Default)]
pub struct MySqlCatalog {
    inner: RwLock<CatalogInner>,
}

impl MySqlCatalog {
    pub fn is_populated(&self) -> bool {
        self.inner.read().unwrap().populated
    }

    /// Installs a fresh snapshot (replaces the previous one wholesale).
    pub fn install(&self, tables: &[Vec<Option<String>>], views: &[Vec<Option<String>>]) {
        let mut next = CatalogInner {
            populated: true,
            ..CatalogInner::default()
        };
        for row in tables {
            if let [Some(schema), Some(name), ..] = row.as_slice() {
                next.relations
                    .insert((schema.to_lowercase(), name.to_lowercase()));
            }
        }
        for row in views {
            let [Some(schema), Some(name), Some(def)] = row.as_slice() else {
                continue;
            };
            let key = (schema.to_lowercase(), name.to_lowercase());
            next.relations.insert(key.clone());
            next.views.insert(key);
            for (out_col, target) in view_outputs(schema, def) {
                next.view_cols
                    .insert((schema.to_lowercase(), name.to_lowercase(), out_col), target);
            }
        }
        *self.inner.write().unwrap() = next;
    }
}

/// Parses one canonical VIEW_DEFINITION and yields
/// (output_column_lc → base (schema, table, column)) for plain column refs.
/// MySQL/MariaDB canonicalize definitions to fully-qualified backticked refs
/// with AS aliases, so multi-part identifiers are the norm. Expression
/// outputs are skipped (they fall back by_name at match time). Unparseable
/// definitions yield nothing — their columns fall back by_name (fail closed).
fn view_outputs(view_schema: &str, def: &str) -> Vec<(String, (String, String, String))> {
    let Ok(stmts) = Parser::parse_sql(&MySqlDialect {}, def) else {
        return Vec::new();
    };
    let [Statement::Query(q)] = stmts.as_slice() else {
        return Vec::new();
    };
    let SetExpr::Select(select) = q.body.as_ref() else {
        return Vec::new();
    };
    let aliases = from_aliases(select, view_schema);
    let mut out = Vec::new();
    for item in &select.projection {
        let (expr, out_name) = match item {
            SelectItem::UnnamedExpr(e) => (e, None),
            SelectItem::ExprWithAlias { expr, alias } => (expr, Some(alias.value.clone())),
            _ => continue, // wildcard: canonical defs don't emit these
        };
        let (src_table_ref, src_col) = match expr {
            Expr::Identifier(id) => (None, id.value.clone()),
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [t, c] => (Some((None, t.value.clone())), c.value.clone()),
                [s, t, c] => (
                    Some((Some(s.value.clone()), t.value.clone())),
                    c.value.clone(),
                ),
                _ => continue,
            },
            _ => continue, // expression output — no map entry
        };
        let target = match src_table_ref {
            // Unqualified column: only unambiguous with exactly one relation.
            None => match aliases.len() {
                1 => aliases.values().next().cloned(),
                _ => None,
            },
            Some((schema, table)) => {
                let key = table.to_lowercase();
                match aliases.get(&key) {
                    Some(t) => Some(t.clone()),
                    // Not an alias: treat as a direct table reference.
                    None => Some((
                        schema.unwrap_or_else(|| view_schema.to_string()),
                        table,
                    )),
                }
            }
        };
        let Some((schema, table)) = target else { continue };
        let out_name = out_name.unwrap_or_else(|| src_col.clone());
        out.push((out_name.to_lowercase(), (schema, table, src_col)));
    }
    out
}

/// alias_lc → (schema, table) for every FROM/JOIN factor of the view body.
fn from_aliases(
    select: &Select,
    default_schema: &str,
) -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    for twj in &select.from {
        for factor in std::iter::once(&twj.relation).chain(twj.joins.iter().map(|j| &j.relation)) {
            let TableFactor::Table { name, alias, .. } = factor else {
                continue;
            };
            let parts: Vec<String> = name
                .0
                .iter()
                .filter_map(|p| p.as_ident().map(|i| i.value.clone()))
                .collect();
            let (schema, table) = match parts.as_slice() {
                [t] => (default_schema.to_string(), t.clone()),
                [s, t] => (s.clone(), t.clone()),
                _ => continue,
            };
            let key = alias
                .as_ref()
                .map(|a| a.name.value.to_lowercase())
                .unwrap_or_else(|| table.to_lowercase());
            map.insert(key, (schema, table));
        }
    }
    map
}

#[derive(Debug, Clone)]
pub struct MySqlSlot {
    pub field_idx: usize,
    /// `schema.table.column` when resolved, else the column's alias name.
    pub column: String,
    pub strategy: Strategy,
    /// Resolution fell back to matching the alias NAME (expression column,
    /// unknown relation, or unmapped view output) — audited as heuristic.
    pub by_name: bool,
    /// A non-`null` strategy was downgraded to NULL because the column is
    /// not a text-maskable type (see `is_text_maskable`).
    pub degraded_to_null: bool,
}

#[derive(Debug)]
pub struct MySqlMaskSet {
    /// Parallel to the resultset columns: EFFECTIVE strategy per slot
    /// (already degraded where applicable).
    pub vec: Vec<Option<Strategy>>,
    pub slots: Vec<MySqlSlot>,
    /// Parallel to the resultset columns; drives binary-row value widths.
    pub column_types: Vec<ColumnType>,
}

#[derive(Debug)]
pub struct ResolvedMySqlMasks {
    pub set: Option<MySqlMaskSet>,
    /// Some column referenced a relation the snapshot doesn't know — the
    /// caller should refresh the catalog before the next command.
    pub saw_unknown_relation: bool,
}

fn effective(rule: Strategy, column_type: ColumnType, charset: u16) -> (Strategy, bool) {
    if rule == Strategy::Null {
        return (Strategy::Null, false);
    }
    if is_text_maskable(column_type, charset) {
        (rule, false)
    } else {
        (Strategy::Null, true)
    }
}

/// Resolves resultset columns against mask rules. `default_db` qualifies a
/// column whose `schema` field is empty (some servers omit it for the
/// session's current database).
pub fn resolve_mysql_masks(
    cols: &[ColMeta],
    catalog: &MySqlCatalog,
    rules: &[MaskRule],
    default_db: &str,
) -> ResolvedMySqlMasks {
    if rules.is_empty() {
        return ResolvedMySqlMasks {
            set: None,
            saw_unknown_relation: false,
        };
    }
    let inner = catalog.inner.read().unwrap();
    let mut vec = vec![None; cols.len()];
    let mut slots = Vec::new();
    let mut saw_unknown = false;

    for (idx, c) in cols.iter().enumerate() {
        let mut by_name = c.org_table.is_empty();
        let mut resolved: Option<(String, String, String)> = None;

        if !by_name {
            let schema = if c.schema.is_empty() {
                default_db.to_string()
            } else {
                c.schema.clone()
            };
            let mut cur = (schema, c.org_table.clone(), c.org_name.clone());
            let mut hops = 0;
            loop {
                let key2 = (cur.0.to_lowercase(), cur.1.to_lowercase());
                if !inner.relations.contains(&key2) {
                    // Post-snapshot relation: fail closed by name, refresh soon.
                    saw_unknown = true;
                    by_name = true;
                    break;
                }
                if !inner.views.contains(&key2) {
                    resolved = Some(cur); // base table
                    break;
                }
                let key3 = (key2.0, key2.1, cur.2.to_lowercase());
                match inner.view_cols.get(&key3) {
                    Some(next) if hops < 4 => {
                        hops += 1;
                        cur = next.clone();
                    }
                    // Expression output of a known view, or chase too deep:
                    // the alias name is the only handle left.
                    _ => {
                        by_name = true;
                        break;
                    }
                }
            }
        }

        let hit = if by_name {
            rules
                .iter()
                .find(|r| r.matches_field_name(&c.name))
                .map(|r| (r.strategy, c.name.clone(), true))
        } else {
            let (s, t, col) = resolved.as_ref().unwrap();
            rules
                .iter()
                .find(|r| r.matches_column(s, t, col))
                .map(|r| (r.strategy, format!("{s}.{t}.{col}"), false))
        };

        if let Some((rule_strategy, label, by_name)) = hit {
            let (strategy, degraded) = effective(rule_strategy, c.column_type, c.charset);
            vec[idx] = Some(strategy);
            slots.push(MySqlSlot {
                field_idx: idx,
                column: label,
                strategy,
                by_name,
                degraded_to_null: degraded,
            });
        }
    }

    let set = if slots.is_empty() {
        None
    } else {
        Some(MySqlMaskSet {
            vec,
            slots,
            column_types: cols.iter().map(|c| c.column_type).collect(),
        })
    };
    ResolvedMySqlMasks {
        set,
        saw_unknown_relation: saw_unknown,
    }
}
```

Also add `pub mod columns;` to `src/mysql/mod.rs`. NOTE for the implementer: if clippy flags any unused import, trim it; the code above is the contract, the import list follows the compiler. Verify the sqlparser AST field names against the pinned 0.62 the same way classify.rs does (e.g. `TableFactor::Table { name, alias, .. }`, `ObjectNamePart::as_ident()` via `name.0.iter()`) — if the compiler disagrees on a name, adjust the name, never the fail-closed structure.

- [x] **Step 4: Run to verify pass**

Run: `cargo test --lib mysql::columns && just lint`
Expected: 7/7 new tests pass, lint clean.

- [x] **Step 5: Commit**

```bash
git add src/mysql/columns.rs src/mysql/mod.rs
git commit -m "feat: MySQL ColumnDefinition41 mask resolution with view catalog"
```

---

### Task 3: Catalog on `Shared`, population at first connect, refresh between commands

The catalog becomes process state: a `MySqlCatalog` field on the mysql proxy `Shared`, populated on the first client connection when masks are configured (PG `client_side.rs:82-95` pattern), and refreshed at most once per session — strictly BETWEEN commands (the classic protocol is request-response; there is no safe out-of-band window mid-command) — when a resultset saw an unknown relation.

**Files:**
- Modify: `src/mysql/proxy/mod.rs` (`Shared` + `Proxy::bind` + `populate_catalog` + test constructor)
- Modify: `src/mysql/proxy/client_side.rs` (first-connect population)
- Modify: `src/mysql/proxy/session.rs` (fields + between-commands refresh hook + test harness constructor)

**Interfaces:**
- Consumes: `MySqlCatalog`, `TABLES_SQL`, `VIEWS_SQL` (Task 2); `Upstream::query_rows`.
- Produces: `Shared.catalog: crate::mysql::columns::MySqlCatalog`; `pub(crate) async fn populate_catalog(up: &mut Upstream, catalog: &MySqlCatalog) -> Result<()>` in `proxy/mod.rs`; `Session { refresh_catalog: bool, refreshed_catalog: bool, .. }` with the refresh consumed at the top of `run()`'s dispatch loop. Task 6 sets `refresh_catalog`.

- [x] **Step 1: Add the field and population helper**

In `src/mysql/proxy/mod.rs`:

```rust
use crate::mysql::columns::MySqlCatalog;
```

`Shared` gains:

```rust
    /// Relation/view snapshot for mask resolution. Populated on the first
    /// client connection when masks are configured; refreshed per-session
    /// (once) when a resultset references a post-snapshot relation.
    pub catalog: MySqlCatalog,
```

`Proxy::bind`'s `Shared { … }` construction gains `catalog: MySqlCatalog::default(),`; same for the `test_shared` helper in this file's tests module.

Below `setup_guards`, add:

```rust
/// Snapshots the relation universe + view definitions for mask resolution.
/// Runs only between commands (or before the session starts) — the classic
/// protocol is strictly request-response, so the upstream is idle here.
pub(crate) async fn populate_catalog(
    up: &mut upstream::Upstream,
    catalog: &MySqlCatalog,
) -> Result<()> {
    let tables = up.query_rows(crate::mysql::columns::TABLES_SQL).await?;
    let views = up.query_rows(crate::mysql::columns::VIEWS_SQL).await?;
    catalog.install(&tables, &views);
    Ok(())
}
```

- [x] **Step 2: First-connect population in client_side.rs**

In `serve_connection`, immediately after the `setup_guards(…)` error-handled block and before the connect audit event:

```rust
    // Mask resolution needs the relation/view snapshot before the first
    // statement can be relayed. Failure refuses the connection (fail closed:
    // no snapshot → masking cannot be guaranteed).
    if !shared.settings.masks.is_empty() && !shared.catalog.is_populated() {
        if let Err(e) = super::populate_catalog(&mut up, &shared.catalog).await {
            let err = build_err(1105, "HY000", &format!("agent-shieldr: {e:#}"));
            let _ = writer.write_payload(0, &err).await;
            bail!(e);
        }
    }
```

- [x] **Step 3: Session refresh hook**

In `src/mysql/proxy/session.rs`, `Session` gains two fields (init `false` in `new`):

```rust
    /// A resultset referenced a relation the catalog snapshot doesn't know;
    /// re-snapshot before relaying the next command (at most once/session).
    refresh_catalog: bool,
    refreshed_catalog: bool,
```

At the top of `run()`'s loop body, right after the `let Some(&op) = cmd.first()` extraction and before the `match op` dispatch:

```rust
            // Between-commands catalog refresh: the previous resultset saw a
            // post-snapshot relation (its columns were masked by-name, fail
            // closed). The upstream is idle between commands, so this is the
            // one safe re-snapshot window. Once per session (PG parity).
            if self.refresh_catalog {
                self.refresh_catalog = false;
                if !self.refreshed_catalog && !self.shared.settings.masks.is_empty() {
                    self.refreshed_catalog = true;
                    super::populate_catalog(&mut self.upstream, &self.shared.catalog).await?;
                }
            }
```

Update the session tests' `harness_with` `Shared { … }` construction with `catalog: crate::mysql::columns::MySqlCatalog::default(),`.

- [x] **Step 4: Unit-test the refresh plumbing**

Add to the session tests (scripting the two snapshot queries):

```rust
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
        assert_eq!(&fwd[..], b"\x03SELECT 1");
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }
```

(`test_settings()` builds `Settings` with `masks: vec![]` today — the type is already `Vec<MaskRule>`, so the mutation compiles once this task's imports are in place.)

- [x] **Step 5: Run to verify**

Run: `cargo test --lib mysql:: && just lint && just test-unit`
Expected: new test passes; all pre-existing session/proxy tests still pass (they run with empty masks and an unpopulated catalog — no behavior change).

- [x] **Step 6: Commit**

```bash
git add src/mysql/proxy/mod.rs src/mysql/proxy/client_side.rs src/mysql/proxy/session.rs
git commit -m "feat: MySQL relation/view catalog on Shared with first-connect population and between-commands refresh"
```

---

### Task 4: `resultset.rs` — text-row rewrite

Pure function over one logical text-protocol row payload. NULL stays NULL; masked string slots take the strategy output as a lenenc string; `Null`-strategy slots (including degraded ones — the mask set stores EFFECTIVE strategies) become `0xFB`; unmasked columns copy verbatim. Malformed rows are errors (caller tears down).

**Files:**
- Create: `src/mysql/resultset.rs`
- Modify: `src/mysql/mod.rs` (add `pub mod resultset;`)

**Interfaces:**
- Consumes: `crate::masking::{apply_strategy, Strategy}`; `read_lenenc_int` from `crate::mysql::packets`.
- Produces: `pub fn rewrite_text_row(payload: &[u8], masks: &[Option<Strategy>]) -> Result<Option<Bytes>>` (`None` = nothing to rewrite, relay verbatim). Task 6 calls it per reassembled row.

- [x] **Step 1: Write the failing tests**

Create `src/mysql/resultset.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::masking::Strategy;

    fn lenenc(v: &[u8]) -> Vec<u8> {
        let mut out = vec![v.len() as u8]; // test values stay < 0xFB
        out.extend_from_slice(v);
        out
    }

    fn row(cells: &[Option<&[u8]>]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in cells {
            match c {
                None => out.push(0xFB),
                Some(v) => out.extend_from_slice(&lenenc(v)),
            }
        }
        out
    }

    #[test]
    fn passthrough_when_no_slot_masked() {
        let payload = row(&[Some(b"1"), Some(b"a@x.io")]);
        assert!(rewrite_text_row(&payload, &[None, None]).unwrap().is_none());
    }

    #[test]
    fn masks_string_slot_and_keeps_others_verbatim() {
        let payload = row(&[Some(b"1"), Some(b"a@x.io"), None]);
        let masks = [None, Some(Strategy::Redact), None];
        let out = rewrite_text_row(&payload, &masks).unwrap().unwrap();
        assert_eq!(&out[..], &row(&[Some(b"1"), Some(b"[MASKED]"), None])[..]);
    }

    #[test]
    fn null_strategy_and_null_input_both_yield_null() {
        // Slot 0: NULL input stays NULL even under a masking strategy.
        // Slot 1: Null strategy (incl. degraded slots) → 0xFB.
        let payload = row(&[None, Some(b"42")]);
        let masks = [Some(Strategy::Redact), Some(Strategy::Null)];
        let out = rewrite_text_row(&payload, &masks).unwrap().unwrap();
        assert_eq!(&out[..], &row(&[None, None])[..]);
    }

    #[test]
    fn partial_is_deterministic_through_the_row() {
        let payload = row(&[Some(b"123456789")]);
        let out = rewrite_text_row(&payload, &[Some(Strategy::Partial)])
            .unwrap()
            .unwrap();
        assert_eq!(&out[..], &row(&[Some(b"*****6789")])[..]);
    }

    #[test]
    fn malformed_rows_are_errors() {
        // Truncated value.
        let mut bad = vec![5u8];
        bad.extend_from_slice(b"ab");
        assert!(rewrite_text_row(&bad, &[Some(Strategy::Redact)]).is_err());
        // Fewer cells than columns.
        assert!(rewrite_text_row(&[], &[Some(Strategy::Redact)]).is_err());
        // Trailing garbage after the last cell.
        let mut trail = row(&[Some(b"x")]);
        trail.push(0x01);
        assert!(rewrite_text_row(&trail, &[Some(Strategy::Redact)]).is_err());
    }
}
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::resultset`
Expected: compile FAIL — `rewrite_text_row` doesn't exist.

- [x] **Step 3: Implement**

Above the tests module:

```rust
//! Text- and binary-protocol row rewriting for masked resultsets. Pure
//! functions over one logical (reassembled) row payload; the session owns
//! framing. `Ok(None)` = no masked slot in this row shape, relay verbatim.

use anyhow::{bail, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};

use crate::masking::{apply_strategy, Strategy};
use crate::mysql::packets::read_lenenc_int;

fn put_lenenc_str(out: &mut BytesMut, v: &[u8]) {
    match v.len() {
        n if n < 0xFB => out.put_u8(n as u8),
        n if n <= 0xFFFF => {
            out.put_u8(0xFC);
            out.put_u16_le(n as u16);
        }
        n if n <= 0xFF_FFFF => {
            out.put_u8(0xFD);
            out.put_uint_le(n as u64, 3);
        }
        n => {
            out.put_u8(0xFE);
            out.put_u64_le(n as u64);
        }
    }
    out.put_slice(v);
}

/// Rewrites one text-protocol row: per column `0xFB` (NULL) or a lenenc
/// string. NULL inputs stay NULL regardless of strategy.
pub fn rewrite_text_row(payload: &[u8], masks: &[Option<Strategy>]) -> Result<Option<Bytes>> {
    if masks.iter().all(Option::is_none) {
        return Ok(None);
    }
    let mut b = payload;
    let mut out = BytesMut::with_capacity(payload.len());
    for mask in masks {
        let Some(&first) = b.first() else {
            bail!("text row has fewer values than columns");
        };
        if first == 0xFB {
            b = &b[1..];
            out.put_u8(0xFB); // NULL stays NULL
            continue;
        }
        let before = b;
        let len = read_lenenc_int(&mut b).context("malformed text row value")? as usize;
        if b.len() < len {
            bail!("text row value truncated");
        }
        let value = &b[..len];
        b = &b[len..];
        match mask {
            None => {
                let consumed = before.len() - b.len();
                out.put_slice(&before[..consumed]);
            }
            Some(strategy) => match apply_strategy(*strategy, value) {
                Some(masked) => put_lenenc_str(&mut out, &masked),
                None => out.put_u8(0xFB),
            },
        }
    }
    if !b.is_empty() {
        bail!("trailing bytes after the last text row value");
    }
    Ok(Some(out.freeze()))
}
```

Add `pub mod resultset;` to `src/mysql/mod.rs`.

- [x] **Step 4: Run to verify pass**

Run: `cargo test --lib mysql::resultset && just lint`
Expected: 5/5 pass, lint clean.

- [x] **Step 5: Commit**

```bash
git add src/mysql/resultset.rs src/mysql/mod.rs
git commit -m "feat: text-protocol row rewrite for masked resultsets"
```

---

### Task 5: `resultset.rs` — binary-row rewrite

The binary protocol packs non-string values fixed-width and NULLs into a bitmap. Masked string slots get their lenenc bytes replaced; masked slots whose effective strategy is `Null` (non-string columns, degraded, or explicit `null` strategy) get their null-bitmap bit SET and their value bytes dropped. Walking the row requires the per-column type widths — the exhaustive width table is the core of this task and gets exhaustive tests.

**Files:**
- Modify: `src/mysql/resultset.rs`

**Interfaces:**
- Consumes: `ColumnType` (mysql_common), Task 4's helpers.
- Produces: `pub fn rewrite_binary_row(payload: &[u8], masks: &[Option<Strategy>], types: &[ColumnType]) -> Result<Option<Bytes>>`. Task 6 calls it for `COM_STMT_EXECUTE` resultsets.

- [x] **Step 1: Write the failing tests**

Add to the tests module:

```rust
    use mysql_common::constants::ColumnType::{self, *};

    /// Builds a binary row: 0x00 header, null bitmap (offset 2), values.
    fn brow(cells: &[Option<&[u8]>]) -> Vec<u8> {
        let n = cells.len();
        let mut out = vec![0u8; 1 + (n + 7 + 2) / 8];
        for (i, c) in cells.iter().enumerate() {
            if c.is_none() {
                out[1 + (i + 2) / 8] |= 1 << ((i + 2) % 8);
            }
        }
        for c in cells.iter().flatten() {
            out.extend_from_slice(c);
        }
        out
    }

    #[test]
    fn binary_passthrough_when_no_slot_masked() {
        let payload = brow(&[Some(&[0x2A, 0, 0, 0])]);
        assert!(
            rewrite_binary_row(&payload, &[None], &[MYSQL_TYPE_LONG])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn binary_masks_string_slot_in_place() {
        // Columns: LONG(4 bytes), VAR_STRING(lenenc "a@x.io"), DOUBLE(8).
        let mut s = vec![6u8];
        s.extend_from_slice(b"a@x.io");
        let payload = brow(&[
            Some(&[1, 0, 0, 0]),
            Some(&s),
            Some(&[0, 0, 0, 0, 0, 0, 0x24, 0x40]),
        ]);
        let masks = [None, Some(Strategy::Redact), None];
        let types = [MYSQL_TYPE_LONG, MYSQL_TYPE_VAR_STRING, MYSQL_TYPE_DOUBLE];
        let out = rewrite_binary_row(&payload, &masks, &types).unwrap().unwrap();
        let mut expect_s = vec![8u8];
        expect_s.extend_from_slice(b"[MASKED]");
        let expected = brow(&[
            Some(&[1, 0, 0, 0]),
            Some(&expect_s),
            Some(&[0, 0, 0, 0, 0, 0, 0x24, 0x40]),
        ]);
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn binary_null_strategy_sets_bitmap_and_drops_value() {
        // An INT column with an effective Null strategy (degraded): the bit
        // flips on and the 4 value bytes disappear.
        let payload = brow(&[Some(&[7, 0, 0, 0]), Some(&[1u8, b'x'])]);
        let masks = [Some(Strategy::Null), None];
        let types = [MYSQL_TYPE_LONG, MYSQL_TYPE_VAR_STRING];
        let out = rewrite_binary_row(&payload, &masks, &types).unwrap().unwrap();
        let expected = brow(&[None, Some(&[1u8, b'x'])]);
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn binary_null_input_stays_null_under_mask() {
        let payload = brow(&[None]);
        let out = rewrite_binary_row(&payload, &[Some(Strategy::Redact)], &[MYSQL_TYPE_VAR_STRING])
            .unwrap()
            .unwrap();
        assert_eq!(&out[..], &brow(&[None])[..]);
    }

    #[test]
    fn binary_width_table_walks_every_type() {
        // One masked trailing string column PROVES every preceding width was
        // walked correctly: any miscount corrupts the lenenc parse and errors.
        let date = [4u8, 0xE7, 0x07, 7, 14]; // 2023-07-14, len-prefixed
        let time = [8u8, 0, 1, 0, 0, 0, 1, 2, 3];
        let dec = [3u8, b'1', b'.', b'5']; // NEWDECIMAL is lenenc
        let s = [1u8, b'z'];
        let payload = brow(&[
            Some(&[1]),                       // TINY
            Some(&[1, 0]),                    // SHORT
            Some(&[1, 0, 0, 0]),              // LONG
            Some(&[1, 0, 0, 0, 0, 0, 0, 0]),  // LONGLONG
            Some(&[0, 0, 0x80, 0x3F]),        // FLOAT
            Some(&[0, 0, 0, 0, 0, 0, 0xF0, 0x3F]), // DOUBLE
            Some(&date),                      // DATETIME
            Some(&time),                      // TIME
            Some(&dec),                       // NEWDECIMAL
            Some(&s),                         // VAR_STRING ← masked
        ]);
        let mut masks = vec![None; 10];
        masks[9] = Some(Strategy::Redact);
        let types = [
            MYSQL_TYPE_TINY, MYSQL_TYPE_SHORT, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG,
            MYSQL_TYPE_FLOAT, MYSQL_TYPE_DOUBLE, MYSQL_TYPE_DATETIME, MYSQL_TYPE_TIME,
            MYSQL_TYPE_NEWDECIMAL, MYSQL_TYPE_VAR_STRING,
        ];
        let out = rewrite_binary_row(&payload, &masks, &types).unwrap().unwrap();
        let mut masked = vec![8u8];
        masked.extend_from_slice(b"[MASKED]");
        assert!(out.ends_with(&masked));
        // Everything before the masked column is byte-identical.
        assert_eq!(&out[..out.len() - masked.len()], &payload[..payload.len() - s.len()]);
    }

    #[test]
    fn binary_malformed_rows_are_errors() {
        // Wrong header byte.
        assert!(rewrite_binary_row(&[0x01, 0x00], &[Some(Strategy::Redact)], &[MYSQL_TYPE_LONG]).is_err());
        // Truncated fixed-width value.
        let payload = brow(&[Some(&[1, 0])]); // LONG needs 4
        assert!(rewrite_binary_row(&payload, &[Some(Strategy::Null)], &[MYSQL_TYPE_LONG]).is_err());
        // Unsupported/unknown type in a masked row shape fails closed.
        let p2 = brow(&[Some(&[0u8])]);
        assert!(rewrite_binary_row(&p2, &[Some(Strategy::Redact)], &[MYSQL_TYPE_NULL]).is_err());
    }
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::resultset`
Expected: compile FAIL — `rewrite_binary_row` doesn't exist.

- [x] **Step 3: Implement**

```rust
use mysql_common::constants::ColumnType;

/// Byte length of one non-NULL binary-protocol value of type `t` starting at
/// `buf`. Unknown types are errors: a width guess would silently corrupt
/// every later column (fail closed; the caller tears the session down).
fn binary_value_len(t: ColumnType, buf: &[u8]) -> Result<usize> {
    use ColumnType::*;
    Ok(match t {
        MYSQL_TYPE_TINY => 1,
        MYSQL_TYPE_SHORT | MYSQL_TYPE_YEAR => 2,
        MYSQL_TYPE_LONG | MYSQL_TYPE_INT24 | MYSQL_TYPE_FLOAT => 4,
        MYSQL_TYPE_LONGLONG | MYSQL_TYPE_DOUBLE => 8,
        MYSQL_TYPE_DATE | MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP | MYSQL_TYPE_TIME => {
            1 + *buf.first().context("length-prefixed time value truncated")? as usize
        }
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL | MYSQL_TYPE_BIT | MYSQL_TYPE_JSON
        | MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB
        | MYSQL_TYPE_BLOB | MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_VARCHAR | MYSQL_TYPE_STRING
        | MYSQL_TYPE_GEOMETRY | MYSQL_TYPE_ENUM | MYSQL_TYPE_SET => {
            let mut b = buf;
            let n = read_lenenc_int(&mut b).context("lenenc value truncated")? as usize;
            (buf.len() - b.len()) + n
        }
        other => bail!("unsupported binary column type {other:?} in masked resultset"),
    })
}

/// Rewrites one binary-protocol row. Masked string slots get replaced lenenc
/// bytes; masked slots whose effective strategy is Null get their null-bitmap
/// bit set and their value bytes dropped. NULL inputs stay NULL.
pub fn rewrite_binary_row(
    payload: &[u8],
    masks: &[Option<Strategy>],
    types: &[ColumnType],
) -> Result<Option<Bytes>> {
    if masks.iter().all(Option::is_none) {
        return Ok(None);
    }
    if payload.first() != Some(&0x00) {
        bail!("binary row must start with a 0x00 header byte");
    }
    let ncols = masks.len();
    let bitmap_len = (ncols + 7 + 2) / 8;
    if payload.len() < 1 + bitmap_len {
        bail!("binary row shorter than its null bitmap");
    }
    let old_bitmap = &payload[1..1 + bitmap_len];
    let mut new_bitmap = old_bitmap.to_vec();
    let mut b = &payload[1 + bitmap_len..];
    let mut values = BytesMut::with_capacity(payload.len());

    for i in 0..ncols {
        let byte = (i + 2) / 8;
        let bit = 1u8 << ((i + 2) % 8);
        if old_bitmap[byte] & bit != 0 {
            continue; // NULL stays NULL — no value bytes on the wire
        }
        let len = binary_value_len(types[i], b)?;
        if b.len() < len {
            bail!("binary row value truncated");
        }
        let raw = &b[..len];
        b = &b[len..];
        match masks[i] {
            None => values.put_slice(raw),
            Some(Strategy::Null) => new_bitmap[byte] |= bit, // drop the value
            Some(strategy) => {
                // Only text-maskable slots carry a non-Null effective
                // strategy (columns.rs degrades the rest) — always lenenc.
                let mut vb = raw;
                let vlen = read_lenenc_int(&mut vb).context("masked slot is not lenenc")? as usize;
                if vb.len() != vlen {
                    bail!("masked lenenc value length mismatch");
                }
                match apply_strategy(strategy, vb) {
                    Some(masked) => put_lenenc_str(&mut values, &masked),
                    None => new_bitmap[byte] |= bit,
                }
            }
        }
    }
    if !b.is_empty() {
        bail!("trailing bytes after the last binary row value");
    }

    let mut out = BytesMut::with_capacity(1 + bitmap_len + values.len());
    out.put_u8(0x00);
    out.put_slice(&new_bitmap);
    out.put_slice(&values);
    Ok(Some(out.freeze()))
}
```

- [x] **Step 4: Run to verify pass**

Run: `cargo test --lib mysql::resultset && just lint`
Expected: 11/11 resultset tests pass, lint clean.

- [x] **Step 5: Commit**

```bash
git add src/mysql/resultset.rs
git commit -m "feat: binary-protocol row rewrite with exhaustive type-width table"
```

---

### Task 6: Session integration — masked relay on both protocols + audit

`relay_response` gains a `RowEncoding` parameter. With masks configured it parses coldefs while forwarding them; at the Cols→Rows transition it resolves the mask plan; a resultset WITH masked slots switches to a reassemble-rewrite-reframe loop with proxy-assigned sequence ids (rewrites change sizes; upstream seqs can't survive). Resultsets with no masked slot — and all traffic when no masks are configured — keep the existing byte-identical streaming, verbatim. Statement audit events gain `masked`; the session emits a final `mask_summary` (PG parity).

**Files:**
- Modify: `src/mysql/proxy/session.rs`

**Interfaces:**
- Consumes: Tasks 2-5 (`parse_column_def`, `resolve_mysql_masks`, `MySqlMaskSet`, `rewrite_text_row`, `rewrite_binary_row`); `MaskedColumn` from `crate::audit`.
- Produces: `relay_response(&mut self, enc: RowEncoding) -> Result<Relayed>` where `Relayed { rows, server_err, masked: Option<Vec<MaskedColumn>> }`; `enum RowEncoding { Text, Binary }`. `handle_query` passes `Text`, `handle_stmt_execute` passes `Binary`; both attach `relayed.masked` to their statement events. Sets `self.refresh_catalog` (Task 3) on unknown relations.

- [x] **Step 1: Write the failing tests**

Add to the session tests module (needs a real-coldef builder — import the shape from columns.rs tests):

```rust
    /// Wire-accurate ColumnDefinition41 payload (mirror of columns.rs tests).
    fn coldef41(
        schema: &str, table: &str, org_table: &str, name: &str, org_name: &str,
        ctype: u8, charset: u16,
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
        up.write_all(&packet(2, &coldef41("d", "users", "users", "id", "id", 3, 63)))
            .await
            .unwrap();
        up.write_all(&packet(3, &coldef41("d", "users", "users", "email", "email", 253, 45)))
            .await
            .unwrap();
        up.write_all(&packet(4, &eof)).await.unwrap();
        // Row: id="1", email="a@x.io".
        up.write_all(&packet(5, &[1, b'1', 6, b'a', b'@', b'x', b'.', b'i', b'o']))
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
        let (session, mut client, mut up) =
            harness_with(masked_settings("users.email:redact,users.id:redact"), AuditHandle::disabled());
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
        up.write_all(&packet(2, &coldef41("d", "users", "users", "id", "id", 3, 63)))
            .await
            .unwrap(); // MYSQL_TYPE_LONG
        up.write_all(&packet(3, &coldef41("d", "users", "users", "email", "email", 253, 45)))
            .await
            .unwrap(); // VAR_STRING utf8mb4
        up.write_all(&packet(4, &eof)).await.unwrap();
        // Binary row: header 0x00, bitmap 0x00, id=7 (LONG), email "a@x.io".
        up.write_all(&packet(5, &[0x00, 0x00, 7, 0, 0, 0, 6, b'a', b'@', b'x', b'.', b'i', b'o']))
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
        let (session, mut client, mut up) =
            harness_with(masked_settings("users.email:redact"), AuditHandle::disabled());
        populate_test_catalog(&session);
        let handle = tokio::spawn(session.run());

        client
            .write_all(&packet(0, b"\x03SELECT id FROM users"))
            .await
            .unwrap();
        let _ = read_packet(&mut up).await;
        let eof = vec![0xFEu8, 0, 0, 0x02, 0];
        up.write_all(&packet(1, &[0x01])).await.unwrap();
        up.write_all(&packet(2, &coldef41("d", "users", "users", "id", "id", 3, 63)))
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
        up.write_all(&packet(2, &coldef41("d", "users", "users", "email", "email", 253, 45)))
            .await
            .unwrap();
        up.write_all(&packet(3, &eof)).await.unwrap();
        up.write_all(&packet(4, &[3, b'x', b'@', b'y'])).await.unwrap();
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
        assert_eq!(&fwd[..], b"\x03SELECT 1");
        upstream_ok(&mut up).await;
        assert_eq!(read_packet(&mut client).await[0], 0x00);

        client.write_all(&packet(0, b"\x01")).await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn malformed_coldef_in_masked_session_tears_down() {
        let (session, mut client, mut up) =
            harness_with(masked_settings("users.email:redact"), AuditHandle::disabled());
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
        up.write_all(&packet(2, &[0x03, b'd', b'e', b'f'])).await.unwrap();
        assert!(handle.await.unwrap().is_err(), "session must tear down");
        let _ = client;
    }
```

- [x] **Step 2: Run to verify failure**

Run: `cargo test --lib mysql::proxy::session text_resultset_masks`
Expected: compile FAIL (`masked` field, `RowEncoding`, `masked_settings` don't exist yet) — then, once stubs compile, behavioral failures (coldefs relayed without parsing, no rewrite).

- [x] **Step 3: Implement**

In `src/mysql/proxy/session.rs`:

1. Imports — add only the ones not already present (`std::collections::HashMap` is already imported from M3; extend the existing `crate::mysql::packets` import with `MAX_COMMAND_LEN`):

```rust
use crate::audit::MaskedColumn;
use crate::mysql::columns::{parse_column_def, resolve_mysql_masks, ColMeta, MySqlMaskSet};
use crate::mysql::resultset::{rewrite_binary_row, rewrite_text_row};
use bytes::BytesMut;
```

2. `Relayed` gains the audit payload:

```rust
struct Relayed {
    rows: u64,
    server_err: bool,
    /// Masked-column audit entries for this resultset (None = nothing masked).
    masked: Option<Vec<MaskedColumn>>,
}
```

```rust
/// Which row encoding this response carries (COM_QUERY vs COM_STMT_EXECUTE).
enum RowEncoding {
    Text,
    Binary,
}
```

3. `Session` gains `mask_totals: HashMap<(String, String), u64>` (init empty in `new`). Add the accumulator + summary emitters:

```rust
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
```

In `run()`, both clean-exit sites call it first: the EOF return (`else` branch of `next_payload`) becomes `{ self.emit_mask_summary(); return Ok(()); }` and the COM_QUIT arm becomes `0x01 => { self.emit_mask_summary(); return Ok(()); }`.

4. Slot→audit conversion (module-level fn, PG wording exactly):

```rust
fn masked_columns(set: &MySqlMaskSet, rows: u64) -> Vec<MaskedColumn> {
    set.slots
        .iter()
        .map(|s| {
            let mut strategy = s.strategy.name().to_string();
            if s.by_name {
                strategy.push_str(" (masked_by_name)");
            }
            if s.degraded_to_null {
                strategy.push_str(" (degraded_to_null: non-text binary column)");
            }
            MaskedColumn {
                column: s.column.clone(),
                strategy,
                fields: rows,
            }
        })
        .collect()
}
```

5. `relay_response` reworked (replaces the current body; the unmasked path is line-for-line the existing code):

```rust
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
                                let (rows, server_err) =
                                    self.relay_masked_rows(&set, &enc, next_seq).await?;
                                return Ok(Relayed {
                                    rows,
                                    server_err,
                                    masked: Some(masked_columns(&set, rows)),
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
                        });
                    }
                    if p.payload.first() == Some(&0xFF) {
                        self.client_w.forward(&p).await?; // mid-resultset server error
                        return Ok(Relayed {
                            rows,
                            server_err: true,
                            masked: None,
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
    ) -> Result<(u64, bool)> {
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
                return Ok((rows, false));
            }
            if payload.first() == Some(&0xFF) {
                self.client_w.write_payload(seq, &payload).await?;
                return Ok((rows, true));
            }
            rows += 1;
            let rewritten = match enc {
                RowEncoding::Text => rewrite_text_row(&payload, &set.vec)?,
                RowEncoding::Binary => {
                    rewrite_binary_row(&payload, &set.vec, &set.column_types)?
                }
            };
            seq = match &rewritten {
                Some(r) => self.client_w.write_payload(seq, r).await?,
                None => self.client_w.write_payload(seq, &payload).await?,
            };
        }
    }
```

6. Call-site updates: `handle_query` calls `self.relay_response(RowEncoding::Text)` and adds, in the `Ok(relayed)` arm before emitting:

```rust
                        self.note_masked(&relayed.masked);
```
and on the event: `ev.masked = relayed.masked;` (after `ev.rows = …`). `handle_stmt_execute` mirrors both with `RowEncoding::Binary`. `relay_prepare_response` and everything else are untouched.

- [x] **Step 4: Run the full unit + integration suites**

Run: `cargo test --lib mysql:: && just lint && just test-unit && cargo test --test integration_mysql -- --test-threads=1`
Expected: all new session tests pass; every pre-existing test passes unchanged (empty masks → `masking == false` → the relay is line-for-line the old one). Integration (still fenced — no masks configurable) stays 19/19.

- [x] **Step 5: Commit**

```bash
git add src/mysql/proxy/session.rs
git commit -m "feat: masked resultset relay on both protocols with audit parity"
```

---

### Task 7: Integration gate + fence removal

The engine now masks — remove the startup fence and prove the design-doc gate on real servers: "masking invariants green on both images, both protocols" — through aliases, joins, views; non-string degradation; wildcard rules; audit assertions.

**Files:**
- Modify: `src/config.rs` (remove the mask fence + swap its regression test)
- Modify: `tests/integration_mysql.rs` (scenarios + wrappers)

**Interfaces:** none new — this is the M4 gate.

- [x] **Step 1: Remove the fence**

In `src/config.rs` (resolve()), delete exactly:

```rust
        if !masks.is_empty() {
            bail!("column masking for MySQL/MariaDB is not implemented yet (spec milestone M4); refusing to start rather than serve unmasked");
        }
```

(keep the `allow_copy_to` bail and the M5 row-caps warn). Replace the `mysql_upstream_refuses_masks` test with:

```rust
    #[test]
    fn mysql_upstream_accepts_masks() {
        let settings = resolve(args_with(|a| {
            a.upstream = Some("mysql://u:p@h:3306/db".into());
            a.mask = vec!["users.email:redact".into()];
        }))
        .unwrap();
        assert_eq!(settings.engine, Engine::MySql);
        assert_eq!(settings.masks.len(), 1);
    }
```

(Adapt the constructor helper name to what the surrounding tests actually use — read the neighboring tests first; `mysql_upstream_refuses_masks` at src/config.rs:855-863 shows the exact pattern.)

- [x] **Step 2: Add the integration scenarios**

In `tests/integration_mysql.rs` (house pattern: `scenario_*(server: Server)` + two wrappers each; seed via `direct()`, connect via `through_proxy()`; set masks via the `mutate` closure of `start_env` — `s.masks = agent_shieldr::masking::MaskRule::parse_list("…").unwrap()`):

```rust
async fn scenario_masking_text_protocol(server: Server) {
    let env = start_env(server, |s| {
        s.masks = agent_shieldr::masking::MaskRule::parse_list(
            "users.email:redact,*.ssn:partial,users.id:hash",
        )
        .unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT, ssn VARCHAR(16))")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (7, 'a@x.io', '123456789')")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    // Text protocol; the INT mask (hash) must degrade to NULL.
    let rows: Vec<(Option<i64>, String, String)> = agent
        .query("SELECT id, email, ssn FROM users")
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![(None, "[MASKED]".to_string(), "*****6789".to_string())]
    );

    // Aliases don't dodge the rule (org_name matching).
    let aliased: Vec<String> = agent
        .query("SELECT email AS harmless FROM users")
        .await
        .unwrap();
    assert_eq!(aliased, vec!["[MASKED]".to_string()]);

    let events = read_audit(&env).await;
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.masked.as_ref().is_some_and(|m| m
                .iter()
                .any(|c| c.column.ends_with("users.email") && c.strategy == "redact"))),
        "masked audit entries present: {events:?}"
    );
    assert!(
        events.iter().any(|e| e.event == "statement"
            && e.masked.as_ref().is_some_and(|m| m
                .iter()
                .any(|c| c.strategy.contains("degraded_to_null")))),
        "degradation audited: {events:?}"
    );
}

async fn scenario_masking_binary_protocol(server: Server) {
    let env = start_env(server, |s| {
        s.masks =
            agent_shieldr::masking::MaskRule::parse_list("users.email:email,users.id:redact").unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email VARCHAR(64))")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (1, 'a@x.io'), (2, 'b@x.io')")
        .await
        .unwrap();

    let mut agent = through_proxy(&env).await;
    // exec() = COM_STMT_PREPARE/EXECUTE = binary rows.
    let rows: Vec<(Option<i64>, String)> = agent
        .exec("SELECT id, email FROM users WHERE id > ? ORDER BY email", (0,))
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for (id, email) in &rows {
        assert!(id.is_none(), "INT mask degrades to NULL on binary rows");
        assert!(
            email.ends_with("@masked.local"),
            "email strategy applied: {email}"
        );
    }
    // Determinism: same input → same masked output (join-safety).
    let again: Vec<(Option<i64>, String)> = agent
        .exec("SELECT id, email FROM users WHERE id > ? ORDER BY email", (0,))
        .await
        .unwrap();
    assert_eq!(rows, again);
}

async fn scenario_masking_through_view_and_join(server: Server) {
    let env = start_env(server, |s| {
        s.masks = agent_shieldr::masking::MaskRule::parse_list("users.email:redact").unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE users (id INT, email TEXT)")
        .await
        .unwrap();
    admin
        .query_drop("CREATE TABLE orders (id INT, user_id INT)")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO users VALUES (1, 'a@x.io')")
        .await
        .unwrap();
    admin
        .query_drop("INSERT INTO orders VALUES (10, 1)")
        .await
        .unwrap();
    admin
        .query_drop("CREATE VIEW v_users AS SELECT id, email AS contact FROM users")
        .await
        .unwrap();

    // Proxy connects AFTER the view exists → the first-connect snapshot
    // sees it (the view map resolves contact → users.email).
    let mut agent = through_proxy(&env).await;
    let via_view: Vec<String> = agent.query("SELECT contact FROM v_users").await.unwrap();
    assert_eq!(via_view, vec!["[MASKED]".to_string()]);

    // JOIN: the users.email column stays masked in multi-table results.
    let joined: Vec<(i64, String)> = agent
        .query("SELECT o.id, u.email FROM orders o JOIN users u ON u.id = o.user_id")
        .await
        .unwrap();
    assert_eq!(joined, vec![(10, "[MASKED]".to_string())]);
}

async fn scenario_masking_wildcard_rule(server: Server) {
    let env = start_env(server, |s| {
        s.masks = agent_shieldr::masking::MaskRule::parse_list("*.ssn:partial").unwrap();
    })
    .await;
    let mut admin = direct(&env).await;
    admin
        .query_drop("CREATE TABLE a (ssn VARCHAR(16))")
        .await
        .unwrap();
    admin
        .query_drop("CREATE TABLE b (ssn VARCHAR(16))")
        .await
        .unwrap();
    admin.query_drop("INSERT INTO a VALUES ('111223333')").await.unwrap();
    admin.query_drop("INSERT INTO b VALUES ('999887777')").await.unwrap();

    let mut agent = through_proxy(&env).await;
    let a: Vec<String> = agent.query("SELECT ssn FROM a").await.unwrap();
    let b: Vec<String> = agent.query("SELECT ssn FROM b").await.unwrap();
    assert_eq!(a, vec!["*****3333".to_string()]);
    assert_eq!(b, vec!["*****7777".to_string()]);
}
```

Wrappers (house pattern):

```rust
#[tokio::test]
async fn mysql_masking_text_protocol() {
    scenario_masking_text_protocol(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masking_text_protocol() {
    scenario_masking_text_protocol(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_masking_binary_protocol() {
    scenario_masking_binary_protocol(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masking_binary_protocol() {
    scenario_masking_binary_protocol(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_masking_view_and_join() {
    scenario_masking_through_view_and_join(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masking_view_and_join() {
    scenario_masking_through_view_and_join(Server::MariaDb).await
}
#[tokio::test]
async fn mysql_masking_wildcard() {
    scenario_masking_wildcard_rule(Server::MySql).await
}
#[tokio::test]
async fn mariadb_masking_wildcard() {
    scenario_masking_wildcard_rule(Server::MariaDb).await
}
```

NOTE for the implementer: MySQL's text protocol may report TEXT columns with various type bytes across versions — if a masked assertion fails, print the raw audit events and the actual row values BEFORE touching product code; if a genuine product bug surfaces, report BLOCKED with the failure output (do not fix product source in this task).

- [x] **Step 3: Run the gate**

Run: `cargo test --test integration_mysql masking -- --test-threads=1` (foreground, generous timeout)
Expected: 8/8 masking tests pass on both images.
Then: `just lint && just test-unit && cargo test --test integration_mysql -- --test-threads=1`
Expected: everything green (27 integration tests).

- [x] **Step 4: Commit**

```bash
git add src/config.rs tests/integration_mysql.rs
git commit -m "test: M4 gate — masking on both protocols, views, joins, wildcards; drop the MySQL mask fence"
```

---

### Task 8: Record M4 decisions + module docs + full-suite gate

**Files:**
- Modify: `DECISIONS.md` (new "MySQL engine (M4)" section, before "Roadmap: next database targets")
- Modify: `src/mysql/mod.rs` (scope line)
- Modify: `docs/superpowers/plans/2026-07-14-mysql-m4-masking.md` (check off tasks)

- [x] **Step 1: DECISIONS.md section**

Insert before `## Roadmap: next database targets (survey, 2026-07-14)`:

```markdown
## MySQL engine (M4)

- **String-typed = string type byte AND non-binary collation.** MySQL's wire
  metadata distinguishes VARBINARY/BLOB from VARCHAR/TEXT only by collation
  id 63 (`binary`), not by column type. A masked column is text-maskable iff
  its type is in the string family (STRING/VAR_STRING/VARCHAR/BLOB family/
  JSON/ENUM/SET) and its collation is not 63; anything else degrades a
  non-null strategy to NULL (`degraded_to_null` audit) on BOTH protocols —
  the text protocol could technically carry a text placeholder in any
  column, but typed client decoders would choke on it (same reasoning as
  the PG binary-format decision).
- **No OID layer: rules match wire names, views via a definition snapshot.**
  ColumnDefinition41 reports real `(schema, org_table, org_name)` per
  column, so base-table rules match directly (aliases can't dodge them).
  Views report the view's own name, so `information_schema.VIEWS`
  definitions (canonicalized by the server to fully-qualified refs) are
  parsed with sqlparser and plain-column outputs mapped to base columns,
  chased transitively through view-on-view up to 4 hops. Expression
  outputs, unparseable definitions, and over-deep chases fall back to
  matching the column's alias NAME against the rules (`masked_by_name`) —
  never left unexamined (fail closed).
- **Unknown relations refresh the catalog BETWEEN commands.** A resultset
  referencing a relation the snapshot doesn't know is masked by-name (fail
  closed) and flags a re-snapshot that runs before the next command is
  relayed (the classic protocol is strictly request-response — there is no
  safe mid-command out-of-band window, unlike PG's extended protocol), at
  most once per session (PG parity).
- **Masked resultsets are re-framed; unmasked ones stay byte-identical.**
  Row rewrites change packet sizes, so a resultset with a masked column has
  its rows reassembled (split rows capped at MAX_COMMAND_LEN, 16 MiB —
  larger masked rows tear the session down, fail closed), rewritten, and
  re-framed with proxy-assigned sequence ids. Resultsets with no masked
  column — and all traffic without mask rules — keep the pure streaming
  relay untouched (PRD: only statements with masked columns may be
  frame-rewritten).
- **Coldef parse failures in masking sessions tear down.** Masking cannot
  be guaranteed over metadata agent-shieldr cannot read. Unknown binary column
  types in a masked resultset likewise fail closed (a width guess would
  silently corrupt every later column).
- **Audit parity with PG**: per-statement `masked` entries (strategy string
  suffixed `(masked_by_name)` / `(degraded_to_null: non-text binary
  column)`), plus a session-end `mask_summary` aggregate.
```

- [x] **Step 2: Module doc**

`src/mysql/mod.rs` scope line: replace the M3 wording so it reads "M4 scope: full classifier, session read-only guard, deny-tables, prepared statements (COM_STMT_*), column masking (text + binary resultsets), audit. No row caps / KILL cancel (M5) yet — those are refused or rejected, never silently skipped." (match the file's surrounding sentence style).

- [x] **Step 3: Full gate**

Run: `just lint && just test`
Expected: unit + classifier + both engines' integration suites green (PG suites must be untouched by the Task 1 move — identical counts). This is the M4 gate.

- [x] **Step 4: Check off this plan's tasks and commit**

```bash
git add DECISIONS.md src/mysql/mod.rs docs/superpowers/plans/2026-07-14-mysql-m4-masking.md
git commit -m "docs: record M4 masking decisions; update module scope docs"
```
