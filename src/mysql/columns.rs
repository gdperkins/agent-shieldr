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
    let col =
        Column::deserialize((), &mut ParseBuf(payload)).context("malformed ColumnDefinition41")?;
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
pub const TABLES_SQL: &str = "SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES";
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
                next.view_cols.insert(
                    (schema.to_lowercase(), name.to_lowercase(), out_col),
                    target,
                );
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
                    None => Some((schema.unwrap_or_else(|| view_schema.to_string()), table)),
                }
            }
        };
        let Some((schema, table)) = target else {
            continue;
        };
        let out_name = out_name.unwrap_or_else(|| src_col.clone());
        out.push((out_name.to_lowercase(), (schema, table, src_col)));
    }
    out
}

/// alias_lc → (schema, table) for every FROM/JOIN factor of the view body.
fn from_aliases(select: &Select, default_schema: &str) -> HashMap<String, (String, String)> {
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
            // Match the alias AND (when the wire carries it) the real column
            // name — an unknown relation's `SELECT ssn AS x` must not dodge a
            // `*.ssn` rule. Strictly mask-tightening: it can only add masks.
            rules
                .iter()
                .find(|r| {
                    r.matches_field_name(&c.name)
                        || (!c.org_name.is_empty() && r.matches_field_name(&c.org_name))
                })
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
            col(
                "app",
                "u",
                "users",
                "harmless",
                "email",
                ColumnType::MYSQL_TYPE_VAR_STRING,
                45,
            ),
            col(
                "app",
                "u",
                "users",
                "id",
                "id",
                ColumnType::MYSQL_TYPE_LONG,
                63,
            ),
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
            "app",
            "v_users",
            "v_users",
            "contact",
            "contact",
            ColumnType::MYSQL_TYPE_VAR_STRING,
            45,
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
        let expr = [col(
            "",
            "",
            "",
            "ssn",
            "",
            ColumnType::MYSQL_TYPE_VAR_STRING,
            45,
        )];
        let r = resolve_mysql_masks(&expr, &cat, &rules, "app");
        assert!(!r.saw_unknown_relation);
        let set = r.set.unwrap();
        assert!(set.slots[0].by_name);

        // Unknown relation (created after snapshot): fail closed by name AND
        // flag for refresh.
        let unknown = [col(
            "app",
            "t2",
            "t2",
            "ssn",
            "ssn",
            ColumnType::MYSQL_TYPE_VAR_STRING,
            45,
        )];
        let r = resolve_mysql_masks(&unknown, &cat, &rules, "app");
        assert!(r.saw_unknown_relation);
        assert!(r.set.unwrap().slots[0].by_name);

        // An alias on an unknown relation must not dodge the rule: the wire's
        // org_name still matches (`SELECT ssn AS x FROM t2`).
        let aliased = [col(
            "app",
            "t2",
            "t2",
            "x",
            "ssn",
            ColumnType::MYSQL_TYPE_VAR_STRING,
            45,
        )];
        let r = resolve_mysql_masks(&aliased, &cat, &rules, "app");
        assert!(r.saw_unknown_relation);
        let set = r.set.expect("org_name match must mask the aliased column");
        assert_eq!(set.vec[0], Some(Strategy::Partial));
        assert!(set.slots[0].by_name);
    }

    #[test]
    fn non_string_masked_column_degrades_to_null() {
        let cat = catalog_with_view();
        let rules = MaskRule::parse_list("users.id:redact").unwrap();
        let cols = [col(
            "app",
            "users",
            "users",
            "id",
            "id",
            ColumnType::MYSQL_TYPE_LONG,
            63,
        )];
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
        let cols = [col(
            "app",
            "v2",
            "v2",
            "email",
            "email",
            ColumnType::MYSQL_TYPE_VAR_STRING,
            45,
        )];
        let r = resolve_mysql_masks(&cols, &cat, &rules, "app");
        assert!(!r.saw_unknown_relation); // v2 IS known; its column just isn't a plain ref
        let set = r.set.unwrap();
        assert!(set.slots[0].by_name);
    }

    #[test]
    fn no_set_when_nothing_matches() {
        let cat = catalog_with_view();
        let rules = MaskRule::parse_list("users.email").unwrap();
        let cols = [col(
            "app",
            "users",
            "users",
            "id",
            "id",
            ColumnType::MYSQL_TYPE_LONG,
            63,
        )];
        assert!(resolve_mysql_masks(&cols, &cat, &rules, "app")
            .set
            .is_none());
    }
}
