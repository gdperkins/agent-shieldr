//! Mask rule grammar and value-masking strategies.
//!
//! Rules follow the CLI grammar `[schema.]table.column[:strategy]` or
//! `*.column[:strategy]`. Strategies are deterministic per input value so
//! GROUP BY / joins over masked columns stay consistent within a session.

pub mod catalog;
pub mod datarow;

use crate::errors::DbShieldError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strategy {
    Null,
    Redact,
    Partial,
    Email,
    Hash,
}

impl Strategy {
    pub fn parse(s: &str) -> Option<Strategy> {
        match s {
            "null" => Some(Strategy::Null),
            "redact" => Some(Strategy::Redact),
            "partial" => Some(Strategy::Partial),
            "email" => Some(Strategy::Email),
            "hash" => Some(Strategy::Hash),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Strategy::Null => "null",
            Strategy::Redact => "redact",
            Strategy::Partial => "partial",
            Strategy::Email => "email",
            Strategy::Hash => "hash",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskRule {
    /// `None` means "any schema".
    pub schema: Option<String>,
    /// `None` means `*` (any table).
    pub table: Option<String>,
    pub column: String,
    pub strategy: Strategy,
}

impl MaskRule {
    /// Parses a single rule: `table.column`, `schema.table.column`,
    /// `*.column`, each optionally suffixed `:strategy`.
    pub fn parse(rule: &str) -> Result<MaskRule, DbShieldError> {
        let err = |reason: &str| DbShieldError::InvalidMaskRule {
            rule: rule.to_string(),
            reason: reason.to_string(),
        };
        let (target, strategy) = match rule.split_once(':') {
            Some((t, s)) => (
                t,
                Strategy::parse(s).ok_or_else(|| {
                    err("unknown strategy (expected null|redact|partial|email|hash)")
                })?,
            ),
            None => (rule, Strategy::Redact),
        };
        let parts: Vec<&str> = target.split('.').collect();
        let (schema, table, column) = match parts.as_slice() {
            [t, c] => (None, Some(*t), *c),
            [s, t, c] => (Some(*s), Some(*t), *c),
            _ => {
                return Err(err(
                    "expected table.column, schema.table.column or *.column",
                ))
            }
        };
        if column.is_empty() || column == "*" {
            return Err(err("column part must be a concrete column name"));
        }
        let table = match table {
            Some("*") => None,
            Some("") => return Err(err("empty table part")),
            Some(t) => Some(t.to_string()),
            None => None,
        };
        if let Some(s) = &schema {
            if s.is_empty() || *s == "*" {
                return Err(err("schema part must be a concrete schema name"));
            }
        }
        Ok(MaskRule {
            schema: schema.map(str::to_string),
            table,
            column: column.to_string(),
            strategy,
        })
    }

    /// Parses a comma-separated rule list (the `--mask` flag value).
    pub fn parse_list(list: &str) -> Result<Vec<MaskRule>, DbShieldError> {
        list.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(MaskRule::parse)
            .collect()
    }

    /// Does this rule apply to a fully resolved origin column?
    pub fn matches_column(&self, schema: &str, table: &str, column: &str) -> bool {
        if !self.column.eq_ignore_ascii_case(column) {
            return false;
        }
        if let Some(t) = &self.table {
            if !t.eq_ignore_ascii_case(table) {
                return false;
            }
        }
        if let Some(s) = &self.schema {
            if !s.eq_ignore_ascii_case(schema) {
                return false;
            }
        }
        true
    }

    /// Fallback for RowDescription fields with no origin table (OID = 0):
    /// match the field NAME against the column part of the rule (PRD §9).
    pub fn matches_field_name(&self, field_name: &str) -> bool {
        self.column.eq_ignore_ascii_case(field_name)
    }

    pub fn display(&self) -> String {
        let table = self.table.as_deref().unwrap_or("*");
        match &self.schema {
            Some(s) => format!("{s}.{table}.{}:{}", self.column, self.strategy.name()),
            None => format!("{table}.{}:{}", self.column, self.strategy.name()),
        }
    }
}

/// Applies a strategy to a non-NULL text-format value. Returns `None` when the
/// result is SQL NULL (field length -1 on the wire). NULL inputs must be kept
/// NULL by the caller regardless of strategy.
pub fn apply_strategy(strategy: Strategy, value: &[u8]) -> Option<Vec<u8>> {
    match strategy {
        Strategy::Null => None,
        Strategy::Redact => Some(b"[MASKED]".to_vec()),
        Strategy::Partial => Some(partial_mask(value)),
        Strategy::Email => {
            let digest = Sha256::digest(value);
            let mut out = hex::encode(&digest[..4]).into_bytes();
            out.extend_from_slice(b"@masked.local");
            Some(out)
        }
        Strategy::Hash => Some(hex::encode(Sha256::digest(value)).into_bytes()),
    }
}

/// Keep the last 4 characters, replace the rest with `*` (min 4 stars).
/// Values of 4 chars or fewer reveal nothing (all stars) — deny-by-default,
/// see DECISIONS.md.
fn partial_mask(value: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(value);
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= 4 {
        return b"****".to_vec();
    }
    let stars = std::cmp::max(4, chars.len() - 4);
    let mut out = String::with_capacity(stars + 4);
    for _ in 0..stars {
        out.push('*');
    }
    out.extend(chars[chars.len() - 4..].iter());
    out.into_bytes()
}

/// A fully resolved mask plan for one result shape (RowDescription).
#[derive(Debug, Clone)]
pub struct MaskSet {
    /// Parallel to RowDescription fields: strategy to apply per field.
    pub vec: Vec<Option<Strategy>>,
    /// Metadata for each masked field (for audit).
    pub slots: Vec<SlotMeta>,
}

#[derive(Debug, Clone)]
pub struct SlotMeta {
    pub field_idx: usize,
    /// `schema.table.column` when OID-resolved, else the field name.
    pub column: String,
    pub strategy: Strategy,
    /// True when resolution fell back to matching the field NAME (origin
    /// OID was 0 or unknown) — audited as heuristic (`masked_by_name`).
    pub by_name: bool,
    /// True when a non-`null` strategy was downgraded to NULL because the
    /// column is a non-text type requested in binary format, where a text
    /// mask can't be represented on the wire (see datarow docs).
    pub degraded_to_null: bool,
}

/// The strategy actually applied to a field, downgraded to `Null` when a text
/// mask can't be safely substituted (non-text type under binary format).
fn effective_strategy(rule: Strategy, field: &datarow::FieldDesc) -> (Strategy, bool) {
    if rule == Strategy::Null {
        return (Strategy::Null, false);
    }
    let safe = field.format == 0 || datarow::is_text_binary_safe(field.type_oid);
    if safe {
        (rule, false)
    } else {
        (Strategy::Null, true)
    }
}

#[derive(Debug)]
pub struct ResolvedMasks {
    pub set: Option<MaskSet>,
    /// Some field carried a table OID the catalog doesn't know — caller
    /// should refresh the snapshot once and re-resolve.
    pub unknown_oids: bool,
}

/// Resolves RowDescription fields against mask rules using the catalog.
/// Fields with a table OID resolve to their true origin column (works
/// through views and aliases); OID-0 fields (expressions) fall back to
/// matching the field name against each rule's column part.
pub fn resolve_masks(
    fields: &[datarow::FieldDesc],
    catalog: &catalog::SharedCatalog,
    rules: &[MaskRule],
) -> ResolvedMasks {
    if rules.is_empty() {
        return ResolvedMasks {
            set: None,
            unknown_oids: false,
        };
    }
    let mut vec = vec![None; fields.len()];
    let mut slots = Vec::new();
    let mut unknown_oids = false;

    for (idx, field) in fields.iter().enumerate() {
        if field.table_oid != 0 {
            match catalog.lookup(field.table_oid, field.attnum) {
                Some(col) => {
                    if let Some(rule) = rules
                        .iter()
                        .find(|r| r.matches_column(&col.schema, &col.table, &col.column))
                    {
                        let (strategy, degraded) = effective_strategy(rule.strategy, field);
                        vec[idx] = Some(strategy);
                        slots.push(SlotMeta {
                            field_idx: idx,
                            column: format!("{}.{}.{}", col.schema, col.table, col.column),
                            strategy,
                            by_name: false,
                            degraded_to_null: degraded,
                        });
                    }
                    continue;
                }
                None => {
                    unknown_oids = true;
                    // Fall through to the by-name fallback: never leave an
                    // unresolvable field unexamined (fail closed).
                }
            }
        }
        if let Some(rule) = rules.iter().find(|r| r.matches_field_name(&field.name)) {
            let (strategy, degraded) = effective_strategy(rule.strategy, field);
            vec[idx] = Some(strategy);
            slots.push(SlotMeta {
                field_idx: idx,
                column: field.name.clone(),
                strategy,
                by_name: true,
                degraded_to_null: degraded,
            });
        }
    }

    let set = if slots.is_empty() {
        None
    } else {
        Some(MaskSet { vec, slots })
    };
    ResolvedMasks { set, unknown_oids }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_table_column() {
        let r = MaskRule::parse("users.email").unwrap();
        assert_eq!(r.schema, None);
        assert_eq!(r.table.as_deref(), Some("users"));
        assert_eq!(r.column, "email");
        assert_eq!(r.strategy, Strategy::Redact);
    }

    #[test]
    fn parses_schema_table_column_with_strategy() {
        let r = MaskRule::parse("public.users.email:email").unwrap();
        assert_eq!(r.schema.as_deref(), Some("public"));
        assert_eq!(r.table.as_deref(), Some("users"));
        assert_eq!(r.strategy, Strategy::Email);
    }

    #[test]
    fn parses_wildcard_table() {
        let r = MaskRule::parse("*.ssn:partial").unwrap();
        assert_eq!(r.table, None);
        assert_eq!(r.column, "ssn");
        assert_eq!(r.strategy, Strategy::Partial);
    }

    #[test]
    fn rejects_bad_rules() {
        assert!(MaskRule::parse("email").is_err());
        assert!(MaskRule::parse("users.email:bogus").is_err());
        assert!(MaskRule::parse("users.*").is_err());
        assert!(MaskRule::parse("*.*.email").is_err());
        assert!(MaskRule::parse("a.b.c.d").is_err());
    }

    #[test]
    fn parses_list() {
        let rules = MaskRule::parse_list("users.email:email,*.ssn:partial").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].strategy, Strategy::Email);
        assert_eq!(rules[1].table, None);
    }

    #[test]
    fn matching_respects_wildcards_and_case() {
        let r = MaskRule::parse("*.ssn").unwrap();
        assert!(r.matches_column("public", "employees", "ssn"));
        assert!(r.matches_column("hr", "people", "SSN"));
        assert!(!r.matches_column("public", "employees", "ssn2"));

        let r = MaskRule::parse("public.users.email").unwrap();
        assert!(r.matches_column("public", "users", "email"));
        assert!(!r.matches_column("audit", "users", "email"));
    }

    #[test]
    fn strategy_null() {
        assert_eq!(apply_strategy(Strategy::Null, b"secret"), None);
    }

    #[test]
    fn strategy_redact() {
        assert_eq!(
            apply_strategy(Strategy::Redact, b"secret").unwrap(),
            b"[MASKED]".to_vec()
        );
    }

    #[test]
    fn strategy_partial() {
        assert_eq!(
            apply_strategy(Strategy::Partial, b"123456789").unwrap(),
            b"*****6789".to_vec()
        );
        // len 5: min 4 stars still applies
        assert_eq!(
            apply_strategy(Strategy::Partial, b"abcde").unwrap(),
            b"****bcde".to_vec()
        );
        // short values reveal nothing
        assert_eq!(
            apply_strategy(Strategy::Partial, b"abc").unwrap(),
            b"****".to_vec()
        );
    }

    #[test]
    fn strategy_email_is_deterministic() {
        let a = apply_strategy(Strategy::Email, b"alice@example.com").unwrap();
        let b = apply_strategy(Strategy::Email, b"alice@example.com").unwrap();
        assert_eq!(a, b);
        let s = String::from_utf8(a).unwrap();
        assert!(s.ends_with("@masked.local"));
        assert_eq!(s.len(), 8 + "@masked.local".len());
    }

    #[test]
    fn strategy_hash_is_full_sha256_hex() {
        let out = apply_strategy(Strategy::Hash, b"x").unwrap();
        assert_eq!(out.len(), 64);
    }

    fn field(name: &str, oid: u32, attnum: i16) -> datarow::FieldDesc {
        // text type, text format — the common masking case.
        datarow::FieldDesc {
            name: name.to_string(),
            table_oid: oid,
            attnum,
            type_oid: 25,
            format: 0,
        }
    }

    fn binary_field(name: &str, oid: u32, attnum: i16, type_oid: u32) -> datarow::FieldDesc {
        datarow::FieldDesc {
            name: name.to_string(),
            table_oid: oid,
            attnum,
            type_oid,
            format: 1,
        }
    }

    fn catalog_with_users() -> catalog::SharedCatalog {
        let cat = catalog::SharedCatalog::default();
        cat.install(&[
            vec![
                Some("500".into()),
                Some("public".into()),
                Some("users".into()),
                Some("1".into()),
                Some("id".into()),
            ],
            vec![
                Some("500".into()),
                Some("public".into()),
                Some("users".into()),
                Some("2".into()),
                Some("email".into()),
            ],
        ]);
        cat
    }

    #[test]
    fn resolves_masks_by_oid_despite_alias() {
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.email:email").unwrap();
        // Column aliased to "harmless" — OID resolution must still catch it.
        let fields = [field("harmless", 500, 2), field("id", 500, 1)];
        let resolved = resolve_masks(&fields, &cat, &rules);
        assert!(!resolved.unknown_oids);
        let set = resolved.set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Email));
        assert_eq!(set.vec[1], None);
        assert_eq!(set.slots.len(), 1);
        assert_eq!(set.slots[0].column, "public.users.email");
        assert!(!set.slots[0].by_name);
    }

    #[test]
    fn falls_back_to_name_for_expressions() {
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("*.ssn:partial").unwrap();
        let fields = [field("ssn", 0, 0)];
        let resolved = resolve_masks(&fields, &cat, &rules);
        let set = resolved.set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Partial));
        assert!(set.slots[0].by_name);
    }

    #[test]
    fn flags_unknown_oids_for_refresh() {
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.email").unwrap();
        let fields = [field("email", 999, 1)];
        let resolved = resolve_masks(&fields, &cat, &rules);
        assert!(resolved.unknown_oids);
        // fail-closed: by-name fallback still masked it
        assert!(resolved.set.is_some());
    }

    #[test]
    fn no_masks_when_nothing_matches() {
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.email").unwrap();
        let fields = [field("id", 500, 1)];
        let resolved = resolve_masks(&fields, &cat, &rules);
        assert!(resolved.set.is_none());
    }

    #[test]
    fn text_column_binary_format_is_not_degraded() {
        // A text column requested in binary format masks normally — binary and
        // text wire encodings are identical for text.
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.email:email").unwrap();
        let fields = [binary_field("email", 500, 2, 25)];
        let set = resolve_masks(&fields, &cat, &rules).set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Email));
        assert!(!set.slots[0].degraded_to_null);
    }

    #[test]
    fn non_text_column_binary_format_degrades_to_null() {
        // A rule targeting an int column in binary format can't carry a text
        // mask on the wire, so it downgrades to NULL (value still hidden).
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.id:redact").unwrap();
        let fields = [binary_field("id", 500, 1, 23)]; // int4, binary
        let set = resolve_masks(&fields, &cat, &rules).set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Null));
        assert!(set.slots[0].degraded_to_null);
    }
}
