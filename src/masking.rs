//! Mask rule grammar and value-masking strategies.
//!
//! Rules follow the CLI grammar `[schema.]table.column[:strategy]` or
//! `*.column[:strategy]`. Strategies are deterministic per input value so
//! GROUP BY / joins over masked columns stay consistent within a session.

use crate::errors::AgentShieldrError;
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
    pub fn parse(rule: &str) -> Result<MaskRule, AgentShieldrError> {
        let err = |reason: &str| AgentShieldrError::InvalidMaskRule {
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
    pub fn parse_list(list: &str) -> Result<Vec<MaskRule>, AgentShieldrError> {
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
}
