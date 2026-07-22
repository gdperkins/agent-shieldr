//! Redis mask-rule parsing (`glob[.field][:strategy]`). Key-glob matching +
//! per-key mask plan resolution land in Task 3; this module only owns the
//! grammar.

use crate::errors::DbShieldError;
use crate::masking::Strategy;

/// A single `--mask` entry for the Redis engine: `key_glob[.field][:strategy]`.
///
/// `field` is `None` for a whole-value mask (`glob` or `glob.*`); `Some` for
/// a hash-field mask (`glob.field`). Strategy defaults to `redact` when the
/// rule carries no `:strategy` suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisMaskRule {
    pub key_glob: String,
    pub field: Option<String>,
    pub strategy: Strategy,
}

impl RedisMaskRule {
    /// Parses a single rule: `key_glob[.field][:strategy]`.
    ///
    /// The strategy suffix is only split off the last `:` when the text
    /// after it is a known strategy name (Redis key patterns routinely
    /// contain `:`, e.g. `user:*`, so an unrecognized suffix stays part of
    /// the key glob). The field is split off the last `.`; `glob.*` means
    /// "mask the whole value" (same as omitting the field entirely).
    pub fn parse(rule: &str) -> Result<RedisMaskRule, DbShieldError> {
        let err = |reason: &str| DbShieldError::InvalidMaskRule {
            rule: rule.to_string(),
            reason: reason.to_string(),
        };
        if rule.is_empty() {
            return Err(err("empty mask rule"));
        }

        let (target, strategy) = match rule.rsplit_once(':') {
            Some((t, s)) => match Strategy::parse(s) {
                Some(strategy) => (t, strategy),
                None => (rule, Strategy::Redact),
            },
            None => (rule, Strategy::Redact),
        };
        if target.is_empty() {
            return Err(err("empty key glob"));
        }

        let (key_glob, field) = match target.rsplit_once('.') {
            Some((glob, "*")) => (glob, None),
            Some((glob, field)) => (glob, Some(field)),
            None => (target, None),
        };
        if key_glob.is_empty() {
            return Err(err("empty key glob"));
        }
        if let Some(f) = field {
            if f.is_empty() {
                return Err(err("empty field part"));
            }
        }

        Ok(RedisMaskRule {
            key_glob: key_glob.to_string(),
            field: field.map(str::to_string),
            strategy,
        })
    }

    /// Parses a comma-separated rule list (the `--mask` flag value).
    pub fn parse_list(list: &str) -> Result<Vec<RedisMaskRule>, DbShieldError> {
        list.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(RedisMaskRule::parse)
            .collect()
    }

    pub fn display(&self) -> String {
        let target = match &self.field {
            Some(f) => format!("{}.{}", self.key_glob, f),
            None => format!("{}.*", self.key_glob),
        };
        format!("{}:{}", target, self.strategy.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_rule_is_an_error() {
        assert!(RedisMaskRule::parse("").is_err());
    }

    #[test]
    fn whole_value_glob_with_colons_and_no_strategy() {
        // "user:*" has a colon that isn't a strategy suffix, so it stays
        // part of the key glob; no field, default strategy.
        let r = RedisMaskRule::parse("user:*").unwrap();
        assert_eq!(r.key_glob, "user:*");
        assert_eq!(r.field, None);
        assert_eq!(r.strategy, Strategy::Redact);
    }

    #[test]
    fn field_split_on_last_dot() {
        let r = RedisMaskRule::parse("user:*.name").unwrap();
        assert_eq!(r.key_glob, "user:*");
        assert_eq!(r.field.as_deref(), Some("name"));
        assert_eq!(r.strategy, Strategy::Redact);
    }

    #[test]
    fn strategy_suffix_only_applied_when_known() {
        let r = RedisMaskRule::parse("user:*.name:email").unwrap();
        assert_eq!(r.key_glob, "user:*");
        assert_eq!(r.field.as_deref(), Some("name"));
        assert_eq!(r.strategy, Strategy::Email);
    }

    #[test]
    fn dot_star_means_whole_value() {
        let r = RedisMaskRule::parse("user:*.*:hash").unwrap();
        assert_eq!(r.key_glob, "user:*");
        assert_eq!(r.field, None);
        assert_eq!(r.strategy, Strategy::Hash);
    }

    #[test]
    fn empty_key_glob_is_an_error() {
        assert!(RedisMaskRule::parse(".name").is_err());
        assert!(RedisMaskRule::parse(":hash").is_err());
    }

    #[test]
    fn empty_field_part_is_an_error() {
        assert!(RedisMaskRule::parse("user:*.").is_err());
    }

    #[test]
    fn parse_list_splits_trims_and_skips_blanks() {
        let rules = RedisMaskRule::parse_list(" user:*.name:email , session:*:null ").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].key_glob, "user:*");
        assert_eq!(rules[1].key_glob, "session:*");
        assert_eq!(rules[1].strategy, Strategy::Null);
    }

    #[test]
    fn display_round_trips_through_parse() {
        let r = RedisMaskRule::parse("user:*.name:email").unwrap();
        assert_eq!(r.display(), "user:*.name:email");
        let whole = RedisMaskRule::parse("session:*").unwrap();
        assert_eq!(whole.display(), "session:*.*:redact");
    }
}
