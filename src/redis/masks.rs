//! Redis mask-rule parsing (`glob[.field][:strategy]`), key-glob matching
//! (a byte-level port of Redis's own `stringmatchlen`), and per-key mask
//! plan resolution (which rules apply to a given key, and how).

use crate::errors::DbShieldError;
use crate::masking::{apply_strategy, Strategy};
use crate::redis::wire::RespValue;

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
                None => {
                    // A suffix that looks like a typo'd strategy name (pure
                    // ASCII letters, no glob metachars) on a target that
                    // already has a `.field` separator is almost certainly
                    // a mistake (e.g. `user:*.email:bogus`), not an
                    // intentional key glob ending in `:bogus`. Key globs
                    // with unrecognized `:word` suffixes but no `.` field
                    // separator (e.g. `session:*`) are left alone.
                    let looks_like_bogus_strategy =
                        !s.is_empty() && s.chars().all(|c| c.is_ascii_alphabetic());
                    if looks_like_bogus_strategy && t.contains('.') {
                        return Err(err("unknown strategy"));
                    }
                    (rule, Strategy::Redact)
                }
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

/// Matches `text` against a Redis-style glob `pattern` — a byte-level port
/// of Redis's own `stringmatchlen` (`util.c`): `*` matches any run of bytes
/// (greedy, with backtracking), `?` matches exactly one byte, `[...]` is a
/// character class (`^` negates, `a-b` ranges, `\` escapes a byte inside the
/// class), and `\` outside a class escapes the next byte to match
/// literally. An unterminated `[` (no closing `]` anywhere in the rest of
/// the pattern) is treated as a literal `[` rather than the start of a
/// class.
pub fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }
    match pattern[0] {
        b'*' => {
            // Collapse a run of consecutive '*' into one.
            let mut i = 0;
            while i < pattern.len() && pattern[i] == b'*' {
                i += 1;
            }
            let rest = &pattern[i..];
            if rest.is_empty() {
                return true; // trailing star matches the rest of the text
            }
            for k in 0..=text.len() {
                if glob_match(rest, &text[k..]) {
                    return true;
                }
            }
            false
        }
        b'?' => !text.is_empty() && glob_match(&pattern[1..], &text[1..]),
        b'[' => {
            if text.is_empty() {
                return false;
            }
            match find_class_end(pattern) {
                Some(close_idx) => {
                    let negated = pattern.get(1) == Some(&b'^');
                    let body_start = if negated { 2 } else { 1 };
                    let body = &pattern[body_start..close_idx];
                    let matched = class_matches(body, text[0]);
                    let hit = if negated { !matched } else { matched };
                    hit && glob_match(&pattern[close_idx + 1..], &text[1..])
                }
                // Unterminated class: '[' is a literal character.
                None => text[0] == b'[' && glob_match(&pattern[1..], &text[1..]),
            }
        }
        b'\\' => {
            // Escape: the next pattern byte matches literally. A trailing
            // lone backslash (nothing to escape) is itself literal.
            let (literal, rest) = if pattern.len() >= 2 {
                (pattern[1], &pattern[2..])
            } else {
                (pattern[0], &pattern[1..])
            };
            !text.is_empty() && text[0] == literal && glob_match(rest, &text[1..])
        }
        c => !text.is_empty() && text[0] == c && glob_match(&pattern[1..], &text[1..]),
    }
}

/// Given `pattern` starting with `[`, finds the index of the matching
/// (unescaped) `]`. Returns `None` if the class is unterminated.
fn find_class_end(pattern: &[u8]) -> Option<usize> {
    let mut i = if pattern.get(1) == Some(&b'^') { 2 } else { 1 };
    while i < pattern.len() {
        if pattern[i] == b'\\' && i + 1 < pattern.len() {
            i += 2;
            continue;
        }
        if pattern[i] == b']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Does `ch` match the (already `^`-stripped) body of a `[...]` class?
/// Supports `\`-escaped literals and `a-b` ranges.
fn class_matches(body: &[u8], ch: u8) -> bool {
    let mut matched = false;
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'\\' && i + 1 < body.len() {
            if body[i + 1] == ch {
                matched = true;
            }
            i += 2;
            continue;
        }
        if i + 2 < body.len() && body[i + 1] == b'-' {
            let (lo, hi) = if body[i] <= body[i + 2] {
                (body[i], body[i + 2])
            } else {
                (body[i + 2], body[i])
            };
            if ch >= lo && ch <= hi {
                matched = true;
            }
            i += 3;
            continue;
        }
        if body[i] == ch {
            matched = true;
        }
        i += 1;
    }
    matched
}

/// The resolved set of mask rules that apply to one Redis key: at most one
/// whole-value strategy, plus zero or more per-hash-field strategies.
#[derive(Debug, Clone, Default)]
pub struct KeyMaskPlan {
    pub whole: Option<Strategy>,
    pub fields: Vec<(String, Strategy)>,
}

impl KeyMaskPlan {
    pub fn is_empty(&self) -> bool {
        self.whole.is_none() && self.fields.is_empty()
    }

    /// Case-insensitive lookup, matching `MaskRule`'s column-name matching.
    pub fn field_strategy(&self, field: &[u8]) -> Option<Strategy> {
        self.fields
            .iter()
            .find(|(name, _)| name.as_bytes().eq_ignore_ascii_case(field))
            .map(|(_, strategy)| *strategy)
    }
}

/// Resolves the mask plan for `key` against `rules`: `whole` is the
/// strategy of the first whole-value rule whose glob matches; `fields`
/// collects every matching field rule, first-wins per field name (mirroring
/// `MaskRule`'s precedence).
pub fn plan_for_key(rules: &[RedisMaskRule], key: &[u8]) -> KeyMaskPlan {
    let mut whole = None;
    let mut fields: Vec<(String, Strategy)> = Vec::new();
    for rule in rules {
        if !glob_match(rule.key_glob.as_bytes(), key) {
            continue;
        }
        match &rule.field {
            None => {
                if whole.is_none() {
                    whole = Some(rule.strategy);
                }
            }
            Some(field) => {
                let already_set = fields
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(field));
                if !already_set {
                    fields.push((field.clone(), rule.strategy));
                }
            }
        }
    }
    KeyMaskPlan { whole, fields }
}

/// Applies `strategy` to one RESP value. Bulk strings go through
/// `apply_strategy` (`None` result becomes `NullBulk`); non-string replies
/// (`Int`, `Simple`) degrade to `NullBulk` since there is no text to mask;
/// nulls and errors pass through unchanged; arrays are masked element-wise.
pub fn mask_value(strategy: Strategy, v: &RespValue) -> RespValue {
    match v {
        RespValue::Bulk(b) => match apply_strategy(strategy, b) {
            Some(masked) => RespValue::Bulk(masked),
            None => RespValue::NullBulk,
        },
        RespValue::Int(_) | RespValue::Simple(_) => RespValue::NullBulk,
        RespValue::NullBulk => RespValue::NullBulk,
        RespValue::NullArray => RespValue::NullArray,
        RespValue::Array(items) => RespValue::Array(
            items
                .iter()
                .map(|item| mask_value(strategy, item))
                .collect(),
        ),
        RespValue::Error(e) => RespValue::Error(e.clone()),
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
