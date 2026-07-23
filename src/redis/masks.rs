//! Redis mask-rule parsing (`glob[.field][:strategy]`), key-glob matching
//! (Redis glob semantics — the `stringmatchlen` dialect — via an iterative
//! O(len(pattern) * len(text)) matcher, no recursion), and per-key mask
//! plan resolution (which rules apply to a given key, and how).

use crate::errors::AgentShieldrError;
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
    pub fn parse(rule: &str) -> Result<RedisMaskRule, AgentShieldrError> {
        let err = |reason: &str| AgentShieldrError::InvalidMaskRule {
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
    pub fn parse_list(list: &str) -> Result<Vec<RedisMaskRule>, AgentShieldrError> {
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

/// Matches `text` against a Redis-style glob `pattern`: implements Redis
/// glob semantics (the `stringmatchlen` dialect) with an iterative
/// O(len(pattern) * len(text)) matcher — `*` matches any run of bytes,
/// `?` matches exactly one byte, `[...]` is a character class (`^` negates,
/// `a-b` ranges, `\` escapes a byte inside the class), and `\` outside a
/// class escapes the next byte to match literally. An unterminated `[`
/// (no closing `]` anywhere in the rest of the pattern) is treated as a
/// literal `[` rather than the start of a class.
///
/// Implementation: the classic single-backtrack-point iterative wildcard
/// matcher. Two cursors (`p` over `pattern`, `t` over `text`) advance
/// together on a match; on a `*` we remember `(star_p, star_t)` — the
/// pattern position just past the star and the text position it currently
/// claims to have matched up to — and on a later mismatch we re-expand
/// that star by one byte and resume from there. Only the most recent star
/// is ever remembered (sufficient for glob semantics; no stack), so this
/// runs in O(len(pattern) * len(text)) with no recursion — unlike a naive
/// backtracking implementation, it cannot blow up exponentially on inputs
/// like `a*a*a*a*a*a*a*a*b` against a long run of `a`s.
pub fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let mut p = 0usize;
    let mut t = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;

    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            // Collapse a run of consecutive '*' into one and record the
            // backtrack point just past it.
            while p < pattern.len() && pattern[p] == b'*' {
                p += 1;
            }
            star_p = Some(p);
            star_t = t;
            continue;
        }

        let step = if p < pattern.len() {
            let (matches, elem_len) = match_element(pattern, p, text[t]);
            matches.then_some(elem_len)
        } else {
            None
        };

        match step {
            Some(elem_len) => {
                p += elem_len;
                t += 1;
            }
            None => match star_p {
                // No match at the current position: fall back to the most
                // recent star and have it claim one more byte of text.
                Some(sp) => {
                    star_t += 1;
                    t = star_t;
                    p = sp;
                }
                None => return false,
            },
        }
    }

    // Text is exhausted; any remaining pattern must be nothing but
    // trailing '*'s.
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

/// Classifies the pattern "element" at `pattern[p]` (which is never `*` —
/// the caller handles stars separately) against one text `byte`. Returns
/// `(matches, element_len)`: whether `byte` satisfies the element, and how
/// many pattern bytes the element spans (so the caller can advance `p`).
///
/// An element is `?` (matches any byte), `\x` (a 2-byte escape matching `x`
/// literally — a trailing lone `\` with nothing to escape is a 1-byte
/// element matching `\` itself), `[...]` (a class spanning to its matching
/// `]`, or a 1-byte literal `[` if unterminated), or a single literal byte.
fn match_element(pattern: &[u8], p: usize, byte: u8) -> (bool, usize) {
    match pattern[p] {
        b'?' => (true, 1),
        b'[' => match find_class_end(&pattern[p..]) {
            Some(close_idx) => {
                let close = p + close_idx;
                let negated = pattern.get(p + 1) == Some(&b'^');
                let body_start = p + if negated { 2 } else { 1 };
                let body = &pattern[body_start..close];
                let matched = class_matches(body, byte);
                let hit = if negated { !matched } else { matched };
                (hit, close - p + 1)
            }
            // Unterminated class: '[' is a literal character.
            None => (byte == b'[', 1),
        },
        b'\\' => {
            // Escape: the next pattern byte matches literally. A trailing
            // lone backslash (nothing to escape) is itself literal.
            if p + 1 < pattern.len() {
                (byte == pattern[p + 1], 2)
            } else {
                (byte == b'\\', 1)
            }
        }
        c => (byte == c, 1),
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

/// One resolved mask action: the strategy to apply plus the audit-tally
/// label identifying the rule that matched — its `key_glob` for a
/// whole-value rule, `key_glob.field` for a field rule. Labels name the
/// *rule*, not the concrete key, so tallies aggregate per configured rule
/// (mirroring how `MaskedColumn.column` names the ruled column on the other
/// engines).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskSpec {
    pub strategy: Strategy,
    pub label: String,
}

/// The resolved set of mask rules that apply to one Redis key: at most one
/// whole-value action, plus zero or more per-hash-field actions.
#[derive(Debug, Clone, Default)]
pub struct KeyMaskPlan {
    pub whole: Option<MaskSpec>,
    pub fields: Vec<(String, MaskSpec)>,
}

impl KeyMaskPlan {
    pub fn is_empty(&self) -> bool {
        self.whole.is_none() && self.fields.is_empty()
    }

    /// Case-insensitive lookup, matching `MaskRule`'s column-name matching.
    pub fn field_strategy(&self, field: &[u8]) -> Option<Strategy> {
        self.field_mask(field).map(|spec| spec.strategy)
    }

    /// Case-insensitive lookup of the full mask action (strategy + audit
    /// label) for `field`.
    pub fn field_mask(&self, field: &[u8]) -> Option<&MaskSpec> {
        self.fields
            .iter()
            .find(|(name, _)| name.as_bytes().eq_ignore_ascii_case(field))
            .map(|(_, spec)| spec)
    }
}

/// Resolves the mask plan for `key` against `rules`: `whole` is the action
/// of the first whole-value rule whose glob matches; `fields` collects
/// every matching field rule, first-wins per field name (mirroring
/// `MaskRule`'s precedence).
pub fn plan_for_key(rules: &[RedisMaskRule], key: &[u8]) -> KeyMaskPlan {
    let mut whole = None;
    let mut fields: Vec<(String, MaskSpec)> = Vec::new();
    for rule in rules {
        if !glob_match(rule.key_glob.as_bytes(), key) {
            continue;
        }
        match &rule.field {
            None => {
                if whole.is_none() {
                    whole = Some(MaskSpec {
                        strategy: rule.strategy,
                        label: rule.key_glob.clone(),
                    });
                }
            }
            Some(field) => {
                let already_set = fields
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(field));
                if !already_set {
                    fields.push((
                        field.clone(),
                        MaskSpec {
                            strategy: rule.strategy,
                            label: format!("{}.{}", rule.key_glob, field),
                        },
                    ));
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
