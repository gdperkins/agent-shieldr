//! Redis engine classifier tests: glob matching, mask-rule parsing, and
//! per-key mask-plan resolution. Command classification tests land in Task 4.

use dbshield::masking::Strategy;
use dbshield::redis::masks::{glob_match, plan_for_key, RedisMaskRule};

#[test]
fn glob_semantics() {
    assert!(glob_match(b"user:*", b"user:42"));
    assert!(glob_match(b"*", b"anything"));
    assert!(glob_match(b"h?llo", b"hallo"));
    assert!(glob_match(b"h[ae]llo", b"hello"));
    assert!(!glob_match(b"h[^e]llo", b"hello"));
    assert!(glob_match(b"a\\*b", b"a*b")); // escaped star is literal
    assert!(!glob_match(b"user:*", b"session:42"));
    assert!(glob_match(b"user:*:profile", b"user:42:profile"));
}

#[test]
fn parses_whole_value_rule() {
    let r = RedisMaskRule::parse("session:*").unwrap();
    assert_eq!(r.key_glob, "session:*");
    assert_eq!(r.field, None);
    assert_eq!(r.strategy, Strategy::Redact); // default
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
    let r = RedisMaskRule::parse("*.ssn").unwrap(); // any key, field ssn
    assert_eq!(r.key_glob, "*");
    assert_eq!(r.field.as_deref(), Some("ssn"));
}

#[test]
fn rejects_bad_rules() {
    assert!(RedisMaskRule::parse("").is_err());
    assert!(RedisMaskRule::parse(":redact").is_err());
    assert!(RedisMaskRule::parse("user:*.email:bogus").is_err()); // unknown strategy = error, not field
    assert!(RedisMaskRule::parse(".email").is_err()); // empty glob
}

#[test]
fn plan_resolution_first_whole_all_fields() {
    let rules =
        RedisMaskRule::parse_list("user:*.email:email,user:*.ssn:partial,session:*:null").unwrap();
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

#[test]
fn plan_resolution_competing_whole_value_rules_first_wins() {
    // Two whole-value rules both match key "session:1"; the first rule in
    // the list wins, matching MaskRule's precedence.
    let rules = RedisMaskRule::parse_list("session:*:redact,session:1:null").unwrap();
    let p = plan_for_key(&rules, b"session:1");
    assert_eq!(p.whole, Some(Strategy::Redact));
}

// --- Extra edge cases beyond the brief (self-review addendum) ---

#[test]
fn glob_edge_cases() {
    // Empty pattern only matches empty text.
    assert!(glob_match(b"", b""));
    assert!(!glob_match(b"", b"x"));
    // Trailing star matches everything after the fixed prefix, including nothing.
    assert!(glob_match(b"abc*", b"abc"));
    assert!(glob_match(b"abc*", b"abcdef"));
    // Unterminated bracket is treated as a literal '['.
    assert!(glob_match(b"h[llo", b"h[llo"));
    assert!(!glob_match(b"h[llo", b"hello"));
    // Escape at the very end of the pattern: the trailing backslash is a
    // literal backslash character.
    assert!(glob_match(b"a\\", b"a\\"));
    assert!(!glob_match(b"a\\", b"a"));
    // Backtracking across multiple stars.
    assert!(glob_match(b"a*b*c", b"aXbYbZc"));
    // Range class.
    assert!(glob_match(b"[a-c]at", b"bat"));
    assert!(!glob_match(b"[a-c]at", b"dat"));
}

#[test]
fn glob_no_pathological_blowup() {
    // A naive recursive backtracking matcher is exponential on patterns
    // with several non-trailing stars; the iterative single-backtrack-
    // point algorithm handles this instantly. A regression to exponential
    // behavior here hangs the suite (caught by CI timeout).
    assert!(!glob_match(b"a*a*a*a*a*a*a*a*b", &[b'a'; 80]));
    assert!(glob_match(b"a*a*a*a*a*a*a*a*b", b"aaaaaaaab"));
}

#[test]
fn mask_value_variants() {
    use dbshield::redis::masks::mask_value;
    use dbshield::redis::wire::RespValue;

    // Bulk -> apply_strategy, None -> NullBulk.
    assert_eq!(
        mask_value(Strategy::Null, &RespValue::Bulk(b"secret".to_vec())),
        RespValue::NullBulk
    );
    assert_eq!(
        mask_value(Strategy::Redact, &RespValue::Bulk(b"secret".to_vec())),
        RespValue::Bulk(b"[MASKED]".to_vec())
    );

    // Non-string replies degrade to null.
    assert_eq!(
        mask_value(Strategy::Redact, &RespValue::Int(42)),
        RespValue::NullBulk
    );
    assert_eq!(
        mask_value(Strategy::Redact, &RespValue::Simple(b"OK".to_vec())),
        RespValue::NullBulk
    );

    // Nulls pass through unchanged.
    assert_eq!(
        mask_value(Strategy::Redact, &RespValue::NullBulk),
        RespValue::NullBulk
    );
    assert_eq!(
        mask_value(Strategy::Redact, &RespValue::NullArray),
        RespValue::NullArray
    );

    // Arrays map recursively.
    let arr = RespValue::Array(vec![
        RespValue::Bulk(b"a".to_vec()),
        RespValue::Bulk(b"b".to_vec()),
    ]);
    assert_eq!(
        mask_value(Strategy::Redact, &arr),
        RespValue::Array(vec![
            RespValue::Bulk(b"[MASKED]".to_vec()),
            RespValue::Bulk(b"[MASKED]".to_vec()),
        ])
    );
}

#[test]
fn key_mask_plan_defaults_to_empty() {
    use dbshield::redis::masks::KeyMaskPlan;

    let p = KeyMaskPlan::default();
    assert!(p.is_empty());
    assert_eq!(p.field_strategy(b"anything"), None);
}
