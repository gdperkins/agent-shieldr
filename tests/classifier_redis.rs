//! Redis engine classifier tests: glob matching, mask-rule parsing,
//! per-key mask-plan resolution, and command classification (allowlist,
//! key specs, deny-keys, proxy-terminated verbs).

use agent_shieldr::masking::Strategy;
use agent_shieldr::redis::classify::{classify, Policy, RelayPlan, ReplyShape, Verdict};
use agent_shieldr::redis::masks::{glob_match, plan_for_key, KeyMaskPlan, MaskSpec, RedisMaskRule};
use agent_shieldr::redis::proxy::session::{Admit, ScanRegistry};
use agent_shieldr::redis::reply::{
    filter_scan_keys, mask_element, mask_single, rebuild_scan_reply, split_scan_reply, MaskTally,
    PairCursor,
};
use agent_shieldr::redis::wire::RespValue as V;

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
    assert_eq!(p.field_mask(b"email").unwrap().label, "user:*.email"); // audit label = key_glob.field
    let p = plan_for_key(&rules, b"session:abc");
    assert_eq!(
        p.whole,
        Some(MaskSpec {
            strategy: Strategy::Null,
            label: "session:*".to_string(), // audit label = the rule's key_glob
        })
    );
    let p = plan_for_key(&rules, b"other");
    assert!(p.is_empty());
}

#[test]
fn plan_resolution_competing_whole_value_rules_first_wins() {
    // Two whole-value rules both match key "session:1"; the first rule in
    // the list wins, matching MaskRule's precedence.
    let rules = RedisMaskRule::parse_list("session:*:redact,session:1:null").unwrap();
    let p = plan_for_key(&rules, b"session:1");
    assert_eq!(p.whole.map(|w| w.strategy), Some(Strategy::Redact));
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
    use agent_shieldr::redis::masks::mask_value;
    use agent_shieldr::redis::wire::RespValue;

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
    let p = KeyMaskPlan::default();
    assert!(p.is_empty());
    assert_eq!(p.field_strategy(b"anything"), None);
}

// --- Command classification (Task 4) ---

fn pol(deny: &[String]) -> Policy<'_> {
    Policy {
        deny_keys: deny,
        max_rows: 1000,
        layer1_enforce: true,
    }
}
fn cmd(parts: &[&str]) -> Vec<Vec<u8>> {
    parts.iter().map(|p| p.as_bytes().to_vec()).collect()
}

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
        Verdict::Relay(p) => {
            assert_eq!(p.shape, ReplyShape::Values);
            assert!(p.withscores);
        }
        v => panic!("{v:?}"),
    }
    // Defect 2 regression: ZRANGE with key named "withscores" at index 1 should not set the flag.
    match classify(&cmd(&["ZRANGE", "withscores", "0", "-1"]), &pol(&[])) {
        Verdict::Relay(p) => {
            assert_eq!(p.shape, ReplyShape::Values);
            assert!(
                !p.withscores,
                "key 'withscores' at index 1 should not trigger WITHSCORES flag"
            );
        }
        v => panic!("{v:?}"),
    }
}

#[test]
fn denies_writes_admin_and_footguns() {
    for c in [
        vec!["SET", "k", "v"],
        vec!["DEL", "k"],
        vec!["FLUSHALL"],
        vec!["KEYS", "*"],
        vec!["SORT", "l"],
        vec!["SORT_RO", "l"],
        vec!["DUMP", "k"],
        vec!["RANDOMKEY"],
        vec!["SRANDMEMBER", "s"],
        vec!["EVAL", "return 1", "0"],
        vec!["SUBSCRIBE", "ch"],
        vec!["MULTI"],
        vec!["CONFIG", "GET", "maxmemory"],
        vec!["ACL", "WHOAMI"],
        vec!["GETEX", "k"],
        vec!["GETDEL", "k"],
        vec!["TOUCH", "k"],
        vec!["XREAD", "COUNT", "1", "STREAMS", "s", "0"],
        vec!["CLIENT", "LIST"],
        vec!["OBJECT", "ENCODING", "k"],
        vec!["WAIT", "0", "0"],
        vec!["NOTACOMMAND"],
    ] {
        assert!(
            matches!(classify(&cmd(&c), &pol(&[])), Verdict::Refuse(_)),
            "{c:?} must refuse"
        );
    }
}

#[test]
fn deny_keys_match_every_key_position() {
    let deny = vec!["secret:*".to_string()];
    assert!(matches!(
        classify(&cmd(&["GET", "secret:1"]), &pol(&deny)),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["MGET", "ok", "secret:1"]), &pol(&deny)),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["HGETALL", "secret:1"]), &pol(&deny)),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["GET", "public:1"]), &pol(&deny)),
        Verdict::Relay(_)
    ));
    // Defect 1 regression: MEMORY USAGE must also run deny-key check.
    assert!(matches!(
        classify(&cmd(&["MEMORY", "USAGE", "secret:1"]), &pol(&deny)),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["MEMORY", "USAGE", "public:1"]), &pol(&deny)),
        Verdict::Relay(_)
    ));
}

// Self-review addendum (Task 9): a SCAN-family command whose *own* key is
// denied must already refuse at classify time (deny-keys apply to every
// extracted key position, `sscan`/`hscan`/`zscan` included) — `reply.rs`'s
// deny-filtering only ever runs on plain SCAN's keyspace-wide inner keys.
#[test]
fn deny_keys_refuse_element_scans_on_their_own_key() {
    let deny = vec!["secret:*".to_string()];
    assert!(matches!(
        classify(&cmd(&["SSCAN", "secret:1", "0"]), &pol(&deny)),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["HSCAN", "secret:1", "0"]), &pol(&deny)),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["ZSCAN", "secret:1", "0"]), &pol(&deny)),
        Verdict::Refuse(_)
    ));
    // A non-denied key still relays, cursor at index 2 as expected.
    assert!(matches!(
        classify(&cmd(&["SSCAN", "public:1", "0"]), &pol(&deny)),
        Verdict::Relay(_)
    ));
}

// --- SCAN reply filtering + cursor registry (Task 9) ---

#[test]
fn scan_filtering_drops_denied_keys() {
    let inner = vec![
        V::Bulk(b"user:1".to_vec()),
        V::Bulk(b"secret:1".to_vec()),
        V::Bulk(b"user:2".to_vec()),
    ];
    let (kept, dropped) = filter_scan_keys(inner, &["secret:*".to_string()]);
    assert_eq!(dropped, 1);
    assert_eq!(
        kept,
        vec![V::Bulk(b"user:1".to_vec()), V::Bulk(b"user:2".to_vec())]
    );
}

#[test]
fn scan_reply_split_and_rebuild() {
    let reply = V::Array(vec![
        V::Bulk(b"42".to_vec()),
        V::Array(vec![V::Bulk(b"k".to_vec())]),
    ]);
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
    assert!(matches!(
        r.admit(0, b"scan\0", 42),
        Admit::Known { rows_so_far: 10 }
    ));
    assert!(matches!(r.admit(0, b"scan\0", 42), Admit::Unknown)); // consumed — replay refused
    r.register(0, b"scan\0", 43, 10);
    assert!(matches!(r.admit(1, b"scan\0", 43), Admit::Unknown)); // db mismatch
    assert!(matches!(r.admit(0, b"sscan\0s", 43), Admit::Unknown)); // fingerprint mismatch
    assert!(matches!(r.admit(0, b"scan\0", 777), Admit::Unknown)); // fabricated
}

#[test]
fn registry_capacity_evicts_oldest() {
    let mut r = ScanRegistry::default();
    for i in 0..200u64 {
        r.register(0, b"scan\0", 1000 + i, 1);
    }
    assert!(matches!(r.admit(0, b"scan\0", 1000), Admit::Unknown)); // evicted
    assert!(matches!(r.admit(0, b"scan\0", 1199), Admit::Known { .. }));
}

#[test]
fn connection_commands_terminate_at_proxy() {
    assert!(matches!(
        classify(&cmd(&["AUTH", "x", "y"]), &pol(&[])),
        Verdict::Auth
    ));
    assert!(matches!(
        classify(&cmd(&["HELLO"]), &pol(&[])),
        Verdict::Hello { protover: None }
    ));
    assert!(matches!(
        classify(&cmd(&["HELLO", "3"]), &pol(&[])),
        Verdict::Hello { protover: Some(3) }
    ));
    assert!(matches!(
        classify(&cmd(&["RESET"]), &pol(&[])),
        Verdict::Reset
    ));
    assert!(matches!(
        classify(&cmd(&["QUIT"]), &pol(&[])),
        Verdict::Quit
    ));
}

#[test]
fn subcommand_gating() {
    assert!(matches!(
        classify(&cmd(&["CLIENT", "SETNAME", "app"]), &pol(&[])),
        Verdict::Relay(_)
    ));
    assert!(matches!(
        classify(&cmd(&["COMMAND", "DOCS", "get"]), &pol(&[])),
        Verdict::Relay(_)
    ));
    assert!(matches!(
        classify(&cmd(&["COMMAND", "GETKEYS", "get", "k"]), &pol(&[])),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["MEMORY", "DOCTOR"]), &pol(&[])),
        Verdict::Refuse(_)
    ));
}

#[test]
fn arity_violations_refuse() {
    assert!(matches!(
        classify(&cmd(&["GET"]), &pol(&[])),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["HGET", "k"]), &pol(&[])),
        Verdict::Refuse(_)
    ));
    assert!(matches!(classify(&cmd(&[]), &pol(&[])), Verdict::Refuse(_)));
}

#[test]
fn layer1_disabled_still_blocks_nothing_extra() {
    // layer1_enforce=false relays even a write (integration proves layer 2 stops it).
    let p = Policy {
        deny_keys: &[],
        max_rows: 1000,
        layer1_enforce: false,
    };
    assert!(matches!(
        classify(&cmd(&["SET", "k", "v"]), &p),
        Verdict::Relay(_)
    ));
}

// --- Extra coverage beyond the brief's excerpts (self-review addendum) ---

#[test]
fn deny_matrix_covers_every_denied_family() {
    // Every DENIED_WITH_REASON family, at least one member each — plus the
    // members `denies_writes_admin_and_footguns` doesn't already touch.
    for c in [
        vec!["KEYS", "*"],
        vec!["SORT", "l"],
        vec!["SORT_RO", "l"],
        vec!["DUMP", "k"],
        vec!["RANDOMKEY"],
        vec!["SRANDMEMBER", "s"],
        vec!["ZRANDMEMBER", "z"],
        vec!["HRANDFIELD", "h"],
        vec!["XREAD", "STREAMS", "s", "0"],
        vec!["EVAL", "return 1", "0"],
        vec!["EVALSHA", "sha", "0"],
        vec!["EVAL_RO", "return 1", "0"],
        vec!["EVALSHA_RO", "sha", "0"],
        vec!["FCALL", "f", "0"],
        vec!["FCALL_RO", "f", "0"],
        vec!["SCRIPT", "LOAD", "return 1"],
        vec!["FUNCTION", "LIST"],
        vec!["MULTI"],
        vec!["EXEC"],
        vec!["WATCH", "k"],
        vec!["DISCARD"],
        vec!["SUBSCRIBE", "ch"],
        vec!["UNSUBSCRIBE", "ch"],
        vec!["PSUBSCRIBE", "ch*"],
        vec!["PUNSUBSCRIBE", "ch*"],
        vec!["PUBLISH", "ch", "msg"],
        vec!["SPUBLISH", "ch", "msg"],
        vec!["SSUBSCRIBE", "ch"],
        vec!["SUNSUBSCRIBE", "ch"],
        vec!["OBJECT", "ENCODING", "k"],
        vec!["DEBUG", "SLEEP", "0"],
        vec!["MONITOR"],
        vec!["CONFIG", "GET", "maxmemory"],
        vec!["ACL", "WHOAMI"],
        vec!["WAIT", "0", "0"],
        vec!["FAILOVER"],
        vec!["REPLICAOF", "NO", "ONE"],
        vec!["SLAVEOF", "NO", "ONE"],
        vec!["TOUCH", "k"],
        vec!["GETEX", "k"],
        vec!["GETDEL", "k"],
        vec!["FLUSHALL"],
        vec!["FLUSHDB"],
    ] {
        match classify(&cmd(&c), &pol(&[])) {
            Verdict::Refuse(reason) => {
                assert!(!reason.is_empty(), "{c:?} refused with empty reason")
            }
            v => panic!("{c:?} → {v:?}"),
        }
    }
}

#[test]
fn deny_reasons_are_specific() {
    let reason = |c: &[&str]| match classify(&cmd(c), &pol(&[])) {
        Verdict::Refuse(r) => r,
        v => panic!("{c:?} → {v:?}"),
    };
    assert!(reason(&["KEYS", "*"]).to_lowercase().contains("scan"));
    assert!(reason(&["SORT", "l"]).to_lowercase().contains("by"));
    assert!(reason(&["DUMP", "k"]).to_lowercase().contains("mask"));
    assert!(reason(&["RANDOMKEY"]).to_lowercase().contains("random"));
    assert!(reason(&["XREAD", "STREAMS", "s", "0"])
        .to_lowercase()
        .contains("block"));
    assert!(reason(&["EVAL", "return 1", "0"])
        .to_lowercase()
        .contains("script"));
    assert!(reason(&["MULTI"]).to_lowercase().contains("transaction"));
    assert!(reason(&["SUBSCRIBE", "ch"])
        .to_lowercase()
        .contains("pub/sub"));
}

#[test]
fn malformed_command_name_refuses() {
    // Invalid UTF-8 in the command name.
    assert!(matches!(
        classify(&[vec![0xff, 0xfe]], &pol(&[])),
        Verdict::Refuse(_)
    ));
    // Empty command name.
    assert!(matches!(
        classify(&[Vec::new()], &pol(&[])),
        Verdict::Refuse(_)
    ));
}

#[test]
fn positional_shapes_map_by_index() {
    match classify(&cmd(&["MGET", "a", "b", "c"]), &pol(&[])) {
        Verdict::Relay(p) => {
            assert_eq!(p.shape, ReplyShape::PositionalValues);
            assert_eq!(p.keys, vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
        }
        v => panic!("{v:?}"),
    }
    match classify(&cmd(&["HMGET", "h", "f1", "f2"]), &pol(&[])) {
        Verdict::Relay(p) => {
            assert_eq!(p.shape, ReplyShape::PositionalFieldValues);
            assert_eq!(p.keys, vec![b"h".to_vec()]);
            assert_eq!(p.fields, vec![b"f1".to_vec(), b"f2".to_vec()]);
        }
        v => panic!("{v:?}"),
    }
}

#[test]
fn bare_command_and_client_family_edges() {
    assert!(matches!(
        classify(&cmd(&["COMMAND"]), &pol(&[])),
        Verdict::Relay(_)
    ));
    assert!(matches!(
        classify(&cmd(&["CLIENT"]), &pol(&[])),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["MEMORY"]), &pol(&[])),
        Verdict::Refuse(_)
    ));
    assert!(matches!(
        classify(&cmd(&["MEMORY", "USAGE"]), &pol(&[])),
        Verdict::Refuse(_)
    )); // missing key arg
}

#[test]
fn hello_bad_protover_refuses() {
    assert!(matches!(
        classify(&cmd(&["HELLO", "nope"]), &pol(&[])),
        Verdict::Refuse(_)
    ));
}

// --- Layer A request clamps (Task 11) ---

#[test]
fn layer_a_clamps_ranges_and_counts() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // LRANGE 0 -1 → stop becomes 99
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "0", "-1"]), &p) else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[3], b"99".to_vec());
    // in-cap ranges untouched
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "10", "50"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    // ZRANGE index form clamps; negative starts clamp conservatively to full-cap window
    let Verdict::Relay(plan) = classify(&cmd(&["ZRANGE", "z", "0", "5000"]), &p) else {
        panic!()
    };
    assert_eq!(plan.args[3], b"99".to_vec());
    // SCAN COUNT clamps down, small COUNT untouched
    let Verdict::Relay(plan) = classify(&cmd(&["SCAN", "0", "COUNT", "100000"]), &p) else {
        panic!()
    };
    assert_eq!(plan.args[3], b"100".to_vec());
    let Verdict::Relay(plan) = classify(&cmd(&["SCAN", "0", "COUNT", "10"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
}

// --- SCAN-family unknown-option deny-by-default (final-review Finding 1) ---
//
// A SCAN inner array's shape is option-dependent (`ZSCAN … NOSCORES` returns
// members only, not member/score pairs; `HSCAN … NOVALUES` returns field names
// only), so an UNRECOGNIZED trailing option would silently break the reply
// stride the masking/row-cap logic assumes and leak plaintext past the mask.
// The SCAN family therefore refuses any trailing token that is not a known
// option keyword; all recognized options keep working.
#[test]
fn scan_family_refuses_unknown_options() {
    // ZSCAN … NOSCORES (Redis 8, members-only inner array) → Refuse: this is
    // the masking bypass the finding closes.
    let v = classify(&cmd(&["ZSCAN", "z", "0", "NOSCORES"]), &pol(&[]));
    match v {
        Verdict::Refuse(r) => {
            assert!(
                r.contains("NOSCORES") && r.contains("not supported"),
                "reason should name the rejected option: {r}"
            );
        }
        other => panic!("ZSCAN NOSCORES should Refuse, got {other:?}"),
    }
    // Any garbage trailing token on a scan-family command is refused too
    // (closes future shape-changing options, not just NOSCORES).
    assert!(matches!(
        classify(&cmd(&["SSCAN", "s", "0", "GARBAGE"]), &pol(&[])),
        Verdict::Refuse(_)
    ));
}

#[test]
fn scan_family_relays_all_recognized_options() {
    // Every option below is recognized for its command → Relay, not Refuse.
    for c in [
        vec!["SCAN", "0", "MATCH", "x", "COUNT", "10", "TYPE", "string"],
        vec!["HSCAN", "h", "0", "NOVALUES"],
        vec!["HSCAN", "h", "0", "MATCH", "p", "COUNT", "50"],
        vec!["SSCAN", "s", "0", "MATCH", "m", "COUNT", "20"],
        vec!["ZSCAN", "z", "0", "MATCH", "m", "COUNT", "20"],
    ] {
        assert!(
            matches!(classify(&cmd(&c), &pol(&[])), Verdict::Relay(_)),
            "{c:?} should Relay (all options recognized)"
        );
    }
    // A MATCH pattern spelled like an option keyword is a value, not an option
    // boundary — consumed by MATCH's arity, so it never trips the refusal.
    assert!(matches!(
        classify(&cmd(&["SCAN", "0", "MATCH", "NOVALUES"]), &pol(&[])),
        Verdict::Relay(_)
    ));
}

#[test]
fn positional_overcap_refused_not_truncated() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 3,
        layer1_enforce: true,
    };
    let mut args = vec!["MGET".to_string()];
    args.extend((0..5).map(|i| format!("k{i}")));
    let args: Vec<Vec<u8>> = args.iter().map(|s| s.as_bytes().to_vec()).collect();
    assert!(matches!(classify(&args, &p), Verdict::Refuse(_)));
    // HMGET fields count likewise; SMISMEMBER/ZMSCORE member count likewise.
}

// --- Self-review off-by-one checks (Task 11) ---

#[test]
fn layer_a_index_range_off_by_one_boundaries() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // ZRANGE 5 5000 max_rows=100 → stop = max(5,0) + 100 - 1 = 104.
    let Verdict::Relay(plan) = classify(&cmd(&["ZRANGE", "z", "5", "5000"]), &p) else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[3], b"104".to_vec());
    // Tail window LRANGE -50 -1: 50 elements, at the cap, untouched.
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "-50", "-1"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(plan.args[3], b"-1".to_vec());
    // Tail window LRANGE -500 -1: 500 elements > cap → stop = -500 + 100 - 1 = -401.
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "-500", "-1"]), &p) else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[3], b"-401".to_vec());
}

#[test]
fn layer_a_zrange_byscore_or_bylex_uses_limit_not_index() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // BYSCORE form: args[2]/args[3] are score bounds, not indices — must
    // NOT be index-clamped even though "5000" alone would trigger the
    // index-form rule.
    let Verdict::Relay(plan) = classify(&cmd(&["ZRANGE", "z", "0", "5000", "BYSCORE"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped); // no LIMIT clause present, so nothing to clamp
    assert_eq!(plan.args[3], b"5000".to_vec()); // untouched, not treated as an index stop
    let Verdict::Relay(plan) = classify(&cmd(&["ZRANGE", "z", "-", "+", "BYLEX"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    // BYSCORE with a present, over-cap LIMIT clause does clamp via LIMIT.
    let Verdict::Relay(plan) = classify(
        &cmd(&["ZRANGE", "z", "0", "5000", "BYSCORE", "LIMIT", "0", "9000"]),
        &p,
    ) else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[7], b"100".to_vec());
}

#[test]
fn layer_a_zrangebyscore_limit_clamp_and_neg_one() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 50,
        layer1_enforce: true,
    };
    // LIMIT count == -1 (Redis's "unbounded") clamps down to max_rows.
    let Verdict::Relay(plan) = classify(
        &cmd(&["ZRANGEBYSCORE", "z", "-inf", "+inf", "LIMIT", "0", "-1"]),
        &p,
    ) else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[6], b"50".to_vec());
    // Absent LIMIT clause is left alone (Layer B truncates).
    let Verdict::Relay(plan) = classify(&cmd(&["ZRANGEBYSCORE", "z", "-inf", "+inf"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    // In-cap LIMIT count untouched.
    let Verdict::Relay(plan) = classify(
        &cmd(&["ZRANGEBYSCORE", "z", "-inf", "+inf", "LIMIT", "0", "10"]),
        &p,
    ) else {
        panic!()
    };
    assert!(!plan.clamped);
}

#[test]
fn layer_a_xrange_count_clamp() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 10,
        layer1_enforce: true,
    };
    let Verdict::Relay(plan) = classify(&cmd(&["XRANGE", "s", "-", "+", "COUNT", "1000"]), &p)
    else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[5], b"10".to_vec());
    // XREVRANGE too.
    let Verdict::Relay(plan) = classify(&cmd(&["XREVRANGE", "s", "+", "-", "COUNT", "1000"]), &p)
    else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[5], b"10".to_vec());
    // Absent COUNT clause is left alone.
    let Verdict::Relay(plan) = classify(&cmd(&["XRANGE", "s", "-", "+"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
}

#[test]
fn layer_a_scan_family_count_case_insensitive() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    for (cmd_args, count_idx) in [
        (vec!["SSCAN", "s", "0", "count", "100000"], 4),
        (vec!["HSCAN", "h", "0", "Count", "100000"], 4),
        (vec!["ZSCAN", "z", "0", "COUNT", "100000"], 4),
    ] {
        let Verdict::Relay(plan) = classify(&cmd(&cmd_args), &p) else {
            panic!("{cmd_args:?}")
        };
        assert!(plan.clamped, "{cmd_args:?}");
        assert_eq!(plan.args[count_idx], b"100".to_vec(), "{cmd_args:?}");
    }
    // Absent COUNT clause left alone (server default 10).
    let Verdict::Relay(plan) = classify(&cmd(&["SCAN", "0"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
}

#[test]
fn layer_a_unparseable_range_left_untouched() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // Non-numeric stop: leave untouched for upstream to reject.
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "0", "nope"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(plan.args[3], b"nope".to_vec());
    // Non-numeric start likewise.
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "nope", "-1"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(plan.args[3], b"-1".to_vec());
}

#[test]
fn layer_a_hmget_field_count_refused() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 3,
        layer1_enforce: true,
    };
    let mut args = vec!["HMGET".to_string(), "h".to_string()];
    args.extend((0..5).map(|i| format!("f{i}")));
    let args: Vec<Vec<u8>> = args.iter().map(|s| s.as_bytes().to_vec()).collect();
    assert!(matches!(classify(&args, &p), Verdict::Refuse(_)));
    // In-cap field count relays fine.
    let ok = cmd(&["HMGET", "h", "f0"]);
    assert!(matches!(classify(&ok, &p), Verdict::Relay(_)));
}

#[test]
fn layer_a_smismember_and_zmscore_member_count_refused() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 3,
        layer1_enforce: true,
    };
    let mut args = vec!["SMISMEMBER".to_string(), "s".to_string()];
    args.extend((0..5).map(|i| format!("m{i}")));
    let args: Vec<Vec<u8>> = args.iter().map(|s| s.as_bytes().to_vec()).collect();
    assert!(matches!(classify(&args, &p), Verdict::Refuse(_)));

    let mut args = vec!["ZMSCORE".to_string(), "z".to_string()];
    args.extend((0..5).map(|i| format!("m{i}")));
    let args: Vec<Vec<u8>> = args.iter().map(|s| s.as_bytes().to_vec()).collect();
    assert!(matches!(classify(&args, &p), Verdict::Refuse(_)));

    // In-cap member counts relay fine.
    let ok = cmd(&["SMISMEMBER", "s", "m0", "m1"]);
    assert!(matches!(classify(&ok, &p), Verdict::Relay(_)));
    let ok = cmd(&["ZMSCORE", "z", "m0", "m1"]);
    assert!(matches!(classify(&ok, &p), Verdict::Relay(_)));
}

// --- Layer A option-grammar walk: no key-name/value collisions (Critical
// fix regression) ---

#[test]
fn layer_a_sscan_count_named_key_not_misparsed() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // Key literally named "count" must not be mistaken for the COUNT
    // keyword — options start at index 3 for SSCAN, well past the key.
    let Verdict::Relay(plan) = classify(&cmd(&["SSCAN", "count", "500000"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(plan.args, cmd(&["SSCAN", "count", "500000"]));
}

#[test]
fn layer_a_hscan_count_named_key_not_misparsed() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // Key "COUNT", cursor "123456", then a real (in-cap) COUNT option —
    // the key/cursor must stay untouched and the real option must still be
    // reachable.
    let Verdict::Relay(plan) = classify(&cmd(&["HSCAN", "COUNT", "123456", "COUNT", "5"]), &p)
    else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(plan.args, cmd(&["HSCAN", "COUNT", "123456", "COUNT", "5"]));

    // Same shape, but the real COUNT is over-cap: only the trailing value
    // is rewritten; the key and cursor are untouched.
    let Verdict::Relay(plan) = classify(&cmd(&["HSCAN", "COUNT", "123456", "COUNT", "500"]), &p)
    else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[1], b"COUNT".to_vec());
    assert_eq!(plan.args[2], b"123456".to_vec());
    assert_eq!(plan.args[3], b"COUNT".to_vec());
    assert_eq!(plan.args[4], b"100".to_vec());
}

#[test]
fn layer_a_zrangebyscore_limit_named_key_not_misparsed() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // Key literally named "LIMIT" must not be mistaken for the LIMIT
    // keyword — options start at index 4 for ZRANGEBYSCORE, past key/min/max.
    let Verdict::Relay(plan) = classify(&cmd(&["ZRANGEBYSCORE", "LIMIT", "5", "10"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(plan.args, cmd(&["ZRANGEBYSCORE", "LIMIT", "5", "10"]));

    // A real, over-cap trailing LIMIT clause still clamps; the earlier
    // in-cap LIMIT clause (here, key/min/max only look like one) is intact.
    let Verdict::Relay(plan) = classify(
        &cmd(&["ZRANGEBYSCORE", "LIMIT", "5", "10", "LIMIT", "0", "500"]),
        &p,
    ) else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[1], b"LIMIT".to_vec());
    assert_eq!(plan.args[2], b"5".to_vec());
    assert_eq!(plan.args[3], b"10".to_vec());
    assert_eq!(plan.args[4], b"LIMIT".to_vec());
    assert_eq!(plan.args[5], b"0".to_vec());
    assert_eq!(plan.args[6], b"100".to_vec());
}

#[test]
fn layer_a_scan_match_value_named_count_not_misparsed() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // MATCH's pattern value is literally "COUNT"; the real COUNT clause
    // follows and must still be reached and clamped.
    let Verdict::Relay(plan) =
        classify(&cmd(&["SCAN", "0", "MATCH", "COUNT", "COUNT", "99999"]), &p)
    else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[2], b"MATCH".to_vec());
    assert_eq!(plan.args[3], b"COUNT".to_vec()); // MATCH pattern value, untouched
    assert_eq!(plan.args[4], b"COUNT".to_vec());
    assert_eq!(plan.args[5], b"100".to_vec()); // the real COUNT, clamped
}

#[test]
fn layer_a_zrange_index_form_key_named_byscore_not_rerouted() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // Key literally named "byscore" at index 1 must not reroute ZRANGE
    // into its by-score LIMIT-clamp path — this is index form, and the
    // index-clamp applies normally.
    let Verdict::Relay(plan) = classify(&cmd(&["ZRANGE", "byscore", "0", "-1"]), &p) else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[1], b"byscore".to_vec());
    assert_eq!(plan.args[3], b"99".to_vec());
}

#[test]
fn layer_a_hscan_novalues_and_scan_type_walk_correctly() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // MATCH + NOVALUES walk fully without misparsing; no COUNT present.
    let Verdict::Relay(plan) = classify(&cmd(&["HSCAN", "h", "0", "MATCH", "x", "NOVALUES"]), &p)
    else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(
        plan.args,
        cmd(&["HSCAN", "h", "0", "MATCH", "x", "NOVALUES"])
    );

    // TYPE + COUNT walk fully; COUNT gets clamped.
    let Verdict::Relay(plan) = classify(&cmd(&["SCAN", "0", "TYPE", "string", "COUNT", "500"]), &p)
    else {
        panic!()
    };
    assert!(plan.clamped);
    assert_eq!(plan.args[5], b"100".to_vec());
}

#[test]
fn layer_a_unknown_option_token_stops_walk_untouched() {
    let p = Policy {
        deny_keys: &[],
        max_rows: 100,
        layer1_enforce: true,
    };
    // A bogus token before COUNT stops the walk entirely — the real COUNT
    // clause past it is never reached, and nothing is rewritten.
    let Verdict::Relay(plan) = classify(
        &cmd(&["XRANGE", "x", "-", "+", "BOGUS", "COUNT", "500"]),
        &p,
    ) else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(
        plan.args,
        cmd(&["XRANGE", "x", "-", "+", "BOGUS", "COUNT", "500"])
    );
}

#[test]
fn layer_a_disabled_when_max_rows_non_positive() {
    // max_rows <= 0 disables clamping (and positional refusal) entirely —
    // a defensive fallback since Settings validation elsewhere keeps
    // max_rows positive in practice.
    let p = Policy {
        deny_keys: &[],
        max_rows: 0,
        layer1_enforce: true,
    };
    let Verdict::Relay(plan) = classify(&cmd(&["LRANGE", "l", "0", "-1"]), &p) else {
        panic!()
    };
    assert!(!plan.clamped);
    assert_eq!(plan.args[3], b"-1".to_vec());
    let mut args = vec!["MGET".to_string()];
    args.extend((0..5).map(|i| format!("k{i}")));
    let args: Vec<Vec<u8>> = args.iter().map(|s| s.as_bytes().to_vec()).collect();
    assert!(matches!(classify(&args, &p), Verdict::Relay(_)));
}

// --- Reply-path masking (Task 13) ---
//
// Every `mask_element`/`mask_single` semantics bullet gets a unit test. Plans
// are built via `classify()` (never hand-assembled) so the reply shapes stay
// honest, mirroring the Task 9 precedent.

fn relay_plan(parts: &[&str]) -> RelayPlan {
    match classify(&cmd(parts), &pol(&[])) {
        Verdict::Relay(p) => p,
        v => panic!("expected Relay for {parts:?}, got {v:?}"),
    }
}

fn rules(list: &str) -> Vec<RedisMaskRule> {
    RedisMaskRule::parse_list(list).unwrap()
}

fn plans_for(rules: &[RedisMaskRule], plan: &RelayPlan) -> Vec<KeyMaskPlan> {
    plan.keys.iter().map(|k| plan_for_key(rules, k)).collect()
}

fn bulk(s: &str) -> V {
    V::Bulk(s.as_bytes().to_vec())
}

fn masked() -> V {
    V::Bulk(b"[MASKED]".to_vec())
}

/// Runs `mask_element` over a whole inner array, returning the rewritten
/// elements and the accumulated tally (the session's per-array loop).
fn run_elements(plan: &RelayPlan, kps: &[KeyMaskPlan], elems: Vec<V>) -> (Vec<V>, MaskTally) {
    let mut tally = MaskTally::new();
    let mut cursor = PairCursor::new();
    let out = elems
        .into_iter()
        .enumerate()
        .map(|(i, e)| mask_element(plan, kps, i as i64, e, &mut tally, &mut cursor))
        .collect();
    (out, tally)
}

#[test]
fn mask_values_whole_masks_every_element() {
    // Values + whole-value plan → mask every element.
    let plan = relay_plan(&["SMEMBERS", "log:1"]);
    let rs = rules("log:*:redact");
    let kps = plans_for(&rs, &plan);
    let (out, tally) = run_elements(&plan, &kps, vec![bulk("a"), bulk("b")]);
    assert_eq!(out, vec![masked(), masked()]);
    let audit = tally.into_audit().unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].column, "log:*"); // whole → key_glob label
    assert_eq!(audit[0].strategy, "redact");
    assert_eq!(audit[0].fields, 2);
}

#[test]
fn mask_values_withscores_masks_members_not_scores() {
    // withscores: even indexes = members masked, odd = scores untouched.
    let plan = relay_plan(&["ZRANGE", "z:1", "0", "-1", "WITHSCORES"]);
    assert!(plan.withscores);
    let rs = rules("z:*:redact");
    let kps = plans_for(&rs, &plan);
    let (out, tally) = run_elements(
        &plan,
        &kps,
        vec![bulk("m1"), bulk("10"), bulk("m2"), bulk("20")],
    );
    assert_eq!(out, vec![masked(), bulk("10"), masked(), bulk("20")]);
    let audit = tally.into_audit().unwrap();
    assert_eq!(audit[0].column, "z:*");
    assert_eq!(audit[0].fields, 2); // only the two members counted
}

#[test]
fn mask_positional_values_per_key_plan() {
    // PositionalValues (MGET): element i masked iff key_plans[i].whole set.
    let plan = relay_plan(&["MGET", "user:1", "user:2"]);
    let rs = rules("user:1:redact"); // matches only user:1
    let kps = plans_for(&rs, &plan);
    assert!(kps[0].whole.is_some());
    assert!(kps[1].is_empty());
    let (out, tally) = run_elements(&plan, &kps, vec![bulk("v1"), bulk("v2")]);
    assert_eq!(out, vec![masked(), bulk("v2")]);
    let audit = tally.into_audit().unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].column, "user:1");
    assert_eq!(audit[0].fields, 1);
}

#[test]
fn mask_positional_field_values_by_field() {
    // PositionalFieldValues (HMGET): element i masked iff field_strategy(fields[i]).
    let plan = relay_plan(&["HMGET", "user:42", "email", "name"]);
    let rs = rules("user:*.email:redact");
    let kps = plans_for(&rs, &plan);
    let (out, tally) = run_elements(&plan, &kps, vec![bulk("x@e.com"), bulk("Bob")]);
    assert_eq!(out, vec![masked(), bulk("Bob")]);
    let audit = tally.into_audit().unwrap();
    assert_eq!(audit[0].column, "user:*.email"); // field → key_glob.field label
    assert_eq!(audit[0].fields, 1);
}

#[test]
fn mask_positional_field_values_whole_masks_all() {
    // A whole-value plan on the key masks every HMGET position.
    let plan = relay_plan(&["HMGET", "user:42", "email", "name"]);
    let rs = rules("user:*:redact");
    let kps = plans_for(&rs, &plan);
    let (out, _tally) = run_elements(&plan, &kps, vec![bulk("x"), bulk("y")]);
    assert_eq!(out, vec![masked(), masked()]);
}

#[test]
fn mask_pairs_masks_exactly_the_matching_field_value() {
    // HGETALL {email:x, name:y} with rule user:*.email masks exactly x;
    // field names themselves are never masked.
    let plan = relay_plan(&["HGETALL", "user:42"]);
    let rs = rules("user:*.email:redact");
    let kps = plans_for(&rs, &plan);
    let (out, tally) = run_elements(
        &plan,
        &kps,
        vec![bulk("email"), bulk("x"), bulk("name"), bulk("y")],
    );
    assert_eq!(out, vec![bulk("email"), masked(), bulk("name"), bulk("y")]);
    let audit = tally.into_audit().unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].column, "user:*.email");
    assert_eq!(audit[0].fields, 1);
}

#[test]
fn mask_pairs_whole_masks_every_value_position() {
    // Whole-value plan on the key masks every value position (odd indexes),
    // never the field names (even indexes).
    let plan = relay_plan(&["HGETALL", "user:42"]);
    let rs = rules("user:*:redact");
    let kps = plans_for(&rs, &plan);
    let (out, tally) = run_elements(
        &plan,
        &kps,
        vec![bulk("email"), bulk("x"), bulk("name"), bulk("y")],
    );
    assert_eq!(out, vec![bulk("email"), masked(), bulk("name"), masked()]);
    let audit = tally.into_audit().unwrap();
    assert_eq!(audit[0].column, "user:*"); // whole → key_glob label
    assert_eq!(audit[0].fields, 2);
}

#[test]
fn mask_hashvalues_over_masks_on_any_field_rule() {
    // HVALS: ANY field rule (or whole rule) on the key ⇒ mask every element
    // (fail-closed over-mask, since HVALS returns values with no field names).
    let plan = relay_plan(&["HVALS", "user:42"]);
    let rs = rules("user:*.email:redact");
    let kps = plans_for(&rs, &plan);
    let (out, tally) = run_elements(&plan, &kps, vec![bulk("x"), bulk("y"), bulk("z")]);
    assert_eq!(out, vec![masked(), masked(), masked()]);
    let audit = tally.into_audit().unwrap();
    // The triggering field rule's label identifies why HVALS over-masked.
    assert_eq!(audit[0].column, "user:*.email");
    assert_eq!(audit[0].fields, 3);
}

#[test]
fn mask_scan_sscan_masks_members_under_whole() {
    // sscan inner → whole-value mask on the key masks members.
    let plan = relay_plan(&["SSCAN", "s:1", "0"]);
    let rs = rules("s:*:redact");
    let kps = plans_for(&rs, &plan);
    let (out, _tally) = run_elements(&plan, &kps, vec![bulk("a"), bulk("b")]);
    assert_eq!(out, vec![masked(), masked()]);
}

#[test]
fn mask_scan_hscan_uses_pairs_semantics() {
    // hscan inner → Pairs semantics (field,value): mask only the matching field.
    let plan = relay_plan(&["HSCAN", "user:42", "0"]);
    let rs = rules("user:*.email:redact");
    let kps = plans_for(&rs, &plan);
    let (out, _tally) = run_elements(
        &plan,
        &kps,
        vec![bulk("email"), bulk("x"), bulk("name"), bulk("y")],
    );
    assert_eq!(out, vec![bulk("email"), masked(), bulk("name"), bulk("y")]);
}

#[test]
fn mask_scan_zscan_masks_members_not_scores() {
    // zscan inner → member positions (even) masked under whole; scores kept.
    let plan = relay_plan(&["ZSCAN", "z:1", "0"]);
    let rs = rules("z:*:redact");
    let kps = plans_for(&rs, &plan);
    let (out, _tally) = run_elements(
        &plan,
        &kps,
        vec![bulk("m1"), bulk("10"), bulk("m2"), bulk("20")],
    );
    assert_eq!(out, vec![masked(), bulk("10"), masked(), bulk("20")]);
}

#[test]
fn mask_scan_plain_never_masks_keys() {
    // Plain scan inner elements are KEY NAMES, never masked — even when an
    // (artificial) whole plan is present.
    let plan = relay_plan(&["SCAN", "0"]);
    let kps = vec![KeyMaskPlan {
        whole: Some(MaskSpec {
            strategy: Strategy::Redact,
            label: "*".to_string(),
        }),
        fields: vec![],
    }];
    let (out, tally) = run_elements(&plan, &kps, vec![bulk("user:1"), bulk("user:2")]);
    assert_eq!(out, vec![bulk("user:1"), bulk("user:2")]);
    assert!(tally.into_audit().is_none());
}

#[test]
fn mask_single_value_whole() {
    // GET with a whole-value plan masks the value.
    let plan = relay_plan(&["GET", "user:42"]);
    let rs = rules("user:*:redact");
    let kp = plans_for(&rs, &plan).remove(0);
    let mut tally = MaskTally::new();
    assert_eq!(
        mask_single(&plan, &kp, bulk("secret"), &mut tally),
        masked()
    );
    let audit = tally.into_audit().unwrap();
    assert_eq!(audit[0].column, "user:*");
    assert_eq!(audit[0].fields, 1);

    // No matching rule → unchanged, empty tally.
    let rs = rules("other:*:redact");
    let kp = plans_for(&rs, &plan).remove(0);
    let mut tally = MaskTally::new();
    assert_eq!(
        mask_single(&plan, &kp, bulk("secret"), &mut tally),
        bulk("secret")
    );
    assert!(tally.into_audit().is_none());
}

#[test]
fn mask_single_value_null_not_counted() {
    // GET on a missing key → NullBulk; nothing is masked, tally stays empty.
    let plan = relay_plan(&["GET", "user:42"]);
    let rs = rules("user:*:redact");
    let kp = plans_for(&rs, &plan).remove(0);
    let mut tally = MaskTally::new();
    assert_eq!(
        mask_single(&plan, &kp, V::NullBulk, &mut tally),
        V::NullBulk
    );
    assert!(tally.into_audit().is_none());
}

#[test]
fn mask_single_field_value() {
    // HGET user:42 email with a field rule masks the value (label key.field).
    let plan = relay_plan(&["HGET", "user:42", "email"]);
    let rs = rules("user:*.email:redact");
    let kp = plans_for(&rs, &plan).remove(0);
    let mut tally = MaskTally::new();
    assert_eq!(
        mask_single(&plan, &kp, bulk("x@e.com"), &mut tally),
        masked()
    );
    assert_eq!(tally.into_audit().unwrap()[0].column, "user:*.email");

    // HGET of a non-matching field → unchanged.
    let plan = relay_plan(&["HGET", "user:42", "name"]);
    let kp = plans_for(&rs, &plan).remove(0);
    let mut tally = MaskTally::new();
    assert_eq!(
        mask_single(&plan, &kp, bulk("Bob"), &mut tally),
        bulk("Bob")
    );
    assert!(tally.into_audit().is_none());

    // A whole-value plan on the key masks HGET too (label key).
    let plan = relay_plan(&["HGET", "user:42", "name"]);
    let rs = rules("user:*:redact");
    let kp = plans_for(&rs, &plan).remove(0);
    let mut tally = MaskTally::new();
    assert_eq!(mask_single(&plan, &kp, bulk("Bob"), &mut tally), masked());
    assert_eq!(tally.into_audit().unwrap()[0].column, "user:*");
}

#[test]
fn mask_element_empty_plans_returns_element_unchanged() {
    // The fast-path invariant: with empty plans, every shape returns the
    // element verbatim and tallies nothing.
    for parts in [
        vec!["SMEMBERS", "k"],
        vec!["MGET", "a", "b"],
        vec!["HMGET", "k", "f1", "f2"],
        vec!["HGETALL", "k"],
        vec!["HVALS", "k"],
        vec!["SSCAN", "k", "0"],
        vec!["HSCAN", "k", "0"],
        vec!["ZSCAN", "k", "0"],
    ] {
        let plan = relay_plan(&parts);
        let kps = plans_for(&[], &plan);
        let (out, tally) = run_elements(&plan, &kps, vec![bulk("a"), bulk("b")]);
        assert_eq!(out, vec![bulk("a"), bulk("b")], "{parts:?}");
        assert!(tally.into_audit().is_none(), "{parts:?}");
    }
}

#[test]
fn mask_tally_accumulates_and_into_audit() {
    let mut tally = MaskTally::new();
    tally.bump("user:1.email", Strategy::Redact);
    tally.bump("user:1.email", Strategy::Redact);
    tally.bump("user:2", Strategy::Hash);
    let audit = tally.into_audit().unwrap();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].column, "user:1.email");
    assert_eq!(audit[0].strategy, "redact");
    assert_eq!(audit[0].fields, 2);
    assert_eq!(audit[1].column, "user:2");
    assert_eq!(audit[1].strategy, "hash");
    assert_eq!(audit[1].fields, 1);
    // Empty tally → None.
    assert!(MaskTally::new().into_audit().is_none());
}
