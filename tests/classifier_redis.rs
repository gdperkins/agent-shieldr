//! Redis engine classifier tests: glob matching, mask-rule parsing,
//! per-key mask-plan resolution, and command classification (allowlist,
//! key specs, deny-keys, proxy-terminated verbs).

use dbshield::masking::Strategy;
use dbshield::redis::classify::{classify, Policy, ReplyShape, Verdict};
use dbshield::redis::masks::{glob_match, plan_for_key, RedisMaskRule};
use dbshield::redis::proxy::session::{Admit, ScanRegistry};
use dbshield::redis::reply::{filter_scan_keys, rebuild_scan_reply, split_scan_reply};
use dbshield::redis::wire::RespValue as V;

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
