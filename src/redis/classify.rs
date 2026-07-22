//! Command allowlist + per-command key-position specs + deny-key glob
//! matching + Layer A request clamps. Layer A rewrites range/COUNT-bearing
//! requests down to `Policy::max_rows` *before* relaying — e.g. `LRANGE k 0
//! -1` becomes `LRANGE k 0 99` under a 100-row cap — so the upstream never
//! streams more than the cap allows in the first place. Layer B (the
//! per-command reply truncation elsewhere) still exists for shapes Layer A
//! can't pre-clamp (an absent `LIMIT`/`COUNT` clause defaults server-side)
//! or chooses not to (a handful of commands whose replies map
//! element-for-element to their request args — MGET/HMGET/SMISMEMBER/
//! ZMSCORE — are refused outright above the cap instead of truncated, since
//! truncating them would desync the positional mapping).
//!
//! `classify` never contacts the upstream: it inspects the client's raw
//! request array and returns a `Verdict` — `Relay` (forward, carrying the
//! keys/shape metadata later tasks need for masking and row-cap
//! accounting), `Refuse` (a reason string the session turns into
//! `-NOPERM dbshield: {reason}`), or one of the proxy-terminated connection
//! verbs (`Hello`/`Auth`/`Reset`/`Quit`) the session answers itself without
//! ever forwarding upstream.
//!
//! This is an allowlist: any command not explicitly matched — by name in
//! `COMMANDS`, or by one of the subcommand families handled ahead of the
//! table — fails closed via `Refuse`.

use crate::redis::masks::glob_match;

/// Shape of a relayed command's reply, used by later tasks (masking, row
/// caps) to know how to walk the RESP value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyShape {
    /// Metadata/scalars: relay raw, no cap, no mask (PING, TTL, INFO,
    /// COMMAND, …).
    Opaque,
    /// One value of `keys[0]`: GET, GETRANGE, LINDEX.
    Value,
    /// Element array of `keys[0]`: LRANGE, SMEMBERS, ZRANGE… (`withscores`
    /// ⇒ stride 2).
    Values,
    /// MGET: element i ↔ `keys[i]`.
    PositionalValues,
    /// HGET: value of `fields[0]`.
    FieldValue,
    /// HMGET: element i ↔ `fields[i]`.
    PositionalFieldValues,
    /// HGETALL: flat field,value pairs.
    Pairs,
    /// HVALS: values only (over-mask if any field rule matches the key).
    HashValues,
    /// SCAN/SSCAN/HSCAN/ZSCAN: `[cursor, inner]`.
    Scan,
}

/// A classified, relay-ready command.
#[derive(Debug, Clone)]
pub struct RelayPlan {
    /// Possibly Layer A-rewritten request args (see `apply_layer_a`);
    /// identical to the input unless `clamped` is `true`.
    pub args: Vec<Vec<u8>>,
    /// Canonical lowercase command name; subcommand families are joined
    /// with a space (`"memory usage"`).
    pub name: String,
    pub keys: Vec<Vec<u8>>,
    /// HGET/HMGET requested fields.
    pub fields: Vec<Vec<u8>>,
    pub shape: ReplyShape,
    pub withscores: bool,
    /// Layer A rewrote a range/COUNT clause down to the row cap.
    pub clamped: bool,
}

/// The result of classifying one client request.
#[derive(Debug)]
pub enum Verdict {
    Relay(RelayPlan),
    /// The session sends `-NOPERM dbshield: {reason}`.
    Refuse(String),
    Hello {
        protover: Option<i64>,
    },
    Auth,
    Reset,
    Quit,
}

/// Per-session policy inputs to `classify`.
pub struct Policy<'a> {
    pub deny_keys: &'a [String],
    /// The row cap Layer A clamps ranges/COUNT clauses to and Layer B
    /// truncates replies to. Settings validation keeps this positive in
    /// practice (see `config.rs`); `<= 0` is treated as "no clamping
    /// possible" here (deny-by-default would refuse everything instead, but
    /// that's a bigger policy change than this defensive fallback — Layer B
    /// still caps the reply regardless).
    pub max_rows: i64,
    /// `false` relays every command best-effort (shape `Opaque`, no keys)
    /// so the integration suite can prove layer 2 alone stops writes.
    pub layer1_enforce: bool,
}

/// Where (if anywhere) a command's key argument(s) live in its request
/// array. Only the variants the allowlist actually needs.
#[derive(Debug, Clone, Copy)]
enum KeySpec {
    /// No key argument (PING, SCAN, COMMAND, …).
    NoKeys,
    /// A single key at a fixed position.
    Single(usize),
    /// Every remaining arg from this position onward is a key (MGET,
    /// EXISTS).
    AllFrom(usize),
}

struct CommandSpec {
    name: &'static str,
    min_args: usize,
    keys: KeySpec,
    shape: ReplyShape,
}

const fn spec(
    name: &'static str,
    min_args: usize,
    keys: KeySpec,
    shape: ReplyShape,
) -> CommandSpec {
    CommandSpec {
        name,
        min_args,
        keys,
        shape,
    }
}

use KeySpec::{AllFrom, NoKeys, Single};
use ReplyShape::{
    FieldValue, HashValues, Opaque, Pairs, PositionalFieldValues, PositionalValues, Scan, Value,
    Values,
};

/// The read-only command allowlist. `min_args` counts the command name
/// itself, so `GET key` has `min_args: 2`.
const COMMANDS: &[CommandSpec] = &[
    // strings/keys
    spec("get", 2, Single(1), Value),
    spec("mget", 2, AllFrom(1), PositionalValues),
    spec("strlen", 2, Single(1), Opaque),
    spec("getrange", 4, Single(1), Value),
    spec("exists", 2, AllFrom(1), Opaque),
    spec("type", 2, Single(1), Opaque),
    spec("ttl", 2, Single(1), Opaque),
    spec("pttl", 2, Single(1), Opaque),
    spec("expiretime", 2, Single(1), Opaque),
    spec("pexpiretime", 2, Single(1), Opaque),
    // hashes
    spec("hget", 3, Single(1), FieldValue),
    spec("hmget", 3, Single(1), PositionalFieldValues),
    spec("hgetall", 2, Single(1), Pairs),
    spec("hkeys", 2, Single(1), Opaque),
    spec("hvals", 2, Single(1), HashValues),
    spec("hlen", 2, Single(1), Opaque),
    spec("hexists", 3, Single(1), Opaque),
    spec("hstrlen", 3, Single(1), Opaque),
    spec("hscan", 3, Single(1), Scan),
    // lists
    spec("lrange", 4, Single(1), Values),
    spec("llen", 2, Single(1), Opaque),
    spec("lindex", 3, Single(1), Value),
    spec("lpos", 3, Single(1), Opaque),
    // sets
    spec("smembers", 2, Single(1), Values),
    spec("scard", 2, Single(1), Opaque),
    spec("sismember", 3, Single(1), Opaque),
    spec("smismember", 3, Single(1), Opaque),
    spec("sscan", 3, Single(1), Scan),
    // sorted sets
    spec("zrange", 4, Single(1), Values),
    spec("zrangebyscore", 4, Single(1), Values),
    spec("zrangebylex", 4, Single(1), Values),
    spec("zrevrange", 4, Single(1), Values),
    spec("zscore", 3, Single(1), Opaque),
    spec("zmscore", 3, Single(1), Opaque),
    spec("zcard", 2, Single(1), Opaque),
    spec("zcount", 4, Single(1), Opaque),
    spec("zrank", 3, Single(1), Opaque),
    spec("zrevrank", 3, Single(1), Opaque),
    spec("zscan", 3, Single(1), Scan),
    // streams / bitmaps
    spec("xrange", 4, Single(1), Values),
    spec("xrevrange", 4, Single(1), Values),
    spec("xlen", 2, Single(1), Opaque),
    spec("bitcount", 2, Single(1), Opaque),
    spec("getbit", 3, Single(1), Opaque),
    spec("bitpos", 3, Single(1), Opaque),
    // discovery + metadata
    spec("scan", 2, NoKeys, Scan),
    spec("ping", 1, NoKeys, Opaque),
    spec("echo", 2, NoKeys, Opaque),
    spec("select", 2, NoKeys, Opaque),
    spec("dbsize", 1, NoKeys, Opaque),
    spec("info", 1, NoKeys, Opaque),
    spec("time", 1, NoKeys, Opaque),
];

/// Commands notable enough to deserve a specific, policy-relevant reason
/// instead of the generic "not allowed" message. Checked only after a
/// `COMMANDS` miss, before falling back to the generic message.
const DENIED_WITH_REASON: &[(&str, &str)] = &[
    (
        "keys",
        "KEYS scans and returns the entire keyspace; use SCAN instead",
    ),
    (
        "sort",
        "SORT can dereference arbitrary keys via BY/GET patterns, bypassing deny-keys policy",
    ),
    (
        "sort_ro",
        "SORT_RO can dereference arbitrary keys via BY/GET patterns, bypassing deny-keys policy",
    ),
    (
        "dump",
        "DUMP returns an opaque serialization that bypasses masking",
    ),
    (
        "randomkey",
        "RANDOMKEY discloses a key via uncontrolled random sampling",
    ),
    (
        "srandmember",
        "SRANDMEMBER discloses members via uncontrolled random sampling",
    ),
    (
        "zrandmember",
        "ZRANDMEMBER discloses members via uncontrolled random sampling",
    ),
    (
        "hrandfield",
        "HRANDFIELD discloses fields via uncontrolled random sampling",
    ),
    (
        "xread",
        "XREAD can block waiting for new entries; use XRANGE instead",
    ),
    ("eval", "scripting is not allowed"),
    ("evalsha", "scripting is not allowed"),
    ("eval_ro", "scripting is not allowed"),
    ("evalsha_ro", "scripting is not allowed"),
    ("fcall", "scripting is not allowed"),
    ("fcall_ro", "scripting is not allowed"),
    ("script", "scripting is not allowed"),
    ("function", "scripting is not allowed"),
    ("multi", "transactions are not supported by this proxy"),
    ("exec", "transactions are not supported by this proxy"),
    ("watch", "transactions are not supported by this proxy"),
    ("discard", "transactions are not supported by this proxy"),
    ("subscribe", "pub/sub is not allowed"),
    ("unsubscribe", "pub/sub is not allowed"),
    ("psubscribe", "pub/sub is not allowed"),
    ("punsubscribe", "pub/sub is not allowed"),
    ("publish", "pub/sub is not allowed"),
    ("spublish", "pub/sub is not allowed"),
    ("ssubscribe", "pub/sub is not allowed"),
    ("sunsubscribe", "pub/sub is not allowed"),
    ("object", "introspection/admin commands are not allowed"),
    ("debug", "introspection/admin commands are not allowed"),
    ("monitor", "introspection/admin commands are not allowed"),
    ("config", "introspection/admin commands are not allowed"),
    ("acl", "introspection/admin commands are not allowed"),
    ("wait", "replication/admin commands are not allowed"),
    ("failover", "replication/admin commands are not allowed"),
    ("replicaof", "replication/admin commands are not allowed"),
    ("slaveof", "replication/admin commands are not allowed"),
    (
        "touch",
        "TOUCH mutates key access time; not allowed by a read-only proxy",
    ),
    (
        "getex",
        "GETEX can mutate key expiry; not allowed by a read-only proxy",
    ),
    (
        "getdel",
        "GETDEL deletes the key; not allowed by a read-only proxy",
    ),
    (
        "flushall",
        "FLUSHALL destroys all data; not allowed by a read-only proxy",
    ),
    (
        "flushdb",
        "FLUSHDB destroys all data; not allowed by a read-only proxy",
    ),
];

/// ZRANGE-family commands: a trailing `WITHSCORES` flag changes reply
/// stride from 1 to 2.
const WITHSCORES_FAMILY: &[&str] = &["zrange", "zrangebyscore", "zrangebylex", "zrevrange"];

fn extract_keys(args: &[Vec<u8>], keys: KeySpec) -> Vec<Vec<u8>> {
    match keys {
        KeySpec::NoKeys => Vec::new(),
        KeySpec::Single(i) => args.get(i).cloned().into_iter().collect(),
        KeySpec::AllFrom(i) => args.get(i..).map(<[Vec<u8>]>::to_vec).unwrap_or_default(),
    }
}

fn deny_key_reason(deny_keys: &[String], keys: &[Vec<u8>]) -> Option<String> {
    for key in keys {
        if deny_keys
            .iter()
            .any(|glob| glob_match(glob.as_bytes(), key))
        {
            return Some(format!(
                "key '{}' is denied by policy",
                String::from_utf8_lossy(key)
            ));
        }
    }
    None
}

/// Lowercased ASCII subcommand token at `args[1]`, if present and valid
/// UTF-8. A non-UTF8 subcommand is treated as absent (falls through to the
/// "requires/disallowed subcommand" refusal paths, never to a match).
fn subcommand(args: &[Vec<u8>]) -> Option<String> {
    args.get(1)
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_ascii_lowercase)
}

fn relay_opaque(args: &[Vec<u8>], name: impl Into<String>, keys: Vec<Vec<u8>>) -> Verdict {
    Verdict::Relay(RelayPlan {
        args: args.to_vec(),
        name: name.into(),
        keys,
        fields: Vec::new(),
        shape: Opaque,
        withscores: false,
        clamped: false,
    })
}

/// `MEMORY USAGE key` only; any other subcommand refuses. Runs deny-keys
/// check before relaying to catch denials that the main path would block.
fn classify_memory(args: &[Vec<u8>], policy: &Policy) -> Verdict {
    match subcommand(args) {
        Some(sub) if sub == "usage" => match args.get(2) {
            Some(key) => {
                // Check deny-keys before returning relay.
                if let Some(reason) = deny_key_reason(policy.deny_keys, std::slice::from_ref(key)) {
                    return Verdict::Refuse(reason);
                }
                relay_opaque(args, "memory usage", vec![key.clone()])
            }
            None => Verdict::Refuse("'memory usage' requires a key argument".to_string()),
        },
        Some(sub) => Verdict::Refuse(format!("'memory {sub}' is not allowed (read-only proxy)")),
        None => Verdict::Refuse("'memory' requires a subcommand".to_string()),
    }
}

/// Bare `COMMAND`, or `COMMAND DOCS|INFO|COUNT|LIST`; any other subcommand
/// (e.g. `GETKEYS`) refuses.
fn classify_command(args: &[Vec<u8>]) -> Verdict {
    match subcommand(args) {
        None => relay_opaque(args, "command", Vec::new()),
        Some(sub) if matches!(sub.as_str(), "docs" | "info" | "count" | "list") => {
            relay_opaque(args, format!("command {sub}"), Vec::new())
        }
        Some(sub) => Verdict::Refuse(format!("'command {sub}' is not allowed (read-only proxy)")),
    }
}

/// `CLIENT SETNAME|GETNAME|SETINFO`; any other subcommand (e.g. `LIST`,
/// `KILL`) or a bare `CLIENT` refuses.
fn classify_client(args: &[Vec<u8>]) -> Verdict {
    match subcommand(args) {
        Some(sub) if matches!(sub.as_str(), "setname" | "getname" | "setinfo") => {
            relay_opaque(args, format!("client {sub}"), Vec::new())
        }
        Some(sub) => Verdict::Refuse(format!("'client {sub}' is not allowed (read-only proxy)")),
        None => Verdict::Refuse("'client' requires a subcommand".to_string()),
    }
}

/// Parses a decimal i64 out of a raw RESP bulk-string argument. Non-UTF8 or
/// non-numeric input returns `None` rather than panicking; callers leave the
/// argument untouched in that case (upstream rejects it; Layer B still caps
/// the reply).
fn parse_i64(arg: &[u8]) -> Option<i64> {
    std::str::from_utf8(arg).ok()?.parse::<i64>().ok()
}

/// LRANGE/ZREVRANGE and ZRANGE's index form: `args[2]`/`args[3]` are the
/// `start`/`stop` indices. Clamps an open-ended or over-cap `stop` down so
/// the reply can never exceed `max_rows` elements. Two windows:
///   - `start >= 0` or mixed-sign: the window floor is `max(start, 0)`; an
///     open-ended (`stop < 0`) or over-cap window gets
///     `stop = max(start, 0) + max_rows - 1`.
///   - both negative (a tail window, e.g. `LRANGE -50 -1`): clamped only
///     when the window itself (`stop - start + 1`) exceeds `max_rows`, to
///     `stop = start + max_rows - 1` — rewriting the floor here would change
///     which end of the list is windowed, which `max(start, 0)` cannot do
///     for an all-negative pair.
///
/// Unparseable `start`/`stop` are left untouched (upstream rejects; Layer B
/// still caps). Returns whether a rewrite happened.
fn clamp_index_range(args: &mut [Vec<u8>], max_rows: i64) -> bool {
    if max_rows <= 0 || args.len() < 4 {
        return false;
    }
    let (Some(start), Some(stop)) = (parse_i64(&args[2]), parse_i64(&args[3])) else {
        return false;
    };
    let new_stop = if start < 0 && stop < 0 {
        (stop.saturating_sub(start).saturating_add(1) > max_rows)
            .then(|| start.saturating_add(max_rows).saturating_sub(1))
    } else {
        let floor = start.max(0);
        (stop < 0 || stop.saturating_sub(floor).saturating_add(1) > max_rows)
            .then(|| floor.saturating_add(max_rows).saturating_sub(1))
    };
    match new_stop {
        Some(new_stop) => {
            args[3] = new_stop.to_string().into_bytes();
            true
        }
        None => false,
    }
}

/// True when a `ZRANGE` call's trailing options (from index 4 onward, past
/// `cmd key start stop`) contain `BYSCORE` or `BYLEX` — i.e. it's being used
/// in its range-by-score/lex form rather than its index form, and so must be
/// clamped via its `LIMIT` clause (`clamp_limit_count`), not by index
/// (`clamp_index_range`).
fn zrange_is_byscore_or_bylex(args: &[Vec<u8>]) -> bool {
    args.get(4..)
        .into_iter()
        .flatten()
        .any(|a| a.eq_ignore_ascii_case(b"BYSCORE") || a.eq_ignore_ascii_case(b"BYLEX"))
}

/// `ZRANGEBYSCORE`/`ZRANGEBYLEX`/`ZRANGE ... BYSCORE|BYLEX`'s trailing
/// `LIMIT offset count` clause. A present clause with `count` over-cap or
/// `-1` (Redis's "unbounded" sentinel) is rewritten to `max_rows`; an absent
/// clause is left alone (Layer B truncates the reply instead). Returns
/// whether a rewrite happened.
fn clamp_limit_count(args: &mut [Vec<u8>], max_rows: i64) -> bool {
    if max_rows <= 0 {
        return false;
    }
    let Some(limit_idx) = args.iter().position(|a| a.eq_ignore_ascii_case(b"LIMIT")) else {
        return false;
    };
    let count_idx = limit_idx + 2;
    let Some(count) = args.get(count_idx).and_then(|a| parse_i64(a)) else {
        return false;
    };
    if count == -1 || count > max_rows {
        args[count_idx] = max_rows.to_string().into_bytes();
        true
    } else {
        false
    }
}

/// A `token COUNT_VALUE` clause (`XRANGE`/`XREVRANGE`'s `COUNT n`, or the
/// SCAN family's `COUNT n`): clamps `COUNT_VALUE` down to `max_rows` when
/// it's over-cap, or also when it's `-1` if `treat_neg_one_as_unbounded`
/// (true for XRANGE/XREVRANGE, whose `COUNT` accepts no such sentinel in
/// practice but is treated identically to the LIMIT clause for symmetry;
/// false for SCAN-family COUNT, which is a page-size hint with no unbounded
/// form — the brief only calls for clamping values that are actually
/// over-cap there). An absent clause is left alone. Returns whether a
/// rewrite happened.
fn clamp_count_token(
    args: &mut [Vec<u8>],
    token: &[u8],
    max_rows: i64,
    treat_neg_one_as_unbounded: bool,
) -> bool {
    if max_rows <= 0 {
        return false;
    }
    let Some(token_idx) = args.iter().position(|a| a.eq_ignore_ascii_case(token)) else {
        return false;
    };
    let count_idx = token_idx + 1;
    let Some(count) = args.get(count_idx).and_then(|a| parse_i64(a)) else {
        return false;
    };
    if count > max_rows || (treat_neg_one_as_unbounded && count == -1) {
        args[count_idx] = max_rows.to_string().into_bytes();
        true
    } else {
        false
    }
}

/// Layer A request clamps: rewrites the handful of range/COUNT-bearing
/// commands whose over-cap requests can be safely pre-clamped before
/// relaying. Every other command (including ones Layer A only partially
/// covers, like an absent LIMIT/COUNT clause) passes through unclamped —
/// Layer B still truncates their reply. `max_rows <= 0` disables clamping
/// entirely (see `Policy::max_rows` doc). Returns the (possibly rewritten)
/// args and whether a rewrite happened.
fn apply_layer_a(name: &str, args: &[Vec<u8>], max_rows: i64) -> (Vec<Vec<u8>>, bool) {
    let mut args = args.to_vec();
    let clamped = match name {
        "lrange" | "zrevrange" => clamp_index_range(&mut args, max_rows),
        "zrange" => {
            if zrange_is_byscore_or_bylex(&args) {
                clamp_limit_count(&mut args, max_rows)
            } else {
                clamp_index_range(&mut args, max_rows)
            }
        }
        "zrangebyscore" | "zrangebylex" => clamp_limit_count(&mut args, max_rows),
        "xrange" | "xrevrange" => clamp_count_token(&mut args, b"COUNT", max_rows, true),
        "scan" | "sscan" | "hscan" | "zscan" => {
            clamp_count_token(&mut args, b"COUNT", max_rows, false)
        }
        _ => false,
    };
    (args, clamped)
}

/// Positional-reply commands (MGET/HMGET/SMISMEMBER/ZMSCORE) map each reply
/// element to a request arg 1:1; truncating the reply would desync that
/// mapping, so an over-cap request is refused outright instead of clamped
/// or truncated. `max_rows <= 0` disables the check (see `Policy::max_rows`
/// doc) — Layer B has no truncation story for these shapes either way.
fn positional_overcap_reason(
    name: &str,
    args: &[Vec<u8>],
    keys: &[Vec<u8>],
    fields: &[Vec<u8>],
    max_rows: i64,
) -> Option<String> {
    if max_rows <= 0 {
        return None;
    }
    let count = match name {
        "mget" => keys.len(),
        "hmget" => fields.len(),
        // key at args[1], members from args[2..].
        "smismember" | "zmscore" => args.len().saturating_sub(2),
        _ => return None,
    };
    (count as i64 > max_rows).then(|| {
        format!(
            "'{name}' requests {count} elements, which exceeds the row cap; \
             request fewer keys"
        )
    })
}

/// Classifies one client request into a `Verdict`. Never touches the
/// upstream. See the module doc for the allow/deny model.
pub fn classify(args: &[Vec<u8>], policy: &Policy) -> Verdict {
    // Step 1: empty args or a non-UTF8/empty command name fail closed.
    let name = match args.first() {
        Some(first) => match std::str::from_utf8(first) {
            Ok(s) if !s.is_empty() => s.to_ascii_lowercase(),
            _ => return Verdict::Refuse("malformed command".to_string()),
        },
        None => return Verdict::Refuse("malformed command".to_string()),
    };

    // Step 2: proxy-terminated connection verbs — answered by the session,
    // never relayed, regardless of policy.
    match name.as_str() {
        "auth" => return Verdict::Auth,
        "hello" => {
            let protover = match args.get(1) {
                None => None,
                Some(v) => match std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    Some(p) => Some(p),
                    None => return Verdict::Refuse("malformed HELLO protover".to_string()),
                },
            };
            return Verdict::Hello { protover };
        }
        "reset" => return Verdict::Reset,
        "quit" => return Verdict::Quit,
        _ => {}
    }

    // Step 3: subcommand families, validated before the flat table and
    // before the layer1_enforce bypass (their subcommand gating is not part
    // of the write-vs-read allowlist that flag toggles).
    match name.as_str() {
        "memory" => return classify_memory(args, policy),
        "command" => return classify_command(args),
        "client" => return classify_client(args),
        _ => {}
    }

    // Step 4: layer 1 disabled — relay everything best-effort so the
    // integration suite can prove layer 2 alone stops writes.
    if !policy.layer1_enforce {
        return relay_opaque(args, name, Vec::new());
    }

    // Step 5: allowlist table lookup; a miss falls through to the specific
    // deny-reason table, then the generic "not allowed" message.
    let cmd = match COMMANDS.iter().find(|c| c.name == name) {
        Some(cmd) => cmd,
        None => {
            if let Some((_, reason)) = DENIED_WITH_REASON.iter().find(|(n, _)| *n == name) {
                return Verdict::Refuse(reason.to_string());
            }
            return Verdict::Refuse(format!("command '{name}' is not allowed (read-only proxy)"));
        }
    };

    // Step 6: arity.
    if args.len() < cmd.min_args {
        return Verdict::Refuse(format!(
            "'{name}' requires at least {} argument(s)",
            cmd.min_args - 1
        ));
    }

    // Step 7: keys, fields (HGET/HMGET), withscores (ZRANGE family).
    let keys = extract_keys(args, cmd.keys);
    let fields = match name.as_str() {
        "hget" | "hmget" => args[2..].to_vec(),
        _ => Vec::new(),
    };
    // WITHSCORES-family commands have key at index 1, options start at index 4
    // (indices: 0=cmd, 1=key, 2=start, 3=stop, 4..=options). Scan from index 4
    // to avoid matching the key if it's literally named "withscores".
    let withscores = WITHSCORES_FAMILY.contains(&name.as_str())
        && args[4..]
            .iter()
            .any(|a| a.eq_ignore_ascii_case(b"withscores"));

    // Step 8: deny-keys — any extracted key matching any glob refuses.
    if let Some(reason) = deny_key_reason(policy.deny_keys, &keys) {
        return Verdict::Refuse(reason);
    }

    // Step 9: Layer A positional over-cap refusal — MGET/HMGET/SMISMEMBER/
    // ZMSCORE replies map element-for-element to the request and can never
    // be truncated, so an over-cap request is refused rather than relayed.
    if let Some(reason) = positional_overcap_reason(&name, args, &keys, &fields, policy.max_rows) {
        return Verdict::Refuse(reason);
    }

    // Step 10: Layer A range/COUNT clamp, then relay.
    let (args, clamped) = apply_layer_a(&name, args, policy.max_rows);
    Verdict::Relay(RelayPlan {
        args,
        name,
        keys,
        fields,
        shape: cmd.shape,
        withscores,
        clamped,
    })
}
