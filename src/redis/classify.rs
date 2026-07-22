//! Command allowlist + per-command key-position specs + deny-key glob
//! matching + Layer A request clamps. Layer A clamps (`RelayPlan::clamped`)
//! are not implemented yet (a later task adds them) — every accepted
//! command reports `clamped: false` for now.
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
    /// Possibly Layer A-rewritten request args (a later task); identical to
    /// the input for now.
    pub args: Vec<Vec<u8>>,
    /// Canonical lowercase command name; subcommand families are joined
    /// with a space (`"memory usage"`).
    pub name: String,
    pub keys: Vec<Vec<u8>>,
    /// HGET/HMGET requested fields.
    pub fields: Vec<Vec<u8>>,
    pub shape: ReplyShape,
    pub withscores: bool,
    /// Layer A rewrote something (a later task). Always `false` for now.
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

    // Step 9: relay.
    Verdict::Relay(RelayPlan {
        args: args.to_vec(),
        name,
        keys,
        fields,
        shape: cmd.shape,
        withscores,
        clamped: false,
    })
}
