//! CLI flags, TOML config file, profiles, and precedence resolution.
//!
//! Precedence: CLI flags > profile values > built-in defaults.
//! `${ENV_VAR}` interpolation is supported in `upstream` so credentials can
//! live in the environment.

use crate::broker::config::BrokerFileConfig;
use crate::errors::AgentShieldrError;
use crate::masking::MaskRule;
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "agent-shieldr",
    version,
    about = "Read-only PostgreSQL proxy for AI coding agents",
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Default subcommand: `agent-shieldr <UPSTREAM_URL> [flags]` == `agent-shieldr run …`
    #[command(flatten)]
    pub run: RunArgs,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Start the proxy (default subcommand)
    Run(RunArgs),
    /// Pretty-print / follow the audit log
    Log(LogArgs),
    /// Connectivity + catalog snapshot test against the upstream
    Check(CheckArgs),
    /// Write a commented agent-shieldr.toml template
    Init(InitArgs),
    /// Run or manage the HTTP secret broker
    Broker(BrokerArgs),
}

#[derive(Args, Debug, Default, Clone)]
pub struct RunArgs {
    /// Upstream connection string, e.g. postgres://user:pass@host:5432/db?sslmode=require
    pub upstream: Option<String>,

    /// Named profile from the config file
    #[arg(long)]
    pub profile: Option<String>,

    /// Listen address for the agent-facing side
    #[arg(long)]
    pub listen: Option<String>,

    /// Allow binding to a non-loopback address (DANGEROUS: client side is plaintext + trust auth)
    #[arg(long)]
    pub allow_remote: bool,

    /// Enforce read-only (default true; v1 always enforces regardless)
    #[arg(long, overrides_with = "no_readonly")]
    pub readonly: bool,

    /// Reserved: only downgrades layer-1 warnings; v1 still enforces read-only
    #[arg(long = "no-readonly")]
    pub no_readonly: bool,

    /// Mask rules: `table.column`, `schema.table.column`, `*.column`,
    /// each optionally `:null|redact|partial|email|hash` (default redact)
    #[arg(long = "mask", value_name = "rule[,rule...]")]
    pub mask: Vec<String>,

    /// Reject any statement referencing these relations
    #[arg(long = "deny-table", value_name = "name[,name...]")]
    pub deny_table: Vec<String>,

    /// Max rows per statement (LIMIT injection + runtime cap)
    #[arg(long)]
    pub max_rows: Option<i64>,

    /// Upstream statement_timeout, e.g. 15s, 500ms, 2m
    #[arg(long)]
    pub timeout: Option<String>,

    /// Audit log path (default ./agent-shieldr-YYYY-MM-DD.jsonl)
    #[arg(long)]
    pub audit: Option<PathBuf>,

    /// Config file path (default ./agent-shieldr.toml, then ~/.config/agent-shieldr/config.toml)
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Allow `COPY ... TO STDOUT` (inner query still classified, rows capped)
    #[arg(long)]
    pub allow_copy_to: bool,

    /// Override the broker listen address (co-launch with the DB proxy).
    #[arg(long = "broker-listen")]
    pub broker_listen: Option<String>,
}

#[derive(Args, Debug)]
pub struct LogArgs {
    /// Follow the file, printing new events as they arrive
    #[arg(long)]
    pub tail: bool,

    /// Audit file to read (default: today's ./agent-shieldr-YYYY-MM-DD.jsonl)
    #[arg(long)]
    pub file: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct CheckArgs {
    /// Upstream connection string
    pub upstream: String,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Where to write the template (default ./agent-shieldr.toml)
    #[arg(long, default_value = "agent-shieldr.toml")]
    pub path: PathBuf,
}

#[derive(Args, Debug)]
pub struct BrokerArgs {
    #[command(subcommand)]
    pub action: Option<BrokerAction>,

    /// Config file path (default ./agent-shieldr.toml, then ~/.config/agent-shieldr/config.toml)
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Named profile whose [broker] section to use
    #[arg(long)]
    pub profile: Option<String>,

    /// Override the broker listen address
    #[arg(long = "broker-listen")]
    pub listen: Option<String>,

    /// Allow binding a non-loopback broker address (DANGEROUS: plaintext agent side)
    #[arg(long)]
    pub allow_remote: bool,

    /// Audit log path (default ./agent-shieldr-YYYY-MM-DD.jsonl)
    #[arg(long)]
    pub audit: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum BrokerAction {
    /// Add or replace a non-secret upstream definition in the config file
    Add(BrokerAddArgs),
    /// List configured upstreams (secret env var shown as set/unset, never printed)
    List(BrokerListArgs),
    /// Remove an upstream definition from the config file
    Rm(BrokerRmArgs),
}

#[derive(Args, Debug)]
pub struct BrokerAddArgs {
    pub name: String,
    pub base_url: String,
    /// Header template, default "Authorization: Bearer {secret}"
    #[arg(long)]
    pub header: Option<String>,
    /// Config file to edit (default ./agent-shieldr.toml)
    #[arg(long, default_value = "agent-shieldr.toml")]
    pub config: PathBuf,
}

#[derive(Args, Debug)]
pub struct BrokerListArgs {
    #[arg(long, default_value = "agent-shieldr.toml")]
    pub config: PathBuf,
}

#[derive(Args, Debug)]
pub struct BrokerRmArgs {
    pub name: String,
    #[arg(long, default_value = "agent-shieldr.toml")]
    pub config: PathBuf,
}

// ---------------------------------------------------------------------------
// TOML config file
// ---------------------------------------------------------------------------

#[derive(Deserialize, Debug, Default)]
pub struct ConfigFile {
    #[serde(default)]
    pub profiles: HashMap<String, Profile>,
    #[serde(default)]
    pub broker: Option<BrokerFileConfig>,
}

#[derive(Deserialize, Debug, Default, Clone)]
pub struct Profile {
    pub upstream: Option<String>,
    pub listen: Option<String>,
    pub max_rows: Option<i64>,
    pub timeout: Option<String>,
    #[serde(default)]
    pub deny_tables: Vec<String>,
    #[serde(default)]
    pub mask: Vec<ProfileMask>,
    pub audit: Option<PathBuf>,
    pub allow_copy_to: Option<bool>,
    pub allow_remote: Option<bool>,
    #[serde(default)]
    pub broker: Option<BrokerFileConfig>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ProfileMask {
    #[serde(rename = "match")]
    pub match_: String,
    pub strategy: Option<String>,
}

pub fn load_config_file(explicit: Option<&Path>) -> Result<Option<ConfigFile>> {
    let candidates: Vec<PathBuf> = match explicit {
        Some(p) => vec![p.to_path_buf()],
        None => {
            let mut v = vec![PathBuf::from("agent-shieldr.toml")];
            if let Some(home) = std::env::var_os("HOME") {
                v.push(Path::new(&home).join(".config/agent-shieldr/config.toml"));
            }
            v
        }
    };
    for path in candidates {
        if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading config file {}", path.display()))?;
            let parsed: ConfigFile = toml::from_str(&raw)
                .with_context(|| format!("parsing config file {}", path.display()))?;
            return Ok(Some(parsed));
        } else if explicit.is_some() {
            bail!("config file {} does not exist", path.display());
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Resolved settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// Which wire-protocol engine serves this upstream, selected by URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Postgres,
    MySql,
    MongoDb,
    Redis,
}

#[derive(Debug, Clone)]
pub struct UpstreamConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
    /// MongoDB only: the database SCRAM authenticates against (`?authSource=`).
    /// `None` means the path database. Always `None` for PG/MySQL.
    pub auth_database: Option<String>,
    pub sslmode: SslMode,
}

#[derive(Debug, Clone)]
pub struct Settings {
    /// Selected by the upstream URL scheme (postgres:// vs mysql://).
    pub engine: Engine,
    pub upstream: UpstreamConfig,
    pub listen: SocketAddr,
    pub allow_remote: bool,
    pub max_rows: i64,
    pub timeout: Duration,
    pub deny_tables: Vec<String>,
    pub masks: Vec<MaskRule>,
    /// Redis only: key-glob/field masking rules. Empty for every other
    /// engine (Redis has no schema/table/column model, so it can't share
    /// `MaskRule`).
    pub redis_masks: Vec<crate::redis::masks::RedisMaskRule>,
    pub audit_path: PathBuf,
    pub allow_copy_to: bool,
    /// Layer-1 (classifier) enforcement. Always true in production; the
    /// integration suite disables it to prove layer 2
    /// (default_transaction_read_only) alone stops writes. Not exposed on
    /// the CLI.
    pub layer1_enforce: bool,
    /// Startup pooler-probe read-back count. `DEFAULT_PROBE_ITERATIONS` in
    /// production paths; integration tests raise it for near-certain
    /// detection against a live transaction pooler. Not exposed on the CLI.
    pub probe_iterations: usize,
    /// Raw broker config (resolved in main.rs with allow_remote). None when no
    /// broker section is configured. When Some, the broker co-launches with
    /// the DB proxy.
    pub broker_file: Option<BrokerFileConfig>,
}

pub fn default_audit_path() -> PathBuf {
    let now = time::OffsetDateTime::now_utc();
    PathBuf::from(format!(
        "agent-shieldr-{:04}-{:02}-{:02}.jsonl",
        now.year(),
        now.month() as u8,
        now.day()
    ))
}

/// Resolve CLI flags + optional profile into runtime settings.
pub fn resolve(args: &RunArgs) -> Result<Settings> {
    let file = load_config_file(args.config.as_deref())?;

    let profile: Profile = match (&args.profile, &file) {
        (Some(name), Some(f)) => f.profiles.get(name).cloned().ok_or_else(|| {
            AgentShieldrError::Config(format!("profile {name:?} not found in config"))
        })?,
        (Some(name), None) => {
            bail!("--profile {name} given but no config file found");
        }
        (None, _) => Profile::default(),
    };

    let broker_file = profile
        .broker
        .clone()
        .or_else(|| file.as_ref().and_then(|f| f.broker.clone()));
    let broker_file = apply_broker_listen_override(broker_file, args.broker_listen.as_deref());

    let upstream_url = args
        .upstream
        .clone()
        .or(profile.upstream.clone())
        .ok_or_else(|| {
            AgentShieldrError::Config(
                "no upstream: pass <UPSTREAM_URL> or --profile with an `upstream` entry".into(),
            )
        })?;
    let upstream_url = interpolate_env(&upstream_url)?;
    let (engine, upstream) = parse_upstream_url(&upstream_url)?;

    let listen_raw = args
        .listen
        .clone()
        .or(profile.listen.clone())
        .unwrap_or_else(|| "127.0.0.1:6432".to_string());
    let listen: SocketAddr = listen_raw
        .parse()
        .with_context(|| format!("invalid --listen address {listen_raw:?}"))?;
    let allow_remote = args.allow_remote || profile.allow_remote.unwrap_or(false);
    if !listen.ip().is_loopback() && !allow_remote {
        bail!(
            "refusing to bind non-loopback address {listen} without --allow-remote \
             (client side is plaintext with trust auth)"
        );
    }

    let max_rows = args.max_rows.or(profile.max_rows).unwrap_or(1000);
    if max_rows <= 0 {
        bail!("--max-rows must be positive");
    }

    let timeout_raw = args
        .timeout
        .clone()
        .or(profile.timeout.clone())
        .unwrap_or_else(|| "15s".to_string());
    let timeout = parse_duration(&timeout_raw)?;

    let mut deny_tables: Vec<String> = Vec::new();
    let deny_source: Vec<String> = if args.deny_table.is_empty() {
        profile.deny_tables.clone()
    } else {
        args.deny_table.clone()
    };
    for entry in &deny_source {
        for name in entry.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            deny_tables.push(name.to_string());
        }
    }

    let (masks, redis_masks): (Vec<MaskRule>, Vec<crate::redis::masks::RedisMaskRule>) = if engine
        == Engine::Redis
    {
        let redis_masks = if args.mask.is_empty() {
            profile
                .mask
                .iter()
                .map(|m| {
                    let rule = match &m.strategy {
                        Some(s) => format!("{}:{}", m.match_, s),
                        None => m.match_.clone(),
                    };
                    crate::redis::masks::RedisMaskRule::parse(&rule).map_err(anyhow::Error::from)
                })
                .collect::<Result<_>>()?
        } else {
            args.mask
                .iter()
                .map(|m| {
                    crate::redis::masks::RedisMaskRule::parse_list(m).map_err(anyhow::Error::from)
                })
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect()
        };
        (Vec::new(), redis_masks)
    } else {
        let masks = if args.mask.is_empty() {
            profile
                .mask
                .iter()
                .map(|m| {
                    let rule = match &m.strategy {
                        Some(s) => format!("{}:{}", m.match_, s),
                        None => m.match_.clone(),
                    };
                    MaskRule::parse(&rule).map_err(anyhow::Error::from)
                })
                .collect::<Result<_>>()?
        } else {
            args.mask
                .iter()
                .map(|m| MaskRule::parse_list(m).map_err(anyhow::Error::from))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect()
        };
        (masks, Vec::new())
    };

    let audit_path = args
        .audit
        .clone()
        .or(profile.audit.clone())
        .unwrap_or_else(default_audit_path);

    let allow_copy_to = args.allow_copy_to || profile.allow_copy_to.unwrap_or(false);

    if engine != Engine::Postgres && allow_copy_to {
        bail!("--allow-copy-to is a PostgreSQL-only flag");
    }

    Ok(Settings {
        engine,
        upstream,
        listen,
        allow_remote,
        max_rows,
        timeout,
        deny_tables,
        masks,
        redis_masks,
        audit_path,
        allow_copy_to,
        layer1_enforce: true,
        probe_iterations: crate::pg::proxy::preflight::DEFAULT_PROBE_ITERATIONS,
        broker_file,
    })
}

/// Load the broker section for `agent-shieldr broker` (no DB upstream required).
pub fn load_broker_file(args: &BrokerArgs) -> Result<BrokerFileConfig> {
    let file = load_config_file(args.config.as_deref())?;
    let from_profile = match (&args.profile, &file) {
        (Some(name), Some(f)) => {
            let p = f.profiles.get(name).ok_or_else(|| {
                AgentShieldrError::Config(format!("profile {name:?} not found in config"))
            })?;
            p.broker.clone()
        }
        (Some(name), None) => bail!("--profile {name} given but no config file found"),
        (None, _) => None,
    };
    let broker = from_profile
        .or_else(|| file.as_ref().and_then(|f| f.broker.clone()))
        .ok_or_else(|| AgentShieldrError::Config("no [broker] section found in config".into()))?;
    Ok(apply_broker_listen_override(Some(broker), args.listen.as_deref()).unwrap())
}

// ---------------------------------------------------------------------------
// Helpers: env interpolation, URL parsing, duration parsing
// ---------------------------------------------------------------------------

fn apply_broker_listen_override(
    file: Option<BrokerFileConfig>,
    listen: Option<&str>,
) -> Option<BrokerFileConfig> {
    match (file, listen) {
        (Some(mut f), Some(l)) => {
            f.listen = Some(l.to_string());
            Some(f)
        }
        (f, _) => f,
    }
}

/// Replaces `${VAR}` with the environment value; errors on unset variables.
pub fn interpolate_env(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| AgentShieldrError::Config(format!("unclosed ${{ in {input:?}")))?;
        let var = &after[..end];
        let val = std::env::var(var).map_err(|_| {
            AgentShieldrError::Config(format!("environment variable {var} is not set"))
        })?;
        out.push_str(&val);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn percent_decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                bail!("truncated percent-escape in {s:?}");
            };
            let hex = [hi, lo];
            let hex_str = std::str::from_utf8(&hex)?;
            let byte = u8::from_str_radix(hex_str, 16)
                .with_context(|| format!("bad percent-escape in {s:?}"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8(out)?)
}

/// Parses `postgres://user[:pass]@host[:port]/db[?sslmode=...]`.
pub fn parse_pg_url(url: &str) -> Result<UpstreamConfig> {
    let invalid = |reason: &str| AgentShieldrError::InvalidUrl(format!("{reason} (in {url:?})"));

    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or_else(|| invalid("must start with postgres:// or postgresql://"))?;

    let (main, query) = match rest.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (rest, None),
    };

    let (userinfo, hostpart) = match main.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, main),
    };

    let (hostport, database) = match hostpart.split_once('/') {
        Some((hp, db)) if !db.is_empty() => (hp, db.to_string()),
        _ => return Err(invalid("missing database name").into()),
    };

    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        // [ipv6]:port
        let (h, rest) = stripped
            .split_once(']')
            .ok_or_else(|| invalid("unclosed [ in host"))?;
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| invalid("bad port"))?,
            None => 5432,
        };
        (h.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| invalid("bad port"))?,
            ),
            None => (hostport.to_string(), 5432),
        }
    };
    if host.is_empty() {
        return Err(invalid("missing host").into());
    }

    let (user, password) = match userinfo {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (percent_decode(u)?, percent_decode(p)?),
            None => (percent_decode(ui)?, String::new()),
        },
        None => (
            std::env::var("USER").unwrap_or_else(|_| "postgres".to_string()),
            String::new(),
        ),
    };
    if user.is_empty() {
        return Err(invalid("empty user").into());
    }

    let mut sslmode = SslMode::Prefer;
    if let Some(q) = query {
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            // Only sslmode is honored; other libpq params (application_name
            // etc.) are ignored — agent-shieldr sets its own.
            if k == "sslmode" {
                sslmode = match v {
                    "disable" => SslMode::Disable,
                    "prefer" | "allow" => SslMode::Prefer,
                    "require" => SslMode::Require,
                    "verify-ca" => SslMode::VerifyCa,
                    "verify-full" => SslMode::VerifyFull,
                    other => return Err(invalid(&format!("unsupported sslmode {other:?}")).into()),
                };
            }
        }
    }

    Ok(UpstreamConfig {
        host,
        port,
        user,
        password,
        database: percent_decode(&database)?,
        auth_database: None,
        sslmode,
    })
}

/// Parses `mysql://user[:pass]@host[:port]/db[?ssl-mode=...]`.
/// Also accepts the `mariadb://` scheme alias and pg-style `?sslmode=`.
pub fn parse_mysql_url(url: &str) -> Result<UpstreamConfig> {
    let invalid = |reason: &str| AgentShieldrError::InvalidUrl(format!("{reason} (in {url:?})"));

    let rest = url
        .strip_prefix("mysql://")
        .or_else(|| url.strip_prefix("mariadb://"))
        .ok_or_else(|| invalid("must start with mysql:// or mariadb://"))?;

    let (main, query) = match rest.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (rest, None),
    };

    let (userinfo, hostpart) = match main.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, main),
    };

    let (hostport, database) = match hostpart.split_once('/') {
        Some((hp, db)) if !db.is_empty() => (hp, db.to_string()),
        _ => return Err(invalid("missing database name").into()),
    };

    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        // [ipv6]:port
        let (h, rest) = stripped
            .split_once(']')
            .ok_or_else(|| invalid("unclosed [ in host"))?;
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| invalid("bad port"))?,
            None => 3306,
        };
        (h.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| invalid("bad port"))?,
            ),
            None => (hostport.to_string(), 3306),
        }
    };
    if host.is_empty() {
        return Err(invalid("missing host").into());
    }

    let (user, password) = match userinfo {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (percent_decode(u)?, percent_decode(p)?),
            None => (percent_decode(ui)?, String::new()),
        },
        None => (
            std::env::var("USER").unwrap_or_else(|_| "root".to_string()),
            String::new(),
        ),
    };
    if user.is_empty() {
        return Err(invalid("empty user").into());
    }

    let mut sslmode = SslMode::Prefer;
    if let Some(q) = query {
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "ssl-mode" | "sslmode" => {
                    sslmode = mysql_ssl_mode(v).map_err(|e| invalid(&e.to_string()))?;
                }
                other => {
                    return Err(invalid(&format!("unsupported query parameter {other:?}")).into())
                }
            }
        }
    }

    Ok(UpstreamConfig {
        host,
        port,
        user,
        password,
        database: percent_decode(&database)?,
        auth_database: None,
        sslmode,
    })
}

/// Parses `mongodb://user[:pass]@host[:port]/db[?tls=...&authSource=...]`.
pub fn parse_mongo_url(url: &str) -> Result<UpstreamConfig> {
    let invalid = |reason: &str| AgentShieldrError::InvalidUrl(format!("{reason} (in {url:?})"));

    let rest = url
        .strip_prefix("mongodb://")
        .ok_or_else(|| invalid("must start with mongodb://"))?;

    let (main, query) = match rest.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (rest, None),
    };

    let (userinfo, hostpart) = match main.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, main),
    };

    let (hostport, database) = match hostpart.split_once('/') {
        Some((hp, db)) if !db.is_empty() => (hp, db.to_string()),
        _ => return Err(invalid("missing database name").into()),
    };

    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        // [ipv6]:port
        let (h, rest) = stripped
            .split_once(']')
            .ok_or_else(|| invalid("unclosed [ in host"))?;
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| invalid("bad port"))?,
            None => 27017,
        };
        (h.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| invalid("bad port"))?,
            ),
            None => (hostport.to_string(), 27017),
        }
    };
    if host.is_empty() {
        return Err(invalid("missing host").into());
    }

    let (user, password) = match userinfo {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (percent_decode(u)?, percent_decode(p)?),
            None => (percent_decode(ui)?, String::new()),
        },
        None => (
            std::env::var("USER").unwrap_or_else(|_| "root".to_string()),
            String::new(),
        ),
    };
    if user.is_empty() {
        return Err(invalid("empty user").into());
    }

    let mut sslmode = SslMode::Disable;
    let mut auth_database = None;
    if let Some(q) = query {
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key.to_ascii_lowercase().as_str() {
                "tls" | "ssl" => {
                    sslmode = match value.to_ascii_lowercase().as_str() {
                        "true" => SslMode::VerifyFull,
                        "false" => SslMode::Disable,
                        other => bail!(AgentShieldrError::InvalidUrl(format!(
                            "tls must be true or false, got {other:?}"
                        ))),
                    }
                }
                "authsource" => auth_database = Some(value.to_string()),
                other => bail!(AgentShieldrError::InvalidUrl(format!(
                    "unsupported mongodb URL parameter {other:?} (agent-shieldr supports tls/ssl and authSource)"
                ))),
            }
        }
    }

    Ok(UpstreamConfig {
        host,
        port,
        user,
        password,
        database: percent_decode(&database)?,
        auth_database,
        sslmode,
    })
}

/// Parses `redis://[user[:pass]@]host[:port][/db][?tls=...|sslmode=...]`.
/// `rediss://` implies TLS (sslmode=require unless a stricter verify-* is given).
pub fn parse_redis_url(url: &str) -> Result<UpstreamConfig> {
    let invalid = |reason: &str| AgentShieldrError::InvalidUrl(format!("{reason} (in {url:?})"));

    let (secure, rest) = if let Some(r) = url.strip_prefix("rediss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("redis://") {
        (false, r)
    } else {
        return Err(invalid("must start with redis:// or rediss://").into());
    };

    let (main, query) = match rest.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (rest, None),
    };

    let (userinfo, hostpart) = match main.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, main),
    };

    // db index path is OPTIONAL (default "0"), unlike mysql/mongo.
    let (hostport, database) = match hostpart.split_once('/') {
        Some((hp, db)) if !db.is_empty() => (hp, db.to_string()),
        Some((hp, _)) => (hp, "0".to_string()),
        None => (hostpart, "0".to_string()),
    };
    if !database.chars().all(|c| c.is_ascii_digit())
        || database.parse::<u32>().map(|n| n > 15).unwrap_or(true)
    {
        return Err(invalid("db path must be an index 0-15").into());
    }

    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        // [ipv6]:port
        let (h, rest) = stripped
            .split_once(']')
            .ok_or_else(|| invalid("unclosed [ in host"))?;
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| invalid("bad port"))?,
            None => 6379,
        };
        (h.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| invalid("bad port"))?,
            ),
            None => (hostport.to_string(), 6379),
        }
    };
    if host.is_empty() {
        return Err(invalid("missing host").into());
    }

    let (user, password) = match userinfo {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (percent_decode(u)?, percent_decode(p)?),
            None => (percent_decode(ui)?, String::new()),
        },
        // Redis's default user is the ACL "default" user, not the OS user.
        None => ("default".to_string(), String::new()),
    };
    if user.is_empty() {
        return Err(invalid("empty user").into());
    }

    let mut sslmode = if secure {
        SslMode::Require
    } else {
        SslMode::Disable
    };
    if let Some(q) = query {
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key.to_ascii_lowercase().as_str() {
                "tls" => {
                    sslmode = match value.to_ascii_lowercase().as_str() {
                        "true" => SslMode::Require,
                        "false" => SslMode::Disable,
                        other => bail!(AgentShieldrError::InvalidUrl(format!(
                            "tls must be true or false, got {other:?}"
                        ))),
                    }
                }
                "sslmode" | "ssl-mode" => {
                    sslmode = mysql_ssl_mode(value).map_err(|e| invalid(&e.to_string()))?;
                }
                other => bail!(AgentShieldrError::InvalidUrl(format!(
                    "unsupported query parameter {other:?} (agent-shieldr supports tls and sslmode/ssl-mode)"
                ))),
            }
        }
    }

    // rediss:// URLs must guarantee TLS; deny downgrades via query params
    if secure && matches!(sslmode, SslMode::Disable | SslMode::Prefer) {
        return Err(invalid(
            "rediss:// requires TLS (sslmode require or stricter); remove tls=false / sslmode=disable/prefer",
        )
        .into());
    }

    Ok(UpstreamConfig {
        host,
        port,
        user,
        password,
        database: percent_decode(&database)?,
        auth_database: None,
        sslmode,
    })
}

/// Dispatches on URL scheme: `postgres`/`postgresql` → PostgreSQL,
/// `mysql`/`mariadb` → MySQL/MariaDB, `mongodb` → MongoDB,
/// `redis`/`rediss` → Redis.
pub fn parse_upstream_url(url: &str) -> Result<(Engine, UpstreamConfig)> {
    let scheme = url
        .split("://")
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match scheme.as_str() {
        "postgres" | "postgresql" => Ok((Engine::Postgres, parse_pg_url(url)?)),
        "mysql" | "mariadb" => Ok((Engine::MySql, parse_mysql_url(url)?)),
        "mongodb" => Ok((Engine::MongoDb, parse_mongo_url(url)?)),
        "mongodb+srv" => bail!(AgentShieldrError::InvalidUrl(
            "mongodb+srv:// (DNS seed lists) is not supported; use the standard \
             mongodb:// connection string (Atlas: Connect → Drivers → \
             'standard connection string')"
                .into()
        )),
        "redis" | "rediss" => Ok((Engine::Redis, parse_redis_url(url)?)),
        other => bail!(AgentShieldrError::InvalidUrl(format!(
            "unsupported scheme {other:?} (expected postgres://, mysql://, mongodb://, \
             or redis://)"
        ))),
    }
}

/// Maps MySQL's `--ssl-mode` convention plus pg-style lowercase spellings
/// (accepted for `?sslmode=`, hyphen or underscore) onto our shared `SslMode`.
fn mysql_ssl_mode(value: &str) -> Result<SslMode> {
    Ok(
        match value.to_ascii_lowercase().replace('-', "_").as_str() {
            "disabled" | "disable" => SslMode::Disable,
            "preferred" | "prefer" => SslMode::Prefer,
            "required" | "require" => SslMode::Require,
            "verify_ca" => SslMode::VerifyCa,
            "verify_identity" | "verify_full" => SslMode::VerifyFull,
            other => bail!(AgentShieldrError::InvalidUrl(format!(
                "unknown ssl-mode {other:?}"
            ))),
        },
    )
}

/// Parses `15s`, `500ms`, `2m`, `1h`, or a bare integer (seconds).
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let err = || AgentShieldrError::InvalidDuration(s.to_string());
    let (num, unit) = match s.find(|c: char| !c.is_ascii_digit()) {
        Some(idx) => s.split_at(idx),
        None => (s, "s"),
    };
    let value: u64 = num.parse().map_err(|_| err())?;
    let millis = match unit {
        "ms" => value,
        "s" => value * 1000,
        "m" => value * 60_000,
        "h" => value * 3_600_000,
        _ => return Err(err().into()),
    };
    if millis == 0 {
        return Err(err().into());
    }
    Ok(Duration::from_millis(millis))
}

pub const INIT_TEMPLATE: &str = r#"# agent-shieldr configuration
# Start with: agent-shieldr run --profile prod

[profiles.prod]
# Real credentials; ${ENV_VAR} interpolation is supported.
upstream = "postgres://user:${DB_PASSWORD}@db.internal:5432/app?sslmode=require"
# For MySQL/MariaDB, use the mysql:// (or mariadb://) scheme and ssl-mode= values:
# upstream = "mysql://user:${DB_PASSWORD}@db.internal:3306/app?ssl-mode=REQUIRED"
# For MongoDB, use the mongodb:// scheme (?tls= and ?authSource= supported); the
# upstream user must be verified read-only — a built-in `read` role, not root:
# upstream = "mongodb://user:${DB_PASSWORD}@db.internal:27017/app?tls=true&authSource=admin"
# For Redis, use the redis:// (or rediss:// for TLS) scheme; the path is an
# optional db index 0-15 (default 0). The upstream user is verified
# behaviorally read-only at startup (admin commands and writes must be
# denied) — create one with:
#   ACL SETUSER shield_ro on >PASSWORD ~* resetchannels -@all +@read +@connection +info +command +select +dbsize +time +memory|usage +client|setname +client|getname +client|setinfo
# upstream = "rediss://shield_ro:${DB_PASSWORD}@db.internal:6379/0"
listen = "127.0.0.1:6432"
max_rows = 1000
timeout = "15s"
# Any statement referencing these relations is rejected.
deny_tables = ["payments", "audit_log"]
# Allow COPY ... TO STDOUT (inner query still classified, rows capped).
# allow_copy_to = false

# Column masking rules. match: table.column | schema.table.column | *.column
# strategy: null | redact | partial | email | hash   (default: redact)
[[profiles.prod.mask]]
match = "users.email"
strategy = "email"

[[profiles.prod.mask]]
match = "*.ssn"
strategy = "partial"

# HTTP secret broker (optional). Agents point each SDK's base URL at
# http://127.0.0.1:7070/<name>; agent-shieldr injects the real key from its own
# environment. Secrets are env-only — never written here.
# [broker]
# listen = "127.0.0.1:7070"
#
# [[broker.upstream]]
# name = "openai"
# base_url = "https://api.openai.com"
# secret = "${OPENAI_KEY}"        # default header: Authorization: Bearer {secret}
#
# [[broker.upstream]]
# name = "anthropic"
# base_url = "https://api.anthropic.com"
# header = "x-api-key: {secret}"  # override for non-Bearer APIs
# secret = "${ANTHROPIC_KEY}"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_url() {
        let u = parse_pg_url("postgres://alice:s%40crt@db.example.com:5433/appdb?sslmode=require")
            .unwrap();
        assert_eq!(u.user, "alice");
        assert_eq!(u.password, "s@crt");
        assert_eq!(u.host, "db.example.com");
        assert_eq!(u.port, 5433);
        assert_eq!(u.database, "appdb");
        assert_eq!(u.sslmode, SslMode::Require);
    }

    #[test]
    fn parses_minimal_url() {
        let u = parse_pg_url("postgresql://bob@localhost/db").unwrap();
        assert_eq!(u.port, 5432);
        assert_eq!(u.password, "");
        assert_eq!(u.sslmode, SslMode::Prefer);
    }

    #[test]
    fn rejects_bad_urls() {
        assert!(parse_pg_url("mysql://x@y/z").is_err());
        assert!(parse_pg_url("postgres://user@host").is_err());
        assert!(parse_pg_url("postgres://user@host/db?sslmode=bogus").is_err());
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration("15s").unwrap(), Duration::from_secs(15));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("abc").is_err());
    }

    #[test]
    fn env_interpolation() {
        std::env::set_var("AGENT_SHIELDR_TEST_PW", "hunter2");
        assert_eq!(
            interpolate_env("postgres://u:${AGENT_SHIELDR_TEST_PW}@h/db").unwrap(),
            "postgres://u:hunter2@h/db"
        );
        assert!(interpolate_env("${AGENT_SHIELDR_TEST_UNSET_VAR_XYZ}").is_err());
        assert!(interpolate_env("${unclosed").is_err());
    }

    #[test]
    fn flags_override_profile() {
        let toml_src = r#"
            [profiles.prod]
            upstream = "postgres://u:p@db:5432/app"
            max_rows = 500
            timeout = "30s"
            deny_tables = ["payments"]
            [[profiles.prod.mask]]
            match = "users.email"
            strategy = "email"
        "#;
        let file: ConfigFile = toml::from_str(toml_src).unwrap();
        let profile = file.profiles.get("prod").unwrap();
        assert_eq!(profile.max_rows, Some(500));
        assert_eq!(profile.mask.len(), 1);

        // Simulate resolution precedence manually (resolve() reads the fs).
        let args = RunArgs {
            max_rows: Some(42),
            ..Default::default()
        };
        let max_rows = args.max_rows.or(profile.max_rows).unwrap_or(1000);
        assert_eq!(max_rows, 42);
        let timeout = args.timeout.clone().or(profile.timeout.clone()).unwrap();
        assert_eq!(timeout, "30s");
    }

    #[test]
    fn init_template_parses() {
        std::env::set_var("DB_PASSWORD", "x");
        let parsed: ConfigFile = toml::from_str(INIT_TEMPLATE).unwrap();
        let prod = parsed.profiles.get("prod").unwrap();
        assert_eq!(prod.deny_tables, vec!["payments", "audit_log"]);
        assert_eq!(prod.mask.len(), 2);
    }

    #[test]
    fn init_template_documents_every_engine_scheme() {
        // `agent-shieldr init` must hand the user a starting point for all four
        // engines. The postgres line is live; mysql://, mongodb://, and
        // redis:// are commented examples (uncomment + edit to switch
        // engines).
        assert!(INIT_TEMPLATE.contains("postgres://"));
        assert!(INIT_TEMPLATE.contains("mysql://"));
        assert!(
            INIT_TEMPLATE.contains("mongodb://"),
            "init template must document a mongodb:// example (M6 engine-awareness)"
        );
        assert!(
            INIT_TEMPLATE.contains("redis://"),
            "init template must document a redis:// example (Redis engine scaffolding)"
        );
        assert!(
            INIT_TEMPLATE.contains("rediss://"),
            "init template must document rediss:// for TLS"
        );
        assert!(
            INIT_TEMPLATE.contains("ACL SETUSER"),
            "init template must document the read-only ACL recipe for the upstream user"
        );
        assert!(
            INIT_TEMPLATE.contains(crate::redis::proxy::preflight::READ_ONLY_ACL_RECIPE),
            "init template ACL recipe drifted from READ_ONLY_ACL_RECIPE"
        );
    }

    #[test]
    fn parses_supabase_urls() {
        // Session pooler: dotted username, percent-encoded password.
        let u = parse_pg_url(
            "postgres://postgres.abcdefghijklmnop:p%40ss@aws-0-us-east-1.pooler.supabase.com:5432/postgres?sslmode=require",
        )
        .unwrap();
        assert_eq!(u.user, "postgres.abcdefghijklmnop");
        assert_eq!(u.password, "p@ss");
        assert_eq!(u.host, "aws-0-us-east-1.pooler.supabase.com");
        assert_eq!(u.port, 5432);
        assert_eq!(u.sslmode, SslMode::Require);

        // Direct connection host.
        let d = parse_pg_url("postgres://postgres:pw@db.abcdefghijklmnop.supabase.co:5432/postgres?sslmode=verify-full").unwrap();
        assert_eq!(d.host, "db.abcdefghijklmnop.supabase.co");
        assert_eq!(d.sslmode, SslMode::VerifyFull);
    }

    #[test]
    fn mysql_url_basic() {
        let (engine, cfg) = parse_upstream_url("mysql://root:pw@db.internal:3307/app").unwrap();
        assert_eq!(engine, Engine::MySql);
        assert_eq!(cfg.host, "db.internal");
        assert_eq!(cfg.port, 3307);
        assert_eq!(cfg.user, "root");
        assert_eq!(cfg.password, "pw");
        assert_eq!(cfg.database, "app");
        assert_eq!(cfg.sslmode, SslMode::Prefer);
    }

    #[test]
    fn mysql_url_default_port_and_mariadb_alias() {
        let (engine, cfg) = parse_upstream_url("mariadb://u@h/db").unwrap();
        assert_eq!(engine, Engine::MySql);
        assert_eq!(cfg.port, 3306);
        assert_eq!(cfg.password, "");
    }

    #[test]
    fn mysql_url_ssl_modes() {
        for (q, want) in [
            ("ssl-mode=DISABLED", SslMode::Disable),
            ("ssl-mode=PREFERRED", SslMode::Prefer),
            ("ssl-mode=REQUIRED", SslMode::Require),
            ("ssl-mode=VERIFY_CA", SslMode::VerifyCa),
            ("ssl-mode=VERIFY_IDENTITY", SslMode::VerifyFull),
            ("ssl-mode=required", SslMode::Require), // case-insensitive
            ("sslmode=require", SslMode::Require),   // pg-style spelling accepted
        ] {
            let (_, cfg) = parse_upstream_url(&format!("mysql://u:p@h/d?{q}")).unwrap();
            assert_eq!(cfg.sslmode, want, "query {q:?}");
        }
        assert!(parse_upstream_url("mysql://u:p@h/d?ssl-mode=bogus").is_err());
    }

    #[test]
    fn mysql_url_percent_encoded_password() {
        let (_, cfg) = parse_upstream_url("mysql://u:p%40ss%2Fw@h/d").unwrap();
        assert_eq!(cfg.password, "p@ss/w");
    }

    #[test]
    fn pg_urls_still_map_to_postgres_engine() {
        let (engine, _) = parse_upstream_url("postgres://u:p@h:5432/d").unwrap();
        assert_eq!(engine, Engine::Postgres);
        let (engine, _) = parse_upstream_url("postgresql://u:p@h/d").unwrap();
        assert_eq!(engine, Engine::Postgres);
    }

    #[test]
    fn unknown_scheme_rejected() {
        assert!(parse_upstream_url("oracle://u:p@h/d").is_err());
    }

    /// Builds `RunArgs` for the MySQL-fence tests below, pointing `config` at
    /// an explicit, empty-but-valid TOML file in a fresh tempdir so
    /// `load_config_file` never falls back to probing `./agent-shieldr.toml` or
    /// `~/.config/agent-shieldr/config.toml` (an ambient file there would make
    /// these tests cwd-dependent and non-hermetic). The `TempDir` must be
    /// kept alive for the duration of the test (its `Drop` removes the dir).
    fn mysql_fence_args(mutate: impl FnOnce(&mut RunArgs)) -> (tempfile::TempDir, RunArgs) {
        let dir = tempfile::tempdir().expect("create tempdir");
        let config_path = dir.path().join("empty.toml");
        std::fs::write(&config_path, "").expect("write empty config");
        let mut args = RunArgs {
            upstream: Some("mysql://u:p@h/d".into()),
            config: Some(config_path),
            ..Default::default()
        };
        mutate(&mut args);
        (dir, args)
    }

    #[test]
    fn mysql_upstream_accepts_masks() {
        let (_dir, args) = mysql_fence_args(|a| a.mask = vec!["users.email:redact".into()]);
        let settings = resolve(&args).expect("masking is delivered in M4");
        assert_eq!(settings.engine, Engine::MySql);
        assert_eq!(settings.masks.len(), 1);
    }

    #[test]
    fn mysql_upstream_accepts_deny_tables() {
        let (_dir, args) = mysql_fence_args(|a| a.deny_table = vec!["payments".into()]);
        let settings = resolve(&args).expect("deny-tables are delivered in M2");
        assert_eq!(settings.deny_tables, vec!["payments"]);
    }

    #[test]
    fn mysql_upstream_refuses_copy_to() {
        let (_dir, args) = mysql_fence_args(|a| a.allow_copy_to = true);
        let err = resolve(&args).unwrap_err();
        assert!(
            err.to_string().contains("PostgreSQL-only"),
            "expected error to mention PostgreSQL-only, got: {err}"
        );
    }

    #[test]
    fn mongo_url_basic() {
        let (engine, cfg) =
            parse_upstream_url("mongodb://shield:pw@db.internal:27018/app").unwrap();
        assert_eq!(engine, Engine::MongoDb);
        assert_eq!(cfg.host, "db.internal");
        assert_eq!(cfg.port, 27018);
        assert_eq!(cfg.user, "shield");
        assert_eq!(cfg.password, "pw");
        assert_eq!(cfg.database, "app");
        assert_eq!(cfg.auth_database, None);
        assert_eq!(cfg.sslmode, SslMode::Disable);
    }

    #[test]
    fn mongo_url_default_port_tls_and_auth_source() {
        let (_, cfg) = parse_upstream_url("mongodb://u:p@h/app?tls=true&authSource=admin").unwrap();
        assert_eq!(cfg.port, 27017);
        assert_eq!(cfg.sslmode, SslMode::VerifyFull);
        assert_eq!(cfg.auth_database.as_deref(), Some("admin"));
        let (_, cfg) = parse_upstream_url("mongodb://u:p@h/app?ssl=false").unwrap();
        assert_eq!(cfg.sslmode, SslMode::Disable);
        assert!(parse_upstream_url("mongodb://u:p@h/app?tls=maybe").is_err());
    }

    #[test]
    fn mongo_url_unknown_param_and_srv_rejected() {
        // deny-by-default: a typo'd option must fail loudly, not silently downgrade
        assert!(parse_upstream_url("mongodb://u:p@h/app?tlsInsecure=true").is_err());
        let err = parse_upstream_url("mongodb+srv://u:p@cluster0.x.mongodb.net/app")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("standard mongodb:// connection string"),
            "got: {err}"
        );
    }

    #[test]
    fn mongo_url_requires_database_and_percent_decodes() {
        assert!(parse_upstream_url("mongodb://u:p@h").is_err());
        let (_, cfg) = parse_upstream_url("mongodb://u:p%40ss@h/app").unwrap();
        assert_eq!(cfg.password, "p@ss");
    }

    #[test]
    fn parses_redis_url() {
        let (engine, cfg) = parse_upstream_url("redis://shield:pw@db.example.com:6380/2").unwrap();
        assert_eq!(engine, Engine::Redis);
        assert_eq!(cfg.host, "db.example.com");
        assert_eq!(cfg.port, 6380);
        assert_eq!(cfg.user, "shield");
        assert_eq!(cfg.password, "pw");
        assert_eq!(cfg.database, "2");
        assert_eq!(cfg.sslmode, SslMode::Disable);
    }

    #[test]
    fn redis_url_defaults() {
        let (_, cfg) = parse_upstream_url("redis://localhost").unwrap();
        assert_eq!(cfg.port, 6379);
        assert_eq!(cfg.user, "default");
        assert_eq!(cfg.password, "");
        assert_eq!(cfg.database, "0");
    }

    #[test]
    fn rediss_scheme_requires_tls() {
        // Valid: rediss:// with default or stricter modes
        let (_, cfg) = parse_upstream_url("rediss://u:p@host/0").unwrap();
        assert_eq!(cfg.sslmode, SslMode::Require);
        let (_, cfg) = parse_upstream_url("redis://u:p@host/0?tls=true").unwrap();
        assert_eq!(cfg.sslmode, SslMode::Require);
        let (_, cfg) = parse_upstream_url("rediss://u:p@host/0?sslmode=verify-full").unwrap();
        assert_eq!(cfg.sslmode, SslMode::VerifyFull);

        // Invalid: rediss:// with query params trying to downgrade TLS
        assert!(parse_upstream_url("rediss://u:p@host/0?tls=false").is_err());
        assert!(parse_upstream_url("rediss://u:p@host/0?sslmode=disable").is_err());
        assert!(parse_upstream_url("rediss://u:p@host/0?sslmode=prefer").is_err());
    }

    #[test]
    fn redis_url_rejects_bad_db_index() {
        assert!(parse_upstream_url("redis://h/xyz").is_err());
        assert!(parse_upstream_url("redis://h/16").is_err());
    }

    #[test]
    fn mongo_engine_m1_scope_fences() {
        // M4 lifts the mask fence; only --allow-copy-to fence remains.
        let base = RunArgs {
            upstream: Some("mongodb://u:p@h/app".into()),
            ..RunArgs::default()
        };
        let mut with_copy = base;
        with_copy.allow_copy_to = true;
        assert!(resolve(&with_copy).is_err());
    }

    #[test]
    fn mongo_deny_table_is_now_accepted() {
        // M1 fenced --deny-table off for MongoDB; M2 accepts it.
        let mut args = RunArgs {
            upstream: Some("mongodb://u:p@h/app".into()),
            ..RunArgs::default()
        };
        args.deny_table = vec!["payments".into()];
        let settings = resolve(&args).expect("deny-table must be accepted for mongodb in M2");
        assert_eq!(settings.engine, Engine::MongoDb);
        assert_eq!(settings.deny_tables, vec!["payments".to_string()]);

        // masking is now accepted (M4).
        let mut masked = RunArgs {
            upstream: Some("mongodb://u:p@h/app".into()),
            ..RunArgs::default()
        };
        masked.mask = vec!["users.email".into()];
        assert!(resolve(&masked).is_ok());
    }

    #[test]
    fn mongo_mask_is_now_accepted() {
        // M4 lifts the M4-milestone mask fence for MongoDB.
        let mut args = RunArgs {
            upstream: Some("mongodb://u:p@h/app".into()),
            ..RunArgs::default()
        };
        args.mask = vec!["users.email:email".into()];
        let settings = resolve(&args).expect("--mask must be accepted for mongodb in M4");
        assert_eq!(settings.engine, Engine::MongoDb);
        assert_eq!(settings.masks.len(), 1);
        assert_eq!(settings.masks[0].column, "email");
    }

    #[test]
    fn mongo_max_rows_resolves_and_no_longer_warns() {
        // M5 enforces --max-rows for MongoDB (Layer A + Layer B). This guards
        // that the configured cap reaches Settings for a mongodb:// upstream;
        // the stale "result caps not enforced (M5)" warn is removed in resolve().
        let mut args = RunArgs {
            upstream: Some("mongodb://u:p@h/app".into()),
            ..RunArgs::default()
        };
        args.max_rows = Some(25);
        let settings = resolve(&args).expect("mongodb resolves with a row cap");
        assert_eq!(settings.engine, Engine::MongoDb);
        assert_eq!(settings.max_rows, 25);
    }
}
