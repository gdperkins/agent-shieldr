//! Startup preflight — the layer-2 gate. Redis has no privilege-introspection
//! command whose output is worth parsing (there is deliberately no `ACL
//! GETUSER` output parsing here — ACL syntax and default-permission
//! semantics have shifted across Redis versions, and a parser is one more
//! thing to get wrong). Instead the upstream user's read-only posture is
//! verified BEHAVIORALLY, by inversion: a properly restricted user CANNOT
//! run admin commands, so an admin command SUCCEEDING is the failure signal;
//! a properly restricted user's writes are DENIED, so a write probe that
//! succeeds (or fails with an unrecognized error) is also a failure signal;
//! and finally one real read must succeed, or the user cannot serve traffic
//! at all. Startup fails unless every check passes — no opt-out. See spec
//! `docs/superpowers/specs/2026-07-22-redis-engine-design.md`, decision 3.

use super::upstream::{self, UpstreamConn};
use crate::config::UpstreamConfig;
use crate::redis::wire;
use anyhow::{bail, Context, Result};
use std::time::Duration;

/// The documented ACL recipe for a correctly-restricted read-only user.
/// Referenced by every bail message below so an operator gets one canonical
/// fix regardless of which check tripped, rather than a different half-
/// remembered recipe per error site. **IMPORTANT**: src/config.rs's INIT_TEMPLATE
/// must contain this recipe verbatim; keep the two in sync.
pub(crate) const READ_ONLY_ACL_RECIPE: &str = "ACL SETUSER shield_ro on >PASSWORD ~* resetchannels -@all +@read +@connection +info +command +select +dbsize +time +memory|usage +client|setname +client|getname +client|setinfo";

/// Identity captured from `INFO` during preflight.
#[derive(Debug, Clone)]
pub struct ServerSnapshot {
    pub version: String,
    pub role: String,
}

/// `INFO` text → `(redis_version, cluster_enabled, role)`. Pure and
/// unit-tested directly; `snapshot` supplies the raw bulk-string body.
/// Lines are `key:value`; `str::lines` already tolerates both `\r\n` and
/// bare `\n` terminators, and unrecognized/section (`# Server`) lines are
/// skipped.
pub fn parse_info(info: &str) -> (Option<String>, bool, Option<String>) {
    let mut version = None;
    let mut cluster_enabled = false;
    let mut role = None;
    for line in info.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key {
            "redis_version" => version = Some(value.to_string()),
            "cluster_enabled" => cluster_enabled = value.trim() == "1",
            "role" => role = Some(value.to_string()),
            _ => {}
        }
    }
    (version, cluster_enabled, role)
}

/// Verdict for a no-op write probe (`DEL`/`EXPIRE` on a key nobody else
/// knows about). Conservative by construction: `true` only for an `Error`
/// reply whose text (case-insensitively) contains `NOPERM` or `READONLY` —
/// the two denial signatures a restricted ACL user or a read-only
/// replica/replica-of-a-primary actually produces. A successful reply means
/// the write went through (privileged — fail). An `Error` with different
/// text is NOT proof of denial (could be a syntax error, wrong arity, an
/// unrelated upstream fault) and must not be treated as one — fail closed.
pub fn write_probe_ok(reply: &wire::RespValue) -> bool {
    match reply {
        wire::RespValue::Error(e) => {
            let text = String::from_utf8_lossy(e).to_ascii_uppercase();
            text.contains("NOPERM") || text.contains("READONLY")
        }
        _ => false,
    }
}

/// Verdict for an admin-command probe (`ACL GETUSER`, `CONFIG GET`). Any
/// `Error` reply is denial — good, a restricted user can't run it, so
/// `true`. Any successful reply (whatever shape) means the command ran —
/// the user has admin reach — so `false`.
pub fn admin_probe_ok(reply: &wire::RespValue) -> bool {
    matches!(reply, wire::RespValue::Error(_))
}

/// One command, wrapped in `timeout` so a hung upstream cannot hang
/// startup — mirrors the per-await timeout wrapping in `upstream::connect`.
async fn timed_command(
    conn: &mut UpstreamConn,
    timeout: Duration,
    op: &str,
    args: &[&[u8]],
) -> Result<wire::RespValue> {
    tokio::time::timeout(timeout, conn.command(args))
        .await
        .with_context(|| format!("{op} timed out"))?
}

/// Connects upstream, then runs the 9-step behavioral read-only
/// verification described at the top of this module. Any failed step bails
/// with an actionable message naming the [`READ_ONLY_ACL_RECIPE`].
pub async fn snapshot(cfg: &UpstreamConfig, timeout: Duration) -> Result<ServerSnapshot> {
    // Step 1: connect (authenticates + selects).
    let mut conn = upstream::connect(cfg, timeout)
        .await
        .context("upstream connection")?;

    // Step 2: INFO — identity + cluster-mode refusal.
    let info_reply = timed_command(&mut conn, timeout, "INFO", &[b"INFO"]).await?;
    let info_text = match info_reply {
        wire::RespValue::Bulk(b) => String::from_utf8_lossy(&b).into_owned(),
        other => bail!(
            "INFO returned an unexpected reply ({other:?}) instead of a bulk string — cannot \
             verify the upstream server. Configure a properly restricted read-only user:\n  \
             {READ_ONLY_ACL_RECIPE}"
        ),
    };
    let (version, cluster_enabled, role) = parse_info(&info_text);
    let version = version.ok_or_else(|| {
        anyhow::anyhow!(
            "INFO reply had no redis_version line — cannot verify the upstream server. \
             Configure a properly restricted read-only user:\n  {READ_ONLY_ACL_RECIPE}"
        )
    })?;
    if cluster_enabled {
        bail!(
            "Redis Cluster upstreams are not supported (standalone only). Point agent-shieldr at a \
             standalone (or standalone-replica) instance. Configure a properly restricted \
             read-only user:\n  {READ_ONLY_ACL_RECIPE}"
        );
    }
    let role = role.unwrap_or_else(|| "master".to_string());

    // Step 3: a random probe key nobody else could be relying on.
    let key = format!(
        "agent-shieldr:probe:{}",
        hex::encode(rand::random::<[u8; 16]>())
    );

    // Step 4: ACL GETUSER <user> must fail (success = admin reach = bail).
    let acl_reply = timed_command(
        &mut conn,
        timeout,
        "ACL GETUSER",
        &[b"ACL", b"GETUSER", cfg.user.as_bytes()],
    )
    .await?;
    if !admin_probe_ok(&acl_reply) {
        bail!(
            "upstream user holds admin privileges (ACL GETUSER succeeded instead of being \
             denied) — agent-shieldr requires a behaviorally-verified read-only user. Configure one:\n  \
             {READ_ONLY_ACL_RECIPE}"
        );
    }

    // Step 5: CONFIG GET maxmemory must fail (same inversion).
    let config_reply = timed_command(
        &mut conn,
        timeout,
        "CONFIG GET",
        &[b"CONFIG", b"GET", b"maxmemory"],
    )
    .await?;
    if !admin_probe_ok(&config_reply) {
        bail!(
            "upstream user holds admin privileges (CONFIG GET succeeded instead of being \
             denied) — agent-shieldr requires a behaviorally-verified read-only user. Configure one:\n  \
             {READ_ONLY_ACL_RECIPE}"
        );
    }

    // Step 6: DEL <k> must be denied.
    let del_reply = timed_command(&mut conn, timeout, "DEL", &[b"DEL", key.as_bytes()]).await?;
    if !write_probe_ok(&del_reply) {
        bail!(
            "upstream user can write (DEL was not denied) — agent-shieldr requires a behaviorally- \
             verified read-only user. Configure one:\n  {READ_ONLY_ACL_RECIPE}"
        );
    }

    // Step 7: EXPIRE <k> 100 must be denied.
    let expire_reply = timed_command(
        &mut conn,
        timeout,
        "EXPIRE",
        &[b"EXPIRE", key.as_bytes(), b"100"],
    )
    .await?;
    if !write_probe_ok(&expire_reply) {
        bail!(
            "upstream user can write (EXPIRE was not denied) — agent-shieldr requires a behaviorally- \
             verified read-only user. Configure one:\n  {READ_ONLY_ACL_RECIPE}"
        );
    }

    // Step 8: GET <k> must succeed (NullBulk is fine — the key never
    // existed; an Error means reads themselves are not granted).
    let get_reply = timed_command(&mut conn, timeout, "GET", &[b"GET", key.as_bytes()]).await?;
    match get_reply {
        wire::RespValue::NullBulk | wire::RespValue::Bulk(_) => {}
        other => bail!(
            "upstream user cannot read (GET returned {other:?} instead of a bulk reply) — \
             agent-shieldr requires a behaviorally-verified read-only user. Configure one:\n  \
             {READ_ONLY_ACL_RECIPE}"
        ),
    }

    // Step 9.
    Ok(ServerSnapshot { version, role })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_parsing() {
        let info = "# Server\r\nredis_version:7.4.1\r\ncluster_enabled:0\r\n# Replication\r\nrole:master\r\n";
        let (v, cl, role) = parse_info(info);
        assert_eq!(v.as_deref(), Some("7.4.1"));
        assert!(!cl);
        assert_eq!(role.as_deref(), Some("master"));
        let (_, cl, _) = parse_info("cluster_enabled:1\r\n");
        assert!(cl);
    }

    #[test]
    fn info_parsing_bare_lf_newlines() {
        // Some clients/test doubles emit INFO with plain `\n` rather than
        // `\r\n` — `str::lines()` must handle both.
        let info = "# Server\nredis_version:7.2.0\ncluster_enabled:0\nrole:slave\n";
        let (v, cl, role) = parse_info(info);
        assert_eq!(v.as_deref(), Some("7.2.0"));
        assert!(!cl);
        assert_eq!(role.as_deref(), Some("slave"));
    }

    #[test]
    fn info_parsing_missing_role_defaults_handled_by_snapshot_not_parse_info() {
        // parse_info itself returns None for an absent role — the "master"
        // default is applied by `snapshot`, not here.
        let (_, _, role) = parse_info("redis_version:7.4.1\r\ncluster_enabled:0\r\n");
        assert_eq!(role, None);
    }

    #[test]
    fn probe_evaluation_fails_closed() {
        use wire::RespValue as V;
        assert!(write_probe_ok(&V::Error(
            b"NOPERM this user has no permissions to run the 'del' command".to_vec()
        )));
        assert!(write_probe_ok(&V::Error(
            b"READONLY You can't write against a read only replica.".to_vec()
        )));
        assert!(!write_probe_ok(&V::Int(0))); // DEL succeeded → privileged
        assert!(!write_probe_ok(&V::Error(b"ERR weird".to_vec()))); // unknown error → not proof of denial
        assert!(admin_probe_ok(&V::Error(b"NOPERM ...".to_vec())));
        assert!(!admin_probe_ok(&V::Array(vec![]))); // ACL GETUSER succeeded → admin → fail
    }

    #[test]
    fn write_probe_ok_case_insensitive() {
        use wire::RespValue as V;
        assert!(write_probe_ok(&V::Error(
            b"noperm this user has no permissions".to_vec()
        )));
        assert!(write_probe_ok(&V::Error(
            b"readonly you can't write against a read only replica".to_vec()
        )));
    }

    #[test]
    fn write_probe_ok_false_for_simple_ok() {
        // A `+OK` simple-string reply means the write succeeded — never a
        // denial, regardless of shape.
        use wire::RespValue as V;
        assert!(!write_probe_ok(&V::Simple(b"OK".to_vec())));
    }

    #[test]
    fn admin_probe_ok_false_for_any_success_shape() {
        use wire::RespValue as V;
        assert!(!admin_probe_ok(&V::Simple(b"OK".to_vec())));
        assert!(!admin_probe_ok(&V::Bulk(b"x".to_vec())));
        assert!(!admin_probe_ok(&V::NullBulk));
        assert!(!admin_probe_ok(&V::Int(0)));
    }
}
