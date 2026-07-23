# HTTP Secret Broker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a loopback HTTP reverse-proxy ("broker") that holds third-party API keys in agent-shieldr's environment, injects them at egress, streams responses back, and audits every call — so agents can *use* an API without ever *reading* its key.

**Architecture:** A new engine-agnostic subsystem `src/broker/` built on hyper 1.x. It maps `http://127.0.0.1:PORT/<name>/...` to a configured upstream base URL, strips any client `Authorization`, injects the upstream's configured header from an env-sourced secret, forwards over verified TLS, and streams both directions with no buffering. It runs standalone (`agent-shieldr broker`) or concurrently with a DB proxy in one process. Secrets are env-only; agent-shieldr never writes a secret to disk or accepts one as a CLI argument.

**Tech Stack:** Rust, tokio, hyper 1.x (server + client via `hyper-util` legacy `Client`), `hyper-rustls` (TLS, full verification), `http-body-util` (body combinators). Reuses `src/audit/` (JSONL writer), `src/config.rs` (`${ENV}` interpolation, profiles), and the `Proxy::bind`/`run_until` pattern from the DB engines.

## Global Constraints

Copied verbatim from the spec and CLAUDE.md; every task's requirements implicitly include these.

- Must pass `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`.
- Keep the full suite green at every commit (`just test-unit` at minimum; `just test` where Docker is available). Conventional-commit messages (`feat:`, `fix:`, `test:`, `docs:`). **Never add any AI/Claude attribution to commit messages.**
- **Secrets are env-only.** agent-shieldr never writes a secret to disk and never accepts a secret as a CLI argument. Broker secrets resolve only through `${ENV_VAR}` in the `secret` field, via the existing `config::interpolate_env`.
- **TLS to broker upstreams is fully verified** (cert + hostname). No `NoVerify`, no relaxed modes on the broker path.
- **Deny-by-default:** unknown upstream name → `404`; any config/validation failure → non-zero exit before serving.
- **No buffering of full bodies** — request and response bodies stream.
- New dependencies (`hyper`, `hyper-util`, `hyper-rustls`, `http-body-util`) and the deliberate extension of the PRD "no network calls other than the upstream database" rule to configured third-party HTTP upstreams MUST be recorded in DECISIONS.md (Task 7).
- `pg_query`/`postgres-protocol` rules are unaffected — the broker touches no SQL path.

## File Structure

- `src/broker/mod.rs` — module root; re-exports; `Broker` lives in `serve.rs`.
- `src/broker/config.rs` — serde config types (`BrokerFileConfig`, `UpstreamDef`), resolved runtime types (`BrokerSettings`, `Upstream`), `resolve_broker()`, header-template parsing. Pure, unit-tested.
- `src/broker/router.rs` — pure request transform: name → upstream match, outbound `Uri` + `HeaderMap` construction, header hygiene. Unit-tested.
- `src/broker/body.rs` — `MeteredBody`: a streaming body wrapper that counts bytes and fires an on-drop callback (used to emit the audit row after the response finishes). Unit-tested.
- `src/broker/serve.rs` — `Broker` (bind/run_until), the hyper server accept loop, the hyper-util client, and the per-request relay. Integration-tested.
- `src/broker/manage.rs` — `broker add|list|rm` TOML editing (non-secret only). Unit-tested.
- `src/audit/mod.rs` (modify) — optional HTTP fields + `http_request` constructor.
- `src/audit/viewer.rs` (modify) — pretty-print arm for `http_request` rows.
- `src/config.rs` (modify) — `broker` section on `ConfigFile` + `Profile`; `Settings.broker_file`; broker resolution helpers; `Command::Broker`; `INIT_TEMPLATE` broker block.
- `src/main.rs` (modify) — `broker` subcommand dispatch + co-launch wiring + shared shutdown.
- `src/lib.rs` (modify) — `pub mod broker;`.
- `tests/integration_broker.rs` (create) — end-to-end against a local mock upstream.
- `Cargo.toml` (modify) — new deps.
- `README.md`, `DECISIONS.md` (modify, Task 7).

---

### Task 1: Dependencies + broker config types, validation, and secret resolution

**Files:**
- Modify: `Cargo.toml` (`[dependencies]`)
- Modify: `src/lib.rs` (add `pub mod broker;`)
- Create: `src/broker/mod.rs`
- Create: `src/broker/config.rs`
- Test: inline `#[cfg(test)]` in `src/broker/config.rs`

**Interfaces:**
- Produces:
  - `pub struct BrokerFileConfig { pub listen: Option<String>, pub upstream: Vec<UpstreamDef> }` (serde `Deserialize`, `Clone`, `Debug`, `Default`).
  - `pub struct UpstreamDef { pub name: String, pub base_url: String, pub header: Option<String>, pub secret: Option<String> }` (serde `Deserialize`, `Clone`, `Debug`).
  - `pub struct BrokerSettings { pub listen: std::net::SocketAddr, pub upstreams: Vec<Upstream> }` (`Clone`, `Debug`).
  - `pub struct Upstream { pub name: String, pub scheme: http::uri::Scheme, pub authority: http::uri::Authority, pub base_path: String, pub header_name: http::header::HeaderName, pub header_value: http::header::HeaderValue }` (`Clone`, `Debug`). `base_path` has no trailing slash (`""` when the base URL has no path).
  - `pub fn resolve_broker(file: &BrokerFileConfig, allow_remote: bool) -> anyhow::Result<BrokerSettings>`.
  - `pub const DEFAULT_BROKER_LISTEN: &str = "127.0.0.1:7070";`

- [ ] **Step 1: Add dependencies**

In `Cargo.toml` under `[dependencies]`, add:

```toml
hyper = { version = "1", features = ["server", "client", "http1"] }
hyper-util = { version = "0.1", features = ["server", "client", "client-legacy", "http1", "tokio"] }
hyper-rustls = { version = "0.27", default-features = false, features = ["native-tokio", "http1", "ring"] }
http-body-util = "0.1"
http = "1"
```

Run `cargo build` to fetch and confirm they resolve:

Run: `cargo build 2>&1 | tail -5`
Expected: builds (the new crates compile; no code uses them yet).

- [ ] **Step 2: Register the module**

In `src/lib.rs`, add alongside the other `pub mod` lines:

```rust
pub mod broker;
```

Create `src/broker/mod.rs`:

```rust
//! HTTP secret broker: a loopback reverse proxy that holds third-party API
//! keys in agent-shieldr's environment and injects them at egress, so an agent can
//! use an API without ever reading its key. Engine-agnostic; runs standalone
//! or concurrently with a DB proxy.

pub mod config;
```

- [ ] **Step 3: Write the failing tests**

Create `src/broker/config.rs` with the test module first:

```rust
//! Broker configuration: serde types, validation, and env-sourced secret
//! resolution. Secrets are read only from the environment via `${ENV}`; this
//! module never persists or logs a secret value.

use anyhow::{bail, Context, Result};
use http::header::{HeaderName, HeaderValue};
use http::uri::{Authority, Scheme, Uri};
use serde::Deserialize;
use std::net::SocketAddr;

pub const DEFAULT_BROKER_LISTEN: &str = "127.0.0.1:7070";

#[cfg(test)]
mod tests {
    use super::*;

    fn def(name: &str, base: &str, header: Option<&str>, secret: &str) -> UpstreamDef {
        UpstreamDef {
            name: name.into(),
            base_url: base.into(),
            header: header.map(Into::into),
            secret: Some(secret.into()),
        }
    }

    fn file(defs: Vec<UpstreamDef>) -> BrokerFileConfig {
        BrokerFileConfig { listen: None, upstream: defs }
    }

    #[test]
    fn resolves_default_bearer_header() {
        std::env::set_var("DBS_TEST_OPENAI", "sk-test-123");
        let cfg = file(vec![def("openai", "https://api.openai.com", None, "${DBS_TEST_OPENAI}")]);
        let s = resolve_broker(&cfg, false).unwrap();
        assert_eq!(s.upstreams.len(), 1);
        let u = &s.upstreams[0];
        assert_eq!(u.name, "openai");
        assert_eq!(u.authority.as_str(), "api.openai.com");
        assert_eq!(u.base_path, "");
        assert_eq!(u.header_name, HeaderName::from_static("authorization"));
        assert_eq!(u.header_value.to_str().unwrap(), "Bearer sk-test-123");
    }

    #[test]
    fn resolves_custom_header_and_base_path() {
        std::env::set_var("DBS_TEST_ANTHROPIC", "ak-9");
        let cfg = file(vec![def(
            "anthropic",
            "https://api.anthropic.com/v1",
            Some("x-api-key: {secret}"),
            "${DBS_TEST_ANTHROPIC}",
        )]);
        let u = &resolve_broker(&cfg, false).unwrap().upstreams[0];
        assert_eq!(u.base_path, "/v1");
        assert_eq!(u.header_name, HeaderName::from_static("x-api-key"));
        assert_eq!(u.header_value.to_str().unwrap(), "ak-9");
    }

    #[test]
    fn missing_secret_env_is_error() {
        let cfg = file(vec![def("x", "https://h", None, "${DBS_TEST_UNSET_XYZ}")]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn duplicate_name_is_error() {
        std::env::set_var("DBS_TEST_D", "s");
        let cfg = file(vec![
            def("dup", "https://a", None, "${DBS_TEST_D}"),
            def("dup", "https://b", None, "${DBS_TEST_D}"),
        ]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn name_with_slash_is_error() {
        std::env::set_var("DBS_TEST_S", "s");
        let cfg = file(vec![def("a/b", "https://h", None, "${DBS_TEST_S}")]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn bad_base_url_is_error() {
        std::env::set_var("DBS_TEST_B", "s");
        let cfg = file(vec![def("x", "not-a-url", None, "${DBS_TEST_B}")]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn header_without_secret_slot_is_error() {
        std::env::set_var("DBS_TEST_H", "s");
        let cfg = file(vec![def("x", "https://h", Some("Authorization: Bearer static"), "${DBS_TEST_H}")]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn header_targeting_host_is_error() {
        std::env::set_var("DBS_TEST_HH", "s");
        let cfg = file(vec![def("x", "https://h", Some("Host: {secret}"), "${DBS_TEST_HH}")]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn non_loopback_listen_requires_allow_remote() {
        std::env::set_var("DBS_TEST_L", "s");
        let mut cfg = file(vec![def("x", "https://h", None, "${DBS_TEST_L}")]);
        cfg.listen = Some("0.0.0.0:7070".into());
        assert!(resolve_broker(&cfg, false).is_err());
        assert!(resolve_broker(&cfg, true).is_ok());
    }

    #[test]
    fn empty_upstreams_is_error() {
        assert!(resolve_broker(&file(vec![]), false).is_err());
    }
}
```

- [ ] **Step 4: Run the tests to verify they fail**

Run: `cargo test --lib broker::config 2>&1 | tail -20`
Expected: FAIL to compile — `BrokerFileConfig`, `UpstreamDef`, `resolve_broker`, `Upstream` not defined.

- [ ] **Step 5: Implement the config types + resolution**

Add above the `#[cfg(test)]` module in `src/broker/config.rs`:

```rust
#[derive(Deserialize, Debug, Clone, Default)]
pub struct BrokerFileConfig {
    pub listen: Option<String>,
    #[serde(default)]
    pub upstream: Vec<UpstreamDef>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct UpstreamDef {
    pub name: String,
    pub base_url: String,
    pub header: Option<String>,
    pub secret: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BrokerSettings {
    pub listen: SocketAddr,
    pub upstreams: Vec<Upstream>,
}

#[derive(Debug, Clone)]
pub struct Upstream {
    pub name: String,
    pub scheme: Scheme,
    pub authority: Authority,
    pub base_path: String,
    pub header_name: HeaderName,
    pub header_value: HeaderValue,
}

/// Hop-by-hop headers (plus Host) an upstream may not target for injection.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn resolve_broker(file: &BrokerFileConfig, allow_remote: bool) -> Result<BrokerSettings> {
    let listen_raw = file.listen.clone().unwrap_or_else(|| DEFAULT_BROKER_LISTEN.to_string());
    let listen: SocketAddr = listen_raw
        .parse()
        .with_context(|| format!("invalid broker listen address {listen_raw:?}"))?;
    if !listen.ip().is_loopback() && !allow_remote {
        bail!(
            "refusing to bind non-loopback broker address {listen} without --allow-remote \
             (broker is plaintext on the agent side)"
        );
    }
    if file.upstream.is_empty() {
        bail!("broker configured with no [[broker.upstream]] entries");
    }

    let mut upstreams = Vec::with_capacity(file.upstream.len());
    let mut seen = std::collections::HashSet::new();
    for def in &file.upstream {
        if def.name.is_empty() || def.name.contains('/') {
            bail!("broker upstream name {:?} must be non-empty and contain no '/'", def.name);
        }
        if !seen.insert(def.name.clone()) {
            bail!("duplicate broker upstream name {:?}", def.name);
        }

        let base: Uri = def
            .base_url
            .parse()
            .with_context(|| format!("broker upstream {:?}: invalid base_url {:?}", def.name, def.base_url))?;
        let scheme = base
            .scheme()
            .filter(|s| *s == &Scheme::HTTP || *s == &Scheme::HTTPS)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("broker upstream {:?}: base_url must be http/https", def.name))?;
        let authority = base
            .authority()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("broker upstream {:?}: base_url must have a host", def.name))?;
        let base_path = base.path().trim_end_matches('/').to_string();

        let secret_raw = def
            .secret
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("broker upstream {:?}: missing `secret`", def.name))?;
        // Env-only: interpolate_env errors if the referenced variable is unset.
        let secret = crate::config::interpolate_env(secret_raw)
            .with_context(|| format!("broker upstream {:?}: resolving secret", def.name))?;
        if secret.is_empty() {
            bail!("broker upstream {:?}: resolved secret is empty", def.name);
        }

        let template = def.header.as_deref().unwrap_or("Authorization: Bearer {secret}");
        let (header_name, header_value) = parse_header_template(template, &secret)
            .with_context(|| format!("broker upstream {:?}: header template", def.name))?;

        upstreams.push(Upstream {
            name: def.name.clone(),
            scheme,
            authority,
            base_path,
            header_name,
            header_value,
        });
    }

    Ok(BrokerSettings { listen, upstreams })
}

/// Parses `"<Header-Name>: <value with {secret}>"` into a concrete header,
/// substituting the resolved secret. Requires exactly the `{secret}` slot and
/// forbids hop-by-hop / Host targets.
fn parse_header_template(template: &str, secret: &str) -> Result<(HeaderName, HeaderValue)> {
    let (name, value_tmpl) = template
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("header must be `Name: value`, got {template:?}"))?;
    let name = name.trim();
    let value_tmpl = value_tmpl.trim();
    if !value_tmpl.contains("{secret}") {
        bail!("header value must contain the {{secret}} placeholder, got {value_tmpl:?}");
    }
    let name_lc = name.to_ascii_lowercase();
    if FORBIDDEN_HEADERS.contains(&name_lc.as_str()) {
        bail!("header {name:?} may not be used for secret injection");
    }
    let header_name = HeaderName::from_bytes(name.as_bytes())
        .with_context(|| format!("invalid header name {name:?}"))?;
    let value_str = value_tmpl.replace("{secret}", secret);
    let mut header_value = HeaderValue::from_str(&value_str)
        .with_context(|| format!("invalid header value for {name:?}"))?;
    header_value.set_sensitive(true); // keep the secret out of Debug output
    Ok((header_name, header_value))
}
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `cargo test --lib broker::config 2>&1 | tail -20`
Expected: PASS (all config tests).

- [ ] **Step 7: Lint**

Run: `cargo clippy --all-targets -- -D warnings 2>&1 | tail -5 && cargo fmt --check`
Expected: no warnings, no diff.

- [ ] **Step 8: Commit**

```bash
git add Cargo.toml Cargo.lock src/lib.rs src/broker/mod.rs src/broker/config.rs
git commit -m "feat(broker): config types, validation, env-only secret resolution"
```

---

### Task 2: Audit event HTTP fields + viewer

**Files:**
- Modify: `src/audit/mod.rs` (add optional fields + `http_request` constructor)
- Modify: `src/audit/viewer.rs` (pretty-print arm)
- Test: inline `#[cfg(test)]` in `src/audit/mod.rs`

**Interfaces:**
- Consumes: existing `AuditEvent`, `AuditEvent::base`.
- Produces: `AuditEvent::http_request(session: &str, upstream: &str, method: &str, path: &str) -> AuditEvent`, and new public optional fields `upstream`, `method`, `path`, `status: Option<u16>`, `req_bytes: Option<u64>`, `resp_bytes: Option<u64>`.

- [ ] **Step 1: Write the failing test**

Add to the `#[cfg(test)]` module in `src/audit/mod.rs`:

```rust
#[test]
fn http_request_event_serializes_expected_fields() {
    let mut e = AuditEvent::http_request("sess1", "openai", "POST", "/v1/chat/completions");
    e.status = Some(200);
    e.req_bytes = Some(42);
    e.resp_bytes = Some(1024);
    e.duration_ms = Some(87);
    let json = serde_json::to_string(&e).unwrap();
    assert!(json.contains("\"event\":\"http_request\""));
    assert!(json.contains("\"engine\":\"broker\""));
    assert!(json.contains("\"upstream\":\"openai\""));
    assert!(json.contains("\"method\":\"POST\""));
    assert!(json.contains("\"path\":\"/v1/chat/completions\""));
    assert!(json.contains("\"status\":200"));
    // Secrets/headers are never part of the event shape:
    assert!(!json.contains("Bearer"));
    // Unset SQL fields stay omitted:
    assert!(!json.contains("\"sql\""));
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test --lib audit::tests::http_request_event 2>&1 | tail -20`
Expected: FAIL to compile — `http_request`, `status`, `req_bytes`, `resp_bytes`, `upstream`, `method`, `path` not found.

- [ ] **Step 3: Add the fields**

In `src/audit/mod.rs`, in `struct AuditEvent`, add after the existing `client_addr` field:

```rust
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resp_bytes: Option<u64>,
```

In `AuditEvent::base`, initialise the six new fields to `None` (add to the struct literal returned there):

```rust
            upstream: None,
            method: None,
            path: None,
            status: None,
            req_bytes: None,
            resp_bytes: None,
```

Add the constructor inside `impl AuditEvent`, after `disconnect`:

```rust
    pub fn http_request(session: &str, upstream: &str, method: &str, path: &str) -> AuditEvent {
        let mut e = AuditEvent::base(session, "http_request");
        e.engine = Some("broker".to_string());
        e.upstream = Some(upstream.to_string());
        e.method = Some(method.to_string());
        e.path = Some(path.to_string());
        e
    }
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cargo test --lib audit::tests::http_request_event 2>&1 | tail -20`
Expected: PASS.

- [ ] **Step 5: Add a viewer arm**

In `src/audit/viewer.rs`, find where events are formatted by `event` type (grep for `"rejected"` or `match ...event`). Add a branch that renders a broker row when `event == "http_request"`, e.g.:

```rust
        "http_request" => {
            let up = e.upstream.as_deref().unwrap_or("?");
            let m = e.method.as_deref().unwrap_or("?");
            let p = e.path.as_deref().unwrap_or("?");
            let st = e.status.map(|s| s.to_string()).unwrap_or_else(|| "-".into());
            format!("{ts} broker {up} {m} {p} -> {st}")
        }
```

(Match the file's actual formatting helpers/colors — this is the shape, adapt to the surrounding `format!`/`colored` style already in `viewer.rs`.)

- [ ] **Step 6: Verify the viewer still builds and unit tests pass**

Run: `cargo test --lib audit 2>&1 | tail -10 && cargo clippy --all-targets -- -D warnings 2>&1 | tail -5`
Expected: PASS, no warnings.

- [ ] **Step 7: Commit**

```bash
git add src/audit/mod.rs src/audit/viewer.rs
git commit -m "feat(broker): audit event http_request fields + log viewer arm"
```

---

### Task 3: Router — pure request transform

**Files:**
- Create: `src/broker/router.rs`
- Modify: `src/broker/mod.rs` (add `pub mod router;`)
- Test: inline `#[cfg(test)]` in `src/broker/router.rs`

**Interfaces:**
- Consumes: `Upstream` from Task 1; `http::{HeaderMap, Uri}`.
- Produces:
  - `pub fn match_upstream<'a>(upstreams: &'a [Upstream], path: &str) -> Option<(&'a Upstream, String)>` — returns the matched upstream and the remaining path (always starting with `/`, `"/"` when nothing follows the name).
  - `pub fn build_outbound(up: &Upstream, rest: &str, query: Option<&str>, client_headers: &HeaderMap) -> anyhow::Result<(Uri, HeaderMap)>` — the outbound URI (scheme+authority+base_path+rest+query) and a cleaned header map with the secret injected, `Authorization`/target header and hop-by-hop headers stripped, and `Host` rewritten.

- [ ] **Step 1: Write the failing tests**

Create `src/broker/router.rs`:

```rust
//! Pure request routing and header hygiene for the broker. No I/O: takes an
//! inbound path/headers and produces the outbound URI + headers.

use crate::broker::config::Upstream;
use anyhow::Result;
use http::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, HOST};
use http::Uri;

#[cfg(test)]
mod tests {
    use super::*;
    use http::uri::{Authority, Scheme};

    fn upstream(name: &str, base_path: &str) -> Upstream {
        Upstream {
            name: name.into(),
            scheme: Scheme::HTTPS,
            authority: Authority::from_static("api.example.com"),
            base_path: base_path.into(),
            header_name: AUTHORIZATION,
            header_value: HeaderValue::from_static("Bearer secret-xyz"),
        }
    }

    #[test]
    fn matches_first_segment_and_returns_rest() {
        let ups = vec![upstream("openai", "")];
        let (u, rest) = match_upstream(&ups, "/openai/v1/models").unwrap();
        assert_eq!(u.name, "openai");
        assert_eq!(rest, "/v1/models");
    }

    #[test]
    fn matches_bare_name_to_root() {
        let ups = vec![upstream("openai", "")];
        let (_, rest) = match_upstream(&ups, "/openai").unwrap();
        assert_eq!(rest, "/");
    }

    #[test]
    fn unknown_name_does_not_match() {
        let ups = vec![upstream("openai", "")];
        assert!(match_upstream(&ups, "/stripe/x").is_none());
        assert!(match_upstream(&ups, "/").is_none());
    }

    #[test]
    fn builds_outbound_uri_with_query_and_base_path() {
        let u = upstream("anthropic", "/base");
        let (uri, _) = build_outbound(&u, "/v1/messages", Some("beta=1"), &HeaderMap::new()).unwrap();
        assert_eq!(uri.to_string(), "https://api.example.com/base/v1/messages?beta=1");
    }

    #[test]
    fn injects_secret_and_strips_client_auth() {
        let u = upstream("openai", "");
        let mut client = HeaderMap::new();
        client.insert(AUTHORIZATION, HeaderValue::from_static("Bearer AGENT-PROVIDED"));
        client.insert(HeaderName::from_static("content-type"), HeaderValue::from_static("application/json"));
        let (_, headers) = build_outbound(&u, "/v1/x", None, &client).unwrap();
        assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer secret-xyz");
        assert_eq!(headers.get(HOST).unwrap(), "api.example.com");
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
    }

    #[test]
    fn strips_hop_by_hop_headers() {
        let u = upstream("openai", "");
        let mut client = HeaderMap::new();
        client.insert(HeaderName::from_static("connection"), HeaderValue::from_static("keep-alive"));
        client.insert(HeaderName::from_static("transfer-encoding"), HeaderValue::from_static("chunked"));
        let (_, headers) = build_outbound(&u, "/x", None, &client).unwrap();
        assert!(headers.get("connection").is_none());
        assert!(headers.get("transfer-encoding").is_none());
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --lib broker::router 2>&1 | tail -20`
Expected: FAIL to compile — `match_upstream`, `build_outbound` not defined. (Remember to add `pub mod router;` to `src/broker/mod.rs`.)

- [ ] **Step 3: Implement the router**

Add `pub mod router;` to `src/broker/mod.rs`, then add above the tests in `router.rs`:

```rust
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn match_upstream<'a>(upstreams: &'a [Upstream], path: &str) -> Option<(&'a Upstream, String)> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let (name, rest) = match trimmed.split_once('/') {
        Some((n, r)) => (n, format!("/{r}")),
        None => (trimmed, "/".to_string()),
    };
    if name.is_empty() {
        return None;
    }
    upstreams.iter().find(|u| u.name == name).map(|u| (u, rest))
}

pub fn build_outbound(
    up: &Upstream,
    rest: &str,
    query: Option<&str>,
    client_headers: &HeaderMap,
) -> Result<(Uri, HeaderMap)> {
    let mut path_and_query = format!("{}{}", up.base_path, rest);
    if let Some(q) = query {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    let uri = Uri::builder()
        .scheme(up.scheme.clone())
        .authority(up.authority.clone())
        .path_and_query(path_and_query)
        .build()?;

    let mut headers = HeaderMap::new();
    for (name, value) in client_headers.iter() {
        let lc = name.as_str().to_ascii_lowercase();
        // Drop hop-by-hop, any client Authorization, and any header the
        // upstream template injects — the agent must not override or probe it.
        if HOP_BY_HOP.contains(&lc.as_str())
            || name == AUTHORIZATION
            || name == up.header_name
            || name == HOST
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    headers.insert(up.header_name.clone(), up.header_value.clone());
    let host = HeaderValue::from_str(up.authority.as_str())?;
    headers.insert(HOST, host);
    Ok((uri, headers))
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --lib broker::router 2>&1 | tail -20`
Expected: PASS.

- [ ] **Step 5: Lint + commit**

Run: `cargo clippy --all-targets -- -D warnings 2>&1 | tail -5 && cargo fmt --check`
Expected: clean.

```bash
git add src/broker/mod.rs src/broker/router.rs
git commit -m "feat(broker): pure request router + header hygiene"
```

---

### Task 4: Streaming relay body + serve loop (integration)

**Files:**
- Create: `src/broker/body.rs`
- Create: `src/broker/serve.rs`
- Modify: `src/broker/mod.rs` (add `pub mod body;`, `pub mod serve;`, re-export `Broker`)
- Test: inline `#[cfg(test)]` in `src/broker/body.rs`; `tests/integration_broker.rs`

**Interfaces:**
- Consumes: `BrokerSettings`, `Upstream` (Task 1); `match_upstream`, `build_outbound` (Task 3); `AuditEvent::http_request` (Task 2); `AuditHandle`.
- Produces:
  - `src/broker/body.rs`: `pub struct MeteredBody<B>` with `pub fn new(inner: B, counter: Arc<AtomicU64>) -> Self` and `pub fn with_on_end(inner: B, counter: Arc<AtomicU64>, on_end: Box<dyn FnOnce() + Send>) -> Self`, implementing `http_body::Body<Data = Bytes, Error = B::Error>` for `B: Body<Data = Bytes> + Unpin`.
  - `src/broker/serve.rs`: `pub struct Broker` with `pub async fn bind(settings: BrokerSettings, audit: AuditHandle) -> anyhow::Result<Broker>`, `pub fn local_addr(&self) -> anyhow::Result<SocketAddr>`, `pub async fn run(self) -> anyhow::Result<()>`, `pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> anyhow::Result<()>`.

- [ ] **Step 1: Write the failing body test**

Create `src/broker/body.rs`:

```rust
//! A streaming body wrapper that counts data bytes as they flow and fires a
//! one-shot callback when the stream ends or is dropped. Used to emit the
//! broker audit row after the response has fully streamed, with exact byte
//! counts, without buffering.

use bytes::Bytes;
use http_body::{Body, Frame};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

pub struct MeteredBody<B> {
    inner: B,
    counter: Arc<AtomicU64>,
    on_end: Option<Box<dyn FnOnce() + Send>>,
}

impl<B> MeteredBody<B> {
    pub fn new(inner: B, counter: Arc<AtomicU64>) -> Self {
        MeteredBody { inner, counter, on_end: None }
    }

    pub fn with_on_end(inner: B, counter: Arc<AtomicU64>, on_end: Box<dyn FnOnce() + Send>) -> Self {
        MeteredBody { inner, counter, on_end: Some(on_end) }
    }
}

impl<B> Body for MeteredBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.counter.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                if let Some(cb) = self.on_end.take() {
                    cb();
                }
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

impl<B> Drop for MeteredBody<B> {
    fn drop(&mut self) {
        // Fires on client disconnect / early drop if the stream never reached
        // its end frame, so an audit row is emitted exactly once either way.
        if let Some(cb) = self.on_end.take() {
            cb();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};

    #[tokio::test]
    async fn counts_bytes_and_fires_on_end_once() {
        let counter = Arc::new(AtomicU64::new(0));
        let fired = Arc::new(AtomicU64::new(0));
        let fired2 = fired.clone();
        let body = MeteredBody::with_on_end(
            Full::new(Bytes::from_static(b"hello world")),
            counter.clone(),
            Box::new(move || {
                fired2.fetch_add(1, Ordering::Relaxed);
            }),
        );
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected, Bytes::from_static(b"hello world"));
        assert_eq!(counter.load(Ordering::Relaxed), 11);
        assert_eq!(fired.load(Ordering::Relaxed), 1);
    }
}
```

`Full<Bytes>` has error type `Infallible`; `MeteredBody<Full<Bytes>>` therefore has `Error = Infallible`, matching `B::Error`. Good.

- [ ] **Step 2: Run the body test to verify it fails, then passes**

Add `pub mod body;` to `src/broker/mod.rs`.

Run: `cargo test --lib broker::body 2>&1 | tail -20`
Expected: FAIL first only if the module isn't wired; once `body.rs` exists with the code above it should PASS. If it fails to compile, fix imports (`http_body` and `http_body_util` come transitively via `hyper`/`http-body-util`; add `http-body = "1"` to `Cargo.toml` `[dependencies]` if `http_body` is not directly resolvable).

- [ ] **Step 3: Write the failing integration test**

Create `tests/integration_broker.rs`:

```rust
//! End-to-end broker tests against a local mock upstream (plain HTTP, no
//! Docker). Proves: the injected header reaches the upstream with the real
//! secret; the agent-side request carries no key (and any key it sends is
//! stripped); body/method/query forward intact; an audit row is written with
//! no secret; unknown upstream -> 404.

use bytes::Bytes;
use agent_shieldr::audit::AuditHandle;
use agent_shieldr::broker::config::{BrokerFileConfig, Upstream, UpstreamDef};
use agent_shieldr::broker::serve::Broker;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::net::TcpListener;

/// A mock upstream that echoes, as JSON, the method, path, and the
/// `authorization` header it actually received.
async fn spawn_mock_upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<Incoming>| async move {
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("<none>")
                                .to_string();
                            let method = req.method().to_string();
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let json = format!(
                                "{{\"method\":\"{method}\",\"path\":\"{path}\",\"auth\":\"{auth}\",\"body_len\":{}}}",
                                body.len()
                            );
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(json))))
                        }),
                    )
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

async fn start_broker(base_url: &str) -> String {
    std::env::set_var("DBS_IT_SECRET", "sk-real-999");
    let file = BrokerFileConfig {
        listen: Some("127.0.0.1:0".into()),
        upstream: vec![UpstreamDef {
            name: "svc".into(),
            base_url: base_url.into(),
            header: None,
            secret: Some("${DBS_IT_SECRET}".into()),
        }],
    };
    let settings = agent_shieldr::broker::config::resolve_broker(&file, false).unwrap();
    let broker = Broker::bind(settings, AuditHandle::disabled()).await.unwrap();
    let addr = broker.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = broker.run().await;
    });
    format!("http://{addr}")
}

fn client() -> hyper_util::client::legacy::Client<
    hyper_util::client::legacy::connect::HttpConnector,
    Full<Bytes>,
> {
    hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build_http()
}

#[tokio::test]
async fn injects_secret_and_forwards_request() {
    let upstream = spawn_mock_upstream().await;
    let broker = start_broker(&upstream).await;

    let req = Request::builder()
        .method("POST")
        .uri(format!("{broker}/svc/v1/things?q=1"))
        // Agent supplies a bogus key; the broker must strip it.
        .header("authorization", "Bearer AGENT-BOGUS")
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();

    assert!(text.contains("\"method\":\"POST\""), "got {text}");
    assert!(text.contains("\"path\":\"/v1/things\""), "got {text}");
    // The real secret reached the upstream; the agent's bogus key did not.
    assert!(text.contains("\"auth\":\"Bearer sk-real-999\""), "got {text}");
    assert!(!text.contains("AGENT-BOGUS"), "got {text}");
    assert!(text.contains("\"body_len\":7"), "got {text}");
}

#[tokio::test]
async fn unknown_upstream_is_404() {
    let upstream = spawn_mock_upstream().await;
    let broker = start_broker(&upstream).await;
    let req = Request::builder()
        .uri(format!("{broker}/nope/x"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
```

- [ ] **Step 4: Run the integration test to verify it fails**

Run: `cargo test --test integration_broker 2>&1 | tail -20`
Expected: FAIL to compile — `agent_shieldr::broker::serve::Broker` not defined.

- [ ] **Step 5: Implement the serve loop**

Add `pub mod serve;` and `pub use serve::Broker;` to `src/broker/mod.rs`. Create `src/broker/serve.rs`:

```rust
//! Broker server: accepts loopback HTTP connections, routes each request to a
//! configured upstream, injects the secret header, and streams the exchange
//! over verified TLS. One audit row per request, emitted after the response
//! body finishes streaming.

use crate::audit::{AuditEvent, AuditHandle};
use crate::broker::body::MeteredBody;
use crate::broker::config::{BrokerSettings, Upstream};
use crate::broker::router;
use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;

type ResBody = BoxBody<Bytes, hyper::Error>;
type HttpClient = Client<HttpsConnector<HttpConnector>, BoxBody<Bytes, hyper::Error>>;

pub struct BrokerShared {
    pub settings: BrokerSettings,
    pub audit: AuditHandle,
    pub client: HttpClient,
}

pub struct Broker {
    listener: TcpListener,
    shared: Arc<BrokerShared>,
}

impl Broker {
    pub async fn bind(settings: BrokerSettings, audit: AuditHandle) -> Result<Broker> {
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .context("loading native root certificates for broker TLS")?
            .https_or_http() // https for real APIs; http allowed for local mock upstreams/tests
            .enable_http1()
            .build();
        let client: HttpClient = Client::builder(TokioExecutor::new()).build(https);
        let listener = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding broker {}", settings.listen))?;
        let shared = Arc::new(BrokerShared { settings, audit, client });
        Ok(Broker { listener, shared })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        self.run_until(std::future::pending::<()>()).await
    }

    pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok((socket, peer)) => {
                        let shared = self.shared.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(socket);
                            let service = service_fn(move |req| {
                                handle(req, peer, shared.clone())
                            });
                            if let Err(e) = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, service)
                                .await
                            {
                                tracing::debug!(%peer, error = %e, "broker connection ended");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "broker accept failed; continuing");
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                },
                _ = &mut shutdown => {
                    tracing::info!("broker shutdown signal received");
                    return Ok(());
                }
            }
        }
    }
}

fn json_status(status: StatusCode, msg: &str) -> Response<ResBody> {
    let body = Full::new(Bytes::from(format!("{{\"error\":\"{msg}\"}}")))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(hyper::header::CONTENT_TYPE, hyper::header::HeaderValue::from_static("application/json"));
    resp
}

async fn handle(
    req: Request<Incoming>,
    peer: SocketAddr,
    shared: Arc<BrokerShared>,
) -> Result<Response<ResBody>, hyper::Error> {
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|s| s.to_string());

    let (up, rest) = match router::match_upstream(&shared.settings.upstreams, &path) {
        Some(m) => m,
        None => {
            let mut e = AuditEvent::http_request(&session_id(peer), "-", method.as_str(), &path);
            e.status = Some(404);
            e.client_addr = Some(peer.to_string());
            shared.audit.emit(e);
            return Ok(json_status(StatusCode::NOT_FOUND, "no such broker upstream"));
        }
    };
    let up_name = up.name.clone();

    let (uri, headers) = match router::build_outbound(up, &rest, query.as_deref(), req.headers()) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::debug!(%err, "broker outbound build failed");
            let mut e = AuditEvent::http_request(&session_id(peer), &up_name, method.as_str(), &path);
            e.status = Some(502);
            e.client_addr = Some(peer.to_string());
            shared.audit.emit(e);
            return Ok(json_status(StatusCode::BAD_GATEWAY, "bad upstream request"));
        }
    };

    // Meter the request body as it streams upstream.
    let req_counter = Arc::new(AtomicU64::new(0));
    let (mut parts, incoming) = req.into_parts();
    parts.uri = uri;
    parts.headers = headers;
    let metered_req_body = MeteredBody::new(incoming, req_counter.clone()).boxed();
    let outbound = Request::from_parts(parts, metered_req_body);

    let upstream_resp = match shared.client.request(outbound).await {
        Ok(r) => r,
        Err(err) => {
            tracing::debug!(%err, upstream = %up_name, "broker upstream request failed");
            let mut e = AuditEvent::http_request(&session_id(peer), &up_name, method.as_str(), &path);
            e.status = Some(502);
            e.duration_ms = Some(started.elapsed().as_millis() as u64);
            e.client_addr = Some(peer.to_string());
            shared.audit.emit(e);
            return Ok(json_status(StatusCode::BAD_GATEWAY, "upstream request failed"));
        }
    };

    // Meter the response body; emit the audit row when it finishes (or drops).
    let status = upstream_resp.status();
    let resp_counter = Arc::new(AtomicU64::new(0));
    let audit = shared.audit.clone();
    let session = session_id(peer);
    let peer_s = peer.to_string();
    let method_s = method.as_str().to_string();
    let path_s = path.clone();
    let req_counter_for_end = req_counter.clone();
    let resp_counter_for_end = resp_counter.clone();
    let on_end: Box<dyn FnOnce() + Send> = Box::new(move || {
        let mut e = AuditEvent::http_request(&session, &up_name, &method_s, &path_s);
        e.status = Some(status.as_u16());
        e.req_bytes = Some(req_counter_for_end.load(Ordering::Relaxed));
        e.resp_bytes = Some(resp_counter_for_end.load(Ordering::Relaxed));
        e.duration_ms = Some(started.elapsed().as_millis() as u64);
        e.client_addr = Some(peer_s);
        audit.emit(e);
    });

    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let metered = MeteredBody::with_on_end(resp_body, resp_counter, on_end).boxed();
    Ok(Response::from_parts(resp_parts, metered))
}

/// Per-request session id derived from the peer; the broker has no long-lived
/// session state, so the peer address is a sufficient correlator in the log.
fn session_id(peer: SocketAddr) -> String {
    format!("broker-{peer}")
}
```

Notes for the implementer:
- `Incoming` (server request body) and the upstream response body both have `Error = hyper::Error`, so `MeteredBody<_>::boxed()` yields `BoxBody<Bytes, hyper::Error>` on both sides — matching `ResBody` and the client's request-body type.
- `with_native_roots()` returns a `Result` in `hyper-rustls` 0.27; the `?`/`.context()` handles it. If the pinned version returns the builder directly, drop the `?`.
- The `Full::map_err(|never| match never {})` turns `Infallible` into `hyper::Error` for the error-response body type.

- [ ] **Step 6: Run all broker tests to verify they pass**

Run: `cargo test --lib broker 2>&1 | tail -20 && cargo test --test integration_broker 2>&1 | tail -20`
Expected: PASS (unit + both integration tests).

- [ ] **Step 7: Lint + commit**

Run: `cargo clippy --all-targets -- -D warnings 2>&1 | tail -5 && cargo fmt --check`
Expected: clean.

```bash
git add src/broker/mod.rs src/broker/body.rs src/broker/serve.rs tests/integration_broker.rs Cargo.toml Cargo.lock
git commit -m "feat(broker): streaming relay, metered audit, hyper serve loop"
```

---

### Task 5: Config wiring + `agent-shieldr broker` run mode + co-launch

**Files:**
- Modify: `src/config.rs` (`ConfigFile`/`Profile` broker fields; `Settings.broker_file`; `load_broker_file`; `Command::Broker` + `BrokerArgs`; `RunArgs` gains `--broker-listen`)
- Modify: `src/main.rs` (`broker` dispatch; co-launch in `run()`; shared shutdown)
- Test: extend `tests/integration_broker.rs`

**Interfaces:**
- Consumes: `broker::config::{BrokerFileConfig, resolve_broker}`, `broker::serve::Broker`, `audit::spawn_writer`.
- Produces:
  - `config::ConfigFile.broker: Option<BrokerFileConfig>`; `config::Profile.broker: Option<BrokerFileConfig>`.
  - `config::Settings.broker_file: Option<BrokerFileConfig>` (raw; resolved in `main.rs` with `allow_remote`).
  - `pub fn config::load_broker_file(args: &BrokerArgs) -> anyhow::Result<BrokerFileConfig>` (for the standalone subcommand; errors if no broker section exists).
  - `config::Command::Broker(BrokerArgs)` with `BrokerArgs { action: Option<BrokerAction>, config, profile, listen, allow_remote, audit }`.

- [ ] **Step 1: Add serde fields**

In `src/config.rs`:

- Add `use crate::broker::config::BrokerFileConfig;` near the top imports.
- In `struct ConfigFile`, add:

```rust
    #[serde(default)]
    pub broker: Option<BrokerFileConfig>,
```

- In `struct Profile`, add:

```rust
    #[serde(default)]
    pub broker: Option<BrokerFileConfig>,
```

- In `struct Settings`, add:

```rust
    /// Raw broker config (resolved in main.rs with allow_remote). None when no
    /// broker section is configured. When Some, the broker co-launches with
    /// the DB proxy.
    pub broker_file: Option<BrokerFileConfig>,
```

- [ ] **Step 2: Populate `broker_file` in `resolve()`**

In `config::resolve`, after the profile is selected and before building `Settings`, add:

```rust
    let broker_file = profile.broker.clone().or_else(|| file.as_ref().and_then(|f| f.broker.clone()));
    let broker_file = apply_broker_listen_override(broker_file, args.broker_listen.as_deref());
```

Add `broker_file,` to the `Settings { ... }` literal.

Add `--broker-listen` to `RunArgs`:

```rust
    /// Override the broker listen address (co-launch with the DB proxy).
    #[arg(long = "broker-listen")]
    pub broker_listen: Option<String>,
```

Add the helper near the other config helpers:

```rust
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
```

- [ ] **Step 3: Add the `broker` subcommand + args**

In `src/config.rs`, extend `enum Command`:

```rust
    /// Run or manage the HTTP secret broker
    Broker(BrokerArgs),
```

Add the arg structs:

```rust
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
```

Add `load_broker_file` for the standalone run mode:

```rust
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
        .ok_or_else(|| {
            AgentShieldrError::Config("no [broker] section found in config".into())
        })?;
    Ok(apply_broker_listen_override(Some(broker), args.listen.as_deref()).unwrap())
}
```

- [ ] **Step 4: Wire `main.rs` — dispatch + co-launch**

In `src/main.rs`:

- Add imports: `use agent_shieldr::config::{BrokerArgs, BrokerAction};` and `use agent_shieldr::broker;`.
- Add the match arm in `main()`:

```rust
        Some(Command::Broker(args)) => broker_cmd(args),
```

- Add the co-launch to `run()`. Replace the per-engine `run_until(shutdown_signal())` calls so both the DB proxy and (optionally) the broker share one shutdown. Concretely, before the `match settings.engine` block, build the shared shutdown and resolve the broker:

```rust
    // Shared shutdown: one OS-signal watcher fans out to both services.
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = sd_tx.send(true);
    });
    let db_shutdown = {
        let mut rx = sd_rx.clone();
        async move { let _ = rx.wait_for(|v| *v).await; }
    };

    // Optionally co-launch the broker.
    let broker_task = if let Some(bf) = settings.broker_file.clone() {
        let bset = broker::config::resolve_broker(&bf, settings.allow_remote)?;
        let b = broker::Broker::bind(bset, audit.clone()).await?;
        let baddr = b.local_addr()?;
        print_broker_url(baddr, &settings.broker_file);
        let mut rx = sd_rx.clone();
        let shutdown = async move { let _ = rx.wait_for(|v| *v).await; };
        Some(tokio::spawn(async move { b.run_until(shutdown).await }))
    } else {
        None
    };
```

Then, inside each engine arm, change `proxy.run_until(shutdown_signal())` to `proxy.run_until(db_shutdown)` (move `db_shutdown` in — it is created once above; if the borrow checker complains about moving into a match arm, hoist the proxy build/run out of the match into a single `run_db_proxy(settings, audit).await` helper that returns after the DB proxy exits). After the DB proxy result and `audit_drain.flush().await`, join the broker task:

```rust
    if let Some(t) = broker_task {
        let _ = t.await;
    }
```

Add a small printer:

```rust
fn print_broker_url(addr: std::net::SocketAddr, _cfg: &Option<agent_shieldr::config::BrokerFileConfig>) {
    println!("  broker: http://{addr}/<name>  (point each SDK's base URL here)");
}
```

- Add the `broker_cmd` function:

```rust
#[tokio::main]
async fn broker_cmd(args: BrokerArgs) -> Result<()> {
    match args.action {
        Some(BrokerAction::Add(a)) => return broker::manage::add(&a),
        Some(BrokerAction::List(a)) => return broker::manage::list(&a),
        Some(BrokerAction::Rm(a)) => return broker::manage::remove(&a),
        None => {}
    }
    // Run mode.
    let bf = config::load_broker_file(&args)?;
    let bset = broker::config::resolve_broker(&bf, args.allow_remote)?;
    let audit_path = args.audit.clone().unwrap_or_else(config::default_audit_path);
    let audit = audit::spawn_writer(&audit_path).await?;
    let broker = broker::Broker::bind(bset, audit.clone()).await?;
    let addr = broker.local_addr()?;
    println!("agent-shieldr broker listening on http://{addr}");
    println!("  point each SDK base URL at http://{addr}/<name>");
    let result = broker.run_until(shutdown_signal()).await;
    audit.flush().await;
    result
}
```

(`broker::manage` is created in Task 6; to keep this task compiling on its own, add a temporary `pub mod manage;` with stub `pub fn add/list/remove` that `bail!("implemented in next task")`, OR sequence Task 6 before enabling the `action` arms. Simplest: implement Task 6 immediately after and run the two together. For a clean per-task gate, stub `manage` here and fill it in Task 6.)

- [ ] **Step 5: Add a co-launch smoke test**

Append to `tests/integration_broker.rs`:

```rust
#[tokio::test]
async fn broker_only_resolution_roundtrips() {
    std::env::set_var("DBS_IT_SMOKE", "s3cr3t");
    let file = agent_shieldr::broker::config::BrokerFileConfig {
        listen: Some("127.0.0.1:0".into()),
        upstream: vec![agent_shieldr::broker::config::UpstreamDef {
            name: "svc".into(),
            base_url: "https://example.com".into(),
            header: None,
            secret: Some("${DBS_IT_SMOKE}".into()),
        }],
    };
    let settings = agent_shieldr::broker::config::resolve_broker(&file, false).unwrap();
    let broker = agent_shieldr::broker::Broker::bind(settings, agent_shieldr::audit::AuditHandle::disabled())
        .await
        .unwrap();
    assert!(broker.local_addr().unwrap().port() > 0);
}
```

- [ ] **Step 6: Build, test, lint**

Run: `cargo build 2>&1 | tail -5 && cargo test --test integration_broker 2>&1 | tail -10 && cargo clippy --all-targets -- -D warnings 2>&1 | tail -5 && cargo fmt --check`
Expected: builds, tests pass, clippy clean.

- [ ] **Step 7: Commit**

```bash
git add src/config.rs src/main.rs tests/integration_broker.rs src/broker/mod.rs
git commit -m "feat(broker): config wiring, agent-shieldr broker run mode, DB co-launch"
```

---

### Task 6: `broker add | list | rm` config editing (non-secret)

**Files:**
- Create: `src/broker/manage.rs`
- Modify: `src/broker/mod.rs` (`pub mod manage;`)
- Test: inline `#[cfg(test)]` in `src/broker/manage.rs`

**Interfaces:**
- Consumes: `config::{BrokerAddArgs, BrokerListArgs, BrokerRmArgs}`.
- Produces: `pub fn add(a: &BrokerAddArgs) -> anyhow::Result<()>`, `pub fn list(a: &BrokerListArgs) -> anyhow::Result<()>`, `pub fn remove(a: &BrokerRmArgs) -> anyhow::Result<()>`. Also a pure, testable core: `pub fn upsert_upstream_block(existing: &str, name: &str, base_url: &str, header: Option<&str>) -> String`, `pub fn remove_upstream_block(existing: &str, name: &str) -> anyhow::Result<String>`.

The editing operates on the raw TOML text and appends/removes whole `[[broker.upstream]]` table-array blocks, preserving unrelated content and comments (a targeted text edit, not a serialize round-trip that would strip comments). `add` writes `secret = "${NAME_KEY}"` (uppercased name, non-alphanumeric → `_`) and never a secret value.

- [ ] **Step 1: Write the failing tests**

Create `src/broker/manage.rs`:

```rust
//! `agent-shieldr broker add|list|rm`: edit the *non-secret* upstream definitions
//! in agent-shieldr.toml. Never reads, prompts for, or writes a secret value; it
//! only writes a `secret = "${NAME_KEY}"` env reference.

use crate::config::{BrokerAddArgs, BrokerListArgs, BrokerRmArgs};
use anyhow::{bail, Context, Result};

/// Env-var name convention for an upstream's secret: uppercased name with
/// non-alphanumeric runs replaced by `_`, suffixed `_KEY`.
pub fn secret_env_name(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect();
    s.push_str("_KEY");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_name_convention() {
        assert_eq!(secret_env_name("openai"), "OPENAI_KEY");
        assert_eq!(secret_env_name("my-svc.1"), "MY_SVC_1_KEY");
    }

    #[test]
    fn add_appends_block_and_env_reference() {
        let out = upsert_upstream_block("", "openai", "https://api.openai.com", None);
        assert!(out.contains("[[broker.upstream]]"));
        assert!(out.contains("name = \"openai\""));
        assert!(out.contains("base_url = \"https://api.openai.com\""));
        assert!(out.contains("secret = \"${OPENAI_KEY}\""));
        // No literal secret value is ever written.
        assert!(!out.to_lowercase().contains("bearer sk-"));
    }

    #[test]
    fn add_with_custom_header() {
        let out = upsert_upstream_block("", "anthropic", "https://api.anthropic.com", Some("x-api-key: {secret}"));
        assert!(out.contains("header = \"x-api-key: {secret}\""));
    }

    #[test]
    fn add_replaces_existing_same_name() {
        let first = upsert_upstream_block("", "openai", "https://old.example", None);
        let second = upsert_upstream_block(&first, "openai", "https://new.example", None);
        assert!(second.contains("https://new.example"));
        assert!(!second.contains("https://old.example"));
        // Exactly one block for the name.
        assert_eq!(second.matches("name = \"openai\"").count(), 1);
    }

    #[test]
    fn add_preserves_unrelated_content() {
        let existing = "# my config\n[profiles.prod]\nupstream = \"postgres://x\"\n";
        let out = upsert_upstream_block(existing, "openai", "https://api.openai.com", None);
        assert!(out.contains("# my config"));
        assert!(out.contains("[profiles.prod]"));
        assert!(out.contains("[[broker.upstream]]"));
    }

    #[test]
    fn remove_deletes_only_named_block() {
        let a = upsert_upstream_block("", "openai", "https://a", None);
        let b = upsert_upstream_block(&a, "stripe", "https://b", None);
        let removed = remove_upstream_block(&b, "openai").unwrap();
        assert!(!removed.contains("name = \"openai\""));
        assert!(removed.contains("name = \"stripe\""));
    }

    #[test]
    fn remove_missing_name_is_error() {
        assert!(remove_upstream_block("", "nope").is_err());
    }
}
```

- [ ] **Step 2: Run to verify failure**

Add `pub mod manage;` to `src/broker/mod.rs`.

Run: `cargo test --lib broker::manage 2>&1 | tail -20`
Expected: FAIL to compile — `upsert_upstream_block`, `remove_upstream_block` not defined.

- [ ] **Step 3: Implement the editing core + command wrappers**

Add to `src/broker/manage.rs` above the tests:

```rust
/// Appends (or replaces) a `[[broker.upstream]]` block for `name`. Text-level
/// edit: existing content and comments are preserved; a same-named block is
/// removed first so the result has exactly one.
pub fn upsert_upstream_block(existing: &str, name: &str, base_url: &str, header: Option<&str>) -> String {
    let base = remove_upstream_block(existing, name).unwrap_or_else(|_| existing.to_string());
    let mut out = base.trim_end().to_string();
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str("[[broker.upstream]]\n");
    out.push_str(&format!("name = {}\n", toml_string(name)));
    out.push_str(&format!("base_url = {}\n", toml_string(base_url)));
    if let Some(h) = header {
        out.push_str(&format!("header = {}\n", toml_string(h)));
    }
    out.push_str(&format!("secret = {}\n", toml_string(&format!("${{{}}}", secret_env_name(name)))));
    out
}

/// Removes the `[[broker.upstream]]` block whose `name = "..."` matches.
/// Errors if no such block exists.
pub fn remove_upstream_block(existing: &str, name: &str) -> Result<String> {
    let lines: Vec<&str> = existing.lines().collect();
    let target = format!("name = {}", toml_string(name));
    // Find each [[broker.upstream]] header and the extent of its block.
    let mut blocks: Vec<(usize, usize, bool)> = Vec::new(); // (start, end_exclusive, is_target)
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "[[broker.upstream]]" {
            let start = i;
            let mut j = i + 1;
            let mut is_target = false;
            while j < lines.len() && !is_table_header(lines[j]) {
                if lines[j].trim() == target {
                    is_target = true;
                }
                j += 1;
            }
            blocks.push((start, j, is_target));
            i = j;
        } else {
            i += 1;
        }
    }
    let Some((start, end, _)) = blocks.into_iter().find(|(_, _, t)| *t) else {
        bail!("no broker upstream named {name:?} in config");
    };
    let mut kept: Vec<&str> = Vec::new();
    kept.extend_from_slice(&lines[..start]);
    kept.extend_from_slice(&lines[end..]);
    let mut result = kept.join("\n");
    // Trim any blank-line run left behind, keep a trailing newline.
    while result.contains("\n\n\n") {
        result = result.replace("\n\n\n", "\n\n");
    }
    let result = result.trim_end().to_string();
    Ok(if result.is_empty() { result } else { format!("{result}\n") })
}

fn is_table_header(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('[') && t.ends_with(']')
}

/// Minimal TOML basic-string quoting (config values here are simple names/URLs).
fn toml_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn add(a: &BrokerAddArgs) -> Result<()> {
    // base_url must parse as http/https so we fail fast on typos.
    let uri: http::Uri = a
        .base_url
        .parse()
        .with_context(|| format!("invalid base_url {:?}", a.base_url))?;
    match uri.scheme_str() {
        Some("http") | Some("https") => {}
        _ => bail!("base_url must be http/https"),
    }
    if a.name.is_empty() || a.name.contains('/') {
        bail!("upstream name must be non-empty and contain no '/'");
    }
    let existing = std::fs::read_to_string(&a.config).unwrap_or_default();
    let updated = upsert_upstream_block(&existing, &a.name, &a.base_url, a.header.as_deref());
    std::fs::write(&a.config, &updated)
        .with_context(|| format!("writing {}", a.config.display()))?;
    println!("added broker upstream {:?} -> {}", a.name, a.base_url);
    println!("set the secret in agent-shieldr's environment: {}", secret_env_name(&a.name));
    Ok(())
}

pub fn list(a: &BrokerListArgs) -> Result<()> {
    let file = crate::config::load_config_file(Some(&a.config))?;
    let broker = file
        .and_then(|f| f.broker)
        .ok_or_else(|| anyhow::anyhow!("no [broker] section in {}", a.config.display()))?;
    if broker.upstream.is_empty() {
        println!("(no broker upstreams configured)");
        return Ok(());
    }
    for u in &broker.upstream {
        let env = u
            .secret
            .as_deref()
            .and_then(|s| s.strip_prefix("${").and_then(|s| s.strip_suffix('}')))
            .map(|v| v.to_string())
            .unwrap_or_else(|| secret_env_name(&u.name));
        let state = if std::env::var(&env).map(|v| !v.is_empty()).unwrap_or(false) {
            "set"
        } else {
            "unset"
        };
        let header = u.header.as_deref().unwrap_or("Authorization: Bearer {secret}");
        println!("{:<16} {}  [{}]  {}: {env} ({state})", u.name, u.base_url, header, "secret");
    }
    Ok(())
}

pub fn remove(a: &BrokerRmArgs) -> Result<()> {
    let existing = std::fs::read_to_string(&a.config)
        .with_context(|| format!("reading {}", a.config.display()))?;
    let updated = remove_upstream_block(&existing, &a.name)?;
    std::fs::write(&a.config, &updated)
        .with_context(|| format!("writing {}", a.config.display()))?;
    println!("removed broker upstream {:?}", a.name);
    Ok(())
}
```

If Task 5 stubbed `manage`, replace the stubs with this file. Ensure `Command::Broker`'s `add/list/rm` arms call `broker::manage::{add,list,remove}`.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test --lib broker::manage 2>&1 | tail -20`
Expected: PASS.

- [ ] **Step 5: Manual smoke test of the CLI**

Run:

```bash
cd "$(mktemp -d)" && \
  "$OLDPWD/target/debug/agent-shieldr" broker add openai https://api.openai.com --config ./t.toml && \
  "$OLDPWD/target/debug/agent-shieldr" broker add anthropic https://api.anthropic.com --header 'x-api-key: {secret}' --config ./t.toml && \
  "$OLDPWD/target/debug/agent-shieldr" broker list --config ./t.toml && \
  cat ./t.toml && \
  "$OLDPWD/target/debug/agent-shieldr" broker rm openai --config ./t.toml && \
  cat ./t.toml
```

Expected: `t.toml` gains two `[[broker.upstream]]` blocks (each with a `secret = "${..._KEY}"` line and no literal secret); `list` shows both with `unset`; `rm openai` leaves only `anthropic`. (Build first with `cargo build`.)

- [ ] **Step 6: Lint + commit**

Run: `cargo clippy --all-targets -- -D warnings 2>&1 | tail -5 && cargo fmt --check`
Expected: clean.

```bash
git add src/broker/mod.rs src/broker/manage.rs
git commit -m "feat(broker): add|list|rm config editing (non-secret, comment-preserving)"
```

---

### Task 7: Docs — init template, README, DECISIONS

**Files:**
- Modify: `src/config.rs` (`INIT_TEMPLATE`)
- Modify: `README.md`
- Modify: `DECISIONS.md`
- Modify: `CLAUDE.md` (layout paragraph — add `src/broker/`)

**Interfaces:** none (documentation).

- [ ] **Step 1: Extend the init template**

In `src/config.rs`, append to the `INIT_TEMPLATE` raw string, before the closing `"#;`:

```toml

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
```

The existing test `INIT_TEMPLATE` parses as a `ConfigFile` (`config::tests`, ~line 865) still passes because the broker block is commented. Confirm:

Run: `cargo test --lib config 2>&1 | tail -10`
Expected: PASS.

- [ ] **Step 2: README section**

Add a "## HTTP secret broker" section to `README.md` after the MongoDB section. Include: the two-arrow diagram (agent → broker → api.*), the three launch shapes (`agent-shieldr broker`, co-launch via `agent-shieldr <DB_URL>`, `agent-shieldr run --profile`), the `[broker]` config example, the `broker add|list|rm` commands, and the **Limitations** paragraph verbatim in spirit from the spec (loopback trust — agent can use but not read the key; audit-only, no allowlist, so an agent could use the key to mint/echo a new one on some APIs; no response redaction; run the agent in a *separate* environment from agent-shieldr since a child inherits its env). Content to insert:

````markdown
## HTTP secret broker

Give an agent the ability to *call* a third-party API without handing it the
API key. agent-shieldr holds each key in *its own* environment and injects it at
egress; the agent points its SDK at a loopback URL.

```
agent tool ──http, 127.0.0.1:7070/openai──▶ agent-shieldr broker ──TLS, +Authorization──▶ api.openai.com
```

```toml
[broker]
listen = "127.0.0.1:7070"

[[broker.upstream]]
name = "openai"
base_url = "https://api.openai.com"
secret = "${OPENAI_KEY}"          # default header: Authorization: Bearer {secret}
```

```sh
OPENAI_KEY=sk-… agent-shieldr broker                 # broker only
OPENAI_KEY=sk-… agent-shieldr "postgres://…"         # co-launch with the DB proxy
agent-shieldr broker add openai https://api.openai.com   # write the (non-secret) block for you
agent-shieldr broker list                                # shows OPENAI_KEY: set/unset, never the value
```

The agent sets `OPENAI_BASE_URL=http://127.0.0.1:7070/openai` and calls it with
no key. Secrets are **env-only**: agent-shieldr never writes a secret to disk and
never takes one as a CLI argument.

**What this gives you, and what it doesn't.** The agent can *use* the key but
cannot *read* it — it never lands in the agent's env, logs, or `.env`. It does
**not** isolate the key from other local processes (loopback trust, same as the
DB proxy), and with audit-only enforcement (no method/path allowlist) an agent
can call the API freely — including, on some services, endpoints that mint or
echo a key. Response bodies are not redacted. Run the agent in a **separate
environment** from agent-shieldr: a child process inherits its parent's environment,
where the real secrets live.
````

- [ ] **Step 3: DECISIONS.md entries**

Append a `## HTTP secret broker` section to `DECISIONS.md` recording:

- **New dependencies:** `hyper` 1.x, `hyper-util`, `hyper-rustls`, `http-body-util`, `http` — the HTTP server+client stack the DB engines lack; chosen over `reqwest` to avoid a large transitive tree and to reuse the existing rustls plumbing / control streaming and header hygiene directly.
- **PRD "no network calls other than the upstream database" is deliberately extended** to configured third-party HTTP upstreams — that *is* the broker's purpose. Scope-limited to the explicit `[[broker.upstream]]` allowlist; unknown names 404. No telemetry, still.
- **Secrets are env-only** — a managed on-disk store (plaintext file or OS keychain) was considered and rejected: a plaintext file readable by the agent's OS user weakens "the agent can't read the key," and a keychain adds a dependency and fails on headless Linux. Env-only keeps the secret out of every file agent-shieldr controls; the `secret` HeaderValue is marked sensitive so it stays out of Debug output.
- **Audit-only enforcement (deny-by-default elsewhere):** no method/path allowlist, response redaction, or rate caps in v1 — named as future milestones. The one deny-by-default point is routing: unknown upstream name is refused.
- **Full TLS verification** to broker upstreams (native roots, cert + hostname) — these are real third-party endpoints; no relaxed modes.

Copy the exact prose you write here into the section (no placeholders).

- [ ] **Step 4: CLAUDE.md layout note**

In `CLAUDE.md`, in the "Layout" paragraph, add a sentence noting the new engine-agnostic subsystem, e.g. after the `src/net.rs` mention:

> `src/broker/` HTTP secret broker (hyper reverse proxy): `config.rs`
> env-only secret resolution + upstream validation, `router.rs` name→upstream
> match + header injection/hygiene, `body.rs` metered streaming body,
> `serve.rs` hyper serve loop + client relay, `manage.rs` `broker add|list|rm`
> config editing. Runs standalone (`agent-shieldr broker`) or co-launched with a DB
> proxy.

- [ ] **Step 5: Full build, test, lint**

Run: `just test-unit && cargo test --test integration_broker 2>&1 | tail -10 && cargo clippy --all-targets -- -D warnings 2>&1 | tail -5 && cargo fmt --check`
Expected: all green, clippy clean, no fmt diff.

- [ ] **Step 6: Commit**

```bash
git add src/config.rs README.md DECISIONS.md CLAUDE.md
git commit -m "docs(broker): init template, README section, DECISIONS, layout note"
```

---

## Self-Review

**Spec coverage:**
- Named-upstream reverse proxy, header injection, streaming, TLS → Tasks 3, 4.
- Env-only secrets, no on-disk store, no CLI secret → Task 1 (`resolve_broker` via `interpolate_env`), Global Constraints, Task 6 (writes only `${ENV}` refs).
- Config `[broker]`/`[[broker.upstream]]`, header template, `{secret}` slot, default Bearer → Task 1.
- Startup validation / fail-fast (missing env, dup name, bad URL, forbidden header, non-loopback) → Task 1.
- Launch model: standalone, co-launch, profile → Task 5.
- `agent-shieldr broker add|list|rm` (non-secret) + `init` template → Tasks 6, 7.
- Request path: route, strip prefix, strip client Authorization, inject, host rewrite, hop-by-hop, stream, 404/502 → Tasks 3, 4.
- Audit: one JSONL row, `engine=broker`, method/path/status/bytes/duration, query stripped, secret never logged, viewer arm → Tasks 2, 4.
- Dependencies + DECISIONS + limitations docs → Task 7.
- Tests: config parse, router, body, integration (header arrives, no agent key, unknown→404, streaming), CLI editing → Tasks 1–6.

**Placeholder scan:** No "TBD"/"handle edge cases"/"write tests for the above" — each test and impl step carries concrete code. The one intentional sequencing note (stub `manage` in Task 5 or implement Task 6 immediately) is called out explicitly, not left vague.

**Type consistency:** `BrokerFileConfig`/`UpstreamDef`/`BrokerSettings`/`Upstream` names match across Tasks 1, 3, 4, 5. `resolve_broker(&BrokerFileConfig, bool)` signature consistent (Tasks 1, 5, tests). `MeteredBody::{new,with_on_end}` consistent (Tasks 4). `AuditEvent::http_request(session, upstream, method, path)` + fields consistent (Tasks 2, 4). `Broker::{bind,local_addr,run,run_until}` consistent (Tasks 4, 5). `router::{match_upstream,build_outbound}` consistent (Tasks 3, 4). `manage::{add,list,remove,upsert_upstream_block,remove_upstream_block,secret_env_name}` consistent (Tasks 5, 6).
