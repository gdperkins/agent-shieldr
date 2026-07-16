//! Broker configuration: serde types, validation, and env-sourced secret
//! resolution. Secrets are read only from the environment via `${ENV}`; this
//! module never persists or logs a secret value.

use anyhow::{bail, Context, Result};
use http::header::{HeaderName, HeaderValue};
use http::uri::{Authority, Scheme, Uri};
use serde::Deserialize;
use std::net::SocketAddr;

pub const DEFAULT_BROKER_LISTEN: &str = "127.0.0.1:7070";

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
    let listen_raw = file
        .listen
        .clone()
        .unwrap_or_else(|| DEFAULT_BROKER_LISTEN.to_string());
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
            bail!(
                "broker upstream name {:?} must be non-empty and contain no '/'",
                def.name
            );
        }
        if !seen.insert(def.name.clone()) {
            bail!("duplicate broker upstream name {:?}", def.name);
        }

        let base: Uri = def.base_url.parse().with_context(|| {
            format!(
                "broker upstream {:?}: invalid base_url {:?}",
                def.name, def.base_url
            )
        })?;
        let scheme = base
            .scheme()
            .filter(|s| *s == &Scheme::HTTP || *s == &Scheme::HTTPS)
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "broker upstream {:?}: base_url must be http/https",
                    def.name
                )
            })?;
        let authority = base.authority().cloned().ok_or_else(|| {
            anyhow::anyhow!("broker upstream {:?}: base_url must have a host", def.name)
        })?;
        let base_path = base.path().trim_end_matches('/').to_string();

        let secret_raw = def
            .secret
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("broker upstream {:?}: missing `secret`", def.name))?;
        // Env-only, fail closed: the secret must be a single, whole-field
        // `${ENV_VAR}` reference. `interpolate_env` returns literals unchanged,
        // so without this guard a secret typed directly into the config file (or
        // a mixed template like `pre-${VAR}`) would be silently accepted.
        let inner_ok = secret_raw.starts_with("${")
            && secret_raw.ends_with('}')
            && secret_raw.matches("${").count() == 1
            && {
                let var = &secret_raw[2..secret_raw.len() - 1];
                !var.is_empty() && !var.contains(['$', '{', '}'])
            };
        if !inner_ok {
            bail!(
                "broker upstream {:?}: `secret` must be a single ${{ENV_VAR}} reference \
                 (env-only; literal or templated secrets are not allowed)",
                def.name
            );
        }
        // Env-only: interpolate_env errors if the referenced variable is unset.
        let secret = crate::config::interpolate_env(secret_raw)
            .with_context(|| format!("broker upstream {:?}: resolving secret", def.name))?;
        if secret.is_empty() {
            bail!("broker upstream {:?}: resolved secret is empty", def.name);
        }

        let template = def
            .header
            .as_deref()
            .unwrap_or("Authorization: Bearer {secret}");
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
        BrokerFileConfig {
            listen: None,
            upstream: defs,
        }
    }

    #[test]
    fn resolves_default_bearer_header() {
        std::env::set_var("DBS_TEST_OPENAI", "sk-test-123");
        let cfg = file(vec![def(
            "openai",
            "https://api.openai.com",
            None,
            "${DBS_TEST_OPENAI}",
        )]);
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
        let cfg = file(vec![def(
            "x",
            "https://h",
            Some("Authorization: Bearer static"),
            "${DBS_TEST_H}",
        )]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn header_targeting_host_is_error() {
        std::env::set_var("DBS_TEST_HH", "s");
        let cfg = file(vec![def(
            "x",
            "https://h",
            Some("Host: {secret}"),
            "${DBS_TEST_HH}",
        )]);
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

    #[test]
    fn literal_secret_is_error() {
        let cfg = file(vec![def("x", "https://h", None, "sk-literal-nope")]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn partial_template_secret_is_error() {
        // Set the var so the failure is the whole-field format check, not "unset".
        std::env::set_var("DBS_TEST_X", "s");
        let cfg = file(vec![def("x", "https://h", None, "pre-${DBS_TEST_X}")]);
        assert!(resolve_broker(&cfg, false).is_err());
    }

    #[test]
    fn empty_string_secret_is_error() {
        let cfg = file(vec![def("x", "https://h", None, "")]);
        assert!(resolve_broker(&cfg, false).is_err());
    }
}
