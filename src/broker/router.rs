//! Pure request routing and header hygiene for the broker. No I/O: takes an
//! inbound path/headers and produces the outbound URI + headers.

use crate::broker::config::Upstream;
use anyhow::Result;
use http::header::{HeaderMap, HeaderValue, AUTHORIZATION, HOST};
use http::Uri;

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

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::HeaderName;
    use http::uri::{Authority, Scheme};

    fn upstream(name: &str, base_path: &str) -> Upstream {
        upstream_with_header(
            name,
            base_path,
            AUTHORIZATION,
            HeaderValue::from_static("Bearer secret-xyz"),
        )
    }

    fn upstream_with_header(
        name: &str,
        base_path: &str,
        header_name: HeaderName,
        header_value: HeaderValue,
    ) -> Upstream {
        Upstream {
            name: name.into(),
            scheme: Scheme::HTTPS,
            authority: Authority::from_static("api.example.com"),
            base_path: base_path.into(),
            header_name,
            header_value,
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
        let (uri, _) =
            build_outbound(&u, "/v1/messages", Some("beta=1"), &HeaderMap::new()).unwrap();
        assert_eq!(
            uri.to_string(),
            "https://api.example.com/base/v1/messages?beta=1"
        );
    }

    #[test]
    fn injects_secret_and_strips_client_auth() {
        let u = upstream("openai", "");
        let mut client = HeaderMap::new();
        client.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer AGENT-PROVIDED"),
        );
        client.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        let (_, headers) = build_outbound(&u, "/v1/x", None, &client).unwrap();
        assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer secret-xyz");
        assert_eq!(headers.get(HOST).unwrap(), "api.example.com");
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
    }

    #[test]
    fn strips_client_override_of_non_authorization_injected_header() {
        // The upstream injects a NON-Authorization header (x-api-key). A client
        // that supplies its own x-api-key must have it stripped and replaced by
        // the injected secret — exercising the `name == up.header_name` branch
        // independently of the `name == AUTHORIZATION` branch. A regression that
        // dropped that branch would let the agent override/probe the secret.
        let u = upstream_with_header(
            "vendor",
            "",
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("secret-abc"),
        );
        let mut client = HeaderMap::new();
        client.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("client-forged"),
        );
        // A stray client Authorization is still stripped even though the upstream
        // injects a different header.
        client.insert(AUTHORIZATION, HeaderValue::from_static("Bearer AGENT"));
        let (_, headers) = build_outbound(&u, "/v1/x", None, &client).unwrap();
        // Exactly one x-api-key value, and it is the injected secret — not
        // appended alongside the client's forged value.
        let injected: Vec<&HeaderValue> = headers.get_all("x-api-key").iter().collect();
        assert_eq!(injected.len(), 1);
        assert_eq!(injected[0], "secret-abc");
        // The client's Authorization was dropped (upstream injects x-api-key,
        // not Authorization, so nothing re-adds it).
        assert!(headers.get(AUTHORIZATION).is_none());
    }

    #[test]
    fn strips_hop_by_hop_headers() {
        let u = upstream("openai", "");
        let mut client = HeaderMap::new();
        client.insert(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("keep-alive"),
        );
        client.insert(
            HeaderName::from_static("transfer-encoding"),
            HeaderValue::from_static("chunked"),
        );
        let (_, headers) = build_outbound(&u, "/x", None, &client).unwrap();
        assert!(headers.get("connection").is_none());
        assert!(headers.get("transfer-encoding").is_none());
    }
}
