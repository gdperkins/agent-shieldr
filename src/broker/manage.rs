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
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    s.push_str("_KEY");
    s
}

/// Appends (or replaces) a `[[broker.upstream]]` block for `name`. Text-level
/// edit: existing content and comments are preserved; a same-named block is
/// removed first so the result has exactly one.
pub fn upsert_upstream_block(
    existing: &str,
    name: &str,
    base_url: &str,
    header: Option<&str>,
) -> String {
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
    out.push_str(&format!(
        "secret = {}\n",
        toml_string(&format!("${{{}}}", secret_env_name(name)))
    ));
    out
}

/// Removes the `[[broker.upstream]]` block whose `name = "..."` matches.
/// Errors if no such block exists.
pub fn remove_upstream_block(existing: &str, name: &str) -> Result<String> {
    let lines: Vec<&str> = existing.lines().collect();
    let target = format!("name = {}", toml_string(name));
    // Find each [[broker.upstream]] header and the extent of its block. A
    // block ends at the next table-header line ([...] or [[...]]) or EOF.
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
    Ok(if result.is_empty() {
        result
    } else {
        format!("{result}\n")
    })
}

/// True for any TOML table-header line, `[table]` or `[[array-of-tables]]`
/// (the latter is a superset of the former by prefix/suffix `[`/`]`).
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
    // Fail closed on control characters: `toml_string` only escapes `\` and
    // `"`, so a raw newline/tab/control char would produce invalid TOML and
    // could break the line-based block matching. Reject rather than emit
    // multi-line escapes.
    if a.name.chars().any(|c| c.is_ascii_control()) {
        bail!("upstream name must not contain control characters");
    }
    if let Some(h) = &a.header {
        if h.chars().any(|c| c.is_ascii_control()) {
            bail!("header must not contain control characters");
        }
    }
    // Only a genuinely-absent file is treated as empty. Any other read error
    // (permission denied, non-UTF-8, path is a directory, transient IO) must
    // abort so `add` never overwrites unreadable-but-present content with just
    // the new block. Mirrors the `with_context` pattern in `remove()`.
    let existing = match std::fs::read_to_string(&a.config) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", a.config.display())),
    };
    let updated = upsert_upstream_block(&existing, &a.name, &a.base_url, a.header.as_deref());
    std::fs::write(&a.config, &updated)
        .with_context(|| format!("writing {}", a.config.display()))?;
    println!("added broker upstream {:?} -> {}", a.name, a.base_url);
    println!(
        "set the secret in agent-shieldr's environment: {}",
        secret_env_name(&a.name)
    );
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
        let header = u
            .header
            .as_deref()
            .unwrap_or("Authorization: Bearer {secret}");
        println!(
            "{:<16} {}  [{}]  secret: {env} ({state})",
            u.name, u.base_url, header
        );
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
        let out = upsert_upstream_block(
            "",
            "anthropic",
            "https://api.anthropic.com",
            Some("x-api-key: {secret}"),
        );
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

    #[test]
    fn add_config_path_is_directory_errors_without_truncating() {
        // A path that exists but is not a readable file (a directory) must
        // abort — `add` must NOT treat the read failure as "empty" and then
        // overwrite. The directory must survive intact.
        let dir = tempfile::tempdir().unwrap();
        let args = BrokerAddArgs {
            name: "openai".into(),
            base_url: "https://api.openai.com".into(),
            header: None,
            config: dir.path().to_path_buf(),
        };
        assert!(add(&args).is_err());
        // The directory was neither truncated nor replaced by a file.
        assert!(dir.path().exists());
        assert!(dir.path().is_dir());
    }

    #[test]
    fn add_control_char_in_name_or_header_errors_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("t.toml");

        // Newline in the name is rejected, no file written.
        let bad_name = BrokerAddArgs {
            name: "open\nai".into(),
            base_url: "https://api.openai.com".into(),
            header: None,
            config: cfg.clone(),
        };
        assert!(add(&bad_name).is_err());
        assert!(!cfg.exists());

        // Newline in the header is rejected, no file written.
        let bad_header = BrokerAddArgs {
            name: "openai".into(),
            base_url: "https://api.openai.com".into(),
            header: Some("X-Api-Key: {secret}\nX-Injected: 1".into()),
            config: cfg.clone(),
        };
        assert!(add(&bad_header).is_err());
        assert!(!cfg.exists());
    }
}
