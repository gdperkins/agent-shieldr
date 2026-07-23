//! `agent-shieldr log`: pretty-print the JSONL audit log, optionally following it.

use super::AuditEvent;
use anyhow::{Context, Result};
use colored::Colorize;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

pub fn print_log(path: &Path, tail: bool) -> Result<()> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("opening audit log {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut offset: u64 = 0;

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            if !tail {
                return Ok(());
            }
            // Follow: poll for appended data.
            std::thread::sleep(std::time::Duration::from_millis(250));
            let file = std::fs::File::open(path)?;
            let mut r = BufReader::new(file);
            r.seek(SeekFrom::Start(offset))?;
            reader = r;
            continue;
        }
        offset += n as u64;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEvent>(trimmed) {
            Ok(event) => println!("{}", format_event(&event)),
            Err(_) => println!("{}", trimmed.dimmed()),
        }
    }
}

fn format_event(e: &AuditEvent) -> String {
    let ts = e.ts.as_str().dimmed();
    let decision = match e.decision.as_deref() {
        Some("allowed") => "allowed ".green(),
        Some("rewritten") => "rewritten".yellow(),
        Some("rejected") => "rejected ".red(),
        _ => match e.event.as_str() {
            "connect" => "connect ".cyan(),
            "disconnect" => "disconn ".cyan(),
            "mask_summary" => "masksum ".magenta(),
            "http_request" => "http    ".blue(),
            other => other.normal(),
        },
    };

    let mut parts = vec![format!("{ts} {decision}")];

    if let Some(sql) = &e.sql {
        let flat = sql.split_whitespace().collect::<Vec<_>>().join(" ");
        let truncated: String = if flat.chars().count() > 120 {
            let mut s: String = flat.chars().take(119).collect();
            s.push('…');
            s
        } else {
            flat
        };
        parts.push(truncated);
    } else if let Some(addr) = &e.client_addr {
        parts.push(addr.clone());
    } else if let Some(method) = &e.method {
        let upstream = e.upstream.as_deref().unwrap_or("?");
        let path = e.path.as_deref().unwrap_or("?");
        parts.push(format!("{upstream} {method} {path}"));
    }

    if let Some(rows) = e.rows {
        parts.push(format!("rows={rows}").dimmed().to_string());
    }
    if let Some(masked) = &e.masked {
        if !masked.is_empty() {
            parts.push(
                format!("masked_cols={}", masked.len())
                    .magenta()
                    .to_string(),
            );
        }
    }
    if let Some(status) = e.status {
        parts.push(format!("status={status}").dimmed().to_string());
    }
    if let Some(req_bytes) = e.req_bytes {
        parts.push(format!("req_bytes={req_bytes}").dimmed().to_string());
    }
    if let Some(resp_bytes) = e.resp_bytes {
        parts.push(format!("resp_bytes={resp_bytes}").dimmed().to_string());
    }
    if let Some(reason) = &e.reason {
        parts.push(format!("({reason})").dimmed().to_string());
    }
    parts.join(" ")
}
