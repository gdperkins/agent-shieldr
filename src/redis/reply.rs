//! Reply rewrite pipeline: array truncation (Layer B), SCAN-family
//! deny-filtering, whole-value + hash-field masking, cursor-id rewrite,
//! MaskCounts tallies. SCAN-family reply shape helpers land here first
//! (Task 9); the rest fill in over later tasks.

use crate::redis::masks::glob_match;
use crate::redis::wire::RespValue;
use anyhow::{bail, Context, Result};

/// Extracts `[cursor, inner]` from a buffered SCAN-family reply
/// (`SCAN`/`SSCAN`/`HSCAN`/`ZSCAN` all share this shape: a 2-element array —
/// the next cursor as a bulk-string decimal, then the inner result array).
/// Anything else is a shape surprise and fails closed: the caller must not
/// forward a value it cannot account for.
pub fn split_scan_reply(v: RespValue) -> Result<(u64, Vec<RespValue>)> {
    let RespValue::Array(mut items) = v else {
        bail!("SCAN reply is not an array");
    };
    if items.len() != 2 {
        bail!(
            "SCAN reply array has {} element(s), expected 2",
            items.len()
        );
    }
    // Pop from the end: [cursor, inner] → inner first, then cursor.
    let inner = match items.pop() {
        Some(RespValue::Array(inner)) => inner,
        _ => bail!("SCAN reply's second element is not an array"),
    };
    let cursor_bytes = match items.pop() {
        Some(RespValue::Bulk(b)) => b,
        _ => bail!("SCAN reply's cursor element is not a bulk string"),
    };
    let cursor = std::str::from_utf8(&cursor_bytes)
        .context("SCAN reply cursor is not valid UTF-8")?
        .parse::<u64>()
        .context("SCAN reply cursor is not a valid u64")?;
    Ok((cursor, inner))
}

/// Rebuilds a `[cursor, inner]` SCAN-family reply from its parts (the
/// `split_scan_reply` inverse), for forwarding to the client after
/// filtering/accounting.
pub fn rebuild_scan_reply(cursor: u64, inner: Vec<RespValue>) -> RespValue {
    RespValue::Array(vec![
        RespValue::Bulk(cursor.to_string().into_bytes()),
        RespValue::Array(inner),
    ])
}

/// Plain-`SCAN` replies only (a cursor over the whole KEYSPACE): drops
/// inner elements — each one a key — matching any deny glob. Not applicable
/// to `SSCAN`/`HSCAN`/`ZSCAN`, whose inner elements are members/fields of a
/// single key, not keys themselves (and that key is already deny-checked at
/// classify time). A non-`Bulk` element (protocol surprise) is left as-is;
/// deny-matching only ever drops recognizable key strings.
pub fn filter_scan_keys(inner: Vec<RespValue>, deny: &[String]) -> (Vec<RespValue>, u64) {
    let mut kept = Vec::with_capacity(inner.len());
    let mut dropped = 0u64;
    for item in inner {
        let denied = match &item {
            RespValue::Bulk(key) => deny.iter().any(|glob| glob_match(glob.as_bytes(), key)),
            _ => false,
        };
        if denied {
            dropped += 1;
        } else {
            kept.push(item);
        }
    }
    (kept, dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_scan_reply_rejects_non_array() {
        assert!(split_scan_reply(RespValue::Int(1)).is_err());
        assert!(split_scan_reply(RespValue::Simple(b"OK".to_vec())).is_err());
    }

    #[test]
    fn split_scan_reply_rejects_wrong_arity() {
        assert!(split_scan_reply(RespValue::Array(vec![RespValue::Bulk(b"0".to_vec())])).is_err());
        assert!(split_scan_reply(RespValue::Array(vec![
            RespValue::Bulk(b"0".to_vec()),
            RespValue::Array(vec![]),
            RespValue::Array(vec![]),
        ]))
        .is_err());
    }

    #[test]
    fn split_scan_reply_rejects_non_bulk_cursor_or_non_array_inner() {
        assert!(split_scan_reply(RespValue::Array(vec![
            RespValue::Int(0),
            RespValue::Array(vec![]),
        ]))
        .is_err());
        assert!(split_scan_reply(RespValue::Array(vec![
            RespValue::Bulk(b"0".to_vec()),
            RespValue::Bulk(b"not an array".to_vec()),
        ]))
        .is_err());
        assert!(split_scan_reply(RespValue::Array(vec![
            RespValue::Bulk(b"not a number".to_vec()),
            RespValue::Array(vec![]),
        ]))
        .is_err());
    }

    #[test]
    fn filter_scan_keys_passes_non_bulk_elements_through() {
        // Defensive: a non-Bulk element (protocol surprise) is kept, not
        // dropped — only recognizable key strings are deny-matched.
        let inner = vec![RespValue::Int(7)];
        let (kept, dropped) = filter_scan_keys(inner, &["*".to_string()]);
        assert_eq!(dropped, 0);
        assert_eq!(kept, vec![RespValue::Int(7)]);
    }

    #[test]
    fn filter_scan_keys_empty_deny_keeps_everything() {
        let inner = vec![
            RespValue::Bulk(b"a".to_vec()),
            RespValue::Bulk(b"b".to_vec()),
        ];
        let (kept, dropped) = filter_scan_keys(inner.clone(), &[]);
        assert_eq!(dropped, 0);
        assert_eq!(kept, inner);
    }
}
