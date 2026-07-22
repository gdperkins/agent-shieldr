//! Reply rewrite pipeline: array truncation (Layer B), SCAN-family
//! deny-filtering, whole-value + hash-field masking, cursor-id rewrite,
//! MaskCounts tallies. SCAN-family reply shape helpers land here first
//! (Task 9); the rest fill in over later tasks.

use crate::redis::classify::ReplyShape;
use crate::redis::masks::glob_match;
use crate::redis::wire::RespValue;
use anyhow::{bail, Context, Result};

/// Rows-per-array-element stride for Layer B cap accounting: `2` for `Pairs`
/// (HGETALL — field,value), for `Values` carrying `WITHSCORES`
/// (member,score), and for `HSCAN`/`ZSCAN` inner arrays (field,value /
/// member,score); `1` for every other shape (a flat array of single values).
/// A stride of 2 is what keeps truncation from ever splitting a logical pair.
pub fn row_stride(shape: ReplyShape, name: &str, withscores: bool) -> usize {
    match shape {
        ReplyShape::Pairs => 2,
        ReplyShape::Values if withscores => 2,
        ReplyShape::Scan if name == "hscan" || name == "zscan" => 2,
        _ => 1,
    }
}

/// How many leading elements of an `n`-element array may be kept so the reply
/// carries at most `budget_rows` logical rows, rounded DOWN to a `stride`
/// boundary so a pair is never split. `budget_rows * stride` is inherently
/// stride-aligned, so the answer is simply `min(n, budget_rows * stride)`:
/// when the budget does not bind (`n` fits) all `n` elements are kept
/// verbatim — including an odd tail the server itself returned — and only a
/// binding budget clamps to the aligned cap. Clamped to `0..=n`; a
/// non-positive budget keeps nothing.
pub fn allowed_elements(n: i64, stride: usize, budget_rows: i64) -> i64 {
    let cap = budget_rows.max(0).saturating_mul(stride as i64);
    n.min(cap).max(0)
}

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
    use crate::redis::classify::ReplyShape;

    #[test]
    fn row_stride_covers_pairs_withscores_and_scan_families() {
        // Pairs (HGETALL): field,value → stride 2.
        assert_eq!(row_stride(ReplyShape::Pairs, "hgetall", false), 2);
        // Values with WITHSCORES (ZRANGE …): member,score → stride 2.
        assert_eq!(row_stride(ReplyShape::Values, "zrange", true), 2);
        // Values without WITHSCORES: plain elements → stride 1.
        assert_eq!(row_stride(ReplyShape::Values, "lrange", false), 1);
        // HSCAN/ZSCAN inner arrays are pairs → stride 2.
        assert_eq!(row_stride(ReplyShape::Scan, "hscan", false), 2);
        assert_eq!(row_stride(ReplyShape::Scan, "zscan", false), 2);
        // SCAN/SSCAN inner arrays are single keys/members → stride 1.
        assert_eq!(row_stride(ReplyShape::Scan, "scan", false), 1);
        assert_eq!(row_stride(ReplyShape::Scan, "sscan", false), 1);
        // Everything else is stride 1.
        assert_eq!(row_stride(ReplyShape::HashValues, "hvals", false), 1);
        assert_eq!(row_stride(ReplyShape::Value, "get", false), 1);
    }

    #[test]
    fn allowed_elements_is_pair_aligned() {
        // Budget binds: keep exactly budget*stride elements.
        assert_eq!(allowed_elements(500, 1, 100), 100);
        assert_eq!(allowed_elements(500, 2, 100), 200);
        // Budget does NOT bind: keep all n verbatim (an odd tail is the
        // server's, not truncated by us).
        assert_eq!(allowed_elements(7, 2, 100), 7);
        // Budget binds mid-pair: round DOWN to the pair boundary.
        assert_eq!(allowed_elements(7, 2, 3), 6);
        // Degenerate inputs stay non-negative.
        assert_eq!(allowed_elements(0, 2, 100), 0);
        assert_eq!(allowed_elements(200, 2, 0), 0);
        assert_eq!(allowed_elements(200, 2, -5), 0);
    }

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
