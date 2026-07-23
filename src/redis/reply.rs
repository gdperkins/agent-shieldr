//! Reply rewrite pipeline: array truncation (Layer B), SCAN-family
//! deny-filtering, whole-value + hash-field masking (`mask_element` /
//! `mask_single`, pure per-element rewriters driven by the session's reply
//! loops), and the `MaskTally` audit accounting behind the statement
//! events' `masked` field.

use crate::audit::MaskedColumn;
use crate::masking::Strategy;
use crate::redis::classify::{RelayPlan, ReplyShape};
use crate::redis::masks::{glob_match, mask_value, KeyMaskPlan, MaskSpec};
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

/// Per-(label, strategy) counts of the masked values actually FORWARDED to
/// the client (a truncated-away element is never tallied), in first-bump
/// order. `into_audit` converts to the `MaskedColumn` list the other
/// engines' statement events carry (`None` when nothing was masked). Labels
/// come from `MaskSpec`: the rule's `key_glob`, or `key_glob.field`.
#[derive(Debug, Default)]
pub struct MaskTally {
    entries: Vec<(String, &'static str, u64)>,
}

impl MaskTally {
    pub fn new() -> MaskTally {
        MaskTally::default()
    }

    /// Counts one masked value under `label`.
    pub fn bump(&mut self, label: &str, strategy: Strategy) {
        let name = strategy.name();
        match self
            .entries
            .iter_mut()
            .find(|(l, s, _)| l == label && *s == name)
        {
            Some(entry) => entry.2 += 1,
            None => self.entries.push((label.to_string(), name, 1)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn into_audit(self) -> Option<Vec<MaskedColumn>> {
        if self.entries.is_empty() {
            return None;
        }
        Some(
            self.entries
                .into_iter()
                .map(|(column, strategy, fields)| MaskedColumn {
                    column,
                    strategy: strategy.to_string(),
                    fields,
                })
                .collect(),
        )
    }
}

/// Pairs-shape state for `mask_element`: remembers the field name seen at
/// the last even index so the following odd-index value can be matched
/// against the key's field rules. Owned by the caller's element loop and
/// passed `&mut` — `mask_element` itself stays stateless. Harmless (never
/// consulted) for non-pair shapes.
#[derive(Debug, Default)]
pub struct PairCursor {
    last_field: Option<Vec<u8>>,
}

impl PairCursor {
    pub fn new() -> PairCursor {
        PairCursor::default()
    }
}

/// Applies `spec` to one forwarded value and tallies it. Nulls carry no
/// data — passed through untallied; errors pass through unmasked (an
/// upstream error is not data; reviewed, deliberate — matches `mask_value`);
/// everything else is rewritten via `mask_value` and counted once.
fn apply_spec(spec: &MaskSpec, v: RespValue, tally: &mut MaskTally) -> RespValue {
    match v {
        RespValue::NullBulk | RespValue::NullArray | RespValue::Error(_) => v,
        other => {
            tally.bump(&spec.label, spec.strategy);
            mask_value(spec.strategy, &other)
        }
    }
}

/// Pairs semantics (HGETALL, HSCAN inner): an even index is a field NAME —
/// recorded in the cursor, never masked; an odd index is the preceding
/// field's value — masked by the field's own rule first (most specific),
/// else by the key's whole-value rule. A value whose field name is
/// unknowable (a non-bulk field element — a protocol surprise) is masked by
/// the first field rule when one exists rather than forwarded bare (fail
/// closed, same posture as `HashValues`).
fn mask_pair_element(
    kp: &KeyMaskPlan,
    index: i64,
    element: RespValue,
    tally: &mut MaskTally,
    pairs: &mut PairCursor,
) -> RespValue {
    if index % 2 == 0 {
        pairs.last_field = match &element {
            RespValue::Bulk(name) => Some(name.clone()),
            _ => None,
        };
        return element;
    }
    let spec = match pairs.last_field.take() {
        Some(field) => kp.field_mask(&field).or(kp.whole.as_ref()),
        None => kp
            .fields
            .first()
            .map(|(_, spec)| spec)
            .or(kp.whole.as_ref()),
    };
    match spec {
        Some(spec) => apply_spec(spec, element, tally),
        None => element,
    }
}

/// `HVALS`'s fail-closed action: the whole-value rule if present, else the
/// FIRST field rule — an HVALS reply is the hash's values with no field
/// names attached, so any matching field rule must over-mask every element
/// (the alternative would forward the ruled field's value unmasked).
fn hash_values_spec(kp: &KeyMaskPlan) -> Option<&MaskSpec> {
    kp.whole
        .as_ref()
        .or_else(|| kp.fields.first().map(|(_, spec)| spec))
}

/// Element rewriter for the reply loops: given the relay plan, the per-key
/// mask plans (parallel to `plan.keys` — length 1 except `MGET`), and the
/// element's index within the (inner) reply array, returns the possibly
/// rewritten element, tallying every mask applied. Per-shape semantics:
///
/// - `Values` + whole-value rule → every element masked; under `WITHSCORES`
///   only even indexes (members) — scores are untouched.
/// - `PositionalValues` (MGET) → element i masked iff `key_plans[i]` has a
///   whole-value rule.
/// - `PositionalFieldValues` (HMGET) → element i masked per
///   `plan.fields[i]`'s rule; a whole-value rule on the key masks all.
/// - `Pairs` (HGETALL) → `mask_pair_element` (field names never masked).
/// - `HashValues` (HVALS) → `hash_values_spec` over-mask, fail closed.
/// - `Scan` inners: `sscan` members masked under a whole-value rule; `zscan`
///   member positions (even) masked under it, scores untouched; `hscan` uses
///   Pairs semantics — unconditionally, so an `HSCAN … NOVALUES` reply
///   (field names only) may get odd-position names over-masked (fail closed;
///   sniffing NOVALUES out of the raw args could be spoofed by a MATCH
///   pattern of the same spelling, and under-masking is the failure mode
///   that matters); plain `scan` elements are key NAMES, never masked.
/// - Scalar shapes (`Value`/`FieldValue`) go through `mask_single`; `Opaque`
///   is never masked. Both return the element unchanged here.
pub fn mask_element(
    plan: &RelayPlan,
    key_plans: &[KeyMaskPlan],
    index: i64,
    element: RespValue,
    tally: &mut MaskTally,
    pairs: &mut PairCursor,
) -> RespValue {
    let kp0 = key_plans.first();
    match plan.shape {
        ReplyShape::Values => {
            let Some(spec) = kp0.and_then(|kp| kp.whole.as_ref()) else {
                return element;
            };
            if plan.withscores && index % 2 == 1 {
                return element; // a score, not a member
            }
            apply_spec(spec, element, tally)
        }
        ReplyShape::PositionalValues => match key_plans.get(index as usize) {
            Some(kp) => match &kp.whole {
                Some(spec) => apply_spec(spec, element, tally),
                None => element,
            },
            // More reply elements than requested keys (an upstream protocol
            // anomaly): unattributable — suppress rather than forward (fail
            // closed; untallied, since nothing legitimate was delivered).
            None => RespValue::NullBulk,
        },
        ReplyShape::PositionalFieldValues => {
            let Some(kp) = kp0 else { return element };
            match plan.fields.get(index as usize) {
                Some(field) => match kp.field_mask(field).or(kp.whole.as_ref()) {
                    Some(spec) => apply_spec(spec, element, tally),
                    None => element,
                },
                // Same anomaly posture as PositionalValues.
                None if !kp.is_empty() => RespValue::NullBulk,
                None => element,
            }
        }
        ReplyShape::Pairs => match kp0 {
            Some(kp) => mask_pair_element(kp, index, element, tally, pairs),
            None => element,
        },
        ReplyShape::HashValues => match kp0.and_then(hash_values_spec) {
            Some(spec) => apply_spec(spec, element, tally),
            None => element,
        },
        ReplyShape::Scan => {
            let Some(kp) = kp0 else { return element };
            match plan.name.as_str() {
                "sscan" => match &kp.whole {
                    Some(spec) => apply_spec(spec, element, tally),
                    None => element,
                },
                "zscan" => match &kp.whole {
                    Some(spec) if index % 2 == 0 => apply_spec(spec, element, tally),
                    _ => element,
                },
                "hscan" => mask_pair_element(kp, index, element, tally, pairs),
                // Plain SCAN: elements are key names, never values.
                _ => element,
            }
        }
        ReplyShape::Opaque | ReplyShape::Value | ReplyShape::FieldValue => element,
    }
}

/// Single-value replies (`GET`/`GETRANGE`/`LINDEX` and `HGET`): `FieldValue`
/// masks per the requested field's rule (`plan.fields[0]`), with a
/// whole-value rule on the key covering every field otherwise; `Value`
/// shapes return string/list values, which have no fields — only a
/// whole-value rule applies.
pub fn mask_single(
    plan: &RelayPlan,
    key_plan: &KeyMaskPlan,
    v: RespValue,
    tally: &mut MaskTally,
) -> RespValue {
    let spec = match plan.shape {
        ReplyShape::FieldValue => plan
            .fields
            .first()
            .and_then(|f| key_plan.field_mask(f))
            .or(key_plan.whole.as_ref()),
        _ => key_plan.whole.as_ref(),
    };
    match spec {
        Some(spec) => apply_spec(spec, v, tally),
        None => v,
    }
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
