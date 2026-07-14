//! Text- and binary-protocol row rewriting for masked resultsets. Pure
//! functions over one logical (reassembled) row payload; the session owns
//! framing. `Ok(None)` = no masked slot in this row shape, relay verbatim.

use anyhow::{bail, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};

use crate::masking::{apply_strategy, Strategy};
use crate::mysql::packets::read_lenenc_int;

fn put_lenenc_str(out: &mut BytesMut, v: &[u8]) {
    match v.len() {
        n if n < 0xFB => out.put_u8(n as u8),
        n if n <= 0xFFFF => {
            out.put_u8(0xFC);
            out.put_u16_le(n as u16);
        }
        n if n <= 0xFF_FFFF => {
            out.put_u8(0xFD);
            out.put_uint_le(n as u64, 3);
        }
        n => {
            out.put_u8(0xFE);
            out.put_u64_le(n as u64);
        }
    }
    out.put_slice(v);
}

/// Rewrites one text-protocol row: per column `0xFB` (NULL) or a lenenc
/// string. NULL inputs stay NULL regardless of strategy.
pub fn rewrite_text_row(payload: &[u8], masks: &[Option<Strategy>]) -> Result<Option<Bytes>> {
    if masks.iter().all(Option::is_none) {
        return Ok(None);
    }
    let mut b = payload;
    let mut out = BytesMut::with_capacity(payload.len());
    for mask in masks {
        let Some(&first) = b.first() else {
            bail!("text row has fewer values than columns");
        };
        if first == 0xFB {
            b = &b[1..];
            out.put_u8(0xFB); // NULL stays NULL
            continue;
        }
        let before = b;
        let len = read_lenenc_int(&mut b).context("malformed text row value")? as usize;
        if b.len() < len {
            bail!("text row value truncated");
        }
        let value = &b[..len];
        b = &b[len..];
        match mask {
            None => {
                let consumed = before.len() - b.len();
                out.put_slice(&before[..consumed]);
            }
            Some(strategy) => match apply_strategy(*strategy, value) {
                Some(masked) => put_lenenc_str(&mut out, &masked),
                None => out.put_u8(0xFB),
            },
        }
    }
    if !b.is_empty() {
        bail!("trailing bytes after the last text row value");
    }
    Ok(Some(out.freeze()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masking::Strategy;

    fn lenenc(v: &[u8]) -> Vec<u8> {
        let mut out = vec![v.len() as u8]; // test values stay < 0xFB
        out.extend_from_slice(v);
        out
    }

    fn row(cells: &[Option<&[u8]>]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in cells {
            match c {
                None => out.push(0xFB),
                Some(v) => out.extend_from_slice(&lenenc(v)),
            }
        }
        out
    }

    #[test]
    fn passthrough_when_no_slot_masked() {
        let payload = row(&[Some(b"1"), Some(b"a@x.io")]);
        assert!(rewrite_text_row(&payload, &[None, None]).unwrap().is_none());
    }

    #[test]
    fn masks_string_slot_and_keeps_others_verbatim() {
        let payload = row(&[Some(b"1"), Some(b"a@x.io"), None]);
        let masks = [None, Some(Strategy::Redact), None];
        let out = rewrite_text_row(&payload, &masks).unwrap().unwrap();
        assert_eq!(&out[..], &row(&[Some(b"1"), Some(b"[MASKED]"), None])[..]);
    }

    #[test]
    fn null_strategy_and_null_input_both_yield_null() {
        // Slot 0: NULL input stays NULL even under a masking strategy.
        // Slot 1: Null strategy (incl. degraded slots) → 0xFB.
        let payload = row(&[None, Some(b"42")]);
        let masks = [Some(Strategy::Redact), Some(Strategy::Null)];
        let out = rewrite_text_row(&payload, &masks).unwrap().unwrap();
        assert_eq!(&out[..], &row(&[None, None])[..]);
    }

    #[test]
    fn partial_is_deterministic_through_the_row() {
        let payload = row(&[Some(b"123456789")]);
        let out = rewrite_text_row(&payload, &[Some(Strategy::Partial)])
            .unwrap()
            .unwrap();
        assert_eq!(&out[..], &row(&[Some(b"*****6789")])[..]);
    }

    #[test]
    fn malformed_rows_are_errors() {
        // Truncated value.
        let mut bad = vec![5u8];
        bad.extend_from_slice(b"ab");
        assert!(rewrite_text_row(&bad, &[Some(Strategy::Redact)]).is_err());
        // Fewer cells than columns.
        assert!(rewrite_text_row(&[], &[Some(Strategy::Redact)]).is_err());
        // Trailing garbage after the last cell.
        let mut trail = row(&[Some(b"x")]);
        trail.push(0x01);
        assert!(rewrite_text_row(&trail, &[Some(Strategy::Redact)]).is_err());
    }
}
