//! Text- and binary-protocol row rewriting for masked resultsets. Pure
//! functions over one logical (reassembled) row payload; the session owns
//! framing. `Ok(None)` = no masked slot in this row shape, relay verbatim.

use anyhow::{bail, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use mysql_common::constants::ColumnType;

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

/// Byte length of one non-NULL binary-protocol value of type `t` starting at
/// `buf`. Unknown types are errors: a width guess would silently corrupt
/// every later column (fail closed; the caller tears the session down).
fn binary_value_len(t: ColumnType, buf: &[u8]) -> Result<usize> {
    use ColumnType::*;
    Ok(match t {
        MYSQL_TYPE_TINY => 1,
        MYSQL_TYPE_SHORT | MYSQL_TYPE_YEAR => 2,
        MYSQL_TYPE_LONG | MYSQL_TYPE_INT24 | MYSQL_TYPE_FLOAT => 4,
        MYSQL_TYPE_LONGLONG | MYSQL_TYPE_DOUBLE => 8,
        MYSQL_TYPE_DATE | MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP | MYSQL_TYPE_TIME => {
            1 + *buf
                .first()
                .context("length-prefixed time value truncated")? as usize
        }
        MYSQL_TYPE_DECIMAL
        | MYSQL_TYPE_NEWDECIMAL
        | MYSQL_TYPE_BIT
        | MYSQL_TYPE_JSON
        | MYSQL_TYPE_TINY_BLOB
        | MYSQL_TYPE_MEDIUM_BLOB
        | MYSQL_TYPE_LONG_BLOB
        | MYSQL_TYPE_BLOB
        | MYSQL_TYPE_VAR_STRING
        | MYSQL_TYPE_VARCHAR
        | MYSQL_TYPE_STRING
        | MYSQL_TYPE_GEOMETRY
        | MYSQL_TYPE_ENUM
        | MYSQL_TYPE_SET => {
            let mut b = buf;
            let n = read_lenenc_int(&mut b).context("lenenc value truncated")? as usize;
            (buf.len() - b.len())
                .checked_add(n)
                .context("lenenc value length overflows")?
        }
        other => bail!("unsupported binary column type {other:?} in masked resultset"),
    })
}

/// Rewrites one binary-protocol row. Masked string slots get replaced lenenc
/// bytes; masked slots whose effective strategy is Null get their null-bitmap
/// bit set and their value bytes dropped. NULL inputs stay NULL.
pub fn rewrite_binary_row(
    payload: &[u8],
    masks: &[Option<Strategy>],
    types: &[ColumnType],
) -> Result<Option<Bytes>> {
    if masks.iter().all(Option::is_none) {
        return Ok(None);
    }
    if payload.first() != Some(&0x00) {
        bail!("binary row must start with a 0x00 header byte");
    }
    let ncols = masks.len();
    let bitmap_len = (ncols + 7 + 2) / 8;
    if payload.len() < 1 + bitmap_len {
        bail!("binary row shorter than its null bitmap");
    }
    let old_bitmap = &payload[1..1 + bitmap_len];
    let mut new_bitmap = old_bitmap.to_vec();
    let mut b = &payload[1 + bitmap_len..];
    let mut values = BytesMut::with_capacity(payload.len());

    for i in 0..ncols {
        let byte = (i + 2) / 8;
        let bit = 1u8 << ((i + 2) % 8);
        if old_bitmap[byte] & bit != 0 {
            continue; // NULL stays NULL — no value bytes on the wire
        }
        let len = binary_value_len(types[i], b)?;
        if b.len() < len {
            bail!("binary row value truncated");
        }
        let raw = &b[..len];
        b = &b[len..];
        match masks[i] {
            None => values.put_slice(raw),
            Some(Strategy::Null) => new_bitmap[byte] |= bit, // drop the value
            Some(strategy) => {
                // Only text-maskable slots carry a non-Null effective
                // strategy (columns.rs degrades the rest) — always lenenc.
                let mut vb = raw;
                let vlen = read_lenenc_int(&mut vb).context("masked slot is not lenenc")? as usize;
                if vb.len() != vlen {
                    bail!("masked lenenc value length mismatch");
                }
                match apply_strategy(strategy, vb) {
                    Some(masked) => put_lenenc_str(&mut values, &masked),
                    None => new_bitmap[byte] |= bit,
                }
            }
        }
    }
    if !b.is_empty() {
        bail!("trailing bytes after the last binary row value");
    }

    let mut out = BytesMut::with_capacity(1 + bitmap_len + values.len());
    out.put_u8(0x00);
    out.put_slice(&new_bitmap);
    out.put_slice(&values);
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

    use mysql_common::constants::ColumnType::*;

    /// Builds a binary row: 0x00 header, null bitmap (offset 2), values.
    fn brow(cells: &[Option<&[u8]>]) -> Vec<u8> {
        let n = cells.len();
        let mut out = vec![0u8; 1 + (n + 7 + 2) / 8];
        for (i, c) in cells.iter().enumerate() {
            if c.is_none() {
                out[1 + (i + 2) / 8] |= 1 << ((i + 2) % 8);
            }
        }
        for c in cells.iter().flatten() {
            out.extend_from_slice(c);
        }
        out
    }

    #[test]
    fn binary_passthrough_when_no_slot_masked() {
        let payload = brow(&[Some(&[0x2A, 0, 0, 0])]);
        assert!(rewrite_binary_row(&payload, &[None], &[MYSQL_TYPE_LONG])
            .unwrap()
            .is_none());
    }

    #[test]
    fn binary_masks_string_slot_in_place() {
        // Columns: LONG(4 bytes), VAR_STRING(lenenc "a@x.io"), DOUBLE(8).
        let mut s = vec![6u8];
        s.extend_from_slice(b"a@x.io");
        let payload = brow(&[
            Some(&[1, 0, 0, 0]),
            Some(&s),
            Some(&[0, 0, 0, 0, 0, 0, 0x24, 0x40]),
        ]);
        let masks = [None, Some(Strategy::Redact), None];
        let types = [MYSQL_TYPE_LONG, MYSQL_TYPE_VAR_STRING, MYSQL_TYPE_DOUBLE];
        let out = rewrite_binary_row(&payload, &masks, &types)
            .unwrap()
            .unwrap();
        let mut expect_s = vec![8u8];
        expect_s.extend_from_slice(b"[MASKED]");
        let expected = brow(&[
            Some(&[1, 0, 0, 0]),
            Some(&expect_s),
            Some(&[0, 0, 0, 0, 0, 0, 0x24, 0x40]),
        ]);
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn binary_null_strategy_sets_bitmap_and_drops_value() {
        // An INT column with an effective Null strategy (degraded): the bit
        // flips on and the 4 value bytes disappear.
        let payload = brow(&[Some(&[7, 0, 0, 0]), Some(&[1u8, b'x'])]);
        let masks = [Some(Strategy::Null), None];
        let types = [MYSQL_TYPE_LONG, MYSQL_TYPE_VAR_STRING];
        let out = rewrite_binary_row(&payload, &masks, &types)
            .unwrap()
            .unwrap();
        let expected = brow(&[None, Some(&[1u8, b'x'])]);
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn binary_null_input_stays_null_under_mask() {
        let payload = brow(&[None]);
        let out = rewrite_binary_row(
            &payload,
            &[Some(Strategy::Redact)],
            &[MYSQL_TYPE_VAR_STRING],
        )
        .unwrap()
        .unwrap();
        assert_eq!(&out[..], &brow(&[None])[..]);
    }

    #[test]
    fn binary_width_table_walks_every_type() {
        // One masked trailing string column PROVES every preceding width was
        // walked correctly: any miscount corrupts the lenenc parse and errors.
        let date = [4u8, 0xE7, 0x07, 7, 14]; // 2023-07-14, len-prefixed
        let time = [8u8, 0, 1, 0, 0, 0, 1, 2, 3];
        let dec = [3u8, b'1', b'.', b'5']; // NEWDECIMAL is lenenc
        let s = [1u8, b'z'];
        let payload = brow(&[
            Some(&[1]),                            // TINY
            Some(&[1, 0]),                         // SHORT
            Some(&[1, 0, 0, 0]),                   // LONG
            Some(&[1, 0, 0, 0]),                   // INT24 (4 bytes, NOT 3)
            Some(&[0xE7, 0x07]),                   // YEAR (2 bytes)
            Some(&[1, 0, 0, 0, 0, 0, 0, 0]),       // LONGLONG
            Some(&[0, 0, 0x80, 0x3F]),             // FLOAT
            Some(&[0, 0, 0, 0, 0, 0, 0xF0, 0x3F]), // DOUBLE
            Some(&date),                           // DATETIME
            Some(&time),                           // TIME
            Some(&dec),                            // NEWDECIMAL
            Some(&s),                              // VAR_STRING ← masked
        ]);
        let mut masks = vec![None; 12];
        masks[11] = Some(Strategy::Redact);
        let types = [
            MYSQL_TYPE_TINY,
            MYSQL_TYPE_SHORT,
            MYSQL_TYPE_LONG,
            MYSQL_TYPE_INT24,
            MYSQL_TYPE_YEAR,
            MYSQL_TYPE_LONGLONG,
            MYSQL_TYPE_FLOAT,
            MYSQL_TYPE_DOUBLE,
            MYSQL_TYPE_DATETIME,
            MYSQL_TYPE_TIME,
            MYSQL_TYPE_NEWDECIMAL,
            MYSQL_TYPE_VAR_STRING,
        ];
        let out = rewrite_binary_row(&payload, &masks, &types)
            .unwrap()
            .unwrap();
        let mut masked = vec![8u8];
        masked.extend_from_slice(b"[MASKED]");
        assert!(out.ends_with(&masked));
        // Everything before the masked column is byte-identical.
        assert_eq!(
            &out[..out.len() - masked.len()],
            &payload[..payload.len() - s.len()]
        );
    }

    #[test]
    fn binary_malformed_rows_are_errors() {
        // Wrong header byte.
        assert!(
            rewrite_binary_row(&[0x01, 0x00], &[Some(Strategy::Redact)], &[MYSQL_TYPE_LONG])
                .is_err()
        );
        // Truncated fixed-width value.
        let payload = brow(&[Some(&[1, 0])]); // LONG needs 4
        assert!(rewrite_binary_row(&payload, &[Some(Strategy::Null)], &[MYSQL_TYPE_LONG]).is_err());
        // Unsupported/unknown type in a masked row shape fails closed.
        let p2 = brow(&[Some(&[0u8])]);
        assert!(rewrite_binary_row(&p2, &[Some(Strategy::Redact)], &[MYSQL_TYPE_NULL]).is_err());
    }
}
