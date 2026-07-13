//! Wire-level rewriting for masking: RowDescription parsing and DataRow field
//! replacement (with correct length recomputation).
//!
//! Masking works by replacing a field's bytes in-place, never by changing the
//! wire format. That is correct for text-typed columns because PostgreSQL's
//! binary and text representations of `text`/`varchar`/etc. are byte-identical
//! (raw UTF-8). A masked value can therefore be substituted regardless of the
//! format the client requested. See [`is_text_binary_safe`] and DECISIONS.md
//! for why the PRD's "rewrite Bind to all-text" mechanism is NOT used (it
//! corrupts non-masked binary columns for drivers that decode by their own
//! requested format, e.g. tokio-postgres).

use super::{apply_strategy, Strategy};
use anyhow::{bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};

#[derive(Debug, Clone)]
pub struct FieldDesc {
    pub name: String,
    pub table_oid: u32,
    pub attnum: i16,
    pub type_oid: u32,
    pub format: i16,
}

/// True when a type's binary wire encoding is byte-identical to its text
/// encoding, so a text mask can be substituted even under binary format.
/// Conservative allowlist of string-like built-in types.
pub fn is_text_binary_safe(type_oid: u32) -> bool {
    matches!(
        type_oid,
        18      // char
        | 19    // name
        | 25    // text
        | 114   // json (no distinct binary encoding)
        | 142   // xml
        | 705   // unknown
        | 1042  // bpchar
        | 1043  // varchar
        | 2275 // cstring
    )
}

/// Parses a RowDescription ('T') payload into per-field descriptors.
pub fn parse_row_description(payload: &[u8]) -> Result<Vec<FieldDesc>> {
    let mut p = payload;
    if p.remaining() < 2 {
        bail!("short RowDescription");
    }
    let nfields = p.get_i16();
    let mut fields = Vec::with_capacity(nfields.max(0) as usize);
    for _ in 0..nfields {
        let mut name = Vec::new();
        loop {
            if !p.has_remaining() {
                bail!("unterminated field name in RowDescription");
            }
            let b = p.get_u8();
            if b == 0 {
                break;
            }
            name.push(b);
        }
        if p.remaining() < 18 {
            bail!("short field descriptor in RowDescription");
        }
        let table_oid = p.get_u32();
        let attnum = p.get_i16();
        let type_oid = p.get_u32();
        let _typlen = p.get_i16();
        let _typmod = p.get_i32();
        let format = p.get_i16();
        fields.push(FieldDesc {
            name: String::from_utf8_lossy(&name).into_owned(),
            table_oid,
            attnum,
            type_oid,
            format,
        });
    }
    Ok(fields)
}

/// Rewrites a DataRow ('D') payload according to the per-field mask vector.
/// Returns `None` when no field needed masking (caller relays the original
/// frame untouched — the passthrough fast path).
pub fn rewrite_data_row(payload: &[u8], masks: &[Option<Strategy>]) -> Result<Option<Bytes>> {
    if masks.iter().all(Option::is_none) {
        return Ok(None);
    }
    let mut p = payload;
    if p.remaining() < 2 {
        bail!("short DataRow");
    }
    let nfields = p.get_i16();
    let mut out = BytesMut::with_capacity(payload.len());
    out.put_i16(nfields);
    let mut changed = false;
    for idx in 0..nfields {
        if p.remaining() < 4 {
            bail!("short DataRow field");
        }
        let len = p.get_i32();
        let strategy = masks.get(idx as usize).copied().flatten();
        if len < 0 {
            // NULL input stays NULL regardless of strategy.
            out.put_i32(-1);
            continue;
        }
        let len = len as usize;
        if p.remaining() < len {
            bail!("DataRow field overruns message");
        }
        let value = &p.chunk()[..len];
        match strategy {
            Some(s) => {
                match apply_strategy(s, value) {
                    Some(masked) => {
                        out.put_i32(masked.len() as i32);
                        out.put_slice(&masked);
                    }
                    None => out.put_i32(-1), // strategy null → SQL NULL
                }
                changed = true;
            }
            None => {
                out.put_i32(len as i32);
                out.put_slice(value);
            }
        }
        p.advance(len);
    }
    if changed {
        Ok(Some(out.freeze()))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row_description() -> Vec<u8> {
        // two fields: "id" (oid 100, att 1, int4, binary), "email" (text, text)
        let mut b = BytesMut::new();
        b.put_i16(2);
        b.put_slice(b"id\0");
        b.put_u32(100);
        b.put_i16(1);
        b.put_u32(23); // int4
        b.put_i16(4);
        b.put_i32(-1);
        b.put_i16(1);
        b.put_slice(b"email\0");
        b.put_u32(100);
        b.put_i16(2);
        b.put_u32(25); // text
        b.put_i16(-1);
        b.put_i32(-1);
        b.put_i16(0);
        b.to_vec()
    }

    #[test]
    fn parses_row_description() {
        let fields = parse_row_description(&sample_row_description()).unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "id");
        assert_eq!(fields[0].table_oid, 100);
        assert_eq!(fields[0].attnum, 1);
        assert_eq!(fields[0].type_oid, 23);
        assert_eq!(fields[0].format, 1);
        assert_eq!(fields[1].name, "email");
        assert_eq!(fields[1].type_oid, 25);
        assert_eq!(fields[1].format, 0);
    }

    #[test]
    fn text_types_are_binary_safe() {
        assert!(is_text_binary_safe(25)); // text
        assert!(is_text_binary_safe(1043)); // varchar
        assert!(!is_text_binary_safe(23)); // int4
        assert!(!is_text_binary_safe(3802)); // jsonb
    }

    fn sample_data_row(values: &[Option<&[u8]>]) -> Vec<u8> {
        let mut b = BytesMut::new();
        b.put_i16(values.len() as i16);
        for v in values {
            match v {
                Some(v) => {
                    b.put_i32(v.len() as i32);
                    b.put_slice(v);
                }
                None => b.put_i32(-1),
            }
        }
        b.to_vec()
    }

    #[test]
    fn passthrough_when_no_masks() {
        let row = sample_data_row(&[Some(b"1"), Some(b"a@b.c")]);
        assert!(rewrite_data_row(&row, &[None, None]).unwrap().is_none());
    }

    #[test]
    fn masks_selected_field_and_recomputes_lengths() {
        let row = sample_data_row(&[Some(b"1"), Some(b"a@b.c")]);
        let out = rewrite_data_row(&row, &[None, Some(Strategy::Redact)])
            .unwrap()
            .unwrap();
        let expected = sample_data_row(&[Some(b"1"), Some(b"[MASKED]")]);
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn null_stays_null_and_null_strategy_produces_null() {
        let row = sample_data_row(&[None, Some(b"x")]);
        let out = rewrite_data_row(&row, &[Some(Strategy::Hash), Some(Strategy::Null)])
            .unwrap()
            .unwrap();
        let expected = sample_data_row(&[None, None]);
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn masks_text_value_under_binary_format() {
        // A binary-requested text column: its bytes are still the raw string,
        // so byte replacement is correct with no format change.
        let row = sample_data_row(&[Some(&7i32.to_be_bytes()), Some(b"a@b.c")]);
        let out = rewrite_data_row(&row, &[None, Some(Strategy::Redact)])
            .unwrap()
            .unwrap();
        let expected = sample_data_row(&[Some(&7i32.to_be_bytes()), Some(b"[MASKED]")]);
        assert_eq!(&out[..], &expected[..]);
    }
}
