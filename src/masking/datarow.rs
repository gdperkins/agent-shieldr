//! Wire-level rewriting for masking: RowDescription parsing, DataRow field
//! replacement (with correct length recomputation), and Bind result-format
//! forcing to text.

use super::{apply_strategy, Strategy};
use anyhow::{bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};

#[derive(Debug, Clone)]
pub struct FieldDesc {
    pub name: String,
    pub table_oid: u32,
    pub attnum: i16,
    pub format: i16,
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
        let _type_oid = p.get_u32();
        let _typlen = p.get_i16();
        let _typmod = p.get_i32();
        let format = p.get_i16();
        fields.push(FieldDesc {
            name: String::from_utf8_lossy(&name).into_owned(),
            table_oid,
            attnum,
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

/// Rewrites a Bind ('B') payload so that ALL result columns use the text
/// format (a single format code 0), guaranteeing masked values can be
/// substituted as text. Returns the new payload, plus whether it differed.
pub fn force_text_results(payload: &[u8]) -> Result<(Bytes, bool)> {
    let mut p = payload;

    // portal name + statement name (NUL-terminated)
    let mut consumed = 0usize;
    for _ in 0..2 {
        loop {
            if !p.has_remaining() {
                bail!("short Bind message");
            }
            let b = p.get_u8();
            consumed += 1;
            if b == 0 {
                break;
            }
        }
    }

    // parameter format codes
    if p.remaining() < 2 {
        bail!("short Bind message (param formats)");
    }
    let n_param_formats = p.get_i16();
    consumed += 2;
    let fmt_bytes = n_param_formats.max(0) as usize * 2;
    if p.remaining() < fmt_bytes {
        bail!("Bind param formats overrun");
    }
    p.advance(fmt_bytes);
    consumed += fmt_bytes;

    // parameters
    if p.remaining() < 2 {
        bail!("short Bind message (params)");
    }
    let n_params = p.get_i16();
    consumed += 2;
    for _ in 0..n_params.max(0) {
        if p.remaining() < 4 {
            bail!("Bind param overrun");
        }
        let len = p.get_i32();
        consumed += 4;
        if len > 0 {
            if p.remaining() < len as usize {
                bail!("Bind param value overrun");
            }
            p.advance(len as usize);
            consumed += len as usize;
        }
    }

    // Existing result-format section (everything after `consumed`).
    let existing = &payload[consumed..];
    let already_all_text = existing == [0u8, 0] // zero codes → all text
        || existing == [0u8, 1, 0, 0]; // one code, text

    let mut out = BytesMut::with_capacity(consumed + 4);
    out.put_slice(&payload[..consumed]);
    out.put_i16(1);
    out.put_i16(0);
    Ok((out.freeze(), !already_all_text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row_description() -> Vec<u8> {
        // two fields: "id" (oid 100, att 1, binary), "email" (oid 100, att 2, text)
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
        assert_eq!(fields[0].format, 1);
        assert_eq!(fields[1].name, "email");
        assert_eq!(fields[1].format, 0);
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

    fn sample_bind(result_formats: &[i16]) -> Vec<u8> {
        let mut b = BytesMut::new();
        b.put_slice(b"portal1\0");
        b.put_slice(b"stmt1\0");
        b.put_i16(1); // one param format code
        b.put_i16(1); // binary
        b.put_i16(2); // two params
        b.put_i32(4);
        b.put_slice(&42i32.to_be_bytes());
        b.put_i32(-1); // NULL param
        b.put_i16(result_formats.len() as i16);
        for f in result_formats {
            b.put_i16(*f);
        }
        b.to_vec()
    }

    #[test]
    fn forces_binary_results_to_text() {
        let bind = sample_bind(&[1]);
        let (out, changed) = force_text_results(&bind).unwrap();
        assert!(changed);
        let expected = sample_bind(&[0]);
        assert_eq!(&out[..], &expected[..]);
    }

    #[test]
    fn detects_already_text() {
        let bind = sample_bind(&[0]);
        let (out, changed) = force_text_results(&bind).unwrap();
        assert!(!changed);
        assert_eq!(&out[..], &sample_bind(&[0])[..]);

        // zero format codes also means all-text
        let bind = sample_bind(&[]);
        let (_, changed) = force_text_results(&bind).unwrap();
        assert!(!changed);
    }

    #[test]
    fn per_column_formats_get_collapsed() {
        let bind = sample_bind(&[0, 1, 0]);
        let (out, changed) = force_text_results(&bind).unwrap();
        assert!(changed);
        assert_eq!(&out[..], &sample_bind(&[0])[..]);
    }
}
