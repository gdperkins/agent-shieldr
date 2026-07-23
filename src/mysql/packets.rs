//! MySQL wire packets: `[len: u24 LE][seq: u8][payload]`. Payloads of
//! `0xFFFFFF` bytes continue in the next packet; an exact multiple is
//! terminated by an empty packet. The relay path forwards packets verbatim
//! (`PacketWriter::forward`); assembly (`next_payload`) is only for packets
//! agent-shieldr itself must parse — client commands and handshakes — and is
//! capped at `MAX_COMMAND_LEN`, deny-by-default.

use anyhow::{bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest single wire packet payload (2^24 - 1).
pub const MAX_PAYLOAD: usize = 0xFF_FFFF;
/// Cap on an assembled logical payload agent-shieldr will parse. No legitimate
/// agent statement needs more; bigger is rejected (fail closed).
pub const MAX_COMMAND_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Packet {
    pub seq: u8,
    pub payload: Bytes,
}

pub struct PacketReader<R> {
    inner: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> PacketReader<R> {
    pub fn new(inner: R) -> PacketReader<R> {
        PacketReader {
            inner,
            buf: BytesMut::with_capacity(16 * 1024),
        }
    }

    /// Next wire packet. `Ok(None)` on clean EOF at a packet boundary.
    pub async fn next_packet(&mut self) -> Result<Option<Packet>> {
        loop {
            if self.buf.len() >= 4 {
                let len = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], 0]) as usize;
                if self.buf.len() >= 4 + len {
                    let mut frame = self.buf.split_to(4 + len);
                    let seq = frame[3];
                    frame.advance(4);
                    return Ok(Some(Packet {
                        seq,
                        payload: frame.freeze(),
                    }));
                }
            }
            let n = self.inner.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!("connection closed mid-packet");
            }
        }
    }

    /// Next logical payload, reassembling `0xFFFFFF`-length continuations.
    /// Returns the sequence id a **response** to this payload must carry
    /// (the last received packet's seq + 1 — for split commands that is NOT
    /// first-seq + 1). Capped at `MAX_COMMAND_LEN`.
    pub async fn next_payload(&mut self) -> Result<Option<(u8, Bytes)>> {
        let first = match self.next_packet().await? {
            Some(p) => p,
            None => return Ok(None),
        };
        if first.payload.len() < MAX_PAYLOAD {
            return Ok(Some((first.seq.wrapping_add(1), first.payload)));
        }
        let mut out = BytesMut::from(&first.payload[..]);
        loop {
            let p = match self.next_packet().await? {
                Some(p) => p,
                None => bail!("connection closed inside a split packet"),
            };
            out.extend_from_slice(&p.payload);
            if out.len() > MAX_COMMAND_LEN {
                bail!("packet exceeds {MAX_COMMAND_LEN} bytes");
            }
            if p.payload.len() < MAX_PAYLOAD {
                return Ok(Some((p.seq.wrapping_add(1), out.freeze())));
            }
        }
    }
}

pub struct PacketWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> PacketWriter<W> {
    pub fn new(inner: W) -> PacketWriter<W> {
        PacketWriter { inner }
    }

    /// Writes one logical payload, splitting at `MAX_PAYLOAD` (including the
    /// terminating empty packet for exact multiples). Returns the next free
    /// sequence id.
    pub async fn write_payload(&mut self, mut seq: u8, payload: &[u8]) -> Result<u8> {
        let mut out = BytesMut::new();
        let mut rest = payload;
        loop {
            let take = rest.len().min(MAX_PAYLOAD);
            out.put_uint_le(take as u64, 3);
            out.put_u8(seq);
            out.put_slice(&rest[..take]);
            seq = seq.wrapping_add(1);
            rest = &rest[take..];
            if take < MAX_PAYLOAD {
                break;
            }
        }
        self.inner.write_all(&out).await?;
        self.inner.flush().await?;
        Ok(seq)
    }

    /// Relays a wire packet verbatim (same seq, same payload).
    pub async fn forward(&mut self, p: &Packet) -> Result<()> {
        let mut header = [0u8; 4];
        header[..3].copy_from_slice(&(p.payload.len() as u32).to_le_bytes()[..3]);
        header[3] = p.seq;
        self.inner.write_all(&header).await?;
        self.inner.write_all(&p.payload).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

/// Length-encoded integer. `None` for the 0xFB NULL marker, 0xFF, or a
/// truncated buffer. Advances `buf` past the consumed bytes on success.
pub fn read_lenenc_int(buf: &mut &[u8]) -> Option<u64> {
    let (first, rest) = buf.split_first()?;
    match first {
        0x00..=0xFA => {
            *buf = rest;
            Some(*first as u64)
        }
        0xFC if rest.len() >= 2 => {
            let v = u16::from_le_bytes([rest[0], rest[1]]) as u64;
            *buf = &rest[2..];
            Some(v)
        }
        0xFD if rest.len() >= 3 => {
            let v = u32::from_le_bytes([rest[0], rest[1], rest[2], 0]) as u64;
            *buf = &rest[3..];
            Some(v)
        }
        0xFE if rest.len() >= 8 => {
            let v = u64::from_le_bytes(rest[..8].try_into().ok()?);
            *buf = &rest[8..];
            Some(v)
        }
        _ => None,
    }
}

/// ERR packet payload (CLIENT_PROTOCOL_41 form, which agent-shieldr always pins).
pub fn build_err(code: u16, sqlstate: &str, msg: &str) -> Bytes {
    debug_assert_eq!(sqlstate.len(), 5);
    let mut b = BytesMut::with_capacity(9 + msg.len());
    b.put_u8(0xFF);
    b.put_u16_le(code);
    b.put_u8(b'#');
    b.put_slice(&sqlstate.as_bytes()[..5]);
    b.put_slice(msg.as_bytes());
    b.freeze()
}

/// OK payload finishing the client handshake (status = SERVER_STATUS_AUTOCOMMIT).
pub fn build_handshake_ok() -> Bytes {
    Bytes::from_static(&[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])
}

/// COM_STMT_PREPARE OK-head payload:
/// `[0x00][stmt_id: u32 LE][num_columns: u16 LE][num_params: u16 LE]
///  [filler: u8][warning_count: u16 LE]` — 12 bytes minimum. Anything else
/// (ERR, truncated, wrong tag) is `None`; the caller fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StmtPrepareOk {
    pub stmt_id: u32,
    pub num_columns: u16,
    pub num_params: u16,
}

pub fn parse_stmt_prepare_ok(payload: &[u8]) -> Option<StmtPrepareOk> {
    if payload.len() < 12 || payload[0] != 0x00 {
        return None;
    }
    Some(StmtPrepareOk {
        stmt_id: u32::from_le_bytes(payload[1..5].try_into().unwrap()),
        num_columns: u16::from_le_bytes([payload[5], payload[6]]),
        num_params: u16::from_le_bytes([payload[7], payload[8]]),
    })
}

/// EOF packet: tag 0xFE with a payload shorter than 9 bytes (a row whose
/// first cell starts with a lenenc 0xFE would be at least 9 bytes long).
pub fn is_eof(payload: &[u8]) -> bool {
    !payload.is_empty() && payload[0] == 0xFE && payload.len() < 9
}

/// Status flags of a classic EOF packet (`0xFE warnings:u16 status:u16`).
pub fn eof_status(payload: &[u8]) -> u16 {
    if payload.len() >= 5 {
        u16::from_le_bytes([payload[3], payload[4]])
    } else {
        0
    }
}

/// Status flags of an OK packet, or `None` if this is not an OK packet.
pub fn ok_status(payload: &[u8]) -> Option<u16> {
    if payload.first() != Some(&0x00) || payload.len() < 7 {
        return None;
    }
    let mut rest = &payload[1..];
    read_lenenc_int(&mut rest)?; // affected_rows
    read_lenenc_int(&mut rest)?; // last_insert_id
    if rest.len() < 2 {
        return None;
    }
    Some(u16::from_le_bytes([rest[0], rest[1]]))
}

/// Renders an upstream ERR payload as "code/message" for logs and errors.
pub fn format_err(payload: &[u8]) -> String {
    if payload.first() != Some(&0xFF) || payload.len() < 3 {
        return "malformed error packet".into();
    }
    let code = u16::from_le_bytes([payload[1], payload[2]]);
    let mut msg = &payload[3..];
    if msg.first() == Some(&b'#') && msg.len() >= 6 {
        msg = &msg[6..]; // skip '#' + 5-byte sqlstate
    }
    format!("server error {code}: {}", String::from_utf8_lossy(msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(packets: &[(&[u8], u8)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (payload, seq) in packets {
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
            out.push(*seq);
            out.extend_from_slice(payload);
        }
        out
    }

    #[tokio::test]
    async fn reads_single_packet() {
        let data = wire(&[(b"hello", 0)]);
        let mut r = PacketReader::new(&data[..]);
        let p = r.next_packet().await.unwrap().unwrap();
        assert_eq!(p.seq, 0);
        assert_eq!(&p.payload[..], b"hello");
        assert!(r.next_packet().await.unwrap().is_none()); // clean EOF
    }

    #[tokio::test]
    async fn eof_mid_packet_is_an_error() {
        let mut data = wire(&[(b"hello", 0)]);
        data.truncate(6); // header + 2 of 5 payload bytes
        let mut r = PacketReader::new(&data[..]);
        assert!(r.next_packet().await.is_err());
    }

    #[tokio::test]
    async fn assembles_split_payload() {
        // A 0xFFFFFF-byte chunk followed by a 1-byte remainder. (A longer
        // remainder would push the assembled total past MAX_COMMAND_LEN,
        // which is exactly MAX_PAYLOAD + 1 — see `oversized_assembly_rejected`
        // for that boundary.)
        let big = vec![0xAAu8; MAX_PAYLOAD];
        let data = wire(&[(&big, 0), (b"e", 1)]);
        let mut r = PacketReader::new(&data[..]);
        let (reply_seq, payload) = r.next_payload().await.unwrap().unwrap();
        // Last packet of the request had seq 1 → a response must carry 2.
        assert_eq!(reply_seq, 2);
        assert_eq!(payload.len(), MAX_PAYLOAD + 1);
        assert_eq!(&payload[MAX_PAYLOAD..], b"e");
    }

    #[tokio::test]
    async fn reply_seq_for_single_packet_payload() {
        let data = wire(&[(b"hello", 0)]);
        let mut r = PacketReader::new(&data[..]);
        let (reply_seq, payload) = r.next_payload().await.unwrap().unwrap();
        assert_eq!(reply_seq, 1);
        assert_eq!(&payload[..], b"hello");
    }

    #[tokio::test]
    async fn oversized_assembly_rejected() {
        // Two full 0xFFFFFF chunks (33,554,430 bytes) exceed the 16MiB
        // MAX_COMMAND_LEN cap.
        let big = vec![0u8; MAX_PAYLOAD];
        let data = wire(&[(&big, 0), (&big, 1), (b"x", 2)]);
        let mut r = PacketReader::new(&data[..]);
        assert!(r.next_payload().await.is_err());
    }

    #[tokio::test]
    async fn writer_splits_and_terminates_exact_multiple() {
        let payload = vec![0xBBu8; MAX_PAYLOAD]; // exactly one full chunk
        let mut sink = Vec::new();
        let next = {
            let mut w = PacketWriter::new(&mut sink);
            w.write_payload(0, &payload).await.unwrap()
        };
        // full chunk (seq 0) + terminating empty packet (seq 1)
        assert_eq!(next, 2);
        assert_eq!(sink.len(), 4 + MAX_PAYLOAD + 4);
        assert_eq!(&sink[4 + MAX_PAYLOAD..], &[0, 0, 0, 1]); // empty pkt, seq 1
    }

    #[test]
    fn lenenc_int_forms() {
        let mut b: &[u8] = &[0xFA];
        assert_eq!(read_lenenc_int(&mut b), Some(0xFA));
        let mut b: &[u8] = &[0xFC, 0x34, 0x12];
        assert_eq!(read_lenenc_int(&mut b), Some(0x1234));
        let mut b: &[u8] = &[0xFD, 0x56, 0x34, 0x12];
        assert_eq!(read_lenenc_int(&mut b), Some(0x123456));
        let mut b: &[u8] = &[0xFE, 1, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(read_lenenc_int(&mut b), Some(1));
        let mut b: &[u8] = &[0xFB]; // NULL marker is not an int
        assert_eq!(read_lenenc_int(&mut b), None);
        let mut b: &[u8] = &[0xFC, 0x01]; // truncated
        assert_eq!(read_lenenc_int(&mut b), None);
    }

    #[test]
    fn err_packet_round_trip() {
        let p = build_err(1235, "42000", "agent-shieldr: nope");
        assert_eq!(p[0], 0xFF);
        assert_eq!(u16::from_le_bytes([p[1], p[2]]), 1235);
        assert_eq!(p[3], b'#');
        assert_eq!(&p[4..9], b"42000");
        assert!(format_err(&p).contains("nope"));
        assert!(format_err(&p).contains("1235"));
    }

    #[test]
    fn eof_and_ok_classification() {
        // EOF: 0xFE, warnings=0, status=SERVER_MORE_RESULTS_EXISTS
        let eof = [0xFE, 0, 0, 0x08, 0x00];
        assert!(is_eof(&eof));
        assert_eq!(eof_status(&eof) & 0x0008, 0x0008);
        // a row whose first cell is a lenenc-0xFE 8-byte length is NOT an EOF
        let long_row = [0xFE, 9, 0, 0, 0, 0, 0, 0, 0, b'x'];
        assert!(!is_eof(&long_row));
        // OK: affected=0 (lenenc), last_insert_id=0 (lenenc), status, warnings
        let ok = [0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        assert_eq!(ok_status(&ok), Some(0x0002));
        assert!(ok_status(&[0xFF, 0, 0]).is_none());
    }

    #[test]
    fn stmt_prepare_ok_head_parse() {
        // [00][stmt_id=7][num_columns=2][num_params=1][filler][warnings=0]
        let head = [0x00u8, 7, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0];
        let ok = parse_stmt_prepare_ok(&head).unwrap();
        assert_eq!(ok.stmt_id, 7);
        assert_eq!(ok.num_columns, 2);
        assert_eq!(ok.num_params, 1);

        // Trailing bytes beyond the 12-byte head are tolerated (ignored).
        let mut longer = head.to_vec();
        longer.push(0xAB);
        assert_eq!(parse_stmt_prepare_ok(&longer), Some(ok));

        // Truncated head, ERR packet, empty payload: all None (fail closed).
        assert!(parse_stmt_prepare_ok(&head[..11]).is_none());
        assert!(parse_stmt_prepare_ok(&[0xFF, 0x51, 0x04]).is_none());
        assert!(parse_stmt_prepare_ok(&[]).is_none());
    }
}
