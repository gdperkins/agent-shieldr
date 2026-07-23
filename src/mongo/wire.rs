//! MongoDB wire framing. Every message: 16-byte header (length incl. header,
//! requestID, responseTo, opCode; all i32 LE) + body. agent-shieldr speaks OP_MSG
//! only, with one carve-out: client-side OP_QUERY carrying the drivers'
//! initial isMaster/hello handshake (answered with OP_REPLY) — the MongoDB
//! 5.1+ server posture. OP_COMPRESSED and every other legacy opcode are
//! refused by the session. The relay path forwards frames verbatim
//! (`MessageWriter::forward`); parsing is only for messages agent-shieldr itself
//! must read — client commands and proxy-built replies.

use anyhow::{bail, Context, Result};
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const OP_REPLY: i32 = 1;
pub const OP_QUERY: i32 = 2004;
pub const OP_COMPRESSED: i32 = 2012;
pub const OP_MSG: i32 = 2013;

pub const HEADER_LEN: usize = 16;
/// Server-spec default for maxMessageSizeBytes; the preflight snapshot
/// (Task 4) supplies the upstream's real advertised value.
pub const DEFAULT_MAX_MESSAGE_LEN: usize = 48_000_000;

pub const FLAG_CHECKSUM_PRESENT: u32 = 1;
pub const FLAG_MORE_TO_COME: u32 = 1 << 1;
pub const FLAG_EXHAUST_ALLOWED: u32 = 1 << 16;

#[derive(Debug, Clone)]
pub struct Message {
    pub request_id: i32,
    pub response_to: i32,
    pub op_code: i32,
    /// The entire message, header included — forwarded verbatim on relay.
    pub frame: Bytes,
}

impl Message {
    pub fn body(&self) -> &[u8] {
        &self.frame[HEADER_LEN..]
    }
}

pub struct MessageReader<R> {
    inner: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> MessageReader<R> {
    pub fn new(inner: R) -> MessageReader<R> {
        MessageReader {
            inner,
            buf: BytesMut::with_capacity(16 * 1024),
        }
    }

    /// Next wire message. `Ok(None)` on clean EOF at a message boundary.
    /// Refuses frames over `max_len` (deny-by-default size cap).
    pub async fn next_message(&mut self, max_len: usize) -> Result<Option<Message>> {
        loop {
            if self.buf.len() >= 4 {
                let len = i32::from_le_bytes(self.buf[..4].try_into().unwrap());
                if (len as usize) < HEADER_LEN || len < 0 {
                    bail!("malformed message length {len}");
                }
                let len = len as usize;
                if len > max_len {
                    bail!("message of {len} bytes exceeds the {max_len}-byte limit");
                }
                if self.buf.len() >= len {
                    let frame = self.buf.split_to(len).freeze();
                    return Ok(Some(Message {
                        request_id: i32::from_le_bytes(frame[4..8].try_into().unwrap()),
                        response_to: i32::from_le_bytes(frame[8..12].try_into().unwrap()),
                        op_code: i32::from_le_bytes(frame[12..16].try_into().unwrap()),
                        frame,
                    }));
                }
            }
            let n = self.inner.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!("connection closed mid-message");
            }
        }
    }
}

pub struct MessageWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> MessageWriter<W> {
    pub fn new(inner: W) -> MessageWriter<W> {
        MessageWriter { inner }
    }

    /// Relays a message verbatim.
    pub async fn forward(&mut self, m: &Message) -> Result<()> {
        self.write_frame(&m.frame).await
    }

    pub async fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        self.inner.write_all(frame).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct ParsedOpMsg {
    pub flags: u32,
    pub doc: bson::Document,
    pub kind1_count: usize,
}

/// Parses an OP_MSG body: exactly one kind-0 section (the command document),
/// counting kind-1 document sequences without decoding them. Validates the
/// CRC-32C trailer when `checksumPresent` is set (mismatch = error).
pub fn parse_op_msg(m: &Message) -> Result<ParsedOpMsg> {
    let body = m.body();
    if body.len() < 4 {
        bail!("OP_MSG body truncated");
    }
    let flags = u32::from_le_bytes(body[..4].try_into().unwrap());
    let mut sections = &body[4..];
    if flags & FLAG_CHECKSUM_PRESENT != 0 {
        if sections.len() < 4 {
            bail!("OP_MSG checksum flag set but no checksum present");
        }
        let (payload, trailer) = m.frame.split_at(m.frame.len() - 4);
        let want = u32::from_le_bytes(trailer.try_into().unwrap());
        let got = crc32c::crc32c(payload);
        if want != got {
            bail!("OP_MSG checksum mismatch (got {got:#x}, want {want:#x})");
        }
        sections = &sections[..sections.len() - 4];
    }
    let mut doc: Option<bson::Document> = None;
    let mut kind1_count = 0usize;
    while !sections.is_empty() {
        let kind = sections[0];
        sections = &sections[1..];
        match kind {
            0 => {
                if sections.len() < 4 {
                    bail!("kind-0 section truncated");
                }
                let dlen = i32::from_le_bytes(sections[..4].try_into().unwrap()) as usize;
                if dlen < 5 || dlen > sections.len() {
                    bail!("kind-0 section document length {dlen} out of bounds");
                }
                let d = bson::Document::from_reader(&sections[..dlen])
                    .context("parsing OP_MSG command document")?;
                if doc.replace(d).is_some() {
                    bail!("OP_MSG carries more than one kind-0 section");
                }
                sections = &sections[dlen..];
            }
            1 => {
                if sections.len() < 4 {
                    bail!("kind-1 section truncated");
                }
                let slen = i32::from_le_bytes(sections[..4].try_into().unwrap()) as usize;
                if slen < 4 || slen > sections.len() {
                    bail!("kind-1 section length {slen} out of bounds");
                }
                kind1_count += 1;
                sections = &sections[slen..];
            }
            other => bail!("unknown OP_MSG section kind {other}"),
        }
    }
    let doc = doc.ok_or_else(|| anyhow::anyhow!("OP_MSG has no kind-0 section"))?;
    Ok(ParsedOpMsg {
        flags,
        doc,
        kind1_count,
    })
}

/// Prepares a client OP_MSG for upstream relay, deny-by-default:
/// - `moreToCome` (fire-and-forget, no reply — a write-oriented mode) → error;
/// - `exhaustAllowed` is cleared so the relay stays strictly request-response;
/// - a validated checksum is stripped (agent-shieldr may rewrite frames in later
///   milestones and never negotiates checksums upstream).
pub fn sanitize_for_upstream(m: &Message) -> Result<Message> {
    let body = m.body();
    if body.len() < 4 {
        bail!("OP_MSG body truncated");
    }
    let flags = u32::from_le_bytes(body[..4].try_into().unwrap());
    if flags & FLAG_MORE_TO_COME != 0 {
        bail!("moreToCome (fire-and-forget) requests are not permitted");
    }
    if flags & (FLAG_CHECKSUM_PRESENT | FLAG_EXHAUST_ALLOWED) == 0 {
        return Ok(m.clone());
    }
    // Checksum was validated by parse_op_msg (the session parses before it
    // sanitizes); rebuild the frame without it and with the flags cleared.
    let new_flags = flags & !(FLAG_CHECKSUM_PRESENT | FLAG_EXHAUST_ALLOWED);
    let strip = if flags & FLAG_CHECKSUM_PRESENT != 0 {
        4
    } else {
        0
    };
    // Defense-in-depth: the session always parses (which rejects a frame this
    // short) before sanitizing, but this is a pub fn — guard the rebuild so the
    // flags write below cannot index out of bounds on a hostile short frame.
    if m.frame.len() < HEADER_LEN + 4 + strip {
        bail!("OP_MSG frame too short to sanitize");
    }
    let mut frame = BytesMut::from(&m.frame[..m.frame.len() - strip]);
    let new_len = frame.len() as i32;
    frame[..4].copy_from_slice(&new_len.to_le_bytes());
    frame[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&new_flags.to_le_bytes());
    Ok(Message {
        frame: frame.freeze(),
        ..*m
    })
}

/// The one legacy carve-out: OP_QUERY on a `*.$cmd` collection whose query's
/// first key is a handshake command. Everything else returns `Ok(None)` and
/// the session refuses it.
pub fn parse_op_query_handshake(m: &Message) -> Result<Option<bson::Document>> {
    if m.op_code != OP_QUERY {
        bail!("not an OP_QUERY");
    }
    let body = m.body();
    if body.len() < 4 {
        bail!("OP_QUERY body truncated");
    }
    let rest = &body[4..]; // skip flags
    let nul = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow::anyhow!("OP_QUERY collection name unterminated"))?;
    let coll = std::str::from_utf8(&rest[..nul]).context("OP_QUERY collection name")?;
    let rest = &rest[nul + 1..];
    if rest.len() < 8 + 5 {
        bail!("OP_QUERY body truncated after collection name");
    }
    if !coll.ends_with(".$cmd") {
        return Ok(None);
    }
    let doc = bson::Document::from_reader(&rest[8..]).context("OP_QUERY query document")?;
    match command_name(&doc) {
        Some("hello") | Some("isMaster") | Some("ismaster") => Ok(Some(doc)),
        _ => Ok(None),
    }
}

pub fn build_op_msg(request_id: i32, response_to: i32, doc: &bson::Document) -> Bytes {
    let mut docbytes = Vec::new();
    doc.to_writer(&mut docbytes)
        .expect("BSON serialization cannot fail in-memory");
    let len = HEADER_LEN + 4 + 1 + docbytes.len();
    let mut frame = BytesMut::with_capacity(len);
    frame.extend_from_slice(&(len as i32).to_le_bytes());
    frame.extend_from_slice(&request_id.to_le_bytes());
    frame.extend_from_slice(&response_to.to_le_bytes());
    frame.extend_from_slice(&OP_MSG.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes()); // flags
    frame.extend_from_slice(&[0]); // section kind 0
    frame.extend_from_slice(&docbytes);
    frame.freeze()
}

/// OP_REPLY answering the legacy OP_QUERY handshake. responseFlags 8
/// (AwaitCapable, what real servers set), cursorID 0, one document.
pub fn build_op_reply(response_to: i32, doc: &bson::Document) -> Bytes {
    let mut docbytes = Vec::new();
    doc.to_writer(&mut docbytes)
        .expect("BSON serialization cannot fail in-memory");
    let len = HEADER_LEN + 4 + 8 + 4 + 4 + docbytes.len();
    let mut frame = BytesMut::with_capacity(len);
    frame.extend_from_slice(&(len as i32).to_le_bytes());
    frame.extend_from_slice(&0i32.to_le_bytes()); // requestID (proxy-built)
    frame.extend_from_slice(&response_to.to_le_bytes());
    frame.extend_from_slice(&OP_REPLY.to_le_bytes());
    frame.extend_from_slice(&8i32.to_le_bytes()); // responseFlags: AwaitCapable
    frame.extend_from_slice(&0i64.to_le_bytes()); // cursorID
    frame.extend_from_slice(&0i32.to_le_bytes()); // startingFrom
    frame.extend_from_slice(&1i32.to_le_bytes()); // numberReturned
    frame.extend_from_slice(&docbytes);
    frame.freeze()
}

/// Well-formed command error, the shape drivers surface cleanly.
pub fn build_error_doc(code: i32, code_name: &str, errmsg: &str) -> bson::Document {
    bson::doc! { "ok": 0.0, "errmsg": errmsg, "code": code, "codeName": code_name }
}

/// A command document's name is its first key.
pub fn command_name(doc: &bson::Document) -> Option<&str> {
    doc.keys().next().map(|k| k.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    /// Builds a raw OP_MSG frame by hand (independent of build_op_msg).
    fn raw_op_msg(request_id: i32, flags: u32, doc: &bson::Document, checksum: bool) -> Vec<u8> {
        let mut body = flags.to_le_bytes().to_vec();
        body.push(0); // section kind 0
        let mut docbytes = Vec::new();
        doc.to_writer(&mut docbytes).unwrap();
        body.extend_from_slice(&docbytes);
        let total = 16 + body.len() + if checksum { 4 } else { 0 };
        let mut frame = Vec::new();
        frame.extend_from_slice(&(total as i32).to_le_bytes());
        frame.extend_from_slice(&request_id.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes());
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&body);
        if checksum {
            let crc = crc32c::crc32c(&frame);
            frame.extend_from_slice(&crc.to_le_bytes());
        }
        frame
    }

    fn msg(frame: Vec<u8>) -> Message {
        Message {
            request_id: i32::from_le_bytes(frame[4..8].try_into().unwrap()),
            response_to: i32::from_le_bytes(frame[8..12].try_into().unwrap()),
            op_code: i32::from_le_bytes(frame[12..16].try_into().unwrap()),
            frame: frame.into(),
        }
    }

    #[tokio::test]
    async fn reads_messages_and_clean_eof() {
        let f1 = raw_op_msg(7, 0, &doc! {"ping": 1}, false);
        let f2 = raw_op_msg(8, 0, &doc! {"find": "users"}, false);
        let data = [f1.clone(), f2].concat();
        let mut r = MessageReader::new(&data[..]);
        let m = r
            .next_message(DEFAULT_MAX_MESSAGE_LEN)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m.request_id, 7);
        assert_eq!(m.op_code, OP_MSG);
        assert_eq!(m.frame.len(), f1.len());
        let m2 = r
            .next_message(DEFAULT_MAX_MESSAGE_LEN)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m2.request_id, 8);
        assert!(r
            .next_message(DEFAULT_MAX_MESSAGE_LEN)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn mid_message_eof_and_oversize_are_errors() {
        let mut data = raw_op_msg(1, 0, &doc! {"ping": 1}, false);
        data.truncate(20);
        let mut r = MessageReader::new(&data[..]);
        assert!(r.next_message(DEFAULT_MAX_MESSAGE_LEN).await.is_err());

        let data = raw_op_msg(1, 0, &doc! {"ping": 1}, false);
        let mut r = MessageReader::new(&data[..]);
        assert!(
            r.next_message(20).await.is_err(),
            "over max_len must be refused"
        );
    }

    #[test]
    fn parses_kind0_section_and_validates_checksum() {
        let m = msg(raw_op_msg(
            1,
            FLAG_CHECKSUM_PRESENT,
            &doc! {"find": "users"},
            true,
        ));
        let parsed = parse_op_msg(&m).unwrap();
        assert_eq!(command_name(&parsed.doc), Some("find"));
        assert_eq!(parsed.kind1_count, 0);

        // Corrupt the checksum → parse must fail.
        let mut bad = m.frame.to_vec();
        let n = bad.len();
        bad[n - 1] ^= 0xFF;
        assert!(parse_op_msg(&msg(bad)).is_err());
    }

    #[test]
    fn counts_kind1_sections() {
        // Hand-build: kind-0 {insert:"t"} + kind-1 "documents" with one doc.
        let mut body = 0u32.to_le_bytes().to_vec();
        body.push(0);
        doc! {"insert": "t"}.to_writer(&mut body).unwrap();
        let mut seq = Vec::new();
        doc! {"a": 1}.to_writer(&mut seq).unwrap();
        let sec1_size = 4 + "documents".len() + 1 + seq.len();
        body.push(1);
        body.extend_from_slice(&(sec1_size as i32).to_le_bytes());
        body.extend_from_slice(b"documents\0");
        body.extend_from_slice(&seq);
        let mut frame = ((16 + body.len()) as i32).to_le_bytes().to_vec();
        frame.extend_from_slice(&1i32.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes());
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&body);
        let parsed = parse_op_msg(&msg(frame)).unwrap();
        assert_eq!(parsed.kind1_count, 1);
    }

    #[test]
    fn sanitize_strips_exhaust_and_checksum_rejects_more_to_come() {
        let m = msg(raw_op_msg(
            5,
            FLAG_CHECKSUM_PRESENT | FLAG_EXHAUST_ALLOWED,
            &doc! {"find": "users"},
            true,
        ));
        let clean = sanitize_for_upstream(&m).unwrap();
        let parsed = parse_op_msg(&clean).unwrap();
        assert_eq!(
            parsed.flags & (FLAG_CHECKSUM_PRESENT | FLAG_EXHAUST_ALLOWED),
            0
        );
        assert_eq!(clean.frame.len(), m.frame.len() - 4);
        // length prefix must match the new frame size
        assert_eq!(
            i32::from_le_bytes(clean.frame[..4].try_into().unwrap()) as usize,
            clean.frame.len()
        );
        assert_eq!(command_name(&parsed.doc), Some("find"));

        let mtc = msg(raw_op_msg(
            6,
            FLAG_MORE_TO_COME,
            &doc! {"insert": "t"},
            false,
        ));
        assert!(sanitize_for_upstream(&mtc).is_err());

        // Untouched message passes through byte-identical.
        let plain = msg(raw_op_msg(7, 0, &doc! {"find": "users"}, false));
        assert_eq!(sanitize_for_upstream(&plain).unwrap().frame, plain.frame);
    }

    #[test]
    fn sanitize_rejects_short_checksum_frame_without_panicking() {
        // A hostile frame that sets CHECKSUM_PRESENT but is too short to carry
        // both 4 flag bytes and a 4-byte checksum after the header: body is
        // exactly the 4 flag bytes (frame len 20). Stripping the "checksum"
        // would leave a 16-byte frame, so the flags rewrite at [16..20] would
        // index out of bounds — the guard must reject it, not panic.
        let mut frame = 20i32.to_le_bytes().to_vec(); // messageLength = 20
        frame.extend_from_slice(&9i32.to_le_bytes()); // requestID
        frame.extend_from_slice(&0i32.to_le_bytes()); // responseTo
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&FLAG_CHECKSUM_PRESENT.to_le_bytes()); // 4-byte body
        assert!(sanitize_for_upstream(&msg(frame)).is_err());
    }

    #[test]
    fn op_msg_and_op_reply_builders_round_trip() {
        let b = build_op_msg(3, 9, &doc! {"ok": 1.0});
        let m = msg(b.to_vec());
        assert_eq!(m.op_code, OP_MSG);
        assert_eq!(m.request_id, 3);
        assert_eq!(m.response_to, 9);
        let parsed = parse_op_msg(&m).unwrap();
        assert_eq!(parsed.doc.get_f64("ok").unwrap(), 1.0);

        let r = build_op_reply(41, &doc! {"ok": 1.0, "ismaster": true});
        assert_eq!(i32::from_le_bytes(r[12..16].try_into().unwrap()), OP_REPLY);
        assert_eq!(i32::from_le_bytes(r[8..12].try_into().unwrap()), 41);
        // body: flags(4) + cursorId(8) + startingFrom(4) + numberReturned(4) + doc
        assert_eq!(i32::from_le_bytes(r[32..36].try_into().unwrap()), 1); // numberReturned
        let doc = bson::Document::from_reader(&r[36..]).unwrap();
        assert!(doc.get_bool("ismaster").unwrap());
    }

    #[test]
    fn op_query_handshake_detection() {
        // Hand-build OP_QUERY: flags + cstring collection + skip + return + doc
        fn op_query(coll: &str, q: &bson::Document) -> Message {
            let mut body = 0i32.to_le_bytes().to_vec();
            body.extend_from_slice(coll.as_bytes());
            body.push(0);
            body.extend_from_slice(&0i32.to_le_bytes());
            body.extend_from_slice(&(-1i32).to_le_bytes());
            q.to_writer(&mut body).unwrap();
            let mut frame = ((16 + body.len()) as i32).to_le_bytes().to_vec();
            frame.extend_from_slice(&11i32.to_le_bytes());
            frame.extend_from_slice(&0i32.to_le_bytes());
            frame.extend_from_slice(&OP_QUERY.to_le_bytes());
            frame.extend_from_slice(&body);
            msg(frame)
        }
        let hs = op_query("admin.$cmd", &doc! {"isMaster": 1, "helloOk": true});
        let q = parse_op_query_handshake(&hs).unwrap().unwrap();
        assert!(q.get_bool("helloOk").unwrap_or(false));

        assert!(
            parse_op_query_handshake(&op_query("admin.$cmd", &doc! {"hello": 1}))
                .unwrap()
                .is_some()
        );
        // Non-handshake OP_QUERY forms are None (caller rejects).
        assert!(
            parse_op_query_handshake(&op_query("app.users", &doc! {"a": 1}))
                .unwrap()
                .is_none()
        );
        assert!(
            parse_op_query_handshake(&op_query("admin.$cmd", &doc! {"find": "x"}))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn error_doc_shape() {
        let d = build_error_doc(13, "Unauthorized", "agent-shieldr: not permitted");
        assert_eq!(d.get_f64("ok").unwrap(), 0.0);
        assert_eq!(d.get_i32("code").unwrap(), 13);
        assert_eq!(d.get_str("codeName").unwrap(), "Unauthorized");
        assert!(d.get_str("errmsg").unwrap().contains("agent-shieldr"));
        assert_eq!(command_name(&doc! {}), None);
    }
}
