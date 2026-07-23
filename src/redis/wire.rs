//! RESP2 codec: streaming value reader, request (array-of-bulk-strings)
//! parser, reply value model, encoders, and raw relay. Framing only — no
//! command policy, no masking. `RespReader` works over any
//! `AsyncRead + Unpin + Send` (a real socket half or, in tests, a `&[u8]`
//! slice). The relay path (`relay_raw`) streams a full value verbatim without
//! buffering bulk bodies, so a masking-free reply can be forwarded byte-for-
//! byte regardless of size; the buffered readers (`read_value`,
//! `read_request`) are for values agent-shieldr itself must parse, and are
//! capped (`MAX_BUFFERED_BULK`, `MAX_DEPTH`, `MAX_REQUEST_ARGS`), fail
//! closed.

use anyhow::{bail, Context, Result};
use std::future::Future;
use std::pin::Pin;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Cap on a bulk-string body (or a value tree containing one) that a
/// *buffered* reader (`read_bulk_body`, `read_value`, `read_request`) will
/// hold in memory. `copy_bulk_body`/`relay_raw` stream larger bulks in fixed
/// chunks without buffering them, so they are not bound by this cap.
pub const MAX_BUFFERED_BULK: usize = 16 * 1024 * 1024;
/// Cap on `RespValue`/`RespReader` recursion (array nesting) depth.
pub const MAX_DEPTH: usize = 32;
/// Cap on the number of elements in a client request array.
pub const MAX_REQUEST_ARGS: usize = 1024;

/// Cap on a single header/status line, protecting `read_line` against an
/// unbounded line that never sends a terminator.
const MAX_LINE_LEN: u64 = 64 * 1024;
/// Chunk size used by the unbuffered relay/copy path.
const RELAY_CHUNK: usize = 8 * 1024;

/// A fully-parsed RESP2 value.
#[derive(Debug, Clone, PartialEq)]
pub enum RespValue {
    Simple(Vec<u8>),
    Error(Vec<u8>),
    Int(i64),
    Bulk(Vec<u8>),
    NullBulk,
    Array(Vec<RespValue>),
    NullArray,
}

/// One RESP2 header line: a type byte plus its line, with the bulk/array
/// body not yet consumed.
#[derive(Debug)]
pub enum RespHeader {
    Simple(Vec<u8>),
    Error(Vec<u8>),
    Int(i64),
    /// `-1` means a null bulk string.
    Bulk(i64),
    /// `-1` means a null array.
    Array(i64),
}

pub struct RespReader<R> {
    inner: BufReader<R>,
}

impl<R: AsyncRead + Unpin + Send> RespReader<R> {
    pub fn new(inner: R) -> Self {
        RespReader {
            inner: BufReader::new(inner),
        }
    }

    /// One line, terminator stripped. Requires a trailing `\r\n` and caps
    /// the raw line (terminator included) at `MAX_LINE_LEN` bytes so a
    /// terminator-less stream cannot grow the buffer without bound: reads
    /// are done through a `Take` wrapper, not a bare `read_until`, because
    /// `read_until` alone will keep buffering for as long as an attacker
    /// keeps sending non-`\n` bytes.
    async fn read_line(&mut self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        let mut limited = (&mut self.inner).take(MAX_LINE_LEN);
        let n = limited
            .read_until(b'\n', &mut buf)
            .await
            .context("reading a line")?;
        if n == 0 {
            bail!("connection closed while reading a line");
        }
        if buf.last() != Some(&b'\n') {
            bail!("line missing CRLF terminator or exceeds {MAX_LINE_LEN}-byte limit");
        }
        if buf.len() < 2 || buf[buf.len() - 2] != b'\r' {
            bail!("line not terminated with CRLF");
        }
        buf.truncate(buf.len() - 2);
        Ok(buf)
    }

    /// One RESP header: a type byte plus its line. `$`/`*` lengths must be
    /// no less than -1. The `MAX_BUFFERED_BULK` cap on a `$` length is
    /// enforced by the buffered readers (`read_bulk_body`, `read_value`),
    /// not here, so `relay_raw`/`copy_bulk_body` can stream bigger values.
    pub async fn read_header(&mut self) -> Result<RespHeader> {
        let mut ty = [0u8; 1];
        self.inner
            .read_exact(&mut ty)
            .await
            .context("reading RESP type byte")?;
        let line = self.read_line().await?;
        match ty[0] {
            b'+' => Ok(RespHeader::Simple(line)),
            b'-' => Ok(RespHeader::Error(line)),
            b':' => Ok(RespHeader::Int(
                parse_i64(&line).context("parsing integer reply")?,
            )),
            b'$' => {
                let n = parse_i64(&line).context("parsing bulk length")?;
                if n < -1 {
                    bail!("bulk length {n} is invalid");
                }
                Ok(RespHeader::Bulk(n))
            }
            b'*' => {
                let n = parse_i64(&line).context("parsing array length")?;
                if n < -1 {
                    bail!("array length {n} is invalid");
                }
                Ok(RespHeader::Array(n))
            }
            other => bail!("unknown RESP type byte {:?}", other as char),
        }
    }

    /// `len` bytes plus the trailing CRLF, capped at `MAX_BUFFERED_BULK`.
    pub async fn read_bulk_body(&mut self, len: usize) -> Result<Vec<u8>> {
        if len > MAX_BUFFERED_BULK {
            bail!("bulk length {len} exceeds the {MAX_BUFFERED_BULK}-byte buffered limit");
        }
        let mut body = vec![0u8; len];
        self.inner
            .read_exact(&mut body)
            .await
            .context("reading bulk body")?;
        let mut crlf = [0u8; 2];
        self.inner
            .read_exact(&mut crlf)
            .await
            .context("reading bulk terminator")?;
        if crlf != *b"\r\n" {
            bail!("bulk body not terminated with CRLF");
        }
        Ok(body)
    }

    /// One full value, recursively. Depth-capped at `MAX_DEPTH`; bulk bodies
    /// capped at `MAX_BUFFERED_BULK` via `read_bulk_body`.
    pub async fn read_value(&mut self) -> Result<RespValue> {
        self.read_value_depth(0).await
    }

    fn read_value_depth(
        &mut self,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = Result<RespValue>> + Send + '_>> {
        Box::pin(async move {
            if depth > MAX_DEPTH {
                bail!("RESP value nesting exceeds MAX_DEPTH ({MAX_DEPTH})");
            }
            match self.read_header().await? {
                RespHeader::Simple(s) => Ok(RespValue::Simple(s)),
                RespHeader::Error(e) => Ok(RespValue::Error(e)),
                RespHeader::Int(n) => Ok(RespValue::Int(n)),
                RespHeader::Bulk(n) => {
                    if n < 0 {
                        Ok(RespValue::NullBulk)
                    } else {
                        Ok(RespValue::Bulk(self.read_bulk_body(n as usize).await?))
                    }
                }
                RespHeader::Array(n) => {
                    if n < 0 {
                        Ok(RespValue::NullArray)
                    } else {
                        let mut items = Vec::new();
                        for _ in 0..n {
                            items.push(self.read_value_depth(depth + 1).await?);
                        }
                        Ok(RespValue::Array(items))
                    }
                }
            }
        })
    }

    /// Consumes and discards exactly one full RESP value, streaming any bulk
    /// bodies through `tokio::io::sink()` so they are never buffered or
    /// `MAX_BUFFERED_BULK`-capped (unlike `read_value`). Used by the Layer B
    /// reply-truncation path to drop over-cap array elements while keeping the
    /// frame boundary exact: the bytes consumed are precisely those of one
    /// value, so the reader is left positioned at the next value.
    pub async fn read_value_discard(&mut self) -> Result<()> {
        self.read_value_discard_depth(0).await
    }

    fn read_value_discard_depth(
        &mut self,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            if depth > MAX_DEPTH {
                bail!("RESP value nesting exceeds MAX_DEPTH ({MAX_DEPTH}) during discard");
            }
            match self.read_header().await? {
                RespHeader::Bulk(n) if n >= 0 => {
                    // Stream the body into the void — uncapped, unbuffered.
                    let mut sink = tokio::io::sink();
                    self.copy_bulk_body(n as usize, &mut sink).await?;
                }
                RespHeader::Array(n) if n >= 0 => {
                    for _ in 0..n {
                        self.read_value_discard_depth(depth + 1).await?;
                    }
                }
                // Simple/Error/Int and the null bulk/array headers carry no
                // body — the header line is the whole value.
                _ => {}
            }
            Ok(())
        })
    }

    /// One client request: an array of bulk strings (inline commands are a
    /// protocol error). `Ok(None)` on clean EOF before the leading type
    /// byte — a clean disconnect between requests.
    pub async fn read_request(&mut self) -> Result<Option<Vec<Vec<u8>>>> {
        let mut ty = [0u8; 1];
        let n = self
            .inner
            .read(&mut ty)
            .await
            .context("reading request type byte")?;
        if n == 0 {
            return Ok(None);
        }
        if ty[0] != b'*' {
            bail!(
                "inline commands are not supported (expected '*', got {:?})",
                ty[0] as char
            );
        }
        let line = self.read_line().await?;
        let count = parse_i64(&line).context("parsing request array length")?;
        if count < 0 {
            bail!("request array length {count} is invalid");
        }
        let count = count as usize;
        if count > MAX_REQUEST_ARGS {
            bail!("request has {count} args, exceeding the {MAX_REQUEST_ARGS} limit");
        }
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            match self.read_header().await? {
                RespHeader::Bulk(n) if n >= 0 => {
                    args.push(self.read_bulk_body(n as usize).await?);
                }
                _ => bail!("request elements must be non-null bulk strings ($)"),
            }
        }
        Ok(Some(args))
    }

    /// Copies `len` bytes plus the trailing CRLF to `out` in fixed chunks,
    /// without buffering the whole body. Unlike `read_bulk_body`, not capped
    /// by `MAX_BUFFERED_BULK`.
    pub async fn copy_bulk_body<W: AsyncWrite + Unpin + Send>(
        &mut self,
        len: usize,
        out: &mut W,
    ) -> Result<()> {
        let mut remaining = len + 2; // + trailing CRLF
        let mut buf = [0u8; RELAY_CHUNK];
        let mut last_two = [0u8; 2];
        while remaining > 0 {
            let want = remaining.min(RELAY_CHUNK);
            self.inner
                .read_exact(&mut buf[..want])
                .await
                .context("reading bulk body chunk")?;
            out.write_all(&buf[..want])
                .await
                .context("writing relayed bulk body chunk")?;
            if want >= 2 {
                last_two.copy_from_slice(&buf[want - 2..want]);
            } else {
                last_two[0] = last_two[1];
                last_two[1] = buf[0];
            }
            remaining -= want;
        }
        if last_two != *b"\r\n" {
            bail!("bulk body not terminated with CRLF");
        }
        Ok(())
    }

    /// Streams one full value verbatim to `out`: header re-encoded, then the
    /// body (bulk: chunked copy; array: recurse). Does not flush `out` —
    /// that is the caller's job.
    pub async fn relay_raw<W: AsyncWrite + Unpin + Send>(&mut self, out: &mut W) -> Result<()> {
        self.relay_raw_depth(out, 0).await
    }

    fn relay_raw_depth<'a, W: AsyncWrite + Unpin + Send>(
        &'a mut self,
        out: &'a mut W,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if depth > MAX_DEPTH {
                bail!("RESP value nesting exceeds MAX_DEPTH ({MAX_DEPTH}) during relay");
            }
            let header = self.read_header().await?;
            write_header(&header, out).await?;
            match header {
                RespHeader::Bulk(n) if n >= 0 => {
                    self.copy_bulk_body(n as usize, out).await?;
                }
                RespHeader::Array(n) if n >= 0 => {
                    for _ in 0..n {
                        self.relay_raw_depth(out, depth + 1).await?;
                    }
                }
                _ => {}
            }
            Ok(())
        })
    }
}

/// Parses a decimal `i64` out of a header line, rejecting anything that
/// isn't exactly that.
fn parse_i64(line: &[u8]) -> Result<i64> {
    let s = std::str::from_utf8(line).context("line is not valid UTF-8")?;
    s.parse::<i64>()
        .with_context(|| format!("{s:?} is not a valid integer"))
}

/// Encodes the wire bytes for `header` (type byte + content + CRLF) into
/// `out` — the sync counterpart of `write_header`, used when a caller has
/// already consumed a header via `read_header` and must re-emit it verbatim
/// (e.g. the Layer B path forwarding a non-array reply it peeked at).
pub fn encode_header(header: &RespHeader, out: &mut Vec<u8>) {
    match header {
        RespHeader::Simple(s) => {
            out.push(b'+');
            out.extend_from_slice(s);
        }
        RespHeader::Error(e) => {
            out.push(b'-');
            out.extend_from_slice(e);
        }
        RespHeader::Int(n) => {
            out.push(b':');
            out.extend_from_slice(n.to_string().as_bytes());
        }
        RespHeader::Bulk(n) => {
            out.push(b'$');
            out.extend_from_slice(n.to_string().as_bytes());
        }
        RespHeader::Array(n) => {
            out.push(b'*');
            out.extend_from_slice(n.to_string().as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
}

/// Writes the wire bytes for `header` (type byte + content + CRLF) to `out`
/// — used by `relay_raw` to re-emit a header it just read, verbatim.
async fn write_header<W: AsyncWrite + Unpin>(header: &RespHeader, out: &mut W) -> Result<()> {
    let mut buf = Vec::new();
    encode_header(header, &mut buf);
    out.write_all(&buf)
        .await
        .context("writing relayed header")?;
    Ok(())
}

pub fn encode_value(v: &RespValue, out: &mut Vec<u8>) {
    match v {
        RespValue::Simple(s) => {
            out.push(b'+');
            out.extend_from_slice(s);
            out.extend_from_slice(b"\r\n");
        }
        RespValue::Error(e) => {
            out.push(b'-');
            out.extend_from_slice(e);
            out.extend_from_slice(b"\r\n");
        }
        RespValue::Int(n) => {
            out.push(b':');
            out.extend_from_slice(n.to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        RespValue::Bulk(b) => {
            out.push(b'$');
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(b);
            out.extend_from_slice(b"\r\n");
        }
        RespValue::NullBulk => out.extend_from_slice(b"$-1\r\n"),
        RespValue::Array(items) => {
            out.push(b'*');
            out.extend_from_slice(items.len().to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
            for item in items {
                encode_value(item, out);
            }
        }
        RespValue::NullArray => out.extend_from_slice(b"*-1\r\n"),
    }
}

/// `*N\r\n` + `$len\r\narg\r\n` for each arg — a client command.
pub fn encode_command(args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_array_header(args.len() as i64, &mut out);
    for a in args {
        out.push(b'$');
        out.extend_from_slice(a.len().to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// `-msg\r\n`. Any `\r`/`\n` in `msg` is replaced with a space (protocol
/// injection guard — an embedded CRLF would let `msg` forge extra reply
/// lines).
pub fn encode_error(msg: &str) -> Vec<u8> {
    let sanitized: String = msg
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    let mut out = Vec::with_capacity(sanitized.len() + 3);
    out.push(b'-');
    out.extend_from_slice(sanitized.as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

pub fn encode_simple(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 3);
    out.push(b'+');
    out.extend_from_slice(s.as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

pub fn encode_array_header(n: i64, out: &mut Vec<u8>) {
    out.push(b'*');
    out.extend_from_slice(n.to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_request_array() {
        let mut r = RespReader::new(&b"*2\r\n$3\r\nGET\r\n$4\r\nuser\r\n"[..]);
        assert_eq!(
            r.read_request().await.unwrap(),
            Some(vec![b"GET".to_vec(), b"user".to_vec()])
        );
        assert_eq!(r.read_request().await.unwrap(), None); // clean EOF
    }

    #[tokio::test]
    async fn rejects_inline_commands() {
        let mut r = RespReader::new(&b"PING\r\n"[..]);
        assert!(r.read_request().await.is_err());
    }

    #[tokio::test]
    async fn reads_all_reply_types() {
        let wire =
            b"+OK\r\n-ERR boom\r\n:42\r\n$5\r\nhello\r\n$-1\r\n*-1\r\n*2\r\n$1\r\na\r\n:1\r\n";
        let mut r = RespReader::new(&wire[..]);
        assert_eq!(
            r.read_value().await.unwrap(),
            RespValue::Simple(b"OK".to_vec())
        );
        assert_eq!(
            r.read_value().await.unwrap(),
            RespValue::Error(b"ERR boom".to_vec())
        );
        assert_eq!(r.read_value().await.unwrap(), RespValue::Int(42));
        assert_eq!(
            r.read_value().await.unwrap(),
            RespValue::Bulk(b"hello".to_vec())
        );
        assert_eq!(r.read_value().await.unwrap(), RespValue::NullBulk);
        assert_eq!(r.read_value().await.unwrap(), RespValue::NullArray);
        assert_eq!(
            r.read_value().await.unwrap(),
            RespValue::Array(vec![RespValue::Bulk(b"a".to_vec()), RespValue::Int(1)])
        );
    }

    #[tokio::test]
    async fn encode_roundtrip() {
        let v = RespValue::Array(vec![
            RespValue::Bulk(b"x".to_vec()),
            RespValue::NullBulk,
            RespValue::Int(-7),
        ]);
        let mut out = Vec::new();
        encode_value(&v, &mut out);
        let mut r = RespReader::new(&out[..]);
        assert_eq!(r.read_value().await.unwrap(), v);
    }

    #[tokio::test]
    async fn relay_raw_streams_nested_value_verbatim() {
        let wire = b"*3\r\n$3\r\nfoo\r\n*2\r\n:1\r\n+OK\r\n$-1\r\n";
        let mut r = RespReader::new(&wire[..]);
        let mut out = Vec::new();
        r.relay_raw(&mut out).await.unwrap();
        assert_eq!(out, wire);
    }

    #[tokio::test]
    async fn depth_and_size_limits_fail_closed() {
        let mut deep = Vec::new();
        for _ in 0..40 {
            deep.extend_from_slice(b"*1\r\n");
        }
        deep.extend_from_slice(b":1\r\n");
        assert!(RespReader::new(&deep[..]).read_value().await.is_err());
        // oversized bulk header
        assert!(RespReader::new(&b"$99999999999\r\nx"[..])
            .read_value()
            .await
            .is_err());
    }

    #[tokio::test]
    async fn encode_command_produces_exact_bytes() {
        let cmd = encode_command(&[b"GET".to_vec(), b"user".to_vec()]);
        assert_eq!(cmd, b"*2\r\n$3\r\nGET\r\n$4\r\nuser\r\n".to_vec());
    }

    #[tokio::test]
    async fn malformed_bulk_crlf_errors() {
        let mut r = RespReader::new(&b"$3\r\nabcXY"[..]);
        assert!(r.read_value().await.is_err());
    }

    #[tokio::test]
    async fn read_request_rejects_too_many_args() {
        let wire = format!("*{}\r\n", MAX_REQUEST_ARGS + 1);
        let mut r = RespReader::new(wire.as_bytes());
        assert!(r.read_request().await.is_err());
    }

    #[tokio::test]
    async fn read_request_rejects_non_bulk_elements() {
        let mut r = RespReader::new(&b"*1\r\n:1\r\n"[..]);
        assert!(r.read_request().await.is_err());
    }

    #[tokio::test]
    async fn encode_error_strips_embedded_crlf() {
        let e = encode_error("bad thing\r\ninjected");
        assert_eq!(e, b"-bad thing  injected\r\n".to_vec());
    }

    #[tokio::test]
    async fn read_value_discard_consumes_exactly_one_value() {
        // A nested 3-element array, then a trailing integer. Discarding the
        // array must consume exactly its bytes and leave the reader positioned
        // at the integer — the frame-sync guarantee the Layer B truncation
        // path depends on.
        let wire = b"*3\r\n$3\r\nfoo\r\n*2\r\n:1\r\n+OK\r\n$-1\r\n:42\r\n";
        let mut r = RespReader::new(&wire[..]);
        r.read_value_discard().await.unwrap();
        assert_eq!(r.read_value().await.unwrap(), RespValue::Int(42));
    }

    #[tokio::test]
    async fn read_value_discard_handles_scalars_and_nulls() {
        // Simple, Int, NullBulk, NullArray each consume only their header line;
        // after discarding all four the reader is at the trailing bulk.
        let wire = b"+OK\r\n:7\r\n$-1\r\n*-1\r\n$2\r\nhi\r\n";
        let mut r = RespReader::new(&wire[..]);
        for _ in 0..4 {
            r.read_value_discard().await.unwrap();
        }
        assert_eq!(
            r.read_value().await.unwrap(),
            RespValue::Bulk(b"hi".to_vec())
        );
    }

    #[test]
    fn relay_raw_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let mut r = RespReader::new(&b""[..]);
        let mut out: Vec<u8> = Vec::new();
        assert_send(r.relay_raw(&mut out));
    }
}
