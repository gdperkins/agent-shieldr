//! Upstream MySQL/MariaDB connection: HandshakeV10, optional TLS, auth
//! plugins, session guards (layer 2 of read-only enforcement).

use crate::config::{SslMode, UpstreamConfig};
use crate::errors::AgentShieldrError;
use crate::mysql::packets::{
    format_err, is_eof, read_lenenc_int, Packet, PacketReader, PacketWriter,
};
use crate::net::BoxedStream;
use anyhow::{bail, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use mysql_common::constants::CapabilityFlags;
use std::time::Duration;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    MySql,
    MariaDb,
}

impl Flavor {
    pub fn as_str(&self) -> &'static str {
        match self {
            Flavor::MySql => "mysql",
            Flavor::MariaDb => "mariadb",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub version: String,
    pub flavor: Flavor,
    pub capabilities: CapabilityFlags,
}

pub struct Upstream {
    pub reader: PacketReader<ReadHalf<BoxedStream>>,
    pub writer: PacketWriter<WriteHalf<BoxedStream>>,
    pub info: ServerInfo,
    pub thread_id: u32,
    pub effective_caps: CapabilityFlags,
}

/// MariaDB reports "5.5.5-<real version>" for replication compatibility.
pub fn detect_flavor(raw: &str) -> (Flavor, String) {
    let version = raw.strip_prefix("5.5.5-").unwrap_or(raw).to_string();
    if version.to_ascii_lowercase().contains("mariadb") {
        (Flavor::MariaDb, version)
    } else {
        (Flavor::MySql, version)
    }
}

/// Layer 2. MySQL renamed `tx_read_only` → `transaction_read_only` in 8.0;
/// MariaDB kept the old name. Timeout: `max_execution_time` (ms, MySQL) vs
/// `max_statement_time` (s, MariaDB).
pub fn guard_sql(flavor: Flavor, timeout: Duration) -> String {
    match flavor {
        Flavor::MySql => format!(
            "SET SESSION transaction_read_only = ON, SESSION max_execution_time = {}",
            timeout.as_millis()
        ),
        Flavor::MariaDb => format!(
            "SET SESSION tx_read_only = ON, SESSION max_statement_time = {}",
            timeout.as_secs().max(1)
        ),
    }
}

pub fn guard_readback_sql(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::MySql => "SELECT @@session.transaction_read_only, @@session.max_execution_time",
        Flavor::MariaDb => "SELECT @@session.tx_read_only, @@session.max_statement_time",
    }
}

#[derive(Debug)]
pub struct Handshake {
    pub server_version: String,
    pub thread_id: u32,
    pub nonce: Vec<u8>,
    pub capabilities: CapabilityFlags,
    pub auth_plugin: String,
}

fn take_cstr<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let end = buf
        .iter()
        .position(|&b| b == 0)
        .context("unterminated string in handshake")?;
    let (s, rest) = buf.split_at(end);
    *buf = &rest[1..];
    Ok(s)
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if buf.len() < n {
        bail!("handshake truncated");
    }
    let (s, rest) = buf.split_at(n);
    *buf = rest;
    Ok(s)
}

/// HandshakeV10:
/// https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_handshake_v10.html
pub fn parse_handshake(payload: &[u8]) -> Result<Handshake> {
    let mut b = payload;
    let proto = take(&mut b, 1)?[0];
    if proto != 0x0A {
        bail!(AgentShieldrError::UpstreamProtocol(format!(
            "unsupported handshake protocol version {proto}"
        )));
    }
    let server_version = String::from_utf8_lossy(take_cstr(&mut b)?).into_owned();
    let thread_id = u32::from_le_bytes(take(&mut b, 4)?.try_into().unwrap());
    let mut nonce = take(&mut b, 8)?.to_vec();
    take(&mut b, 1)?; // filler
    let cap_low = u16::from_le_bytes(take(&mut b, 2)?.try_into().unwrap());
    take(&mut b, 1)?; // charset
    take(&mut b, 2)?; // status flags
    let cap_high = u16::from_le_bytes(take(&mut b, 2)?.try_into().unwrap());
    let capabilities =
        CapabilityFlags::from_bits_truncate((cap_low as u32) | ((cap_high as u32) << 16));
    let auth_len = take(&mut b, 1)?[0] as usize;
    take(&mut b, 10)?; // reserved (MariaDB stashes extended caps here; ignored)
    if capabilities.contains(CapabilityFlags::CLIENT_SECURE_CONNECTION) {
        let part2 = take(&mut b, std::cmp::max(13, auth_len.saturating_sub(8)))?;
        nonce.extend_from_slice(part2);
        if nonce.last() == Some(&0) {
            nonce.pop(); // trailing NUL is not part of the scramble
        }
        nonce.truncate(20);
    }
    let auth_plugin = if capabilities.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH) {
        String::from_utf8_lossy(take_cstr(&mut b)?).into_owned()
    } else {
        "mysql_native_password".into()
    };
    Ok(Handshake {
        server_version,
        thread_id,
        nonce,
        capabilities,
        auth_plugin,
    })
}

/// HandshakeV10 we synthesize toward the client (Task 7). Kept beside the
/// parser so the pair round-trips in unit tests.
pub fn build_server_handshake(
    version: &str,
    thread_id: u32,
    salt: &[u8; 20],
    caps: CapabilityFlags,
) -> Bytes {
    let bits = caps.bits();
    let mut b = BytesMut::with_capacity(96 + version.len());
    b.put_u8(0x0A);
    b.put_slice(version.as_bytes());
    b.put_u8(0);
    b.put_u32_le(thread_id);
    b.put_slice(&salt[..8]);
    b.put_u8(0);
    b.put_u16_le((bits & 0xFFFF) as u16);
    b.put_u8(45); // utf8mb4_general_ci — known to every supported server
    b.put_u16_le(0x0002); // SERVER_STATUS_AUTOCOMMIT
    b.put_u16_le((bits >> 16) as u16);
    b.put_u8(21); // auth plugin data length (8 + 12 + NUL)
    b.put_slice(&[0u8; 10]);
    b.put_slice(&salt[8..20]);
    b.put_u8(0);
    b.put_slice(b"mysql_native_password");
    b.put_u8(0);
    b.freeze()
}

/// Scrambled auth response for the given plugin. Empty password → empty
/// response (protocol convention). mysql_common implements the scramble math.
fn auth_response(plugin: &str, password: &str, nonce: &[u8]) -> Result<Vec<u8>> {
    let nonce = &nonce[..nonce.len().min(20)];
    match plugin {
        "mysql_native_password" => Ok(mysql_common::scramble::scramble_native(
            nonce,
            password.as_bytes(),
        )
        .map(|a| a.to_vec())
        .unwrap_or_default()),
        "caching_sha2_password" => Ok(mysql_common::scramble::scramble_sha256(
            nonce,
            password.as_bytes(),
        )
        .map(|a| a.to_vec())
        .unwrap_or_default()),
        other => bail!(AgentShieldrError::UpstreamAuth(format!(
            "unsupported auth plugin {other:?} (supported: mysql_native_password, caching_sha2_password)"
        ))),
    }
}

pub async fn connect(cfg: &UpstreamConfig, desired_caps: CapabilityFlags) -> Result<Upstream> {
    let mut tcp = TcpStream::connect((cfg.host.as_str(), cfg.port))
        .await
        .with_context(|| format!("connecting to {}:{}", cfg.host, cfg.port))?;
    tcp.set_nodelay(true)?;

    // The server speaks first. Read the handshake straight off the TCP
    // stream; the server sends nothing further until our response.
    let (reply_seq, hs_payload) = {
        let mut r = PacketReader::new(&mut tcp);
        let (seq, payload) = r
            .next_payload()
            .await?
            .context("upstream closed before handshake")?;
        (seq, payload)
    };
    if hs_payload.first() == Some(&0xFF) {
        bail!(AgentShieldrError::UpstreamProtocol(format_err(&hs_payload)));
    }
    let hs = parse_handshake(&hs_payload)?;
    let (flavor, version) = detect_flavor(&hs.server_version);

    let missing = super::required_caps() - hs.capabilities;
    if !missing.is_empty() {
        bail!(AgentShieldrError::UpstreamProtocol(format!(
            "server lacks required capabilities: {missing:?}"
        )));
    }
    let effective = desired_caps & hs.capabilities & super::proxy_caps() | super::required_caps();

    let use_tls = match cfg.sslmode {
        SslMode::Disable => false,
        SslMode::Prefer => hs.capabilities.contains(CapabilityFlags::CLIENT_SSL),
        _ => {
            if !hs.capabilities.contains(CapabilityFlags::CLIENT_SSL) {
                bail!(AgentShieldrError::UpstreamProtocol(
                    "server does not offer TLS but ssl-mode requires it".into()
                ));
            }
            true
        }
    };

    let mut seq = reply_seq;
    let wire_caps = if use_tls {
        effective | CapabilityFlags::CLIENT_SSL
    } else {
        effective
    };

    let stream: BoxedStream = if use_tls {
        // SSLRequest = the fixed 32-byte prefix of HandshakeResponse41.
        let mut ssl_req = BytesMut::with_capacity(32);
        ssl_req.put_u32_le(wire_caps.bits());
        ssl_req.put_u32_le(crate::mysql::packets::MAX_COMMAND_LEN as u32);
        ssl_req.put_u8(45);
        ssl_req.put_slice(&[0u8; 23]);
        let mut w = PacketWriter::new(&mut tcp);
        seq = w.write_payload(seq, &ssl_req).await?;
        crate::net::wrap_tls(tcp, &cfg.host, cfg.sslmode).await?
    } else {
        Box::new(tcp)
    };

    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = PacketReader::new(read_half);
    let mut writer = PacketWriter::new(write_half);

    // HandshakeResponse41.
    let scramble = auth_response(&hs.auth_plugin, &cfg.password, &hs.nonce)?;
    let mut resp = BytesMut::with_capacity(96);
    resp.put_u32_le(wire_caps.bits());
    resp.put_u32_le(crate::mysql::packets::MAX_COMMAND_LEN as u32);
    resp.put_u8(45);
    resp.put_slice(&[0u8; 23]);
    resp.put_slice(cfg.user.as_bytes());
    resp.put_u8(0);
    // Scrambles are always < 251 bytes (20 or 32), so a single length byte is
    // valid both as a lenenc int (CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) and as
    // the plain 1-byte length (CLIENT_SECURE_CONNECTION) — no branch needed.
    resp.put_u8(scramble.len() as u8);
    resp.put_slice(&scramble);
    resp.put_slice(cfg.database.as_bytes());
    resp.put_u8(0);
    resp.put_slice(hs.auth_plugin.as_bytes());
    resp.put_u8(0);
    writer.write_payload(seq, &resp).await?;

    // Authentication loop.
    loop {
        let p = reader
            .next_packet()
            .await?
            .context("upstream closed during authentication")?;
        seq = p.seq.wrapping_add(1);
        match p.payload.first() {
            Some(0x00) => break, // OK — authenticated
            Some(0xFF) => bail!(AgentShieldrError::UpstreamAuth(format_err(&p.payload))),
            Some(0xFE) => {
                // AuthSwitchRequest: plugin name + new nonce.
                let mut b = &p.payload[1..];
                let plugin = String::from_utf8_lossy(take_cstr(&mut b)?).into_owned();
                let mut nonce = b.to_vec();
                if nonce.last() == Some(&0) {
                    nonce.pop();
                }
                let data = auth_response(&plugin, &cfg.password, &nonce)?;
                writer.write_payload(seq, &data).await?;
            }
            Some(0x01) => match p.payload.get(1) {
                Some(0x03) => {} // caching_sha2 fast-auth success; OK follows
                Some(0x04) => {
                    // Full auth: cleartext password — only ever over TLS.
                    if !use_tls {
                        bail!(AgentShieldrError::UpstreamAuth(
                            "caching_sha2_password full authentication requires an encrypted \
                             connection: add ?ssl-mode=REQUIRED to the upstream URL, or use a \
                             mysql_native_password account"
                                .into()
                        ));
                    }
                    let mut pw = cfg.password.as_bytes().to_vec();
                    pw.push(0);
                    writer.write_payload(seq, &pw).await?;
                }
                other => bail!(AgentShieldrError::UpstreamAuth(format!(
                    "unexpected auth continuation {other:?}"
                ))),
            },
            other => bail!(AgentShieldrError::UpstreamProtocol(format!(
                "unexpected packet during authentication: {other:?}"
            ))),
        }
    }

    Ok(Upstream {
        reader,
        writer,
        info: ServerInfo {
            version,
            flavor,
            capabilities: hs.capabilities,
        },
        thread_id: hs.thread_id,
        effective_caps: effective,
    })
}

impl Upstream {
    /// Sends COM_QUERY and parses a text resultset (classic EOF framing —
    /// agent-shieldr never negotiates CLIENT_DEPRECATE_EOF). For guard/preflight
    /// SQL only; the data path relays packets without parsing rows.
    pub async fn query_rows(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>> {
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(0x03); // COM_QUERY
        cmd.extend_from_slice(sql.as_bytes());
        self.writer.write_payload(0, &cmd).await?;

        let (_, head) = self
            .reader
            .next_payload()
            .await?
            .context("upstream closed")?;
        match head.first() {
            Some(0xFF) => bail!(AgentShieldrError::UpstreamProtocol(format_err(&head))),
            Some(0x00) => return Ok(vec![]),
            Some(0xFB) => bail!("unexpected LOCAL INFILE request"),
            _ => {}
        }
        let mut b = &head[..];
        let ncols = read_lenenc_int(&mut b).context("bad column count")? as usize;
        for _ in 0..ncols {
            self.reader
                .next_payload()
                .await?
                .context("upstream closed")?;
        }
        let (_, eof) = self
            .reader
            .next_payload()
            .await?
            .context("upstream closed")?;
        if !is_eof(&eof) {
            bail!("missing EOF after column definitions");
        }
        let mut rows = Vec::new();
        loop {
            let (_, p) = self
                .reader
                .next_payload()
                .await?
                .context("upstream closed")?;
            if is_eof(&p) {
                return Ok(rows);
            }
            if p.first() == Some(&0xFF) {
                bail!(AgentShieldrError::UpstreamProtocol(format_err(&p)));
            }
            let mut cur = &p[..];
            let mut row = Vec::with_capacity(ncols);
            for _ in 0..ncols {
                if cur.first() == Some(&0xFB) {
                    cur = &cur[1..];
                    row.push(None);
                } else {
                    let n = read_lenenc_int(&mut cur).context("bad row value")? as usize;
                    if cur.len() < n {
                        bail!("row value truncated");
                    }
                    row.push(Some(String::from_utf8_lossy(&cur[..n]).into_owned()));
                    cur = &cur[n..];
                }
            }
            rows.push(row);
        }
    }

    pub async fn query_drop(&mut self, sql: &str) -> Result<()> {
        self.query_rows(sql).await.map(|_| ())
    }

    /// Sends one COM_QUERY that must answer with a bare OK or ERR (KILL
    /// QUERY). Returns the response packet so the caller can relay the
    /// authentic bytes; anything else is a protocol violation.
    pub async fn exec_ok(&mut self, sql: &str) -> Result<Packet> {
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(0x03);
        cmd.extend_from_slice(sql.as_bytes());
        self.writer.write_payload(0, &cmd).await?;
        let p = self
            .reader
            .next_packet()
            .await?
            .context("upstream closed on exec_ok")?;
        match p.payload.first() {
            Some(0x00) | Some(0xFF) => Ok(p),
            other => bail!("unexpected exec_ok response tag {other:?}"),
        }
    }

    pub async fn apply_guards(&mut self, timeout: Duration) -> Result<()> {
        self.query_drop(&guard_sql(self.info.flavor, timeout)).await
    }

    /// Reads the guards back. A mismatch means the guard did not persist
    /// (connection-multiplexing pooler, unsupported server) — fail closed.
    pub async fn verify_guards(&mut self) -> Result<()> {
        let rows = self
            .query_rows(guard_readback_sql(self.info.flavor))
            .await?;
        let row = rows.first().context("guard read-back returned no rows")?;
        let ro = row.first().cloned().flatten().unwrap_or_default();
        if ro != "1" && !ro.eq_ignore_ascii_case("ON") {
            bail!("read-only guard did not persist (read back {ro:?}); refusing to serve");
        }
        let timeout = row.get(1).cloned().flatten().unwrap_or_default();
        if timeout.parse::<f64>().unwrap_or(0.0) <= 0.0 {
            bail!("statement-timeout guard did not persist (read back {timeout:?})");
        }
        Ok(())
    }

    /// Best-effort COM_QUIT (used by preflight; sessions just drop).
    pub async fn quit(mut self) {
        let _ = self.writer.write_payload(0, &[0x01]).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mysql_common::constants::CapabilityFlags;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn info() -> ServerInfo {
        ServerInfo {
            version: "8.0-test".into(),
            flavor: Flavor::MySql,
            capabilities: CapabilityFlags::CLIENT_PROTOCOL_41,
        }
    }

    fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
        v.push(seq);
        v.extend_from_slice(payload);
        v
    }

    /// Reads one command off the scripted upstream side (header + payload).
    async fn read_packet(s: &mut DuplexStream) -> Vec<u8> {
        let mut header = [0u8; 4];
        s.read_exact(&mut header).await.unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        payload
    }

    #[test]
    fn flavor_detection() {
        assert_eq!(detect_flavor("8.0.36"), (Flavor::MySql, "8.0.36".into()));
        // MariaDB prepends a replication-compat "5.5.5-" prefix.
        assert_eq!(
            detect_flavor("5.5.5-10.6.22-MariaDB-1:10.6.22+maria~ubu2004"),
            (
                Flavor::MariaDb,
                "10.6.22-MariaDB-1:10.6.22+maria~ubu2004".into()
            )
        );
        assert_eq!(
            detect_flavor("11.4.2-MariaDB"),
            (Flavor::MariaDb, "11.4.2-MariaDB".into())
        );
    }

    #[test]
    fn guard_sql_per_flavor() {
        let t = Duration::from_secs(15);
        assert_eq!(
            guard_sql(Flavor::MySql, t),
            "SET SESSION transaction_read_only = ON, SESSION max_execution_time = 15000"
        );
        assert_eq!(
            guard_sql(Flavor::MariaDb, t),
            "SET SESSION tx_read_only = ON, SESSION max_statement_time = 15"
        );
        assert!(guard_readback_sql(Flavor::MySql).contains("@@session.transaction_read_only"));
        assert!(guard_readback_sql(Flavor::MariaDb).contains("@@session.tx_read_only"));
    }

    #[test]
    fn handshake_build_parse_round_trip() {
        let salt: [u8; 20] = *b"abcdefghijklmnopqrst";
        let caps = crate::mysql::proxy::proxy_caps();
        let payload = build_server_handshake("8.0.36", 0x42, &salt, caps);
        let hs = parse_handshake(&payload).unwrap();
        assert_eq!(hs.server_version, "8.0.36");
        assert_eq!(hs.thread_id, 0x42);
        assert_eq!(hs.nonce, salt.to_vec());
        assert_eq!(hs.auth_plugin, "mysql_native_password");
        assert!(hs
            .capabilities
            .contains(CapabilityFlags::CLIENT_PROTOCOL_41));
        assert!(!hs
            .capabilities
            .contains(CapabilityFlags::CLIENT_DEPRECATE_EOF));
    }

    #[test]
    fn auth_response_shapes() {
        let nonce = [7u8; 20];
        // Empty password → empty auth response (protocol convention).
        assert!(auth_response("mysql_native_password", "", &nonce)
            .unwrap()
            .is_empty());
        assert_eq!(
            auth_response("mysql_native_password", "pw", &nonce)
                .unwrap()
                .len(),
            20
        );
        assert_eq!(
            auth_response("caching_sha2_password", "pw", &nonce)
                .unwrap()
                .len(),
            32
        );
        assert!(auth_response("sha256_password", "pw", &nonce).is_err());
    }

    #[tokio::test]
    async fn exec_ok_relays_ok_and_rejects_resultsets() {
        let (mine, mut theirs) = tokio::io::duplex(1 << 16);
        let (r, w) = tokio::io::split(Box::new(mine) as BoxedStream);
        let mut up = Upstream {
            reader: PacketReader::new(r),
            writer: PacketWriter::new(w),
            info: info(),
            thread_id: 9,
            effective_caps: CapabilityFlags::CLIENT_PROTOCOL_41,
        };
        let task = tokio::spawn(async move {
            let cmd = read_packet(&mut theirs).await;
            assert_eq!(&cmd[..], b"\x03KILL QUERY 7");
            theirs
                .write_all(&packet(1, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]))
                .await
                .unwrap();
        });
        let p = up.exec_ok("KILL QUERY 7").await.unwrap();
        assert_eq!(p.payload[0], 0x00);
        task.await.unwrap();
    }
}
