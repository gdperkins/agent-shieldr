//! MySQL engine: listener, connection lifecycle, capability policy.

pub mod upstream;

use mysql_common::constants::CapabilityFlags;

/// Everything dbshield is willing to speak, on either side. Both connections
/// are pinned to (client ∩ upstream ∩ this), so resultset frames stream
/// through without re-framing. Deliberately excluded — never advertised,
/// never requested (see spec §"Wire protocol & auth" and DECISIONS.md):
/// MULTI_STATEMENTS (protocol-level `SELECT 1; DROP ...` bypass),
/// LOCAL_FILES (client-file exfiltration), COMPRESS, SSL (client side is
/// loopback plaintext), DEPRECATE_EOF (M1 pins classic EOF framing so the
/// relay state machine has exactly one shape), QUERY_ATTRIBUTES (changes
/// COM_QUERY layout), SESSION_TRACK (changes OK layout), CONNECT_ATTRS.
pub fn proxy_caps() -> CapabilityFlags {
    CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB
        | CapabilityFlags::CLIENT_TRANSACTIONS
        | CapabilityFlags::CLIENT_FOUND_ROWS
        | CapabilityFlags::CLIENT_IGNORE_SPACE
        | CapabilityFlags::CLIENT_MULTI_RESULTS
        | CapabilityFlags::CLIENT_PS_MULTI_RESULTS
}

/// The upstream must offer at least these or dbshield refuses at preflight.
pub fn required_caps() -> CapabilityFlags {
    CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB
}
