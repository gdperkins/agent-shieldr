use thiserror::Error;

/// Errors surfaced by agent-shieldr subsystems. Most call sites use `anyhow` for
/// context-rich propagation; these variants exist where callers need to
/// distinguish outcomes programmatically.
#[derive(Debug, Error)]
pub enum AgentShieldrError {
    #[error("invalid upstream URL: {0}")]
    InvalidUrl(String),

    #[error("invalid mask rule {rule:?}: {reason}")]
    InvalidMaskRule { rule: String, reason: String },

    #[error("invalid duration {0:?} (expected e.g. \"15s\", \"500ms\", \"2m\")")]
    InvalidDuration(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("upstream authentication failed: {0}")]
    UpstreamAuth(String),

    #[error("upstream protocol error: {0}")]
    UpstreamProtocol(String),

    #[error("client protocol error: {0}")]
    ClientProtocol(String),

    #[error("refusing upstream: {0}")]
    TransactionPooling(String),
}
