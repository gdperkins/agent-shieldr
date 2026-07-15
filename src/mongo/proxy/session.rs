//! Session relay loop — implemented in Task 8.

use super::Shared;
use crate::net::BoxedStream;
use std::sync::Arc;

pub struct Session {
    stream: BoxedStream,
    shared: Arc<Shared>,
    session_id: String,
}

impl Session {
    pub fn new(stream: BoxedStream, shared: Arc<Shared>, session_id: &str) -> Session {
        Session {
            stream,
            shared,
            session_id: session_id.to_string(),
        }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let _ = (self.stream, self.shared, self.session_id);
        anyhow::bail!("mongodb session loop lands in Task 8")
    }
}
