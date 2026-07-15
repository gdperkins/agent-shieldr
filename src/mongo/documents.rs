//! Reply-document rewriting for the MongoDB engine. M2: filter deny-listed
//! collections out of listCollections cursor batches — both the initial
//! reply's cursor.firstBatch and any getMore continuation's cursor.nextBatch
//! (Task 6b: the M3 cursor registry pulled forward, scoped to reply-batch
//! filtering; see `Session::lc_cursors`). M4 grows this with field masking
//! over reply documents.

use crate::rules::DenyTable;
use bson::{Bson, Document};

/// Removes deny-listed collections from a listCollections/getMore reply's
/// cursor batch — whichever of `cursor.firstBatch` (listCollections) or
/// `cursor.nextBatch` (getMore) is present; a single reply carries only one.
/// Returns Some(rewritten) if any entry was removed, None if nothing changed
/// (so the caller forwards the original frame verbatim).
pub fn filter_collections_batch(
    reply: &Document,
    db: &str,
    deny: &[DenyTable],
) -> Option<Document> {
    if deny.is_empty() {
        return None;
    }
    let cursor = reply.get_document("cursor").ok()?;
    let (batch_key, batch) = if let Ok(b) = cursor.get_array("firstBatch") {
        ("firstBatch", b)
    } else if let Ok(b) = cursor.get_array("nextBatch") {
        ("nextBatch", b)
    } else {
        return None;
    };
    let mut kept: Vec<Bson> = Vec::with_capacity(batch.len());
    let mut removed = false;
    for entry in batch {
        let name = entry.as_document().and_then(|d| d.get_str("name").ok());
        match name {
            Some(n) if deny.iter().any(|d| d.matches(db, n)) => removed = true,
            _ => kept.push(entry.clone()),
        }
    }
    if !removed {
        return None;
    }
    let mut new_cursor = cursor.clone();
    new_cursor.insert(batch_key, Bson::Array(kept));
    let mut new_reply = reply.clone();
    new_reply.insert("cursor", new_cursor);
    Some(new_reply)
}

/// Reads `cursor.id` from a listCollections/getMore reply: 0 if the cursor is
/// exhausted, absent, or the reply has no cursor field. Used to decide
/// whether to register a new listCollections cursor for getMore tracking, or
/// to unregister one whose continuation just exhausted.
pub fn reply_cursor_id(reply: &Document) -> i64 {
    reply
        .get_document("cursor")
        .ok()
        .and_then(|c| c.get_i64("id").ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    #[test]
    fn empty_deny_list_returns_none() {
        let reply = doc! {
            "cursor": {"id": 0i64, "ns": "app.$cmd.listCollections", "firstBatch": []},
            "ok": 1.0,
        };
        assert!(filter_collections_batch(&reply, "app", &[]).is_none());
    }

    #[test]
    fn missing_cursor_returns_none() {
        let reply = doc! {"ok": 1.0};
        let deny = vec![DenyTable::parse("payments")];
        assert!(filter_collections_batch(&reply, "app", &deny).is_none());
    }
}
