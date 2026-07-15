//! Reply-document rewriting for the MongoDB engine. M2: filter deny-listed
//! collections out of listCollections cursor batches. M4 grows this with
//! field masking over reply documents.

use crate::rules::DenyTable;
use bson::{Bson, Document};

/// Removes deny-listed collections from a listCollections reply's
/// cursor.firstBatch. Returns Some(rewritten) if any entry was removed, None
/// if nothing changed (so the caller forwards the original frame verbatim).
pub fn filter_list_collections(reply: &Document, db: &str, deny: &[DenyTable]) -> Option<Document> {
    if deny.is_empty() {
        return None;
    }
    let cursor = reply.get_document("cursor").ok()?;
    let batch = cursor.get_array("firstBatch").ok()?;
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
    new_cursor.insert("firstBatch", Bson::Array(kept));
    let mut new_reply = reply.clone();
    new_reply.insert("cursor", new_cursor);
    Some(new_reply)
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
        assert!(filter_list_collections(&reply, "app", &[]).is_none());
    }

    #[test]
    fn missing_cursor_returns_none() {
        let reply = doc! {"ok": 1.0};
        let deny = vec![DenyTable::parse("payments")];
        assert!(filter_list_collections(&reply, "app", &deny).is_none());
    }
}
