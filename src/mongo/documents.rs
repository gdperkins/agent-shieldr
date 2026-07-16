//! Reply-document rewriting for the MongoDB engine. M2: filter deny-listed
//! collections out of listCollections cursor batches — both the initial
//! reply's cursor.firstBatch and any getMore continuation's cursor.nextBatch
//! (Task 6b: the M3 cursor registry pulled forward, scoped to reply-batch
//! filtering; see `Session::cursors`). M4 grows this with field masking
//! over reply documents.

use crate::mongo::wire::{Message, HEADER_LEN};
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

/// The reply's `cursor.id`, read WITHOUT materializing `firstBatch`/
/// `nextBatch` — a zero-copy `RawDocument` scan, so a large find/getMore
/// result batch is never buffered (the streaming rule). `None` for an inline
/// reply (no cursor subdocument), an unparseable body, or a non-int64 id.
pub fn extract_cursor_id(reply: &Message) -> Option<i64> {
    let doc_bytes = op_msg_kind0_slice(reply)?;
    let raw = bson::RawDocument::from_bytes(doc_bytes).ok()?;
    let cursor = raw.get("cursor").ok().flatten()?.as_document()?;
    cursor.get("id").ok().flatten()?.as_i64()
}

/// Returns the byte slice of the OP_MSG's kind-0 section document (the command
/// reply document), skipping flags and any optional checksum, WITHOUT parsing
/// it. `None` if the body is malformed or the first section is not kind 0.
fn op_msg_kind0_slice(reply: &Message) -> Option<&[u8]> {
    if reply.op_code != crate::mongo::wire::OP_MSG {
        return None; // body[4] is only a section-kind byte for OP_MSG
    }
    let body = reply.frame.get(HEADER_LEN..)?;
    if body.len() < 5 {
        return None;
    }
    // body = flags(4) + section-kind(1) + doc...  (dbshield replies are built
    // with a single kind-0 section first; a checksum, if present, trails the
    // doc and is ignored by the RawDocument length prefix.)
    if body[4] != 0 {
        return None; // first section is not kind 0
    }
    let doc = &body[5..];
    if doc.len() < 4 {
        return None;
    }
    let dlen = i32::from_le_bytes(doc[..4].try_into().ok()?) as usize;
    if dlen < 5 || dlen > doc.len() {
        return None;
    }
    Some(&doc[..dlen])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mongo::wire::build_op_msg;
    use bson::doc;

    /// Wraps a raw frame in a `Message`, reading the header fields the same
    /// way the real reader does. Shared by every test in this module that
    /// needs to hand `extract_cursor_id` a `Message`.
    fn msg(frame: bytes::Bytes) -> Message {
        Message {
            request_id: i32::from_le_bytes(frame[4..8].try_into().unwrap()),
            response_to: i32::from_le_bytes(frame[8..12].try_into().unwrap()),
            op_code: i32::from_le_bytes(frame[12..16].try_into().unwrap()),
            frame,
        }
    }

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

    #[test]
    fn extract_cursor_id_reads_without_materializing_batch() {
        // A find reply: cursor.id nonzero, firstBatch present.
        let reply = doc! {
            "cursor": { "id": 4242i64, "ns": "app.users",
                        "firstBatch": [ {"_id": 1, "x": "a"}, {"_id": 2, "x": "b"} ] },
            "ok": 1.0,
        };
        assert_eq!(
            extract_cursor_id(&msg(build_op_msg(1, 0, &reply))),
            Some(4242)
        );
        // Exhausted cursor.
        let done = doc! { "cursor": { "id": 0i64, "ns": "app.users", "nextBatch": [] }, "ok": 1.0 };
        assert_eq!(extract_cursor_id(&msg(build_op_msg(1, 0, &done))), Some(0));
        // Inline reply (no cursor) → None.
        let inline = doc! { "n": 5i32, "ok": 1.0 };
        assert_eq!(extract_cursor_id(&msg(build_op_msg(1, 0, &inline))), None);
    }

    // Fail-safe hardening: extract_cursor_id must never panic or return a
    // wrong value on a hostile/malformed reply — always None in that case.

    #[test]
    fn extract_cursor_id_non_int64_id_is_none() {
        // cursor.id as a double — MongoDB real cursor ids are always int64;
        // a double must not be misread as one.
        let double_id = doc! {
            "cursor": { "id": 4242.0f64, "ns": "app.users", "nextBatch": [] },
            "ok": 1.0,
        };
        assert_eq!(
            extract_cursor_id(&msg(build_op_msg(1, 0, &double_id))),
            None
        );

        // cursor.id as a string.
        let string_id = doc! {
            "cursor": { "id": "4242", "ns": "app.users", "nextBatch": [] },
            "ok": 1.0,
        };
        assert_eq!(
            extract_cursor_id(&msg(build_op_msg(1, 0, &string_id))),
            None
        );
    }

    #[test]
    fn extract_cursor_id_truncated_body_is_none_no_panic() {
        let reply = doc! {
            "cursor": { "id": 4242i64, "ns": "app.users", "nextBatch": [] },
            "ok": 1.0,
        };
        let full = build_op_msg(1, 0, &reply);
        // Truncate at every length from "just the header" up through "header
        // + a few section bytes" — well short of a complete kind-0 document.
        // None of these should panic; all must report None.
        for cut in HEADER_LEN..(HEADER_LEN + 5) {
            let truncated = full.slice(0..cut);
            assert_eq!(
                extract_cursor_id(&msg(truncated)),
                None,
                "truncated to {cut} bytes must be None, not a panic or a wrong value"
            );
        }
    }

    #[test]
    fn op_msg_kind0_slice_rejects_non_op_msg_opcode() {
        // A frame whose body would otherwise parse fine, but tagged with a
        // non-OP_MSG opcode: body[4] is only a valid section-kind byte for
        // OP_MSG, so extract_cursor_id must refuse it rather than
        // misinterpret arbitrary bytes from another wire format.
        let reply = doc! {
            "cursor": { "id": 4242i64, "ns": "app.users", "nextBatch": [] },
            "ok": 1.0,
        };
        let mut frame = build_op_msg(1, 0, &reply).to_vec();
        // opCode lives at bytes [12..16].
        frame[12..16].copy_from_slice(&crate::mongo::wire::OP_REPLY.to_le_bytes());
        assert_eq!(extract_cursor_id(&msg(frame.into())), None);
    }
}
