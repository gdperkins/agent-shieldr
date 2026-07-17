//! Per-session cursor registry. One upstream connection serves one client, so
//! cursor ids are connection-scoped and the registry is authoritative: an id
//! it does not hold was never created by a proxy-approved command, so a
//! getMore against it is refused without touching the upstream (the known-id
//! policy in proxy/session.rs). M4 adds a mask-context field per entry; M5
//! adds a per-cursor row counter for the runtime cap.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorKind {
    /// A listCollections cursor — its batches are collection metadata and are
    /// deny-filtered to hide denied collection names.
    ListCollections,
    /// A find/aggregate/listIndexes cursor — its batches are result data,
    /// forwarded verbatim (M4 will mask them).
    Data,
}

#[derive(Debug, Clone)]
pub struct CursorEntry {
    /// The database the cursor was created against (deny-filtering + audit).
    pub db: String,
    pub kind: CursorKind,
    /// M4: the resolved masking plan for this Data cursor's batches (empty for
    /// listCollections cursors and for Data cursors no rule applies to). A
    /// getMore reuses this so continuation batches mask identically to the
    /// first batch, without re-resolving the namespace.
    pub mask: crate::mongo::documents::MaskPlan,
    /// M5: cumulative documents forwarded to the client on this cursor across
    /// firstBatch + every nextBatch. Fed by `Session::account_row_cap`; 0 for
    /// metadata (listCollections) cursors, which are not row-capped.
    pub rows: u64,
}

/// The cursor kind a cursor-creating command produces, or None if the command
/// returns results inline (count/distinct/dbStats/collStats/listDatabases) or
/// merely continues one (getMore).
pub fn cursor_kind_for(command: &str) -> Option<CursorKind> {
    match command {
        "find" | "aggregate" | "listIndexes" => Some(CursorKind::Data),
        "listCollections" => Some(CursorKind::ListCollections),
        _ => None,
    }
}

#[derive(Debug, Default)]
pub struct CursorRegistry {
    cursors: HashMap<i64, CursorEntry>,
}

impl CursorRegistry {
    /// Registers a cursor. Id 0 (exhausted / no cursor) is ignored.
    pub fn register(&mut self, id: i64, entry: CursorEntry) {
        if id != 0 {
            self.cursors.insert(id, entry);
        }
    }

    pub fn get(&self, id: i64) -> Option<&CursorEntry> {
        self.cursors.get(&id)
    }

    pub fn get_mut(&mut self, id: i64) -> Option<&mut CursorEntry> {
        self.cursors.get_mut(&id)
    }

    pub fn contains(&self, id: i64) -> bool {
        self.cursors.contains_key(&id)
    }

    pub fn remove(&mut self, id: i64) {
        self.cursors.remove(&id);
    }

    pub fn len(&self) -> usize {
        self.cursors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cursors.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_get_remove() {
        let mut r = CursorRegistry::default();
        assert!(!r.contains(5));
        r.register(
            5,
            CursorEntry {
                db: "app".into(),
                kind: CursorKind::ListCollections,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        assert!(r.contains(5));
        assert_eq!(r.get(5).unwrap().db, "app");
        assert_eq!(r.get(5).unwrap().kind, CursorKind::ListCollections);
        r.remove(5);
        assert!(!r.contains(5));
    }

    #[test]
    fn id_zero_is_never_registered() {
        // cursor.id 0 means "exhausted / no cursor" — never a real entry.
        let mut r = CursorRegistry::default();
        r.register(
            0,
            CursorEntry {
                db: "app".into(),
                kind: CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        assert!(!r.contains(0));
        assert!(r.is_empty());
    }

    #[test]
    fn cursor_kind_mapping() {
        assert_eq!(cursor_kind_for("find"), Some(CursorKind::Data));
        assert_eq!(cursor_kind_for("aggregate"), Some(CursorKind::Data));
        assert_eq!(cursor_kind_for("listIndexes"), Some(CursorKind::Data));
        assert_eq!(
            cursor_kind_for("listCollections"),
            Some(CursorKind::ListCollections)
        );
        assert_eq!(cursor_kind_for("count"), None);
        assert_eq!(cursor_kind_for("distinct"), None);
        assert_eq!(cursor_kind_for("getMore"), None);
        assert_eq!(cursor_kind_for("listDatabases"), None);
    }

    #[test]
    fn kinds_are_distinct() {
        let mut r = CursorRegistry::default();
        r.register(
            1,
            CursorEntry {
                db: "app".into(),
                kind: CursorKind::Data,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        r.register(
            2,
            CursorEntry {
                db: "app".into(),
                kind: CursorKind::ListCollections,
                mask: crate::mongo::documents::MaskPlan::default(),
                rows: 0,
            },
        );
        assert_eq!(r.get(1).unwrap().kind, CursorKind::Data);
        assert_eq!(r.get(2).unwrap().kind, CursorKind::ListCollections);
        assert_eq!(r.len(), 2);
    }
}
