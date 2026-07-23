//! View catalog for masking: a view reports its own namespace in replies, so a
//! rule scoped to the source collection wouldn't match. At preflight (and on a
//! one-time refresh) agent-shieldr snapshots `listCollections` (`type: "view"` +
//! `options.viewOn`, and every relation name) and resolves view → source
//! collection transitively, so a query on a view masks the source's fields.
//! Mirrors the PG/MySQL view-catalog resolvers. A namespace ABSENT from the
//! snapshot (a relation created after preflight — possibly a view) is masked
//! by-name document-wide (fail closed, documents.rs::plan_by_name), never
//! trusted as a plain collection.

use std::collections::{HashMap, HashSet};

type Key = (String, String); // (db, collection)

#[derive(Debug, Default, Clone)]
pub struct ViewCatalog {
    /// (db, view) → ultimate (db, source_collection), after finalize().
    views: HashMap<Key, Key>,
    /// Raw (db, view) → (db, viewOn) pairs before flattening.
    raw: HashMap<Key, Key>,
    /// Every relation (collection AND view) seen in the snapshot. A namespace
    /// not here is post-preflight → fail-closed by-name masking.
    known: HashSet<Key>,
}

impl ViewCatalog {
    pub fn insert_view(&mut self, view: Key, source: Key) {
        self.raw.insert(view, source);
    }

    pub fn insert_known(&mut self, rel: Key) {
        self.known.insert(rel);
    }

    /// From a listCollections reply batch: `(view→viewOn pairs, all relation
    /// keys)`. View pairs come from `type=="view"` entries with an
    /// `options.viewOn`; relation keys from every entry's `name`.
    pub fn from_list_collections(db: &str, reply: &bson::Document) -> (Vec<(Key, Key)>, Vec<Key>) {
        let mut views = Vec::new();
        let mut rels = Vec::new();
        let Ok(cursor) = reply.get_document("cursor") else {
            return (views, rels);
        };
        let batch = cursor
            .get_array("firstBatch")
            .or_else(|_| cursor.get_array("nextBatch"));
        let Ok(batch) = batch else {
            return (views, rels);
        };
        for entry in batch {
            let Some(e) = entry.as_document() else {
                continue;
            };
            let Ok(name) = e.get_str("name") else {
                continue;
            };
            rels.push((db.to_string(), name.to_string()));
            if e.get_str("type").ok() == Some("view") {
                if let Some(view_on) = e
                    .get_document("options")
                    .ok()
                    .and_then(|o| o.get_str("viewOn").ok())
                {
                    views.push((
                        (db.to_string(), name.to_string()),
                        (db.to_string(), view_on.to_string()),
                    ));
                }
            }
        }
        (views, rels)
    }

    /// Flattens each view chain to its ultimate source collection (≤ 4 hops;
    /// a longer or cyclic chain stops at the 4th hop — over-resolution is
    /// harmless, the by-name fallback covers anything past it).
    pub fn finalize(&mut self) {
        for (view, _) in self.raw.iter() {
            let mut cur = view.clone();
            for _ in 0..4 {
                match self.raw.get(&cur) {
                    Some(next) => cur = next.clone(),
                    None => break,
                }
            }
            self.views.insert(view.clone(), cur);
        }
    }

    /// The ultimate source collection for a view, or `None` for a non-view.
    pub fn resolve(&self, db: &str, collection: &str) -> Option<Key> {
        self.views
            .get(&(db.to_string(), collection.to_string()))
            .cloned()
    }

    /// Was this relation present in the snapshot? A `false` means post-preflight
    /// (fail-closed by-name masking applies).
    pub fn is_known(&self, db: &str, collection: &str) -> bool {
        self.known
            .contains(&(db.to_string(), collection.to_string()))
    }

    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    #[test]
    fn resolves_view_to_source_transitively_and_tracks_known() {
        let mut cat = ViewCatalog::default();
        // active_users → users ; recent_active → active_users
        let (views, rels) = ViewCatalog::from_list_collections(
            "app",
            &doc! {
                "cursor": {"id": 0i64, "firstBatch": [
                    {"name": "active_users", "type": "view", "options": {"viewOn": "users"}},
                    {"name": "recent_active", "type": "view", "options": {"viewOn": "active_users"}},
                    {"name": "users", "type": "collection"},
                ]},
            },
        );
        for (v, src) in views {
            cat.insert_view(v, src);
        }
        for r in rels {
            cat.insert_known(r);
        }
        cat.finalize();
        assert_eq!(
            cat.resolve("app", "active_users"),
            Some(("app".into(), "users".into()))
        );
        assert_eq!(
            cat.resolve("app", "recent_active"),
            Some(("app".into(), "users".into()))
        );
        assert_eq!(cat.resolve("app", "users"), None); // plain collection, not a view
                                                       // known-relation tracking: all three are known; an unseen one is not.
        assert!(cat.is_known("app", "users"));
        assert!(cat.is_known("app", "active_users"));
        assert!(!cat.is_known("app", "created_after_startup"));
    }
}
