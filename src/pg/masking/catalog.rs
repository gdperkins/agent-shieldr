//! Catalog snapshot: maps (table OID, attnum) → schema/table/column so that
//! RowDescription fields can be resolved to their real origin columns.
//!
//! Direct table columns resolve straight from `pg_attribute`. View columns
//! are trickier: PostgreSQL reports the VIEW's own OID + column number in
//! RowDescription, not the base table's. So for each view we parse
//! `pg_get_viewdef(oid)` and, for output columns that are plain references to
//! a base-table column, override the (view_oid, view_attnum) entry with the
//! resolved base column. Rules written against the base table then match
//! through the view (PRD §9 / M4 gate).

use pg_query::protobuf::node::Node as N;
use std::collections::HashMap;
use std::sync::RwLock;

/// Base column snapshot (PRD §9). `relkind` lets us find views to expand.
pub const SNAPSHOT_SQL: &str = "SELECT c.oid, n.nspname, c.relname, a.attnum, a.attname \
     FROM pg_class c \
     JOIN pg_namespace n ON n.oid = c.relnamespace \
     JOIN pg_attribute a ON a.attrelid = c.oid \
     WHERE a.attnum > 0 AND NOT a.attisdropped;";

/// View/matview definitions, expanded to resolve columns to base tables.
pub const VIEWDEF_SQL: &str = "SELECT c.oid, n.nspname, c.relname, pg_get_viewdef(c.oid) \
     FROM pg_class c \
     JOIN pg_namespace n ON n.oid = c.relnamespace \
     WHERE c.relkind IN ('v', 'm');";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnRef {
    pub schema: String,
    pub table: String,
    pub column: String,
}

#[derive(Default)]
struct CatalogInner {
    /// (oid, attnum) → resolved column.
    by_oid: HashMap<(u32, i16), ColumnRef>,
    /// (schema_lower, table_lower, column_lower) → column, for view expansion.
    by_name: HashMap<(String, String, String), ColumnRef>,
    /// (table_lower, column_lower) → column, when schema is unknown.
    by_table_col: HashMap<(String, String), ColumnRef>,
}

#[derive(Default)]
pub struct SharedCatalog {
    inner: RwLock<CatalogInner>,
}

impl SharedCatalog {
    pub fn is_populated(&self) -> bool {
        !self.inner.read().unwrap().by_oid.is_empty()
    }

    /// Installs the base-column snapshot. Rebuilds all indexes.
    pub fn install(&self, rows: &[Vec<Option<String>>]) {
        let mut inner = CatalogInner::default();
        for row in rows {
            let (Some(oid), Some(schema), Some(table), Some(attnum), Some(column)) = (
                cell(row, 0),
                cell(row, 1),
                cell(row, 2),
                cell(row, 3),
                cell(row, 4),
            ) else {
                continue;
            };
            let (Ok(oid), Ok(attnum)) = (oid.parse::<u32>(), attnum.parse::<i16>()) else {
                continue;
            };
            let col = ColumnRef {
                schema: schema.to_string(),
                table: table.to_string(),
                column: column.to_string(),
            };
            inner.by_name.insert(
                (
                    schema.to_ascii_lowercase(),
                    table.to_ascii_lowercase(),
                    column.to_ascii_lowercase(),
                ),
                col.clone(),
            );
            inner.by_table_col.insert(
                (table.to_ascii_lowercase(), column.to_ascii_lowercase()),
                col.clone(),
            );
            inner.by_oid.insert((oid, attnum), col);
        }
        *self.inner.write().unwrap() = inner;
    }

    /// Expands view definitions, overriding view (oid, attnum) entries with
    /// resolved base columns where the output is a plain column reference.
    pub fn install_views(&self, rows: &[Vec<Option<String>>]) {
        let mut inner = self.inner.write().unwrap();
        for row in rows {
            let (Some(oid), Some(_schema), Some(_relname), Some(def)) =
                (cell(row, 0), cell(row, 1), cell(row, 2), cell(row, 3))
            else {
                continue;
            };
            let Ok(oid) = oid.parse::<u32>() else {
                continue;
            };
            expand_view(&mut inner, oid, def);
        }
    }

    pub fn lookup(&self, oid: u32, attnum: i16) -> Option<ColumnRef> {
        self.inner
            .read()
            .unwrap()
            .by_oid
            .get(&(oid, attnum))
            .cloned()
    }

    pub fn knows_oid(&self, oid: u32) -> bool {
        self.inner
            .read()
            .unwrap()
            .by_oid
            .keys()
            .any(|(o, _)| *o == oid)
    }
}

fn cell(row: &[Option<String>], i: usize) -> Option<&str> {
    row.get(i).and_then(|v| v.as_deref())
}

/// Parses one view definition and installs (view_oid, attnum) → base column
/// entries for output columns that are plain base-column references.
fn expand_view(inner: &mut CatalogInner, view_oid: u32, def: &str) {
    let Ok(parsed) = pg_query::parse(def) else {
        return;
    };
    let Some(stmt) = parsed
        .protobuf
        .stmts
        .first()
        .and_then(|s| s.stmt.as_ref())
        .and_then(|s| s.node.as_ref())
    else {
        return;
    };
    let N::SelectStmt(select) = stmt else {
        return;
    };

    // alias/relname (lowercased) → (schema, table)
    let mut from: HashMap<String, (String, String)> = HashMap::new();
    for item in &select.from_clause {
        if let Some(N::RangeVar(rv)) = &item.node {
            let table = rv.relname.clone();
            let schema = rv.schemaname.clone();
            let key = rv
                .alias
                .as_ref()
                .map(|a| a.aliasname.clone())
                .unwrap_or_else(|| table.clone());
            from.insert(key.to_ascii_lowercase(), (schema, table));
        }
    }
    let single_from = if from.len() == 1 {
        from.values().next().cloned()
    } else {
        None
    };

    for (idx, target) in select.target_list.iter().enumerate() {
        let attnum = (idx + 1) as i16;
        let Some(N::ResTarget(rt)) = &target.node else {
            continue;
        };
        let Some(val) = rt.val.as_ref().and_then(|v| v.node.as_ref()) else {
            continue;
        };
        let N::ColumnRef(col) = val else {
            continue;
        };
        // Extract dotted parts of the column reference (skip A_Star).
        let mut parts: Vec<String> = Vec::new();
        for field in &col.fields {
            match &field.node {
                Some(N::String(s)) => parts.push(s.sval.clone()),
                _ => {
                    parts.clear();
                    break;
                }
            }
        }
        let (tbl_ref, column) = match parts.as_slice() {
            [c] => (None, c.clone()),
            [t, c] => (Some(t.clone()), c.clone()),
            [_s, t, c] => (Some(t.clone()), c.clone()),
            _ => continue,
        };

        let (schema, table) = match tbl_ref {
            Some(t) => match from.get(&t.to_ascii_lowercase()) {
                Some((s, base)) => (s.clone(), base.clone()),
                None => continue,
            },
            None => match &single_from {
                Some((s, base)) => (s.clone(), base.clone()),
                None => continue,
            },
        };

        // Resolve the base column to a real catalog entry (fills schema).
        let resolved = if !schema.is_empty() {
            inner
                .by_name
                .get(&(
                    schema.to_ascii_lowercase(),
                    table.to_ascii_lowercase(),
                    column.to_ascii_lowercase(),
                ))
                .cloned()
        } else {
            inner
                .by_table_col
                .get(&(table.to_ascii_lowercase(), column.to_ascii_lowercase()))
                .cloned()
        };
        if let Some(base_col) = resolved {
            inner.by_oid.insert((view_oid, attnum), base_col);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(vals: &[&str]) -> Vec<Option<String>> {
        vals.iter().map(|v| Some(v.to_string())).collect()
    }

    #[test]
    fn install_and_lookup() {
        let cat = SharedCatalog::default();
        assert!(!cat.is_populated());
        cat.install(&[
            row(&["16384", "public", "users", "1", "id"]),
            row(&["16384", "public", "users", "2", "email"]),
        ]);
        assert!(cat.is_populated());
        let col = cat.lookup(16384, 2).unwrap();
        assert_eq!(col.schema, "public");
        assert_eq!(col.table, "users");
        assert_eq!(col.column, "email");
        assert!(cat.lookup(16384, 3).is_none());
        assert!(cat.knows_oid(16384));
        assert!(!cat.knows_oid(99999));
    }

    #[test]
    fn view_columns_resolve_to_base() {
        let cat = SharedCatalog::default();
        cat.install(&[
            row(&["16384", "public", "users", "1", "id"]),
            row(&["16384", "public", "users", "2", "email"]),
            // the view's own pg_attribute rows (as the base snapshot sees them)
            row(&["16389", "public", "v_users", "1", "vid"]),
            row(&["16389", "public", "v_users", "2", "veml"]),
        ]);
        cat.install_views(&[row(&[
            "16389",
            "public",
            "v_users",
            "SELECT users.id AS vid, users.email AS veml FROM users",
        ])]);
        // (view_oid, 2) now resolves to the base column users.email
        let col = cat.lookup(16389, 2).unwrap();
        assert_eq!(col.table, "users");
        assert_eq!(col.column, "email");
    }

    #[test]
    fn view_with_alias_resolves() {
        let cat = SharedCatalog::default();
        cat.install(&[
            row(&["1", "public", "users", "2", "email"]),
            row(&["2", "public", "vu", "1", "e"]),
        ]);
        cat.install_views(&[row(&[
            "2",
            "public",
            "vu",
            "SELECT u.email AS e FROM users u",
        ])]);
        let col = cat.lookup(2, 1).unwrap();
        assert_eq!(col.column, "email");
        assert_eq!(col.table, "users");
    }
}
