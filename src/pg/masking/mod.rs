//! Mask rule grammar and value-masking strategies.
//!
//! Rules follow the CLI grammar `[schema.]table.column[:strategy]` or
//! `*.column[:strategy]`. Strategies are deterministic per input value so
//! GROUP BY / joins over masked columns stay consistent within a session.

pub mod catalog;
pub mod datarow;

pub use crate::masking::{apply_strategy, MaskRule, Strategy};

/// A fully resolved mask plan for one result shape (RowDescription).
#[derive(Debug, Clone)]
pub struct MaskSet {
    /// Parallel to RowDescription fields: strategy to apply per field.
    pub vec: Vec<Option<Strategy>>,
    /// Metadata for each masked field (for audit).
    pub slots: Vec<SlotMeta>,
}

#[derive(Debug, Clone)]
pub struct SlotMeta {
    pub field_idx: usize,
    /// `schema.table.column` when OID-resolved, else the field name.
    pub column: String,
    pub strategy: Strategy,
    /// True when resolution fell back to matching the field NAME (origin
    /// OID was 0 or unknown) — audited as heuristic (`masked_by_name`).
    pub by_name: bool,
    /// True when a non-`null` strategy was downgraded to NULL because the
    /// column is a non-text type requested in binary format, where a text
    /// mask can't be represented on the wire (see datarow docs).
    pub degraded_to_null: bool,
}

/// The strategy actually applied to a field, downgraded to `Null` when a text
/// mask can't be safely substituted (non-text type under binary format).
fn effective_strategy(rule: Strategy, field: &datarow::FieldDesc) -> (Strategy, bool) {
    if rule == Strategy::Null {
        return (Strategy::Null, false);
    }
    let safe = field.format == 0 || datarow::is_text_binary_safe(field.type_oid);
    if safe {
        (rule, false)
    } else {
        (Strategy::Null, true)
    }
}

#[derive(Debug)]
pub struct ResolvedMasks {
    pub set: Option<MaskSet>,
    /// Some field carried a table OID the catalog doesn't know — caller
    /// should refresh the snapshot once and re-resolve.
    pub unknown_oids: bool,
}

/// Resolves RowDescription fields against mask rules using the catalog.
/// Fields with a table OID resolve to their true origin column (works
/// through views and aliases); OID-0 fields (expressions) fall back to
/// matching the field name against each rule's column part.
pub fn resolve_masks(
    fields: &[datarow::FieldDesc],
    catalog: &catalog::SharedCatalog,
    rules: &[MaskRule],
) -> ResolvedMasks {
    if rules.is_empty() {
        return ResolvedMasks {
            set: None,
            unknown_oids: false,
        };
    }
    let mut vec = vec![None; fields.len()];
    let mut slots = Vec::new();
    let mut unknown_oids = false;

    for (idx, field) in fields.iter().enumerate() {
        if field.table_oid != 0 {
            match catalog.lookup(field.table_oid, field.attnum) {
                Some(col) => {
                    if let Some(rule) = rules
                        .iter()
                        .find(|r| r.matches_column(&col.schema, &col.table, &col.column))
                    {
                        let (strategy, degraded) = effective_strategy(rule.strategy, field);
                        vec[idx] = Some(strategy);
                        slots.push(SlotMeta {
                            field_idx: idx,
                            column: format!("{}.{}.{}", col.schema, col.table, col.column),
                            strategy,
                            by_name: false,
                            degraded_to_null: degraded,
                        });
                    }
                    continue;
                }
                None => {
                    unknown_oids = true;
                    // Fall through to the by-name fallback: never leave an
                    // unresolvable field unexamined (fail closed).
                }
            }
        }
        if let Some(rule) = rules.iter().find(|r| r.matches_field_name(&field.name)) {
            let (strategy, degraded) = effective_strategy(rule.strategy, field);
            vec[idx] = Some(strategy);
            slots.push(SlotMeta {
                field_idx: idx,
                column: field.name.clone(),
                strategy,
                by_name: true,
                degraded_to_null: degraded,
            });
        }
    }

    let set = if slots.is_empty() {
        None
    } else {
        Some(MaskSet { vec, slots })
    };
    ResolvedMasks { set, unknown_oids }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, oid: u32, attnum: i16) -> datarow::FieldDesc {
        // text type, text format — the common masking case.
        datarow::FieldDesc {
            name: name.to_string(),
            table_oid: oid,
            attnum,
            type_oid: 25,
            format: 0,
        }
    }

    fn binary_field(name: &str, oid: u32, attnum: i16, type_oid: u32) -> datarow::FieldDesc {
        datarow::FieldDesc {
            name: name.to_string(),
            table_oid: oid,
            attnum,
            type_oid,
            format: 1,
        }
    }

    fn catalog_with_users() -> catalog::SharedCatalog {
        let cat = catalog::SharedCatalog::default();
        cat.install(&[
            vec![
                Some("500".into()),
                Some("public".into()),
                Some("users".into()),
                Some("1".into()),
                Some("id".into()),
            ],
            vec![
                Some("500".into()),
                Some("public".into()),
                Some("users".into()),
                Some("2".into()),
                Some("email".into()),
            ],
        ]);
        cat
    }

    #[test]
    fn resolves_masks_by_oid_despite_alias() {
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.email:email").unwrap();
        // Column aliased to "harmless" — OID resolution must still catch it.
        let fields = [field("harmless", 500, 2), field("id", 500, 1)];
        let resolved = resolve_masks(&fields, &cat, &rules);
        assert!(!resolved.unknown_oids);
        let set = resolved.set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Email));
        assert_eq!(set.vec[1], None);
        assert_eq!(set.slots.len(), 1);
        assert_eq!(set.slots[0].column, "public.users.email");
        assert!(!set.slots[0].by_name);
    }

    #[test]
    fn falls_back_to_name_for_expressions() {
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("*.ssn:partial").unwrap();
        let fields = [field("ssn", 0, 0)];
        let resolved = resolve_masks(&fields, &cat, &rules);
        let set = resolved.set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Partial));
        assert!(set.slots[0].by_name);
    }

    #[test]
    fn flags_unknown_oids_for_refresh() {
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.email").unwrap();
        let fields = [field("email", 999, 1)];
        let resolved = resolve_masks(&fields, &cat, &rules);
        assert!(resolved.unknown_oids);
        // fail-closed: by-name fallback still masked it
        assert!(resolved.set.is_some());
    }

    #[test]
    fn no_masks_when_nothing_matches() {
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.email").unwrap();
        let fields = [field("id", 500, 1)];
        let resolved = resolve_masks(&fields, &cat, &rules);
        assert!(resolved.set.is_none());
    }

    #[test]
    fn text_column_binary_format_is_not_degraded() {
        // A text column requested in binary format masks normally — binary and
        // text wire encodings are identical for text.
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.email:email").unwrap();
        let fields = [binary_field("email", 500, 2, 25)];
        let set = resolve_masks(&fields, &cat, &rules).set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Email));
        assert!(!set.slots[0].degraded_to_null);
    }

    #[test]
    fn non_text_column_binary_format_degrades_to_null() {
        // A rule targeting an int column in binary format can't carry a text
        // mask on the wire, so it downgrades to NULL (value still hidden).
        let cat = catalog_with_users();
        let rules = MaskRule::parse_list("users.id:redact").unwrap();
        let fields = [binary_field("id", 500, 1, 23)]; // int4, binary
        let set = resolve_masks(&fields, &cat, &rules).set.unwrap();
        assert_eq!(set.vec[0], Some(Strategy::Null));
        assert!(set.slots[0].degraded_to_null);
    }
}
