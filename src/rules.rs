//! Engine-agnostic policy rules shared by both engine stacks.
//!
//! For PostgreSQL, "schema" is a namespace inside one database; for
//! MySQL/MariaDB, schema and database are the same level — either way a rule
//! is `[qualifier.]table` and matching semantics are identical.

/// A deny-tables entry: optional schema qualifier + relation name.
#[derive(Debug, Clone)]
pub struct DenyTable {
    pub schema: Option<String>,
    pub name: String,
}

impl DenyTable {
    pub fn parse(entry: &str) -> DenyTable {
        match entry.split_once('.') {
            Some((s, n)) => DenyTable {
                schema: Some(s.to_string()),
                name: n.to_string(),
            },
            None => DenyTable {
                schema: None,
                name: entry.to_string(),
            },
        }
    }

    /// Matches a referenced relation. Unqualified references match
    /// schema-qualified rules (the reference *could* resolve there —
    /// deny-by-default).
    pub fn matches(&self, ref_schema: &str, ref_name: &str) -> bool {
        if !self.name.eq_ignore_ascii_case(ref_name) {
            return false;
        }
        match &self.schema {
            Some(s) => ref_schema.is_empty() || s.eq_ignore_ascii_case(ref_schema),
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_table_matching() {
        let d = DenyTable::parse("payments");
        assert!(d.matches("", "payments"));
        assert!(d.matches("public", "payments"));
        assert!(!d.matches("", "users"));

        let d = DenyTable::parse("secret.payments");
        assert!(d.matches("secret", "payments"));
        assert!(d.matches("", "payments")); // unqualified could resolve there
        assert!(!d.matches("public", "payments"));
    }
}
