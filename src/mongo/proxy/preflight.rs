//! Startup preflight — the layer-2 anchor. MongoDB has no session-level
//! read-only guard, so the "optional restricted role" of the SQL engines is
//! mandatory here: connectionStatus {showPrivileges: true} must show every
//! granted action inside a known read-action allowlist, or agent-shieldr refuses
//! to start. Unknown action names refuse too (a future write-capable action
//! must fail closed). No opt-out, same posture as the transaction-pooler
//! refusal. Spec: 2026-07-15 design, Decisions §3.

use super::upstream::{self, ServerSnapshot};
use crate::config::UpstreamConfig;
use crate::errors::AgentShieldrError;
use crate::mongo::catalog::ViewCatalog;
use anyhow::{bail, Context, Result};
use bson::{doc, Bson, Document};
use std::time::Duration;

/// Actions a read-only user may hold. The built-in `read` role grants a
/// subset of these; `changeStream` is tolerated-but-unused (the classifier
/// rejects $changeStream) because `read` includes it. Anything else —
/// including names this list does not know — refuses startup.
pub const READ_ACTIONS: &[&str] = &[
    "changeStream",
    "collStats",
    "dbHash",
    "dbStats",
    "find",
    "killCursors",
    "listCollections",
    "listDatabases",
    "listIndexes",
    "listSearchIndexes",
    "planCacheRead",
];

pub fn verify_privileges(status: &Document) -> Result<()> {
    let auth_info = status
        .get_document("authInfo")
        .context("connectionStatus reply has no authInfo")?;
    let users = auth_info
        .get_array("authenticatedUsers")
        .context("authInfo has no authenticatedUsers")?;
    if users.is_empty() {
        bail!(
            "the upstream connection is not authenticated — agent-shieldr requires a \
             read-only user (auth disabled upstream means anyone can write)"
        );
    }
    let privileges = auth_info
        .get_array("authenticatedUserPrivileges")
        .context("authInfo has no authenticatedUserPrivileges (is showPrivileges supported?)")?;
    for privilege in privileges {
        let Some(p) = privilege.as_document() else {
            bail!("malformed privilege entry {privilege:?}");
        };
        let resource = p.get_document("resource").cloned().unwrap_or_default();
        // Fail closed: present-but-non-array actions must refuse.
        // Absent actions passes (entry grants nothing, not a write risk).
        match p.get("actions") {
            None => {
                // Absent actions is fine; proceed to next privilege.
            }
            Some(Bson::Array(actions)) => {
                for action in actions {
                    let name = action.as_str().unwrap_or("(non-string action)");
                    if !READ_ACTIONS.contains(&name) {
                        bail!(
                            "upstream user holds the {name:?} action on {resource:?} — agent-shieldr \
                             requires a read-only upstream user and refuses to start otherwise \
                             (no opt-out). Create one:\n  use admin\n  db.createUser({{user: \
                             \"agent-shieldr\", pwd: \"...\", roles: [{{role: \"read\", db: \"<your-db>\"}}]}})"
                        );
                    }
                }
            }
            Some(_) => bail!("malformed privilege entry: 'actions' is not an array in {p:?}"),
        }
    }
    Ok(())
}

/// Connects upstream, verifies the read-only privilege posture, then
/// snapshots the view catalog (`listCollections` on `cfg.database`). Returns
/// `(server snapshot, view catalog)`. A `listCollections` failure is not fatal
/// to startup — it degrades to an empty catalog (logged), which runs field
/// masking FAIL-CLOSED by-name (over-masking every reply) rather than risk
/// leaking a view's source fields (see `documents::plan_for_collection`).
pub async fn snapshot(cfg: &UpstreamConfig) -> Result<(ServerSnapshot, ViewCatalog)> {
    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        let mut up = upstream::connect(cfg)
            .await
            .context("upstream connection")?;
        let status = up
            .run_command(
                "admin",
                doc! { "connectionStatus": 1, "showPrivileges": true },
            )
            .await
            .context("connectionStatus (privilege verification)")?;
        verify_privileges(&status)
            .map_err(|e| anyhow::Error::from(AgentShieldrError::Config(format!("{e:#}"))))?;
        let lc = up
            .run_command(
                &cfg.database,
                doc! {"listCollections": 1, "cursor": {"batchSize": 10000}},
            )
            .await;
        let mut cat = ViewCatalog::default();
        match lc {
            Ok(reply) => {
                let (views, rels) = ViewCatalog::from_list_collections(&cfg.database, &reply);
                for (v, src) in views {
                    cat.insert_view(v, src);
                }
                for r in rels {
                    cat.insert_known(r);
                }
                cat.finalize();
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "preflight listCollections failed; view catalog is empty — field masking \
                     runs FAIL-CLOSED by-name (over-masking every reply) until the catalog is \
                     available; grant listCollections or restart against a populated database \
                     for precise per-collection/view masking"
                );
            }
        }
        Ok((up.snapshot.clone(), cat))
    })
    .await
    .context("upstream preflight timed out after 30s")?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    fn status(privileges: Vec<bson::Document>) -> bson::Document {
        doc! {
            "authInfo": {
                "authenticatedUsers": [{"user": "shield", "db": "admin"}],
                "authenticatedUserRoles": [{"role": "read", "db": "app"}],
                "authenticatedUserPrivileges": privileges,
            },
            "ok": 1.0,
        }
    }

    #[test]
    fn read_role_privileges_pass() {
        // The action set MongoDB's built-in `read` role grants.
        let s = status(vec![doc! {
            "resource": {"db": "app", "collection": ""},
            "actions": ["changeStream", "collStats", "dbHash", "dbStats", "find",
                        "killCursors", "listCollections", "listIndexes",
                        "listSearchIndexes", "planCacheRead"],
        }]);
        verify_privileges(&s).unwrap();
    }

    #[test]
    fn write_capable_actions_refuse() {
        for action in [
            "insert",
            "update",
            "remove",
            "createCollection",
            "createIndex",
            "dropCollection",
            "bypassDocumentValidation",
        ] {
            let s = status(vec![doc! {
                "resource": {"db": "app", "collection": ""},
                "actions": ["find", action],
            }]);
            let err = verify_privileges(&s).unwrap_err().to_string();
            assert!(err.contains(action), "must name the action, got: {err}");
            assert!(
                err.contains("read"),
                "must suggest the read role, got: {err}"
            );
        }
    }

    #[test]
    fn unknown_action_names_refuse() {
        // Fail closed: a future write-capable action must not slip through.
        let s = status(vec![doc! {
            "resource": {"db": "app", "collection": ""},
            "actions": ["find", "someFutureAction"],
        }]);
        assert!(verify_privileges(&s).is_err());
    }

    #[test]
    fn missing_or_empty_auth_info_refuses() {
        assert!(verify_privileges(&doc! {"ok": 1.0}).is_err());
        let mut s = status(vec![]);
        // No authenticated user at all → refuse (unauthenticated upstream
        // would mean everyone with network reach can write).
        s.get_document_mut("authInfo")
            .unwrap()
            .insert("authenticatedUsers", bson::Array::new());
        assert!(verify_privileges(&s).is_err());
        // Authenticated with zero privileges: pass (can't write with nothing).
        verify_privileges(&status(vec![])).unwrap();
    }

    #[test]
    fn non_string_action_refuses() {
        // Fail closed: actions array with a non-string element must refuse.
        let s = status(vec![doc! {
            "resource": {"db": "app", "collection": ""},
            "actions": ["find", 42i32],
        }]);
        assert!(verify_privileges(&s).is_err());
    }

    #[test]
    fn authenticated_but_privileges_key_absent_refuses() {
        // Fail closed: non-empty authenticatedUsers but missing
        // authenticatedUserPrivileges key must refuse.
        let s = doc! {
            "authInfo": {
                "authenticatedUsers": [{"user": "shield", "db": "admin"}],
                "authenticatedUserRoles": [{"role": "read", "db": "app"}],
                // Intentionally no authenticatedUserPrivileges key
            },
            "ok": 1.0,
        };
        assert!(verify_privileges(&s).is_err());
    }

    #[test]
    fn actions_string_not_array_refuses() {
        // Fail closed: actions field that is a string (not an array) must refuse.
        let s = status(vec![doc! {
            "resource": {"db": "app", "collection": ""},
            "actions": "find",  // string instead of array
        }]);
        assert!(verify_privileges(&s).is_err());
    }
}
