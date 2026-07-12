# DECISIONS

Ambiguities resolved during implementation, per the PRD's deny-by-default rule.

- **`src/lib.rs` added** (not in the PRD layout): integration tests drive the proxy
  in-process (spawn listener on an ephemeral port, get the bound address back).
  `main.rs` stays a thin CLI dispatcher over the library.
- **Policy engine is an allowlist**: any statement kind not explicitly allowed is
  rejected, so future/unknown parse-tree node types fail closed rather than open.
