# Supabase compatibility — design

Date: 2026-07-12
Status: approved (brainstorm complete, pending implementation plan)

## Summary

Make agent-shieldr work reliably against Supabase-hosted Postgres, and make the one
unsafe path — transaction-mode pooling, where agent-shieldr's layer-2 read-only
guard silently stops persisting — impossible to hit by accident. agent-shieldr
detects transaction pooling and **refuses to start** (deny-by-default, no
opt-out flag).

MySQL/MariaDB support was considered in the same conversation and deliberately
deferred to its own spec cycle after this ships: it is a new wire protocol, a
new SQL parser, and a masking redesign — not an increment on this work.

## Background

agent-shieldr's transport layer already speaks everything Supabase needs: TLS via
the SSLRequest dance with all five sslmodes, and SCRAM-SHA-256 auth
(`src/proxy/upstream.rs`). `parse_pg_url` handles Supabase's
`postgres.<project-ref>` usernames and percent-encoded passwords.

The gap is layer 2. agent-shieldr enforces read-only two ways: the SQL classifier
(layer 1, per-statement, pooler-proof) and
`SET default_transaction_read_only = on` applied once per upstream session
(layer 2, `upstream.rs::guard_sql`). Supabase's default dashboard connection
string points at Supavisor in **transaction mode** (port 6543), where each
transaction may run on a different backend, so session-level `SET`s do not
reliably persist. Layer 2 evaporates silently. Direct connections and
session-mode pooling (port 5432) are safe: agent-shieldr holds one upstream
connection per client session, which session mode pins to one backend.

## Decisions (made during brainstorm)

1. **Sequencing**: Supabase first as its own spec → plan → implementation
   cycle; MySQL/MariaDB brainstormed separately after this ships.
2. **Transaction pooling**: detect and refuse at startup. No `--allow-degraded`
   opt-out. Matches the project's deny-by-default rule; layer 2 is never
   silently lost.
3. **Testing**: pooler stand-in (PgBouncer session + transaction modes) +
   `supabase/postgres` image in testcontainers + an env-gated live smoke test
   against a real Supabase project.
4. **Approach**: layered detection (known-host heuristic + behavioral startup
   probe + per-session guard read-back). No data-path changes. Per-statement
   guard injection (which would make port 6543 actually safe) was rejected:
   it rewrites agent SQL on the data path and multiplies extended-protocol
   risk, the project's documented most fragile area, to support a mode we
   chose to refuse.

## Goals

- agent-shieldr works end-to-end (guards, classifier, masking, row cap, audit)
  against Supabase via direct connection or session-mode pooling.
- Transaction-mode pooling — Supabase's or any other (self-hosted PgBouncer,
  Supavisor on custom ports) — is detected and refused with an actionable
  error, at startup where possible and at session setup as a safety net.
- Users can validate a Supabase URL before deploying via `agent-shieldr check`.

## Non-goals

- Supporting transaction-mode pooling (rejected: per-statement guard
  injection).
- Any auth changes (plain SCRAM-SHA-256 suffices; servers offering
  SCRAM-SHA-256-PLUS always offer plain too; channel binding stays unused).
- MySQL/MariaDB (separate future spec).

## Architecture

One new module, `src/proxy/preflight.rs`, plus small wiring. The data path is
untouched.

### `known_transaction_pooler(&UpstreamConfig) -> Option<String>`

Pure function, no I/O. Host ending in `.pooler.supabase.com` with port 6543 is
Supabase's documented transaction-mode endpoint → returns a refusal reason.
Anything else → `None` (falls through to the probe).

### `probe(cfg, ...) -> Result<Option<String>>`

Behavioral detector with a load-bearing property: **false positives are
impossible; false negatives are possible but rare.** On a direct or
session-pooled connection, session `SET`s persist by definition (the backend
is pinned for the connection's lifetime), so a read-back mismatch can only
mean transaction pooling.

Mechanism: open two short-lived upstream connections.

- The **probe connection** applies the guards plus a sentinel
  `statement_timeout` value (distinct from the configured `--timeout`; the
  sentinel exists only on this throwaway connection).
- The **churn connection** issues rapid `SELECT 1`s to force a transaction
  pooler to interleave backend assignments between the probe connection's
  statements.
- The probe connection then reads back `SHOW default_transaction_read_only`
  and `SHOW statement_timeout` ~10 times, also sampling
  `SELECT pg_backend_pid()`. Any guard mismatch or PID change → detected.

Both connections are always closed, success or failure. Cost: ~10 statements,
well under a second, run once at startup.

### Startup wiring

`Proxy::run` / `run_until` (`src/proxy/mod.rs`) runs heuristic-then-probe once
before accepting any client. Detection → startup error, process exits
non-zero.

### Per-session read-back

Session setup already calls `apply_guards`; it gains one
`SHOW default_transaction_read_only` on the same connection. Anything but `on`
terminates the session **before any agent statement is forwarded**. This is
the continuous safety net for drift after startup (infrastructure changed
under a running proxy) and for pooling the startup probe missed.

### `agent-shieldr check`

Runs the same heuristic + probe and prints a verdict line alongside the
existing connectivity/catalog output.

## Detection semantics & error handling

- **Refusal message** names the evidence and the fix, e.g.:
  `transaction-mode pooling detected (statement_timeout did not persist across
  statements): agent-shieldr's read-only guard cannot be enforced. Use a direct
  connection or session-mode pooling — for Supabase, port 5432 instead of
  6543.`
- **Probe outcomes**: detection → refuse. Clean run → proceed (the probe can
  prove pooling, never its absence; heuristic and read-back remain active).
  Errors on the probe connection itself → fail closed (control queries never
  legitimately error). Failure to open the **churn** connection (e.g.
  `max_connections` exhausted, a common legitimate condition) → warn and fall
  back to a churn-less probe rather than refusing.
- **Per-session read-back failure**: client receives a normal Postgres-style
  FATAL `ErrorResponse` explaining pooler detection; an audit event
  (`guard_verification_failed`) is written. Matches the existing
  server-identical error-behavior pattern.
- **Known risk, parked for the live smoke test**: CancelRequest forwarding
  through Supavisor. If it does not forward, the row-cap cancel degrades to
  letting the statement finish upstream — rows are still capped client-side;
  a performance issue, not a safety hole.

## Testing

- **Unit**: heuristic table (pooler host + 6543 → refuse; same host + 5432 →
  pass; unrelated hosts → pass); probe verdict logic factored as a pure
  function over collected samples (mismatch / PID change / clean, no I/O);
  regression test that `postgres.<project-ref>` usernames and percent-encoded
  passwords parse.
- **Integration (testcontainers, extending the existing suite)**:
  - PgBouncer **transaction** mode in front of `postgres:16-alpine` → proxy
    startup refuses (churn iterations bumped in tests to kill flake risk).
  - PgBouncer **session** mode → existing happy path (guards, masking, row
    cap, extended protocol) passes through a pooler; startup proceeds.
  - Engine-delta scenarios also run against the pinned `supabase/postgres`
    image: guard application, catalog snapshot (including view resolution),
    masked SELECT, classifier write-rejection.
  - New pinned test images get a DECISIONS.md entry (test-only, no runtime
    deps).
- **Live smoke** (`#[ignore]`, gated on `AGENT_SHIELDR_SUPABASE_URL`): real
  Supabase project — TLS+SCRAM via the session pooler, guards verified,
  catalog snapshot, masked SELECT, a write blocked by both layers,
  CancelRequest behavior observed, and the same URL on port 6543 refused by
  the heuristic. Wrapped in a `just test-supabase` recipe; CI runs it only
  when the secret exists.

## Documentation

- **README**: "Supabase" subsection under compatibility — exact
  connection-string shape (session pooler host, port 5432,
  `postgres.<ref>` username, `sslmode=require`), why port 6543 is refused,
  `agent-shieldr check` as the preflight, IPv6 caveat for direct connections.
- **DECISIONS.md**: detect-and-refuse rationale; the probe's
  false-positive-impossible property and churn-connection fallback; pinned
  test images.

## Dependencies

No new runtime dependencies. No PRD hard-rule interactions: the data path is
untouched; `pg_query` and `postgres-protocol` usage is unchanged.

## Known limitations

- The behavioral probe is best-effort: an idle transaction pool that keeps
  reusing one backend can evade it. The Supabase heuristic (deterministic)
  and the per-session read-back (continuous) exist precisely to layer over
  this gap, and the limitation is documented rather than hidden.
- The heuristic covers only Supabase's documented endpoint pattern; other
  providers' transaction poolers rely on the probe + read-back layers.
