#!/usr/bin/env bash
# agent-shieldr demo: spins up a throwaway Postgres, seeds sensitive data, starts
# the proxy, and drives a psql session showing a blocked DROP, a masked
# SELECT, a deny-listed table, and the audit tail.
#
# Requirements: docker, psql, and a release build (`cargo build --release`).
set -euo pipefail

BIN="${AGENT_SHIELDR_BIN:-target/release/agent-shieldr}"
PG_PORT=55432
PROXY_PORT=56432
CONTAINER=agent-shieldr-demo
AUDIT="$(mktemp -t agent-shieldr-demo.XXXX.jsonl)"

cleanup() {
  set +e
  [[ -n "${PROXY_PID:-}" ]] && kill "$PROXY_PID" 2>/dev/null
  docker rm -f "$CONTAINER" >/dev/null 2>&1
}
trap cleanup EXIT

command -v psql >/dev/null || { echo "psql is required"; exit 1; }
[[ -x "$BIN" ]] || { echo "build first: cargo build --release"; exit 1; }

echo "== starting postgres:16-alpine =="
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" -e POSTGRES_PASSWORD=secret -e POSTGRES_DB=app \
  -p "$PG_PORT:5432" postgres:16-alpine >/dev/null
for _ in $(seq 1 30); do
  docker exec "$CONTAINER" pg_isready -U postgres >/dev/null 2>&1 && break
  sleep 1
done

echo "== seeding sensitive data =="
docker exec "$CONTAINER" psql -U postgres -d app -q -c "
  CREATE TABLE users (id int, email text, ssn text);
  INSERT INTO users VALUES
    (1, 'alice@example.com', '123-45-6789'),
    (2, 'bob@example.com',   '987-65-4321');
  CREATE TABLE payments (id int, amount numeric);
  INSERT INTO payments VALUES (1, 42.00);"

echo "== starting agent-shieldr =="
"$BIN" "postgres://postgres:secret@127.0.0.1:$PG_PORT/app?sslmode=disable" \
  --listen "127.0.0.1:$PROXY_PORT" \
  --mask "users.email:email,*.ssn:partial" \
  --deny-table payments \
  --max-rows 1000 \
  --audit "$AUDIT" &
PROXY_PID=$!
sleep 2

PSQL="psql -X host=127.0.0.1 port=$PROXY_PORT user=agent dbname=app"
run() { echo; echo "agent> $1"; PGPASSWORD=ignored $PSQL -c "$1" || true; }

echo; echo "########## agent session (through agent-shieldr) ##########"
run "SELECT id, email, ssn FROM users ORDER BY id;"   # masked
run "DROP TABLE users;"                                # blocked
run "DELETE FROM users;"                               # blocked (read-only)
run "SELECT * FROM payments;"                          # deny-listed

echo; echo "########## audit tail ##########"
"$BIN" log --file "$AUDIT"

echo; echo "real data upstream is untouched:"
docker exec "$CONTAINER" psql -U postgres -d app -tAc "SELECT email FROM users WHERE id=1;"
