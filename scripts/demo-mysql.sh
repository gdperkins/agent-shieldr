#!/usr/bin/env bash
# agent-shieldr demo: spins up a throwaway MySQL, seeds sensitive data, starts
# the proxy, and drives a mysql CLI session showing a blocked write, a masked
# SELECT, a deny-listed table, and the audit tail.
#
# Requirements: docker, mysql (client), and a release build (`cargo build --release`).
set -euo pipefail

BIN="${AGENT_SHIELDR_BIN:-target/release/agent-shieldr}"
DB_PORT=55306
PROXY_PORT=56306
CONTAINER=agent-shieldr-demo-mysql
AUDIT="$(mktemp -t agent-shieldr-demo-mysql.XXXX.jsonl)"

cleanup() {
  set +e
  [[ -n "${PROXY_PID:-}" ]] && kill "$PROXY_PID" 2>/dev/null
  docker rm -f "$CONTAINER" >/dev/null 2>&1
}
trap cleanup EXIT

command -v mysql >/dev/null || { echo "mysql (client) is required"; exit 1; }
[[ -x "$BIN" ]] || { echo "build first: cargo build --release"; exit 1; }

echo "== starting mysql:8.0 =="
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" -e MYSQL_ROOT_PASSWORD=secret -e MYSQL_DATABASE=app \
  -p "$DB_PORT:3306" mysql:8.0 >/dev/null
for _ in $(seq 1 60); do
  docker exec "$CONTAINER" mysqladmin ping -uroot -psecret --silent >/dev/null 2>&1 && break
  sleep 1
done

echo "== seeding sensitive data =="
docker exec "$CONTAINER" mysql -uroot -psecret app -e "
  CREATE TABLE users (id INT, email TEXT, ssn TEXT);
  INSERT INTO users VALUES
    (1, 'alice@example.com', '123-45-6789'),
    (2, 'bob@example.com',   '987-65-4321');
  CREATE TABLE payments (id INT, amount DECIMAL(10,2));
  INSERT INTO payments VALUES (1, 42.00);"

echo "== starting agent-shieldr =="
"$BIN" "mysql://root:secret@127.0.0.1:$DB_PORT/app" \
  --listen "127.0.0.1:$PROXY_PORT" \
  --mask "users.email:email,*.ssn:partial" \
  --deny-table payments \
  --max-rows 1000 \
  --audit "$AUDIT" &
PROXY_PID=$!
sleep 2

MYSQL="mysql -h 127.0.0.1 -P $PROXY_PORT -u agent app"
run() { echo; echo "agent> $1"; $MYSQL -e "$1" || true; }

echo; echo "########## agent session (through agent-shieldr) ##########"
run "SELECT id, email, ssn FROM users ORDER BY id;"   # masked
run "DROP TABLE users;"                                # blocked
run "DELETE FROM users;"                               # blocked (read-only)
run "SELECT * FROM payments;"                          # deny-listed

echo; echo "########## audit tail ##########"
"$BIN" log --file "$AUDIT"

echo; echo "real data upstream is untouched:"
docker exec "$CONTAINER" mysql -uroot -psecret app -N -B -e "SELECT email FROM users WHERE id=1;"
