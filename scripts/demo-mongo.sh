#!/usr/bin/env bash
# agent-shieldr demo: spins up a throwaway MongoDB, seeds sensitive data, starts
# the proxy, and drives a mongosh session showing a masked find, a blocked
# write, a deny-listed collection, a row cap, and the audit tail.
#
# Requirements: docker, mongosh, and a release build (`cargo build --release`).
set -euo pipefail

BIN="${AGENT_SHIELDR_BIN:-target/release/agent-shieldr}"
DB_PORT=55327
PROXY_PORT=56327
CONTAINER=agent-shieldr-demo-mongo
AUDIT="$(mktemp -t agent-shieldr-demo-mongo.XXXX.jsonl)"

cleanup() {
  set +e
  [[ -n "${PROXY_PID:-}" ]] && kill "$PROXY_PID" 2>/dev/null
  docker rm -f "$CONTAINER" >/dev/null 2>&1
}
trap cleanup EXIT

command -v mongosh >/dev/null || { echo "mongosh is required"; exit 1; }
[[ -x "$BIN" ]] || { echo "build first: cargo build --release"; exit 1; }

echo "== starting mongo:7.0 =="
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" \
  -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=secret \
  -p "$DB_PORT:27017" mongo:7.0 >/dev/null
# Wait for the auth-enabled mongod to accept authenticated connections.
for _ in $(seq 1 60); do
  docker exec "$CONTAINER" mongosh --quiet \
    -u root -p secret --authenticationDatabase admin \
    --eval 'db.adminCommand({ping:1})' >/dev/null 2>&1 && break
  sleep 1
done

echo "== seeding sensitive data + a read-only proxy user =="
# agent-shieldr's MongoDB preflight REFUSES to start unless its upstream user is
# verified read-only, so the proxy connects as a dedicated `read`-role user
# (NOT root). root is used here only to seed and to prove the data upstream.
docker exec "$CONTAINER" mongosh --quiet \
  -u root -p secret --authenticationDatabase admin app --eval '
    db.users.insertMany([
      {_id: 1, email: "alice@example.com", ssn: "123-45-6789"},
      {_id: 2, email: "bob@example.com",   ssn: "987-65-4321"},
      {_id: 3, email: "carol@example.com", ssn: "555-11-2222"},
      {_id: 4, email: "dave@example.com",  ssn: "444-33-1111"},
      {_id: 5, email: "erin@example.com",  ssn: "333-22-9999"},
    ]);
    db.payments.insertOne({_id: 1, amount: 42.0});
    db.getSiblingDB("admin").createUser({
      user: "shield_ro", pwd: "ro_pw",
      roles: [{role: "read", db: "app"}],
    });
  '

echo "== starting agent-shieldr =="
"$BIN" "mongodb://shield_ro:ro_pw@127.0.0.1:$DB_PORT/app?authSource=admin" \
  --listen "127.0.0.1:$PROXY_PORT" \
  --mask "users.email:email,*.ssn:partial" \
  --deny-table payments \
  --max-rows 3 \
  --audit "$AUDIT" &
PROXY_PID=$!
sleep 2

# The agent connects with NO credentials (loopback trust); directConnection=true
# makes the driver treat the proxy as a standalone server.
URI="mongodb://127.0.0.1:$PROXY_PORT/app?directConnection=true"
run() { echo; echo "agent> $1"; mongosh "$URI" --quiet --eval "$1" || true; }

echo; echo "########## agent session (through agent-shieldr) ##########"
run 'db.users.find({}, {email: 1, ssn: 1}).sort({_id: 1}).toArray()'  # masked + capped at 3 of 5
run 'db.users.insertOne({_id: 99, email: "mallory@evil.com"})'         # blocked (read-only)
run 'db.payments.find({}).toArray()'                                   # deny-listed collection

echo; echo "########## audit tail ##########"
"$BIN" log --file "$AUDIT"

echo; echo "real data upstream is untouched:"
docker exec "$CONTAINER" mongosh --quiet \
  -u root -p secret --authenticationDatabase admin app \
  --eval 'print(db.users.findOne({_id: 1}).email)'
