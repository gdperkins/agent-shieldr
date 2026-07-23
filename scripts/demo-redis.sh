#!/usr/bin/env bash
# agent-shieldr demo: spins up a throwaway Redis, configures a behaviorally
# read-only ACL user, seeds sensitive data, starts the proxy, and drives a
# redis-cli session showing a working GET, a blocked write, a masked
# HGETALL, a deny-listed key refused, a deny-filtered SCAN, and a capped
# LRANGE.
#
# Requirements: docker, and a release build (`cargo build --release`).
# redis-cli is used to seed/administer the throwaway container either way
# (via `docker exec`); for the agent walk-through against the *proxy*, a
# local `redis-cli` is used if present, otherwise a throwaway
# `redis:7-alpine` container is used as the client: on Linux it uses
# `--network host` to reach the loopback-bound proxy directly; on macOS
# Docker Desktop it uses `--add-host=host.docker.internal:host-gateway`.
set -euo pipefail

BIN="${AGENT_SHIELDR_BIN:-target/release/agent-shieldr}"
DB_PORT=55379
PROXY_PORT=56379
CONTAINER=agent-shieldr-demo-redis
AUDIT="$(mktemp -t agent-shieldr-demo-redis.XXXX.jsonl)"
ADMIN_PW=admin_pw
RO_PW=ro_pw

cleanup() {
  set +e
  [[ -n "${PROXY_PID:-}" ]] && kill "$PROXY_PID" 2>/dev/null
  docker rm -f "$CONTAINER" >/dev/null 2>&1
}
trap cleanup EXIT

[[ -x "$BIN" ]] || { echo "build first: cargo build --release"; exit 1; }

if command -v redis-cli >/dev/null 2>&1; then
  CLI=(redis-cli -h 127.0.0.1 -p "$PROXY_PORT")
else
  echo "note: local redis-cli not found; using a throwaway redis:7-alpine container as the client"
  if [[ "$(uname -s)" == "Linux" ]]; then
    CLI=(docker run --rm --network host redis:7-alpine \
      redis-cli -h 127.0.0.1 -p "$PROXY_PORT")
  else
    CLI=(docker run --rm --add-host=host.docker.internal:host-gateway redis:7-alpine \
      redis-cli -h host.docker.internal -p "$PROXY_PORT")
  fi
fi

echo "== starting redis:7-alpine =="
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" \
  -p "$DB_PORT:6379" redis:7-alpine --requirepass "$ADMIN_PW" >/dev/null
for _ in $(seq 1 30); do
  docker exec "$CONTAINER" redis-cli -a "$ADMIN_PW" --no-auth-warning PING >/dev/null 2>&1 && break
  sleep 1
done

echo "== seeding sensitive data + a behaviorally read-only ACL user =="
# agent-shieldr's Redis preflight REFUSES to start unless its upstream user is
# verified read-only (by behavioral probing, not by parsing ACL GETUSER
# output — see src/redis/proxy/preflight.rs), so the proxy connects as a
# dedicated `shield_ro` ACL user (NOT the requirepass admin). This recipe
# must character-match READ_ONLY_ACL_RECIPE in that file (modulo the
# redis-cli quoting `|` and `>` need to survive the shell).
docker exec "$CONTAINER" redis-cli -a "$ADMIN_PW" --no-auth-warning \
  ACL SETUSER shield_ro on ">$RO_PW" '~*' resetchannels \
  -@all +@read +@connection +info +command +select +dbsize +time \
  '+memory|usage' '+client|setname' '+client|getname' '+client|setinfo' >/dev/null

docker exec "$CONTAINER" redis-cli -a "$ADMIN_PW" --no-auth-warning \
  HSET user:1000 email alice@example.com name "Alice Anderson" ssn 123-45-6789 >/dev/null
docker exec "$CONTAINER" redis-cli -a "$ADMIN_PW" --no-auth-warning \
  SET session:abc123 "logged-in" >/dev/null
docker exec "$CONTAINER" redis-cli -a "$ADMIN_PW" --no-auth-warning \
  SET secret:token "super-secret-value" >/dev/null
# shellcheck disable=SC2046 # intentional word-splitting: 300 separate RPUSH args
docker exec "$CONTAINER" redis-cli -a "$ADMIN_PW" --no-auth-warning \
  RPUSH biglist $(seq 1 300 | sed 's/^/item/') >/dev/null

echo "== starting agent-shieldr =="
"$BIN" "redis://shield_ro:$RO_PW@127.0.0.1:$DB_PORT/0" \
  --listen "127.0.0.1:$PROXY_PORT" \
  --mask "user:*.email:email,user:*.ssn:partial" \
  --deny-table "secret:*" \
  --max-rows 100 \
  --audit "$AUDIT" &
PROXY_PID=$!
sleep 2

run() { echo; echo "agent> $*"; "${CLI[@]}" "$@" || true; }

echo; echo "########## agent session (through agent-shieldr) ##########"
run GET session:abc123                 # works — plain read
run SET session:abc123 "hijacked"      # blocked (read-only)
run HGETALL user:1000                  # masked email + partial ssn, name untouched
run GET secret:token                   # deny-listed key — refused
run SCAN 0                             # secret:token filtered out of the listing
run LRANGE biglist 0 -1                # capped at 100 of 300 items

echo; echo "########## audit tail ##########"
"$BIN" log --file "$AUDIT"

echo; echo "real data upstream is untouched:"
docker exec "$CONTAINER" redis-cli -a "$ADMIN_PW" --no-auth-warning \
  HGET user:1000 email
