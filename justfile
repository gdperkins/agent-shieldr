# agent-shieldr task runner. Install `just`: https://github.com/casey/just

# Run the full test suite (unit + integration; integration needs Docker).
test:
    cargo test

# Unit + classifier tests only — no Docker required.
test-unit:
    cargo test --lib
    cargo test --test classifier
    cargo test --test classifier_mysql
    cargo test --test classifier_mongo
    cargo test --test classifier_redis

# Integration tests (testcontainers; postgres:16-alpine, bitnamilegacy/pgbouncer,
# supabase/postgres, mysql:8.0, mariadb:10.6, mongo:7.0/8.0, redis:7-alpine/8-alpine).
# Docker must run.
test-integration:
    cargo test --test integration -- --test-threads=1
    cargo test --test pooler -- --test-threads=1
    cargo test --test supabase_engine -- --test-threads=1
    cargo test --test integration_mysql -- --test-threads=1
    cargo test --test integration_mongo -- --test-threads=1
    cargo test --test integration_redis -- --test-threads=1

# Formatting + linting gate (matches CI).
lint:
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings

# Auto-format.
fmt:
    cargo fmt

# Release build for the host.
build:
    cargo build --release

# Static musl binary (Linux / CI). Needs the target + musl toolchain.
build-musl:
    rustup target add x86_64-unknown-linux-musl
    cargo build --release --target x86_64-unknown-linux-musl

# Everything CI runs, in order.
ci: lint test

# Run the interactive demo (needs Docker + psql).
demo:
    ./scripts/demo.sh

# Run the interactive MySQL demo (needs Docker + the mysql CLI).
demo-mysql:
    ./scripts/demo-mysql.sh

# Run the interactive MongoDB demo (needs Docker + mongosh).
demo-mongo:
    ./scripts/demo-mongo.sh

# Run the interactive Redis demo (needs Docker; uses redis-cli if present, else a dockerized client).
demo-redis:
    ./scripts/demo-redis.sh

# Live Supabase smoke test. Needs AGENT_SHIELDR_SUPABASE_URL: a SESSION-pooler URL,
# postgres://postgres.<ref>:<pw>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require
test-supabase:
    cargo test --test supabase_live -- --ignored --nocapture
