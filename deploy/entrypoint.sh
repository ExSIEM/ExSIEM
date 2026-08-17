#!/bin/sh
set -e

echo "ExSIEM starting..."

# Wait for PostgreSQL to be ready.
# B42-P2-04: the default host must match the Compose service this entrypoint
# ships with — deploy/docker-compose.yml names it `postgres`, and the old
# fallback `db` made an un-overridden container wait on a host that does not
# exist. PGHOST still overrides for custom topologies.
echo "Waiting for database..."
until pg_isready -h "${PGHOST:-postgres}" -p "${PGPORT:-5432}" -U "${PGUSER:-exsiem}" -q 2>/dev/null; do
  sleep 1
done
echo "Database is ready."

# Optionally wait for ClickHouse when the enterprise pipeline is enabled
if [ -n "$CLICKHOUSE_URL" ]; then
  echo "Waiting for ClickHouse..."
  # Extract host:port from CLICKHOUSE_URL (e.g. http://clickhouse:8123)
  CH_HOST=$(echo "$CLICKHOUSE_URL" | sed 's|.*://||' | cut -d: -f1)
  CH_PORT=$(echo "$CLICKHOUSE_URL" | sed 's|.*://||' | cut -d: -f2 | cut -d/ -f1)
  CH_PORT="${CH_PORT:-8123}"
  attempts=0
  until wget -q --spider "${CLICKHOUSE_URL}/ping" 2>/dev/null || [ $attempts -ge 60 ]; do
    sleep 2
    attempts=$((attempts + 1))
  done
  if wget -q --spider "${CLICKHOUSE_URL}/ping" 2>/dev/null; then
    echo "ClickHouse is ready."
  else
    echo "ClickHouse not reachable after 120s — continuing anyway (will retry on first query)."
  fi
fi

# Run schema migration. Idempotent — safe to run on every startup.
# B38 advisory: fail CLOSED. The supported Compose stacks run tools/db-push.cjs
# in a mandatory one-shot migrate service that blocks app startup on failure;
# this standalone entrypoint must match that contract rather than swallow the
# error with `|| echo "completed"` and boot the app against an unmigrated (or
# partially migrated) database — the exact empty-schema class the migrate
# service was added to close. Prefer the same applier the Compose path uses;
# fall back to drizzle-kit only if it is absent. Either way, a real failure
# aborts the boot.
echo "Running database schema migration..."
if [ -f "tools/db-push.cjs" ]; then
  node tools/db-push.cjs --force
elif [ -f "node_modules/.bin/drizzle-kit" ]; then
  npx drizzle-kit push --force
else
  echo "FATAL: no migration tool available (tools/db-push.cjs and drizzle-kit both missing)." >&2
  echo "Refusing to start against a possibly-unmigrated database." >&2
  exit 1
fi
echo "Schema migration complete."

# Start the application
echo "Starting ExSIEM server..."
exec node dist/index.js
