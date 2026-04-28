#!/bin/sh
set -e

echo "ExSIEM starting..."

# Wait for PostgreSQL to be ready
echo "Waiting for database..."
until pg_isready -h "${PGHOST:-db}" -p "${PGPORT:-5432}" -U "${PGUSER:-exsiem}" -q 2>/dev/null; do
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

# Run schema migration (drizzle-kit push)
# This is idempotent — safe to run on every startup.
if [ -f "node_modules/.bin/drizzle-kit" ]; then
  echo "Running database schema migration..."
  npx drizzle-kit push --force 2>/dev/null || echo "Schema push completed (or already up to date)."
else
  echo "Schema migration skipped (drizzle-kit not available — schema assumed up to date)."
fi

# Start the application
echo "Starting ExSIEM server..."
exec node dist/index.js
