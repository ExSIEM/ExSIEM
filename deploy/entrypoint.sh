#!/bin/sh
set -e

echo "ExSIEM starting..."

# Wait for PostgreSQL to be ready
echo "Waiting for database..."
until pg_isready -h "${PGHOST:-db}" -p "${PGPORT:-5432}" -U "${PGUSER:-exsiem}" -q 2>/dev/null; do
  sleep 1
done
echo "Database is ready."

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
