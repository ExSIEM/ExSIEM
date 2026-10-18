#!/usr/bin/env bash
#
# Disaster-recovery round-trip: pg_dump -> restore -> verify parity.
#
# This validates the backup mechanism operators actually rely on for recovery:
# the nightly `pg_dump` that install.sh's setup_backup() schedules (NOT the
# in-app /api/backups JSON export, which is a partial, redacted, non-restorable
# convenience export). It dumps the seeded source database, restores it into a
# fresh target, and asserts every public table's row count matches — so a
# restore reproduces the data exactly, with nothing silently dropped.
#
# Inputs (CI provides both):
#   DATABASE_URL         source DB: schema applied + seeded with real data
#   TARGET_DATABASE_URL  target DB: empty, owned by the restoring role, pg_trgm
#
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL (source) must be set}"
: "${TARGET_DATABASE_URL:?TARGET_DATABASE_URL (target) must be set}"

DUMP="$(mktemp /tmp/exsiem-dr-XXXXXX.sql)"
trap 'rm -f "$DUMP"' EXIT

echo "== pg_dump source =="
# --no-owner/--no-acl so the dump restores cleanly under a different role.
pg_dump --no-owner --no-acl "$DATABASE_URL" > "$DUMP"
echo "dump: $(wc -l < "$DUMP") lines, $(wc -c < "$DUMP") bytes"

echo "== restore into target =="
# Capture restore output; fail on any ERROR (psql without ON_ERROR_STOP keeps
# going, so grep the log rather than trust the exit code).
restore_log="$(psql -v ON_ERROR_STOP=1 "$TARGET_DATABASE_URL" -f "$DUMP" 2>&1)" || {
  echo "$restore_log" | tail -20
  echo "FAIL: restore returned non-zero"; exit 1
}
if echo "$restore_log" | grep -qi '^ERROR'; then
  echo "$restore_log" | grep -i '^ERROR' | head
  echo "FAIL: restore emitted errors"; exit 1
fi

# Build a "table<TAB>count" manifest for a database.
manifest() {
  local url="$1"
  local tables t
  tables="$(psql -tA "$url" -c \
    "SELECT table_name FROM information_schema.tables \
     WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name")"
  while IFS= read -r t; do
    [ -z "$t" ] && continue
    printf '%s\t%s\n' "$t" "$(psql -tA "$url" -c "SELECT count(*) FROM \"$t\"")"
  done <<< "$tables"
}

echo "== compare per-table row counts =="
src="$(manifest "$DATABASE_URL")"
tgt="$(manifest "$TARGET_DATABASE_URL")"

dr_diff="$(mktemp)"
if ! diff <(echo "$src") <(echo "$tgt") > "$dr_diff"; then
  echo "FAIL: row counts differ between source and restored target:"
  echo "  (< source, > restored)"
  cat "$dr_diff"
  exit 1
fi

total="$(echo "$src" | awk -F'\t' '{s+=$2} END{print s+0}')"
nonzero="$(echo "$src" | awk -F'\t' '$2>0{c++} END{print c+0}')"
echo "tables: $(echo "$src" | grep -c .) | total rows: $total | non-empty tables: $nonzero"

if [ "$total" -lt 1 ] || [ "$nonzero" -lt 1 ]; then
  echo "FAIL: source database had no data to back up — seed step did not run"; exit 1
fi

echo "✅ backup/restore parity verified: all tables match, $total rows recovered"
