#!/bin/bash
# Idempotent PostgreSQL self-heal for containerized dev environments.
#
# The dev containers this repo runs in are checkpoint/restored by the platform;
# a restore SIGKILLs the PostgreSQL postmaster (no shutdown record, stale pid
# file left behind) and also kills any watchdog process armed inside the old
# container — so a background babysitter cannot survive the exact event it
# exists to handle. Harness hooks, however, run fresh on every tool call, which
# makes this script the one heal that is guaranteed to run after a restore.
#
# Happy path is a single pg_isready probe (~5ms). Every guard degrades to a
# silent no-op on machines without PostgreSQL, so the committed hook is inert
# for contributors who don't run the containerized setup.
#
# Wired via .claude/settings.json: PreToolUse(Bash) + SessionStart.

command -v pg_isready >/dev/null 2>&1 || exit 0
pg_isready -q 2>/dev/null && exit 0

command -v pg_ctlcluster >/dev/null 2>&1 || exit 0
pg_ctlcluster 16 main start >/dev/null 2>&1 || true
for _ in 1 2 3 4 5 6 7 8; do
  pg_isready -q 2>/dev/null && break
  sleep 1
done

if pg_isready -q 2>/dev/null; then
  echo '{"systemMessage":"PostgreSQL was down (container restore) — auto-restarted by tools/ensure-postgres.sh"}'
else
  echo '{"systemMessage":"PostgreSQL is DOWN and auto-restart FAILED — check pg_ctlcluster 16 main start manually"}'
fi
exit 0
