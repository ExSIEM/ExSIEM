#!/usr/bin/env bash
# Start a throwaway PostgreSQL for the DB-backed gates, WITHOUT systemd.
#
# Three external reviews in a row (V66, V67, V68) could not run the live half
# of the database gates. V67 reported it plainly: an attempt to provision
# PostgreSQL "stalled in the ssl-cert post-install operation". That is not an
# ExSIEM failure and it is not really a PostgreSQL failure — it is what
# `apt install postgresql` does in a container with no systemd and no TTY:
# the package's postinst asks debconf a question, debconf waits on a terminal
# that isn't there, and the install hangs forever.
#
# So: don't install it that way. Ubuntu 24.04's postgresql-16 binaries are
# already usable directly; this script initialises a private cluster under
# /tmp and starts it with pg_ctl. No systemd, no debconf, no service manager,
# nothing written outside the data directory.
#
# Three things that bite in a sandbox, all handled below:
#   • PostgreSQL refuses to run as root, so the cluster runs as `nobody`.
#   • /var/run/postgresql is usually not writable, and the default socket
#     directory is not configurable after the fact — so -k points it at a
#     writable path.
#   • A killed container leaves a stale postmaster.pid that makes pg_ctl
#     refuse to start ("another server might be running").
#
# Usage:
#   eval "$(bash tools/sandbox-postgres.sh)"     # starts it, exports DATABASE_URL
#   bash tools/sandbox-postgres.sh --stop
#
# Then the live gates run for real:
#   npx tsx tests/offense-delete-detaches-case.test.ts
set -uo pipefail

PGDATA="${EXSIEM_SANDBOX_PGDATA:-/tmp/exsiem-sandbox-pg}"
PGSOCK="${EXSIEM_SANDBOX_PGSOCK:-/tmp/exsiem-sandbox-pgsock}"
PGLOG="${EXSIEM_SANDBOX_PGLOG:-/tmp/exsiem-sandbox-pglog}"
PGPORT="${EXSIEM_SANDBOX_PGPORT:-5432}"
PGDB="${EXSIEM_SANDBOX_PGDB:-exsiem_test}"
MAXCONN="${EXSIEM_SANDBOX_MAXCONN:-100}"

say() { echo "# $*" >&2; }

BINDIR="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)"
if [[ -z "$BINDIR" ]]; then
    say "No PostgreSQL binaries under /usr/lib/postgresql."
    say "Install them WITHOUT triggering the debconf hang:"
    say "  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql-16"
    say "(DEBIAN_FRONTEND=noninteractive is the part that matters — it is what"
    say " stops the ssl-cert postinst waiting on a terminal that is not there.)"
    exit 1
fi

# Run the server as a non-root account: PostgreSQL refuses to start as root.
RUNAS="${EXSIEM_SANDBOX_USER:-nobody}"
as_pg() { su -s /bin/bash "$RUNAS" -c "$1"; }

if [[ "${1:-}" == "--stop" ]]; then
    as_pg "$BINDIR/pg_ctl -D $PGDATA stop -m fast" >/dev/null 2>&1 \
        && say "stopped" || say "not running"
    exit 0
fi

mkdir -p "$PGSOCK" "$PGLOG"; chmod 777 "$PGSOCK" "$PGLOG"

if [[ ! -f "$PGDATA/PG_VERSION" ]]; then
    say "initialising a private cluster at $PGDATA (no systemd, no debconf)"
    mkdir -p "$PGDATA"; chown "$RUNAS" "$PGDATA"; chmod 700 "$PGDATA"
    as_pg "$BINDIR/initdb -D $PGDATA -U postgres --auth=trust" >/dev/null 2>&1 \
        || { say "initdb failed"; exit 1; }
fi

# A container killed mid-run leaves this behind, and pg_ctl then refuses to
# start at all. It is safe to clear once nothing is actually listening.
if [[ -f "$PGDATA/postmaster.pid" ]] && ! "$BINDIR/pg_isready" -h 127.0.0.1 -p "$PGPORT" -q 2>/dev/null; then
    say "clearing a stale postmaster.pid from a killed container"
    rm -f "$PGDATA/postmaster.pid"
fi

if ! "$BINDIR/pg_isready" -h 127.0.0.1 -p "$PGPORT" -q 2>/dev/null; then
    as_pg "$BINDIR/pg_ctl -D $PGDATA -l $PGLOG/pg.log -o '-c max_connections=$MAXCONN -k $PGSOCK -p $PGPORT' start" >/dev/null 2>&1
    for _ in $(seq 1 20); do
        "$BINDIR/pg_isready" -h 127.0.0.1 -p "$PGPORT" -q 2>/dev/null && break
        sleep 1
    done
fi

if ! "$BINDIR/pg_isready" -h 127.0.0.1 -p "$PGPORT" -q 2>/dev/null; then
    say "server did not come up; last log lines:"; tail -20 "$PGLOG/pg.log" >&2
    exit 1
fi

as_pg "$BINDIR/psql -h $PGSOCK -U postgres -tAc \"SELECT 1 FROM pg_database WHERE datname='$PGDB'\"" 2>/dev/null | grep -q 1 \
  || as_pg "$BINDIR/createdb -h $PGSOCK -U postgres $PGDB" >/dev/null 2>&1
as_pg "$BINDIR/psql -h $PGSOCK -U postgres -d $PGDB -qc 'CREATE EXTENSION IF NOT EXISTS pg_trgm'" >/dev/null 2>&1

# The gates query real tables, so an empty cluster fails on the first SELECT
# with "relation ... does not exist" — which reads like a product bug and is
# not one. pg_trgm goes in BEFORE the push, same ordering as install.sh and
# ci.yml, because the push creates GIN trigram indexes that need it.
if [[ "${EXSIEM_SANDBOX_SKIP_PUSH:-}" != "1" ]]; then
    if ! DATABASE_URL="postgresql://postgres@127.0.0.1:$PGPORT/$PGDB" \
         npx drizzle-kit push --force >"$PGLOG/push.log" 2>&1; then
        say "schema push FAILED — the gates will report missing relations."
        say "last lines of $PGLOG/push.log:"; tail -15 "$PGLOG/push.log" >&2
        exit 1
    fi
    say "schema pushed (drizzle-kit push --force)"
fi

# `drizzle-kit push` is NOT the whole schema. 56 tables — `cases` among them —
# are created at boot by the server itself and are deliberately listed in
# BOOT_CREATED_TABLES in drizzle.config.ts so the push never proposes dropping
# them. A push-only database therefore fails the case gates with
# `relation "cases" does not exist`, which looks like a product bug and is not
# one: CI gets those tables because the app boots in the same job first.
# So boot the built server once, let it create them, and stop it.
if [[ "${EXSIEM_SANDBOX_SKIP_BOOT:-}" != "1" ]]; then
    if [[ ! -f dist/index.js ]]; then
        say "dist/index.js not built — run 'npm run build' first, or set"
        say "EXSIEM_SANDBOX_SKIP_BOOT=1 to skip (gates touching boot-created"
        say "tables such as 'cases' will then fail on a missing relation)."
        exit 1
    fi
    say "booting the server once so it creates the 56 boot-created tables"
    DATABASE_URL="postgresql://postgres@127.0.0.1:$PGPORT/$PGDB" \
    SESSION_SECRET="${SESSION_SECRET:-sandbox-session-secret-not-for-production}" \
    PORT="${EXSIEM_SANDBOX_BOOT_PORT:-5199}" EXSIEM_OFFLINE=true NODE_ENV=production \
        node dist/index.js >"$PGLOG/boot.log" 2>&1 &
    boot_pid=$!
    booted=false
    for _ in $(seq 1 60); do
        if as_pg "$BINDIR/psql -h $PGSOCK -U postgres -d $PGDB -tAc \"SELECT to_regclass('public.cases') IS NOT NULL\"" 2>/dev/null | grep -q t; then
            booted=true; break
        fi
        kill -0 "$boot_pid" 2>/dev/null || break
        sleep 1
    done
    kill "$boot_pid" 2>/dev/null; wait "$boot_pid" 2>/dev/null
    if [[ "$booted" != true ]]; then
        say "the server did not create its boot tables; last lines of $PGLOG/boot.log:"
        tail -20 "$PGLOG/boot.log" >&2
        exit 1
    fi
    say "boot-created tables present"
fi

say "PostgreSQL $( "$BINDIR/postgres" --version | awk '{print $3}') ready on port $PGPORT (database: $PGDB)"
say "the DB-backed gates need SESSION_SECRET too — exported below"
echo "export DATABASE_URL='postgresql://postgres@127.0.0.1:$PGPORT/$PGDB'"
echo "export SESSION_SECRET='${SESSION_SECRET:-$(head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n')}'"
