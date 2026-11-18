#!/usr/bin/env bash
# The install validator must check the database the install actually uses.
#
# WHAT WAS WRONG. tools/validate-install.sh resolved every part of the
# deployment's identity from what install.sh wrote — SERVICE_USER from the
# systemd unit, PORT from the install .env — and said so in a comment block
# describing exactly that rule. DB_NAME was the one value that did not follow it:
#
#     DB_NAME="${EXSIEM_DB_NAME:-exsiem_db}"
#
# install.sh does not pass EXSIEM_DB_NAME when it invokes the validator, so any
# install using the documented `--db-name` flag was validated against a database
# that does not exist. Measured on a healthy Ubuntu 24.04 install created with
# `--db-name exsiem_gate2`: 25 failures, including
#
#     ❌ table: users MISSING — likely drizzle-kit push didn't run
#
# while that database in fact held all 170 tables. The install was fine; the
# validator was looking somewhere else.
#
# That direction of wrongness has its own cost. A validator that reports
# catastrophe on a good install is one operators learn to wave through — and then
# it cannot do the job it exists for.
#
# WHAT THIS ASSERTS. The resolution itself, against a synthetic install tree:
# the .env's DATABASE_URL wins, an explicit EXSIEM_DB_NAME still overrides it,
# and the old default remains only when there is nothing to read. URL forms with
# a query string and a trailing slash are included because both appear in real
# connection strings and both break a naive basename.

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ✅ $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  ❌ $1"; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Resolve DB_NAME exactly as the validator does, without running its 50+ live
# checks: source the script's resolution block in a subshell that stops before
# the first check runs.
resolve_db() {
  local install_dir="$1" override="${2:-}"
  # shellcheck disable=SC2016
  # INSTALL_DIR is what the extracted block actually reads; the validator derives
  # it from EXSIEM_INSTALL_DIR higher up, which is outside the slice below.
  env INSTALL_DIR="$install_dir" EXSIEM_INSTALL_DIR="$install_dir" \
      ${override:+EXSIEM_DB_NAME="$override"} \
    bash -c '
      # Re-implement nothing: pull the resolution block out of the real script so
      # this test tracks the shipped logic rather than a copy of it.
      eval "$(sed -n "/^_env_db=\"\"/,/^DB_NAME=/p" tools/validate-install.sh)"
      printf "%s" "$DB_NAME"
    '
}

echo ""
echo "═══════════════════════════════════════════════════════════"
echo "  validate-install.sh — database resolution"
echo "═══════════════════════════════════════════════════════════"

# 1. .env DATABASE_URL is authoritative — the case that was broken.
mkdir -p "$TMP/custom"
echo 'DATABASE_URL=postgresql://exsiem_gate2:pw@localhost:5432/exsiem_gate2' > "$TMP/custom/.env"
got="$(resolve_db "$TMP/custom")"
[[ "$got" == "exsiem_gate2" ]] \
  && ok "a --db-name install is validated against its OWN database (got '$got')" \
  || bad "expected 'exsiem_gate2' from the install .env, got '$got'"

# 2. Query strings must not become part of the name.
mkdir -p "$TMP/ssl"
echo 'DATABASE_URL=postgresql://u:p@db.internal:5432/exsiem_prod?sslmode=require' > "$TMP/ssl/.env"
got="$(resolve_db "$TMP/ssl")"
[[ "$got" == "exsiem_prod" ]] \
  && ok "a ?sslmode query string is not treated as part of the database name (got '$got')" \
  || bad "expected 'exsiem_prod', got '$got'"

# 3. Trailing slash.
mkdir -p "$TMP/slash"
echo 'DATABASE_URL=postgresql://u:p@h:5432/exsiem_slash/' > "$TMP/slash/.env"
got="$(resolve_db "$TMP/slash")"
[[ "$got" == "exsiem_slash" ]] \
  && ok "a trailing slash does not yield an empty database name (got '$got')" \
  || bad "expected 'exsiem_slash', got '$got'"

# 4. An explicit override still wins — operators must be able to point the
#    validator somewhere deliberately.
got="$(resolve_db "$TMP/custom" "explicit_override")"
[[ "$got" == "explicit_override" ]] \
  && ok "EXSIEM_DB_NAME still overrides the .env (got '$got')" \
  || bad "expected 'explicit_override', got '$got'"

# 5. Nothing to read → the installer's own default, unchanged.
mkdir -p "$TMP/empty"
got="$(resolve_db "$TMP/empty")"
[[ "$got" == "exsiem_db" ]] \
  && ok "with no .env present it falls back to the installer default (got '$got')" \
  || bad "expected 'exsiem_db', got '$got'"

# 6. The defaults on both sides must agree, or a DEFAULT install breaks too.
inst_default="$(grep -m1 '^DB_NAME=' install.sh | sed 's/.*:-\([a-z_]*\)}.*/\1/')"
[[ "$inst_default" == "exsiem_db" ]] \
  && ok "install.sh's default database name still matches the validator's fallback ('$inst_default')" \
  || bad "install.sh defaults to '$inst_default' but the validator falls back to 'exsiem_db' — a default install would fail every DB check"

# 7. WHERE the database is. A manager installed with --db-host and every ingest
#    node have no PostgreSQL of their own; `sudo -u postgres psql` on those
#    failed every database check — 27 on a healthy manager whose remote database
#    held all 202 tables. The validator's own routing is run here against a
#    recording psql and sudo.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/psql" <<'STUB'
#!/bin/bash
echo "PSQL PGPASSFILE=${PGPASSFILE:-} ARGS=$*" >> "$REC"
echo 1
STUB
cat > "$TMP/bin/sudo" <<'STUB'
#!/bin/bash
echo "SUDO $*" >> "$REC"
echo 1
STUB
chmod +x "$TMP/bin/psql" "$TMP/bin/sudo"
route() {  # $1 = DATABASE_URL → what one dbq call ran
  local dir="$TMP/route.$RANDOM"; mkdir -p "$dir"
  printf 'DATABASE_URL=%s\n' "$1" > "$dir/.env"
  : > "$TMP/rec"
  # The program below is single-quoted on purpose: it expands in the child shell.
  # shellcheck disable=SC2016
  env INSTALL_DIR="$dir" REC="$TMP/rec" PATH="$TMP/bin:$PATH" bash -c '
    eval "$(sed -n "/^_env_db=\"\"/,/^DB_NAME=/p" tools/validate-install.sh)"
    eval "$(sed -n "/^_db_url=\"\"/,/^}/p" tools/validate-install.sh)"
    dbq "SELECT count(*) FROM tenants" >/dev/null
    printf "remote=%s host=%s port=%s user=%s\n" "$DB_REMOTE" "$DB_HOST" "$DB_PORT" "$DB_USER"
  '
  cat "$TMP/rec"
}
out="$(route 'postgresql://exsiem_user:S3cr3t%40pw@10.77.0.11:5432/exsiem_db')"
if grep -q 'remote=true host=10.77.0.11 port=5432 user=exsiem_user' <<<"$out"; then
  ok "a DATABASE_URL on another host is recognised as remote (10.77.0.11:5432, exsiem_user)"
else
  bad "remote URL was not resolved: $out"
fi
if grep -q 'PSQL .*ARGS=-w -h 10.77.0.11 -p 5432 -U exsiem_user -d exsiem_db -tA -c SELECT count' <<<"$out"; then
  ok "…and is asked over TCP as the install's own role"
else
  bad "the remote query did not go over TCP as the install role: $out"
fi
if grep -q 'PGPASSFILE=.*/\.pgpass ' <<<"$out" && ! grep -q 'S3cr3t' <<<"$(grep '^PSQL' <<<"$out")"; then
  ok "…with the password read from the install's .pgpass — it is not on the command line"
else
  bad "the password reached the command line, or .pgpass was not used: $out"
fi
if ! grep -q '^SUDO' <<<"$out"; then
  ok "…and the local postgres superuser is not involved"
else
  bad "a remote database was asked through local sudo: $out"
fi
for local_url in 'postgresql://exsiem_user:pw@127.0.0.1:5432/exsiem_db' 'postgresql://exsiem_user:pw@localhost/exsiem_db' 'postgresql://exsiem_user:pw@[::1]:5433/exsiem_db'; do
  out="$(route "$local_url")"
  if grep -q 'remote=false' <<<"$out" && grep -q '^SUDO -u postgres psql -d exsiem_db -tA -c SELECT count' <<<"$out"; then
    ok "a loopback database is still asked through the local superuser (${local_url#*@})"
  else
    bad "loopback URL ${local_url#*@} was not treated as local: $out"
  fi
done
out="$(route 'postgresql://exsiem_user:pw@db.internal.example:6543/exsiem_db?sslmode=require')"
if grep -q 'remote=true host=db.internal.example port=6543' <<<"$out"; then
  ok "a host name, a non-default port and a ?query are read correctly"
else
  bad "host/port/query parse: $out"
fi
out="$(route 'postgresql://exsiem_user:pw@[2001:db8::11]:5432/exsiem_db')"
if grep -q 'remote=true host=2001:db8::11 port=5432' <<<"$out"; then
  ok "a bracketed IPv6 address is read correctly"
else
  bad "IPv6 parse: $out"
fi
if [[ "$(grep -vE '^[[:space:]]*#' tools/validate-install.sh | grep 'sudo -u postgres psql' | grep -vc 'echo "')" == 1 ]]; then
  ok "no check in the validator reaches the database except through dbq"
else
  bad "a check still calls 'sudo -u postgres psql' directly — it fails on every install with a remote database"
fi

echo ""
echo "═══════════════════════════════════════════════════"
echo "  validator DB resolution: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
if [[ $FAIL -gt 0 ]]; then
  echo ""
  echo "A validator pointed at the wrong database reports a healthy install as"
  echo "catastrophically broken, which is how operators learn to ignore it."
  exit 1
fi
echo ""
echo "✅ the validator checks the database the install actually uses."
