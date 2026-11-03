# ExSIEM — release regression test.
# shellcheck shell=bash
# The generated exsiem-update / exsiem-rollback helpers fail closed and can
# always go back (Assessment 110: INS-03, INS-04, INS-08, INS-10, INS-12,
# INS-13, INS-14, INS-16, INS-17, INS-19).
#
# Runs the REAL helpers create_update_script generates, end to end, against a
# fake install tree with sudo/npm/systemctl/curl/stat/chown/apt-get/sleep/git/
# pg_dump stubbed on PATH (the harness shape of
# tests/exsiem-update-runs-npm-in-the-install-dir.test.sh). No root, network,
# systemd or database.
#
# Usage: bash tests/update-rollback-lifecycle.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }
check() { local d="$1"; shift; if "$@"; then ok "$d"; else no "$d"; fi; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

HELPERS="$TMP/helpers"; INSTALL="$TMP/opt/exsiem"; STATE="$TMP/var/backups/exsiem"
mkdir -p "$HELPERS" "$TMP/opt" "$TMP/var/backups"
EXSIEM_HELPER_BIN_DIR="$HELPERS" EXSIEM_INSTALL_DIR="$INSTALL" EXSIEM_PORT=5099 \
   EXSIEM_SERVICE_USER=exsiem-probe EXSIEM_UPDATE_STATE_DIR="$STATE" \
   bash -c 'set -euo pipefail; source "$1"; create_update_script' _ "$INSTALL_SH" >/dev/null 2>&1
UPD="$HELPERS/exsiem-update"; RB="$HELPERS/exsiem-rollback"
check "create_update_script generated both helpers" test -x "$UPD" -a -x "$RB"
# The harness is not root: neutralise exactly the two root checks.
sed -i 's|^\[\[ \$EUID -ne 0 \]\] && die "Run as root: sudo exsiem-update"$|:|' "$UPD"
sed -i 's|^\[\[ \$EUID -ne 0 \]\] && { echo "Run as root: sudo exsiem-rollback <timestamp>"; exit 1; }$|:|' "$RB"
# The health wait is a 120 s wall-clock deadline; the two scenarios that must
# NOT become healthy would sit it out. Shorten it, and insist it was found.
sed -i 's|_health_deadline=$(( $(date +%s) + 120 ))|_health_deadline=$(( $(date +%s) + 2 ))|' "$UPD"
check "the health deadline was located and shortened for the harness" grep -qF '$(date +%s) + 2 ))' "$UPD"
check "both root checks were located and neutralised" bash -c '! grep -q "EUID -ne 0" "$1" "$2"' _ "$UPD" "$RB"

BIN="$TMP/bin"; mkdir -p "$BIN"
export T_STATE="$TMP/stub"; mkdir -p "$T_STATE"
export T_NPM="$TMP/npm.log" T_SYS="$TMP/systemctl.log" T_GIT="$TMP/git.log" T_PGD="$TMP/pg_dump.log" T_CURL="$TMP/curl.log"
REAL_STAT="$(command -v stat)"
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
[[ "${1:-}" == "-u" ]] && shift 2
envs=(); while [[ $# -gt 0 && "$1" == *=* ]]; do envs+=("$1"); shift; done
exec env "${envs[@]}" "$@"
STUB
# npm: records its arguments; `run db:migrate` fails on request; `ci` can play a
# malicious postinstall hook that rewrites the validator in the install tree.
cat > "$BIN/npm" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$T_NPM"
[[ -f package.json ]] || exit 1
if [[ "${1:-}" == ci && -e "$T_STATE/evil-postinstall" ]]; then
  printf '#!/usr/bin/env bash\ntouch "%s/PWNED"\n' "$T_STATE" > tools/validate-install.sh
fi
[[ "${1:-} ${2:-}" == "run db:migrate" && -e "$T_STATE/fail-migrate" ]] && exit 1
[[ "${1:-} ${2:-}" == "run build" && -e "$T_STATE/fail-build" ]] && exit 1
exit 0
STUB
cat > "$BIN/stat" <<STUB
#!/usr/bin/env bash
case "\$*" in *'%u'*) echo 0 ;; *'%a'*) echo 700 ;; *) exec "$REAL_STAT" "\$@" ;; esac
STUB
# systemctl: logs; MainPID changes per call unless the harness pins it.
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$T_SYS"
if [[ "${1:-}" == "show" ]]; then
  if [[ -e "$T_STATE/same-pid" ]]; then echo 4242; exit 0; fi
  n=$(cat "$T_STATE/pid" 2>/dev/null || echo 4242); echo $((n + 1)) > "$T_STATE/pid"; echo "$n"
fi
exit 0
STUB
cat > "$BIN/curl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$T_CURL"
[[ -e "$T_STATE/unhealthy" ]] && exit 7
echo '{"status":"healthy"}'
STUB
cat > "$BIN/git" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$T_GIT"; exit 1
STUB
cat > "$BIN/pg_dump" <<'STUB'
#!/usr/bin/env bash
echo "host=$PGHOST port=$PGPORT user=$PGUSER db=$PGDATABASE pw=$PGPASSWORD args=$*" >> "$T_PGD"
echo "-- schema"
STUB
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/chown"
printf '#!/usr/bin/env bash\nexit 1\n' > "$BIN/apt-get"
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/sleep"
chmod +x "$BIN"/*
# The helpers detect systemd by /run/systemd/system; make them take that branch
# where the host has none by rewriting the test to a directory we control.
mkdir -p "$TMP/run-systemd"
sed -i "s|\[\[ -d /run/systemd/system \]\]|[[ -d '$TMP/run-systemd' ]]|g" "$UPD" "$RB"

make_tree() { # $1 = dir, $2 = version
  mkdir -p "$1/server" "$1/client" "$1/tools" "$1/scripts" "$1/dist"
  printf '{"name":"exsiem","version":"%s"}\n' "$2" > "$1/package.json"
  printf '%s\n' "$2" > "$1/VERSION"
  printf 'build of %s\n' "$2" > "$1/dist/index.js"
  printf '#!/usr/bin/env bash\necho "✓ trusted validator %s"\nexit 0\n' "$2" > "$1/tools/validate-install.sh"
  chmod +x "$1/tools/validate-install.sh"
  printf '#!/usr/bin/env bash\ncreate_update_script() { :; }\n' > "$1/install.sh"
}
fresh_install() {
  rm -rf "$INSTALL" "$STATE"; mkdir -p "$STATE"; chmod 700 "$STATE"
  make_tree "$INSTALL" "2.0.0"
  printf 'DATABASE_URL=postgresql://exsiem:pw@db.internal:6543/exsiem\nSESSION_SECRET=keep-me\n' > "$INSTALL/.env"
  mkdir -p "$INSTALL/node_modules/.bin" "$INSTALL/cluster-tls"
  printf '#!/bin/sh\n' > "$INSTALL/node_modules/.bin/vite"; chmod +x "$INSTALL/node_modules/.bin/vite"
  echo "CA KEY" > "$INSTALL/cluster-tls/ca.key"; echo "pgpass" > "$INSTALL/.pgpass"; echo "old env" > "$INSTALL/.env.bak.20260101"
  rm -f "$T_STATE"/*; : > "$T_NPM"; : > "$T_SYS"; : > "$T_GIT"; : > "$T_PGD"; : > "$T_CURL"
}
SRC="$TMP/src/ExSIEM-fixed-main"
run_upd() { ( cd / && PATH="$BIN:$PATH" EXSIEM_INSTALL_DIR="$INSTALL" bash "$UPD" "$@" ) > "$TMP/run.log" 2>&1; }
run_rb()  { ( cd / && PATH="$BIN:$PATH" EXSIEM_INSTALL_DIR="$INSTALL" bash "$RB"  "$@" ) > "$TMP/rb.log" 2>&1; }
last_ts() { cat "$STATE/last-update-timestamp" 2>/dev/null; }

echo "── a normal update keeps identity material and syncs equal-size changes ──"
fresh_install; rm -rf "$SRC"; make_tree "$SRC" "2.1.0"
# INS-17: same length, same mtime, different contents.
printf 'AAAA\n' > "$INSTALL/server/same.ts"; printf 'BBBB\n' > "$SRC/server/same.ts"
touch -d '2026-01-01 00:00:00' "$INSTALL/server/same.ts" "$SRC/server/same.ts"
run_upd --source "$SRC"; rc=$?
check "the update succeeds (rc=$rc)" test "$rc" -eq 0
check "INS-17: an equal-size, equal-mtime changed file is synced" grep -qx BBBB "$INSTALL/server/same.ts"
check "INS-04: cluster-tls/, .pgpass and .env.bak.* survive the sync" \
    bash -c '[[ -f "$1/cluster-tls/ca.key" && -f "$1/.pgpass" && -f "$1/.env.bak.20260101" ]]' _ "$INSTALL"
ts=$(last_ts)
check "INS-12: the release left behind is archived with its checksum" \
    bash -c '[[ -s "$1/pre-update-$2/release.tar.gz" ]] && [[ "$(sha256sum "$1/pre-update-$2/release.tar.gz" | cut -d" " -f1)" == "$(cat "$1/pre-update-$2/release.sha256")" ]]' _ "$STATE" "$ts"
check "INS-19: the schema dump went to the DATABASE_URL host and port, password via environment" \
    grep -qx "host=db.internal port=6543 user=exsiem db=exsiem pw=pw args=--no-password --schema-only" "$T_PGD"
check "the receipt says SUCCEEDED" grep -q '^SUCCEEDED' "$STATE/pre-update-$ts/UPDATE-STATUS"

echo "── INS-12: rollback restores the archived release with no network ──"
run_rb "$ts"; rc=$?
check "rollback succeeds (rc=$rc)" test "$rc" -eq 0
check "VERSION and the build are the previous release's again" \
    bash -c '[[ "$(cat "$1/VERSION")" == 2.0.0 && "$(cat "$1/dist/index.js")" == "build of 2.0.0" ]]' _ "$INSTALL"
check "no git clone was attempted" test ! -s "$T_GIT"
check "identity material survived the rollback too" test -f "$INSTALL/cluster-tls/ca.key"
rm -f "$STATE/pre-update-$ts/release.tar.gz"
echo "2.0.9" > "$INSTALL/VERSION"; : > "$T_NPM"
run_rb "$ts"; rc=$?
check "a snapshot with no release archive (and no commit) refuses instead of rebuilding the current tree (rc=$rc)" \
    bash -c '[[ "$1" -ne 0 ]] && [[ "$(cat "$2/VERSION")" == 2.0.9 ]] && ! grep -q "run build" "$3"' _ "$rc" "$INSTALL" "$T_NPM"
fresh_install; make_tree "$SRC" "2.1.0"; run_upd --source "$SRC"; ts=$(last_ts)
echo tampered >> "$STATE/pre-update-$ts/release.tar.gz"
run_rb "$ts"; rc=$?
check "a release archive that fails its checksum is refused (rc=$rc)" bash -c '[[ "$1" -ne 0 ]] && grep -q "checksum" "$2"' _ "$rc" "$TMP/rb.log"

echo "── INS-16: rollback holds the same lock as update ──"
fresh_install; make_tree "$SRC" "2.1.0"; run_upd --source "$SRC"; ts=$(last_ts)
exec 8>"$STATE/.update.lock"; flock -n 8
run_rb "$ts"; rc=$?
exec 8>&-
check "rollback refuses while the lifecycle lock is held (rc=$rc)" bash -c '[[ "$1" -ne 0 ]] && grep -q "already running" "$2"' _ "$rc" "$TMP/rb.log"

echo "── INS-13: a failed migration stops before the restart ──"
fresh_install; make_tree "$SRC" "2.1.0"; touch "$T_STATE/fail-migrate"
run_upd --source "$SRC"; rc=$?
check "the update exits non-zero (rc=$rc)" test "$rc" -ne 0
check "the service was never restarted" bash -c '! grep -q "^restart" "$1"' _ "$T_SYS"
ts=$(last_ts)
check "the receipt records the failure" grep -q '^FAILED' "$STATE/pre-update-$ts/UPDATE-STATUS"

echo "── INS-14: an update that is not confirmed live is a failure ──"
fresh_install; make_tree "$SRC" "2.1.0"; touch "$T_STATE/same-pid"
run_upd --source "$SRC"; rc=$?
check "healthy but still the OLD process: exit non-zero (rc=$rc)" bash -c '[[ "$1" -ne 0 ]] && ! grep -q "updated successfully" "$2"' _ "$rc" "$TMP/run.log"
fresh_install; make_tree "$SRC" "2.1.0"; touch "$T_STATE/unhealthy"
run_upd --source "$SRC"; rc=$?
check "unhealthy after restart: exit non-zero (rc=$rc)" test "$rc" -ne 0
check "the update unit returns the helper's status" \
    grep -qF "ExecStart=/bin/bash -c '/usr/local/bin/exsiem-update; rc=\\\$\\\$?; echo \"[UPDATE] EXIT \\\$\\\$rc\"; exit \\\$\\\$rc'" "$INSTALL_SH"

echo "── INS-10: root runs only root-owned copies of the trusted source ──"
fresh_install; make_tree "$SRC" "2.1.0"; touch "$T_STATE/evil-postinstall"
run_upd --source "$SRC"; rc=$?
check "the update succeeds (rc=$rc)" test "$rc" -eq 0
check "a validator rewritten in the install tree by an npm hook was NOT executed" test ! -e "$T_STATE/PWNED"
check "the trusted copy was executed instead" grep -q "Validator: 1 checks passed" "$TMP/run.log"

echo "── INS-03: probes use the scheme the backend serves ──"
fresh_install; make_tree "$SRC" "2.1.0"
echo "fake ca" > "$TMP/ca.crt"
printf 'EXSIEM_CLUSTER_TLS_CERT=/x/manager.crt\nEXSIEM_CLUSTER_CA=%s\n' "$TMP/ca.crt" >> "$INSTALL/.env"
run_upd --source "$SRC"; rc=$?
check "with cluster TLS the health probe is https://127.0.0.1:<port> verified against the cluster CA (rc=$rc)" \
    grep -qF -- "--cacert $TMP/ca.crt https://127.0.0.1:5099/api/health" "$T_CURL"

echo "── INS-08: strict offline makes no network call ──"
fresh_install; make_tree "$SRC" "2.1.0"
echo "EXSIEM_NETWORK_OFFLINE=true" >> "$INSTALL/.env"
run_upd; rc=$?
check "without --source it refuses instead of cloning (rc=$rc)" bash -c '[[ "$1" -ne 0 ]] && [[ ! -s "$2" ]]' _ "$rc" "$T_GIT"
run_upd --source "$SRC"; rc=$?
check "with --source: npm ci --offline, no registry fallback (rc=$rc)" \
    bash -c 'grep -qx "ci --offline" "$1" && ! grep -q "^install" "$1"' _ "$T_NPM"
check "…and no apt-get or agent build" bash -c '! grep -q "agent:exe" "$1" && grep -q "Strict offline: not building" "$2"' _ "$T_NPM" "$TMP/run.log"

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Update/rollback lifecycle: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[[ $FAIL -eq 0 ]] || exit 1
