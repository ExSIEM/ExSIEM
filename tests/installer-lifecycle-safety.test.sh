# ExSIEM — release regression test.
# shellcheck shell=bash disable=SC2034
# Behavioural gate for install.sh lifecycle safety (Assessment 110 installation
# findings). The REAL functions are lifted out of install.sh (brace-matched,
# byte for byte) and driven with stub commands on PATH and temporary roots —
# no systemd, Docker, PostgreSQL or root changes to this host.
#
# Usage: bash tests/installer-lifecycle-safety.test.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$ROOT/install.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }
check() { local d="$1"; shift; if "$@"; then ok "$d"; else no "$d"; fi; }

extract() { sed -n "/^$1() {/,/^}/p" "$INSTALLER"; }
lib() {  # lib <file> fn...  — write the named real functions into <file>
    local out="$1"; shift
    {
        echo 'print_status(){ echo "[INFO] $*"; }; print_success(){ echo "[OK] $*"; }'
        echo 'print_warning(){ echo "[WARN] $*"; }; print_error(){ echo "[ERROR] $*" >&2; }; print_step(){ :; }'
        local f; for f in "$@"; do
            extract "$f" | grep -q . || { echo "MISSING_FUNCTION $f"; }
            extract "$f"
        done
    } > "$out"
}
BIN="$TMP/bin"; mkdir -p "$BIN"
stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$BIN/$1"; chmod +x "$BIN/$1"; }

# ── INS-24: the service account must be dedicated ────────────────────────────
echo "── INS-24: root, shared and human accounts are refused as the service user ──"
lib "$TMP/acct.sh" _is_protected_account_name _uid_min service_account_acceptable
check "service_account_acceptable() was lifted from install.sh" bash -c '! grep -q MISSING_FUNCTION "$1"' _ "$TMP/acct.sh"
stub getent 'case "$2" in
  root)   echo "root:x:0:0:root:/root:/bin/bash" ;;
  toor)   echo "toor:x:0:0::/root:/bin/bash" ;;
  alice)  echo "alice:x:1000:1000::/home/alice:/bin/bash" ;;
  shared) echo "shared:x:120:120::/srv/shared:/usr/sbin/nologin" ;;
  exsiem) echo "exsiem:x:998:998::/opt/exsiem:/bin/bash" ;;
  *) exit 2 ;;
esac'
acct() { PATH="$BIN:$PATH" bash -c "source '$TMP/acct.sh'; INSTALL_DIR=/opt/exsiem; service_account_acceptable '$1'" >/dev/null 2>&1; }
for u in root toor alice shared postgres www-data nobody; do
    if acct "$u"; then no "should refuse '$u'"; else ok "refuses '$u'"; fi
done
check "accepts a new account name (it will be created)" acct newsvc
check "accepts the existing dedicated account (system UID, home = INSTALL_DIR)" acct exsiem
check "create_system_user refuses through service_account_acceptable" \
    bash -c 'sed -n "/^create_system_user() {/,/^}/p" "$1" | grep -q "service_account_acceptable"' _ "$INSTALLER"
rm -f "$BIN/getent"

# ── INS-30: what install_nodejs creates is recorded for uninstall ───────────
echo "── INS-30: node links install.sh creates are recorded (and only those) ──"
lib "$TMP/node.sh" _record_node_artifact _link_node_bin
nd="$TMP/node"; mkdir -p "$nd/opt/node22/bin" "$nd/bin" "$nd/etc"
touch "$nd/opt/node22/bin/node" "$nd/opt/node22/bin/npm"
ln -s "$nd/opt/node22/bin/npm" "$nd/bin/npm"            # the operator's identical link
bash -c "source '$TMP/node.sh'; NODE_ARTIFACTS_MARKER='$nd/etc/installer-node-artifacts'
    _link_node_bin '$nd/opt/node22/bin/node' '$nd/bin/node'
    _link_node_bin '$nd/opt/node22/bin/npm'  '$nd/bin/npm'" >/dev/null 2>&1
check "a link it created is recorded with its target" grep -qxF "link $nd/bin/node $nd/opt/node22/bin/node" "$nd/etc/installer-node-artifacts"
check "a link that already resolved there is not claimed" bash -c '! grep -q "bin/npm" "$1"' _ "$nd/etc/installer-node-artifacts"
check "the /opt/node22 extraction is recorded only when this run created it" \
    bash -c 'grep -q "_node22_was_there\" == false \]\] && _record_node_artifact \"dir /opt/node22\"" "$1"' _ "$INSTALLER"
check "install.sh and uninstall.sh name the same record" \
    bash -c 'grep -q "installer-node-artifacts" "$1" && grep -q "installer-node-artifacts" "$2"' _ "$INSTALLER" "$ROOT/uninstall.sh"

# ── INS-18 / INS-19 / INS-20: backups the service and cron can actually make ──
echo "── INS-18/19/20: nightly backup reaches the configured database; executors present ──"
check "INS-18: the service sandbox can write the runtime backup dir (\${INSTALL_DIR}-backups)" \
    grep -qF 'ReadWritePaths=${INSTALL_DIR} ${INSTALL_DIR%/}-backups /var/log/exsiem' "$INSTALLER"
check "INS-20: cron and logrotate are base tools the preflight installs" \
    bash -c 'grep -q "\"cron:cron\"" "$1" && grep -q "\"logrotate:logrotate\"" "$1"' _ "$INSTALLER"
check "INS-20: setup_backup enables the cron service" \
    bash -c 'sed -n "/^setup_backup() {/,/^}/p" "$1" | grep -q "systemctl enable --now cron"' _ "$INSTALLER"
bk="$TMP/bk"; mkdir -p "$bk/opt/exsiem" "$bk/state"
printf 'DATABASE_URL=postgresql://siem:p%%40ss@db.example:6543/siemdb?sslmode=require\n' > "$bk/opt/exsiem/.env"
lib "$TMP/bk.sh" setup_backup _has_systemd
( source "$TMP/bk.sh"; _has_systemd() { return 1; }
  INSTALL_DIR="$bk/opt/exsiem"; DB_NAME=siemdb; DB_USER=siem; SERVICE_USER=nobody; UPDATE_STATE_DIR="$bk/state"
  mkdir() { command mkdir "$@"; }; chown() { :; }
  sed -e 's#/etc/cron.d/exsiem-backup#'"$bk"'/cron#' <(declare -f setup_backup) > "$TMP/sb.sh"; source "$TMP/sb.sh"
  setup_backup ) >/dev/null 2>&1
stub pg_dump 'echo "host=$PGHOST port=$PGPORT user=$PGUSER db=$PGDATABASE pw=$PGPASSWORD" > "'"$bk"'/pgd"; printf -- "-- dump\n-- PostgreSQL database dump complete\n"'
PATH="$BIN:$PATH" bash "$bk/opt/exsiem-backup/backup.sh" >/dev/null 2>&1; rc=$?
check "INS-19: backup.sh dumped db.example:6543 as siem, password decoded, via environment (rc=$rc)" \
    grep -qx "host=db.example port=6543 user=siem db=siemdb pw=p@ss" "$bk/pgd"
stub pg_dump 'echo "-- truncated"'
PATH="$BIN:$PATH" bash "$bk/opt/exsiem-backup/backup.sh" >/dev/null 2>&1; rc=$?
check "INS-19: an incomplete dump fails the backup (rc=$rc)" test "$rc" -ne 0
rm -f "$BIN/pg_dump"

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Installer lifecycle safety: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[[ $FAIL -eq 0 ]] || exit 1
