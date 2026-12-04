# ExSIEM — release regression test.
# shellcheck shell=bash disable=SC2034,SC2016
# SC2016: the single-quoted '$…' strings are literal install.sh source the checks grep for, never meant to expand.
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
            [[ -n "$(extract "$f")" ]] || echo "# MISSING_FUNCTION $f"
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

# ── INS-09: an unavailable Timescale channel reaches the fallback under set -e ──
echo "── INS-09: Timescale channel failure does not abort the installer ──"
lib "$TMP/tsdb.sh" install_timescaledb _tsdb_previous_lts
stub wget 'while [[ $# -gt 0 ]]; do [[ "$1" == -O ]] && { echo key > "$2"; shift; }; shift; done; exit 0'
stub gpg 'while [[ $# -gt 0 ]]; do [[ "$1" == -o ]] && { echo k > "$2"; shift; }; shift; done; exit 0'
stub apt-get 'exit 0'
out=$(PATH="$BIN:$PATH" EXSIEM_TSDB_KEYRING="$TMP/tsdb.gpg" EXSIEM_TSDB_LIST="$TMP/tsdb.list" EXSIEM_TMPDIR="$TMP" bash -c '
    set -euo pipefail
    source "$1"; log(){ echo "$*"; }; _pg_major(){ echo 16; }; _ubuntu_codename(){ echo questing; }
    _tsdb_try_channel(){ return 2; }
    install_timescaledb; echo FALLBACK_REACHED' _ "$TMP/tsdb.sh" 2>&1); rc=$?
check "an unpublished channel (return 2) falls through to the 'continue without TimescaleDB' path (rc=$rc)" grep -q FALLBACK_REACHED <<< "$out"
rm -f "$BIN/wget" "$BIN/gpg" "$BIN/apt-get"

# ── INS-05 / INS-06 / INS-07: a reinstall keeps what the previous .env said ──
echo "── INS-05/06/07: reinstall preserves auth, key files and the offline policy ──"
lib "$TMP/env.sh" create_env_config merge_previous_env beats_env_block beats_enabled_value _urlencode
envrun() {  # $1 = mode, rest = extra assignments; previous .env at $TMP/e/opt/.env
    PATH="$BIN:$PATH" bash -c '
        source "$1"; shift; mint_vapid_keys(){ :; }; chown(){ :; }
        INSTALL_DIR="'"$TMP"'/e/opt"; EXSIEM_TMPDIR="'"$TMP"'"; SERVICE_USER=nobody; APP_PORT=5000; DB_USER=u; DB_NAME=d; DB_HOST=localhost; DB_PORT=5432
        DB_PASSWORD=abc; DEPLOY_MODE="$1"; shift; OFFLINE_MODE=false; NETWORK_OFFLINE=false; PHONE_HOME_EXPLICIT=false
        ENABLE_BEATS=false; TLS_CERT_PATH=""; TLS_KEY_PATH=""; CLUSTER_TLS=""; MANAGER_IP=10.0.0.1; MANAGER_PORT=5000
        NODE_NAME=n1; CLUSTER_KEY=ck; ENROLLMENT_TOKEN=""; DB_LOCATION=1; DB_HOST_REMOTE=""; DB_PORT_REMOTE=5432
        AI_ENDPOINTS=""; INGEST_NODE_IPS=""; for a; do eval "$a"; done
        create_env_config' _ "$TMP/env.sh" "$@" >/dev/null 2>&1
}
mkdir -p "$TMP/e/opt"
for mode in standalone manager ingest; do
    cat > "$TMP/e/opt/.env" <<'ENV'
SESSION_SECRET=s
FIELD_ENCRYPTION_KEY=f
BEATS_ENABLED=true
BEATS_SHARED_TOKEN=tok-123
SYSLOG_REQUIRE_SOURCE_MATCH=true
EXSIEM_CLUSTER_TLS_REQUIRE=true
EXSIEM_COLD_MASTER_KEY=
EXSIEM_COLD_MASTER_KEY_FILE=/etc/exsiem/cold-master.key
EXSIEM_COLD_MASTER_KEY_RING_FILE=/etc/exsiem/cold-ring.json
EXSIEM_OFFLINE=true
VAPID_PUBLIC_KEY=p
VAPID_PRIVATE_KEY=q
ENV
    envrun "$mode"
    e="$TMP/e/opt/.env"
    check "$mode: Beats stays on WITH its token and source restriction" \
        bash -c 'grep -qx BEATS_ENABLED=true "$1" && grep -qx BEATS_SHARED_TOKEN=tok-123 "$1" && grep -qx SYSLOG_REQUIRE_SOURCE_MATCH=true "$1" && grep -qx EXSIEM_CLUSTER_TLS_REQUIRE=true "$1"' _ "$e"
    check "$mode: the file-managed cold key and its retired ring survive, and no inline key is minted" \
        bash -c 'grep -qx EXSIEM_COLD_MASTER_KEY_FILE=/etc/exsiem/cold-master.key "$1" && grep -qx EXSIEM_COLD_MASTER_KEY_RING_FILE=/etc/exsiem/cold-ring.json "$1" && ! grep -qE "^EXSIEM_COLD_MASTER_KEY=.+" "$1"' _ "$e"
    check "$mode: EXSIEM_OFFLINE=true is kept" bash -c '[[ "$(grep -E "^EXSIEM_OFFLINE=" "$1" | tail -1)" == EXSIEM_OFFLINE=true ]]' _ "$e"
done
printf 'SESSION_SECRET=s\nFIELD_ENCRYPTION_KEY=f\nEXSIEM_OFFLINE=true\nVAPID_PUBLIC_KEY=p\nVAPID_PRIVATE_KEY=q\n' > "$TMP/e/opt/.env"
envrun standalone PHONE_HOME_EXPLICIT=true
check "--phone-home turns it off explicitly" bash -c '[[ "$(grep -E "^EXSIEM_OFFLINE=" "$1" | tail -1)" == EXSIEM_OFFLINE=false ]]' _ "$TMP/e/opt/.env"
printf 'SESSION_SECRET=s\nFIELD_ENCRYPTION_KEY=f\nVAPID_PUBLIC_KEY=p\nVAPID_PRIVATE_KEY=q\n' > "$TMP/e/opt/.env"
envrun standalone NETWORK_OFFLINE=true OFFLINE_MODE=true
check "INS-08: --offline records EXSIEM_NETWORK_OFFLINE=true for the lifecycle helpers" grep -qx EXSIEM_NETWORK_OFFLINE=true "$TMP/e/opt/.env"

# ── INS-01 / INS-02: remote database and CLI mode inputs ─────────────────────
echo "── INS-01/02: remote database credentials and mode inputs are resolved up front ──"
lib "$TMP/mode.sh" resolve_mode_inputs db_is_remote _previous_remote_db_password _can_prompt _ask_secret setup_remote_database _urlencode select_deployment_mode
moderun() { PATH="$BIN:$PATH" bash -c 'source "$1"; shift
    INSTALL_DIR="'"$TMP"'/m"; SERVICE_USER=nobody; ASSUME_YES=true; DEPLOY_MODE=""; MANAGER_IP=""; MANAGER_PORT=5000; CLUSTER_KEY=""
    NODE_NAME=""; DB_HOST_REMOTE=""; DB_PORT_REMOTE=5432; DB_LOCATION=1; DB_PASSWORD_FILE=""; DB_PASSWORD_REMOTE=""; DB_USER=u; DB_NAME=d
    CLUSTER_TLS=""; CLUSTER_CA_SRC=""; CLUSTER_NODE_CERT_SRC=""; CLUSTER_NODE_KEY_SRC=""; ENROLLMENT_TOKEN=""; ALLOWED_DB_CLIENTS=""
    EXSIEM_TMPDIR="'"$TMP"'"; chown(){ :; }
    for a; do eval "$a"; done' _ "$TMP/mode.sh" "$@" 2>&1; }
mkdir -p "$TMP/m"; printf 'S3cr:et@x\n' > "$TMP/pw"
out=$(moderun 'DEPLOY_MODE=manager; DB_HOST_REMOTE=db.lan' 'select_deployment_mode >/dev/null; resolve_mode_inputs; db_is_remote && echo REMOTE' 'echo "pw=$DB_PASSWORD_REMOTE"' < /dev/null); 
check "manager --db-host is a remote database, and without a password it stops before changing anything" \
    bash -c '! grep -q "pw=" <<< "$1" && grep -q "needs its password" <<< "$1"' _ "$out"
out=$(moderun 'DEPLOY_MODE=manager; DB_HOST_REMOTE=db.lan; DB_PASSWORD_FILE='"$TMP/pw" 'select_deployment_mode >/dev/null; resolve_mode_inputs; db_is_remote && echo REMOTE; echo "pw=$DB_PASSWORD_REMOTE"')
check "…with --db-password-file it is remote and the password is read from the file" bash -c 'grep -q REMOTE <<< "$1" && grep -qxF "pw=S3cr:et@x" <<< "$1"' _ "$out"
printf 'DATABASE_URL=postgresql://u:%s@db.lan:5432/d\n' "$(PATH="$BIN:$PATH" bash -c 'source "$1"; _urlencode "S3cr:et@x"' _ "$TMP/mode.sh")" > "$TMP/m/.env"
out=$(moderun 'DEPLOY_MODE=ingest; MANAGER_IP=db.lan; CLUSTER_KEY=k' 'select_deployment_mode >/dev/null; resolve_mode_inputs; echo "pw=$DB_PASSWORD_REMOTE host=$DB_HOST_REMOTE"')
check "a re-run reuses the previous .env's password for the same remote host (decoded)" grep -qxF "pw=S3cr:et@x host=db.lan" <<< "$out"
stub psql 'echo "host=$2 port=$4 user=$6 db=$8 pw=$PGPASSWORD" > "'"$TMP"'/psql.log"; echo 1'
moderun 'DEPLOY_MODE=ingest; DB_HOST_REMOTE=db.lan; DB_PORT_REMOTE=6543; DB_PASSWORD_REMOTE="S3cr:et@x"' 'setup_remote_database >/dev/null' >/dev/null
check "setup_remote_database smoke-tests the exact remote host/port/user/password" grep -qxF "host=db.lan port=6543 user=u db=d pw=S3cr:et@x" "$TMP/psql.log"
check "…and writes a .pgpass for that host with ':' escaped" grep -qxF 'db.lan:6543:d:u:S3cr\:et@x' "$TMP/m/.pgpass"
stub psql 'echo "FATAL: password authentication failed" >&2; exit 2'
out=$(moderun 'DEPLOY_MODE=ingest; DB_HOST_REMOTE=db.lan; DB_PASSWORD_REMOTE=bad' 'setup_remote_database; echo CONTINUED')
check "a rejected remote password stops the install" bash -c '! grep -q CONTINUED <<< "$1" && grep -q "Cannot connect" <<< "$1"' _ "$out"
rm -f "$BIN/psql"
out=$(moderun 'DEPLOY_MODE=ingest; MANAGER_IP=m; CLUSTER_KEY=k; EXSIEM_DB_PASSWORD=x; CLUSTER_TLS=yes; CLUSTER_CA_SRC=/nonexistent' 'resolve_mode_inputs; echo CONTINUED')
check "ingest --cluster-tls without the CA/cert/key files is refused" bash -c '! grep -q CONTINUED <<< "$1" && grep -q "needs --cluster-ca" <<< "$1"' _ "$out"
touch "$TMP/ca" "$TMP/crt" "$TMP/key"
out=$(moderun 'DEPLOY_MODE=ingest; MANAGER_IP=m; CLUSTER_KEY=k; EXSIEM_DB_PASSWORD=x; CLUSTER_TLS=yes; CLUSTER_CA_SRC='"$TMP/ca"'; CLUSTER_NODE_CERT_SRC='"$TMP/crt"'; CLUSTER_NODE_KEY_SRC='"$TMP/key" 'resolve_mode_inputs; echo CONTINUED')
check "…and accepted with all three" grep -q CONTINUED <<< "$out"
check "the CLI accepts every mode-specific input" bash -c 'for f in --db-port --db-password-file --enrollment-token --cluster-tls --cluster-ca --cluster-cert --cluster-client-key --ingest-node-ips --allowed-db-clients --phone-home; do grep -q -- "            $f)" "$1" || { echo "missing $f"; exit 1; }; done' _ "$INSTALLER"
check "main skips local PostgreSQL provisioning and tuning for a remote database" \
    bash -c 'm=$(sed -n "/^main() {/,/^}/p" "$1"); grep -q "install_postgresql_client" <<< "$m" && grep -q "db_is_remote || tune_postgresql" <<< "$m" && grep -q "setup_remote_database" <<< "$m"' _ "$INSTALLER"
check "the DATABASE_URL password is percent-encoded" test "$(PATH="$BIN:$PATH" bash -c 'source "$1"; _urlencode "a:b@c/d%"' _ "$TMP/mode.sh")" = "a%3Ab%40c%2Fd%25"

# ── INS-10 / INS-11: root runs only administrator-controlled copies ──────────
echo "── INS-10/11: pg-tune.sh and the validator come from an administrator-controlled tree ──"
# These runs stage and EXECUTE a pg-tune.sh. Only the fake ones this test writes
# may ever run — a resolution bug that reached the repository's real
# scripts/pg-tune.sh once retuned and restarted the PostgreSQL of the machine
# running the test. So every run gets a scratch HOME and start directory
# (INVOKE_DIR), and stubs for everything the real script would touch: `find`
# (how it locates postgresql.conf — empty, so it stops before writing), the
# service managers and psql/sudo. Each stub records its call in sys.log.
SAFE="$TMP/safe"; mkdir -p "$SAFE/home" "$SAFE/cwd" "$SAFE/no-pgdata"
for t in find systemctl service pg_ctlcluster pg_lsclusters pg_ctl psql sudo; do
    printf '#!/bin/sh\necho "STUB %s $*" >> "%s/sys.log"\nexit 1\n' "$t" "$SAFE" > "$BIN/$t"; chmod +x "$BIN/$t"
done
SAFE_ENV=(env HOME="$SAFE/home" INVOKE_DIR="$SAFE/cwd" EXSIEM_PG_DATA_DIR="$SAFE/no-pgdata" PATH="$BIN:$PATH")
cp "$ROOT/scripts/pg-tune.sh" "$SAFE/real-pg-tune.sh"
out=$(cd "$SAFE/cwd" && "${SAFE_ENV[@]}" bash "$SAFE/real-pg-tune.sh" 2>&1); rc=$?
check "safety net: the real pg-tune.sh, run under these stubs, stops at the find stub and writes nothing" \
    bash -c '[[ $1 -ne 0 ]] && grep -q "postgresql.conf not found" <<< "$2" && grep -q "^STUB find /etc/postgresql" "$3/sys.log"' _ "$rc" "$out" "$SAFE"
rm -f "$SAFE/sys.log"
lib "$TMP/trust.sh" stage_trusted_root_scripts _path_admin_controlled _group_is_private resolve_source_root is_exsiem_source tune_postgresql
mk_src() { mkdir -p "$1/scripts" "$1/tools"; echo '{"name": "exsiem"}' > "$1/package.json"
    printf '#!/bin/bash\necho TUNED-FROM-%s\n' "$2" > "$1/scripts/pg-tune.sh"; printf '#!/bin/bash\necho ok\n' > "$1/tools/validate-install.sh"; chmod -R go-w "$1"; }
mk_src "$TMP/admin-src" admin
out=$("${SAFE_ENV[@]}" bash -c 'source "$1"; INSTALL_DIR="$2/opt/exsiem"; SERVICE_USER=nobody-x; EXSIEM_TMPDIR="$2"; SCRIPT_DIR="$3"; cd /
    stage_trusted_root_scripts; tune_postgresql' _ "$TMP/trust.sh" "$TMP" "$TMP/admin-src" 2>&1)
check "an administrator's checkout is staged and its pg-tune.sh copy runs" grep -q TUNED-FROM-admin <<< "$out"
mkdir -p "$TMP/opt/exsiem"; mk_src "$TMP/opt/exsiem" installtree
out=$("${SAFE_ENV[@]}" bash -c 'source "$1"; INSTALL_DIR="$2/opt/exsiem"; SERVICE_USER=nobody-x; EXSIEM_TMPDIR="$2/t2"; mkdir -p "$EXSIEM_TMPDIR"; SCRIPT_DIR="$2/opt/exsiem"; cd /
    stage_trusted_root_scripts; tune_postgresql' _ "$TMP/trust.sh" "$TMP" 2>&1)
check "an installer run from inside INSTALL_DIR never runs that tree's pg-tune.sh as root" bash -c '! grep -q TUNED-FROM <<< "$1"' _ "$out"
mk_src "$TMP/loose-src" loose; chmod o+w "$TMP/loose-src/scripts"
out=$("${SAFE_ENV[@]}" bash -c 'source "$1"; INSTALL_DIR="$2/opt/exsiem"; SERVICE_USER=nobody-x; EXSIEM_TMPDIR="$2/t3"; mkdir -p "$EXSIEM_TMPDIR"; SCRIPT_DIR="$2/loose-src"; cd /
    stage_trusted_root_scripts; tune_postgresql' _ "$TMP/trust.sh" "$TMP" 2>&1)
check "a script in a world-writable directory is not staged" bash -c '! grep -q TUNED-FROM <<< "$1"' _ "$out"
# A checkout made with the usual umask of 002 — what `git clone` in a home
# directory produces on Ubuntu and RHEL — is group-writable by its owner's own
# group. That is still the administrator's tree. getent is stubbed so the
# outcome is this test's, not this machine's accounts'.
_me_uid=$(id -u); _me_gid=$(stat -c %g "$TMP")
not_tuned()   { ! grep -q TUNED-FROM <<< "$1"; }
not_warned()  { ! grep -q "Not staging" <<< "$1"; }
refused_out() { not_tuned "$1" && grep -q "Not staging" <<< "$1"; }
trust_run() {  # $1 = source dir, $2 = scratch name → output of staging + tuning
    # shellcheck disable=SC2016  # the script is for the child bash to expand
    "${SAFE_ENV[@]}" bash -c 'source "$1"; INSTALL_DIR="$2/opt/exsiem"; SERVICE_USER=nobody-x; EXSIEM_TMPDIR="$2/$4"; mkdir -p "$EXSIEM_TMPDIR"; SCRIPT_DIR="$3"; cd /
        stage_trusted_root_scripts; tune_postgresql' _ "$TMP/trust.sh" "$TMP" "$1" "$2" 2>&1
}
fake_getent() {  # $1 = extra passwd line or "", $2 = member list of the group
    { echo "me:x:$_me_uid:$_me_gid::/home/me:/bin/bash"; echo "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin"; [[ -n "$1" ]] && echo "$1"; } > "$TMP/passwd.fake"
    echo "me:x:$_me_gid:$2" > "$TMP/group.fake"
    cat > "$BIN/getent" <<GETENT
#!/bin/bash
case "\$1" in
  passwd) if [[ -n "\${2:-}" ]]; then awk -F: -v u="\$2" '\$3 == u' "$TMP/passwd.fake" | grep .; else cat "$TMP/passwd.fake"; fi ;;
  group)  awk -F: -v g="\$2" '\$3 == g' "$TMP/group.fake" ;;
esac
GETENT
    chmod +x "$BIN/getent"
}
mk_src "$TMP/umask002-src" umask002; chmod -R g+w "$TMP/umask002-src"; chmod g+w "$TMP"
fake_getent "" ""
out=$(trust_run "$TMP/umask002-src" t4)
check "a checkout made with umask 002 (group-writable by the own group of its owner) IS staged — tuning runs" grep -q TUNED-FROM-umask002 <<< "$out"
check "…with no Not-staging warning" not_warned "$out"
fake_getent "" "me"
out=$(trust_run "$TMP/umask002-src" t5)
check "…also when the group lists its owner as its one member" grep -q TUNED-FROM-umask002 <<< "$out"
fake_getent "" "mallory"
out=$(trust_run "$TMP/umask002-src" t6)
check "the same tree is NOT staged when its group has another member" refused_out "$out"
fake_getent "mallory:x:4242:$_me_gid::/home/mallory:/bin/bash" ""
out=$(trust_run "$TMP/umask002-src" t7)
check "…nor when another account has that group as its primary group" not_tuned "$out"
rm -f "$BIN/getent"; chmod g-w "$TMP"
check "no INS-10/11 run reached a real script (every stub call log is empty)" test ! -s "$SAFE/sys.log"

# The piped install (`curl … | sudo bash`): no source tree on disk. It used to
# clone main straight into $INSTALL_DIR after PostgreSQL was tuned, so it ran
# untuned and unverified. It now clones main first, into a root-owned directory,
# and stages from that clone under the same checks. git is stubbed: a "clone"
# writes an ExSIEM tree at its target (GIT_STUB_LOOSE makes it world-writable).
echo "── the piped install stages pg-tune.sh and the validator from its own clone of main ──"
lib "$TMP/piped.sh" fetch_source_early stage_trusted_root_scripts _path_admin_controlled _group_is_private resolve_source_root is_exsiem_source tune_postgresql
check "fetch_source_early() was lifted from install.sh" bash -c '! grep -q MISSING_FUNCTION "$1"' _ "$TMP/piped.sh"
cat > "$BIN/git" <<GITSTUB
#!/bin/bash
echo "git \$*" >> "$TMP/git.log"
t="\${@: -1}"
mkdir -p "\$t/scripts" "\$t/tools" "\$t/server"
echo '{"name": "exsiem"}' > "\$t/package.json"
printf '#!/bin/bash\necho TUNED-FROM-github\n' > "\$t/scripts/pg-tune.sh"
printf '#!/bin/bash\necho ok\n' > "\$t/tools/validate-install.sh"
[[ -n "\${GIT_STUB_LOOSE:-}" ]] && chmod o+w "\$t/scripts"
exit 0
GITSTUB
chmod +x "$BIN/git"
mkdir -p "$TMP/piped-cwd"
piped_run() {  # $1 = scratch name, $2 = extra shell before staging, $3 = SCRIPT_DIR → output
    rm -f "$TMP/git.log"
    # shellcheck disable=SC2016  # the script is for the child bash to expand
    "${SAFE_ENV[@]}" INVOKE_DIR="$TMP/piped-cwd" bash -c 'source "$1"; umask 077; INSTALL_DIR="$2/opt/exsiem-piped"; SERVICE_USER=nobody-x; EXSIEM_TMPDIR="$2/$3"; mkdir -p "$EXSIEM_TMPDIR"; chmod 700 "$EXSIEM_TMPDIR"
        GITHUB_REPO=https://github.com/ExSIEM/ExSIEM.git; SCRIPT_DIR="$5"; cd "$2/piped-cwd"
        # Only ever trees this test made: a real pg-tune.sh found by accident would
        # retune and restart this host'"'"'s PostgreSQL.
        _r=$(resolve_source_root || true); [[ -z "$_r" || "$_r" == "$2"/* ]] || { echo "UNSAFE: would stage from $_r"; exit 1; }
        '"$2"'
        stage_trusted_root_scripts; tune_postgresql; echo "FETCHED=$FETCHED_SRC"; ls "$TRUSTED_SCRIPT_DIR"' _ "$TMP/piped.sh" "$TMP" "$1" "" "${3:-$TMP/piped-cwd}" 2>&1
}
out=$(piped_run p1 "")
check "piped: main is cloned once, from the repository, with hooks and repository config off" \
    bash -c 'grep -c "clone --depth 1 https://github.com/ExSIEM/ExSIEM.git" "$1" | grep -qx 1 && grep -q "core.hooksPath=/dev/null" "$1"' _ "$TMP/git.log"
check "piped: the clone's pg-tune.sh is staged and run (PostgreSQL is tuned)" grep -q TUNED-FROM-github <<< "$out"
check "…and it was the test's stub that ran — no real script touched find/systemctl/psql/sudo" test ! -s "$SAFE/sys.log"
check "piped: the clone's validate-install.sh is staged for the closing self-check" grep -qx validate-install.sh <<< "$out"
check "piped: the clone is kept under the root-only scratch directory for setup_application (FETCHED_SRC)" \
    grep -q "^FETCHED=$TMP/p1/fetched-source/repo$" <<< "$out"
out=$(piped_run p2 "GIT_STUB_LOOSE=1; export GIT_STUB_LOOSE;")
check "piped: the clone gets no exemption — a world-writable scripts/ in it is NOT staged" refused_out "$out"
out=$(piped_run p3 "NETWORK_OFFLINE=true;")
check "piped under --offline: no clone is attempted and nothing is staged" \
    bash -c '[[ ! -s "$1" ]] && ! grep -q TUNED-FROM <<< "$2"' _ "$TMP/git.log" "$out"
mkdir -p "$TMP/opt/exsiem-piped"; mk_src "$TMP/opt/exsiem-piped" installtree
out=$(piped_run p4 "" "$TMP/opt/exsiem-piped")
check "a re-run from inside INSTALL_DIR stages from a fresh clone, never from the service account's tree" \
    bash -c 'grep -q TUNED-FROM-github <<< "$1" && ! grep -q TUNED-FROM-installtree <<< "$1"' _ "$out"
rm -f "$BIN/git"
check "setup_application installs that clone (both network branches) instead of cloning again" \
    bash -c '[[ $(sed -n "/^setup_application() {/,/^}/p" "$1" | grep -c "if \[\[ -n \"\$FETCHED_SRC\" && -d \"\$FETCHED_SRC\" \]\]; then") -eq 2 ]]' _ "$INSTALLER"
check "main stages the root-run scripts before PostgreSQL is tuned" \
    bash -c 'm=$(sed -n "/^main() {/,/^}/p" "$1"); a=$(grep -n "^    stage_trusted_root_scripts" <<< "$m" | cut -d: -f1); b=$(grep -n "tune_postgresql$" <<< "$m" | head -1 | cut -d: -f1); [[ -n "$a" && -n "$b" && $a -lt $b ]]' _ "$INSTALLER"
check "a skipped self-check is said, not silent" \
    bash -c 'sed -n "/^display_summary() {/,/^}/p" "$1" | grep -q "print_warning \"Install self-verification skipped"' _ "$INSTALLER"
check "display_summary runs the staged validator, not \$INSTALL_DIR/tools/validate-install.sh" \
    bash -c 'd=$(sed -n "/^display_summary() {/,/^}/p" "$1"); grep -q "bash \"\$TRUSTED_SCRIPT_DIR/validate-install.sh\" --fix" <<< "$d" && ! grep -q "bash \"\$INSTALL_DIR/tools/validate-install.sh\"" <<< "$d"' _ "$INSTALLER"

# ── INS-03: protocol-aware backend ───────────────────────────────────────────
echo "── INS-03: probes and the nginx upstream speak the backend's scheme ──"
lib "$TMP/scheme.sh" _env_value backend_scheme backend_health_ok
mkdir -p "$TMP/s"; echo ca > "$TMP/s/ca.crt"
printf 'EXSIEM_CLUSTER_TLS_CERT=/x/manager.crt\nEXSIEM_CLUSTER_CA=%s\n' "$TMP/s/ca.crt" > "$TMP/s/.env"
stub curl 'echo "$*" > "'"$TMP"'/curl.log"'
PATH="$BIN:$PATH" bash -c 'source "$1"; INSTALL_DIR="$2/s"; APP_PORT=5000; backend_health_ok' _ "$TMP/scheme.sh" "$TMP"
check "with cluster TLS the health probe is https and verified against the cluster CA" grep -qF -- "--cacert $TMP/s/ca.crt https://127.0.0.1:5000/api/health" "$TMP/curl.log"
rm -f "$BIN/curl"
check "every nginx proxy_pass follows the backend scheme, with upstream TLS verification" \
    bash -c '[[ $(grep -c "proxy_pass .*\${_backend_scheme}://exsiem_backend;\${_proxy_tls}" "$1") -eq 3 && $(grep -c "proxy_pass .*http://exsiem_backend" "$1") -eq 0 ]] && grep -q "proxy_ssl_verify              on;" "$1"' _ "$INSTALLER"
check "no installer probe assumes http:// on the app port" bash -c '! grep -nE "curl [^|]*http://127\.0\.0\.1:\\\$\{APP_PORT\}/api/health" "$1"' _ "$INSTALLER"

# ── INS-08: offline install makes no package or clone call ───────────────────
echo "── INS-08: --offline install ──"
lib "$TMP/ngx.sh" install_nginx
stub apt-get 'echo APT "$*" >> "'"$TMP"'/apt.log"'
out=$(PATH="$BIN:/usr/bin:/bin" bash -c 'source "$1"; _apt_install_or_die(){ echo "APT_INSTALL_REQUEST:$*"; }; command(){ [[ "$1" == -v && "$2" == nginx ]] && return 1; builtin command "$@"; }
    NETWORK_OFFLINE=true; install_nginx; echo CONTINUED' _ "$TMP/ngx.sh" 2>&1)
check "install_nginx under --offline requests no package and stops when nginx is absent" \
    bash -c '! grep -q APT_INSTALL_REQUEST <<< "$1" && ! grep -q CONTINUED <<< "$1"' _ "$out"
rm -f "$BIN/apt-get"
check "setup_application refuses to clone under --offline" \
    bash -c 'sed -n "/^setup_application() {/,/^}/p" "$1" | grep -q "Offline mode: no local ExSIEM source tree was found, and --offline forbids cloning"' _ "$INSTALLER"
check "--offline with --pull is refused" grep -q -- '--offline and --pull contradict each other' "$INSTALLER"

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Installer lifecycle safety: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[[ $FAIL -eq 0 ]] || exit 1
