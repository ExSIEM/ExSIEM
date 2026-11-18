# ExSIEM — release regression test.
# shellcheck shell=bash
# Behavioural gate for the uninstaller's teardown safety (Assessment 110:
# EXSIEM-110-R09 and INS-19/21/22/23/24/25/26/27/28/29/30/31/32).
#
# Sources uninstall.sh (main is guarded) and drives its functions against
# stub commands on PATH (docker, pm2, sudo, ufw, pg_dump, getent, userdel,
# pkill, pgrep, cp, systemctl) and temporary roots. Nothing here touches the
# host's /etc, /opt, users, processes, PM2, firewall or Docker.
#
# Usage: bash tests/uninstall-teardown-safety.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNINSTALL_SH="$REPO_ROOT/uninstall.sh"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }
check() { local d="$1"; shift; if "$@"; then ok "$d"; else no "$d"; fi; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"; mkdir -p "$BIN"
stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$BIN/$1"; chmod +x "$BIN/$1"; }

# Run a snippet with uninstall.sh sourced, stubs first on PATH, logs in $WORK.
run_u() {
    local body="$1"
    PATH="$BIN:$PATH" bash -c "
        source '$UNINSTALL_SH' >/dev/null 2>&1
        LOG_DIR='$WORK/log'; UNINSTALL_LOG='$WORK/log/uninstall.log'; mkdir -p \"\$LOG_DIR\"
        $body"
}

# A docker that is up and answers from $DOCKER_FIX (one object per line:
# kind<TAB>id<TAB>name<TAB>project<TAB>workdir<TAB>configs<TAB>marker), joining
# inspect output with the separator the -f template asks for. awk, not `read`,
# splits the fixture: `read` with a TAB IFS collapses empty fields — the very
# defect INS-26 is about.
stub docker '
log="${DOCKER_LOG:-/dev/null}"; echo "$*" >> "$log"
fix="${DOCKER_FIX:-/dev/null}"
sep=$'"'"'\t'"'"'; [[ "$*" == *"x1f"* ]] && sep=$'"'"'\x1f'"'"'
rows() { awk -F"\t" -v k="$1" "\$1==k" "$fix"; }
case "$1" in
  info) exit 0 ;;
  ps) [[ "$*" == *label=* ]] && rows container | cut -f2; exit 0 ;;
  inspect) rows container | awk -F"\t" -v s="$sep" "{ print \$2 s \"/\" \$3 s \$4 s \$5 s \$6 s \$7 }" ;;
  volume) case "$2" in
      ls) [[ "$*" == *label=* ]] && rows volume | cut -f3 ;;
      inspect) rows volume | awk -F"\t" -v s="$sep" "{ print \$3 s \$3 s \$4 s \$5 s \$6 s \$7 }" ;;
      rm) exit 0 ;;
    esac ;;
  network) case "$2" in ls) [[ "$*" == *label=* ]] && rows network | cut -f2 ;; *) exit 0 ;; esac ;;
esac
exit 0'

echo "── R09 / INS-27: verification survives a Docker host with nothing of ours ──"
: > "$WORK/empty.fix"
out=$(DOCKER_FIX="$WORK/empty.fix" run_u '
    INSTALL_DIR="'"$WORK"'/opt/exsiem"; KEEP_DATA=true; SERVICE_USER=nobody-exsiem-test
    verify_removal
    echo "REACHED_END issues=$VERIFY_ISSUES"' 2>&1); rc=$?
check "verify_removal runs to the end with Docker present and no ExSIEM objects (rc=$rc)" \
    grep -q "REACHED_END issues=" <<< "$out"
# Leftovers on THIS host (say a /var/log/exsiem another test created) are counted
# too; every later count is relative to this baseline.
out0=$(DOCKER_FIX="$WORK/empty.fix" run_u '
    INSTALL_DIR="'"$WORK"'/opt/exsiem"; KEEP_DATA=false; SERVICE_USER=nobody-exsiem-test
    verify_removal >/dev/null; echo "issues=$VERIFY_ISSUES"' 2>&1)
base_nokeep=$(sed -n 's/^issues=//p' <<< "$out0")
check "…and reports the Docker rows as PASS" grep -q "PASS.*Docker containers" <<< "$out"

printf 'container\tc1\texsiem-app\tdeploy\t/x/ExSIEM/deploy\t/x/ExSIEM/deploy/docker-compose.yml\tproduction\n' > "$WORK/ours.fix"
printf 'volume\t-\tdeploy_pg\tdeploy\t\t\tproduction\n' >> "$WORK/ours.fix"
out=$(DOCKER_FIX="$WORK/ours.fix" run_u '
    INSTALL_DIR="'"$WORK"'/opt/exsiem"; KEEP_DATA=false; SERVICE_USER=nobody-exsiem-test
    verify_removal
    echo "REACHED_END issues=$VERIFY_ISSUES"' 2>&1)
check "a surviving ExSIEM container and volume are FAIL rows, and verification still completes" \
    grep -q "REACHED_END issues=$((base_nokeep + 2))" <<< "$out"

echo "── INS-22: no subject is ever interpreted as shell ──"
canary="$WORK/canary-ran"
evil="$WORK/opt/x'\$(touch $canary)'y"
mkdir -p "$evil"
out=$(DOCKER_FIX="$WORK/empty.fix" run_u '
    INSTALL_DIR='"$(printf '%q' "$evil")"'; SERVICE_USER=nobody-exsiem-test; DB_NAME="d'"'"'\$(touch '"$canary"')"; KEEP_DATA=false
    verify_removal; echo "issues=$VERIFY_ISSUES"' 2>&1)
check "a quote and \$(…) in INSTALL_DIR/DB_NAME are data: the canary was not created" test ! -e "$canary"
check "…and the directory that IS there is reported as still present" grep -q "issues=$((base_nokeep + 1))" <<< "$out"
check "verify_removal contains no eval" bash -c "! sed -n '/^verify_removal()/,/^}/p;/^check_removed()/,/^}/p' '$UNINSTALL_SH' | grep -qE '(^|[^_a-z])eval '"

echo "── INS-27: an incomplete uninstall says so and exits non-zero ──"
mkdir -p "$WORK/opt/exsiem2"
echo '{ "name": "exsiem" }' > "$WORK/opt/exsiem2/package.json"
out=$(DOCKER_FIX="$WORK/empty.fix" PATH="$BIN:$PATH" bash -c "
    source '$UNINSTALL_SH' >/dev/null 2>&1
    LOG_DIR='$WORK/log2'
    for f in create_final_backup stop_services remove_systemd_service remove_nginx_config remove_ssl_certificates \
             remove_scheduled_tasks remove_firewall_rules remove_application remove_system_user remove_database \
             remove_postgres_config remove_logs remove_dependencies remove_backups confirm_uninstall; do eval \"\$f() { :; }\"; done
    check_root() { :; }
    UNINSTALL_LOG='$WORK/log2/u.log'; setup_uninstall_logging() { mkdir -p '$WORK/log2'; : > '$WORK/log2/u.log'; }
    main --force --dir '$WORK/opt/exsiem2' --service-user nobody-exsiem-test
" 2>&1); rc=$?
check "main exits 2 when the install directory is still there (rc=$rc)" test "$rc" -eq 2
check "…the banner says INCOMPLETE, not Complete" grep -q "INCOMPLETE" <<< "$out"
check "…the summary row says STILL PRESENT for the install directory" grep -qE "Install directory:.*STILL PRESENT" <<< "$out"
check "…and it never claims ExSIEM was removed" bash -c '! grep -q "ExSIEM has been removed from this system" <<< "$1"' _ "$out"

echo "── INS-21: the destructive-path guard ──"
for d in /srv/../etc /srv/x/../../usr/local /opt/exsiem/../../etc relative/path ./opt/exsiem /opt/./exsiem /opt//exsiem /opt/exsiem/.. ; do
    check "refuses '$d'" run_u "! is_safe_install_dir '$d'"
done
ln -s /etc "$WORK/link-to-etc"
check "refuses a path whose physical target is /etc" run_u "! is_safe_install_dir '$WORK/link-to-etc'"
for d in /opt/exsiem /srv/exsiem/ /data/exsiem; do
    check "allows '$d'" run_u "is_safe_install_dir '$d'"
done
mkdir -p "$WORK/opt/notours" && echo hi > "$WORK/opt/notours/index.html"
check "a safe path that is not an ExSIEM install has no ownership evidence" run_u "! is_exsiem_install_dir '$WORK/opt/notours'"
check "an ExSIEM tree has ownership evidence" run_u "is_exsiem_install_dir '$WORK/opt/exsiem2'"
out=$(run_u 'INSTALL_DIR="'"$WORK"'/opt/notours"; remove_application 2>&1; echo "fail=$UNINSTALL_ACTION_FAILURES"' 2>&1 | grep -E "Refusing|fail=")
check "remove_application leaves a non-ExSIEM directory in place and counts the refusal" \
    bash -c '[[ -f "$1/opt/notours/index.html" ]] && grep -q "fail=1" <<< "$2"' _ "$WORK" "$out"

echo "── INS-28: a valued option without a value fails at once ──"
for opt in --db-name --db-user --service-user --dir; do
    timeout 5 bash -c "source '$UNINSTALL_SH' >/dev/null 2>&1; UNINSTALL_LOG=/dev/null; parse_uninstall_args $opt" >/dev/null 2>&1; rc=$?
    check "$opt with no value exits 1, not a hang (rc=$rc)" test "$rc" -eq 1
done
timeout 5 bash -c "source '$UNINSTALL_SH' >/dev/null 2>&1; UNINSTALL_LOG=/dev/null; parse_uninstall_args --db-name --force" >/dev/null 2>&1; rc=$?
check "--db-name followed by another option exits 1 (rc=$rc)" test "$rc" -eq 1

echo "── INS-29: process selectors match the install path literally ──"
: > "$WORK/pk.log"
stub pkill 'echo "$*" >> "'"$WORK"'/pk.log"; exit 1'
stub pgrep 'exit 1'
run_u 'INSTALL_DIR=/opt/exsiem.v2; SERVICE_USER_DEDICATED=false; kill_exsiem_processes' >/dev/null 2>&1
pats=$(grep -- '-TERM -f' "$WORK/pk.log" | sed 's/^-TERM -f //')
hit=0; while IFS= read -r p; do [[ -n "$p" ]] || continue
    grep -Eq -- "$p" <<< "node /opt/exsiemXv2/dist/index.js" && hit=1
    grep -Eq -- "$p" <<< "node /opt/exsiem.v2-old/dist/index.js" && hit=1
done <<< "$pats"
check "no pattern matches /opt/exsiemXv2 or /opt/exsiem.v2-old" test "$hit" -eq 0
check "…while the real install's process still matches" bash -c 'while IFS= read -r p; do grep -Eq -- "$p" <<< "node /opt/exsiem.v2/dist/index.js" && exit 0; done <<< "$1"; exit 1' _ "$pats"
check "no pkill -u for an account that is not the dedicated one" bash -c '! grep -q -- "-u" "$1"' _ "$WORK/pk.log"
rm -f "$BIN/pkill" "$BIN/pgrep"

echo "── INS-23: PM2 teardown deletes only ExSIEM apps ──"
: > "$WORK/pm2.log"
stub sudo 'u=""; while [[ "$1" == -* ]]; do [[ "$1" == -u ]] && { u="$2"; shift; }; shift; done; SUDO_AS="$u" exec "$@"'
stub pm2 'echo "${SUDO_AS:-?} $*" >> "'"$WORK"'/pm2.log"
if [[ "$1" == jlist ]]; then
  if [[ "$SUDO_AS" == root ]]; then
    echo "[{\"pm_id\":0,\"name\":\"billing\",\"pm2_env\":{\"pm_cwd\":\"/srv/billing\",\"pm_exec_path\":\"/srv/billing/app.js\"}},{\"pm_id\":3,\"name\":\"exsiem\",\"pm2_env\":{\"pm_cwd\":\"/opt/exsiem\",\"pm_exec_path\":\"/opt/exsiem/dist/index.js\"}},{\"pm_id\":4,\"name\":\"exsiem\",\"pm2_env\":{\"pm_cwd\":\"/opt/exsiem-other\",\"pm_exec_path\":\"/opt/exsiem-other/x.js\"}}]"
  else echo "[]"; fi
fi'
stub systemctl 'exit 0'
run_u 'INSTALL_DIR=/opt/exsiem; SERVICE_USER=exsiem; SERVICE_USER_DEDICATED=false; stop_pm2' >/dev/null 2>&1
check "root's ExSIEM app (id 3) is deleted" grep -qx "root delete 3" "$WORK/pm2.log"
check "root's unrelated app (id 0) and the look-alike /opt/exsiem-other (id 4) are not" bash -c '! grep -qE "delete (0|4|all)" "$1"' _ "$WORK/pm2.log"
check "root's PM2 is re-saved without ExSIEM, never unstartup/kill" bash -c 'grep -qx "root save --force" "$1" && ! grep -qE "^root (unstartup|kill)" "$1"' _ "$WORK/pm2.log"

echo "── INS-24: only the dedicated account is torn down ──"
stub getent 'case "$2" in
  root) echo "root:x:0:0:root:/root:/bin/bash" ;;
  alice) echo "alice:x:1000:1000::/home/alice:/bin/bash" ;;
  shared) echo "shared:x:120:120::/srv/shared:/usr/sbin/nologin" ;;
  exsiem) echo "exsiem:x:998:998::/opt/exsiem:/bin/bash" ;;
  *) exit 2 ;;
esac'
for u in root alice shared postgres; do
    check "'$u' is not a dedicated ExSIEM account" run_u "INSTALL_DIR=/opt/exsiem; SERVICE_USER=$u; ! service_user_is_dedicated"
done
check "a system account whose home is the install dir is" run_u "INSTALL_DIR=/opt/exsiem; SERVICE_USER=exsiem; service_user_is_dedicated"
: > "$WORK/ud.log"
stub userdel 'echo "userdel $*" >> "'"$WORK"'/ud.log"'
stub pkill 'echo "pkill $*" >> "'"$WORK"'/ud.log"'
stub crontab 'echo "crontab $*" >> "'"$WORK"'/ud.log"'
stub id 'exit 0'
run_u 'INSTALL_DIR=/opt/exsiem; SERVICE_USER=shared; SERVICE_USER_DEDICATED=false; remove_system_user; remove_scheduled_tasks' >/dev/null 2>&1
check "a shared account is not killed, crontab-wiped or deleted" test ! -s "$WORK/ud.log"
rm -f "$BIN/userdel" "$BIN/pkill" "$BIN/crontab" "$BIN/id" "$BIN/getent"

echo "── INS-25: --keep-data needs a verified backup of .env and every key file ──"
inst="$WORK/k/opt/exsiem"; mkdir -p "$inst" "$WORK/k/opt/exsiem-backup" "$WORK/k/keys"
chmod 700 "$WORK/k/opt/exsiem-backup"
echo "k1" > "$WORK/k/keys/cold.key"; echo "r1" > "$WORK/k/keys/ring.json"
printf 'FIELD_ENCRYPTION_KEY=abc\nEXSIEM_COLD_MASTER_KEY_FILE=%s\nEXSIEM_COLD_MASTER_KEY_RING_FILE=%s\n' "$WORK/k/keys/cold.key" "$WORK/k/keys/ring.json" > "$inst/.env"
stub pg_dump 'exit 1'
out=$(run_u 'INSTALL_DIR="'"$inst"'"; KEEP_DATA=true; KEEP_BACKUPS=true; create_final_backup; echo "FINAL=$FINAL_BACKUP_DIR"' 2>&1); rc=$?
fin=$(sed -n 's/^FINAL=//p' <<< "$out")
check "the referenced key files are copied into the final backup" \
    bash -c 'cmp -s "$1/keys$2/k/keys/cold.key" "$2/k/keys/cold.key" && cmp -s "$1/keys$2/k/keys/ring.json" "$2/k/keys/ring.json" && cmp -s "$1/config/.env" "$3/.env"' _ "$fin" "$WORK" "$inst"
stub cp 'for a; do [[ "$a" == *ring.json ]] && exit 1; done; exec /bin/cp "$@"'
out=$(run_u 'INSTALL_DIR="'"$inst"'"; KEEP_DATA=true; KEEP_BACKUPS=true; create_final_backup; echo "CONTINUED"' 2>&1); rc=$?
check "a key file that cannot be copied stops --keep-data before anything is removed (rc=$rc)" \
    bash -c '[[ "$1" -eq 1 ]] && ! grep -q CONTINUED <<< "$2" && grep -q "Nothing has been removed" <<< "$2"' _ "$rc" "$out"
rm -f "$BIN/cp"

echo "── INS-19: the final dump goes to the configured host and port ──"
stub pg_dump 'echo "host=$PGHOST port=$PGPORT user=$PGUSER db=$PGDATABASE pw=$PGPASSWORD args=$*" >> "'"$WORK"'/pgd.log"; echo "-- dump"'
: > "$WORK/pgd.log"
run_u 'DETECTED_DATABASE_URL="postgresql://app:s3cr%40t@db.internal:6543/siem?sslmode=require"; INSTALL_DIR=/opt/exsiem; _final_db_dump "'"$WORK"'/d.sql"' >/dev/null 2>&1
check "pg_dump reached db.internal:6543 as app on siem, password via environment only" \
    grep -qx "host=db.internal port=6543 user=app db=siem pw=s3cr@t args=--no-password" "$WORK/pgd.log"

echo "── INS-26: empty Compose labels do not shift the ownership marker ──"
: > "$WORK/dk.log"
printf 'volume\t-\tcustom_pgdata\tcustomproj\t\t\tproduction\n' > "$WORK/vol.fix"
DOCKER_FIX="$WORK/vol.fix" DOCKER_LOG="$WORK/dk.log" run_u 'INSTALL_DIR=/opt/exsiem; KEEP_DATA=false; INTERACTIVE=false; remove_docker_resources' >/dev/null 2>&1
check "a marked volume with no working_dir/config_files labels is recognised and removed" grep -qx "volume rm custom_pgdata" "$WORK/dk.log"

echo "── INS-30: only Node files install.sh recorded are removed ──"
nd="$WORK/n"; mkdir -p "$nd/bin" "$nd/node22/bin" "$nd/other/bin"
ln -s "$nd/node22/bin/node" "$nd/bin/node"; ln -s "$nd/other/bin/npm" "$nd/bin/npm"; ln -s "$nd/other/bin/npx" "$nd/bin/npx"
printf 'link %s %s\nlink %s %s\n' "$nd/bin/node" "$nd/node22/bin/node" "$nd/bin/npm" "$nd/node22/bin/npm" > "$nd/marker"
run_u 'NODE_ARTIFACTS_MARKER="'"$nd"'/marker"; load_node_artifacts; remove_node_artifacts' >/dev/null 2>&1
check "the recorded link that still points where install.sh pointed it is removed" test ! -L "$nd/bin/node"
check "a recorded link now pointing elsewhere, and an unrecorded link, are kept" bash -c '[[ -L "$1/bin/npm" && -L "$1/bin/npx" ]]' _ "$nd"
check "the hard-coded /opt/node* and /usr/local/bin sweep is gone" bash -c '! grep -qE "for _node_dir in /opt/node22 /opt/node20|for _sym in node npm npx" "$1"' _ "$UNINSTALL_SH"

echo "── INS-31: an inactive UFW still loses the rules install.sh opened ──"
uf="$WORK/u"; mkdir -p "$uf/etc"
printf "Nginx Full\n5514/udp\n5514/tcp\n" > "$uf/etc/installer-ufw-rules"
printf "ufw allow 'Nginx Full'\nufw allow 5514/udp\nufw allow 5514/tcp\nufw allow 22/tcp\n" > "$uf/added"
stub ufw '
case "$1" in
  status) echo "Status: inactive" ;;
  show) echo "Added user rules (see '"'"'ufw status'"'"' for running firewall):"; cat "'"$uf"'/added" ;;
  enable) echo ENABLED >> "'"$uf"'/calls" ;;
  delete) shift 2; r="$*"; [[ "$r" == *" "* ]] && r="'"'"'$r'"'"'"
          [[ -n "${UFW_FAIL:-}" && "$*" == "$UFW_FAIL" ]] && exit 1
          grep -vxF "ufw allow $r" "'"$uf"'/added" > "'"$uf"'/a.n"; mv "'"$uf"'/a.n" "'"$uf"'/added" ;;
esac'
run_u 'UFW_RULES_MARKER="'"$uf"'/etc/installer-ufw-rules"; command() { if [[ "$1" == -v && "$2" == fail2ban-client ]]; then return 1; fi; builtin command "$@"; }; remove_firewall_rules' >/dev/null 2>&1
check "the recorded rules are deleted from the persisted rule set; 22/tcp stays" \
    bash -c '[[ "$(cat "$1/added")" == "ufw allow 22/tcp" ]]' _ "$uf"
check "ufw was never enabled to do it" test ! -e "$uf/calls"
printf "ufw allow 5514/udp\n" > "$uf/added"
out=$(UFW_FAIL=5514/udp run_u 'UFW_RULES_MARKER="'"$uf"'/etc/installer-ufw-rules"; command() { if [[ "$1" == -v && "$2" == fail2ban-client ]]; then return 1; fi; builtin command "$@"; }; remove_firewall_rules >/dev/null 2>&1; echo "ok=$FIREWALL_CLEANUP_OK fail=$UNINSTALL_ACTION_FAILURES"' 2>&1)
check "a rule that will not close is a failure, and the record is kept" grep -q "ok=false fail=1" <<< "$out"

echo "── INS-32: a database node's custom identity is detected ──"
dbn="$WORK/db/opt/exsiem"; mkdir -p "$dbn"
printf 'EXSIEM_MODE=database\nDB_NAME=siem_prod\nDB_USER=siem_owner\nDB_PASSWORD=x\nEXSIEM_INSTALL_ID=abc\n' > "$dbn/.env"
out=$(run_u 'INSTALL_DIR="'"$dbn"'"; DB_NAME_EXPLICIT=false; DB_USER_EXPLICIT=false; detect_installed_config >/dev/null; echo "$DB_NAME/$DB_USER"')
check "DB_NAME/DB_USER are read from a database node's .env (got $out)" test "$out" = "siem_prod/siem_owner"
out=$(run_u 'INSTALL_DIR="'"$dbn"'"; DB_NAME=explicit_db; DB_NAME_EXPLICIT=true; DB_USER_EXPLICIT=false; detect_installed_config >/dev/null; echo "$DB_NAME/$DB_USER"')
check "an explicit --db-name still wins (got $out)" test "$out" = "explicit_db/siem_owner"
check "a database node's tree carries ownership evidence" run_u "is_exsiem_install_dir '$dbn'"

echo "── paired with install.sh --db-host: a remote database is not dropped here ──"
: > "$WORK/sudo.log"
stub sudo 'echo "sudo $*" >> "'"$WORK"'/sudo.log"; exit 0'
out=$(run_u 'DETECTED_DATABASE_URL="postgresql://u:p@db.remote:5432/exsiem_db"; DB_NAME=exsiem_db; DB_USER=u; KEEP_DATA=false; remove_database' 2>&1)
check "remove_database touches no local database when DATABASE_URL is remote" \
    bash -c '! grep -q "dropdb\|psql" "$1" && grep -q "not on this host" <<< "$2"' _ "$WORK/sudo.log" "$out"
rm -f "$BIN/sudo"

# The single-quoted bodies below are stub scripts and `bash -c` programs: their
# variables are meant to expand when THEY run, not here.
# shellcheck disable=SC2016
{
echo "── a database whose final backup failed is not dropped; a database that is not there is not a failed backup ──"
# A PostgreSQL that answers from $PG_DBS (one database name per line). sudo runs
# what it is given (dropping `-u postgres`); dropdb records itself and removes
# the name, so "was it dropped" is read off both the log and the list.
fb="$WORK/fb/opt/exsiem"; mkdir -p "$fb" "$WORK/fb/opt/exsiem-backup"; chmod 700 "$WORK/fb/opt/exsiem-backup"
stub sudo 'while [[ "$1" == -* ]]; do [[ "$1" == -u ]] && shift; shift; done; exec "$@"'
stub psql 'if [[ "$*" == *-lqt* ]]; then sed "s/\$/ | postgres | UTF8/" "$PG_DBS"; fi; exit 0'
stub dropdb 'echo "dropdb $*" >> "$DROP_LOG"; for a; do n="$a"; done; grep -vx "$n" "$PG_DBS" > "$PG_DBS.t"; mv "$PG_DBS.t" "$PG_DBS"; exit 0'
stub dropuser 'echo "dropuser $*" >> "$DROP_LOG"; exit 0'
fb_run() {  # $1 = pg_dump exit code, $2 = extra settings
    : > "$WORK/drop.log"
    stub pg_dump "[[ $1 -eq 0 ]] && echo '-- dump'; exit $1"
    PG_DBS="$WORK/dbs" DROP_LOG="$WORK/drop.log" run_u 'INSTALL_DIR="'"$fb"'"; DB_NAME=exsiem_db; DB_USER=exsiem; KEEP_DATA=false; KEEP_BACKUPS=true; DETECTED_DATABASE_URL=""; '"$2"'
        create_final_backup; remove_database; echo "FAILURES=$UNINSTALL_ACTION_FAILURES KEPT=$FINAL_DB_DUMP_FAILED"' 2>&1
}
printf 'postgres\nexsiem_db\n' > "$WORK/dbs"
out=$(fb_run 1 '')
check "the dump failed: the database is NOT dropped" bash -c '! grep -q "dropdb" "$1" && grep -qx exsiem_db "$2"' _ "$WORK/drop.log" "$WORK/dbs"
check "…nor the role that owns it" bash -c '! grep -q "dropuser" "$1"' _ "$WORK/drop.log"
check "…the operator is told it was kept and how to finish by hand" \
    bash -c 'grep -q "will NOT be dropped" <<< "$1" && grep -q "Keeping database exsiem_db: its final backup failed" <<< "$1" && grep -q "pg_dump exsiem_db" <<< "$1"' _ "$out"
check "…and the run is counted as incomplete (${out##*$'\n'})" grep -q "FAILURES=1 KEPT=true" <<< "$out"

printf 'postgres\nexsiem_db\n' > "$WORK/dbs"
out=$(fb_run 0 '')
check "the dump succeeded: the database is dropped, as asked" bash -c 'grep -q "dropdb.*exsiem_db" "$1" && ! grep -qx exsiem_db "$2"' _ "$WORK/drop.log" "$WORK/dbs"
check "…with no failure counted (${out##*$'\n'})" grep -q "FAILURES=0 KEPT=false" <<< "$out"

printf 'postgres\nsomething_else\n' > "$WORK/dbs"
out=$(fb_run 1 '')
check "no ExSIEM database on the host: nothing to back up is not a failed backup (${out##*$'\n'})" \
    bash -c 'grep -q "nothing to back up" <<< "$1" && grep -q "FAILURES=0 KEPT=false" <<< "$1" && ! grep -q "INCOMPLETE" <<< "$1"' _ "$out"
check "…and somebody else's database is left alone" bash -c '! grep -q dropdb "$1" && grep -qx something_else "$2"' _ "$WORK/drop.log" "$WORK/dbs"

printf 'postgres\nother_name\n' > "$WORK/dbs"
out=$(fb_run 1 'DETECTED_DATABASE_URL="postgresql://u:p@localhost:5432/other_name";')
check "a DATABASE_URL naming a different local database is not called absent — the failed dump still counts (${out##*$'\n'})" \
    grep -q "FAILURES=1 KEPT=true" <<< "$out"
rm -f "$BIN/sudo" "$BIN/psql" "$BIN/dropdb" "$BIN/dropuser" "$BIN/pg_dump"
}

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Uninstall teardown safety: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[[ $FAIL -eq 0 ]] || exit 1
