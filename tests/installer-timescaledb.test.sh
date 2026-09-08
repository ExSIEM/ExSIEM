#!/usr/bin/env bash
# The installer's TimescaleDB step must work on every supported Ubuntu release
# and must never leave PostgreSQL down or apt broken when it cannot.
#
# WHAT WENT WRONG. Two things were pinned to one release. The PostgreSQL major
# fell back to a literal 16 (`${pg_ver:-16}`) in three places — right for
# Ubuntu 24.04, wrong for 26.04 (PostgreSQL 18) and for any host upgraded in
# place. And the apt channel was the host codename, take it or leave it: the
# Timescale channel for a new Ubuntu release lags the release by weeks or
# months, so a fresh 26.04 host lost TimescaleDB even though the previous LTS
# channel carries the same PostgreSQL-18 builds. Worst of all, after adding
# timescaledb to shared_preload_libraries the installer ran
# `systemctl restart postgresql || true` and moved on — a library that fails to
# load stops PostgreSQL from starting, and the installer would have reported a
# successful install over a database that was down.
#
# HOW THIS TESTS IT. The REAL functions are lifted out of install.sh and driven
# with apt-get / apt-cache / psql / pg_ctlcluster / systemctl stubs whose
# behaviour is set per scenario (which channels exist, which packages they
# carry, whether PostgreSQL survives the preload). Reading the script for the
# right substrings would pass on a script that never calls the function.
#
# Run:  bash tests/installer-timescaledb.test.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$ROOT/install.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

passed=0; failed=0
ok() { if [[ $1 == 0 ]]; then passed=$((passed+1)); echo "  ✓ $2"; else failed=$((failed+1)); echo "  ✗ FAIL: $2"; fi }

# ── Extract the real functions (brace-matched, byte for byte) ────────────────
extract() { sed -n "/^$1() {/,/^}/p" "$INSTALLER"; }
FUNCS=(_has_systemd svc_start wait_for_postgres _pg_major _pg_restart _os_release_field _ubuntu_codename
       _tsdb_previous_lts _tsdb_try_channel install_timescaledb)
LIB="$TMP/lib.sh"
{ for f in "${FUNCS[@]}"; do extract "$f"; done; } > "$LIB"
for f in "${FUNCS[@]}"; do grep -q "^$f() {" "$LIB"; ok $? "extracted $f() from install.sh"; done

# ── Stubs ────────────────────────────────────────────────────────────────────
STUB="$TMP/stub"; mkdir -p "$STUB"
CTL="$TMP/ctl"; mkdir -p "$CTL"        # per-scenario control files
CALLS="$CTL/calls"
mk() { printf '%s\n' "$2" > "$STUB/$1"; chmod +x "$STUB/$1"; }

mk sleep '#!/usr/bin/env bash
exit 0'
mk sudo '#!/usr/bin/env bash
# sudo -u postgres <cmd…>  → run <cmd…>
while [[ $# -gt 0 && $1 == -* ]]; do [[ $1 == -u ]] && shift; shift; done
exec "$@"'
mk apt-get "#!/usr/bin/env bash
echo \"apt-get \$*\" >> '$CALLS'
case \"\$1\" in
  update)
    [[ -f \"\$EXSIEM_TSDB_LIST\" ]] || exit 0
    cn=\$(awk '{print \$(NF-1)}' \"\$EXSIEM_TSDB_LIST\")
    grep -qw \"\$cn\" '$CTL/channels' && exit 0
    echo \"E: The repository … ubuntu \$cn Release does not have a Release file.\" >&2; exit 100 ;;
  install)
    for a in \"\$@\"; do
      if [[ \$a == timescaledb-2-postgresql-* && -f '$CTL/install-fails' ]]; then exit 100; fi
    done
    exit 0 ;;
esac
exit 0"
mk apt-cache "#!/usr/bin/env bash
echo \"apt-cache \$*\" >> '$CALLS'
[[ \$1 == show ]] || exit 0
[[ -f \"\$EXSIEM_TSDB_LIST\" ]] || exit 100
cn=\$(awk '{print \$(NF-1)}' \"\$EXSIEM_TSDB_LIST\")
grep -qx \"\$cn \$2\" '$CTL/packages'"
mk wget "#!/usr/bin/env bash
[[ -f '$CTL/key-unreachable' ]] && exit 4
while [[ \$# -gt 0 ]]; do [[ \$1 == -O ]] && { echo FAKE-ARMORED-KEY > \"\$2\"; exit 0; }; shift; done
exit 1"
mk gpg '#!/usr/bin/env bash
out=""; while [[ $# -gt 1 ]]; do [[ $1 == -o ]] && out=$2; shift; done
cp "$1" "$out"'
mk pg_lsclusters "#!/usr/bin/env bash
[[ -f '$CTL/no-lsclusters' ]] && exit 127
m=\$(cat '$CTL/pg-major')
echo \"\$m main 5432 online postgres /var/lib/postgresql/\$m/main /var/log/postgresql/postgresql-\$m-main.log\""
mk psql "#!/usr/bin/env bash
if [[ \$1 == --version ]]; then echo \"psql (PostgreSQL) \$(cat '$CTL/pg-major').3 (Ubuntu)\"; exit 0; fi
[[ \$(cat '$CTL/pg-state') == up ]] || { echo 'psql: error: connection refused' >&2; exit 2; }
for a in \"\$@\"; do
  if [[ \$a == *shared_preload_libraries* ]]; then
    grep -E '^[[:space:]]*shared_preload_libraries' \"\$EXSIEM_PG_CONF_DIR\"/*/main/postgresql.conf | tail -1 | sed \"s/.*'\\(.*\\)'.*/\\1/\"
    exit 0
  fi
done
exit 0"
mk pg_isready "#!/usr/bin/env bash
[[ \$(cat '$CTL/pg-state') == up ]]"
# Anything that (re)starts PostgreSQL: it comes back UNLESS timescaledb is
# preloaded and this scenario says the build cannot load.
RESTART="#!/usr/bin/env bash
echo \"\$(basename \$0) \$*\" >> '$CALLS'
if grep -qE '^[[:space:]]*shared_preload_libraries.*timescaledb' \"\$EXSIEM_PG_CONF_DIR\"/*/main/postgresql.conf 2>/dev/null && [[ -f '$CTL/tsdb-breaks-pg' ]]; then
  echo down > '$CTL/pg-state'; echo 'FATAL: could not load library timescaledb.so' >&2; exit 1
fi
echo up > '$CTL/pg-state'"
mk pg_ctlcluster "$RESTART"; mk systemctl "$RESTART"; mk service "$RESTART"

# ── Scenario runner ──────────────────────────────────────────────────────────
# reset <pg_major> <codename>; then set control files; then run.
reset() {
  rm -rf "$CTL"; mkdir -p "$CTL"; : > "$CALLS"
  echo "$1" > "$CTL/pg-major"; echo up > "$CTL/pg-state"; : > "$CTL/channels"; : > "$CTL/packages"
  rm -rf "$TMP/pg" "$TMP/apt"; mkdir -p "$TMP/pg/$1/main" "$TMP/apt/keyrings"
  printf '%s\n' "# stock postgresql.conf" "port = 5432" "#shared_preload_libraries = ''" > "$TMP/pg/$1/main/postgresql.conf"
  printf 'ID=ubuntu\nVERSION_ID="%s"\nVERSION_CODENAME=%s\n' "$3" "$2" > "$TMP/os-release"
  cp "$TMP/pg/$1/main/postgresql.conf" "$CTL/conf.orig"
}
run() {  # $@ = extra env assignments
  local h="$TMP/harness.sh"
  {
    echo 'print_step(){ echo "[STEP] $*"; }; print_status(){ echo "[..] $*"; }; print_success(){ echo "[OK] $*"; }'
    echo 'print_warning(){ echo "[WARN] $*"; }; print_error(){ echo "[ERROR] $*"; }; log(){ echo "[LOG] $*"; }'
    echo 'NETWORK_OFFLINE=${NETWORK_OFFLINE:-false}'
    cat "$LIB"
    echo 'install_timescaledb; echo "__EXIT__=$?"'
  } > "$h"
  ( export PATH="$STUB:$PATH" EXSIEM_TSDB_KEYRING="$TMP/apt/keyrings/timescaledb.gpg" EXSIEM_TSDB_LIST="$TMP/apt/timescaledb.list" \
           EXSIEM_PG_CONF_DIR="$TMP/pg" EXSIEM_OS_RELEASE_FILE="$TMP/os-release"
    env "$@" bash "$h" 2>&1 )
}
conf() { cat "$TMP"/pg/*/main/postgresql.conf; }
channel_in_list() { [[ -f "$TMP/apt/timescaledb.list" ]] && grep -q " $1 main" "$TMP/apt/timescaledb.list"; }

echo
echo "=== A. Ubuntu 26.04 / PostgreSQL 18, native resolute channel published ==="
reset 18 resolute 26.04; echo "resolute noble" > "$CTL/channels"; printf '%s\n' "resolute timescaledb-2-postgresql-18" "noble timescaledb-2-postgresql-18" > "$CTL/packages"
out=$(run)
grep -q '__EXIT__=0' <<<"$out"; ok $? "install_timescaledb returns 0"
grep -q 'apt-get install -y timescaledb-2-postgresql-18' "$CALLS"; ok $? "installs timescaledb-2-postgresql-18 — the RUNNING major, not a literal 16"
channel_in_list resolute; ok $? "the apt line names the host's own channel (resolute)"
grep -q "\[OK\] TimescaleDB installed for PostgreSQL 18 (Ubuntu resolute channel)" <<<"$out"; ok $? "…and says so, naming major and channel"
conf | grep -qE "^shared_preload_libraries = 'timescaledb'"; ok $? "timescaledb is preloaded in postgresql.conf"
grep -q 'Using the TimescaleDB' <<<"$out"; ok $((1-$?)) "…with no channel-substitution warning when the native channel worked"
[[ $(cat "$CTL/pg-state") == up ]]; ok $? "PostgreSQL is up at the end"

echo
echo "=== B. Ubuntu 26.04 before Timescale publishes a resolute channel — previous LTS fallback ==="
reset 18 resolute 26.04; echo "noble jammy" > "$CTL/channels"; printf '%s\n' "noble timescaledb-2-postgresql-18" > "$CTL/packages"
out=$(run)
grep -q '__EXIT__=0' <<<"$out"; ok $? "returns 0"
grep -q 'Timescale has no apt channel for Ubuntu resolute yet — trying the noble channel' <<<"$out"; ok $? "says the resolute channel is missing and which channel it tries instead"
channel_in_list noble; ok $? "the apt line now names the noble channel"
grep -q 'apt-get install -y timescaledb-2-postgresql-18' "$CALLS"; ok $? "…and installs the PostgreSQL-18 build from it"
grep -q '\[WARN\] Using the TimescaleDB noble channel on Ubuntu resolute' <<<"$out"; ok $? "…with a visible warning that a substitute channel is in use"
grep -q "\[OK\] TimescaleDB installed for PostgreSQL 18 (Ubuntu noble channel)" <<<"$out"; ok $? "…and the success line names the channel actually used"
conf | grep -q timescaledb; ok $? "timescaledb is preloaded"
# The failed native attempt must not leave a dead apt line behind between tries.
n=$(grep -c 'apt-get update' "$CALLS"); [[ $n -ge 3 ]]; ok $? "the failed resolute channel was removed and the index refreshed before the noble try ($n apt-get update calls)"

echo
echo "=== C. channel exists but carries no package for this PostgreSQL major ==="
reset 18 resolute 26.04; echo "resolute noble" > "$CTL/channels"; printf '%s\n' "resolute timescaledb-2-postgresql-17" "noble timescaledb-2-postgresql-17" > "$CTL/packages"
out=$(run)
grep -q '__EXIT__=0' <<<"$out"; ok $? "returns 0 — TimescaleDB is optional"
grep -q '\[WARN\] Timescale publishes no timescaledb-2-postgresql-18 for Ubuntu resolute' <<<"$out"; ok $? "names the missing package and release instead of a generic 'install failed'"
grep -q 'apt-get install -y timescaledb' "$CALLS"; ok $((1-$?)) "never attempts the install"
[[ ! -f "$TMP/apt/timescaledb.list" ]]; ok $? "the apt source is removed again (apt not left broken)"
[[ ! -f "$TMP/apt/keyrings/timescaledb.gpg" ]]; ok $? "…and so is the keyring"
cmp -s "$CTL/conf.orig" "$TMP/pg/18/main/postgresql.conf"; ok $? "postgresql.conf is untouched"
grep -q 'PostgreSQL 18 works without it' <<<"$out"; ok $? "…and the operator is told the database is fine without it"

echo
echo "=== D. no Timescale channel reachable at all (new release AND packagecloud down) ==="
reset 18 resolute 26.04
out=$(run)
grep -q '__EXIT__=0' <<<"$out"; ok $? "returns 0"
grep -q '\[WARN\] No reachable TimescaleDB apt channel for Ubuntu resolute' <<<"$out"; ok $? "says no channel was reachable"
[[ ! -f "$TMP/apt/timescaledb.list" && ! -f "$TMP/apt/keyrings/timescaledb.gpg" ]]; ok $? "apt source and keyring both removed"
cmp -s "$CTL/conf.orig" "$TMP/pg/18/main/postgresql.conf"; ok $? "postgresql.conf untouched"

echo
echo "=== E. the build installs but PostgreSQL cannot load it — restore and recover ==="
reset 18 resolute 26.04; echo "resolute" > "$CTL/channels"; echo "resolute timescaledb-2-postgresql-18" > "$CTL/packages"; touch "$CTL/tsdb-breaks-pg"
out=$(run)
grep -q '__EXIT__=0' <<<"$out"; ok $? "returns 0 (the install continues on plain PostgreSQL)"
grep -q '\[WARN\] PostgreSQL did not come back with timescaledb preloaded' <<<"$out"; ok $? "reports that PostgreSQL did not come back"
cmp -s "$CTL/conf.orig" "$TMP/pg/18/main/postgresql.conf"; ok $? "postgresql.conf is restored byte for byte"
[[ ! -e "$TMP/pg/18/main/postgresql.conf.exsiem-pre-timescaledb" ]]; ok $? "…and the backup copy is cleaned up"
[[ $(cat "$CTL/pg-state") == up ]]; ok $? "PostgreSQL is back UP at the end — the old code left it down and moved on"
grep -q '\[OK\] PostgreSQL 18 restored without TimescaleDB' <<<"$out"; ok $? "…and says so"
grep -q 'TimescaleDB installed for PostgreSQL' <<<"$out"; ok $((1-$?)) "…and does NOT claim TimescaleDB was installed"

echo
echo "=== F. Ubuntu 24.04 / PostgreSQL 16 keeps working exactly as before ==="
reset 16 noble 24.04; echo "noble" > "$CTL/channels"; echo "noble timescaledb-2-postgresql-16" > "$CTL/packages"
out=$(run)
grep -q 'apt-get install -y timescaledb-2-postgresql-16' "$CALLS"; ok $? "installs the PostgreSQL-16 build on 24.04"
grep -q "\[OK\] TimescaleDB installed for PostgreSQL 16 (Ubuntu noble channel)" <<<"$out"; ok $? "…from the native noble channel"

echo
echo "=== G. an existing shared_preload_libraries is merged, not clobbered ==="
reset 18 resolute 26.04; echo "resolute" > "$CTL/channels"; echo "resolute timescaledb-2-postgresql-18" > "$CTL/packages"
echo "shared_preload_libraries = 'pg_stat_statements'" >> "$TMP/pg/18/main/postgresql.conf"
out=$(run)
conf | grep -qE "^shared_preload_libraries = 'pg_stat_statements,timescaledb'"; ok $? "pg_stat_statements is kept and timescaledb appended on the same directive"
[[ $(conf | grep -cE '^shared_preload_libraries') == 1 ]]; ok $? "…and there is exactly one active directive"

echo
echo "=== H. the step steps aside when told to ==="
reset 18 resolute 26.04
out=$(run NETWORK_OFFLINE=true)
grep -q '__EXIT__=0' <<<"$out" && [[ ! -s "$CALLS" ]]; ok $? "--offline: returns 0 and never calls apt (F-005: no host mutation)"
grep -q 'Offline mode: skipping TimescaleDB' <<<"$out"; ok $? "…and says why"
reset 18 resolute 26.04
out=$(run EXSIEM_SKIP_TIMESCALEDB=1)
grep -q '__EXIT__=0' <<<"$out" && [[ ! -s "$CALLS" ]]; ok $? "EXSIEM_SKIP_TIMESCALEDB=1: returns 0 and never calls apt"
reset 18 resolute 26.04; echo "resolute noble mirror" > "$CTL/channels"; echo "mirror timescaledb-2-postgresql-18" > "$CTL/packages"
out=$(run EXSIEM_TSDB_CODENAME=mirror)
channel_in_list mirror && grep -q 'apt-get install -y timescaledb-2-postgresql-18' "$CALLS"; ok $? "EXSIEM_TSDB_CODENAME forces the channel (a private mirror) and is not overridden by the fallback"
reset 18 resolute 26.04; touch "$CTL/key-unreachable"
out=$(run)
grep -q '__EXIT__=0' <<<"$out" && grep -q 'Could not fetch the TimescaleDB signing key' <<<"$out"; ok $? "an unreachable signing key skips the step with its own message"
[[ ! -e "$TMP/apt/keyrings/timescaledb.gpg" && ! -e "$TMP/apt/keyrings/timescaledb.gpg.tmp" ]]; ok $? "…and leaves no empty keyring behind (the poisoned-apt bug)"

echo
echo "=== I. the PostgreSQL major is detected, never assumed ==="
reset 18 resolute 26.04
out=$(PATH="$STUB:$PATH" bash -c "$(cat "$LIB"); _pg_major"); [[ $out == 18 ]]; ok $? "_pg_major reads 18 from pg_lsclusters"
touch "$CTL/no-lsclusters"
out=$(PATH="$STUB:$PATH" bash -c "$(cat "$LIB"); _pg_major"); [[ $out == 18 ]]; ok $? "…falls back to psql --version when pg_lsclusters is absent"
out=$(PATH="$STUB:$PATH" EXSIEM_PG_CONF_DIR="$TMP/pg" bash -c "psql(){ return 1; }; $(cat "$LIB"); _pg_major"); [[ $out == 18 ]]; ok $? "…and to the newest /etc/postgresql/<major>/ when psql is not answering either"
grep -qE ':-16\}' "$INSTALLER"; ok $((1-$?)) "install.sh has no ':-16' PostgreSQL-major default left anywhere"
grep -qE 'pg_ctlcluster "\$\{pg_ver:-16\}"' "$INSTALLER"; ok $((1-$?)) "svc_start no longer starts a hardcoded cluster 16"

echo
echo "=== J. both install paths use the one implementation ==="
# grep -c, not grep -q: under pipefail a -q that exits early hands sed a SIGPIPE
# and the pipeline reports 141 even though the line was found.
[[ $(sed -n '/^install_postgresql() {/,/^}/p' "$INSTALLER" | grep -c '^    install_timescaledb$') -eq 1 ]]; ok $? "install_postgresql (standalone/manager) calls install_timescaledb"
[[ $(sed -n '/^setup_database_node() {/,/^}/p' "$INSTALLER" | grep -c '^    install_timescaledb$') -eq 1 ]]; ok $? "setup_database_node (dedicated DB node) calls install_timescaledb"
sed -n '/^setup_database_node() {/,/^}/p' "$INSTALLER" | grep -q 'apt-cache show "timescaledb'; ok $((1-$?)) "…and no longer carries its own copy of the logic"
grep -q 'systemctl restart postgresql 2>/dev/null || true' "$INSTALLER"; ok $((1-$?)) "no fire-and-forget PostgreSQL restart remains"

echo
echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]] || exit 1
echo "✅ TimescaleDB installs on every supported release's PostgreSQL, and never leaves PostgreSQL down or apt broken when it cannot."
