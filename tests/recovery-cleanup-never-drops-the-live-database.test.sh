#!/usr/bin/env bash
# ExSIEM — release regression test.
#
# exsiem-recovery restores into a staging database beside the live one and drops
# the staging copy if the restore does not complete. PostgreSQL truncates an
# identifier to 63 bytes, the installer accepts a 63-character database name,
# and the staging name was "<live>_dr_staging_<ts>" set BEFORE the CREATE — so
# for a long live name the staging identifier WAS the live name: CREATE failed,
# the exit trap ran, and its cleanup terminated the live database's connections
# and dropped it (security review 2026-11-21, P1, critical).
#
# This runs the helper's own functions, lifted out of install.sh, against a
# stand-in PostgreSQL that truncates names the way the real one does.
# The single-quoted strings below are programs for a child shell (`bash -c`,
# `run`): their variables are meant to expand there, not here.
# shellcheck disable=SC2016
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0; FAIL=0
ok()  { echo "  ✓ $1"; PASS=$((PASS+1)); }
bad() { echo "  ✗ FAIL: $1"; FAIL=$((FAIL+1)); }
check() { local m="$1"; shift; if "$@"; then ok "$m"; else bad "$m"; fi; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

fn() { awk -v n="$1" '$0 ~ "^"n"\\(\\) *\\{" {p=1} p {print} p && /^}/ {exit}' "$2"; }
{
  grep -m1 '^DR_SUFFIX_MAX=' "$ROOT/install.sh" || true
  for f in _sql_ident _sql_lit _dr_base _dr_name_is_safe _db_oid _drop_staging_db _drop_db _cleanup_restore; do fn "$f" "$ROOT/install.sh"; done
  # _restore_db_into, up to and including the lines that record what was created.
  fn _restore_db_into "$ROOT/install.sh" | awk '/local ext;/ {print "}"; exit} {print}'
} > "$WORK/helper.sh"

# A stand-in server: $DBS holds "name oid" lines; names are truncated to 63 bytes
# on the way in, exactly as PostgreSQL does. Every statement is written to $SQL.
cat > "$WORK/pg.sh" <<'PG'
t63() { printf '%s' "${1:0:63}"; }
_unq() { local s="$1"; s="${s#\"}"; s="${s%\"}"; s="${s#\'}"; s="${s%\'}"; printf '%s' "$s"; }
_db_exists() { grep -q "^$(t63 "$1") " "$DBS"; }
_psql() {  # _psql postgres -c "<sql>"
  local sql="$3"; echo "$sql" >> "$SQL"
  if [[ "$sql" =~ ^SELECT\ oid\ FROM\ pg_database\ WHERE\ datname\ =\ (.*)$ ]]; then
    awk -v n="$(t63 "$(_unq "${BASH_REMATCH[1]}")")" '$1==n {print $2}' "$DBS"
  fi
}
_psql_admin() {
  local sql="$1" n; echo "$sql" >> "$SQL"
  # The identifier only: the statement also carries the backup's ENCODING (and
  # its locale options) after the name since the restore recreates it.
  if [[ "$sql" =~ ^CREATE\ DATABASE\ (\"[^\"]*\"|[^[:space:]]+) ]]; then
    n=$(t63 "$(_unq "${BASH_REMATCH[1]}")")
    [[ "${CREATE_FAILS:-}" == 1 ]] && return 1
    grep -q "^$n " "$DBS" && return 1
    echo "$n $((RANDOM + 20000))" >> "$DBS"; return 0
  elif [[ "$sql" =~ ^DROP\ DATABASE\ IF\ EXISTS\ (.*)$ ]]; then
    n=$(t63 "$(_unq "${BASH_REMATCH[1]}")"); grep -v "^$n " "$DBS" > "$DBS.t"; mv "$DBS.t" "$DBS"; return 0
  fi
  return 0
}
die() { shift; echo "DIE: $*" >&2; exit 5; }
log() { :; }
PG
run() {  # $1 = live name, $2 = script
  : > "$WORK/sql"; printf '%s 16384\npostgres 5\n' "${1:0:63}" > "$WORK/dbs"
  DBS="$WORK/dbs" SQL="$WORK/sql" DBN="$1" bash -c '
    set -uo pipefail; STAGE=""; DBU=app
    source "'"$WORK"'/pg.sh"; source "'"$WORK"'/helper.sh"
    STAGING_DB=""; STAGING_DB_OID=""; STAGED_COLD=""; SWAPPED=false
    trap _cleanup_restore EXIT
    '"$2"'
  ' 2> "$WORK/err"
}
live_alive() { grep -q "^${1:0:63} 16384$" "$WORK/dbs"; }
dropped()    { grep -c '^DROP DATABASE' "$WORK/sql" || true; }
TS=20261121_195000
LONG=$(printf 'a%.0s' $(seq 1 63))          # the longest name install.sh accepts

echo "── the finding: a 63-character live database name ──"
# What the old code asked for: "<live>_dr_staging_<ts>", which IS the live name once truncated.
run "$LONG" '_restore_db_into "${DBN}_dr_staging_'"$TS"'"'
check "naming the staging database the old way is refused before any CREATE" bash -c '! grep -q "^CREATE DATABASE" "$1" && grep -q "refusing to create the staging database" "$2"' _ "$WORK/sql" "$WORK/err"
check "…and the exit cleanup drops nothing ($(dropped) DROP statements)" [ "$(dropped)" = 0 ]
check "…the live database is still there, same OID" live_alive "$LONG"

run "$LONG" 'n="$(_dr_base)_dr_staging_'"$TS"'"; echo "$n" > "'"$WORK"'/name"; _restore_db_into "$n"; exit 3'
NAME=$(cat "$WORK/name")
check "the name the helper now builds fits in 63 bytes (${#NAME})" [ "${#NAME}" -le 63 ]
check "…and is not the live name, truncated or not" [ "${NAME:0:63}" != "$LONG" ]
check "the restore is interrupted: the cleanup drops the staging database it created" bash -c 'grep -q "^DROP DATABASE IF EXISTS \"$1\"$" "$2" && ! grep -q "^$1 " "$3"' _ "$NAME" "$WORK/sql" "$WORK/dbs"
check "…and only that — the live database survives" live_alive "$LONG"

OTHER=$(printf 'a%.0s' $(seq 1 62))b
check "two long names that share their first 26 characters get different staging names" \
  [ "$(DBN="$LONG" bash -c 'source "'"$WORK"'/helper.sh"; _dr_base')" != "$(DBN="$OTHER" bash -c 'source "'"$WORK"'/helper.sh"; _dr_base')" ]

echo "── the cleanup only ever drops what this run created ──"
run exsiem_db 'CREATE_FAILS=1 _restore_db_into "exsiem_db_dr_staging_'"$TS"'"'
check "CREATE fails for another reason: nothing was created, nothing is dropped ($(dropped))" [ "$(dropped)" = 0 ]
run exsiem_db 'echo "exsiem_db_dr_staging_'"$TS"' 777" >> "$DBS"; _restore_db_into "exsiem_db_dr_staging_'"$TS"'"'
check "a database of that name already exists (somebody else's): refused, and it is not dropped" bash -c '[ "$1" = 0 ] && grep -q "_dr_staging_.* 777$" "$2"' _ "$(dropped)" "$WORK/dbs"
run exsiem_db '_restore_db_into "exsiem_db_dr_staging_'"$TS"'"; sed -i "s/^\(exsiem_db_dr_staging_[0-9_]*\) .*/\1 999/" "$DBS"; exit 3'
check "the staging database was replaced under the same name (another OID): left alone ($(dropped))" [ "$(dropped)" = 0 ]
run exsiem_db 'STAGING_DB="$DBN"; STAGING_DB_OID=16384; exit 3'
check "even told outright that the staging database IS the live one, the cleanup refuses" bash -c '[ "$1" = 0 ]' _ "$(dropped)"
check "…live database intact" live_alive exsiem_db

echo "── an ordinary name behaves as before ──"
run exsiem_db 'n="$(_dr_base)_dr_staging_'"$TS"'"; echo "$n" > "'"$WORK"'/name"; _restore_db_into "$n"; exit 3'
check "the staging name is still <db>_dr_staging_<ts> ($(cat "$WORK/name"))" [ "$(cat "$WORK/name")" = "exsiem_db_dr_staging_$TS" ]
check "an interrupted restore drops it, and the live database stays" bash -c '[ "$1" = 1 ]' _ "$(dropped)"
check "…" live_alive exsiem_db
run exsiem_db '_restore_db_into "$(_dr_base)_dr_staging_'"$TS"'"; SWAPPED=true; exit 0'
check "once the swap has happened the cleanup drops nothing ($(dropped))" [ "$(dropped)" = 0 ]

echo "── nothing in the helper drops a database by name alone ──"
REC=$(awk "/<<'RECOVERYEOF'/{p=1;next} /^RECOVERYEOF\$/{p=0} p" "$ROOT/install.sh")
check "every DROP DATABASE in exsiem-recovery is inside _drop_staging_db" \
  [ "$(grep -v '^ *#' <<< "$REC" | grep -c 'DROP DATABASE')" = "$(fn _drop_staging_db "$ROOT/install.sh" | grep -v '^ *#' | grep -c 'DROP DATABASE')" ]
check "the staging name is recorded only after CREATE DATABASE succeeded" \
  bash -c 'awk "/^_restore_db_into\\(\\)/{p=1} p" "$1" | awk "/CREATE DATABASE/{c=NR} /STAGING_DB=\"\\\$db\"/{s=NR} END{exit !(c && s && s>c)}"' _ "$ROOT/install.sh"

echo "── uninstall recognises the databases a restore leaves, and nothing else ──"
ufn() { fn "$1" "$ROOT/uninstall.sh"; }
isrec() { DB_NAME="$1" bash -c "$(ufn _recovery_db_base); $(ufn _is_recovery_db); _is_recovery_db \"\$1\"" _ "$2"; }
check "<db>_dr_previous_<ts> for an ordinary name" isrec exsiem_db "exsiem_db_dr_previous_$TS"
check "the shortened form for a 63-character name" isrec "$LONG" "$NAME"
notrec() { ! isrec "$1" "$2"; }
check "not the live database itself" notrec "$LONG" "$LONG"
check "not the live name cut to 63 bytes with the old suffix" notrec "$LONG" "${LONG}_dr_staging_$TS"
check "not some other database" notrec exsiem_db "exsiem_db_archive"

echo ""
echo "  recovery cleanup never drops the live database: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
