# ExSIEM — release regression test.
# shellcheck shell=bash
# shellcheck disable=SC2016  # single-quoted sed programs and `bash -c` bodies take $ literally, on purpose
# Whole-deployment recovery (OPS-20): the exsiem-recovery helper install.sh
# generates captures a deployment — the PostgreSQL database (audit checkpoints,
# tenant hierarchy, everything), the cold archive, .env with its keys and the
# retired cold key ring, the cold master key file, /etc/exsiem and the cluster
# PKI — into ONE archive encrypted under an operator secret, and restores it only
# after checking everything, verifying the restored copy (row counts, the audit
# chain, every local cold object) BEFORE it replaces anything.
#
# Runs the REAL generated helper against a REAL local PostgreSQL. Its own role
# and databases are named exsiem_dr_<run id>_… and only those are dropped. systemctl, sudo
# (privilege drop) and curl are stubbed; /etc/exsiem and the systemd probe are
# redirected into the scratch directory. No root needed beyond creating the role.
#
# Needs: DATABASE_URL naming a database that carries the ExSIEM schema (it is
# only READ, with pg_dump --schema-only), gpg, pg_dump/pg_restore/psql, and
# either root or passwordless `sudo -u postgres` to create the scratch role.
#
# Usage: DATABASE_URL=… bash tests/deployment-recovery-roundtrip.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }
check() { local d="$1"; shift; if "$@"; then ok "$d"; else no "$d"; fi; }

if [[ -z "${DATABASE_URL:-}" ]]; then
    if [[ "${CI:-}" == true || "${GITHUB_ACTIONS:-}" == true ]]; then
        echo "[FAIL] DATABASE_URL is not set — CI must provide the schema database"; exit 1
    fi
    echo "NOT VERIFIED: DATABASE_URL not set (a database carrying the ExSIEM schema is needed)"; exit 1
fi
for t in gpg pg_dump pg_restore psql; do command -v "$t" >/dev/null || { echo "[FAIL] $t is required"; exit 1; }; done

# Resolved NOW, before the harness puts its fake sudo first on PATH (below).
# The harness's own superuser calls must reach the real sudo: when a later
# pg_super call hit the fake instead, sudo's -n landed on bash's exec
# ("exec: -n: invalid option") and 14 checks failed on every non-root CI
# runner — and had the fake swallowed -n, psql would have run as the runner,
# not postgres, so the drops and the lookalike checks would have tested nothing.
REAL_SUDO="$(command -v sudo || true)"
pg_super() {  # psql as the cluster superuser
    if [[ $EUID -eq 0 ]]; then runuser -u postgres -- psql -X -q -At -v ON_ERROR_STOP=1 "$@"
    else "${REAL_SUDO:?the real sudo is needed to act as the postgres superuser}" -n -u postgres psql -X -q -At -v ON_ERROR_STOP=1 "$@"; fi
}
# Everything this run creates carries an identifier no other run has, and only
# that is ever dropped. The names used to be fixed (exsiem_dr_app, exsiem_dr_live)
# and the cleanup force-dropped EVERY database matching exsiem_dr_% as the cluster
# superuser, at startup and at exit — another run's databases mid-test, or
# anything an operator had named that way, went with them.
RUN_ID="$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
RUN_PREFIX="exsiem_dr_${RUN_ID}_"
ROLE="${RUN_PREFIX}app"; ROLE_PW="dr-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
LIVE_DB="${RUN_PREFIX}live"
# A database this run did NOT make by its own naming rule, standing in for
# another run's or an operator's: it sits under the old exsiem_dr_ prefix and
# must still exist after this run has cleaned up. Dropped by its exact name.
BYSTANDER_DB="exsiem_dr_bystander_${RUN_ID}"
PGPORT_T="${EXSIEM_DR_PGPORT:-5432}"
dbs_like() { pg_super -d postgres -c "SELECT datname FROM pg_database WHERE starts_with(datname, '$RUN_PREFIX') ORDER BY 1"; }
db_exists() { [[ "$(pg_super -d postgres -c "SELECT 1 FROM pg_database WHERE datname = '$1'")" == 1 ]]; }
CLEANED=0
cleanup_db() {
    local d
    [[ $CLEANED -eq 1 ]] && return 0
    CLEANED=1
    for d in $(dbs_like); do pg_super -d postgres -c "DROP DATABASE IF EXISTS \"$d\" WITH (FORCE)" >/dev/null 2>&1; done
    pg_super -d postgres -c "DROP ROLE IF EXISTS \"$ROLE\"" >/dev/null 2>&1
}
drop_bystander() { pg_super -d postgres -c "DROP DATABASE IF EXISTS \"$BYSTANDER_DB\"" >/dev/null 2>&1; }
TMP="$(mktemp -d)"
chmod 755 "$TMP"
trap 'cleanup_db; drop_bystander; [[ -n "${KEEP_TMP:-}" ]] && echo "kept $TMP" || rm -rf "$TMP"' EXIT
# Nothing is dropped before the run has created anything. A name that already
# exists is not ours, so the run stops instead of clearing it out of the way.
if [[ -n "$(dbs_like)" ]] || db_exists "$BYSTANDER_DB" \
   || [[ -n "$(pg_super -d postgres -c "SELECT 1 FROM pg_roles WHERE rolname = '$ROLE'")" ]]; then
    trap - EXIT; rm -rf "$TMP"
    echo "[FAIL] a database or role named for run $RUN_ID already exists — refusing to touch it"; exit 1
fi
pg_super -d postgres -c "CREATE DATABASE \"$BYSTANDER_DB\"" >/dev/null || { echo "[FAIL] cannot create the bystander database"; exit 1; }
pg_super -d postgres -c "CREATE ROLE $ROLE LOGIN CREATEDB PASSWORD '$ROLE_PW'" >/dev/null || { echo "[FAIL] cannot create the scratch role"; exit 1; }
pg_super -d postgres -c "CREATE DATABASE $LIVE_DB OWNER $ROLE" >/dev/null
APP_URL="postgresql://$ROLE:$ROLE_PW@localhost:$PGPORT_T/$LIVE_DB"
pg_super -d "$LIVE_DB" -c "CREATE EXTENSION IF NOT EXISTS pg_trgm; CREATE EXTENSION IF NOT EXISTS pgcrypto" >/dev/null
pg_dump --schema-only --no-owner --no-privileges "$DATABASE_URL" 2>/dev/null \
    | grep -v '^CREATE EXTENSION\|^COMMENT ON EXTENSION' | psql -X -q -v ON_ERROR_STOP=1 "$APP_URL" >/dev/null 2>"$TMP/schema.err"
check "the ExSIEM schema was copied into the scratch database" \
    test "$(psql -X -At "$APP_URL" -c "SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tablename IN ('audit_checkpoints','security_audit_events','tenant_parent_links','log_object_references')")" = 4

# ── the helper, generated exactly as install.sh generates it ──────────────────
HELPERS="$TMP/helpers"; INSTALL="$TMP/opt/exsiem"; mkdir -p "$HELPERS" "$TMP/opt"
EXSIEM_HELPER_BIN_DIR="$HELPERS" EXSIEM_INSTALL_DIR="$INSTALL" EXSIEM_PORT=5099 \
   EXSIEM_SERVICE_USER=exsiem-probe EXSIEM_UPDATE_STATE_DIR="$TMP/state" \
   bash -c 'set -euo pipefail; source "$1"; create_update_script' _ "$INSTALL_SH" >/dev/null 2>&1
REC="$HELPERS/exsiem-recovery"
check "create_update_script generates exsiem-recovery beside exsiem-update" test -x "$REC" -a -x "$HELPERS/exsiem-update"
if command -v shellcheck >/dev/null; then
    check "the generated helper is shellcheck-clean" shellcheck "$REC"
else
    echo "NOTE: shellcheck not installed — the generated helper was not linted"
fi
ETC="$TMP/etc-exsiem"; RUNSD="$TMP/run-systemd"
sed -i 's|^\[\[ \$EUID -ne 0 \]\] && die 1 "Run as root: sudo exsiem-recovery.*$|:|' "$REC"
sed -i "s|/etc/exsiem|$ETC|g; s|\[\[ -d /run/systemd/system \]\]|[[ -d '$RUNSD' ]]|g" "$REC"
check "the harness located the root check, /etc/exsiem and the systemd probe" \
    bash -c '! grep -q "EUID -ne 0" "$1" && grep -q "$2" "$1" && grep -q "$3" "$1"' _ "$REC" "$ETC" "$RUNSD"
mkdir -p "$RUNSD"

BIN="$TMP/bin"; mkdir -p "$BIN"
export T_STATE="$TMP/stub"; mkdir -p "$T_STATE"; export T_SYS="$TMP/systemctl.log"; : > "$T_SYS"
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
# Stands in for sudo for the HELPER UNDER TEST: the privilege drop is not under
# test. Strip sudo's own options — any of them, those that take a value with
# it — and run the command. It used to strip only a leading -u USER and -H, so
# any other option (-n, -E, …) reached bash's exec. The harness's own
# superuser psql calls do not come here: pg_super uses the real sudo, resolved
# before this stub went on PATH.
while [[ $# -gt 0 ]]; do
    case "$1" in
        -u|-g|-p|-C|-D|-r|-t|-T|-U) shift 2 ;;
        --) shift; break ;;
        -*) shift ;;
        *) break ;;
    esac
done
exec "$@"
STUB
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$T_SYS"
case "${1:-}" in
  is-active) [[ -e "$T_STATE/active" ]] ;;
  stop) rm -f "$T_STATE/active" ;;
  start) touch "$T_STATE/active" ;;
  *) exit 0 ;;
esac
STUB
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/curl"
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/sleep"
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/chown"
chmod +x "$BIN"/*
ORIG_PATH="$PATH"
export PATH="$BIN:$PATH"
# Both checks run as root or not, so the defect they pin can be shown here and
# not only on a non-root CI runner (where it failed 14 checks on every run).
check "the sudo stub accepts any of sudo's options (-n, -E, -u USER, --)" "$BIN/sudo" -n -E -u nobody -- true
check "pg_super reaches the real sudo, not the stub (resolved before the stub went on PATH)" \
    bash -c '[[ -n "$1" && "$1" != "$2" ]] && grep -q "REAL_SUDO" <<<"$3"' _ "$REAL_SUDO" "$BIN/sudo" "$(declare -f pg_super)"

# ── a deployment ──────────────────────────────────────────────────────────────
KEY_OLD=$(openssl rand -hex 32); KEY_NEW=$(openssl rand -hex 32)
FEK="dr-field-key-$(openssl rand -hex 16)"
COLD="$TMP/var/lib/exsiem/cold"; KEYFILE="$TMP/keys/cold-master.key"
make_install() {
    rm -rf "$INSTALL" "$COLD" "$ETC" "$TMP/keys"
    mkdir -p "$INSTALL/tools" "$INSTALL/node_modules/.bin" "$COLD" "$ETC/tls" "$TMP/keys" "$INSTALL/cluster-tls" "$INSTALL/uploads"
    for d in server shared; do ln -s "$REPO_ROOT/$d" "$INSTALL/$d"; done
    for f in package.json tsconfig.json; do ln -s "$REPO_ROOT/$f" "$INSTALL/$f"; done
    ln -s "$REPO_ROOT/node_modules/.bin/tsx" "$INSTALL/node_modules/.bin/tsx"
    for d in "$REPO_ROOT"/node_modules/* "$REPO_ROOT"/node_modules/.pnpm; do [[ -e "$d" ]] && ln -s "$d" "$INSTALL/node_modules/${d##*/}" 2>/dev/null; done
    ln -s "$REPO_ROOT/tools/deployment-recovery-verify.ts" "$INSTALL/tools/deployment-recovery-verify.ts"
    echo "2.9.0" > "$INSTALL/VERSION"
    printf '%s\n' "$KEY_NEW" > "$KEYFILE"; chmod 600 "$KEYFILE"
    cat > "$INSTALL/.env" <<ENV
DATABASE_URL=$APP_URL
SESSION_SECRET=dr-session-secret-0123456789abcdef0123456789
FIELD_ENCRYPTION_KEY=$FEK
COLD_STORAGE_PATH=$COLD
EXSIEM_COLD_MASTER_KEY=
EXSIEM_COLD_MASTER_KEY_FILE=$KEYFILE
EXSIEM_COLD_MASTER_KEY_RING={"kek-retired":"$KEY_OLD"}
ENV
    chmod 600 "$INSTALL/.env"
    echo "CA PRIVATE KEY" > "$INSTALL/cluster-tls/ca.key"
    echo "SERVER CERT" > "$ETC/tls/server.crt"; echo "host firewall record" > "$ETC/installer-ufw-rules"
    echo "an upload" > "$INSTALL/uploads/report.pdf"
}
make_install
SEED_OUT=$(cd "$REPO_ROOT" && DATABASE_URL="$APP_URL" FIELD_ENCRYPTION_KEY="$FEK" COLD_STORAGE_PATH="$COLD" \
    DR_KEY_OLD="$KEY_OLD" DR_KEY_NEW="$KEY_NEW" npx tsx tests/_deployment-recovery-seed.ts seed 2>&1)
check "seeded: hierarchy, a sealed audit trail, cold objects under a retired and a current key" \
    grep -q '^CHECKPOINT_SEQ=' <<<"$SEED_OUT"
[[ "$SEED_OUT" == *CHECKPOINT_SEQ=* ]] || echo "$SEED_OUT" | tail -20
CHILD=$(sed -n 's/^TENANT_CHILD=//p' <<<"$SEED_OUT")
q() { psql -X -At "$APP_URL" -c "$1" 2>/dev/null; }
qdb() { psql -X -At "postgresql://$ROLE:$ROLE_PW@localhost:$PGPORT_T/$1" -c "$2" 2>/dev/null; }

printf 'correct horse battery staple\n' > "$TMP/pass"; chmod 600 "$TMP/pass"
printf 'not the right passphrase\n' > "$TMP/wrong"; chmod 600 "$TMP/wrong"
OUT="$TMP/archives"

# ── backup ────────────────────────────────────────────────────────────────────
"$REC" backup --out "$OUT" --passphrase-file "$TMP/pass" > "$TMP/backup.log" 2>&1; rc=$?
check "backup succeeds (rc=$rc)" test "$rc" = 0
[[ $rc == 0 ]] || tail -30 "$TMP/backup.log"
ARCH=$(find "$OUT" -maxdepth 1 -name 'exsiem-deployment-*.exsiem-dr' -print -quit 2>/dev/null)
check "one archive and its .sha256 sidecar" test -f "$ARCH" -a -f "$ARCH.sha256"
check "the archive is encrypted: no secret, no table name, no manifest in the clear" \
    bash -c '! grep -aq -e "$2" -e "$3" -e "audit_checkpoints" -e "exsiem-deployment-recovery" "$1"' _ "$ARCH" "$FEK" "$KEY_NEW"
check "the archive is owner-only" test "$(stat -c %a "$ARCH")" = 600
check "the backup verified the source audit chain and said so" grep -q '^audit ok checkpoints=1 ' "$TMP/backup.log"

# The manifest, read with the right passphrase.
MAN="$TMP/man"; mkdir -p "$MAN"
GNUPGHOME="$(mktemp -d)" gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$TMP/pass" -d "$ARCH" 2>/dev/null | tar -C "$MAN" -xf - 2>/dev/null
check "manifest: format, row counts of audit_checkpoints and tenant_parent_links, the source audit result" \
    bash -c 'grep -q "^format exsiem-deployment-recovery/1$" "$1" && grep -q "^rows public.audit_checkpoints 1$" "$1" && grep -q "^rows public.tenant_parent_links 1$" "$1" && grep -q "^source_audit ok$" "$1"' _ "$MAN/MANIFEST"
check "manifest: a checksum for the database, .env, cold key, cold dir, /etc/exsiem, PKI and uploads" \
    bash -c 'for f in database.dump env cold-master.key cold.tar etc-exsiem.tar cluster-tls.tar uploads.tar; do grep -q "^file $f [0-9a-f]\{64\} [0-9]*$" "$1" || exit 1; done' _ "$MAN/MANIFEST"
check "the host's installer records are not captured" bash -c '! tar -tf "$1" | grep -q installer-' _ "$MAN/etc-exsiem.tar"
check "the retired cold key travels in .env, the current one as the key file" \
    bash -c 'grep -q "kek-retired" "$1/env" && grep -q "$2" "$1/cold-master.key"' _ "$MAN" "$KEY_NEW"

# ── verify, drill ─────────────────────────────────────────────────────────────
"$REC" verify "$ARCH" --passphrase-file "$TMP/pass" > "$TMP/verify.log" 2>&1; rc=$?
check "verify: the archive decrypts and matches its manifest (rc=$rc)" test "$rc" = 0
"$REC" verify "$ARCH" --drill --passphrase-file "$TMP/pass" > "$TMP/drill.log" 2>&1; rc=$?
check "drill: restores into scratch, row counts match, audit chain and all 3 cold objects verify (rc=$rc)" \
    bash -c '[[ $1 == 0 ]] && grep -q "Row counts match" "$2" && grep -q "^audit ok checkpoints=1 " "$2" && grep -q "^cold ok local=3 readable=3 encrypted=2 " "$2"' _ "$rc" "$TMP/drill.log"
[[ $rc == 0 ]] || tail -30 "$TMP/drill.log"
check "drill leaves no scratch database or directory behind" \
    bash -c '[[ "$1" == "$2" ]] && ! compgen -G "$3.dr-staging-*" >/dev/null' _ "$(dbs_like | tr '\n' ' ')" "$LIVE_DB " "$COLD"

# ── negatives: nothing may be touched ─────────────────────────────────────────
ENV_SUM=$(sha256sum < "$INSTALL/.env")
untouched() {  # the live database, .env and cold dir are exactly as they were; no scratch DB exists
    [[ "$(dbs_like | tr '\n' ' ')" == "$LIVE_DB " ]] && [[ "$(sha256sum < "$INSTALL/.env")" == "$ENV_SUM" ]] \
      && [[ "$(q "SELECT count(*) FROM audit_checkpoints")" == 1 ]] && ! compgen -G "$COLD.*" >/dev/null
}
"$REC" restore "$ARCH" --overwrite-live --passphrase-file "$TMP/wrong" > "$TMP/neg1.log" 2>&1; rc=$?
check "wrong passphrase: decryption refuses it with 3 before anything is touched (rc=$rc)" \
    bash -c '[[ $1 == 3 ]] && grep -q "could not decrypt" "$2" && grep -q "Nothing was touched" "$2"' _ "$rc" "$TMP/neg1.log"
check "…and nothing was" untouched

cp "$ARCH" "$TMP/corrupt.exsiem-dr"
SIZE=$(stat -c %s "$ARCH")
printf '\xff\x00\xff' | dd of="$TMP/corrupt.exsiem-dr" bs=1 seek=$((SIZE / 2)) conv=notrunc 2>/dev/null
"$REC" restore "$TMP/corrupt.exsiem-dr" --overwrite-live --passphrase-file "$TMP/pass" > "$TMP/neg2.log" 2>&1; rc=$?
check "corrupt archive (no sidecar): the encryption's integrity check rejects it with 3 (rc=$rc)" \
    bash -c '[[ $1 == 3 ]] && grep -q "Nothing was touched" "$2"' _ "$rc" "$TMP/neg2.log"
check "…and nothing was touched" untouched
cp "$ARCH.sha256" "$TMP/corrupt.exsiem-dr.sha256"; sed -i "s|$(basename "$ARCH")|corrupt.exsiem-dr|" "$TMP/corrupt.exsiem-dr.sha256"
"$REC" verify "$TMP/corrupt.exsiem-dr" --passphrase-file "$TMP/pass" > "$TMP/neg3.log" 2>&1; rc=$?
check "corrupt archive with its sidecar: the checksum rejects it with 3 before decrypting (rc=$rc)" \
    bash -c '[[ $1 == 3 ]] && grep -q "does not match its .sha256" "$2"' _ "$rc" "$TMP/neg3.log"

# A member that does not match the manifest (re-encrypted with the right secret,
# so only the manifest check can catch it).
R="$TMP/reseal"; mkdir -p "$R"; cp -a "$MAN/." "$R/"
echo "INJECTED=1" >> "$R/env"
(cd "$R" && tar -cf - MANIFEST database.dump env cold-master.key cold.tar etc-exsiem.tar cluster-tls.tar uploads.tar) \
  | GNUPGHOME="$(mktemp -d)" gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$TMP/pass" --symmetric -o "$TMP/altered.exsiem-dr" 2>/dev/null
"$REC" restore "$TMP/altered.exsiem-dr" --overwrite-live --passphrase-file "$TMP/pass" > "$TMP/neg4.log" 2>&1; rc=$?
check "a member that differs from the manifest: rejected with 3 (rc=$rc)" \
    bash -c '[[ $1 == 3 ]] && grep -q "env does not match its manifest checksum" "$2"' _ "$rc" "$TMP/neg4.log"
check "…and nothing was touched" untouched

# A manifest whose row count disagrees with the dump (re-sealed with the right
# secret and consistent checksums): the staged copy fails the count, nothing live moves.
R2="$TMP/reseal2"; mkdir -p "$R2"; cp -a "$MAN/." "$R2/"
sed -i 's/^rows public.audit_checkpoints 1$/rows public.audit_checkpoints 2/' "$R2/MANIFEST"
(cd "$R2" && tar -cf - MANIFEST database.dump env cold-master.key cold.tar etc-exsiem.tar cluster-tls.tar uploads.tar) \
  | GNUPGHOME="$(mktemp -d)" gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$TMP/pass" --symmetric -o "$TMP/miscounted.exsiem-dr" 2>/dev/null
"$REC" restore "$TMP/miscounted.exsiem-dr" --overwrite-live --passphrase-file "$TMP/pass" > "$TMP/neg6.log" 2>&1; rc=$?
check "row counts that differ from the manifest: refused with 5, the difference shown (rc=$rc)" \
    bash -c '[[ $1 == 5 ]] && grep -q "public.audit_checkpoints 2" "$2" && grep -q "live install was not touched" "$2"' _ "$rc" "$TMP/neg6.log"
check "…and nothing was touched" untouched

"$REC" restore "$ARCH" --passphrase-file "$TMP/pass" > "$TMP/neg5.log" 2>&1; rc=$?
check "a live install without --overwrite-live: refused with 4 (rc=$rc)" \
    bash -c '[[ $1 == 4 ]] && grep -q "live install" "$2" && grep -q "Nothing was touched" "$2"' _ "$rc" "$TMP/neg5.log"
check "…and nothing was touched" untouched

# ── disaster: a new host — the database, cold tier, keys and PKI are gone ──────
pg_super -d postgres -c "DROP DATABASE $LIVE_DB WITH (FORCE)" >/dev/null
make_install
rm -f "$KEYFILE" "$INSTALL/cluster-tls/ca.key" "$ETC/tls/server.crt"
rm -rf "${COLD:?}"/*
# The new host's own install wrote fresh secrets; the database URL is the host's.
sed -i "s|^FIELD_ENCRYPTION_KEY=.*|FIELD_ENCRYPTION_KEY=a-fresh-install-key-that-cannot-verify-anything|; s|^EXSIEM_COLD_MASTER_KEY_RING=.*|EXSIEM_COLD_MASTER_KEY_RING=|" "$INSTALL/.env"
"$REC" restore "$ARCH" --passphrase-file "$TMP/pass" > "$TMP/restore.log" 2>&1; rc=$?
check "restore onto an empty host (rc=$rc)" test "$rc" = 0
[[ $rc == 0 ]] || tail -40 "$TMP/restore.log"
GOT="$(q "SELECT count(*) FROM audit_checkpoints") $(q "SELECT count(*) FROM tenant_parent_links WHERE tenant_id = '$CHILD'") $(q "SELECT count(*) FROM security_audit_events WHERE event_type = 'dr_probe'") $(q "SELECT count(*) FROM log_object_references")"
check "the database is back: audit checkpoints, hierarchy link, audit events, cold references (got $GOT)" test "$GOT" = "1 1 3 3"
check "verified before the swap and again in place (audit chain + every cold object)" \
    bash -c '[[ $(grep -c "^audit ok checkpoints=1 " "$1") == 2 && $(grep -c "^cold ok local=3 readable=3 encrypted=2 " "$1") == 2 ]]' _ "$TMP/restore.log"
check ".env: the archive's secrets and key ring, this host's DATABASE_URL" \
    bash -c 'grep -q "^FIELD_ENCRYPTION_KEY=$2$" "$1" && grep -q "kek-retired" "$1" && [[ $(grep -c "^DATABASE_URL=" "$1") == 1 ]] && grep -q "^DATABASE_URL=$3$" "$1" && [[ $(stat -c %a "$1") == 600 ]]' _ "$INSTALL/.env" "$FEK" "$APP_URL"
check "the cold master key file, the cluster CA key, the TLS cert and uploads are back" \
    bash -c 'grep -q "$2" "$1" && [[ $(stat -c %a "$1") == 600 ]] && [[ -f "$3/cluster-tls/ca.key" && -f "$4/tls/server.crt" && -f "$3/uploads/report.pdf" ]]' _ "$KEYFILE" "$KEY_NEW" "$INSTALL" "$ETC"
check "the cold objects are back in the cold directory" test "$(find "$COLD" -type f | wc -l)" = 3
check "the service was started after the verification" grep -q '^start exsiem' "$T_SYS"

# ── over a live install, with the flag ────────────────────────────────────────
touch "$T_STATE/active"; : > "$T_SYS"
q "INSERT INTO tenants (id, name, contact_email) VALUES ('dr-after-backup', 'x', 'x@example.invalid')" >/dev/null
"$REC" restore "$ARCH" --passphrase-file "$TMP/pass" > "$TMP/live1.log" 2>&1; rc=$?
check "a running service is a live install: refused with 4 (rc=$rc)" bash -c '[[ $1 == 4 ]] && grep -q "service is running" "$2"' _ "$rc" "$TMP/live1.log"
"$REC" restore "$ARCH" --overwrite-live --no-start --passphrase-file "$TMP/pass" > "$TMP/live2.log" 2>&1; rc=$?
check "--overwrite-live restores over it (rc=$rc)" test "$rc" = 0
[[ $rc == 0 ]] || tail -30 "$TMP/live2.log"
check "the service was stopped before the swap and not started (--no-start)" \
    bash -c 'grep -q "^stop exsiem" "$1" && ! grep -q "^start exsiem" "$1"' _ "$T_SYS"
check "the recovered database is the archive's (the later tenant is gone)" test "$(q "SELECT count(*) FROM tenants WHERE id = 'dr-after-backup'")" = 0
PREV=$(dbs_like | grep "^${LIVE_DB}_dr_previous_" | head -1)
check "the replaced database is kept as ${LIVE_DB}_dr_previous_<ts>, with the later tenant" \
    test -n "$PREV" -a "$(qdb "$PREV" "SELECT count(*) FROM tenants WHERE id = 'dr-after-backup'")" = 1
check "the replaced files are kept in the root-only pre-recovery directory" \
    bash -c 'd=$(ls -d "$1"-backup/pre-recovery-* 2>/dev/null | tail -1); [[ -f "$d/env" && -f "$d/previous-database" && $(stat -c %a "$d") == 700 ]]' _ "$INSTALL"
check "no staging database is left" bash -c '! grep -q _dr_staging_ <<<"$1"' _ "$(dbs_like)"

# ── the restore-time verification is real ─────────────────────────────────────
# An archive of a deployment whose audit trail was altered, and whose cold key
# file no longer matches its objects: backup records it, a drill refuses it.
(cd "$REPO_ROOT" && DATABASE_URL="$APP_URL" FIELD_ENCRYPTION_KEY="$FEK" npx tsx tests/_deployment-recovery-seed.ts tamper >/dev/null 2>&1)
openssl rand -hex 32 > "$KEYFILE"
"$REC" backup --out "$OUT/bad" --passphrase-file "$TMP/pass" > "$TMP/bad-backup.log" 2>&1; rc=$?
[[ $rc == 0 ]] || tail -20 "$TMP/bad-backup.log"
check "backup of a broken deployment completes and says the chain does not verify (rc=$rc)" \
    bash -c '[[ $1 == 0 ]] && grep -q "audit chain does NOT verify" "$2"' _ "$rc" "$TMP/bad-backup.log"
BAD=$(find "$OUT/bad" -maxdepth 1 -name 'exsiem-deployment-*.exsiem-dr' -print -quit)
LIVE_COUNT=$(q "SELECT count(*) FROM tenants")
"$REC" restore "$BAD" --overwrite-live --passphrase-file "$TMP/pass" > "$TMP/bad-restore.log" 2>&1; rc=$?
check "restore of it: the staged copy fails verification, refused with 5 (rc=$rc)" \
    bash -c '[[ $1 == 5 ]] && grep -q "^FAIL audit checkpoint" "$2" && grep -q "does not decrypt under the restored keyring" "$2" && grep -q "live install was not touched" "$2"' _ "$rc" "$TMP/bad-restore.log"
check "…the live database is the same one and no staging database is left" \
    bash -c '[[ "$1" == "$2" ]] && ! grep -q _dr_staging_ <<<"$3"' _ "$(q "SELECT count(*) FROM tenants")" "$LIVE_COUNT" "$(dbs_like)"

# ── uninstall.sh is paired with it ────────────────────────────────────────────
# It removes the helper, and drops exactly the <db>_dr_staging_/<db>_dr_previous_
# databases a restore leaves (the role cannot be dropped while they exist) — not
# the install's own database and not a lookalike.
check "uninstall.sh removes and checks the exsiem-recovery helper" \
    bash -c '[[ $(grep -c "/usr/local/bin/exsiem-recovery" "$1") -ge 2 ]]' _ "$REPO_ROOT/uninstall.sh"
pg_super -d postgres -c "CREATE DATABASE ${LIVE_DB}_dr_staging_20260101_000000 OWNER $ROLE" >/dev/null
pg_super -d postgres -c "CREATE DATABASE ${LIVE_DB}_dr_previous_backup OWNER $ROLE" >/dev/null
pg_super -d postgres -c "CREATE DATABASE ${LIVE_DB}x_dr_previous_20260101_000000 OWNER $ROLE" >/dev/null
U_OUT=$(PATH="$ORIG_PATH" bash -c 'source "$1" >/dev/null 2>&1; DB_NAME="$2"; _still_recovery_databases && echo "before:present"; remove_recovery_databases >/dev/null 2>&1; _still_recovery_databases || echo "after:gone"' _ "$REPO_ROOT/uninstall.sh" "$LIVE_DB" 2>&1)
LEFT=$(dbs_like | LC_ALL=C sort | tr '\n' ' ')
check "uninstall: recovery databases found, then dropped (got: $U_OUT)" bash -c '[[ "$1" == *before:present* && "$1" == *after:gone* ]]' _ "$U_OUT"
check "uninstall: the install's database and the lookalikes are untouched (left: $LEFT)" \
    test "$LEFT" = "$LIVE_DB ${LIVE_DB}_dr_previous_backup ${LIVE_DB}x_dr_previous_20260101_000000 "

# The in-app backups say they are tenant exports and name this path for a
# deployment (the field is part of every archive's recoveryScope).
check "the in-app recoveryScope points at exsiem-recovery for whole-deployment recovery" \
    grep -q 'wholeDeploymentRecoveryProcedure: "sudo exsiem-recovery backup' "$REPO_ROOT/server/secureBackupService.ts"

# ── this run cleans up after itself, and after nobody else ────────────────────
cleanup_db
check "cleanup dropped every database and the role this run created" \
    bash -c '[[ -z "$1" && -z "$2" ]]' _ "$(dbs_like)" "$(pg_super -d postgres -c "SELECT 1 FROM pg_roles WHERE rolname = '$ROLE'")"
check "cleanup left a database it did not create ($BYSTANDER_DB) alone" db_exists "$BYSTANDER_DB"
check "no cleanup in this file selects databases by the shared exsiem_dr_ prefix" \
    bash -c '! grep -nE "LIKE .exsiem.{0,4}_dr.{0,4}_%" "$1"' _ "${BASH_SOURCE[0]}"

echo ""
echo "deployment-recovery-roundtrip: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
