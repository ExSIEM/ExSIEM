#!/usr/bin/env bash
# Fresh-install validator. Checks every assertion a clean Ubuntu 24 LTS
# install should satisfy. Each check echoes ✓ or ❌ + explanation.
# Exits with the number of failed checks.
#
# Usage:
#   sudo bash tools/validate-install.sh          # audit only
#   sudo bash tools/validate-install.sh --fix    # auto-create missing dirs / secrets
#
# --fix handles the safe cases:
#   - Creates /var/lib/exsiem/cold with correct ownership
#   - Appends EXSIEM_COLD_MASTER_KEY=<random-hex> to .env if missing
#   - Runs CREATE EXTENSION IF NOT EXISTS pg_trgm
#
# It will NOT touch the schema, the running service, or anything that
# could corrupt data — those require a full install.sh run.
set +e

FIX_MODE=false
[[ "$1" == "--fix" ]] && FIX_MODE=true

INSTALL_DIR="${EXSIEM_INSTALL_DIR:-/opt/exsiem}"
SYSTEMD_UNIT="/etc/systemd/system/exsiem.service"

# Derive the real install's identity from what install.sh actually wrote, so the
# validator matches the deployment instead of assuming defaults. Precedence for
# each value: explicit env override → the installed artifact (systemd unit / .env)
# → the installer's own default.
#   • SERVICE_USER: systemd unit's User= is authoritative (that's who the service
#     runs as, hence who must own the dirs); fall back to EXSIEM_SERVICE_USER, then
#     the installer default 'exsiem'.
#   • PORT: the install .env's PORT is authoritative for the HTTP listener + health URL.
_unit_user=""
[[ -r "$SYSTEMD_UNIT" ]] && _unit_user=$(grep -m1 '^User=' "$SYSTEMD_UNIT" 2>/dev/null | cut -d= -f2- | tr -d '[:space:]')
SERVICE_USER="${EXSIEM_SERVICE_USER:-${_unit_user:-exsiem}}"

_env_port=""
[[ -r "$INSTALL_DIR/.env" ]] && _env_port=$(grep -m1 '^PORT=' "$INSTALL_DIR/.env" 2>/dev/null | cut -d= -f2- | tr -cd '0-9')
APP_PORT="${APP_PORT:-${_env_port:-5000}}"

#   • DB_NAME: the install .env's DATABASE_URL is authoritative. It used to be a
#     bare `${EXSIEM_DB_NAME:-exsiem_db}` — the one value in this block that did
#     NOT follow the rule the block describes, and install.sh does not pass
#     EXSIEM_DB_NAME when it invokes this script. So any install using the
#     documented `--db-name` flag was validated against a database that does not
#     exist, and every DB check failed. Measured on a healthy Ubuntu 24.04
#     install with `--db-name exsiem_gate2`: 25 failures, including "table: users
#     MISSING — likely drizzle-kit push didn't run", while the database in fact
#     held all 170 tables.
#
#     That direction of wrongness is its own hazard. A validator that cries
#     catastrophe on a good install is one operators learn to wave through, and
#     then it cannot do the job it exists for.
_env_db=""
if [[ -r "$INSTALL_DIR/.env" ]]; then
  # Take the path component of the URL, minus any ?query — postgresql://u:p@h:p/NAME?sslmode=require
  _env_db=$(grep -m1 '^DATABASE_URL=' "$INSTALL_DIR/.env" 2>/dev/null \
            | cut -d= -f2- | sed -e 's/[?].*$//' -e 's#/*$##' -e 's#.*/##')
fi
DB_NAME="${EXSIEM_DB_NAME:-${_env_db:-exsiem_db}}"

#   • WHERE the database is: also from DATABASE_URL. Every database check here
#     used to run `sudo -u postgres psql` — the local superuser on a local
#     server. A manager installed with --db-host, and every ingest node, has no
#     PostgreSQL of its own, so on those all of them failed: 27 failures on a
#     healthy manager whose remote database held all 202 tables, starting with
#     "PostgreSQL not accepting connections". The same wrongness as the DB_NAME
#     case above, one field over.
#
#     A remote database is asked the way the application asks it — over TCP, as
#     the install's own role — with the password read from the install's
#     .pgpass, so it never appears on a command line.
_db_url=""
if [[ -r "$INSTALL_DIR/.env" ]]; then
  _db_url=$(grep -m1 '^DATABASE_URL=' "$INSTALL_DIR/.env" 2>/dev/null | cut -d= -f2- | tr -d '"'"'")
fi
_db_auth="${_db_url#*://}"                      # user:pass@host:port/name?query
_db_hostport="${_db_auth#*@}"; _db_hostport="${_db_hostport%%/*}"; _db_hostport="${_db_hostport%%\?*}"
DB_USER="${_db_auth%%@*}"; DB_USER="${DB_USER%%:*}"
[[ "$_db_auth" == *@* ]] || { DB_USER=""; _db_hostport=""; }
if [[ "$_db_hostport" == \[*\]* ]]; then            # [v6-address]:port
  DB_HOST="${_db_hostport%%]*}"; DB_HOST="${DB_HOST#[}"
  DB_PORT="${_db_hostport##*]}"; DB_PORT="${DB_PORT#:}"
else
  DB_HOST="${_db_hostport%%:*}"
  DB_PORT=""; [[ "$_db_hostport" == *:* ]] && DB_PORT="${_db_hostport##*:}"
fi
DB_PORT="${DB_PORT:-5432}"
DB_REMOTE=false
case "$DB_HOST" in ""|localhost|127.0.0.1|::1) ;; *) DB_REMOTE=true ;; esac
# One query against the install's database, wherever it is. $1 = SQL.
dbq() {
  if [[ "$DB_REMOTE" == true ]]; then
    PGPASSFILE="$INSTALL_DIR/.pgpass" PGCONNECT_TIMEOUT=8 psql -w -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -tA -c "$1"
  else
    sudo -u postgres psql -d "$DB_NAME" -tA -c "$1"
  fi
}
# If the caller didn't pin a full URL, build it from the resolved port.
APP_URL="${EXSIEM_URL:-http://localhost:${APP_PORT}}"
LOGDIR="${EXSIEM_LOG_DIR:-/var/log/exsiem}"
FAILS=0
FIXED=0

pass()  { echo "  ✓ $1"; }
fail()  { echo "  ❌ $1"; FAILS=$((FAILS + 1)); }
warn()  { echo "  ⚠️  $1"; }
fix()   { echo "  🔧 fixed: $1"; FIXED=$((FIXED + 1)); }
section(){ echo ""; echo "─── $1 ───────────────────────────────────"; }

# ── 1. System dependencies ────────────────────────────────────────
section "1. System dependencies"
command -v node >/dev/null && [[ "$(node --version | sed 's/v//' | cut -d. -f1)" -ge 22 ]] \
  && pass "Node.js 22+ ($(node --version))" || fail "Node.js 22+ not found"
command -v psql >/dev/null && pass "psql ($(psql --version | awk '{print $3}'))" \
  || fail "psql not found"
command -v openssl >/dev/null && pass "openssl present" || fail "openssl not found"
if [[ "$DB_REMOTE" == true ]]; then
  if dbq "SELECT 1" 2>/dev/null | grep -qx 1; then
    pass "PostgreSQL on ${DB_HOST}:${DB_PORT} accepts this install's login"
  else
    fail "PostgreSQL on ${DB_HOST}:${DB_PORT} did not accept this install's login (network, firewall, pg_hba.conf or password)"
  fi
else
  sudo -u postgres pg_isready >/dev/null 2>&1 && pass "PostgreSQL accepting connections" \
    || fail "PostgreSQL not accepting connections"
fi

# ── 2. Install directory layout ──────────────────────────────────
section "2. Install directory layout"
[[ -d "$INSTALL_DIR" ]] && pass "$INSTALL_DIR exists" || fail "$INSTALL_DIR missing"
for f in dist/index.js dist/parquetWorker.cjs dist/syslogWorker.js dist/public/index.html .env; do
  [[ -e "$INSTALL_DIR/$f" ]] && pass "$f present" || fail "$f MISSING"
done
[[ -d "$INSTALL_DIR/node_modules" ]] && pass "node_modules present" || fail "node_modules MISSING"
[[ -x "$INSTALL_DIR/node_modules/.bin/drizzle-kit" ]] && pass "drizzle-kit binary present" \
  || fail "drizzle-kit binary missing — schema migrations won't apply"

# ── 3. .env required vars ───────────────────────────────────────
section "3. .env required vars"
ENV="$INSTALL_DIR/.env"
if [[ ! -f "$ENV" ]]; then
  fail "$ENV missing — skipping env checks"
else
  for var in DATABASE_URL SESSION_SECRET FIELD_ENCRYPTION_KEY EXSIEM_INSTALL_ID EXSIEM_COLD_MASTER_KEY HOST PORT; do
    val=$(grep "^${var}=" "$ENV" | head -1 | cut -d= -f2-)
    if [[ -n "$val" ]]; then
      # Sanity check key lengths
      case "$var" in
        EXSIEM_COLD_MASTER_KEY) [[ ${#val} -eq 64 ]] && pass "$var (64 hex chars)" || fail "$var wrong length (${#val}, expected 64)" ;;
        SESSION_SECRET)        [[ ${#val} -ge 32 ]] && pass "$var (${#val} chars)" || fail "$var too short (${#val}, expected ≥32)" ;;
        FIELD_ENCRYPTION_KEY)  [[ ${#val} -ge 32 ]] && pass "$var (${#val} chars)" || fail "$var too short (${#val}, expected ≥32)" ;;
        *)                     pass "$var present" ;;
      esac
    else
      if [[ "$var" == "EXSIEM_COLD_MASTER_KEY" ]] && grep -qE "^EXSIEM_COLD_MASTER_KEY_FILE=.+" "$ENV" 2>/dev/null; then
        # File/KMS-managed key: the operator deliberately left the inline value
        # empty and set EXSIEM_COLD_MASTER_KEY_FILE. coldTierEncryption reads that
        # file ONLY when the inline key is empty, so appending an inline key here
        # would override it — re-keying and orphaning existing cold-tier data.
        pass "$var not set (using EXSIEM_COLD_MASTER_KEY_FILE)"
      elif [[ "$FIX_MODE" == true && "$var" == "EXSIEM_COLD_MASTER_KEY" ]]; then
        # Never append through a symlink: this runs as root (from exsiem-update)
        # against a file in the service user's directory.
        if [[ -L "$ENV" ]]; then fail "$ENV is a symlink — refusing to append to it"; continue; fi
        echo "EXSIEM_COLD_MASTER_KEY=$(openssl rand -hex 32)" >> "$ENV"
        fix "appended EXSIEM_COLD_MASTER_KEY to $ENV"
      else
        fail "$var MISSING from .env"
      fi
    fi
  done
fi

# ── 4. PostgreSQL extensions ────────────────────────────────────
section "4. PostgreSQL extensions"
REQUIRED_EXTENSIONS=(pg_trgm)   # drizzle-kit push creates gin_trgm_ops indexes
for ext in "${REQUIRED_EXTENSIONS[@]}"; do
  if dbq "SELECT 1 FROM pg_extension WHERE extname='$ext'" 2>/dev/null | grep -q 1; then
    pass "$ext extension enabled"
  else
    if [[ "$FIX_MODE" == true ]]; then
      dbq "CREATE EXTENSION IF NOT EXISTS $ext" >/dev/null 2>&1 \
        && fix "enabled $ext extension" \
        || fail "$ext extension NOT enabled and --fix failed (need superuser?$([[ "$DB_REMOTE" == true ]] && echo " — enable it on the database node: sudo -u postgres psql -d $DB_NAME -c 'CREATE EXTENSION $ext'"))"
    else
      fail "$ext extension NOT enabled — trigram substring search will seq-scan"
    fi
  fi
done

# ── 5. Critical tables ──────────────────────────────────────────
section "5. Critical tables"
for tbl in users tenants security_logs offenses alerts correlation_rules log_object_references log_storage_buckets saved_searches log_rollup_hourly log_rollup_distinct_hourly ai_models soar_playbooks; do
  if dbq "SELECT 1 FROM information_schema.tables WHERE table_name='$tbl'" 2>/dev/null | grep -q 1; then
    pass "table: $tbl"
  else
    fail "table: $tbl MISSING — likely drizzle-kit push didn't run"
  fi
done

# ── 6. Session-added columns ────────────────────────────────────
section "6. Session-added columns"
for pair in \
  "log_object_references:column_stats" \
  "log_object_references:uncompressed_bytes" \
  "log_object_references:encryption_algorithm" \
  "log_object_references:encryption_iv" \
  "log_object_references:encryption_auth_tag" \
  "log_storage_buckets:storage_format" \
  "saved_searches:cached_rows" \
  "saved_searches:cached_total_count" \
  "saved_searches:cached_at" \
  "tenants:api_quota_per_minute" \
; do
  tbl=${pair%%:*}; col=${pair##*:}
  if dbq "SELECT 1 FROM information_schema.columns WHERE table_name='$tbl' AND column_name='$col'" 2>/dev/null | grep -q 1; then
    pass "$tbl.$col"
  else
    fail "$tbl.$col MISSING"
  fi
done

# ── 7. Service runtime ──────────────────────────────────────────
section "7. Service runtime"
if curl -sf -m 3 "$APP_URL/api/health" | grep -q '"status":"healthy"'; then
  pass "$APP_URL/api/health returns healthy"
else
  fail "$APP_URL/api/health not healthy — check: journalctl -u exsiem -n 100 (or /var/log/exsiem/ExSIEM-*.log)"
fi

# ── 8. Critical endpoints (unauthenticated paths only) ──────────
section "8. Unauthenticated endpoints"
for path in /api/health /api/setup/status /api/auth/setup-status; do
  code=$(curl -s -o /dev/null -w "%{http_code}" -m 3 "$APP_URL$path")
  [[ "$code" =~ ^(200|401)$ ]] && pass "$path → $code" || fail "$path → $code (expected 200 or 401)"
done

# ── 9. Build artifact integrity ─────────────────────────────────
section "9. Build artifact integrity"
DIST="$INSTALL_DIR/dist/index.js"
if [[ -f "$DIST" ]]; then
  SIZE=$(stat -c%s "$DIST")
  [[ "$SIZE" -gt 5000000 ]] && pass "dist/index.js size sane ($((SIZE/1024/1024)) MB)" \
    || fail "dist/index.js too small ($SIZE bytes — corrupt?)"
  # Check key modules are bundled
  for mod in coldTierEncryption parquetColdWriter messageBloom rollupRefresher hyperloglog tenantQuotas ingestThreatScoring; do
    grep -q "$mod" "$DIST" && pass "module bundled: $mod" || fail "module NOT bundled: $mod"
  done
fi

# ── 10. Log directory permissions ───────────────────────────────
section "10. Log directory"
# LOGDIR + SERVICE_USER are resolved from the environment / the real install up top.
if [[ -d "$LOGDIR" ]]; then
  owner=$(stat -c "%U" "$LOGDIR")
  if [[ "$owner" == "$SERVICE_USER" ]]; then
    pass "$LOGDIR owned by $SERVICE_USER"
  else
    fail "$LOGDIR owned by $owner (expected $SERVICE_USER) — service will EACCES on log writes"
  fi
else
  fail "$LOGDIR missing"
fi

# ── 11. Cold-tier export dir ────────────────────────────────────
section "11. Cold-tier export dir"
COLD=${COLD_EXPORT_DIR:-/var/lib/exsiem/cold}
if [[ -d "$COLD" ]]; then
  pass "$COLD exists"
  owner=$(stat -c "%U" "$COLD")
  if [[ "$owner" == "$SERVICE_USER" ]]; then
    pass "$COLD owned by $SERVICE_USER"
  elif [[ "$FIX_MODE" == true ]]; then
    # chown the dir actually being validated ($COLD honours COLD_EXPORT_DIR); for
    # the default layout also fix the /var/lib/exsiem parent so the service can
    # traverse into it. Previously this chowned the hardcoded /var/lib/exsiem
    # regardless — a no-op for a custom COLD_EXPORT_DIR, which stayed root-owned
    # and unwritable while the check reported success.
    if chown -R "$SERVICE_USER:$SERVICE_USER" "$COLD" 2>/dev/null; then
      [[ "$COLD" == /var/lib/exsiem/* ]] && chown "$SERVICE_USER:$SERVICE_USER" /var/lib/exsiem 2>/dev/null
      fix "chown'd $COLD to $SERVICE_USER"
    else
      fail "$COLD owned by $owner — chown failed"
    fi
  else
    fail "$COLD owned by $owner (expected $SERVICE_USER)"
  fi
else
  if [[ "$FIX_MODE" == true ]]; then
    if mkdir -p "$COLD" && chown -R "$SERVICE_USER:$SERVICE_USER" "$COLD" 2>/dev/null; then
      [[ "$COLD" == /var/lib/exsiem/* ]] && chown "$SERVICE_USER:$SERVICE_USER" /var/lib/exsiem 2>/dev/null
      fix "created $COLD owned by $SERVICE_USER"
    else
      fail "$COLD missing — mkdir failed"
    fi
  else
    fail "$COLD missing — cold-tier writes will fail"
  fi
fi

# ── 12. Background workers responding ───────────────────────────
section "12. Background workers (via /api/dashboards endpoints)"
# Don't have auth here. Just verify routes are registered (200 OR 401, both
# mean the route exists; 404 = not registered).
for path in /api/dashboards/top /api/dashboards/distinct; do
  code=$(curl -s -o /dev/null -w "%{http_code}" -m 3 "$APP_URL$path?windowHours=24")
  [[ "$code" != "404" ]] && pass "$path registered (got $code)" || fail "$path returns 404 — route not registered"
done

# ── 13. Systemd unit sanity ─────────────────────────────────────
section "13. Systemd unit sanity"
UNIT="$SYSTEMD_UNIT"
if [[ -f "$UNIT" ]]; then
  pass "$UNIT exists"
  # ProtectSystem=strict masks /var/lib read-only — must whitelist /var/lib/exsiem
  # or the cold-tier writer hits EROFS at runtime even with correct ownership.
  if grep -q '^ProtectSystem=strict' "$UNIT"; then
    if grep -q '^ReadWritePaths=.*/var/lib/exsiem' "$UNIT"; then
      pass "/var/lib/exsiem in ReadWritePaths"
    else
      fail "/var/lib/exsiem MISSING from ReadWritePaths — cold-tier writes will EROFS under systemd"
    fi
    if grep -q '^ReadWritePaths=.*/var/log/exsiem' "$UNIT"; then
      pass "/var/log/exsiem in ReadWritePaths"
    else
      fail "/var/log/exsiem MISSING from ReadWritePaths — log writes will EROFS under systemd"
    fi
  fi
  # EnvironmentFile is how secrets reach the service
  if grep -q "^EnvironmentFile=$INSTALL_DIR/.env" "$UNIT"; then
    pass "EnvironmentFile points to $INSTALL_DIR/.env"
  else
    fail "EnvironmentFile does not point to $INSTALL_DIR/.env — secrets won't load"
  fi
  # StartLimit settings prevent systemd from giving up after 5 fast restarts.
  # Without these, a brief PG outage during boot can perma-fail the unit.
  if grep -q '^StartLimitBurst=' "$UNIT"; then
    pass "StartLimitBurst set (resilient to flap-recovery loops)"
  else
    fail "StartLimitBurst not set — systemd will give up after default 5/10s"
  fi
  # TimeoutStartSec — cluster cold start can exceed the systemd default 90s
  if grep -q '^TimeoutStartSec=' "$UNIT"; then
    pass "TimeoutStartSec set (cluster cold start fits)"
  else
    fail "TimeoutStartSec not set — slow boot may be killed at 90s default"
  fi
  # Service should be enabled (will survive reboot)
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if systemctl is-enabled exsiem >/dev/null 2>&1; then
      pass "exsiem.service enabled (survives reboot)"
    else
      fail "exsiem.service NOT enabled — won't restart on boot"
    fi
    if systemctl is-active exsiem >/dev/null 2>&1; then
      pass "exsiem.service active"
    else
      fail "exsiem.service NOT active"
    fi
  else
    pass "systemd not active (skipping is-enabled/is-active checks)"
  fi
else
  # init.d fallback or container without systemd — informational only
  echo "  (no systemd unit file — assuming init.d or container init)"
fi

# ── 14. Logrotate config ────────────────────────────────────────
section "14. Logrotate"
LROTATE=/etc/logrotate.d/exsiem
if [[ -f "$LROTATE" ]]; then
  pass "$LROTATE exists"
  if grep -q "/var/log/exsiem" "$LROTATE"; then
    pass "logrotate covers /var/log/exsiem"
  else
    fail "logrotate file present but doesn't cover /var/log/exsiem"
  fi
else
  fail "$LROTATE missing — logs will grow unbounded"
fi

# ── 15. Default tenant exists ───────────────────────────────────
section "15. Default tenant"
TENANT_COUNT=$(dbq "SELECT count(*) FROM tenants" 2>/dev/null || echo "ERR")
if [[ "$TENANT_COUNT" == "ERR" ]]; then
  fail "could not query tenants table"
elif [[ "$TENANT_COUNT" -ge 1 ]]; then
  pass "$TENANT_COUNT tenant(s) provisioned"
else
  fail "0 tenants — first login will fail (no tenant context)"
fi

# ── 16a. Network listeners ──────────────────────────────────────
section "16a. Network listeners"
# APP_PORT is resolved from the install .env up top; SYSLOG_PORT stays env-overridable.
SYSLOG_PORT="${SYSLOG_PORT:-5514}"
# HTTP API
if ss -tln 2>/dev/null | awk '{print $4}' | grep -qE ":${APP_PORT}\$"; then
  pass "HTTP API listening on :$APP_PORT"
else
  fail "HTTP API NOT listening on :$APP_PORT"
fi
# Syslog TCP — non-fatal warning since some installs disable it
if ss -tln 2>/dev/null | awk '{print $4}' | grep -qE ":${SYSLOG_PORT}\$"; then
  pass "Syslog TCP listening on :$SYSLOG_PORT"
else
  echo "  (Syslog TCP not bound on :$SYSLOG_PORT — disabled?)"
fi
# Syslog UDP
if ss -uln 2>/dev/null | awk '{print $4}' | grep -qE ":${SYSLOG_PORT}\$"; then
  pass "Syslog UDP listening on :$SYSLOG_PORT"
else
  echo "  (Syslog UDP not bound on :$SYSLOG_PORT — disabled?)"
fi

# ── 16. Service log error scan ──────────────────────────────────
section "16. Service log error scan (since last start)"
# Resolve the ACTUAL log source. Under systemd the service logs to the journal
# (StandardOutput=journal), and the app's winston logger writes date-stamped
# files (ExSIEM-YYYY-MM-DD.log) — NOT a flat exsiem.log. A flat exsiem.log only
# exists on the legacy non-systemd nohup start path. Check all three.
SCANLOG=$(mktemp)
LOG_SRC=""
WINSTON_LATEST=$(find /var/log/exsiem -maxdepth 1 -name 'ExSIEM-*.log' ! -name '*-error-*' -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -1 | cut -d' ' -f2-)
if [[ -f /var/log/exsiem/exsiem.log ]]; then
  LOG_SRC="/var/log/exsiem/exsiem.log"
  cat "$LOG_SRC" > "$SCANLOG" 2>/dev/null || true
elif [[ -n "$WINSTON_LATEST" && -f "$WINSTON_LATEST" ]]; then
  LOG_SRC="$WINSTON_LATEST"
  cat "$LOG_SRC" > "$SCANLOG" 2>/dev/null || true
elif command -v journalctl >/dev/null 2>&1 && journalctl -u exsiem -n 1 --no-pager >/dev/null 2>&1; then
  LOG_SRC="journalctl -u exsiem"
  journalctl -u exsiem --no-pager -n 2000 > "$SCANLOG" 2>/dev/null || true
fi

if [[ -z "$LOG_SRC" || ! -s "$SCANLOG" ]]; then
  # No file and no journal entries — logs may be routed elsewhere. Don't hard
  # fail the whole install over a log-location mismatch; the health check (§7)
  # already proved the service is up.
  warn "no readable service log found (journal empty + no /var/log/exsiem/*.log yet) — skipping error scan"
else
  # Only scan lines emitted since the most recent "Worker N serving" marker
  # (or logger init as fallback). Falls back to last 500 lines if no marker.
  SLICE=$(awk '/Worker [0-9]+ serving on port|ExSIEM logger initialized/{found=NR} END{print found}' "$SCANLOG")
  if [[ -n "$SLICE" && "$SLICE" -gt 0 ]]; then
    RECENT=$(tail -n +"$SLICE" "$SCANLOG" | grep -cE "uncaughtException|TypeError:|ReferenceError:|ECONNREFUSED" || true)
    SCOPE="since logger init (line $SLICE)"
  else
    RECENT=$(tail -500 "$SCANLOG" | grep -cE "uncaughtException|TypeError:|ReferenceError:|ECONNREFUSED" || true)
    SCOPE="last 500 lines"
  fi
  if [[ "$RECENT" -eq 0 ]]; then
    pass "no uncaught exceptions / TypeErrors ($SCOPE) [source: $LOG_SRC]"
  else
    fail "$RECENT uncaught/TypeError lines ($SCOPE) — inspect: $LOG_SRC"
  fi
fi
rm -f "$SCANLOG" 2>/dev/null || true

# ── SUMMARY ─────────────────────────────────────────────────────
echo ""
echo "═══════════════════════════════════════════════════════════"
if [[ "$FAILS" -eq 0 ]]; then
  if [[ "$FIXED" -gt 0 ]]; then
    echo "  ✅ ALL CHECKS PASSED — install is healthy ($FIXED auto-fix(es) applied)"
  else
    echo "  ✅ ALL CHECKS PASSED — install is healthy"
  fi
else
  echo "  ❌ $FAILS check(s) failed — see above"
  if [[ "$FIX_MODE" == false ]]; then
    echo "  hint: rerun with --fix to auto-create missing dirs / secrets"
  fi
fi
echo "═══════════════════════════════════════════════════════════"
exit $FAILS
