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
DB_NAME="${EXSIEM_DB_NAME:-exsiem_db}"
APP_URL="${EXSIEM_URL:-http://localhost:5000}"
SERVICE_USER="${EXSIEM_SERVICE_USER:-exsiem}"
FAILS=0
FIXED=0

pass()  { echo "  ✓ $1"; }
fail()  { echo "  ❌ $1"; FAILS=$((FAILS + 1)); }
fix()   { echo "  🔧 fixed: $1"; FIXED=$((FIXED + 1)); }
section(){ echo ""; echo "─── $1 ───────────────────────────────────"; }

# ── 1. System dependencies ────────────────────────────────────────
section "1. System dependencies"
command -v node >/dev/null && [[ "$(node --version | sed 's/v//' | cut -d. -f1)" -ge 22 ]] \
  && pass "Node.js 22+ ($(node --version))" || fail "Node.js 22+ not found"
command -v psql >/dev/null && pass "psql ($(psql --version | awk '{print $3}'))" \
  || fail "psql not found"
command -v openssl >/dev/null && pass "openssl present" || fail "openssl not found"
sudo -u postgres pg_isready >/dev/null 2>&1 && pass "PostgreSQL accepting connections" \
  || fail "PostgreSQL not accepting connections"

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
      if [[ "$FIX_MODE" == true && "$var" == "EXSIEM_COLD_MASTER_KEY" ]]; then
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
for ext in pg_trgm; do
  if sudo -u postgres psql -d "$DB_NAME" -tA -c "SELECT 1 FROM pg_extension WHERE extname='$ext'" 2>/dev/null | grep -q 1; then
    pass "$ext extension enabled"
  else
    if [[ "$FIX_MODE" == true ]]; then
      sudo -u postgres psql -d "$DB_NAME" -c "CREATE EXTENSION IF NOT EXISTS $ext" >/dev/null 2>&1 \
        && fix "enabled $ext extension" \
        || fail "$ext extension NOT enabled and --fix failed (need superuser?)"
    else
      fail "$ext extension NOT enabled — trigram substring search will seq-scan"
    fi
  fi
done

# ── 5. Critical tables ──────────────────────────────────────────
section "5. Critical tables"
for tbl in users tenants security_logs offenses alerts correlation_rules log_object_references log_storage_buckets saved_searches log_rollup_hourly log_rollup_distinct_hourly ai_models soar_playbooks; do
  if sudo -u postgres psql -d "$DB_NAME" -tA -c "SELECT 1 FROM information_schema.tables WHERE table_name='$tbl'" 2>/dev/null | grep -q 1; then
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
  if sudo -u postgres psql -d "$DB_NAME" -tA -c "SELECT 1 FROM information_schema.columns WHERE table_name='$tbl' AND column_name='$col'" 2>/dev/null | grep -q 1; then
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
  fail "$APP_URL/api/health not healthy — check /var/log/exsiem/exsiem.log"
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
LOGDIR=/var/log/exsiem
if [[ -d "$LOGDIR" ]]; then
  owner=$(stat -c "%U" "$LOGDIR")
  if [[ "$owner" == "exsiem" ]]; then
    pass "$LOGDIR owned by exsiem"
  else
    fail "$LOGDIR owned by $owner (expected exsiem) — service will EACCES on log writes"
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
    chown -R "$SERVICE_USER:$SERVICE_USER" /var/lib/exsiem 2>/dev/null \
      && fix "chown'd $COLD to $SERVICE_USER" \
      || fail "$COLD owned by $owner — chown failed"
  else
    fail "$COLD owned by $owner (expected $SERVICE_USER)"
  fi
else
  if [[ "$FIX_MODE" == true ]]; then
    mkdir -p "$COLD" && chown -R "$SERVICE_USER:$SERVICE_USER" /var/lib/exsiem \
      && fix "created $COLD owned by $SERVICE_USER" \
      || fail "$COLD missing — mkdir failed"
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
