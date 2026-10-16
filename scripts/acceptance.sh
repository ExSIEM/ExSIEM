#!/bin/bash
#
# Independent acceptance run — the five checks a fresh-install acceptance must pass.
# One command, real Postgres, real code, real host: no mocks, PASS/FAIL per item.
#
#   1. A fresh database starts with readiness 503, then becomes 200 only after
#      rules load.
#   2. An attack sent immediately after readiness becomes 200 creates a searchable
#      log, alert, offense, and evidence mapping.
#   3. Identical direct and agent syslog events store equivalent forensic fields
#      and trigger equivalent detections.
#   4. install.sh --offline fails without changing the host when prerequisites are
#      absent.
#   5. The production dependency audit remains at zero vulnerabilities.
#
# Items 1-3 run in-process against a FRESH schema-only DB via tests/acceptance-e2e.test.ts
# (drives the exact functions the HTTP/ingest routes call after auth). Items 4-5 are
# host/dependency checks.
#
# Usage:
#   scripts/acceptance.sh                 # full run (needs a reachable Postgres superuser)
#   ACCEPT_DB=exsiem_accept scripts/acceptance.sh
#
# Environment (all optional — sane defaults):
#   PGHOST(127.0.0.1) PGPORT(5433) PGSUPER(postgres) ACCEPT_DB(exsiem_accept)
#   PG_RUN_AS         run psql/createdb through this user (e.g. postgres) via runuser
#   SKIP_INSTALLER=1  skip item 4 (e.g. when not root)
#
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5433}"
PGSUPER="${PGSUPER:-postgres}"
ACCEPT_DB="${ACCEPT_DB:-exsiem_accept}"
PG_RUN_AS="${PG_RUN_AS:-}"

C_G=$'\e[32m'; C_R=$'\e[31m'; C_Y=$'\e[33m'; C_B=$'\e[1m'; C_0=$'\e[0m'
PASS_N=0; FAIL_N=0; SKIP_N=0
declare -a RESULTS

pass() { PASS_N=$((PASS_N+1)); RESULTS+=("${C_G}PASS${C_0}  $1"); echo "${C_G}[PASS]${C_0} $1"; }
fail() { FAIL_N=$((FAIL_N+1)); RESULTS+=("${C_R}FAIL${C_0}  $1"); echo "${C_R}[FAIL]${C_0} $1"; }
skip() { SKIP_N=$((SKIP_N+1)); RESULTS+=("${C_Y}SKIP${C_0}  $1"); echo "${C_Y}[SKIP]${C_0} $1"; }
step() { echo; echo "${C_B}══ $1 ══${C_0}"; }

# psql/createdb/dropdb, optionally wrapped in runuser (needed when the caller is
# root but the cluster only trusts a specific unix user).
pg() {
  local bin="$1"; shift
  if [[ -n "$PG_RUN_AS" ]]; then runuser -u "$PG_RUN_AS" -- "$bin" "$@"; else "$bin" "$@"; fi
}
SUPER_URL="postgresql://${PGSUPER}@${PGHOST}:${PGPORT}/postgres"
ACCEPT_URL="postgresql://${PGSUPER}@${PGHOST}:${PGPORT}/${ACCEPT_DB}"

# ─────────────────────────────────────────────────────────────────────────────
# Items 1-3 : fresh DB + in-process pipeline
# ─────────────────────────────────────────────────────────────────────────────
step "Provision a FRESH acceptance database ($ACCEPT_DB)"
E2E_OK=0
if ! pg psql "$SUPER_URL" -tAc "SELECT 1" >/dev/null 2>&1; then
  echo "  Cannot reach Postgres superuser at $SUPER_URL — items 1-3 cannot run."
  skip "Items 1-3 (readiness / attack e2e / syslog parity) — no database"
else
  pg psql "$SUPER_URL" -c "DROP DATABASE IF EXISTS ${ACCEPT_DB} WITH (FORCE);" >/dev/null 2>&1 \
    || pg psql "$SUPER_URL" -c "DROP DATABASE IF EXISTS ${ACCEPT_DB};" >/dev/null 2>&1
  if pg psql "$SUPER_URL" -c "CREATE DATABASE ${ACCEPT_DB};" >/dev/null 2>&1; then
    echo "  Created ${ACCEPT_DB}; applying schema (db-push bootstraps pg_trgm)…"
    # mktemp: a fixed /tmp log is pre-creatable by any local user, which is how
    # the installer's own schema push was made to fail (EXSIEM-108-002).
    acc_push_log="$(mktemp)"
    if DATABASE_URL="$ACCEPT_URL" node tools/db-push.cjs --force >"$acc_push_log" 2>&1; then
      echo "  Schema applied."
      step "Items 1-3: readiness gate, attack→log/alert/offense/evidence, syslog parity"
      if DATABASE_URL="$ACCEPT_URL" npx tsx tests/acceptance-e2e.test.ts; then
        E2E_OK=1
      fi
    else
      echo "  Schema push FAILED (see $acc_push_log):"; tail -20 "$acc_push_log"
    fi
  else
    echo "  CREATE DATABASE failed — items 1-3 cannot run."
  fi
fi
if [[ "$E2E_OK" == "1" ]]; then
  pass "Item 1: fresh DB readiness 503 → 200 only after rules load"
  pass "Item 2: attack after ready → searchable log + alert + offense + evidence"
  pass "Item 3: direct vs agent syslog — forensic-field + detection parity"
elif [[ $SKIP_N -eq 0 ]]; then
  fail "Items 1-3: acceptance-e2e in-process suite (see output above)"
fi

# ─────────────────────────────────────────────────────────────────────────────
# Item 4 : install.sh --offline fails without changing the host
# ─────────────────────────────────────────────────────────────────────────────
step "Item 4: install.sh --offline fails clean when prerequisites are absent"
if [[ "${SKIP_INSTALLER:-}" == "1" ]]; then
  skip "Item 4: installer offline preflight (SKIP_INSTALLER=1)"
elif [[ $EUID -ne 0 ]]; then
  skip "Item 4: installer offline preflight (needs root; re-run as root or set SKIP_INSTALLER=1)"
else
  # Snapshot host markers the installer would create/mutate if it got past preflight.
  snap() {
    { getent passwd exsiem >/dev/null 2>&1 && echo "user:exsiem"; } || true
    for p in /opt/exsiem /etc/nginx/sites-available/exsiem /etc/nginx/sites-enabled/exsiem \
             /etc/systemd/system/exsiem.service /etc/exsiem /var/log/exsiem; do
      [[ -e "$p" ]] && echo "path:$p"
    done
    command -v dpkg >/dev/null 2>&1 && echo "pkgs:$(dpkg -l 2>/dev/null | grep -c '^ii')"
  }
  BEFORE="$(snap)"
  set +e
  OUT="$(EXSIEM_ALLOW_UNSUPPORTED_OS=1 bash install.sh --offline --mode standalone --yes --tls-self-signed 2>&1)"
  RC=$?
  set -e 2>/dev/null || true
  AFTER="$(snap)"
  echo "  installer exit code: $RC"
  UNCHANGED=0; [[ "$BEFORE" == "$AFTER" ]] && UNCHANGED=1
  if [[ $RC -ne 0 && $UNCHANGED -eq 1 ]] && echo "$OUT" | grep -qi "NOTHING has been changed"; then
    echo "  → non-zero exit, host markers unchanged, explicit no-change message present."
    echo "$OUT" | grep -iE "prerequisites are missing|- nginx|- rsync|- ss|NOTHING has been changed" | sed 's/^/    /'
    pass "Item 4: --offline aborts (exit $RC) with the host unchanged"
  else
    echo "  BEFORE: $BEFORE"; echo "  AFTER : $AFTER"
    echo "  ---- installer output (tail) ----"; echo "$OUT" | tail -25 | sed 's/^/    /'
    fail "Item 4: --offline did not fail cleanly / host may have changed (rc=$RC unchanged=$UNCHANGED)"
  fi
fi

# ─────────────────────────────────────────────────────────────────────────────
# Item 5 : production dependency audit = zero vulnerabilities
# ─────────────────────────────────────────────────────────────────────────────
step "Item 5: production dependency audit = 0 vulnerabilities"
AUDIT_JSON="$(npm audit --omit=dev --json 2>/dev/null)"
TOTAL="$(printf '%s' "$AUDIT_JSON" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const j=JSON.parse(s);const t=j.metadata&&j.metadata.vulnerabilities&&j.metadata.vulnerabilities.total;console.log(Number.isFinite(t)?t:"ERR")}catch(e){console.log("ERR")}})')"
echo "  npm audit --omit=dev total vulnerabilities: $TOTAL"
if [[ "$TOTAL" == "0" ]]; then
  pass "Item 5: production dependency audit reports 0 vulnerabilities"
else
  fail "Item 5: production dependency audit reports $TOTAL vulnerabilities"
fi

# ─────────────────────────────────────────────────────────────────────────────
step "Acceptance summary"
for r in "${RESULTS[@]}"; do echo "  $r"; done
echo
echo "  ${C_G}${PASS_N} passed${C_0}, ${C_R}${FAIL_N} failed${C_0}, ${C_Y}${SKIP_N} skipped${C_0}"
[[ $FAIL_N -eq 0 ]] && exit 0 || exit 1
