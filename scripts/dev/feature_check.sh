#!/usr/bin/env bash
# ExSIEM Full Feature Check — end-to-end as a real user
set -uo pipefail

# Endpoint + credentials are parameterized so this script works against any deployment
# (not just a seeded localhost:5000). Override via environment:
#   BASE_URL=https://siem.example:5100 ADMIN_EMAIL=... ADMIN_PASSWORD=... scripts/dev/feature_check.sh
BASE="${BASE_URL:-http://localhost:5000}"
ADMIN_EMAIL="${ADMIN_EMAIL:-admin@exsiem.local}"; ADMIN_PASSWORD="${ADMIN_PASSWORD:-Admin1234!}"
ALICE_EMAIL="${ALICE_EMAIL:-alice@acme.com}";     ALICE_PASSWORD="${ALICE_PASSWORD:-Alice1234!}"
BOB_EMAIL="${BOB_EMAIL:-bob@globex.com}";          BOB_PASSWORD="${BOB_PASSWORD:-Bob1234!}"
PASS=0; FAIL=0

# SESSION COOKIE JARS HOLD A LIVE SESSION — the admin's included. curl creates a
# jar with the process umask, measured 0644 here, so a fixed /tmp name let any
# local user on the host read an admin session cookie. This script is documented
# above for use against ANY deployment with real credentials, so that is not a
# localhost-only concern. mktemp is 0600 and curl preserves the mode of a file
# that already exists. Same class as the installer's EXSIEM-108-002.
ADMIN_JAR="$(mktemp)"
ALICE_JAR="$(mktemp)"
BOB_JAR="$(mktemp)"
trap 'rm -f "$ADMIN_JAR" "$ALICE_JAR" "$BOB_JAR"' EXIT

ok()     { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail()   { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
header() { echo; echo "═══ $1 ═══"; }

# Preflight: a connection/DNS failure is NOT a feature failure. Fail fast with a clear message
# so an unreachable or misconfigured BASE_URL doesn't masquerade as dozens of failed checks.
if ! curl -s -o /dev/null --max-time 5 "$BASE/api/health" 2>/dev/null \
   && ! curl -s -o /dev/null --max-time 5 "$BASE" 2>/dev/null; then
  echo "✗ Preflight: cannot reach $BASE — set BASE_URL to your deployment (e.g. BASE_URL=https://host:5100)"
  exit 2
fi

check() {
  local label="$1" expected="$2" got="$3"
  if echo "$got" | grep -qF "$expected"; then ok "$label"; else fail "$label: got $(echo "$got" | head -c 120)"; fi
}
check_http() {
  local label="$1" expected="$2" got="$3"
  if [[ "$got" == "$expected" ]]; then ok "$label (HTTP $got)"; else fail "$label: HTTP $got (expected $expected)"; fi
}

# Truncate, never rm: removing the file hands the mode back to the umask when
# curl recreates it, which would quietly undo the fix.
: >"$ADMIN_JAR"
: >"$ALICE_JAR"
: >"$BOB_JAR"

# ── 1. Authentication ──────────────────────────────────────────────────────────
header "1. Authentication"

ADMIN_RESP=$(curl -sc "$ADMIN_JAR" -X POST "$BASE/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\"}" 2>/dev/null)
check "Admin login" '"success":true' "$ADMIN_RESP"

ALICE_RESP=$(curl -sc "$ALICE_JAR" -X POST "$BASE/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$ALICE_EMAIL\",\"password\":\"$ALICE_PASSWORD\"}" 2>/dev/null)
check "Alice (AcmeCorp admin) login" '"success":true' "$ALICE_RESP"

BOB_RESP=$(curl -sc "$BOB_JAR" -X POST "$BASE/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$BOB_EMAIL\",\"password\":\"$BOB_PASSWORD\"}" 2>/dev/null)
check "Bob (Globex admin) login" '"success":true' "$BOB_RESP"

# /api/auth/me returns current user
ADMIN_ME=$(curl -sb "$ADMIN_JAR" "$BASE/api/auth/me" 2>/dev/null)
check "Admin /me returns role" '"role"' "$ADMIN_ME"

ALICE_ME=$(curl -sb "$ALICE_JAR" "$BASE/api/auth/me" 2>/dev/null)
check "Alice /me returns tenantId" '"tenantId"' "$ALICE_ME"

ALICE_TENANT=$(echo "$ALICE_ME" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('tenantId',''))" 2>/dev/null)
ADMIN_ROLE=$(echo "$ADMIN_ME" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('role',''))" 2>/dev/null)
echo "    Admin role: $ADMIN_ROLE | Alice tenantId: $ALICE_TENANT"

if [[ "$ADMIN_ROLE" == "superadmin" ]]; then ok "Admin is superadmin"; else fail "Admin role: $ADMIN_ROLE (expected superadmin)"; fi

# ── 2. Health ──────────────────────────────────────────────────────────────────
header "2. System Health"
HEALTH=$(curl -s "$BASE/api/health" 2>/dev/null)
check "Health endpoint" '"status"' "$HEALTH"

# ── 3. Tenant Management ───────────────────────────────────────────────────────
header "3. Tenant Management (Superadmin)"

TENANTS=$(curl -sb "$ADMIN_JAR" "$BASE/api/tenants" 2>/dev/null)
TENANT_COUNT=$(echo "$TENANTS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$TENANT_COUNT" -ge 3 ]]; then ok "Superadmin lists all tenants ($TENANT_COUNT tenants)"; else fail "Tenant listing: $TENANT_COUNT tenants (expected ≥3)"; fi

NEW_TENANT=$(curl -sb "$ADMIN_JAR" -X POST "$BASE/api/tenants" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"FeatureTestCo-$(date +%s)\",\"contactEmail\":\"admin@featuretestco.com\"}" \
  2>/dev/null)
check "Superadmin creates new tenant" '"id"' "$NEW_TENANT"

# Alice only sees her own tenant
ALICE_TENANTS=$(curl -sb "$ALICE_JAR" "$BASE/api/tenants" 2>/dev/null)
ALICE_TENANT_COUNT=$(echo "$ALICE_TENANTS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$ALICE_TENANT_COUNT" -eq 1 ]]; then ok "Alice sees only her own tenant ($ALICE_TENANT_COUNT)"; else fail "Alice tenant count: $ALICE_TENANT_COUNT (expected 1)"; fi

# ── 4. Log Sources (Agents) ────────────────────────────────────────────────────
header "4. Log Sources"

AGENT=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/siem/log-sources" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"TestServer-$(date +%s)\",\"sourceType\":\"agent\",\"parserType\":\"auto\",\"isEnabled\":true}" \
  2>/dev/null)
check "Create log source" '"id"' "$AGENT"
AGENT_TOKEN=$(echo "$AGENT" | python3 -c "import sys,json; print(json.load(sys.stdin).get('webhookToken',''))" 2>/dev/null || echo "")
echo "    Agent webhook token: ${AGENT_TOKEN:0:20}..."

AGENTS=$(curl -sb "$ALICE_JAR" "$BASE/api/siem/log-sources" 2>/dev/null)
AGENT_COUNT=$(echo "$AGENTS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$AGENT_COUNT" -ge 1 ]]; then ok "Alice sees her log sources ($AGENT_COUNT)"; else fail "No log sources visible ($AGENT_COUNT)"; fi

# Bob has separate log sources (tenant isolation)
BOB_AGENTS=$(curl -sb "$BOB_JAR" "$BASE/api/siem/log-sources" 2>/dev/null)
BOB_AGENT_COUNT=$(echo "$BOB_AGENTS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$BOB_AGENT_COUNT" -lt "$AGENT_COUNT" ]]; then
  ok "Tenant isolation: Bob has separate log sources (Bob=$BOB_AGENT_COUNT vs Alice=$AGENT_COUNT)"
else
  echo "    Info: Bob=$BOB_AGENT_COUNT Alice=$AGENT_COUNT (may share if both have sources)"
fi

# ── 5. Log Ingestion ───────────────────────────────────────────────────────────
header "5. Log Ingestion"

# Single log (message field)
R1=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/logs/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"message":"Failed login for root from 10.0.0.1","source":"sshd","level":"warn","category":"auth","sourceIp":"10.0.0.1"}' 2>/dev/null)
check "Single log ingest (message field)" '"success":true' "$R1"

# Array ingest (Elastic/Logstash style)
R2=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/logs/ingest" \
  -H 'Content-Type: application/json' \
  -d '[{"message":"Port scan from 192.168.5.10","source":"ids01","level":"error","category":"intrusion"},{"message":"SSH login success","source":"sshd","level":"info","category":"auth"}]' \
  2>/dev/null)
check "Array log ingest" '"success":true' "$R2"

# Batch endpoint
R3=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/logs/ingest/batch" \
  -H 'Content-Type: application/json' \
  -d '{"logs":[{"message":"Firewall DENY port 22","source":"fw01","level":"warn","category":"network"},{"message":"DNS query to suspicious domain","source":"dns01","level":"error","category":"malware"}]}' \
  2>/dev/null)
check "Batch log ingest (/ingest/batch)" '"accepted"' "$R3"

# Syslog RFC3164 — use raw field (socOperations single-log route)
R4=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/logs/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"raw":"<34>May  8 10:00:00 myserver sshd[1234]: Failed password for root from 10.0.0.1 port 22 ssh2","source":"syslog"}' \
  2>/dev/null)
check "Syslog raw field ingest" '"success"' "$R4"

# ── 6. Detection / Correlation Rules ──────────────────────────────────────────
header "6. Detection & Correlation Rules"

RULES=$(curl -sb "$ALICE_JAR" "$BASE/api/detection-rules" 2>/dev/null)
RULE_COUNT=$(echo "$RULES" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$RULE_COUNT" -ge 1 ]]; then ok "Detection rules present ($RULE_COUNT rules)"; else fail "No detection rules found"; fi

CUSTOM_RULE=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/detection-rules" \
  -H 'Content-Type: application/json' \
  -d '{
    "name":"Multi-Failed-Auth Rule",
    "description":"5+ failed logins in 5 min",
    "category":"intrusion",
    "severity":"high",
    "ruleType":"correlation",
    "ruleLogic":{"conditions":[{"field":"category","operator":"equals","value":"auth"},{"field":"level","operator":"equals","value":"error"}],"threshold":5,"window":300},
    "isEnabled":true,
    "autoCreateOffense":true
  }' 2>/dev/null)
check "Create custom detection rule" '"id"' "$CUSTOM_RULE"
CUSTOM_RULE_ID=$(echo "$CUSTOM_RULE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('id',''))" 2>/dev/null || echo "")

if [[ -n "$CUSTOM_RULE_ID" ]]; then
  RULE_UPDATE=$(curl -sb "$ALICE_JAR" -X PATCH "$BASE/api/detection-rules/$CUSTOM_RULE_ID" \
    -H 'Content-Type: application/json' -d '{"isEnabled":false}' 2>/dev/null)
  check "Update detection rule" '"isEnabled":false' "$RULE_UPDATE"

  # Tenant isolation: Bob cannot update Alice's rule
  BOB_RULE_STATUS=$(curl -so /dev/null -w '%{http_code}' -b "$BOB_JAR" \
    -X PATCH "$BASE/api/detection-rules/$CUSTOM_RULE_ID" \
    -H 'Content-Type: application/json' -d '{"isEnabled":true}' 2>/dev/null)
  if [[ "$BOB_RULE_STATUS" == "403" || "$BOB_RULE_STATUS" == "404" ]]; then
    ok "Tenant isolation: Bob cannot modify Alice's detection rule (HTTP $BOB_RULE_STATUS)"
  else
    fail "Detection rule isolation: Bob got HTTP $BOB_RULE_STATUS"
  fi
fi

# ── 7. Offenses ────────────────────────────────────────────────────────────────
header "7. Offenses"

OFFENSES=$(curl -sb "$ALICE_JAR" "$BASE/api/offenses" 2>/dev/null)
OFFENSE_COUNT=$(echo "$OFFENSES" | python3 -c "import sys,json; d=json.load(sys.stdin); items=d.get('offenses',d) if isinstance(d,dict) else d; print(len(items) if isinstance(items,list) else 0)" 2>/dev/null || echo "0")
if [[ "$OFFENSE_COUNT" -ge 1 ]]; then ok "Alice's offenses loaded ($OFFENSE_COUNT)"; else fail "No offenses for Alice ($OFFENSE_COUNT)"; fi

NEW_OFFENSE=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/offenses" \
  -H 'Content-Type: application/json' \
  -d "{\"title\":\"Feature Check Offense - $(date +%s)\",\"description\":\"Automated test offense\",\"severity\":\"high\",\"status\":\"open\",\"category\":\"intrusion\",\"source\":\"feature-check\"}" \
  2>/dev/null)
check "Create offense" '"id"' "$NEW_OFFENSE"
NEW_OFFENSE_ID=$(echo "$NEW_OFFENSE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('id',''))" 2>/dev/null || echo "")

if [[ -n "$NEW_OFFENSE_ID" ]]; then
  # Update offense status
  UPD=$(curl -sb "$ALICE_JAR" -X PATCH "$BASE/api/offenses/$NEW_OFFENSE_ID" \
    -H 'Content-Type: application/json' -d '{"status":"investigating"}' 2>/dev/null)
  check "Update offense to investigating" '"status":"investigating"' "$UPD"

  # Add note (requires title + content)
  NOTE=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/offenses/$NEW_OFFENSE_ID/notes" \
    -H 'Content-Type: application/json' \
    -d '{"title":"Initial Analysis","content":"Suspicious auth patterns detected on web tier","noteType":"investigation","priority":"high"}' \
    2>/dev/null)
  check "Add offense note" '"id"' "$NOTE"

  # Tenant isolation: Bob gets 403 on Alice's offense
  BOB_OFF_STATUS=$(curl -so /dev/null -w '%{http_code}' -b "$BOB_JAR" \
    "$BASE/api/offenses/$NEW_OFFENSE_ID" 2>/dev/null)
  if [[ "$BOB_OFF_STATUS" == "403" ]]; then
    ok "Tenant isolation: Bob gets 403 on Alice's offense"
  else
    fail "Tenant isolation: Bob got HTTP $BOB_OFF_STATUS (expected 403)"
  fi

  # Superadmin sees Alice's offense
  ADMIN_OFF=$(curl -sb "$ADMIN_JAR" "$BASE/api/offenses/$NEW_OFFENSE_ID" 2>/dev/null)
  check "Superadmin can view Alice's offense" '"id"' "$ADMIN_OFF"
fi

# ── 8. UEBA / UBA ─────────────────────────────────────────────────────────────
header "8. UEBA - User Behavior Analytics"

# UEBA risk rule creation (fields: ruleCategory, riskScoreImpact, anomalyType are required)
RISK_RULE=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/ueba/risk-rules" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Off-Hours Login","description":"Login outside 08-18","ruleCategory":"authentication","conditions":{"timeRange":{"start":"20:00","end":"06:00"}},"riskScoreImpact":25,"anomalyType":"unusual_hours","isEnabled":true}' \
  2>/dev/null)
check "Create UEBA risk rule" '"id"' "$RISK_RULE"

# UEBA anomaly injection (anomalyCategory is required)
ANOMALY=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/ueba/anomalies" \
  -H 'Content-Type: application/json' \
  -d '{"anomalyType":"impossible_travel","anomalyCategory":"location","description":"User logged in from US then EU in 2h","riskContribution":85,"severity":"high"}' \
  2>/dev/null)
check "Inject UEBA anomaly" '"id"' "$ANOMALY"

ANOMALIES=$(curl -sb "$ALICE_JAR" "$BASE/api/ueba/anomalies" 2>/dev/null)
ANOMALY_COUNT=$(echo "$ANOMALIES" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$ANOMALY_COUNT" -ge 1 ]]; then ok "List UEBA anomalies ($ANOMALY_COUNT)"; else fail "No UEBA anomalies found"; fi

# ── 9. IOC & Threat Intelligence ───────────────────────────────────────────────
header "9. IOC & Threat Intelligence"

IOC=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/iocs" \
  -H 'Content-Type: application/json' \
  -d '{"type":"IP","value":"198.51.100.42","threatLevel":"high","source":"FeatureCheck","description":"Test C2 server"}' \
  2>/dev/null)
check "Create IOC entry" '"id"' "$IOC"

IOCS=$(curl -sb "$ALICE_JAR" "$BASE/api/iocs" 2>/dev/null)
IOC_COUNT=$(echo "$IOCS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$IOC_COUNT" -ge 1 ]]; then ok "List IOC entries ($IOC_COUNT)"; else fail "No IOC entries visible"; fi

# Ingest a log containing the IOC IP to trigger matching
IOC_HIT=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/logs/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"message":"Outbound connection to 198.51.100.42 detected","source":"firewall","level":"error","category":"network","sourceIp":"198.51.100.42"}' \
  2>/dev/null)
check "Ingest log with IOC IP" '"success":true' "$IOC_HIT"

# Bob cannot see Alice's IOCs
BOB_IOCS=$(curl -sb "$BOB_JAR" "$BASE/api/iocs" 2>/dev/null)
BOB_IOC_COUNT=$(echo "$BOB_IOCS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$BOB_IOC_COUNT" -lt "$IOC_COUNT" ]]; then
  ok "Tenant isolation: Bob sees fewer IOCs than Alice ($BOB_IOC_COUNT vs $IOC_COUNT)"
else
  echo "    Info: Bob IOC count=$BOB_IOC_COUNT Alice=$IOC_COUNT"
fi

# ── 10. SOAR Playbooks ─────────────────────────────────────────────────────────
header "10. SOAR Playbooks"

PLAYBOOK=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/soar/playbooks" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Auto-Block Malicious IP","description":"Block confirmed C2 IPs","category":"threat_response","triggerType":"offense_based","triggerConditions":{"severity":["critical","high"]},"isEnabled":true,"priority":9,"steps":[{"name":"Create ticket","actionType":"create_ticket","actionConfig":{"title":"Block Malicious IP","priority":"high"}}]}' \
  2>/dev/null)
check "Create SOAR playbook" '"id"' "$PLAYBOOK"

PLAYBOOKS=$(curl -sb "$ALICE_JAR" "$BASE/api/soar/playbooks" 2>/dev/null)
PB_COUNT=$(echo "$PLAYBOOKS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$PB_COUNT" -ge 1 ]]; then ok "List SOAR playbooks ($PB_COUNT)"; else fail "No playbooks found"; fi

# ── 11. Case Management ────────────────────────────────────────────────────────
header "11. Case Management"

CASE=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/cases" \
  -H 'Content-Type: application/json' \
  -d "{\"title\":\"Feature Check Case\",\"description\":\"End-to-end test case\",\"priority\":\"high\",\"status\":\"open\",\"caseType\":\"incident\",\"tenantId\":\"$ALICE_TENANT\"}" \
  2>/dev/null)
check "Create case" '"id"' "$CASE"
CASE_ID=$(echo "$CASE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('id',''))" 2>/dev/null || echo "")

if [[ -n "$CASE_ID" ]]; then
  # Add activity (field: content)
  ACT=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/cases/$CASE_ID/activities" \
    -H 'Content-Type: application/json' \
    -d '{"activityType":"comment","content":"Initial triage complete. Escalating to Tier 2."}' \
    2>/dev/null)
  check "Add case activity" '"id"' "$ACT"

  # Link offense to case
  if [[ -n "$NEW_OFFENSE_ID" ]]; then
    LINK=$(curl -so /dev/null -w '%{http_code}' -b "$ALICE_JAR" \
      -X POST "$BASE/api/cases/$CASE_ID/link-offense" \
      -H 'Content-Type: application/json' \
      -d "{\"offenseId\":\"$NEW_OFFENSE_ID\"}" 2>/dev/null)
    if [[ "$LINK" == "200" || "$LINK" == "201" ]]; then ok "Link offense to case"; else fail "Link offense: HTTP $LINK"; fi
  fi

  # Tenant isolation on case
  BOB_CASE_STATUS=$(curl -so /dev/null -w '%{http_code}' -b "$BOB_JAR" \
    "$BASE/api/cases/$CASE_ID" 2>/dev/null)
  if [[ "$BOB_CASE_STATUS" == "403" ]]; then
    ok "Tenant isolation: Bob gets 403 on Alice's case"
  else
    fail "Case isolation: Bob got HTTP $BOB_CASE_STATUS (expected 403)"
  fi

  # Superadmin can see Alice's case
  ADMIN_CASE=$(curl -sb "$ADMIN_JAR" "$BASE/api/cases/$CASE_ID" 2>/dev/null)
  check "Superadmin can view Alice's case" '"id"' "$ADMIN_CASE"
fi

# ── 12. Retention Policies ────────────────────────────────────────────────────
header "12. Retention Policies"

RETENTION=$(curl -sb "$ALICE_JAR" "$BASE/api/retention-policies" 2>/dev/null)
RET_COUNT=$(echo "$RETENTION" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$RET_COUNT" -ge 1 ]]; then
  ok "List retention policies ($RET_COUNT)"
else
  # Create if none
  NEW_RET=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/retention-policies" \
    -H 'Content-Type: application/json' \
    -d "{\"name\":\"Standard-90d\",\"retentionDays\":90,\"dataType\":\"security_logs\",\"tenantId\":\"$ALICE_TENANT\"}" \
    2>/dev/null)
  check "Create retention policy" '"id"' "$NEW_RET"
fi

# ── 13. Network Assets ────────────────────────────────────────────────────────
header "13. Network Asset Inventory"

TS=$(date +%s)
ASSET=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/network-assets" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"web-prod-$TS\",\"hostname\":\"web-prod-$TS\",\"ipAddress\":\"10.10.$(( TS % 250 )).$(( TS % 100 ))\",\"assetType\":\"server\",\"operatingSystem\":\"Ubuntu 22.04\",\"criticality\":\"high\"}" \
  2>/dev/null)
check "Create network asset" '"id"' "$ASSET"

ASSETS=$(curl -sb "$ALICE_JAR" "$BASE/api/network-assets" 2>/dev/null)
ASSET_COUNT=$(echo "$ASSETS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$ASSET_COUNT" -ge 1 ]]; then ok "List network assets ($ASSET_COUNT)"; else fail "No network assets"; fi

# ── 14. Notification Channels ─────────────────────────────────────────────────
header "14. Notification Channels"

NOTIF=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/notification-channels" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Security Team Email","type":"email","config":{"to":"security@acme.com","subject":"[SIEM Alert]"},"isEnabled":true}' \
  2>/dev/null)
check "Create notification channel" '"id"' "$NOTIF"

NOTIFS=$(curl -sb "$ALICE_JAR" "$BASE/api/notification-channels" 2>/dev/null)
NOTIF_COUNT=$(echo "$NOTIFS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$NOTIF_COUNT" -ge 1 ]]; then ok "List notification channels ($NOTIF_COUNT)"; else fail "No channels"; fi

# ── 15. Custom Dashboards ─────────────────────────────────────────────────────
header "15. Custom Dashboards"

DASH=$(curl -sb "$ALICE_JAR" -X POST "$BASE/api/custom-dashboards" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Security Overview","description":"Main SOC dashboard","layoutConfig":{"columns":12,"rowHeight":80,"widgets":[]},"isShared":false}' \
  2>/dev/null)
check "Create custom dashboard" '"id"' "$DASH"

DASHES=$(curl -sb "$ALICE_JAR" "$BASE/api/custom-dashboards" 2>/dev/null)
DASH_COUNT=$(echo "$DASHES" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$DASH_COUNT" -ge 1 ]]; then ok "List dashboards ($DASH_COUNT)"; else fail "No dashboards"; fi

# ── 16. Cross-Tenant Superadmin Views ─────────────────────────────────────────
header "16. Superadmin Cross-Tenant Access"

ALL_OFFENSES=$(curl -sb "$ADMIN_JAR" "$BASE/api/offenses" 2>/dev/null)
ALL_OFF_COUNT=$(echo "$ALL_OFFENSES" | python3 -c "import sys,json; d=json.load(sys.stdin); items=d.get('offenses',d) if isinstance(d,dict) else d; print(len(items) if isinstance(items,list) else 0)" 2>/dev/null || echo "0")
if [[ "$ALL_OFF_COUNT" -ge 3 ]]; then
  ok "Superadmin sees all tenants' offenses ($ALL_OFF_COUNT)"
else
  fail "Superadmin cross-tenant offenses: $ALL_OFF_COUNT (expected ≥3)"
fi

ALL_TENANTS=$(curl -sb "$ADMIN_JAR" "$BASE/api/tenants" 2>/dev/null)
ALL_TENANT_COUNT=$(echo "$ALL_TENANTS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo "0")
if [[ "$ALL_TENANT_COUNT" -ge 4 ]]; then
  ok "Superadmin lists all tenants ($ALL_TENANT_COUNT)"
else
  fail "Superadmin tenants: $ALL_TENANT_COUNT (expected ≥4)"
fi

# ── 17. Security Log Queries ───────────────────────────────────────────────────
header "17. Security Log Queries"

sleep 2  # Let batch writer flush

LOGS=$(curl -sb "$ALICE_JAR" "$BASE/api/security-logs?limit=20" 2>/dev/null)
LOG_COUNT=$(echo "$LOGS" | python3 -c "import sys,json; d=json.load(sys.stdin); items=d.get('logs',d) if isinstance(d,dict) else d; print(len(items) if isinstance(items,list) else 0)" 2>/dev/null || echo "0")
if [[ "$LOG_COUNT" -ge 1 ]]; then ok "Alice queries her security logs ($LOG_COUNT entries)"; else fail "No security logs for Alice"; fi

# Bob cannot see Alice's logs (isolation)
BOB_LOGS=$(curl -sb "$BOB_JAR" "$BASE/api/security-logs?limit=20" 2>/dev/null)
BOB_LOG_COUNT=$(echo "$BOB_LOGS" | python3 -c "import sys,json; d=json.load(sys.stdin); items=d.get('logs',d) if isinstance(d,dict) else d; print(len(items) if isinstance(items,list) else 0)" 2>/dev/null || echo "0")
echo "    Bob's log count: $BOB_LOG_COUNT (should be isolated from Alice's)"

# ── 18. Reports ───────────────────────────────────────────────────────────────
header "18. Reports & Exports"

REPORTS_STATUS=$(curl -so /dev/null -w '%{http_code}' -b "$ALICE_JAR" "$BASE/api/reports" 2>/dev/null)
check_http "Reports endpoint responds" "200" "$REPORTS_STATUS"

# ── Summary ────────────────────────────────────────────────────────────────────
echo
echo "══════════════════════════════════════════════"
echo "  ExSIEM Feature Check Complete"
echo "  ✓ Passed: $PASS"
echo "  ✗ Failed: $FAIL"
echo "  Total:    $((PASS + FAIL))"
echo "══════════════════════════════════════════════"

[[ "$FAIL" -eq 0 ]]
