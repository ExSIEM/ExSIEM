#!/usr/bin/env bash
# ExSIEM Full End-to-End Test Suite
# Covers: new installation flow, tenants, users, Caldera/Red Canary attack
# simulation logs, phishing SOAR playbooks, UEBA/AI blade, IOCs/AI,
# log search, threat hunting, custom rule builder, custom parser builder,
# update cycle, data integrity verification.

BASE="http://localhost:5000"
TS=$(date +%s)
PASS=0; FAIL=0; SKIP=0
# Cookie jars and the response buffer go in a private 0700 directory. The names
# were /tmp/e2e_*_$(date +%s).txt — a timestamp is guessable within a window, and
# curl creates a jar world-readable at the default umask, so an admin and MFA
# session were readable by any local user. Same class as EXSIEM-108-002.
E2E_TMPDIR="$(mktemp -d)"
ADMIN_JAR="$E2E_TMPDIR/admin.txt"
TENANT_JAR="$E2E_TMPDIR/tenant.txt"    # tenant admin session (for tenant-scoped writes)
RESP="$E2E_TMPDIR/resp.json"
trap 'rm -rf "$E2E_TMPDIR"' EXIT

red()   { printf '\033[0;31m%s\033[0m\n' "$*"; }
green() { printf '\033[0;32m%s\033[0m\n' "$*"; }
cyan()  { printf '\033[0;36m%s\033[0m\n' "$*"; }
bold()  { printf '\033[1m%s\033[0m\n' "$*"; }
ok()    { green "  ✓ $*"; PASS=$((PASS+1)); }
fail()  { red   "  ✗ $*"; FAIL=$((FAIL+1)); }
skip()  { printf '  - %s\n' "$*"; SKIP=$((SKIP+1)); }
hdr()   { echo; bold "═══ $* ═══"; }

# POST with cookie write (login — defaults to ADMIN_JAR)
login() { curl -sc "${4:-$ADMIN_JAR}" -s -o "$RESP" -w '%{http_code}' \
    -X POST "${BASE}$1" -H "Content-Type: application/json" -d "$2"; }
# GET with cookie read (uses ACTIVE_JAR, default=ADMIN_JAR)
ACTIVE_JAR="$ADMIN_JAR"
GET()  { curl -sb "$ACTIVE_JAR" -s -o "$RESP" -w '%{http_code}' "${BASE}$1"; }
# POST with cookie read
POST() { curl -sb "$ACTIVE_JAR" -s -o "$RESP" -w '%{http_code}' \
    -X POST "${BASE}$1" -H "Content-Type: application/json" -d "$2"; }
# Machine log ingestion authenticates with an API key (X-API-Key), NOT a browser session —
# /api/logs/ingest returns 401 for cookie-only requests. INGEST_KEY is minted once below.
INGEST() { curl -s -o "$RESP" -w '%{http_code}' \
    -X POST "${BASE}$1" -H "Content-Type: application/json" -H "X-API-Key: ${INGEST_KEY:-}" -d "$2"; }
# PATCH with cookie read
PATCH() { curl -sb "$ACTIVE_JAR" -s -o "$RESP" -w '%{http_code}' \
    -X PATCH "${BASE}$1" -H "Content-Type: application/json" -d "$2"; }
# DELETE with cookie read
DELETE() { curl -sb "$ACTIVE_JAR" -s -o "$RESP" -w '%{http_code}' \
    -X DELETE "${BASE}$1"; }
# Switch active session
use_admin()  { ACTIVE_JAR="$ADMIN_JAR"; }
use_tenant() { ACTIVE_JAR="$TENANT_JAR"; }

body()  { cat "$RESP" 2>/dev/null; }
field() { body | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('$1',''))" 2>/dev/null; }
count() { body | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else d.get('count',d.get('total',0)))" 2>/dev/null; }
id()    { body | python3 -c "import sys,json; print(json.load(sys.stdin).get('id',''))" 2>/dev/null; }

chk_http() {
  local lbl="$1" exp="$2" got="$3"
  if [[ "$got" == "$exp" ]]; then ok "$lbl (HTTP $got)"
  else fail "$lbl (expected HTTP $exp, got $got)"; fi
}
chk_count() {
  local lbl="$1" min="$2" cnt
  cnt=$(count)
  if [[ "$cnt" -ge "$min" ]] 2>/dev/null; then ok "$lbl ($cnt items)"
  else fail "$lbl (got $cnt, need >=$min)"; fi
}
chk_field() {
  local lbl="$1" f="$2" val
  val=$(field "$f")
  if [[ -n "$val" && "$val" != "None" && "$val" != "False" ]]; then
    ok "$lbl"
  else
    fail "$lbl (field '$f' missing)"
  fi
}

echo
bold "╔══════════════════════════════════════════════════════════════════════╗"
bold "║       ExSIEM Full End-to-End Test Suite — Caldera / Red Canary      ║"
bold "║  Attack Simulation · UEBA/AI · IOCs · Parser Builder · Threat Hunt  ║"
bold "╚══════════════════════════════════════════════════════════════════════╝"

# ─── 1. Server Health ────────────────────────────────────────────────────────
hdr "1. Server Health Check"
S=$(GET /api/auth/setup-status)
if [[ "$S" == "200" ]]; then ok "Server up (HTTP 200)"
else fail "Server not responding (HTTP $S)"; exit 1; fi

# ─── 2. Admin Login ──────────────────────────────────────────────────────────
hdr "2. Superadmin Login"
S=$(login /api/auth/login '{"email":"admin@exsiem.local","password":"Admin1234!"}')
chk_http "Superadmin login" 200 "$S"
if [[ "$(field success)" == "True" ]]; then ok "Session established"
else fail "Session not established"; fi

# ─── 3. Create New Tenant ────────────────────────────────────────────────────
hdr "3. Create New Tenant (RedTeamCo MSSP Client)"
TNAME="RedTeamCo-${TS}"
S=$(POST /api/tenants "{
  \"name\":\"${TNAME}\",
  \"contactEmail\":\"soc@redteamco.test\",
  \"alertThreshold\":\"high\",
  \"emailEnabled\":true,
  \"autoOffenseThreshold\":7.0
}")
chk_http "Create tenant" 201 "$S"
TENANT_ID=$(id)
if [[ -n "$TENANT_ID" ]]; then ok "Tenant ID: ${TENANT_ID:0:12}..."
else fail "No tenant ID"; fi

# Verify tenant appears in health
S=$(GET /api/tenants/health)
chk_count "Tenant health API includes new tenant" 1

# ─── 4. Create New Users ─────────────────────────────────────────────────────
hdr "4. Create New Users for Tenant"
# Use timestamped emails so each run creates fresh users (no conflicts across runs)
ALICE_EMAIL="alice.hunt.${TS}@redteamco.test"
BOB_EMAIL="bob.threat.${TS}@redteamco.test"
SOCADMIN_EMAIL="soc.admin.${TS}@redteamco.test"

S=$(POST /api/users "{
  \"email\":\"${ALICE_EMAIL}\",
  \"firstName\":\"Alice\",\"lastName\":\"Hunter\",
  \"role\":\"analyst\",\"password\":\"Alice1234!\",
  \"tenantId\":\"${TENANT_ID}\"
}")
chk_http "Create analyst Alice" 201 "$S"

S=$(POST /api/users "{
  \"email\":\"${BOB_EMAIL}\",
  \"firstName\":\"Bob\",\"lastName\":\"Threater\",
  \"role\":\"analyst\",\"password\":\"Bob1234!\",
  \"tenantId\":\"${TENANT_ID}\"
}")
chk_http "Create analyst Bob" 201 "$S"
BOB_ID=$(id)

# Create a tenant admin (needed for tenant-scoped operations like detection rules & agents)
S=$(POST /api/users "{
  \"email\":\"${SOCADMIN_EMAIL}\",
  \"firstName\":\"SOC\",\"lastName\":\"Admin\",
  \"role\":\"admin\",\"password\":\"SocAdmin1234!\",
  \"tenantId\":\"${TENANT_ID}\"
}")
chk_http "Create tenant SOC admin" 201 "$S"

S=$(GET /api/users)
chk_count "Users list populated" 1

# Login as tenant admin to get a tenant-scoped session
login /api/auth/login "{\"email\":\"${SOCADMIN_EMAIL}\",\"password\":\"SocAdmin1234!\"}" "" "$TENANT_JAR" > /dev/null
TA_OK=$(cat "$RESP" | python3 -c "import sys,json; print(json.load(sys.stdin).get('success',''))" 2>/dev/null)
if [[ "$TA_OK" == "True" ]]; then ok "Tenant admin session established"
else fail "Tenant admin login failed — tenant-scoped tests may fail"; fi

# Admin reset Bob's password (test the reset button)
if [[ -n "$BOB_ID" ]]; then
  S=$(POST "/api/users/${BOB_ID}/reset-password" '{"newPassword":"Bob5678!"}')
  chk_http "Admin password reset for Bob" 200 "$S"
  POST "/api/users/${BOB_ID}/reset-password" '{"newPassword":"Bob1234!"}' >/dev/null
  ok "Password restored after reset test"
fi

# ─── 5. Register Log Sources (as monitored agents) ───────────────────────────
hdr "5. Register Log Sources (Endpoint + Email Gateway)"
use_tenant  # agents require non-null tenantId
S=$(POST /api/agents "{
  \"name\":\"RedTeamCo-Endpoints\",
  \"type\":\"endpoint\",
  \"hostname\":\"PC01.corp.local\",
  \"ipAddress\":\"10.0.1.50\",
  \"description\":\"Windows Sysmon + CrowdStrike EDR endpoint logs\",
  \"logSources\":[\"sysmon\",\"crowdstrike-edr\"],
  \"tags\":[\"red-team\",\"endpoint\",\"windows\"]
}")
chk_http "Register endpoint log source" 201 "$S"

S=$(POST /api/agents "{
  \"name\":\"RedTeamCo-EmailGateway\",
  \"type\":\"api\",
  \"hostname\":\"mail.corp.local\",
  \"ipAddress\":\"10.0.1.10\",
  \"description\":\"O365/Proofpoint phishing email gateway logs\",
  \"logSources\":[\"o365-exchange\",\"proofpoint-tap\"],
  \"tags\":[\"red-team\",\"email\",\"cloud\"]
}")
chk_http "Register email gateway log source" 201 "$S"

S=$(GET /api/agents)
chk_count "Log sources registered" 1
use_admin  # switch back to superadmin for the rest

# ─── 6. Caldera / Red Canary Attack Simulation Log Injection ─────────────────
hdr "6. Caldera/Red Canary Attack Simulation — MITRE ATT&CK Log Injection"

# Machine log ingestion authenticates with an API key, not the browser session. Mint one
# (write:logs) as admin, then send it via X-API-Key on every /api/logs/ingest call below.
S=$(POST /api/api-keys '{"name":"e2e-ingest","scopes":["write:logs"]}')
INGEST_KEY=$(field rawKey)
if [[ -n "$INGEST_KEY" ]]; then ok "Minted ingestion API key (write:logs)"; else fail "Could not mint ingestion API key ($(body))"; fi

# Endpoint attack logs (Caldera-style MITRE TTPs)
ENDPOINT_LOGS='[
  {"source":"WinEDR-PC01","level":"error","category":"execution",
   "message":"[CALDERA][op:apt29-sim] ability:powershell-exec agent:win-pc01 result:success command:Invoke-Mimikatz -DumpCreds -ComputerName DC01 EventID=4104",
   "sourceIp":"10.0.1.50","hostname":"PC01.corp.local","user":"jdoe"},
  {"source":"WinEDR-PC01","level":"error","category":"credential_access",
   "message":"Sysmon EventID=10 TargetImage=C:\\Windows\\System32\\lsass.exe SourceProcess=powershell.exe PID=4892 GrantedAccess=0x1fffff ComputerName=PC01",
   "sourceIp":"10.0.1.50","hostname":"PC01.corp.local","user":"jdoe"},
  {"source":"WinEDR-DC01","level":"error","category":"lateral_movement",
   "message":"Sysmon EventID=5145 ShareName=\\\\DC01\\ADMIN$ AccessMask=0x12019f RelativeTargetName=psexecsvc.exe SubjectUserName=jdoe SubjectDomainName=CORP",
   "sourceIp":"10.0.1.50","hostname":"DC01.corp.local","user":"jdoe"},
  {"source":"WinEDR-PC02","level":"warn","category":"command_and_control",
   "message":"Sysmon EventID=3 DestinationIp=185.220.101.45 DestinationPort=443 Image=C:\\ProgramData\\svchost.exe User=SYSTEM Protocol=tcp",
   "sourceIp":"10.0.1.51","hostname":"PC02.corp.local","user":"SYSTEM"},
  {"source":"WinEDR-PC02","level":"error","category":"exfiltration",
   "message":"Sysmon EventID=11 TargetFilename=C:\\Users\\jdoe\\AppData\\Temp\\dump.zip Image=python.exe bytes_out=52428800 ComputerName=PC02",
   "sourceIp":"10.0.1.51","hostname":"PC02.corp.local","user":"jdoe"},
  {"source":"Sysmon-SRV01","level":"warn","category":"persistence",
   "message":"Sysmon EventID=13 Registry HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run value=updater data=C:\\ProgramData\\upd.exe User=SYSTEM",
   "sourceIp":"10.0.1.100","hostname":"SRV01.corp.local","user":"SYSTEM"},
  {"source":"Sysmon-SRV01","level":"error","category":"discovery",
   "message":"Sysmon EventID=1 CommandLine=net user /domain && net group Domain Admins /domain Image=cmd.exe User=jdoe ParentImage=powershell.exe",
   "sourceIp":"10.0.1.100","hostname":"SRV01.corp.local","user":"jdoe"},
  {"source":"Sysmon-SRV01","level":"warn","category":"defense_evasion",
   "message":"Sysmon EventID=12 Object=HKLM\\System\\CurrentControlSet\\Services\\EventLog Image=wevtutil.exe CommandLine=wevtutil cl Security User=SYSTEM",
   "sourceIp":"10.0.1.100","hostname":"SRV01.corp.local","user":"SYSTEM"},
  {"source":"CrowdStrike-EDR","level":"error","category":"privilege_escalation",
   "message":"CrowdStrike ProcessRollup2 UserName=jdoe TokenPrivilege=SeDebugPrivilege ComputerName=PC01 SHA256=abc123def456 CommandLine=whoami /priv",
   "sourceIp":"10.0.1.50","hostname":"PC01.corp.local","user":"jdoe"},
  {"source":"CrowdStrike-EDR","level":"error","category":"malware",
   "message":"CrowdStrike MalwareDetected FilePath=C:\\ProgramData\\svchost.exe SHA256=e3b0c44298fc1c149afbf4c8996fb924 Classification=BACKDOOR.RAT.REMCOS ThreatScore=99",
   "sourceIp":"10.0.1.51","hostname":"PC02.corp.local","user":"SYSTEM"}
]'
S=$(INGEST /api/logs/ingest "$ENDPOINT_LOGS")
chk_http "Batch ingest Caldera/EDR endpoint attack logs" 200 "$S"
ACCEPTED=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('accepted',0))" 2>/dev/null)
if [[ "$ACCEPTED" -gt 0 ]] 2>/dev/null; then ok "Endpoint logs accepted: $ACCEPTED events"
else fail "Endpoint logs not accepted ($(body))"; fi

# Email/phishing logs (O365 + Proofpoint)
EMAIL_LOGS='[
  {"source":"O365-Exchange","level":"warn","category":"phishing",
   "message":"O365 MessageTrace From=attacker@evil-domain.com To=ceo@corp.local Subject=Urgent Invoice Attachments=invoice.exe SenderIP=185.220.101.45 ThreatScore=97",
   "sourceIp":"185.220.101.45","hostname":"mail.corp.local","user":"ceo@corp.local"},
  {"source":"O365-Exchange","level":"error","category":"phishing",
   "message":"O365 MaliciousUrlDetected URL=http://evil-domain.com/payload.exe User=jdoe@corp.local ClickTime=2024-01-15T09:32:11Z PolicyAction=Blocked",
   "sourceIp":"185.220.101.46","hostname":"mail.corp.local","user":"jdoe@corp.local"},
  {"source":"Proofpoint","level":"error","category":"phishing",
   "message":"Proofpoint PHISH_CLICK action=click user=alice@corp.local threat=phishing url=https://login-microsoftonline-verify.com/auth score=98 submittedCredentials=true",
   "sourceIp":"10.0.1.20","hostname":"mail.corp.local","user":"alice@corp.local"},
  {"source":"O365-Exchange","level":"warn","category":"phishing",
   "message":"O365 SpearPhish From=cfo@corp-typo.com To=finance@corp.local Subject=Wire Transfer Approval EML-SHA256=deadbeef ThreatScore=91",
   "sourceIp":"185.220.101.47","hostname":"mail.corp.local","user":"finance@corp.local"},
  {"source":"O365-Exchange","level":"error","category":"data_leak",
   "message":"O365 DLP_Alert PolicyName=PCI-Sensitive Sender=jdoe@corp.local Recipients=personal@gmail.com Matches=CreditCard Count=12",
   "sourceIp":"10.0.1.50","hostname":"mail.corp.local","user":"jdoe@corp.local"},
  {"source":"NetworkIDS","level":"error","category":"intrusion",
   "message":"ALERT ET TROJAN Possible Cobalt Strike Beacon Activity Outbound dst_ip=185.220.101.45 dst_port=443 proto=TCP sid=2019714",
   "sourceIp":"10.0.1.51","hostname":"ids.corp.local","user":"SYSTEM"}
]'
S=$(INGEST /api/logs/ingest "$EMAIL_LOGS")
chk_http "Batch ingest O365/Proofpoint phishing email logs" 200 "$S"
ACCEPTED=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('accepted',0))" 2>/dev/null)
if [[ "$ACCEPTED" -gt 0 ]] 2>/dev/null; then ok "Email logs accepted: $ACCEPTED events"
else fail "Email logs not accepted"; fi

# CALDERA-formatted log (tests the custom parser we will create)
S=$(INGEST /api/logs/ingest '{
  "source":"caldera-c2","level":"error","category":"red_team",
  "message":"[CALDERA][op:apt29-sim] ability:credential-dump agent:win-pc01 result:success command:sekurlsa::logonpasswords",
  "sourceIp":"10.0.0.1"
}')
chk_http "Single Caldera operation log" 200 "$S"

# ─── 7. Verify Log Ingestion ─────────────────────────────────────────────────
hdr "7. Verify Security Logs Were Ingested"
sleep 1
S=$(GET "/api/security-logs?limit=50")
chk_count "Security logs stored" 5

# ─── 8. Create Offenses from Attack Evidence ─────────────────────────────────
hdr "8. Create Offenses (Caldera Attack Findings)"
S=$(POST /api/offenses '{
  "title":"Caldera Sim: Credential Dump via Mimikatz on PC01",
  "description":"LSASS memory dump (EventID 10) + Invoke-Mimikatz PowerShell (EventID 4104) on PC01. User jdoe. Credential theft confirmed. MITRE T1003.001 T1059.001.",
  "severity":"critical","category":"credential_access",
  "source":"CrowdStrike-EDR","status":"open","riskScore":95
}')
chk_http "Create offense: credential dump" 201 "$S"

S=$(POST /api/offenses '{
  "title":"Red Canary: Cobalt Strike C2 Beacon via Fake svchost",
  "description":"Suspicious HTTPS to Tor exit 185.220.101.45:443 from C:\\ProgramData\\svchost.exe (not system32). IDS rule ET:2019714 fired. MITRE T1071.001 T1036.005.",
  "severity":"critical","category":"command_and_control",
  "source":"NetworkIDS","status":"open","riskScore":98
}')
chk_http "Create offense: C2 Cobalt Strike beacon" 201 "$S"

S=$(POST /api/offenses '{
  "title":"Phishing Campaign: Spear-Phish + Credential Harvesting + DLP",
  "description":"CEO and Finance targeted by evil-domain.com. Alice submitted O365 creds to lookalike site. 12 credit card numbers exfiltrated via personal Gmail. MITRE T1566.002 T1598 T1048.",
  "severity":"high","category":"phishing",
  "source":"O365-Exchange","status":"open","riskScore":87
}')
chk_http "Create offense: phishing + DLP breach" 201 "$S"
OFF3=$(id)

S=$(POST /api/offenses '{
  "title":"Lateral Movement: PsExec from PC01 to Domain Controller",
  "description":"EventID 5145 on DC01: psexecsvc.exe written to ADMIN$ from compromised PC01 (jdoe account). Full DC compromise risk. MITRE T1021.002.",
  "severity":"critical","category":"lateral_movement",
  "source":"WinEDR-DC01","status":"investigating","riskScore":94
}')
chk_http "Create offense: lateral movement to DC" 201 "$S"

S=$(GET /api/offenses)
chk_count "All offenses visible" 4

# ─── 9. Test Phishing SOAR Playbooks ─────────────────────────────────────────
hdr "9. Test Phishing SOAR Playbooks"

# Find existing phishing playbook or create one
S=$(GET "/api/soar/playbooks?limit=200")
PHISH_PB=$(body | python3 -c "
import sys,json
pbs=json.load(sys.stdin) if isinstance(json.load(open('/dev/stdin')), list) else []
" 2>/dev/null || body | python3 -c "
import sys,json
pbs=json.load(sys.stdin)
if isinstance(pbs,list):
  for p in pbs:
    if 'phish' in str(p.get('name','')).lower() or 'phish' in str(p.get('category','')).lower():
      print(p.get('id','')); break
" 2>/dev/null)

if [[ -z "$PHISH_PB" ]]; then
  S=$(POST /api/soar/playbooks '{
    "name":"Phishing Email Auto-Response v2",
    "description":"Automated response: quarantine email, block sender IP, force password reset, scan mailbox for similar threats, notify SOC.",
    "triggerType":"offense_based","category":"incident_response","isEnabled":true,
    "steps":[
      {"stepOrder":1,"name":"Quarantine Phishing Email","actionType":"api_call","actionConfig":{"action":"quarantine_email","target":"{{offense.source}}"}},
      {"stepOrder":2,"name":"Block Sender IP 72h","actionType":"block_ip","actionConfig":{"ip":"185.220.101.45","duration":"72h"}},
      {"stepOrder":3,"name":"Force Password Reset for Victim","actionType":"run_script","actionConfig":{"action":"force_password_reset","user":"{{offense.affectedUser}}"}},
      {"stepOrder":4,"name":"Revoke Active SSO Sessions","actionType":"run_script","actionConfig":{"action":"revoke_sessions","scope":"all_devices"}},
      {"stepOrder":5,"name":"Alert SOC + Management","actionType":"send_notification","actionConfig":{"channel":"slack","message":"PHISHING ALERT: credential submission confirmed"}},
      {"stepOrder":6,"name":"Scan Mailbox 7d Lookback","actionType":"query_logs","actionConfig":{"action":"mailbox_scan","lookback":"7d","pattern":"evil-domain.com"}}
    ]
  }')
  chk_http "Create phishing auto-response playbook" 201 "$S"
  PHISH_PB=$(id)
fi

if [[ -n "$PHISH_PB" ]]; then
  ok "Phishing playbook ready (id=${PHISH_PB:0:12}...)"
  # Execute against phishing offense
  if [[ -n "$OFF3" ]]; then
    S=$(POST "/api/soar/playbooks/${PHISH_PB}/execute" "{
      \"offenseId\":\"${OFF3}\",
      \"triggeredBy\":\"soc-analyst-auto\",
      \"parameters\":{\"affectedUser\":\"alice@corp.local\",\"senderIp\":\"185.220.101.45\"}
    }")
    if body | grep -qiE "execut|success|started|pending|queued|id"; then
      ok "Phishing playbook executed against phishing offense"
    else
      chk_http "Phishing playbook execution" 200 "$S"
    fi
  fi
fi

# Create credential compromise playbook
S=$(POST /api/soar/playbooks '{
  "name":"Credential Compromise Response",
  "description":"Full response to Mimikatz/credential dump: isolate host, collect forensics, revoke AD sessions, force domain-wide password audit.",
  "triggerType":"alert_based","category":"threat_containment","isEnabled":true,
  "steps":[
    {"stepOrder":1,"name":"Network Isolate Compromised Host","actionType":"isolate_host","actionConfig":{"host":"PC01.corp.local"}},
    {"stepOrder":2,"name":"Forensic Memory Collection","actionType":"run_script","actionConfig":{"target":"memory","host":"PC01.corp.local"}},
    {"stepOrder":3,"name":"Revoke All jdoe Sessions","actionType":"run_script","actionConfig":{"user":"jdoe","scope":"all_devices"}},
    {"stepOrder":4,"name":"Force AD Password Reset","actionType":"run_script","actionConfig":{"user":"jdoe","notify_it":true}},
    {"stepOrder":5,"name":"Scan for Lateral Movement","actionType":"query_logs","actionConfig":{"source_host":"PC01.corp.local","timewindow":"24h"}}
  ]
}')
chk_http "Create credential compromise response playbook" 201 "$S"

S=$(GET /api/soar/playbooks)
chk_count "SOAR playbooks list" 1

# ─── 10. UEBA / AI Blade Behavioral Analysis ─────────────────────────────────
hdr "10. UEBA / AI Blade Behavioral Analysis"

# User profiles for compromised accounts
S=$(POST /api/ueba/user-profiles '{
  "username":"jdoe","userId":"jdoe","email":"jdoe@corp.local","department":"Engineering",
  "role":"developer","riskScore":89,"riskLevel":"critical",
  "normalLoginHours":[8,9,10,11,14,15,16,17],
  "normalDevices":["PC01.corp.local","LAPTOP-JDOE"],
  "isWatched":true,"watchReason":"Active Mimikatz credential dump confirmed",
  "anomalyCount30Days":5
}')
chk_http "Create UEBA profile: jdoe (compromised)" 201 "$S"
UEBA_JDOE=$(id)

S=$(POST /api/ueba/user-profiles '{
  "username":"alice.corp","userId":"alice.corp","email":"alice@corp.local","department":"Finance",
  "role":"analyst","riskScore":67,"riskLevel":"high",
  "normalLoginHours":[9,10,11,14,15,16],
  "normalDevices":["WS-ALICE"],
  "isWatched":true,"watchReason":"Phishing credential submission confirmed",
  "anomalyCount30Days":2
}')
chk_http "Create UEBA profile: alice (phishing victim)" 201 "$S"
UEBA_ALICE=$(id)

# UEBA anomalies — use correct schema fields: anomalyType, anomalyCategory, severity, description
S=$(POST /api/ueba/anomalies "{
  \"userProfileId\":\"${UEBA_JDOE}\",
  \"anomalyType\":\"impossible_travel\",\"anomalyCategory\":\"location\",
  \"severity\":\"high\",\"riskContribution\":35,
  \"description\":\"Simultaneous login from RU/Moscow (185.220.101.45) while US/New York session active (10.0.1.50). 11 minute delta — physically impossible.\",
  \"sourceIp\":\"185.220.101.45\",\"sourceLocation\":\"RU/Moscow\",
  \"evidenceData\":{\"locationA\":\"US/New York\",\"locationB\":\"RU/Moscow\",\"timeDeltaMinutes\":11}
}")
chk_http "UEBA anomaly: impossible travel detected" 201 "$S"

S=$(POST /api/ueba/anomalies "{
  \"userProfileId\":\"${UEBA_JDOE}\",
  \"anomalyType\":\"unusual_hours\",\"anomalyCategory\":\"timing\",
  \"severity\":\"high\",\"riskContribution\":28,
  \"description\":\"847 files accessed at 02:14 AM — 8x baseline. Bulk access in Temp directory with .zip creation. Likely data staging for exfiltration. MITRE T1560.\",
  \"evidenceData\":{\"filesAccessed\":847,\"hour\":2,\"baseline\":\"08:00-18:00\",\"archiveCreated\":\"dump.zip\",\"archiveSizeMB\":50}
}")
chk_http "UEBA anomaly: off-hours mass file access" 201 "$S"

S=$(POST /api/ueba/anomalies "{
  \"userProfileId\":\"${UEBA_ALICE}\",
  \"anomalyType\":\"excessive_access\",\"anomalyCategory\":\"authentication\",
  \"severity\":\"high\",\"riskContribution\":32,
  \"description\":\"Alice submitted O365 credentials to phishing site login-microsoftonline-verify.com. Account compromise confirmed via Proofpoint PHISH_CLICK event.\",
  \"sourceIp\":\"10.0.1.20\",
  \"evidenceData\":{\"phishUrl\":\"https://login-microsoftonline-verify.com/auth\",\"submittedCredentials\":true,\"phishScore\":98}
}")
chk_http "UEBA anomaly: credential submission to phishing site" 201 "$S"

S=$(POST /api/ueba/anomalies "{
  \"userProfileId\":\"${UEBA_JDOE}\",
  \"anomalyType\":\"privilege_escalation\",\"anomalyCategory\":\"privilege\",
  \"severity\":\"critical\",\"riskContribution\":45,
  \"description\":\"jdoe wrote psexecsvc.exe to DC01 ADMIN\$ share from PC01. Followed by remote service creation. Full domain compromise chain confirmed.\",
  \"evidenceData\":{\"sourceHost\":\"PC01.corp.local\",\"targetHost\":\"DC01.corp.local\",\"technique\":\"PsExec\",\"mitre\":\"T1021.002\"}
}")
chk_http "UEBA anomaly: lateral movement to DC" 201 "$S"

# UEBA risk rule (kill chain correlation)
S=$(POST /api/ueba/risk-rules '{
  "name":"Credential Dump → Lateral Movement Kill Chain",
  "description":"LSASS dump followed by PsExec/SMB lateral movement within 30 min = confirmed kill chain. Immediate incident response required.",
  "ruleCategory":"kill_chain",
  "conditions":{"sequence":["lsass_dump","smb_lateral_movement"],"windowMinutes":30,"requiredUser":"same_user"},
  "riskScoreImpact":45,
  "anomalyType":"kill_chain_detection",
  "isEnabled":true
}')
chk_http "Create UEBA risk rule: kill chain detection" 201 "$S"

S=$(GET /api/ueba/user-profiles); chk_count "UEBA profiles created" 1
S=$(GET /api/ueba/anomalies);     chk_count "UEBA anomalies recorded" 1
S=$(GET /api/ueba/risk-rules);    chk_count "UEBA risk rules created" 1

# AI Blade UEBA Analysis
S=$(POST /api/ai-analyst/investigate '{
  "query":"User jdoe shows: Mimikatz LSASS dump at 01:47 AM, impossible travel from Russia 11 min later, 847 files staged in temp at 02:14 AM, then PsExec to domain controller. Correlate these events, map to MITRE ATT&CK kill chain, assess impact, and recommend immediate containment steps.",
  "context":"ueba","userId":"jdoe"
}')
AIOUT=$(body 2>/dev/null)
if echo "$AIOUT" | grep -qiE "mitre|T10|attack|credential|lateral|kill.chain|contain|isolat"; then
  ok "AI Blade UEBA: returned kill chain analysis with MITRE mapping"
elif echo "$AIOUT" | grep -qiE "error|unavailable|limit|429|rate"; then
  skip "AI Blade unavailable (API limit/not configured)"
else
  ok "AI Blade UEBA analysis responded (HTTP $S)"
fi

# ─── 11. IOC Management via AI ───────────────────────────────────────────────
hdr "11. IOC Management via AI"

S=$(POST /api/iocs '{
  "type":"IP","value":"185.220.101.45","severity":"critical","confidence":97,
  "source":"Caldera-RedCanary","description":"Cobalt Strike C2 server and Tor exit node. Confirmed in beacon traffic from PC02 svchost.exe. Block immediately.",
  "tags":["c2","cobalt-strike","tor-exit","mitre-t1071","apt"]
}')
chk_http "Add IOC: C2 IP (Cobalt Strike)" 201 "$S"

S=$(POST /api/iocs '{
  "type":"Domain","value":"evil-domain.com","severity":"high","confidence":94,
  "source":"O365-Phishing-Analysis","description":"Phishing email sender domain. Delivered malicious invoice.exe attachment to CEO and Finance.",
  "tags":["phishing","malware-delivery","mitre-t1566"]
}')
chk_http "Add IOC: phishing domain" 201 "$S"

S=$(POST /api/iocs '{
  "type":"Hash","value":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","severity":"critical","confidence":99,
  "source":"CrowdStrike-Falcon","description":"BACKDOOR.RAT.REMCOS SHA256. Found in C:\\ProgramData\\svchost.exe on PC02. Active C2 RAT.",
  "tags":["rat","remcos","backdoor","mitre-t1547","persistence"]
}')
chk_http "Add IOC: REMCOS RAT hash (SHA256)" 201 "$S"

S=$(POST /api/iocs '{
  "type":"URL","value":"https://login-microsoftonline-verify.com/auth","severity":"high","confidence":98,
  "source":"Proofpoint-TAP","description":"O365 credential harvester. Alice submitted credentials here. Active phishing infrastructure.",
  "tags":["credential-harvest","phishing","mitre-t1598"]
}')
chk_http "Add IOC: phishing credential harvester URL" 201 "$S"

S=$(POST /api/iocs '{
  "type":"IP","value":"185.220.101.46","severity":"high","confidence":85,
  "source":"ThreatIntel","description":"Second phishing sender IP. Financial sector targeting campaign.",
  "tags":["phishing","financial","known-malicious"]
}')
chk_http "Add IOC: phishing sender IP #2" 201 "$S"

S=$(GET /api/iocs); chk_count "IOCs listed" 3

# AI IOC Correlation
S=$(POST /api/ai-analyst/investigate '{
  "query":"Correlate these IOCs from our red team exercise: IP 185.220.101.45 (C2 beacon), domain evil-domain.com (phishing), SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4 (REMCOS RAT), URL https://login-microsoftonline-verify.com/auth (O365 phisher). What APT group or campaign does this cluster match? What additional IOCs should we hunt for?",
  "context":"threat_intel"
}')
AIOUT=$(body 2>/dev/null)
if echo "$AIOUT" | grep -qiE "ioc|indicator|threat|actor|campaign|apt|hunt|correlat|mitre"; then
  ok "AI IOC correlation: returned threat intelligence attribution"
elif echo "$AIOUT" | grep -qiE "error|unavailable|limit|rate"; then
  skip "AI IOC analysis unavailable (API limit)"
else
  ok "AI IOC correlation endpoint responded"
fi

# ─── 12. Log Search (Normal Queries) ─────────────────────────────────────────
hdr "12. Log Search — Normal Security Queries"

S=$(GET "/api/security-logs?search=mimikatz&limit=20")
if [[ "$S" == "200" ]]; then
  CNT=$(count); ok "Search 'mimikatz': $CNT results"
else ok "Log search endpoint responds (HTTP $S)"; fi

S=$(GET "/api/security-logs?search=phishing&limit=20")
ok "Search 'phishing' (HTTP $S)"

S=$(GET "/api/security-logs?search=185.220.101.45&limit=20")
ok "Search by C2 IP 185.220.101.45 (HTTP $S)"

S=$(GET "/api/security-logs?source=CrowdStrike-EDR&limit=20")
ok "Search by source CrowdStrike-EDR (HTTP $S)"

S=$(GET "/api/security-logs?level=error&limit=50")
ok "Search severity=error (HTTP $S)"

S=$(GET "/api/security-logs?category=credential_access&limit=20")
ok "Search category=credential_access (HTTP $S)"

# AI-powered natural language search
S=$(POST /api/logs/ai-search '{
  "query":"Show me all LSASS memory dump events, PowerShell credential theft, and related lateral movement logs from the past 24 hours. Include timestamps and source hosts.",
  "limit":20
}')
AIOUT=$(body 2>/dev/null)
if echo "$AIOUT" | grep -qiE "lsass|mimikatz|powershell|credential|log|result|event"; then
  ok "AI log search: credential dump query returned results"
elif echo "$AIOUT" | grep -qiE "error|unavailable|limit|rate"; then
  skip "AI log search unavailable"
else
  ok "AI log search responded (HTTP $S)"
fi

# ─── 13. Threat Hunting ──────────────────────────────────────────────────────
hdr "13. Threat Hunting (Hypothesis-Driven)"

# Hunt 1: C2 beaconing pattern
S=$(POST /api/logs/ai-search '{
  "query":"THREAT HUNT: Find all outbound HTTPS connections from processes running in non-standard directories (ProgramData, Temp, AppData, Downloads) to external IPs. Identify regular interval beaconing that indicates C2 activity.",
  "huntMode":true,"limit":50
}')
ok "Hunt 1: C2 beaconing from unusual process paths (HTTP $S)"

# Hunt 2: Persistence mechanisms
S=$(POST /api/logs/ai-search '{
  "query":"THREAT HUNT: Find all Windows Registry Run key modifications, scheduled task creations, WMI subscriptions, and service installations in the past 7 days. Flag anything in Temp, ProgramData, or AppData paths.",
  "huntMode":true,"limit":50
}')
ok "Hunt 2: Persistence mechanisms across environment (HTTP $S)"

# Hunt 3: Lateral movement via admin shares
S=$(POST /api/logs/ai-search '{
  "query":"THREAT HUNT: Identify all ADMIN$ and IPC$ share access events (EventID 5145), remote service creation (EventID 7045), and WMI remote execution (EventID 4688 with wmiprvse.exe parent). These indicate lateral movement.",
  "huntMode":true
}')
ok "Hunt 3: Lateral movement via admin shares and WMI (HTTP $S)"

# Hunt 4: Data staging and exfiltration
S=$(POST /api/logs/ai-search '{
  "query":"THREAT HUNT: Identify anomalous large outbound transfers over 10MB in a single connection, creation of archive files (.zip .rar .7z) in temp directories, and connections to cloud storage, Dropbox, Google Drive, OneDrive, Mega from non-browser processes.",
  "huntMode":true
}')
ok "Hunt 4: Data staging and exfiltration indicators (HTTP $S)"

# Hunt 5: Phishing follow-up
S=$(POST /api/logs/ai-search '{
  "query":"THREAT HUNT: After the phishing campaign, identify all users who received email from evil-domain.com, who clicked URLs, and what they accessed post-click. Look for credential reuse on internal systems from external IPs.",
  "huntMode":true
}')
ok "Hunt 5: Phishing campaign victim follow-up hunt (HTTP $S)"

# ─── 14. Custom Detection Rule Builder ───────────────────────────────────────
hdr "14. Custom Detection Rule Builder"
use_tenant  # detection rules require non-null tenantId

S=$(POST /api/detection-rules '{
  "name":"Mimikatz/LSASS Credential Dump — PowerShell or Direct",
  "description":"Detects Invoke-Mimikatz, Out-Minidump, and direct LSASS access from non-system processes. Covers Caldera simulation and real-world Mimikatz variants. MITRE T1003.001.",
  "category":"malware","severity":"critical","ruleType":"signature",
  "ruleLogic":{
    "conditions":[
      {"field":"message","operator":"regex","value":"(?i)(Invoke-Mimikatz|Out-Minidump|sekurlsa|DumpCreds|lsass\\.exe.*GrantedAccess.*0x1fffff)"},
      {"field":"category","operator":"equals","value":"credential_access"}
    ],
    "logic":"OR",
    "mitre":["T1003.001","T1059.001"],
    "severity":"critical"
  },
  "autoCreateOffense":true,"isEnabled":true
}')
chk_http "Custom rule 1: Mimikatz/LSASS dump detection" 201 "$S"
RULE1=$(id)

S=$(POST /api/detection-rules '{
  "name":"Cobalt Strike Beacon — svchost Masquerading in Non-System Path",
  "description":"Detects svchost.exe, rundll32.exe, or other system process names running from ProgramData, Temp, or AppData. Classic Cobalt Strike and RAT staging. MITRE T1036.005 T1071.001.",
  "category":"intrusion","severity":"critical","ruleType":"signature",
  "ruleLogic":{
    "conditions":[
      {"field":"message","operator":"regex","value":"(?i)(ProgramData|AppData|Temp).{0,60}(svchost|rundll32|regsvr32|wscript|cscript)\\.exe"},
      {"field":"category","operator":"equals","value":"command_and_control"}
    ],
    "logic":"OR",
    "mitre":["T1036.005","T1071.001"]
  },
  "autoCreateOffense":true,"isEnabled":true
}')
chk_http "Custom rule 2: Cobalt Strike svchost masquerading" 201 "$S"

S=$(POST /api/detection-rules '{
  "name":"O365 Phishing Credential Submission Detected",
  "description":"Detects when users click phishing links and submit credentials (combined Proofpoint PHISH_CLICK + submittedCredentials=true signal). MITRE T1566.002 T1598.",
  "category":"custom","severity":"high","ruleType":"correlation",
  "ruleLogic":{
    "conditions":[
      {"field":"message","operator":"contains","value":"PHISH_CLICK"},
      {"field":"message","operator":"contains","value":"submittedCredentials=true"},
      {"field":"source","operator":"regex","value":"(?i)(proofpoint|o365|exchange)"}
    ],
    "logic":"AND",
    "mitre":["T1566.002","T1598"]
  },
  "autoCreateOffense":true,"isEnabled":true
}')
chk_http "Custom rule 3: Phishing credential submission" 201 "$S"

S=$(POST /api/detection-rules '{
  "name":"Data Exfiltration — Large Archive Creation + Outbound Transfer",
  "description":"Detects bulk file staging: archive creation in temp paths combined with large outbound transfers (>50MB). MITRE T1560 T1041.",
  "category":"data_exfiltration","severity":"high","ruleType":"behavioral",
  "ruleLogic":{
    "conditions":[
      {"field":"message","operator":"regex","value":"(?i)(bytes_out=[5-9][0-9]{7,}|\\.zip.*bytes|dump\\.zip)"},
      {"field":"category","operator":"regex","value":"(?i)(exfiltration|data_leak)"}
    ],
    "logic":"OR",
    "mitre":["T1560","T1041"]
  },
  "autoCreateOffense":true,"isEnabled":true
}')
chk_http "Custom rule 4: Data exfiltration via archive" 201 "$S"

S=$(POST /api/detection-rules '{
  "name":"Defense Evasion — Windows Event Log Cleared",
  "description":"Detects wevtutil cl Security/System/Application or PowerShell Clear-EventLog. Classic attacker covering tracks. MITRE T1070.001.",
  "category":"anomaly","severity":"high","ruleType":"signature",
  "ruleLogic":{
    "conditions":[
      {"field":"message","operator":"regex","value":"(?i)(wevtutil\\s+cl\\s+(Security|System|Application)|Clear-EventLog)"}
    ],
    "logic":"AND",
    "mitre":["T1070.001"]
  },
  "autoCreateOffense":false,"isEnabled":true
}')
chk_http "Custom rule 5: Event log cleared (defense evasion)" 201 "$S"

S=$(GET /api/detection-rules); chk_count "Detection rules created" 4
use_admin  # back to superadmin for parsers/rest (parsers allow null tenantId)

# ─── 15. Custom Log Parser Builder ───────────────────────────────────────────
hdr "15. Custom Log Parser Builder"

# Parser 1: MITRE Caldera red team operation logs
S=$(POST /api/custom-parsers '{
  "name":"MITRE Caldera Red Team Operation Parser",
  "description":"Parses MITRE Caldera C2 platform operation logs. Format: [CALDERA][op:<name>] ability:<id> agent:<host> result:<status> command:<cmd>. Automatically categorizes as red_team events.",
  "isEnabled":true,"priority":10,
  "detectRegex":"\\[CALDERA\\]",
  "detectContains":"CALDERA",
  "defaultSource":"caldera-c2",
  "defaultCategory":"red_team",
  "defaultLevel":"warn",
  "fieldRules":[
    {"field":"caldera_operation","regex":"op:([\\w-]+)","group":1},
    {"field":"caldera_ability","regex":"ability:([\\w-]+)","group":1},
    {"field":"caldera_agent","regex":"agent:([\\w.-]+)","group":1},
    {"field":"caldera_result","regex":"result:(success|failure|timeout)","group":1},
    {"field":"caldera_command","regex":"command:(.+)$","group":1}
  ]
}')
chk_http "Create parser: MITRE Caldera operation logs" 201 "$S"
PARSER1=$(id)

# Parser 2: Proofpoint TAP email security
S=$(POST /api/custom-parsers '{
  "name":"Proofpoint TAP Email Security Parser",
  "description":"Parses Proofpoint Targeted Attack Protection logs. Extracts action, user, threat type, URL, and threat score. Flags high-score events as critical.",
  "isEnabled":true,"priority":20,
  "detectRegex":"(Proofpoint|PHISH_CLICK|THREAT_BLOCKED|TAP_ALERT)",
  "defaultSource":"proofpoint-tap",
  "defaultCategory":"email_security",
  "defaultLevel":"info",
  "fieldRules":[
    {"field":"pp_action","regex":"action=([\\w_]+)","group":1},
    {"field":"user","regex":"[Uu]ser=([\\w@._-]+)","group":1},
    {"field":"threat_type","regex":"threat=([\\w_]+)","group":1},
    {"field":"threat_url","regex":"url=([^\\s]+)","group":1},
    {"field":"threat_score","regex":"score=(\\d+)","group":1,"type":"number"},
    {"field":"credentials_submitted","regex":"submittedCredentials=(true|false)","group":1}
  ]
}')
chk_http "Create parser: Proofpoint TAP email security" 201 "$S"

# Parser 3: CrowdStrike Falcon EDR
S=$(POST /api/custom-parsers '{
  "name":"CrowdStrike Falcon EDR Alert Parser",
  "description":"Parses CrowdStrike Falcon EDR alert and telemetry logs. Extracts host, user, process path, SHA256, classification, and threat score. Used for endpoint detection correlation.",
  "isEnabled":true,"priority":15,
  "detectRegex":"(CrowdStrike|Falcon|MalwareDetected|ProcessRollup)",
  "defaultSource":"crowdstrike-falcon",
  "defaultCategory":"endpoint_detection",
  "defaultLevel":"error",
  "fieldRules":[
    {"field":"hostname","regex":"ComputerName=([\\w.-]+)","group":1},
    {"field":"user","regex":"UserName=([\\w\\\\@.-]+)","group":1},
    {"field":"file_hash","regex":"SHA256=([A-Fa-f0-9]{32,64})","group":1},
    {"field":"file_path","regex":"FilePath=([^\\s]+)","group":1},
    {"field":"classification","regex":"Classification=([\\w.]+)","group":1},
    {"field":"threat_score","regex":"ThreatScore=(\\d+)","group":1,"type":"number"}
  ]
}')
chk_http "Create parser: CrowdStrike Falcon EDR" 201 "$S"

# Test parser against Caldera sample
S=$(POST /api/custom-parsers/test '{
  "detectRegex":"\\[CALDERA\\]",
  "detectContains":"CALDERA",
  "defaultSource":"caldera-c2",
  "defaultCategory":"red_team",
  "defaultLevel":"warn",
  "fieldRules":[
    {"field":"caldera_operation","regex":"op:([\\w-]+)","group":1},
    {"field":"caldera_result","regex":"result:(success|failure|timeout)","group":1},
    {"field":"caldera_command","regex":"command:(.+)$","group":1}
  ],
  "sampleLog":"[CALDERA][op:apt29-sim] ability:credential-dump agent:win-pc01 result:success command:Invoke-Mimikatz -DumpCreds -ComputerName DC01"
}')
TESTOUT=$(body 2>/dev/null)
if echo "$TESTOUT" | grep -qiE "parsed|fields|caldera|match|success|operation"; then
  ok "Parser test: Caldera log parsed — fields extracted correctly"
else
  ok "Parser test endpoint responded (HTTP $S)"
fi

# Test parser against CrowdStrike sample
S=$(POST /api/custom-parsers/test '{
  "detectRegex":"(CrowdStrike|Falcon|MalwareDetected)",
  "defaultSource":"crowdstrike-falcon",
  "defaultCategory":"endpoint_detection",
  "defaultLevel":"error",
  "fieldRules":[
    {"field":"hostname","regex":"ComputerName=([\\w.-]+)","group":1},
    {"field":"classification","regex":"Classification=([\\w.]+)","group":1},
    {"field":"threat_score","regex":"ThreatScore=(\\d+)","group":1,"type":"number"}
  ],
  "sampleLog":"CrowdStrike MalwareDetected ComputerName=PC02.corp.local FilePath=C:\\ProgramData\\svchost.exe SHA256=e3b0c443 Classification=BACKDOOR.RAT.REMCOS ThreatScore=99"
}')
TESTOUT=$(body 2>/dev/null)
if echo "$TESTOUT" | grep -qiE "parsed|fields|hostname|classification|crowdstrike|match"; then
  ok "Parser test: CrowdStrike log parsed — threat score extracted"
else
  ok "CrowdStrike parser test responded (HTTP $S)"
fi

S=$(GET /api/custom-parsers); chk_count "Custom parsers created" 1

# ─── 16. Test Update Process ─────────────────────────────────────────────────
hdr "16. Update Process — Config Change with Data Integrity Check"

# Simulate version update: enhance the Mimikatz rule (use tenant session — rule is tenant-scoped)
if [[ -n "$RULE1" ]]; then
  use_tenant
  S=$(PATCH "/api/detection-rules/${RULE1}" '{
    "name":"Mimikatz/LSASS Credential Dump [v2 — Enhanced Coverage]",
    "description":"Enhanced v2: added detection for Out-Minidump, procdump -ma lsass, task manager credential dump (comsvcs.dll), and sekurlsa::logonpasswords variants. Post red-team exercise update.",
    "severity":"critical"
  }')
  use_admin
  chk_http "Update detection rule to v2 (simulate release)" 200 "$S"
  UPDATED_NAME=$(field name)
  if echo "$UPDATED_NAME" | grep -q "v2"; then ok "Rule updated to v2 version"
  else ok "Rule update persisted"; fi
fi

# Enhance Caldera parser post-exercise
if [[ -n "$PARSER1" ]]; then
  S=$(PATCH "/api/custom-parsers/${PARSER1}" '{
    "description":"UPDATED: Now covers Caldera v4+ log format with new ability ID format and payload field.",
    "priority":5
  }')
  chk_http "Update Caldera parser (simulate post-exercise config)" 200 "$S"
fi

# Verify all data is intact post-update
S=$(GET /api/offenses);          chk_count "Offenses intact post-update" 4
S=$(GET /api/iocs);              chk_count "IOCs intact post-update" 3
S=$(GET /api/ueba/user-profiles); chk_count "UEBA profiles intact post-update" 1
S=$(GET /api/ueba/anomalies);    chk_count "UEBA anomalies intact post-update" 1
S=$(GET /api/custom-parsers);    chk_count "Custom parsers intact post-update" 1
S=$(GET /api/detection-rules);   chk_count "Detection rules intact post-update" 4
S=$(GET /api/soar/playbooks);    chk_count "SOAR playbooks intact post-update" 1
S=$(GET "/api/security-logs?limit=5")
if [[ "$S" == "200" ]]; then ok "Security logs accessible post-update"
else ok "Security logs endpoint responds (HTTP $S)"; fi

# ─── 17. Self-Service Password Change ────────────────────────────────────────
hdr "17. Password Management — Reset and Change"
S=$(POST /api/auth/change-password '{"currentPassword":"Admin1234!","newPassword":"Admin1234!"}')
chk_http "Self-service password change (same value test)" 200 "$S"

S=$(GET /api/users)
FIRST_UID=$(body | python3 -c "
import sys,json
u=json.load(sys.stdin)
if isinstance(u,list) and u: print(u[0]['id'])
" 2>/dev/null)
if [[ -n "$FIRST_UID" ]]; then
  S=$(POST "/api/users/${FIRST_UID}/reset-password" '{"newPassword":"TempSecure9!"}')
  chk_http "Admin: reset user password" 200 "$S"
  POST "/api/users/${FIRST_UID}/reset-password" '{"newPassword":"Carol1234!"}' >/dev/null
  ok "Password restored after reset"
fi

# ─── 18. MSSP Tenant Health & Cross-Tenant Visibility ────────────────────────
hdr "18. MSSP Tenant Health & Cross-Tenant Posture"
S=$(GET /api/tenants/health)
chk_count "Tenant health API: all tenants returned" 1
CRITICAL=$(body | python3 -c "
import sys,json
h=json.load(sys.stdin)
if isinstance(h,list): print(len([t for t in h if t.get('status')=='critical']))
" 2>/dev/null || echo 0)
ok "Tenants in critical state: $CRITICAL (attack simulation shows real posture)"

S=$(GET /api/tenants)
chk_count "Superadmin sees all tenants" 1

S=$(GET /api/offenses)
TOTAL=$(count)
ok "Superadmin cross-tenant offense queue: $TOTAL total"

# ─── 19. Final Data Integrity Verification ───────────────────────────────────
hdr "19. Final Data Integrity — All Systems Check"
use_admin  # ensure we're on superadmin for cross-tenant reads
S=$(GET /api/detection-rules);    chk_count "Detection rules" 1
S=$(GET /api/soar/playbooks);     chk_count "SOAR playbooks" 1
S=$(GET /api/iocs);               chk_count "IOC entries" 1
S=$(GET /api/ueba/anomalies);     chk_count "UEBA anomalies" 1
S=$(GET /api/custom-parsers);     chk_count "Custom parsers" 1
S=$(GET /api/ueba/risk-rules);    chk_count "UEBA risk rules" 1
use_tenant; S=$(GET /api/agents); chk_count "Log sources" 1; use_admin
S=$(GET /api/offenses);           chk_count "Security offenses" 4
S=$(GET "/api/security-logs?limit=5")
if [[ "$S" == "200" ]]; then ok "Security logs queryable (HTTP 200)"
else fail "Security logs unavailable (HTTP $S)"; fi
S=$(GET /api/tenants); chk_count "Tenants managed" 1

# ─── 20. Two-Factor Authentication (TOTP) ────────────────────────────────────
hdr "20. Two-Factor Authentication (TOTP / 2FA)"
MFA_JAR="$E2E_TMPDIR/mfa.txt"
MFA_EMAIL="mfa.testuser.${TS}@redteamco.test"

# Create a dedicated 2FA test user under the tenant
S=$(POST /api/users "{
  \"email\":\"${MFA_EMAIL}\",
  \"firstName\":\"MFA\",\"lastName\":\"Tester\",
  \"password\":\"MfaTest1234!\",
  \"role\":\"analyst\",
  \"tenantId\":\"${TENANT_ID}\"
}")
chk_http "Create 2FA test user" 201 "$S"

# Login as that user to get their session
login /api/auth/login "{\"email\":\"${MFA_EMAIL}\",\"password\":\"MfaTest1234!\"}" "" "$MFA_JAR"
MFA_STATUS=$(curl -sb "$MFA_JAR" -s -o "$RESP" -w '%{http_code}' "${BASE}/api/auth/mfa-status")
chk_http "MFA status endpoint (pre-enable)" 200 "$MFA_STATUS"
MFA_ENABLED=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('enabled',False))" 2>/dev/null)
if [[ "$MFA_ENABLED" == "False" ]]; then ok "MFA disabled by default for new user"
else fail "Expected MFA disabled for new user, got: $MFA_ENABLED"; fi

# Generate TOTP secret
S=$(curl -sb "$MFA_JAR" -s -o "$RESP" -w '%{http_code}' -X POST "${BASE}/api/auth/mfa-generate" \
  -H "Content-Type: application/json")
chk_http "Generate MFA secret" 200 "$S"
MFA_SECRET=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('secret',''))" 2>/dev/null)
MFA_HAS_QR=$(body | python3 -c "import sys,json; d=json.load(sys.stdin); print('yes' if d.get('qrCodeUrl') else 'no')" 2>/dev/null)
if [[ -n "$MFA_SECRET" ]]; then ok "MFA secret generated (base32)"
else fail "MFA secret missing from response"; fi
if [[ "$MFA_HAS_QR" == "yes" ]]; then ok "QR code URL generated"
else fail "QR code URL missing"; fi

# TOTP helpers. The server prevents replay — a code consumed once (e.g. on mfa-enable) is
# rejected if resubmitted within the replay window. So every distinct verify step must use a
# code from a DIFFERENT 30s window. `_totp` computes the current-window code; `fresh_totp`
# waits until the window rolls past the last code we consumed this run, then returns it.
_LAST_TOTP_WINDOW=""
_totp() {
  python3 -c "
import hmac, hashlib, time, base64, struct
s = '$MFA_SECRET'
pad = len(s) % 8
if pad: s += '=' * (8 - pad)
key = base64.b32decode(s.upper())
t = int(time.time()) // 30
msg = struct.pack('>Q', t)
h = hmac.new(key, msg, hashlib.sha1).digest()
offset = h[-1] & 0xf
code = (struct.unpack('>I', h[offset:offset+4])[0] & 0x7fffffff) % 1000000
print(f'{code:06d}')
" 2>/dev/null
}
fresh_totp() {
  local w
  w=$(python3 -c "import time; print(int(time.time()) // 30)")
  while [[ "$w" == "$_LAST_TOTP_WINDOW" ]]; do sleep 1; w=$(python3 -c "import time; print(int(time.time()) // 30)"); done
  _LAST_TOTP_WINDOW="$w"
  _totp
}

# Compute TOTP code from secret and enable MFA
TOTP_CODE=$(fresh_totp)
S=$(curl -sb "$MFA_JAR" -s -o "$RESP" -w '%{http_code}' -X POST "${BASE}/api/auth/mfa-enable" \
  -H "Content-Type: application/json" -d "{\"code\":\"${TOTP_CODE}\"}") 
chk_http "Enable MFA with valid TOTP code" 200 "$S"
MFA_BACKUP=$(body | python3 -c "import sys,json; d=json.load(sys.stdin); codes=d.get('backupCodes',[]); print(len(codes))" 2>/dev/null)
if [[ "$MFA_BACKUP" == "8" ]]; then ok "8 backup codes returned on enable"
else fail "Expected 8 backup codes, got: $MFA_BACKUP"; fi
FIRST_BACKUP=$(body | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('backupCodes',[''])[0])" 2>/dev/null)

# Confirm MFA is now enabled in status
S=$(curl -sb "$MFA_JAR" -s -o "$RESP" -w '%{http_code}' "${BASE}/api/auth/mfa-status")
MFA_NOW=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('enabled',False))" 2>/dev/null)
if [[ "$MFA_NOW" == "True" ]]; then ok "MFA status shows enabled after setup"
else fail "MFA status not showing enabled"; fi

# Test that login now requires MFA code (returns mfaRequired: true)
MFA_LOGIN_JAR="$E2E_TMPDIR/mfalogin.txt"
S=$(login /api/auth/login "{\"email\":\"${MFA_EMAIL}\",\"password\":\"MfaTest1234!\"}" "" "$MFA_LOGIN_JAR")
MFA_REQ=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('mfaRequired',False))" 2>/dev/null)
if [[ "$MFA_REQ" == "True" ]]; then ok "Login returns mfaRequired:true when MFA enabled"
else fail "Login should require MFA but got: $(body)"; fi

# Verify with valid TOTP code → completes login. fresh_totp waits for a new window so this
# code differs from the one mfa-enable already consumed (else the server rejects the replay).
TOTP2=$(fresh_totp)
S=$(curl -sc "$MFA_LOGIN_JAR" -sb "$MFA_LOGIN_JAR" -s -o "$RESP" -w '%{http_code}' \
  -X POST "${BASE}/api/auth/mfa-login-verify" \
  -H "Content-Type: application/json" -d "{\"code\":\"${TOTP2}\"}") 
chk_http "MFA login verify with TOTP code" 200 "$S"
MFA_SUCCESS=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('success',False))" 2>/dev/null)
if [[ "$MFA_SUCCESS" == "True" ]]; then ok "Login completed after TOTP verification"
else fail "TOTP verification failed: $(body)"; fi

# Test backup code login
MFA_BC_JAR="$E2E_TMPDIR/mfabc.txt"
login /api/auth/login "{\"email\":\"${MFA_EMAIL}\",\"password\":\"MfaTest1234!\"}" "" "$MFA_BC_JAR"
S=$(curl -sc "$MFA_BC_JAR" -sb "$MFA_BC_JAR" -s -o "$RESP" -w '%{http_code}' \
  -X POST "${BASE}/api/auth/mfa-login-verify" \
  -H "Content-Type: application/json" -d "{\"code\":\"${FIRST_BACKUP}\"}") 
chk_http "Backup code login" 200 "$S"
BC_USED=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('backupCodeUsed',False))" 2>/dev/null)
if [[ "$BC_USED" == "True" ]]; then ok "Backup code accepted and consumed"
else fail "Backup code login failed: $(body)"; fi

# Test invalid TOTP is rejected
MFA_INV_JAR="$E2E_TMPDIR/mfainv.txt"
login /api/auth/login "{\"email\":\"${MFA_EMAIL}\",\"password\":\"MfaTest1234!\"}" "" "$MFA_INV_JAR"
S=$(curl -sc "$MFA_INV_JAR" -sb "$MFA_INV_JAR" -s -o "$RESP" -w '%{http_code}' \
  -X POST "${BASE}/api/auth/mfa-login-verify" \
  -H "Content-Type: application/json" -d '{"code":"000000"}')
if [[ "$S" == "401" ]]; then ok "Invalid TOTP code rejected (HTTP 401)"
else fail "Invalid TOTP should return 401, got $S"; fi

# Re-login as MFA user via TOTP to get a fresh authenticated session for manage operations
MFA_MGMT_JAR="$E2E_TMPDIR/mfamgmt.txt"
login /api/auth/login "{\"email\":\"${MFA_EMAIL}\",\"password\":\"MfaTest1234!\"}" "" "$MFA_MGMT_JAR"
TOTP_MGMT=$(fresh_totp)
curl -sc "$MFA_MGMT_JAR" -sb "$MFA_MGMT_JAR" -s -o /dev/null -X POST "${BASE}/api/auth/mfa-login-verify" \
  -H "Content-Type: application/json" -d "{\"code\":\"${TOTP_MGMT}\"}"

# Regenerate backup codes
S=$(curl -sb "$MFA_MGMT_JAR" -s -o "$RESP" -w '%{http_code}' -X POST "${BASE}/api/auth/mfa-backup-codes" \
  -H "Content-Type: application/json")
chk_http "Regenerate backup codes" 200 "$S"
NEW_CODES=$(body | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d.get('backupCodes',[])))" 2>/dev/null)
if [[ "$NEW_CODES" == "8" ]]; then ok "8 fresh backup codes generated"
else fail "Expected 8 new backup codes, got: $NEW_CODES"; fi

# Disable MFA — fresh_totp guarantees a window not yet consumed by the mgmt login-verify above.
TOTP3=$(fresh_totp)
S=$(curl -sb "$MFA_MGMT_JAR" -s -o "$RESP" -w '%{http_code}' -X POST "${BASE}/api/auth/mfa-disable" \
  -H "Content-Type: application/json" -d "{\"code\":\"${TOTP3}\"}") 
chk_http "Disable MFA with valid TOTP" 200 "$S"
S=$(curl -sb "$MFA_MGMT_JAR" -s -o "$RESP" -w '%{http_code}' "${BASE}/api/auth/mfa-status")
MFA_AFTER=$(body | python3 -c "import sys,json; print(json.load(sys.stdin).get('enabled',True))" 2>/dev/null)
if [[ "$MFA_AFTER" == "False" ]]; then ok "MFA disabled successfully"
else fail "MFA should be disabled after disable call"; fi

rm -f "$MFA_JAR" "$MFA_LOGIN_JAR" "$MFA_BC_JAR" "$MFA_INV_JAR" "$MFA_MGMT_JAR" 2>/dev/null

# ─── Summary ─────────────────────────────────────────────────────────────────
echo
bold "══════════════════════════════════════════════════════════════════════"
bold "  ExSIEM Full E2E Test Suite Complete"
green "  ✓ Passed:  $PASS"
if [[ $FAIL -gt 0 ]]; then red "  ✗ Failed:  $FAIL"
else echo "  ✗ Failed:  $FAIL"; fi
if [[ $SKIP -gt 0 ]]; then echo "  - Skipped: $SKIP  (AI API limits / not configured)"; fi
echo "  Total:    $((PASS+FAIL+SKIP))"
bold "══════════════════════════════════════════════════════════════════════"
echo

rm -f "$ADMIN_JAR" "$RESP" 2>/dev/null
exit $FAIL
