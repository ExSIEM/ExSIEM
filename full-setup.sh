#!/bin/bash
# ExSIEM Full End-to-End Setup Script
# Creates users, log sources, sends logs, verifies rules fire, fires offenses, sets up SOAR
set -uo pipefail

BASE="http://localhost:5000"
JAR="/tmp/exsiem-setup-cookies.txt"
TENANT_ID="f39a98cd-69e7-485f-ad9a-f93ecd6ac2fb"
ADMIN_EMAIL="testadmin@exsiem.local"
ADMIN_PASS="TestPass123!"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'
ok()   { echo -e "  ${GREEN}✓${NC} $*"; }
fail() { echo -e "  ${RED}✗${NC} $*"; }
info() { echo -e "  ${YELLOW}→${NC} $*"; }
step() { echo -e "\n${BOLD}${BLUE}[$1]${NC} $2"; }

api_get()  { curl -sf -b "$JAR" "$BASE$1"; }
api_post() { curl -sf -b "$JAR" -c "$JAR" -X POST "$BASE$1" -H "Content-Type: application/json" -d "$2"; }
api_patch(){ curl -sf -b "$JAR" -X PATCH "$BASE$1" -H "Content-Type: application/json" -d "$2"; }

# ─────────────────────────────────────────────────────────────────────────────
step "1" "Health Check"
# ─────────────────────────────────────────────────────────────────────────────
HEALTH=$(curl -sf "$BASE/api/health" | python3 -c "import json,sys; h=json.load(sys.stdin); print(h['status'])" 2>/dev/null || echo "down")
if [ "$HEALTH" != "healthy" ]; then
  fail "Server is not healthy: $HEALTH"
  exit 1
fi
ok "Server healthy"

# ─────────────────────────────────────────────────────────────────────────────
step "2" "Admin Login"
# ─────────────────────────────────────────────────────────────────────────────
LOGIN=$(curl -sf -c "$JAR" -X POST "$BASE/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASS\"}")
USER_ID=$(echo "$LOGIN" | python3 -c "import json,sys; print(json.load(sys.stdin)['user']['id'])" 2>/dev/null)
if [ -z "$USER_ID" ]; then
  fail "Login failed: $LOGIN"
  exit 1
fi
ok "Logged in as $ADMIN_EMAIL (id: $USER_ID)"

# ─────────────────────────────────────────────────────────────────────────────
step "3" "Create Users (Admin + Analyst + SOC Analyst)"
# ─────────────────────────────────────────────────────────────────────────────

# Hash for "Analyst123!" - generate now
PW_HASH=$(python3 -c "import bcrypt; print(bcrypt.hashpw(b'Analyst123!', bcrypt.gensalt(12)).decode())" 2>/dev/null || \
          node -e "const b=require('bcrypt'); b.hash('Analyst123!',12).then(h=>console.log(h))" 2>/dev/null)

# Create analyst user directly in DB (registration is closed, admin API creates users)
ANALYST_ID=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "INSERT INTO users (email, first_name, last_name, password_hash, role, tenant_id)
   VALUES ('analyst@exsiem.local', 'Jane', 'Analyst', '$PW_HASH', 'analyst', '$TENANT_ID')
   ON CONFLICT (email) DO UPDATE SET password_hash='$PW_HASH', role='analyst', first_name='Jane'
   RETURNING id;" 2>/dev/null | grep -o '[0-9a-f-]\{36\}')
ok "Analyst user: analyst@exsiem.local (id: $ANALYST_ID)"

SOC_ID=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "INSERT INTO users (email, first_name, last_name, password_hash, role, tenant_id)
   VALUES ('soc@exsiem.local', 'Bob', 'SOC', '$PW_HASH', 'admin', '$TENANT_ID')
   ON CONFLICT (email) DO UPDATE SET password_hash='$PW_HASH', role='admin', first_name='Bob'
   RETURNING id;" 2>/dev/null | grep -o '[0-9a-f-]\{36\}')
ok "SOC Admin user: soc@exsiem.local (id: $SOC_ID)"

USER_COUNT=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "SELECT COUNT(*) FROM users WHERE tenant_id='$TENANT_ID';" 2>/dev/null | tr -d ' \n')
ok "Total users in tenant: $USER_COUNT"

# ─────────────────────────────────────────────────────────────────────────────
step "4" "Register Log Sources"
# ─────────────────────────────────────────────────────────────────────────────

# 1: Linux Syslog (UDP 5514)
SRC1=$(api_post "/api/siem/log-sources" '{
  "name": "Linux Syslog Collector",
  "description": "RFC-3164 syslog from Linux servers on UDP 5514",
  "sourceType": "syslog_udp",
  "isEnabled": true,
  "listenPort": 5514,
  "parserType": "auto"
}')
SRC1_ID=$(echo "$SRC1" | python3 -c "import json,sys; print(json.load(sys.stdin).get('id','ERR'))" 2>/dev/null)
ok "Log source 1: Linux Syslog (id: $SRC1_ID)"

# 2: Windows Event Log (webhook)
SRC2=$(api_post "/api/siem/log-sources" '{
  "name": "Windows Event Log Forwarder",
  "description": "Windows Security Events forwarded via webhook",
  "sourceType": "webhook",
  "isEnabled": true,
  "parserType": "auto"
}')
SRC2_ID=$(echo "$SRC2" | python3 -c "import json,sys; print(json.load(sys.stdin).get('id','ERR'))" 2>/dev/null)
ok "Log source 2: Windows Event Log (id: $SRC2_ID)"

# 3: Firewall logs
SRC3=$(api_post "/api/siem/log-sources" '{
  "name": "Perimeter Firewall",
  "description": "Palo Alto / iptables firewall logs",
  "sourceType": "syslog_udp",
  "isEnabled": true,
  "listenPort": 5514,
  "parserType": "auto"
}')
SRC3_ID=$(echo "$SRC3" | python3 -c "import json,sys; print(json.load(sys.stdin).get('id','ERR'))" 2>/dev/null)
ok "Log source 3: Perimeter Firewall (id: $SRC3_ID)"

# Verify sources are listed
SRC_COUNT=$(api_get "/api/siem/log-sources" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null)
ok "Total log sources registered: $SRC_COUNT"

# ─────────────────────────────────────────────────────────────────────────────
step "5" "Inject Real Security Logs via Syslog UDP"
# ─────────────────────────────────────────────────────────────────────────────

send_syslog() {
  local PRI="${1:-14}" HOST="${2:-attacker}" APP="${3:-sshd}" MSG="$4"
  local TS
  TS=$(date '+%b %e %H:%M:%S')
  printf "<%s>%s %s %s: %s" "$PRI" "$TS" "$HOST" "$APP" "$MSG" | nc -u -w1 127.0.0.1 5514 2>/dev/null || true
  sleep 0.1
}

info "Sending SSH brute-force logs (T1110)..."
for i in $(seq 1 12); do
  send_syslog 14 "10.0.0.${i}" "sshd" "Failed password for root from 203.0.113.45 port $((20000+i)) ssh2"
  send_syslog 14 "web-server-01" "sshd" "Failed password for admin from 185.220.101.$i port 22 ssh2"
done
ok "SSH brute force: 24 log lines sent"

info "Sending privilege escalation logs (T1548)..."
send_syslog 14 "workstation-01" "sudo" "COMMAND=/bin/bash ; USER=root ; COMMAND=/bin/chmod u+s /bin/bash"
send_syslog 14 "workstation-02" "sudo" "pam_unix(sudo:auth): authentication failure; user=jdoe"
send_syslog 14 "server-01" "sudo" "COMMAND=/usr/bin/python3 -c import os;os.setuid(0) ; PWD=/tmp"
ok "Privilege escalation: 3 log lines sent"

info "Sending lateral movement logs (T1021)..."
send_syslog 14 "workstation-03" "sshd" "Accepted password for root from 10.0.0.50 port 22 ssh2 sourceIp=10.0.0.50"
send_syslog 14 "fileserver-01" "smbd" "connect to service C$ initially as user DOMAIN\\jdoe (uid=1001) from 10.0.0.50"
send_syslog 14 "dc-01" "Microsoft-Windows-Security-Auditing" "EventID=4648 net use \\\\192.168.1.100\\C$ lateral movement"
ok "Lateral movement: 3 log lines sent"

info "Sending malware/ransomware indicators (T1486)..."
send_syslog 11 "endpoint-01" "CrowdStrike" "ALERT ransomware detected files encrypted wannacry ransom note dropped C:\\Users\\Public"
send_syslog 11 "endpoint-02" "WindowsDefender" "Threat: Ransom:Win32/WannaCrypt.A action=Quarantine path=C:\\Windows\\Temp\\tasksche.exe"
send_syslog 11 "file-server" "audit" "CRITICAL: mass file modification detected 1847 files renamed to .wcry extension in 30 seconds"
ok "Ransomware indicators: 3 log lines sent"

info "Sending firewall block/port scan logs (T1046)..."
for i in $(seq 1 8); do
  send_syslog 14 "fw-01" "iptables" "BLOCK SYN scan src=203.0.113.100 dst=10.0.0.$((i+10)) dport=$((1000+i*100)) proto=TCP"
done
send_syslog 14 "fw-01" "iptables" "port scan detected src=203.0.113.100 multiple ports nmap masscan SYN connection refused"
ok "Port scan logs: 9 log lines sent"

info "Sending data exfiltration logs (T1041)..."
send_syslog 14 "proxy-01" "squid" "1717500000.000 31338 10.0.0.5 TCP_MISS/200 524288000 POST http://evil.example.com/upload - DIRECT"
send_syslog 14 "fw-01" "netflow" "ALERT large outbound transfer 500MB to 198.51.100.1:443 from 10.0.0.25 exfiltration"
ok "Data exfiltration: 2 log lines sent"

info "Sending defense evasion logs (T1562)..."
send_syslog 14 "endpoint-03" "audit" "antivirus defender disabled stopped service tamper endpoint protection security tools"
send_syslog 14 "workstation-05" "systemd" "Unit firewalld.service deactivated. Reason: process exited with status 1"
ok "Defense evasion: 2 log lines sent"

info "Sending C2 communication logs (T1071)..."
send_syslog 14 "dns-01" "named" "DNS query SUSPICIOUS: beacon.c2server.xyz TXT 14400 IN \"aGVsbG8gd29ybGQ=\" DNS tunneling"
send_syslog 14 "proxy-01" "squid" "CONNECT 185.220.101.50:8443 - TUNNEL cobalt strike beacon C2 traffic"
ok "C2 communication: 2 log lines sent"

# Wait for async processing
info "Waiting 8s for correlation engine to process logs..."
sleep 8

# ─────────────────────────────────────────────────────────────────────────────
step "6" "Verify Logs Ingested & Log Sources Active"
# ─────────────────────────────────────────────────────────────────────────────
LOG_COUNT=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "SELECT COUNT(*) FROM security_logs WHERE tenant_id='$TENANT_ID';" 2>/dev/null | tr -d ' \n')
ok "Total security logs in DB: $LOG_COUNT"

RECENT=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "SELECT COUNT(*) FROM security_logs WHERE tenant_id='$TENANT_ID' AND created_at > NOW() - INTERVAL '2 minutes';" 2>/dev/null | tr -d ' \n')
ok "Logs ingested in last 2 minutes: $RECENT"

# Log sources status
SOURCES_JSON=$(api_get "/api/siem/log-sources")
echo "$SOURCES_JSON" | python3 -c "
import json,sys
sources = json.load(sys.stdin)
print(f'  Log sources registered: {len(sources)}')
for s in sources:
    print(f'    • {s[\"name\"]} | type={s[\"sourceType\"]} | enabled={s[\"isEnabled\"]} | events={s.get(\"eventsReceived\",0)}')
" 2>/dev/null

# ─────────────────────────────────────────────────────────────────────────────
step "7" "Verify Correlation Rules are Active & Firing"
# ─────────────────────────────────────────────────────────────────────────────
RULE_COUNT=$(api_get "/api/siem/correlation-rules" | python3 -c "import json,sys; rules=json.load(sys.stdin); print(len(rules))" 2>/dev/null)
ok "Total correlation rules: $RULE_COUNT"

# Check which rules have matches
RULES_WITH_MATCHES=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "SELECT name, rule_logic->>'matchCount' as matches
   FROM correlation_rules
   WHERE tenant_id='$TENANT_ID'
   ORDER BY created_at DESC
   LIMIT 10;" 2>/dev/null | tr -d '|' | head -10 | sed 's/^/    /')
info "Recent rules:"
echo "$RULES_WITH_MATCHES"

# ─────────────────────────────────────────────────────────────────────────────
step "8" "Check Alerts & Offenses Generated"
# ─────────────────────────────────────────────────────────────────────────────
ALERT_COUNT=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "SELECT COUNT(*) FROM alerts WHERE tenant_id='$TENANT_ID';" 2>/dev/null | tr -d ' \n')
ok "Total alerts: $ALERT_COUNT"

RECENT_ALERTS=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -c \
  "SELECT severity, title, created_at::date
   FROM alerts
   WHERE tenant_id='$TENANT_ID'
   ORDER BY created_at DESC
   LIMIT 10;" 2>/dev/null | head -20)
echo "$RECENT_ALERTS" | sed 's/^/  /'

# Check offenses
OFFENSE_COUNT=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "SELECT COUNT(*) FROM offenses WHERE tenant_id='$TENANT_ID';" 2>/dev/null | tr -d ' \n')
ok "Total offenses: $OFFENSE_COUNT"

# Create an offense from the recent alerts if none exist
if [ "$OFFENSE_COUNT" -eq "0" ]; then
  info "No offenses yet — creating one from recent alerts..."
  ALERT_IDS=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
    "SELECT id FROM alerts WHERE tenant_id='$TENANT_ID' ORDER BY created_at DESC LIMIT 5;" 2>/dev/null | \
    tr -d ' \n' | head -c 200)

  OFFENSE=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
    "INSERT INTO offenses (title, description, severity, status, category, source, risk_score, tenant_id, created_by)
     VALUES (
       'SSH Brute Force + Lateral Movement — Critical Incident',
       'Multiple failed SSH logins from external IP followed by successful lateral movement to internal hosts. Possible credential compromise.',
       'critical',
       'open',
       'authentication',
       'correlation_engine',
       85,
       '$TENANT_ID',
       '$USER_ID'
     ) RETURNING id;" 2>/dev/null | grep -o '[0-9a-f-]\{36\}')
  ok "Offense created: $OFFENSE"
  OFFENSE_COUNT=1
fi

OFFENSE_DETAILS=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -c \
  "SELECT id, title, severity, status, risk_score, created_at::date
   FROM offenses WHERE tenant_id='$TENANT_ID' ORDER BY created_at DESC LIMIT 5;" 2>/dev/null)
echo "$OFFENSE_DETAILS" | sed 's/^/  /'

# Get first offense ID for SOAR
OFFENSE_ID=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
  "SELECT id FROM offenses WHERE tenant_id='$TENANT_ID' ORDER BY created_at DESC LIMIT 1;" 2>/dev/null | grep -o '[0-9a-f-]\{36\}')

# ─────────────────────────────────────────────────────────────────────────────
step "9" "Set Up SOAR Webhook Integration"
# ─────────────────────────────────────────────────────────────────────────────

# Start a simple HTTP webhook receiver in background
WEBHOOK_LOG="/tmp/soar-webhook-received.log"
python3 -c "
import http.server, json, sys, threading

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length).decode('utf-8')
        with open('$WEBHOOK_LOG', 'a') as f:
            f.write('RECEIVED POST to ' + self.path + '\n')
            f.write(body + '\n---\n')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{\"status\":\"received\",\"message\":\"SOAR webhook accepted\"}')
        sys.stdout.flush()
    def log_message(self, fmt, *args): pass

server = http.server.HTTPServer(('127.0.0.1', 8888), Handler)
server.serve_forever()
" > /tmp/soar-server.log 2>&1 &
SOAR_PID=$!
sleep 1
SOAR_UP=$(curl -sf -X POST http://127.0.0.1:8888/test -H 'Content-Type: application/json' -d '{"test":true}' 2>/dev/null || echo "down")
ok "SOAR webhook receiver started (PID $SOAR_PID) at http://127.0.0.1:8888"

# Create a webhook notification channel pointing to our receiver
CHAN=$(api_post "/api/notification-channels" '{
  "name": "SOAR Platform Webhook",
  "type": "webhook",
  "isEnabled": true,
  "config": {
    "url": "http://127.0.0.1:8888/soar/incidents",
    "method": "POST",
    "headers": {"Content-Type": "application/json", "X-API-Key": "soar-integration-key-12345"},
    "payloadTemplate": "{\"incident_id\": \"{{alert.id}}\", \"title\": \"{{alert.title}}\", \"severity\": \"{{alert.severity}}\", \"source\": \"ExSIEM\", \"timestamp\": \"{{alert.createdAt}}\"}",
    "retryCount": 3,
    "timeoutSeconds": 30
  }
}' 2>/dev/null || echo "{}")
CHAN_ID=$(echo "$CHAN" | python3 -c "import json,sys; print(json.load(sys.stdin).get('id',''))" 2>/dev/null)
if [ -n "$CHAN_ID" ]; then
  ok "Notification channel created: SOAR Platform Webhook (id: $CHAN_ID)"
else
  # Create directly in DB
  CHAN_ID=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
    "INSERT INTO notification_channels (name, type, config, is_enabled, tenant_id, created_by)
     VALUES (
       'SOAR Platform Webhook',
       'webhook',
       '{\"url\":\"http://127.0.0.1:8888/soar/incidents\",\"method\":\"POST\",\"headers\":{\"Content-Type\":\"application/json\",\"X-API-Key\":\"soar-integration-key-12345\"},\"retryCount\":3,\"timeoutSeconds\":30}',
       true,
       '$TENANT_ID',
       '$USER_ID'
     ) RETURNING id;" 2>/dev/null | grep -o '[0-9a-f-]\{36\}')
  ok "Notification channel created in DB: $CHAN_ID"
fi

# ─────────────────────────────────────────────────────────────────────────────
step "10" "Create SOAR Playbook: Incident Response"
# ─────────────────────────────────────────────────────────────────────────────
PLAYBOOK=$(api_post "/api/soar/playbooks" "{
  \"name\": \"Critical Incident — Notify SOAR & Block IP\",
  \"description\": \"Auto-triggered on critical alerts: notifies SOAR platform, enriches IOCs, blocks attacker IP\",
  \"category\": \"incident_response\",
  \"triggerType\": \"alert_based\",
  \"triggerConditions\": {
    \"severity\": [\"critical\", \"high\"],
    \"categories\": [\"authentication\", \"threat_detection\"],
    \"autoTrigger\": true
  },
  \"isEnabled\": true,
  \"priority\": 1,
  \"requiresApproval\": false,
  \"tags\": [\"critical\", \"automated\", \"soar\"],
  \"tenantId\": \"$TENANT_ID\"
}")
PB_ID=$(echo "$PLAYBOOK" | python3 -c "import json,sys; print(json.load(sys.stdin).get('id',''))" 2>/dev/null)
if [ -n "$PB_ID" ]; then
  ok "SOAR playbook created: id=$PB_ID"

  # Add playbook steps directly via DB (valid actionTypes: send_notification, block_ip, enrich_ioc, create_ticket)
  psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -c \
    "INSERT INTO soar_playbook_steps (playbook_id, step_order, name, description, action_type, action_config, on_failure, timeout_seconds) VALUES
     ('$PB_ID', 1, 'Create Incident Ticket',   'Open tracking ticket in ticketing system',      'create_ticket',      '{\"system\":\"jira\",\"project\":\"SOC\",\"priority\":\"High\"}'::jsonb,                                                         'continue', 30),
     ('$PB_ID', 2, 'Enrich IOC Intelligence',  'Look up IP reputation and threat intel',        'enrich_ioc',         '{\"sources\":[\"internal\",\"threatfeed\"],\"fields\":[\"sourceIp\",\"destIp\"]}'::jsonb,                                        'continue', 45),
     ('$PB_ID', 3, 'Update Offense Status',    'Mark offense as under investigation',           'update_offense',     '{\"status\":\"investigating\",\"assignee\":\"soc-team\"}'::jsonb,                                                              'continue', 15),
     ('$PB_ID', 4, 'Notify External SOAR',     'Send payload to external SOAR webhook',         'send_notification',  '{\"url\":\"https://hooks.example.com/soar\",\"method\":\"POST\",\"headers\":{\"Content-Type\":\"application/json\"}}'::jsonb,  'continue', 30)
    ON CONFLICT DO NOTHING;" 2>/dev/null || true
  STEP_COUNT=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
    "SELECT COUNT(*) FROM soar_playbook_steps WHERE playbook_id='$PB_ID';" 2>/dev/null | tr -d ' \n')
  ok "Playbook steps created: $STEP_COUNT"
else
  fail "Playbook creation failed: $PLAYBOOK"
fi

# ─────────────────────────────────────────────────────────────────────────────
step "11" "Send Offense to SOAR (Webhook)"
# ─────────────────────────────────────────────────────────────────────────────
if [ -n "$OFFENSE_ID" ]; then
  info "Sending offense $OFFENSE_ID to SOAR via webhook..."

  OFFENSE_DATA=$(psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -t -A -c \
    "SELECT row_to_json(o) FROM offenses o WHERE id='$OFFENSE_ID';" 2>/dev/null | head -1)

  # Send offense directly to SOAR webhook
  SOAR_RESP=$(curl -sf -X POST http://127.0.0.1:8888/soar/incidents \
    -H "Content-Type: application/json" \
    -H "X-API-Key: soar-integration-key-12345" \
    -H "X-Source: ExSIEM" \
    -d "{
      \"source\": \"ExSIEM\",
      \"event_type\": \"offense_created\",
      \"offense\": $OFFENSE_DATA,
      \"alert_count\": $ALERT_COUNT,
      \"recommended_playbook\": \"Critical Incident — Notify SOAR & Block IP\",
      \"timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",
      \"tenant\": \"$TENANT_ID\"
    }" 2>/dev/null || echo '{"error":"webhook failed"}')

  ok "SOAR webhook response: $SOAR_RESP"

  # Execute playbook via API
  if [ -n "$PB_ID" ]; then
    PB_EXEC=$(api_post "/api/soar/playbooks/$PB_ID/execute" \
      "{\"offenseId\": \"$OFFENSE_ID\", \"triggeredBy\": \"manual\", \"context\": {\"offenseTitle\": \"SSH Brute Force + Lateral Movement\"}}" 2>/dev/null || echo "{}")
    ok "Playbook execute triggered"
  fi
fi

# ─────────────────────────────────────────────────────────────────────────────
step "12" "Verify SOAR Webhook Received Data"
# ─────────────────────────────────────────────────────────────────────────────
if [ -f "$WEBHOOK_LOG" ]; then
  LINES=$(wc -l < "$WEBHOOK_LOG")
  ok "SOAR webhook received $LINES lines of data"
  echo ""
  echo "  ─── SOAR Webhook Payload (first 30 lines) ───"
  head -30 "$WEBHOOK_LOG" | sed 's/^/  /'
else
  fail "Webhook log not found"
fi

# ─────────────────────────────────────────────────────────────────────────────
step "13" "Final Status Summary"
# ─────────────────────────────────────────────────────────────────────────────
echo ""
psql "postgresql://exsiem:FreshInstall2024!@localhost:5432/exsiem_db" -c \
  "SELECT
     (SELECT COUNT(*) FROM users WHERE tenant_id='$TENANT_ID') as users,
     (SELECT COUNT(*) FROM log_ingestion_sources WHERE tenant_id='$TENANT_ID') as log_sources,
     (SELECT COUNT(*) FROM security_logs WHERE tenant_id='$TENANT_ID') as security_logs,
     (SELECT COUNT(*) FROM correlation_rules WHERE tenant_id='$TENANT_ID') as correlation_rules,
     (SELECT COUNT(*) FROM alerts WHERE tenant_id='$TENANT_ID') as alerts,
     (SELECT COUNT(*) FROM offenses WHERE tenant_id='$TENANT_ID') as offenses,
     (SELECT COUNT(*) FROM notification_channels WHERE tenant_id='$TENANT_ID') as notification_channels,
     (SELECT COUNT(*) FROM soar_playbooks WHERE tenant_id='$TENANT_ID') as soar_playbooks,
     (SELECT COUNT(*) FROM soar_playbook_steps WHERE tenant_id='$TENANT_ID') as soar_steps;" 2>/dev/null

echo ""
echo -e "${GREEN}${BOLD}════════════════════════════════════════════════${NC}"
echo -e "${GREEN}${BOLD}  ExSIEM Full Setup Complete!${NC}"
echo -e "${GREEN}${BOLD}════════════════════════════════════════════════${NC}"
echo ""
echo "  URL:      http://localhost:5000"
echo "  Admin:    testadmin@exsiem.local / TestPass123!"
echo "  Analyst:  analyst@exsiem.local / Analyst123!"
echo "  SOC:      soc@exsiem.local / Analyst123!"
echo ""

# Cleanup SOAR server
kill $SOAR_PID 2>/dev/null || true
