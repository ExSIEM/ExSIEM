#!/bin/bash
set -euo pipefail

HOST="${EXSIEM_HOST:-exsiem}"
PORT="${EXSIEM_SYSLOG_PORT:-5514}"

echo ""
echo "════════════════════════════════════════════════════════════════"
echo "  ExSIEM + Red Canary Atomic Red Team — Docker Integration Test"
echo "════════════════════════════════════════════════════════════════"
echo "  ExSIEM syslog target: ${HOST}:${PORT}/UDP"
echo ""

# ── Wait for ExSIEM syslog port to accept UDP ─────────────────────────────────
echo "  Confirming syslog UDP port is reachable..."
for i in $(seq 1 30); do
  echo "<14>$(date '+%b %e %H:%M:%S') art-runner art: ART runner probe $i" \
    | nc -u -w1 "$HOST" "$PORT" 2>/dev/null && break
  sleep 2
done
echo "  Syslog port confirmed. Starting atomic execution."
echo ""

# ── Run all atomic tests in parallel (grouped by category) ───────────────────
# Source all the test functions
source /art-runner/linux-atomics.sh

echo "  Running atomic tests in parallel batches..."
echo ""

# Batch 1: Discovery (safe real execution)
{
  run_T1082  # system info
  run_T1049  # network connections
  run_T1016  # network config
  run_T1057  # process discovery
  run_T1083  # file discovery
  run_T1201  # password policy
} &
PID1=$!

# Batch 2: Credential & Privilege
{
  run_T1003_008  # shadow file
  run_T1110      # brute force SSH
  run_T1548      # SUID enumeration
  run_T1078      # valid accounts
  run_T1552      # unsecured creds
} &
PID2=$!

# Batch 3: Execution & Persistence
{
  run_T1059_004  # unix shell
  run_T1053      # cron persistence
  run_T1070      # log clearing
  run_T1547      # startup persistence
  run_T1136      # create account
} &
PID3=$!

# Batch 4: C2 & Exfiltration
{
  run_T1041      # exfiltration over C2
  run_T1071_004  # DNS tunneling
  run_T1105      # ingress tool transfer
  run_T1040      # network sniffing
} &
PID4=$!

# Batch 5: Impact & Defense Evasion
{
  run_T1486  # ransomware
  run_T1489  # service stop
  run_T1485  # data destruction
  run_T1562  # disable security tools
  run_T1027  # obfuscation
  run_T1055  # process injection
  run_T1046  # port scan
} &
PID5=$!

# Batch 6: Exploitation
{
  run_T1190  # public-facing exploit
  run_T1505  # webshell
  run_T1218  # LOLBins
} &
PID6=$!

wait $PID1 $PID2 $PID3 $PID4 $PID5 $PID6

echo ""
echo "  All atomic tests complete. Logs ingested via syslog UDP."
echo ""

# ── Query results ─────────────────────────────────────────────────────────────
echo "  Querying ExSIEM for triggered alerts..."
python3 /art-runner/query-results.py
