#!/usr/bin/env bash
# Soak test — drives sustained concurrent API load while sampling DB
# connections, Node RSS, and latency over time to surface slow leaks
# (connection-pool / memory) or gradual degradation that point-in-time scans
# miss. A flat trend over the run = healthy; a rising one = a leak to chase.
#
# Usage:
#   tools/soak-test.sh <baseUrl> <cookieFile> <dbUrl> [durationSec] [conc]
#
#   <cookieFile>  curl cookie jar from an authenticated login, e.g.:
#     curl -s -c cj.txt -X POST $BASE/api/auth/login -H 'Content-Type: application/json' \
#       -H 'X-Requested-With: XMLHttpRequest' -d '{"email":"...","password":"..."}'
#   <dbUrl>       optional psql URL for connection sampling ("" to skip)
set -u
BASE="${1:?baseUrl}"; COOKIE="${2:?cookieFile}"; DBURL="${3:-}"; DURATION="${4:-720}"; CONC="${5:-6}"
PID="$(pgrep -f 'dist/index.js' | head -1)"

ENDPOINTS=(
"/api/auth/user" "/api/dashboard-stats" "/api/offenses" "/api/iocs" "/api/siem/alerts?limit=50"
"/api/ueba/anomalies" "/api/attack-chains/active" "/api/security/dashboard-summary"
"/api/zero-trust/assessment" "/api/dashboards/top?groupBy=source&windowHours=24&limit=10"
"/api/mitre-coverage/gaps" "/api/soc-metrics/team-summary" "/api/fleet/overview"
"/api/system-status" "/api/network/top-ips" "/api/cases" "/api/hunts" "/api/source-health"
)
echo "soak: pid=$PID base=$BASE duration=${DURATION}s conc=$CONC endpoints=${#ENDPOINTS[@]}"

STOP="$(mktemp)"; rm -f "$STOP"
loadloop() { while [[ ! -f "$STOP" ]]; do for e in "${ENDPOINTS[@]}"; do curl -s -b "$COOKIE" -o /dev/null --max-time 20 "$BASE$e"; [[ -f "$STOP" ]] && break; done; done; }
PIDS=(); for _ in $(seq 1 "$CONC"); do loadloop & PIDS+=($!); done

printf "%-6s %-8s %-8s %-9s %-10s\n" "t(s)" "conn" "active" "rss(MB)" "stat(ms)"
START=$(date +%s)
while :; do
  T=$(( $(date +%s) - START )); [[ $T -ge $DURATION ]] && break
  CONN="?"; ACT="?"
  if [[ -n "$DBURL" ]]; then
    CONN=$(psql "$DBURL" -At -c "SELECT count(*) FROM pg_stat_activity WHERE state IS NOT NULL" 2>/dev/null)
    ACT=$(psql "$DBURL" -At -c "SELECT count(*) FROM pg_stat_activity WHERE state='active'" 2>/dev/null)
  fi
  RSS=$(awk '/VmRSS/{printf "%.0f", $2/1024}' "/proc/$PID/status" 2>/dev/null)
  MS=$(curl -s -b "$COOKIE" -o /dev/null -w '%{time_total}' --max-time 30 "$BASE/api/dashboard-stats" 2>/dev/null)
  printf "%-6s %-8s %-8s %-9s %-10s\n" "$T" "${CONN:-?}" "${ACT:-?}" "${RSS:-?}" "$(awk "BEGIN{printf \"%.0f\", ${MS:-0}*1000}")"
  sleep 30
done
touch "$STOP"; for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -f "$STOP"
echo "post-soak health: $(curl -s -o /dev/null -w '%{http_code} %{time_total}s' --max-time 15 "$BASE/api/health")"
echo "soak complete — flat conn/rss/latency = no leak; rising = investigate"
