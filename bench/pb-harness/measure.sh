#!/usr/bin/env bash
# Zero-drop verification + throughput report for the firehose harness.
#
# Usage: after a `docker compose run --rm loadgen -mode=kafka ...` run,
#   ./measure.sh <produced-count> [node-usd-per-hour]
# or pipe the loadgen summary in:
#   docker compose run --rm loadgen ... | tee /tmp/loadgen.json
#   ./measure.sh "$(jq -r .produced /tmp/loadgen.json)" 0.34
#
# Reports: ClickHouse row count vs produced (ZERO-DROP is a checked claim),
# drain time, sustained end-to-end EPS, avg bytes/event, and the $/PB/day
# arithmetic for the given per-node price.
set -euo pipefail

PRODUCED="${1:?usage: measure.sh <produced-count> [node-usd-per-hour]}"
PRICE="${2:-0.34}"   # default: ~4-core cloud VM on-demand
# CH_SERVICE selects the compose service to query — the HA topology documents
# CH_SERVICE=clickhouse-1 (see docker-compose.ha.yml); default matches the
# single-node harness. B38-F05: this was documented but never consumed.
CH_SERVICE="${CH_SERVICE:-clickhouse}"
CH="docker compose exec -T ${CH_SERVICE} clickhouse-client --database exsiem -q"

echo "waiting for ClickHouse to drain to ${PRODUCED} rows..."
START=$(date +%s)
LAST=-1; STABLE=0
while true; do
  COUNT=$($CH "SELECT count() FROM security_logs WHERE tenant_id='bench'")
  NOW=$(date +%s)
  if [ "$COUNT" -ge "$PRODUCED" ]; then break; fi
  if [ "$COUNT" -eq "$LAST" ]; then STABLE=$((STABLE+1)); else STABLE=0; fi
  LAST=$COUNT
  if [ "$STABLE" -ge 12 ]; then
    echo "STALLED at ${COUNT}/${PRODUCED} rows after $((NOW-START))s — DROP DETECTED (or processor down)."
    exit 1
  fi
  sleep 5
done
DRAIN=$(( $(date +%s) - START ))

SPAN=$($CH "SELECT dateDiff('millisecond', min(timestamp), max(timestamp)) FROM security_logs WHERE tenant_id='bench'")
BYTES=$($CH "SELECT round(avg(length(raw_line) + length(message))) FROM security_logs WHERE tenant_id='bench'")
[ "$SPAN" -lt 1000 ] && SPAN=1000
EPS=$(( PRODUCED * 1000 / SPAN ))

# $/PB/day: events per PB at measured bytes/event, / measured EPS = node-days.
EV_PER_PB=$(python3 -c "print(int(1e15 / ${BYTES}))")
NODE_DAYS=$(python3 -c "print(round(${EV_PER_PB} / ${EPS} / 86400, 2))")
COST=$(python3 -c "print(round(${NODE_DAYS} * 24 * ${PRICE}, 2))")

cat <<EOF

══════════════════════════════════════════════════════════
  ExSIEM firehose benchmark — verified results
══════════════════════════════════════════════════════════
  produced (loadgen counted)   : ${PRODUCED}
  stored in ClickHouse         : $($CH "SELECT count() FROM security_logs WHERE tenant_id='bench'")
  ZERO-DROP                    : verified (stored >= produced)
  ingest window (first→last)   : ${SPAN} ms
  sustained end-to-end EPS     : ${EPS}
  post-run drain time          : ${DRAIN}s
  avg bytes/event (msg+raw)    : ${BYTES}
  ── \$/PB ingest-compute (at \$${PRICE}/node-hour) ──
  events per PB                : ${EV_PER_PB}
  node-days per PB             : ${NODE_DAYS}
  ingest compute per PB        : \$${COST}
══════════════════════════════════════════════════════════
  Publish alongside: instance type, core count, Redpanda/CH
  versions, and the exact loadgen command (seed included).
EOF
