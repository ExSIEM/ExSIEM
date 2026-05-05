#!/bin/sh
# send-syslog.sh <host> <port> <priority> <hostname> <appname> <message>
# Sends a single RFC-3164 syslog UDP packet to ExSIEM
HOST="${1:-$EXSIEM_HOST}"
PORT="${2:-$EXSIEM_SYSLOG_PORT}"
PRI="${3:-14}"     # facility=1 (user), severity=6 (info)
SHOST="${4:-attacker}"
APP="${5:-atomic}"
MSG="${6:-test}"

TS=$(date '+%b %e %H:%M:%S')
PACKET="<${PRI}>${TS} ${SHOST} ${APP}: ${MSG}"
printf '%s' "$PACKET" | nc -u -w1 "$HOST" "$PORT" 2>/dev/null || true
