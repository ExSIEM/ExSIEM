#!/bin/bash
# ExSIEM PostgreSQL Performance Tuning v0.1.0
# Auto-configures PostgreSQL for SIEM workloads based on available system RAM.
#
# Usage: sudo bash scripts/pg-tune.sh
#
# Key tuning targets:
#   - shared_buffers:      25% of RAM (caches hot data in memory)
#   - effective_cache_size: 75% of RAM (tells planner how much OS cache to expect)
#   - work_mem:            Per-sort memory (higher = faster complex queries)
#   - maintenance_work_mem: VACUUM/CREATE INDEX memory
#   - wal_buffers:         WAL write buffer (critical for insert throughput)
#   - checkpoint_completion_target: Spread checkpoint IO over time
#   - max_connections:     Scaled to cluster workers × pool size
#   - random_page_cost:    Lowered for NVMe/SSD (tells planner index scans are cheap)

set -e

PG_CONF=$(find /etc/postgresql -name "postgresql.conf" 2>/dev/null | head -1)
# Red Hat Enterprise Linux, Rocky Linux and AlmaLinux keep the configuration
# inside the data directory and have one cluster, not a tree per version.
PG_DATA_RHEL="${EXSIEM_PG_DATA_DIR:-/var/lib/pgsql/data}"
PG_LAYOUT="debian"
if [[ -z "$PG_CONF" && -f "$PG_DATA_RHEL/postgresql.conf" ]]; then
  PG_CONF="$PG_DATA_RHEL/postgresql.conf"
  PG_LAYOUT="rhel"
fi
if [[ -z "$PG_CONF" ]]; then
  echo "ERROR: postgresql.conf not found"
  exit 1
fi

# Detect RAM in MB
RAM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
RAM_GB=$((RAM_MB / 1024))
echo "Detected RAM: ${RAM_GB}GB (${RAM_MB}MB)"

# Detect the server major version from the conf path (/etc/postgresql/<major>/…).
# wal_compression only accepts the zstd/lz4 method names from PG 15; on 13/14 the
# setting is boolean (pglz), and an unknown value makes the server refuse to start
# — a tuning script must never be able to do that.
PG_MAJOR=$(echo "$PG_CONF" | grep -oE '/etc/postgresql/([0-9]+)/' | grep -oE '[0-9]+' | head -1)
if [[ -z "$PG_MAJOR" && -f "$(dirname "$PG_CONF")/PG_VERSION" ]]; then
  PG_MAJOR=$(head -n1 "$(dirname "$PG_CONF")/PG_VERSION" | grep -oE '^[0-9]+')
fi
PG_MAJOR=${PG_MAJOR:-0}
if [[ "$PG_MAJOR" -ge 15 ]]; then WAL_COMPRESSION="zstd"; else WAL_COMPRESSION="on"; fi
# The version says which names the setting CAN take; whether zstd was compiled
# in is the build's choice, and a distribution may leave it out. The running
# server lists exactly the values it accepts, so ask it rather than assume.
if [[ "$PG_MAJOR" -ge 15 ]]; then
  _wal_vals=$(sudo -u postgres psql -tAc "SELECT array_to_string(enumvals, ',') FROM pg_settings WHERE name = 'wal_compression';" 2>/dev/null || true)
  if [[ -n "$_wal_vals" && ",$_wal_vals," != *",zstd,"* ]]; then
    if [[ ",$_wal_vals," == *",lz4,"* ]]; then WAL_COMPRESSION="lz4"; else WAL_COMPRESSION="on"; fi
  fi
fi
echo "Detected PostgreSQL major version: ${PG_MAJOR:-unknown} → wal_compression = ${WAL_COMPRESSION}"

# Calculate tuning values
# PostgreSQL does NOT auto-adjust shared_buffers — the value set is the value used.
# Target ~25% of RAM, capped at 8GB (beyond that the OS page cache is more
# effective than shared_buffers, and pushing higher steals RAM that work_mem
# and the OS file cache need). The previous version set shared_buffers to
# 100% of RAM via "${RAM_GB}GB", which OOM-killed PG on memory-constrained boxes.
SHARED_BUFFERS_MB=$((RAM_MB / 4))
if [[ $SHARED_BUFFERS_MB -gt 8192 ]]; then SHARED_BUFFERS_MB=8192; fi
if [[ $SHARED_BUFFERS_MB -lt 128  ]]; then SHARED_BUFFERS_MB=128;  fi
SHARED_BUFFERS="${SHARED_BUFFERS_MB}MB"
EFFECTIVE_CACHE="$((RAM_MB * 3 / 4))MB"                          # 75% of RAM
# work_mem is per-sort, not global — so a high value multiplied by concurrent
# queries can OOM the box. Cap at 64MB so 100 concurrent sorts can't exceed 6.4GB.
WORK_MEM_MB=$((RAM_MB / 100))
if [[ $WORK_MEM_MB -gt 64 ]]; then WORK_MEM_MB=64; fi
if [[ $WORK_MEM_MB -lt 4 ]]; then WORK_MEM_MB=4; fi
WORK_MEM="${WORK_MEM_MB}MB"
MAINT_WORK_MEM="$((RAM_MB / 8))MB"                               # 12.5% of RAM for VACUUM
if [[ $(echo $MAINT_WORK_MEM | tr -dc '0-9') -gt 2048 ]]; then
  MAINT_WORK_MEM="2GB"                                            # Cap at 2GB
fi
WAL_BUFFERS="64MB"                                                # Fixed high for insert throughput
MAX_CONNECTIONS=$(($(nproc) * 15 + 50))                           # ~15 per core + headroom

# Detect NVMe/SSD
RANDOM_PAGE_COST="1.1"                                            # Default for SSD/NVMe
if lsblk -d -o NAME,ROTA 2>/dev/null | grep -q " 1"; then
  RANDOM_PAGE_COST="4.0"                                          # Spinning disk
  echo "Detected HDD — using higher random_page_cost"
else
  echo "Detected SSD/NVMe — using low random_page_cost"
fi

echo ""
echo "Applying PostgreSQL tuning:"
echo "  shared_buffers        = $SHARED_BUFFERS"
echo "  effective_cache_size  = $EFFECTIVE_CACHE"
echo "  work_mem              = $WORK_MEM"
echo "  maintenance_work_mem  = $MAINT_WORK_MEM"
echo "  wal_buffers           = $WAL_BUFFERS"
echo "  max_connections       = $MAX_CONNECTIONS"
echo "  random_page_cost      = $RANDOM_PAGE_COST"
echo ""

# Backup original config, keeping only the 5 most recent. One backup per run
# date meant a config edited across months accumulated a dated copy for each.
# One backup per RUN (seconds), not per day: a second run the same day used to
# overwrite the "original" with the already-tuned file, so the failure path
# below restored a tuned config as if it were the pristine one.
PG_BAK="${PG_CONF}.bak.$(date +%Y%m%d%H%M%S)"
cp "$PG_CONF" "$PG_BAK"
ls -1t "${PG_CONF}".bak.* 2>/dev/null | tail -n +6 | xargs -r rm -f 2>/dev/null || true

# Remove the block a PREVIOUS run of this script appended, so re-tuning REPLACES
# our settings instead of stacking another copy on top. Appending blindly is how
# a field postgresql.conf grew from 29KB to 75KB across ~15 stacked blocks:
# PostgreSQL is last-wins so the server still started, but the file became
# unauditable and kept values from older versions of THIS script — including
# shared_buffers = 30GB on a 32GB host, from before the 8GB cap below existed.
# Unmarked legacy blocks are reported (not auto-deleted: we will not remove
# lines from a config we cannot prove we authored) and are overridden by the
# fresh block appended after them.
sed -i '/^# >>> ExSIEM tuning (managed) >>>$/,/^# <<< ExSIEM tuning (managed) <<<$/d' "$PG_CONF" 2>/dev/null || true
# `grep -c` prints 0 AND exits 1 when nothing matches, so `|| echo 0` made the
# value "0<newline>0" and the test below a syntax error on every clean config.
LEGACY_BLOCKS=$(grep -c '^# ExSIEM SIEM Performance Tuning\|^# ── ExSIEM Database Node tuning' "$PG_CONF" 2>/dev/null) || LEGACY_BLOCKS=0
if [[ "${LEGACY_BLOCKS:-0}" -gt 0 ]]; then
  echo ""
  echo "  NOTE: $PG_CONF carries ${LEGACY_BLOCKS} tuning block(s) from older ExSIEM versions."
  echo "        The block written now overrides them (PostgreSQL is last-wins), but they"
  echo "        should be pruned — review the file and delete the older ExSIEM sections."
  echo "        Stale blocks can contain values this script no longer produces, e.g."
  echo "        shared_buffers set to 100% of RAM before it was capped at 8GB."
  echo ""
fi

# Apply tuning via appending to conf (PostgreSQL uses last value)
# shared_preload_libraries is ASSIGNED, not merged, by a config line — and the
# installer's install_timescaledb step had already put `timescaledb` on the
# active line. This block's `= 'pg_stat_statements'` (last value wins) then
# silently knocked TimescaleDB out on every fresh standalone install: the
# installer printed "TimescaleDB enabled" and the app booted without hypertables.
# Merge into whatever is already preloaded instead.
_existing_preload=$(
  { grep -hE "^[[:space:]]*shared_preload_libraries[[:space:]]*=" "$PG_CONF" "$(dirname "$PG_CONF")"/conf.d/*.conf 2>/dev/null || true; } \
    | tail -1 | sed -E "s/^[^=]*=[[:space:]]*'?([^'#]*)'?.*$/\1/" | tr -d '[:space:]'
)
PRELOAD_LIBS="pg_stat_statements"
if [[ -n "$_existing_preload" ]]; then
  IFS=',' read -ra _preload_arr <<< "$_existing_preload"
  for _lib in "${_preload_arr[@]}"; do
    [[ -n "$_lib" && "$_lib" != "pg_stat_statements" ]] && PRELOAD_LIBS="${_lib},${PRELOAD_LIBS}"
  done
fi
echo "shared_preload_libraries will be: ${PRELOAD_LIBS}"

cat >> "$PG_CONF" << PGCONF

# >>> ExSIEM tuning (managed) >>>
# Everything between these markers is rewritten on each pg-tune.sh run.
# ═══════════════════════════════════════════════════════════════
# ExSIEM SIEM Performance Tuning (auto-generated $(date +%Y-%m-%d))
# System: ${RAM_GB}GB RAM, $(nproc) CPU cores
# ═══════════════════════════════════════════════════════════════

# Store and compare timestamps in UTC. The app writes UTC instants into
# 'timestamp without time zone' columns; a server on local time makes every
# "WHERE timestamp > NOW() - interval ..." off by the UTC offset, and makes
# DB-side defaults disagree with app-inserted values. A SIEM correlating
# hosts across zones needs one clock, and UTC is it.
timezone = 'UTC'
log_timezone = 'UTC'

# Memory
shared_buffers = ${SHARED_BUFFERS}
effective_cache_size = ${EFFECTIVE_CACHE}
work_mem = ${WORK_MEM}
maintenance_work_mem = ${MAINT_WORK_MEM}
huge_pages = try

# WAL / Write-Ahead Log (critical for insert throughput)
wal_buffers = ${WAL_BUFFERS}
wal_level = replica
max_wal_size = 4GB
min_wal_size = 1GB
checkpoint_completion_target = 0.9
checkpoint_timeout = 15min
# Compress FULL-PAGE IMAGES — the copy of a whole page WAL-logged on its first
# modification after a checkpoint. Measured on this schema (PG 16, 120k rows,
# CHECKPOINT before each run so FPIs are actually paid):
#   UPDATE 40k rows : 30.3 MB -> 13.7 MB of WAL  (55% less)
#   bulk INSERT 40k :  17.8 MB -> 17.8 MB        (0.1% — no benefit)
# The asymmetry is the whole point and is easy to get backwards: a bulk INSERT
# allocates NEW pages, which carry no full-page image, so compression has nothing
# to work on. The win is on the UPDATE-heavy paths — offense/alert status
# transitions, AI enrichment write-back, case updates, correlation-rule
# last_triggered bumps — where WAL volume drives replication lag and PITR archive
# size. Cost is a few percent CPU on the WAL writer.
wal_compression = ${WAL_COMPRESSION}

# Connections
max_connections = ${MAX_CONNECTIONS}

# Planner
random_page_cost = ${RANDOM_PAGE_COST}
effective_io_concurrency = 200
default_statistics_target = 200

# Parallelism
max_worker_processes = $(nproc)
max_parallel_workers_per_gather = $(($(nproc) / 2))
max_parallel_workers = $(nproc)
max_parallel_maintenance_workers = $(($(nproc) / 4 > 0 ? $(nproc) / 4 : 1))

# Query observability. Without pg_stat_statements, "which query is slow" is
# guesswork — a performance audit can only reason from schema and EXPLAIN, never
# from measured top-N-by-total-time. It is a small fixed shared-memory cost and
# is the single highest-value thing to have already running when an incident
# starts. Requires a RESTART (shared_preload_libraries is postmaster-context),
# which this script already performs below. The CREATE EXTENSION also happens
# below, after the restart — dbOptimize attempts it at boot but pg_stat_statements
# is not a trusted extension, so ExSIEM's non-superuser application role gets
# "permission denied to create extension". This script runs as postgres, so it is
# the only place the extension can actually be created on a normal deployment.
shared_preload_libraries = '${PRELOAD_LIBS}'
pg_stat_statements.max = 10000
pg_stat_statements.track = top

# A session that opens a transaction and then stops issuing statements is not
# covered by statement_timeout — nothing is running, so there is nothing to
# cancel. It keeps its snapshot, and a held snapshot blocks VACUUM from
# reclaiming ANY dead tuple newer than it, across every table. Measured on a
# 50,000-row probe: VACUUM reclaimed 0 of 50,000 dead tuples while one session
# sat idle in a transaction, and all 50,000 once it was released. On security_logs
# that is unbounded bloat under continuous ingest.
#
# The application sets this per pool too (DB_IDLE_TX_TIMEOUT_MS); this is the
# server-side floor for every OTHER client — psql sessions an operator forgot,
# BI tools, migration scripts — which the application's pool settings cannot
# reach. 5 minutes is deliberately far longer than the app's 60s so it never
# pre-empts a legitimate maintenance transaction, only abandoned ones.
idle_in_transaction_session_timeout = 5min

# Logging (SIEM needs fast logging)
log_min_duration_statement = 1000
log_checkpoints = on
log_lock_waits = on

# Autovacuum (aggressive for high-write SIEM tables)
autovacuum_max_workers = $(($(nproc) / 4 > 2 ? $(nproc) / 4 : 2))
autovacuum_naptime = 15s
autovacuum_vacuum_cost_delay = 2ms
# <<< ExSIEM tuning (managed) <<<
PGCONF

echo "Configuration written to $PG_CONF"

# ── Service resilience (systemd deployments) ────────────────────────────────
# Two production failure modes this closes:
#  1. PostgreSQL killed by the OOM killer (or any SIGKILL) and never coming
#     back: distro units vary between Restart=no and Restart=on-failure, and a
#     SIEM whose database stays down is a SIEM that silently drops detections.
#     Restart=always brings it back in 5s regardless of how it died; an
#     operator's `systemctl stop` is still respected (systemd never auto-
#     restarts an explicitly stopped unit).
#  2. Crash-loop during WAL replay: after an unclean kill with a large WAL,
#     startup recovery can exceed systemd's default 90s TimeoutStartSec — and
#     systemd then kills PostgreSQL MID-RECOVERY, which restarts the replay
#     from scratch, forever. TimeoutStartSec=600 gives recovery room to finish.
if command -v systemctl &>/dev/null && systemctl is-system-running 2>/dev/null | grep -qE "running|degraded|starting"; then
  # Debian's unit is a template (postgresql@<ver>-<cluster>); RHEL's is plain.
  PG_UNIT_DROPIN=/etc/systemd/system/postgresql@.service.d
  [[ "$PG_LAYOUT" == "rhel" ]] && PG_UNIT_DROPIN=/etc/systemd/system/postgresql.service.d
  mkdir -p "$PG_UNIT_DROPIN"
  cat > "$PG_UNIT_DROPIN/exsiem-resilience.conf" <<'UNIT'
[Service]
Restart=always
RestartSec=5
TimeoutStartSec=600
UNIT
  systemctl daemon-reload
  systemctl enable postgresql &>/dev/null || true
  echo "Installed systemd resilience drop-in (Restart=always, RestartSec=5, TimeoutStartSec=600)"
fi

echo "Restarting PostgreSQL..."

_pg_restart() {
  if command -v systemctl &>/dev/null && systemctl is-system-running 2>/dev/null | grep -qE "running|degraded|starting"; then
    systemctl restart postgresql
  else
    local pg_ver
    pg_ver=$(pg_lsclusters -h 2>/dev/null | awk '{print $1; exit}')
    if command -v pg_ctlcluster &>/dev/null && [[ -n "$pg_ver" ]]; then
      pg_ctlcluster "$pg_ver" main restart 2>/dev/null || service postgresql restart 2>/dev/null || true
    elif [[ "$PG_LAYOUT" == "rhel" ]] && command -v pg_ctl &>/dev/null; then
      ( cd / && sudo -u postgres pg_ctl -D "$PG_DATA_RHEL" -l "$PG_DATA_RHEL/startup.log" -w restart >/dev/null 2>&1 ) || true
    else
      service postgresql restart 2>/dev/null || true
    fi
  fi
}

_pg_restart
sleep 3

# Verify PostgreSQL is accepting connections (works with or without systemd)
if sudo -u postgres psql -c "SELECT 1;" >/dev/null 2>&1; then
  echo "✅ PostgreSQL restarted with optimized configuration"
  # Now that the module is preloaded and we are the postgres superuser, create the
  # extension. Without this the preload is inert: the shared memory is allocated
  # and the counters are collected, but no view exists to read them from, and the
  # application role cannot create one.
  if sudo -u postgres psql -q -c "CREATE EXTENSION IF NOT EXISTS pg_stat_statements;" >/dev/null 2>&1; then
    echo "✅ pg_stat_statements extension ready"
  else
    echo "⚠️  Could not create pg_stat_statements — query observability will be unavailable"
  fi
else
  echo "❌ PostgreSQL failed to start — restoring backup"
  cp "$PG_BAK" "$PG_CONF"
  _pg_restart
  echo "Restored original config"
  exit 1
fi
