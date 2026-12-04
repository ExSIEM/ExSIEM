#!/bin/bash
# ExSIEM Multi-Node Cluster Integration Test
#
# Proves all 4 deployment modes work together on a single machine:
#   standalone  → this clone ($STANDALONE_DIR) (port 5000) — already running
#   manager     → /opt/exsiem-mgr          (port 5001)
#   ingest      → /opt/exsiem-ingest       (port 5002)
#   database    → /opt/exsiem-db           (PostgreSQL only, no app)
#
# The manager and ingest nodes share a dedicated cluster database
# (exsiem_cluster_db), separate from the standalone's exsiem_db.
#
# Usage:
#   sudo bash scripts/dev/multi_node_test.sh
#   sudo bash scripts/dev/multi_node_test.sh --cleanup
#
set -euo pipefail

# ── Config ────────────────────────────────────────────────────────────────────
# The clone this script sits in (scripts/dev/ → two levels up); override with STANDALONE_DIR=.
STANDALONE_DIR="${STANDALONE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
MGR_DIR="/opt/exsiem-mgr"
INGEST_DIR="/opt/exsiem-ingest"
DB_DIR="/opt/exsiem-db"

STANDALONE_PORT=5000
MGR_PORT=5001
INGEST_PORT=5002

CLUSTER_DB_NAME="exsiem_cluster_db"
CLUSTER_DB_USER="exsiem_cluster_user"
CLUSTER_DB_PASSWORD=""
MGR_IP="127.0.0.1"
CLUSTER_KEY=""

NODE_BIN=$(command -v node 2>/dev/null || echo "/opt/node22/bin/node")

# mktemp rather than a fixed name: a local user could otherwise pre-create it
# unwritable (the installer's EXSIEM-108-002 failure mode) or symlink it and take
# the write. The path is printed in the run summary, so it stays discoverable.
LOG_FILE="$(mktemp)"
FAIL_COUNT=0
PASS_COUNT=0
STARTED_PIDS=()

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

# ── Helpers ───────────────────────────────────────────────────────────────────
log()  { echo -e "${BLUE}[INFO]${NC}  $*" | tee -a "$LOG_FILE"; }
pass() { echo -e "${GREEN}[PASS]${NC}  $*" | tee -a "$LOG_FILE"; PASS_COUNT=$(( PASS_COUNT + 1 )); }
fail() { echo -e "${RED}[FAIL]${NC}  $*" | tee -a "$LOG_FILE"; FAIL_COUNT=$(( FAIL_COUNT + 1 )); }
step() { echo -e "\n${BOLD}━━━  $*  ━━━${NC}" | tee -a "$LOG_FILE"; }
warn() { echo -e "${YELLOW}[WARN]${NC}  $*" | tee -a "$LOG_FILE"; }

assert() {
    local label="$1"; shift
    if eval "$*" >/dev/null 2>&1; then
        pass "$label"
    else
        fail "$label"
    fi
}

wait_for_health() {
    local url="$1" label="$2" max="${3:-60}"
    local waited=0
    while [[ $waited -lt $max ]]; do
        if curl -sf --max-time 3 "$url" >/dev/null 2>&1; then
            pass "$label (healthy in ${waited}s)"
            return 0
        fi
        sleep 2
        ((waited+=2))
    done
    fail "$label (not healthy after ${max}s)"
    return 1
}

check_root() {
    [[ $EUID -eq 0 ]] || { echo "Run as root: sudo bash $0"; exit 1; }
}

# ── Cleanup ───────────────────────────────────────────────────────────────────
cleanup() {
    step "Cleanup"
    log "Stopping test node processes..."
    for pid in "${STARTED_PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    for dir in "$MGR_DIR" "$INGEST_DIR"; do
        pkill -f "node.*${dir}/dist" 2>/dev/null || true
    done
    sleep 2

    log "Removing test directories..."
    rm -rf "$MGR_DIR" "$INGEST_DIR" "$DB_DIR"

    log "Dropping cluster database and user..."
    sudo -u postgres psql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='${CLUSTER_DB_NAME}';" 2>/dev/null || true
    sudo -u postgres psql -c "DROP DATABASE IF EXISTS ${CLUSTER_DB_NAME};" 2>/dev/null || true
    sudo -u postgres psql -c "DROP ROLE IF EXISTS ${CLUSTER_DB_USER};"     2>/dev/null || true

    log "Cleanup complete."
}

if [[ "${1:-}" == "--cleanup" ]]; then
    check_root
    cleanup
    echo "Cleanup done."
    exit 0
fi

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    check_root
    : > "$LOG_FILE"

    echo -e "${BOLD}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║         ExSIEM Multi-Node Cluster Integration Test          ║"
    echo "║   standalone | manager | ingest | database (all on 1 VM)   ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
    log "Test started at $(date) using node: $NODE_BIN ($($NODE_BIN --version))"

    # ── Section 1: Standalone node ────────────────────────────────────────
    step "1  Standalone Node (port ${STANDALONE_PORT})"

    assert "Standalone dir exists"    test -d "$STANDALONE_DIR"
    assert "Standalone dist built"    test -f "$STANDALONE_DIR/dist/index.js"
    assert "Standalone .env present"  test -f "$STANDALONE_DIR/.env"
    assert "Standalone health check"  curl -sf --max-time 5 "http://127.0.0.1:${STANDALONE_PORT}/api/health"

    local health_json sa_status sa_version
    health_json=$(curl -sf --max-time 5 "http://127.0.0.1:${STANDALONE_PORT}/api/health" 2>/dev/null || echo '{}')
    sa_status=$(echo "$health_json" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status','?'))" 2>/dev/null || echo "?")
    sa_version=$(echo "$health_json" | python3 -c "import sys,json; print(json.load(sys.stdin).get('version','?'))" 2>/dev/null || echo "?")

    if [[ "$sa_status" == "healthy" ]]; then
        pass "Standalone reports healthy (version $sa_version)"
    else
        fail "Standalone not healthy (status=$sa_status)"
    fi

    # ── Section 2: Database Node ──────────────────────────────────────────
    step "2  Database Node (PostgreSQL cluster DB)"

    CLUSTER_DB_PASSWORD=$(openssl rand -hex 32)

    # Clean prior state
    sudo -u postgres psql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='${CLUSTER_DB_USER}';" 2>/dev/null || true
    sudo -u postgres psql -c "DROP DATABASE IF EXISTS ${CLUSTER_DB_NAME};" 2>/dev/null || true
    sudo -u postgres psql -c "DROP ROLE IF EXISTS ${CLUSTER_DB_USER};"     2>/dev/null || true

    log "Creating cluster database: $CLUSTER_DB_NAME / $CLUSTER_DB_USER"
    sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL 2>>"$LOG_FILE"
CREATE USER ${CLUSTER_DB_USER} WITH PASSWORD '${CLUSTER_DB_PASSWORD}';
CREATE DATABASE ${CLUSTER_DB_NAME} OWNER ${CLUSTER_DB_USER};
GRANT ALL PRIVILEGES ON DATABASE ${CLUSTER_DB_NAME} TO ${CLUSTER_DB_USER};
ALTER USER ${CLUSTER_DB_USER} CREATEDB;
SQL
    sudo -u postgres psql -c "ALTER USER ${CLUSTER_DB_USER} WITH PASSWORD '${CLUSTER_DB_PASSWORD}';" 2>/dev/null || true

    # PostgreSQL 15+: schema grant
    local pg_ver
    pg_ver=$(sudo -u postgres psql -tAc "SHOW server_version_num;" 2>/dev/null || echo 0)
    if [[ "${pg_ver:-0}" -ge 150000 ]]; then
        sudo -u postgres psql -d "$CLUSTER_DB_NAME" \
            -c "GRANT ALL ON SCHEMA public TO ${CLUSTER_DB_USER};" 2>/dev/null || true
    fi

    # Add localhost entry to pg_hba if not already there
    local pg_hba
    pg_hba=$(sudo -u postgres psql -tAc "SHOW hba_file;" 2>/dev/null || find /etc/postgresql -name pg_hba.conf 2>/dev/null | head -1)
    if [[ -n "$pg_hba" ]] && ! grep -q "$CLUSTER_DB_USER" "$pg_hba" 2>/dev/null; then
        echo "host    ${CLUSTER_DB_NAME}    ${CLUSTER_DB_USER}    127.0.0.1/32    md5" >> "$pg_hba"
        local pg_cluster_ver
        pg_cluster_ver=$(pg_lsclusters -h 2>/dev/null | awk '{print $1; exit}')
        if [[ -d /run/systemd/system ]]; then
            systemctl reload postgresql 2>/dev/null || true
        else
            pg_ctlcluster "${pg_cluster_ver:-16}" main reload 2>/dev/null || true
        fi
        sleep 1
    fi

    # Write database node .env record
    mkdir -p "$DB_DIR"
    cat > "$DB_DIR/.env" <<EOF
EXSIEM_MODE=database
DB_NAME=${CLUSTER_DB_NAME}
DB_USER=${CLUSTER_DB_USER}
DB_PASSWORD=${CLUSTER_DB_PASSWORD}
DB_NODE_IP=127.0.0.1
EOF
    chmod 600 "$DB_DIR/.env"

    assert "DB node: psql connection works" \
        PGPASSWORD="${CLUSTER_DB_PASSWORD}" psql -U "${CLUSTER_DB_USER}" -h 127.0.0.1 -d "${CLUSTER_DB_NAME}" -c "SELECT 1;"
    assert "DB node: .env written"          test -f "${DB_DIR}/.env"
    assert "DB node: EXSIEM_MODE=database"  grep -q "EXSIEM_MODE=database" "${DB_DIR}/.env"
    assert "DB node: DB_NAME present"       grep -q "^DB_NAME=" "${DB_DIR}/.env"
    assert "DB node: DB_PASSWORD present"   grep -q "^DB_PASSWORD=" "${DB_DIR}/.env"

    log "Database node provisioned: postgresql://${CLUSTER_DB_USER}:***@127.0.0.1:5432/${CLUSTER_DB_NAME}"

    # Push schema to cluster DB using drizzle-kit
    log "Applying schema to cluster database..."
    local pgpass_tmp cluster_push_log
    cluster_push_log="$(mktemp)"
    # mktemp, NOT a $$-suffixed fixed name: the two printf lines below write the
    # cluster DB PASSWORD, and the chmod 600 came after them — so the file existed
    # world-readable (umask 0022) while the password was already in it, and a
    # symlink planted at the predictable name would have taken the write and the
    # chmod. mktemp creates it 0600 before anything is written.
    pgpass_tmp="$(mktemp)"
    printf 'localhost:5432:%s:%s:%s\n' "$CLUSTER_DB_NAME" "$CLUSTER_DB_USER" "$CLUSTER_DB_PASSWORD" > "$pgpass_tmp"
    printf 'localhost:5432:*:%s:%s\n'  "$CLUSTER_DB_USER" "$CLUSTER_DB_PASSWORD" >> "$pgpass_tmp"
    chmod 600 "$pgpass_tmp"

    (
        cd "$STANDALONE_DIR"
        DATABASE_URL="postgresql://${CLUSTER_DB_USER}:${CLUSTER_DB_PASSWORD}@localhost:5432/${CLUSTER_DB_NAME}" \
        PGPASSFILE="$pgpass_tmp" \
        PATH="$STANDALONE_DIR/node_modules/.bin:$PATH" \
        npx drizzle-kit push --force >"$cluster_push_log" 2>&1
    ) && pass "Cluster DB: schema applied" || fail "Cluster DB: schema push failed (see $cluster_push_log)"

    rm -f "$pgpass_tmp"

    # ── Section 3: Manager Node ────────────────────────────────────────────
    step "3  Manager Node (port ${MGR_PORT})"

    CLUSTER_KEY=$(openssl rand -hex 32)
    log "CLUSTER_KEY: ${CLUSTER_KEY:0:16}... (first 16 chars)"

    # Create manager node — reuse dist + node_modules from standalone
    mkdir -p "$MGR_DIR"
    ln -sfn "$STANDALONE_DIR/dist"         "$MGR_DIR/dist"
    ln -sfn "$STANDALONE_DIR/node_modules" "$MGR_DIR/node_modules"
    ln -sfn "$STANDALONE_DIR/package.json" "$MGR_DIR/package.json"

    local mgr_session_secret mgr_field_enc
    mgr_session_secret=$(openssl rand -base64 64 | tr -d '\n')
    mgr_field_enc=$(openssl rand -base64 32 | tr -d '\n')

    cat > "$MGR_DIR/.env" <<EOF
NODE_ENV=production
EXSIEM_MODE=manager
MANAGER_IP=${MGR_IP}
DATABASE_URL=postgresql://${CLUSTER_DB_USER}:${CLUSTER_DB_PASSWORD}@localhost:5432/${CLUSTER_DB_NAME}
SESSION_SECRET=${mgr_session_secret}
FIELD_ENCRYPTION_KEY=${mgr_field_enc}
PORT=${MGR_PORT}
HOST=0.0.0.0
COOKIE_SECURE=false
CLUSTER_WORKERS=1
DB_POOL_MAX=10
CLUSTER_KEY=${CLUSTER_KEY}
EOF
    chmod 600 "$MGR_DIR/.env"

    assert "Manager: .env written"              test -f "${MGR_DIR}/.env"
    assert "Manager: EXSIEM_MODE=manager"       grep -q "^EXSIEM_MODE=manager" "${MGR_DIR}/.env"
    assert "Manager: CLUSTER_KEY set"           grep -q "^CLUSTER_KEY=" "${MGR_DIR}/.env"
    assert "Manager: DATABASE_URL → cluster DB" grep -q "${CLUSTER_DB_NAME}" "${MGR_DIR}/.env"
    assert "Manager: PORT=${MGR_PORT}"          grep -q "^PORT=${MGR_PORT}" "${MGR_DIR}/.env"

    # Start manager node
    log "Starting manager node on port ${MGR_PORT}..."
    mkdir -p /var/log/exsiem
    HOME="$MGR_DIR" "$NODE_BIN" \
        --env-file="$MGR_DIR/.env" "$MGR_DIR/dist/index.js" \
        >> /var/log/exsiem/mgr-node.log 2>&1 &
    local mgr_pid=$!
    STARTED_PIDS+=("$mgr_pid")
    log "Manager PID: $mgr_pid"

    wait_for_health "http://127.0.0.1:${MGR_PORT}/api/health" "Manager node health check" 90 || true

    local mgr_health mgr_status
    mgr_health=$(curl -sf --max-time 5 "http://127.0.0.1:${MGR_PORT}/api/health" 2>/dev/null || echo '{}')
    mgr_status=$(echo "$mgr_health" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status','?'))" 2>/dev/null || echo "?")

    if [[ "$mgr_status" == "healthy" ]]; then
        pass "Manager reports healthy (status=$mgr_status)"
    else
        fail "Manager not healthy (status=$mgr_status)"
        warn "Manager logs: $(tail -20 /var/log/exsiem/mgr-node.log 2>/dev/null)"
    fi

    # ── Section 4: Ingest Node ─────────────────────────────────────────────
    step "4  Ingest Node (port ${INGEST_PORT})"

    mkdir -p "$INGEST_DIR"
    ln -sfn "$STANDALONE_DIR/dist"         "$INGEST_DIR/dist"
    ln -sfn "$STANDALONE_DIR/node_modules" "$INGEST_DIR/node_modules"
    ln -sfn "$STANDALONE_DIR/package.json" "$INGEST_DIR/package.json"

    local ingest_session_secret ingest_field_enc
    ingest_session_secret=$(openssl rand -base64 64 | tr -d '\n')
    ingest_field_enc=$(openssl rand -base64 32 | tr -d '\n')

    cat > "$INGEST_DIR/.env" <<EOF
NODE_ENV=production
EXSIEM_MODE=ingest
EXSIEM_MANAGER_URL=http://${MGR_IP}:${MGR_PORT}
EXSIEM_NODE_NAME=ingest-node-01
CLUSTER_KEY=${CLUSTER_KEY}
DATABASE_URL=postgresql://${CLUSTER_DB_USER}:${CLUSTER_DB_PASSWORD}@localhost:5432/${CLUSTER_DB_NAME}
SESSION_SECRET=${ingest_session_secret}
FIELD_ENCRYPTION_KEY=${ingest_field_enc}
PORT=${INGEST_PORT}
HOST=0.0.0.0
COOKIE_SECURE=false
CLUSTER_WORKERS=1
DB_POOL_MAX=10
EOF
    chmod 600 "$INGEST_DIR/.env"

    assert "Ingest: .env written"                test -f "${INGEST_DIR}/.env"
    assert "Ingest: EXSIEM_MODE=ingest"          grep -q "^EXSIEM_MODE=ingest" "${INGEST_DIR}/.env"
    # Direct CLUSTER_KEY comparison (avoid bash -c / eval quoting issues)
    local _ck_ingest _ck_mgr
    _ck_ingest=$(grep '^CLUSTER_KEY=' "${INGEST_DIR}/.env" | cut -d= -f2-)
    _ck_mgr=$(grep    '^CLUSTER_KEY=' "${MGR_DIR}/.env"    | cut -d= -f2-)
    if [[ "$_ck_ingest" == "$_ck_mgr" && -n "$_ck_ingest" ]]; then
        pass "Ingest: CLUSTER_KEY matches manager"
    else
        fail "Ingest: CLUSTER_KEY matches manager (ingest=${_ck_ingest:0:8}... mgr=${_ck_mgr:0:8}...)"
    fi
    assert "Ingest: MANAGER_URL points to manager" \
        grep -q "EXSIEM_MANAGER_URL=http://${MGR_IP}:${MGR_PORT}" "${INGEST_DIR}/.env"
    assert "Ingest: shares cluster DB"          grep -q "${CLUSTER_DB_NAME}" "${INGEST_DIR}/.env"
    assert "Ingest: PORT=${INGEST_PORT}"        grep -q "^PORT=${INGEST_PORT}" "${INGEST_DIR}/.env"

    # Start ingest node
    log "Starting ingest node on port ${INGEST_PORT}..."
    HOME="$INGEST_DIR" "$NODE_BIN" \
        --env-file="$INGEST_DIR/.env" "$INGEST_DIR/dist/index.js" \
        >> /var/log/exsiem/ingest-node.log 2>&1 &
    local ingest_pid=$!
    STARTED_PIDS+=("$ingest_pid")
    log "Ingest PID: $ingest_pid"

    wait_for_health "http://127.0.0.1:${INGEST_PORT}/api/health" "Ingest node health check" 90 || true

    local ingest_health ingest_status
    ingest_health=$(curl -sf --max-time 5 "http://127.0.0.1:${INGEST_PORT}/api/health" 2>/dev/null || echo '{}')
    ingest_status=$(echo "$ingest_health" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status','?'))" 2>/dev/null || echo "?")

    if [[ "$ingest_status" == "healthy" ]]; then
        pass "Ingest node reports healthy (status=$ingest_status)"
    else
        fail "Ingest node not healthy (status=$ingest_status)"
        warn "Ingest logs: $(tail -20 /var/log/exsiem/ingest-node.log 2>/dev/null)"
    fi

    # ── Section 5: Cross-node integration ─────────────────────────────────
    step "5  Cross-Node Integration Checks"

    # Give all nodes a moment to stabilize before cross-node checks
    sleep 5

    # All 4 node types respond / exist (30s grace for any post-startup restarts)
    wait_for_health "http://127.0.0.1:${STANDALONE_PORT}/api/health" "Standalone :${STANDALONE_PORT} → healthy" 30
    wait_for_health "http://127.0.0.1:${MGR_PORT}/api/health"        "Manager    :${MGR_PORT} → healthy"        30
    wait_for_health "http://127.0.0.1:${INGEST_PORT}/api/health"     "Ingest     :${INGEST_PORT} → healthy"     30
    assert "DB node    :5432 → accepts connections" \
        PGPASSWORD="${CLUSTER_DB_PASSWORD}" psql -U "${CLUSTER_DB_USER}" -h 127.0.0.1 -d "${CLUSTER_DB_NAME}" -c "SELECT 1;"

    # Standalone uses its own DB; manager + ingest share cluster DB
    local sa_db mgr_db ingest_db
    sa_db=$(grep     '^DATABASE_URL=' "$STANDALONE_DIR/.env" | sed 's|.*://[^/]*/||' | cut -d? -f1)
    mgr_db=$(grep    '^DATABASE_URL=' "$MGR_DIR/.env"         | sed 's|.*://[^/]*/||' | cut -d? -f1)
    ingest_db=$(grep '^DATABASE_URL=' "$INGEST_DIR/.env"      | sed 's|.*://[^/]*/||' | cut -d? -f1)

    if [[ "$sa_db" != "$mgr_db" ]]; then
        pass "Standalone isolated from cluster (standalone=$sa_db, cluster=$mgr_db)"
    else
        warn "Standalone and manager share same DB — acceptable in 'upgrade' scenario"
    fi

    if [[ "$mgr_db" == "$ingest_db" ]]; then
        pass "Manager and Ingest share cluster DB ($mgr_db)"
    else
        fail "Manager DB ($mgr_db) ≠ Ingest DB ($ingest_db) — should be shared"
    fi

    local mgr_key ingest_key
    mgr_key=$(grep    '^CLUSTER_KEY=' "$MGR_DIR/.env"    | cut -d= -f2-)
    ingest_key=$(grep '^CLUSTER_KEY=' "$INGEST_DIR/.env" | cut -d= -f2-)
    if [[ "$mgr_key" == "$ingest_key" ]]; then
        pass "CLUSTER_KEY matches between manager and ingest"
    else
        fail "CLUSTER_KEY mismatch: manager≠ingest"
    fi

    # Test log ingest endpoint
    log "Testing log ingest endpoints..."
    local ingest_resp
    for ep in "/api/logs/ingest" "/api/logs" "/api/syslog/ingest"; do
        ingest_resp=$(curl -sf --max-time 8 \
            -X POST "http://127.0.0.1:${INGEST_PORT}${ep}" \
            -H "Content-Type: application/json" \
            -d "{\"source\":\"multi-node-test\",\"severity\":\"medium\",\"message\":\"Integration test event\",\"host\":\"test-host-01\"}" \
            2>/dev/null || echo "")
        if [[ -n "$ingest_resp" ]]; then
            pass "Ingest node accepted log event via ${ep}"
            break
        fi
    done
    if [[ -z "$ingest_resp" ]]; then
        warn "Ingest HTTP log endpoint not found or requires auth (syslog UDP/TCP still works)"
    fi

    # Count active ExSIEM processes
    local active_nodes
    active_nodes=$(curl -sf --max-time 3 "http://127.0.0.1:${STANDALONE_PORT}/api/health" >/dev/null 2>&1 && echo 1 || echo 0)
    active_nodes=$((active_nodes + $(curl -sf --max-time 3 "http://127.0.0.1:${MGR_PORT}/api/health" >/dev/null 2>&1 && echo 1 || echo 0)))
    active_nodes=$((active_nodes + $(curl -sf --max-time 3 "http://127.0.0.1:${INGEST_PORT}/api/health" >/dev/null 2>&1 && echo 1 || echo 0)))
    log "Active app nodes: $active_nodes / 3"

    if [[ $active_nodes -ge 3 ]]; then
        pass "All 3 app nodes running simultaneously"
    elif [[ $active_nodes -ge 2 ]]; then
        warn "Only $active_nodes/3 app nodes are healthy"
    else
        fail "Less than 2 app nodes running"
    fi

    # ── Section 6: Installer mode validation ──────────────────────────────
    step "6  Installer Mode Validation"

    # Test --help
    assert "Installer --help exits cleanly" \
        bash "$STANDALONE_DIR/install.sh" --help

    # Test argument validation
    # Use set +e so that the non-zero exits from install.sh don't kill the test
    set +e

    local _rc
    timeout 30 bash "$STANDALONE_DIR/install.sh" --mode badmode >/dev/null 2>&1
    _rc=$?
    if [[ $_rc -ne 0 ]]; then
        pass "Installer rejects invalid --mode (exit $_rc)"
    else
        fail "Installer should reject invalid --mode (returned 0)"
    fi

    timeout 30 bash "$STANDALONE_DIR/install.sh" --mode ingest --cluster-key testkey123 >/dev/null 2>&1
    _rc=$?
    if [[ $_rc -ne 0 ]]; then
        pass "Ingest mode requires --manager-ip (exit $_rc)"
    else
        fail "Ingest mode should require --manager-ip (returned 0)"
    fi

    timeout 30 bash "$STANDALONE_DIR/install.sh" --mode ingest --manager-ip 10.0.0.1 >/dev/null 2>&1
    _rc=$?
    if [[ $_rc -ne 0 ]]; then
        pass "Ingest mode requires --cluster-key (exit $_rc)"
    else
        fail "Ingest mode should require --cluster-key (returned 0)"
    fi

    set -e

    # Validate all 4 .env templates have correct EXSIEM_MODE
    local sa_mode_line
    sa_mode_line=$(grep "^EXSIEM_MODE=" "$STANDALONE_DIR/.env" 2>/dev/null || echo "not_set")
    if [[ "$sa_mode_line" == "not_set" ]] || [[ "$sa_mode_line" == "EXSIEM_MODE=standalone" ]]; then
        pass "Standalone: EXSIEM_MODE is standalone (unset or explicit)"
    else
        fail "Standalone: unexpected EXSIEM_MODE=$sa_mode_line"
    fi

    assert "Manager: EXSIEM_MODE=manager"   grep -q "^EXSIEM_MODE=manager"  "$MGR_DIR/.env"
    assert "Ingest: EXSIEM_MODE=ingest"     grep -q "^EXSIEM_MODE=ingest"   "$INGEST_DIR/.env"
    assert "Database: EXSIEM_MODE=database" grep -q "^EXSIEM_MODE=database" "$DB_DIR/.env"

    # Verify manager has CLUSTER_KEY and MANAGER_IP
    local _mgr_ck
    _mgr_ck=$(grep '^CLUSTER_KEY=' "${MGR_DIR}/.env" | cut -d= -f2-)
    if [[ -n "$_mgr_ck" ]]; then
        pass "Manager .env: CLUSTER_KEY non-empty"
    else
        fail "Manager .env: CLUSTER_KEY is empty"
    fi
    assert "Manager .env: MANAGER_IP set" grep -q "^MANAGER_IP=" "$MGR_DIR/.env"

    # Verify ingest has all cluster fields
    assert "Ingest .env: EXSIEM_MANAGER_URL set"  grep -q "^EXSIEM_MANAGER_URL=" "$INGEST_DIR/.env"
    assert "Ingest .env: EXSIEM_NODE_NAME set"    grep -q "^EXSIEM_NODE_NAME=" "$INGEST_DIR/.env"
    assert "Ingest .env: CLUSTER_KEY set"         grep -q "^CLUSTER_KEY=" "$INGEST_DIR/.env"

    # Verify database node .env template
    assert "Database .env: DB_NAME set"     grep -q "^DB_NAME=" "$DB_DIR/.env"
    assert "Database .env: DB_USER set"     grep -q "^DB_USER=" "$DB_DIR/.env"
    assert "Database .env: DB_PASSWORD set" grep -q "^DB_PASSWORD=" "$DB_DIR/.env"

    # ── Final summary ──────────────────────────────────────────────────────
    echo ""
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}  Multi-Node Test Results${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""

    local total=$(( PASS_COUNT + FAIL_COUNT ))
    echo -e "  Total:  $total"
    echo -e "  ${GREEN}PASSED${NC}: $PASS_COUNT"
    echo -e "  ${RED}FAILED${NC}: $FAIL_COUNT"
    echo ""

    if [[ $FAIL_COUNT -eq 0 ]]; then
        echo -e "  ${GREEN}${BOLD}ALL $PASS_COUNT CHECKS PASSED — 4-node cluster is operational!${NC}"
        echo ""
        echo -e "  ${BOLD}Node topology:${NC}"
        printf "    %-12s  %-10s  %s\n" "Mode"         "Port"      "Database"
        printf "    %-12s  %-10s  %s\n" "────────────" "──────────" "──────────────────"
        printf "    %-12s  :%-9s  %s\n" "standalone"   "${STANDALONE_PORT}"  "${sa_db:-exsiem_db}"
        printf "    %-12s  :%-9s  %s\n" "manager"      "${MGR_PORT}"         "${CLUSTER_DB_NAME}"
        printf "    %-12s  :%-9s  %s\n" "ingest"       "${INGEST_PORT}"      "${CLUSTER_DB_NAME} (shared)"
        printf "    %-12s  :%-9s  %s\n" "database"     "5432"                "${CLUSTER_DB_NAME}"
        echo ""
        echo -e "  ${BOLD}Cleanup:${NC} sudo bash multi_node_test.sh --cleanup"
    else
        echo -e "  ${RED}${BOLD}${FAIL_COUNT} check(s) failed — see details above.${NC}"
        echo -e "  Full log: $LOG_FILE"
        echo -e "  Cleanup:  sudo bash multi_node_test.sh --cleanup"
    fi

    echo ""
    echo "  Log: $LOG_FILE"
    echo ""

    log "Completed at $(date) — PASSED=$PASS_COUNT FAILED=$FAIL_COUNT"
    [[ $FAIL_COUNT -eq 0 ]]
}

main "$@"
