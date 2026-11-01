#!/bin/bash

# ExSIEM - Comprehensive Uninstaller
# Complete removal of ExSIEM installation
# Supports safe uninstallation with backup options
#
# Usage: sudo bash uninstall.sh [OPTIONS]
# All defaults match install.sh defaults; override with the same flags/env vars.

# Do NOT use set -e — cleanup commands legitimately return non-zero
# (pkill when nothing running, certbot when cert absent, etc.)
set +e

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m'

# Configuration — match install.sh defaults; all overridable via env or CLI flag
INSTALL_DIR="${EXSIEM_INSTALL_DIR:-/opt/exsiem}"
SERVICE_USER="${EXSIEM_SERVICE_USER:-exsiem}"
DB_NAME="${EXSIEM_DB_NAME:-exsiem_db}"
DB_USER="${EXSIEM_DB_USER:-exsiem_user}"
# Track whether the DB identity was set explicitly (via env var now, or a CLI
# flag in parse_uninstall_args). When it was, .env auto-detection must NOT
# silently override the operator's explicit choice.
DB_NAME_EXPLICIT=$([[ -n "${EXSIEM_DB_NAME:-}" ]] && echo true || echo false)
DB_USER_EXPLICIT=$([[ -n "${EXSIEM_DB_USER:-}" ]] && echo true || echo false)
LOG_DIR="/var/log/exsiem-installer"
UNINSTALL_LOG="$LOG_DIR/uninstall.log"
# Backup root tracks INSTALL_DIR so --dir /srv/exsiem installs use
# /srv/exsiem-backups (matches install.sh's exsiem-update / exsiem-rollback
# helpers which derive the same path).
BACKUP_DIR="${INSTALL_DIR%/}-backups"
# What install.sh opened in ufw (install_nginx, setup_database_node). The
# override exists for tests/uninstall-removes-what-install-creates.test.ts.
UFW_RULES_MARKER="${EXSIEM_UFW_RULES_MARKER:-/etc/exsiem/installer-ufw-rules}"
# Where install.sh and scripts/pg-tune.sh find PostgreSQL's configuration (the
# same override install.sh's tests use).
PG_CONF_ROOT="${EXSIEM_PG_CONF_DIR:-/etc/postgresql}"
START_TIME=$(date +%s)
CLEANUP_LOG_DIR=""

# Uninstall options
FORCE_REMOVE=false
KEEP_DATA=false
KEEP_BACKUPS=true
REMOVE_DEPENDENCIES=false
INTERACTIVE=true

# Print functions with logging
log_message() {
    local level="$1"
    local message="$2"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$timestamp] [$level] $message" >> "$UNINSTALL_LOG"
}

print_banner() {
    echo -e "${CYAN}"
    echo "================================================================"
    echo "                    ExSIEM Uninstaller                         "
    echo "           Complete Removal Tool with Backup Options           "
    echo "================================================================"
    echo -e "${NC}"
}

print_info() { 
    echo -e "${BLUE}[INFO]${NC} $1"
    log_message "INFO" "$1"
}

print_success() { 
    echo -e "${GREEN}[SUCCESS]${NC} $1"
    log_message "SUCCESS" "$1"
}

print_warning() { 
    echo -e "${YELLOW}[WARNING]${NC} $1"
    log_message "WARNING" "$1"
}

print_error() { 
    echo -e "${RED}[ERROR]${NC} $1"
    log_message "ERROR" "$1"
}

print_step() { 
    echo -e "${PURPLE}[STEP]${NC} $1"
    log_message "STEP" "$1"
}

# Setup logging
setup_uninstall_logging() {
    mkdir -p "$LOG_DIR"
    touch "$UNINSTALL_LOG"
    chmod 644 "$UNINSTALL_LOG"
    
    log_message "INIT" "ExSIEM uninstaller started at $(date)"
    log_message "INIT" "Uninstall options - Force: $FORCE_REMOVE, Keep Data: $KEEP_DATA, Keep Backups: $KEEP_BACKUPS"
}

# Display usage
usage() {
    cat << EOF
ExSIEM - Comprehensive Uninstaller

Usage: $0 [OPTIONS]

OPTIONS:
    -f, --force              Force removal without confirmation prompts
    -d, --keep-data          Keep database and user data
    -b, --remove-backups     Remove all backup files
    -r, --remove-deps        Remove installed dependencies (Node.js, PostgreSQL, etc.)
    --no-interactive         Run in non-interactive mode
    --dir <path>             Installation directory (default: /opt/exsiem)
    --service-user <user>    Service user name       (default: exsiem)
    --db-name <name>         Database name           (default: exsiem_db)
    --db-user <user>         Database user           (default: exsiem_user)
    -h, --help               Show this help message

ENV VARS: EXSIEM_INSTALL_DIR, EXSIEM_SERVICE_USER, EXSIEM_DB_NAME, EXSIEM_DB_USER
  (these are read before CLI flags — CLI flags take precedence)

EXAMPLES:
    # Interactive uninstall (auto-detects settings from installed .env)
    sudo bash uninstall.sh

    # Force uninstall keeping data
    sudo bash uninstall.sh --force --keep-data

    # Custom install path
    sudo bash uninstall.sh --dir /srv/exsiem --force

    # Complete removal including dependencies
    sudo bash uninstall.sh --force --remove-deps --remove-backups

WARNINGS:
    - This will permanently remove ExSIEM and its configuration
    - Database data will be lost unless --keep-data is specified
    - Always backup important data before uninstalling

EOF
}

# Auto-detect installation settings from the installed .env file
detect_installed_config() {
    local env_file="${INSTALL_DIR}/.env"
    if [[ -f "$env_file" ]]; then
        local db_url
        db_url=$(grep '^DATABASE_URL=' "$env_file" 2>/dev/null | cut -d= -f2-)
        if [[ -n "$db_url" ]]; then
            # postgresql://user:password@host:port/dbname?params
            # Handle both user:pass@host and user@host formats
            local detected_user detected_db
            detected_user=$(echo "$db_url" | sed 's|postgresql://||' | sed 's|:.*||' | sed 's|@.*||')
            detected_db=$(echo "$db_url" | sed 's|.*://[^/]*/||' | cut -d? -f1)
            # Explicit operator choice (env/flag) wins over auto-detection.
            [[ -n "$detected_user" && "$DB_USER_EXPLICIT" != true ]] && DB_USER="$detected_user"
            [[ -n "$detected_db"   && "$DB_NAME_EXPLICIT" != true ]] && DB_NAME="$detected_db"
            print_info "Detected from .env: DB_USER=$DB_USER  DB_NAME=$DB_NAME"
        fi
    fi
}

# Parse command line arguments
parse_uninstall_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            -f|--force)
                FORCE_REMOVE=true
                INTERACTIVE=false
                shift
                ;;
            -d|--keep-data)
                KEEP_DATA=true
                shift
                ;;
            -b|--remove-backups)
                KEEP_BACKUPS=false
                shift
                ;;
            -r|--remove-deps)
                REMOVE_DEPENDENCIES=true
                shift
                ;;
            --no-interactive)
                INTERACTIVE=false
                shift
                ;;
            --dir)
                if [[ -z "${2:-}" ]]; then
                    print_error "--dir requires a non-empty directory path"
                    exit 1
                fi
                INSTALL_DIR="$2"
                shift 2
                ;;
            --service-user)
                SERVICE_USER="$2"
                shift 2
                ;;
            --db-name)
                DB_NAME="$2"
                DB_NAME_EXPLICIT=true
                shift 2
                ;;
            --db-user)
                DB_USER="$2"
                DB_USER_EXPLICIT=true
                shift 2
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                print_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done

    # INSTALL_DIR may have been overridden by --dir, so recompute the derived
    # backup root. BACKUP_DIR is set once at load time from the default
    # INSTALL_DIR, so without this a `--dir /srv/exsiem` uninstall would still
    # target /opt/exsiem-backups instead of /srv/exsiem-backups.
    BACKUP_DIR="${INSTALL_DIR%/}-backups"
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        print_error "This uninstaller must be run as root"
        echo "Usage: sudo bash uninstall.sh"
        exit 1
    fi
}

# Confirmation prompts
confirm_uninstall() {
    if [[ "$INTERACTIVE" == true ]]; then
        print_warning "This will uninstall ExSIEM and remove its components"
        
        if [[ "$KEEP_DATA" == false ]]; then
            print_warning "DATABASE AND USER DATA WILL BE PERMANENTLY DELETED"
        fi
        
        if [[ "$REMOVE_DEPENDENCIES" == true ]]; then
            print_warning "System dependencies (Node.js, PostgreSQL, etc.) will be removed"
        fi
        
        echo ""
        read -p "Are you sure you want to continue? (Type 'yes' to confirm): " -r
        if [[ ! $REPLY == "yes" ]]; then
            print_info "Uninstall cancelled by user"
            exit 0
        fi
        echo ""
    fi
}

# Return the directory the final backup may be written under, creating it 0700
# when missing — or fail. It and every directory above it must be owned by root
# (or whoever runs this) and writable by nobody else unless sticky.
#
# WHY. The final backup holds a full DB dump and .env — every secret the install
# had. It used to go to "$BACKUP_DIR/final-backup-<second>", and BACKUP_DIR
# (${INSTALL_DIR}-backups) is the in-app backup directory install.sh gives to the
# SERVICE USER, whose processes are still running at this point (stop_services
# comes after). Owning the parent let that account pre-create final-backup-<second>
# as a symlink: `mkdir -p` accepted it, `chmod 700` re-moded whatever it pointed at
# (/etc, say), and the dump, the tarball and .env were written there as root —
# the class exsiem-update's snapshots were moved out of for the same reason.
final_backup_root() {
    local d="${1%/}" at st owner mode
    [[ "$d" == /?* && ! -L "$d" ]] || return 1
    if [[ ! -e "$d" ]]; then install -d -m 0700 "$d" 2>/dev/null || return 1; fi
    [[ -d "$d" && ! -L "$d" ]] || return 1
    # Walk the physical path: a symlinked /opt is fine when what it names is.
    d=$(CDPATH='' cd -P -- "$d" 2>/dev/null && pwd -P) || return 1
    at="$d"
    while :; do
        st=$(stat -c '%u %a' -- "$at" 2>/dev/null) || return 1
        owner="${st%% *}"; mode="${st##* }"
        [[ "$owner" == 0 || "$owner" == "$EUID" ]] || return 1
        (( (8#$mode & 8#022) == 0 || (8#$mode & 8#1000) != 0 )) || return 1
        [[ "$at" == / ]] && break
        at=$(dirname -- "$at")
    done
    printf '%s\n' "$d"
}

# Set by create_final_backup; under --keep-data it outlives --remove-backups,
# because the .env it holds carries the keys that read the data that was kept.
FINAL_BACKUP_DIR=""

# Create final backup before uninstall
create_final_backup() {
    if [[ "$KEEP_DATA" == true ]] || [[ "$KEEP_BACKUPS" == true ]]; then
        print_step "Creating final backup before uninstall..."

        # This backup holds the crown jewels: a full DB dump (database.sql), the
        # app tree tarball (which includes .env), and a copy of .env itself.
        # Without a restrictive umask the redirect-created dump lands at 0644 and
        # the dirs at 0755 — world-readable secrets/data on a multi-user host.
        # Force owner-only creation and lock the backup root to 0700.
        umask 077

        local backup_timestamp
        backup_timestamp=$(date +%Y%m%d-%H%M%S)
        # Root-only parent: the nightly-backup directory install.sh creates
        # root:root, else the update snapshots' root-only directory. Never
        # $BACKUP_DIR, which the service user owns (see final_backup_root). The
        # name is unpredictable as well (mktemp -d, 0700).
        local final_root="" final_backup_dir="" _cand
        for _cand in "${INSTALL_DIR%/}-backup" "${EXSIEM_UPDATE_STATE_DIR:-/var/backups/exsiem}"; do
            final_root=$(final_backup_root "$_cand") && break
            print_warning "Not writing the final backup under $_cand: it is not a root-owned directory only root can change"
            final_root=""
        done
        [[ -n "$final_root" ]] && final_backup_dir=$(mktemp -d "$final_root/final-backup-$backup_timestamp.XXXXXX" 2>/dev/null)
        if [[ -z "$final_backup_dir" ]]; then
            print_error "No safe place for the final backup — skipping it. Back up ${DB_NAME} and ${INSTALL_DIR}/.env yourself before continuing."
            return 0
        fi
        FINAL_BACKUP_DIR="$final_backup_dir"

        # Backup application files
        if [[ -d "$INSTALL_DIR" ]]; then
            print_info "Backing up application files..."
            tar -czf "$final_backup_dir/application-files.tar.gz" \
                --exclude=node_modules \
                --exclude=.git \
                -C "$INSTALL_DIR" . 2>/dev/null || true
        fi
        
        # Backup database — use PGPASSFILE if available so pg_dump doesn't prompt
        if command -v pg_dump &>/dev/null; then
            print_info "Backing up database..."
            local pgpass_file="${INSTALL_DIR}/.pgpass"
            local pg_dump_ok=false
            if [[ -f "$pgpass_file" ]]; then
                if PGPASSFILE="$pgpass_file" pg_dump \
                        -U "$DB_USER" -h localhost "$DB_NAME" \
                        > "$final_backup_dir/database.sql" 2>/dev/null; then
                    pg_dump_ok=true
                fi
            fi
            if [[ "$pg_dump_ok" == false ]]; then
                # Fallback: run the dump as the postgres superuser. The redirect
                # is performed by this (root) shell, not by the dropped-privilege
                # pg_dump, so the root-owned backup dir is writable — intentional.
                # shellcheck disable=SC2024
                sudo -u postgres pg_dump "$DB_NAME" \
                    > "$final_backup_dir/database.sql" 2>/dev/null && pg_dump_ok=true
            fi
            if [[ "$pg_dump_ok" == true ]]; then
                print_success "Database backup created"
            else
                print_warning "Database backup failed — continuing anyway"
            fi
        fi
        
        # Backup configuration files
        print_info "Backing up configuration files..."
        mkdir -p "$final_backup_dir/config"
        
        cp /etc/nginx/sites-available/exsiem "$final_backup_dir/config/" 2>/dev/null || true
        cp /etc/systemd/system/exsiem.service "$final_backup_dir/config/" 2>/dev/null || true
        cp "$INSTALL_DIR/.env" "$final_backup_dir/config/" 2>/dev/null || true
        # The cold-tier key file install.sh documents (EXSIEM_COLD_MASTER_KEY_FILE).
        # remove_application deletes /etc/exsiem in every mode, so under --keep-data
        # this copy is what keeps the kept cold tier readable.
        cp /etc/exsiem/cold-master.key "$final_backup_dir/config/" 2>/dev/null || true

        # Create backup manifest
        cat > "$final_backup_dir/backup-manifest.txt" << EOF
ExSIEM Final Backup - $(date)
=====================================

Backup Location: $final_backup_dir
Backup Timestamp: $backup_timestamp
Uninstall Options:
  - Force Remove: $FORCE_REMOVE
  - Keep Data: $KEEP_DATA
  - Keep Backups: $KEEP_BACKUPS
  - Remove Dependencies: $REMOVE_DEPENDENCIES

Contents:
$(ls -la "$final_backup_dir")

System Information:
- OS: $(grep -m1 "^PRETTY_NAME=" /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || echo "Unknown")
- Hostname: $(hostname)
- User: $(whoami)
- Date: $(date)
EOF
        
        chmod 600 "$final_backup_dir/backup-manifest.txt"
        print_success "Final backup created at: $final_backup_dir"
        log_message "BACKUP" "Final backup created: $final_backup_dir"
    fi
}

# Kill ExSIEM server processes running from the install directory.
# We match only node/tsx/pm2 processes that are EXECUTING files inside $INSTALL_DIR
# (e.g. node dist/index.js, tsx server/index.ts) to avoid accidentally killing
# shells, monitoring tools, or parent processes that merely reference the path
# in their environment or shell snapshots.
kill_exsiem_processes() {
    local timeout_secs=15
    local waited=0

    # INSTALL_DIR-anchored patterns are only safe when INSTALL_DIR is a real,
    # non-empty install path. An empty/unsafe INSTALL_DIR (e.g. `--dir ''`) would
    # turn "node .*${INSTALL_DIR}" into "node .*", which — running as root —
    # SIGTERMs every node process on the host. Gate on the same safety check used
    # before rm -rf, and never use a bare "node.*exsiem" match: it would kill an
    # unrelated user's node process whose command line merely contains "exsiem".
    local _patterns=()
    if [[ -n "$INSTALL_DIR" ]] && is_safe_install_dir "$INSTALL_DIR"; then
        _patterns+=(
            "node[[:space:]].*${INSTALL_DIR}/dist"
            "node[[:space:]].*${INSTALL_DIR}/server"
            "tsx[[:space:]].*${INSTALL_DIR}"
            "pm2.*${INSTALL_DIR}"
            "node[[:space:]].*${INSTALL_DIR}"
        )
    else
        print_warning "INSTALL_DIR ('${INSTALL_DIR}') is empty or unsafe — matching ExSIEM processes by service user and exact name only"
    fi
    for _pat in "${_patterns[@]}"; do
        pkill -TERM -f "$_pat" 2>/dev/null || true
    done
    pkill -TERM -x exsiem 2>/dev/null || true
    # Fallback: kill any process run as the service user
    if id "$SERVICE_USER" &>/dev/null; then
        pkill -TERM -u "$SERVICE_USER" 2>/dev/null || true
    fi

    _exsiem_procs_running() {
        for _pat in "${_patterns[@]}"; do
            pgrep -f "$_pat" >/dev/null 2>&1 && return 0
        done
        pgrep -x exsiem >/dev/null 2>&1 && return 0
        return 1
    }

    while _exsiem_procs_running; do
        if [[ $waited -ge $timeout_secs ]]; then
            print_warning "Processes did not exit after ${timeout_secs}s — sending SIGKILL"
            for _pat in "${_patterns[@]}"; do
                pkill -KILL -f "$_pat" 2>/dev/null || true
            done
            pkill -KILL -x exsiem 2>/dev/null || true
            sleep 1
            break
        fi
        sleep 1
        ((waited++))
    done

    if _exsiem_procs_running; then
        print_warning "Some processes may still be alive"
        log_message "WARNING" "Processes still running after kill attempt"
    else
        log_message "INFO" "All ExSIEM processes terminated"
    fi
    unset -f _exsiem_procs_running
}

# Tear down any PM2-managed ExSIEM processes.
# Older ExSIEM versions ran the app under PM2 (ecosystem.config.js) with
# `pm2 startup` + `pm2 save`, so the process auto-resurrects after a plain
# kill AND on every reboot. If we only SIGTERM/SIGKILL the node processes,
# PM2's daemon immediately restarts them and the uninstall appears to do
# nothing. We must delete the app from PM2, clear the saved dump, and remove
# PM2's own boot unit so nothing comes back.
stop_pm2() {
    command -v pm2 &>/dev/null || return 0
    print_info "Tearing down PM2-managed ExSIEM processes..."

    # PM2 state is per-user — the app may have been started as root or as the
    # service user — so tear down both PM2 daemons.
    local -a pm2_users=(root)
    id "$SERVICE_USER" &>/dev/null && pm2_users+=("$SERVICE_USER")

    local u
    for u in "${pm2_users[@]}"; do
        # -H sets HOME so PM2 finds the right per-user state dir.
        # BOTH streams, not just stderr. PM2 prints its USAGE BANNER on stdout
        # when a subcommand is not recognised or has nothing to act on, so
        # `2>/dev/null` alone let "PM2 is a Production Process Manager…",
        # "$ pm2 start app.js" and "http://pm2.io/" into the uninstall
        # transcript of a host that had no ExSIEM PM2 service — which is what
        # the 2.1388.0 assessment read as a failure (EXSIEM-108-005). These are
        # best-effort teardown calls whose only contract is `|| true`.
        sudo -u "$u" -H pm2 delete exsiem     >/dev/null 2>&1 || true
        sudo -u "$u" -H pm2 delete all        >/dev/null 2>&1 || true
        sudo -u "$u" -H pm2 save --force      >/dev/null 2>&1 || true   # overwrite dump so nothing is restored
        sudo -u "$u" -H pm2 unstartup systemd >/dev/null 2>&1 || true
        sudo -u "$u" -H pm2 kill              >/dev/null 2>&1 || true   # stop the per-user PM2 daemon
    done

    # Remove PM2's boot unit (created by `pm2 startup`) so the saved process
    # list isn't resurrected on reboot, plus the saved dumps themselves.
    local unit
    for unit in pm2-root "pm2-${SERVICE_USER}"; do
        if [[ -f "/etc/systemd/system/${unit}.service" ]]; then
            systemctl disable "${unit}" 2>/dev/null || true
            rm -f "/etc/systemd/system/${unit}.service"
            print_info "Removed PM2 startup unit: ${unit}.service"
        fi
    done
    rm -f /root/.pm2/dump.pm2 \
          "${INSTALL_DIR%/}/.pm2/dump.pm2" \
          "/home/${SERVICE_USER}/.pm2/dump.pm2" 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
}

# Stop all ExSIEM services
stop_services() {
    print_step "Stopping ExSIEM services..."

    # ── systemd service ────────────────────────────────────────────────────────────────────
    if systemctl is-active --quiet exsiem 2>/dev/null; then
        print_info "Stopping ExSIEM systemd service..."
        systemctl stop exsiem 2>/dev/null
        # Give systemd up to 10 s to complete graceful shutdown
        local waited=0
        while systemctl is-active --quiet exsiem 2>/dev/null && [[ $waited -lt 10 ]]; do
            sleep 1; ((waited++))
        done
        if systemctl is-active --quiet exsiem 2>/dev/null; then
            print_warning "Service did not stop cleanly — using kill"
            systemctl kill --signal=SIGKILL exsiem 2>/dev/null
            sleep 1
        fi
        print_success "ExSIEM systemd service stopped"
    else
        print_info "ExSIEM systemd service not running"
    fi

    # Disable so it won't restart on reboot
    if systemctl is-enabled --quiet exsiem 2>/dev/null; then
        systemctl disable exsiem 2>/dev/null
        print_success "ExSIEM systemd service disabled"
    fi

    # ── PM2 teardown (must run BEFORE the kill below) ─────────────────────────
    # If the app is PM2-managed, killing node processes alone just makes PM2
    # restart them — delete it from PM2 first so the kill actually sticks.
    stop_pm2

    # ── Kill any remaining Node.js / tsx processes from the install dir ───────────
    print_info "Terminating any remaining ExSIEM processes..."
    kill_exsiem_processes

    # ── Docker / Compose resources ───────────────────────────────────────────
    remove_docker_resources

    log_message "SUCCESS" "All ExSIEM services and processes stopped"
}

# ── Docker (Compose) resources ─────────────────────────────────────────────────
# The documented container deployment is `cd deploy && docker compose … up`,
# and Compose names everything it creates after its PROJECT — the directory it
# ran from, unless -p / COMPOSE_PROJECT_NAME say otherwise — so its volumes are
# deploy_postgres_data, deploy_clickhouse_data, deploy_app_uploads, … A filter
# of `name=exsiem` therefore missed every one of them (the database outlived
# the uninstall) while deleting any unrelated volume that merely carried
# "exsiem" in its name — and it did both before --keep-data was consulted
# (audit M-07). Compose labels every container, volume and network it creates
# with the project name, the working directory and the config files it read;
# those labels, not names, are how ours are found. A name match is only a
# secondary sweep, and it has to be confirmed. Bare names an older stack might
# have used (chdata, pgdata, …) are gone: no Compose file in this repository
# declares them, so deleting them was deleting someone else's data.
PRESERVED_DOCKER_VOLUMES=()
REMOVED_DOCKER_VOLUMES=()
SKIPPED_DOCKER_VOLUMES=()
COMPOSE_LABEL="com.docker.compose.project"
# The ownership marker ExSIEM's own Compose files stamp on every container,
# volume and network they create (see the `x-exsiem-owner` anchor at the top of
# docker-compose.yml, deploy/docker-compose.yml and deploy/docker-compose.tls.yml).
EXSIEM_OWNER_LABEL="com.exsiem.stack"

_docker_ready() { command -v docker &>/dev/null && docker info &>/dev/null 2>&1; }

# Does this Compose config file belong to ExSIEM?  A path recorded in the
# com.docker.compose.project.config_files label is a real path on THIS host, so
# it can be read rather than pattern-matched: ours declare the ownership label.
# Read-only, and a path that no longer exists simply is not proof.
_compose_config_is_exsiem() {
    local configs="$1" cfg
    local -a paths=()
    [[ -n "$configs" ]] || return 1
    IFS=',' read -ra paths <<< "$configs"
    for cfg in "${paths[@]}"; do
        [[ -n "$cfg" && -f "$cfg" ]] || continue
        grep -qF -- "$EXSIEM_OWNER_LABEL" "$cfg" 2>/dev/null && return 0
    done
    return 1
}

# Is a Compose project ours?  $1 = project label, $2 = working_dir label,
# $3 = config_files label (comma-separated absolute paths), $4 = the value of
# the $EXSIEM_OWNER_LABEL label the object carries, if any.
#
# A NAME IS NOT OWNERSHIP (audit L-06). This used to return success for any
# project called exsiem, exsiem-* or exsiem_*, BEFORE it looked at a single
# path — so an unrelated stack someone brought up with `-p exsiem-victim` from
# /srv/unrelated on a shared Docker host was classified as ours, and
# remove_docker_resources stopped its containers and (without --keep-data)
# deleted its volumes. Every route to "ours" below is now either the marker our
# own Compose files write, or a project name TOGETHER WITH a path that proves
# the project is this installation. A stack we cannot prove is ours falls
# through to the name sweep in remove_docker_resources, which lists it and
# removes nothing without an explicit confirmation.
is_exsiem_compose_project() {
    local project="${1,,}" workdir="$2" configs="$3" marker="${4:-}" here d
    # Go templates print this for a label key the object does not carry.
    [[ "$marker" == "<no value>" ]] && marker=""

    # 1. The marker itself. Our Compose files put it on everything they create
    #    and nothing else on the host writes it, so it needs no corroboration.
    [[ -n "$marker" ]] && return 0

    # 2. A verified path: run from inside the install directory, or from beside
    #    this very uninstaller (the checkout being removed).
    here="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
    for d in "$workdir" "$configs"; do
        [[ -n "$d" ]] || continue
        [[ "$d" == "${INSTALL_DIR%/}" || "$d" == "${INSTALL_DIR%/}/"* ]] && return 0
        [[ -n "$here" && "$here" != "/" && ( "$d" == "$here" || "$d" == "$here/"* ) ]] && return 0
    done

    # 3. An ExSIEM project name AND a config file on disk that is one of ours.
    #    This is the upgrade path: a stack brought up from a checkout that
    #    predates the marker, whose docker-compose.yml now carries it.
    if [[ "$project" == exsiem || "$project" == exsiem-* || "$project" == exsiem_* ]]; then
        _compose_config_is_exsiem "$configs" && return 0
    fi

    # 4. The documented deploy/ directory. "deploy" is any directory's name, so
    #    it counts only when the path Compose recorded says ExSIEM.
    if [[ "$project" == deploy ]]; then
        [[ "${workdir,,}" == *exsiem* || "${configs,,}" == *exsiem* ]] && return 0
    fi
    return 1
}

# Every Compose-labelled object of one kind, one per line:
#   <id> TAB <name> TAB <project> TAB <working_dir> TAB <config_files> TAB <owner>
# `docker inspect` is used for the labels because its .Labels is a map, so
# `index` is the documented way to read one key; the ls formatters differ per
# object kind. The last field is $EXSIEM_OWNER_LABEL — "<no value>" on any
# object that does not carry it, which is_exsiem_compose_project reads as absent.
_compose_objects() {
    local kind="$1" ids
    local L="$COMPOSE_LABEL" O="$EXSIEM_OWNER_LABEL"
    local fmt_labels="{{index .Labels \"$L\"}}{{\"\\t\"}}{{index .Labels \"$L.working_dir\"}}{{\"\\t\"}}{{index .Labels \"$L.config_files\"}}{{\"\\t\"}}{{index .Labels \"$O\"}}"
    case "$kind" in
        container)
            ids=$(docker ps -aq --filter "label=$L" 2>/dev/null) || return 0
            [[ -n "$ids" ]] || return 0
            # shellcheck disable=SC2086
            docker inspect -f "{{.Id}}{{\"\\t\"}}{{.Name}}{{\"\\t\"}}{{index .Config.Labels \"$L\"}}{{\"\\t\"}}{{index .Config.Labels \"$L.working_dir\"}}{{\"\\t\"}}{{index .Config.Labels \"$L.config_files\"}}{{\"\\t\"}}{{index .Config.Labels \"$O\"}}" $ids 2>/dev/null
            ;;
        volume)
            ids=$(docker volume ls -q --filter "label=$L" 2>/dev/null) || return 0
            [[ -n "$ids" ]] || return 0
            # shellcheck disable=SC2086
            docker volume inspect -f "{{.Name}}{{\"\\t\"}}{{.Name}}{{\"\\t\"}}$fmt_labels" $ids 2>/dev/null
            ;;
        network)
            ids=$(docker network ls -q --filter "label=$L" 2>/dev/null) || return 0
            [[ -n "$ids" ]] || return 0
            # shellcheck disable=SC2086
            docker network inspect -f "{{.Id}}{{\"\\t\"}}{{.Name}}{{\"\\t\"}}$fmt_labels" $ids 2>/dev/null
            ;;
    esac
}

remove_docker_resources() {
    _docker_ready || return 0
    print_info "Looking for ExSIEM Compose resources by label ($COMPOSE_LABEL)..."

    local id name project workdir configs marker
    local -a our_containers=() our_volumes=() our_networks=() handled=()

    # `handled` records what THIS sweep decided to remove, so the name sweep
    # below does not offer the same object twice. An object we could not prove
    # is ours is deliberately left out of it: that is the case its own comment
    # describes ("a project the rules above did not recognise"), and after L-06
    # it is the case that matters — an `exsiem-*` project we cannot prove is
    # now reported to the operator with the manual command instead of being
    # silently skipped, and still removed only on an explicit confirmation.
    while IFS=$'\t' read -r id name project workdir configs marker; do
        [[ -n "$id" ]] || continue
        if is_exsiem_compose_project "$project" "$workdir" "$configs" "$marker"; then
            handled+=("$id"); our_containers+=("$id")
        fi
    done < <(_compose_objects container)
    while IFS=$'\t' read -r id name project workdir configs marker; do
        [[ -n "$name" ]] || continue
        if is_exsiem_compose_project "$project" "$workdir" "$configs" "$marker"; then
            handled+=("$name"); our_volumes+=("$name")
        fi
    done < <(_compose_objects volume)
    while IFS=$'\t' read -r id name project workdir configs marker; do
        [[ -n "$id" ]] || continue
        is_exsiem_compose_project "$project" "$workdir" "$configs" "$marker" && our_networks+=("$id")
    done < <(_compose_objects network)

    if [[ ${#our_containers[@]} -gt 0 ]]; then
        print_info "Stopping and removing ${#our_containers[@]} ExSIEM container(s)..."
        docker stop "${our_containers[@]}" >/dev/null 2>&1 || true
        docker rm   "${our_containers[@]}" >/dev/null 2>&1 || true
        print_success "ExSIEM Docker containers removed"
    fi

    # --keep-data is authoritative: with it, no `docker volume rm` runs at all,
    # whatever the volume is called, and the summary lists what was kept.
    local v
    if [[ ${#our_volumes[@]} -gt 0 ]]; then
        if [[ "$KEEP_DATA" == true ]]; then
            for v in "${our_volumes[@]}"; do PRESERVED_DOCKER_VOLUMES+=("$v"); done
            print_info "Keeping ${#our_volumes[@]} ExSIEM Docker volume(s) (--keep-data): ${our_volumes[*]}"
        else
            print_info "Removing ${#our_volumes[@]} ExSIEM Docker volume(s): ${our_volumes[*]}"
            for v in "${our_volumes[@]}"; do
                if docker volume rm "$v" >/dev/null 2>&1; then
                    REMOVED_DOCKER_VOLUMES+=("$v")
                else
                    SKIPPED_DOCKER_VOLUMES+=("$v")
                    print_warning "Could not remove volume $v (still in use?)"
                fi
            done
            print_success "ExSIEM Docker volumes removed"
        fi
    fi

    if [[ ${#our_networks[@]} -gt 0 ]]; then
        docker network rm "${our_networks[@]}" >/dev/null 2>&1 || true
    fi

    # Secondary sweep, by NAME only, for objects that carry no Compose label or
    # belong to a project the rules above did not recognise (a checkout in a
    # directory named neither exsiem nor deploy, brought up by `docker run`).
    # A name is a guess, so it is confirmed or it is skipped — never removed
    # unasked, and never at all with --keep-data.
    local -a name_containers=() name_volumes=()
    local c
    for c in $(docker ps -aq --filter "name=exsiem" 2>/dev/null); do
        [[ " ${handled[*]} " == *" $c "* ]] || name_containers+=("$c")
    done
    for v in $(docker volume ls -q --filter "name=exsiem" 2>/dev/null); do
        [[ " ${handled[*]} " == *" $v "* ]] || name_volumes+=("$v")
    done
    if [[ ${#name_containers[@]} -gt 0 || ${#name_volumes[@]} -gt 0 ]]; then
        echo ""
        print_warning "Docker objects that match ExSIEM by NAME only (no Compose label ties them to this install):"
        [[ ${#name_containers[@]} -gt 0 ]] && echo "    containers: $(docker ps -a --format '{{.Names}}' --filter "name=exsiem" 2>/dev/null | tr '\n' ' ')"
        [[ ${#name_volumes[@]} -gt 0 ]]    && echo "    volumes:    ${name_volumes[*]}"
        local confirm="no"
        if [[ "$KEEP_DATA" == true ]]; then
            for v in "${name_volumes[@]}"; do PRESERVED_DOCKER_VOLUMES+=("$v"); done
            print_info "Kept (--keep-data). Containers matched by name are left alone as well."
        elif [[ "$INTERACTIVE" == true ]]; then
            read -p "    Remove these too? They may belong to something else. (Type 'yes' to remove): " -r
            [[ "$REPLY" == "yes" ]] && confirm="yes"
        else
            print_info "Not removed (non-interactive). To remove them yourself:"
            [[ ${#name_containers[@]} -gt 0 ]] && echo "      docker rm -f ${name_containers[*]}"
            [[ ${#name_volumes[@]} -gt 0 ]]    && echo "      docker volume rm ${name_volumes[*]}"
        fi
        if [[ "$confirm" == "yes" ]]; then
            [[ ${#name_containers[@]} -gt 0 ]] && docker rm -f "${name_containers[@]}" >/dev/null 2>&1 || true
            for v in "${name_volumes[@]}"; do
                docker volume rm "$v" >/dev/null 2>&1 && REMOVED_DOCKER_VOLUMES+=("$v") || SKIPPED_DOCKER_VOLUMES+=("$v")
            done
        elif [[ "$KEEP_DATA" != true ]]; then
            for v in "${name_volumes[@]}"; do SKIPPED_DOCKER_VOLUMES+=("$v"); done
        fi
    fi
}

# Remove systemd + init.d services
remove_systemd_service() {
    print_step "Removing systemd/init.d service..."

    if [[ -f /etc/systemd/system/exsiem.service ]]; then
        print_info "Removing systemd service file..."
        rm -f /etc/systemd/system/exsiem.service
        systemctl daemon-reload 2>/dev/null || true
        print_success "Systemd service removed"
    fi

    # Remove init.d service (used in containers without systemd)
    if [[ -f /etc/init.d/exsiem ]]; then
        print_info "Removing init.d service..."
        update-rc.d exsiem remove 2>/dev/null || true
        rm -f /etc/init.d/exsiem
        # update-rc.d sometimes leaves symlinks behind — remove them explicitly
        find /etc/rc*.d/ -name '*exsiem*' -delete 2>/dev/null || true
        print_success "init.d service removed"
    fi

    # Remove mock AI systemd service (if present)
    if [[ -f /etc/systemd/system/exsiem-mock-ai.service ]]; then
        systemctl stop    exsiem-mock-ai 2>/dev/null || true
        systemctl disable exsiem-mock-ai 2>/dev/null || true
        rm -f /etc/systemd/system/exsiem-mock-ai.service
        systemctl daemon-reload 2>/dev/null || true
        print_info "Removed systemd service: exsiem-mock-ai"
    fi

    # Remove mock AI init.d (if present)
    if [[ -f /etc/init.d/exsiem-mock-ai ]]; then
        update-rc.d exsiem-mock-ai remove 2>/dev/null || true
        rm -f /etc/init.d/exsiem-mock-ai
    fi

    log_message "SUCCESS" "Services removed"
}

# The access log install.sh's nginx site writes (exsiem_noquery format: client
# address, path, status, user agent), and its rotated copies. Regular files only.
remove_nginx_exsiem_logs() {
    local dir="${1%/}" f n=0
    for f in "$dir"/exsiem.access.log "$dir"/exsiem.access.log.*; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        rm -f -- "$f" && n=$((n + 1))
    done
    if (( n > 0 )); then print_info "Removed $n ExSIEM nginx access log file(s) from $dir"; fi
    return 0
}

# Remove Nginx configuration
remove_nginx_config() {
    print_step "Removing Nginx configuration..."
    
    # Remove enabled site
    if [[ -L /etc/nginx/sites-enabled/exsiem ]]; then
        print_info "Removing enabled Nginx site..."
        rm -f /etc/nginx/sites-enabled/exsiem
    fi
    
    # Remove available site
    if [[ -f /etc/nginx/sites-available/exsiem ]]; then
        print_info "Removing Nginx site configuration..."
        rm -f /etc/nginx/sites-available/exsiem
    fi
    
    # install.sh's site writes /var/log/nginx/exsiem.access.log, and nginx's own
    # logrotate keeps rotated copies beside it. The site is gone; so are they.
    remove_nginx_exsiem_logs /var/log/nginx

    # Test and reload Nginx if it's running
    if systemctl is-active --quiet nginx; then
        print_info "Reloading Nginx configuration..."
        if nginx -t 2>/dev/null; then
            systemctl reload nginx
            print_success "Nginx configuration reloaded"
        else
            print_warning "Nginx configuration test failed"
        fi
    fi
    
    log_message "SUCCESS" "Nginx configuration removed"
}

# Remove SSL certificates
remove_ssl_certificates() {
    print_step "Removing SSL certificates..."
    
    if command -v certbot &>/dev/null; then
        # Try to detect domain from the nginx config or certbot certificates
        local detected_domain=""
        if [[ -f /etc/nginx/sites-available/exsiem ]]; then
            detected_domain=$(grep -m1 'server_name' /etc/nginx/sites-available/exsiem 2>/dev/null | awk '{print $2}' | tr -d ';' || true)
            # Ignore localhost as it won't have a cert
            [[ "$detected_domain" == "localhost" ]] && detected_domain=""
        fi
        
        # Use explicit DOMAIN if set, otherwise use detected domain
        local target_domain="${DOMAIN:-$detected_domain}"
        
        if [[ -n "$target_domain" ]]; then
            print_info "Removing SSL certificate for $target_domain..."
            certbot delete --cert-name "$target_domain" --non-interactive 2>/dev/null || true
        fi
        
        # Check for any exsiem-related certificates
        if certbot certificates 2>/dev/null | grep -q exsiem; then
            print_info "Removing ExSIEM-related certificates..."
            print_warning "Manual certificate cleanup may be required. Check: certbot certificates"
        fi
    fi
    
    log_message "SUCCESS" "SSL certificate removal attempted"
}

# Remove application files
# Return 0 only if `dir` is safe to `rm -rf` as an install directory. Refuses
# empty / root / shallow top-level paths (a real install is ≥2 levels deep,
# e.g. /opt/exsiem) and an explicit denylist of critical system locations —
# even the 2-segment ones like /usr/local and /var/lib. Trailing slash agnostic.
is_safe_install_dir() {
    local d="${1%/}" bad segs
    [[ -z "$d" || "$d" == "/" ]] && return 1
    segs="$(awk -F/ '{c=0; for (i=1;i<=NF;i++) if ($i != "") c++; print c}' <<<"$d")"
    [[ "${segs:-0}" -lt 2 ]] && return 1   # refuse /opt, /usr, /var, … (depth < 2)
    for bad in /etc /usr /usr/local /usr/bin /usr/sbin /var /var/lib /var/log /var/run \
               /bin /sbin /boot /proc /sys /dev /tmp /home /root /run /snap /opt /srv /mnt /media; do
        [[ "$d" == "$bad" ]] && return 1
    done
    return 0
}

# Delete a root-only backup directory under --remove-backups — except, under
# --keep-data, the final backup this run made in it. That backup holds the .env
# (FIELD_ENCRYPTION_KEY, the cold-tier key, the audit seal chain's key) without
# which the database and cold tier --keep-data kept cannot be read: the copy in
# $INSTALL_DIR is deleted with the application, and /etc/exsiem with it.
remove_backup_root() {
    local d="${1%/}" phys
    [[ -d "$d" ]] || return 0
    # FINAL_BACKUP_DIR was made under the physical path (final_backup_root).
    phys=$(CDPATH='' cd -P -- "$d" 2>/dev/null && pwd -P) || phys="$d"
    if [[ "$KEEP_DATA" == true && -n "$FINAL_BACKUP_DIR" && "$(dirname -- "$FINAL_BACKUP_DIR")" == "$phys" && -d "$FINAL_BACKUP_DIR" ]]; then
        find "$phys" -mindepth 1 -maxdepth 1 ! -path "$FINAL_BACKUP_DIR" -exec rm -rf -- {} + 2>/dev/null || true
        print_info "Removed the backups in $d except $FINAL_BACKUP_DIR — under --keep-data it holds the keys that read the data you kept"
    else
        rm -rf -- "$d"
        print_info "Removed $d"
    fi
}

remove_application() {
    print_step "Removing application files..."

    if [[ -d "$INSTALL_DIR" ]]; then
        if ! is_safe_install_dir "$INSTALL_DIR"; then
            print_warning "Refusing to remove '$INSTALL_DIR' — looks like a system path. Remove manually."
        else
            print_info "Removing application directory: $INSTALL_DIR"
            rm -rf "$INSTALL_DIR"
            print_success "Application directory removed"
        fi
    else
        print_info "Application directory not found"
    fi

    # Remove the helper binaries installed by install.sh (create_update_script
    # writes both exsiem-update and exsiem-rollback to /usr/local/bin).
    for helper in /usr/local/bin/exsiem-update /usr/local/bin/exsiem-rollback; do
        if [[ -f "$helper" ]]; then
            rm -f "$helper"
            print_info "Removed $helper"
        fi
    done

    # Remove the one-click cert-UI helper + scoped sudoers (install.sh
    # --enable-cert-ui). Safe no-op if they were never installed.
    if [[ -f /usr/local/sbin/exsiem-apply-cert ]]; then
        rm -f /usr/local/sbin/exsiem-apply-cert
        print_info "Removed /usr/local/sbin/exsiem-apply-cert"
    fi
    for _unit in exsiem-update.path exsiem-update.service exsiem-apply-cert.path exsiem-apply-cert.service; do
        if [[ -f "/etc/systemd/system/$_unit" ]]; then
            systemctl disable --now "$_unit" >/dev/null 2>&1 || true
            rm -f "/etc/systemd/system/$_unit"
            print_info "Removed /etc/systemd/system/$_unit"
        fi
    done
    if [[ -f /etc/sudoers.d/exsiem-cert ]]; then
        rm -f /etc/sudoers.d/exsiem-cert
        print_info "Removed /etc/sudoers.d/exsiem-cert"
    fi

    # Root-owned output dir for the cert-apply path unit (apply.log/apply.result —
    # see install.sh's setup_cert_ui). No customer data, no --keep-data gate.
    if [[ -d /var/lib/exsiem-cert-helper ]]; then
        rm -rf /var/lib/exsiem-cert-helper
        print_info "Removed /var/lib/exsiem-cert-helper"
    fi

    # Remove cold-tier data directory created by create_systemd_service
    # (/var/lib/exsiem/cold, owned by the service user). This holds tiered —
    # possibly encrypted-at-rest — event data, so honour --keep-data.
    if [[ -d /var/lib/exsiem ]]; then
        if [[ "$KEEP_DATA" == true ]]; then
            print_info "Keeping cold-tier data directory (/var/lib/exsiem) per --keep-data"
        else
            rm -rf /var/lib/exsiem
            print_info "Removed /var/lib/exsiem"
        fi
    fi

    # Remove installer-managed config dir (/etc/exsiem), which holds the TLS
    # cert/key (configure_nginx) and any cold-master key referenced by .env.
    # Leaving the private key behind is a security risk for a SIEM product.
    if [[ -d /etc/exsiem ]]; then
        rm -rf /etc/exsiem
        print_info "Removed /etc/exsiem"
    fi

    # Remove the cron-managed nightly backup directory (singular -backup,
    # root-owned DB dumps + .env copies). Honour --keep-backups like the
    # runtime -backups dir does in remove_backups, otherwise a default
    # uninstall (KEEP_BACKUPS=true) would silently destroy nightly dumps.
    # Derived from INSTALL_DIR so --dir installs are cleaned correctly.
    local _backup_dir="${INSTALL_DIR%/}-backup"
    if [[ -d "$_backup_dir" ]]; then
        if [[ "$KEEP_BACKUPS" == true ]]; then
            print_info "Keeping nightly backup directory ($_backup_dir) per --keep-backups"
        else
            remove_backup_root "$_backup_dir"
        fi
    fi

    # Remove the root-only update/rollback snapshot root (install.sh's
    # UPDATE_STATE_DIR). Same --keep-backups courtesy as the other backup dirs:
    # these snapshots contain .env copies and DB schema dumps.
    local _update_state_dir="${EXSIEM_UPDATE_STATE_DIR:-/var/backups/exsiem}"
    if [[ -d "$_update_state_dir" ]]; then
        if [[ "$KEEP_BACKUPS" == true ]]; then
            print_info "Keeping update/rollback snapshots ($_update_state_dir) per --keep-backups"
        else
            remove_backup_root "$_update_state_dir"
        fi
    fi

    # Remove .pgpass credential file written by install.sh
    local pgpass_home="/home/${SERVICE_USER}/.pgpass"
    local pgpass_root="${INSTALL_DIR}/.pgpass"
    for pgpass in "$pgpass_home" "$pgpass_root"; do
        if [[ -f "$pgpass" ]]; then
            rm -f "$pgpass"
            print_info "Removed $pgpass"
        fi
    done

    # Remove kernel tuning applied by installer
    if [[ -f /etc/sysctl.d/99-exsiem.conf ]]; then
        rm -f /etc/sysctl.d/99-exsiem.conf
        sysctl --system >/dev/null 2>&1 || true
        print_info "Removed /etc/sysctl.d/99-exsiem.conf"
    fi

    # Remove fd limits added to /etc/security/limits.conf.
    # Handles both current format (explicit block) and old-version formats where
    # the header may differ.  Line-by-line deletion is safer than an open-ended
    # range because it can't accidentally consume user content.
    if grep -qE "ExSIEM|^${SERVICE_USER} " /etc/security/limits.conf 2>/dev/null; then
        cp /etc/security/limits.conf /etc/security/limits.conf.exsiem-bak 2>/dev/null || true
        # Remove ExSIEM comment headers (current and old variants)
        sed -i '/^# ExSIEM/d' /etc/security/limits.conf
        # Remove actual limit lines for the service user
        sed -i "/^${SERVICE_USER} /d" /etc/security/limits.conf
        # Also remove lines for the generic 'exsiem' user name (old installs)
        sed -i '/^exsiem /d' /etc/security/limits.conf
        print_info "Removed ExSIEM limits from /etc/security/limits.conf"
    fi

    log_message "SUCCESS" "Application files removed"
}

# Remove system user
remove_system_user() {
    print_step "Removing system user..."
    
    if id "$SERVICE_USER" &>/dev/null; then
        print_info "Removing system user: $SERVICE_USER"
        
        # Kill any running processes by the user
        pkill -u "$SERVICE_USER" 2>/dev/null || true
        sleep 2
        
        # Remove user WITHOUT -r flag — the home directory (/opt/exsiem) is already
        # handled by remove_application(). Using -r here would be dangerous if
        # remove_application was skipped or failed.
        userdel "$SERVICE_USER" 2>/dev/null || true
        print_success "System user removed"
    else
        print_info "System user not found"
    fi
    
    log_message "SUCCESS" "System user removed"
}

# Protected PostgreSQL identities the uninstaller must NEVER drop — even if
# .env auto-detection misfires or an operator passes `--db-user postgres`.
# Dropping these would damage the cluster itself, not just the ExSIEM install.
# Case-insensitive; an empty name is treated as protected (fail-safe).
_is_protected_db_name() {
    case "${1,,}" in ""|postgres|template0|template1) return 0 ;; *) return 1 ;; esac
}
_is_protected_role() {
    case "${1,,}" in ""|postgres|root) return 0 ;; *) return 1 ;; esac
}

# Remove database
remove_database() {
    if [[ "$KEEP_DATA" == true ]]; then
        print_step "Keeping database data as requested..."
        log_message "INFO" "Database preserved due to --keep-data option"
        return 0
    fi
    
    print_step "Removing database..."
    
    if command -v psql &>/dev/null; then
        # Drop database (fixed-string match; never a protected/empty name)
        if _is_protected_db_name "$DB_NAME"; then
            print_warning "Refusing to drop protected/empty database name: '${DB_NAME}' — skipping"
        elif sudo -u postgres psql -lqt | cut -d \| -f 1 | grep -Fqw "$DB_NAME"; then
            print_info "Dropping database: $DB_NAME"
            # stop_services stops the ExSIEM service, but a stray psql, a
            # monitoring tool, a connection pooler, or a peer cluster node can
            # still hold a session — which makes a plain dropdb fail with
            # "database is being accessed by other users". Terminate lingering
            # backends first, then prefer `dropdb --force` (PostgreSQL 13+, which
            # also disconnects any racing session) and fall back to a plain drop.
            # SQL-escape the DB name for the string literal by doubling any
            # single quote (standard_conforming_strings is on by default, so no
            # backslash handling is needed). DB_NAME only reaches here after
            # matching a real database in `psql -lqt`, but one created as
            # CREATE DATABASE "od'reilly" would otherwise break — or inject
            # into — this query. dropdb below is already shell-safe.
            local _dbname_sql="${DB_NAME//\'/\'\'}"
            sudo -u postgres psql -q -d postgres -c \
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${_dbname_sql}' AND pid <> pg_backend_pid();" \
                >/dev/null 2>&1 || true
            if ! sudo -u postgres dropdb --force "$DB_NAME" 2>/dev/null; then
                sudo -u postgres dropdb "$DB_NAME" 2>/dev/null || print_warning "Failed to drop database"
            fi
        fi

        # Drop user (fixed-string match; never a protected/empty role)
        if _is_protected_role "$DB_USER"; then
            print_warning "Refusing to drop protected/empty database role: '${DB_USER}' — skipping"
        elif sudo -u postgres psql -t -c '\du' | cut -d \| -f 1 | grep -Fqw "$DB_USER"; then
            print_info "Dropping database user: $DB_USER"
            sudo -u postgres dropuser "$DB_USER" 2>/dev/null || print_warning "Failed to drop database user"
        fi

        print_success "Database and user removed"
    else
        print_warning "PostgreSQL not found - database removal skipped"
    fi
    
    # Remove credential file left by the installer
    if [[ -f /root/.exsiem_db_password ]]; then
        rm -f /root/.exsiem_db_password
        print_info "Removed /root/.exsiem_db_password credential file"
    fi
    
    # Remove legacy inline sysctl entries if they were added by old installer.
    # Use key-by-key deletion instead of open-ended /^$/d range which would
    # destroy unrelated config that follows the ExSIEM block.
    if [[ -f /etc/sysctl.conf ]] && grep -qE "GPU/AI workload optimizations|ExSIEM" /etc/sysctl.conf 2>/dev/null; then
        print_info "Removing ExSIEM sysctl entries from /etc/sysctl.conf..."
        cp /etc/sysctl.conf /etc/sysctl.conf.exsiem-bak 2>/dev/null || true
        # Remove ExSIEM comment headers
        sed -i '/^# GPU\/AI workload optimizations/d' /etc/sysctl.conf
        sed -i '/^# ExSIEM/d' /etc/sysctl.conf
        # Remove the specific sysctl keys written by the ExSIEM installer
        sed -i '/^vm\.max_map_count=/d'            /etc/sysctl.conf
        sed -i '/^vm\.swappiness=/d'               /etc/sysctl.conf
        sed -i '/^net\.core\.somaxconn=/d'          /etc/sysctl.conf
        sed -i '/^net\.core\.rmem_max=/d'           /etc/sysctl.conf
        sed -i '/^net\.core\.wmem_max=/d'           /etc/sysctl.conf
        sed -i '/^net\.ipv4\.tcp_max_syn_backlog=/d' /etc/sysctl.conf
        sed -i '/^net\.ipv4\.tcp_fin_timeout=/d'    /etc/sysctl.conf
        sed -i '/^fs\.file-max=/d'                  /etc/sysctl.conf
        sed -i '/^kernel\.pid_max=/d'               /etc/sysctl.conf
        # Remove any blank lines that were left between ExSIEM block and the next section
        sysctl -p 2>/dev/null || true
    fi

    log_message "SUCCESS" "Database removal completed"
}

# Delete the block install.sh / scripts/pg-tune.sh append to postgresql.conf
# between its markers — only when both markers are there, the same number of
# times, so an unterminated block can never make the range delete to the end of
# the file. A copy of the file is kept beside it. Returns 0 when it changed it.
strip_exsiem_pg_tuning() {
    local f="$1" begin='# >>> ExSIEM tuning (managed) >>>' end='# <<< ExSIEM tuning (managed) <<<' nb ne
    [[ -f "$f" && ! -L "$f" ]] || return 1
    nb=$(grep -cxF "$begin" "$f" 2>/dev/null); ne=$(grep -cxF "$end" "$f" 2>/dev/null)
    [[ "$nb" =~ ^[0-9]+$ && "$ne" =~ ^[0-9]+$ ]] || return 1
    if (( nb == 0 )); then return 1; fi
    if (( nb != ne )); then
        print_warning "$f has $nb ExSIEM tuning start marker(s) but $ne end marker(s) — not editing it; remove the block by hand"
        return 1
    fi
    cp -p -- "$f" "$f.exsiem-uninstall.bak" 2>/dev/null || true
    sed -i '/^# >>> ExSIEM tuning (managed) >>>$/,/^# <<< ExSIEM tuning (managed) <<<$/d' "$f"
}

# Delete the pg_hba.conf lines install.sh marked as its own (a database node's
# Manager/Ingest client lines end in "# exsiem-installer"). An older installer
# wrote the same line unmarked; those are listed, not guessed at. Returns 0 when
# it changed the file.
strip_exsiem_pg_hba() {
    local f="$1" legacy
    [[ -f "$f" && ! -L "$f" ]] || return 1
    legacy=$(grep -E '^host    all    all    [0-9./]+    md5$' "$f" 2>/dev/null || true)
    if [[ -n "$legacy" ]]; then
        print_warning "$f has client lines in the form an older ExSIEM installer wrote, unmarked — review them:"
        printf '       %s\n' "$legacy"
    fi
    grep -qE '[[:space:]]# exsiem-installer$' "$f" 2>/dev/null || return 1
    cp -p -- "$f" "$f.exsiem-uninstall.bak" 2>/dev/null || true
    sed -i '/[[:space:]]# exsiem-installer$/d' "$f"
}

# PostgreSQL configuration the installer changed for ExSIEM: the managed tuning
# block (on a database node it also sets listen_addresses = '*'), the pg_hba
# lines it marked, and pg-tune.sh's systemd drop-in. Kept under --keep-data: the
# database stays, and so does what it was tuned and opened with. PostgreSQL is
# reloaded, not restarted — the tuning block reverts at its next restart.
remove_postgres_config() {
    if [[ "$KEEP_DATA" == true ]]; then
        print_info "Keeping ExSIEM's PostgreSQL tuning and client access per --keep-data"
        return 0
    fi
    print_step "Removing ExSIEM's PostgreSQL configuration..."
    local f tuned=false hba=false
    for f in "$PG_CONF_ROOT"/*/*/postgresql.conf; do
        [[ -e "$f" ]] || continue
        if strip_exsiem_pg_tuning "$f"; then tuned=true; print_info "Removed ExSIEM's tuning block from $f (a copy is at $f.exsiem-uninstall.bak)"; fi
    done
    for f in "$PG_CONF_ROOT"/*/*/pg_hba.conf; do
        [[ -e "$f" ]] || continue
        if strip_exsiem_pg_hba "$f"; then hba=true; print_info "Removed the client lines install.sh added to $f"; fi
    done
    local dropin=/etc/systemd/system/postgresql@.service.d/exsiem-resilience.conf
    if [[ -f "$dropin" ]]; then
        rm -f "$dropin"
        rmdir /etc/systemd/system/postgresql@.service.d 2>/dev/null || true
        systemctl daemon-reload 2>/dev/null || true
        print_info "Removed $dropin"
    fi
    if [[ "$hba" == true ]]; then
        sudo -u postgres psql -tAc "SELECT pg_reload_conf();" >/dev/null 2>&1 \
            || print_warning "Could not reload PostgreSQL — run: sudo systemctl reload postgresql"
    fi
    if [[ "$tuned" == true ]]; then
        print_info "PostgreSQL keeps ExSIEM's tuning until it restarts: sudo systemctl restart postgresql"
    fi
    log_message "SUCCESS" "PostgreSQL configuration cleanup completed"
}

# Remove log files and directories
remove_logs() {
    print_step "Removing log files..."
    
    # Remove application logs
    if [[ -d /var/log/exsiem ]]; then
        print_info "Removing ExSIEM log directory..."
        rm -rf /var/log/exsiem
    fi
    
    # Remove logrotate configuration
    if [[ -f /etc/logrotate.d/exsiem ]]; then
        print_info "Removing logrotate configuration..."
        rm -f /etc/logrotate.d/exsiem
    fi
    
    # Remove installer logs if not keeping backups
    if [[ -d "$LOG_DIR" ]] && [[ "$KEEP_BACKUPS" == false ]]; then
        print_info "Installer logs will be removed after uninstall completes..."
        # Mark for removal — the main() function will handle this after display
        CLEANUP_LOG_DIR="$LOG_DIR"
    fi
    
    log_message "SUCCESS" "Log files removed"
}

# Remove cron jobs and scheduled tasks
remove_scheduled_tasks() {
    print_step "Removing scheduled tasks..."

    # ── Per-user crontab for the service account ─────────────────────────────────────
    if id "$SERVICE_USER" &>/dev/null; then
        crontab -u "$SERVICE_USER" -r 2>/dev/null
        print_info "Removed crontab for user: $SERVICE_USER"
    fi

    # ── Dedicated cron files (e.g. /etc/cron.d/exsiem, /etc/cron.d/exsiem-backup) ──
    # The installer writes the nightly backup job to /etc/cron.d/exsiem-backup
    # (setup_backup), so match any /etc/cron.d/exsiem* file rather than the bare
    # name only — otherwise the backup cron survives and fails nightly once its
    # script is gone.
    for cronfile in /etc/cron.d/exsiem /etc/cron.d/exsiem-*; do
        if [[ -f "$cronfile" ]]; then
            rm -f "$cronfile"
            print_info "Removed $cronfile"
        fi
    done

    # ── Hourly logrotate driver installed by setup_log_rotation ───────────────────
    # The installer creates /etc/cron.hourly/exsiem-logrotate plus its state file
    # /var/lib/logrotate/exsiem.state. Remove both so it stops firing hourly.
    if [[ -f /etc/cron.hourly/exsiem-logrotate ]]; then
        rm -f /etc/cron.hourly/exsiem-logrotate
        print_info "Removed /etc/cron.hourly/exsiem-logrotate"
    fi
    if [[ -f /var/lib/logrotate/exsiem.state ]]; then
        rm -f /var/lib/logrotate/exsiem.state
        print_info "Removed /var/lib/logrotate/exsiem.state"
    fi

    # ── /etc/crontab inline entries added by legacy installers ────────────────────
    # An old installer appended e.g. "0 2 * * * exsiem /opt/exsiem/scripts/backup.sh".
    # Match ONLY lines that reference the install-dir PATH, as a fixed string with
    # a trailing slash (so /opt/exsiem doesn't also hit /opt/exsiem-backups). The
    # previous bare-"exsiem" regex could delete an operator's unrelated crontab
    # line that merely mentioned the word.
    local _crontab_marker="${INSTALL_DIR%/}/"
    if [[ -f /etc/crontab ]] && grep -qF "$_crontab_marker" /etc/crontab 2>/dev/null; then
        print_info "Removing ExSIEM entries from /etc/crontab..."
        if grep -vF "$_crontab_marker" /etc/crontab > /etc/crontab.exsiem-tmp; then
            cat /etc/crontab.exsiem-tmp > /etc/crontab
        fi
        rm -f /etc/crontab.exsiem-tmp
        print_success "ExSIEM entries removed from /etc/crontab"
    fi

    # ── /etc/cron.daily, /etc/cron.weekly ─────────────────────────────────────────
    for crondir in /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        if [[ -f "$crondir/exsiem" ]]; then
            rm -f "$crondir/exsiem"
            print_info "Removed $crondir/exsiem"
        fi
    done

    # ── systemd timers named 'exsiem*' ────────────────────────────────────────────
    # `systemctl list-timers` columns are: NEXT LEFT LAST PASSED UNIT ACTIVATES.
    # Pull the UNIT field by its '*.timer' suffix rather than $1 (which is the
    # NEXT timestamp), so we stop/disable/remove the actual unit name.
    while IFS= read -r timer; do
        [[ -z "$timer" ]] && continue
        systemctl stop    "$timer" 2>/dev/null
        systemctl disable "$timer" 2>/dev/null
        rm -f "/etc/systemd/system/$timer"
        print_info "Removed systemd timer: $timer"
    done < <(systemctl list-timers --all --no-legend 2>/dev/null \
                | awk '{for (i=1;i<=NF;i++) if ($i ~ /exsiem.*\.timer$/) print $i}')

    systemctl daemon-reload 2>/dev/null

    print_success "Scheduled tasks removed"
    log_message "SUCCESS" "Scheduled tasks removed"
}

# Remove firewall rules
remove_firewall_rules() {
    print_step "Removing firewall rules..."

    # ── UFW ────────────────────────────────────────────────────────────────────
    if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        print_info "Removing ExSIEM UFW rules..."

        # Only remove ExSIEM-SPECIFIC ports. DO NOT remove 80/443 as they may be
        # used by other services on this machine (other web apps, reverse proxies, etc.)
        # The syslog ports (5514) are ExSIEM-specific and safe to remove.
        local -a exsiem_only_rules=(
            "5514/udp"
            "5514/tcp"
        )
        for rule in "${exsiem_only_rules[@]}"; do
            if ufw status 2>/dev/null | grep -q "$rule"; then
                ufw delete allow "$rule" 2>/dev/null && \
                    print_info "Removed UFW rule: allow $rule"
            fi
        done

        # Remove port 5000 if it was opened (app internal port — ExSIEM specific)
        if ufw status numbered 2>/dev/null | grep -q "5000"; then
            ufw delete allow 5000/tcp 2>/dev/null
            print_info "Removed UFW rule: allow 5000/tcp"
        fi

        # The nginx application profile the installer opened — 'Nginx HTTP' for
        # a plaintext install, 'Nginx Full' for TLS — is recorded by install.sh
        # in /etc/exsiem/installer-ufw-rules. Close exactly what it recorded, and
        # only while no other nginx site on this host still needs the port:
        # remove_nginx_config has already unlinked ours, so anything left in
        # sites-enabled (besides the stock `default`) is someone else's and the
        # rule is shared. Without a record (an install older than the marker)
        # nothing is guessed and 80/443 are left, as before.
        local _marker="$UFW_RULES_MARKER" _rule _other_sites=""
        if [[ -f "$_marker" ]]; then
            local _site
            for _site in /etc/nginx/sites-enabled/*; do
                [[ -e "$_site" ]] || continue
                case "${_site##*/}" in exsiem|default) ;; *) _other_sites+="${_site##*/} " ;; esac
            done
            while IFS= read -r _rule; do
                case "$_rule" in
                    'Nginx HTTP'|'Nginx HTTPS'|'Nginx Full')
                        if [[ -n "${_other_sites// /}" ]]; then
                            print_info "Keeping UFW rule '$_rule': other nginx sites are still enabled (${_other_sites})"
                        elif ufw status 2>/dev/null | grep -q "$_rule"; then
                            ufw delete allow "$_rule" 2>/dev/null && print_info "Removed UFW rule: allow '$_rule' (opened by install.sh)"
                        fi
                        ;;
                    5044/tcp)
                        # The Beats port, opened only by `install.sh --enable-beats` and
                        # recorded here when it was. 5044 is also Logstash's, so without
                        # the record it is never guessed — the fixed list above stays
                        # 5514-only (EXSIEM-108-001).
                        if ufw status 2>/dev/null | grep -q "5044/tcp"; then
                            ufw delete allow 5044/tcp 2>/dev/null && print_info "Removed UFW rule: allow 5044/tcp (opened by install.sh --enable-beats)"
                        fi
                        ;;
                    'from '*' to any port '*' proto tcp')
                        # A database node's per-client rule (setup_database_node, one
                        # per Manager/Ingest address it was given). Closed with the database it served;
                        # under --keep-data the database stays reachable as it was.
                        # Only the exact shape the installer writes is replayed.
                        if [[ "$_rule" =~ ^from\ [0-9./]+\ to\ any\ port\ [0-9]+\ proto\ tcp$ ]]; then
                            if [[ "$KEEP_DATA" == true ]]; then
                                print_info "Keeping UFW rule 'allow $_rule' per --keep-data (the database it admits to is kept)"
                            else
                                local -a _words
                                read -ra _words <<< "$_rule"
                                ufw delete allow "${_words[@]}" >/dev/null 2>&1 && print_info "Removed UFW rule: allow $_rule (opened by install.sh for a database client)"
                            fi
                        fi
                        ;;
                esac
            done < "$_marker"
        else
            print_info "Ports 80/443 were NOT removed (no installer record of opening them; other services may use them)"
            print_info "To remove them manually: ufw delete allow 'Nginx Full'"
        fi

        print_success "UFW firewall rules removed"
    elif command -v ufw &>/dev/null; then
        print_info "UFW is installed but not active — no rules to remove"
    fi

    # ── fail2ban ────────────────────────────────────────────────────────────────
    if command -v fail2ban-client &>/dev/null; then
        # Remove ExSIEM-specific jail if present
        if [[ -f /etc/fail2ban/jail.d/exsiem.conf ]]; then
            rm -f /etc/fail2ban/jail.d/exsiem.conf
            print_info "Removed fail2ban jail: /etc/fail2ban/jail.d/exsiem.conf"
            systemctl reload fail2ban 2>/dev/null || true
        fi

        # If entries were added inline to jail.local, strip them out
        if [[ -f /etc/fail2ban/jail.local ]] && grep -q "exsiem\|$INSTALL_DIR" /etc/fail2ban/jail.local 2>/dev/null; then
            print_warning "ExSIEM entries found in /etc/fail2ban/jail.local — removing..."
            sed -i "/exsiem\|$(echo "$INSTALL_DIR" | sed 's/\//\\\//g')/d" /etc/fail2ban/jail.local
            systemctl reload fail2ban 2>/dev/null || true
            print_success "fail2ban jail entries removed"
        fi

        # Remove any ExSIEM filter definition
        if [[ -f /etc/fail2ban/filter.d/exsiem.conf ]]; then
            rm -f /etc/fail2ban/filter.d/exsiem.conf
            print_info "Removed fail2ban filter: /etc/fail2ban/filter.d/exsiem.conf"
        fi
    fi

    print_success "Firewall rules removed"
    log_message "SUCCESS" "Firewall rule removal completed"
}

# Remove dependencies (optional)
remove_dependencies() {
    if [[ "$REMOVE_DEPENDENCIES" == false ]]; then
        print_step "Keeping system dependencies as requested..."
        return 0
    fi
    
    print_step "Removing system dependencies..."
    print_warning "This will remove Node.js, PostgreSQL, Docker, and other dependencies"
    
    if [[ "$INTERACTIVE" == true ]]; then
        read -p "Are you sure? This may affect other applications (y/N): " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            print_info "Dependency removal skipped"
            return 0
        fi
    fi
    
    # Remove the apt-managed system Node.js — gated exactly like PostgreSQL /
    # Docker / Nginx below, since `apt remove nodejs npm` is system-wide and can
    # break other Node apps on a shared host. Previously this ran unconditionally,
    # so `--remove-deps --no-interactive` (without --force) nuked system Node even
    # though it deliberately spared the other shared services in that same run.
    local _do_remove_node=false
    if [[ "$INTERACTIVE" == true ]]; then
        read -p "Remove system Node.js? This may affect other Node apps (y/N): " -n 1 -r
        echo
        [[ $REPLY =~ ^[Yy]$ ]] && _do_remove_node=true
    elif [[ "$FORCE_REMOVE" == true ]]; then
        _do_remove_node=true
    fi
    if [[ "$_do_remove_node" == true ]]; then
        print_info "Removing Node.js..."
        apt remove -y nodejs npm 2>/dev/null || true
    else
        print_info "System Node.js removal skipped (not forced/confirmed)"
    fi

    # ExSIEM-specific footprint below is always cleaned up: these paths were
    # placed by install.sh for ExSIEM's own use, so removing them can't affect
    # an unrelated system Node.
    # Remove the manually-installed Node.js directories (all versions the
    # installer may have placed in /opt/)
    for _node_dir in /opt/node22 /opt/node20 /opt/node18 /opt/nodejs; do
        if [[ -d "$_node_dir" ]]; then
            rm -rf "$_node_dir"
            print_info "Removed $_node_dir"
        fi
    done

    # Remove /usr/local/bin symlinks created by the installer for sudo secure_path
    for _sym in node npm npx; do
        local _link="/usr/local/bin/${_sym}"
        if [[ -L "$_link" ]]; then
            rm -f "$_link"
            print_info "Removed symlink $_link"
        fi
    done

    # Remove NodeSource repository (current and legacy paths). install.sh
    # writes the keyring to /etc/apt/keyrings/nodesource.gpg; the
    # /usr/share/keyrings paths cover older installer versions.
    rm -f /etc/apt/sources.list.d/nodesource.list \
          /etc/apt/sources.list.d/nodesource*.list \
          /etc/apt/keyrings/nodesource.gpg \
          /usr/share/keyrings/nodesource.gpg \
          /usr/share/keyrings/nodesource-archive-keyring.gpg 2>/dev/null || true

    # Remove the TimescaleDB repository added by install.sh. Leaving it behind
    # broke the NEXT install: once its signing key rotated or the keyring was
    # gone, the very first `apt-get update` of a re-install failed with
    # NO_PUBKEY and aborted before any package could be installed.
    rm -f /etc/apt/sources.list.d/timescaledb.list \
          /etc/apt/keyrings/timescaledb.gpg 2>/dev/null || true
    
    # Remove PostgreSQL (carefully)
    if command -v psql &>/dev/null; then
        print_warning "PostgreSQL removal requested"
        print_warning "This will remove ALL PostgreSQL databases and users"

        if [[ "$INTERACTIVE" == true ]]; then
            read -p "Remove PostgreSQL? (y/N): " -n 1 -r
            echo
            if [[ ! $REPLY =~ ^[Yy]$ ]]; then
                print_info "PostgreSQL removal skipped"
            else
                _do_remove_pg=true
            fi
        elif [[ "$FORCE_REMOVE" == true ]]; then
            _do_remove_pg=true
        fi

        if [[ "${_do_remove_pg:-false}" == true ]]; then
            # Detect all installed version-specific packages (e.g. postgresql-14, postgresql-16)
            local _pg_pkgs
            _pg_pkgs=$(dpkg -l 'postgresql-[0-9]*' 2>/dev/null | awk '/^ii/{print $2}' | tr '\n' ' ')
            # shellcheck disable=SC2086  # word split is intentional
            apt remove -y $_pg_pkgs postgresql postgresql-contrib postgresql-client \
                2>/dev/null || true
            apt autoremove -y 2>/dev/null || true
            print_info "PostgreSQL removed (versions: ${_pg_pkgs:-generic})"
        fi
    fi
    
    # Remove Docker (carefully)
    if command -v docker &>/dev/null; then
        print_warning "Docker removal requested"
        
        if [[ "$INTERACTIVE" == true ]]; then
            read -p "Remove Docker? This may affect other containers (y/N): " -n 1 -r
            echo
            if [[ $REPLY =~ ^[Yy]$ ]]; then
                systemctl stop docker 2>/dev/null || true
                apt remove -y docker docker-engine docker.io containerd runc 2>/dev/null || true
                print_info "Docker removed"
            fi
        elif [[ "$FORCE_REMOVE" == true ]]; then
            systemctl stop docker 2>/dev/null || true
            apt remove -y docker docker-engine docker.io containerd runc 2>/dev/null || true
            print_info "Docker removed (forced)"
        fi
    fi
    
    # Remove Nginx (carefully)
    if command -v nginx &>/dev/null; then
        print_warning "Nginx removal requested"
        
        if [[ "$INTERACTIVE" == true ]]; then
            read -p "Remove Nginx? This may affect other websites (y/N): " -n 1 -r
            echo
            if [[ $REPLY =~ ^[Yy]$ ]]; then
                systemctl stop nginx 2>/dev/null || true
                apt remove -y nginx nginx-common 2>/dev/null || true
                print_info "Nginx removed"
            fi
        elif [[ "$FORCE_REMOVE" == true ]]; then
            systemctl stop nginx 2>/dev/null || true
            apt remove -y nginx nginx-common 2>/dev/null || true
            print_info "Nginx removed (forced)"
        fi
    fi
    
    # Clean up packages
    apt autoremove -y 2>/dev/null || true
    apt autoclean 2>/dev/null || true
    
    log_message "SUCCESS" "Dependencies removal completed"
}

# Remove backup files
remove_backups() {
    if [[ "$KEEP_BACKUPS" == true ]]; then
        print_step "Keeping backup files as requested..."
        log_message "INFO" "Backups preserved"
        return 0
    fi
    
    print_step "Removing backup files..."
    
    if [[ -d "$BACKUP_DIR" ]]; then
        print_warning "This will permanently delete all ExSIEM backups"
        
        if [[ "$INTERACTIVE" == true ]]; then
            read -p "Delete all backup files? (y/N): " -n 1 -r
            echo
            if [[ $REPLY =~ ^[Yy]$ ]]; then
                rm -rf "$BACKUP_DIR"
                print_success "Backup files removed"
            else
                print_info "Backup files preserved"
            fi
        else
            # Non-interactive (--no-interactive or --force): --remove-backups
            # was passed explicitly (KEEP_BACKUPS is false here), so honour it.
            # Previously only --force removed them, so --remove-backups
            # --no-interactive silently left backups behind.
            rm -rf "$BACKUP_DIR"
            print_success "Backup files removed"
        fi
    else
        print_info "No backup directory found"
    fi
    
    log_message "SUCCESS" "Backup removal completed"
}

# Verify complete removal
verify_removal() {
    print_step "Verifying complete removal..."

    local issues=0

    # Helper: run_check_r "label" <test_command>  — prints PASS/FAIL row
    check_removed() {
        local label="$1"; shift
        if eval "$*" >/dev/null 2>&1; then
            printf "  ${RED}[FAIL]${NC}  %-45s (still present)\n" "$label"
            log_message "WARNING" "Still present: $label"
            ((issues++))
        else
            printf "  ${GREEN}[PASS]${NC}  %-45s\n" "$label"
        fi
    }

    echo ""
    echo -e "${CYAN}  Checking removal status...${NC}"
    echo ""

    # ── Application directory ────────────────────────────────────────────────────────────
    check_removed "Install dir ($INSTALL_DIR)" "test -d '$INSTALL_DIR'"

    # ── systemd service files ───────────────────────────────────────────────────────────
    check_removed "systemd service file" "test -f /etc/systemd/system/exsiem.service"
    check_removed "systemd service active" "systemctl is-active --quiet exsiem 2>/dev/null"

    # ── Nginx configuration ───────────────────────────────────────────────────────────────
    check_removed "Nginx site config" \
        "test -f /etc/nginx/sites-available/exsiem -o -f /etc/nginx/sites-enabled/exsiem"

    # ── Service user ────────────────────────────────────────────────────────────────────
    check_removed "Service user ($SERVICE_USER)" "id '$SERVICE_USER' 2>/dev/null"

    # ── Database (only if we were supposed to remove it, and it wasn't a
    #    protected name we deliberately refused to drop) ──────────────────────
    if [[ "$KEEP_DATA" == false ]] && command -v psql &>/dev/null && ! _is_protected_db_name "$DB_NAME"; then
        check_removed "PostgreSQL database ($DB_NAME)" \
            "sudo -u postgres psql -lqt 2>/dev/null | cut -d'|' -f1 | grep -Fqw '$DB_NAME'"
    fi

    # ── Cron entries ──────────────────────────────────────────────────────────────────
    # Check for the install-dir path (what we actually remove), not a bare
    # "exsiem" match — otherwise an operator's own unrelated crontab line would
    # be reported as a leftover we failed to remove.
    check_removed "Cron entries in /etc/crontab" \
        "grep -qF '${INSTALL_DIR%/}/' /etc/crontab 2>/dev/null"
    check_removed "Cron files /etc/cron.d/exsiem*" \
        "ls /etc/cron.d/exsiem /etc/cron.d/exsiem-* 2>/dev/null | grep -q ."
    check_removed "Hourly logrotate cron" "test -f /etc/cron.hourly/exsiem-logrotate"

    # ── PM2 resurrection ─────────────────────────────────────────────────────
    # Older installs ran under PM2; its boot unit resurrects the app on reboot.
    check_removed "PM2 startup unit" \
        "test -f /etc/systemd/system/pm2-root.service -o -f /etc/systemd/system/pm2-${SERVICE_USER}.service"

    # ── Installer-managed config / data dirs ────────────────────────────────────────
    check_removed "Config dir (/etc/exsiem)" "test -d /etc/exsiem"
    if [[ "$KEEP_DATA" == false ]]; then
        check_removed "Cold-tier data (/var/lib/exsiem)" "test -d /var/lib/exsiem"
    fi
    check_removed "Helper bin (exsiem-rollback)" "test -f /usr/local/bin/exsiem-rollback"
    check_removed "nginx access log (exsiem.access.log)" "ls /var/log/nginx/exsiem.access.log* 2>/dev/null | grep -q ."
    if [[ "$KEEP_DATA" == false ]]; then
        check_removed "PostgreSQL drop-in (exsiem-resilience.conf)" \
            "test -f /etc/systemd/system/postgresql@.service.d/exsiem-resilience.conf"
    fi

    # ── Processes ───────────────────────────────────────────────────────────────────────
    # Only check for processes that have the install directory in their cmdline.
    # This avoids false positives from journald, cron logs, or the uninstaller itself.
    check_removed "Running processes from $INSTALL_DIR" \
        "pgrep -Ef 'node[[:space:]].*${INSTALL_DIR}/dist|tsx[[:space:]].*${INSTALL_DIR}' >/dev/null 2>&1"

    # ── Log directory ─────────────────────────────────────────────────────────────────
    check_removed "Application log dir (/var/log/exsiem)" "test -d /var/log/exsiem"

    # ── Compose resources found by label ─────────────────────────────────────────
    if _docker_ready; then
        check_removed "Docker containers (ExSIEM Compose project)" \
            "_compose_objects container | while IFS=\$'\\t' read -r i n p w c m; do is_exsiem_compose_project \"\$p\" \"\$w\" \"\$c\" \"\$m\" && exit 0; done; exit 1"
        if [[ "$KEEP_DATA" == false ]]; then
            check_removed "Docker volumes (ExSIEM Compose project)" \
                "_compose_objects volume | while IFS=\$'\\t' read -r i n p w c m; do is_exsiem_compose_project \"\$p\" \"\$w\" \"\$c\" \"\$m\" && exit 0; done; exit 1"
        fi
    fi

    echo ""
    if [[ $issues -eq 0 ]]; then
        print_success "All components verified removed — clean uninstall confirmed"
        log_message "SUCCESS" "Complete removal verified"
    else
        print_warning "$issues component(s) were not fully removed (see above)"
        print_info "Uninstall log: $UNINSTALL_LOG"
        log_message "WARNING" "Incomplete removal: $issues item(s) still present"
    fi
}

# Display completion summary
display_uninstall_completion() {
    local END_TIME DURATION dur_min dur_sec
    END_TIME=$(date +%s)
    DURATION=$((END_TIME - START_TIME))
    dur_min=$((DURATION / 60))
    dur_sec=$((DURATION % 60))

    echo ""
    echo -e "${GREEN}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║                                                              ║"
    echo "║             ExSIEM Uninstallation Complete                  ║"
    echo "║                                                              ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"

    # ── What was removed ───────────────────────────────────────────────────────────────
    echo -e "${CYAN}┌───────────────────────────────────────────────────────────────┐${NC}"
    echo -e "${CYAN}│                    Removal Summary                          │${NC}"
    echo -e "${CYAN}├───────────────────────────────────────────────────────────────┤${NC}"
    printf "${CYAN}│${NC}  %-28s %-30s ${CYAN}│${NC}\n" "Install directory:"   "${GREEN}removed${NC}"
    printf "${CYAN}│${NC}  %-28s %-30s ${CYAN}│${NC}\n" "systemd service:"     "${GREEN}stopped + removed${NC}"
    printf "${CYAN}│${NC}  %-28s %-30s ${CYAN}│${NC}\n" "Nginx site config:"   "${GREEN}removed${NC}"
    printf "${CYAN}│${NC}  %-28s %-30s ${CYAN}│${NC}\n" "Cron jobs:"           "${GREEN}removed${NC}"
    printf "${CYAN}│${NC}  %-28s %-30s ${CYAN}│${NC}\n" "UFW firewall rules:"  "${GREEN}removed${NC}"
    printf "${CYAN}│${NC}  %-28s %-30s ${CYAN}│${NC}\n" "Service user:"        "${GREEN}removed${NC}"
    local db_status deps_status backup_status
    db_status=$(  [[ "$KEEP_DATA"          == true ]] && echo "${YELLOW}preserved${NC}" || echo "${GREEN}removed${NC}")
    backup_status=$([[ "$KEEP_BACKUPS"     == true ]] && echo "${YELLOW}preserved${NC}" || echo "${GREEN}removed${NC}")
    deps_status=$(  [[ "$REMOVE_DEPENDENCIES" == true ]] && echo "${GREEN}removed${NC}" || echo "${YELLOW}preserved${NC}")
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "Database:"            "$db_status"
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "Backups:"             "$backup_status"
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "System dependencies:" "$deps_status"
    printf "${CYAN}│${NC}  %-28s ${GREEN}%-30s${NC} ${CYAN}│${NC}\n" "Duration:"            "${dur_min}m ${dur_sec}s"
    echo -e "${CYAN}└───────────────────────────────────────────────────────────────┘${NC}"

    echo ""

    # ── Preserved data info ───────────────────────────────────────────────────────────────
    if [[ "$KEEP_BACKUPS" == true ]] && [[ -d "$BACKUP_DIR" ]]; then
        echo -e "${CYAN}┌───────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${CYAN}│                    Preserved Backups                        │${NC}"
        echo -e "${CYAN}├───────────────────────────────────────────────────────────────┤${NC}"
        printf "${CYAN}│${NC}  %-28s %-30s ${CYAN}│${NC}\n" "Location:" "$BACKUP_DIR"
        printf "${CYAN}│${NC}  %-28s %-30s ${CYAN}│${NC}\n" "Items:" "$(ls -1 "$BACKUP_DIR" 2>/dev/null | wc -l)"
        echo -e "${CYAN}└───────────────────────────────────────────────────────────────┘${NC}"
        echo ""
    fi

    if [[ -n "$FINAL_BACKUP_DIR" && -d "$FINAL_BACKUP_DIR" ]]; then
        echo -e "  Final backup (database dump, .env and its keys, configuration): ${CYAN}$FINAL_BACKUP_DIR${NC}"
        echo -e "  It is root-only; keep it with the data — without its .env the kept database's encrypted fields cannot be read."
        echo ""
    fi

    if [[ ${#PRESERVED_DOCKER_VOLUMES[@]} -gt 0 ]]; then
        echo -e "${YELLOW}  Docker volumes preserved (--keep-data):${NC}"
        local _v
        for _v in "${PRESERVED_DOCKER_VOLUMES[@]}"; do echo "    $_v"; done
        echo -e "  To delete them later:  ${CYAN}docker volume rm ${PRESERVED_DOCKER_VOLUMES[*]}${NC}"
        echo ""
    fi
    if [[ ${#SKIPPED_DOCKER_VOLUMES[@]} -gt 0 ]]; then
        echo -e "${YELLOW}  Docker volumes NOT removed (name match only, or still in use):${NC}"
        local _v
        for _v in "${SKIPPED_DOCKER_VOLUMES[@]}"; do echo "    $_v"; done
        echo -e "  Check what they hold, then:  ${CYAN}docker volume rm <name>${NC}"
        echo ""
    fi

    if [[ "$KEEP_DATA" == true ]]; then
        echo -e "${YELLOW}  PostgreSQL database '$DB_NAME' and user '$DB_USER' were preserved.${NC}"
        echo -e "  To drop them manually:"
        echo -e "    ${CYAN}sudo -u postgres dropdb $DB_NAME${NC}"
        echo -e "    ${CYAN}sudo -u postgres dropuser $DB_USER${NC}"
        echo ""
    fi

    # ── Post-uninstall checklist ────────────────────────────────────────────────────────────
    if [[ "$REMOVE_DEPENDENCIES" == false ]]; then
        echo -e "${CYAN}┌───────────────────────────────────────────────────────────────┐${NC}"
        echo -e "${CYAN}│               Post-Uninstall Checklist                      │${NC}"
        echo -e "${CYAN}└───────────────────────────────────────────────────────────────┘${NC}"
        echo ""
        echo "  System packages (Node.js, PostgreSQL, Docker, Nginx) were kept."
        echo "  To remove them as well:"
        echo -e "    ${CYAN}sudo bash $(basename "$0") --remove-deps${NC}"
        echo ""
        echo "  If any SSL certificates remain:"
        echo -e "    ${CYAN}sudo certbot certificates${NC}"
        echo -e "    ${CYAN}sudo certbot delete --cert-name <domain>${NC}"
        echo ""
    fi

    # ── Log file ───────────────────────────────────────────────────────────────────────
    echo -e "  Uninstall log: ${CYAN}$UNINSTALL_LOG${NC}"
    echo ""
    echo -e "${GREEN}ExSIEM has been removed from this system.${NC}"
    echo ""
}

# Main uninstall function
main() {
    # Check for help flag before doing anything else (allows --help without root)
    for arg in "$@"; do
        if [[ "$arg" == "-h" || "$arg" == "--help" ]]; then
            usage
            exit 0
        fi
    done
    
    check_root

    setup_uninstall_logging

    print_banner
    log_message "INIT" "ExSIEM uninstaller started with PID $$"

    parse_uninstall_args "$@"

    # Validate the service-user name before it reaches sed/pkill/userdel. Same
    # rule the installer enforces (create_system_user). Without this, a bad
    # --service-user or EXSIEM_SERVICE_USER — empty, or something like '.*' —
    # turns the limits.conf cleanup `sed "/^${SERVICE_USER} /d"` into
    # `sed "/^.* /d"`, deleting every spaced line in /etc/security/limits.conf.
    if ! [[ "$SERVICE_USER" =~ ^[a-z_][a-z0-9_-]*$ ]]; then
        print_error "Invalid service user '${SERVICE_USER}': use lowercase letters, digits, _ or - (start with a letter or _)"
        exit 1
    fi

    detect_installed_config
    confirm_uninstall
    
    log_message "INIT" "Starting uninstallation process"
    
    # Execute uninstall steps
    create_final_backup
    stop_services
    remove_systemd_service
    remove_nginx_config
    remove_ssl_certificates
    remove_scheduled_tasks
    remove_firewall_rules
    remove_application
    remove_system_user
    remove_database
    remove_postgres_config
    remove_logs
    remove_dependencies
    remove_backups
    
    # Verify and complete
    verify_removal
    
    # Calculate uninstall time
    END_TIME=$(date +%s)
    UNINSTALL_DURATION=$((END_TIME - START_TIME))
    
    log_message "COMPLETE" "Uninstallation completed in ${UNINSTALL_DURATION} seconds"
    
    display_uninstall_completion

    # Deferred log directory cleanup (after all logging is done)
    if [[ -n "${CLEANUP_LOG_DIR:-}" ]] && [[ -d "$CLEANUP_LOG_DIR" ]]; then
        rm -rf "$CLEANUP_LOG_DIR"
    fi
}

# Run main only when executed directly — `source uninstall.sh` loads the
# functions (e.g. is_safe_install_dir) for unit testing without uninstalling.
if [[ "${BASH_SOURCE[0]:-$0}" == "${0}" ]]; then
    main "$@"
fi
