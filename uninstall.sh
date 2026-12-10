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
# What install.sh's install_nodejs created for ExSIEM (an extracted /opt/node22,
# /usr/local/bin links). Read into NODE_ARTIFACTS before anything is removed,
# because remove_application deletes /etc/exsiem before remove_dependencies.
NODE_ARTIFACTS_MARKER="${EXSIEM_NODE_ARTIFACTS_MARKER:-/etc/exsiem/installer-node-artifacts}"
NODE_ARTIFACTS=()
# Where install.sh and scripts/pg-tune.sh find PostgreSQL's configuration (the
# same override install.sh's tests use).
PG_CONF_ROOT="${EXSIEM_PG_CONF_DIR:-/etc/postgresql}"
START_TIME=$(date +%s)
CLEANUP_LOG_DIR=""
# Steps that could not do what they were asked (a refused path, a failed key
# backup, a rule that would not close). verify_removal adds what it still finds;
# main exits non-zero when either is non-zero, so an incomplete uninstall is
# never reported as success (INS-27).
UNINSTALL_ACTION_FAILURES=0
FINAL_DB_DUMP_FAILED=false   # set when the final backup could not dump the database; it is then not dropped
VERIFY_ISSUES=0
FIREWALL_CLEANUP_OK=true

# Red Hat Enterprise Linux, Rocky Linux and AlmaLinux (install.sh's "rhel"
# family): dnf, firewalld, SELinux, nginx's conf.d and a PostgreSQL whose
# configuration lives in its data directory. Read the same way install.sh reads
# it — parsed, never sourced.
_is_rhel() {
    local f="${EXSIEM_OS_RELEASE_FILE:-/etc/os-release}" id
    [[ -r "$f" ]] || return 1
    id=$(sed -n 's/^ID=//p' "$f" | head -n1 | tr -d '"'"'")
    case "$id" in rhel|rocky|almalinux) return 0 ;; *) return 1 ;; esac
}
# What install.sh added to firewalld, and the SELinux boolean it turned on.
FIREWALLD_RULES_MARKER="${EXSIEM_FIREWALLD_RULES_MARKER:-/etc/exsiem/installer-firewalld-rules}"
SELINUX_BOOLS_MARKER="${EXSIEM_SELINUX_BOOLS_MARKER:-/etc/exsiem/installer-selinux-booleans}"
PG_DATA_RHEL="${EXSIEM_PG_DATA_DIR:-/var/lib/pgsql/data}"
NGINX_CONFD_LINK="${EXSIEM_NGINX_CONFD_LINK:-/etc/nginx/conf.d/exsiem.conf}"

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

EXIT STATUS:
    0  everything was removed and verified
    1  refused or aborted before removing anything (bad option, unsafe --dir,
       or --keep-data without a verified backup of .env and its key files)
    2  ran, but something is still present or a step was refused — see the
       FAIL rows and warnings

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

# Auto-detect installation settings from the installed .env file.
# An application node's .env carries DATABASE_URL; a DATABASE node's .env
# (install.sh setup_database_node) carries DB_NAME / DB_USER and no URL, so
# reading only DATABASE_URL made a custom-named database node's uninstall fall
# back to exsiem_db / exsiem_user (INS-32). Both forms are read, each value is
# validated as a plain identifier, and an explicit --db-name/--db-user wins.
_env_value() {  # $1 = file, $2 = key → last value, surrounding quotes stripped
    local v
    v=$(grep -E "^$2=" "$1" 2>/dev/null | tail -1 | cut -d= -f2-)
    v="${v%\"}"; v="${v#\"}"; v="${v%\'}"; v="${v#\'}"
    printf '%s' "$v"
}
_valid_pg_ident() { [[ "$1" =~ ^[A-Za-z_][A-Za-z0-9_$-]{0,62}$ ]]; }
DETECTED_DATABASE_URL=""
detect_installed_config() {
    local env_file="${INSTALL_DIR}/.env"
    [[ -f "$env_file" ]] || return 0
    local db_url detected_user="" detected_db=""
    db_url=$(_env_value "$env_file" DATABASE_URL)
    if [[ -n "$db_url" ]]; then
        DETECTED_DATABASE_URL="$db_url"
        # postgresql://user[:password]@host[:port]/dbname[?params]
        _parse_pg_url "$db_url"
        detected_user="$PGURL_USER"; detected_db="$PGURL_DB"
    else
        detected_user=$(_env_value "$env_file" DB_USER)
        detected_db=$(_env_value "$env_file" DB_NAME)
    fi
    if [[ -n "$detected_user" ]] && ! _valid_pg_ident "$detected_user"; then
        print_warning "Ignoring database user '$detected_user' from $env_file: not a plain identifier"; detected_user=""
    fi
    if [[ -n "$detected_db" ]] && ! _valid_pg_ident "$detected_db"; then
        print_warning "Ignoring database name '$detected_db' from $env_file: not a plain identifier"; detected_db=""
    fi
    # Explicit operator choice (env/flag) wins over auto-detection.
    [[ -n "$detected_user" && "$DB_USER_EXPLICIT" != true ]] && DB_USER="$detected_user"
    [[ -n "$detected_db"   && "$DB_NAME_EXPLICIT" != true ]] && DB_NAME="$detected_db"
    if [[ -n "$detected_user$detected_db" ]]; then
        print_info "Detected from .env: DB_USER=$DB_USER  DB_NAME=$DB_NAME"
    fi
}

# Split a PostgreSQL URL into PGURL_USER / PGURL_PASS / PGURL_HOST / PGURL_PORT /
# PGURL_DB (percent-decoded). Used so the final dump reaches the database the
# install actually uses — its host and port — instead of localhost:5432 (INS-19).
_pct_decode() { local s="${1//\\/\\\\}"; printf '%b' "${s//%/\\x}"; }
_parse_pg_url() {
    local u="$1" auth rest hostport
    PGURL_USER=""; PGURL_PASS=""; PGURL_HOST=""; PGURL_PORT=""; PGURL_DB=""
    u="${u#postgresql://}"; u="${u#postgres://}"
    if [[ "$u" == *@* ]]; then auth="${u%@*}"; rest="${u##*@}"; else auth=""; rest="$u"; fi
    if [[ "$auth" == *:* ]]; then PGURL_USER="${auth%%:*}"; PGURL_PASS="${auth#*:}"; else PGURL_USER="$auth"; fi
    hostport="${rest%%/*}"
    [[ "$rest" == */* ]] && PGURL_DB="${rest#*/}"
    PGURL_DB="${PGURL_DB%%\?*}"
    if [[ "$hostport" == \[*\]* ]]; then
        PGURL_HOST="${hostport%%]*}"; PGURL_HOST="${PGURL_HOST#[}"
        [[ "$hostport" == *\]:* ]] && PGURL_PORT="${hostport##*]:}"
    elif [[ "$hostport" == *:* ]]; then
        PGURL_HOST="${hostport%%:*}"; PGURL_PORT="${hostport##*:}"
    else
        PGURL_HOST="$hostport"
    fi
    PGURL_USER=$(_pct_decode "$PGURL_USER"); PGURL_PASS=$(_pct_decode "$PGURL_PASS")
    PGURL_DB=$(_pct_decode "$PGURL_DB")
    [[ "$PGURL_PORT" =~ ^[0-9]+$ ]] || PGURL_PORT=""
}

load_node_artifacts() {
    NODE_ARTIFACTS=()
    [[ -f "$NODE_ARTIFACTS_MARKER" && ! -L "$NODE_ARTIFACTS_MARKER" ]] || return 0
    local line
    while IFS= read -r line; do
        [[ "$line" =~ ^(dir|link)\ /[^[:space:]]+(\ /[^[:space:]]+)?$ ]] && NODE_ARTIFACTS+=("$line")
    done < "$NODE_ARTIFACTS_MARKER"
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
            --dir|--service-user|--db-name|--db-user)
                # Every valued option needs a non-empty value that is not the
                # next option. Without this check `--db-name` as the last
                # argument made `shift 2` fail (set +e) and leave the argument
                # in place, so the loop never ended (INS-28).
                if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
                    print_error "$1 requires a non-empty value"
                    usage
                    exit 1
                fi
                case "$1" in
                    --dir)          INSTALL_DIR="$2" ;;
                    --service-user) SERVICE_USER="$2" ;;
                    --db-name)      DB_NAME="$2"; DB_NAME_EXPLICIT=true ;;
                    --db-user)      DB_USER="$2"; DB_USER_EXPLICIT=true ;;
                esac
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

# Key material the kept data depends on: every absolute file path a *_KEY_FILE /
# *_KEYRING_FILE / *_KEY_RING(_FILE) / *_CA_FILE / *_CERT_FILE / *_KEY_PATH /
# *_CERT_PATH setting in .env names, the documented cold-tier key, and the
# cluster PKI directory. One per line.
_referenced_key_paths() {
    local env_file="$1" line v
    printf '%s\n' /etc/exsiem/cold-master.key /etc/exsiem/cluster-tls
    [[ -f "$env_file" ]] || return 0
    while IFS= read -r line; do
        v="${line#*=}"; v="${v%\"}"; v="${v#\"}"; v="${v%\'}"; v="${v#\'}"
        [[ "$v" == /* ]] && printf '%s\n' "$v"
    done < <(grep -E '^[A-Z0-9_]*(KEY_FILE|KEYRING_FILE|KEY_RING_FILE|KEY_RING|CA_FILE|CERT_FILE|KEY_PATH|CERT_PATH)=' "$env_file" 2>/dev/null)
    return 0
}

# Dump the database the install uses: host, port, user and password from its
# DATABASE_URL (INS-19 — `-h localhost` with no port dumped the wrong server, or
# nothing, for a non-default port or a remote database). The password reaches
# pg_dump through the environment, never argv. Falls back to the local postgres
# superuser only for a local database.
_final_db_dump() {  # $1 = output file
    local out="$1"
    PGURL_HOST=""; PGURL_PORT=""
    if [[ -n "$DETECTED_DATABASE_URL" ]]; then
        _parse_pg_url "$DETECTED_DATABASE_URL"
        if PGHOST="${PGURL_HOST:-localhost}" PGPORT="${PGURL_PORT:-5432}" PGUSER="${PGURL_USER:-$DB_USER}" \
           PGPASSWORD="$PGURL_PASS" PGDATABASE="${PGURL_DB:-$DB_NAME}" PGCONNECT_TIMEOUT=15 \
           pg_dump --no-password > "$out" 2>/dev/null && [[ -s "$out" ]]; then
            return 0
        fi
        case "${PGURL_HOST:-localhost}" in localhost|127.0.0.1|::1|/*) ;; *) return 1 ;; esac
    fi
    local pgpass_file="${INSTALL_DIR}/.pgpass"
    if [[ -f "$pgpass_file" ]] && PGPASSFILE="$pgpass_file" pg_dump --no-password \
            -U "$DB_USER" -h localhost -p "${PGURL_PORT:-5432}" "$DB_NAME" > "$out" 2>/dev/null && [[ -s "$out" ]]; then
        return 0
    fi
    # The redirect is performed by this (root) shell into the root-only backup
    # dir, not by the dropped-privilege pg_dump — intentional.
    # shellcheck disable=SC2024
    sudo -u postgres pg_dump -p "${PGURL_PORT:-5432}" "$DB_NAME" > "$out" 2>/dev/null && [[ -s "$out" ]]
}

# Under --keep-data the final backup is not optional (INS-25). The database
# and cold tier stay; the .env and key files that decrypt them live in
# $INSTALL_DIR and /etc/exsiem, which this uninstall deletes. If they cannot be
# copied — and verified — the uninstall stops here, before anything is removed.
_final_backup_abort() {
    print_error "$1"
    print_error "Nothing has been removed. Back up ${INSTALL_DIR}/.env and the key files it references yourself, or fix the problem, then re-run."
    log_message "ERROR" "Final backup failed under --keep-data — uninstall aborted before any removal"
    exit 1
}

# True only when it is KNOWN that there is no local database to dump: the
# server answers, and no database of this installation's name is in it. A
# remote database, a DATABASE_URL naming a different database, or a server that
# does not answer are all "not known" — the dump is attempted as before.
_no_local_database_to_dump() {
    if [[ -n "$DETECTED_DATABASE_URL" ]]; then
        _parse_pg_url "$DETECTED_DATABASE_URL"
        case "${PGURL_HOST:-localhost}" in localhost|127.0.0.1|::1|/*) ;; *) return 1 ;; esac
        [[ -z "${PGURL_DB:-}" || "$PGURL_DB" == "$DB_NAME" ]] || return 1
    fi
    command -v psql &>/dev/null || return 1
    sudo -u postgres psql -lqt >/dev/null 2>&1 || return 1
    ! _still_database "$DB_NAME"
}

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
            if [[ "$KEEP_DATA" == true ]]; then
                _final_backup_abort "No safe place for the final backup, and --keep-data keeps data only its keys can read."
            fi
            print_error "No safe place for the final backup — skipping it. Back up ${DB_NAME} and ${INSTALL_DIR}/.env yourself before continuing."
            UNINSTALL_ACTION_FAILURES=$((UNINSTALL_ACTION_FAILURES + 1))
            return 0
        fi
        FINAL_BACKUP_DIR="$final_backup_dir"
        local backup_errors=0

        # Backup application files. Errors are reported, not swallowed.
        if [[ -d "$INSTALL_DIR" ]]; then
            print_info "Backing up application files..."
            if ! tar -czf "$final_backup_dir/application-files.tar.gz" \
                    --exclude=node_modules \
                    --exclude=.git \
                    -C "$INSTALL_DIR" . 2>>"$UNINSTALL_LOG"; then
                print_warning "Application-file archive failed (details in $UNINSTALL_LOG)"
                backup_errors=$((backup_errors + 1))
            fi
        fi

        # Backup database (for --keep-data it also stays in place).
        if command -v pg_dump &>/dev/null; then
            if _no_local_database_to_dump; then
                # Nothing to dump is not a failed dump. On a host with PostgreSQL
                # but no ExSIEM database (already removed, or never installed)
                # this used to count as a backup error and end the run with
                # "NOT completely removed", exit 2.
                print_info "No database named ${DB_NAME} on this host — nothing to back up"
            else
            print_info "Backing up database..."
            if _final_db_dump "$final_backup_dir/database.sql"; then
                print_success "Database backup created"
            else
                rm -f "$final_backup_dir/database.sql"
                if [[ "$KEEP_DATA" == true ]]; then
                    print_warning "Database dump failed — the database itself is kept (--keep-data)"
                else
                    # The dump is the only copy this uninstall makes of every
                    # stored event. It used to say "continuing anyway" and then
                    # drop the database. It is kept instead (remove_database).
                    FINAL_DB_DUMP_FAILED=true
                    print_warning "Database backup failed — the database will NOT be dropped (it would be the only copy)"
                    backup_errors=$((backup_errors + 1))
                fi
            fi
            fi
        fi

        # Backup configuration files
        print_info "Backing up configuration files..."
        mkdir -p "$final_backup_dir/config" "$final_backup_dir/keys"

        cp /etc/nginx/sites-available/exsiem "$final_backup_dir/config/" 2>/dev/null || true
        cp /etc/systemd/system/exsiem.service "$final_backup_dir/config/" 2>/dev/null || true
        # .env carries FIELD_ENCRYPTION_KEY and the inline cold-tier key: it is
        # mandatory under --keep-data, and the copy is compared byte for byte.
        if [[ -f "$INSTALL_DIR/.env" ]]; then
            if cp -p -- "$INSTALL_DIR/.env" "$final_backup_dir/config/.env" 2>>"$UNINSTALL_LOG" \
                    && cmp -s -- "$INSTALL_DIR/.env" "$final_backup_dir/config/.env"; then
                :
            elif [[ "$KEEP_DATA" == true ]]; then
                _final_backup_abort "Could not copy and verify ${INSTALL_DIR}/.env into $final_backup_dir"
            else
                print_warning "Could not copy ${INSTALL_DIR}/.env into the final backup"
                backup_errors=$((backup_errors + 1))
            fi
        elif [[ "$KEEP_DATA" == true && -d "$INSTALL_DIR" ]]; then
            print_warning "${INSTALL_DIR}/.env does not exist — the kept database's encrypted fields may already be unreadable"
        fi
        # Every key file the .env references, the cold-tier key and the cluster
        # PKI. remove_application deletes /etc/exsiem in every mode, so under
        # --keep-data these copies are what keep the kept data readable — and
        # every one that exists must arrive intact.
        local kp dest
        while IFS= read -r kp; do
            [[ -n "$kp" ]] || continue
            if [[ ! -e "$kp" ]]; then
                [[ "$kp" == /etc/exsiem/cold-master.key || "$kp" == /etc/exsiem/cluster-tls ]] && continue
                print_warning "$kp is referenced by .env but does not exist — nothing to back up"
                continue
            fi
            dest="$final_backup_dir/keys${kp}"
            mkdir -p -- "$(dirname -- "$dest")"
            if cp -a -- "$kp" "$dest" 2>>"$UNINSTALL_LOG" && diff -rq -- "$kp" "$dest" >/dev/null 2>&1; then
                :
            elif [[ "$KEEP_DATA" == true ]]; then
                _final_backup_abort "Could not copy and verify key material $kp"
            else
                print_warning "Could not copy key material $kp into the final backup"
                backup_errors=$((backup_errors + 1))
            fi
        done < <(_referenced_key_paths "$INSTALL_DIR/.env" | sort -u)
        # Older layout: keep the flat copy where earlier instructions said it is.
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
Backup errors: $backup_errors

Contents:
$(ls -laR "$final_backup_dir")

System Information:
- OS: $(grep -m1 "^PRETTY_NAME=" /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || echo "Unknown")
- Hostname: $(hostname)
- User: $(whoami)
- Date: $(date)
EOF

        chmod 600 "$final_backup_dir/backup-manifest.txt"
        if (( backup_errors > 0 )); then
            UNINSTALL_ACTION_FAILURES=$((UNINSTALL_ACTION_FAILURES + 1))
            print_warning "Final backup at $final_backup_dir is INCOMPLETE ($backup_errors error(s))"
        else
            print_success "Final backup created at: $final_backup_dir"
        fi
        log_message "BACKUP" "Final backup created: $final_backup_dir (errors: $backup_errors)"
    fi
}

# Is $SERVICE_USER the dedicated account install.sh made for this installation?
# Only then may the uninstaller kill everything it runs, wipe its crontab, tear
# down its PM2 and delete it. The name alone is not enough (INS-24): `root`
# passed the old name check, and so did any existing shared account an operator
# had pointed --service-user at — pkill -u, `crontab -r` and userdel would then
# run against it. Proof is: not UID 0, not a protected system/human name, a
# system-range UID, and the home directory install.sh gives it (useradd
# --home-dir "$INSTALL_DIR").
SERVICE_USER_DEDICATED=false
_is_protected_account_name() {
    case "$1" in
        root|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|gnats|nobody|\
        postgres|nginx|ubuntu|admin|syslog|messagebus|sshd|_apt|docker|systemd-*|polkitd|lxd|pollinate|tss|uuidd|landscape|fwupd-refresh|usbmux|tcpdump|dnsmasq)
            return 0 ;;
    esac
    return 1
}
service_user_is_dedicated() {
    local u="$SERVICE_USER" ent uid home uid_min=1000
    [[ "$u" =~ ^[a-z_][a-z0-9_-]*$ ]] || return 1
    _is_protected_account_name "$u" && return 1
    ent=$(getent passwd "$u" 2>/dev/null) || return 1
    uid=$(cut -d: -f3 <<< "$ent"); home=$(cut -d: -f6 <<< "$ent")
    [[ "$uid" =~ ^[0-9]+$ && "$uid" -ne 0 ]] || return 1
    if [[ -r /etc/login.defs ]]; then
        local m; m=$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs 2>/dev/null)
        [[ "$m" =~ ^[0-9]+$ ]] && uid_min="$m"
    fi
    (( uid < uid_min )) || return 1
    [[ -n "$home" && "${home%/}" == "${INSTALL_DIR%/}" ]] || return 1
    return 0
}

# Escape every POSIX ERE metacharacter so a path is matched literally by
# pgrep/pkill -f (INS-29).
_ere_escape() {
    printf '%s' "$1" | sed -e 's/[][\\.^$*+?(){}|]/\\&/g'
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
    #
    # pkill/pgrep take an extended REGULAR EXPRESSION, so the path is escaped
    # (_ere_escape) and must end at a path boundary: an unescaped /opt/exsiem.v2
    # also matched /opt/exsiemXv2/dist, and /opt/exsiem matched /opt/exsiem-old
    # (INS-29).
    local _patterns=()
    if [[ -n "$INSTALL_DIR" ]] && is_safe_install_dir "$INSTALL_DIR"; then
        local _re; _re="$(_ere_escape "${INSTALL_DIR%/}")"
        _patterns+=(
            "node[[:space:]].*${_re}/dist(/|[[:space:]]|\$)"
            "node[[:space:]].*${_re}/server(/|[[:space:]]|\$)"
            "tsx[[:space:]].*${_re}(/|[[:space:]]|\$)"
            "pm2.*${_re}(/|[[:space:]]|\$)"
            "node[[:space:]].*${_re}(/|[[:space:]]|\$)"
        )
    else
        print_warning "INSTALL_DIR ('${INSTALL_DIR}') is empty or unsafe — matching ExSIEM processes by service user and exact name only"
    fi
    for _pat in "${_patterns[@]}"; do
        pkill -TERM -f "$_pat" 2>/dev/null || true
    done
    pkill -TERM -x exsiem 2>/dev/null || true
    # Fallback: kill any process run as the service user — only the dedicated
    # ExSIEM account, never root or a shared account (INS-24).
    if [[ "$SERVICE_USER_DEDICATED" == true ]]; then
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
# nothing. We must delete the app from PM2 and re-save the dump without it.
#
# ONLY OUR APPS (INS-23). This used to run `pm2 delete all`, `pm2 unstartup`
# and `pm2 kill` for ROOT as well as the service user, and delete root's
# pm2-root.service and dump — taking every unrelated application root's PM2
# managed down with ExSIEM, permanently. Now each PM2 daemon is asked for its
# process list (`pm2 jlist`) and only the entries whose working directory or
# script lies inside $INSTALL_DIR are deleted; `pm2 save --force` then rewrites
# the dump WITHOUT them, so root's boot unit resurrects everything else and
# nothing of ours. Root's daemon, boot unit and other apps are left alone. The
# service account's own daemon and pm2-<user> unit are torn down only when that
# account is the dedicated ExSIEM account (service_user_is_dedicated).
_pm2_owned_ids() {  # $1 = user → prints the pm_id of every ExSIEM app in their PM2
    local u="$1" json parser=""
    json=$(sudo -u "$u" -H pm2 jlist 2>/dev/null) || return 0
    [[ -n "$json" ]] || return 0
    if command -v node &>/dev/null; then parser=node
    elif command -v python3 &>/dev/null; then parser=python3
    else
        print_warning "Cannot read ${u}'s PM2 process list (no node or python3) — leaving it untouched"
        return 0
    fi
    if [[ "$parser" == node ]]; then
        EXSIEM_DIR="${INSTALL_DIR%/}" node -e '
            let s = ""; process.stdin.on("data", d => s += d).on("end", () => {
              let list; try { list = JSON.parse(s.slice(s.indexOf("["))); } catch { return; }
              const dir = process.env.EXSIEM_DIR;
              const inside = p => typeof p === "string" && (p === dir || p.startsWith(dir + "/"));
              for (const a of Array.isArray(list) ? list : []) {
                const e = a.pm2_env || {};
                if (inside(e.pm_cwd) || inside(e.pm_exec_path)) console.log(a.pm_id);
              }
            });' <<< "$json" 2>/dev/null
    else
        EXSIEM_DIR="${INSTALL_DIR%/}" python3 -I -c '
import json, os, sys
s = sys.stdin.read(); d = os.environ["EXSIEM_DIR"]
try: lst = json.loads(s[s.index("["):])
except Exception: sys.exit(0)
inside = lambda p: isinstance(p, str) and (p == d or p.startswith(d + "/"))
for a in lst if isinstance(lst, list) else []:
    e = a.get("pm2_env") or {}
    if inside(e.get("pm_cwd")) or inside(e.get("pm_exec_path")): print(a.get("pm_id"))
' <<< "$json" 2>/dev/null
    fi
}

stop_pm2() {
    command -v pm2 &>/dev/null || return 0
    print_info "Tearing down PM2-managed ExSIEM processes..."

    # PM2 state is per-user — the app may have been started as root or as the
    # service user — so look in both daemons, but delete only what is ours.
    local -a pm2_users=(root)
    [[ "$SERVICE_USER_DEDICATED" == true ]] && pm2_users+=("$SERVICE_USER")

    local u id ids
    for u in "${pm2_users[@]}"; do
        ids=$(_pm2_owned_ids "$u" | grep -E '^[0-9]+$' || true)
        [[ -n "$ids" ]] || continue
        # BOTH streams to /dev/null: PM2 prints its usage banner on stdout for
        # a subcommand with nothing to act on (EXSIEM-108-005).
        for id in $ids; do
            sudo -u "$u" -H pm2 delete "$id" >/dev/null 2>&1 || true
        done
        # Re-save the dump WITHOUT our apps, so a reboot restores everything
        # else this daemon managed and nothing of ExSIEM's.
        sudo -u "$u" -H pm2 save --force >/dev/null 2>&1 || true
        print_info "Removed ExSIEM app(s) from ${u}'s PM2 (ids: ${ids//$'\n'/ })"
    done

    # The dedicated service account's own PM2 daemon and boot unit exist only
    # for ExSIEM; they go. Root's (pm2-root.service, /root/.pm2) are shared and
    # are never touched.
    if [[ "$SERVICE_USER_DEDICATED" == true ]]; then
        sudo -u "$SERVICE_USER" -H pm2 unstartup systemd >/dev/null 2>&1 || true
        sudo -u "$SERVICE_USER" -H pm2 kill              >/dev/null 2>&1 || true
        local unit="pm2-${SERVICE_USER}"
        if [[ -f "/etc/systemd/system/${unit}.service" ]]; then
            systemctl disable "${unit}" 2>/dev/null || true
            rm -f "/etc/systemd/system/${unit}.service"
            print_info "Removed PM2 startup unit: ${unit}.service"
        fi
        rm -f "${INSTALL_DIR%/}/.pm2/dump.pm2" 2>/dev/null || true
        systemctl daemon-reload 2>/dev/null || true
    fi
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
#   <id> US <name> US <project> US <working_dir> US <config_files> US <owner>
# US is the ASCII unit separator (\x1f). It used to be TAB, but TAB is IFS
# WHITESPACE to `read`, so consecutive tabs collapsed: a volume with no
# working_dir/config_files labels (the usual case) shifted the owner marker
# into the workdir field and left the marker empty, and the volume was not
# recognised as ours (INS-26). A non-whitespace IFS keeps empty fields.
# `docker inspect` is used for the labels because its .Labels is a map, so
# `index` is the documented way to read one key; the ls formatters differ per
# object kind. The last field is $EXSIEM_OWNER_LABEL — "<no value>" on any
# object that does not carry it, which is_exsiem_compose_project reads as absent.
_compose_objects() {
    local kind="$1" ids
    local L="$COMPOSE_LABEL" O="$EXSIEM_OWNER_LABEL"
    local fmt_labels="{{index .Labels \"$L\"}}{{\"\\x1f\"}}{{index .Labels \"$L.working_dir\"}}{{\"\\x1f\"}}{{index .Labels \"$L.config_files\"}}{{\"\\x1f\"}}{{index .Labels \"$O\"}}"
    case "$kind" in
        container)
            ids=$(docker ps -aq --filter "label=$L" 2>/dev/null) || return 0
            [[ -n "$ids" ]] || return 0
            # shellcheck disable=SC2086
            docker inspect -f "{{.Id}}{{\"\\x1f\"}}{{.Name}}{{\"\\x1f\"}}{{index .Config.Labels \"$L\"}}{{\"\\x1f\"}}{{index .Config.Labels \"$L.working_dir\"}}{{\"\\x1f\"}}{{index .Config.Labels \"$L.config_files\"}}{{\"\\x1f\"}}{{index .Config.Labels \"$O\"}}" $ids 2>/dev/null
            ;;
        volume)
            ids=$(docker volume ls -q --filter "label=$L" 2>/dev/null) || return 0
            [[ -n "$ids" ]] || return 0
            # shellcheck disable=SC2086
            docker volume inspect -f "{{.Name}}{{\"\\x1f\"}}{{.Name}}{{\"\\x1f\"}}$fmt_labels" $ids 2>/dev/null
            ;;
        network)
            ids=$(docker network ls -q --filter "label=$L" 2>/dev/null) || return 0
            [[ -n "$ids" ]] || return 0
            # shellcheck disable=SC2086
            docker network inspect -f "{{.Id}}{{\"\\x1f\"}}{{.Name}}{{\"\\x1f\"}}$fmt_labels" $ids 2>/dev/null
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
    while IFS=$'\x1f' read -r id name project workdir configs marker; do
        [[ -n "$id" ]] || continue
        if is_exsiem_compose_project "$project" "$workdir" "$configs" "$marker"; then
            handled+=("$id"); our_containers+=("$id")
        fi
    done < <(_compose_objects container)
    while IFS=$'\x1f' read -r id name project workdir configs marker; do
        [[ -n "$name" ]] || continue
        if is_exsiem_compose_project "$project" "$workdir" "$configs" "$marker"; then
            handled+=("$name"); our_volumes+=("$name")
        fi
    done < <(_compose_objects volume)
    while IFS=$'\x1f' read -r id name project workdir configs marker; do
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
    
    # RHEL family: the site is linked into conf.d as exsiem.conf. Removed only
    # while it is still the link install.sh made — a real file of that name is
    # someone's own configuration.
    if [[ -L "$NGINX_CONFD_LINK" && "$(readlink -- "$NGINX_CONFD_LINK")" == /etc/nginx/sites-available/exsiem ]]; then
        print_info "Removing enabled Nginx site ($NGINX_CONFD_LINK)..."
        rm -f -- "$NGINX_CONFD_LINK"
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
#
# The path must be ABSOLUTE and must not contain a `.` or `..` segment: the old
# guard compared the raw string, so /tmp/../etc, /opt/exsiem/../../etc and a
# relative path were all accepted and handed to a root `rm -rf` (INS-21). The
# denylist and depth rule are then applied to the physical (symlink-resolved)
# path too, so /opt/exsiem -> /etc is refused as /etc.
is_safe_install_dir() {
    local d="$1" bad segs seg phys
    while [[ "$d" == */ && "$d" != / ]]; do d="${d%/}"; done
    [[ -z "$d" || "$d" == "/" ]] && return 1
    [[ "$d" == /* ]] || return 1                       # relative path
    [[ "$d" == *//* ]] && return 1                     # ambiguous empty segment
    local IFS=/
    for seg in $d; do
        [[ "$seg" == "." || "$seg" == ".." ]] && return 1
    done
    unset IFS
    phys=$(realpath -m -- "$d" 2>/dev/null) || return 1
    for d in "$d" "$phys"; do
        [[ -z "$d" || "$d" == "/" || "$d" != /* ]] && return 1
        segs="$(awk -F/ '{c=0; for (i=1;i<=NF;i++) if ($i != "") c++; print c}' <<<"$d")"
        [[ "${segs:-0}" -lt 2 ]] && return 1   # refuse /opt, /usr, /var, … (depth < 2)
        for bad in /etc /usr /usr/local /usr/bin /usr/sbin /usr/lib /usr/share /var /var/lib /var/log /var/run \
                   /bin /sbin /lib /lib64 /boot /proc /sys /dev /tmp /home /root /run /snap /opt /srv /mnt /media; do
            [[ "$d" == "$bad" ]] && return 1
        done
    done
    return 0
}

# Ownership evidence: before a root `rm -rf` of the install directory, it must
# look like an ExSIEM installation — the package.json the installer copied in
# names the package "exsiem", or the installer's .env / VERSION pair is there.
# A path that passes is_safe_install_dir but holds something else (a typo'd
# --dir pointing at /srv/www) is left alone.
is_exsiem_install_dir() {
    local d="${1%/}"
    [[ -d "$d" && ! -L "$d" ]] || return 1
    if [[ -f "$d/package.json" ]] && grep -qE '"name":[[:space:]]*"exsiem"' "$d/package.json" 2>/dev/null; then
        return 0
    fi
    [[ -f "$d/.env" && -f "$d/VERSION" ]] && return 0
    # A database node has no application tree, only the .env install.sh writes
    # (setup_database_node), which carries the installation id.
    [[ -f "$d/.env" ]] && grep -qE '^EXSIEM_INSTALL_ID=' "$d/.env" 2>/dev/null && return 0
    return 1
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
            print_warning "Refusing to remove '$INSTALL_DIR' — not an absolute, canonical, non-system path. Remove manually."
            UNINSTALL_ACTION_FAILURES=$((UNINSTALL_ACTION_FAILURES + 1))
        elif ! is_exsiem_install_dir "$INSTALL_DIR"; then
            print_warning "Refusing to remove '$INSTALL_DIR' — it does not look like an ExSIEM installation (no ExSIEM package.json, no .env + VERSION). Remove manually."
            UNINSTALL_ACTION_FAILURES=$((UNINSTALL_ACTION_FAILURES + 1))
        else
            print_info "Removing application directory: $INSTALL_DIR"
            rm -rf -- "$INSTALL_DIR"
            print_success "Application directory removed"
        fi
    else
        print_info "Application directory not found"
    fi

    # Remove the helper binaries installed by install.sh (create_update_script
    # writes exsiem-update, exsiem-rollback, exsiem-recovery and exsiem-reset-password to /usr/local/bin).
    # Recovery ARCHIVES are not here: they live in ${INSTALL_DIR}-backup (or
    # wherever --out put them) and follow --keep-backups below.
    # RHEL family: install.sh also links each helper into /usr/bin, because sudo's
    # secure_path there has no /usr/local/bin. Removed only while the link still
    # points at ExSIEM's helper — and before the helper itself goes.
    local _hl
    for _hl in exsiem-update exsiem-rollback exsiem-recovery exsiem-reset-password; do
        if [[ -L "/usr/bin/$_hl" && "$(readlink -- "/usr/bin/$_hl")" == "/usr/local/bin/$_hl" ]]; then
            rm -f -- "/usr/bin/$_hl"
            print_info "Removed /usr/bin/$_hl (link to ExSIEM's helper)"
        fi
    done
    for helper in /usr/local/bin/exsiem-update /usr/local/bin/exsiem-rollback /usr/local/bin/exsiem-recovery /usr/local/bin/exsiem-reset-password; do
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
    # The installer's record of the firewall rules it opened is the only proof
    # of which rules are ours: while any of them could not be removed it stays
    # (INS-31), and everything else under /etc/exsiem goes.
    if [[ -d /etc/exsiem ]]; then
        if [[ "$FIREWALL_CLEANUP_OK" != true && -f "$UFW_RULES_MARKER" && "$UFW_RULES_MARKER" == /etc/exsiem/* ]]; then
            find /etc/exsiem -mindepth 1 -maxdepth 1 ! -path "$UFW_RULES_MARKER" -exec rm -rf -- {} + 2>/dev/null || true
            print_warning "Kept $UFW_RULES_MARKER: some firewall rules it records are still open"
        elif [[ -s "$FIREWALLD_RULES_MARKER" && "$FIREWALLD_RULES_MARKER" == /etc/exsiem/* ]]; then
            # Non-empty means rules it lists are still open — because they could
            # not be removed, or because --keep-data kept a database node's
            # clients' way in. Either way the record must outlive them: it was
            # deleted in the --keep-data case, so a later install found the rules
            # "already there", did not record them, and the uninstall after that
            # left them open with nothing to say whose they were.
            find /etc/exsiem -mindepth 1 -maxdepth 1 ! -path "$FIREWALLD_RULES_MARKER" -exec rm -rf -- {} + 2>/dev/null || true
            if [[ "$FIREWALL_CLEANUP_OK" != true ]]; then
                print_warning "Kept $FIREWALLD_RULES_MARKER: some firewall rules it records are still open"
            else
                print_info "Kept $FIREWALLD_RULES_MARKER: it records the firewalld rules kept with the database (--keep-data)"
            fi
        else
            rm -rf /etc/exsiem
            print_info "Removed /etc/exsiem"
        fi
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
    local pgpass_home="" pgpass_root="${INSTALL_DIR}/.pgpass"
    # /home/<user>/.pgpass is someone else's unless the account is ours (INS-24).
    [[ "$SERVICE_USER_DEDICATED" == true ]] && pgpass_home="/home/${SERVICE_USER}/.pgpass"
    for pgpass in $pgpass_home "$pgpass_root"; do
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
        # Remove actual limit lines for the service user (dedicated account only)
        [[ "$SERVICE_USER_DEDICATED" == true ]] && sed -i "/^${SERVICE_USER} /d" /etc/security/limits.conf
        # Also remove lines for the generic 'exsiem' user name (old installs)
        sed -i '/^exsiem /d' /etc/security/limits.conf
        print_info "Removed ExSIEM limits from /etc/security/limits.conf"
    fi

    log_message "SUCCESS" "Application files removed"
}

# Remove system user
remove_system_user() {
    print_step "Removing system user..."
    
    if id "$SERVICE_USER" &>/dev/null && [[ "$SERVICE_USER_DEDICATED" != true ]]; then
        print_warning "Keeping account '$SERVICE_USER': it is not the dedicated ExSIEM service account (UID 0, a protected or human account, or its home is not $INSTALL_DIR). Its processes, crontab and PM2 were left alone."
    elif id "$SERVICE_USER" &>/dev/null; then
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

# Does the installed .env point at a database on another host?
db_is_remote() {
    [[ -n "$DETECTED_DATABASE_URL" ]] || return 1
    _parse_pg_url "$DETECTED_DATABASE_URL"
    case "${PGURL_HOST:-localhost}" in localhost|127.0.0.1|::1|/*) return 1 ;; esac
    return 0
}

# A database exsiem-recovery made for THIS install: "<DB_NAME>_dr_staging_<ts>"
# or "<DB_NAME>_dr_previous_<ts>", ts = YYYYMMDD_HHMMSS. Nothing else.
# For a live name too long to carry the suffix inside PostgreSQL's 63-byte
# identifier limit, exsiem-recovery shortens the base to 26 characters and 8 of
# its SHA-256 (_dr_base in install.sh); the same rule is applied here, so those
# are recognised too — and a database that is merely the live name truncated
# never is.
_recovery_db_base() {
    if (( ${#DB_NAME} + 28 <= 63 )); then printf '%s' "$DB_NAME"
    else printf '%s_%s' "${DB_NAME:0:26}" "$(printf '%s' "$DB_NAME" | sha256sum | cut -c1-8)"; fi
}
_is_recovery_db() {
    [[ -n "$DB_NAME" && "$1" != "$DB_NAME" ]] || return 1
    local _b; _b=$(_recovery_db_base)
    [[ "$1" == "${_b}_dr_"* ]] || return 1
    [[ "${1#"${_b}_dr_"}" =~ ^(staging|previous)_[0-9]{8}_[0-9]{6}$ ]]
}

# The databases exsiem-recovery leaves beside this one: the database a restore
# replaced (<db>_dr_previous_<ts>, kept so the operator can go back) and a
# staging copy an interrupted restore could not drop (<db>_dr_staging_<ts>).
# Exact prefix + exact suffix shape only — never a pattern that could reach
# another database. remove_database calls this under its own guards (--keep-data,
# a remote database); exercised by tests/deployment-recovery-roundtrip.test.sh.
remove_recovery_databases() {
    _is_protected_db_name "$DB_NAME" && return 0
    local _dr_db
    while IFS= read -r _dr_db; do
        _is_recovery_db "$_dr_db" || continue
        print_info "Dropping recovery database: $_dr_db"
        sudo -u postgres dropdb --force "$_dr_db" 2>/dev/null \
            || sudo -u postgres dropdb "$_dr_db" 2>/dev/null || print_warning "Failed to drop database $_dr_db"
    done < <(sudo -u postgres psql -Atc "SELECT datname FROM pg_database" 2>/dev/null)
    return 0
}

# Remove database
remove_database() {
    if [[ "$KEEP_DATA" == true ]]; then
        print_step "Keeping database data as requested..."
        log_message "INFO" "Database preserved due to --keep-data option"
        return 0
    fi
    
    print_step "Removing database..."

    # A manager or ingest node installed against a REMOTE database (install.sh
    # --db-host) owns no database here: dropping a local namesake would destroy
    # something that is not this installation's. The remote one is the database
    # node's to remove (uninstall.sh on that host).
    if db_is_remote; then
        print_info "The database is on ${PGURL_HOST}:${PGURL_PORT:-5432} (DATABASE_URL), not on this host — nothing dropped here. Remove it with uninstall.sh on the database node."
        log_message "SUCCESS" "Database removal skipped (remote database)"
        return 0
    fi

    # The final backup could not dump this database. Dropping it now would
    # destroy the only copy of everything it holds, on the strength of a backup
    # that does not exist — so it stays, with the role that owns it and the
    # credential file that opens it, and the run ends "not completely removed".
    if [[ "$FINAL_DB_DUMP_FAILED" == true ]]; then
        print_warning "Keeping database ${DB_NAME}: its final backup failed. Nothing in it has been touched."
        print_warning "  Take a dump yourself (sudo -u postgres pg_dump ${DB_NAME} > exsiem.sql), then re-run uninstall.sh — or drop it by hand: sudo -u postgres dropdb ${DB_NAME}"
        log_message "WARNING" "Database ${DB_NAME} kept: final dump failed"
        return 0
    fi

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

        # Before the role that owns them can be dropped.
        remove_recovery_databases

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
    # RHEL family: one cluster, configured inside its data directory.
    if [[ -e "$PG_DATA_RHEL/postgresql.conf" ]] && strip_exsiem_pg_tuning "$PG_DATA_RHEL/postgresql.conf"; then
        tuned=true; print_info "Removed ExSIEM's tuning block from $PG_DATA_RHEL/postgresql.conf (a copy is at $PG_DATA_RHEL/postgresql.conf.exsiem-uninstall.bak)"
    fi
    if [[ -e "$PG_DATA_RHEL/pg_hba.conf" ]] && strip_exsiem_pg_hba "$PG_DATA_RHEL/pg_hba.conf"; then
        hba=true; print_info "Removed the client lines install.sh added to $PG_DATA_RHEL/pg_hba.conf"
    fi
    local dropin=/etc/systemd/system/postgresql@.service.d/exsiem-resilience.conf
    # …and the plain unit's, which is what the RHEL family has.
    local dropin_rhel=/etc/systemd/system/postgresql.service.d/exsiem-resilience.conf
    for dropin in "$dropin" "$dropin_rhel"; do
        [[ -f "$dropin" ]] || continue
        rm -f "$dropin"
        rmdir "$(dirname "$dropin")" 2>/dev/null || true
        systemctl daemon-reload 2>/dev/null || true
        print_info "Removed $dropin"
    done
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
    # Only the dedicated account's whole crontab is ours to drop (INS-24).
    if [[ "$SERVICE_USER_DEDICATED" == true ]]; then
        crontab -u "$SERVICE_USER" -r 2>/dev/null
        print_info "Removed crontab for user: $SERVICE_USER"
    elif id "$SERVICE_USER" &>/dev/null; then
        print_info "Not touching the crontab of '$SERVICE_USER' (not the dedicated ExSIEM account)"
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
#
# UFW keeps its rules whether or not it is enabled. This used to clean up only
# while `ufw status` said active, and declared an INACTIVE firewall to have "no
# rules to remove" — so every rule install.sh had opened stayed in ufw's rule
# files and came back the next time anyone ran `ufw enable`, while the record
# of which rules were ours was deleted with /etc/exsiem (INS-31). Rules are now
# looked up in `ufw show added` (the persisted user rules, active or not) and
# removed with `ufw delete`, which edits those files WITHOUT enabling ufw. If a
# recorded rule cannot be removed, the record is kept (remove_application)
# and the uninstall reports itself incomplete.
_UFW_ADDED=""
_UFW_ACTIVE=false
_ufw_refresh() {
    _UFW_ADDED=$(ufw show added 2>/dev/null | sed -e "s/['\"\\\\]//g" || true)
    if ufw status 2>/dev/null | grep -q "Status: active"; then _UFW_ACTIVE=true; else _UFW_ACTIVE=false; fi
}
_ufw_has_rule() {  # $1 = rule as `ufw allow` takes it (without "allow")
    local r="$1"
    grep -qxF -- "ufw allow $r" <<< "$_UFW_ADDED" && return 0
    [[ "$_UFW_ACTIVE" == true ]] && ufw status 2>/dev/null | grep -qF -- "$r" && return 0
    return 1
}
_ufw_delete() {  # $@ = rule words; records a failure if the rule survives
    local desc="$*"
    if ufw delete allow "$@" >/dev/null 2>&1; then
        print_info "Removed UFW rule: allow $desc"
        return 0
    fi
    print_warning "Could not remove UFW rule 'allow $desc' — remove it with: ufw delete allow $desc"
    FIREWALL_CLEANUP_OK=false
    return 1
}

# ── firewalld and SELinux (RHEL family) ───────────────────────────────────────
# install.sh records each thing it ADDED to firewalld, one per line:
#   service <name> | port <port>/<proto> | rich-rule <rule>
# Exactly those are removed, from the permanent configuration and the running
# firewall. A line that cannot be removed stays in the record, and the record
# stays on disk, so a later run can finish the job. The web services are kept
# while another nginx site still needs them, and a database client's rule is
# kept under --keep-data, as on the ufw path.
remove_firewalld_rules() {
    [[ -s "$FIREWALLD_RULES_MARKER" ]] || return 0
    if ! command -v firewall-cmd &>/dev/null; then
        print_warning "firewall-cmd not found — the rules recorded in $FIREWALLD_RULES_MARKER were not removed"
        FIREWALL_CLEANUP_OK=false; UNINSTALL_ACTION_FAILURES=$((UNINSTALL_ACTION_FAILURES + 1))
        return 0
    fi
    local _running=false _other_sites="" _site _line _kind _val _left=""
    firewall-cmd --state &>/dev/null && _running=true
    for _site in /etc/nginx/conf.d/*.conf; do
        [[ -e "$_site" ]] || continue
        [[ "$_site" == "$NGINX_CONFD_LINK" ]] || _other_sites+="${_site##*/} "
    done
    while IFS= read -r _line; do
        [[ -n "$_line" ]] || continue
        _kind=${_line%% *}; _val=${_line#* }
        case "$_kind" in service|port|rich-rule) ;; *) continue ;; esac
        if [[ "$_kind" == service && -n "${_other_sites// /}" ]]; then
            print_info "Keeping firewalld service '$_val': other nginx sites are still enabled (${_other_sites})"
            continue
        fi
        if [[ "$_kind" == rich-rule && "$KEEP_DATA" == true ]]; then
            print_info "Keeping firewalld rule '$_val' per --keep-data (the database it admits to is kept)"
            _left+="$_line"$'\n'
            continue
        fi
        local _ok=true
        if [[ "$_running" == true ]]; then
            firewall-cmd --permanent --remove-"$_kind"="$_val" &>/dev/null || _ok=false
            firewall-cmd --remove-"$_kind"="$_val" &>/dev/null || true
            firewall-cmd --permanent --query-"$_kind"="$_val" &>/dev/null && _ok=false
        elif command -v firewall-offline-cmd &>/dev/null; then
            # firewalld is stopped: edit its saved configuration without starting it.
            firewall-offline-cmd --remove-"$_kind"="$_val" &>/dev/null || _ok=false
        else
            _ok=false
        fi
        if [[ "$_ok" == true ]]; then
            print_info "Removed firewalld $_kind: $_val"
        else
            print_warning "Could not remove firewalld $_kind '$_val' — remove it with: firewall-cmd --permanent --remove-$_kind='$_val' && firewall-cmd --reload"
            _left+="$_line"$'\n'
            FIREWALL_CLEANUP_OK=false; UNINSTALL_ACTION_FAILURES=$((UNINSTALL_ACTION_FAILURES + 1))
        fi
    done < "$FIREWALLD_RULES_MARKER"
    if [[ -n "$_left" ]]; then
        printf '%s' "$_left" > "$FIREWALLD_RULES_MARKER"
    else
        rm -f -- "$FIREWALLD_RULES_MARKER"
        print_success "firewalld rules removed"
    fi
    return 0
}

# Turn off the SELinux boolean install.sh turned on — only when its record says
# this installer did it, and only while no other nginx site is left that may be
# proxying with it.
restore_selinux_booleans() {
    [[ -s "$SELINUX_BOOLS_MARKER" ]] || return 0
    command -v setsebool &>/dev/null || return 0
    local _site
    for _site in /etc/nginx/conf.d/*.conf; do
        [[ -e "$_site" ]] || continue
        if [[ "$_site" != "$NGINX_CONFD_LINK" ]]; then
            print_info "Keeping SELinux boolean httpd_can_network_connect on: other nginx sites are still enabled (${_site##*/})"
            return 0
        fi
    done
    if grep -qx 'httpd_can_network_connect' "$SELINUX_BOOLS_MARKER"; then
        if setsebool -P httpd_can_network_connect 0 2>/dev/null; then
            print_info "SELinux: httpd_can_network_connect turned back off"
            rm -f -- "$SELINUX_BOOLS_MARKER"
        else
            print_warning "Could not turn off the SELinux boolean httpd_can_network_connect — run: setsebool -P httpd_can_network_connect 0"
        fi
    fi
    return 0
}

remove_firewall_rules() {
    print_step "Removing firewall rules..."

    remove_firewalld_rules
    restore_selinux_booleans

    # ── UFW ────────────────────────────────────────────────────────────────────
    if command -v ufw &>/dev/null; then
        _ufw_refresh
        if [[ "$_UFW_ACTIVE" == true ]]; then
            print_info "Removing ExSIEM UFW rules..."
        else
            print_info "UFW is not active — removing ExSIEM's persisted rules without enabling it..."
        fi

        # Only remove ExSIEM-SPECIFIC ports. DO NOT remove 80/443 as they may be
        # used by other services on this machine (other web apps, reverse proxies, etc.)
        # The syslog ports (5514) are ExSIEM-specific and safe to remove.
        local -a exsiem_only_rules=(
            "5514/udp"
            "5514/tcp"
            "5000/tcp"
        )
        for rule in "${exsiem_only_rules[@]}"; do
            if _ufw_has_rule "$rule"; then
                _ufw_delete "$rule"
            fi
        done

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
                        elif _ufw_has_rule "$_rule"; then
                            _ufw_delete "$_rule"
                        fi
                        ;;
                    5044/tcp)
                        # The Beats port, opened only by `install.sh --enable-beats` and
                        # recorded here when it was. 5044 is also Logstash's, so without
                        # the record it is never guessed — the fixed list above stays
                        # 5514-only (EXSIEM-108-001).
                        if _ufw_has_rule "5044/tcp"; then
                            _ufw_delete 5044/tcp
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
                                _ufw_delete "${_words[@]}"
                            fi
                        fi
                        ;;
                esac
            done < "$_marker"
        else
            print_info "Ports 80/443 were NOT removed (no installer record of opening them; other services may use them)"
            print_info "To remove them manually: ufw delete allow 'Nginx Full'"
        fi

        if [[ "$FIREWALL_CLEANUP_OK" == true ]]; then
            print_success "UFW firewall rules removed"
        else
            print_warning "Some UFW rules could not be removed; the installer's record ($_marker) is kept"
            UNINSTALL_ACTION_FAILURES=$((UNINSTALL_ACTION_FAILURES + 1))
        fi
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

# Remove the Node.js files install.sh created (see the comment inside).
remove_node_artifacts() {
    # The Node.js footprint install.sh placed for ExSIEM itself: an /opt/node22
    # it extracted, and the /usr/local/bin node/npm/npx links it created. Only
    # what install.sh RECORDED as created (installer-node-artifacts) is removed,
    # and a link only while it still points where install.sh pointed it. This
    # used to delete /opt/node22, /opt/node20, /opt/node18, /opt/nodejs and any
    # /usr/local/bin/node|npm|npx symlink on sight — someone else's Node
    # included, even when the system Node removal above was declined (INS-30).
    local _kind _path _target _entry
    if [[ ${#NODE_ARTIFACTS[@]} -eq 0 ]]; then
        print_info "No record of Node.js files created by install.sh — leaving /opt/node* and /usr/local/bin/{node,npm,npx} alone"
    fi
    for _entry in "${NODE_ARTIFACTS[@]}"; do
        read -r _kind _path _target <<< "$_entry"
        case "$_kind" in
            link)
                if [[ -L "$_path" && "$(readlink -- "$_path")" == "$_target" ]]; then
                    rm -f -- "$_path"
                    print_info "Removed symlink $_path (created by install.sh)"
                elif [[ -e "$_path" || -L "$_path" ]]; then
                    print_info "Keeping $_path: it no longer points where install.sh pointed it"
                fi
                ;;
            dir)
                if [[ "$_path" =~ ^/opt/node[0-9a-z._-]*$ && -d "$_path" && ! -L "$_path" ]]; then
                    rm -rf -- "$_path"
                    print_info "Removed $_path (extracted by install.sh)"
                fi
                ;;
        esac
    done
    return 0
}

# The RHEL family's half of remove_dependencies. The same gate for every shared
# service: asked one by one when interactive, removed without asking only under
# --force, and otherwise left alone. Docker is not something install.sh
# installs on this family, so it is not touched.
_rhel_confirm_removal() {  # $1 = question
    if [[ "$INTERACTIVE" == true ]]; then
        read -p "$1 (y/N): " -n 1 -r
        echo
        [[ $REPLY =~ ^[Yy]$ ]]
    else
        [[ "$FORCE_REMOVE" == true ]]
    fi
}
_remove_dependencies_rhel() {
    command -v dnf &>/dev/null || { print_warning "dnf not found — no packages were removed"; return 0; }
    if _rhel_confirm_removal "Remove system Node.js? This may affect other Node apps"; then
        print_info "Removing Node.js..."
        dnf remove -y -q nodejs npm 2>/dev/null || true
    else
        print_info "System Node.js removal skipped (not forced/confirmed)"
    fi
    remove_node_artifacts
    if command -v psql &>/dev/null; then
        print_warning "PostgreSQL removal requested"
        print_warning "This will remove ALL PostgreSQL databases and users"
        if _rhel_confirm_removal "Remove PostgreSQL?"; then
            systemctl stop postgresql 2>/dev/null || true
            dnf remove -y -q postgresql-server postgresql-contrib postgresql 2>/dev/null || true
            print_info "PostgreSQL packages removed (the data directory $PG_DATA_RHEL is left for you to delete)"
        else
            print_info "PostgreSQL removal skipped"
        fi
    fi
    if command -v nginx &>/dev/null; then
        print_warning "Nginx removal requested"
        if _rhel_confirm_removal "Remove Nginx? This may affect other websites"; then
            systemctl stop nginx 2>/dev/null || true
            dnf remove -y -q nginx 2>/dev/null || true
            print_info "Nginx removed"
        fi
    fi
    return 0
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
    
    if _is_rhel; then
        _remove_dependencies_rhel
        log_message "SUCCESS" "Dependencies removal completed"
        return 0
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

    remove_node_artifacts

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

# ── Removal predicates ──────────────────────────────────────────────────────
# Each returns 0 when the thing is STILL PRESENT. They take their subjects as
# ARGUMENTS. verify_removal used to assemble shell text with INSTALL_DIR,
# SERVICE_USER and DB_NAME interpolated into it and `eval` it (INS-22): a quote
# in any of them became shell syntax, run as root. Two of those strings also
# ended in `exit 1` after a piped while-loop; under eval that `exit` ran in the
# uninstaller's own shell, so on every host with a working Docker and no ExSIEM
# Compose objects the uninstaller died at the first Docker check — before the
# summary, with status 1 (EXSIEM-110-R09, INS-27). No eval remains here.
_still_dir()        { [[ -d "$1" ]]; }
_still_file()       { local f; for f in "$@"; do [[ -f "$f" ]] && return 0; done; return 1; }
_still_glob()       { local g; for g in "$@"; do compgen -G "$g" >/dev/null && return 0; done; return 1; }
_still_active()     { systemctl is-active --quiet "$1" 2>/dev/null; }
_still_user()       { id -- "$1" >/dev/null 2>&1; }
_still_crontab_ref(){ [[ -f /etc/crontab ]] && grep -qF -- "$1" /etc/crontab 2>/dev/null; }
_still_database() {
    sudo -u postgres psql -lqt 2>/dev/null | cut -d'|' -f1 \
        | awk -v n="$1" '{ gsub(/^[ \t]+|[ \t]+$/, ""); if ($0 == n) f = 1 } END { exit f ? 0 : 1 }'
}
_still_recovery_databases() {
    local d
    while IFS= read -r d; do _is_recovery_db "$d" && return 0; done \
        < <(sudo -u postgres psql -Atc "SELECT datname FROM pg_database" 2>/dev/null)
    return 1
}
_still_install_procs() {
    [[ -n "$INSTALL_DIR" ]] && is_safe_install_dir "$INSTALL_DIR" || return 1
    local re; re="$(_ere_escape "${INSTALL_DIR%/}")"
    pgrep -f "(node|tsx)[[:space:]].*${re}(/|[[:space:]]|\$)" >/dev/null 2>&1
}
_still_pm2_apps() {
    command -v pm2 >/dev/null 2>&1 || return 1
    [[ -n "$(_pm2_owned_ids root 2>/dev/null)" ]]
}
_still_compose() {  # $1 = container | volume
    local id name project workdir configs marker
    while IFS=$'\x1f' read -r id name project workdir configs marker; do
        [[ -n "$id$name" ]] || continue
        is_exsiem_compose_project "$project" "$workdir" "$configs" "$marker" && return 0
    done < <(_compose_objects "$1")
    return 1
}

# check_removed "label" <predicate> [args...] — prints a PASS/FAIL row. The
# predicate runs with its arguments as data, never re-parsed as shell.
check_removed() {
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then
        printf "  ${RED}[FAIL]${NC}  %-45s (still present)\n" "$label"
        log_message "WARNING" "Still present: $label"
        VERIFY_ISSUES=$((VERIFY_ISSUES + 1))
    else
        printf "  ${GREEN}[PASS]${NC}  %-45s\n" "$label"
    fi
    return 0
}

# Verify complete removal
verify_removal() {
    print_step "Verifying complete removal..."
    VERIFY_ISSUES=0

    echo ""
    echo -e "${CYAN}  Checking removal status...${NC}"
    echo ""

    check_removed "Install dir ($INSTALL_DIR)"      _still_dir "$INSTALL_DIR"
    check_removed "systemd service file"           _still_file /etc/systemd/system/exsiem.service
    check_removed "systemd service active"         _still_active exsiem
    check_removed "Nginx site config"              _still_file /etc/nginx/sites-available/exsiem /etc/nginx/sites-enabled/exsiem "$NGINX_CONFD_LINK"
    # A shared account we deliberately kept is not a leftover.
    if [[ "$SERVICE_USER_DEDICATED" == true ]]; then
        check_removed "Service user ($SERVICE_USER)" _still_user "$SERVICE_USER"
    fi

    # Database (only if we were supposed to remove it, and it wasn't a
    # protected name we deliberately refused to drop)
    if [[ "$KEEP_DATA" == false ]] && command -v psql &>/dev/null && ! _is_protected_db_name "$DB_NAME" && ! db_is_remote; then
        check_removed "PostgreSQL database ($DB_NAME)" _still_database "$DB_NAME"
        check_removed "Recovery databases (${DB_NAME}_dr_*)" _still_recovery_databases
    fi

    # The install-dir PATH is what we remove from /etc/crontab, so it is what
    # is checked — an unrelated line that says "exsiem" is not ours.
    check_removed "Cron entries in /etc/crontab"     _still_crontab_ref "${INSTALL_DIR%/}/"
    check_removed "Cron files /etc/cron.d/exsiem*"   _still_glob /etc/cron.d/exsiem '/etc/cron.d/exsiem-*'
    check_removed "Hourly logrotate cron"            _still_file /etc/cron.hourly/exsiem-logrotate

    # PM2: our apps in root's PM2, and the dedicated account's boot unit.
    check_removed "PM2 apps from $INSTALL_DIR"       _still_pm2_apps
    if [[ "$SERVICE_USER_DEDICATED" == true ]]; then
        check_removed "PM2 startup unit (pm2-${SERVICE_USER})" _still_file "/etc/systemd/system/pm2-${SERVICE_USER}.service"
    fi

    check_removed "Config dir (/etc/exsiem)"         _still_dir /etc/exsiem
    if [[ "$KEEP_DATA" == false ]]; then
        check_removed "Cold-tier data (/var/lib/exsiem)" _still_dir /var/lib/exsiem
    fi
    check_removed "Helper bin (exsiem-rollback)"     _still_file /usr/local/bin/exsiem-rollback
    check_removed "Helper bin (exsiem-recovery)"     _still_file /usr/local/bin/exsiem-recovery
    check_removed "Helper bin (exsiem-reset-password)" _still_file /usr/local/bin/exsiem-reset-password
    check_removed "nginx access log (exsiem.access.log)" _still_glob '/var/log/nginx/exsiem.access.log*'
    if [[ "$KEEP_DATA" == false ]]; then
        check_removed "PostgreSQL drop-in (exsiem-resilience.conf)" \
            _still_file /etc/systemd/system/postgresql@.service.d/exsiem-resilience.conf \
                        /etc/systemd/system/postgresql.service.d/exsiem-resilience.conf
    fi

    check_removed "Running processes from $INSTALL_DIR" _still_install_procs
    check_removed "Application log dir (/var/log/exsiem)" _still_dir /var/log/exsiem

    # Compose resources found by label
    if _docker_ready; then
        check_removed "Docker containers (ExSIEM Compose project)" _still_compose container
        if [[ "$KEEP_DATA" == false ]]; then
            check_removed "Docker volumes (ExSIEM Compose project)" _still_compose volume
        fi
    fi

    echo ""
    if [[ $VERIFY_ISSUES -eq 0 && $UNINSTALL_ACTION_FAILURES -eq 0 ]]; then
        print_success "All components verified removed — clean uninstall confirmed"
        log_message "SUCCESS" "Complete removal verified"
    else
        [[ $VERIFY_ISSUES -gt 0 ]] && print_warning "$VERIFY_ISSUES component(s) were not fully removed (see above)"
        [[ $UNINSTALL_ACTION_FAILURES -gt 0 ]] && print_warning "$UNINSTALL_ACTION_FAILURES removal step(s) were refused or failed (see the warnings above)"
        print_info "Uninstall log: $UNINSTALL_LOG"
        log_message "WARNING" "Incomplete removal: $VERIFY_ISSUES item(s) still present, $UNINSTALL_ACTION_FAILURES step(s) failed"
    fi
    return 0
}

# Display completion summary
display_uninstall_completion() {
    local END_TIME DURATION dur_min dur_sec
    END_TIME=$(date +%s)
    DURATION=$((END_TIME - START_TIME))
    dur_min=$((DURATION / 60))
    dur_sec=$((DURATION % 60))

    # The summary reports what is TRUE NOW, not what each step was meant to do
    # (INS-27): it used to print "removed" for every row unconditionally, even
    # after verify_removal had just listed the install directory as present.
    local _incomplete=false
    (( VERIFY_ISSUES > 0 || UNINSTALL_ACTION_FAILURES > 0 )) && _incomplete=true
    _row_state() { if "$@" >/dev/null 2>&1; then echo "${RED}STILL PRESENT${NC}"; else echo "${GREEN}removed${NC}"; fi; }
    local st_dir st_svc st_ngx st_cron st_fw st_user
    st_dir=$(_row_state _still_dir "$INSTALL_DIR")
    st_svc=$(_row_state _still_file /etc/systemd/system/exsiem.service)
    st_ngx=$(_row_state _still_file /etc/nginx/sites-available/exsiem /etc/nginx/sites-enabled/exsiem "$NGINX_CONFD_LINK")
    st_cron=$(_row_state _still_glob /etc/cron.d/exsiem '/etc/cron.d/exsiem-*' /etc/cron.hourly/exsiem-logrotate)
    if [[ "$FIREWALL_CLEANUP_OK" == true ]]; then st_fw="${GREEN}removed${NC}"; else st_fw="${RED}NOT fully removed${NC}"; fi
    if [[ "$SERVICE_USER_DEDICATED" != true ]]; then st_user="${YELLOW}kept (not a dedicated account)${NC}"
    else st_user=$(_row_state _still_user "$SERVICE_USER"); fi

    echo ""
    if [[ "$_incomplete" == true ]]; then
        echo -e "${RED}"
        echo "╔══════════════════════════════════════════════════════════════╗"
        echo "║                                                              ║"
        echo "║        ExSIEM Uninstallation INCOMPLETE — see above         ║"
        echo "║                                                              ║"
        echo "╚══════════════════════════════════════════════════════════════╝"
        echo -e "${NC}"
    else
        echo -e "${GREEN}"
        echo "╔══════════════════════════════════════════════════════════════╗"
        echo "║                                                              ║"
        echo "║             ExSIEM Uninstallation Complete                  ║"
        echo "║                                                              ║"
        echo "╚══════════════════════════════════════════════════════════════╝"
        echo -e "${NC}"
    fi

    # ── What was removed ───────────────────────────────────────────────────────────────
    echo -e "${CYAN}┌───────────────────────────────────────────────────────────────┐${NC}"
    echo -e "${CYAN}│                    Removal Summary                          │${NC}"
    echo -e "${CYAN}├───────────────────────────────────────────────────────────────┤${NC}"
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "Install directory:"   "$st_dir"
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "systemd service:"     "$st_svc"
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "Nginx site config:"   "$st_ngx"
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "Cron jobs:"           "$st_cron"
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "UFW firewall rules:"  "$st_fw"
    printf "${CYAN}│${NC}  %-28s %-30b ${CYAN}│${NC}\n" "Service user:"        "$st_user"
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
    if [[ "$_incomplete" == true ]]; then
        echo -e "${RED}ExSIEM was NOT completely removed — see the FAIL rows and warnings above.${NC}"
    else
        echo -e "${GREEN}ExSIEM has been removed from this system.${NC}"
    fi
    echo ""
    unset -f _row_state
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

    # One absolute, canonical target before ANY action (INS-21): a relative
    # --dir, a `..` segment or a system path is refused here, not at rm time,
    # because INSTALL_DIR also derives the backup roots, the cron marker and
    # the process selectors every earlier step uses.
    if ! is_safe_install_dir "$INSTALL_DIR"; then
        print_error "Refusing install directory '${INSTALL_DIR}': it must be an absolute path with no '.' or '..' segments, at least two levels deep, and not a system directory."
        exit 1
    fi
    while [[ "$INSTALL_DIR" == */ ]]; do INSTALL_DIR="${INSTALL_DIR%/}"; done
    BACKUP_DIR="${INSTALL_DIR}-backups"

    detect_installed_config
    load_node_artifacts
    # Decided once, before userdel can make the account unprovable (INS-24).
    if service_user_is_dedicated; then
        SERVICE_USER_DEDICATED=true
    else
        SERVICE_USER_DEDICATED=false
        if id -- "$SERVICE_USER" >/dev/null 2>&1; then
            print_warning "Account '$SERVICE_USER' is not the dedicated ExSIEM service account (UID 0, a protected/human account, or home is not ${INSTALL_DIR}); it, its processes, crontab and PM2 will be left alone."
        fi
    fi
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

    # Deferred log directory cleanup (after all logging is done) — not when the
    # uninstall is incomplete: the log is what says what is left.
    if (( VERIFY_ISSUES > 0 || UNINSTALL_ACTION_FAILURES > 0 )); then
        exit 2
    fi
    if [[ -n "${CLEANUP_LOG_DIR:-}" ]] && [[ -d "$CLEANUP_LOG_DIR" ]]; then
        rm -rf "$CLEANUP_LOG_DIR"
    fi
    exit 0
}

# Run main only when executed directly — `source uninstall.sh` loads the
# functions (e.g. is_safe_install_dir) for unit testing without uninstalling.
if [[ "${BASH_SOURCE[0]:-$0}" == "${0}" ]]; then
    main "$@"
fi
