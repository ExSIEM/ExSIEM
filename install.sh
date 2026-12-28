#!/bin/bash
# ExSIEM Production Installer
# Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS, or Red Hat Enterprise Linux / Rocky Linux / AlmaLinux 9 or 10
# Usage: sudo bash install.sh [--dir /custom/path] [--port 5000] [--mode standalone|manager|ingest|database]
#   Or set env vars before running:
#     EXSIEM_INSTALL_DIR=/srv/exsiem sudo bash install.sh

set -e

# Secrets (.env, .pgpass, cold-master key, install log) are written by this
# script and only chmod'd to 600 afterward, leaving a brief world-readable
# window on a multi-user host. Default everything we create to owner-only; the
# few files that must be broader (cron/init scripts, log dirs) are explicitly
# chmod'd later, which overrides this umask.
umask 077

# Run all apt-get / dpkg operations non-interactively so package installs never
# block on a debconf prompt (e.g. PostgreSQL, keyboard/tzdata config) during an
# automated/headless install. Exported once so every apt call inherits it.
export DEBIAN_FRONTEND=noninteractive

# ── Colors ─────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

# ── Config — all overridable via CLI flags or environment variables ─────────────
# CLI flags: --dir, --port, --db-name, --db-user, --service-user
# Env vars:  EXSIEM_INSTALL_DIR, EXSIEM_PORT, EXSIEM_DB_NAME, EXSIEM_DB_USER,
#            EXSIEM_SERVICE_USER
INSTALL_DIR="${EXSIEM_INSTALL_DIR:-/opt/exsiem}"
APP_PORT="${EXSIEM_PORT:-5000}"
SERVICE_USER="${EXSIEM_SERVICE_USER:-exsiem}"
# Root-only state for exsiem-update / exsiem-rollback. MUST NOT live under
# INSTALL_DIR or any path the service user can write — see create_update_script.
UPDATE_STATE_DIR="${EXSIEM_UPDATE_STATE_DIR:-/var/backups/exsiem}"
# Where exsiem-update / exsiem-rollback are installed. A variable so a test can
# generate the REAL scripts into a sandbox and inspect them, instead of pinning a
# copy of what they are supposed to contain — the update path had grown three
# improvements that no test could see and no existing install ever ran.
HELPER_BIN_DIR="${EXSIEM_HELPER_BIN_DIR:-/usr/local/bin}"
DB_NAME="${EXSIEM_DB_NAME:-exsiem_db}"
DB_USER="${EXSIEM_DB_USER:-exsiem_user}"
# Validate DB identifier format (prevents SQL injection in heredocs below)
[[ "$DB_NAME" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { echo "ERROR: DB_NAME must be a valid PostgreSQL identifier (a-z, 0-9, _)" >&2; exit 1; }
[[ "$DB_USER" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { echo "ERROR: DB_USER must be a valid PostgreSQL identifier (a-z, 0-9, _)" >&2; exit 1; }
DB_PASSWORD=""
NGINX_AVAILABLE="/etc/nginx/sites-available"
NGINX_ENABLED="/etc/nginx/sites-enabled"
# ── Which operating-system family this is ───────────────────────────────────
# Set by check_os from /etc/os-release, before anything else touches the host.
#   debian — Ubuntu LTS: apt, ufw, /etc/postgresql/<major>/main, sites-enabled
#   rhel   — Red Hat Enterprise Linux, Rocky Linux, AlmaLinux: dnf, firewalld,
#            /var/lib/pgsql/data, /etc/nginx/conf.d, SELinux
# Everything that differs between the two is behind is_rhel or one of the
# variables _apply_os_layout sets; a step with no such branch is the same on both.
OS_FAMILY=""            # debian | rhel
OS_ID=""                # ubuntu | rhel | rocky | almalinux
OS_VERSION=""           # VERSION_ID as the host reports it (24.04, 9.6, 10.0)
OS_MAJOR=""             # 24, 9, 10
NGINX_SITE_LINK="exsiem" # name of the link in NGINX_ENABLED (conf.d only reads *.conf)
CRON_SERVICE="cron"     # the systemd unit that runs /etc/cron.d (crond on RHEL)
PG_DATA_RHEL="${EXSIEM_PG_DATA_DIR:-/var/lib/pgsql/data}"   # RHEL's one cluster
FIREWALLD_RULES_MARKER="${EXSIEM_FIREWALLD_RULES_MARKER:-/etc/exsiem/installer-firewalld-rules}"
                        # what this installer opened in firewalld, one
                        # `firewall-cmd` argument per line, so uninstall.sh
                        # closes exactly that and nothing else.
is_rhel() { [[ "$OS_FAMILY" == "rhel" ]]; }
# The canonical repository, in ONE place. It is cloned from here, the generated
# exsiem-update and exsiem-rollback scripts are handed the same value through
# their install-time preambles (the same way APP_PORT is), and the issue link in
# the failure message is built from it. It used to be written out with its own
# literal in three places in this file, plus once more as an issues URL: the move
# from the Arkus626 user to the ExSIEM organisation updated install.sh and left
# twenty-one other places behind (see shared/brand.ts, which is now the one
# place the owner is written, and tests/one-repository-slug.test.ts, which holds
# this file to it). Three copies in one file is how that starts.
GITHUB_SLUG="ExSIEM/ExSIEM"
GITHUB_REPO="https://github.com/${GITHUB_SLUG}.git"
GITHUB_ISSUES="https://github.com/${GITHUB_SLUG}/issues"
MIN_DISK_GB=10
MIN_RAM_MB=2048

# THE BASE TOOLS THE INSTALLER ITSELF SHELLS OUT TO, as command:package pairs.
#
# ONE list, because there were TWO and they had already drifted:
# preflight_checks (online) apt-installed git/rsync/curl/iproute2/msitools while
# offline_preflight reported git/rsync/curl/ss — so an offline install never
# checked msitools, even though the comment above that list says it covers the
# same base tooling.
#
# Neither list mentioned sudo or openssl AT ALL, and neither command has a
# `command -v` guard anywhere in this file: sudo is how the installer drops
# privilege to SERVICE_USER and to postgres (28 call sites) and openssl issues
# the self-signed TLS material and the per-node certificates. A lean Ubuntu
# Server image — cloud-minimal, container or debootstrap — does not necessarily
# carry either, so the install failed partway through, AFTER the host had been
# changed, instead of at preflight with a list of what to install. That is the
# same shape as the lsb_release defect in 2.1126.0: a tool that is present on a
# developer's machine and optional on a server.
readonly EXSIEM_BASE_TOOLS=(
    "git:git"            # clones the application tree
    "rsync:rsync"        # copies it into INSTALL_DIR
    "curl:curl"          # NodeSource key, health checks, the Node tarball fallback
    "ss:iproute2"        # port-collision probes; the same package provides `ip`
    "sudo:sudo"          # drops privilege to SERVICE_USER and to postgres
    "openssl:openssl"    # self-signed TLS material and issue-node-cert.sh
    "fuser:psmisc"       # waits for the apt lock instead of racing it
    "cron:cron"          # runs the nightly backup (/etc/cron.d/exsiem-backup) and the
                         # hourly log-rotation driver; a minimal image may lack it (INS-20)
    "logrotate:logrotate" # what that hourly driver and /etc/logrotate.d/exsiem call
    "msibuild:msitools"  # bakes each agent's URL and key into the Windows MSI so
                         # the Agents page hands Windows users a ready installer
                         # (server/agentMsi.ts); without it the page falls back
                         # to the PowerShell script and says so
)
# Not in the list above, on purpose: osslsigncode. It only signs Windows
# installers once a certificate is set in System → Certificates, so it is
# installed when this host can get it (_optional_osslsigncode) and never a
# reason to refuse an install — an --offline host without it installs exactly
# as before, and the Certificates screen says signing is unavailable and why.

# The list above is written in Ubuntu's names. On the RHEL family three entries
# differ, and one is not a prerequisite there:
#   cron      the daemon is `crond`, from the `cronie` package
#   iproute2  the package is `iproute`
#   fuser     only ever waits for the apt lock; dnf does its own waiting
#   msibuild  msitools is not in RHEL's own repositories (it is in EPEL, which
#             this installer does not enable for you) — so it is installed when
#             a configured repository offers it and reported when none does,
#             never a reason to refuse the install. Without it the Agents page
#             hands Windows users the PowerShell script and says so.
# Prints "command:package" for this host's family, or nothing for an entry that
# does not apply to it.
_base_tool_for_os() {  # $1 = "command:package" as listed above
    local cmd=${1%%:*} pkg=${1#*:}
    if is_rhel; then
        case "$cmd" in
            cron)     cmd=crond; pkg=cronie ;;
            ss)       pkg=iproute ;;
            fuser|msibuild) return 0 ;;
        esac
    fi
    printf '%s:%s\n' "$cmd" "$pkg"
}

# Commands Ubuntu's smallest image already has and a minimal RHEL, Rocky or
# AlmaLinux image does not. Only consulted on that family.
readonly EXSIEM_RHEL_EXTRA_TOOLS=(
    "tar:tar"            # unpacks the Node.js tarball fallback and backups
    "xz:xz"              # that tarball is .tar.xz
    "gzip:gzip"          # backups and log rotation
    "find:findutils"     # locates config files and prunes old backups
    "pgrep:procps-ng"    # checks for a running nginx / app process
    "hostname:hostname"  # the node's name and address for certificates
)

# Every "command:package" pair that applies to this host's family.
_base_tool_pairs() {
    local pair
    for pair in "${EXSIEM_BASE_TOOLS[@]}"; do
        pair=$(_base_tool_for_os "$pair"); [[ -n "$pair" ]] && printf '%s\n' "$pair"
    done
    if is_rhel; then printf '%s\n' "${EXSIEM_RHEL_EXTRA_TOOLS[@]}"; fi
}

# The PACKAGE for every base tool whose command is not on PATH, one per line.
_missing_base_tools() {
    local pair cmd pkg
    while IFS= read -r pair; do
        cmd=${pair%%:*}; pkg=${pair#*:}
        command -v "$cmd" &>/dev/null || printf '%s\n' "$pkg"
    done < <(_base_tool_pairs)
}

# …and the same thing phrased for a human who has to install them by hand.
_missing_base_tools_labelled() {
    local pair cmd pkg
    while IFS= read -r pair; do
        cmd=${pair%%:*}; pkg=${pair#*:}
        command -v "$cmd" &>/dev/null || printf '%s\n' "$cmd ($pkg)"
    done < <(_base_tool_pairs)
}

# Directory this script lives in. BASH_SOURCE is reliable for a file invocation;
# when the script is piped (curl … | bash) it may be empty/"bash", so callers
# also consider the directory it was started in (see resolve_source_root).
# Computed defensively.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo "")"
# The directory the installer was started in, recorded before anything changes
# it: setup_database later does `cd /`. resolve_source_root used to look at
# $PWD and $OLDPWD instead, so it answered differently before and after that
# cd — and before it, $OLDPWD is whatever directory the shell of the operator
# was in previously (an unrelated, perhaps older, checkout), which could then
# be taken as the source tree root runs scripts from.
INVOKE_DIR="$PWD"

# ── Deployment-mode globals (set by select_deployment_mode or CLI flags) ────────
DEPLOY_MODE=""          # standalone | manager | ingest | database
MANAGER_IP=""
MANAGER_PORT="5000"
NODE_NAME=""
CLUSTER_KEY=""
ENROLLMENT_TOKEN=""     # superadmin-issued token that binds an ingest node to a tenant (EX-001/EX-002)
CLUSTER_TLS=""          # "yes" enables TLS + mutual TLS for cluster traffic (EX-003)
CLUSTER_CA_SRC=""       # ingest: path to the manager's cluster CA cert to pin
CLUSTER_NODE_CERT_SRC="" # ingest: path to this node's client cert (mTLS)
CLUSTER_NODE_KEY_SRC="" # ingest: path to this node's client key (mTLS)
DB_LOCATION="1"         # 1 = local, 2 = remote
DB_HOST_REMOTE=""
DB_PORT_REMOTE="5432"
# Resolved DB connection (single source of truth). For a local install DB_PORT
# is DISCOVERED from the running cluster (not assumed 5432) so .env, .pgpass,
# the smoke test, and Drizzle all use the same port. For remote it is set from
# DB_HOST_REMOTE/DB_PORT_REMOTE.
DB_HOST="localhost"
DB_PORT="5432"
AI_ENDPOINTS=""
INGEST_NODE_IPS=""
ALLOWED_DB_CLIENTS=""
OFFLINE_MODE=false      # phone-home suppression (written to config as EXSIEM_OFFLINE)
PHONE_HOME_EXPLICIT=false # --phone-home: the operator's explicit consent to turn a
                        # previous install's EXSIEM_OFFLINE=true back off. Without it
                        # a re-run keeps the offline policy it found (INS-07).
DB_PASSWORD_REMOTE=""   # remote database password (manager with --db-host, ingest):
                        # from --db-password-file, EXSIEM_DB_PASSWORD, the previous
                        # .env, or a hidden prompt — never a command-line value (INS-01).
DB_PASSWORD_FILE=""
PURGE_BROKEN_DKMS=false # standing consent to remove a third-party DKMS package whose
                        # failing module build has wedged dpkg (see _warn_stale_dkms_modules)
# apt waits for the dpkg lock instead of failing on it. unattended-upgrades
# takes the lock on a freshly booted Ubuntu at moments of its own choosing —
# _wait_for_dpkg_lock only covers the start of the install, and a fresh 24.04
# VM lost the race at 'apt-get install nginx' an hour later in the same run.
# Every call that writes through dpkg carries this; apt < 1.9.11 (older than any
# supported release) ignores the option. tests/installer-waits-for-apt-lock.test.ts.
APT_LOCK_WAIT=(-o DPkg::Lock::Timeout=300)
ALLOW_STALE_INDEX=false # proceed when `apt-get update` fails, using whatever package
                        # index is already on disk. Off by default: a failed refresh
                        # makes every later apt install a gamble, and the resulting
                        # failure surfaces far from its cause.
NETWORK_OFFLINE=false   # true air-gapped mode: skip every outbound network operation
                        # (apt update/upgrade, Node download, PM2 global install). --offline
                        # sets BOTH; --no-phone-home sets only OFFLINE_MODE.
ASSUME_YES=false        # --yes skips all interactive prompts (use with --mode)
PULLED_TMP=""           # temp clone dir when the installer self-corrects a stale local tree
FORCE_PULL=false        # --pull ignores any local source tree and fetches from GitHub.
                        # The default is the opposite (a local tree wins) so an
                        # air-gapped or private-repo install never needs the network —
                        # but that also means installing from a stale download silently
                        # reinstalls stale code, which is what --pull exists to escape.
TLS_CERT_PATH=""        # --tls-cert <path> enables HTTPS via nginx
TLS_KEY_PATH=""         # --tls-key <path>  (paired with --tls-cert)
TLS_SERVER_NAME=""      # --tls-server-name <hostname> (optional; defaults to "_")
ENABLE_BEATS=false      # --enable-beats: a NEW .env gets BEATS_ENABLED=true. Off by
                        # default since the 2.1388.0 assessment (EXSIEM-108-001): the
                        # 5044 listener accepts ANY sender until a token, client CA or
                        # source match is set. An upgrade keeps the .env's own value.
ENABLE_CERT_UI=false    # --enable-cert-ui installs a scoped sudoers helper so
                        # admins can replace the TLS cert from System → Certificates
                        # in one click (no SSH / nginx editing).
TLS_SELF_SIGNED=false   # --tls-self-signed mints a 10-year self-signed cert + key
                        # under /etc/exsiem/tls and continues through the exact
                        # --tls-cert/--tls-key path.
ALLOW_PLAINTEXT=false   # --allow-plaintext: the operator's lab-only acknowledgement
                        # that logins, session cookies, API keys and every log
                        # record will cross the network in clear.
TRANSPORT_MODE=""       # tls | self-signed | plaintext — decided by
                        # select_transport_policy for standalone/manager; stays
                        # empty for ingest/database, which have no web front door.
UFW_RULES_MARKER="/etc/exsiem/installer-ufw-rules"   # what install_nginx opened,
                        # so uninstall.sh can close exactly that and nothing else.

# ── Argument parser ────────────────────────────────────────────────────────────
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dir)           INSTALL_DIR="$2";      shift 2 ;;
            --port)          APP_PORT="$2";          shift 2 ;;
            --db-name)       DB_NAME="$2";           shift 2 ;;
            --db-user)       DB_USER="$2";           shift 2 ;;
            --service-user)  SERVICE_USER="$2";      shift 2 ;;
            --mode)
                case "$2" in
                    standalone|manager|ingest|database) DEPLOY_MODE="$2"; shift 2 ;;
                    *)
                        echo "Invalid --mode value: '$2' (expected: standalone|manager|ingest|database)" >&2
                        exit 1
                        ;;
                esac
                ;;
            --offline)       OFFLINE_MODE=true; NETWORK_OFFLINE=true; shift ;;  # true air-gapped: no phone-home AND no network ops
            --no-phone-home) OFFLINE_MODE=true; shift ;;  # suppress phone-home/registration only (network still used for install)
            --allow-stale-package-index) ALLOW_STALE_INDEX=true; shift ;;  # continue when apt-get update fails
            --purge-broken-dkms) PURGE_BROKEN_DKMS=true; shift ;;  # consent to remove a DKMS package that has wedged dpkg
            --yes|-y)        ASSUME_YES=true;    shift ;;  # non-interactive mode
            --pull)          FORCE_PULL=true;    shift ;;  # ignore local source; fetch latest from GitHub
            --manager-ip)    MANAGER_IP="$2";        shift 2 ;;
            --manager-port)  MANAGER_PORT="$2";      shift 2 ;;
            --node-name)     NODE_NAME="$2";         shift 2 ;;
            --cluster-key)   CLUSTER_KEY="$2";       shift 2 ;;
            --db-host)       DB_HOST_REMOTE="$2";    shift 2 ;;
            --db-port)       DB_PORT_REMOTE="$2";    shift 2 ;;
            --db-password-file) DB_PASSWORD_FILE="$2"; shift 2 ;;
            --enrollment-token) ENROLLMENT_TOKEN="$2"; shift 2 ;;
            --cluster-tls)   CLUSTER_TLS="yes";      shift ;;
            --cluster-ca)    CLUSTER_CA_SRC="$2";    shift 2 ;;
            --cluster-cert)  CLUSTER_NODE_CERT_SRC="$2"; shift 2 ;;
            --cluster-client-key) CLUSTER_NODE_KEY_SRC="$2"; shift 2 ;;
            --ingest-node-ips) INGEST_NODE_IPS="$2"; shift 2 ;;
            --allowed-db-clients) ALLOWED_DB_CLIENTS="$2"; shift 2 ;;
            --phone-home)    PHONE_HOME_EXPLICIT=true; shift ;;
            --ai-endpoints)  AI_ENDPOINTS="$2";      shift 2 ;;
            --tls-cert)      TLS_CERT_PATH="$2";     shift 2 ;;
            --tls-key)       TLS_KEY_PATH="$2";      shift 2 ;;
            --tls-server-name) TLS_SERVER_NAME="$2"; shift 2 ;;
            --enable-cert-ui)  ENABLE_CERT_UI=true;  shift ;;
            --tls-self-signed) TLS_SELF_SIGNED=true; shift ;;
            --allow-plaintext) ALLOW_PLAINTEXT=true; shift ;;
            --enable-beats)    ENABLE_BEATS=true;    shift ;;
            --help|-h)
                echo "Usage: sudo bash install.sh [options]"
                echo ""
                echo "General options:"
                echo "  --dir <path>              Install directory     (default: /opt/exsiem)"
                echo "  --port <n>                App port              (default: 5000)"
                echo "  --db-name <name>          Database name         (default: exsiem_db)"
                echo "  --db-user <user>          DB user               (default: exsiem_user)"
                echo "  --service-user <u>        System user           (default: exsiem)"
                echo "  --allow-stale-package-index  Continue when 'apt-get update' fails, using the"
                echo "                            package index already on disk. Packages may be"
                echo "                            outdated, including missing security updates."
                echo "  --purge-broken-dkms       If a third-party DKMS module (e.g. a leftover"
                echo "                            VirtualBox) has wedged dpkg — kernel packages stuck"
                echo "                            half-configured because the module fails to build —"
                echo "                            remove the package shipping that module so the"
                echo "                            install can proceed. Without this flag the installer"
                echo "                            asks interactively, or stops with instructions."
                echo "  --offline                 True air-gapped install: makes ZERO outbound"
                echo "                            calls — skips apt update/upgrade, Node download,"
                echo "                            and PM2 install (fails fast if Node 22 is not"
                echo "                            already present) and disables phone-home."
                echo "  --no-phone-home           Disable only the phone-home / registration ping"
                echo "                            (installer may still use the network for packages)"
                echo "  --yes, -y                 Non-interactive: accept all defaults / use"
                echo "                            supplied --mode without prompting (CI/IaC)"
                echo "  --pull                    Ignore any local source tree and install the"
                echo "                            latest code from GitHub. Use when re-running the"
                echo "                            installer from an old download — by default a"
                echo "                            local tree always wins, so a stale folder"
                echo "                            reinstalls stale code."
                echo "  --enable-beats            Turn the Beats (Filebeat/Winlogbeat) listener on in"
                echo "                            a NEW .env (BEATS_ENABLED=true). Off by default:"
                echo "                            until BEATS_SHARED_TOKEN, BEATS_TLS_CLIENT_CA or"
                echo "                            BEATS_REQUIRE_SOURCE_MATCH is set, port 5044 accepts"
                echo "                            events from ANY sender that can reach it. An upgrade"
                echo "                            keeps the existing .env's value either way."
                echo ""
                echo "Deployment mode options:"
                echo "  --mode <mode>             standalone | manager | ingest | database"
                echo "  --manager-ip <ip>         Manager Node IP (ingest/manager modes)"
                echo "  --manager-port <port>     Manager port          (default: 5000)"
                echo "  --node-name <name>        Ingest node name"
                echo "  --cluster-key <key>       Cluster shared secret (ingest mode)"
                echo "  --db-host <host>          Remote database host (manager: use it instead of a"
                echo "                            local PostgreSQL; ingest: default = --manager-ip)"
                echo "  --db-port <port>          Remote database port  (default: 5432)"
                echo "  --db-password-file <f>    File holding the remote database user's password"
                echo "                            (or EXSIEM_DB_PASSWORD in the environment; a re-run"
                echo "                            reuses the previous .env's). Never on the command line."
                echo "  --enrollment-token <t>    Ingest: token that binds this node to a tenant"
                echo "  --cluster-tls             Manager: generate the cluster PKI and require TLS+mTLS;"
                echo "                            ingest: the manager uses cluster TLS (needs the next three)"
                echo "  --cluster-ca <f>          Ingest: the manager's cluster CA certificate"
                echo "  --cluster-cert <f>        Ingest: this node's client certificate"
                echo "  --cluster-client-key <f>  Ingest: this node's client key"
                echo "  --ingest-node-ips <list>  Manager: ingest node IPs to pre-authorize"
                echo "  --allowed-db-clients <l>  Database: Manager/Ingest IPs or CIDRs allowed to connect"
                echo "  --phone-home              Turn phone-home back on when the existing .env has"
                echo "                            EXSIEM_OFFLINE=true (a re-run otherwise keeps it)"
                echo "  --ai-endpoints <urls>     Comma-separated AI endpoint URLs"
                echo ""
                echo "Transport (standalone and manager modes must choose ONE):"
                echo "  --tls-self-signed         Generate a 10-year self-signed cert + key in"
                echo "                            /etc/exsiem/tls and serve HTTPS from the first"
                echo "                            boot (recommended default). Replace it later from"
                echo "                            System -> Certificates, or re-run with"
                echo "                            --tls-cert/--tls-key. Agents must pin or trust it."
                echo "  --tls-cert <path>         Path to PEM-encoded X.509 server cert (full chain)"
                echo "  --tls-key  <path>         Path to PEM-encoded private key (with --tls-cert)"
                echo "  --allow-plaintext         LAB ONLY. Serve plain HTTP: logins, session cookies,"
                echo "                            API keys and every log record cross the network"
                echo "                            unencrypted. Never on a shared network."
                echo "  --tls-server-name <host>  ServerName for the HTTPS vhost (default: _)"
                echo "  --enable-cert-ui          Allow admins to replace the TLS cert from the"
                echo "                            System -> Certificates in one click (scoped root helper)"
                echo "  Without one of the three, the installer asks on a terminal and refuses"
                echo "  everywhere else (a pipe, --yes, CI) before changing anything on the host."
                echo "  With TLS, nginx listens on 443, redirects HTTP -> HTTPS, and the app sets"
                echo "  COOKIE_SECURE=true; a standalone install also binds the app to loopback."
                echo "  Ingest and database nodes have no web front door and take no transport flag."
                echo ""
                echo "Env vars: EXSIEM_INSTALL_DIR, EXSIEM_PORT, EXSIEM_DB_NAME,"
                echo "          EXSIEM_DB_USER, EXSIEM_SERVICE_USER"
                exit 0
                ;;
            *) echo "Unknown option: $1. Use --help for usage."; exit 1 ;;
        esac
    done
}

# ── Installer Logging ──────────────────────────────────────────────────────────
# Short-circuit before opening any system log files when the user only wants
# help. Previously --help triggered the log preamble + 'started' banner,
# created /var/log/exsiem-installer/install.log as root, and confused
# permission-denied messages when re-run as a non-root user later.
for _arg in "$@"; do
    if [[ "$_arg" == "--help" || "$_arg" == "-h" ]]; then
        # Defer help text printing to parse_args (which knows the full set
        # of flags). It calls exit 0 after printing. main() below dispatches
        # there as the first step.
        _SUPPRESS_LOG=1
        break
    fi
done

# ROOT-WRITTEN SCRATCH FILES GO IN A PRIVATE DIRECTORY, NOT AT FIXED /tmp PATHS.
# A fixed path in a world-writable sticky directory is pre-creatable by any local
# user. The 2.1388.0 assessment reproduced an install FAILURE that way
# (EXSIEM-108-002): a file planted at the old fixed /tmp/drizzle-push.log that
# could not write made the schema push report failure and exit 1. The worse case
# it did not attempt is a SYMLINK there — `>` follows one, so the root shell's
# redirect would have truncated whatever it pointed at, and `touch` plus
# `chmod 600` on the install-log fallback would have chmod'd the target.
# mktemp -d is unguessable and 0700. It is NOT removed on exit: the installer
# prints these paths when a step fails and the operator needs to read them.
#
# …AND ITS PARENT MUST BE ONE ONLY ROOT CAN CHANGE (EXSIEM-109-014). The parent
# used to be whatever TMPDIR the root shell inherited — `sudo -E`, `su` without
# `-`, or a root shell with TMPDIR set all carry the caller's. A 0700 directory
# is private only while its parent is: the parent's owner can rename it away and
# put a directory of their own, holding a symlink at drizzle-push.log, in its
# place, and every later root redirect into it follows that link. So an inherited
# TMPDIR is used only when it and every directory above it are owned by root (or
# by whoever runs this) and are writable by nobody else — or are sticky, like
# /tmp. Anything else falls back to /tmp and says so. TMPDIR is then exported as
# the checked parent, so npm, git, gpg and every other mktemp in this script
# inherit the checked one, not the caller's.
exsiem_trusted_tmp_parent() {
    local dir at st owner mode
    # The physical path, symlinks resolved, with shell builtins only.
    dir="$(CDPATH='' cd -P -- "$1" 2>/dev/null && pwd -P)" || return 1
    at="$dir"
    while :; do
        st="$(stat -c '%u %a' -- "$at" 2>/dev/null)" || return 1
        owner="${st%% *}"; mode="${st##* }"
        [[ "$owner" == 0 || "$owner" == "$EUID" ]] || return 1
        # Writable by group or others, and not sticky: they can replace what root puts in it.
        (( (8#$mode & 8#022) == 0 || (8#$mode & 8#1000) != 0 )) || return 1
        [[ "$at" == / ]] && break
        at="$(dirname -- "$at")"
    done
    printf '%s\n' "$dir"
}
_EXSIEM_TMP_NOTE=""
_exsiem_tmp_parent=/tmp
if [[ -n "${TMPDIR:-}" ]]; then
    if _exsiem_checked="$(exsiem_trusted_tmp_parent "$TMPDIR")"; then
        _exsiem_tmp_parent="$_exsiem_checked"
    else
        _EXSIEM_TMP_NOTE="TMPDIR=${TMPDIR} is not a directory only root can change (owner, mode, or a parent of it) — using /tmp for the installer's scratch files instead."
    fi
fi
export TMPDIR="$_exsiem_tmp_parent"
EXSIEM_TMPDIR="$(mktemp -d "$TMPDIR/exsiem-install.XXXXXXXX")" || { echo "ERROR: could not create a scratch directory under $TMPDIR" >&2; exit 1; }
chmod 700 "$EXSIEM_TMPDIR" 2>/dev/null || true

INSTALLER_LOG_DIR="/var/log/exsiem-installer"
INSTALL_LOG="$INSTALLER_LOG_DIR/install.log"
if [[ -z "${_SUPPRESS_LOG:-}" ]]; then
    mkdir -p "$INSTALLER_LOG_DIR" 2>/dev/null || true
    touch "$INSTALL_LOG" 2>/dev/null || INSTALL_LOG="$EXSIEM_TMPDIR/install.log"
    # 0600: the captured output includes the DATABASE_URL (with password) and
    # the CLUSTER_KEY, so the install log must not be world-readable.
    chmod 600 "$INSTALL_LOG" 2>/dev/null || true
    # Tee all stdout+stderr to the install log (strip ANSI colours in log file)
    exec > >(tee -a >(sed 's/\x1b\[[0-9;]*m//g' >> "$INSTALL_LOG")) 2>&1
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ExSIEM installer started (log: $INSTALL_LOG)"
    if [[ -n "$_EXSIEM_TMP_NOTE" ]]; then echo "[WARN]  $_EXSIEM_TMP_NOTE"; fi
fi

# ── Helpers ────────────────────────────────────────────────────────────────────
print_status()  { echo -e "${BLUE}[INFO]${NC}  $1"; }
print_success() { echo -e "${GREEN}[OK]${NC}    $1"; }
print_warning() { echo -e "${YELLOW}[WARN]${NC}  $1"; }
print_error()   { echo -e "${RED}[ERROR]${NC} $1" >&2; }
print_step()    { echo -e "\n${BOLD}── $1${NC}"; }
# log() is an alias for print_status — used throughout install and update paths
log()           { print_status "$*"; }

# Ensure hostname resolves to prevent sudo warnings
_ensure_hostname_resolves() {
    local _hn
    _hn=$(hostname 2>/dev/null || true)
    if [ -n "$_hn" ] && ! grep -qF "$_hn" /etc/hosts 2>/dev/null; then
        echo "127.0.0.1 $_hn" >> /etc/hosts
        print_status "Added ${_hn} to /etc/hosts for clean sudo resolution"
    fi
}
_ensure_hostname_resolves

on_error() {
    echo ""
    print_error "Installation failed on line $1."
    print_error "Fix the issue above, then re-run: sudo bash install.sh"
    echo ""
    print_error "Troubleshooting:"
    print_error "  1. Install log:     ${INSTALL_LOG}"
    print_error "  2. Recent journal:  journalctl -xe -n 100"
    if [[ -d "${INSTALL_DIR:-/opt/exsiem}" ]]; then
        print_error "  3. Validate state:  sudo bash ${INSTALL_DIR:-/opt/exsiem}/tools/validate-install.sh"
        print_error "  4. Auto-fix gaps:   sudo bash ${INSTALL_DIR:-/opt/exsiem}/tools/validate-install.sh --fix"
    fi
    print_error "  5. File an issue:   ${GITHUB_ISSUES}"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [FATAL] Installation failed on line $1" >> "$INSTALL_LOG"
}
trap 'on_error $LINENO' ERR

# Service helpers — work with systemd (real Ubuntu) and without (containers/CI)
# Check for the systemd runtime directory — more reliable than is-system-running,
# which can hang or return "offline" in restricted VMs and containers.
_has_systemd() { command -v systemctl &>/dev/null && [[ -d /run/systemd/system ]]; }

# The app's own port serves HTTPS when cluster TLS gave it a serving certificate
# (server/routes.ts creates an https server then). Every installer probe and the
# nginx upstream ask in the scheme it actually speaks, verified against the
# cluster CA (INS-03) — plain http:// to that port fails on every request.
_env_value() { grep -E "^$1=" "$INSTALL_DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-; }
backend_scheme() { [[ -n "$(_env_value EXSIEM_CLUSTER_TLS_CERT)" ]] && echo https || echo http; }
backend_health_ok() {  # [max-time]
    local scheme ca args=()
    scheme=$(backend_scheme)
    if [[ "$scheme" == https ]]; then
        ca=$(_env_value EXSIEM_CLUSTER_CA); [[ -n "$ca" && -f "$ca" ]] && args=(--cacert "$ca")
    fi
    curl -sf --max-time "${1:-5}" "${args[@]}" "${scheme}://127.0.0.1:${APP_PORT}/api/health" >/dev/null 2>&1
}

svc_start() {
    if _has_systemd; then
        systemctl start "$1"
    elif [[ "$1" == "postgresql" ]] && command -v pg_ctlcluster &>/dev/null; then
        local pg_ver; pg_ver=$(_pg_major || true)
        { [[ -n $pg_ver ]] && pg_ctlcluster "$pg_ver" main start 2>/dev/null; } || service postgresql start 2>/dev/null || true
    elif [[ "$1" == "postgresql" ]] && is_rhel && command -v pg_ctl &>/dev/null; then
        # RHEL has one cluster and no pg_ctlcluster: start it the way its unit does.
        ( cd / && sudo -u postgres pg_ctl -D "$PG_DATA_RHEL" -l "$PG_DATA_RHEL/startup.log" -w start >/dev/null 2>&1 ) || true
    else
        service "$1" start 2>/dev/null || true
    fi
}

svc_enable() {
    _has_systemd && systemctl enable "$1" 2>/dev/null || true
}

svc_reload() {
    if _has_systemd; then
        systemctl reload "$1" 2>/dev/null && return 0
    fi
    # Fallbacks for environments without systemd (Docker, sandboxes, init).
    # nginx supports an in-binary reload signal which doesn't need any init —
    # but `nginx -s reload` is a no-op (and fails) when no master is running.
    # In no-systemd sandboxes the earlier `service nginx start` can flake, so
    # start the master here if it isn't running rather than silently leaving
    # the reverse proxy down.
    if [[ "$1" == "nginx" ]] && command -v nginx >/dev/null 2>&1; then
        if pgrep -x nginx >/dev/null 2>&1; then
            nginx -s reload 2>/dev/null && return 0
        else
            nginx 2>/dev/null && return 0
        fi
    fi
    if command -v service >/dev/null 2>&1; then
        service "$1" reload 2>/dev/null && return 0
    fi
    return 0
}

# Poll until PostgreSQL accepts connections, or give up after ~30s.
# Returns 0 if PG is ready, 1 if it never came up. Safe to call before any psql.
wait_for_postgres() {
    local max_attempts=30
    local i=0
    while (( i < max_attempts )); do
        if sudo -u postgres pg_isready -q 2>/dev/null; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}

# PostgreSQL major version of the cluster this host runs. Never hardcoded:
# Ubuntu 22.04 ships 14, 24.04 ships 16 and 26.04 ships 18, and a host upgraded
# in place keeps whatever cluster it had. The cluster registry is authoritative for what is
# actually installed; the client binary and the config tree are fallbacks for
# a half-installed host where postgresql-common is not answering yet.
_pg_major() {
    local v
    v=$(pg_lsclusters -h 2>/dev/null | awk '{print $1; exit}')
    [[ -n $v ]] || v=$(psql --version 2>/dev/null | awk '{print $3}' | cut -d. -f1)
    if [[ -z $v ]]; then
        local d
        for d in "${EXSIEM_PG_CONF_DIR:-/etc/postgresql}"/[0-9]*/; do
            [[ -d $d ]] || continue
            d=${d%/}; d=${d##*/}
            [[ -z $v || $d -gt $v ]] && v=$d
        done
    fi
    [[ -n $v ]] || return 1
    printf '%s' "$v"
}

# Restart PostgreSQL with systemd (real Ubuntu) or without it (containers, CI,
# chroots). Returns non-zero when nothing could restart it, so a caller that is
# about to trust the database can check instead of assuming.
_pg_restart() {
    if _has_systemd; then
        systemctl restart postgresql 2>/dev/null && return 0
    fi
    local v
    v=$(_pg_major || true)
    if [[ -n $v ]] && command -v pg_ctlcluster &>/dev/null; then
        pg_ctlcluster "$v" main restart 2>/dev/null && return 0
    fi
    if is_rhel && command -v pg_ctl &>/dev/null; then
        ( cd / && sudo -u postgres pg_ctl -D "$PG_DATA_RHEL" -l "$PG_DATA_RHEL/startup.log" -w restart >/dev/null 2>&1 ) && return 0
    fi
    service postgresql restart 2>/dev/null
}

# ── Root check ─────────────────────────────────────────────────────────────────
check_root() {
    [[ $EUID -eq 0 ]] || { print_error "Run as root: sudo bash install.sh"; exit 1; }
}

# ── OS identity ────────────────────────────────────────────────────────────────
# `lsb_release` is a python3 script from the OPTIONAL `lsb-release` package. It
# is absent from every minimal Ubuntu image — the cloud/container/debootstrap
# bases a new operator is most likely to start from. The installer used it as
# its only source of OS identity, so a genuine Ubuntu 24.04 host was told
# "Ubuntu 24.04 LTS or newer required" and refused to install, with the offered
# escape hatch named EXSIEM_ALLOW_UNSUPPORTED_OS — on a fully supported OS.
#
# /etc/os-release is the systemd-standard file, present on every Ubuntu image
# with no package to install, so it is the primary source and lsb_release is
# only a fallback. EXSIEM_OS_RELEASE_FILE exists so
# tests/installer-os-detection.test.sh can exercise the host matrix without a
# container per case; production always reads /etc/os-release.
_os_release_field() {
    local key="$1" file="${EXSIEM_OS_RELEASE_FILE:-/etc/os-release}" line value
    [[ -r "$file" ]] || return 1
    # Parsed, never sourced: /etc/os-release is shell-shaped but is not ours,
    # and sourcing it would execute whatever a derivative put in there.
    line=$(grep -m1 "^${key}=" "$file" 2>/dev/null) || return 1
    value=${line#*=}
    value=${value%\"}; value=${value#\"}      # strip optional double quotes
    value=${value%\'}; value=${value#\'}      # …or single quotes
    [[ -n "$value" ]] || return 1
    printf '%s' "$value"
}

# Ubuntu release codename (noble, plucky, …) for apt repositories that key off
# it. Same order as above: os-release first, lsb_release only if it is missing.
_ubuntu_codename() {
    _os_release_field VERSION_CODENAME && return 0
    command -v lsb_release &>/dev/null && lsb_release -c -s 2>/dev/null && return 0
    return 1
}

# ── OS check ───────────────────────────────────────────────────────────────────
# Which family an ID / ID_LIKE pair belongs to. Prints debian, rhel or nothing.
_os_family_of() {  # $1 = ID, $2 = ID_LIKE
    case " $1 $2 " in
        *" ubuntu "*|*" debian "*) echo debian ;;
        *" rhel "*|*" rocky "*|*" almalinux "*|*" centos "*|*" fedora "*) echo rhel ;;
    esac
}

# Everything that is a different NAME or PATH on the RHEL family, set once.
_apply_os_layout() {
    if is_rhel; then
        # RHEL's nginx reads /etc/nginx/conf.d/*.conf and has no sites-enabled.
        # The site file still lives where it does on Ubuntu (a directory this
        # installer creates), and is linked into conf.d under a .conf name.
        NGINX_ENABLED="/etc/nginx/conf.d"
        NGINX_SITE_LINK="exsiem.conf"
        CRON_SERVICE="crond"
    fi
}

check_os() {
    local id="" ver="" like="" rel
    id=$(_os_release_field ID || true)
    ver=$(_os_release_field VERSION_ID || true)
    like=$(_os_release_field ID_LIKE || true)
    if [[ -z $ver ]] && command -v lsb_release &>/dev/null; then
        id=$(lsb_release -is 2>/dev/null | tr '[:upper:]' '[:lower:]')
        ver=$(lsb_release -rs 2>/dev/null)
    fi
    OS_ID="$id"; OS_VERSION="$ver"; OS_MAJOR="${ver%%.*}"
    # The family decides which package manager, firewall and paths every later
    # step uses, so it is settled before the support check — the override below
    # still has to know whether this is an apt host or a dnf one.
    OS_FAMILY=$(_os_family_of "$id" "$like")
    [[ -n "$OS_FAMILY" ]] || OS_FAMILY="debian"
    _apply_os_layout

    # Escape hatch for CI / non-production images (e.g. testing the rest of the
    # installer on a base image that is not a supported release). Prints a
    # loud warning and proceeds.
    # NOT for production — documented only in CONTRIBUTING, not the install docs.
    if [[ "${EXSIEM_ALLOW_UNSUPPORTED_OS:-}" == "1" ]]; then
        print_warning "EXSIEM_ALLOW_UNSUPPORTED_OS=1 — skipping the supported-release check."
        print_warning "This is UNSUPPORTED: TimescaleDB/glibc/Node mismatches may break the install."
        return 0
    fi

    # ExSIEM supports exactly these host releases, each opted in on purpose:
    #   Ubuntu 22.04 LTS (jammy)    — ships PostgreSQL 14
    #   Ubuntu 24.04 LTS (noble)    — ships PostgreSQL 16
    #   Ubuntu 26.04 LTS (resolute) — ships PostgreSQL 18
    #   Red Hat Enterprise Linux 9 and 10, and the two rebuilds of them this is
    #   exercised on, Rocky Linux and AlmaLinux — PostgreSQL 16 on both (the
    #   postgresql:16 module stream on 9, the default on 10)
    #
    # This is deliberately a LIST, not a ">= 22.04" floor. A floor silently
    # opts every future release into a support claim nobody has tested — the
    # interim releases (22.10, 23.04, 23.10, 24.10, 25.04, 25.10, 26.10, …)
    # ship newer glibc/Node/PostgreSQL combinations and are EOL nine months
    # after release. Widening this is a decision to test and support another
    # release, so it is made here, on purpose, one release at a time: add the
    # VERSION_ID below, flip the matching assertion in
    # tests/installer-os-detection.test.sh, and update the install docs in the
    # same commit.
    #
    # 22.04 was removed once and is back on measurement, not on optimism. What
    # the comment here used to blame — "TimescaleDB / glibc / Node mismatches" —
    # was checked against a real jammy image: NodeSource serves the
    # release-agnostic `nodistro` channel, glibc 2.35 clears Node 22's 2.28
    # floor, every package this installer needs exists in the jammy archive,
    # and nginx 1.18 takes the `listen 443 ssl http2` form this installer
    # writes. What is genuinely different is PostgreSQL 14 instead of 16 — so
    # the schema push, the 44 SQL migrations and a server boot were run against
    # a live PostgreSQL 14 before this line changed. TimescaleDB is the one
    # thing that may be absent on jammy; it is optional, and a channel or
    # package that is missing is reported by name and the install continues on
    # plain PostgreSQL.
    #
    # Point releases are the SAME release: VERSION_ID is "24.04" on 24.04.1
    # through 24.04.4 and "26.04" on every 26.04.x, so a whole LTS line matches.
    # The RHEL family numbers its point releases in VERSION_ID (9.4, 9.6, 10.0);
    # the MAJOR is the release line, and it is the major that is listed.
    local -a supported=("22.04" "24.04" "26.04")
    local -a supported_el=("9" "10")
    local supported_text="Ubuntu 22.04 LTS, 24.04 LTS or 26.04 LTS, or Red Hat Enterprise Linux / Rocky Linux / AlmaLinux 9 or 10"

    # Say what is actually wrong. The old message blamed the Ubuntu version even
    # when the real problem was that nothing could report a version at all.
    if [[ -z $ver ]]; then
        print_error "Could not identify this operating system: neither /etc/os-release nor lsb_release reported a version."
        print_error "ExSIEM supports ${supported_text} only.  (set EXSIEM_ALLOW_UNSUPPORTED_OS=1 to override for CI)"
        exit 1
    fi

    # The ID is matched by name: Fedora 41 also parses to a major >= 24, and
    # CentOS Stream 9 and Oracle Linux 9 parse to major 9 without being a
    # release this is exercised on.
    case "$id" in
        ubuntu)
            for rel in "${supported[@]}"; do
                if [[ $ver == "$rel" ]]; then
                    print_success "Ubuntu $ver LTS"
                    return 0
                fi
            done
            print_error "${supported_text} required — these are the only releases ExSIEM supports. This host reports: Ubuntu ${ver}  (set EXSIEM_ALLOW_UNSUPPORTED_OS=1 to override for CI)"
            exit 1
            ;;
        rhel|rocky|almalinux)
            local el_name="Red Hat Enterprise Linux"
            [[ $id == rocky ]] && el_name="Rocky Linux"
            [[ $id == almalinux ]] && el_name="AlmaLinux"
            for rel in "${supported_el[@]}"; do
                if [[ $OS_MAJOR == "$rel" ]]; then
                    print_success "${el_name} ${ver}"
                    return 0
                fi
            done
            print_error "${supported_text} required — these are the only releases ExSIEM supports. This host reports: ${el_name} ${ver}  (set EXSIEM_ALLOW_UNSUPPORTED_OS=1 to override for CI)"
            exit 1
            ;;
    esac
    print_error "${supported_text} required. This host reports: ${id:-unknown} ${ver}  (set EXSIEM_ALLOW_UNSUPPORTED_OS=1 to override for CI)"
    exit 1
}

# ── Pre-flight checks ──────────────────────────────────────────────────────────
# Third-party DKMS kernel modules (classic case: a VirtualBox left over from
# this machine's desktop days) try to rebuild on every kernel update. When one
# can't build against the newest installed kernel, every apt operation this
# installer runs prints alarming multi-line "dkms autoinstall ... fail!" blocks
# — foreign noise that lands mid-install and reads like an ExSIEM failure. It
# is NOT: ExSIEM installs no kernel modules and no DKMS packages. Surface the
# situation once, up front, with the removal command — and never touch the
# module ourselves, since on some hosts (a hypervisor, a GPU box with out-of-
# tree drivers) it is load-bearing software only the operator may remove.
_warn_stale_dkms_modules() {
    is_rhel && return 0   # a wedged dpkg is what this detects; dnf has no such state
    command -v dkms &>/dev/null || return 0
    local _dkms_out _newest_kernel _m _stale=""
    _dkms_out=$(dkms status 2>/dev/null || true)
    [[ -n "$_dkms_out" ]] || return 0
    _newest_kernel=$(find /lib/modules -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | sort -V | tail -1)
    [[ -n "$_newest_kernel" ]] || return 0
    for _m in $(cut -d'/' -f1 <<<"$_dkms_out" | cut -d',' -f1 | sort -u); do
        grep -E "^${_m}[/,]" <<<"$_dkms_out" | grep -F "$_newest_kernel" | grep -q 'installed' \
            || _stale+="${_m} "
    done
    [[ -n "$_stale" ]] || return 0
    print_warning "DKMS kernel module(s) not built for kernel ${_newest_kernel}: ${_stale}— third-party host software, NOT installed by or needed for ExSIEM."
    print_warning "  Expect 'dkms autoinstall ... fail!' blocks in the apt output below; they do NOT stop this install."
    print_warning "  If unneeded, remove before/after installing (e.g. VirtualBox: apt purge 'virtualbox*' && rm -rf /var/lib/dkms/virtualbox)."

    # Escalation: on some hosts the failing build doesn't stay cosmetic — the
    # kernel packages' own postinst runs the DKMS build, the build's failure
    # fails the postinst, and the kernel packages get stuck half-configured.
    # From then on EVERY 'apt-get install' on the host (PostgreSQL, nginx, …)
    # exits non-zero until the state is cleared, so proceeding would abort the
    # install partway with the real cause buried pages back. Detect that state
    # now and clear it with the operator's consent (interactive yes or
    # --purge-broken-dkms), removing ONLY the package shipping the broken
    # module. Without consent: stop before mutating the host, with the fix.
    local _audit
    _audit=$(dpkg --audit 2>/dev/null || true)
    { [[ -n "$_audit" ]] && grep -qE 'linux-(image|headers)' <<<"$_audit"; } || return 0

    print_error "The package system is wedged: kernel packages cannot finish configuring because the '${_stale% }' DKMS build fails on kernel ${_newest_kernel}."
    print_error "Until this is cleared, every package this installer needs (PostgreSQL, nginx, ...) will fail to install."

    local _consent=no _reply=""
    if [[ "$PURGE_BROKEN_DKMS" == "true" ]]; then
        _consent=yes
    elif [[ -t 0 ]]; then
        read -rp "  Remove the broken DKMS package(s) for [${_stale% }] now to unblock the install? [y/N]: " _reply || _reply=""
        [[ "$_reply" =~ ^[Yy] ]] && _consent=yes
    fi
    if [[ "$_consent" != "yes" ]]; then
        print_error "Fix manually, then re-run the installer:"
        for _m in $_stale; do
            echo "    sudo apt purge -y '${_m}*' && sudo rm -rf /var/lib/dkms/${_m}" >&2
        done
        echo "    sudo dpkg --configure -a" >&2
        echo "  (or re-run this installer with --purge-broken-dkms to have it do exactly that)" >&2
        exit 1
    fi
    # Order matters on a wedged host. apt itself is blocked here: an
    # 'apt-get purge' would first try to configure the stuck kernel packages,
    # whose postinst re-runs the failing DKMS build, and abort before removing
    # anything. So: (1) unregister the module from DKMS — the hooks then have
    # nothing to build; (2) dpkg --configure -a now completes, unwedging dpkg;
    # (3) only then purge the owning package through a working apt.
    for _m in $_stale; do
        rm -rf "/var/lib/dkms/${_m}"
    done
    dpkg --configure -a 2>/dev/null || true
    for _m in $_stale; do
        # Resolve the package shipping this module: <module>-dkms by
        # convention, else whoever owns the module source under /usr/src.
        local _own_pkg=""
        if dpkg -s "${_m}-dkms" &>/dev/null; then
            _own_pkg="${_m}-dkms"
        else
            _own_pkg=$(dpkg -S /usr/src/"${_m}"-* 2>/dev/null | head -1 | cut -d: -f1) || true
        fi
        if [[ -n "$_own_pkg" ]]; then
            print_status "Purging ${_own_pkg} (ships the broken '${_m}' DKMS module)..."
            DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" purge -y "$_own_pkg" 2>&1 | tail -5 || true
        fi
    done
    dpkg --configure -a 2>/dev/null || true
    if [[ -z "$(dpkg --audit 2>/dev/null)" ]]; then
        print_success "Package system unwedged: broken DKMS module(s) removed, kernel packages configured."
    else
        print_error "dpkg still reports broken packages after removing the DKMS module(s):"
        dpkg --audit >&2 2>/dev/null || true
        print_error "Resolve with 'sudo dpkg --configure -a', then re-run the installer."
        exit 1
    fi
}

preflight_checks() {
    print_step "Pre-flight checks"

    # Disk space — check the filesystem that will actually hold INSTALL_DIR
    # (overridable via --dir, and possibly a separate mount from /), walking
    # up to the nearest existing ancestor since INSTALL_DIR may not exist yet.
    local free_gb _disk_target="$INSTALL_DIR"
    while [[ ! -d "$_disk_target" && "$_disk_target" != "/" ]]; do
        _disk_target=$(dirname "$_disk_target")
    done
    free_gb=$(df -BG "$_disk_target" | awk 'NR==2 {gsub("G",""); print $4}')
    # Validate df's value before trusting it (F-011). Overlay/tmpfs/sandbox mounts
    # report an unlimited-space sentinel (e.g. 8589934591 GB = 2^33-1), and an
    # unusual/erroring FS can yield empty/non-numeric output — which would both
    # print a nonsense figure AND make the bare `-ge` test raise "integer
    # expression expected" and spuriously exit. Only enforce/print a credible
    # value (≤ 1 PB); otherwise treat free space as unknown and soft-pass.
    if [[ "$free_gb" =~ ^[0-9]+$ && "$free_gb" -le 1048576 ]]; then
        [[ "$free_gb" -ge "$MIN_DISK_GB" ]] || \
            { print_error "Need ${MIN_DISK_GB}GB free disk on $_disk_target (have ${free_gb}GB)."; exit 1; }
        print_success "Disk: ${free_gb}GB free on $_disk_target"
    else
        print_warning "Disk: free space on $_disk_target is unknown (overlay/virtual filesystem) — skipping disk check"
    fi

    # RAM
    local ram_mb
    ram_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)
    if [[ "$ram_mb" -lt "$MIN_RAM_MB" ]]; then
        print_warning "Low RAM: ${ram_mb}MB (${MIN_RAM_MB}MB recommended)"
    else
        print_success "RAM: ${ram_mb}MB"
    fi

    _warn_stale_dkms_modules

    # Ensure required tools are present. In --offline (air-gap) mode we must make
    # ZERO outbound calls and change NOTHING on the host before offline_preflight
    # gets its say — so we do NOT apt-install here. Any missing base tool is left
    # for offline_preflight to report in its unified missing-prerequisite list and
    # fail fast, host untouched. (preflight_checks runs before offline_preflight,
    # so an apt-get here would violate both guarantees.)
    local missing=()
    mapfile -t missing < <(_missing_base_tools)
    if [[ ${#missing[@]} -gt 0 ]]; then
        if [[ "$NETWORK_OFFLINE" == "true" ]]; then
            print_warning "Offline mode: missing base tools (${missing[*]}) will be reported by the offline preflight — not installing."
        else
            print_status "Installing: ${missing[*]}"
            if is_rhel; then
                _dnf_install_or_die "${missing[@]}"
            else
            # Non-fatal refresh, but self-heal stale installer-managed repos
            # (leftover TimescaleDB/NodeSource entries from a previous run)
            # so the tool install below isn't gambling on a poisoned index.
            local _pf_err=""
            if ! _pf_err=$(apt-get update -qq 2>&1 >/dev/null); then
                if _quarantine_broken_managed_repos "$_pf_err"; then
                    apt-get update -qq || true
                fi
            fi
            apt-get "${APT_LOCK_WAIT[@]}" install -y "${missing[@]}" -qq
            fi
        fi
    fi
    if is_rhel && [[ "$NETWORK_OFFLINE" != "true" ]]; then
        _rhel_optional_msitools
    fi
    if [[ "$NETWORK_OFFLINE" != "true" ]]; then
        _optional_osslsigncode
    fi

    # Port collision check. If something else is already bound on $APP_PORT
    # (commonly: another node app, podman/docker, or a leftover exsiem from
    # a partial install) the new install will look successful but the service
    # will fail to bind, leading to a confusing "started but not healthy"
    # state. Detect early and fail clearly. Exempt our own service so a
    # re-run on a healthy install isn't blocked.
    if command -v ss &>/dev/null; then
        local _port_owner _port_pids
        _port_owner=$(ss -tlnp 2>/dev/null | awk -v p=":${APP_PORT}\$" '$4 ~ p {print $0}' | head -1)
        if [[ -n "$_port_owner" ]]; then
            # `ss -tlnp` shows the process name but truncates the command line,
            # so we can't pattern-match dist/index.js on it directly. Pull the
            # PIDs out of the LISTEN rows and read /proc/<pid>/cmdline (also
            # owner UID) to decide whether the bound process is ours.
            _port_pids=$(ss -tlnp 2>/dev/null | awk -v p=":${APP_PORT}\$" '$4 ~ p {print $0}' | \
                grep -oP 'pid=\K[0-9]+' | sort -u)
            local _ours=false
            for _pid in $_port_pids; do
                if [[ -r "/proc/${_pid}/cmdline" ]]; then
                    # Match the actual ExSIEM entry point only. A bare "exsiem"
                    # substring would misclassify an unrelated process that merely
                    # has the word in its command line as "ours" — so the installer
                    # would proceed and later fail to bind, instead of printing the
                    # clear "port in use by another process" error. A genuine ExSIEM
                    # process also matches the service-user UID check below.
                    if tr '\0' ' ' < "/proc/${_pid}/cmdline" 2>/dev/null | grep -q -E "dist/index\.js"; then
                        _ours=true; break
                    fi
                fi
                # Owner UID matches the service user → almost certainly us
                local _uid
                _uid=$(stat -c %U "/proc/${_pid}" 2>/dev/null || true)
                if [[ "$_uid" == "$SERVICE_USER" ]]; then
                    _ours=true; break
                fi
            done
            if [[ "$_ours" == true ]]; then
                print_status "Port ${APP_PORT} already bound by an existing ExSIEM process — will be replaced"
            else
                print_error "Port ${APP_PORT} is already in use by another process:"
                print_error "  $_port_owner"
                print_error "  Stop that service first, or rerun with --port <other-port>"
                exit 1
            fi
        fi
    fi

    # HTTP/HTTPS reverse-proxy port preflight (audit F3). The installer sets up
    # Nginx on :80 (and :443 with TLS). If another web server (apache2, a
    # container, a stray nginx from a different stack) already owns those ports,
    # configure_nginx later fails in a confusing way. Detect it now. A
    # pre-existing nginx is fine — the installer manages its own site config.
    if command -v ss &>/dev/null; then
        local _proxy_ports=(80)
        [[ ( -n "$TLS_CERT_PATH" && -n "$TLS_KEY_PATH" ) || "$TLS_SELF_SIGNED" == true ]] && _proxy_ports+=(443)
        for _pp in "${_proxy_ports[@]}"; do
            local _row _owner
            _row=$(ss -tlnp 2>/dev/null | awk -v p=":${_pp}\$" '$4 ~ p {print $0}' | head -1)
            [[ -z "$_row" ]] && continue
            _owner=$(printf '%s' "$_row" | grep -oP 'users:\(\("\K[^"]+' | head -1)
            if [[ "$_owner" == "nginx" ]]; then
                print_status "Port ${_pp} already served by nginx — installer will update its config"
            else
                print_error "Port ${_pp} is already in use by '${_owner:-unknown}' (not nginx):"
                print_error "  $_row"
                print_error "  Stop that service (e.g. 'systemctl stop apache2') or free port ${_pp}, then re-run."
                exit 1
            fi
        done
    fi

    print_success "Pre-flight passed"
}

# ── Deployment mode selection ──────────────────────────────────────────────────
select_deployment_mode() {
    # If --mode was already supplied via CLI, just validate and return.
    if [[ -n "$DEPLOY_MODE" ]]; then
        case "$DEPLOY_MODE" in
            standalone|manager|ingest|database) ;;
            *) print_error "Invalid --mode value: $DEPLOY_MODE  (standalone|manager|ingest|database)"; exit 1 ;;
        esac
        print_status "Deployment mode (CLI): $DEPLOY_MODE"
        # A manager given --db-host uses THAT database: it is the CLI form of the
        # interactive "Remote Database Node" choice, which used to stay at
        # DB_LOCATION=1 and provision a local PostgreSQL instead (INS-01).
        if [[ "$DEPLOY_MODE" == "manager" && -n "$DB_HOST_REMOTE" ]]; then
            DB_LOCATION="2"
        fi
        # For non-interactive ingest mode, validate required flags
        if [[ "$DEPLOY_MODE" == "ingest" ]]; then
            [[ -z "$MANAGER_IP" ]]  && { print_error "--manager-ip is required for ingest mode"; exit 1; }
            [[ -z "$CLUSTER_KEY" ]] && { print_error "--cluster-key is required for ingest mode"; exit 1; }
            [[ -z "$NODE_NAME" ]]   && NODE_NAME="ingest-$(hostname -s)"
            [[ -z "$DB_HOST_REMOTE" ]] && DB_HOST_REMOTE="$MANAGER_IP"
        fi
        return 0
    fi

    # Non-interactive mode: default to standalone when --yes is set
    if [[ "$ASSUME_YES" == "true" ]]; then
        DEPLOY_MODE="standalone"
        print_status "Non-interactive mode (--yes): defaulting to standalone"
        return 0
    fi
    # No terminal to ask on (cloud-init, CI, a pipe with no controlling
    # terminal): the default, said out loud. Every prompt below goes through
    # _ask, never a bare `read`: in `curl … | sudo bash` stdin is the pipe, a
    # bare read hit its EOF, and `set -e` ended the README's one-command install
    # right here with exit 1 and no message.
    if ! _can_prompt; then
        DEPLOY_MODE="standalone"
        print_status "No terminal to ask on: defaulting to standalone (--mode chooses another)"
        return 0
    fi

    echo ""
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}  What type of deployment is this?${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
    echo "  1) Standalone     — All-in-one server (recommended for < 30k EPS)"
    echo "  2) Manager Node   — Central control plane (multi-node cluster hub)"
    echo "  3) Ingest Node    — Log collection only; forwards logs to Manager"
    echo "  4) Database Node  — Dedicated PostgreSQL (high-performance, separate host)"
    echo ""

    local choice
    _ask "  Select [1]: " choice
    choice="${choice:-1}"

    case "$choice" in
        1) DEPLOY_MODE="standalone" ;;
        2) DEPLOY_MODE="manager"    ;;
        3) DEPLOY_MODE="ingest"     ;;
        4) DEPLOY_MODE="database"   ;;
        *)
            print_warning "Invalid choice '$choice', defaulting to standalone."
            DEPLOY_MODE="standalone"
            ;;
    esac

    echo ""
    print_success "Deployment mode: $DEPLOY_MODE"

    # ── Mode-specific prompts ────────────────────────────────────────────────
    case "$DEPLOY_MODE" in

        manager)
            echo ""
            echo -e "${BOLD}── Manager Node Configuration${NC}"
            echo ""

            # Auto-detect local IP
            local detected_ip
            detected_ip=$(ip route get 8.8.8.8 2>/dev/null | sed -n '/src/{s/.*src *\([^ ]*\).*/\1/p;q}')
            [[ -z "$detected_ip" ]] && detected_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
            [[ -z "$detected_ip" ]] && detected_ip="<auto-detect failed>"

            _ask "  Enter the IP address other nodes should use to reach this Manager [${detected_ip}]: " MANAGER_IP
            MANAGER_IP="${MANAGER_IP:-$detected_ip}"

            echo ""
            echo "  Database:"
            echo "    1) Local PostgreSQL on this host"
            echo "    2) Remote Database Node"
            _ask "  Select [1]: " DB_LOCATION
            DB_LOCATION="${DB_LOCATION:-1}"

            if [[ "$DB_LOCATION" == "2" ]]; then
                _ask "  Enter Database Node IP/hostname: " DB_HOST_REMOTE
                while [[ -z "$DB_HOST_REMOTE" ]]; do
                    print_warning "Database host is required for remote database."
                    _ask "  Enter Database Node IP/hostname: " DB_HOST_REMOTE
                done
                _ask "  Enter DB port [5432]: " DB_PORT_REMOTE
                DB_PORT_REMOTE="${DB_PORT_REMOTE:-5432}"
            fi

            echo ""
            echo "  AI Endpoints — comma-separated URLs"
            echo "  (e.g. http://192.168.1.5:11434,http://192.168.1.6:11434)"
            _ask "  Press Enter to skip (a local Ollama is found on its own; none means no AI until you add one): " AI_ENDPOINTS

            echo ""
            _ask "  List any Ingest Node IPs to pre-authorize (comma-separated, or Enter to skip): " INGEST_NODE_IPS

            echo ""
            echo "  Cluster transport security (recommended for multi-node):"
            echo "  Encrypt inter-node traffic (log forwarding, control credentials) with"
            echo "  TLS and mutual certificates. The installer generates a cluster CA and a"
            echo "  manager server certificate; use 'exsiem issue-node-cert' to mint a client"
            echo "  certificate for each ingest node. Plaintext cluster traffic is then refused."
            local _cluster_tls_ans=""
            _ask "  Enable TLS + mutual TLS for cluster traffic? [y/N]: " _cluster_tls_ans
            case "${_cluster_tls_ans,,}" in
                y|yes) CLUSTER_TLS="yes" ;;
                *)     CLUSTER_TLS="" ;;
            esac
            ;;

        ingest)
            echo ""
            echo -e "${BOLD}── Ingest Node Configuration${NC}"
            echo ""

            while [[ -z "$MANAGER_IP" ]]; do
                _ask "  Enter Manager Node IP address: " MANAGER_IP
                [[ -z "$MANAGER_IP" ]] && print_warning "Manager IP is required."
            done

            _ask "  Enter Manager port [5000]: " MANAGER_PORT
            MANAGER_PORT="${MANAGER_PORT:-5000}"

            local default_node_name
            default_node_name="ingest-$(hostname -s)"
            _ask "  Enter a name for this ingest node [${default_node_name}]: " NODE_NAME
            NODE_NAME="${NODE_NAME:-$default_node_name}"

            _ask "  Enter Database IP/hostname (or Enter to use Manager IP [${MANAGER_IP}]): " DB_HOST_REMOTE
            DB_HOST_REMOTE="${DB_HOST_REMOTE:-$MANAGER_IP}"

            _ask "  Enter Database port [5432]: " DB_PORT_REMOTE
            DB_PORT_REMOTE="${DB_PORT_REMOTE:-5432}"

            while [[ -z "$CLUSTER_KEY" ]]; do
                _ask "  Enter the CLUSTER_KEY from the Manager's .env file: " CLUSTER_KEY
                [[ -z "$CLUSTER_KEY" ]] && print_warning "CLUSTER_KEY is required."
            done

            echo ""
            echo "  An enrollment token binds this ingest node to a tenant. A superadmin"
            echo "  mints one on the Manager UI (Cluster Management → Add an Ingest Node →"
            echo "  Generate token), or via POST /api/cluster/enrollment-tokens. Without it"
            echo "  this node registers unbound and its forwarded logs are rejected until"
            echo "  it is enrolled."
            _ask "  Enter the enrollment token (or Enter to enroll later): " ENROLLMENT_TOKEN

            echo ""
            echo "  Cluster transport security (EX-003): if the Manager was installed with"
            echo "  TLS enabled, provide the cluster CA and this node's client certificate"
            echo "  (issued on the Manager via 'issue-node-cert.sh'). Traffic then runs over"
            echo "  https with mutual TLS; plaintext is refused."
            local _ingest_tls_ans=""
            _ask "  Is the Manager using cluster TLS? [y/N]: " _ingest_tls_ans
            case "${_ingest_tls_ans,,}" in
                y|yes)
                    CLUSTER_TLS="yes"
                    while [[ -z "$CLUSTER_CA_SRC" || ! -f "$CLUSTER_CA_SRC" ]]; do
                        _ask "  Path to the cluster CA cert (ca.crt): " CLUSTER_CA_SRC
                        [[ -f "$CLUSTER_CA_SRC" ]] || print_warning "File not found: $CLUSTER_CA_SRC"
                    done
                    _ask "  Path to this node's client cert (<name>.crt): " CLUSTER_NODE_CERT_SRC
                    _ask "  Path to this node's client key (<name>.key): " CLUSTER_NODE_KEY_SRC
                    ;;
                *) CLUSTER_TLS="" ;;
            esac
            ;;

        database)
            echo ""
            echo -e "${BOLD}── Database Node Configuration${NC}"
            echo ""

            _ask "  Enter IP addresses of Manager and Ingest nodes that need DB access (comma-separated): " ALLOWED_DB_CLIENTS

            local default_db_name="$DB_NAME"
            _ask "  Enter database name [${default_db_name}]: " db_name_input
            if [[ -n "$db_name_input" ]]; then
                [[ "$db_name_input" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { print_error "Database name must be a valid PostgreSQL identifier (a-z, 0-9, _)"; exit 1; }
                DB_NAME="$db_name_input"
            fi

            local default_db_user="$DB_USER"
            _ask "  Enter database user [${default_db_user}]: " db_user_input
            if [[ -n "$db_user_input" ]]; then
                [[ "$db_user_input" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { print_error "Database user must be a valid PostgreSQL identifier (a-z, 0-9, _)"; exit 1; }
                DB_USER="$db_user_input"
            fi
            ;;

        standalone)
            # No extra prompts needed for standalone
            ;;
    esac

    echo ""
}

# ── Transport policy (audit H-03) ────────────────────────────────────────────────
# Without --tls-cert/--tls-key the installer used to write COOKIE_SECURE=false,
# emit an HTTP-only nginx site, open the whole 'Nginx Full' profile in ufw and
# print http://<ip> as the address to use — a default install that served the
# first admin's password, every session cookie, every API key and every log
# record to whoever shares the network. Plain HTTP is still possible for a lab,
# but it is now a choice the operator states, in a flag or by typing the word,
# and nothing that prints an http:// address calls it production.
#
# Prompting: a pipe on stdin (curl … | sudo bash, a CI runner, cloud-init) is
# not a person, and `read` there consumes the next line of whatever is on the
# pipe — for the piped install, the script's own text. When stdin is not a
# terminal but the process has a controlling one, ask on /dev/tty; when it has
# neither, the decision cannot be made here and the installer stops before it
# has changed anything, saying which flag to add.
_can_prompt() {
    # --yes means "ask me nothing" even on a terminal; it does not mean "pick
    # a transport for me", so the caller then fails closed with the flag list.
    [[ "$ASSUME_YES" != true ]] || return 1
    [[ -t 0 ]] && return 0
    # Root can always -r /dev/tty; only an open proves there is a controlling
    # terminal behind it (ENXIO otherwise).
    { exec 3<>/dev/tty; } 2>/dev/null || return 1
    exec 3>&-
    return 0
}
_ask() {   # _ask <prompt> <varname>: read from stdin when it is a terminal, else from /dev/tty
    local __prompt="$1" __var="$2" __reply=""
    if [[ -t 0 ]]; then
        read -rp "$__prompt" __reply || __reply=""
    else
        read -rp "$__prompt" __reply </dev/tty || __reply=""
    fi
    printf -v "$__var" '%s' "$__reply"
}

select_transport_policy() {
    # Only the modes that get a web front door. An ingest node serves no UI and
    # reaches its manager over the cluster transport (see CLUSTER_TLS); a
    # database node runs no application at all.
    case "${DEPLOY_MODE:-standalone}" in standalone|manager) ;; *) return 0 ;; esac

    if [[ -n "$TLS_CERT_PATH" || -n "$TLS_KEY_PATH" ]]; then
        if [[ -z "$TLS_CERT_PATH" || -z "$TLS_KEY_PATH" ]]; then
            print_error "--tls-cert and --tls-key must be given together (only one was). The old"
            print_error "behaviour — quietly falling back to plain HTTP — is what this check exists to end."
            exit 1
        fi
        [[ "$TLS_SELF_SIGNED" == true ]] && { print_error "--tls-self-signed cannot be combined with --tls-cert/--tls-key"; exit 1; }
        [[ "$ALLOW_PLAINTEXT" == true ]] && { print_error "--allow-plaintext contradicts --tls-cert/--tls-key"; exit 1; }
        [[ -f "$TLS_CERT_PATH" ]] || { print_error "TLS cert not found: $TLS_CERT_PATH"; exit 1; }
        [[ -f "$TLS_KEY_PATH"  ]] || { print_error "TLS key not found: $TLS_KEY_PATH"; exit 1; }
        TRANSPORT_MODE="tls"
    elif [[ "$TLS_SELF_SIGNED" == true ]]; then
        [[ "$ALLOW_PLAINTEXT" == true ]] && { print_error "--tls-self-signed and --allow-plaintext contradict each other"; exit 1; }
        TRANSPORT_MODE="self-signed"
    elif [[ "$ALLOW_PLAINTEXT" == true ]]; then
        TRANSPORT_MODE="plaintext"
    elif _can_prompt; then
        _prompt_transport_policy
    else
        echo "" >&2
        print_error "No transport chosen for this ${DEPLOY_MODE:-standalone} install, and no terminal to ask on."
        print_error "Nothing has been changed. Re-run with exactly one of:"
        print_error "  --tls-self-signed             HTTPS now, with a generated certificate (recommended)"
        print_error "  --tls-cert <crt> --tls-key <key>   HTTPS with a certificate you already have"
        print_error "  --allow-plaintext             plain HTTP — LAB ONLY, credentials and evidence in clear"
        if [[ "$ASSUME_YES" == true ]]; then
            print_error "--yes skips prompts; it does not choose how this server is reached."
        fi
        exit 1
    fi

    case "$TRANSPORT_MODE" in
        tls)         print_success "Transport: HTTPS with the certificate at $TLS_CERT_PATH" ;;
        self-signed) print_success "Transport: HTTPS with a self-signed certificate (generated at install time)" ;;
        plaintext)
            print_warning "Transport: PLAINTEXT HTTP — lab only. Logins, session cookies, API keys and"
            echo "     every log record will cross the network unencrypted. Move to HTTPS with"
            echo "     'sudo bash install.sh --mode ${DEPLOY_MODE:-standalone} --tls-self-signed' when this leaves the lab."
            ;;
    esac
}

_prompt_transport_policy() {
    echo ""
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}  How will browsers and agents reach this server?${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
    echo "  1) HTTPS, self-signed certificate — generated now (recommended). Browsers"
    echo "     warn until it is replaced from System -> Certificates; agents"
    echo "     pin its fingerprint (the summary prints it)."
    echo "  2) HTTPS, my own certificate      — you have a PEM cert (full chain) + key"
    echo "  3) Plain HTTP — LAB ONLY          — logins, session cookies, API keys and"
    echo "     every log record cross the network unencrypted. Never on a shared network."
    echo ""
    local choice="" word=""
    _ask "  Select [1]: " choice
    case "${choice:-1}" in
        1) TLS_SELF_SIGNED=true; TRANSPORT_MODE="self-signed" ;;
        2)
            while [[ -z "$TLS_CERT_PATH" || ! -f "$TLS_CERT_PATH" ]]; do
                _ask "  Path to the PEM certificate (full chain): " TLS_CERT_PATH
                [[ -f "$TLS_CERT_PATH" ]] || print_warning "File not found: ${TLS_CERT_PATH:-<empty>}"
            done
            while [[ -z "$TLS_KEY_PATH" || ! -f "$TLS_KEY_PATH" ]]; do
                _ask "  Path to the PEM private key: " TLS_KEY_PATH
                [[ -f "$TLS_KEY_PATH" ]] || print_warning "File not found: ${TLS_KEY_PATH:-<empty>}"
            done
            TRANSPORT_MODE="tls"
            ;;
        3)
            _ask "  Type 'plaintext' to confirm a lab-only, unencrypted install: " word
            if [[ "$word" != "plaintext" ]]; then
                print_error "Not confirmed — nothing has been changed. Re-run and pick a TLS option, or type plaintext to accept the risk."
                exit 1
            fi
            ALLOW_PLAINTEXT=true; TRANSPORT_MODE="plaintext"
            ;;
        *)
            print_warning "Invalid choice '$choice' — using the self-signed certificate (the safe default)."
            TLS_SELF_SIGNED=true; TRANSPORT_MODE="self-signed"
            ;;
    esac
    echo ""
}

# Mint the self-signed pair for --tls-self-signed, then hand it to the existing
# --tls-cert/--tls-key path (configure_nginx validates and installs it as
# /etc/exsiem/tls/server.{crt,key}; create_env_config sets COOKIE_SECURE=true).
# Runs after the host-mutation guarantees (offline_preflight) and before the
# .env is written. A pair from an earlier run is REUSED while it has more than
# 30 days left: the Windows installers carry this certificate (the server reads
# it from its own handshake — server/lib/serverTrustAnchor.ts) and their agents
# verify the server against it, so re-minting on every re-run would silently
# cut off every one of them until each was reinstalled.
# Every global IPv4 this host holds, the one it routes out through first.
#
# `ip route get` answers with ONE address — the source the kernel picks to leave
# the network. That is the right address to lead with and the wrong set to stop
# at: see _self_signed_san.
_host_global_ipv4s() {
    local primary=""
    # `|| true`, and it is not decoration. install.sh runs under `set -e`, the
    # generated helpers under `set -euo pipefail`: on a host with no default
    # route `ip route get` exits non-zero, the pipeline inherits it under
    # pipefail, and an assignment whose command substitution fails ABORTS the
    # shell. This function is called from a process substitution, so the abort
    # is silent — it killed the subshell before the interface list below ran and
    # produced a certificate with no IP addresses in it at all. Caught by
    # tests/self-signed-cert-covers-every-address.test.ts, not by reading it.
    primary=$(ip route get 8.8.8.8 2>/dev/null | sed -n '/src/{s/.*src *\([^ ]*\).*/\1/p;q}') || true
    [[ -n "$primary" ]] && printf '%s\n' "$primary"
    if command -v ip >/dev/null 2>&1; then
        # scope global excludes 169.254.x (scope link) — an address DHCP failure
        # hands out and takes back is not something to put in a 10-year cert.
        ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}'
    else
        hostname -I 2>/dev/null | tr ' ' '\n'
    fi
}

# The subjectAltName list for the self-signed certificate: every name and every
# address this box can be administered at.
#
# WHAT WENT WRONG. It carried exactly one IP — `ip route get 8.8.8.8` — the
# address the host leaves the network from. On a machine with one NIC that is
# every address it has. On a machine with two it is half of them, and the half
# it leaves out is not a cosmetic omission:
#
#   • a browser opened at the other address reports ERR_CERT_COMMON_NAME_INVALID,
#     which no click-through fixes on some browsers and which reads, correctly,
#     as "someone is intercepting this";
#   • an agent pointed at the other address fails TLS verification HARD, because
#     `tlsVerify` is derived from the https:// scheme in force. Not a warning.
#     No logs reach the SIEM, and the cause is a certificate field.
#
# Both are unfixable without re-minting, and re-minting cuts off every agent
# that pinned the old fingerprint — so the cost of getting this wrong is paid
# much later, by someone who has forgotten this ran.
#
# Bridge and overlay addresses (docker0, virbr0) are included rather than
# filtered. They genuinely are this host, a SAN entry for one grants nothing a
# local process could not already do, and guessing which interface an
# administrator will use is the mistake above in a different costume.
_self_signed_san() {
    local fqdn short san="" n addr
    local -a names=()
    fqdn=$(hostname -f 2>/dev/null || true); short=$(hostname -s 2>/dev/null || true)
    [[ -n "$TLS_SERVER_NAME" && "$TLS_SERVER_NAME" != "_" ]] && names+=("DNS:${TLS_SERVER_NAME}")
    [[ -n "$fqdn" && "$fqdn" == *.* ]] && names+=("DNS:${fqdn}")
    [[ -n "$short" ]] && names+=("DNS:${short}")
    while read -r addr; do
        [[ -n "$addr" ]] && names+=("IP:${addr}")
    done < <(_host_global_ipv4s)
    names+=("DNS:localhost" "IP:127.0.0.1")
    for n in "${names[@]}"; do   # de-duplicate (the routed address repeats, and TLS_SERVER_NAME may equal the FQDN)
        [[ ",${san}," == *",${n},"* ]] || san="${san:+${san},}${n}"
    done
    printf '%s' "$san"
}

setup_self_signed_tls() {
    [[ "$TRANSPORT_MODE" == "self-signed" ]] || return 0
    print_step "Self-signed TLS certificate"
    command -v openssl >/dev/null 2>&1 || { print_error "openssl is required for --tls-self-signed but was not found"; exit 1; }
    local dir=/etc/exsiem/tls crt=/etc/exsiem/tls/selfsigned.crt key=/etc/exsiem/tls/selfsigned.key
    # 0755, not 0750: the directory holds the PUBLIC certificate (0644) beside the
    # private key (0600, root only). The service runs as an unprivileged user and
    # reads the certificate to show its expiry on System Health; at 0750 root:root
    # it could not enter the directory, and the card read "EACCES: permission
    # denied" over a certificate nginx was serving (EXSIEM-121-09). The key's own
    # mode is what protects the key.
    install -d -o root -g root -m 0755 "$dir"

    if [[ -f "$crt" && -f "$key" ]] && openssl x509 -in "$crt" -noout -checkend 2592000 >/dev/null 2>&1; then
        print_status "Reusing the self-signed certificate from a previous run ($crt) — agents that carry it keep working"
    else
        local fqdn short cn san
        fqdn=$(hostname -f 2>/dev/null || true); short=$(hostname -s 2>/dev/null || true)
        san=$(_self_signed_san)
        cn="$TLS_SERVER_NAME"; [[ -z "$cn" || "$cn" == "_" ]] && cn="${fqdn:-${short:-exsiem}}"
        print_status "Minting a 10-year self-signed certificate (CN=${cn}; SAN: ${san})"
        # umask 077 at the top of this script means the key is never world-readable, even briefly.
        if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
                -subj "/CN=${cn}" -addext "subjectAltName=${san}" \
                -keyout "$key" -out "$crt" >/dev/null 2>&1; then
            print_error "openssl could not generate the self-signed certificate (SAN: ${san})"; exit 1
        fi
        chown root:root "$crt" "$key"; chmod 0644 "$crt"; chmod 0600 "$key"
    fi
    TLS_CERT_PATH="$crt"; TLS_KEY_PATH="$key"
    print_success "Self-signed certificate ready: $crt"
    openssl x509 -in "$crt" -noout -fingerprint -sha256 2>/dev/null | sed 's/^/  /'
}

# ── Cluster PKI (EX-003) ─────────────────────────────────────────────────────────
# Generate a self-signed cluster CA + a manager server certificate (with the
# manager IP as a SAN) under $INSTALL_DIR/cluster-tls, and install an
# `exsiem issue-node-cert` helper that mints a CA-signed client certificate for
# each ingest node. Idempotent: an existing CA is reused so re-running the
# installer never invalidates already-issued node certs. All key material is
# 0600 and owned by the service user.
setup_cluster_pki() {
    local tls_dir="$INSTALL_DIR/cluster-tls"
    local ca_key="$tls_dir/ca.key" ca_crt="$tls_dir/ca.crt"
    local mgr_key="$tls_dir/manager.key" mgr_crt="$tls_dir/manager.crt"

    command -v openssl >/dev/null 2>&1 || { print_error "openssl is required for cluster TLS but was not found"; exit 1; }
    mkdir -p "$tls_dir"; chmod 750 "$tls_dir"

    if [[ ! -f "$ca_crt" || ! -f "$ca_key" ]]; then
        print_status "Generating cluster CA (10-year)…"
        openssl genrsa -out "$ca_key" 4096 >/dev/null 2>&1
        openssl req -x509 -new -nodes -key "$ca_key" -sha256 -days 3650 \
            -subj "/CN=ExSIEM Cluster CA" -out "$ca_crt" >/dev/null 2>&1
    else
        print_status "Reusing existing cluster CA at $ca_crt"
    fi

    # (Re)issue the manager server cert with the current manager IP in the SAN.
    print_status "Issuing manager server certificate (SAN: ${MANAGER_IP})…"
    openssl genrsa -out "$mgr_key" 2048 >/dev/null 2>&1
    openssl req -new -key "$mgr_key" -subj "/CN=exsiem-manager" -out "$tls_dir/manager.csr" >/dev/null 2>&1
    cat > "$tls_dir/manager.ext" <<EXT
subjectAltName = IP:${MANAGER_IP},DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
EXT
    openssl x509 -req -in "$tls_dir/manager.csr" -CA "$ca_crt" -CAkey "$ca_key" \
        -CAcreateserial -days 825 -sha256 -extfile "$tls_dir/manager.ext" -out "$mgr_crt" >/dev/null 2>&1
    rm -f "$tls_dir/manager.csr" "$tls_dir/manager.ext"

    # Node-cert issuance helper — run on the MANAGER, then copy ca.crt + the
    # node's cert/key to that ingest node.
    cat > "$tls_dir/issue-node-cert.sh" <<'ISSUE'
#!/usr/bin/env bash
# Mint a CA-signed cluster client certificate for an ingest node.
# Usage: issue-node-cert.sh <node-name> [output-dir]
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME="${1:?usage: issue-node-cert.sh <node-name> [output-dir]}"
OUT="${2:-$DIR/nodes/$NAME}"
mkdir -p "$OUT"; chmod 700 "$OUT"
openssl genrsa -out "$OUT/$NAME.key" 2048 >/dev/null 2>&1
openssl req -new -key "$OUT/$NAME.key" -subj "/CN=$NAME" -out "$OUT/$NAME.csr" >/dev/null 2>&1
cat > "$OUT/$NAME.ext" <<EXT
subjectAltName = DNS:$NAME
extendedKeyUsage = clientAuth
EXT
openssl x509 -req -in "$OUT/$NAME.csr" -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" \
    -CAcreateserial -days 825 -sha256 -extfile "$OUT/$NAME.ext" -out "$OUT/$NAME.crt" >/dev/null 2>&1
cp "$DIR/ca.crt" "$OUT/ca.crt"
rm -f "$OUT/$NAME.csr" "$OUT/$NAME.ext"
chmod 600 "$OUT/$NAME.key"
echo "Issued client cert for '$NAME' in $OUT"
echo "Copy $OUT/ca.crt, $OUT/$NAME.crt and $OUT/$NAME.key to that ingest node and set"
echo "EXSIEM_CLUSTER_CA / EXSIEM_CLUSTER_CERT / EXSIEM_CLUSTER_KEY_FILE in its .env."
ISSUE
    chmod 750 "$tls_dir/issue-node-cert.sh"

    chmod 600 "$ca_key" "$mgr_key"
    chmod 644 "$ca_crt" "$mgr_crt"
    if id "$SERVICE_USER" >/dev/null 2>&1; then
        chown -R "$SERVICE_USER":"$SERVICE_USER" "$tls_dir" 2>/dev/null || true
    fi
    print_success "Cluster PKI ready in $tls_dir (CA fingerprint below)"
    openssl x509 -in "$ca_crt" -noout -fingerprint -sha256 2>/dev/null | sed 's/^/  /'
}

# ── System update ──────────────────────────────────────────────────────────────
_wait_for_dpkg_lock() {
    # Wait up to 5 minutes for any other apt/dpkg process to release the lock.
    # Common offenders: unattended-upgrades immediately after boot, manual
    # apt sessions in another shell, snap auto-update. Without this, the
    # install fails confusingly with "Could not get lock /var/lib/dpkg/lock"
    # — operator usually has no idea who's holding it. We just wait it out.
    local _waited=0
    while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 \
       || fuser /var/lib/apt/lists/lock     >/dev/null 2>&1; do
        if (( _waited == 0 )); then
            print_warning "Waiting for another apt/dpkg process to finish..."
        fi
        sleep 5
        _waited=$((_waited + 5))
        if (( _waited >= 300 )); then
            print_error "dpkg lock held for >5 min by another process."
            print_error "  Check: sudo fuser /var/lib/dpkg/lock-frontend"
            print_error "  Often unattended-upgrades — wait for it or:"
            print_error "    sudo systemctl stop unattended-upgrades"
            exit 1
        fi
    done
}

# Install packages or die LOUDLY. Under `set -e` a bare `apt-get install`
# failure kills the script with no message at all — the operator sees raw
# dpkg errors and then a shell prompt (exactly how a wedged-dpkg host
# presented in the field). Name the failed step and the likeliest cause.
_apt_install_or_die() {
    if ! DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" install -y "$@" -qq; then
        print_error "Package install failed: $* (see the apt/dpkg errors above)."
        print_error "If those errors mention kernel packages or dkms, a broken third-party DKMS module has wedged dpkg."
        print_error "Fix with 'sudo dpkg --configure -a' — or just re-run this installer: pre-flight detects that state and offers to clear it (see --purge-broken-dkms)."
        exit 1
    fi
}

# ── The RHEL family's package manager ──────────────────────────────────────
# dnf waits for its own lock, so there is no counterpart to _wait_for_dpkg_lock.
_dnf_install_or_die() {
    command -v dnf &>/dev/null || { print_error "dnf not found — this installer needs it on Red Hat Enterprise Linux, Rocky Linux and AlmaLinux."; exit 1; }
    if ! dnf install -y -q "$@"; then
        print_error "Package install failed on ${OS_ID:-this host} ${OS_VERSION}: $* (see the dnf errors above)."
        if [[ "$OS_ID" == "rhel" ]]; then
            print_error "These come from the BaseOS and AppStream repositories. A host that is not registered has neither: run 'subscription-manager register', then re-run this installer."
        fi
        exit 1
    fi
}

# msitools builds the per-agent Windows MSI. RHEL's own repositories do not
# carry it (EPEL does); it is installed when a repository this host already
# trusts offers it and reported when none does. The install goes on either way.
_rhel_optional_msitools() {
    command -v msibuild &>/dev/null && return 0
    command -v dnf &>/dev/null || return 0
    if dnf install -y -q msitools >/dev/null 2>&1 && command -v msibuild &>/dev/null; then
        print_success "msitools installed (per-agent Windows MSI)"
        return 0
    fi
    print_warning "msitools is not available from this host's repositories (it is in EPEL, which is not enabled here)."
    echo "     The Agents page will hand Windows users the PowerShell installer instead of a ready-made MSI."
    echo "     To get the MSI: enable EPEL, 'dnf install msitools', then restart the exsiem service."
}

# osslsigncode signs the Windows installers (System → Certificates). Optional
# on every family: installed when a repository this host already uses offers
# it (Ubuntu universe; EPEL on the RHEL family), reported when not, never a
# reason to stop. Online only — the offline preflight does not ask for it.
_optional_osslsigncode() {
    command -v osslsigncode &>/dev/null && return 0
    if command -v apt-get &>/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" install -y -qq osslsigncode >/dev/null 2>&1 || true
    elif command -v dnf &>/dev/null; then
        dnf install -y -q osslsigncode >/dev/null 2>&1 || true
    fi
    if command -v osslsigncode &>/dev/null; then
        print_success "osslsigncode installed (signs the Windows agent installers)"
        return 0
    fi
    print_warning "osslsigncode is not available from this host's repositories — Windows installers are served unsigned until it is installed (Ubuntu: universe; RHEL family: EPEL)."
}

# Refresh the package index and apply updates on the RHEL family. The same two
# rules as the apt path: a refresh that fails is fatal unless the operator said
# the cached index is good, and "up to date" is only printed when both steps
# really succeeded.
_update_system_rhel() {
    command -v dnf &>/dev/null || { print_error "dnf not found — cannot manage packages on this host."; exit 1; }
    local _mrc=0 _mk_err=""
    _mk_err=$(dnf -q makecache 2>&1 >/dev/null) || _mrc=$?
    if [[ $_mrc -ne 0 ]]; then
        [[ -n "$_mk_err" ]] && printf '%s\n' "$_mk_err" >&2
        if [[ "$ALLOW_STALE_INDEX" == "true" ]]; then
            print_warning "dnf makecache failed (exit $_mrc) — continuing with the package metadata already on disk because --allow-stale-package-index was given. Packages may be outdated and may be missing security updates."
        else
            print_error "dnf makecache failed (exit $_mrc): the package metadata could not be refreshed."
            echo "  On Red Hat Enterprise Linux the usual cause is a host that is not registered" >&2
            echo "  (subscription-manager register) or a repository that cannot be reached." >&2
            echo "  Fix that, or re-run with:" >&2
            echo "    --offline                     air-gapped install, skips dnf entirely" >&2
            echo "    --allow-stale-package-index   proceed with the cached metadata anyway" >&2
            exit 1
        fi
    fi
    local _rc=0
    dnf -y -q upgrade || _rc=$?
    if [[ $_rc -eq 0 && $_mrc -eq 0 ]]; then
        print_success "System up to date"
    elif [[ $_rc -ne 0 ]]; then
        print_warning "dnf upgrade exited with code $_rc (interrupted or partial) — continuing, but the base system may not be fully up to date."
    else
        print_warning "Upgrade completed against STALE package metadata (refresh failed earlier) — the base system is not verified up to date."
    fi
}

# Quarantine installer-managed third-party apt repos whose entries break
# `apt-get update`. A previous (possibly interrupted or since-uninstalled) run
# can leave /etc/apt/sources.list.d/{timescaledb,nodesource}.list behind with a
# missing, empty, or rotated signing key — apt then fails EVERY subsequent
# `apt-get update` on the host with NO_PUBKEY / "not signed", which used to
# abort a re-install at the very first metadata refresh with a misleading
# "fix connectivity" message. Both repo files are re-created with freshly
# fetched keys later in this install (Node.js / PostgreSQL steps), so removing
# a broken one here is always safe. Takes the failed update's output on stdin
# context via $1; returns 0 if anything was removed (caller should retry).
_quarantine_broken_managed_repos() {
    local _apt_err="$1"
    local _fixed=false
    if grep -qE 'packagecloud\.io/timescale' <<<"$_apt_err" \
        && [[ -e /etc/apt/sources.list.d/timescaledb.list ]]; then
        print_warning "Removing broken TimescaleDB apt repo left by a previous run (re-added with a fresh signing key during the PostgreSQL step)."
        rm -f /etc/apt/sources.list.d/timescaledb.list /etc/apt/keyrings/timescaledb.gpg
        _fixed=true
    fi
    if grep -qE 'deb\.nodesource\.com' <<<"$_apt_err" \
        && [[ -e /etc/apt/sources.list.d/nodesource.list ]]; then
        print_warning "Removing broken NodeSource apt repo left by a previous run (re-added with a fresh signing key during the Node.js step)."
        rm -f /etc/apt/sources.list.d/nodesource.list /etc/apt/keyrings/nodesource.gpg
        _fixed=true
    fi
    [[ "$_fixed" == "true" ]]
}

update_system() {
    print_step "System packages"
    # True offline (--offline): make ZERO outbound calls. apt update/upgrade both hit the
    # network, so skip them entirely and rely on the already-installed base system. (This was
    # the audit's core complaint: --offline still ran apt update/upgrade.)
    if [[ "$NETWORK_OFFLINE" == "true" ]]; then
        if ! is_rhel; then print_warning "Offline mode: skipping apt update/upgrade (no network). Ensure base packages are pre-installed."
        else print_warning "Offline mode: skipping dnf makecache/upgrade (no network). Ensure base packages are pre-installed."; fi
        return 0
    fi
    if is_rhel; then _update_system_rhel; return 0; fi
    _wait_for_dpkg_lock
    # Recover from any half-configured dpkg state (e.g. an earlier interrupted
    # tzdata/localtime config on minimal/container images — audit F4) so apt
    # operations below don't fail mid-stream. Noninteractive is already exported
    # globally so this can't prompt.
    dpkg --configure -a 2>/dev/null || true

    # The metadata refresh is checked on its OWN exit code. `apt-get update || true`
    # hid the single most consequential failure in this function: when every mirror
    # lookup fails (no DNS, blocked egress, expired mirror), apt still exits 0 from
    # `upgrade` because there is nothing to upgrade against a stale or empty index —
    # so the installer printed "[OK] System up to date" and then failed several steps
    # later trying to install PostgreSQL, with the real cause hundreds of lines back.
    #
    # A failed refresh means every apt install below is a gamble on whatever index
    # happens to be on disk, so by default this is fatal. An operator who knows the
    # cached index is good (an internal mirror snapshot, a golden image) can proceed
    # with --allow-stale-package-index, which is deliberately explicit: the risk is
    # installing packages from an index that may be months old, including missing
    # security updates.
    local _urc=0 _upd_err=""
    # -qq keeps success silent; stderr is captured so a failure can be (a) shown
    # and (b) inspected for stale installer-managed repos (see quarantine above).
    _upd_err=$(apt-get update -qq 2>&1 >/dev/null) || _urc=$?
    if [[ $_urc -ne 0 ]] && _quarantine_broken_managed_repos "$_upd_err"; then
        print_status "Retrying package index refresh without the broken repo(s)..."
        _urc=0
        _upd_err=$(apt-get update -qq 2>&1 >/dev/null) || _urc=$?
    fi
    if [[ $_urc -ne 0 ]]; then
        [[ -n "$_upd_err" ]] && printf '%s\n' "$_upd_err" >&2
        if [[ "$ALLOW_STALE_INDEX" == "true" ]]; then
            print_warning "apt-get update failed (exit $_urc) — continuing with the package index already on disk because --allow-stale-package-index was given. Packages may be outdated and may be missing security updates."
        else
            print_error "apt-get update failed (exit $_urc): the package index could not be refreshed."
            echo "  Every package install below would use whatever index is already on disk," >&2
            echo "  which is how a mirror/DNS outage turns into a confusing PostgreSQL failure" >&2
            echo "  much later in the install. If the error above names a third-party repository" >&2
            echo "  (not an Ubuntu mirror), remove its file from /etc/apt/sources.list.d/ and" >&2
            echo "  re-run. For mirror/DNS problems, fix connectivity, or re-run with:" >&2
            echo "    --offline                     air-gapped install, skips apt entirely" >&2
            echo "    --allow-stale-package-index   proceed with the cached index anyway" >&2
            exit 1
        fi
    fi

    # Capture the real exit code instead of `|| true`-swallowing it, so an
    # interrupted/killed upgrade (e.g. SIGTERM → 'Terminated', exit 143) is not
    # followed by a misleading "[OK] System up to date" success message.
    local _rc=0
    DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" upgrade -y -q \
        -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold" || _rc=$?
    # "System up to date" requires BOTH steps to have succeeded. Upgrade alone
    # exiting 0 says nothing when the index it consulted was never refreshed.
    if [[ $_rc -eq 0 && $_urc -eq 0 ]]; then
        print_success "System up to date"
    elif [[ $_rc -ne 0 ]]; then
        print_warning "apt-get upgrade exited with code $_rc (interrupted or partial) — continuing, but the base system may not be fully up to date."
    else
        print_warning "Upgrade completed against a STALE package index (refresh failed earlier) — the base system is not verified up to date."
    fi
}

# ── Node.js 22 ─────────────────────────────────────────────────────────────────
# What install_nodejs creates for ExSIEM, recorded so uninstall.sh --remove-deps
# removes exactly that and nothing else (INS-30): one line per artifact,
#   dir  /opt/node22
#   link /usr/local/bin/node /opt/node22/bin/node
# uninstall.sh removes a link only while it still points at the recorded target.
NODE_ARTIFACTS_MARKER="${EXSIEM_NODE_ARTIFACTS_MARKER:-/etc/exsiem/installer-node-artifacts}"
_record_node_artifact() {
    local dir; dir=$(dirname "$NODE_ARTIFACTS_MARKER")
    [[ -d "$dir" ]] || install -d -o root -g root -m 0755 "$dir" 2>/dev/null || return 0
    { [[ -f "$NODE_ARTIFACTS_MARKER" ]] && grep -vxF -- "$1" "$NODE_ARTIFACTS_MARKER"; printf '%s\n' "$1"; } \
        > "${NODE_ARTIFACTS_MARKER}.tmp" 2>/dev/null && mv -f "${NODE_ARTIFACTS_MARKER}.tmp" "$NODE_ARTIFACTS_MARKER"
    chmod 0644 "$NODE_ARTIFACTS_MARKER" 2>/dev/null || true
}
_link_node_bin() {  # $1 = target, $2 = link path
    local target="$1" link="$2"
    # RHEL's sudo secure_path has no /usr/local/bin, and every build and
    # migration step runs `sudo -u <service user> npm …`. Where the distribution
    # has not put the command in /usr/bin itself, a recorded link goes there too.
    if is_rhel && [[ "$link" == /usr/local/bin/* ]]; then
        local _sys="/usr/bin/${link##*/}"
        if [[ ! -e "$_sys" && ! -L "$_sys" ]] && ln -sfn -- "$target" "$_sys" 2>/dev/null; then
            _record_node_artifact "link $_sys $target"
        fi
    fi
    if [[ -L "$link" && "$link" -ef "$target" ]]; then
        return 0                                   # already resolves to it: ours, or the operator's own identical link
    fi
    if [[ -e "$link" || -L "$link" ]]; then
        print_warning "Replacing the existing $link with a link to $target"
    fi
    ln -sfn -- "$target" "$link" 2>/dev/null || return 0
    _record_node_artifact "link $link $target"
}

# Node.js 22 from the distribution itself: Red Hat builds, signs and patches it,
# so no third-party repository is added. RHEL 9 offers 22 as a module stream
# beside an older default; RHEL 10 ships 22 as the default. Returns non-zero
# when what was installed is older than 22.20, and the caller falls through to the
# checksummed nodejs.org tarball.
# True when `node` is 22.20.0 or newer (package.json engines.node).
_node_at_least_22_20() {
    local _v _mj _mn
    _v=$(node --version 2>/dev/null | sed 's/^v//')
    _mj=${_v%%.*}; _mn=${_v#*.}; _mn=${_mn%%.*}
    [[ "$_mj" =~ ^[0-9]+$ && "$_mn" =~ ^[0-9]+$ ]] || return 1
    (( _mj > 22 || (_mj == 22 && _mn >= 20) ))
}

_install_nodejs_rhel() {
    command -v dnf &>/dev/null || return 1
    if [[ "${OS_MAJOR:-0}" -lt 10 ]]; then
        dnf -y -q module reset nodejs >/dev/null 2>&1 || true
        dnf -y -q module enable nodejs:22 >/dev/null 2>&1 \
            || print_warning "The nodejs:22 module stream is not offered by this host's repositories — trying the default nodejs package."
    fi
    dnf install -y -q nodejs npm || return 1
    if ! _node_at_least_22_20; then
        print_warning "The distribution's Node.js is $(node --version 2>/dev/null || echo unknown), older than 22.20 (the first Node 22 on OpenSSL 3.5, which offers post-quantum key exchange) — removing it and using the nodejs.org build instead."
        dnf remove -y -q nodejs npm >/dev/null 2>&1 || true
        hash -r 2>/dev/null || true
        return 1
    fi
    return 0
}

install_nodejs() {
    print_step "Node.js 22 LTS"

    # Method 0: reuse a pre-installed Node.js 22+ (air-gapped / restricted envs, and
    # PATH-managed installs — NVM / asdf / fnm / Homebrew / snap). Consult PATH via
    # `command -v node` FIRST so any compatible Node the operator already manages is
    # honored before we fall back to the well-known fixed paths (and before the loop
    # gives up and does a network install). Previously only three hard-coded paths
    # were checked, so a valid Node 22 on PATH triggered an unnecessary internet install.
    local node_candidates=()
    local path_node
    path_node=$(command -v node 2>/dev/null || true)
    [[ -n "$path_node" ]] && node_candidates+=("$path_node")
    node_candidates+=(/opt/node22/bin/node /usr/local/bin/node /usr/bin/node)
    for node_candidate in "${node_candidates[@]}"; do
        if [[ -x "$node_candidate" ]]; then
            local cand_major
            cand_major=$("$node_candidate" --version 2>/dev/null | sed 's/v//' | cut -d. -f1)
            if [[ "${cand_major:-0}" -ge 22 ]]; then
                print_success "Found Node.js $("$node_candidate" --version) at $node_candidate — skipping install"
                # Reused, not replaced: it may be the operator's own (air-gapped, NVM,
                # an earlier install's /opt/node22). Say what it costs.
                if ! PATH="$(dirname "$node_candidate"):$PATH" _node_at_least_22_20; then
                    print_warning "Node.js $("$node_candidate" --version) is older than 22.20 (OpenSSL 3.0): ExSIEM runs, but its own TLS cannot offer post-quantum key exchange. Upgrade Node to 22.20+ — see docs/CRYPTOGRAPHY.md."
                fi
                # Ensure the directory is on PATH for this session and for the app
                local node_dir
                node_dir=$(dirname "$node_candidate")
                export PATH="$node_dir:$PATH"
                # If node is in a non-standard path (e.g. /opt/node22/bin), symlink into
                # /usr/local/bin so sudo's secure_path can find node/npm/npx
                if [[ "$node_dir" != /usr/bin && "$node_dir" != /usr/local/bin && "$node_dir" != /snap/bin ]]; then
                    _link_node_bin "$node_dir/node" /usr/local/bin/node
                    _link_node_bin "$node_dir/npm"  /usr/local/bin/npm
                    _link_node_bin "$node_dir/npx"  /usr/local/bin/npx
                fi
                # Install pm2 via the found npm (skip if already installed)
                local node_dir_local
                node_dir_local=$(dirname "$node_candidate")
                if [[ -x "$node_dir_local/pm2" ]] || command -v pm2 &>/dev/null; then
                    print_success "PM2 already installed"
                elif [[ "$NETWORK_OFFLINE" == "true" ]]; then
                    print_warning "Offline mode: PM2 not found and its install needs the npm registry — skipping. Pre-install PM2 (npm i -g pm2) for process management, or the app will run without it."
                else
                    local npm_bin
                    npm_bin="$node_dir_local/npm"
                    [[ -x "$npm_bin" ]] && timeout 60 "$npm_bin" install -g pm2 -q 2>/dev/null && print_success "PM2 installed"
                fi
                return 0
            fi
        fi
    done

    # True offline (--offline): no compatible Node was found on PATH or the fixed paths above,
    # and every install method below hits the network (apt/NodeSource, snap, nodejs.org tarball).
    # Fail fast with a clear remediation instead of stalling on a prohibited outbound call.
    if [[ "$NETWORK_OFFLINE" == "true" ]]; then
        print_error "Offline mode: no compatible Node.js 22+ found and network installation is disabled."
        echo "  Pre-install Node 22 (e.g. into /opt/node22/bin or on PATH) before running with --offline," >&2
        echo "  or drop --offline to allow the installer to download Node from apt/NodeSource." >&2
        exit 1
    fi

    local installed=false
    if is_rhel; then
        _install_nodejs_rhel && installed=true
    else
    apt-get "${APT_LOCK_WAIT[@]}" remove -y nodejs npm 2>/dev/null || true

    # Method 1: NodeSource via a SIGNED apt keyring (verifiable — no curl|bash).
    # Fetch NodeSource's GPG key to a file, dearmor it into a keyring, pin the repo
    # to that key with signed-by, then install via apt so every package is
    # signature-verified. Avoids piping a remote script straight into a root shell.
    # Any failure here falls through to snap / the checksummed tarball below.
    mkdir -p /etc/apt/keyrings
    command -v gpg >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" install -y gnupg -qq >/dev/null 2>&1 || true
    local _ns_key; _ns_key=$(mktemp "${EXSIEM_TMPDIR:-/tmp}/nodesource.XXXXXX")
    if curl -fsSL --max-time 60 https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key -o "$_ns_key" 2>/dev/null \
         && gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg < "$_ns_key" 2>/dev/null; then
        rm -f "$_ns_key"
        chmod 644 /etc/apt/keyrings/nodesource.gpg
        echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
            > /etc/apt/sources.list.d/nodesource.list
        apt-get update -qq >/dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" install -y nodejs -qq && installed=true
    fi
    rm -f "${_ns_key:-}" 2>/dev/null || true
    fi

    # Method 2: snap fallback
    if [[ "$installed" = false ]] && command -v snap &>/dev/null; then
        print_warning "nodesource unavailable — trying snap..."
        snap install node --classic --channel=22/stable && installed=true
    fi

    # Method 3: direct binary download fallback (with SHA256 integrity check)
    if [[ "$installed" = false ]]; then
        print_warning "Package managers failed — trying direct binary download..."
        # The tarball is .tar.xz; a minimal RHEL image has no xz.
        if is_rhel && ! command -v xz &>/dev/null; then dnf install -y -q xz >/dev/null 2>&1 || true; fi
        # 22.20.0 is the first Node 22 built on OpenSSL 3.5, the first that
        # negotiates the hybrid post-quantum key exchange (X25519MLKEM768);
        # docs/CRYPTOGRAPHY.md. The checksum is nodejs.org's SHASUMS256.txt entry.
        local node_url="https://nodejs.org/dist/v22.23.4/node-v22.23.4-linux-x64.tar.xz"
        local node_sha256="1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce"
        local node_tar="$EXSIEM_TMPDIR/node22.tar.xz"
        if curl -fsSL --max-time 120 "$node_url" -o "$node_tar" 2>/dev/null; then
            # Verify checksum before extracting
            local actual_sha256
            actual_sha256=$(sha256sum "$node_tar" 2>/dev/null | awk '{print $1}')
            if [[ "$actual_sha256" != "$node_sha256" ]]; then
                print_error "Node.js tarball checksum mismatch (possible MITM) — aborting binary install"
                rm -f "$node_tar"
            else
                local _node22_was_there=false
                [[ -e /opt/node22 ]] && _node22_was_there=true
                tar -xJf "$node_tar" -C /opt/ 2>/dev/null && \
                mv /opt/node-v22.23.4-linux-x64 /opt/node22 2>/dev/null || true
                rm -f "$node_tar"
                # Unpacked by root, the tree takes /opt's SELinux label, not an
                # executable's; systemd is then refused when it starts the service.
                if command -v restorecon &>/dev/null; then restorecon -R /opt/node22 2>/dev/null || true; fi
                if [[ -x /opt/node22/bin/node ]]; then
                    # Recorded only when THIS run created it: uninstall.sh
                    # removes nothing under /opt it has no record of (INS-30).
                    [[ "$_node22_was_there" == false ]] && _record_node_artifact "dir /opt/node22"
                    export PATH="/opt/node22/bin:$PATH"
                    # Symlink into /usr/local/bin so sudo's secure_path can find node/npm/npx
                    _link_node_bin /opt/node22/bin/node /usr/local/bin/node
                    _link_node_bin /opt/node22/bin/npm  /usr/local/bin/npm
                    _link_node_bin /opt/node22/bin/npx  /usr/local/bin/npx
                    installed=true
                fi
            fi
        fi
    fi

    [[ "$installed" = true ]] || \
        { print_error "Cannot install Node.js 22. See: https://nodejs.org/en/download/"; exit 1; }

    # Verify version
    local node_major
    node_major=$(node --version 2>/dev/null | sed 's/v//' | cut -d. -f1)
    if [[ "${node_major:-0}" -lt 22 ]]; then
        print_error "Node.js 22+ required, got $(node --version 2>/dev/null || echo 'unknown')"
        print_error "Remove old Node.js and re-run the installer."
        exit 1
    fi

    if ! _node_at_least_22_20; then
        print_warning "Node.js $(node --version) is older than 22.20: ExSIEM runs, but its own TLS (Beats receiver, outbound connections) cannot offer post-quantum key exchange. See docs/CRYPTOGRAPHY.md."
    fi
    print_success "Node.js $(node --version) / npm $(npm --version)"
    if command -v pm2 &>/dev/null; then
        print_success "PM2 already installed"
    else
        timeout 60 npm install -g pm2 -q 2>/dev/null && print_success "PM2 installed"
    fi
}

# ── Offline preflight (F-002) ──────────────────────────────────────────────────
# In --offline mode the installer cannot fetch anything, so a missing prerequisite
# is fatal. Validate EVERY offline prerequisite here — BEFORE any host mutation
# (kernel tuning, limits, packages, users, dirs) — and exit once with a complete
# list if any are missing, leaving the host unchanged. Runs after
# select_deployment_mode so DEPLOY_MODE-specific needs (Node/nginx) are known.
offline_preflight() {
    [[ "$NETWORK_OFFLINE" == "true" ]] || return 0
    print_step "Offline preflight — validating prerequisites before any host change"
    local missing=()

    # Base tooling the installer itself shells out to (git clone, rsync of the app
    # tree, curl health checks, ss port probes). Online mode apt-installs these in
    # preflight_checks; offline mode can't, so they must be present up front.
    local _bt
    while IFS= read -r _bt; do [[ -n "$_bt" ]] && missing+=("$_bt"); done < <(_missing_base_tools_labelled)

    # PostgreSQL server + client are required in every mode.
    if ! command -v psql &>/dev/null; then
        missing+=("PostgreSQL client (postgresql-client / psql)")
    fi
    if ! command -v pg_ctlcluster &>/dev/null && ! command -v pg_ctl &>/dev/null && ! command -v pg_lsclusters &>/dev/null; then
        missing+=("PostgreSQL server (postgresql postgresql-contrib)")
    fi

    # App nodes additionally need Node 22+ and nginx (both are network installs).
    if [[ "$DEPLOY_MODE" != "database" ]]; then
        local have_node=false _c _mj
        for _c in "$(command -v node 2>/dev/null || true)" /opt/node22/bin/node /usr/local/bin/node /usr/bin/node; do
            [[ -n "$_c" && -x "$_c" ]] || continue
            _mj=$("$_c" --version 2>/dev/null | sed 's/v//' | cut -d. -f1)
            [[ "${_mj:-0}" -ge 22 ]] && { have_node=true; break; }
        done
        $have_node || missing+=("Node.js 22+ (on PATH or /opt/node22/bin)")
        command -v nginx &>/dev/null || missing+=("nginx")
    fi

    if (( ${#missing[@]} > 0 )); then
        print_error "Offline mode: required prerequisites are missing — NOTHING has been changed on this host."
        echo "  Pre-install the following, then re-run with --offline:" >&2
        local _m; for _m in "${missing[@]}"; do echo "    - $_m" >&2; done
        exit 1
    fi
    print_success "Offline preflight passed — all prerequisites present; proceeding with configuration."
}

# ── The application database is UTF8, whatever the cluster's default ─────────
# Debian and Ubuntu create the `main` cluster when the postgresql package is
# installed, in the system locale of that moment. On a server with no locale
# set (minimal and container images, LANG unset) that is SQL_ASCII, and a plain
# CREATE DATABASE inherits it from template1. PostgreSQL then has no idea what a
# multibyte character is: lower('Ü') is 'Ü', so a case-insensitive search for an
# accented or non-Latin term misses events that contain it
# (tests/keyword-search-index-is-a-superset.test.ts fails on such a database and
# passes on UTF8). RHEL clusters are already initdb'd UTF8 / C.UTF-8 below.
# template0 is required to choose an encoding other than template1's.
_app_db_create_options() {
    if locale -a 2>/dev/null | grep -qiE '^c\.utf-?8$'; then
        APP_DB_CREATE_OPTS="ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8' TEMPLATE template0"
    else
        APP_DB_CREATE_OPTS="ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0"
        print_warning "The C.UTF-8 locale is not installed: the database is created UTF8 (every character is stored correctly), but case-insensitive search folds only ASCII letters. Install the locale (the 'locales' package) before installing to get both."
    fi
}

# ── PostgreSQL on the RHEL family ──────────────────────────────────────────────
# From AppStream, never a third-party repository. RHEL 9's default is 13, with
# 16 offered as a module stream; RHEL 10 ships 16 as the default. A host that
# already has a PostgreSQL server keeps the one it has — switching the stream
# under an existing cluster would leave data the new binaries cannot open.
#
# Unlike Debian's packaging, the RPM creates no cluster. This does, once:
#   - UTF8, because an event's raw text is stored as it arrived and a
#     SQL_ASCII database would accept bytes that later fail to read back;
#   - password (scram) authentication for TCP on the loopback, because RHEL's
#     own default there is `ident`, which refuses every password login — the
#     application connects to 127.0.0.1 with a password and would never get in.
# An existing cluster is not re-initialised; only its loopback `ident` lines are
# switched, and the original pg_hba.conf is kept beside it.
_install_postgresql_rhel() {
    if ! command -v postgres &>/dev/null && ! [[ -x /usr/bin/postgres ]]; then
        if [[ "${OS_MAJOR:-0}" -lt 10 ]]; then
            dnf -y -q module reset postgresql >/dev/null 2>&1 || true
            dnf -y -q module enable postgresql:16 >/dev/null 2>&1 \
                || print_warning "The postgresql:16 module stream is not offered by this host's repositories — installing the default PostgreSQL instead."
        fi
    fi
    _dnf_install_or_die postgresql-server postgresql-contrib postgresql
    _rhel_pg_prepare
}

_rhel_pg_prepare() {
    local data="$PG_DATA_RHEL"
    if [[ ! -s "$data/PG_VERSION" ]]; then
        command -v initdb &>/dev/null || { print_error "initdb not found after installing postgresql-server — cannot create the database cluster."; exit 1; }
        print_status "Creating the PostgreSQL cluster in $data"
        install -d -o postgres -g postgres -m 0700 "$data"
        local _initdb_out=""
        if ! _initdb_out=$(cd / && sudo -u postgres initdb -D "$data" --encoding=UTF8 --locale=C.UTF-8 \
                --auth-local=peer --auth-host=scram-sha-256 2>&1); then
            print_error "initdb failed — the PostgreSQL cluster could not be created in $data:"
            printf '%s\n' "$_initdb_out" | tail -n 20 >&2
            exit 1
        fi
    else
        _rhel_pg_hba_password_auth "$data/pg_hba.conf"
    fi
    # Files created by a root shell do not always get the database's SELinux
    # label; the service is confined and cannot read a mislabelled data dir.
    if command -v restorecon &>/dev/null; then restorecon -R "$data" 2>/dev/null || true; fi
}

# Switch loopback TCP lines from `ident` to scram in an existing pg_hba.conf.
# Only `host` lines for 127.0.0.1/32 and ::1/128 are touched; `local` (peer)
# lines, replication lines and anything an operator added are left alone.
_rhel_pg_hba_password_auth() {
    local hba="$1"
    [[ -f "$hba" ]] || return 0
    grep -Eq '^host[[:space:]]+all[[:space:]]+all[[:space:]]+(127\.0\.0\.1/32|::1/128)[[:space:]]+ident' "$hba" || return 0
    [[ -e "${hba}.exsiem-orig" ]] || cp -p "$hba" "${hba}.exsiem-orig"
    sed -i -E 's#^(host[[:space:]]+all[[:space:]]+all[[:space:]]+(127\.0\.0\.1/32|::1/128)[[:space:]]+)ident.*$#\1scram-sha-256#' "$hba"
    print_status "pg_hba.conf: loopback TCP logins switched from ident to scram-sha-256 (original kept as ${hba}.exsiem-orig)"
}

# ── PostgreSQL ─────────────────────────────────────────────────────────────────
install_postgresql() {
    print_step "PostgreSQL"
    # True offline (--offline): make ZERO outbound calls (F-005). The apt-get/wget
    # below all hit the network, so in air-gapped mode we must NOT run them — the
    # old code did, so --offline mutated the host and then failed on the PostgreSQL
    # apt-get. Instead, validate that a usable PostgreSQL is already present and
    # fail fast (before any host mutation) with a clear prerequisite list if not.
    if [[ "$NETWORK_OFFLINE" == "true" ]]; then
        if command -v psql &>/dev/null && command -v pg_ctl &>/dev/null 2>&1 || command -v psql &>/dev/null; then
            svc_start postgresql 2>/dev/null || true
            if ! wait_for_postgres; then
                print_warning "Offline mode: PostgreSQL present but not ready — start it manually before continuing."
            fi
            print_success "Offline mode: using pre-installed PostgreSQL $(psql --version 2>/dev/null | awk '{print $3}')"
            print_warning "Offline mode: skipping TimescaleDB download (install the matching timescaledb package from your offline mirror if desired)."
            return 0
        fi
        print_error "Offline mode: PostgreSQL is not installed and cannot be fetched (--offline)."
        print_error "Pre-install these before re-running with --offline: postgresql postgresql-contrib postgresql-client"
        exit 1
    fi
    if is_rhel; then
        _install_postgresql_rhel
    else
        _apt_install_or_die postgresql postgresql-contrib postgresql-client
    fi
    svc_start postgresql
    svc_enable postgresql
    if ! wait_for_postgres; then
        print_warning "PostgreSQL did not become ready within 30s — subsequent psql calls may fail"
    fi
    print_success "PostgreSQL $(psql --version | awk '{print $3}') running"

    install_timescaledb
}

# ── TimescaleDB (optional) ─────────────────────────────────────────────────────
# Release-agnostic on purpose. Ubuntu 24.04 ships PostgreSQL 16 and 26.04 ships
# 18, and Timescale publishes one apt channel per Ubuntu release
# (…/ubuntu/ <codename>) that typically lags a new release by weeks or months.
# TimescaleDB is an accelerator; a working PostgreSQL and a working apt are the
# product, so nothing in here may leave either broken:
#
#   1. The repo is only ever added with a signed-by keyring (24.04 removed
#      apt-key; an unsigned entry breaks every later apt-get update on the host
#      with NO_PUBKEY). Fetch → validate → dearmor → move via temp files: the
#      old `wget | gpg > keyring` left an EMPTY keyring behind when the fetch
#      failed, and that poisoned apt forever.
#   2. The channel for THIS release's codename is tried first and proven with
#      apt-get update. If Timescale has not published it yet, the previous LTS
#      channel is tried (its builds target the same PostgreSQL major and are
#      what Timescale points operators at until the native channel appears)
#      and the substitution is said out loud. Any channel that fails is removed
#      again before moving on.
#   3. timescaledb-2-postgresql-<major> is installed only when apt can see it
#      for the RUNNING major — a missing package is reported by name, not
#      buried under 2>/dev/null as "install failed".
#   4. After adding it to shared_preload_libraries, PostgreSQL is restarted and
#      PROVEN to be back with the library loaded. If it is not, the config is
#      restored byte for byte and PostgreSQL restarted again. The old code ran
#      `systemctl restart postgresql || true` and moved on, so a build that
#      could not load would have left the database down with the installer
#      reporting success.
#
# EXSIEM_TSDB_CODENAME=<codename> forces a channel (a private mirror, or a new
# release whose channel exists under a different name); EXSIEM_SKIP_TIMESCALEDB=1
# skips the step entirely.

# The previous LTS for a codename — the only fallback channel worth trying.
# jammy deliberately has none: focal is out of standard support, and pointing a
# 22.04 host at a channel built for PostgreSQL 12 would be worse than having no
# TimescaleDB, which is a supported outcome.
_tsdb_previous_lts() {
    case "$1" in
        resolute) echo noble ;;
        noble)    echo jammy ;;
        *)        return 1 ;;
    esac
}

# Write the apt line for one channel and prove it: apt-get update accepts it
# (returns 2 if not — channel missing or unreachable) and the package for this
# PostgreSQL major is visible (returns 3 if not). On either failure the repo is
# taken back out and the index restored, so apt is never left broken.
#   $1 codename  $2 package  $3 list file  $4 keyring
_tsdb_try_channel() {
    echo "deb [signed-by=$4] https://packagecloud.io/timescale/timescaledb/ubuntu/ $1 main" > "$3"
    if ! apt-get update -qq 2>/dev/null; then
        rm -f "$3"; apt-get update -qq 2>/dev/null || true
        return 2
    fi
    if ! apt-cache show "$2" &>/dev/null; then
        rm -f "$3"; apt-get update -qq 2>/dev/null || true
        return 3
    fi
    return 0
}

install_timescaledb() {
    if [[ "${EXSIEM_SKIP_TIMESCALEDB:-}" == "1" ]]; then
        log "TimescaleDB installation skipped (EXSIEM_SKIP_TIMESCALEDB=1)"
        return 0
    fi
    if [[ "${NETWORK_OFFLINE:-false}" == "true" ]]; then
        print_warning "Offline mode: skipping TimescaleDB download (install the matching timescaledb package from your offline mirror if desired)."
        return 0
    fi
    if is_rhel; then
        # Timescale's RPM channel is a third-party repository built against the
        # PGDG packages, not the AppStream PostgreSQL this installer uses.
        print_warning "TimescaleDB is not installed on Red Hat Enterprise Linux, Rocky Linux or AlmaLinux — ExSIEM runs on standard PostgreSQL here."
        return 0
    fi
    log "Installing TimescaleDB extension (optional)..."
    apt-get "${APT_LOCK_WAIT[@]}" install -y gnupg postgresql-common apt-transport-https wget 2>/dev/null || true

    local pg_major
    pg_major=$(_pg_major || true)
    if [[ -z $pg_major ]]; then
        print_warning "Could not determine the PostgreSQL major version — skipping TimescaleDB and continuing on standard PostgreSQL."
        return 0
    fi
    local pkg="timescaledb-2-postgresql-${pg_major}"
    local keyring="${EXSIEM_TSDB_KEYRING:-/etc/apt/keyrings/timescaledb.gpg}"
    local list="${EXSIEM_TSDB_LIST:-/etc/apt/sources.list.d/timescaledb.list}"
    install -d -m 0755 "$(dirname "$keyring")" 2>/dev/null || true

    # Signing key: fetch → validate → dearmor → move.
    local key_tmp
    key_tmp=$(mktemp "${EXSIEM_TMPDIR:-/tmp}/timescaledb-key.XXXXXX")
    if ! { wget --quiet -O "$key_tmp" https://packagecloud.io/timescale/timescaledb/gpgkey 2>/dev/null \
            && [[ -s "$key_tmp" ]] \
            && gpg --dearmor --yes -o "${keyring}.tmp" "$key_tmp" 2>/dev/null \
            && [[ -s "${keyring}.tmp" ]]; }; then
        rm -f "$key_tmp" "${keyring}.tmp"
        print_warning "Could not fetch the TimescaleDB signing key — continuing without TimescaleDB (PostgreSQL ${pg_major} works without it)."
        log "TimescaleDB installation skipped (will use standard PostgreSQL)"
        return 0
    fi
    rm -f "$key_tmp"
    mv "${keyring}.tmp" "$keyring"
    chmod 644 "$keyring"

    # Channel: this release's codename, resolved without lsb_release (a minimal
    # image has none, and an empty codename once wrote a malformed apt line).
    local codename
    codename=$(_ubuntu_codename || true)
    [[ -n "${EXSIEM_TSDB_CODENAME:-}" ]] && codename="$EXSIEM_TSDB_CODENAME"
    if [[ -z $codename ]]; then
        print_warning "Could not determine the Ubuntu release codename — skipping the TimescaleDB repository and continuing without it."
        rm -f "$keyring"
        return 0
    fi

    local used="" rc=0 prev=""
    # `cmd; rc=$?` exits the installer under set -e before rc is read (INS-09);
    # `|| rc=$?` is errexit-safe and lets the fallback below run.
    rc=0; _tsdb_try_channel "$codename" "$pkg" "$list" "$keyring" || rc=$?
    if [[ $rc -eq 0 ]]; then
        used=$codename
    elif [[ -z "${EXSIEM_TSDB_CODENAME:-}" ]] && prev=$(_tsdb_previous_lts "$codename"); then
        if [[ $rc -eq 2 ]]; then
            log "Timescale has no apt channel for Ubuntu ${codename} yet — trying the ${prev} channel (same PostgreSQL ${pg_major} builds)"
        else
            log "The Timescale ${codename} channel has no ${pkg} — trying the ${prev} channel"
        fi
        rc=0; _tsdb_try_channel "$prev" "$pkg" "$list" "$keyring" || rc=$?
        [[ $rc -eq 0 ]] && used=$prev
    fi
    if [[ -z $used ]]; then
        rm -f "$keyring"
        if [[ $rc -eq 2 ]]; then
            print_warning "No reachable TimescaleDB apt channel for Ubuntu ${codename} (not published yet, or packagecloud unreachable) — continuing without TimescaleDB. PostgreSQL ${pg_major} works without it."
        else
            print_warning "Timescale publishes no ${pkg} for Ubuntu ${codename} — continuing without TimescaleDB. PostgreSQL ${pg_major} works without it."
        fi
        log "TimescaleDB installation skipped (will use standard PostgreSQL)"
        return 0
    fi
    if [[ $used != "$codename" ]]; then
        print_warning "Using the TimescaleDB ${used} channel on Ubuntu ${codename} — Timescale has not published a ${codename} channel yet. Re-run the installer once they do to move to the native channel."
    fi

    if ! apt-get "${APT_LOCK_WAIT[@]}" install -y "$pkg" 2>/dev/null; then
        print_warning "apt could not install ${pkg} from the ${used} channel — removing the repository and continuing without TimescaleDB."
        rm -f "$list" "$keyring"; apt-get update -qq 2>/dev/null || true
        log "TimescaleDB installation skipped (will use standard PostgreSQL)"
        return 0
    fi

    # Preload it, then PROVE PostgreSQL came back with it loaded — or put the
    # config back exactly as it was.
    local pg_conf
    pg_conf=$(find "${EXSIEM_PG_CONF_DIR:-/etc/postgresql}" -name postgresql.conf 2>/dev/null | head -1)
    if [[ -z $pg_conf ]]; then
        print_warning "postgresql.conf not found under ${EXSIEM_PG_CONF_DIR:-/etc/postgresql} — ${pkg} is installed but not preloaded; add timescaledb to shared_preload_libraries by hand."
        return 0
    fi
    if grep -qE "^[[:space:]]*shared_preload_libraries[[:space:]]*=.*timescaledb" "$pg_conf"; then
        log "TimescaleDB already in shared_preload_libraries"
    else
        local backup="${pg_conf}.exsiem-pre-timescaledb"
        cp -p "$pg_conf" "$backup"
        # Merge into any EXISTING active shared_preload_libraries rather than
        # appending a second directive: Postgres honours only the last such
        # line, so a blind append would silently drop libraries an operator
        # already preloaded (e.g. pg_stat_statements).
        if grep -qE "^[[:space:]]*shared_preload_libraries[[:space:]]*=" "$pg_conf"; then
            sed -i -E "s/^([[:space:]]*shared_preload_libraries[[:space:]]*=[[:space:]]*')([^']*)'/\1\2,timescaledb'/" "$pg_conf"
            sed -i -E "s/^([[:space:]]*shared_preload_libraries[[:space:]]*=[[:space:]]*'),/\1/" "$pg_conf"
        else
            echo "shared_preload_libraries = 'timescaledb'" >> "$pg_conf"
        fi
        _pg_restart || true
        if wait_for_postgres \
            && sudo -u postgres psql -tAc "SHOW shared_preload_libraries;" 2>/dev/null | grep -q timescaledb; then
            rm -f "$backup"
            log "TimescaleDB enabled in postgresql.conf"
        else
            print_warning "PostgreSQL did not come back with timescaledb preloaded (build incompatible with this PostgreSQL ${pg_major}?) — restoring postgresql.conf and continuing without TimescaleDB."
            cp -p "$backup" "$pg_conf"; rm -f "$backup"
            _pg_restart || true
            if wait_for_postgres; then
                print_success "PostgreSQL ${pg_major} restored without TimescaleDB"
            else
                print_error "PostgreSQL is not accepting connections after restoring postgresql.conf — check the cluster log (pg_lsclusters) before continuing."
            fi
            return 0
        fi
    fi
    print_success "TimescaleDB installed for PostgreSQL ${pg_major} (Ubuntu ${used} channel)"
}

# ── Database Node: dedicated PostgreSQL setup ──────────────────────────────────
setup_database_node() {
    local _alter_err=""
    print_step "Database Node — PostgreSQL setup"

    # See setup_database: run from / so `sudo -u postgres` doesn't log
    # "could not change directory" noise for every SQL statement.
    cd / 2>/dev/null || true

    # Offline mode: never fetch (F-005) — require a pre-installed PostgreSQL and
    # fail fast if it's missing, before mutating the host.
    if [[ "$NETWORK_OFFLINE" == "true" ]]; then
        if command -v psql &>/dev/null; then
            print_success "Offline mode: using pre-installed PostgreSQL $(psql --version 2>/dev/null | awk '{print $3}')"
        else
            print_error "Offline mode: PostgreSQL not installed and cannot be fetched (--offline). Pre-install postgresql postgresql-contrib postgresql-client."
            exit 1
        fi
    else
    # Install PostgreSQL + contrib (TimescaleDB is handled below, once the cluster is up)
    if is_rhel; then
        _install_postgresql_rhel
    else
    _apt_install_or_die postgresql postgresql-contrib postgresql-client
    fi

    fi  # end online-only apt block (F-005)

    svc_start postgresql
    svc_enable postgresql
    if ! wait_for_postgres; then
        print_error "PostgreSQL did not become ready within 30s — cannot initialize database"
        exit 1
    fi

    # TimescaleDB (optional) — same release-agnostic path as the standalone
    # install: channel fallback, package checked by PostgreSQL major, and a
    # restart that is proven or reverted. Skips itself in --offline mode.
    install_timescaledb

    # hex-only: safe in SQL without quoting, no chars need escaping
    DB_PASSWORD=$(openssl rand -hex 32)

    # Check if the database already exists (reinstall vs fresh-install path).
    # A dedicated DB node must NEVER lose its data to a re-run/upgrade/retry, so
    # — like the standalone setup_database() path — preserve data on reinstall
    # and only rotate the password. (Previously this path unconditionally
    # dropped the database and role on every invocation.)
    local _db_exists=false
    if sudo -u postgres psql -lqt 2>/dev/null | cut -d'|' -f1 | grep -qw "${DB_NAME}"; then
        _db_exists=true
    fi

    if [[ "$_db_exists" == true ]]; then
        print_status "Database '${DB_NAME}' already exists — preserving all data, updating credentials only"
        # Keep stderr: when this fails the smoke test below is the symptom and
        # this line is the cause, and `2>/dev/null` threw it away.
        _alter_err=$(sudo -u postgres psql -c "ALTER USER ${DB_USER} WITH PASSWORD '${DB_PASSWORD}';" 2>&1 >/dev/null) || true
    else
        # Fresh install — terminate any live connections, clean up partial state
        sudo -u postgres psql -c \
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '${DB_USER}';" \
            2>/dev/null || true
        sudo -u postgres psql -c "DROP DATABASE IF EXISTS ${DB_NAME};" 2>/dev/null || true
        sudo -u postgres psql -c "DROP ROLE IF EXISTS ${DB_USER};"     2>/dev/null || true

        # Create user + database
        _app_db_create_options
        sudo -u postgres psql -v ON_ERROR_STOP=0 <<SQL
CREATE USER ${DB_USER} WITH PASSWORD '${DB_PASSWORD}';
CREATE DATABASE ${DB_NAME} OWNER ${DB_USER} ${APP_DB_CREATE_OPTS};
GRANT ALL PRIVILEGES ON DATABASE ${DB_NAME} TO ${DB_USER};
ALTER USER ${DB_USER} CREATEDB;
-- Read-only visibility of other backends' transaction start times. The audit
-- sealer uses it to tell an honest slow writer (a transaction that opened
-- before a checkpoint and wrote after it) from a back-dated insert; without it
-- every other backend's xact_start reads NULL and the sealer records no bound,
-- so verification reports such rows instead of convicting them. Grants no data
-- access. Ignored on a managed instance that forbids it — sealing still works.
GRANT pg_read_all_stats TO ${DB_USER};
SQL
        # Keep stderr: when the credential smoke test fails, THIS is the cause,
        # and `2>/dev/null` threw it away.
        _alter_err=$(sudo -u postgres psql -c "ALTER USER ${DB_USER} WITH PASSWORD '${DB_PASSWORD}';" 2>&1 >/dev/null) || true
    fi

    # PostgreSQL 15+ schema grant (idempotent — both paths)
    local pg_server_ver
    pg_server_ver=$(sudo -u postgres psql -tAc "SHOW server_version_num;" 2>/dev/null || echo 0)
    if [[ "${pg_server_ver:-0}" -ge 150000 ]]; then
        sudo -u postgres psql -d "${DB_NAME}" \
            -c "GRANT ALL ON SCHEMA public TO ${DB_USER};" 2>/dev/null || true
    fi

    # ── pg_hba.conf — allow remote clients ──────────────────────────────────
    local pg_hba
    pg_hba=$(sudo -u postgres psql -tAc "SHOW hba_file;" 2>/dev/null || \
             find /etc/postgresql -name pg_hba.conf 2>/dev/null | head -1)

    if [[ -n "$ALLOWED_DB_CLIENTS" ]]; then
        # Discover the port PostgreSQL actually listens on (a second cluster is
        # commonly on 5433) so the firewall rule below matches reality.
        local _db_port
        _db_port=$(sudo -u postgres psql -tAc "SHOW port;" 2>/dev/null | tr -d '[:space:]')
        [[ "$_db_port" =~ ^[0-9]+$ ]] || _db_port=5432
        # Is a host firewall active? If so we must also open the DB port per
        # client — pg_hba alone isn't enough: UFW would drop the packets before
        # PostgreSQL ever sees them, silently blocking the very nodes we just
        # whitelisted (the installer opens Nginx/syslog ports but not the DB port).
        local _ufw_active=false _db_ufw_rules=()
        command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active" && _ufw_active=true
        IFS=',' read -ra client_ips <<< "$ALLOWED_DB_CLIENTS"
        for client_ip in "${client_ips[@]}"; do
            client_ip="${client_ip// /}"   # trim whitespace
            # Append /32 if no CIDR suffix
            [[ "$client_ip" != */* ]] && client_ip="${client_ip}/32"
            # Validate the IP/CIDR before writing to pg_hba — malformed entries
            # break PostgreSQL startup (the file is parsed at reload/restart).
            # Tighter regex: each octet must be 0-255, prefix must be 0-32
            if [[ ! "$client_ip" =~ ^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])/(3[0-2]|[12][0-9]|[0-9])$ ]]; then
                print_warning "Skipping invalid CIDR '${client_ip}' in ALLOWED_DB_CLIENTS"
                continue
            fi
            # Idempotent — use fixed-string match to prevent regex metachar abuse.
            # The trailing comment marks the line as this installer's, so
            # uninstall.sh removes exactly these and no operator's own line.
            if ! grep -qF "$client_ip" "$pg_hba" 2>/dev/null; then
                echo "host    all    all    ${client_ip}    md5    # exsiem-installer" >> "$pg_hba"
                print_status "pg_hba: allowed ${client_ip}"
            fi
            # Scope the firewall opening to this client + the DB port only, so it
            # mirrors pg_hba rather than exposing the port to the world. ufw is
            # idempotent, so re-runs don't stack duplicate rules.
            if [[ "$_ufw_active" == true ]]; then
                if ufw allow from "${client_ip}" to any port "${_db_port}" proto tcp >/dev/null 2>&1; then
                    print_status "ufw: allowed ${client_ip} → :${_db_port}"
                    _db_ufw_rules+=("from ${client_ip} to any port ${_db_port} proto tcp")
                fi
            fi
            # firewalld (RHEL family): the same scoped opening, recorded the same way.
            if is_rhel && _fwd_active; then
                _fwd_allow_db_client "${client_ip}" "${_db_port}" \
                    && print_status "firewalld: allowed ${client_ip} → :${_db_port}"
            fi
        done
        # Recorded in the same marker install_nginx writes on an app node, so
        # uninstall.sh closes exactly these rules (it used to leave the database
        # port open to every client this install had admitted).
        if (( ${#_db_ufw_rules[@]} > 0 )); then
            [[ -d "$(dirname "$UFW_RULES_MARKER")" ]] || install -d -o root -g root -m 0755 "$(dirname "$UFW_RULES_MARKER")"
            { [[ -f "$UFW_RULES_MARKER" ]] && cat "$UFW_RULES_MARKER"; printf '%s\n' "${_db_ufw_rules[@]}"; } \
                | grep -v '^$' | sort -u > "${UFW_RULES_MARKER}.tmp" && mv "${UFW_RULES_MARKER}.tmp" "$UFW_RULES_MARKER"
            chmod 0644 "$UFW_RULES_MARKER" 2>/dev/null || true
        fi
    fi

    # ── postgresql.conf — performance tuning ────────────────────────────────
    local pg_conf
    pg_conf=$(sudo -u postgres psql -tAc "SHOW config_file;" 2>/dev/null || \
              find /etc/postgresql -name postgresql.conf 2>/dev/null | head -1)

    # Calculate memory-based settings
    local total_ram_kb shared_buffers_kb effective_cache_kb
    total_ram_kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo)
    shared_buffers_kb=$(( total_ram_kb / 4 ))
    effective_cache_kb=$(( total_ram_kb * 3 / 4 ))
    local shared_buffers_mb effective_cache_mb
    shared_buffers_mb=$(( shared_buffers_kb / 1024 ))
    # Cap at 8GB: past that the OS page cache serves better than shared_buffers,
    # and the extra is taken from what work_mem and the file cache need. Without
    # this a big-memory host got a huge value here while pg-tune.sh capped its
    # own — two tuning paths disagreeing about the same setting.
    (( shared_buffers_mb > 8192 )) && shared_buffers_mb=8192
    effective_cache_mb=$(( effective_cache_kb / 1024 ))

    # Back up original config, keeping only the 5 most recent. Every re-run used
    # to leave another timestamped copy behind; a field config had 15 of them
    # beside a postgresql.conf that had itself grown from 29KB to 75KB.
    cp "$pg_conf" "${pg_conf}.bak-$(date +%Y%m%d_%H%M%S)" 2>/dev/null || true
    ls -1t "${pg_conf}".bak-* 2>/dev/null | tail -n +6 | xargs -r rm -f 2>/dev/null || true

    # Remove any block a PREVIOUS run of this installer appended, so re-running
    # REPLACES our tuning instead of stacking another copy. Appending blindly is
    # how a field config accumulated ~15 stacked blocks: PostgreSQL is last-wins
    # so it still booted, but the file was unauditable and carried stale values
    # from older installer versions (one had shared_buffers = 30GB on a 32GB
    # box, written by a pre-cap tuning script). Markers make the block ours to
    # delete; unmarked legacy blocks are reported below and are overridden by
    # the fresh block appended after them.
    sed -i '/^# >>> ExSIEM tuning (managed) >>>$/,/^# <<< ExSIEM tuning (managed) <<<$/d' "$pg_conf" 2>/dev/null || true
    local _legacy_blocks
    _legacy_blocks=$(grep -c '^# ── ExSIEM Database Node tuning\|^# ExSIEM SIEM Performance Tuning' "$pg_conf" 2>/dev/null || true)
    [[ "$_legacy_blocks" =~ ^[0-9]+$ ]] || _legacy_blocks=0
    if [[ "${_legacy_blocks:-0}" -gt 0 ]]; then
        print_warning "postgresql.conf carries ${_legacy_blocks} tuning block(s) from older ExSIEM versions."
        print_warning "  They are overridden by the block appended now (PostgreSQL is last-wins), but"
        print_warning "  should be pruned: review $pg_conf and delete the older ExSIEM sections."
    fi

    # Apply settings (append overrides — PostgreSQL uses last-wins for duplicates)
    cat >> "$pg_conf" <<PGCONF

# >>> ExSIEM tuning (managed) >>>
# Everything between these markers is rewritten on each installer run.
# Store and compare timestamps in UTC. The app writes UTC instants into
# "timestamp without time zone" columns; a server on local time makes every
# "WHERE timestamp > NOW() - interval ..." off by the UTC offset, and makes
# DB-side defaults disagree with app-inserted values. A SIEM correlating
# hosts across zones needs one clock, and UTC is it.
timezone = 'UTC'
log_timezone = 'UTC'

# ── ExSIEM Database Node tuning (appended by installer) ──────────────────────
listen_addresses = '*'
max_connections = 400
shared_buffers = ${shared_buffers_mb}MB
effective_cache_size = ${effective_cache_mb}MB
work_mem = 64MB
maintenance_work_mem = 512MB
checkpoint_completion_target = 0.9
wal_buffers = 64MB
synchronous_commit = off
# <<< ExSIEM tuning (managed) <<<
PGCONF

    # Restart PostgreSQL to apply all changes
    _pg_restart || true

    print_success "Database node configured"

    # Detect local IP for connection string display
    local local_ip
    local_ip=$(ip route get 8.8.8.8 2>/dev/null | sed -n '/src/{s/.*src *\([^ ]*\).*/\1/p;q}')
    [[ -z "$local_ip" ]] && local_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    [[ -z "$local_ip" ]] && local_ip="<this-host-ip>"

    print_success "Connection string: postgresql://${DB_USER}:${DB_PASSWORD}@${local_ip}:${DB_PORT}/${DB_NAME}"

    # Write a minimal .env so display_summary can read DB_PASSWORD
    mkdir -p "$INSTALL_DIR" 2>/dev/null || true
    local _db_install_id
    _db_install_id=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen 2>/dev/null || openssl rand -hex 16)
    cat > "$INSTALL_DIR/.env" <<EOF
EXSIEM_MODE=database
# No Node.js app — this is a pure DB node
DB_NAME=${DB_NAME}
DB_USER=${DB_USER}
DB_PASSWORD=${DB_PASSWORD}
DB_NODE_IP=${local_ip}
EXSIEM_OFFLINE=${OFFLINE_MODE}
EXSIEM_INSTALL_ID=${_db_install_id}
EXSIEM_REGISTRATION_URL=
EOF
    chmod 600 "$INSTALL_DIR/.env" 2>/dev/null || true
}

# ── Nginx ──────────────────────────────────────────────────────────────────────
# ── firewalld and SELinux (RHEL family) ───────────────────────────────────────
# The same contract as the ufw path: open only what this install answers on,
# record exactly what THIS installer added, and never claim a rule that was
# already there — uninstall.sh closes what is recorded and nothing else.
# Marker lines are "service <name>", "port <port>/<proto>" or "rich-rule <rule>".
_fwd_record() {
    [[ -d "$(dirname "$FIREWALLD_RULES_MARKER")" ]] || install -d -o root -g root -m 0755 "$(dirname "$FIREWALLD_RULES_MARKER")"
    { [[ -f "$FIREWALLD_RULES_MARKER" ]] && grep -vxF -- "$1" "$FIREWALLD_RULES_MARKER"; printf '%s\n' "$1"; } \
        > "${FIREWALLD_RULES_MARKER}.tmp" && mv -f "${FIREWALLD_RULES_MARKER}.tmp" "$FIREWALLD_RULES_MARKER"
    chmod 0644 "$FIREWALLD_RULES_MARKER" 2>/dev/null || true
}
_fwd_forget() {
    [[ -f "$FIREWALLD_RULES_MARKER" ]] || return 0
    grep -vxF -- "$1" "$FIREWALLD_RULES_MARKER" > "${FIREWALLD_RULES_MARKER}.tmp" || true
    mv -f "${FIREWALLD_RULES_MARKER}.tmp" "$FIREWALLD_RULES_MARKER"
}
_fwd_is_ours() { [[ -f "$FIREWALLD_RULES_MARKER" ]] && grep -qxF -- "$1" "$FIREWALLD_RULES_MARKER"; }
_fwd_active() { command -v firewall-cmd &>/dev/null && firewall-cmd --state &>/dev/null; }

# $1 = service | port | rich-rule   $2 = its value. Applied to the permanent
# configuration and to the running firewall; a reload is deliberately avoided
# because it would drop an operator's own runtime-only rules.
_fwd_allow() {
    local kind="$1" val="$2"
    if firewall-cmd --permanent --query-"$kind"="$val" &>/dev/null; then
        firewall-cmd --add-"$kind"="$val" &>/dev/null || true
        return 0                      # already permitted: the operator's rule, or ours from an earlier run
    fi
    if firewall-cmd --permanent --add-"$kind"="$val" &>/dev/null; then
        firewall-cmd --add-"$kind"="$val" &>/dev/null || true
        _fwd_record "$kind $val"
        return 0
    fi
    print_warning "firewalld refused to add $kind $val — open it by hand: firewall-cmd --permanent --add-$kind='$val' && firewall-cmd --reload"
    return 1
}
_fwd_close_if_ours() {
    local kind="$1" val="$2"
    _fwd_is_ours "$kind $val" || return 1
    firewall-cmd --permanent --remove-"$kind"="$val" &>/dev/null || true
    firewall-cmd --remove-"$kind"="$val" &>/dev/null || true
    _fwd_forget "$kind $val"
    return 0
}

_rhel_open_firewall() {
    if ! _fwd_active; then
        print_status "firewalld is not running — no firewall rules were changed"
        return 0
    fi
    local _web="80, 443"
    _fwd_allow service http || true
    if [[ "$TRANSPORT_MODE" == "plaintext" ]]; then
        _web="80"
    else
        _fwd_allow service https || true
    fi
    _fwd_allow port 5514/udp || true
    _fwd_allow port 5514/tcp || true
    # Beats 5044: the rule the ufw path follows, unchanged. Opened only on
    # --enable-beats; kept when it is on and was ours; closed when Beats ends up
    # off and the rule is one this installer recorded.
    local _beats_open="" _beats_on
    _beats_on=$(effective_beats_enabled)
    if [[ "$ENABLE_BEATS" == "true" ]]; then
        _fwd_allow port 5044/tcp && _beats_open=1
    elif [[ "$_beats_on" == "true" ]] && _fwd_is_ours "port 5044/tcp"; then
        _beats_open=1
    elif _fwd_close_if_ours port 5044/tcp; then
        print_status "Firewall: closed 5044/tcp — Beats is off in ${INSTALL_DIR}/.env and this installer had opened it"
    elif [[ "$_beats_on" == "true" ]] && ! firewall-cmd --permanent --query-port=5044/tcp &>/dev/null; then
        print_warning "Beats is on in ${INSTALL_DIR}/.env (BEATS_ENABLED=true, kept by this upgrade) but no firewall rule admits 5044."
        echo "     Open it to your shippers only — firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=<cidr> port port=5044 protocol=tcp accept' && firewall-cmd --reload — or re-run with --enable-beats."
    fi
    print_status "Firewall (firewalld): ${_web} and 5514${_beats_open:+ and 5044} open (what this installer added is recorded in ${FIREWALLD_RULES_MARKER})"
    print_warning "Syslog 5514 is open to every network this host reaches."
    echo "     Unmatched senders (no Log Sources row) are accepted only from private/reserved"
    echo "     ranges. To admit a collector on a public address, add a Log Source for it or set"
    echo "     SYSLOG_TRUSTED_NETWORKS=<cidr,...>. To refuse every unmatched sender everywhere,"
    echo "     set SYSLOG_REQUIRE_SOURCE_MATCH=1. If this host faces the internet, restrict 5514"
    echo "     to your collectors with a firewalld rich rule in place of the open port."
    if [[ -n "$_beats_open" ]]; then
        print_warning "Beats 5044 is open too (--enable-beats) and accepts events from ANY sender that can reach it"
        echo "     until BEATS_SHARED_TOKEN, BEATS_TLS_CLIENT_CA or BEATS_REQUIRE_SOURCE_MATCH is set in"
        echo "     ${INSTALL_DIR}/.env (docs/CONFIGURATION.md → Beats). BEATS_ENABLED=false turns it off."
    fi
}

# Admit one database client (address or CIDR) to the PostgreSQL port.
_fwd_allow_db_client() {  # $1 = client address, $2 = port
    local fam=ipv4
    [[ "$1" == *:* ]] && fam=ipv6
    _fwd_allow rich-rule "rule family=\"$fam\" source address=\"$1\" port port=\"$2\" protocol=\"tcp\" accept"
}

# RHEL's sudo resets PATH to /sbin:/bin:/usr/sbin:/usr/bin — no /usr/local/bin —
# so `sudo exsiem-update`, the command every upgrade document gives, answered
# "sudo: exsiem-update: command not found" on a freshly installed host. Each
# helper gets a link in /usr/bin. Never over a real file of that name, and only
# a link to our own helper is ever replaced; uninstall.sh removes the link only
# while it still points there.
_rhel_link_helpers_for_sudo() {
    is_rhel || return 0
    [[ "$HELPER_BIN_DIR" == /usr/local/bin ]] || return 0
    local h target link
    for h in exsiem-update exsiem-rollback exsiem-recovery exsiem-reset-password; do
        target="${HELPER_BIN_DIR}/$h"; link="/usr/bin/$h"
        [[ -x "$target" ]] || continue
        if [[ -L "$link" && "$(readlink -- "$link")" == "$target" ]]; then continue; fi
        if [[ -e "$link" || -L "$link" ]]; then
            print_warning "$link exists and is not ExSIEM's — leaving it. Run the helper by its full path: sudo $target"
            continue
        fi
        ln -s -- "$target" "$link" 2>/dev/null \
            || print_warning "Could not link $link — run the helper by its full path: sudo $target"
    done
}

# A file keeps the SELinux label of the place it was CREATED, and `mv` carries
# that label with it. The .env is built in the installer's scratch directory
# and moved into place, so it arrived labelled as a temporary file — which
# systemd is not allowed to read: "exsiem.service: Failed to load environment
# files: Permission denied", with the file mode and owner both correct. The
# same goes for anything else that is staged and moved (the update script, the
# cert helper). restorecon gives each path the label its location calls for.
# A no-op where SELinux tooling is absent.
_selinux_relabel() {
    command -v restorecon &>/dev/null || return 0
    local p
    for p in "$@"; do
        if [[ -e "$p" || -L "$p" ]]; then restorecon -R "$p" 2>/dev/null || true; fi
    done
}
_selinux_relabel_install() {
    command -v restorecon &>/dev/null || return 0
    _selinux_relabel "$INSTALL_DIR" "${INSTALL_DIR%/}-backup" /etc/exsiem /var/lib/exsiem /var/log/exsiem \
        /var/log/exsiem-installer /var/lib/exsiem-cert-helper \
        /etc/systemd/system/exsiem.service /etc/systemd/system/exsiem-mock-ai.service \
        /etc/systemd/system/exsiem-update.path /etc/systemd/system/exsiem-update.service \
        /etc/systemd/system/exsiem-apply-cert.path /etc/systemd/system/exsiem-apply-cert.service \
        /usr/local/bin/exsiem-update /usr/local/bin/exsiem-rollback /usr/local/bin/exsiem-reset-password /usr/local/sbin/exsiem-apply-cert \
        /etc/cron.d/exsiem-backup /etc/cron.hourly/exsiem-logrotate /etc/logrotate.d/exsiem \
        /etc/sysctl.d/99-exsiem.conf /etc/sudoers.d/exsiem-cert "$NGINX_AVAILABLE" "$NGINX_ENABLED"
}

# SELinux stays enforcing. Out of the box it refuses to let nginx open a
# connection to anything but the web ports, so the reverse proxy would answer
# 502 for every request. One boolean permits it; it is recorded only when this
# installer is the one that turned it on, so uninstall.sh can turn it back off
# without undoing an operator's own choice.
SELINUX_BOOLS_MARKER="${EXSIEM_SELINUX_BOOLS_MARKER:-/etc/exsiem/installer-selinux-booleans}"
_rhel_selinux_for_proxy() {
    command -v getenforce &>/dev/null || return 0
    [[ "$(getenforce 2>/dev/null)" == "Disabled" ]] && return 0
    if ! command -v setsebool &>/dev/null || ! command -v getsebool &>/dev/null; then
        print_warning "SELinux is on but setsebool is not installed — nginx cannot reach the app until you run: dnf install policycoreutils && setsebool -P httpd_can_network_connect 1"
        return 0
    fi
    if getsebool httpd_can_network_connect 2>/dev/null | grep -q -- '--> on'; then
        return 0
    fi
    if setsebool -P httpd_can_network_connect 1 2>/dev/null; then
        [[ -d "$(dirname "$SELINUX_BOOLS_MARKER")" ]] || install -d -o root -g root -m 0755 "$(dirname "$SELINUX_BOOLS_MARKER")"
        printf '%s\n' httpd_can_network_connect > "$SELINUX_BOOLS_MARKER"
        chmod 0644 "$SELINUX_BOOLS_MARKER" 2>/dev/null || true
        print_status "SELinux: httpd_can_network_connect turned on so nginx can proxy to the app (SELinux stays $(getenforce 2>/dev/null))"
    else
        print_warning "Could not set the SELinux boolean httpd_can_network_connect — nginx will answer 502 until you run: setsebool -P httpd_can_network_connect 1"
    fi
}

install_nginx() {
    print_step "Nginx"
    # --offline makes no apt call (INS-08): nginx must already be installed.
    if [[ "$NETWORK_OFFLINE" == "true" ]]; then
        command -v nginx &>/dev/null || { print_error "Offline mode: nginx is not installed and cannot be fetched (--offline). Pre-install nginx and re-run."; exit 1; }
        print_success "Offline mode: using pre-installed nginx"
    else
        if is_rhel; then _dnf_install_or_die nginx; else _apt_install_or_die nginx; fi
    fi
    # RHEL's nginx package has no sites-available; the site file is kept there
    # all the same (one path for both families) and linked into conf.d.
    mkdir -p "$NGINX_AVAILABLE" "$NGINX_ENABLED"
    if is_rhel; then _rhel_selinux_for_proxy; fi
    svc_start nginx
    svc_enable nginx
    if is_rhel; then _rhel_open_firewall; fi

    if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        # Open only what this install will answer on. A plaintext install has
        # no 443 listener, so the shared 'Nginx Full' profile it used to open
        # exposed a port nothing served (H-03). What was opened is recorded so
        # uninstall.sh can close exactly that and leave an operator's own rules
        # alone.
        local _ngx_profile='Nginx Full' _ngx_ports="80, 443"
        if [[ "$TRANSPORT_MODE" == "plaintext" ]]; then
            _ngx_profile='Nginx HTTP'; _ngx_ports="80"
        fi
        ufw allow "$_ngx_profile" >/dev/null
        ufw allow 5514/udp        >/dev/null
        ufw allow 5514/tcp        >/dev/null
        # Beats 5044 follows the BEATS_ENABLED this run will write — resolved HERE,
        # before create_env_config rewrites .env (EXSIEM-109-015: this step used to
        # look at the flag alone, so a re-run that left Beats off kept the 5044 an
        # earlier --enable-beats had opened). One asymmetry, on purpose:
        #   OPENED only on --enable-beats, the explicit acknowledgement. A NEW .env
        #   otherwise says false, and a port opened for a listener that is off is an
        #   exposure nothing serves (EXSIEM-108-001). An upgrade that keeps
        #   BEATS_ENABLED=true without the flag does not open it either: the operator
        #   may have scoped 5044 to their shippers, and an .env that predates the
        #   line counts as on — opening it would widen every such host to the world.
        #   CLOSED whenever Beats ends up off and the rule is one this installer
        #   recorded — exactly that rule, never one an operator added.
        local _beats_ufw="" _beats_on _beats_was_ours=false
        _beats_on=$(effective_beats_enabled)
        if [[ -f "$UFW_RULES_MARKER" ]] && grep -qx '5044/tcp' "$UFW_RULES_MARKER"; then _beats_was_ours=true; fi
        if [[ "$ENABLE_BEATS" == "true" ]]; then
            ufw allow 5044/tcp >/dev/null; _beats_ufw="5044/tcp"
        elif [[ "$_beats_on" == "true" && "$_beats_was_ours" == true ]]; then
            _beats_ufw="5044/tcp"   # still on, still ours: leave it open and recorded
        elif [[ "$_beats_was_ours" == true ]]; then
            ufw delete allow 5044/tcp >/dev/null 2>&1 || true
            print_status "Firewall: closed 5044/tcp — Beats is off in ${INSTALL_DIR}/.env and this installer had opened it"
        elif [[ "$_beats_on" == "true" ]] && ! ufw status 2>/dev/null | grep -q '5044'; then
            print_warning "Beats is on in ${INSTALL_DIR}/.env (BEATS_ENABLED=true, kept by this upgrade) but no firewall rule admits 5044."
            echo "     Open it to your shippers only — ufw allow from <cidr> to any port 5044 proto tcp — or re-run with --enable-beats."
        fi
        # Create the config dir only if it is missing; never re-mode one that exists.
        [[ -d "$(dirname "$UFW_RULES_MARKER")" ]] || install -d -o root -g root -m 0755 "$(dirname "$UFW_RULES_MARKER")"
        # The record is rebuilt with 5044/tcp only when it is open and ours now.
        { [[ -f "$UFW_RULES_MARKER" ]] && grep -vx '5044/tcp' "$UFW_RULES_MARKER"; printf '%s\n' "$_ngx_profile" 5514/udp 5514/tcp "$_beats_ufw"; } \
            | grep -v '^$' | sort -u > "${UFW_RULES_MARKER}.tmp" && mv "${UFW_RULES_MARKER}.tmp" "$UFW_RULES_MARKER"
        chmod 0644 "$UFW_RULES_MARKER" 2>/dev/null || true
        print_status "Firewall: '${_ngx_profile}' (${_ngx_ports}) and 5514${_beats_ufw:+ and 5044} opened (recorded in ${UFW_RULES_MARKER})"
        # 5514 is now reachable from anywhere this host is. A syslog sender with
        # no Log Sources row is unauthenticated — UDP source addresses are
        # spoofable — so ExSIEM accepts unmatched senders only from private and
        # reserved space by default. Say so here: an operator whose collectors
        # sit on public addresses needs to know why their events stop, and an
        # operator whose host is internet-facing needs to know the port is open.
        print_warning "Syslog 5514 is open to every network this host reaches."
        echo "     Unmatched senders (no Log Sources row) are accepted only from private/reserved"
        echo "     ranges. To admit a collector on a public address, add a Log Source for it or set"
        echo "     SYSLOG_TRUSTED_NETWORKS=<cidr,...>. To refuse every unmatched sender everywhere,"
        echo "     set SYSLOG_REQUIRE_SOURCE_MATCH=1. If this host faces the internet, restrict 5514"
        echo "     to your collectors: ufw delete allow 5514/udp && ufw allow from <cidr> to any port 5514"
        if [[ -n "$_beats_ufw" ]]; then
            print_warning "Beats 5044 is open too (--enable-beats) and accepts events from ANY sender that can reach it"
            echo "     until BEATS_SHARED_TOKEN, BEATS_TLS_CLIENT_CA or BEATS_REQUIRE_SOURCE_MATCH is set in"
            echo "     ${INSTALL_DIR}/.env (docs/CONFIGURATION.md → Beats). BEATS_ENABLED=false turns it off."
        fi
    fi

    # Honestly report whether nginx is actually listening — svc_start's exit code
    # can succeed even when the underlying service refused to start (no systemd /
    # no dbus / policy-rc.d denied). Containers and sandboxes fall into this trap.
    if pgrep -x nginx >/dev/null 2>&1; then
        print_success "Nginx running"
    else
        print_warning "Nginx is NOT running (likely: no systemd/dbus in this environment). The app still listens on :${APP_PORT}, but the reverse proxy is unavailable."
    fi
}

# ── Mode inputs and the remote database (INS-01 / INS-02) ─────────────────────
# Percent-encode a value for the userinfo part of a postgresql:// URL.
_urlencode() {
    local LC_ALL=C s="$1" i c out=""
    for (( i = 0; i < ${#s}; i++ )); do
        c="${s:i:1}"
        case "$c" in [A-Za-z0-9._~-]) out+="$c" ;; *) printf -v c '%%%02X' "'$c"; out+="$c" ;; esac
    done
    printf '%s' "$out"
}
# The application nodes whose database lives on another host.
db_is_remote() {
    [[ "$DEPLOY_MODE" == "ingest" ]] && return 0
    [[ "$DEPLOY_MODE" == "manager" && "$DB_LOCATION" == "2" && -n "$DB_HOST_REMOTE" ]]
}
# Password of the previous .env's DATABASE_URL when it points at the same host
# and port — a re-run must not demand it again, and must not rotate it.
_previous_remote_db_password() {
    local url auth rest hp
    url=$(grep -E '^DATABASE_URL=' "$INSTALL_DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-)
    [[ -n "$url" ]] || return 1
    url="${url#postgresql://}"; url="${url#postgres://}"
    auth="${url%@*}"; rest="${url##*@}"; hp="${rest%%/*}"
    [[ "$hp" == "${DB_HOST_REMOTE}:${DB_PORT_REMOTE}" && "$auth" == *:* ]] || return 1
    local pw="${auth#*:}"; pw="${pw//\\/\\\\}"
    printf '%b' "${pw//%/\\x}"
}
# One validation pass for interactive AND CLI selection: the CLI path used to
# return before any of the prompts' checks ran, and offered no way at all to
# give an enrollment token, cluster TLS material, a database port or password,
# or the database node's allowed clients (INS-02).
resolve_mode_inputs() {
    local port
    for port in "$MANAGER_PORT" "$DB_PORT_REMOTE"; do
        [[ "$port" =~ ^[0-9]{1,5}$ ]] && (( port >= 1 && port <= 65535 )) \
            || { print_error "Invalid port '${port}' (1-65535)"; exit 1; }
    done
    if [[ -n "$DB_HOST_REMOTE" && ! "$DB_HOST_REMOTE" =~ ^[A-Za-z0-9._-]+$ ]]; then
        print_error "Invalid database host '${DB_HOST_REMOTE}' (a hostname or IPv4 address)"; exit 1
    fi
    case "$DEPLOY_MODE" in
        ingest)
            [[ -n "$MANAGER_IP" ]]  || { print_error "Ingest mode needs the Manager's address (--manager-ip)"; exit 1; }
            [[ -n "$CLUSTER_KEY" ]] || { print_error "Ingest mode needs the Manager's CLUSTER_KEY (--cluster-key)"; exit 1; }
            [[ -n "$NODE_NAME" ]]   || NODE_NAME="ingest-$(hostname -s)"
            [[ -n "$DB_HOST_REMOTE" ]] || DB_HOST_REMOTE="$MANAGER_IP"
            if [[ "$CLUSTER_TLS" == "yes" ]]; then
                local f
                for f in "$CLUSTER_CA_SRC" "$CLUSTER_NODE_CERT_SRC" "$CLUSTER_NODE_KEY_SRC"; do
                    [[ -n "$f" && -f "$f" ]] || { print_error "Cluster TLS on an ingest node needs --cluster-ca, --cluster-cert and --cluster-client-key (files that exist); missing: '${f}'"; exit 1; }
                done
            elif [[ -n "$CLUSTER_CA_SRC$CLUSTER_NODE_CERT_SRC$CLUSTER_NODE_KEY_SRC" ]]; then
                print_error "--cluster-ca/--cluster-cert/--cluster-client-key were given without --cluster-tls"; exit 1
            fi
            [[ -n "$ENROLLMENT_TOKEN" ]] || print_warning "No enrollment token (--enrollment-token): this node registers unbound and its logs are rejected until a superadmin enrolls it."
            ;;
        database)
            [[ -n "$ALLOWED_DB_CLIENTS" ]] || print_warning "No --allowed-db-clients: no Manager or Ingest node will be allowed to connect until pg_hba.conf and the firewall are opened for it."
            ;;
    esac
    db_is_remote || return 0

    # The remote database's password: a file, the environment, the previous .env,
    # or a hidden prompt — in that order. Never argv (it would sit in `ps` and in
    # shell history), never generated (this installer does not own that role).
    if [[ -n "$DB_PASSWORD_FILE" ]]; then
        [[ -f "$DB_PASSWORD_FILE" && -r "$DB_PASSWORD_FILE" ]] || { print_error "--db-password-file: cannot read '$DB_PASSWORD_FILE'"; exit 1; }
        IFS= read -r DB_PASSWORD_REMOTE < "$DB_PASSWORD_FILE" || true
    elif [[ -n "${EXSIEM_DB_PASSWORD:-}" ]]; then
        DB_PASSWORD_REMOTE="$EXSIEM_DB_PASSWORD"
    elif DB_PASSWORD_REMOTE="$(_previous_remote_db_password)"; then
        print_status "Reusing the database password from the existing .env for ${DB_HOST_REMOTE}:${DB_PORT_REMOTE}"
    elif _can_prompt; then
        _ask_secret "  Password of database user '${DB_USER}' on ${DB_HOST_REMOTE}:${DB_PORT_REMOTE}: " DB_PASSWORD_REMOTE
    fi
    [[ -n "$DB_PASSWORD_REMOTE" ]] || {
        print_error "The database on ${DB_HOST_REMOTE}:${DB_PORT_REMOTE} needs its password: --db-password-file <file> or EXSIEM_DB_PASSWORD."
        print_error "It is the password the database node printed for '${DB_USER}' (its .env, DB_PASSWORD)."
        exit 1
    }
}
_ask_secret() {  # _ask_secret <prompt> <varname> — no echo
    local _v=""
    if [[ -t 0 ]]; then read -rsp "$1" _v; else read -rsp "$1" _v < /dev/tty; fi
    echo ""
    printf -v "$2" '%s' "$_v"
}

install_postgresql_client() {
    print_step "PostgreSQL client (database is remote: ${DB_HOST_REMOTE}:${DB_PORT_REMOTE})"
    if command -v psql &>/dev/null; then
        print_success "psql present: $(psql --version 2>/dev/null | awk '{print $3}')"
        return 0
    fi
    if [[ "$NETWORK_OFFLINE" == "true" ]]; then
        print_error "Offline mode: psql (postgresql-client) is not installed and cannot be fetched (--offline)."; exit 1
    fi
    if is_rhel; then _dnf_install_or_die postgresql; else _apt_install_or_die postgresql-client; fi
}

# Point this node at the remote database and PROVE the exact credentials work
# before anything is written that depends on them. Nothing local is created,
# tuned or rotated (INS-01: the old path provisioned a local PostgreSQL, rotated
# a LOCAL role's password, and wrote that password into a URL for the remote host).
setup_remote_database() {
    print_step "Database (remote)"
    DB_HOST="$DB_HOST_REMOTE"; DB_PORT="$DB_PORT_REMOTE"; DB_PASSWORD="$DB_PASSWORD_REMOTE"
    local pgpass_file="${INSTALL_DIR}/.pgpass" esc_pw
    esc_pw="${DB_PASSWORD//\\/\\\\}"; esc_pw="${esc_pw//:/\\:}"
    printf '%s:%s:%s:%s:%s\n' "${DB_HOST}" "${DB_PORT}" "${DB_NAME}" "${DB_USER}" "${esc_pw}" > "$pgpass_file"
    chmod 600 "$pgpass_file"
    chown "${SERVICE_USER}:${SERVICE_USER}" "$pgpass_file" 2>/dev/null || true
    if PGPASSWORD="$DB_PASSWORD" PGCONNECT_TIMEOUT=15 psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
            -tAqc "SELECT 1;" 2>"$EXSIEM_TMPDIR/remote-db.err" | grep -q 1; then
        print_success "Connected to ${DB_NAME} on ${DB_HOST}:${DB_PORT} as ${DB_USER}"
    else
        print_error "Cannot connect to ${DB_NAME} on ${DB_HOST}:${DB_PORT} as ${DB_USER} with the password given."
        print_error "  psql said: $(head -c 400 "$EXSIEM_TMPDIR/remote-db.err" 2>/dev/null)"
        print_error "  Check the password, and that the database node allows this host (pg_hba.conf, firewall)."
        exit 1
    fi
}

# ── Root-run scripts come from an administrator-controlled tree (INS-10/11) ───
# Root executes scripts/pg-tune.sh and tools/validate-install.sh. Both used to
# be run from $INSTALL_DIR (or from beside an installer that was itself run out
# of $INSTALL_DIR) — a tree install.sh hands to the service account, so its
# owner could put code there for root to run. They are copied here, BEFORE any
# chown, from the source tree the operator is installing from, and only when no
# directory on that path belongs to the service account or is writable by
# group/other without the sticky bit. Root then runs those copies only.
TRUSTED_SCRIPT_DIR=""
# The piped install (`curl … | sudo bash`) has no source tree on disk. It used to
# clone main straight into $INSTALL_DIR — after PostgreSQL was tuned, and into a
# tree the service account owns — so neither script was ever staged: the
# one-command install ran untuned and unverified. It now clones main once, up
# front, into a root-owned directory under $EXSIEM_TMPDIR; the scripts are
# staged from that clone under the same checks as any other tree, and
# setup_application installs the same clone (FETCHED_SRC) instead of cloning
# a second time.
FETCHED_SRC=""
# $1 = gid, $2 = uid of the path's owner. True when the group is the owner's
# OWN: it is the owner's primary group, no other account has it as a primary
# group, and it has no other member. Ubuntu, RHEL and their relatives give every
# account such a group and a umask of 002, so everything a person clones or
# unpacks in their home is group-writable — by a group of one, themselves.
_group_is_private() {
    local gid="$1" uid="$2" ent owner_name other members m
    command -v getent &>/dev/null || return 1
    ent=$(getent passwd "$uid" 2>/dev/null | head -n1)
    [[ -n "$ent" ]] || return 1
    owner_name="${ent%%:*}"
    [[ -n "$owner_name" && "$(cut -d: -f4 <<<"$ent")" == "$gid" ]] || return 1
    other=$(getent passwd 2>/dev/null | awk -F: -v g="$gid" -v u="$uid" '$4 == g && $3 != u { print $1; exit }')
    [[ -z "$other" ]] || return 1
    members=$(getent group "$gid" 2>/dev/null | cut -d: -f4)
    local IFS=,
    for m in $members; do
        [[ -z "$m" || "$m" == "$owner_name" ]] || return 1
    done
    return 0
}
# True when nobody but root and the path's own owner can change the file or any
# directory above it — and that owner is not the service account.
#   - writable by everyone: refused (a sticky directory such as /tmp excepted);
#   - writable by a group: refused unless that group is the owner's own
#     (_group_is_private) or the directory is sticky.
# The group rule used to be "refused", full stop. With the usual umask of 002
# that refused every checkout a normal account makes — `git clone` in a home
# directory, exactly what the README tells people to do — so on the first real
# Ubuntu installs (22.04, 24.04 and 26.04 alike) PostgreSQL was never tuned and
# the install was never self-verified: two warnings in several thousand lines.
_path_admin_controlled() {  # $1 = file
    local at svc_uid="" st owner group mode
    svc_uid=$(id -u "$SERVICE_USER" 2>/dev/null || true)
    at=$(readlink -f -- "$1" 2>/dev/null) || return 1
    while :; do
        st=$(stat -c '%u %g %a' -- "$at" 2>/dev/null) || return 1
        read -r owner group mode <<<"$st"
        [[ -n "$svc_uid" && "$owner" == "$svc_uid" ]] && return 1
        if (( (8#$mode & 8#002) != 0 )); then
            [[ -d "$at" ]] && (( (8#$mode & 8#1000) != 0 )) || return 1
        elif (( (8#$mode & 8#020) != 0 )); then
            if ! { [[ -d "$at" ]] && (( (8#$mode & 8#1000) != 0 )); }; then
                _group_is_private "$group" "$owner" || return 1
            fi
        fi
        [[ "$at" == / ]] && break
        at=$(dirname -- "$at")
    done
    return 0
}
# Clone main into a root-owned directory (no hooks, no repository config) and
# set FETCHED_SRC to it. Never offline; a failure is not fatal here —
# setup_application tries the network again and reports it there.
fetch_source_early() {
    [[ "${NETWORK_OFFLINE:-false}" != "true" ]] || return 1
    command -v git &>/dev/null || return 1
    local root="$EXSIEM_TMPDIR/fetched-source"
    rm -rf "$root"
    install -d -m 0700 "$root" || return 1
    print_status "No local ExSIEM source tree — cloning ${GITHUB_REPO} (main) into a root-owned directory..."
    if git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat \
           -c credential.helper= -c protocol.ext.allow=never \
           clone --depth 1 "$GITHUB_REPO" "$root/repo" 2>/dev/null \
       && is_exsiem_source "$root/repo" && [[ -d "$root/repo/server" ]]; then
        FETCHED_SRC="$root/repo"
        return 0
    fi
    rm -rf "$root"
    print_warning "Could not clone ${GITHUB_REPO} yet (offline, or GitHub unreachable) — the application step will try again."
    return 1
}
stage_trusted_root_scripts() {
    TRUSTED_SCRIPT_DIR="$EXSIEM_TMPDIR/trusted-scripts"
    install -d -m 0700 "$TRUSTED_SCRIPT_DIR"
    local src rel inst_real src_real
    src="$(resolve_source_root || true)"
    inst_real=$(readlink -f -- "$INSTALL_DIR" 2>/dev/null || echo "$INSTALL_DIR")
    # The install target itself is not a source (setup_application ignores it
    # too): a re-run from inside $INSTALL_DIR is a piped install.
    if [[ -n "$src" && "$(readlink -f -- "$src" 2>/dev/null || echo "$src")" == "$inst_real" ]]; then
        src=""
    fi
    if [[ -z "$src" ]]; then
        fetch_source_early || return 0
        src="$FETCHED_SRC"
    fi
    src_real=$(readlink -f -- "$src" 2>/dev/null || echo "$src")
    if [[ "$src_real" == "$inst_real" || "$src_real" == "$inst_real"/* ]]; then
        print_warning "Installing from inside ${INSTALL_DIR}: its scripts belong to the service account, so root will not run pg-tune.sh or the validator from it."
        return 0
    fi
    for rel in scripts/pg-tune.sh tools/validate-install.sh; do
        [[ -f "$src/$rel" && ! -L "$src/$rel" ]] || continue
        if _path_admin_controlled "$src/$rel"; then
            install -m 0500 "$src/$rel" "$TRUSTED_SCRIPT_DIR/${rel##*/}"
        else
            print_warning "Not staging $src/$rel for root: something on its path is owned by ${SERVICE_USER}, or can be changed by an account other than its owner (writable by everyone, or by a group with other members)."
        fi
    done
    # A database node installs no application, so nothing else needs the clone.
    if [[ -n "$FETCHED_SRC" && "${DEPLOY_MODE:-}" == "database" ]]; then
        rm -rf "$(dirname "$FETCHED_SRC")"; FETCHED_SRC=""
    fi
}

# ── Service user ───────────────────────────────────────────────────────────────
# The account every ExSIEM unit runs as, that owns $INSTALL_DIR, and that
# uninstall.sh later kills (pkill -u), wipes the crontab of and deletes. It must
# therefore be a DEDICATED account (INS-24): `--service-user root` used to pass
# the name check and run the whole stack as root, and any existing shared or
# human account was silently reused. Refused now: UID 0, the well-known system
# and service accounts, human-range UIDs, and an existing account whose home is
# not this installation's directory (the provenance useradd --home-dir gives the
# account it creates, and that uninstall.sh checks before tearing it down).
_is_protected_account_name() {
    case "$1" in
        root|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|gnats|nobody|\
        postgres|nginx|ubuntu|admin|syslog|messagebus|sshd|_apt|docker|systemd-*|polkitd|lxd|pollinate|tss|uuidd|landscape|fwupd-refresh|usbmux|tcpdump|dnsmasq)
            return 0 ;;
    esac
    return 1
}
_uid_min() {
    local m=""
    [[ -r /etc/login.defs ]] && m=$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs 2>/dev/null)
    [[ "$m" =~ ^[0-9]+$ ]] && printf '%s' "$m" || printf '1000'
}
# 0 = acceptable as the ExSIEM service account (absent, or a dedicated system
# account whose home is $INSTALL_DIR). Prints the reason on refusal.
service_account_acceptable() {
    local u="$1" ent uid home
    [[ "$u" =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "use lowercase letters, digits, _ or - (start with a letter or _)"; return 1; }
    _is_protected_account_name "$u" && { echo "'$u' is a system or shared account; ExSIEM needs a dedicated one"; return 1; }
    ent=$(getent passwd "$u" 2>/dev/null) || return 0      # absent: it will be created
    uid=$(cut -d: -f3 <<< "$ent"); home=$(cut -d: -f6 <<< "$ent")
    [[ "$uid" =~ ^[0-9]+$ ]] || { echo "cannot read the UID of '$u'"; return 1; }
    (( uid == 0 )) && { echo "'$u' has UID 0 (root)"; return 1; }
    (( uid >= $(_uid_min) )) && { echo "'$u' is a regular (human-range UID $uid) account, not a system account"; return 1; }
    [[ "${home%/}" == "${INSTALL_DIR%/}" ]] || { echo "the existing account '$u' has home '$home', not $INSTALL_DIR — it was not created for this installation"; return 1; }
    return 0
}

create_system_user() {
    print_step "Service user"
    local why
    if ! why=$(service_account_acceptable "$SERVICE_USER"); then
        print_error "Refusing service user '${SERVICE_USER}': ${why}. Choose a dedicated account name with --service-user (it is created for you)."
        exit 1
    fi
    if ! id "$SERVICE_USER" &>/dev/null; then
        # --no-log-init avoids lastlog/wtmp init failures common in containers/VMs
        useradd --system --no-log-init --shell /bin/bash \
                --home-dir "$INSTALL_DIR" --create-home "$SERVICE_USER"
        print_success "User '$SERVICE_USER' created"
    else
        print_success "User '$SERVICE_USER' already exists (dedicated to $INSTALL_DIR)"
    fi
    # Always ensure the install directory exists with correct ownership.
    # useradd skips home creation if the directory already exists (reinstall case),
    # so we enforce it explicitly.
    mkdir -p "$INSTALL_DIR"
    chown "$SERVICE_USER":"$SERVICE_USER" "$INSTALL_DIR"
    chmod 750 "$INSTALL_DIR"
}

# ── Database ───────────────────────────────────────────────────────────────────
setup_database() {
    local _alter_err=""
    print_step "Database"

    # Run from a world-readable CWD: `sudo -u postgres psql` inherits the
    # caller's working directory, and if that's INSTALL_DIR (0750, service-user
    # owned) or /root (0700), libpq logs "could not change directory to ...:
    # Permission denied" before every statement. Harmless but alarming in logs.
    cd / 2>/dev/null || true

    if ! wait_for_postgres; then
        print_error "PostgreSQL did not become ready within 30s — cannot configure database"
        exit 1
    fi

    # Discover the ACTUAL port of the cluster we're configuring (via the postgres
    # superuser over the local socket). A second/non-default cluster commonly
    # listens on 5433, not 5432; assuming 5432 is the #1 cause of a clean-install
    # Drizzle/connection failure. Everything below (.pgpass, smoke test, .env,
    # Drizzle) uses this resolved DB_HOST:DB_PORT.
    DB_HOST="localhost"
    DB_PORT="$(sudo -u postgres psql -tAc "SHOW port;" 2>/dev/null | tr -d '[:space:]')"
    [[ "$DB_PORT" =~ ^[0-9]+$ ]] || DB_PORT="5432"
    print_status "PostgreSQL cluster is on ${DB_HOST}:${DB_PORT}"

    # hex-only: safe in SQL without quoting, no chars need escaping
    DB_PASSWORD=$(openssl rand -hex 32)

    # Check if the database already exists (reinstall vs fresh-install path).
    # On reinstall we preserve all data and only update the DB password.
    local _db_exists=false
    if sudo -u postgres psql -lqt 2>/dev/null | cut -d'|' -f1 | grep -qw "${DB_NAME}"; then
        _db_exists=true
    fi

    if [[ "$_db_exists" == true ]]; then
        # ── Reinstall: data-safe path ──────────────────────────────────────
        print_status "Database '${DB_NAME}' already exists — preserving all data, updating credentials only"
        # Keep stderr: when the credential smoke test fails, THIS is the cause,
        # and `2>/dev/null` threw it away.
        _alter_err=$(sudo -u postgres psql -c "ALTER USER ${DB_USER} WITH PASSWORD '${DB_PASSWORD}';" 2>&1 >/dev/null) || true
        # PostgreSQL 15+ schema grant (idempotent)
        local pg_ver
        pg_ver=$(sudo -u postgres psql -tAc "SHOW server_version_num;" 2>/dev/null || echo 0)
        if [[ "${pg_ver:-0}" -ge 150000 ]]; then
            sudo -u postgres psql -d "${DB_NAME}" \
                -c "GRANT ALL ON SCHEMA public TO ${DB_USER};" 2>/dev/null || true
        fi
    else
        # ── Fresh install: create user + database ─────────────────────────
        # Terminate any live connections so DROP ROLE succeeds on partial installs
        sudo -u postgres psql -c \
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '${DB_USER}';" \
            2>/dev/null || true

        # Idempotent — clean up any previous partial install
        sudo -u postgres psql -c "DROP DATABASE IF EXISTS ${DB_NAME};" 2>/dev/null || true
        sudo -u postgres psql -c "DROP ROLE IF EXISTS ${DB_USER};"     2>/dev/null || true

        # Create user + database; ALTER USER is the no-op fallback if CREATE ROLE fails
        _app_db_create_options
        sudo -u postgres psql -v ON_ERROR_STOP=0 <<SQL
CREATE USER ${DB_USER} WITH PASSWORD '${DB_PASSWORD}';
CREATE DATABASE ${DB_NAME} OWNER ${DB_USER} ${APP_DB_CREATE_OPTS};
GRANT ALL PRIVILEGES ON DATABASE ${DB_NAME} TO ${DB_USER};
ALTER USER ${DB_USER} CREATEDB;
-- Read-only visibility of other backends' transaction start times. The audit
-- sealer uses it to tell an honest slow writer (a transaction that opened
-- before a checkpoint and wrote after it) from a back-dated insert; without it
-- every other backend's xact_start reads NULL and the sealer records no bound,
-- so verification reports such rows instead of convicting them. Grants no data
-- access. Ignored on a managed instance that forbids it — sealing still works.
GRANT pg_read_all_stats TO ${DB_USER};
SQL
        # Always sync the password — handles the case where CREATE USER was skipped above
        # Keep stderr: when the credential smoke test fails, THIS is the cause,
        # and `2>/dev/null` threw it away.
        _alter_err=$(sudo -u postgres psql -c "ALTER USER ${DB_USER} WITH PASSWORD '${DB_PASSWORD}';" 2>&1 >/dev/null) || true

        # PostgreSQL 15+ needs explicit schema grant
        local pg_ver
        pg_ver=$(sudo -u postgres psql -tAc "SHOW server_version_num;" 2>/dev/null || echo 0)
        if [[ "${pg_ver:-0}" -ge 150000 ]]; then
            sudo -u postgres psql -d "${DB_NAME}" \
                -c "GRANT ALL ON SCHEMA public TO ${DB_USER};" 2>/dev/null
        fi
    fi

    # Enable pg_trgm BEFORE the schema push. drizzle-kit creates GIN trigram
    # indexes (gin_trgm_ops) during `drizzle-kit push`; if pg_trgm isn't present
    # yet those index statements fail with 'operator class "gin_trgm_ops" does
    # not exist' and the index is silently skipped. Create it here as the
    # postgres superuser (always allowed) so it exists before init_database runs.
    sudo -u postgres psql -d "${DB_NAME}" \
        -c "CREATE EXTENSION IF NOT EXISTS pg_trgm;" 2>/dev/null \
        && print_success "pg_trgm extension enabled" \
        || print_warning "Could not pre-create pg_trgm — will retry after schema push"

    # Write .pgpass so subsequent psql/pg_dump calls don't need -W
    # Format: hostname:port:database:username:password
    local pgpass_file
    pgpass_file="${INSTALL_DIR}/.pgpass"  # service user home == INSTALL_DIR
    mkdir -p "$(dirname "$pgpass_file")" 2>/dev/null || true
    printf '%s:%s:%s:%s:%s\n' "${DB_HOST}" "${DB_PORT}" "${DB_NAME}" "${DB_USER}" "${DB_PASSWORD}" \
        > "$pgpass_file"
    # Also include wildcard entry for pg_dump, drizzle-kit, etc.
    printf '%s:%s:*:%s:%s\n' "${DB_HOST}" "${DB_PORT}" "${DB_USER}" "${DB_PASSWORD}" \
        >> "$pgpass_file"
    chmod 600 "$pgpass_file"
    chown "${SERVICE_USER}:${SERVICE_USER}" "$pgpass_file" 2>/dev/null || true

    # ── DB credential smoke test ───────────────────────────────────────────
    # Verify the app user can actually connect with the new password before
    # writing .env and starting the service. Catches stale-credential failures
    # on reinstall before they surface as runtime auth errors.
    if PGPASSWORD="${DB_PASSWORD}" psql \
        -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" \
        -c "SELECT 1;" -tAq 2>/dev/null | grep -q 1; then
        print_success "Database credential smoke test passed"
    else
        print_warning "DB smoke test failed — re-granting privileges and retrying"
        sudo -u postgres psql -d "${DB_NAME}" \
            -c "GRANT ALL PRIVILEGES ON DATABASE ${DB_NAME} TO ${DB_USER};" 2>/dev/null || true
        sudo -u postgres psql -d "${DB_NAME}" \
            -c "GRANT ALL ON SCHEMA public TO ${DB_USER};" 2>/dev/null || true
        sudo -u postgres psql -d "${DB_NAME}" \
            -c "GRANT ALL ON ALL TABLES IN SCHEMA public TO ${DB_USER};" 2>/dev/null || true
        sudo -u postgres psql -d "${DB_NAME}" \
            -c "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO ${DB_USER};" \
            2>/dev/null || true
        if PGPASSWORD="${DB_PASSWORD}" psql \
            -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" \
            -c "SELECT 1;" -tAq 2>/dev/null | grep -q 1; then
            print_success "Database credential smoke test passed after privilege repair"
        else
            # FATAL, and it did not used to be. print_error only prints; the
            # install carried on from here and wrote a .env holding a password
            # this database rejects, then pushed schema (which could not
            # connect), built, and restarted the service. The result is a SIEM
            # that boots and cannot reach its own database, with the real cause
            # hundreds of lines up the scroll — the same shape as the apt-index
            # failure that reported "System up to date".
            #
            # The reinstall path is where this bites: the password is ROTATED on
            # every run (`ALTER USER … WITH PASSWORD`), so a box that was working
            # five minutes ago is now broken by its own upgrade.
            #
            # Stopping here leaves the install recoverable: the database still
            # holds its data and its old password, and the previous .env is in
            # the .env.bak.* beside it.
            print_error "Cannot connect to database as ${DB_USER} with the password this run generated."
            print_error "  The installer rotates this password on every run, so the database and the"
            print_error "  new .env have diverged. Nothing further has been written — your data and"
            print_error "  the previous .env (${INSTALL_DIR}/.env.bak.*) are untouched."
            if [[ -n "${_alter_err:-}" ]]; then
                print_error "  PostgreSQL said, when the password was set:"
                printf '%s\n' "$_alter_err" | sed 's/^/      /' >&2
            fi
            print_error "  Set it by hand and re-run:"
            print_error "    sudo -u postgres psql -c \"ALTER USER ${DB_USER} WITH PASSWORD 'newpassword';\""
            print_error "    sudo sed -i 's|^DATABASE_URL=.*|DATABASE_URL=postgresql://${DB_USER}:newpassword@${DB_HOST}:${DB_PORT}/${DB_NAME}|' ${INSTALL_DIR}/.env"
            exit 1
        fi
    fi

    print_success "Database '${DB_NAME}' ready (.pgpass written for ${SERVICE_USER})"
}

# ── Application ────────────────────────────────────────────────────────────────

# Echo the path of a local ExSIEM source tree (a directory whose package.json is
# the exsiem app), or nothing if none is found. Checks the script's own dir, its
# parent, and the directory the installer was started in — so it works whether the
# installer was run as `bash /path/install.sh`, `./install.sh` from inside the
# download, or piped via `curl … | bash` while sitting in the source directory.
# This is what lets the installer use the source the operator already downloaded
# instead of cloning from GitHub (which an offline host cannot reach).
is_exsiem_source() {
    [[ -f "$1/package.json" ]] && grep -qE '"name":[[:space:]]*"exsiem"' "$1/package.json" 2>/dev/null
}
resolve_source_root() {
    local cand
    for cand in "$SCRIPT_DIR" "${SCRIPT_DIR:+$SCRIPT_DIR/..}" "${INVOKE_DIR:-$PWD}"; do
        [[ -n "$cand" && -d "$cand" ]] || continue
        if is_exsiem_source "$cand"; then
            (cd "$cand" && pwd)
            return 0
        fi
    done
    return 1
}

# Copy an ExSIEM source tree into the install dir. --delete clears stale files
# from a prior install; the excludes preserve the operator's config (.env),
# logs, and already-installed deps (node_modules), and never copy the .git dir.
# Identity of the source tree currently in INSTALL_DIR: the release version plus
# the commit it came from, when the tree is a git checkout. Written into
# dist/.build-stamp after a successful build and compared on the next run, so an
# upgrade can never keep serving the previous release's compiled bundle.
build_source_stamp() {
    local _v="unknown" _rev="nogit"
    [[ -r "$INSTALL_DIR/VERSION" ]] && _v="$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION" 2>/dev/null || echo unknown)"
    [[ -n "$_v" ]] || _v="unknown"
    if [[ -d "$INSTALL_DIR/.git" ]]; then
        # Hooks and repository config off: $INSTALL_DIR belongs to the service
        # account, and even rev-parse honours core.fsmonitor, which executes
        # (EXSIEM-106-001). The stamp is worth a short sha, not root execution.
        _rev="$(git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -C "$INSTALL_DIR" rev-parse --short HEAD 2>/dev/null || echo nogit)"
    fi
    printf '%s %s' "$_v" "$_rev"
}

# Version string of an ExSIEM tree, or "unknown" when it carries no VERSION file.
tree_version() {  # $1 = tree root
    local v=""
    [[ -r "$1/VERSION" ]] && v="$(tr -d '[:space:]' < "$1/VERSION" 2>/dev/null || true)"
    printf '%s' "${v:-unknown}"
}

# Compare two dotted versions. Echoes: newer | older | same | unknown.
# Pure string/number comparison — no sort -V dependency, and an unknown on either
# side is reported as such rather than silently ordering.
version_cmp() {  # $1, $2  → is $1 newer/older/same relative to $2
    if [[ "$1" == "unknown" || "$2" == "unknown" ]]; then printf 'unknown'; return; fi
    if [[ "$1" == "$2" ]]; then printf 'same'; return; fi
    local IFS=. a b i
    read -ra a <<< "$1"; read -ra b <<< "$2"
    for i in 0 1 2; do
        local x="${a[$i]:-0}" y="${b[$i]:-0}"
        # Non-numeric component (a tag, a suffix) → refuse to guess.
        [[ "$x" =~ ^[0-9]+$ && "$y" =~ ^[0-9]+$ ]] || { printf 'unknown'; return; }
        if (( 10#$x > 10#$y )); then printf 'newer'; return; fi
        if (( 10#$x < 10#$y )); then printf 'older'; return; fi
    done
    printf 'same'
}

# Paths that must never be copied from source, and never deleted from an
# existing install (runtime state / secrets / local deps). Kept in one place so
# the rsync path and the tar fallback stay in lockstep.
# Runtime state the server writes under its working directory (= INSTALL_DIR)
# must survive a re-install's rsync --delete: the durable ingest spool
# (.ingest-spool: acked events not yet flushed), file-tailer offsets
# (.exsiem-state: losing them re-ingests every tailed file from byte 0), the
# ingest-node identity (.cluster-node) and the synced GeoIP database.
#
# Identity and credential material lives here too and must survive in the same
# way (INS-04): the cluster PKI (cluster-tls/ — the CA key every ingest node's
# certificate chains to; deleting it made a manager reinstall mint a NEW CA and
# orphan every node), the .pgpass the service account authenticates with, the
# .env.bak.* copies create_env_config keeps, and npm's cache (.npm), which is
# what lets a rollback reinstall the previous dependencies without a network.
# exsiem-update and exsiem-rollback are generated with this same list.
SYNC_EXCLUDES=('.git' 'logs' '.env' 'node_modules' '.ingest-spool' '.exsiem-state' '.cluster-node' 'data/geoip' 'uploads' 'backups' 'cluster-tls' '.pgpass' '.env.bak.*' '.npm')

sync_source_tree() {  # $1 = source dir, $2 = destination dir
    local src="${1%/}" dest="${2%/}"
    mkdir -p "$dest"

    if command -v rsync &>/dev/null; then
        local rsync_excludes=()
        local e; for e in "${SYNC_EXCLUDES[@]}"; do rsync_excludes+=(--exclude="$e"); done
        # --checksum: rsync's default quick check skips a file whose size and
        # mtime match, so a changed file of the same length written in the same
        # second as the installed one was silently NOT copied (INS-17). The
        # release is authoritative; compare contents.
        rsync -a --checksum --delete "${rsync_excludes[@]}" "$src/" "$dest/"
        return
    fi

    # Fallback for hosts without rsync (minimal containers/images, or a failed
    # rsync install): a tar copy honoring the same excludes, then a --delete
    # equivalent pass. Without this the source copy silently no-op'd and the
    # install came up with stale or missing code.
    print_warning "rsync not found; using tar fallback to sync source tree"
    local tar_excludes=()
    local e; for e in "${SYNC_EXCLUDES[@]}"; do tar_excludes+=(--exclude="./$e"); done
    ( cd "$src"  && tar "${tar_excludes[@]}" -cf - . ) \
        | ( cd "$dest" && tar -xf - ) \
        || { print_error "tar source sync failed"; return 1; }

    # Emulate rsync --delete: drop files in dest that are no longer in source,
    # while pruning (never traversing or removing) the excluded roots so an
    # existing .env / logs / node_modules is preserved exactly as rsync does.
    local prune=() first=1
    for e in "${SYNC_EXCLUDES[@]}"; do
        [[ $first -eq 1 ]] && first=0 || prune+=(-o)
        prune+=(-path "./$e")
    done
    ( cd "$dest" && find . -mindepth 1 \( "${prune[@]}" \) -prune -o -print ) \
        | while IFS= read -r rel; do
            rel="${rel#./}"
            [[ -z "$rel" ]] && continue
            [[ -e "$src/$rel" ]] || rm -rf "${dest:?}/$rel"
          done
}

setup_application() {
    print_step "Application"

    mkdir -p "$INSTALL_DIR"

    # Local source the operator already has wins over a network clone.
    local src_root=""
    src_root="$(resolve_source_root || true)"
    # Never treat the install target itself as the "source" (would be a no-op rsync).
    if [[ -n "$src_root" && "$(cd "$src_root" && pwd)" == "$(cd "$INSTALL_DIR" && pwd)" ]]; then
        src_root=""
    fi

    # Order matters: a local source the operator already has ALWAYS wins, so a
    # private/unreachable GitHub repo is never contacted when installing from a
    # download. GitHub is only used as a fallback when there is no local source.
    # --pull: ignore the local tree entirely and take the GitHub path below. The
    # default (local wins) is what makes an air-gapped or private-repo install
    # work without the network — but it also means re-running the installer from
    # an old download silently reinstalls that old code, with nothing on screen
    # saying so. That is not hypothetical: it is how an install keeps showing a
    # licence-activation screen that was deleted in 2.639.0, through repeated
    # uninstall/reinstall cycles, because every run resynced the same stale tree.
    if [[ "$FORCE_PULL" == "true" && -n "$src_root" ]]; then
        print_status "--pull: ignoring local source at $src_root; fetching from GitHub"
        src_root=""
    fi

    if [[ -n "$src_root" ]]; then
        # ALWAYS say which version is about to be installed and where it came
        # from. The installer used to print only the path, so a stale tree was
        # indistinguishable from a current one.
        local _src_ver _inst_ver _cmp
        _src_ver="$(tree_version "$src_root")"
        _inst_ver="$(tree_version "$INSTALL_DIR")"
        print_status "Installing ExSIEM ${_src_ver} from local source (no network): $src_root"

        _cmp="$(version_cmp "$_src_ver" "$_inst_ver")"
        if [[ "$_cmp" == "older" ]]; then
            echo ""
            print_warning "This source is ${_src_ver}, but ${INSTALL_DIR} already has ${_inst_ver}."
            print_warning "You are running the installer from an old download."

            # SELF-CORRECT. Requiring the operator to know about --pull is a bad
            # default: the person most likely to hit this is the one who does not
            # yet realise their download is stale, and the symptom is the product
            # quietly reverting to older behaviour. So try the network FIRST and
            # only fall back to asking. --offline (air-gap) never reaches for the
            # network, which is the entire point of that flag.
            if [[ "$NETWORK_OFFLINE" != "true" ]] && command -v git &>/dev/null; then
                print_status "Fetching the latest release instead (use --offline to keep the local tree)..."
                local _tmp_pull
                _tmp_pull="$(mktemp -d "${EXSIEM_TMPDIR:-/tmp}/pull.XXXXXX")"
                if git clone --depth 1 "$GITHUB_REPO" "$_tmp_pull" 2>/dev/null; then
                    local _new_ver; _new_ver="$(tree_version "$_tmp_pull")"
                    if [[ "$(version_cmp "$_new_ver" "$_src_ver")" == "newer" ]]; then
                        print_success "Using ${_new_ver} from GitHub instead of the local ${_src_ver}."
                        src_root="$_tmp_pull"; _src_ver="$_new_ver"; _cmp="newer"
                        PULLED_TMP="$_tmp_pull"   # cleaned up after the sync
                    else
                        rm -rf "$_tmp_pull"
                        print_warning "GitHub has ${_new_ver}, which is no newer than the local tree."
                    fi
                else
                    rm -rf "$_tmp_pull"
                    print_warning "Could not reach ${GITHUB_REPO} (offline, or GitHub unreachable)."
                fi
            fi

            # Still a downgrade? Then the network could not help — ask.
            if [[ "$_cmp" == "older" ]]; then
                echo ""
                print_warning "DOWNGRADE: installing ${_src_ver} over ${_inst_ver}."
                print_warning "Download a current release, or re-run with --pull once the repo is reachable."
                echo ""
                if [[ "$ASSUME_YES" != "true" ]]; then
                    local _dg
                    _ask "  Continue and DOWNGRADE to ${_src_ver}? [y/N]: " _dg
                    [[ "${_dg,,}" == "y" || "${_dg,,}" == "yes" ]] || \
                        { print_error "Aborted. Install from a current source tree."; exit 1; }
                else
                    print_warning "--yes supplied: proceeding with the downgrade."
                fi
            fi
        elif [[ "$_src_ver" == "unknown" ]]; then
            print_warning "This source tree has no VERSION file — its age cannot be checked."
        fi

        sync_source_tree "$src_root" "$INSTALL_DIR"
        [[ -n "${PULLED_TMP:-}" ]] && { rm -rf "$PULLED_TMP"; PULLED_TMP=""; }
        cd "$INSTALL_DIR"
    elif [[ "$NETWORK_OFFLINE" == "true" ]]; then
        # --offline never clones (INS-08). Without a local source tree there is
        # nothing to install from.
        print_error "Offline mode: no local ExSIEM source tree was found, and --offline forbids cloning."
        print_error "Run install.sh from inside the downloaded ExSIEM source directory (the folder containing package.json)."
        exit 1
    elif [[ -d "$INSTALL_DIR/.git" ]]; then
        # An existing git checkout and no local source → try to update from
        # origin. Tolerate an unreachable repo: keep the code on disk.
        print_status "Updating existing installation from GitHub..."
      if [[ -n "$FETCHED_SRC" && -d "$FETCHED_SRC" ]]; then
        # Cloned at the start of this run (fetch_source_early), root-owned.
        sync_source_tree "$FETCHED_SRC" "$INSTALL_DIR"
        rm -rf "$(dirname "$FETCHED_SRC")"; FETCHED_SRC=""
      else
        # EXSIEM-106-001, same vector as exsiem-update's: this used to run
        # `git fetch` and `git reset --hard` as ROOT inside $INSTALL_DIR, which on a
        # re-run already belongs to the service account. `reset --hard` applies the
        # tree's own .gitattributes filter drivers, and fetch honours its
        # credential.helper and core.fsmonitor — all of them exec, all of them
        # writable by that account. Clone into a root-owned staging directory with
        # hooks off and sync the result in, exactly as the update helper now does.
        local _inst_stage_root="" _inst_stage=""
        _inst_stage_root="$(mktemp -d "${EXSIEM_TMPDIR:-/tmp}/stage.XXXXXX")" || _inst_stage_root=""
        if [[ -n "$_inst_stage_root" ]]; then
            chmod 700 "$_inst_stage_root"
            _inst_stage="$_inst_stage_root/repo"
            if git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat \
                   -c credential.helper= -c protocol.ext.allow=never \
                   clone --depth 1 "$GITHUB_REPO" "$_inst_stage" 2>/dev/null \
               && [[ -f "$_inst_stage/package.json" && -d "$_inst_stage/server" ]]; then
                sync_source_tree "$_inst_stage" "$INSTALL_DIR"
            else
                print_warning "Could not reach $GITHUB_REPO (offline, or GitHub unreachable) — keeping the code already in $INSTALL_DIR"
            fi
            rm -rf "$_inst_stage_root"
        else
            print_warning "Could not create a staging directory — keeping the code already in $INSTALL_DIR"
        fi
      fi
        cd "$INSTALL_DIR"
    else
        # No local source found (the piped `curl … | sudo bash` install) — clone
        # main. If GitHub cannot be reached, tell the operator to run from a copy.
      if [[ -n "$FETCHED_SRC" && -d "$FETCHED_SRC" ]]; then
        # Cloned at the start of this run (fetch_source_early) — the tree the
        # root-run scripts were staged from. A whole clone into an empty
        # directory keeps .git, exactly as cloning straight into it did.
        print_status "Installing the clone of main made at the start of this run..."
        if [[ -z "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]]; then
            cp -a "$FETCHED_SRC/." "$INSTALL_DIR/"
        else
            sync_source_tree "$FETCHED_SRC" "$INSTALL_DIR"
        fi
        rm -rf "$(dirname "$FETCHED_SRC")"; FETCHED_SRC=""
      else
        print_status "No local source found — cloning from GitHub..."
        local _clone_target="$INSTALL_DIR" _tmp_clone=""
        if [[ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]]; then
            # git clone refuses a non-empty dir → clone to temp, then sync in.
            _tmp_clone="$(mktemp -d "${EXSIEM_TMPDIR:-/tmp}/clone.XXXXXX")"; _clone_target="$_tmp_clone"
        fi
        if ! git clone --depth 1 "$GITHUB_REPO" "$_clone_target"; then
            [[ -n "$_tmp_clone" ]] && rm -rf "$_tmp_clone"
            print_error "Could not clone $GITHUB_REPO."
            print_error "If this host cannot reach GitHub, bring a copy of ExSIEM to it and re-run this"
            print_error "installer from inside that source directory (the folder containing package.json)."
            exit 1
        fi
        if [[ -n "$_tmp_clone" ]]; then
            sync_source_tree "$_tmp_clone" "$INSTALL_DIR"
            rm -rf "$_tmp_clone"
        fi
      fi
        cd "$INSTALL_DIR"
    fi

    chown -R "$SERVICE_USER":"$SERVICE_USER" "$INSTALL_DIR"

    # When node_modules is missing OR doesn't have a working vite binary (which means the
    # rsync copied a stub / empty tree, or a previous --ignore-scripts install left .bin/ empty),
    # do a full install. Otherwise rebuild .bin symlinks from the present packages.
    # --ignore-scripts skips package postinstall hooks, but it ALSO skips the .bin/ symlink
    # creation for packages whose 'bin' entries didn't exist in the cache — so we can't trust
    # it alone to rehydrate a broken tree.
    local _need_full_install=false
    if [[ ! -d "$INSTALL_DIR/node_modules" ]]; then
        _need_full_install=true
    elif [[ ! -x "$INSTALL_DIR/node_modules/.bin/vite" && ! -f "$INSTALL_DIR/node_modules/vite/bin/vite.js" ]]; then
        _need_full_install=true
        print_status "node_modules present but vite is missing — full reinstall needed"
        # Nuke the broken tree to avoid 'ENOTEMPTY' rename errors during npm install
        rm -rf "$INSTALL_DIR/node_modules" "$INSTALL_DIR/.npm" 2>/dev/null || true
    fi

    # Air-gapped installs must make ZERO outbound calls. `--offline` forces npm to
    # resolve everything from the local cache / vendored node_modules and to FAIL
    # FAST if a package isn't already present — never silently reaching the registry
    # (which `--prefer-offline` still does). Empty in online mode.
    local _npm_offline=""
    [[ "$NETWORK_OFFLINE" == "true" ]] && _npm_offline="--offline"

    if [[ "$_need_full_install" == true ]]; then
        if [[ "$NETWORK_OFFLINE" == "true" ]]; then
            print_warning "Offline mode: node_modules is missing/incomplete. npm will install strictly from the local cache (--offline) and fail if any package isn't cached. Ship a vendored node_modules (or a pre-populated npm cache) with the offline bundle."
        fi
        print_status "Installing dependencies (this may take a few minutes)..."
        local _npm_log="$EXSIEM_TMPDIR/npm-install.log"
        # Corporate networks and cloud sandboxes often run a TLS-intercepting
        # egress proxy whose CA is in the system bundle but not in Node's
        # built-in store. Without NODE_EXTRA_CA_CERTS, npm fails every fetch
        # with SELF_SIGNED_CERT_IN_CHAIN. The system CA bundle is the right
        # source of truth in those environments; setting it here is a no-op
        # on hosts without a proxy.
        local _node_extra_ca=""
        if [[ -f /etc/ssl/certs/ca-certificates.crt ]]; then
            _node_extra_ca="/etc/ssl/certs/ca-certificates.crt"
        elif [[ -f /etc/pki/tls/certs/ca-bundle.crt ]]; then
            _node_extra_ca="/etc/pki/tls/certs/ca-bundle.crt"
        fi
        # Capture exit code explicitly — the previous `if [[ $? -ne 0 ]]` after
        # the if/else was fragile because anything that runs between the npm
        # invocation and the test (even shell internals) clobbers $?. Use the
        # `|| _npm_rc=$?` idiom and check the explicit variable.
        local _npm_rc=0
        # A SERVER INSTALL MUST NOT DEPEND ON A BROWSER DOWNLOAD.
        # puppeteer is a devDependency, used only by the QA scan tools in tools/ — the
        # server never loads it. Its postinstall downloads Chrome and chrome-headless-
        # shell, and when that download is truncated or a proxy mangles it, the
        # postinstall exits non-zero, npm treats the whole install as failed and STOPS:
        #
        #   npm error path .../node_modules/puppeteer
        #   npm error Error: Failed to set up chrome-headless-shell v148...
        #     - DefaultProvider: end of central directory record signature not found
        #
        # vite is then never installed, the build dies with "vite: not found", and the
        # rollback dies at the same step. That took a production SIEM down for a
        # package production does not load. Skip the browser here; a developer who
        # wants it runs `npx puppeteer browsers install chrome` themselves.
        local _npm_no_browser="PUPPETEER_SKIP_DOWNLOAD=1"
        # Redirect is performed by this (root) shell, not the dropped-privilege
        # npm, so the root-writable log path is fine — intentional.
        if [[ -f "$INSTALL_DIR/package-lock.json" ]]; then
            # shellcheck disable=SC2024
            sudo -u "$SERVICE_USER" HOME="$INSTALL_DIR" \
                NODE_EXTRA_CA_CERTS="$_node_extra_ca" $_npm_no_browser \
                npm ci --no-audit --no-fund $_npm_offline \
                >"$_npm_log" 2>&1 || _npm_rc=$?
        else
            # shellcheck disable=SC2024
            sudo -u "$SERVICE_USER" HOME="$INSTALL_DIR" \
                NODE_EXTRA_CA_CERTS="$_node_extra_ca" $_npm_no_browser \
                npm install --no-audit --no-fund $_npm_offline \
                >"$_npm_log" 2>&1 || _npm_rc=$?
        fi
        if [[ $_npm_rc -ne 0 ]]; then
            tail -40 "$_npm_log"
            print_error "npm install failed (exit $_npm_rc) — full log: $_npm_log"
            print_error "If your network uses a TLS-intercepting proxy, set"
            print_error "  NODE_EXTRA_CA_CERTS=/path/to/proxy-ca.crt"
            print_error "in the environment before re-running install.sh."
            exit 1
        fi
        # Verify the binaries we actually need exist
        if [[ ! -x "$INSTALL_DIR/node_modules/.bin/vite" ]]; then
            print_error "npm install reported success but node_modules/.bin/vite is missing."
            print_error "Check $_npm_log for hidden errors."
            exit 1
        fi
        print_success "Dependencies installed"
    else
        print_status "Rebuilding node_modules/.bin symlinks..."
        # Capture stderr to a log instead of /dev/null so failures are debuggable.
        local _rebuild_log="$EXSIEM_TMPDIR/npm-rebuild.log"
        local _node_extra_ca=""
        [[ -f /etc/ssl/certs/ca-certificates.crt ]] && _node_extra_ca="/etc/ssl/certs/ca-certificates.crt"
        # Redirect runs as this root shell, not the sudo'd user — log path writable; intentional.
        # shellcheck disable=SC2024
        # Air-gapped: strictly offline (never touch the registry). Online: prefer the
        # cache but allow a fetch for anything missing.
        if ! sudo -u "$SERVICE_USER" HOME="$INSTALL_DIR" \
                NODE_EXTRA_CA_CERTS="$_node_extra_ca" \
                npm install "${_npm_offline:---prefer-offline}" --ignore-scripts --no-audit --no-fund \
                >"$_rebuild_log" 2>&1; then
            print_warning "Could not rebuild .bin symlinks — full log: $_rebuild_log"
        fi
    fi

    # Rebuild whenever the built artifact does not match the source we just
    # deployed. THIS is what makes a re-run of install.sh a real UPDATE:
    # setup_application rsyncs new source over the existing tree, and a `dist
    # exists → skip build` shortcut would otherwise leave the service running the
    # OLD compiled code while only the schema moved forward.
    #
    # The gate is the SOURCE VERSION, not file mtimes. rsync -a preserves
    # timestamps, so a source tree unpacked from an archive or restored from a
    # backup can carry mtimes OLDER than the dist already on the box — and an
    # mtime test then reports "current" and skips the build, silently serving the
    # previous release's client bundle from `dist/public`. That is not
    # hypothetical: it is how a pre-2.639 bundle, whose removed activation screen
    # can never accept a key, survives an upgrade to code that has no such screen.
    # A version stamp cannot be fooled that way.
    local _src_stamp _dist_stamp="" _stamp_file="$INSTALL_DIR/dist/.build-stamp"
    _src_stamp="$(build_source_stamp)"
    [[ -f "$_stamp_file" ]] && _dist_stamp="$(cat "$_stamp_file" 2>/dev/null || true)"

    local _needs_build=true _build_reason=""
    if [[ ! -f "$INSTALL_DIR/dist/index.js" ]]; then
        _build_reason="no dist/index.js"
    elif [[ -z "$_dist_stamp" ]]; then
        # An unstamped dist predates this check — its provenance is unknown, so
        # rebuild rather than trust it.
        _build_reason="dist has no build stamp (built by an older installer)"
    elif [[ "$_dist_stamp" != "$_src_stamp" ]]; then
        _build_reason="dist was built from ${_dist_stamp%% *}, source is ${_src_stamp%% *}"
    elif [[ -n "$(find "$INSTALL_DIR/server" "$INSTALL_DIR/client" "$INSTALL_DIR/shared" \
                       "$INSTALL_DIR/package.json" "$INSTALL_DIR/vite.config.ts" \
                       -newer "$INSTALL_DIR/dist/index.js" -print -quit 2>/dev/null)" ]]; then
        # Same version, but a working tree edited in place (a local patch, a dev
        # box). Keep the mtime test as a second trigger — never as the only one.
        _build_reason="source edited since the build"
    else
        _needs_build=false
    fi

    if [[ "$_needs_build" == true ]]; then
        print_status "Building ($_build_reason)..."
        if ! sudo -u "$SERVICE_USER" HOME="$INSTALL_DIR" npm run build 2>&1; then
            print_error "Build failed — see npm output above."
            exit 1
        fi
        # Stamp only AFTER a successful build, so an interrupted build cannot
        # leave a stamp that makes the next run skip the rebuild it needs.
        printf '%s\n' "$_src_stamp" > "$_stamp_file" 2>/dev/null || true
        chown "$SERVICE_USER":"$SERVICE_USER" "$_stamp_file" 2>/dev/null || true
    else
        print_status "dist already built from this source ($_src_stamp) — skipping build"
    fi

    # Windows agent EXECUTABLE. This server builds it, so unlike the MSI below
    # there is no release, no msitools and no Windows machine in the way. Doing
    # it now rather than on the first download does two things: it moves the
    # ~15s node.exe fetch off the operator's first click, and it produces the
    # credential-free build an .exe agent downloads to UPGRADE ITSELF — without
    # which "Update agent" on a Windows endpoint has nothing to offer.
    # Best-effort: a host with no internet yet is still a working ExSIEM, and
    # the Agents page reports the state.
    if [[ "$NETWORK_OFFLINE" != "true" ]]; then
        print_status "Building the Windows agent executable (fetches and verifies the official node.exe once)..."
        if ( set -o pipefail; sudo -u "$SERVICE_USER" HOME="$INSTALL_DIR" bash -c "cd '$INSTALL_DIR' && npm run --silent agent:exe" 2>&1 | sed 's/^/    /' ); then
            print_success "Windows agent executable ready (Agents page serves ExSIEMAgent.exe; .exe agents can self-upgrade)"
        else
            print_warning "Windows agent executable not built — the Agents page will build it on the first download. To do it now: cd $INSTALL_DIR && npm run agent:exe"
        fi
    else
        print_warning "Offline: Windows agent executable not built. Seed the Node cache from a connected host (bash tools/fetch-node-dist.sh) and run: npm run agent:exe"
    fi

    # Windows agent MSI. Built by CI and attached to the GitHub Release — the
    # server cannot build it — so cache it now while this host has internet.
    # Best-effort: a missing asset (no release has published this agent version
    # yet, or an air-gapped host) must not fail the install. The Agents page
    # reports the exact state and offers the PowerShell installer meanwhile.
    #
    # From the PUBLIC release repository (shared/brand.ts BRAND_RELEASE_REPO_*),
    # never ExSIEM's private one. Exit 3 (downloads switched off here) and 4 (not
    # published there yet) are skips, not failures: the .exe above needs nothing.
    if [[ "$NETWORK_OFFLINE" != "true" ]]; then
        print_status "Windows agent MSI (public release repository)..."
        # `set -o pipefail` in a subshell, and it is the whole verdict. A
        # pipeline's exit status is its LAST command's — `sed` — which always
        # succeeds, so this `if` took the SUCCESS branch no matter what
        # happened upstream. Observed on a real install:
        #
        #     Could not download ExSIEMAgent-1.29.7.msi from GitHub Releases.
        #     [OK]    Windows agent MSI cached (Agents page will serve ExSIEMAgent.msi)
        #
        # The failure and the green tick, three lines apart. Same defect class
        # as the apt index that reported "System up to date" — the `| sed`
        # indent, added to make the output tidy, silently disabled the check.
        local _msi_rc=0
        ( set -o pipefail; sudo -u "$SERVICE_USER" HOME="$INSTALL_DIR" EXSIEM_RELEASE_DOWNLOADS="${EXSIEM_RELEASE_DOWNLOADS:-}" \
            bash "$INSTALL_DIR/tools/fetch-agent-msi.sh" 2>&1 | sed 's/^/    /' ) || _msi_rc=$?
        case "$_msi_rc" in
            0) print_success "Windows agent MSI cached (Agents page will serve ExSIEMAgent.msi)" ;;
            3) print_status "Windows agent MSI skipped — release downloads are off on this server; the Agents page serves ExSIEMAgent.exe" ;;
            4) print_status "Windows agent MSI not published yet — the Agents page serves ExSIEMAgent.exe until it is" ;;
            *) print_warning "Windows agent MSI not cached — Windows downloads use the PowerShell installer until you run: bash $INSTALL_DIR/tools/fetch-agent-msi.sh" ;;
        esac
    else
        print_warning "Offline: Windows agent MSI not cached. Carry ExSIEMAgent-<version>.msi in and run: bash $INSTALL_DIR/tools/fetch-agent-msi.sh --from <file>"
    fi

    # Verify all build artifacts the service needs at runtime. Previously we
    # only checked dist/index.js, so a partial build (e.g. dist/syslogWorker.js
    # missing because esbuild ran out of memory mid-build) would slip through
    # and surface as the v8 "syslog worker FATAL crash" regression — exactly
    # the kind of silent gap the validator catches after the fact.
    local _missing_artifacts=()
    [[ -f "$INSTALL_DIR/dist/index.js"          ]] || _missing_artifacts+=(dist/index.js)
    [[ -f "$INSTALL_DIR/dist/syslogWorker.js"   ]] || _missing_artifacts+=(dist/syslogWorker.js)
    [[ -f "$INSTALL_DIR/dist/parquetWorker.cjs" ]] || _missing_artifacts+=(dist/parquetWorker.cjs)
    [[ -d "$INSTALL_DIR/dist/public"            ]] || _missing_artifacts+=(dist/public)
    if [[ ${#_missing_artifacts[@]} -gt 0 ]]; then
        print_error "Build incomplete — missing: ${_missing_artifacts[*]}"
        print_error "  Try: cd $INSTALL_DIR && sudo -u $SERVICE_USER npm run build"
        exit 1
    fi

    # Sanity-check dist/index.js size — a successful build is ~7 MB. A
    # ridiculously small bundle indicates a partial / interrupted build that
    # the file-exists check above won't catch.
    local _bundle_size
    _bundle_size=$(stat -c%s "$INSTALL_DIR/dist/index.js" 2>/dev/null || echo 0)
    if [[ "$_bundle_size" -lt 1000000 ]]; then
        print_error "dist/index.js is suspiciously small ($_bundle_size bytes) — build likely interrupted."
        print_error "  Re-run: cd $INSTALL_DIR && sudo -u $SERVICE_USER npm run build"
        exit 1
    fi

    print_success "Application built successfully ($((_bundle_size / 1024 / 1024)) MB bundle)"
}

# ── Environment config ─────────────────────────────────────────────────────────
# Web push (Mobile App offense alerts) needs a VAPID key pair that OUTLIVES a
# restart: a phone's subscription is bound to the public key it saw, and the
# server, given none, mints an ephemeral pair at every boot — so every phone
# that enabled alerts before a restart was bound to a key that no longer
# signed, every send to it failed, and nothing said so. Minted once here with
# openssl (a P-256 pair, base64url as the push services expect it) and carried
# across re-runs like the other secrets (create_env_config). Sets the caller's
# vapid_public_key / vapid_private_key.
mint_vapid_keys() {
    local pem pub priv
    pem=$(openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null) || pem=""
    if [[ -n "$pem" ]]; then
        # SPKI DER ends with the 65-byte uncompressed point; SEC1 DER carries the
        # 32-byte scalar at offset 7 (30 77 02 01 01 04 20 <d>).
        pub=$(printf '%s\n' "$pem" | openssl ec -pubout -outform DER 2>/dev/null | tail -c 65 | openssl base64 -A | tr '+/' '-_' | tr -d '=')
        priv=$(printf '%s\n' "$pem" | openssl ec -outform DER 2>/dev/null | dd bs=1 skip=7 count=32 2>/dev/null | openssl base64 -A | tr '+/' '-_' | tr -d '=')
    fi
    if [[ ${#pub} -eq 87 && ${#priv} -eq 43 ]]; then
        vapid_public_key=$pub
        vapid_private_key=$priv
        print_success "Web push keys minted for the Mobile App (VAPID)"
    else
        print_warning "Web push keys not minted (openssl could not produce a P-256 pair) — Mobile App alerts will stop after each restart until VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY are set in .env"
    fi
}

create_env_config() {
    print_step "Configuration"

    local session_secret field_enc_key cpu_count db_pool_max install_id cold_master_key
    local vapid_public_key="" vapid_private_key="" vapid_email="" _vapid_block
    local public_base_url _public_base_url_block _detected_host _url_scheme
    local existing_osv_ecosystems existing_osv_enabled _vuln_data_block
    local existing_beats_enabled="" _beats_env_block _env_preexisted=false
    local existing_host="" existing_hops="" _listener_block _host_value _hops_value
    local existing_cold_key_file="" existing_offline="" _env_bak=""

    # On reinstall: preserve SESSION_SECRET, FIELD_ENCRYPTION_KEY,
    # EXSIEM_INSTALL_ID, and EXSIEM_COLD_MASTER_KEY from the existing .env so
    # encrypted data stays readable and installation identity is stable
    # across upgrades.
    if [[ -f "$INSTALL_DIR/.env" ]]; then
        session_secret=$(grep '^SESSION_SECRET='        "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        field_enc_key=$( grep '^FIELD_ENCRYPTION_KEY='  "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        install_id=$(    grep '^EXSIEM_INSTALL_ID='     "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        cold_master_key=$(grep '^EXSIEM_COLD_MASTER_KEY='  "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        # A FILE-managed cold-tier key (EXSIEM_COLD_MASTER_KEY_FILE) is the key
        # every encrypted partition was written with. An inline key takes
        # precedence over it (coldTierEncryption.ts), so minting one here would
        # silently switch keys and strand the historical data (INS-06).
        existing_cold_key_file=$(grep '^EXSIEM_COLD_MASTER_KEY_FILE=' "$INSTALL_DIR/.env" | cut -d= -f2- | tail -1 | tr -d '[:space:]')
        # The runtime offline policy outlives a re-run unless --phone-home (INS-07).
        existing_offline=$(grep '^EXSIEM_OFFLINE=' "$INSTALL_DIR/.env" | cut -d= -f2- | tail -1 | tr -d '[:space:]')
        # The web push key pair every phone's subscription is bound to: losing
        # it on a re-run would make every phone re-enable its alerts.
        vapid_public_key=$(grep '^VAPID_PUBLIC_KEY='   "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        vapid_private_key=$(grep '^VAPID_PRIVATE_KEY=' "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        vapid_email=$(grep '^VAPID_EMAIL='             "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        # PUBLIC_BASE_URL is the address endpoints and phones dial. Losing it on
        # every upgrade is not cosmetic: unset, each surface works the address
        # out per request, so a fleet installed against a pinned hostname starts
        # being handed whatever this host looks like from the inside instead.
        # It was named in the warning below as a thing the operator must
        # re-add by hand — which is the same as saying nobody did.
        public_base_url=$(grep '^PUBLIC_BASE_URL='       "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        # What the operator chose to mirror (or to switch off) outlives a re-run:
        # the block below writes the starter default only where they chose nothing.
        # Trimmed at the ends only: "Rocky Linux:9" has a space that is the name.
        existing_osv_ecosystems=$(grep '^OSV_MIRROR_ECOSYSTEMS=' "$INSTALL_DIR/.env" | cut -d= -f2- | head -1 | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        existing_osv_enabled=$(grep '^OSV_MIRROR_ENABLED='       "$INSTALL_DIR/.env" | cut -d= -f2- | head -1 | tr -d '[:space:]')
        # The Beats listener's switch outlives a re-run too, and an .env that
        # predates the line was running with the listener ON (the code's own
        # default) — beats_env_block keeps it on rather than silently stopping
        # a working shipper (EXSIEM-108-001).
        existing_beats_enabled=$(grep '^BEATS_ENABLED='          "$INSTALL_DIR/.env" | cut -d= -f2- | head -1 | tr -d '[:space:]')
        _env_preexisted=true
        existing_cluster_key=$(grep '^CLUSTER_KEY='       "$INSTALL_DIR/.env" | cut -d= -f2- | head -1)
        # Where the app listens and how many proxy hops it trusts are operator
        # decisions once made (a manager that must stay on 0.0.0.0 for its
        # ingest nodes, a cloud load balancer in front of nginx), so they are
        # carried over like the secrets rather than reset to this mode's default.
        existing_host=$(grep '^HOST='                     "$INSTALL_DIR/.env" | cut -d= -f2- | head -1 | tr -d '[:space:]')
        existing_hops=$(grep '^TRUSTED_PROXY_HOPS='       "$INSTALL_DIR/.env" | cut -d= -f2- | head -1 | tr -d '[:space:]')
        # The file is regenerated from the template below, so anything the operator
        # added by hand (SMTP/Slack keys, AI endpoints, proxy hops, a custom
        # BACKUP_DIR …) is about to disappear. Keep a copy and say so.
        # PUBLIC_BASE_URL is carried over explicitly above rather than left to
        # that warning.
        _env_bak="$INSTALL_DIR/.env.bak.$(date +%Y%m%d%H%M%S)"
        cp -P "$INSTALL_DIR/.env" "$_env_bak" && chmod 600 "$_env_bak" && chown "$SERVICE_USER" "$_env_bak" 2>/dev/null || true
        print_status "Existing .env backed up to $_env_bak; every setting this installer does not write is carried over into the new one."
    fi

    # A .env copied from .env.example before install carries the template's
    # CHANGEME_run_openssl_rand_base64_* values. Those are published in the
    # repository; preserving them "so encrypted data stays readable" would keep
    # a known key. Treat a placeholder as missing and mint a real secret.
    if [[ "$session_secret" =~ ^(CHANGE[-_]?ME|changeme|placeholder|YOUR[-_]) ]] ; then session_secret=""; fi
    if [[ "$field_enc_key"  =~ ^(CHANGE[-_]?ME|changeme|placeholder|YOUR[-_]) ]] ; then field_enc_key="";  fi

    # Generate only what is still missing (first install or if key was never written)
    [[ -z "$session_secret"   ]] && session_secret=$(openssl rand -base64 64 | tr -d '\n')
    [[ -z "$field_enc_key"    ]] && field_enc_key=$(openssl rand -base64 32 | tr -d '\n')
    [[ -z "$install_id"       ]] && \
        install_id=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen 2>/dev/null || openssl rand -hex 16)
    # 32-byte hex key for AES-256-GCM cold-tier encryption. Generated by
    # default so operators don't have to mint one before turning on bucket-
    # level encryption — but if they want a KMS-managed key instead, the
    # operator can set EXSIEM_COLD_MASTER_KEY_FILE in .env after install and
    # leave EXSIEM_COLD_MASTER_KEY empty.
    if [[ -z "$cold_master_key" && -n "$existing_cold_key_file" ]]; then
        print_status "Cold-tier key is file-managed (EXSIEM_COLD_MASTER_KEY_FILE=${existing_cold_key_file}) — not minting an inline key"
    elif [[ -z "$cold_master_key" ]]; then
        cold_master_key=$(openssl rand -hex 32)
    fi
    if [[ "$existing_offline" == "true" && "$OFFLINE_MODE" != "true" ]]; then
        if [[ "$PHONE_HOME_EXPLICIT" == "true" ]]; then
            print_warning "EXSIEM_OFFLINE=true in the previous .env is being turned OFF (--phone-home)."
        else
            OFFLINE_MODE=true
            print_status "EXSIEM_OFFLINE=true kept from the previous .env (pass --phone-home to turn it off)"
        fi
    fi
    [[ -z "$vapid_public_key" || -z "$vapid_private_key" ]] && mint_vapid_keys
    if [[ -n "$vapid_public_key" && -n "$vapid_private_key" ]]; then
        _vapid_block="# Web push for the Mobile App (offense alerts): the key pair every phone's
# subscription is bound to. Minted once by install.sh and carried across re-runs;
# change it and every phone must re-enable alerts. See docs/CONFIGURATION.md.
VAPID_PUBLIC_KEY=${vapid_public_key}
VAPID_PRIVATE_KEY=${vapid_private_key}
${vapid_email:+VAPID_EMAIL=${vapid_email}}"
    else
        _vapid_block="# Web push for the Mobile App (offense alerts) could not be minted here. Unset,
# the server mints an ephemeral pair at each boot and every phone must re-enable
# alerts after a restart. Mint a pair (see docs/CONFIGURATION.md) and set:
# VAPID_PUBLIC_KEY=
# VAPID_PRIVATE_KEY="
    fi

    cpu_count=$(nproc 2>/dev/null || echo 4)
    # 12 pool connections per worker; minimum 40
    db_pool_max=$(( cpu_count * 12 > 40 ? cpu_count * 12 : 40 ))

    # If --tls-cert + --tls-key are set, the session cookie should be Secure
    # from the very first boot. (configure_nginx also flips this as a safety
    # net, but the service starts before configure_nginx runs.)
    local _cookie_secure="false"
    _url_scheme="http"
    if [[ -n "$TLS_CERT_PATH" && -n "$TLS_KEY_PATH" ]]; then
        _cookie_secure="true"
        _url_scheme="https"
    fi

    # ── Listener and proxy trust (audits H-03 / M-02) ─────────────────────────
    # The server now honours HOST (server/lib/listenAddress.ts). On a standalone
    # host nginx is the only client of the Node port, so the app binds loopback:
    # nothing on the network can dial :PORT directly and skip the proxy's TLS,
    # its rate-limit zones and its X-Forwarded-* rewriting — which is also what
    # made TRUSTED_PROXY_HOPS=1 forgeable. A manager keeps 0.0.0.0 because ingest
    # nodes dial its :PORT directly (EXSIEM_MANAGER_URL); an ingest node has no
    # proxy at all, so it trusts none. The defaults apply only to a .env that
    # never had these keys; an operator's values are carried over above.
    case "${DEPLOY_MODE:-standalone}" in
        manager) _host_value="${existing_host:-0.0.0.0}";   _hops_value="${existing_hops:-1}" ;;
        ingest)  _host_value="${existing_host:-0.0.0.0}";   _hops_value="${existing_hops:-0}" ;;
        *)       _host_value="${existing_host:-127.0.0.1}"; _hops_value="${existing_hops:-1}" ;;
    esac
    [[ -n "$existing_host" ]] && print_status "HOST preserved from the previous .env: ${existing_host}"
    [[ -n "$existing_hops" ]] && print_status "TRUSTED_PROXY_HOPS preserved from the previous .env: ${existing_hops}"
    if [[ "${DEPLOY_MODE:-standalone}" == "standalone" && "$_host_value" != "127.0.0.1" ]]; then
        print_warning "HOST=${_host_value} carried over: the app port :${APP_PORT} stays reachable from the network beside nginx."
        echo "     Set HOST=127.0.0.1 in ${INSTALL_DIR}/.env (or delete the line) and restart to close it."
    fi
    case "${DEPLOY_MODE:-standalone}" in
        manager)
            _listener_block="# ── Listener and proxy trust ──────────────────────────────────────────────────
# Every interface: ingest nodes dial this manager's :${APP_PORT} directly
# (EXSIEM_MANAGER_URL), so it cannot sit on loopback behind nginx the way a
# standalone install does. Restrict the port to those nodes at the firewall —
#   ufw allow from <ingest-node-ip> to any port ${APP_PORT} proto tcp
# — because a caller that reaches it directly bypasses nginx and, with the hop
# count below, could forge req.ip through X-Forwarded-For.
HOST=${_host_value}
# One trusted hop for the browser path: the nginx this installer configured,
# which overwrites X-Forwarded-For/-Proto, so per-IP rate limits, API-key IP
# allowlists and the first-admin registration locality gate see real clients.
TRUSTED_PROXY_HOPS=${_hops_value}" ;;
        ingest)
            _listener_block="# ── Listener and proxy trust ──────────────────────────────────────────────────
# Every interface: collectors and the manager dial this node's :${APP_PORT}
# directly — there is no nginx on an ingest node.
HOST=${_host_value}
# No proxy in front means no trusted hop. With any other value a sender could
# forge req.ip through X-Forwarded-For and dodge the per-IP ingest limits.
TRUSTED_PROXY_HOPS=${_hops_value}" ;;
        *)
            _listener_block="# ── Listener and proxy trust ──────────────────────────────────────────────────
# Loopback: nginx is the only client of the Node port on a standalone install,
# so nothing on the network can dial :${APP_PORT} directly and skip the reverse
# proxy's TLS, rate-limit zones and X-Forwarded-* rewriting. Change this only
# when something other than this host's nginx must reach the port (a manager
# keeps 0.0.0.0 because its ingest nodes do).
HOST=${_host_value}
# One trusted hop — the nginx this installer configured, which overwrites
# X-Forwarded-For/-Proto — so req.ip is the browser: per-IP rate limits, API-key
# IP allowlists and the first-admin registration locality gate see real clients.
# With the port on loopback there is no direct caller left to forge them.
TRUSTED_PROXY_HOPS=${_hops_value}" ;;
    esac

    # ── The address other machines dial ───────────────────────────────────────
    #
    # An operator's own value is carried through. When there is none, the line
    # is written COMMENTED with the address this host was detected at, and not
    # applied: ExSIEM resolves one per request now (server/lib/installerBaseUrl.ts,
    # which prefers a forward-confirmed DNS name over an interface address and
    # refuses loopback), and a wrong static value here would override that
    # correct runtime answer with a guess made at install time on a host whose
    # networking may not be finished. So: detect it, show it, let the operator
    # confirm it — never assert it.
    _detected_host=$(hostname -f 2>/dev/null || true)
    # Only a name that resolves is worth suggesting; a bare label or an
    # unresolvable FQDN sends the operator's fleet somewhere that does not exist.
    if [[ -z "$_detected_host" || "$_detected_host" != *.* ]] || ! getent hosts "$_detected_host" >/dev/null 2>&1; then
        _detected_host=$(ip route get 8.8.8.8 2>/dev/null | sed -n '/src/{s/.*src *\([^ ]*\).*/\1/p;q}')
        [[ -z "$_detected_host" ]] && _detected_host=$(hostname -I 2>/dev/null | awk '{print $1}')
    fi
    [[ -z "$_detected_host" ]] && _detected_host="<this-host>"

    if [[ -n "$public_base_url" ]]; then
        _public_base_url_block="# The address endpoints and phones dial. Carried over from your previous .env.
PUBLIC_BASE_URL=${public_base_url}"
        print_status "PUBLIC_BASE_URL preserved: ${public_base_url}"
    else
        _public_base_url_block="# The address endpoints, agents and phones reach this instance at. Unset, ExSIEM
# works one out per request and will never hand out a loopback address — but it
# can only pick what looks best from inside this host. Uncomment to pin it
# (prefer a DNS name your certificate covers):
# PUBLIC_BASE_URL=${_url_scheme}://${_detected_host}"
    fi

    # ── The vulnerability database ────────────────────────────────────────────
    #
    # A fresh install starts fetching the "starter" set — the supported releases
    # of the mainstream distributions, about a gigabyte, mostly Ubuntu — as soon
    # as the manager is up, so Linux detection is READY when the first agent
    # registers instead of beginning a download then. "auto" keeps adding whatever
    # the fleet's own hosts run. The code's own default is the lean "auto": it is
    # the INSTALL that opts in, and an operator's earlier value is kept.
    _vuln_data_block="# ── Vulnerability database ────────────────────────────────────────────────────
# Linux package scans are answered from OSV advisories kept in this manager's own
# database. auto,starter downloads the supported releases of the mainstream
# distributions in the background after first start (about 1 GB; progress is on
# the Vulnerability Overview) and adds whatever releases your hosts run. \"auto\"
# alone downloads only for releases your registered hosts run. With --offline
# nothing is fetched: put the OSV archives in /var/lib/exsiem/osv-import.
# docs/CONFIGURATION.md → \"The local vulnerability data mirror\" has the sizes.
OSV_MIRROR_ECOSYSTEMS=${existing_osv_ecosystems:-auto,starter}"
    if [[ "${existing_osv_enabled:-}" == "false" ]]; then
        _vuln_data_block="${_vuln_data_block}
OSV_MIRROR_ENABLED=false"
    fi
    _beats_env_block=$(beats_env_block "$_env_preexisted" "${existing_beats_enabled:-}" "$ENABLE_BEATS")

    case "$DEPLOY_MODE" in

        # ── Standalone ──────────────────────────────────────────────────────
        standalone|"")
            cat > "$INSTALL_DIR/.env" <<EOF
NODE_ENV=production
EXSIEM_MODE=standalone
DATABASE_URL=postgresql://${DB_USER}:$(_urlencode "$DB_PASSWORD")@${DB_HOST}:${DB_PORT}/${DB_NAME}
SESSION_SECRET=${session_secret}
FIELD_ENCRYPTION_KEY=${field_enc_key}
${_vapid_block}
PORT=${APP_PORT}

${_public_base_url_block}

# Outbound (egress) proxy — feeds, the update check, AI providers, webhooks and
# collectors go through it; https via a CONNECT tunnel, TLS still verified
# against the real server. NO_PROXY keeps loopback and cluster peers direct.
# The boot line "Egress: …" says which is in effect. EXSIEM_OFFLINE=true for an
# air-gapped host. See docs/CONFIGURATION.md → Egress proxy.
# HTTPS_PROXY=http://proxy.corp.example:3128
# HTTP_PROXY=http://proxy.corp.example:3128
# NO_PROXY=localhost,127.0.0.1
# EXSIEM_OFFLINE=false
# true when this install serves HTTPS (any --tls-* option); re-run the installer
# with one to move a plaintext install to TLS — it rewrites this line.
COOKIE_SECURE=${_cookie_secure}
CLUSTER_WORKERS=auto
DB_POOL_MAX=${db_pool_max}

${_listener_block}

${_vuln_data_block}

${_beats_env_block}

# ── Backups ───────────────────────────────────────────────────────────────────
# Directory the in-app backup API writes to. Defaults to /var/lib/exsiem/backups
# if unset (see server/backupStorage.ts); the installer pins an explicit path
# it pre-creates with the right ownership so backups keep working regardless
# of the in-app default.
BACKUP_DIR=${INSTALL_DIR%/}-backups

# ── Registration & phone-home ─────────────────────────────────────────────────
# EXSIEM_OFFLINE=true disables all outbound registration pings (air-gapped mode).
EXSIEM_OFFLINE=${OFFLINE_MODE}
EXSIEM_INSTALL_ID=${install_id}
# Cold-tier encryption-at-rest master key (AES-256-GCM, hex-encoded 32 bytes).
# Stable across upgrades — preserve this value when rotating the .env file,
# otherwise existing encrypted Parquet partitions become unreadable. To rotate
# safely: enable a new bucket with a new key, let old data age out of cold
# retention, then drop the old key.
EXSIEM_COLD_MASTER_KEY=${cold_master_key}
# Set EXSIEM_REGISTRATION_URL to your webhook/CRM endpoint to receive install registrations.
# Example: https://hooks.zapier.com/hooks/catch/XXXXX/YYYYY/
EXSIEM_REGISTRATION_URL=
# OPTIONAL support-access key. ExSIEM is AGPLv3 free software: every feature
# works without a key, in production, forever. This only ever holds a
# short-lived support-access grant. Leave blank.
EXSIEM_LICENSE_KEY=

# ── Distributed cluster (unused in standalone) ────────────────────────────────
# AI_ENDPOINTS=http://ai1:11434/v1,http://ai2:11434/v1
# CLUSTER_KEY=   (unused in standalone)

# ── AI (add at least one key or local server to enable AI analysis) ───────────
# Cloud API keys (optional — one is enough):
# ANTHROPIC_API_KEY=sk-ant-...
# OPENAI_API_KEY=sk-...

# Local / open-source AI (optional — any OpenAI-compatible server works):
# OLLAMA_BASE_URL=http://localhost:11434
# LOCAL_AI_ENDPOINTS=http://localhost:11434,http://gpu-server:8080
#   Supports: Ollama, LM Studio, vLLM, llama.cpp, LocalAI, and any server
#   with an OpenAI-compatible /v1/models endpoint.

# ── Notifications (optional) ──────────────────────────────────────────────────
# SENDGRID_API_KEY=SG....
# Slack, Discord, Telegram, PagerDuty and OpsGenie channels are configured in
# the console (Notification Channels), not here.

# ── Cold-tier encryption-at-rest (PCI / HIPAA / SOC2 / GDPR) ──────────────────
# AES-256-GCM applied to Parquet/NDJSON cold files. Required when any
# log_storage_buckets.encryptionEnabled=true. Generate once with:
#   openssl rand -hex 32 > /etc/exsiem/cold-master.key
#   chmod 600 /etc/exsiem/cold-master.key
# EXSIEM_COLD_MASTER_KEY=<64-hex-chars>
# EXSIEM_COLD_MASTER_KEY_FILE=/etc/exsiem/cold-master.key

# ── Dashboard rollups + HLL distinct counts ───────────────────────────────────
# Both refreshers run by default; uncomment to tune or disable.
# ROLLUP_REFRESHER=true
# ROLLUP_REFRESH_MS=60000        # how often to re-aggregate
# ROLLUP_REAGG_HOURS=2           # trailing window covered each cycle
# DISTINCT_ROLLUP_REFRESHER=true
# DISTINCT_ROLLUP_REFRESH_MS=60000

# ── Per-tenant API quotas ─────────────────────────────────────────────────────
# Default cap for tenants whose api_quota_per_minute column is NULL.
# 0 = unlimited (trusted internal). Set per-tenant via /api/tenants.
# TENANT_DEFAULT_QUOTA=1000

# ── Staging-table ingest (high-EPS mode) ──────────────────────────────────────
# Off by default; turn on past ~25k EPS to bypass index updates on COPY.
# SYSLOG_STAGING_TABLE=true
# STAGING_FLUSH_MS=500
# STAGING_BATCH_MAX=100000
# STAGING_LANES=4
# STAGING_MAX_DRAIN_MS=4000
# STAGING_CONTINUOUS_DRAIN=true

# ── ExQL cross-tier query planner ────────────────────────────────────────────
# Time-range past this triggers fan-out (ClickHouse if enabled, else cold tier).
# CH_FANOUT_DAYS=30

# ── Cold-tier reader concurrency ─────────────────────────────────────────────
# Worker_threads pool kicks in past this many candidate Parquet files.
# COLD_WORKER_THRESHOLD=10000

# ── Enterprise high-throughput pipeline (optional, 500K+ EPS) ─────────────────
# Uncomment and configure to enable ClickHouse + Redpanda/Kafka pipeline.
# Use 'docker compose up -d' to spin up the full enterprise stack instead of
# this installer for easiest setup.
#
# CLICKHOUSE_URL=http://localhost:8123
# CLICKHOUSE_DB=exsiem
# KAFKA_BROKERS=localhost:9092
# KAFKA_GROUP_ID=exsiem-processor
# PROCESSOR_WORKERS=8            # default: number of CPU cores
# AI_SAMPLE_RATE=0.05
# OLLAMA_CLASSIFIER_MODEL=llama3.2:3b
EOF
            ;;

        # ── Manager ─────────────────────────────────────────────────────────
        manager)
            # Cluster key: an explicit --cluster-key wins, then the key already in
            # .env (every ingest node carries a copy — regenerating it on a manager
            # re-install silently broke cluster auth for all of them), then a new one.
            if [[ -n "${CLUSTER_KEY:-}" ]]; then
                :
            elif [[ -n "${existing_cluster_key:-}" ]]; then
                CLUSTER_KEY="$existing_cluster_key"
                print_status "Keeping the existing CLUSTER_KEY (ingest nodes stay enrolled)"
            else
                CLUSTER_KEY=$(openssl rand -hex 32)
            fi

            # Determine the actual DB host/port
            local db_url
            if [[ "$DB_LOCATION" == "2" && -n "$DB_HOST_REMOTE" ]]; then
                db_url="postgresql://${DB_USER}:$(_urlencode "$DB_PASSWORD")@${DB_HOST_REMOTE}:${DB_PORT_REMOTE}/${DB_NAME}"
            else
                db_url="postgresql://${DB_USER}:$(_urlencode "$DB_PASSWORD")@${DB_HOST}:${DB_PORT}/${DB_NAME}"
            fi

            cat > "$INSTALL_DIR/.env" <<EOF
NODE_ENV=production
EXSIEM_MODE=manager
MANAGER_IP=${MANAGER_IP}
DATABASE_URL=${db_url}
SESSION_SECRET=${session_secret}
FIELD_ENCRYPTION_KEY=${field_enc_key}
${_vapid_block}
PORT=${APP_PORT}

${_public_base_url_block}

# Outbound (egress) proxy — feeds, the update check, AI providers, webhooks and
# collectors go through it; https via a CONNECT tunnel, TLS still verified
# against the real server. NO_PROXY keeps loopback and cluster peers direct.
# The boot line "Egress: …" says which is in effect. EXSIEM_OFFLINE=true for an
# air-gapped host. See docs/CONFIGURATION.md → Egress proxy.
# HTTPS_PROXY=http://proxy.corp.example:3128
# HTTP_PROXY=http://proxy.corp.example:3128
# NO_PROXY=localhost,127.0.0.1
# EXSIEM_OFFLINE=false
COOKIE_SECURE=${_cookie_secure}
CLUSTER_WORKERS=auto
DB_POOL_MAX=${db_pool_max}

${_listener_block}

${_vuln_data_block}

${_beats_env_block}

CLUSTER_KEY=${CLUSTER_KEY}
EXSIEM_OFFLINE=${OFFLINE_MODE}
EXSIEM_INSTALL_ID=${install_id}
EXSIEM_REGISTRATION_URL=
# OPTIONAL support-access key. ExSIEM is AGPLv3 free software: every feature
# works without a key, in production, forever. This only ever holds a
# short-lived support-access grant. Leave blank.
EXSIEM_LICENSE_KEY=
EOF

            if [[ -n "$AI_ENDPOINTS" ]]; then
                echo "AI_ENDPOINTS=${AI_ENDPOINTS}" >> "$INSTALL_DIR/.env"
            else
                echo "# AI_ENDPOINTS=http://ai1:11434/v1,http://ai2:11434/v1" >> "$INSTALL_DIR/.env"
            fi

            if [[ -n "$INGEST_NODE_IPS" ]]; then
                echo "INGEST_NODE_IPS=${INGEST_NODE_IPS}" >> "$INSTALL_DIR/.env"
            fi

            # EX-003: cluster transport security. Generate the PKI and point the
            # manager at its serving cert + the cluster CA (used to validate node
            # client certs). Requiring TLS + mTLS means plaintext cluster traffic
            # is refused and each node must present a CA-signed client cert.
            if [[ "$CLUSTER_TLS" == "yes" ]]; then
                setup_cluster_pki
                cat >> "$INSTALL_DIR/.env" <<EOF
# Cluster transport security (EX-003) — TLS + mutual TLS for inter-node traffic.
EXSIEM_CLUSTER_TLS_CERT=${INSTALL_DIR}/cluster-tls/manager.crt
EXSIEM_CLUSTER_TLS_KEY=${INSTALL_DIR}/cluster-tls/manager.key
EXSIEM_CLUSTER_CA=${INSTALL_DIR}/cluster-tls/ca.crt
EXSIEM_CLUSTER_TLS_REQUIRE=true
EXSIEM_CLUSTER_MTLS=true
EOF
                echo ""
                print_success "Cluster TLS enabled. Issue an ingest-node cert with:"
                echo "    sudo ${INSTALL_DIR}/cluster-tls/issue-node-cert.sh <node-name>"
                echo "  then copy ca.crt + <node-name>.crt/.key to that node."
            fi

            cat >> "$INSTALL_DIR/.env" <<'EOF'

# ── AI (add at least one key or local server to enable AI analysis) ───────────
# ANTHROPIC_API_KEY=sk-ant-...
# OPENAI_API_KEY=sk-...
# OLLAMA_BASE_URL=http://localhost:11434

# ── Notifications (optional) ──────────────────────────────────────────────────
# SENDGRID_API_KEY=SG....
# Slack, Discord, Telegram, PagerDuty and OpsGenie channels are configured in
# the console (Notification Channels), not here.
EOF

            # Print CLUSTER_KEY prominently — ingest nodes need it
            echo ""
            echo -e "${YELLOW}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
            echo -e "${YELLOW}${BOLD}  IMPORTANT — Save this CLUSTER_KEY for Ingest Nodes${NC}"
            echo -e "${YELLOW}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
            echo ""
            echo -e "  CLUSTER_KEY = ${BOLD}${CLUSTER_KEY}${NC}"
            echo ""
            echo -e "  You will need this when installing Ingest Nodes."
            echo -e "${YELLOW}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
            echo ""
            ;;

        # ── Ingest ──────────────────────────────────────────────────────────
        ingest)
            local db_host="${DB_HOST_REMOTE:-$MANAGER_IP}"
            local db_port="${DB_PORT_REMOTE:-5432}"

            # EX-003: speak https to the manager when cluster TLS is in use.
            local mgr_scheme="http"
            [[ "$CLUSTER_TLS" == "yes" ]] && mgr_scheme="https"

            cat > "$INSTALL_DIR/.env" <<EOF
NODE_ENV=production
EXSIEM_MODE=ingest
EXSIEM_MANAGER_URL=${mgr_scheme}://${MANAGER_IP}:${MANAGER_PORT}
EXSIEM_NODE_NAME=${NODE_NAME}
CLUSTER_KEY=${CLUSTER_KEY}
# Superadmin-issued, single-use enrollment token that binds this node to a
# tenant (EX-001/EX-002). The manager derives tenant identity from this token,
# never from node-supplied data. Blank = register unbound and enroll later.
EXSIEM_ENROLLMENT_TOKEN=${ENROLLMENT_TOKEN}
DATABASE_URL=postgresql://${DB_USER}:$(_urlencode "$DB_PASSWORD")@${db_host}:${db_port}/${DB_NAME}
SESSION_SECRET=${session_secret}
FIELD_ENCRYPTION_KEY=${field_enc_key}
${_vapid_block}
PORT=${APP_PORT}

${_public_base_url_block}

# Outbound (egress) proxy — feeds, the update check, AI providers, webhooks and
# collectors go through it; https via a CONNECT tunnel, TLS still verified
# against the real server. NO_PROXY keeps loopback and cluster peers direct.
# The boot line "Egress: …" says which is in effect. EXSIEM_OFFLINE=true for an
# air-gapped host. See docs/CONFIGURATION.md → Egress proxy.
# HTTPS_PROXY=http://proxy.corp.example:3128
# HTTP_PROXY=http://proxy.corp.example:3128
# NO_PROXY=localhost,127.0.0.1
# EXSIEM_OFFLINE=false
COOKIE_SECURE=${_cookie_secure}
CLUSTER_WORKERS=auto
DB_POOL_MAX=${db_pool_max}

${_listener_block}

${_beats_env_block}

EXSIEM_OFFLINE=${OFFLINE_MODE}
EXSIEM_INSTALL_ID=${install_id}
EXSIEM_REGISTRATION_URL=
# OPTIONAL support-access key. ExSIEM is AGPLv3 free software: every feature
# works without a key, in production, forever. This only ever holds a
# short-lived support-access grant. Leave blank.
EXSIEM_LICENSE_KEY=
EOF
            # EX-003: install the cluster CA (pinned) + this node's client cert for
            # mutual TLS, and require TLS so a plaintext forward is refused.
            if [[ "$CLUSTER_TLS" == "yes" && -f "$CLUSTER_CA_SRC" ]]; then
                local tls_dir="$INSTALL_DIR/cluster-tls"
                mkdir -p "$tls_dir"; chmod 750 "$tls_dir"
                cp "$CLUSTER_CA_SRC" "$tls_dir/ca.crt"; chmod 644 "$tls_dir/ca.crt"
                echo "EXSIEM_CLUSTER_CA=${tls_dir}/ca.crt" >> "$INSTALL_DIR/.env"
                echo "EXSIEM_CLUSTER_TLS_REQUIRE=true" >> "$INSTALL_DIR/.env"
                if [[ -f "$CLUSTER_NODE_CERT_SRC" && -f "$CLUSTER_NODE_KEY_SRC" ]]; then
                    cp "$CLUSTER_NODE_CERT_SRC" "$tls_dir/node.crt"; chmod 644 "$tls_dir/node.crt"
                    cp "$CLUSTER_NODE_KEY_SRC" "$tls_dir/node.key"; chmod 600 "$tls_dir/node.key"
                    echo "EXSIEM_CLUSTER_CERT=${tls_dir}/node.crt" >> "$INSTALL_DIR/.env"
                    echo "EXSIEM_CLUSTER_KEY_FILE=${tls_dir}/node.key" >> "$INSTALL_DIR/.env"
                else
                    print_warning "No client cert provided — mutual TLS will fail until EXSIEM_CLUSTER_CERT/KEY_FILE are set."
                fi
                id "$SERVICE_USER" >/dev/null 2>&1 && chown -R "$SERVICE_USER":"$SERVICE_USER" "$tls_dir" 2>/dev/null || true
            fi
            ;;

        # ── Database (no Node.js — handled separately by setup_database_node) ──
        database)
            # .env already written by setup_database_node(); nothing to do here
            ;;
    esac

    if [[ "$DEPLOY_MODE" != "database" ]]; then
        merge_previous_env "$_env_bak" "$INSTALL_DIR/.env"
        chown "$SERVICE_USER":"$SERVICE_USER" "$INSTALL_DIR/.env"
        chmod 600 "$INSTALL_DIR/.env"
        print_success "Config written to $INSTALL_DIR/.env (mode=${DEPLOY_MODE:-standalone})"
    fi
}

# Carry every setting of the previous .env that the new one does not define
# into it (INS-05). The template above writes only what the installer manages;
# everything else — BEATS_SHARED_TOKEN, BEATS_TLS_CLIENT_CA,
# SYSLOG_REQUIRE_SOURCE_MATCH, the cluster-TLS requirements, the cold-tier key
# file, key ring and key id, SMTP/AI keys, a custom BACKUP_DIR — used to be
# dropped, so a reinstall kept a listener ENABLED while discarding the
# authentication and source restrictions that made it safe. Now nothing the
# operator set is lost: it is appended verbatim, after the managed block, and
# the result replaces the file in one rename. EXSIEM_NETWORK_OFFLINE (strict
# offline for the lifecycle helpers) is recorded here when --offline was used.
#   $1 = the previous .env backup ("" on a first install)   $2 = the new .env
merge_previous_env() {
    local old="$1" new="$2" tmp line key carried=0
    # Built in the installer's private scratch dir; mv then replaces the .env
    # ENTRY (never writing through a symlink planted at that name).
    tmp="$(mktemp "${EXSIEM_TMPDIR:-/tmp}/env-merge.XXXXXX")" || return 1
    cat -- "$new" > "$tmp"
    if [[ "$NETWORK_OFFLINE" == "true" ]] && ! grep -q '^EXSIEM_NETWORK_OFFLINE=' "$tmp"; then
        printf '\n# Strict offline (install.sh --offline): exsiem-update / exsiem-rollback make\n# no network call. Delete the line to allow it.\nEXSIEM_NETWORK_OFFLINE=true\n' >> "$tmp"
    fi
    if [[ -n "$old" && -f "$old" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)= ]] || continue
            key="${BASH_REMATCH[1]}"
            grep -q "^${key}=" "$tmp" && continue
            if (( carried == 0 )); then
                printf '\n# ── Carried over from the previous .env (not managed by install.sh) ──────────\n' >> "$tmp"
            fi
            printf '%s\n' "$line" >> "$tmp"
            carried=$((carried + 1))
        done < "$old"
    fi
    chmod 600 "$tmp"
    mv -f -- "$tmp" "$new"
    (( carried > 0 )) && print_status "Carried ${carried} setting(s) over from the previous .env"
    return 0
}

# ── Database schema ────────────────────────────────────────────────────────────
init_database() {
    print_step "Database schema"
    cd "$INSTALL_DIR"
    # Read only DATABASE_URL from .env — sourcing the full file would export
    # SESSION_SECRET, FIELD_ENCRYPTION_KEY, and all other secrets into the
    # installer's environment and every child process it spawns.
    local db_url
    db_url=$(grep '^DATABASE_URL=' "$INSTALL_DIR/.env" | head -1 | cut -d'=' -f2-)

    # Point PGPASSFILE at the .pgpass we created for the service user so
    # drizzle-kit and psql tools can authenticate without re-reading .env.
    local pgpass_file
    pgpass_file="$INSTALL_DIR/.pgpass"
    if [[ ! -f "$pgpass_file" ]]; then
        # Fallback: write an ephemeral .pgpass next to .env (resolved host/port)
        printf '%s:%s:*:%s:%s\n' "${DB_HOST}" "${DB_PORT}" "${DB_USER}" "${DB_PASSWORD}" \
            > "$pgpass_file"
        chmod 600 "$pgpass_file"
        chown "${SERVICE_USER}:${SERVICE_USER}" "$pgpass_file" 2>/dev/null || true
    fi

    # Redacted connection summary for diagnostics (never print the password).
    local _redacted_url
    _redacted_url=$(printf '%s' "$db_url" | sed -E 's#(postgresql://[^:]+:)[^@]*(@)#\1***\2#')

    # ── Pre-flight: prove the EXACT DATABASE_URL works before Drizzle ──────────
    # Catches port/password/host divergence with a clear message instead of an
    # opaque drizzle hang/failure.
    # Redirect runs as this root shell, not the sudo'd user — intentional. The
    # target is under EXSIEM_TMPDIR (0700), not a fixed /tmp path (EXSIEM-108-002).
    # shellcheck disable=SC2024
    if ! sudo -u "$SERVICE_USER" -E HOME="$INSTALL_DIR" PGPASSFILE="$pgpass_file" \
            psql "$db_url" -v ON_ERROR_STOP=1 -tAc "SELECT 1" >"$EXSIEM_TMPDIR/db-smoke.log" 2>&1; then
        print_error "Cannot connect with the configured DATABASE_URL before schema init."
        print_error "  DATABASE_URL : ${_redacted_url}"
        print_error "  resolved DB  : host=${DB_HOST} port=${DB_PORT} db=${DB_NAME} user=${DB_USER}"
        print_error "  pg_isready   : $(pg_isready -h "${DB_HOST}" -p "${DB_PORT}" 2>&1)"
        print_error "  psql smoke   : $(tail -1 "$EXSIEM_TMPDIR/db-smoke.log" 2>/dev/null)"
        print_error "Fix the DB connection (often a wrong port) and re-run. Logs: $EXSIEM_TMPDIR/db-smoke.log"
        exit 1
    fi

    # --force auto-approves sequence/table drop-recreate statements that drizzle-kit
    # flags as destructive when pushing to a partially-initialized or re-used database.
    # Use || to capture exit code — "cmd; rc=$?" silently drops rc under set -e.
    # AND IT GOES THROUGH tools/db-push.cjs, NOT drizzle-kit DIRECTLY.
    #
    # This step used to run `npx drizzle-kit push --force` itself, while
    # exsiem-update ran `npm run db:migrate` — two tools for one job, and the
    # difference is not cosmetic. `push` DROPS every index shared/schema.ts does
    # not declare: the ~125 created by migrations/*.sql and the 92 that
    # server/dbOptimize.ts builds at boot. db-push.cjs snapshots the index
    # catalogue first and re-creates whatever the push removed; drizzle-kit on
    # its own does not, and the SQL-migration ledger then SKIPS re-creating the
    # migration indexes because it records them as already applied. Measured on
    # a sandbox cluster: run 2 removed 42 migration indexes, 13 of them for good
    # (idx_alerts_unstitched, idx_agents_api_key, idx_security_logs_dest_ip, …).
    #
    # A SIEM that has lost idx_security_logs_dest_ip does not report an error.
    # It sequentially scans a table that, on a real install, holds ninety
    # million rows — and nothing anywhere says why searches stopped returning.
    #
    # db-push.cjs also refuses to push at all when it cannot read the index
    # catalogue (nothing to restore from), fingerprints its inputs so an upgrade
    # that changes no schema skips the drop/rebuild entirely, bootstraps the
    # extensions, and applies the supplemental SQL migrations. Every one of
    # those is something this path silently did without.
    #
    # THE BUDGET IS NOT 30-60 SECONDS, AND SAYING SO COST AN UPGRADE.
    #
    # drizzle-kit push first INTROSPECTS: it reads every table, column, index,
    # constraint and sequence in the database before it computes a single
    # statement. That work scales with the schema — ExSIEM ships 145 tables —
    # and with the disk under it. "~30-60s" was measured on an empty database
    # on fast storage, and the 300s ceiling was set to match that belief.
    #
    # Observed on a real install: the spinner ran the full 300 seconds and
    # printed its completion tick (`[✓] Pulling schema from database...`) at
    # the moment `timeout` killed it. It was not hung. It was nearly done, and
    # the budget was simply too small — so the upgrade aborted on a healthy
    # database, having applied nothing.
    #
    # A generous ceiling costs nothing when the step succeeds quickly: `timeout`
    # returns as soon as the command does. It is still bounded, because a real
    # hang (a lock held by another connection) must not wedge an install
    # forever. Raise it for a very large database, or lower it in CI, with
    # EXSIEM_DB_PUSH_TIMEOUT_SECS.
    local _dk_timeout="${EXSIEM_DB_PUSH_TIMEOUT_SECS:-1800}"
    [[ "$_dk_timeout" =~ ^[0-9]+$ ]] || _dk_timeout=1800
    print_status "Applying schema via drizzle-kit (introspects ${DB_NAME} first; minutes on a populated database, up to ${_dk_timeout}s)..."
    local _dk_rc=0
    # Redirect runs as this root shell, not the sudo'd user — intentional. The
    # target is under EXSIEM_TMPDIR (0700), not a fixed /tmp path (EXSIEM-108-002).
    # shellcheck disable=SC2024
    sudo -u "$SERVICE_USER" -E HOME="$INSTALL_DIR" \
        PATH="$INSTALL_DIR/node_modules/.bin:$PATH" \
        PGPASSFILE="$pgpass_file" \
        DATABASE_URL="$db_url" \
        timeout "$_dk_timeout" node "$INSTALL_DIR/tools/db-push.cjs" --force >"$EXSIEM_TMPDIR/drizzle-push.log" 2>&1 || _dk_rc=$?
    cat "$EXSIEM_TMPDIR/drizzle-push.log"
    if [[ $_dk_rc -ne 0 ]]; then
        print_error "schema push (tools/db-push.cjs) failed (exit $_dk_rc)$( [[ $_dk_rc -eq 124 ]] && echo " — TIMED OUT after ${_dk_timeout}s" )"
        print_error "  DATABASE_URL : ${_redacted_url}"
        print_error "  resolved DB  : host=${DB_HOST} port=${DB_PORT} db=${DB_NAME} user=${DB_USER}"
        print_error "  pg_isready   : $(pg_isready -h "${DB_HOST}" -p "${DB_PORT}" 2>&1)"
        print_error "  Drizzle log  : $EXSIEM_TMPDIR/drizzle-push.log"
        if [[ $_dk_rc -eq 124 ]]; then
            # A timeout is a budget, not a verdict. Say which, and how to widen it.
            print_error ""
            print_error "  A timeout here usually means the database is large, not broken — if the log"
            print_error "  above ends at 'Pulling schema from database', it was still introspecting."
            print_error "  Nothing was applied, so your schema is exactly as it was. Re-run with a"
            print_error "  bigger budget:"
            print_error "    sudo EXSIEM_DB_PUSH_TIMEOUT_SECS=5400 bash install.sh <the flags you used>"
            print_error "  Or run the step on its own first, with no ceiling at all, and watch it:"
            print_error "    cd ${INSTALL_DIR} && sudo -u ${SERVICE_USER} npm run db:migrate"
        fi
        exit 1
    fi
    print_success "Schema applied"

    # Required Postgres extensions. pg_trgm powers fast substring search
    # (ILIKE '%term%') against the message column; without it, our trigram
    # GIN indexes can't be created and warm-tier text search falls back to
    # full-table seq-scan. Created at install time so the runtime ALTER in
    # dbOptimize is just a safety net, not load-bearing.
    # Redirect runs as this root shell, not the sudo'd user — intentional. The
    # target is under EXSIEM_TMPDIR (0700), not a fixed /tmp path (EXSIEM-108-002).
    # shellcheck disable=SC2024
    sudo -u "$SERVICE_USER" -E HOME="$INSTALL_DIR" PGPASSFILE="$pgpass_file" \
        DATABASE_URL="$db_url" psql "$db_url" -v ON_ERROR_STOP=0 -c "CREATE EXTENSION IF NOT EXISTS pg_trgm" \
        >"$EXSIEM_TMPDIR/pgtrgm.log" 2>&1 || true
    if grep -qE "CREATE EXTENSION|already exists" "$EXSIEM_TMPDIR/pgtrgm.log"; then
        print_success "pg_trgm extension enabled"
    else
        print_warning "Could not enable pg_trgm — substring search will fall back to seq-scan. Run \`CREATE EXTENSION pg_trgm\` manually as a superuser. Log: $EXSIEM_TMPDIR/pgtrgm.log"
    fi

    # Supplemental SQL (migrations/*.sql, server/migrations/*.sql) is NOT replayed
    # here (INS-15). tools/db-push.cjs above already ran apply-sql-migrations.cjs,
    # which applies each file once, in order, under the schema_migrations ledger
    # and its chain lock, and fails the command when one fails. The loop that used
    # to follow re-ran every non-baseline file outside that ledger on every install
    # — re-executing one-time data migrations such as 0034, which granted a fresh
    # 30-day identifier-only window to every tenant without a secret at each re-run.
}

# ── The stand-in "mock AI" is retired ──────────────────────────────────────────
# The installer used to start tools/mock-ai-server.js on port 11435 whenever no
# cloud key was in .env, and write OLLAMA_BASE_URL at it. That server answers
# every investigation with one of three canned write-ups (a ransomware story
# with invented addresses and accounts) under the model name "gpt-4o". So a
# fresh install presented made-up findings as analysis — and an operator with a
# real Ollama on 11434 never reached it, because the setting named 11435.
#
# Nothing stands in for a model now. No key and no local model means the AI
# screens say none is configured; a running Ollama is found on its own.
#
# The same function is written into exsiem-update (declare -f), so a host installed before this
# loses the stand-in on its next update. The setting is rewritten only when the
# stand-in was actually found here: a server of the operator's own on 11435 is
# theirs and is left alone.
exsiem_retire_mock_ai() {
    local env_file="$1" found=1 unit pidfile pid
    # The stand-in itself is no longer shipped; an install made before that
    # still has the file. Nothing starts it, and it goes too.
    rm -f "${env_file%/*}/tools/mock-ai-server.js" 2>/dev/null || true
    unit="${EXSIEM_MOCK_AI_UNIT:-/etc/systemd/system/exsiem-mock-ai.service}"
    pidfile="${EXSIEM_MOCK_AI_PIDFILE:-/var/run/exsiem-mock-ai.pid}"
    if [[ -f "$unit" ]]; then
        systemctl disable --now exsiem-mock-ai >/dev/null 2>&1 || true
        rm -f "$unit"
        systemctl daemon-reload >/dev/null 2>&1 || true
        found=0
    fi
    if [[ -f "$pidfile" ]]; then
        pid="$(cat "$pidfile" 2>/dev/null || true)"
        if [[ "$pid" =~ ^[0-9]+$ ]]; then kill "$pid" 2>/dev/null || true; fi
        rm -f "$pidfile"
        found=0
    fi
    if pkill -f 'node.*tools/mock-ai-server\.js' 2>/dev/null; then found=0; fi
    if [[ $found -eq 0 && -f "$env_file" ]]; then
        sed -i -E 's~^OLLAMA_BASE_URL=https?://(127\.0\.0\.1|localhost):11435(/v1)?/?[[:space:]]*$~# OLLAMA_BASE_URL=http://localhost:11434~' "$env_file" 2>/dev/null || true
    fi
    return $found
}

retire_mock_ai() {
    # Ensure log dir exists before anything tries to write to it
    mkdir -p /var/log/exsiem
    chown -R "$SERVICE_USER":"$SERVICE_USER" /var/log/exsiem 2>/dev/null || true
    # 750: root + service user (and their group) can list, others cannot.
    # SIEM log filenames (ExSIEM-security-*.log etc.) reveal subsystem
    # state; world-listable is an unnecessary info leak.
    chmod 750 /var/log/exsiem

    if exsiem_retire_mock_ai "$INSTALL_DIR/.env"; then
        print_warning "Removed the stand-in mock AI server an earlier install set up (it answered with canned text)."
        print_status  "OLLAMA_BASE_URL no longer names it: a local Ollama is found on its own, or add an API key."
    fi
}

# ── Systemd service ────────────────────────────────────────────────────────────
create_systemd_service() {
    # Database nodes don't run a Node.js service
    if [[ "$DEPLOY_MODE" == "database" ]]; then
        print_status "Database mode — skipping ExSIEM Node.js service creation"
        return 0
    fi

    print_step "Systemd service"

    # Cold-tier export dir — required by storageTieringEngine for the
    # warm→cold transition. Without it the tier scheduler logs ENOENT
    # every cycle and cold writes fail silently until the operator
    # notices the disk usage isn't growing. Created with service-user
    # ownership so the daemon can rename Parquet files into place
    # without privilege escalation.
    mkdir -p /var/lib/exsiem/cold
    chown -R "$SERVICE_USER":"$SERVICE_USER" /var/lib/exsiem 2>/dev/null || true
    chmod 750 /var/lib/exsiem /var/lib/exsiem/cold 2>/dev/null || true

    # Every directory the unit names in ReadWritePaths has to exist BEFORE the
    # first start: systemd builds the service's mount namespace from that list
    # and refuses to start it when one is missing ("Failed to set up mount
    # namespacing: …/exsiem-backups: No such file or directory", status
    # 226/NAMESPACE). This one used to be created by setup_backup, several
    # steps AFTER the service was started — so a fresh install crash-looped
    # until that step ran, the installer's own health check timed out, and on a
    # host slow enough to use up StartLimitBurst the service stayed down.
    # Same owner and mode setup_backup gives it.
    local _svc_backups_dir="${INSTALL_DIR%/}-backups"
    mkdir -p "$_svc_backups_dir"
    chown "$SERVICE_USER":"$SERVICE_USER" "$_svc_backups_dir" 2>/dev/null || true
    chmod 750 "$_svc_backups_dir" 2>/dev/null || true

    local node_bin
    node_bin=$(command -v node)

    cat > /etc/systemd/system/exsiem.service <<EOF
[Unit]
Description=ExSIEM SIEM Platform
After=network.target postgresql.service
# Wants= (soft dep) instead of Requires= (hard dep): a PG hiccup
# shouldn't force-kill the API. The app already handles transient
# ECONNREFUSED:5432 gracefully via the uncaughtException recovery
# patterns (see server/index.ts).
Wants=postgresql.service
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
User=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
# dist/syslog-early.js is a few lines that open the UDP syslog port before the
# server bundle's dependencies are read (about a second on its own), so a
# restart refuses fewer datagrams. It is preloaded only if it is there: a
# rolled-back or older dist/ without it must still start. exec keeps node as
# the unit's main process.
ExecStart=/bin/sh -c 'if [ -f dist/syslog-early.js ]; then exec ${node_bin} --import ./dist/syslog-early.js dist/index.js; else exec ${node_bin} dist/index.js; fi'
Restart=on-failure
RestartSec=10
# The UDP syslog socket outlives a restart. Once bound, the server hands its
# descriptor to systemd (FDSTORE=1, sent with systemd-notify, hence
# NotifyAccess=all); systemd keeps it while the unit restarts and passes it to
# the next process, which reads it instead of binding. Datagrams sent while no
# process is running wait in that socket's queue. A stop that is not a restart
# drops the store. Needs systemd 254 or later for systemd-notify to send a
# descriptor; on an older one nothing is stored and a restart is as before.
NotifyAccess=all
FileDescriptorStoreMax=4
# Cluster master spawns 4 workers and runs schema sanity checks before
# binding — on a small VM the cold start can take 60-90s. The systemd
# default (90s) is right at the edge; bump to 180s so 'is-active' doesn't
# transition to 'activating (start)' → 'failed' on slow boots.
TimeoutStartSec=180
StandardOutput=journal
StandardError=journal
SyslogIdentifier=exsiem
EnvironmentFile=${INSTALL_DIR}/.env
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR} ${INSTALL_DIR%/}-backups /var/log/exsiem /var/lib/exsiem /tmp
LimitNOFILE=1048576
LimitNPROC=65536

[Install]
WantedBy=multi-user.target
EOF

    # Self-update from the UI. The service runs with NoNewPrivileges=true, so
    # neither `sudo` nor a setuid helper can ever work from inside it (the
    # kernel refuses the privilege transition before sudoers is consulted) —
    # the "Update" button always failed with exit 1 on installer deployments.
    # Instead the app writes a marker file into a directory it may write, and a
    # ROOT-owned systemd path unit runs the helper out of the service's reach.
    # The helper's output is appended to the installer log the app already
    # tails for /api/system/update/history.
    install -d -o "${SERVICE_USER}" -g "${SERVICE_USER}" -m 0750 /var/lib/exsiem
    cat > /etc/systemd/system/exsiem-update.path <<EOF
[Unit]
Description=ExSIEM self-update trigger (marker written by the app)

[Path]
PathExists=/var/lib/exsiem/update.request
Unit=exsiem-update.service

[Install]
WantedBy=multi-user.target
EOF
    cat > /etc/systemd/system/exsiem-update.service <<EOF
[Unit]
Description=ExSIEM self-update (root helper, triggered by exsiem-update.path)

[Service]
Type=oneshot
ExecStartPre=/bin/rm -f /var/lib/exsiem/update.request
# The helper's own status is the unit's status (INS-14): the wrapper used to
# end in \`echo\`, so a failed update was a successful unit.
# ($$ is systemd's escape for a literal $.)
ExecStart=/bin/bash -c '/usr/local/bin/exsiem-update; rc=\$\$?; echo "[UPDATE] EXIT \$\$rc"; exit \$\$rc'
StandardOutput=append:/var/log/exsiem-installer/update.log
StandardError=append:/var/log/exsiem-installer/update.log
EOF

    if _has_systemd; then
        systemctl daemon-reload
        systemctl enable --now exsiem-update.path 2>/dev/null || true
        systemctl enable exsiem
        # `systemctl start` is a no-op if the unit is already active — on a
        # re-install with the service running, that means the operator gets
        # the new dist/ artifacts and unit file installed on disk but the
        # OLD code keeps serving until something else restarts the process.
        # Use restart so the unit always reflects the just-installed state.
        # Also kill any non-systemd 'node dist/index.js' processes left over
        # from manual runs or earlier nohup invocations — those would race
        # systemd for port $APP_PORT and only one wins.
        pkill -u "$SERVICE_USER" -f 'node.*dist/index\.js' 2>/dev/null || true
        sleep 1
        systemctl restart exsiem

        print_status "Waiting for ExSIEM to become healthy (up to 2 min)..."
        local healthy=false
        for i in $(seq 1 24); do
            if backend_health_ok; then
                healthy=true; break
            fi
            sleep 5
        done

        if [[ "$healthy" = true ]]; then
            print_success "ExSIEM is live and healthy"
        else
            print_warning "Service started but health check timed out."
            print_warning "Check logs: journalctl -u exsiem -n 50"
        fi
    else
        # No systemd — install an init.d service for boot persistence
        print_status "Installing init.d service for boot persistence..."
        cat > /etc/init.d/exsiem <<INITD
#!/bin/bash
### BEGIN INIT INFO
# Provides:          exsiem
# Required-Start:    \$network postgresql
# Required-Stop:     \$network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: ExSIEM SIEM Platform
### END INIT INFO
NODE_BIN=${node_bin}
INSTALL_DIR=${INSTALL_DIR}
SERVICE_USER=${SERVICE_USER}
LOG_DIR=/var/log/exsiem
PIDFILE=/var/run/exsiem.pid
MOCK_PIDFILE=/var/run/exsiem-mock-ai.pid

start() {
    mkdir -p "\$LOG_DIR"
    chown "\$SERVICE_USER":"\$SERVICE_USER" "\$LOG_DIR" 2>/dev/null || true

    # Pre-create the log files owned by the service user. The start redirects below
    # run AS \$SERVICE_USER (sudo -u … 'nohup … > exsiem.log'), so if an earlier
    # root-invoked start left a file root-owned, reopening it for write would EACCES
    # and the service would fail to come back up on 'restart'. init.d runs as root,
    # so touch+chown here makes them writable regardless of prior ownership.
    for _lf in exsiem.log mock-ai.log; do
        touch "\$LOG_DIR/\$_lf" 2>/dev/null || true
        chown "\$SERVICE_USER":"\$SERVICE_USER" "\$LOG_DIR/\$_lf" 2>/dev/null || true
    done

    # Run from \$INSTALL_DIR so Node resolves Piscina worker dependencies
    # (and any other relative imports) from the installed node_modules, not
    # from whatever directory the operator invoked /etc/init.d/exsiem from.
    cd "\$INSTALL_DIR" || exit 1

    # Start ExSIEM
    if ! _health; then
        # Preload the early syslog socket when this build has it (see the systemd unit).
        EARLY_IMPORT=""
        [ -f "\$INSTALL_DIR/dist/syslog-early.js" ] && EARLY_IMPORT="--import '\$INSTALL_DIR/dist/syslog-early.js'"
        sudo -u "\$SERVICE_USER" -- bash -c "cd '\$INSTALL_DIR' && nohup '\$NODE_BIN' --env-file='\$INSTALL_DIR/.env' \$EARLY_IMPORT '\$INSTALL_DIR/dist/index.js' > '\$LOG_DIR/exsiem.log' 2>&1 &"
        # Capture the most recently started node PID owned by the service user.
        sleep 1
        pgrep -u "\$SERVICE_USER" -f "node.*dist/index.js" | tail -1 > "\$PIDFILE"
    fi
}

stop() {
    # Read PID before killing — an empty PIDFILE passed to kill sends SIGTERM
    # to the shell's entire process group, which can kill unrelated processes.
    local _p
    if [[ -f "\$PIDFILE" ]]; then
        _p=\$(cat "\$PIDFILE" 2>/dev/null)
        [[ -n "\$_p" ]] && kill "\$_p" 2>/dev/null || true
        rm -f "\$PIDFILE"
    fi
    if [[ -f "\$MOCK_PIDFILE" ]]; then
        _p=\$(cat "\$MOCK_PIDFILE" 2>/dev/null)
        [[ -n "\$_p" ]] && kill "\$_p" 2>/dev/null || true
        rm -f "\$MOCK_PIDFILE"
    fi
    pkill -u "${SERVICE_USER}" -f "node.*dist/index.js" 2>/dev/null || true
    pkill -u "${SERVICE_USER}" -f "node.*mock-ai-server.js" 2>/dev/null || true
}

# The app port is HTTPS when cluster TLS gave it a certificate (INS-03).
_health() {
    local cert ca scheme=http args=()
    cert=\$(grep -E '^EXSIEM_CLUSTER_TLS_CERT=' "\$INSTALL_DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-)
    if [[ -n "\$cert" ]]; then
        scheme=https
        ca=\$(grep -E '^EXSIEM_CLUSTER_CA=' "\$INSTALL_DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-)
        [[ -f "\$ca" ]] && args=(--cacert "\$ca")
    fi
    curl -sf "\${args[@]}" "\${scheme}://127.0.0.1:${APP_PORT}/api/health" >/dev/null 2>&1
}

case "\$1" in
    start)   start ;;
    stop)    stop ;;
    restart) stop; sleep 2; start ;;
    status)
        _health && echo "ExSIEM is running" || echo "ExSIEM is stopped"
        ;;
    *)  echo "Usage: \$0 {start|stop|restart|status}"; exit 1 ;;
esac
INITD
        chmod +x /etc/init.d/exsiem
        update-rc.d exsiem defaults 2>/dev/null || true
        print_success "init.d service installed (auto-starts on boot)"

        # Start ExSIEM now. Kill any existing process first so a re-install
        # doesn't race the old one for $APP_PORT (same fix as systemd path).
        print_status "Starting ExSIEM directly (no systemd)..."
        pkill -u "$SERVICE_USER" -f 'node.*dist/index\.js' 2>/dev/null || true
        sleep 1
        # Pre-create the log file owned by the service user so BOTH this initial start
        # and any later `/etc/init.d/exsiem restart` (which reopens the file AS the
        # service user) can write it. The redirect below runs in this root shell, but
        # root truncating a service-owned file leaves its ownership intact — so the
        # file stays writable by the service user (fixes the non-systemd restart EACCES).
        touch /var/log/exsiem/exsiem.log 2>/dev/null || true
        chown "$SERVICE_USER":"$SERVICE_USER" /var/log/exsiem/exsiem.log 2>/dev/null || true
        # Preload the early syslog socket when this build has it (see the systemd unit).
        local -a _early_import=()
        [[ -f "$INSTALL_DIR/dist/syslog-early.js" ]] && _early_import=(--import "$INSTALL_DIR/dist/syslog-early.js")
        # shellcheck disable=SC2024
        sudo -u "$SERVICE_USER" nohup "$node_bin" \
            --env-file="$INSTALL_DIR/.env" ${_early_import[@]+"${_early_import[@]}"} "$INSTALL_DIR/dist/index.js" \
            > /var/log/exsiem/exsiem.log 2>&1 &

        print_status "Waiting for ExSIEM to become healthy (up to 2 min)..."
        local healthy=false
        for i in $(seq 1 24); do
            if backend_health_ok; then
                healthy=true; break
            fi
            sleep 5
        done

        if [[ "$healthy" = true ]]; then
            print_success "ExSIEM is live and healthy"
        else
            print_warning "ExSIEM started but health check timed out."
            print_warning "Check logs: cat /var/log/exsiem/exsiem.log"
        fi
    fi
}

# ── One-click TLS cert UI (opt-in) ──────────────────────────────────────────────
# Installs a fixed, root-owned helper that applies a cert+key the app staged in
# $INSTALL_DIR/tls-staging and reloads nginx, plus a tightly-scoped sudoers entry
# letting the service user run ONLY that one command (no wildcards). This is what
# turns the System → Certificates "Install" button into a true one-click action instead
# of a copy-paste command.
setup_cert_ui() {
    [[ "$ENABLE_CERT_UI" == "true" ]] || return 0
    print_step "One-click TLS cert UI"

    install -d -m 0755 /usr/local/sbin

    cat > /usr/local/sbin/exsiem-apply-cert <<CERTHELPER
#!/bin/bash
# Installed by ExSIEM install.sh --enable-cert-ui. Applies the TLS cert+key the
# app staged in a fixed dir, then reloads nginx. The ExSIEM service user may run
# ONLY this command (see /etc/sudoers.d/exsiem-cert). It hardcodes both source
# and destination, so the caller controls nothing but the staged file content
# (which it already produced via the validated UI upload).
set -euo pipefail
STAGE_DIR="${INSTALL_DIR}/tls-staging"
CERT_DST="/etc/exsiem/tls/server.crt"
KEY_DST="/etc/exsiem/tls/server.key"
[[ -f "\$STAGE_DIR/server.crt" && -f "\$STAGE_DIR/server.key" ]] || { echo "staged cert/key not found in \$STAGE_DIR"; exit 1; }
grep -q "BEGIN CERTIFICATE" "\$STAGE_DIR/server.crt" || { echo "staged cert is not a PEM certificate"; exit 1; }
grep -qE "BEGIN (RSA |EC )?PRIVATE KEY" "\$STAGE_DIR/server.key" || { echo "staged key is not a PEM private key"; exit 1; }
install -d -o root -g root -m 0755 /etc/exsiem/tls
install -o root -g root -m 0644 "\$STAGE_DIR/server.crt" "\$CERT_DST"
install -o root -g root -m 0600 "\$STAGE_DIR/server.key" "\$KEY_DST"
if systemctl reload nginx 2>/dev/null; then echo "nginx reloaded (systemctl)";
elif nginx -s reload 2>/dev/null; then echo "nginx reloaded";
else echo "cert installed; reload nginx manually"; fi
echo "OK"
CERTHELPER
    chown root:root /usr/local/sbin/exsiem-apply-cert
    chmod 0755 /usr/local/sbin/exsiem-apply-cert

    # NOT a sudoers entry: the service runs with NoNewPrivileges=true, under
    # which sudo aborts before consulting sudoers ("--enable-cert-ui" printed
    # success and the button always fell back to the copy-paste command). The
    # app drops an apply.request marker into its own tls-staging directory; a
    # root-owned path unit runs the helper.
    #
    # apply.log/apply.result are deliberately NOT written into tls-staging.
    # That directory is inside INSTALL_DIR, which the service account owns —
    # owning a directory grants rename/delete/symlink-planting rights over its
    # children regardless of who else touches them. The old ExecStart did
    # `>"$S/apply.log"`/`>"$S/apply.result"` — a shell `>` redirect follows an
    # existing destination symlink — and then `chown ${SERVICE_USER} "$S/..."`
    # with no `-h`, which ALSO follows a symlink. A service account (or
    # anything that compromises it) could replace either name with a symlink
    # to any root-owned file — e.g. a sudoers.d entry or a cron script — and
    # root's own write-then-chown would truncate it, write attacker content,
    # and hand its ownership to the service account: an arbitrary-file-write
    # AND ownership-transfer primitive, triggered by just dropping
    # apply.request (which the account can always do — that's its normal job).
    # Writing instead into a directory the service account cannot write to
    # closes this: no write access to the directory means no symlink can ever
    # be planted at these exact paths, so root's plain `>`/`chown` there are
    # safe BECAUSE of where they are, not because of how they're written.
    rm -f /etc/sudoers.d/exsiem-cert
    install -d -o root -g "${SERVICE_USER}" -m 0750 /var/lib/exsiem-cert-helper
    cat > /etc/systemd/system/exsiem-apply-cert.path <<EOF
[Unit]
Description=ExSIEM TLS certificate apply trigger

[Path]
PathExists=${INSTALL_DIR}/tls-staging/apply.request
Unit=exsiem-apply-cert.service

[Install]
WantedBy=multi-user.target
EOF
    cat > /etc/systemd/system/exsiem-apply-cert.service <<EOF
[Unit]
Description=ExSIEM TLS certificate apply (root helper)

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'S="${INSTALL_DIR}/tls-staging"; D="/var/lib/exsiem-cert-helper"; rm -f "\$S/apply.request"; if /usr/local/sbin/exsiem-apply-cert >"\$D/apply.log" 2>&1; then echo OK >"\$D/apply.result"; else echo "ERR \$?" >"\$D/apply.result"; fi; chown root:${SERVICE_USER} "\$D/apply.result" "\$D/apply.log"; chmod 0640 "\$D/apply.result" "\$D/apply.log"'
EOF
    if _has_systemd && systemctl daemon-reload && systemctl enable --now exsiem-apply-cert.path >/dev/null 2>&1; then
        print_success "Cert UI enabled — replace TLS certs from System → Certificates in one click."
    else
        rm -f /etc/systemd/system/exsiem-apply-cert.path /etc/systemd/system/exsiem-apply-cert.service
        print_warning "sudoers validation failed — cert UI disabled (UI install will fall back to a copy-paste command)."
    fi
}

# ── Nginx proxy ────────────────────────────────────────────────────────────────
configure_nginx() {
    print_step "Nginx reverse proxy"

    # ── TLS mode (--tls-cert + --tls-key) ─────────────────────────────────────
    # When both flags are present, validate the files and emit an HTTPS server
    # block that redirects all HTTP traffic to HTTPS, plus set COOKIE_SECURE=true
    # in .env so the session cookie only travels over TLS.
    local _tls_enabled=false
    if [[ -n "$TLS_CERT_PATH" && -n "$TLS_KEY_PATH" ]]; then
        if [[ ! -f "$TLS_CERT_PATH" ]]; then
            print_error "TLS cert not found: $TLS_CERT_PATH"; exit 1
        fi
        if [[ ! -f "$TLS_KEY_PATH" ]]; then
            print_error "TLS key not found: $TLS_KEY_PATH"; exit 1
        fi
        if ! openssl x509 -in "$TLS_CERT_PATH" -noout 2>/dev/null; then
            print_error "TLS cert is not a valid X.509 certificate: $TLS_CERT_PATH"; exit 1
        fi
        # Verify the key matches the cert (modulus comparison).
        local _cert_mod _key_mod
        _cert_mod=$(openssl x509 -in "$TLS_CERT_PATH" -noout -modulus 2>/dev/null | openssl md5 2>/dev/null)
        _key_mod=$(openssl rsa  -in "$TLS_KEY_PATH"  -noout -modulus 2>/dev/null | openssl md5 2>/dev/null \
                   || openssl pkey -in "$TLS_KEY_PATH" -pubout 2>/dev/null | openssl md5 2>/dev/null)
        if [[ -n "$_cert_mod" && -n "$_key_mod" && "$_cert_mod" != "$_key_mod" ]]; then
            print_warning "TLS cert + key modulus mismatch — nginx will refuse to start. Continuing so you can fix and reload."
        fi
        # Copy cert + key into /etc/exsiem/tls/ owned by root, mode 600. nginx
        # runs as www-data but reads the files at startup as root, then drops
        # privileges, so 600 is safe and prevents the service user from leaking
        # the key.
        install -d -o root -g root -m 0755 /etc/exsiem/tls   # public cert is read by the service; the key below stays 0600
        install -o root -g root -m 0644 "$TLS_CERT_PATH" /etc/exsiem/tls/server.crt
        install -o root -g root -m 0600 "$TLS_KEY_PATH"  /etc/exsiem/tls/server.key
        _tls_enabled=true
        # Flip COOKIE_SECURE on so the session cookie is HTTPS-only. Idempotent.
        # Note: create_env_config already writes the right value at .env-creation
        # time when --tls-cert is set, so this is normally a no-op. It's a
        # safety net for a previously-installed-without-TLS box being upgraded
        # in place to TLS via 'install.sh --tls-cert ...'.
        local _flipped=0
        if grep -q "^COOKIE_SECURE=true" "$INSTALL_DIR/.env" 2>/dev/null; then
            : # already correct
        elif grep -q "^COOKIE_SECURE=" "$INSTALL_DIR/.env" 2>/dev/null; then
            sed -i 's/^COOKIE_SECURE=.*/COOKIE_SECURE=true/' "$INSTALL_DIR/.env"
            _flipped=1
        else
            echo "COOKIE_SECURE=true" >> "$INSTALL_DIR/.env"
            _flipped=1
        fi
        # If we just flipped a previously-running service's env, restart it
        # so the new value takes effect. The init.d unit (created earlier)
        # picks up env from ${INSTALL_DIR}/.env on start.
        if [[ "$_flipped" == "1" ]] && [[ -x /etc/init.d/exsiem ]]; then
            /etc/init.d/exsiem restart >/dev/null 2>&1 || true
        fi
        print_success "TLS certificate installed (HTTPS will be enabled)"
    fi

    # The backend's scheme (INS-03): with cluster TLS the app's port is HTTPS,
    # so nginx proxies over TLS and verifies the manager certificate (SAN
    # localhost/127.0.0.1) against the cluster CA, copied where nginx can read it.
    local _backend_scheme _proxy_tls=""
    _backend_scheme="$(backend_scheme)"
    if [[ "$_backend_scheme" == https ]]; then
        local _cca; _cca="$(_env_value EXSIEM_CLUSTER_CA)"
        if [[ -n "$_cca" && -f "$_cca" ]]; then
            install -d -o root -g root -m 0755 /etc/exsiem/tls
            install -o root -g root -m 0644 "$_cca" /etc/exsiem/tls/cluster-ca.crt
            _proxy_tls="
        proxy_ssl_trusted_certificate /etc/exsiem/tls/cluster-ca.crt;
        proxy_ssl_verify              on;
        proxy_ssl_name                localhost;
        proxy_ssl_server_name         on;"
        else
            print_error "The app serves HTTPS (EXSIEM_CLUSTER_TLS_CERT) but EXSIEM_CLUSTER_CA is missing — nginx cannot verify it."
            exit 1
        fi
    fi

    local _server_name="${TLS_SERVER_NAME:-_}"
    # Host forwarded to the app: the configured canonical name when there is
    # one, otherwise the client's (\$host) — the app validates it itself.
    local _proxy_host='$host'
    [[ "$_server_name" != "_" ]] && _proxy_host="$_server_name"

    if [[ "$_tls_enabled" == true ]]; then
        # Unquoted heredoc so ${APP_PORT} / ${_server_name} expand; nginx's own
        # $vars are escaped with \. The HTTP listener 301-redirects to HTTPS.
        cat > "$NGINX_AVAILABLE/exsiem" <<NGINX
upstream exsiem_backend {
    server 127.0.0.1:${APP_PORT};
    keepalive 32;
}

# Only a genuine WebSocket handshake may upgrade the upstream connection. The
# old map forwarded ANY client Upgrade value verbatim (h2c, or anything else the
# backend might one day honour) — the h2c-smuggling precondition. Anything other
# than "websocket" is dropped and the request is proxied as plain HTTP/1.1, and a
# normal request gets an empty Connection value so the keepalive pool above is
# actually usable (hardcoding "upgrade" defeated it).
map \$http_upgrade \$connection_upgrade {
    default          '';
    "~*^websocket\$" upgrade;
}
map \$http_upgrade \$upstream_upgrade {
    default          '';
    "~*^websocket\$" \$http_upgrade;
}

# nginx's stock access log records the whole request line, query string and
# all. Four ExSIEM endpoints accept a credential AS a query parameter for
# senders that cannot set a header (Splunk HEC ?token=, log-source webhooks,
# Jira/ServiceNow status-sync webhooks), so the stock format wrote live
# credentials into this proxy's own log in plaintext. This format logs the
# path only. log_format is an http-level directive and this file is included
# inside http{}, the same scope the map blocks above already rely on.
log_format exsiem_noquery '\$remote_addr - \$remote_user [\$time_local] "\$request_method \$uri \$server_protocol" '
                          '\$status \$body_bytes_sent "\$http_referer" "\$http_user_agent"';

server {
    listen 80;
    server_name ${_server_name};
    access_log /var/log/nginx/exsiem.access.log exsiem_noquery;
    # Allow the LB health check on plaintext; redirect everything else to TLS.
    location = /api/health { proxy_pass ${_backend_scheme}://exsiem_backend;${_proxy_tls} }
    location / { return 301 https://\$host\$request_uri; }
}

server {
    listen 443 ssl http2;
    server_name ${_server_name};
    access_log /var/log/nginx/exsiem.access.log exsiem_noquery;

    ssl_certificate     /etc/exsiem/tls/server.crt;
    ssl_certificate_key /etc/exsiem/tls/server.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    # Mozilla "intermediate": forward-secret AEAD suites only. The old
    # HIGH:!aNULL:!MD5:!3DES admitted TLS 1.2 CBC and non-PFS RSA-kx suites.
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers on;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    # One authoritative layer per header: the application emits every browser
    # security header (CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy,
    # nosniff, and HSTS when it sees X-Forwarded-Proto: https through the
    # trusted proxy). nginx MUST NOT add them again. \`add_header\` appends, so a
    # second copy is not harmless: two Content-Security-Policy headers are
    # INTERSECTED by the browser, and the copy that used to live here allowed
    # neither fonts.googleapis.com/fonts.gstatic.com nor external https: images,
    # so every install.sh deployment silently lost the app's fonts and remote
    # images; its X-XSS-Protection "1; mode=block" also re-enabled the legacy
    # auditor the app deliberately turns off ("0"). The Compose nginx had this
    # fixed (F-007); the installer templates did not.

    location / {
        proxy_pass         ${_backend_scheme}://exsiem_backend;${_proxy_tls}
        proxy_http_version 1.1;
        proxy_set_header   Upgrade    \$upstream_upgrade;
        proxy_set_header   Connection \$connection_upgrade;
        # The canonical host when one is configured (TLS_SERVER_NAME), so the
        # backend never sees an attacker-chosen Host; the client's when not.
        proxy_set_header   Host       ${_proxy_host};
        proxy_set_header   X-Real-IP  \$remote_addr;
        proxy_set_header   X-Forwarded-For   \$proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto \$scheme;
        proxy_cache_bypass \$http_upgrade;
        proxy_redirect     off;
        proxy_connect_timeout 60s;
        proxy_send_timeout    60s;
        proxy_read_timeout    300s;
    }

    client_max_body_size 32M;  # the app caps bodies at 16 MB (uploads 25 MB); nginx must not buffer 100 MB to disk before the app can answer 413
    server_tokens        off;
    gzip on;
    gzip_vary on;
    gzip_min_length 1024;
    gzip_types text/plain text/css text/xml text/javascript application/javascript application/json;
}
NGINX
    else
        # Unquoted heredoc so ${APP_PORT} expands; nginx's own $vars are escaped with \
        cat > "$NGINX_AVAILABLE/exsiem" <<NGINX
upstream exsiem_backend {
    server 127.0.0.1:${APP_PORT};
    keepalive 32;
}

# Only a genuine WebSocket handshake may upgrade the upstream connection. The
# old map forwarded ANY client Upgrade value verbatim (h2c, or anything else the
# backend might one day honour) — the h2c-smuggling precondition. Anything other
# than "websocket" is dropped and the request is proxied as plain HTTP/1.1, and a
# normal request gets an empty Connection value so the keepalive pool above is
# actually usable (hardcoding "upgrade" defeated it).
map \$http_upgrade \$connection_upgrade {
    default          '';
    "~*^websocket\$" upgrade;
}
map \$http_upgrade \$upstream_upgrade {
    default          '';
    "~*^websocket\$" \$http_upgrade;
}

# nginx's stock access log records the whole request line, query string and
# all. Four ExSIEM endpoints accept a credential AS a query parameter for
# senders that cannot set a header (Splunk HEC ?token=, log-source webhooks,
# Jira/ServiceNow status-sync webhooks), so the stock format wrote live
# credentials into this proxy's own log in plaintext. This format logs the
# path only. log_format is an http-level directive and this file is included
# inside http{}, the same scope the map blocks above already rely on.
log_format exsiem_noquery '\$remote_addr - \$remote_user [\$time_local] "\$request_method \$uri \$server_protocol" '
                          '\$status \$body_bytes_sent "\$http_referer" "\$http_user_agent"';

server {
    listen 80;
    server_name ${_server_name};
    access_log /var/log/nginx/exsiem.access.log exsiem_noquery;

    # One authoritative layer per header: the application emits every browser
    # security header (CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy,
    # nosniff, and HSTS when it sees X-Forwarded-Proto: https through the
    # trusted proxy). nginx MUST NOT add them again. \`add_header\` appends, so a
    # second copy is not harmless: two Content-Security-Policy headers are
    # INTERSECTED by the browser, and the copy that used to live here allowed
    # neither fonts.googleapis.com/fonts.gstatic.com nor external https: images,
    # so every install.sh deployment silently lost the app's fonts and remote
    # images; its X-XSS-Protection "1; mode=block" also re-enabled the legacy
    # auditor the app deliberately turns off ("0"). The Compose nginx had this
    # fixed (F-007); the installer templates did not.

    location / {
        proxy_pass         ${_backend_scheme}://exsiem_backend;${_proxy_tls}
        proxy_http_version 1.1;
        proxy_set_header   Upgrade    \$upstream_upgrade;
        proxy_set_header   Connection \$connection_upgrade;
        # The canonical host when one is configured (TLS_SERVER_NAME), so the
        # backend never sees an attacker-chosen Host; the client's when not.
        proxy_set_header   Host       ${_proxy_host};
        proxy_set_header   X-Real-IP  \$remote_addr;
        proxy_set_header   X-Forwarded-For   \$proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto \$scheme;
        proxy_cache_bypass \$http_upgrade;
        proxy_redirect     off;
        proxy_connect_timeout 60s;
        proxy_send_timeout    60s;
        proxy_read_timeout    300s;
    }

    client_max_body_size 32M;  # the app caps bodies at 16 MB (uploads 25 MB); nginx must not buffer 100 MB to disk before the app can answer 413
    server_tokens        off;
    gzip on;
    gzip_vary on;
    gzip_min_length 1024;
    gzip_types text/plain text/css text/xml text/javascript application/javascript application/json;
}
NGINX
    fi

    rm -f "$NGINX_ENABLED/$NGINX_SITE_LINK" "$NGINX_ENABLED/default"
    ln -sf "$NGINX_AVAILABLE/exsiem" "$NGINX_ENABLED/$NGINX_SITE_LINK"
    if is_rhel && command -v restorecon &>/dev/null; then
        restorecon -R "$NGINX_AVAILABLE" "$NGINX_ENABLED" /etc/exsiem 2>/dev/null || true
    fi
    # Validate before reloading — a bad config (e.g. a TLS cert/key mismatch
    # only warned about earlier) makes nginx keep the old config on reload,
    # so don't hide the error behind `|| true`. Surface it and skip the reload.
    local _ngx_log; _ngx_log=$(mktemp "${EXSIEM_TMPDIR:-/tmp}/nginx-test.XXXXXX")
    if nginx -t 2>"$_ngx_log"; then
        svc_reload nginx
    else
        print_warning "nginx config test failed — not reloading. Output:"
        cat "$_ngx_log" >&2 || true; rm -f "$_ngx_log"
    fi

    # Verify Nginx is actually listening. In TLS mode we probe HTTPS too.
    local _nginx_ok=false
    for _i in 1 2 3 4 5; do
        if curl -sf --max-time 3 "http://127.0.0.1/api/health" >/dev/null 2>&1 || \
           curl -sf --max-time 3 "http://127.0.0.1/" >/dev/null 2>&1; then
            _nginx_ok=true
            break
        fi
        sleep 2
    done
    if [ "$_nginx_ok" = "true" ]; then
        print_success "Nginx reverse proxy verified (port 80 responding)"
    else
        print_warning "Nginx configured but port 80 not responding — check: nginx -t && systemctl status nginx"
    fi
    if [[ "$_tls_enabled" == true ]]; then
        local _https_ok=false
        for _i in 1 2 3 4 5; do
            if curl -skf --max-time 3 "https://127.0.0.1/api/health" >/dev/null 2>&1; then
                _https_ok=true; break
            fi
            sleep 2
        done
        if [ "$_https_ok" = "true" ]; then
            print_success "Nginx HTTPS verified (port 443 responding)"
            _report_pq_key_exchange 127.0.0.1 443
        else
            print_warning "Nginx TLS configured but port 443 not responding — check: nginx -t && systemctl status nginx"
        fi
    fi
    print_success "Nginx proxy configured"
}

# Says whether the HTTPS front door negotiates the hybrid post-quantum key
# exchange (X25519MLKEM768). nginx sets no ssl_ecdh_curve, so it uses the
# system OpenSSL's default groups: 3.5 and later put the hybrid first, 3.0
# (Ubuntu 22.04/24.04) cannot offer it. On the RHEL family the system crypto
# policy decides. Nothing is changed here — the probe only reports, using the
# same OpenSSL nginx is linked against. docs/CRYPTOGRAPHY.md.
_report_pq_key_exchange() {
    local _host="$1" _port="$2" _ossl
    command -v openssl &>/dev/null || return 0
    _ossl=$(openssl version 2>/dev/null | awk '{print $2}')
    if openssl s_client -connect "${_host}:${_port}" -groups X25519MLKEM768 -brief </dev/null >/dev/null 2>&1; then
        print_success "HTTPS key exchange: hybrid post-quantum (X25519MLKEM768, OpenSSL ${_ossl:-unknown})"
    elif [[ "$(printf '%s\n' "3.5" "${_ossl:-0}" | sort -V | head -1)" == "3.5" ]]; then
        # Measured on Rocky/AlmaLinux 9: OpenSSL 3.5.9, and still classical — the
        # system crypto policy does not enable the group there (it does on 10).
        print_status "HTTPS key exchange: classical only — OpenSSL ${_ossl} supports X25519MLKEM768, but this host's configuration does not offer it (on the RHEL family, the system crypto policy decides). See docs/CRYPTOGRAPHY.md."
        # Measured on Rocky/AlmaLinux 9.9: the policy ships a PQ subpolicy, and
        # with it applied OpenSSL negotiates the hybrid. It changes TLS and SSH
        # for the whole host, so it is the administrator's call: say the exact
        # command, never run it.
        local _pol _pqmod="${EXSIEM_CRYPTO_POLICY_MODULES:-/usr/share/crypto-policies/policies/modules}/PQ.pmod"
        if [[ -f "$_pqmod" ]] && command -v update-crypto-policies &>/dev/null; then
            _pol=$(update-crypto-policies --show 2>/dev/null || true)
            if [[ -n "$_pol" && ":${_pol}:" != *":PQ:"* ]]; then
                print_status "  To offer it to browsers: sudo update-crypto-policies --set ${_pol}:PQ && sudo systemctl restart nginx — this changes the crypto policy for the whole host, SSH included."
            fi
        fi
    else
        print_status "HTTPS key exchange: classical only — this host's OpenSSL ${_ossl:-unknown} offers no post-quantum group (3.5 or later does). See docs/CRYPTOGRAPHY.md."
    fi
}

# ── Log rotation ───────────────────────────────────────────────────────────────
setup_log_rotation() {
    mkdir -p /var/log/exsiem
    chown -R "$SERVICE_USER":"$SERVICE_USER" /var/log/exsiem
    # 750: root + service user (and their group) can list, others cannot.
    # SIEM log filenames (ExSIEM-security-*.log etc.) reveal subsystem
    # state; world-listable is an unnecessary info leak.
    chmod 750 /var/log/exsiem
    mkdir -p /var/log/exsiem-installer
    chown root:root /var/log/exsiem-installer
    # 750: root + service user (and their group) can list, others cannot.
    # SIEM log filenames (ExSIEM-security-*.log etc.) reveal subsystem
    # state; world-listable is an unnecessary info leak.
    chmod 750 /var/log/exsiem-installer

    # NOTE: /var/log/exsiem is NOT listed here on purpose. Every file in it is a
    # winston DailyRotateFile (server/logger.ts): rotated by date and size,
    # gzipped, retained 365 days and archive-verified by the app. A logrotate
    # copytruncate on the same files desynchronised winston's size accounting,
    # left one uncompressed .log.1 per stream per day that its retention never
    # saw, and dropped lines written in the copy->truncate window. Only the
    # installer's own logs (below) belong to logrotate.
    cat > /etc/logrotate.d/exsiem <<EOF
/var/log/exsiem-installer/*.log {
    monthly
    missingok
    rotate 12
    compress
    delaycompress
    notifempty
    create 600 root root
}
EOF

    # Hourly logrotate trigger so the maxsize cap above is honoured between
    # the standard daily rotation windows. Without this, a noisy security
    # event can write hundreds of MB / hour and one rotation/day means /var
    # could fill before logrotate next runs at 06:25. Use --state with a
    # dedicated state file so we don't trip the system-wide logrotate cron.
    # /etc/cron.hourly may not exist on minimal images (no cron package), so
    # create it before writing — otherwise the redirect fails with ENOENT.
    mkdir -p /etc/cron.hourly
    cat > /etc/cron.hourly/exsiem-logrotate <<'EOF'
#!/bin/sh
# Hourly rotation pass for ExSIEM logs only. The system-wide cron.daily
# pass handles other configs; this one runs maxsize 500M between those.
exec /usr/sbin/logrotate \
    --state /var/lib/logrotate/exsiem.state \
    /etc/logrotate.d/exsiem
EOF
    chmod 755 /etc/cron.hourly/exsiem-logrotate
    mkdir -p /var/lib/logrotate

    print_success "Log rotation configured (daily + hourly maxsize check)"
}

# ── Daily backup ───────────────────────────────────────────────────────────────
setup_backup() {
    # Two distinct backup destinations:
    #   1. ${INSTALL_DIR}-backup   — cron-managed nightly dumps, root-owned
    #      (this function's primary purpose).
    #   2. ${INSTALL_DIR}-backups  — runtime in-app backup API writes here,
    #      owned by the service user. Without this dir + ownership, the
    #      app's first POST /api/backups fails with EACCES because /opt
    #      is root-owned and the exsiem user cannot mkdir there.
    local _backup_dir="${INSTALL_DIR%/}-backup"
    mkdir -p "$_backup_dir"
    # Root-only: backup dir contains DB dumps and .env copies
    chown root:root "$_backup_dir"
    chmod 750 "$_backup_dir"

    # Runtime backup dir for the in-app /api/backups endpoint. Matches the
    # BACKUP_DIR= value written into .env above so server/backupService.ts
    # reads from the correct, pre-created path.
    local _runtime_backup_dir="${INSTALL_DIR%/}-backups"
    mkdir -p "$_runtime_backup_dir"
    chown "$SERVICE_USER":"$SERVICE_USER" "$_runtime_backup_dir"
    chmod 750 "$_runtime_backup_dir"

    # Where an air-gapped manager is fed OSV archives (OSV_MIRROR_IMPORT_DIR's
    # default). Created for the service user so dropping a zip in is all it takes.
    local _osv_import_dir="/var/lib/exsiem/osv-import"
    mkdir -p "$_osv_import_dir"
    chown "$SERVICE_USER":"$SERVICE_USER" "$_osv_import_dir"
    chmod 750 "$_osv_import_dir"

    # Update/rollback snapshots live in a ROOT-ONLY dir, deliberately separate
    # from the service-user-writable "${INSTALL_DIR}-backups" above.
    #
    # exsiem-update and exsiem-rollback both run as root and both read and write
    # inside their snapshot dir (cp .env back into place, redirect pg_dump and
    # git rev-parse output into it). Rooting that dir under a path the service
    # user owns handed the (deliberately sandboxed, NoNewPrivileges) exsiem
    # account a root-write primitive: owning the PARENT grants rename/delete on
    # children regardless of who created them, so the account could swap in its
    # own pre-update-<ts> directory, or pre-seed schema.sql / git-commit.txt as
    # symlinks that root then writes through.
    mkdir -p "$UPDATE_STATE_DIR"
    chown root:root "$UPDATE_STATE_DIR"
    chmod 700 "$UPDATE_STATE_DIR"

    # Use an unquoted heredoc so DB_NAME / INSTALL_DIR / SERVICE_USER expand into the script
    cat > "$_backup_dir/backup.sh" <<EOF
#!/bin/bash
set -e
# Owner-only for every file/dir this creates. The snapshot holds a full DB dump,
# a copy of .env, and uploads; without this the redirect-created database.sql and
# the resulting tarball land at 0644 (world-readable) under cron's default umask,
# relying solely on the parent dir's mode to protect the secrets inside.
umask 077
DIR="${_backup_dir}"
NAME="exsiem_\$(date +%Y%m%d_%H%M%S)"
DB_NAME="${DB_NAME}"
DB_USER="${DB_USER}"
INSTALL_DIR="${INSTALL_DIR}"
SVC_USER="${SERVICE_USER}"
mkdir -p "\$DIR/\$NAME"
# The database the install USES: host, port, user and password from the
# DATABASE_URL in .env (INS-19) — not localhost:5432, which on a non-default
# port or a remote database dumped nothing, or a local namesake. The password
# reaches pg_dump through its environment, never argv. A dump that does not end
# with pg_dump's completion marker is a failed backup, and says so.
URL=\$(grep -E '^DATABASE_URL=' "\$INSTALL_DIR/.env" | tail -1 | cut -d= -f2-)
U="\${URL#postgresql://}"; U="\${U#postgres://}"
AUTH="\${U%@*}"; REST="\${U##*@}"; HP="\${REST%%/*}"; DBN="\${REST#*/}"; DBN="\${DBN%%\\?*}"
PUSER="\${AUTH%%:*}"; PPASS="\${AUTH#*:}"; P="\${PPASS//\\\\/\\\\\\\\}"; PPASS=\$(printf '%b' "\${P//%/\\\\x}")
if [[ "\$HP" == *:* ]]; then PHOST="\${HP%:*}"; PPORT="\${HP##*:}"; else PHOST="\$HP"; PPORT=5432; fi
PGHOST="\${PHOST:-localhost}" PGPORT="\${PPORT:-5432}" PGUSER="\${PUSER:-\$DB_USER}" PGPASSWORD="\$PPASS" \
    PGDATABASE="\${DBN:-\$DB_NAME}" pg_dump --no-password > "\$DIR/\$NAME/database.sql" 2>/dev/null \
  || { case "\${PHOST:-localhost}" in localhost|127.0.0.1|::1) sudo -u postgres pg_dump -p "\${PPORT:-5432}" "\$DB_NAME" > "\$DIR/\$NAME/database.sql" ;; *) false ;; esac; }
tail -n 5 "\$DIR/\$NAME/database.sql" | grep -q 'PostgreSQL database dump complete' \
  || { echo "Backup FAILED: the database dump is incomplete" >&2; exit 1; }
cp "\$INSTALL_DIR/.env" "\$DIR/\$NAME/" 2>/dev/null || true
[[ -d "\$INSTALL_DIR/uploads" ]] && cp -r "\$INSTALL_DIR/uploads" "\$DIR/\$NAME/"
cd "\$DIR" && tar -czf "\${NAME}.tar.gz" "\$NAME" && rm -rf "\$NAME"
find "\$DIR" -name "exsiem_*.tar.gz" -mtime +14 -delete
echo "Backup: \${NAME}.tar.gz"
EOF

    chmod +x "$_backup_dir/backup.sh"
    echo "0 2 * * * root $_backup_dir/backup.sh" > /etc/cron.d/exsiem-backup
    # A cron.d entry is only a schedule: the daemon that runs it must exist and
    # be enabled (INS-20 — cron is a base tool now; a minimal image may still
    # have it installed but disabled).
    if _has_systemd; then
        # shellcheck disable=SC2015
        if ! is_rhel; then systemctl enable --now cron >/dev/null 2>&1 \
            || print_warning "Could not enable the cron service — the nightly backup and hourly log rotation will not run until it is: systemctl enable --now cron"
        else systemctl enable --now "$CRON_SERVICE" >/dev/null 2>&1 \
            || print_warning "Could not enable the $CRON_SERVICE service — the nightly backup and hourly log rotation will not run until it is: systemctl enable --now $CRON_SERVICE"
        fi
    fi
}

# ── exsiem-update helper ───────────────────────────────────────────────────────
create_update_script() {
    # Write the service user as a constant at the top (expand at install time),
    # then append the rest of the script without expansion.
    local _upd="${HELPER_BIN_DIR}/.exsiem-update.$$"
    cat > "$_upd" <<EOF
#!/bin/bash
# ExSIEM Safe Update Script
# Preserves: .env, DB data, custom rules/parsers/playbooks, all user configurations
# Never wipes customer data. Always creates a rollback point before updating.
set -euo pipefail

# install.sh's own function, written out as it stands there (declare -f).
$(declare -f exsiem_retire_mock_ai)

SVC_USER="${SERVICE_USER}"
INSTALL_DIR="\${EXSIEM_INSTALL_DIR:-${INSTALL_DIR}}"
SERVICE="exsiem"
# BACKUP_ROOT is a ROOT-ONLY directory, deliberately NOT under INSTALL_DIR.
# This script runs as root and both reads and writes inside it; when it lived at
# "\${INSTALL_DIR}-backups" the service user owned the parent, and owning a parent
# grants rename/delete on its children — so the sandboxed exsiem account could
# swap in its own snapshot dir or pre-seed files as symlinks that root then
# wrote through. Baked in at install time; never derived from a writable path.
BACKUP_ROOT="${UPDATE_STATE_DIR}"
# APP_PORT must be expanded at install time — it's referenced inside the
# single-quoted UPDATEEOF heredoc below, which doesn't expand vars at runtime.
# Without this the health-check URL becomes 'http://127.0.0.1:/api/health'
# (empty port) and every update would falsely fail the health check.
APP_PORT="${APP_PORT}"
# Same reason as APP_PORT: the clone below lives inside the single-quoted
# UPDATEEOF heredoc, so the repository has to be baked in at install time. It
# was a second literal copy of the URL at the top of this file.
GITHUB_REPO="${GITHUB_REPO}"
# The runtime state and identity material a sync must never touch — install.sh's
# SYNC_EXCLUDES, baked in so the two lists cannot drift (INS-04).
SYNC_EXCLUDES_BAKED=(${SYNC_EXCLUDES[*]@Q})
EOF
    cat >> "$_upd" <<'UPDATEEOF'
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
# apt waits for the dpkg lock instead of failing on it — the same as install.sh,
# whose own definition does not exist inside this generated script.
APT_LOCK_WAIT=(-o DPkg::Lock::Timeout=300)
BACKUP_DIR="${BACKUP_ROOT}/pre-update-${TIMESTAMP}"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BOLD='\033[1m'; NC='\033[0m'

log()  { echo -e "${GREEN}[UPDATE]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC}  $*"; }
die()  { echo -e "${RED}[FAIL]${NC}  $*" >&2; [[ -n "${_RECEIPT:-}" && -d "$(dirname "$_RECEIPT")" ]] && printf 'FAILED %s\n%s\n' "$(date -Is)" "$*" > "$_RECEIPT"; exit 1; }

# One value from the installed .env (last occurrence, quotes stripped).
_env_get() {
    local v
    v=$(grep -E "^$1=" "$INSTALL_DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-)
    v="${v%\"}"; v="${v#\"}"; printf '%s' "$v"
}

# STRICT OFFLINE (INS-08). install.sh --offline records EXSIEM_NETWORK_OFFLINE=true
# in .env; `exsiem-update --offline` asks for it per run. Either way this helper
# then makes no network call at all: no git clone (a --source tree is required),
# npm resolves only from its local cache, and the agent .exe build, apt and the
# MSI download are skipped. EXSIEM_OFFLINE is NOT this switch — it only stops
# the product's phone-home.
_STRICT_OFFLINE=false
[[ "$(_env_get EXSIEM_NETWORK_OFFLINE)" == "true" ]] && _STRICT_OFFLINE=true

# The app's own port speaks HTTPS when cluster TLS gave it a serving certificate
# (server/routes.ts), so every probe asks the scheme the server actually uses,
# and verifies it against the cluster CA (INS-03).
_health_url() {
    if [[ -n "$(_env_get EXSIEM_CLUSTER_TLS_CERT)" ]]; then
        printf 'https://127.0.0.1:%s/api/health' "$APP_PORT"
    else
        printf 'http://127.0.0.1:%s/api/health' "$APP_PORT"
    fi
}
_curl_tls() {
    local ca; ca="$(_env_get EXSIEM_CLUSTER_CA)"
    if [[ -n "$(_env_get EXSIEM_CLUSTER_TLS_CERT)" && -n "$ca" && -f "$ca" ]]; then printf -- '--cacert\n%s\n' "$ca"; fi
}

# ── Where the time goes ───────────────────────────────────────────────────────
# An upgrade on a populated install runs for minutes and this script reported no
# timings at all, so "is it faster now?" could not be answered from a real box —
# only guessed at from a test database. It answers itself now. `set -e` is on,
# so every one of these must return 0.
_STEP_NAMES=(); _STEP_SECS=(); _STEP_CUR=""; _STEP_T0=0
_step_end() {
    if [[ -n "$_STEP_CUR" ]]; then
        _STEP_NAMES+=("$_STEP_CUR"); _STEP_SECS+=("$(( SECONDS - _STEP_T0 ))"); _STEP_CUR=""
    fi
    return 0
}
_step() { _step_end; _STEP_CUR="$1"; _STEP_T0=$SECONDS; return 0; }
_step_summary() {
    _step_end
    echo ""
    log "Where the time went:"
    local _i
    for _i in "${!_STEP_NAMES[@]}"; do
        printf '  %-32s %5ss\n' "${_STEP_NAMES[$_i]}" "${_STEP_SECS[$_i]}"
    done
    printf '  %-32s %5ss\n' "TOTAL" "$SECONDS"
    return 0
}

[[ $EUID -ne 0 ]] && die "Run as root: sudo exsiem-update"
[[ -d "$INSTALL_DIR" ]] || die "ExSIEM not found at $INSTALL_DIR"

# Refuse to operate on a snapshot root that is not a root-owned, root-only
# directory. Belt-and-braces for an install that predates the root-only state
# dir, or a host where someone has loosened it: writing into (or restoring
# from) a directory an unprivileged account controls is a root-write primitive.
_assert_root_only_dir() {
    local d="$1"
    [[ -L "$d" ]] && die "$d is a symlink — refusing to use it as the snapshot root"
    [[ -d "$d" ]] || return 0
    local owner perms
    owner=$(stat -c '%u' "$d" 2>/dev/null || echo 1)
    perms=$(stat -c '%a' "$d" 2>/dev/null || echo 777)
    [[ "$owner" == "0" ]] || die "$d is not owned by root (uid $owner) — refusing to use it as the snapshot root"
    [[ "${perms: -2}" == "00" ]] || die "$d is group/other-accessible (mode $perms) — run: chown root:root '$d' && chmod 700 '$d'"
}

# cp that can never write THROUGH an existing destination symlink. INSTALL_DIR is
# owned by the service user, so it can replace $INSTALL_DIR/.env with a symlink to
# any root-owned file (e.g. a root cron script) — GNU cp follows an existing
# destination symlink and preserves its target's mode, so the plain `cp` here was
# an arbitrary-root-file-write for the sandboxed exsiem account.
_safe_restore() {
    local src="$1" dst="$2" tmp
    [[ -e "$src" ]] || return 0
    # DELETE-THEN-COPY LEAVES A WINDOW WITH NO FILE AT ALL.
    #
    # `rm -f "$dst"` then `cp` is two steps, and an operator who interrupts
    # between them is left with no .env — which is not a degraded install, it is
    # a server that cannot start, with no DATABASE_URL and no SESSION_SECRET.
    # That happened: a rollback was Ctrl-C'd and the .env was simply gone, and
    # the only sign was "`.env not found. Continuing without it.`" buried in a
    # later build's output.
    #
    # Stage beside the destination and rename over it instead. rename(2) is
    # atomic: the file is either the old one or the new one, never absent.
    #
    # The symlink property the original had is kept. The concern is that
    # INSTALL_DIR is owned by the service user, so $dst — and the staging name —
    # can be a symlink to any root-owned file, and plain `cp` would follow it and
    # write through. `rm -f` on the staging name plus --remove-destination stops
    # that on the way in, and `mv` replaces the destination ENTRY rather than
    # following it on the way out.
    tmp="${dst}.restoring-$$"
    rm -f -- "$tmp"
    cp --no-dereference --remove-destination -- "$src" "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -f -- "$tmp" "$dst" || { rm -f -- "$tmp"; return 1; }
}

_assert_root_only_dir "$BACKUP_ROOT"
mkdir -p "$BACKUP_ROOT"; chown root:root "$BACKUP_ROOT"; chmod 700 "$BACKUP_ROOT"

# ── One update at a time ──────────────────────────────────────────────────────
#
# There was no lock, and that is not a theoretical gap: an operator whose first
# update looked hung during the node_modules snapshot started a SECOND one in
# another terminal. Both then owned the same tree — one rsyncing source over it
# while the other ran npm in it, each about to `rm -rf node_modules` under the
# other's feet — and the interleaved output ("Updating from local source…"
# twice) was the only sign anything was wrong.
#
# A second run now refuses and says what the first one is doing, which is also
# the answer to the question that made them start it.
exec 9>"$BACKUP_ROOT/.update.lock" || die "Cannot open the update lock at $BACKUP_ROOT/.update.lock"
if ! flock -n 9; then
    # fuser lists every fd the holder has open on the file; one pid is the
    # useful part of that, and six is noise an operator has to parse.
    _holder=$(fuser "$BACKUP_ROOT/.update.lock" 2>/dev/null | tr -s ' ' '\n' | grep -m1 '^[0-9]\+$' || true)
    warn "Another exsiem-update is already running${_holder:+ (pid $_holder)}."
    warn "Updates are not safe to run concurrently — both would rewrite $INSTALL_DIR at once."
    warn "Watch the first one instead; the dependency step can take several minutes on a slow disk."
    die "Refusing to start a second update."
fi

# Say what an interrupt leaves behind, rather than dropping the operator back at
# a prompt mid-surgery. Ctrl-C during the dependency phase is how a half-restored
# node_modules happens, and nothing used to mention it.
_interrupted() {
    echo ""
    warn "Interrupted."
    if [[ -d "$INSTALL_DIR/node_modules" && ! -x "$INSTALL_DIR/node_modules/.bin/vite" ]]; then
        warn "node_modules is incomplete — the application will NOT build or start until it is repaired:"
        warn "  sudo exsiem-rollback $TIMESTAMP        # back to the previous version, rebuilt"
        warn "  # or, to repair in place:"
        warn "  cd $INSTALL_DIR && sudo -u $SVC_USER npm ci && sudo -u $SVC_USER npm run build"
    fi
    [[ -d "$BACKUP_DIR/node_modules.bak" ]] && \
        warn "A snapshot is still on disk: rm -rf '$BACKUP_DIR/node_modules.bak' once you no longer need it."
    exit 130
}
trap _interrupted INT TERM

# Update from a local source tree instead of GitHub. Required when GitHub is
# unreachable (air-gapped, or --offline): bring the new release over, extract it,
# and run:  sudo exsiem-update --source /path/to/ExSIEM-main
SRC_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --source|-s) SRC_DIR="${2:-}"; shift 2 ;;
    --offline)   _STRICT_OFFLINE=true; shift ;;
    *) if [[ -d "$1" && -f "$1/package.json" ]]; then SRC_DIR="$1"; fi; shift ;;
  esac
done
if [[ "$_STRICT_OFFLINE" == true && -z "$SRC_DIR" ]]; then
    die "Strict offline (EXSIEM_NETWORK_OFFLINE=true or --offline): no network fetch is allowed. Copy the new release to this host and run:  sudo exsiem-update --source /path/to/ExSIEM-main"
fi

# ── Work from the install tree, whatever directory the operator is standing in ─
# Every npm step below — `npm ci`, `npm run build`, `npm run db:migrate` — runs
# as the service user and reads package.json from the CURRENT DIRECTORY, and
# nothing in this script set it. The git path used to `cd "$INSTALL_DIR"` before
# its fetch+merge and every later step leaned on that without saying so; when
# EXSIEM-106-001 moved the git work into a root-owned staging clone, the cd went
# with it. From then on the helper inherited whatever directory it was started
# in: `cd ~/Downloads && sudo exsiem-update --source ./ExSIEM-main` ran
# npm three times in ~/Downloads, as an account that cannot even read it —
# "EACCES: permission denied, open '/home/<you>/Downloads/package.json'" — and
# the Update button's path unit started it from /, where there is no
# package.json at all. Resolve the operator's --source first, because it may be
# relative to where they are standing; then make the install tree the working
# directory for everything that follows.
if [[ -n "$SRC_DIR" && -d "$SRC_DIR" ]]; then
    SRC_DIR="$(cd -- "$SRC_DIR" && pwd -P)" || die "Source not found: $SRC_DIR"
fi
cd "$INSTALL_DIR" || die "Cannot enter $INSTALL_DIR"

echo -e "${BOLD}"
echo "╔══════════════════════════════════════════════════╗"
echo "║        ExSIEM Safe Update                        ║"
echo "╚══════════════════════════════════════════════════╝"
echo -e "${NC}"

# ── Is there room to build beside the running service? ───────────────────────
# The new release is built while the old one keeps serving and recording logs,
# so for a few minutes the host carries both. Measured on 5 GB hosts running a
# standalone install: 2.7–2.8 GB was available before an update, and the update
# took it down to 0.66 GB on one and 0.13 GB on another — the front-end build
# alone holds 1.5 GB. With no swap that is one bad moment from the kernel
# killing the build: about one update in four ended "Build failed" with
# "Out of memory: Killed process … (node)" in the kernel log, AFTER the new
# source and node_modules were already on disk, and one host stopped answering
# instead of failing.
#
# So the question is asked first, before the rollback point, before anything is
# touched: is there 3 GB to work with, counting free swap? If not, stop — the
# install is exactly as it was — and say how to add swap. The figure is the
# largest drop measured (2.57 GB) plus a fifth.
#   EXSIEM_UPDATE_MIN_FREE_MB=<n>     a different floor, in MB
#   EXSIEM_UPDATE_IGNORE_MEMORY=1     go ahead anyway (the check still reports)
_meminfo_kb() {  # $1 = field name → its value in kB, 0 when absent
    awk -v k="$1:" '$1 == k { print $2; f = 1 } END { if (!f) print 0 }' "${EXSIEM_MEMINFO_FILE:-/proc/meminfo}" 2>/dev/null || echo 0
}
_mem_need_mb="${EXSIEM_UPDATE_MIN_FREE_MB:-3072}"
[[ "$_mem_need_mb" =~ ^[0-9]+$ ]] || die "EXSIEM_UPDATE_MIN_FREE_MB must be a whole number of megabytes (got '$_mem_need_mb')"
_mem_avail_mb=$(( $(_meminfo_kb MemAvailable) / 1024 ))
_swap_free_mb=$(( $(_meminfo_kb SwapFree) / 1024 ))
if [[ ! -r "${EXSIEM_MEMINFO_FILE:-/proc/meminfo}" ]] || (( $(_meminfo_kb MemTotal) == 0 )); then
    warn "Could not read memory figures from ${EXSIEM_MEMINFO_FILE:-/proc/meminfo} — skipping the memory check."
elif (( _mem_avail_mb + _swap_free_mb < _mem_need_mb )); then
    _mem_msg="Not enough memory to build the update safely: ${_mem_avail_mb} MB available + ${_swap_free_mb} MB free swap = $(( _mem_avail_mb + _swap_free_mb )) MB, and the update needs ${_mem_need_mb} MB while the running service keeps serving."
    if [[ "${EXSIEM_UPDATE_IGNORE_MEMORY:-}" == "1" ]]; then
        warn "$_mem_msg"
        warn "Continuing because EXSIEM_UPDATE_IGNORE_MEMORY=1 — if the kernel kills the build, the running service keeps serving and the rollback point printed below undoes the half-applied update."
    else
        echo -e "${RED}[FAIL]${NC}  $_mem_msg" >&2
        echo "        Nothing has been changed: no rollback point was made, no file was replaced," >&2
        echo "        and ExSIEM is still running the release it was running." >&2
        echo "" >&2
        echo "        Add swap (once — it stays across reboots), then run the update again:" >&2
        echo "          sudo dd if=/dev/zero of=/swapfile bs=1M count=4096 status=none" >&2
        echo "          sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile" >&2
        echo "          echo '/swapfile none swap defaults 0 0' | sudo tee -a /etc/fstab" >&2
        echo "" >&2
        echo "        Or go ahead anyway:  sudo env EXSIEM_UPDATE_IGNORE_MEMORY=1 exsiem-update …" >&2
        die "$_mem_msg Nothing was changed. Add swap or memory and run the update again."
    fi
else
    log "Memory: ${_mem_avail_mb} MB available + ${_swap_free_mb} MB free swap (the update needs ${_mem_need_mb} MB)"
fi
unset _mem_msg

# ── Step 1: Create rollback point ─────────────────────────────────────────────
_step "rollback point"
log "Creating rollback point at $BACKUP_DIR..."
mkdir -p "$BACKUP_DIR"

# Preserve all customer configuration files. This runs as root inside the
# service user's directory: a symlinked .env (planted by a compromised service
# account) would have its TARGET copied into the snapshot and written back as a
# real .env owned by the service user — a root-file-read primitive. Refuse.
if [[ -L "$INSTALL_DIR/.env" ]]; then die "$INSTALL_DIR/.env is a symlink — refusing to snapshot it. Replace it with a regular file and re-run."; fi
cp -P "$INSTALL_DIR/.env"        "$BACKUP_DIR/.env"           2>/dev/null || true
cp "$INSTALL_DIR/VERSION"        "$BACKUP_DIR/VERSION"        2>/dev/null || true
cp -r "$INSTALL_DIR/scripts"     "$BACKUP_DIR/scripts"        2>/dev/null || true
_RECEIPT="$BACKUP_DIR/UPDATE-STATUS"
printf 'STARTED %s\n' "$(date -Is)" > "$_RECEIPT"

# THE RELEASE WE ARE LEAVING, AS IT IS ON DISK (INS-12). The rollback point used
# to be a commit id — recorded only for a .git checkout — and the rollback
# re-cloned it from GitHub. A zip or air-gapped install had no code rollback at
# all, and when the clone failed the "rollback" rebuilt the NEW tree. The whole
# deployable tree (source, dist, VERSION, scripts — everything but runtime state
# and node_modules) is archived here, verified by checksum, before anything is
# changed; exsiem-rollback restores from it with no network.
_upd_excludes=("${SYNC_EXCLUDES_BAKED[@]}")
_rel_tex=(); for _e in "${_upd_excludes[@]}"; do _rel_tex+=(--exclude="./$_e"); done
log "Archiving the current release for rollback..."
_rel_rc=0
tar -C "$INSTALL_DIR" "${_rel_tex[@]}" --warning=no-file-changed -czf "$BACKUP_DIR/release.tar.gz" . || _rel_rc=$?
# tar exits 1 when a file changed while it was read — a live log, not a defect.
if (( _rel_rc > 1 )) || [[ ! -s "$BACKUP_DIR/release.tar.gz" ]]; then
    rm -f "$BACKUP_DIR/release.tar.gz"
    die "Could not archive the running release (tar exit $_rel_rc) — refusing to update without a way back."
fi
sha256sum "$BACKUP_DIR/release.tar.gz" | cut -d' ' -f1 > "$BACKUP_DIR/release.sha256"
unset _rel_tex _rel_rc

# Save the current commit for rollback, WITHOUT running git in this tree.
#
# EXSIEM-106-001. $INSTALL_DIR is handed to the service account (the chown below,
# and npm's own postinstall hooks run as that account), so everything git reads
# for behaviour there is attacker-controlled: .git/hooks/* (post-merge,
# post-checkout, pre-commit), .git/config (core.fsmonitor, credential.helper,
# core.pager) and .gitattributes filter/diff drivers. Every one of those is an
# EXECUTION vector, and this helper runs as root — a service-account compromise
# became root on the next `sudo exsiem-update`. Worse, the line that used to sit
# here added $INSTALL_DIR to root's GLOBAL safe.directory list, switching off the
# one protection git ships for precisely this situation, permanently.
#
# Reading .git/HEAD and the ref it names is a plain file read: it executes
# nothing. The ref name is shape-checked before it is used as a path, and the
# result is reduced to hex, so a crafted HEAD cannot escape the .git directory
# or smuggle anything into git-commit.txt.
_head_commit() {
    local _h _ref
    [ -f "$INSTALL_DIR/.git/HEAD" ] || return 0
    _h=$(head -c 256 "$INSTALL_DIR/.git/HEAD" 2>/dev/null | tr -d '\r\n')
    case "$_h" in
        ref:*)
            _ref="${_h#ref: }"
            case "$_ref" in
                refs/*) : ;;
                *) return 0 ;;
            esac
            case "$_ref" in
                *..*|*' '*) return 0 ;;
            esac
            if [ -f "$INSTALL_DIR/.git/$_ref" ]; then
                head -c 64 "$INSTALL_DIR/.git/$_ref" 2>/dev/null | tr -dc '0-9a-f'
            elif [ -f "$INSTALL_DIR/.git/packed-refs" ]; then
                awk -v r="$_ref" '$2 == r { print $1; exit }' "$INSTALL_DIR/.git/packed-refs" 2>/dev/null | tr -dc '0-9a-f'
            fi
            ;;
        *) printf '%s' "$_h" | tr -dc '0-9a-f' ;;
    esac
}
_head_commit > "$BACKUP_DIR/git-commit.txt" 2>/dev/null || true

# DB dump (schema only — data stays in PostgreSQL, no wipe risk)
# Strip scheme://user:pass@host:port/ then drop any ?params — handles passwords
# that contain '/', which breaks the simpler s/.*\/// regex.
# The database the install USES — host, port, user, password from DATABASE_URL
# (INS-19: the local postgres superuser's default cluster is not necessarily it,
# and on a manager or ingest node it is another host). The password goes to
# pg_dump through its environment, never argv.
_DBURL="$(_env_get DATABASE_URL)"
_pgurl() {  # sets U_USER U_PASS U_HOST U_PORT U_DB from a postgres URL
    local u="${1#postgresql://}" auth rest hp
    u="${u#postgres://}"; U_USER=""; U_PASS=""; U_HOST=""; U_PORT=""; U_DB=""
    if [[ "$u" == *@* ]]; then auth="${u%@*}"; rest="${u##*@}"; else auth=""; rest="$u"; fi
    if [[ "$auth" == *:* ]]; then U_USER="${auth%%:*}"; U_PASS="${auth#*:}"; else U_USER="$auth"; fi
    hp="${rest%%/*}"; [[ "$rest" == */* ]] && U_DB="${rest#*/}"; U_DB="${U_DB%%\?*}"
    if [[ "$hp" == *:* ]]; then U_HOST="${hp%:*}"; U_PORT="${hp##*:}"; else U_HOST="$hp"; fi
    local d; d="${U_PASS//\\/\\\\}"; U_PASS="$(printf '%b' "${d//%/\\x}")"
}
if [[ -n "$_DBURL" ]]; then
    _pgurl "$_DBURL"
    log "Backing up DB schema (${U_HOST:-localhost}:${U_PORT:-5432}/${U_DB}) to $BACKUP_DIR/schema.sql..."
    PGHOST="${U_HOST:-localhost}" PGPORT="${U_PORT:-5432}" PGUSER="$U_USER" PGPASSWORD="$U_PASS" \
        PGDATABASE="$U_DB" PGCONNECT_TIMEOUT=15 pg_dump --no-password --schema-only > "$BACKUP_DIR/schema.sql" 2>/dev/null || \
        warn "DB schema backup skipped (non-critical)"
fi

log "Rollback point saved. To roll back: sudo exsiem-rollback $TIMESTAMP"
# The "last update" pointer must live in the root-only snapshot root, not in
# world-writable /tmp: after a reboot clears /tmp, ANY local user could seed
# that file and steer a bare `sudo exsiem-rollback` at a directory of their
# choosing.
echo "$TIMESTAMP" > "$BACKUP_ROOT/last-update-timestamp"

# ── Step 2: Bring in new code without touching customer files ──────────────────
# EXSIEM-106-001. Both paths end in the SAME sync: a trusted tree is copied over
# $INSTALL_DIR with customer state excluded. What changed is where the git path
# gets its trusted tree. It used to run `git fetch` and `git merge` as ROOT inside
# $INSTALL_DIR — a directory the service account owns — so a planted
# .git/hooks/post-merge (or core.fsmonitor, or a .gitattributes filter driver) ran
# as root on the next update. The later script-hash snapshot did not help: it is
# taken AFTER this, and it covers two shell files, not git's own hook surface.
# Root now clones into a staging directory it owns, with hooks off, and the
# service user's .git is never read by a git command again.
if [[ -z "$SRC_DIR" ]]; then
    # ---- Git path (clone main from GitHub), staged under root ----------------
    log "Fetching latest ExSIEM code from GitHub..."
    _stage_root="$BACKUP_ROOT/update-staging"
    rm -rf "$_stage_root" || die "Could not clear the staging directory $_stage_root"
    mkdir -p "$_stage_root" || die "Could not create the staging directory $_stage_root"
    chown root:root "$_stage_root" 2>/dev/null || true
    chmod 700 "$_stage_root"
    _stage="$_stage_root/repo"
    # A fresh clone from the remote carries no hooks and no local config, so there
    # is nothing to execute — and the flags hold even if a future change stages
    # from somewhere less pristine. core.hooksPath=/dev/null is the one that stops
    # post-merge/post-checkout; the others close the exec vectors that live in
    # repository configuration rather than in hooks.
    _git_safe=(git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c credential.helper= -c protocol.ext.allow=never)
    "${_git_safe[@]}" clone --depth 1 "$GITHUB_REPO" "$_stage" 2>/dev/null \
        || die "Could not clone from GitHub (offline, or GitHub unreachable). Copy the new release to this host and re-run:  sudo exsiem-update --source /path/to/ExSIEM"
    # The rollback point is the commit we are LEAVING, read from the install tree
    # without git (see _head_commit). What we just cloned is where we are going,
    # and it is recorded for the operator rather than for rollback.
    "${_git_safe[@]}" -C "$_stage" log --oneline -1 > "$BACKUP_DIR/git-log-incoming.txt" 2>/dev/null || true
    SRC_DIR="$_stage"
    _STAGED_FROM_GIT=1
else
    # ---- Local source path (offline / air-gapped, or a tree you chose) -------
    log "Updating from local source: $SRC_DIR"
fi

SRC_DIR="${SRC_DIR%/}"
[[ -d "$SRC_DIR" ]]                 || die "Source not found: $SRC_DIR"
[[ -f "$SRC_DIR/package.json" ]]    || die "Not an ExSIEM source tree (no package.json): $SRC_DIR"
if [[ ! -d "$SRC_DIR/server" || ! -d "$SRC_DIR/client" ]]; then
    die "Doesn't look like an ExSIEM source tree (missing server/ or client/): $SRC_DIR"
fi
# Sync code over the install dir. --delete removes files dropped upstream but
# we exclude all customer state (.env, logs, node_modules, .git, uploads).
# rsync is the fast path; fall back to tar when it is not installed so an
# update on a minimal host doesn't silently no-op (same guard as install.sh's
# sync_source_tree).
# Same runtime-state list as SYNC_EXCLUDES in install.sh's sync_source_tree.
# (_upd_excludes was set from SYNC_EXCLUDES_BAKED in Step 1.) --checksum, not
# rsync's size+mtime quick check: a changed file of the same length and second
# was skipped, and the update reported success over the old file (INS-17).
if command -v rsync >/dev/null 2>&1; then
    _rex=(); for _e in "${_upd_excludes[@]}"; do _rex+=(--exclude="$_e"); done
    rsync -a --checksum --delete "${_rex[@]}" "$SRC_DIR/" "$INSTALL_DIR/" \
        || die "Failed to copy source from $SRC_DIR"
else
    warn "rsync not found; using tar fallback to update source tree"
    _tex=(); for _e in "${_upd_excludes[@]}"; do _tex+=(--exclude="./$_e"); done
    { ( cd "$SRC_DIR" && tar "${_tex[@]}" -cf - . ) | ( cd "$INSTALL_DIR" && tar -xf - ); } \
        || die "Failed to copy source from $SRC_DIR"
    _pr=(); _f=1
    for _e in "${_upd_excludes[@]}"; do [ "$_f" = 1 ] && _f=0 || _pr+=(-o); _pr+=(-path "./$_e"); done
    ( cd "$INSTALL_DIR" && find . -mindepth 1 \( "${_pr[@]}" \) -prune -o -print ) \
        | while IFS= read -r _rel; do
            _rel="${_rel#./}"; [ -z "$_rel" ] && continue
            [ -e "$SRC_DIR/$_rel" ] || rm -rf "$INSTALL_DIR/$_rel"
          done
fi

# ROOT RUNS ONLY ROOT-OWNED COPIES (INS-10). Later this script executes
# tools/validate-install.sh and sources install.sh as root. Those paths sit in
# $INSTALL_DIR, which the service account can write — and a hash checked just
# before executing a path the account can still rewrite is a race, not a guard.
# The two files are copied NOW, from the trusted source tree itself (never from
# $INSTALL_DIR), into the root-only snapshot directory, and root later runs those
# copies and nothing else.
_TRUSTED_DIR="$BACKUP_DIR/trusted"
# Created by root inside the root-only snapshot directory, so root-owned.
install -d -m 0700 "$_TRUSTED_DIR"
for _tf in tools/validate-install.sh install.sh; do
    if [[ -f "$SRC_DIR/$_tf" && ! -L "$SRC_DIR/$_tf" ]]; then
        install -m 0500 "$SRC_DIR/$_tf" "$_TRUSTED_DIR/${_tf##*/}" \
            || warn "Could not stage a root-owned copy of $_tf — it will not be run as root"
    fi
done
unset _tf

# The staging clone is root-owned and transient: it has served its purpose once
# the tree is in place, and leaving it would hand the next compromise a root-owned
# copy to tamper with between runs.
if [[ -n "${_STAGED_FROM_GIT:-}" ]]; then
    rm -rf "$_stage_root" 2>/dev/null || warn "Could not remove the staging directory $_stage_root"
fi

# Restore .env (never let either path overwrite it) and fix ownership
_safe_restore "$BACKUP_DIR/.env" "$INSTALL_DIR/.env"

# Everything root later executes or sources was copied above, root-owned, out
# of the trusted source (INS-10); past the chown below the service account — or
# an npm postinstall hook running as it — may change anything in the tree, and
# root no longer reads any of it as code.
chown -R "$SVC_USER":"$SVC_USER" "$INSTALL_DIR" 2>/dev/null || true
log ".env configuration preserved"

# ── Step 3: Install dependencies (only what changed) ──────────────────────────
_step "dependency prep"
log "Updating dependencies..."
# npm ci deletes and reinstalls node_modules from scratch. If the registry is
# unreachable (air-gapped, proxy with self-signed cert, etc.) it leaves
# node_modules in a broken state. We back up node_modules, run npm, and
# restore if the result is broken (missing build tools like vite/esbuild).
_nm="$INSTALL_DIR/node_modules"
# Under the root-only snapshot dir, not a fixed /tmp name a local user could pre-own
# (root later cp -a's it back INTO node_modules).
_nm_bak="$BACKUP_DIR/node_modules.bak"
_nm_snapshot=""

# WHEN THE LOCKFILE HAS NOT CHANGED, NEITHER HAVE THE DEPENDENCIES.
#
# `npm ci` deletes node_modules and installs ~950 packages again, every time,
# and the snapshot above it exists only to survive that. Most releases do not
# touch package-lock.json at all, so most updates paid for both to end up with
# the tree they started with — and took on the one step of an update that
# needs the registry, for nothing.
#
# The last successful `npm ci` leaves a stamp INSIDE node_modules: the hash of
# the lockfile it installed and the Node version it ran under. Inside, because
# then nothing can leave it stale — any `npm ci`, by anyone, removes it with
# the rest of the directory. An update whose lockfile and Node match the stamp,
# and whose build tools are present, keeps node_modules as it is.
#
# Read and written as the service user: node_modules is theirs, and root must
# not follow a link out of it. EXSIEM_UPDATE_REINSTALL_DEPS=1 reinstalls anyway.
_deps_stamp="$_nm/.exsiem-deps"
_deps_want=""
_deps_same=false
_deps_ci_ok=false
if [[ -f "$INSTALL_DIR/package-lock.json" ]]; then
    _lock_sha="$(sudo -u "$SVC_USER" sha256sum "$INSTALL_DIR/package-lock.json" 2>/dev/null | cut -d' ' -f1 || true)"
    _node_v="$(sudo -u "$SVC_USER" HOME="$INSTALL_DIR" node -v 2>/dev/null || true)"
    [[ "$_lock_sha" =~ ^[0-9a-f]{64}$ && -n "$_node_v" ]] && _deps_want="lock=$_lock_sha node=$_node_v"
    unset _lock_sha _node_v
fi
if [[ -n "$_deps_want" && "${EXSIEM_UPDATE_REINSTALL_DEPS:-}" != "1" ]] \
   && [[ -x "$_nm/.bin/vite" || -f "$_nm/vite/bin/vite.js" ]] \
   && [[ "$(sudo -u "$SVC_USER" head -c 200 "$_deps_stamp" 2>/dev/null || true)" == "$_deps_want" ]]; then
    _deps_same=true
fi
if [[ "$_deps_same" != true && -d "$_nm" ]]; then
    # WHY THIS IS NOT A PLAIN `cp -a`.
    #
    # node_modules is ~950 packages and six figures of inodes. A byte-for-byte
    # copy of it takes MINUTES on ordinary disks and doubles its size on
    # /var — and the old line did exactly that, with 2>/dev/null and no
    # progress, so the update sat on "Snapshotting node_modules before npm..."
    # with nothing on screen and no way to tell copying from hung. That is the
    # single longest silent stretch in the whole updater, and it is the step
    # least likely to be what an operator thinks is happening.
    #
    # Three strategies, fastest first:
    #   reflink  copy-on-write clone (btrfs/xfs). Instant, no extra space, and
    #            byte-identical semantics — nothing can alias.
    #   hardlink instant, no extra space. Safe HERE because npm replaces files
    #            by unlink-and-create, never by writing through an existing
    #            inode, so the snapshot's links keep pointing at the old
    #            content. Same filesystem only, hence the fallback.
    #   copy     the old behaviour. Slow, so it now says so, checks that the
    #            space exists first, and reports how long it took.
    log "Snapshotting node_modules before npm (rollback safety net)..."
    rm -rf "$_nm_bak"
    _snap_t0=$SECONDS
    if cp -a --reflink=always "$_nm" "$_nm_bak" 2>/dev/null; then
        _nm_snapshot="reflink"
    elif cp -al "$_nm" "$_nm_bak" 2>/dev/null; then
        _nm_snapshot="hardlink"
    else
        # The slow path. Measure first: a snapshot that runs out of disk
        # halfway is worse than no snapshot, because the restore below would
        # then put back a TRUNCATED node_modules over a working one.
        rm -rf "$_nm_bak"
        _nm_kb=$(du -sk "$_nm" 2>/dev/null | cut -f1)
        _free_kb=$(df -Pk "$BACKUP_DIR" 2>/dev/null | awk 'NR==2{print $4}')
        if [[ -n "$_nm_kb" && -n "$_free_kb" ]] && (( _free_kb < _nm_kb + 262144 )); then
            warn "Not enough space in $BACKUP_ROOT to snapshot node_modules ($(( _nm_kb / 1024 )) MB needed, $(( _free_kb / 1024 )) MB free)."
            warn "Continuing WITHOUT the node_modules safety net. The rollback point itself is unaffected."
        else
            log "  Same-filesystem clone unavailable — copying $(( ${_nm_kb:-0} / 1024 )) MB. This can take a few minutes."
            if cp -a "$_nm" "$_nm_bak"; then
                _nm_snapshot="copy"
            else
                # NEVER leave a partial snapshot behind: the restore branch
                # below only checks that the directory exists.
                rm -rf "$_nm_bak"
                warn "Snapshotting node_modules failed — continuing without that safety net."
            fi
        fi
        unset _nm_kb _free_kb
    fi
    [[ -n "$_nm_snapshot" ]] && log "  Snapshot ready in $(( SECONDS - _snap_t0 ))s (${_nm_snapshot})"
    unset _snap_t0
fi

# Same NODE_EXTRA_CA_CERTS dance as install.sh — TLS-intercepting proxies need it.
_node_extra_ca=""
[[ -f /etc/ssl/certs/ca-certificates.crt ]] && _node_extra_ca="/etc/ssl/certs/ca-certificates.crt"
[[ -z "$_node_extra_ca" && -f /etc/pki/tls/certs/ca-bundle.crt ]] && _node_extra_ca="/etc/pki/tls/certs/ca-bundle.crt"

# npm's output went to /dev/null on BOTH attempts, so a failed dependency
# install produced no diagnosis at all — the operator learned only that the
# build failed two steps later, with the actual cause (a proxy, a 403 from the
# registry, a disk full, an engine mismatch) discarded. Keep the console quiet,
# keep the evidence.
_npm_log="$BACKUP_DIR/npm-update.log"
_step "dependency install"
log "Installing dependencies (log: $_npm_log)..."
# PUPPETEER_SKIP_DOWNLOAD: puppeteer is a devDependency the server never loads,
# but its postinstall downloads a browser, and a truncated download makes npm
# treat the whole install as failed and stop — leaving vite uninstalled, the
# build dead, and the rollback dead at the same step. A server update must not
# hinge on that.
_npm_net=(--prefer-offline); [[ "$_STRICT_OFFLINE" == true ]] && _npm_net=(--offline)
if [[ "$_deps_same" == true ]]; then
    log "  package-lock.json and Node are the ones node_modules was installed from — keeping it (EXSIEM_UPDATE_REINSTALL_DEPS=1 reinstalls anyway)"
elif sudo -u "$SVC_USER" HOME="$INSTALL_DIR" NODE_EXTRA_CA_CERTS="$_node_extra_ca" \
        PUPPETEER_SKIP_DOWNLOAD=1 npm ci "${_npm_net[@]}" >>"$_npm_log" 2>&1; then
    _deps_ci_ok=true
elif [[ "$_STRICT_OFFLINE" == true ]]; then
    warn "npm ci --offline failed: a dependency is not in the local npm cache (see $_npm_log). Strict offline: no registry fallback."
else
    warn "npm ci failed — retrying with npm install (see $_npm_log)"
    sudo -u "$SVC_USER" HOME="$INSTALL_DIR" NODE_EXTRA_CA_CERTS="$_node_extra_ca" \
        PUPPETEER_SKIP_DOWNLOAD=1 npm install >>"$_npm_log" 2>&1 || \
        warn "npm install also failed — see $_npm_log"
fi

# Stamp what was installed — only after a clean `npm ci` that left the build
# tools in place. The `npm install` fallback resolves on its own terms, so it
# leaves no stamp and the next update installs from the lockfile again.
if [[ "$_deps_ci_ok" == true && -n "$_deps_want" ]] && [[ -x "$_nm/.bin/vite" || -f "$_nm/vite/bin/vite.js" ]]; then
    printf '%s' "$_deps_want" | sudo -u "$SVC_USER" tee "$_deps_stamp" >/dev/null 2>&1 || true
fi

# Validate: vite and esbuild must be present for the build to succeed
if [[ ! -x "$_nm/.bin/vite" && ! -f "$_nm/vite/bin/vite.js" ]]; then
    if [[ -n "$_nm_snapshot" && -d "$_nm_bak" ]]; then
        warn "npm left build tools missing — restoring node_modules from snapshot (last 20 lines of $_npm_log:)"
        tail -n 20 "$_npm_log" 2>/dev/null | sed 's/^/    /' >&2 || true
        # mv, not cp: the snapshot is discarded immediately after either way,
        # and a rename is instant where a second full copy is another few
        # minutes. Falls back to a copy across filesystems, which is where a
        # hardlink snapshot could not have been made either.
        #
        # The broken tree is renamed ASIDE rather than deleted first. `rm -rf`
        # followed by `mv` leaves a window — seconds on a big tree — in which
        # there is no node_modules at all, and an interrupt inside it takes the
        # install from "broken" to "empty". Renaming aside makes that window a
        # single atomic rename; the leftover is removed afterwards, when losing
        # it costs nothing.
        _nm_old="${_nm}.replacing-$$"
        rm -rf "$_nm_old"
        if mv "$_nm" "$_nm_old" 2>/dev/null && mv "$_nm_bak" "$_nm" 2>/dev/null; then
            rm -rf "$_nm_old"
        else
            # Cross-filesystem, or the rename lost a race: fall back to copying,
            # and put the original back if even that fails rather than leaving
            # the install with nothing.
            [[ -d "$_nm_old" && ! -d "$_nm" ]] && mv "$_nm_old" "$_nm" 2>/dev/null
            rm -rf "$_nm" && cp -a "$_nm_bak" "$_nm"
            rm -rf "$_nm_old"
        fi
        unset _nm_old
        chown -R "$SVC_USER":"$SVC_USER" "$_nm" 2>/dev/null || true
    else
        warn "npm left build tools missing and there is no snapshot to restore — see $_npm_log"
    fi
fi
rm -rf "$_nm_bak" 2>/dev/null || true
unset _nm _nm_bak _nm_snapshot _npm_log _deps_stamp _deps_want _deps_same _deps_ci_ok

# ── Step 4: Build ─────────────────────────────────────────────────────────────
_step "build"
log "Building application..."
sudo -u "$SVC_USER" HOME="$INSTALL_DIR" npm run build || die "Build failed. The running process keeps serving until the next restart, but the NEW source tree and node_modules are already on disk — run: sudo exsiem-rollback $TIMESTAMP  (or fix the build error and re-run the update)"

# Rebuild the Windows agent executable for the version this update installs.
# AGENT_VERSION is part of the cache key, so an update that moves it leaves the
# previous .exe cached and unusable; building here means the first post-upgrade
# download is fast AND — the part that matters — the credential-free build that
# .exe agents pull to upgrade THEMSELVES exists for the new version. Without it
# every Windows endpoint asks for an upgrade and is correctly told there are no
# files, which reads as "remote update does not work".
# Best-effort: never fails an update.
if [[ "$_STRICT_OFFLINE" == true ]]; then
    log "Strict offline: not building the Windows agent executable here (it downloads the Node.js runtime)."
elif [[ -f "$INSTALL_DIR/tools/prepare-agent-exe.mjs" ]]; then
    log "Building the Windows agent executable for this version..."
    if ( set -o pipefail; sudo -u "$SVC_USER" HOME="$INSTALL_DIR" bash -c "cd '$INSTALL_DIR' && npm run --silent agent:exe" 2>&1 | sed 's/^/    /' ); then
        log "Windows agent executable ready"
    else
        warn "Windows agent executable not built — the Agents page builds it on the first download, but .exe agents cannot self-upgrade until it exists. To do it now: cd $INSTALL_DIR && npm run agent:exe"
    fi
fi

# msitools is what lets the server bake each agent's URL and key into its own
# copy of the MSI. install.sh puts it in the base tools, but an install created
# BEFORE it was added there does not have it — and an upgrade is exactly when
# that should be repaired. Without it the update below caches the package and
# the Agents page still hands out the PowerShell script, which reads as "the MSI
# does not work" rather than "one 200 KB package is missing".
# Best-effort: an update must never fail over it.
if [[ "$_STRICT_OFFLINE" == true ]]; then
    command -v msibuild >/dev/null 2>&1 || log "Strict offline: msitools is not installed and apt is not used offline."
elif ! command -v msibuild >/dev/null 2>&1; then
    log "Installing msitools (lets the Agents page bake per-agent Windows MSIs)..."
    if ! command -v apt-get >/dev/null 2>&1; then
        # Red Hat Enterprise Linux, Rocky Linux, AlmaLinux: msitools is in EPEL,
        # not the distribution's own repositories. Installed when a repository
        # this host already trusts has it; never a reason to stop an update.
        if command -v dnf >/dev/null 2>&1 && dnf install -y -q msitools >/dev/null 2>&1; then
            log "msitools installed"
        else
            warn "msitools is not available from this host's repositories — Windows downloads use the PowerShell installer until EPEL is enabled and: dnf install msitools"
        fi
    elif DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" install -y -qq msitools >/dev/null 2>&1 \
       || { apt-get "${APT_LOCK_WAIT[@]}" update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" install -y -qq msitools >/dev/null 2>&1; }; then
        log "msitools installed"
    else
        warn "msitools could not be installed — Windows downloads use the PowerShell installer until: apt-get install msitools"
    fi
fi

# osslsigncode signs the Windows installers once a certificate is set in
# System → Certificates. Added to the base tools after many servers were
# installed, so an upgrade repairs it the same way as msitools above.
# Best-effort: an update must never fail over it.
if [[ "$_STRICT_OFFLINE" == true ]]; then
    command -v osslsigncode >/dev/null 2>&1 || log "Strict offline: osslsigncode is not installed and apt is not used offline."
elif ! command -v osslsigncode >/dev/null 2>&1; then
    log "Installing osslsigncode (signs the Windows agent installers)..."
    if ! command -v apt-get >/dev/null 2>&1; then
        if command -v dnf >/dev/null 2>&1 && dnf install -y -q osslsigncode >/dev/null 2>&1; then
            log "osslsigncode installed"
        else
            warn "osslsigncode is not available from this host's repositories — Windows installers stay unsigned until EPEL is enabled and: dnf install osslsigncode"
        fi
    elif DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" install -y -qq osslsigncode >/dev/null 2>&1 \
       || { apt-get "${APT_LOCK_WAIT[@]}" update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK_WAIT[@]}" install -y -qq osslsigncode >/dev/null 2>&1; }; then
        log "osslsigncode installed"
    else
        warn "osslsigncode could not be installed — Windows installers stay unsigned until: apt-get install osslsigncode"
    fi
fi

# Refresh the cached Windows agent MSI: the update may have moved AGENT_VERSION,
# and the Agents page serves the package for the version in the running source.
# Best-effort — never fails an update; the page reports the state either way.
# From the PUBLIC release repository. Exit 3 (downloads switched off on this
# host — EXSIEM_RELEASE_DOWNLOADS in the environment or .env) and 4 (not
# published there yet) are skips, not failures.
if [[ -x "$INSTALL_DIR/tools/fetch-agent-msi.sh" || -f "$INSTALL_DIR/tools/fetch-agent-msi.sh" ]]; then
    _release_dl="${EXSIEM_RELEASE_DOWNLOADS:-$(sed -n 's/^EXSIEM_RELEASE_DOWNLOADS=//p' "$INSTALL_DIR/.env" 2>/dev/null | tail -1)}"
    [[ "$_STRICT_OFFLINE" == true ]] && _release_dl=off
    _msi_rc=0
    ( set -o pipefail; sudo -u "$SVC_USER" HOME="$INSTALL_DIR" EXSIEM_RELEASE_DOWNLOADS="$_release_dl" \
        bash "$INSTALL_DIR/tools/fetch-agent-msi.sh" 2>&1 | sed 's/^/    /' ) || _msi_rc=$?
    case "$_msi_rc" in
        0) log "Windows agent MSI cached" ;;
        3) log "Windows agent MSI skipped — release downloads are off on this server; the Agents page serves ExSIEMAgent.exe" ;;
        4) log "Windows agent MSI not published yet — the Agents page serves ExSIEMAgent.exe until it is" ;;
        *) warn "Windows agent MSI not cached (no internet, or no release carries this agent version yet) — Windows downloads use the PowerShell installer until: bash $INSTALL_DIR/tools/fetch-agent-msi.sh" ;;
    esac
fi

# ── Step 5: DB migration (safe — additive only, never drops columns) ───────────
_step "database migration"
log "Running database migrations (additive only — no data loss)..."
# db:migrate = extensions + drizzle-kit push + supplemental SQL migrations with a
# schema_migrations ledger (audit F-002: the raw drizzle-kit push used before
# skipped every migrations/*.sql file, so updated nodes drifted from fresh
# installs). Output is NOT silenced any more — a failed migration must be seen.
# A FAILED MIGRATION STOPS THE UPDATE HERE (INS-13). It used to warn and restart
# anyway — new code on a schema it requires and does not have. The service has
# not been restarted yet, so the release that was running keeps running; the
# receipt in the snapshot says where this stopped.
if ! sudo -u "$SVC_USER" HOME="$INSTALL_DIR" npm run db:migrate; then
    warn "DATABASE MIGRATION FAILED — the service was NOT restarted; the previous release is still the one running."
    warn "Its source and build on disk are already the new version, so do not restart it by hand. Either:"
    warn "  fix the cause, run:   cd $INSTALL_DIR && sudo -u $SVC_USER npm run db:migrate   — then restart the $SERVICE service"
    warn "  or go back:           sudo exsiem-rollback $TIMESTAMP"
    die "Update stopped at the database migration (receipt: $_RECEIPT)."
fi

# The stand-in mock AI an earlier installer set up answers investigations with
# canned text. Remove it before the service comes back, and stop .env naming it.
if exsiem_retire_mock_ai "$INSTALL_DIR/.env"; then
    warn "Removed the stand-in mock AI server an earlier install set up (it answered with canned text)."
    log "A local Ollama is found on its own; otherwise add an API key to $INSTALL_DIR/.env or a model under Settings → AI Models."
fi

# ── Step 6: Restart service ───────────────────────────────────────────────────
_step "service restart"
log "Restarting ExSIEM service..."
# Detect systemd via /run/systemd/system (the canonical check) — same as
# install.sh's _has_systemd. 'systemctl is-system-running' previously used
# returns non-zero on 'degraded' state (a single failed unrelated unit),
# which made the update fall back to /etc/init.d on perfectly functional
# systemd hosts. The directory check is reliable across all states.
# SELinux hosts (Red Hat Enterprise Linux, Rocky Linux, AlmaLinux): a file
# staged elsewhere and moved into place keeps the label of where it was made,
# and systemd may not read the .env through a temporary file's label. Give the
# install tree the labels its location calls for before the service starts.
if command -v restorecon >/dev/null 2>&1; then
    restorecon -R "$INSTALL_DIR" 2>/dev/null || true
fi

_HAS_SYSTEMD=false
_OLD_MAIN_PID=""
if command -v systemctl &>/dev/null && [[ -d /run/systemd/system ]]; then
    _HAS_SYSTEMD=true
    # The pid we are about to replace. Step 7 waits for a DIFFERENT one, which
    # is how it tells the new process from the old one still draining.
    _OLD_MAIN_PID="$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null || true)"
    systemctl restart "$SERVICE"
    sleep 8
    systemctl is-active --quiet "$SERVICE" && \
        log "Service restarted successfully" || \
        die "Service failed to start after update. Roll back: sudo exsiem-rollback $TIMESTAMP"
else
    # Non-systemd (Docker, etc.)
    /etc/init.d/exsiem restart 2>/dev/null || \
        warn "Could not restart service automatically — restart manually"
fi

# ── Step 7: Health check ──────────────────────────────────────────────────────
# WAIT FOR THE NEW PROCESS, not for a fixed number of seconds.
#
# This used to `sleep 3` and read /api/health once, and during a systemd restart
# the OLD process can still be draining and answering — so the summary printed
# the version the operator had just upgraded AWAY from, which reads as "the
# update did nothing". The fix polled until the SERVED version matched the
# VERSION on disk.
#
# That fix is now dead code, and was, silently. F-013 removed `version` from the
# public /api/health body on purpose: the endpoint is unauthenticated, so an
# exact version is recon detail (see server/routes/health.ts — the number moved
# to the admin-gated /api/health/detailed, which this script has no session
# for). The body is now {status, timestamp} and nothing else, so the poll waited
# out its entire 120-second deadline on a condition that could never be true and
# printed:
#
#   ║   Version: ?                                     ║
#
# An update whose last word is "?" is an update telling you it does not know
# what it did.
#
# Ask the question that is actually answerable. "Is the process answering the
# one we just started, or the old one draining?" is a question systemd can
# settle exactly — MainPID — and it does not require the server to disclose
# anything. The version is then reported from the VERSION file as what was
# INSTALLED, labelled as such, because that is the honest claim: we verified the
# new process is up and healthy, not what number it reports about itself.
_step "health check"
log "Verifying health..."
TARGET_VERSION="$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION" 2>/dev/null || echo "")"
if [[ -z "$TARGET_VERSION" ]]; then
    warn "Could not read $INSTALL_DIR/VERSION — the update cannot say which version it installed."
    warn "That file is part of the source tree; a missing one means the sync did not bring it."
fi
STATUS="unknown"
_new_pid=""
_pid_confirmed=false
_health_deadline=$(( $(date +%s) + 120 ))
while :; do
    mapfile -t _tls_args < <(_curl_tls)
    HEALTH=$(curl -sf --max-time 5 "${_tls_args[@]}" "$(_health_url)" 2>/dev/null || echo '{"status":"unknown"}')
    STATUS=$(echo "$HEALTH" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status','?'))" 2>/dev/null || echo "unknown")
    if [[ "$_HAS_SYSTEMD" == true ]]; then
        _new_pid="$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null || true)"
        # A different, non-zero MainPID is the new process, positively.
        if [[ -n "$_new_pid" && "$_new_pid" != "0" && "$_new_pid" != "$_OLD_MAIN_PID" ]]; then
            _pid_confirmed=true
        fi
    fi
    if [[ "$STATUS" == "healthy" ]] && { [[ "$_HAS_SYSTEMD" != true ]] || [[ "$_pid_confirmed" == true ]]; }; then
        break
    fi
    [[ $(date +%s) -ge $_health_deadline ]] && break
    sleep 3
done
# SUCCESS MEANS THE NEW PROCESS IS UP AND HEALTHY (INS-14). A healthy answer from
# the process that was running BEFORE the update is not a successful update.
_update_ok=false
if [[ "$STATUS" == "healthy" ]] && { [[ "$_HAS_SYSTEMD" != true ]] || [[ "$_pid_confirmed" == true ]]; }; then
    _update_ok=true
fi
if [[ "$STATUS" == "healthy" && "$_HAS_SYSTEMD" == true && "$_pid_confirmed" != true ]]; then
    warn "The service is healthy, but it is still the process that was running before the update"
    warn "(MainPID ${_OLD_MAIN_PID:-unknown} did not change). The new code is NOT confirmed live."
    warn "Check: systemctl status $SERVICE"
fi

if [[ "$_update_ok" == true ]]; then
    printf 'SUCCEEDED %s\n' "$(date -Is)" > "$_RECEIPT"
    echo ""
    echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}${BOLD}║   ExSIEM updated successfully!                   ║${NC}"
    # What was INSTALLED, said as that. The served version is no longer
    # observable from here (see Step 7), so claiming it would be an invention;
    # printing "?" was the other failure — say the number and what it means.
    # Just "unknown" when the file could not be read — the warning printed in
    # Step 7 says why, and a longer string here overflows the box border.
    _ver_line="${TARGET_VERSION:-unknown}"
    [[ "$_HAS_SYSTEMD" == true && "$_pid_confirmed" == true ]] && _ver_line="${_ver_line} (new process live)"
    echo -e "${GREEN}${BOLD}║   Version: ${_ver_line}$(printf '%*s' $(( 38 - ${#_ver_line} < 0 ? 0 : 38 - ${#_ver_line} )) '')║${NC}"
    echo -e "${GREEN}${BOLD}║   All configurations preserved.                  ║${NC}"
    echo -e "${GREEN}${BOLD}║   Rollback point: ${TIMESTAMP}     ║${NC}"
    echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════════╝${NC}"
    echo ""
    _step_summary
    # Post-update self-verification. Same auto-fix pass install.sh runs at
    # the end of a fresh install — catches the case where a new commit
    # added a column / extension / dir and the operator didn't rerun
    # install.sh (just exsiem-update). --fix handles the safe gaps; any
    # remaining failures are surfaced for follow-up.
    if [[ -f "$_TRUSTED_DIR/validate-install.sh" ]]; then
        # The root-owned copy staged from the trusted source before the chown
        # (INS-10) — never the service-writable $INSTALL_DIR/tools path.
        log "Running install validator..."
        VLOG="$BACKUP_DIR/validate.log"
        _vurl="$(_health_url)"; _vurl="${_vurl%/api/health}"
        if EXSIEM_URL="$_vurl" EXSIEM_INSTALL_DIR="$INSTALL_DIR" \
           bash "$_TRUSTED_DIR/validate-install.sh" --fix > "$VLOG" 2>&1; then
            PASSED=$(grep -c "✓" "$VLOG" 2>/dev/null || true)
            [[ "$PASSED" =~ ^[0-9]+$ ]] || PASSED=0
            log "Validator: $PASSED checks passed"
        else
            FAILED=$(grep -c "❌" "$VLOG" 2>/dev/null || true)
            [[ "$FAILED" =~ ^[0-9]+$ ]] || FAILED=0
            warn "Validator: $FAILED check(s) failed — see $VLOG"
        fi
    fi
    # ── Adopt the NEW update helpers ───────────────────────────────────────
    # THIS SCRIPT NEVER UPDATED ITSELF. exsiem-update is generated by install.sh
    # at install time and then frozen, so every later improvement to the update
    # path — installing msitools, building the Windows agent executable — was
    # dead code on every server that had already been installed. The operator
    # ran `sudo exsiem-update`, got the new application, and none of the new
    # update steps, with nothing on screen to say so. That is the same shape as
    # the packaging failures this release spent its time on: the fix shipped,
    # the machine never ran it.
    #
    # So regenerate the helpers from the source just pulled, using the values
    # baked into THIS script rather than re-deriving them. install.sh is safe to
    # source (it only runs main when executed directly), and create_update_script
    # writes through a temp file and renames, so replacing this running script is
    # safe — bash keeps reading the inode it already opened.
    #
    # Best-effort, and last: a failure here must never fail an update that has
    # already succeeded. The next run simply uses the old helper again.
    if [[ -f "$_TRUSTED_DIR/install.sh" ]]; then
        # Sourced from the root-owned copy of the trusted source (INS-10).
        if EXSIEM_INSTALL_DIR="$INSTALL_DIR" EXSIEM_PORT="$APP_PORT" \
           EXSIEM_SERVICE_USER="$SVC_USER" EXSIEM_UPDATE_STATE_DIR="$BACKUP_ROOT" \
           bash -c 'set -euo pipefail; source "$1"; create_update_script' _ "$_TRUSTED_DIR/install.sh" >/dev/null 2>&1; then
            log "Update helpers refreshed from the new source"
        else
            warn "Could not refresh exsiem-update/exsiem-rollback from the new source — this update applied, but new UPDATE steps will not run until you re-run install.sh"
        fi
    fi

    # Clean old backups (keep last 5)
    ls -dt "${BACKUP_ROOT}"/pre-update-* 2>/dev/null | tail -n +6 | xargs rm -rf 2>/dev/null || true
else
    printf 'FAILED %s\nhealth=%s new_process_confirmed=%s\n' "$(date -Is)" "$STATUS" "$_pid_confirmed" > "$_RECEIPT"
    warn "Health check returned: $STATUS — check logs: journalctl -u exsiem -n 50"
    warn "To roll back: sudo exsiem-rollback $TIMESTAMP"
    # Non-zero, so the Update button's unit, automation and the operator's
    # shell all see a failed update as failed (INS-14).
    exit 1
fi
UPDATEEOF

    # ── Rollback script ────────────────────────────────────────────────────
    local _rb="${HELPER_BIN_DIR}/.exsiem-rollback.$$"
    cat > "$_rb" <<EOF
#!/bin/bash
# ExSIEM Rollback — restores a previous version without touching DB data
set -euo pipefail
SVC_USER="${SERVICE_USER}"
INSTALL_DIR="\${EXSIEM_INSTALL_DIR:-${INSTALL_DIR}}"
# Root-only snapshot dir — see the note in exsiem-update.
BACKUP_ROOT="${UPDATE_STATE_DIR}"
SERVICE="exsiem"
APP_PORT="${APP_PORT}"
# Baked in for the same reason — ROLLBACKEOF below is single-quoted.
GITHUB_REPO="${GITHUB_REPO}"
SYNC_EXCLUDES_BAKED=(${SYNC_EXCLUDES[*]@Q})
EOF
    cat >> "$_rb" <<'ROLLBACKEOF'
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BOLD='\033[1m'; NC='\033[0m'

die() { echo -e "${RED}[FAIL]${NC}  $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] && { echo "Run as root: sudo exsiem-rollback <timestamp>"; exit 1; }

# Refuse to restore FROM a snapshot root that is not root-owned and root-only —
# restoring .env and a git commit out of a directory an unprivileged account can
# write is a root-code-execution primitive, not a recovery step.
_assert_root_only_dir() {
    local d="$1"
    [[ -L "$d" ]] && die "$d is a symlink — refusing to restore from it"
    [[ -d "$d" ]] || die "Snapshot root not found: $d"
    local owner perms
    owner=$(stat -c '%u' "$d" 2>/dev/null || echo 1)
    perms=$(stat -c '%a' "$d" 2>/dev/null || echo 777)
    [[ "$owner" == "0" ]] || die "$d is not owned by root (uid $owner) — refusing to restore from it"
    [[ "${perms: -2}" == "00" ]] || die "$d is group/other-accessible (mode $perms) — run: chown root:root '$d' && chmod 700 '$d'"
}

# Never write THROUGH an existing destination symlink: INSTALL_DIR is owned by
# the service user, so $INSTALL_DIR/.env can be a symlink to any root-owned file
# and GNU cp would follow it, preserving the target's mode.
_safe_restore() {
    local src="$1" dst="$2" tmp
    [[ -e "$src" ]] || return 0
    # DELETE-THEN-COPY LEAVES A WINDOW WITH NO FILE AT ALL.
    #
    # `rm -f "$dst"` then `cp` is two steps, and an operator who interrupts
    # between them is left with no .env — which is not a degraded install, it is
    # a server that cannot start, with no DATABASE_URL and no SESSION_SECRET.
    # That happened: a rollback was Ctrl-C'd and the .env was simply gone, and
    # the only sign was "`.env not found. Continuing without it.`" buried in a
    # later build's output.
    #
    # Stage beside the destination and rename over it instead. rename(2) is
    # atomic: the file is either the old one or the new one, never absent.
    #
    # The symlink property the original had is kept. The concern is that
    # INSTALL_DIR is owned by the service user, so $dst — and the staging name —
    # can be a symlink to any root-owned file, and plain `cp` would follow it and
    # write through. `rm -f` on the staging name plus --remove-destination stops
    # that on the way in, and `mv` replaces the destination ENTRY rather than
    # following it on the way out.
    tmp="${dst}.restoring-$$"
    rm -f -- "$tmp"
    cp --no-dereference --remove-destination -- "$src" "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -f -- "$tmp" "$dst" || { rm -f -- "$tmp"; return 1; }
}

_assert_root_only_dir "$BACKUP_ROOT"

# THE SAME LOCK exsiem-update holds (INS-16): a rollback rewrites the same tree,
# reinstalls the same node_modules and restarts the same service, so it must
# never overlap an update — or another rollback.
exec 9>"$BACKUP_ROOT/.update.lock" || die "Cannot open the lifecycle lock at $BACKUP_ROOT/.update.lock"
flock -n 9 || die "An exsiem-update or exsiem-rollback is already running — wait for it to finish."

_env_get() {
    local v
    v=$(grep -E "^$1=" "$INSTALL_DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-)
    v="${v%\"}"; v="${v#\"}"; printf '%s' "$v"
}
_STRICT_OFFLINE=false
[[ "$(_env_get EXSIEM_NETWORK_OFFLINE)" == "true" ]] && _STRICT_OFFLINE=true
if [[ "${1:-}" == "--offline" ]]; then _STRICT_OFFLINE=true; shift; fi

TIMESTAMP="${1:-$(cat "$BACKUP_ROOT/last-update-timestamp" 2>/dev/null)}"
[[ -z "$TIMESTAMP" ]] && { echo "Usage: sudo exsiem-rollback <timestamp>"; ls "$BACKUP_ROOT/" 2>/dev/null; exit 1; }

# The timestamp is a positional argument and is pasted straight into a path, so
# it must match the exact shape exsiem-update mints (date +%Y%m%d_%H%M%S) and
# nothing else. Unvalidated, "../../etc" walked BACKUP_DIR anywhere on the disk.
[[ "$TIMESTAMP" =~ ^[0-9]{8}_[0-9]{6}$ ]] || die "Invalid timestamp '$TIMESTAMP' (expected YYYYMMDD_HHMMSS)"

BACKUP_DIR="${BACKUP_ROOT}/pre-update-${TIMESTAMP}"
[[ -L "$BACKUP_DIR" ]] && die "Snapshot $BACKUP_DIR is a symlink — refusing to restore from it"
if [[ ! -d "$BACKUP_DIR" ]]; then
    echo -e "${RED}Backup not found: $BACKUP_DIR${NC}"
    # Snapshots taken before the move to a root-only state dir live under the
    # service-user-writable "${INSTALL_DIR}-backups". Point at them, but do NOT
    # restore from there: an unprivileged account can write that directory, and
    # restoring .env + a git commit out of it is root code execution.
    _legacy="${INSTALL_DIR%/}-backups"
    if [[ -d "$_legacy" ]] && compgen -G "$_legacy/pre-update-*" >/dev/null 2>&1; then
        echo -e "${YELLOW}Snapshots from before this version exist in $_legacy, but that directory is writable by the service user, so restoring from it is not safe and is refused.${NC}"
        echo -e "${YELLOW}If you trust them, an administrator can move one in by hand:${NC}"
        echo "    sudo cp -a '$_legacy/pre-update-$TIMESTAMP' '$BACKUP_ROOT/' && sudo chown -R root:root '$BACKUP_DIR'"
    fi
    exit 1
fi

echo -e "${BOLD}Rolling back to $TIMESTAMP...${NC}"

# Stop service. Try systemd first, fall back to init.d so this works on
# containers / non-systemd hosts (same fallback chain install.sh uses).
_stop_service() {
    if command -v systemctl &>/dev/null && [[ -d /run/systemd/system ]]; then
        systemctl stop "$SERVICE" 2>/dev/null && return 0
    fi
    [[ -x /etc/init.d/exsiem ]] && /etc/init.d/exsiem stop 2>/dev/null
    return 0
}
_start_service() {
    if command -v systemctl &>/dev/null && [[ -d /run/systemd/system ]]; then
        systemctl start "$SERVICE" 2>/dev/null && return 0
    fi
    [[ -x /etc/init.d/exsiem ]] && /etc/init.d/exsiem start 2>/dev/null
    return 0
}
_stop_service

cd "$INSTALL_DIR"

# Restore the code of the release we left (INS-12).
#
# exsiem-update archived the whole deployable tree (release.tar.gz) before it
# changed anything. It is verified against its checksum, unpacked into a
# root-owned staging directory and synced over $INSTALL_DIR with the same
# exclusions the update used — no network. Only a snapshot from an older helper,
# which has no archive, falls back to re-fetching the recorded commit (never
# offline). With neither, the rollback STOPS: rebuilding the tree that is there
# now and calling it the previous version is what it used to do.
_rb_excludes=("${SYNC_EXCLUDES_BAKED[@]}")
_rb_stage_root="$BACKUP_ROOT/rollback-staging"
rm -rf "$_rb_stage_root" 2>/dev/null
mkdir -p "$_rb_stage_root" || die "Could not create $_rb_stage_root"
chown root:root "$_rb_stage_root" 2>/dev/null || true
chmod 700 "$_rb_stage_root"
_rb_stage="$_rb_stage_root/repo"
_rb_have_tree=false
if [[ -f "$BACKUP_DIR/release.tar.gz" ]]; then
    _want="$(tr -dc '0-9a-f' < "$BACKUP_DIR/release.sha256" 2>/dev/null)"
    _got="$(sha256sum "$BACKUP_DIR/release.tar.gz" | cut -d' ' -f1)"
    [[ -n "$_want" && "$_want" == "$_got" ]] || die "The release archive in $BACKUP_DIR does not match its checksum — refusing to restore from it."
    mkdir -p "$_rb_stage"
    tar -C "$_rb_stage" --no-same-owner -xzf "$BACKUP_DIR/release.tar.gz" || die "Could not unpack $BACKUP_DIR/release.tar.gz"
    _rb_have_tree=true
else
    COMMIT=$(cat "$BACKUP_DIR/git-commit.txt" 2>/dev/null | tr -dc '0-9a-f')
    if [[ -n "$COMMIT" && "$_STRICT_OFFLINE" != true ]]; then
        # EXSIEM-106-001: root clones into a directory it owns, hooks off; the
        # service user's .git is never handed to a git command.
        _rb_git=(git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c credential.helper= -c protocol.ext.allow=never)
        if "${_rb_git[@]}" clone --no-checkout "$GITHUB_REPO" "$_rb_stage" 2>/dev/null \
           && "${_rb_git[@]}" -C "$_rb_stage" checkout --detach "$COMMIT" 2>/dev/null; then
            _rb_have_tree=true
        fi
    fi
fi
if [[ "$_rb_have_tree" != true || ! -f "$_rb_stage/package.json" || ! -d "$_rb_stage/server" ]]; then
    rm -rf "$_rb_stage_root" 2>/dev/null || true
    _start_service
    die "This snapshot has no copy of the previous release (no release.tar.gz${COMMIT:+, and commit $COMMIT could not be fetched}). Nothing was changed; the service was started again on the current code."
fi
if command -v rsync >/dev/null 2>&1; then
    _rbx=(); for _e in "${_rb_excludes[@]}"; do _rbx+=(--exclude="$_e"); done
    rsync -a --checksum --delete "${_rbx[@]}" "$_rb_stage/" "$INSTALL_DIR/" \
        || die "Could not restore the previous release into $INSTALL_DIR"
else
    _rbt=(); for _e in "${_rb_excludes[@]}"; do _rbt+=(--exclude="./$_e"); done
    { ( cd "$_rb_stage" && tar "${_rbt[@]}" -cf - . ) | ( cd "$INSTALL_DIR" && tar -xf - ); } \
        || die "Could not restore the previous release into $INSTALL_DIR"
fi
rm -rf "$_rb_stage_root" 2>/dev/null || true
# VERSION and scripts/ came with the tree; the copies taken separately are the
# fallback for an archive that somehow lacked them.
[[ -f "$INSTALL_DIR/VERSION" ]] || _safe_restore "$BACKUP_DIR/VERSION" "$INSTALL_DIR/VERSION"
chown -R "$SVC_USER":"$SVC_USER" "$INSTALL_DIR" 2>/dev/null || true

# Restore .env (symlink-safe — see _safe_restore)
_safe_restore "$BACKUP_DIR/.env" "$INSTALL_DIR/.env"

# Rebuild from old code. Same NODE_EXTRA_CA_CERTS dance as install.sh /
# exsiem-update so TLS-intercepting proxies don't break the rebuild.
_node_extra_ca=""
[[ -f /etc/ssl/certs/ca-certificates.crt ]] && _node_extra_ca="/etc/ssl/certs/ca-certificates.crt"
[[ -z "$_node_extra_ca" && -f /etc/pki/tls/certs/ca-bundle.crt ]] && _node_extra_ca="/etc/pki/tls/certs/ca-bundle.crt"
# Both npm attempts used to run 2>/dev/null, so a rollback whose dependency
# install failed reported only "Build failed" — the actual cause (a browser
# download, a proxy, a full disk) was discarded, on the command an operator
# reaches for when everything else has already gone wrong. Keep the evidence,
# and skip the browser download for the same reason the update does.
_roll_npm_log="$BACKUP_DIR/npm-rollback.log"
echo "Reinstalling dependencies (log: $_roll_npm_log)..."
_npm_net=(--prefer-offline); [[ "$_STRICT_OFFLINE" == true ]] && _npm_net=(--offline)
if ! sudo -u "$SVC_USER" HOME="$INSTALL_DIR" NODE_EXTRA_CA_CERTS="$_node_extra_ca" \
        PUPPETEER_SKIP_DOWNLOAD=1 npm ci "${_npm_net[@]}" >>"$_roll_npm_log" 2>&1; then
    if [[ "$_STRICT_OFFLINE" == true ]]; then
        echo -e "${YELLOW}npm ci --offline failed during rollback (strict offline: no registry fallback)${NC}"
    else
        echo -e "${YELLOW}npm ci failed during rollback — retrying with npm install${NC}"
        sudo -u "$SVC_USER" HOME="$INSTALL_DIR" NODE_EXTRA_CA_CERTS="$_node_extra_ca" \
            PUPPETEER_SKIP_DOWNLOAD=1 npm install >>"$_roll_npm_log" 2>&1 || \
            echo -e "${YELLOW}npm install also failed — see $_roll_npm_log${NC}"
    fi
fi
if [[ ! -x "$INSTALL_DIR/node_modules/.bin/vite" && ! -f "$INSTALL_DIR/node_modules/vite/bin/vite.js" ]]; then
    echo -e "${RED}Dependencies are incomplete — vite is missing, so the build cannot run.${NC}"
    echo "Last 20 lines of $_roll_npm_log:"
    tail -n 20 "$_roll_npm_log" 2>/dev/null | sed 's/^/    /'
    echo "Fix the cause above, then re-run: sudo exsiem-rollback $TIMESTAMP"
    exit 1
fi
if ! sudo -u "$SVC_USER" HOME="$INSTALL_DIR" npm run build >>"$_roll_npm_log" 2>&1; then
    echo -e "${RED}Build failed during rollback — service NOT restarted.${NC}"
    echo "Last 20 lines of $_roll_npm_log:"
    tail -n 20 "$_roll_npm_log" 2>/dev/null | sed 's/^/    /'
    echo "Inspect: $INSTALL_DIR and re-run sudo exsiem-rollback $TIMESTAMP"
    exit 1
fi

_start_service
sleep 5
# Verify the rolled-back service is healthy on its configured port.
_rb_scheme=http; _rb_tls=()
if [[ -n "$(_env_get EXSIEM_CLUSTER_TLS_CERT)" ]]; then
    _rb_scheme=https; _ca="$(_env_get EXSIEM_CLUSTER_CA)"; [[ -f "$_ca" ]] && _rb_tls=(--cacert "$_ca")
fi
_rb_ok=false
for _i in $(seq 1 24); do
    if curl -sf --max-time 10 "${_rb_tls[@]}" "${_rb_scheme}://127.0.0.1:${APP_PORT}/api/health" >/dev/null 2>&1; then _rb_ok=true; break; fi
    sleep 5
done
if [[ "$_rb_ok" == true ]]; then
    echo -e "${GREEN}Rollback complete. Previous version restored and serving on port ${APP_PORT}.${NC}"
else
    echo -e "${YELLOW}Rollback applied but the service is not responding on port ${APP_PORT}.${NC}"
    echo "Check: journalctl -u $SERVICE -n 50  or  /var/log/exsiem/exsiem.log"
    echo "Note: DB data was NOT changed."
    exit 1
fi
echo "Note: DB data was NOT changed — all customer data is intact."
ROLLBACKEOF

    # Atomic install: chmod the staged file, then rename over the target. A
    # running exsiem-update keeps reading the OLD inode, so it can replace
    # itself mid-run without the shell reading half of one script and half of
    # another. `cat >` onto the live path could not do that safely.
    chmod 0755 "$_upd" "$_rb"
    mkdir -p "$HELPER_BIN_DIR"
    mv -f "$_upd" "${HELPER_BIN_DIR}/exsiem-update"
    mv -f "$_rb"  "${HELPER_BIN_DIR}/exsiem-rollback"
    # Generated here so exsiem-update, which re-runs this function from the new
    # source, refreshes exsiem-recovery with the other two — and so a server
    # installed before exsiem-reset-password existed gets it on its next update.
    create_recovery_script
    create_reset_password_command
    # The /usr/bin links RHEL's sudo needs, for a helper an update just added too
    # (the update's refresh calls this function, not the installer's main).
    _rhel_link_helpers_for_sudo
    print_success "Update, rollback, recovery and password-reset commands created"
}

# ── exsiem-reset-password: back into a locked-out local account ────────────────
# For an operator who can reach the sign-in page but cannot sign in, with no
# passkey and no other admin to reset the password from Users. The work is in
# server/resetPasswordCli.ts, built into dist/exsiem-reset-password.js; this is
# the root-only command in front of it. Root, because the install's .env (and
# with it DATABASE_URL) is readable by root and the service user only.
create_reset_password_command() {
    mkdir -p "$HELPER_BIN_DIR"
    local _rp="${HELPER_BIN_DIR}/.exsiem-reset-password.$$"
    cat > "$_rp" <<RESETEOF
#!/bin/bash
# ExSIEM — reset one local account's password: 'exsiem-reset-password --help', DEPLOYMENT.md.
# Written by install.sh (create_reset_password_command); exsiem-update keeps it current.
set -euo pipefail
if [[ \$EUID -ne 0 ]]; then echo "Run as root: sudo exsiem-reset-password <email>" >&2; exit 1; fi
INSTALL_DIR="${INSTALL_DIR}"
CLI="\$INSTALL_DIR/dist/exsiem-reset-password.js"
if [[ ! -f "\$CLI" ]]; then
    echo "\$CLI is missing: this server's build predates the command. Update first (no sign-in needed): sudo exsiem-update" >&2
    exit 1
fi
NODE=""
for _c in "\$(command -v node 2>/dev/null || true)" /opt/node22/bin/node /usr/local/bin/node /usr/bin/node; do
    if [[ -n "\$_c" && -x "\$_c" ]]; then NODE="\$_c"; break; fi
done
[[ -n "\$NODE" ]] || { echo "Node.js was not found; it is the runtime ExSIEM itself runs on." >&2; exit 1; }
cd "\$INSTALL_DIR"
EXSIEM_INSTALL_DIR="\$INSTALL_DIR" exec "\$NODE" "\$CLI" "\$@"
RESETEOF
    chmod 0755 "$_rp"
    mv -f "$_rp" "${HELPER_BIN_DIR}/exsiem-reset-password"
}

# ── exsiem-recovery: whole-deployment backup and restore (OPS-20) ──────────────
# The in-app backups are tenant exports and the nightly backup.sh is a plaintext
# pg_dump + .env tarball. Neither restores a DEPLOYMENT: the audit checkpoints and
# the key that verifies them, the tenant hierarchy, the cold archive and the keys
# that decrypt it. exsiem-recovery captures all of it in one archive encrypted
# under an operator secret, with a manifest of checksums and row counts, and
# restores it only after checking everything — into a staging database it
# verifies (row counts, the audit chain, every local cold object) before swapping
# it in. uninstall.sh removes the helper and the <db>_dr_* databases a restore
# leaves; archives live in ${INSTALL_DIR}-backup and follow --keep-backups.
# Exercised end to end by tests/deployment-recovery-roundtrip.test.sh.
create_recovery_script() {
    local _rec="${HELPER_BIN_DIR}/.exsiem-recovery.$$"
    cat > "$_rec" <<EOF
#!/bin/bash
# ExSIEM whole-deployment recovery — see 'exsiem-recovery --help' and DEPLOYMENT.md.
set -euo pipefail
SVC_USER="${SERVICE_USER}"
INSTALL_DIR="\${EXSIEM_INSTALL_DIR:-${INSTALL_DIR}}"
SERVICE="exsiem"
APP_PORT="${APP_PORT}"
# Archives and the files a restore replaces go to the root-only nightly-backup
# directory (setup_backup) unless --out says otherwise.
RECOVERY_DIR_DEFAULT="\${INSTALL_DIR%/}-backup"
EOF
    cat >> "$_rec" <<'RECOVERYEOF'
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[RECOVERY]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC}  $*" >&2; }
# die [code] message. Exit codes are part of the interface (DEPLOYMENT.md):
#   1 usage or environment   3 archive rejected — nothing was touched
#   4 refused: a live install and no --overwrite-live — nothing was touched
#   5 the restored copy failed verification — the live install was not touched
#   6 restored, but verification of the restored deployment failed
#   7 restored and verified, but the service did not come back healthy
die() { local rc=1; [[ "${1:-}" =~ ^[0-9]+$ ]] && { rc=$1; shift; }; echo -e "${RED}[FAIL]${NC}  $*" >&2; exit "$rc"; }

FORMAT="exsiem-deployment-recovery/1"
WORK=""
# An unexpected failure names the line and command instead of exiting silently.
set -E
PRE_DIR=""
_on_err() {
    echo -e "${RED}[FAIL]${NC}  exsiem-recovery stopped at line $1: $2" >&2
    [[ -z "$PRE_DIR" ]] || echo -e "${RED}[FAIL]${NC}  the restore had begun replacing the live install — what it replaced is in $PRE_DIR (previous-database names the old database)" >&2
}
trap '_on_err "$LINENO" "$BASH_COMMAND"' ERR
usage() {
    cat <<'USAGE'
exsiem-recovery — capture or restore a WHOLE ExSIEM deployment

  sudo exsiem-recovery backup  [--out DIR] [--offline] SECRET
  sudo exsiem-recovery verify  ARCHIVE [--drill] SECRET
  sudo exsiem-recovery restore ARCHIVE [--overwrite-live] [--no-start]
                               [--allow-version-mismatch] SECRET

  SECRET is one of
    --passphrase-file FILE   first line of FILE (at least 12 characters)
    --key-file FILE          any file of at least 32 bytes (openssl rand -out FILE 64)
  or, at a terminal, a prompted passphrase. Never on the command line.

An archive holds the PostgreSQL database (every table: audit checkpoints, the
tenant hierarchy, configuration, log rows), the cold-storage directory, .env
(FIELD_ENCRYPTION_KEY, SESSION_SECRET, the cold keyring and its retired keys),
the cold master key file, /etc/exsiem (TLS), the cluster PKI and uploads —
encrypted (gpg, AES-256) under SECRET, with a manifest of checksums and row
counts. Keep SECRET and a copy of the archive OFF this host.

verify   decrypts and checks the manifest; --drill also restores into a scratch
         database and directory, verifies them, and removes them again.
restore  checks everything before it touches anything, restores into a staging
         database, verifies it (row counts, the audit chain, every local cold
         object), and only then swaps it in. Refuses an install that holds data
         unless --overwrite-live is given; the replaced database is kept as
         <db>_dr_previous_<timestamp> and the replaced files under
         <backup dir>/pre-recovery-<timestamp>.
USAGE
}

_env_file_get() {  # $1 = .env file, $2 = key → value (last wins, quotes stripped)
    local v
    v=$(grep -E "^$2=" "$1" 2>/dev/null | tail -1 | cut -d= -f2-) || true
    v="${v%\"}"; v="${v#\"}"; printf '%s' "$v"
}
_pgurl() {  # sets U_USER U_PASS U_HOST U_PORT U_DB from a postgres URL
    local u="${1#postgresql://}" auth rest hp
    u="${u#postgres://}"; U_USER=""; U_PASS=""; U_HOST=""; U_PORT=""; U_DB=""
    if [[ "$u" == *@* ]]; then auth="${u%@*}"; rest="${u##*@}"; else auth=""; rest="$u"; fi
    if [[ "$auth" == *:* ]]; then U_USER="${auth%%:*}"; U_PASS="${auth#*:}"; else U_USER="$auth"; fi
    hp="${rest%%/*}"; [[ "$rest" == */* ]] && U_DB="${rest#*/}"; U_DB="${U_DB%%\?*}"
    if [[ "$hp" == *:* ]]; then U_HOST="${hp%:*}"; U_PORT="${hp##*:}"; else U_HOST="$hp"; fi
    local d; d="${U_PASS//\\/\\\\}"; U_PASS="$(printf '%b' "${d//%/\\x}")"
}
_url_with_db() {  # $1 = url, $2 = database name → the same url naming that database
    local base="${1%%\?*}" q=""
    [[ "$1" == *\?* ]] && q="?${1#*\?}"
    printf '%s/%s%s' "${base%/*}" "$2" "$q"
}
DBH=""; DBP=""; DBU=""; DBW=""; DBN=""
_set_db() { _pgurl "$1"; DBH="${U_HOST:-localhost}"; DBP="${U_PORT:-5432}"; DBU="$U_USER"; DBW="$U_PASS"; DBN="$U_DB"; }
# psql/pg_dump/pg_restore as the application role. The password reaches them
# through the environment, never argv.
_as_app() { PGHOST="$DBH" PGPORT="$DBP" PGUSER="$DBU" PGPASSWORD="$DBW" PGCONNECT_TIMEOUT=15 "$@"; }
_psql() { local db="$1"; shift; _as_app psql -X -q -A -t --no-password -v ON_ERROR_STOP=1 -d "$db" "$@"; }
_is_local_db() { case "$DBH" in localhost|127.0.0.1|::1|/*) return 0 ;; esac; return 1; }
# Database-level statements (CREATE/ALTER/DROP DATABASE): the application role
# first (it needs CREATEDB), then — for a database on this host — postgres.
_psql_admin() {
    _psql postgres -c "$1" 2>/dev/null && return 0
    if _is_local_db && id postgres >/dev/null 2>&1; then
        sudo -u postgres psql -X -q -A -t -v ON_ERROR_STOP=1 -p "$DBP" -d postgres -c "$1" && return 0
    fi
    return 1
}
_sql_ident() { printf '"%s"' "${1//\"/\"\"}"; }
_sql_lit()   { printf "'%s'" "${1//\'/\'\'}"; }
_db_exists() { [[ "$(_psql postgres -c "SELECT 1 FROM pg_database WHERE datname = $(_sql_lit "$1")" 2>/dev/null)" == 1 ]]; }
# ── Names for the databases a restore makes beside the live one ────────────
# PostgreSQL silently truncates an identifier to 63 bytes. The staging database
# used to be named "<live>_dr_staging_<ts>" whatever the live name's length —
# and the installer accepts a 63-character name. For such a name the staging
# identifier truncated to the LIVE name: CREATE failed ("already exists"), the
# exit trap ran its cleanup, and the cleanup terminated the live database's
# connections and dropped it. So:
#   - _dr_base keeps "<base><suffix>" inside 63 bytes (a long name is shortened
#     to 26 characters and 8 of its SHA-256, so two long names stay distinct);
#   - a name is refused unless it is short enough, is not the live name, and
#     does not exist yet (_dr_name_is_safe);
#   - the cleanup drops only a database THIS run created, recognised by the OID
#     recorded after a successful CREATE (_drop_staging_db) — never by name alone.
DR_SUFFIX_MAX=28    # "_dr_previous_YYYYMMDD_HHMMSS"
_dr_base() {
    if (( ${#DBN} + DR_SUFFIX_MAX <= 63 )); then printf '%s' "$DBN"
    else printf '%s_%s' "${DBN:0:26}" "$(printf '%s' "$DBN" | sha256sum | cut -c1-8)"; fi
}
_dr_name_is_safe() {  # $1 = a database name this run is about to create
    local n="$1"
    [[ -n "$n" && ${#n} -le 63 && "$n" =~ ^[a-z_][a-z0-9_]*$ ]] || return 1
    [[ "$n" != "$DBN" && "${n:0:63}" != "${DBN:0:63}" ]] || return 1
    ! _db_exists "$n"
}
_db_oid() { _psql postgres -c "SELECT oid FROM pg_database WHERE datname = $(_sql_lit "$1")" 2>/dev/null; }
# Drop the staging database this run created — and only that. $1 = name, $2 = the
# OID recorded when it was created. Anything else (no OID, the live name, a
# database of that name with another OID) is left alone.
_drop_staging_db() {
    local n="$1" oid="$2"
    [[ -n "$n" && -n "$oid" && "$n" != "$DBN" ]] || return 0
    [[ "$(_db_oid "$n")" == "$oid" ]] || return 0
    _psql_admin "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $(_sql_lit "$n") AND pid <> pg_backend_pid()" >/dev/null 2>&1 || true
    _psql_admin "DROP DATABASE IF EXISTS $(_sql_ident "$n")" >/dev/null
}

# Every ordinary table, counted with ONLY so a partition or chunk is counted once,
# in its own row. Run inside the dump's snapshot at backup time and against the
# restored database afterwards: the two lists must be identical.
COUNT_SQL="SELECT format('%I.%I', n.nspname, c.relname) || ' ' || (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM ONLY %I.%I', n.nspname, c.relname), false, true, '')))[1]::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_cache', 'timescaledb_information', 'timescaledb_experimental') AND n.nspname NOT LIKE 'pg\\_%' ORDER BY 1"

# ── The recovery secret ────────────────────────────────────────────────────────
SECRET=""
_load_secret() {  # $1 = passphrase|key, $2 = file
    local f="$2" mode sz
    [[ -f "$f" && ! -L "$f" ]] || die 1 "$f is not a regular file"
    mode=$(stat -c '%a' "$f")
    (( (8#$mode & 8#077) == 0 )) || warn "$f is readable by group or other (mode $mode) — keep the recovery secret owner-only"
    if [[ "$1" == passphrase ]]; then
        IFS= read -r SECRET < "$f" || true
        SECRET="${SECRET%$'\r'}"
        (( ${#SECRET} >= 12 )) || die 1 "the passphrase in $f is shorter than 12 characters"
    else
        sz=$(stat -c '%s' "$f")
        (( sz >= 32 )) || die 1 "key file $f holds $sz bytes — use at least 32 random bytes (openssl rand -out FILE 64)"
        SECRET="exsiem-recovery-key-file:$(sha512sum < "$f" | cut -d' ' -f1)"
    fi
}
_prompt_secret() {  # $1 = confirm|once
    [[ -t 0 ]] || die 1 "no recovery secret: give --passphrase-file FILE or --key-file FILE"
    local again
    read -r -s -p "Recovery passphrase: " SECRET; echo
    (( ${#SECRET} >= 12 )) || die 1 "the passphrase is shorter than 12 characters"
    if [[ "$1" == confirm ]]; then
        read -r -s -p "Repeat it: " again; echo
        [[ "$again" == "$SECRET" ]] || die 1 "the passphrases differ"
    fi
}
# Scratch space. Never TMPDIR (a root shell can inherit the caller's) and never
# a directory another account can write: whoever can rename entries in a parent
# can swap root's working files for their own. A parent must belong to root (or
# whoever runs this) and be writable by nobody else; scratch directories are
# created inside one with mkdir's atomic, refuse-if-exists create.
_private_parent() {  # $1 = directory (created 0700 when missing)
    [[ -d "$1" ]] || install -d -m 0700 "$1" || die 1 "cannot create $1"
    [[ -L "$1" ]] && die 1 "$1 is a symlink — refusing to work in it"
    local st owner mode
    st=$(stat -c '%u %a' -- "$1") || die 1 "cannot stat $1"
    owner="${st%% *}"; mode="${st##* }"
    [[ "$owner" == 0 || "$owner" == "$EUID" ]] || die 1 "$1 is owned by uid $owner — refusing to work in a directory another account owns"
    (( (8#$mode & 8#022) == 0 )) || die 1 "$1 is writable by group or others (mode $mode) — refusing to work in it"
}
_private_dir() {  # $1 = private parent, $2 = name prefix → prints the new directory
    local d _
    for _ in 1 2 3 4 5; do
        d="$1/.$2.$(od -An -N8 -tx8 /dev/urandom | tr -d ' \n')"
        mkdir -m 0700 -- "$d" 2>/dev/null && { printf '%s' "$d"; return 0; }
    done
    die 1 "cannot create a private directory in $1"
}
GPG_SCRATCH=""   # set to the current private directory before _gpg runs
# gpg with a throwaway home inside that directory (root's keyring is never
# touched) and the secret on fd 3 — never argv, never the environment.
_gpg() {
    local gh rc=0
    gh=$(_private_dir "$GPG_SCRATCH" gnupg)
    GNUPGHOME="$gh" gpg --batch --yes --no-tty --quiet --no-permission-warning \
        --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<<"$SECRET" || rc=$?
    gpgconf --homedir "$gh" --kill gpg-agent >/dev/null 2>&1 || true
    rm -rf "$gh"
    return "$rc"
}

_require_tools() {
    local t missing=()
    for t in "$@"; do command -v "$t" >/dev/null 2>&1 || missing+=("$t"); done
    (( ${#missing[@]} == 0 )) || die 1 "missing: ${missing[*]} (apt-get install gnupg postgresql-client)"
}
_svc_active() {
    command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]] && systemctl is-active --quiet "$SERVICE" 2>/dev/null
}
_stop_service() {
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl stop "$SERVICE" 2>/dev/null && return 0
    fi
    [[ -x /etc/init.d/exsiem ]] && /etc/init.d/exsiem stop 2>/dev/null
    return 0
}
_start_service() {
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl start "$SERVICE" 2>/dev/null && return 0
    fi
    [[ -x /etc/init.d/exsiem ]] && /etc/init.d/exsiem start 2>/dev/null
    return 0
}

# The verifier is application code (tools/deployment-recovery-verify.ts), so it
# runs as the service account, never as root. Settings go in on stdin.
#   $1 = settings text, rest = --audit / --cold
_verify() {
    local settings="$1"; shift
    local tsx="$INSTALL_DIR/node_modules/.bin/tsx" tool="$INSTALL_DIR/tools/deployment-recovery-verify.ts"
    if [[ ! -x "$tsx" || ! -f "$tool" ]]; then
        warn "The verifier is not available ($tool with node_modules) — the audit chain and the cold archive were NOT verified"
        return 2
    fi
    printf '%s\n' "$settings" | (cd "$INSTALL_DIR" && sudo -u "$SVC_USER" -H "$tsx" "$tool" "$@")
}
# Settings for the verifier: an .env, with the database, cold directory and an
# inline cold key (read here as root from the key file) laid over it.
#   $1 = env file  $2 = database url  $3 = cold dir  $4 = cold origin  $5 = key file or ""
_settings() {
    cat "$1"
    printf '\nDATABASE_URL=%s\nCOLD_STORAGE_PATH=%s\nEXSIEM_RECOVERY_COLD_ORIGIN=%s\n' "$2" "$3" "$4"
    if [[ -z "$(_env_file_get "$1" EXSIEM_COLD_MASTER_KEY)" && -n "$5" && -f "$5" ]]; then
        printf 'EXSIEM_COLD_MASTER_KEY=%s\nEXSIEM_COLD_MASTER_KEY_FILE=\n' "$(tr -d '[:space:]' < "$5")"
    fi
}

_sha() { sha256sum "$1" | cut -d' ' -f1; }

# ── backup ─────────────────────────────────────────────────────────────────────
cmd_backup() {
    local out="$RECOVERY_DIR_DEFAULT" offline=false
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --out) out="${2:?--out needs a directory}"; shift 2 ;;
            --offline) offline=true; shift ;;
            --passphrase-file) _load_secret passphrase "${2:?}"; shift 2 ;;
            --key-file) _load_secret key "${2:?}"; shift 2 ;;
            -h|--help) usage; exit 0 ;;
            *) die 1 "unknown option for backup: $1" ;;
        esac
    done
    _require_tools gpg tar sha256sum sha512sum pg_dump psql
    [[ -f "$INSTALL_DIR/.env" ]] || die 1 "$INSTALL_DIR/.env not found — nothing to capture"
    [[ -n "$SECRET" ]] || _prompt_secret confirm
    local url; url=$(_env_file_get "$INSTALL_DIR/.env" DATABASE_URL)
    [[ -n "$url" ]] || die 1 "DATABASE_URL is not set in $INSTALL_DIR/.env"
    _set_db "$url"

    _private_parent "$out"
    local ts name work
    ts=$(date -u +%Y%m%d_%H%M%S); name="exsiem-deployment-${ts}"
    work=$(_private_dir "$out" "$name"); WORK="$work"; GPG_SCRATCH="$work"
    trap 'rm -rf "$WORK"' EXIT
    local M="$work/MANIFEST"
    local version; version=$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION" 2>/dev/null || echo unknown)
    {
        echo "format $FORMAT"
        echo "created_utc $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "exsiem_version ${version:-unknown}"
        echo "source_host $(hostname 2>/dev/null || echo unknown)"
        echo "install_dir $INSTALL_DIR"
        echo "service_user $SVC_USER"
        echo "db_name $DBN"
    } > "$M"

    if [[ "$offline" == true ]]; then
        log "Stopping $SERVICE for a quiescent capture (--offline)"
        _stop_service
        trap 'rm -rf "$WORK"; _start_service' EXIT
        echo "capture offline" >> "$M"
    else
        echo "capture online" >> "$M"
    fi

    # The database, and its row counts from the SAME snapshot: one session holds
    # a repeatable-read transaction open and exports its snapshot; pg_dump reads
    # through it; the counts are taken in the holding session.
    log "Dumping database $DBN on $DBH:$DBP"
    local snap="" line
    coproc SNAPQ { _psql "$DBN" 2>&1; }
    printf '%s\n' "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;" "SELECT pg_export_snapshot();" 1>&"${SNAPQ[1]}"
    IFS= read -r -t 60 snap <&"${SNAPQ[0]}" || true
    [[ "$snap" =~ ^[0-9A-F-]+$ ]] || die 1 "could not open a snapshot on $DBN: ${snap:-no answer}"
    _as_app pg_dump --no-password -d "$DBN" --snapshot="$snap" -Fc -f "$work/database.dump" \
        || die 1 "pg_dump failed"
    printf '%s\n' "$COUNT_SQL;" "SELECT 'ext ' || extname || ' ' || extversion FROM pg_extension ORDER BY 1;" \
        "SELECT 'pg_server_version ' || current_setting('server_version_num');" "SELECT '__exsiem_end__';" 1>&"${SNAPQ[1]}"
    local nrows=0 ended=false
    while IFS= read -r -t 3600 line <&"${SNAPQ[0]}"; do
        [[ "$line" == "__exsiem_end__" ]] && { ended=true; break; }
        case "$line" in
            ext\ *|pg_server_version\ *) echo "$line" >> "$M" ;;
            *\ [0-9]*) echo "rows $line" >> "$M"; nrows=$((nrows + 1)) ;;
            *) die 1 "row count failed: $line" ;;
        esac
    done
    printf '%s\n' "COMMIT;" "\\q" 1>&"${SNAPQ[1]}" 2>/dev/null || true
    wait "$SNAPQ_PID" 2>/dev/null || true
    [[ "$ended" == true ]] || die 1 "the row count session on $DBN ended early"
    (( nrows > 0 )) || die 1 "no tables were counted in $DBN"
    grep -q '^rows public.audit_checkpoints ' "$M" || warn "$DBN has no audit_checkpoints table — is this an ExSIEM database?"

    # Settings and key material.
    install -m 0600 "$INSTALL_DIR/.env" "$work/env"
    local cold cold_key
    cold=$(_env_file_get "$INSTALL_DIR/.env" COLD_STORAGE_PATH)
    [[ -n "$cold" ]] || cold=$(_env_file_get "$INSTALL_DIR/.env" COLD_EXPORT_DIR)
    [[ -n "$cold" ]] || cold=/var/lib/exsiem/cold
    cold_key=$(_env_file_get "$INSTALL_DIR/.env" EXSIEM_COLD_MASTER_KEY_FILE)
    echo "cold_dir $cold" >> "$M"
    if [[ -n "$cold_key" ]]; then
        [[ -f "$cold_key" ]] || die 1 "EXSIEM_COLD_MASTER_KEY_FILE=$cold_key does not exist — the cold tier could not be decrypted after a restore"
        install -m 0600 "$cold_key" "$work/cold-master.key"
        echo "cold_key_file $cold_key" >> "$M"
    fi
    _tar_dir() {  # $1 = component, $2 = directory, rest = tar options
        local comp="$1" dir="$2"; shift 2
        [[ -d "$dir" ]] || return 0
        local rc=0
        tar -C "$dir" "$@" -cf "$work/$comp.tar" . || rc=$?
        # 1 = a file changed while it was read (a live cold tier); 2+ = failure.
        (( rc <= 1 )) || die 1 "could not archive $dir"
        (( rc == 0 )) || warn "$dir changed while it was archived — use --offline for a quiescent capture"
        echo "dir $comp $dir" >> "$M"
    }
    _tar_dir cold "$cold"
    # /etc/exsiem: the TLS material and key files kept there. The installer's own
    # records (installer-*) describe THIS host's firewall and links, not the
    # deployment, and are left out.
    _tar_dir etc-exsiem /etc/exsiem --exclude='./installer-*'
    _tar_dir cluster-tls "$INSTALL_DIR/cluster-tls"
    _tar_dir uploads "$INSTALL_DIR/uploads"

    # What a whole-deployment archive still cannot hold, said in the manifest.
    local k v
    while IFS='=' read -r k v; do
        v="${v%\"}"; v="${v#\"}"
        [[ "$v" == /* && -f "$v" ]] || continue
        case "$v" in /etc/exsiem/*|"$INSTALL_DIR"/cluster-tls/*|"$cold_key") continue ;; esac
        echo "uncaptured_file $k $v" >> "$M"
        warn "$k=$v is a file outside /etc/exsiem and the cluster PKI — NOT in the archive; keep a copy"
    done < <(grep -E '^[A-Z][A-Z0-9_]*=' "$INSTALL_DIR/.env")
    if [[ -n "$(_env_file_get "$INSTALL_DIR/.env" CLICKHOUSE_URL)" ]]; then
        echo "uncaptured clickhouse" >> "$M"
        warn "ClickHouse is configured and is NOT in the archive — back it up with ClickHouse's own BACKUP (DEPLOYMENT.md)"
    fi
    local remote bp
    remote=$(_psql "$DBN" -c "SELECT count(*) FROM log_object_references WHERE storage_backend <> 'local'" 2>/dev/null || echo 0)
    [[ "${remote:-0}" == 0 ]] || { echo "uncaptured remote_cold_objects $remote" >> "$M"; warn "$remote cold object(s) live in remote buckets — they stay there and are referenced, not copied"; }
    while IFS= read -r bp; do
        [[ -n "$bp" ]] || continue
        case "$(realpath -m "$bp")/" in "$(realpath -m "$cold")"/*) continue ;; esac
        echo "uncaptured local_bucket_dir $bp" >> "$M"
        warn "local bucket directory $bp is outside $cold — NOT in the archive"
    done < <(_psql "$DBN" -c "SELECT DISTINCT b.base_path FROM log_object_references r JOIN log_storage_buckets b ON b.id = r.bucket_id WHERE r.storage_backend = 'local' AND b.base_path IS NOT NULL" 2>/dev/null || true)

    # Is the trail being captured intact? Recorded, so a restore can tell "broke
    # in transit" from "was already broken".
    local vout vrc=0
    vout=$(_verify "$(cat "$INSTALL_DIR/.env")" --audit 2>&1) || vrc=$?
    [[ -n "$vout" ]] && printf '%s\n' "$vout"
    case "$vrc" in
        0) echo "source_audit ok" >> "$M" ;;
        1) echo "source_audit failed" >> "$M"; warn "The audit chain does NOT verify on this deployment now — the archive records that" ;;
        *) echo "source_audit not-run" >> "$M" ;;
    esac

    local f
    for f in database.dump env cold-master.key cold.tar etc-exsiem.tar cluster-tls.tar uploads.tar; do
        [[ -f "$work/$f" ]] && echo "file $f $(_sha "$work/$f") $(stat -c '%s' "$work/$f")" >> "$M"
    done
    log "Encrypting the archive"
    local members=(MANIFEST); for f in "$work"/*; do [[ "${f##*/}" == MANIFEST ]] || members+=("${f##*/}"); done
    tar -C "$work" -cf - "${members[@]}" \
        | _gpg --symmetric --cipher-algo AES256 --s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712 \
               --compress-algo none -o "$out/$name.exsiem-dr.tmp" \
        || { rm -f "$out/$name.exsiem-dr.tmp"; die 1 "encrypting the archive failed"; }
    mv -f "$out/$name.exsiem-dr.tmp" "$out/$name.exsiem-dr"
    (cd "$out" && sha256sum "$name.exsiem-dr" > "$name.exsiem-dr.sha256")
    rm -rf "$work"
    log "Archive: $out/$name.exsiem-dr ($(stat -c '%s' "$out/$name.exsiem-dr") bytes, $nrows tables)"
    log "Copy it, its .sha256 and the recovery secret OFF this host. Check it with: sudo exsiem-recovery verify $out/$name.exsiem-dr --drill"
}

# ── open an archive (verify / restore) ─────────────────────────────────────────
# Decrypts into a root-only staging directory and checks every member against
# the manifest. Nothing outside the staging directory is touched before this
# returns successfully.
STAGE=""; B=""
_open_archive() {
    local archive="$1"
    [[ -f "$archive" ]] || die 1 "archive not found: $archive"
    if [[ -f "$archive.sha256" ]]; then
        # The recorded sum against the archive itself — whatever file name the
        # sidecar mentions (the archive may have been renamed in transit).
        [[ "$(head -c 64 "$archive.sha256")" == "$(_sha "$archive")" ]] \
            || die 3 "$archive does not match its .sha256 — the archive is corrupt or was altered. Nothing was touched."
    else
        warn "no $archive.sha256 beside the archive — relying on the encryption's integrity check alone"
    fi
    # Decrypted in the root-only backup directory, never beside the archive
    # (which may sit in a directory another account can write).
    _private_parent "$RECOVERY_DIR_DEFAULT"
    STAGE=$(_private_dir "$RECOVERY_DIR_DEFAULT" exsiem-dr-open); GPG_SCRATCH="$STAGE"
    B="$STAGE/b"; mkdir "$B"
    if ! _gpg --decrypt -o "$STAGE/bundle.tar" "$archive" 2>"$STAGE/gpg.err"; then
        die 3 "could not decrypt $archive — wrong passphrase or key file, or the archive is corrupt ($(tr '\n' ' ' < "$STAGE/gpg.err" | cut -c1-200)). Nothing was touched."
    fi
    local member
    while IFS= read -r member; do
        case "$member" in
            MANIFEST|database.dump|env|cold-master.key|cold.tar|etc-exsiem.tar|cluster-tls.tar|uploads.tar) ;;
            *) die 3 "unexpected member '$member' in the archive. Nothing was touched." ;;
        esac
    done < <(tar -tf "$STAGE/bundle.tar" 2>/dev/null || echo '<unreadable>')
    tar -C "$B" -xf "$STAGE/bundle.tar" || die 3 "the decrypted archive is not a readable tar. Nothing was touched."
    rm -f "$STAGE/bundle.tar"
    [[ "$(head -1 "$B/MANIFEST" 2>/dev/null)" == "format $FORMAT" ]] \
        || die 3 "the archive's manifest is missing or of an unknown format. Nothing was touched."
    local kw f sum size listed=()
    while read -r kw f sum size; do
        [[ "$kw" == file ]] || continue
        [[ -f "$B/$f" ]] || die 3 "the manifest lists $f but the archive does not hold it. Nothing was touched."
        [[ "$(_sha "$B/$f")" == "$sum" && "$(stat -c '%s' "$B/$f")" == "$size" ]] \
            || die 3 "$f does not match its manifest checksum. Nothing was touched."
        listed+=("$f")
    done < "$B/MANIFEST"
    for f in "$B"/*; do
        f="${f##*/}"; [[ "$f" == MANIFEST ]] && continue
        [[ " ${listed[*]} " == *" $f "* ]] || die 3 "$f is in the archive but not in its manifest. Nothing was touched."
    done
    [[ -f "$B/database.dump" && -f "$B/env" ]] || die 3 "the archive holds no database or no .env. Nothing was touched."
}
_m() { awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }' "$B/MANIFEST"; }
_summary() {
    log "Archive verified: ExSIEM $(_m exsiem_version) from $(_m source_host), $(_m created_utc), capture $(_m capture)"
    log "  database $(_m db_name): $(grep -c '^rows ' "$B/MANIFEST") tables, audit_checkpoints rows: $(awk '$1=="rows" && $2=="public.audit_checkpoints"{print $3}' "$B/MANIFEST")"
    log "  audit chain at capture: $(_m source_audit)"
    local d; while read -r _ d _; do log "  directory: $d"; done < <(grep '^dir ' "$B/MANIFEST" | awk '{print $1, $3, $2}')
    [[ -f "$B/cold-master.key" ]] && log "  cold master key file: $(_m cold_key_file)"
    grep '^uncaptured' "$B/MANIFEST" | while read -r line; do warn "  not in this archive: ${line#uncaptured* }"; done || true
}

# Row counts of a database against the manifest. Prints every difference.
_check_counts() {
    local db="$1" diffs
    diffs=$(diff <(awk '$1 == "rows" { print $2, $3 }' "$B/MANIFEST" | LC_ALL=C sort) <(_psql "$db" -c "$COUNT_SQL" 2>&1 | LC_ALL=C sort)) && return 0
    printf '%s\n' "$diffs" | head -40 >&2
    return 1
}

STAGING_DB=""; STAGING_DB_OID=""; STAGED_COLD=""; SWAPPED=false
_cleanup_restore() {
    if [[ "$SWAPPED" != true ]]; then
        # STAGING_DB / STAGING_DB_OID are set only AFTER this run's CREATE DATABASE
        # succeeded; a failed create leaves both empty and nothing is dropped.
        _drop_staging_db "$STAGING_DB" "$STAGING_DB_OID" >/dev/null 2>&1 || true
        [[ -n "$STAGED_COLD" && -d "$STAGED_COLD" ]] && rm -rf -- "$STAGED_COLD"
    fi
    [[ -n "$STAGE" && -d "$STAGE" ]] && rm -rf -- "$STAGE"
    return 0
}

# Restore the database into a NEW database and check it. $1 = database name.
_restore_db_into() {
    local db="$1"
    _dr_name_is_safe "$db" \
        || die 5 "refusing to create the staging database \"$db\": the name is too long, is the live database's own name, or already exists. The live install was not touched."
    # The staging database takes the ENCODING THE BACKUP WAS TAKEN IN, read from
    # the dump itself. A plain CREATE DATABASE inherits the cluster's
    # default, which on a Debian/Ubuntu host with no locale set is SQL_ASCII: a
    # UTF8 install restored there came back SQL_ASCII, and its case-insensitive
    # search stopped matching non-ASCII text. An old SQL_ASCII backup still
    # restores as SQL_ASCII (its bytes need not be valid UTF-8).
    local enc opts=""
    # (pg_restore -l does not print it; the restore script's own preamble does.)
    # Under set -euo pipefail a failed pg_restore, or one cut off when head
    # closes the pipe, must not abort the restore: unknown means the default.
    enc=$(pg_restore -f - -L /dev/null "${B:-}/database.dump" 2>/dev/null | sed -n "s/^SET client_encoding = '\([A-Za-z0-9_]*\)';\$/\1/p" | head -1) || enc=""
    if [[ "$enc" == UTF8 ]]; then
        if _is_local_db && locale -a 2>/dev/null | grep -qiE '^c\.utf-?8$'; then
            opts="ENCODING 'UTF8' LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8' TEMPLATE template0"
        else
            opts="ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0"
        fi
    elif [[ "$enc" =~ ^[A-Z0-9_]+$ ]]; then
        opts="ENCODING '$enc' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0"
    fi
    _psql_admin "CREATE DATABASE $(_sql_ident "$db") $opts" >/dev/null \
        || die 5 "could not create the staging database $db (the role needs CREATEDB, or run on the database host). The live install was not touched."
    # Created by this run: only now does the cleanup learn its name, and the OID
    # that proves a database of that name is still the one made here.
    STAGING_DB_OID=$(_db_oid "$db"); STAGING_DB="$db"
    _psql_admin "ALTER DATABASE $(_sql_ident "$db") OWNER TO $(_sql_ident "$DBU")" >/dev/null 2>&1 || true
    local ext; while read -r _ ext _; do
        # Extensions the role may not create itself (timescaledb) are created by
        # postgres where it can; pg_dump's CREATE EXTENSION IF NOT EXISTS then
        # finds them.
        _psql "$db" -c "CREATE EXTENSION IF NOT EXISTS $(_sql_ident "$ext")" >/dev/null 2>&1 \
          || { _is_local_db && sudo -u postgres psql -X -q -p "$DBP" -d "$db" -c "CREATE EXTENSION IF NOT EXISTS $(_sql_ident "$ext")" >/dev/null 2>&1; } || true
    done < <(grep '^ext ' "$B/MANIFEST")
    local tsdb=false
    grep -q '^ext timescaledb ' "$B/MANIFEST" && tsdb=true
    [[ "$tsdb" == true ]] && { _psql "$db" -c "SELECT timescaledb_pre_restore()" >/dev/null || die 5 "timescaledb_pre_restore() failed on $db"; }
    _as_app pg_restore --no-password --no-owner --no-privileges --exit-on-error -d "$db" "$B/database.dump" 2>"$STAGE/pg_restore.err" \
        || die 5 "pg_restore into $db failed: $(tail -3 "$STAGE/pg_restore.err" | tr '\n' ' '). The live install was not touched."
    [[ "$tsdb" == true ]] && { _psql "$db" -c "SELECT timescaledb_post_restore()" >/dev/null || die 5 "timescaledb_post_restore() failed on $db"; }
    log "Checking row counts of every table against the manifest"
    _check_counts "$db" || die 5 "the restored database's row counts differ from the manifest (above). The live install was not touched."
    log "Row counts match ($(grep -c '^rows ' "$B/MANIFEST") tables)"
}

cmd_verify_or_restore() {
    local mode="$1"; shift
    local archive="" overwrite=false start=true drill=false allow_version=false
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --passphrase-file) _load_secret passphrase "${2:?}"; shift 2 ;;
            --key-file) _load_secret key "${2:?}"; shift 2 ;;
            --overwrite-live) overwrite=true; shift ;;
            --no-start) start=false; shift ;;
            --drill) drill=true; shift ;;
            --allow-version-mismatch) allow_version=true; shift ;;
            -h|--help) usage; exit 0 ;;
            -*) die 1 "unknown option: $1" ;;
            *) [[ -z "$archive" ]] || die 1 "one archive at a time"; archive="$1"; shift ;;
        esac
    done
    [[ -n "$archive" ]] || { usage; exit 1; }
    [[ "$mode" == restore && "$drill" == true ]] && die 1 "--drill is for verify"
    _require_tools gpg tar sha256sum sha512sum
    [[ -n "$SECRET" ]] || _prompt_secret once
    trap _cleanup_restore EXIT
    _open_archive "$archive"
    _summary
    [[ "$mode" == verify && "$drill" != true ]] && { log "Archive OK — decrypts, and every member matches the manifest"; return 0; }
    _require_tools pg_restore psql

    # The target: this host's database settings when it has an install, the
    # archive's otherwise. Every secret comes from the archive; the database
    # connection belongs to the host.
    local target_url ts
    target_url=$(_env_file_get "$INSTALL_DIR/.env" DATABASE_URL)
    [[ -n "$target_url" ]] || target_url=$(_env_file_get "$B/env" DATABASE_URL)
    [[ -n "$target_url" ]] || die 1 "no DATABASE_URL on this host or in the archive"
    _set_db "$target_url"
    ts=$(date -u +%Y%m%d_%H%M%S)

    local a_ver here_ver
    a_ver=$(_m exsiem_version); here_ver=$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION" 2>/dev/null || echo unknown)
    if [[ "$mode" == restore && "$a_ver" != "$here_ver" ]]; then
        if [[ "$(printf '%s\n%s\n' "$a_ver" "$here_ver" | sort -V | tail -1)" == "$a_ver" && "$allow_version" != true ]]; then
            die 4 "the archive is from ExSIEM $a_ver, newer than the $here_ver installed here — install $a_ver first (or pass --allow-version-mismatch). Nothing was touched."
        fi
        warn "the archive is from ExSIEM $a_ver and $here_ver is installed — after the restore run: cd $INSTALL_DIR && sudo -u $SVC_USER npm run db:migrate"
    fi

    if [[ "$mode" == restore ]]; then
        local live=() n
        if _db_exists "$DBN"; then
            n=$(_psql "$DBN" -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'" 2>/dev/null || echo "?")
            [[ "$n" == 0 ]] || live+=("database $DBN holds $n tables")
        fi
        _svc_active && live+=("the $SERVICE service is running")
        if (( ${#live[@]} > 0 )) && [[ "$overwrite" != true ]]; then
            die 4 "this host has a live install ($(IFS=';'; echo "${live[*]}")). Restoring replaces it: re-run with --overwrite-live. Nothing was touched."
        fi
    fi

    # Stage: database and cold directory restored NEXT TO the live ones.
    local staging_name previous_name
    staging_name="$(_dr_base)_dr_staging_${ts}"
    previous_name="$(_dr_base)_dr_previous_${ts}"
    log "Restoring the database into $staging_name"
    _restore_db_into "$staging_name"

    local cold_final cold_origin key_final staged_key=""
    cold_origin=$(_m cold_dir)
    cold_final=$(_env_file_get "$B/env" COLD_STORAGE_PATH)
    [[ -n "$cold_final" ]] || cold_final=$(_env_file_get "$B/env" COLD_EXPORT_DIR)
    [[ -n "$cold_final" ]] || cold_final=/var/lib/exsiem/cold
    cold_final="${cold_final%/}"
    key_final=$(_m cold_key_file)
    [[ -f "$B/cold-master.key" ]] && staged_key="$B/cold-master.key"
    STAGED_COLD="${cold_final}.dr-staging-${ts}"
    mkdir -p "$(dirname "$cold_final")"
    install -d -m 0700 "$STAGED_COLD"
    [[ -f "$B/cold.tar" ]] && { tar -C "$STAGED_COLD" -xf "$B/cold.tar" || die 5 "could not unpack the cold archive. The live install was not touched."; }
    chown -R "$SVC_USER":"$SVC_USER" "$STAGED_COLD" 2>/dev/null || true

    log "Verifying the restored copy: the audit chain and every local cold object"
    local vrc=0
    _verify "$(_settings "$B/env" "$(_url_with_db "$target_url" "$STAGING_DB")" "$STAGED_COLD" "${cold_origin:-$cold_final}" "$staged_key")" --audit --cold || vrc=$?
    case "$vrc" in
        0) log "Audit chain and cold archive verify on the restored copy" ;;
        2) [[ "$mode" == verify ]] && die 5 "the drill could not run the verifier"
           die 5 "the verifier could not run, so the restored copy is unverified — the live install was not touched" ;;
        *) if [[ "$(_m source_audit)" == failed ]]; then warn "the audit chain did not verify when this archive was captured either"; fi
           die 5 "the restored copy did NOT verify (above). The live install was not touched." ;;
    esac

    if [[ "$mode" == verify ]]; then
        log "Drill passed: the archive restores, its row counts match and it verifies. Scratch copies removed."
        return 0
    fi

    # ── Swap ──
    local pre="$RECOVERY_DIR_DEFAULT/pre-recovery-${ts}"
    install -d -m 0700 "$pre"; PRE_DIR="$pre"
    log "Stopping $SERVICE and swapping the restored deployment in (replaced files: $pre)"
    _stop_service
    if _db_exists "$DBN"; then
        _drop_conns() { _psql_admin "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $(_sql_lit "$1") AND pid <> pg_backend_pid()" >/dev/null 2>&1 || true; }
        _drop_conns "$DBN"
        _dr_name_is_safe "$previous_name" \
            || die 5 "cannot set the live database aside as \"$previous_name\": that name is unusable or already taken. The live install was not changed; start it again with: systemctl start $SERVICE"
        _psql_admin "ALTER DATABASE $(_sql_ident "$DBN") RENAME TO $(_sql_ident "$previous_name")" >/dev/null \
            || die 5 "could not set the live database aside (rename $DBN). The live install was not changed; start it again with: systemctl start $SERVICE"
        echo "$previous_name" > "$pre/previous-database"
    fi
    if ! _psql_admin "ALTER DATABASE $(_sql_ident "$STAGING_DB") RENAME TO $(_sql_ident "$DBN")" >/dev/null; then
        if [[ -f "$pre/previous-database" ]]; then
            _psql_admin "ALTER DATABASE $(_sql_ident "$previous_name") RENAME TO $(_sql_ident "$DBN")" >/dev/null || true
        fi
        die 5 "could not rename $STAGING_DB to $DBN — the previous database was put back"
    fi
    SWAPPED=true

    # Files. Everything replaced goes to $pre first.
    if [[ -f "$INSTALL_DIR/.env" ]]; then cp -p "$INSTALL_DIR/.env" "$pre/env"; fi
    { awk '!/^DATABASE_URL=/' "$B/env"; echo "DATABASE_URL=$target_url"; } > "$INSTALL_DIR/.env.dr-new"
    chown "$SVC_USER":"$SVC_USER" "$INSTALL_DIR/.env.dr-new" 2>/dev/null || true
    chmod 600 "$INSTALL_DIR/.env.dr-new"
    mv -f "$INSTALL_DIR/.env.dr-new" "$INSTALL_DIR/.env"
    if [[ -d "$cold_final" ]]; then mv "$cold_final" "${cold_final}.pre-recovery-${ts}"; echo "${cold_final}.pre-recovery-${ts}" > "$pre/previous-cold-dir"; fi
    mv "$STAGED_COLD" "$cold_final"; STAGED_COLD=""
    if [[ -n "$staged_key" && -n "$key_final" ]]; then
        [[ -f "$key_final" ]] && cp -p "$key_final" "$pre/cold-master.key"
        install -d -m 0750 "$(dirname "$key_final")"
        install -m 0600 "$staged_key" "$key_final"
    fi
    _restore_dir() {  # $1 = component, $2 = destination, $3 = owner or ""
        [[ -f "$B/$1.tar" ]] || return 0
        if [[ -d "$2" ]]; then
            mkdir -p "$pre/$1"
            find "$2" -mindepth 1 -maxdepth 1 ! -name 'installer-*' -exec mv -t "$pre/$1" {} +
        fi
        mkdir -p "$2"
        tar -C "$2" -xpf "$B/$1.tar"
        if [[ -n "$3" ]]; then chown -R "$3":"$3" "$2" 2>/dev/null || warn "could not give $2 to $3 — fix with: chown -R $3:$3 $2"; fi
        return 0
    }
    _restore_dir etc-exsiem /etc/exsiem ""
    _restore_dir cluster-tls "$INSTALL_DIR/cluster-tls" "$SVC_USER"
    _restore_dir uploads "$INSTALL_DIR/uploads" "$SVC_USER"
    if [[ -f "$B/etc-exsiem.tar" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        if systemctl is-active --quiet nginx 2>/dev/null; then
            systemctl reload nginx 2>/dev/null || warn "nginx did not reload — check its TLS configuration"
        fi
    fi

    # Verify the deployment as the application will now see it.
    log "Verifying the restored deployment in place"
    local final_key=""; [[ -n "$key_final" && -f "$key_final" ]] && final_key="$key_final"
    if ! _check_counts "$DBN"; then
        die 6 "row counts of $DBN differ from the manifest after the swap. Previous database: $(cat "$pre/previous-database" 2>/dev/null || echo none); previous files: $pre"
    fi
    vrc=0
    _verify "$(_settings "$INSTALL_DIR/.env" "$target_url" "$cold_final" "${cold_origin:-$cold_final}" "$final_key")" --audit --cold || vrc=$?
    (( vrc == 0 )) || die 6 "the restored deployment did not verify in place (above). Previous database: $(cat "$pre/previous-database" 2>/dev/null || echo none); previous files: $pre"
    log "Restored and verified: row counts, audit chain, cold archive"

    if [[ "$start" == true ]]; then
        _start_service
        local scheme=http tls=() ok=false
        if [[ -n "$(_env_file_get "$INSTALL_DIR/.env" EXSIEM_CLUSTER_TLS_CERT)" ]]; then
            scheme=https; local ca; ca=$(_env_file_get "$INSTALL_DIR/.env" EXSIEM_CLUSTER_CA); [[ -f "$ca" ]] && tls=(--cacert "$ca")
        fi
        for _ in $(seq 1 24); do
            if curl -sf --max-time 10 "${tls[@]}" "${scheme}://127.0.0.1:${APP_PORT}/api/health" >/dev/null 2>&1; then ok=true; break; fi
            sleep 5
        done
        [[ "$ok" == true ]] || die 7 "restored and verified, but $SERVICE is not answering on port $APP_PORT — check: journalctl -u $SERVICE -n 50"
        log "$SERVICE is serving on port $APP_PORT"
    fi
    log "Done. The replaced database is kept as $(cat "$pre/previous-database" 2>/dev/null || echo '(none)') and the replaced files in $pre —"
    log "drop and delete them once you are satisfied: sudo -u postgres dropdb <name>; sudo rm -rf $pre"
}

[[ $EUID -ne 0 ]] && die 1 "Run as root: sudo exsiem-recovery ${1:-backup|verify|restore}"
umask 077
case "${1:-}" in
    backup)  shift; cmd_backup "$@" ;;
    verify)  shift; cmd_verify_or_restore verify "$@" ;;
    restore) shift; cmd_verify_or_restore restore "$@" ;;
    -h|--help|help|"") usage ;;
    *) usage; exit 1 ;;
esac
RECOVERYEOF
    chmod 0755 "$_rec"
    mkdir -p "$HELPER_BIN_DIR"
    mv -f "$_rec" "${HELPER_BIN_DIR}/exsiem-recovery"
}

# ── Final summary ──────────────────────────────────────────────────────────────
# ── The Beats listener in a NEW .env (EXSIEM-108-001) ─────────────────────────
# The Beats/Lumberjack listener on 5044 accepts events from ANY sender that can
# reach it until BEATS_SHARED_TOKEN, BEATS_TLS_CLIENT_CA or
# BEATS_REQUIRE_SOURCE_MATCH is set, and the code's own default is ON. The
# 2.1388.0 assessment measured exactly that on a fresh install and called it
# the first thing to fix. A fresh install therefore writes BEATS_ENABLED=false
# unless the operator passed --enable-beats — the explicit acknowledgement the
# report asked for. An UPGRADE keeps what the .env already said, and an .env
# that predates the line was running with the listener on, so it keeps it:
# stopping a working shipper's ingest under an upgrade would be a silent loss,
# which is worse than an open port that boot names in a SECURITY line.
#   $1  "true" when a .env already existed    $2  its BEATS_ENABLED value ("" if none)
#   $3  "true" when --enable-beats was passed
# Executed, not only read, by tests/a-fresh-install-does-not-open-beats.test.ts.
#
# beats_enabled_value is the decision alone, one word, so the .env block and the
# firewall (install_nginx, which runs BEFORE the .env is rewritten — see
# effective_beats_enabled) cannot disagree about it (EXSIEM-109-015).
beats_enabled_value() {
    local preexisted="$1" existing="$2" flag="$3"
    if [[ "$flag" == "true" ]]; then
        echo true
    elif [[ "$preexisted" == "true" ]]; then
        case "$existing" in true|false) echo "$existing" ;; *) echo true ;; esac
    else
        echo false
    fi
}

# What BEATS_ENABLED this run's .env will say, read from the .env that is there
# now — the same inputs create_env_config hands beats_env_block.
effective_beats_enabled() {
    local preexisted=false existing=""
    if [[ -f "$INSTALL_DIR/.env" ]]; then
        preexisted=true
        existing=$(grep '^BEATS_ENABLED=' "$INSTALL_DIR/.env" | cut -d= -f2- | head -1 | tr -d '[:space:]')
    fi
    beats_enabled_value "$preexisted" "$existing" "$ENABLE_BEATS"
}

beats_env_block() {
    local preexisted="$1" existing="$2" flag="$3" value reason
    value=$(beats_enabled_value "$preexisted" "$existing" "$flag")
    if [[ "$flag" == "true" ]]; then
        reason="--enable-beats was passed to the installer"
    elif [[ "$preexisted" == "true" ]]; then
        case "$existing" in
            true|false) reason="this .env already said so (an upgrade keeps it)" ;;
            *)          reason="this .env predates the switch and was running with the listener on" ;;
        esac
    else
        reason="this is a new install (sudo bash install.sh --enable-beats turns it on)"
    fi
    cat <<EOB
# ── Beats (Filebeat / Winlogbeat) listener ────────────────────────────────────
# ${value}: ${reason}.
# On, the listener on 5044 accepts events from ANY sender that can reach it
# until one of BEATS_SHARED_TOKEN, BEATS_TLS_CLIENT_CA or
# BEATS_REQUIRE_SOURCE_MATCH is set — docs/CONFIGURATION.md → "Beats (Lumberjack) Receiver".
BEATS_ENABLED=${value}
EOB
}

# One line for the install summary, read from the .env this run wrote.
beats_summary_line() {
    local ip="$1"
    if [[ -f "$INSTALL_DIR/.env" ]] && grep -q '^BEATS_ENABLED=true' "$INSTALL_DIR/.env"; then
        echo "TCP ${ip}:5044 — accepts ANY sender until BEATS_SHARED_TOKEN / BEATS_TLS_CLIENT_CA / BEATS_REQUIRE_SOURCE_MATCH is set in ${INSTALL_DIR}/.env"
    else
        echo "off — set BEATS_ENABLED=true in ${INSTALL_DIR}/.env with one of BEATS_SHARED_TOKEN / BEATS_TLS_CLIENT_CA / BEATS_REQUIRE_SOURCE_MATCH, then restart"
    fi
}

display_summary() {
    local ip
    ip=$(ip route get 8.8.8.8 2>/dev/null | sed -n '/src/{s/.*src *\([^ ]*\).*/\1/p;q}')
    [[ -z "$ip" ]] && ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    [[ -z "$ip" ]] && ip="your-server-ip"

    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ExSIEM installation completed successfully" >> "$INSTALL_LOG"

    # ── Database mode summary ────────────────────────────────────────────────
    if [[ "$DEPLOY_MODE" == "database" ]]; then
        local db_conn_str
        db_conn_str="postgresql://${DB_USER}:${DB_PASSWORD}@${ip}:${DB_PORT}/${DB_NAME}"

        echo ""
        echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}${BOLD}║      ExSIEM installed successfully!              ║${NC}"
        echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════════╝${NC}"
        echo ""
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo -e "${BOLD}  Database Node Ready${NC}"
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo ""
        echo -e "  PostgreSQL    → running on port 5432"
        echo -e "  Connection    → ${BOLD}${db_conn_str}${NC}"
        echo -e "  Allowed from  → ${ALLOWED_DB_CLIENTS:-<all — restrict via pg_hba.conf>}"
        echo ""
        echo -e "  Add this DATABASE_URL to Manager and Ingest nodes' .env files."
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo ""
        echo "  Install log saved to: $INSTALL_LOG"
        echo ""
        return 0
    fi

    # ── Ingest mode summary ──────────────────────────────────────────────────
    if [[ "$DEPLOY_MODE" == "ingest" ]]; then
        local mgr_scheme="http"; [[ "$CLUSTER_TLS" == "yes" ]] && mgr_scheme="https"
        echo ""
        echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}${BOLD}║      ExSIEM installed successfully!              ║${NC}"
        echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════════╝${NC}"
        echo ""
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo -e "${BOLD}  Ingest Node Ready${NC}"
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo ""
        echo -e "  Node Name    → ${BOLD}${NODE_NAME}${NC}"
        echo -e "  Manager      → ${mgr_scheme}://${MANAGER_IP}:${MANAGER_PORT}$([[ "$mgr_scheme" == http ]] && echo '   (cluster TLS off — PLAINTEXT to the manager)')"
        echo -e "  Syslog       → UDP/TCP ${ip}:5514"
        echo -e "  Beats        → $(beats_summary_line "$ip")"
        echo -e "  HTTP Ingest  → http://${ip}:${APP_PORT}/api/logs/ingest   PLAINTEXT — no proxy on an ingest node; keep collectors on a trusted network"
        echo ""
        echo -e "  Logs are forwarded to Manager automatically."
        echo -e "  This node does NOT run the web UI."
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo ""
        echo -e "${BOLD}Useful commands:${NC}"
        if _has_systemd; then
            echo "  systemctl status exsiem      → check status"
            echo "  journalctl -u exsiem -f      → live logs"
        else
            echo "  /etc/init.d/exsiem status    → check status"
            echo "  tail -f /var/log/exsiem/exsiem.log"
        fi
        echo "  cat /var/log/exsiem-installer/install.log → installer log"
        echo ""
        echo "  Install log saved to: $INSTALL_LOG"
        echo ""
        return 0
    fi

    # ── Standalone and Manager mode summary ──────────────────────────────────

    # The address people use is nginx's — never the app port. On a standalone
    # install that port is loopback-only now; on a manager it is open for the
    # ingest nodes and bypasses nginx, so it is not something to hand out either.
    # What the scheme is, and whether a plain-HTTP address may be printed
    # without saying what it is, follows the transport decision (H-03).
    local scheme="http" ui_host="$ip" ui_url app_url plaintext_label="" nginx_note=""
    if [[ "$TRANSPORT_MODE" == "tls" || "$TRANSPORT_MODE" == "self-signed" ]]; then
        scheme="https"
        [[ -n "$TLS_SERVER_NAME" && "$TLS_SERVER_NAME" != "_" ]] && ui_host="$TLS_SERVER_NAME"
        curl -skf --max-time 3 "https://127.0.0.1/api/health" >/dev/null 2>&1 \
            || nginx_note="   (nginx not answering on 443 yet — check: nginx -t && systemctl status nginx)"
    else
        plaintext_label="   PLAINTEXT — lab only"
        curl -sf --max-time 3 "http://127.0.0.1/api/health" >/dev/null 2>&1 \
            || nginx_note="   (nginx not answering on 80 yet — check: nginx -t && systemctl status nginx)"
    fi
    ui_url="${scheme}://${ui_host}"
    app_url="${scheme}://${ui_host}/api/logs/ingest"

    # Choose the right log-viewing command: journal when systemd is available,
    # flat file otherwise.
    local log_cmd
    if _has_systemd; then
        log_cmd="journalctl -u exsiem -f"
    else
        log_cmd="tail -f /var/log/exsiem/exsiem.log"
    fi

    echo ""
    echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}${BOLD}║      ExSIEM installed successfully!              ║${NC}"
    echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  Web UI    →  ${BOLD}${ui_url}${NC}${plaintext_label}${nginx_note}"
    if [[ "$DEPLOY_MODE" == "manager" ]]; then
        echo "  App port  →  :${APP_PORT} on every interface, for ingest nodes only (bypasses nginx —"
        if is_rhel; then
        echo "               admit each ingest node: firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=<ingest-ip> port port=${APP_PORT} protocol=tcp accept' && firewall-cmd --reload)"
        else
        echo "               restrict it: ufw allow from <ingest-ip> to any port ${APP_PORT} proto tcp)"
        fi
    else
        echo "  App port  →  http://127.0.0.1:${APP_PORT} (loopback only — nginx is its one client)"
    fi
    echo -e "  Syslog    →  UDP/TCP  ${ip}:5514"
    echo -e "  Beats     →  $(beats_summary_line "$ip")"
    echo ""

    # ── Manager-specific cluster section ────────────────────────────────────
    if [[ "$DEPLOY_MODE" == "manager" ]]; then
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo -e "${BOLD}  Cluster Configuration${NC}"
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo ""
        echo -e "  CLUSTER_KEY  → ${BOLD}${CLUSTER_KEY}${NC}   <- save this for ingest nodes"
        if [[ "$CLUSTER_TLS" == "yes" ]]; then
            echo -e "  Manager URL  → https://${MANAGER_IP}:${APP_PORT}   (cluster TLS + mTLS)"
        else
            echo -e "  Manager URL  → http://${MANAGER_IP}:${APP_PORT}   PLAINTEXT cluster transport — re-run with cluster TLS before ingest nodes cross an untrusted network"
        fi
        echo ""
        echo -e "  To add an Ingest Node:"
        echo -e "    1. Run install.sh on the new host"
        echo -e "    2. Select \"Ingest Node\""
        echo -e "    3. Enter this Manager URL and CLUSTER_KEY"
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo ""
    fi

    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}  License${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
    echo -e "  ExSIEM is ${BOLD}AGPLv3 free software${NC} — every feature is enabled,"
    echo -e "  in production, with no license key required."
    echo -e "  You never need a key. The only optional key is a short-lived"
    echo -e "  support-access grant, if you ever ask us to look at your install."
    echo ""

    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}  Vulnerability database${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
    if grep -q '^OSV_MIRROR_ENABLED=false' "$INSTALL_DIR/.env" 2>/dev/null; then
        echo "  Switched off (OSV_MIRROR_ENABLED=false): Linux scans ask api.osv.dev one package at a time."
    elif [[ "$OFFLINE_MODE" == "true" ]]; then
        echo "  Offline install: nothing is downloaded. Copy the OSV archives into"
        echo "  /var/lib/exsiem/osv-import; the manager reads them within about 15 minutes —"
        echo "  see docs/CONFIGURATION.md, \"The local vulnerability data mirror\"."
    else
        echo "  Downloading in the background (about 1 GB, the small distributions first)."
        echo "  Linux detection answers locally as each distribution finishes; progress is on"
        echo "  Vulnerabilities → Overview, in the \"Vulnerability data\" card."
    fi
    echo ""

    echo -e "${BOLD}Next steps:${NC}"
    echo ""
    echo "  1. Open ${ui_url} in a browser"
    echo "     Register your admin account (first user becomes admin)"
    echo ""
    echo "  2. AI: the installer sets up no model. An Ollama already running on this"
    echo "     host is found on its own; otherwise add a key to $INSTALL_DIR/.env:"
    echo "     OPENAI_API_KEY=sk-...   or   ANTHROPIC_API_KEY=sk-ant-..."
    if _has_systemd; then
        echo "     systemctl restart exsiem"
    else
        echo "     /etc/init.d/exsiem restart"
    fi
    echo ""
    echo "  3. Cold-tier encryption-at-rest is on by default for new buckets."
    echo "     A master key was generated in ${INSTALL_DIR}/.env (EXSIEM_COLD_MASTER_KEY)."
    echo "     BACK IT UP — without the key, old encrypted Parquet partitions"
    echo "     are unrecoverable. To use a KMS file instead, clear that var"
    echo "     and set EXSIEM_COLD_MASTER_KEY_FILE=/path/to/key, then restart."
    echo ""
    case "$TRANSPORT_MODE" in
        plaintext)
            echo "  4. This install is PLAINTEXT — lab only. Logins and evidence cross the network in clear."
            echo "     Move to HTTPS (the installer rewrites COOKIE_SECURE and the nginx site itself):"
            echo "       sudo bash install.sh --mode ${DEPLOY_MODE} --tls-self-signed"
            echo "       sudo bash install.sh --mode ${DEPLOY_MODE} --tls-cert <fullchain.pem> --tls-key <privkey.pem>"
            ;;
        self-signed)
            echo "  4. HTTPS is on with a SELF-SIGNED certificate (/etc/exsiem/tls/server.crt)."
            echo "     Browsers warn until you replace it: System → Certificates (paste the"
            echo "     new cert + key; one click with --enable-cert-ui, otherwise it hands you a single"
            echo "     root command), or re-run install.sh with --tls-cert/--tls-key. Once DNS points"
            echo "     here and port 80 is reachable, System → Certificates → Let's Encrypt gets a"
            echo "     trusted certificate and renews it (certbot --nginx -d <fqdn> also works, but"
            echo "     moves the certificate out of what that screen manages)."
            echo "     Endpoint agents verify the server certificate and will REFUSE this one until"
            echo "     you either pin it — SERVER_FINGERPRINT=<sha256 below> in each agent's environment"
            echo "     (serverFingerprint in its config) — install server.crt in the endpoint's trust"
            echo "     store, or replace the certificate. install-agent.sh does not pin it for you;"
            echo "     fetch it with curl --cacert /etc/exsiem/tls/server.crt until the cert is trusted."
            echo "     Fingerprint: $(openssl x509 -in /etc/exsiem/tls/server.crt -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
            ;;
        *)
            echo "  4. HTTPS is on with your certificate (/etc/exsiem/tls/server.crt). Replace it"
            echo "     from System → Certificates, or re-run with --tls-cert/--tls-key."
            ;;
    esac
    echo ""
    echo "  5. Point your devices to ExSIEM:"
    echo "     Endpoints, forwarders and phones reach this instance at ${app_url}"
    echo "     — that is the address baked into agent installers and shown in the UI."
    if ! grep -q '^PUBLIC_BASE_URL=' "$INSTALL_DIR/.env" 2>/dev/null; then
        echo "     ExSIEM works this out per request and will never hand out a loopback"
        echo "     address, but it can only pick what looks best from inside this host."
        echo "     To pin it (recommended once you have a hostname your certificate covers):"
        echo "       set PUBLIC_BASE_URL=${scheme}://<hostname> in ${INSTALL_DIR}/.env and restart."
    fi
    echo "     Syslog → ${ip}:5514 (UDP or TCP)"
    echo "     Beats  → $(beats_summary_line "$ip")"
    echo "     HTTP   → ${app_url}"
    echo ""
    echo "  6. Connect cloud API log sources (CrowdStrike, Okta, AWS, etc.):"
    echo "     Go to Log Sources → Add Source → Cloud API"
    echo "     Or use a quick-start template for popular vendors:"
    echo "       CrowdStrike Falcon   → Client ID + Client Secret (OAuth2)"
    echo "       Okta System Log      → API token + org domain"
    echo "       Microsoft Defender   → Azure app client ID + secret"
    echo "       Azure Entra ID       → Graph API bearer token"
    echo "       AWS CloudTrail       → API Gateway endpoint + key"
    echo "       GCP Audit Logs       → Service account bearer token"
    echo "       SentinelOne          → API key + tenant domain"
    echo "       Palo Alto Cortex XDR → API key + FQDN"
    echo "       Cloudflare           → Account ID + API key"
    echo "       Duo Security         → Integration key + secret (Basic auth)"
    echo "       GitHub Audit Log     → Personal access token"
    echo "       Darktrace            → HMAC credentials"
    echo "     Sources poll every 60 seconds; use 'Poll Now' for immediate fetch."
    echo ""
    echo -e "${BOLD}Useful commands:${NC}"
    if _has_systemd; then
        echo "  systemctl status exsiem      → check status"
    else
        echo "  /etc/init.d/exsiem status    → check status"
    fi
    echo "  ${log_cmd}"
    echo "  cat /var/log/exsiem-installer/install.log → installer log"
    echo "  exsiem-update                → update to latest version"
    echo "  ${INSTALL_DIR%/}-backup/backup.sh → manual backup"
    echo "  sudo bash ${INSTALL_DIR}/tools/validate-install.sh → run install validator (54 checks)"
    echo "  sudo bash ${INSTALL_DIR}/tools/validate-install.sh --fix → audit + auto-fix safe gaps"
    echo ""
    echo -e "${YELLOW}Security reminders:${NC}"
    if [[ "$TRANSPORT_MODE" == "plaintext" ]]; then
        echo "  THIS INSTALL SERVES LOGINS AND EVIDENCE OVER HTTP — lab only (--allow-plaintext)."
        echo "  Move to HTTPS:       sudo bash install.sh --mode ${DEPLOY_MODE} --tls-self-signed   (or --tls-cert/--tls-key)"
        if is_rhel; then
        echo "  Enable firewall:     systemctl enable --now firewalld && firewall-cmd --permanent --add-service=ssh --add-service=http --add-port=5514/udp --add-port=5514/tcp && firewall-cmd --reload"
        else
        echo "  Enable firewall:     ufw allow 22/tcp && ufw allow 'Nginx HTTP' && ufw allow 5514 && ufw enable"
        fi
    else
        if is_rhel; then
        echo "  Enable firewall:     systemctl enable --now firewalld && firewall-cmd --permanent --add-service=ssh --add-service=http --add-service=https --add-port=5514/udp --add-port=5514/tcp && firewall-cmd --reload"
        else
        echo "  Enable firewall:     ufw allow 22/tcp && ufw allow 'Nginx Full' && ufw allow 5514 && ufw enable"
        fi
        [[ "$TRANSPORT_MODE" == "self-signed" ]] && echo "  Self-signed cert:    replace it from System → Certificates; pin it on agents until then (step 4)"
    fi
    if [[ "$DEPLOY_MODE" == "manager" ]]; then
        if is_rhel; then
            echo "  Manager app port:    firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=<ingest-ip> port port=${APP_PORT} protocol=tcp accept' && firewall-cmd --reload   (it bypasses nginx)"
        else
            echo "  Manager app port:    ufw allow from <ingest-ip> to any port ${APP_PORT} proto tcp   (it bypasses nginx)"
        fi
    fi
    echo "  Review .env secrets: chmod 600 ${INSTALL_DIR}/.env  (already set)"
    echo ""
    echo "  Install log saved to: $INSTALL_LOG"
    echo ""

    # ── Final access URL — printed last so it's the first thing the user sees ──
    echo ""
    echo -e "${GREEN}${BOLD}┌─────────────────────────────────────────────────────┐${NC}"
    echo -e "${GREEN}${BOLD}│                                                     │${NC}"
    echo -e "${GREEN}${BOLD}│   ExSIEM is ready. Open this URL in your browser:  │${NC}"
    echo -e "${GREEN}${BOLD}│                                                     │${NC}"
    echo -e "${GREEN}${BOLD}│     >>  ${BOLD}${ui_url}${GREEN}${BOLD}$(printf '%*s' $((37 - ${#ui_url})) '')│${NC}"
    if [[ "$TRANSPORT_MODE" == "plaintext" ]]; then
        echo -e "${GREEN}${BOLD}│         PLAINTEXT — lab only, not production        │${NC}"
    elif [[ "$TRANSPORT_MODE" == "self-signed" ]]; then
        echo -e "${GREEN}${BOLD}│         (self-signed certificate — browser warns)   │${NC}"
    fi
    echo -e "${GREEN}${BOLD}│                                                     │${NC}"
    echo -e "${GREEN}${BOLD}│   Register your admin account on first visit.       │${NC}"
    echo -e "${GREEN}${BOLD}│                                                     │${NC}"
    echo -e "${GREEN}${BOLD}└─────────────────────────────────────────────────────┘${NC}"
    echo ""

    # Quick reachability check on the configured APP_PORT (not the literal :5000).
    # The previous version was hardcoded to :5000 so any install with --port set
    # to a different value reported a false "not yet responding" warning even when
    # the backend was healthy.
    if backend_health_ok 5; then
        print_success "Backend health check: OK ($(backend_scheme)://127.0.0.1:${APP_PORT}/api/health)"
    else
        print_warning "Backend not yet responding on port ${APP_PORT} — may still be starting up"
    fi

    # Self-verify: run the install validator with --fix to auto-remediate the
    # three safe gaps it knows about (cold-tier dir, EXSIEM_COLD_MASTER_KEY,
    # pg_trgm extension). The installer already creates all three, but --fix
    # is a belt-and-suspenders for installs that hit a transient error during
    # one of those steps. Surface the final pass/fail count so the operator
    # sees install health at a glance instead of having to manually invoke it.
    # The root-owned copy staged before the tree was handed to the service
    # account (INS-10) — not $INSTALL_DIR/tools/validate-install.sh.
    if [[ -n "$TRUSTED_SCRIPT_DIR" && -f "$TRUSTED_SCRIPT_DIR/validate-install.sh" ]]; then
        echo ""
        print_step "Install self-verification"
        local _vlog="$EXSIEM_TMPDIR/validate.log"
        # Pass EXSIEM_URL so the validator hits the configured port, not :5000.
        # Run with --fix so we auto-remediate before reporting.
        if EXSIEM_URL="$(backend_scheme)://127.0.0.1:${APP_PORT}" EXSIEM_INSTALL_DIR="$INSTALL_DIR" \
           bash "$TRUSTED_SCRIPT_DIR/validate-install.sh" --fix > "$_vlog" 2>&1; then
            local _passed
            _passed=$(grep -c "✓" "$_vlog" 2>/dev/null || true)
            [[ "$_passed" =~ ^[0-9]+$ ]] || _passed=0
            print_success "Validator: $_passed checks passed (see $_vlog for details)"
        else
            local _failed
            _failed=$(grep -c "❌" "$_vlog" 2>/dev/null || true)
            [[ "$_failed" =~ ^[0-9]+$ ]] || _failed=0
            print_warning "Validator: $_failed check(s) failed — inspect $_vlog"
            print_warning "   Re-run: sudo bash $INSTALL_DIR/tools/validate-install.sh"
        fi
    else
        # Never silent: an install that was not self-verified says so.
        print_warning "Install self-verification skipped: no administrator-controlled tools/validate-install.sh was staged for root (see the staging warnings above). Run it yourself from a trusted checkout: sudo bash tools/validate-install.sh"
    fi
}

# ── OS kernel tuning (network + file-descriptor limits for 500K+ EPS) ─────────
tune_os() {
    print_step "OS kernel tuning (high-throughput SIEM)"

    # Always rewrite + reload sysctl so upgrades pick up newer values.
    # sysctl -p is itself idempotent. The previous "skip if file exists"
    # path left long-running installs stuck on old tuning across upgrades.

    mkdir -p /etc/sysctl.d   # absent on a minimal RHEL-family image
    cat > /etc/sysctl.d/99-exsiem.conf <<'SYSCTL'
# ExSIEM — kernel tuning for high-throughput SIEM (500K+ EPS)
net.core.somaxconn          = 32768
net.core.netdev_max_backlog = 5000
# Raise rmem_max so the syslog UDP listener can use its requested 64MB
# recv buffer. With the previous 16MB cap, the app called setRecvBufferSize(64MB)
# but the kernel silently capped to 16MB and bursts dropped packets at high EPS.
net.core.rmem_max           = 67108864
net.core.rmem_default       = 16777216
net.core.wmem_max           = 67108864
net.core.wmem_default       = 16777216
net.ipv4.tcp_rmem           = 4096 65536 67108864
net.ipv4.tcp_wmem           = 4096 65536 67108864
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen       = 3
# Bump udp_mem ceiling — page-units — so the UDP stack has headroom for
# the larger per-socket recv buffers above.
net.ipv4.udp_mem            = 102400 873800 67108864
vm.swappiness               = 10
vm.dirty_ratio              = 15
vm.dirty_background_ratio   = 5
fs.file-max                 = 2097152
fs.nr_open                  = 1048576
SYSCTL

    sysctl -p /etc/sysctl.d/99-exsiem.conf >/dev/null 2>&1 || true

    # File-descriptor limits for the exsiem service user
    if ! grep -q "ExSIEM" /etc/security/limits.conf 2>/dev/null; then
        cat >> /etc/security/limits.conf <<LIMITS

# ExSIEM SIEM high-throughput limits
${SERVICE_USER} soft nofile 1048576
${SERVICE_USER} hard nofile 1048576
${SERVICE_USER} soft nproc  65536
${SERVICE_USER} hard nproc  65536
LIMITS
    fi

    print_success "OS kernel tuning applied"
}

# ── PostgreSQL performance tuning ──────────────────────────────────────────────
tune_postgresql() {
    print_step "PostgreSQL performance tuning"
    # Only the root-owned copy staged from the administrator's source tree
    # (stage_trusted_root_scripts) — never $INSTALL_DIR/scripts/pg-tune.sh,
    # which the service account can rewrite (INS-11).
    local tune_script="${TRUSTED_SCRIPT_DIR:+$TRUSTED_SCRIPT_DIR/pg-tune.sh}"
    if [[ -n "$tune_script" && -f "$tune_script" ]]; then
        bash "$tune_script" || print_warning "pg-tune.sh encountered a non-fatal error"
    else
        print_warning "No administrator-controlled scripts/pg-tune.sh to run as root — skipping PostgreSQL tuning (run it yourself from a trusted checkout: sudo bash scripts/pg-tune.sh)"
    fi
}

# ── Entry point ────────────────────────────────────────────────────────────────
main() {
    # Parse arguments first (before logging banner, so --help exits cleanly)
    parse_args "$@"
    if [[ "$NETWORK_OFFLINE" == "true" && "$FORCE_PULL" == "true" ]]; then
        echo "ERROR: --offline and --pull contradict each other: --pull fetches from GitHub, --offline forbids any network use." >&2
        exit 1
    fi

    # Re-validate identifiers AFTER parsing: --db-name/--db-user override the
    # values validated at script start and then flow into SQL heredocs / psql -c
    # and config templates. Without a post-parse check a hostile flag (e.g.
    # --db-name 'x; DROP DATABASE ...--') would reach those unchecked.
    [[ "$DB_NAME" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { echo "ERROR: --db-name must be a valid PostgreSQL identifier (a-z, 0-9, _)" >&2; exit 1; }
    [[ "$DB_USER" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { echo "ERROR: --db-user must be a valid PostgreSQL identifier (a-z, 0-9, _)" >&2; exit 1; }
    [[ "$APP_PORT" =~ ^[0-9]{1,5}$ ]] && (( APP_PORT >= 1 && APP_PORT <= 65535 )) || { echo "ERROR: --port must be an integer 1-65535" >&2; exit 1; }

    clear 2>/dev/null || true
    echo -e "${BOLD}"
    echo "╔═══════════════════════════════════════════════════╗"
    echo "║     ExSIEM — Production Installer                 ║"
    echo "║     Ubuntu 22.04 / 24.04 / 26.04 LTS              ║"
    echo "║     RHEL / Rocky Linux / AlmaLinux 9 and 10       ║"
    echo "╚═══════════════════════════════════════════════════╝"
    echo -e "${NC}"

    check_root
    check_os
    preflight_checks

    # Deployment mode must be selected before installing packages so that
    # database-only nodes can skip Node.js entirely.
    select_deployment_mode

    # Every mode-specific input — CLI or interactive — is validated in one place,
    # and a remote database's credentials are resolved, while the host is still
    # untouched (INS-01, INS-02).
    resolve_mode_inputs

    # Root runs two scripts from the source tree; stage root-owned copies of them
    # now, from an administrator-controlled tree only (INS-10, INS-11).
    stage_trusted_root_scripts

    # The service account is checked while the host is untouched (INS-24).
    if [[ "$DEPLOY_MODE" != "database" ]]; then
        local _why
        if ! _why=$(service_account_acceptable "$SERVICE_USER"); then
            print_error "Refusing service user '${SERVICE_USER}': ${_why}. Choose a dedicated account name with --service-user (it is created for you)."
            exit 1
        fi
    fi

    # How the web front door is reached (H-03): decided — or refused — here,
    # while the host is still untouched, so a missing flag costs nothing.
    select_transport_policy

    # F-002: in offline mode, validate ALL prerequisites before any host mutation
    # (tune_os writes sysctl/limits below). Fails fast + leaves the host unchanged.
    offline_preflight

    update_system
    tune_os

    # Database nodes don't need Node.js
    if [[ "$DEPLOY_MODE" != "database" ]]; then
        install_nodejs
    fi

    # A remote database needs only the client here: no local server, no tuning,
    # no local role or database (INS-01).
    if db_is_remote; then
        install_postgresql_client
    else
        install_postgresql
    fi

    # Database mode: configure PostgreSQL, print summary, and exit — no Node.js app needed.
    if [[ "$DEPLOY_MODE" == "database" ]]; then
        setup_database_node
        display_summary
        exit 0
    fi

    db_is_remote || tune_postgresql
    install_nginx
    create_system_user
    if db_is_remote; then
        setup_remote_database
    else
        setup_database
    fi
    setup_application
    setup_self_signed_tls
    create_env_config
    init_database
    retire_mock_ai
    _selinux_relabel_install
    create_systemd_service
    configure_nginx
    setup_cert_ui
    setup_log_rotation
    setup_backup
    create_update_script
    _rhel_link_helpers_for_sudo
    _selinux_relabel_install

    display_summary
}

# Only run the installer when executed directly — allows `source install.sh` to
# load the functions (e.g. resolve_source_root) for unit testing without running.
if [[ "${BASH_SOURCE[0]:-$0}" == "${0}" ]]; then
    main "$@"
fi
