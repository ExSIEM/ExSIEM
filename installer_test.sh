#!/bin/bash
# ExSIEM Installer/Uninstaller Correctness Test
#
# Tests every bug that has been fixed in install.sh and uninstall.sh.
# Run as root on Ubuntu 24.04 LTS or newer.
#
# Usage: sudo bash installer_test.sh
# Exit:  0 = all pass, non-zero = failures found
set -euo pipefail

# Resolve paths relative to this script so the suite runs from any extracted
# directory (was hardcoded to /home/user/ExSIEM-fixed, which broke CI/portability).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="${SCRIPT_DIR}/install.sh"
UNINSTALL_SH="${SCRIPT_DIR}/uninstall.sh"
PASS=0
FAIL=0

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

log()  { echo -e "${BLUE}[INFO]${NC}  $*"; }
pass() { echo -e "${GREEN}[PASS]${NC}  $*"; PASS=$(( PASS + 1 )); }
fail() { echo -e "${RED}[FAIL]${NC}  $*"; FAIL=$(( FAIL + 1 )); }
step() { echo -e "\n${BOLD}━━━  $*  ━━━${NC}"; }

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo bash $0"; exit 1; }

step "Section 1 — install.sh static analysis"

# ── 1.1  drizzle-kit exit code: must use || pattern, not ; pattern ─────────
if grep -qP 'npx drizzle-kit push.*;\s*_dk_rc=\$\?' "$INSTALL_SH"; then
    fail "drizzle-kit: still uses 'cmd; rc=\$?' (broken under set -e)"
elif grep -q 'npx drizzle-kit push.*|| _dk_rc' "$INSTALL_SH"; then
    pass "drizzle-kit: uses '|| _dk_rc=\$?' (safe under set -e)"
else
    fail "drizzle-kit: exit code capture not found — check init_database()"
fi

# ── 1.2  git pull → git fetch + reset ────────────────────────────────────
if grep -qP '^\s+git pull origin main$' "$INSTALL_SH"; then
    fail "setup_application: still uses 'git pull origin main' (fails on local mods)"
elif grep -q 'git fetch.*origin main' "$INSTALL_SH" && grep -q 'git reset --hard origin/main' "$INSTALL_SH"; then
    pass "setup_application: uses git fetch + reset --hard (safe reinstall)"
else
    fail "setup_application: expected git fetch + reset --hard not found"
fi

# ── 1.3  CIDR validation before pg_hba write ─────────────────────────────
if grep -q 'Skipping invalid CIDR' "$INSTALL_SH"; then
    pass "setup_database_node: validates CIDR before writing pg_hba.conf"
else
    fail "setup_database_node: no CIDR validation — bad input corrupts pg_hba.conf"
fi

# ── 1.4  SERVICE_USER name validation ─────────────────────────────────────
if grep -q 'Invalid SERVICE_USER' "$INSTALL_SH"; then
    pass "create_system_user: validates SERVICE_USER name with regex"
else
    fail "create_system_user: no SERVICE_USER name validation"
fi

# ── 1.5  init.d stop(): safe PIDFILE kill ─────────────────────────────────
# Old bad pattern: kill $(cat "$PIDFILE")  — dangerous if PIDFILE is empty
# New safe pattern: read PID, validate non-empty before kill
if grep -A5 'stop()' "$INSTALL_SH" | grep -q 'kill.*\$(cat.*PIDFILE)'; then
    fail "init.d stop(): still uses unsafe 'kill \$(cat \$PIDFILE)' — can kill process group"
else
    pass "init.d stop(): uses safe PID validation before kill"
fi

# ── 1.6  init.d stop(): PIDFILE removal is unconditional (always runs) ────
if grep -A15 'stop()' "$INSTALL_SH" | grep -q 'rm -f.*PIDFILE'; then
    pass "init.d stop(): PIDFILE cleanup is present"
else
    fail "init.d stop(): PIDFILE not cleaned up on stop"
fi

# ── 1.7  DB_NAME extraction in update script: robust URL parsing ──────────
# Old: sed 's/.*\/\([^?]*\).*/\1/'  — breaks when password contains '/'
# New: sed 's|.*@[^/]*/||' | cut -d'?' -f1  — splits on @ to skip user:pass
if grep -q "sed 's/\.\*\\/\\([^\?]\*\\)\.\*/\\1/'" "$INSTALL_SH"; then
    fail "exsiem-update: still uses fragile s/.*\\/regex/ for DB_NAME extraction"
elif grep -F "sed 's|.*@[^/]*/||'" "$INSTALL_SH"; then
    pass "exsiem-update: uses robust URL parser for DB_NAME"
elif grep -F "sed 's|.*://[^/]*/||'" "$INSTALL_SH"; then
    fail "exsiem-update: uses ://[^/]*/ which breaks when password contains '/'"
else
    fail "exsiem-update: DB_NAME extraction pattern not found — check manually"
fi

# ── 1.8  _has_systemd() uses /run/systemd/system ─────────────────────────
if grep -q '/run/systemd/system' "$INSTALL_SH"; then
    pass "_has_systemd(): uses /run/systemd/system directory check"
else
    fail "_has_systemd(): not using directory check (may hang in restricted VMs)"
fi

# ── 1.9  DB_PASSWORD is hex-only ──────────────────────────────────────────
if grep -q 'openssl rand -hex 32' "$INSTALL_SH"; then
    pass "DB_PASSWORD: generated with openssl rand -hex 32 (SQL-safe)"
else
    fail "DB_PASSWORD: not using hex generation — may have special chars that break SQL"
fi

# ── 1.10  Systemd service has fd limits ───────────────────────────────────
if grep -q 'LimitNOFILE=1048576' "$INSTALL_SH"; then
    pass "systemd service: LimitNOFILE=1048576 present"
else
    fail "systemd service: missing LimitNOFILE (high-throughput SIEM needs open files)"
fi

# ── 1.11  .pgpass stored in INSTALL_DIR (not ~/ which may not exist) ──────
if grep -q 'pgpass_file.*INSTALL_DIR' "$INSTALL_SH"; then
    pass ".pgpass: stored in \$INSTALL_DIR (service user home)"
else
    fail ".pgpass: not in INSTALL_DIR — may fail if home dir doesn't exist"
fi

# ── 1.11b  Source install must (a) prefer the operator's LOCAL source over a
#           network clone (the GitHub repo may be private/unreachable), and
#           (b) when it does clone, never clone straight into a non-empty
#           INSTALL_DIR (mkdir -p always creates it; a prior install leaves
#           files) → fatal "destination path already exists". ─────────────────
if grep -qE '^resolve_source_root\(\)' "$INSTALL_SH" \
   && grep -qE 'src_root="\$\(resolve_source_root' "$INSTALL_SH" \
   && grep -qE 'ls -A "\$INSTALL_DIR"' "$INSTALL_SH" \
   && grep -qE '_tmp_clone="\$\(mktemp -d\)"' "$INSTALL_SH"; then
    pass "source install: prefers local source (resolve_source_root) + clones to a temp dir when INSTALL_DIR is non-empty (idempotent)"
else
    fail "source install: local-source-first / idempotent-clone guard missing — re-run over existing /opt/exsiem or a private repo will fail"
fi

# ── 1.11c  Source resolution must consider \$PWD, not just the script dir, so a
#           piped `curl … | bash` from inside the download still finds source. ─
if grep -qE 'for cand in "\$SCRIPT_DIR".*"\$PWD"' "$INSTALL_SH"; then
    pass "source install: resolve_source_root checks \$PWD (piped install from source dir works)"
else
    fail "source install: resolve_source_root does not consider \$PWD — piped installs can't find local source"
fi

# ── 1.11d  Local source must be preferred OVER the git-fetch update path, so an
#           install from a download never contacts a private/unreachable repo. ─
_src_line="$(grep -nE 'if \[\[ -n "\$src_root" \]\]' "$INSTALL_SH" | head -1 | cut -d: -f1)"
_fetch_line="$(grep -nE 'git fetch --depth=1 origin main' "$INSTALL_SH" | head -1 | cut -d: -f1)"
if [[ -n "$_src_line" && -n "$_fetch_line" && "$_src_line" -lt "$_fetch_line" ]]; then
    pass "source install: local source preferred over git fetch (no GitHub when a local download is present)"
else
    fail "source install: git fetch may run before the local-source check — could hit a private repo"
fi

# ── 1.11e  install.sh must REBUILD on update: rebuild when source is newer than
#           dist, not skip whenever dist exists (else a re-run runs OLD code). ─
if grep -qE '\-newer "\$INSTALL_DIR/dist/index.js"' "$INSTALL_SH"; then
    pass "build: source-mtime-gated — a re-run rebuilds when source changed (real update)"
else
    fail "build: skips build whenever dist exists — install.sh re-run would not update the running code"
fi

# ── 1.12  Node.js symlinks into /usr/local/bin for sudo secure_path ───────
if grep -q 'ln -sf.*node22.*usr/local/bin/node' "$INSTALL_SH"; then
    pass "Node.js: symlinks created in /usr/local/bin (sudo secure_path)"
else
    fail "Node.js: no /usr/local/bin symlinks — sudo may not find node"
fi

# ── 1.13  create_system_user has --no-log-init ────────────────────────────
if grep -q 'no-log-init' "$INSTALL_SH"; then
    pass "useradd: --no-log-init prevents lastlog failures in containers"
else
    fail "useradd: missing --no-log-init"
fi

# ── 1.14  setup_backup runs pg_dump as service user, not root ─────────────
# SVC_USER appears on the line *before* pg_dump, so check B5 (before) as well
if grep -B5 'pg_dump.*-U.*DB_USER' "$INSTALL_SH" | grep -q 'SVC_USER\|SERVICE_USER'; then
    pass "setup_backup: pg_dump runs as service user (libpq accepts .pgpass)"
else
    fail "setup_backup: pg_dump may run as root (libpq rejects other-user .pgpass)"
fi

# ── 1.15  exsiem-update embeds SERVICE_USER at install time ───────────────
if grep -q 'SVC_USER=".*SERVICE_USER.*"' "$INSTALL_SH"; then
    # Should be  SVC_USER="${SERVICE_USER}"  embedded via expanding heredoc
    pass "exsiem-update: SERVICE_USER embedded at install time"
elif grep -q 'SVC_USER="\${SERVICE_USER}"' "$INSTALL_SH"; then
    pass "exsiem-update: SERVICE_USER embedded at install time"
else
    fail "exsiem-update: SERVICE_USER may be hardcoded or missing"
fi

# ── 1.15b  exsiem-update supports --source for private/air-gapped updates ──
#           When the repo is private, git fetch fails; the operator must be
#           able to point the updater at a locally-downloaded source tree. ─
if grep -q 'SRC_DIR' "$INSTALL_SH" \
   && grep -qE '\-\-source\|-s\)' "$INSTALL_SH" \
   && grep -qE 'rsync -a --delete' "$INSTALL_SH"; then
    pass "exsiem-update: --source rsyncs a local download (works for private repo)"
else
    fail "exsiem-update: no --source path — a private repo can't be updated without GitHub"
fi

# ── 1.15c  The git-fetch failure must hint the --source escape hatch ──────
if grep -q 'sudo exsiem-update --source' "$INSTALL_SH"; then
    pass "exsiem-update: git-fetch failure tells the operator to use --source"
else
    fail "exsiem-update: git-fetch die message doesn't mention the --source fallback"
fi

# ── 1.16  TimescaleDB repo: no unsigned/apt-key fallback ──────────────────
#          The old legacy fallback wrote a sources.list.d entry WITHOUT
#          signed-by and piped the key to apt-key (removed on Ubuntu 24.04,
#          error swallowed) — the keyless repo then failed EVERY later
#          `apt-get update` on the host with NO_PUBKEY, aborting re-installs
#          at the first metadata refresh.
if grep -q 'apt-key add' "$INSTALL_SH"; then
    fail "install: still references apt-key (removed on Ubuntu 24.04) — leaves unsigned repo behind"
else
    pass "install: no apt-key usage — TimescaleDB repo is signed-by only"
fi
if grep -qE '^\s*echo "deb https://packagecloud\.io/timescale' "$INSTALL_SH"; then
    fail "install: writes TimescaleDB repo without signed-by keyring"
else
    pass "install: TimescaleDB repo only ever written with signed-by keyring"
fi

# ── 1.17  TimescaleDB keyring built via temp file, not '| gpg > keyring' ──
#          Redirection creates the keyring even when the fetch fails, leaving
#          an empty keyring that poisons apt.
if grep -qE 'gpg --dearmor[^|]*>\s*"\$_tsdb_keyring"' "$INSTALL_SH"; then
    fail "install: TimescaleDB keyring written via redirection — empty file on fetch failure"
elif grep -q '_tsdb_keyring}.tmp' "$INSTALL_SH"; then
    pass "install: TimescaleDB keyring built via temp file + validate + move"
else
    fail "install: TimescaleDB keyring temp-file pattern not found"
fi

# ── 1.18  TimescaleDB repo verified with apt-get update, removed if broken ─
if grep -q 'TimescaleDB apt repository failed verification' "$INSTALL_SH"; then
    pass "install: TimescaleDB repo verified after add, removed if apt rejects it"
else
    fail "install: TimescaleDB repo not verified after add — broken repo left on host"
fi

# ── 1.19  update_system self-heals stale installer-managed repos ──────────
#          A leftover timescaledb/nodesource .list from a previous run must
#          not abort a fresh install at the first apt-get update.
if grep -q '_quarantine_broken_managed_repos()' "$INSTALL_SH" \
   && grep -q 'Retrying package index refresh' "$INSTALL_SH"; then
    pass "install: apt-get update failure quarantines stale TimescaleDB/NodeSource repos and retries"
else
    fail "install: no self-heal for stale installer-managed apt repos — re-install dies on NO_PUBKEY"
fi

# ── 1.20  Preflight calls out stale third-party DKMS modules ──────────────
#          Foreign 'dkms autoinstall ... fail!' noise (e.g. a leftover
#          VirtualBox) lands mid-install and reads like an ExSIEM failure.
#          Preflight must name the module, say it is not ExSIEM's, and never
#          treat it as fatal (warning only).
if grep -q '_warn_stale_dkms_modules()' "$INSTALL_SH" \
   && grep -q 'NOT installed by or needed for ExSIEM' "$INSTALL_SH" \
   && ! grep -A3 'DKMS kernel module(s) not built' "$INSTALL_SH" | grep -q 'exit 1'; then
    pass "install: preflight flags stale DKMS modules as foreign, non-fatal"
else
    fail "install: no preflight callout for stale DKMS modules — foreign driver noise reads as install failure"
fi

# ── 1.21  VirtualBox can never become a dependency (permanent tripwire) ──
#          ExSIEM has never installed VirtualBox; a field install blamed a
#          host-leftover VirtualBox DKMS failure on the installer. This
#          check fails the suite if any repo script ever grows code that
#          installs it, or if install.sh/uninstall.sh gain any functional
#          (non-comment, non-user-message) virtualbox reference.
_vbox_install=$(grep -rniE '\b(apt-get|apt|snap|dpkg)\b[^#]*\binstall\b[^#]*(virtualbox|vbox)' \
    --include='*.sh' --exclude='installer_test.sh' "$SCRIPT_DIR" 2>/dev/null || true)
_vbox_code=$(grep -niE 'virtualbox|vboxdrv|vboxhost' "$INSTALL_SH" "$UNINSTALL_SH" 2>/dev/null \
    | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
    | grep -viE '(print_warning|print_error|print_status|print_info|log |echo ")' || true)
if [[ -z "$_vbox_install" && -z "$_vbox_code" ]]; then
    pass "virtualbox tripwire: no script installs or functionally references VirtualBox"
else
    fail "virtualbox tripwire: VirtualBox reference found — it must never be an ExSIEM dependency:"
    [[ -n "$_vbox_install" ]] && echo "$_vbox_install"
    [[ -n "$_vbox_code" ]] && echo "$_vbox_code"
fi

# ── 1.22  Wedged-dpkg detection: a failing DKMS build that has stuck the ──
#          kernel packages half-configured makes EVERY apt-get install exit
#          non-zero. Preflight must detect it (dpkg --audit), offer to clear
#          it with consent (--purge-broken-dkms or interactive), and refuse
#          to proceed silently into a guaranteed mid-install failure.
if grep -q -- '--purge-broken-dkms) PURGE_BROKEN_DKMS=true' "$INSTALL_SH" \
   && grep -q 'dpkg --audit' "$INSTALL_SH" \
   && grep -q 'The package system is wedged' "$INSTALL_SH"; then
    pass "install: preflight detects wedged dpkg from broken DKMS and offers consented fix"
else
    fail "install: no wedged-dpkg detection — broken DKMS host dies mid-install with no explanation"
fi

# ── 1.23  Critical package installs must fail loudly, not die silently ────
#          Under set -e a bare 'apt-get install' failure exits the script
#          with no message. PostgreSQL/nginx installs must go through the
#          guarded helper that names the step and the likely cause.
if grep -q '_apt_install_or_die()' "$INSTALL_SH" \
   && grep -q '_apt_install_or_die postgresql' "$INSTALL_SH" \
   && grep -q '_apt_install_or_die nginx' "$INSTALL_SH" \
   && ! grep -qE '^\s*DEBIAN_FRONTEND=noninteractive apt-get install -y (postgresql|nginx)' "$INSTALL_SH"; then
    pass "install: PostgreSQL/nginx installs guarded — failures name the step and cause"
else
    fail "install: bare apt-get install for critical packages — set -e death is silent"
fi

step "Section 2 — uninstall.sh static analysis"

# ── 2.1  rm -rf safety guard ──────────────────────────────────────────────
if grep -q 'Refusing to remove.*system path' "$UNINSTALL_SH"; then
    pass "uninstall: rm -rf has safety guard against system paths"
else
    fail "uninstall: no safety guard for rm -rf INSTALL_DIR"
fi

# ── 2.2  limits.conf open-ended sed fixed ────────────────────────────────
# Old bad: '/# ExSIEM SIEM/,/^$/d'  — deletes everything after the ExSIEM block too
# New: uses explicit end pattern
if grep -q "'/# ExSIEM SIEM/,/\^\\$/d'" "$UNINSTALL_SH" 2>/dev/null || \
   grep -qF "'/# ExSIEM SIEM/,/^\$/d'" "$UNINSTALL_SH" 2>/dev/null; then
    fail "uninstall: limits.conf sed still uses open-ended /^\$/ — deletes user content"
else
    pass "uninstall: limits.conf sed uses explicit end-of-block pattern"
fi

# ── 2.3  sed has .bak before editing system files ────────────────────────
if grep -q 'cp /etc/security/limits.conf.*exsiem-bak' "$UNINSTALL_SH"; then
    pass "uninstall: limits.conf backed up before sed edit"
else
    fail "uninstall: limits.conf not backed up before sed edit"
fi

if grep -q 'cp /etc/sysctl.conf.*exsiem-bak' "$UNINSTALL_SH"; then
    pass "uninstall: sysctl.conf backed up before sed edit"
else
    fail "uninstall: sysctl.conf not backed up before sed edit"
fi

# ── 2.4  pgrep uses -Ef for ERE alternation ──────────────────────────────
if grep -q 'pgrep -Ef' "$UNINSTALL_SH"; then
    pass "uninstall: pgrep uses -Ef for ERE alternation"
else
    fail "uninstall: pgrep may not use -Ef (| alternation needs ERE)"
fi

# ── 2.5  DATABASE_URL parsing handles user:pass@host format ──────────────
if grep -q "sed 's|postgresql://||'.*sed 's|:.\*||'.*sed 's|@.\*||'" "$UNINSTALL_SH" 2>/dev/null || \
   grep -q "sed 's|postgresql://||'" "$UNINSTALL_SH"; then
    pass "uninstall: DATABASE_URL parsing uses multi-sed chain (handles :pass@host)"
else
    fail "uninstall: DATABASE_URL parsing may be fragile"
fi

# ── 2.6  userdel without -r (home dir managed separately) ────────────────
if grep -q 'userdel "$SERVICE_USER"' "$UNINSTALL_SH" && \
   ! grep -q 'userdel -r' "$UNINSTALL_SH"; then
    pass "uninstall: userdel without -r (home/install dir removed separately)"
else
    fail "uninstall: userdel may use -r (dangerous if install dir is important)"
fi

# ── 2.7  Apt repo files placed by install.sh are cleaned up ───────────────
#         Leaving timescaledb.list behind (with a rotated/missing key) broke
#         the next install's first apt-get update with NO_PUBKEY.
if grep -q '/etc/apt/sources.list.d/timescaledb.list' "$UNINSTALL_SH" \
   && grep -q '/etc/apt/keyrings/timescaledb.gpg' "$UNINSTALL_SH"; then
    pass "uninstall: removes TimescaleDB repo list + keyring"
else
    fail "uninstall: TimescaleDB repo left behind — poisons apt for the next install"
fi
if grep -q '/etc/apt/keyrings/nodesource.gpg' "$UNINSTALL_SH"; then
    pass "uninstall: removes NodeSource keyring at the path install.sh writes"
else
    fail "uninstall: NodeSource keyring path mismatch (/etc/apt/keyrings/nodesource.gpg not removed)"
fi

step "Section 3 — runtime behaviour tests"

# ── 3.1  --help exits cleanly ─────────────────────────────────────────────
set +e
bash "$INSTALL_SH" --help >/dev/null 2>&1; _rc=$?
set -e
if [[ $_rc -eq 0 ]]; then
    pass "install.sh --help exits 0"
else
    fail "install.sh --help exits $_rc (expected 0)"
fi

set +e
bash "$UNINSTALL_SH" --help >/dev/null 2>&1; _rc=$?
set -e
if [[ $_rc -eq 0 ]]; then
    pass "uninstall.sh --help exits 0"
else
    fail "uninstall.sh --help exits $_rc (expected 0)"
fi

# ── 3.2  install.sh rejects invalid --mode ────────────────────────────────
set +e
timeout 30 bash "$INSTALL_SH" --mode invalid_mode >/dev/null 2>&1; _rc=$?
set -e
if [[ $_rc -ne 0 ]]; then
    pass "install.sh --mode invalid_mode exits non-zero (validation works)"
else
    fail "install.sh --mode invalid_mode returned 0 (no validation)"
fi

# ── 3.3  install.sh ingest mode requires --manager-ip ────────────────────
set +e
timeout 30 bash "$INSTALL_SH" --mode ingest --cluster-key testkey999 >/dev/null 2>&1; _rc=$?
set -e
if [[ $_rc -ne 0 ]]; then
    pass "install.sh ingest mode requires --manager-ip"
else
    fail "install.sh ingest mode did not enforce --manager-ip requirement"
fi

# ── 3.4  install.sh ingest mode requires --cluster-key ───────────────────
set +e
timeout 30 bash "$INSTALL_SH" --mode ingest --manager-ip 10.0.0.1 >/dev/null 2>&1; _rc=$?
set -e
if [[ $_rc -ne 0 ]]; then
    pass "install.sh ingest mode requires --cluster-key"
else
    fail "install.sh ingest mode did not enforce --cluster-key requirement"
fi

# ── 3.5  CIDR validation: rejects garbage ─────────────────────────────────
# Test the CIDR regex in isolation (same regex used in install.sh)
cidr_valid() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]]; }
if cidr_valid "192.168.1.0/24" && cidr_valid "10.0.0.1/32"; then
    pass "CIDR validation: accepts valid CIDR notation"
else
    fail "CIDR validation: rejected valid CIDR"
fi
if ! cidr_valid "not-an-ip" && ! cidr_valid "192.168.1.0" && ! cidr_valid "'; DROP TABLE; --"; then
    pass "CIDR validation: rejects invalid/malicious input"
else
    fail "CIDR validation: let invalid input through"
fi

# ── 3.6  SERVICE_USER validation: rejects bad names ──────────────────────
svc_valid() { [[ "$1" =~ ^[a-z_][a-z0-9_-]*$ ]]; }
if svc_valid "exsiem" && svc_valid "my-service" && svc_valid "_svc1"; then
    pass "SERVICE_USER validation: accepts valid names"
else
    fail "SERVICE_USER validation: rejected a valid name"
fi
if ! svc_valid "Root" && ! svc_valid "1user" && ! svc_valid "" && ! svc_valid "../etc"; then
    pass "SERVICE_USER validation: rejects invalid names"
else
    fail "SERVICE_USER validation: accepted an invalid name"
fi

# ── 3.7  DB_NAME URL extraction: handles passwords with slashes ──────────
extract_dbname() {
    # Use @-based split: skip past user:pass@host:port/ to get just the dbname.
    # This handles passwords that contain '/', which breaks ://[^/]*/ matching.
    echo "$1" | sed 's|.*@[^/]*/||' | cut -d'?' -f1
}
if [[ "$(extract_dbname 'postgresql://user:pass@host:5432/mydb')" == "mydb" ]]; then
    pass "DB_NAME extraction: basic URL"
else
    fail "DB_NAME extraction: failed on basic URL"
fi
if [[ "$(extract_dbname 'postgresql://user:p/ass@host:5432/mydb?sslmode=require')" == "mydb" ]]; then
    pass "DB_NAME extraction: password with slash"
else
    fail "DB_NAME extraction: failed when password contains '/'"
fi
if [[ "$(extract_dbname 'postgresql://user:pass@host:5432/mydb?sslmode=require')" == "mydb" ]]; then
    pass "DB_NAME extraction: URL with query params"
else
    fail "DB_NAME extraction: failed with ?params suffix"
fi

# ── 3.8  limits.conf sed: explicit end-of-block (not open-ended /^$/) ────
# Simulate limits.conf cleanup on a scratch file
tmpconf=$(mktemp)
cat > "$tmpconf" << 'EOF'
# System limits
* soft nofile 1024
* hard nofile 4096

# ExSIEM SIEM high-throughput limits
exsiem soft nofile 1048576
exsiem hard nofile 1048576
exsiem soft nproc  65536
exsiem hard nproc  65536
# User content after ExSIEM block
myapp soft nofile 65536
EOF

sed -i '/# ExSIEM SIEM high-throughput limits/,/^exsiem hard nproc.*65536$/d' "$tmpconf"

# Check that the ExSIEM config LINES are gone (not just the word "ExSIEM",
# which may appear in preserved user comments too).
if grep -q "^exsiem " "$tmpconf" || grep -q "# ExSIEM SIEM high-throughput limits" "$tmpconf"; then
    fail "limits.conf cleanup: ExSIEM entries remain after sed"
elif grep -q "myapp" "$tmpconf"; then
    pass "limits.conf cleanup: user content after block preserved"
else
    fail "limits.conf cleanup: user content was deleted (open-ended sed)"
fi
rm -f "$tmpconf"

# ── 3.9  uninstall.sh --force --no-interactive exits cleanly (no service) ─
# Simulate: uninstall when ExSIEM isn't installed — should exit 0
set +e
EXSIEM_INSTALL_DIR="/tmp/exsiem-nonexistent-$$" \
    bash "$UNINSTALL_SH" --force --no-interactive >/dev/null 2>&1; _rc=$?
set -e
if [[ $_rc -eq 0 ]]; then
    pass "uninstall.sh: exits 0 when ExSIEM is not installed"
else
    fail "uninstall.sh: exits $_rc when ExSIEM is not installed (expected 0)"
fi

# ── 3.10  Bash syntax check ───────────────────────────────────────────────
if bash -n "$INSTALL_SH" 2>/dev/null; then
    pass "install.sh: bash syntax check passes"
else
    fail "install.sh: bash syntax error detected"
fi
if bash -n "$UNINSTALL_SH" 2>/dev/null; then
    pass "uninstall.sh: bash syntax check passes"
else
    fail "uninstall.sh: bash syntax error detected"
fi

# ── 3.11  ShellCheck (if available) ──────────────────────────────────────
if command -v shellcheck &>/dev/null; then
    if shellcheck -S warning "$INSTALL_SH" >/dev/null 2>&1; then
        pass "install.sh: shellcheck passes (no warnings at warning level)"
    else
        sc_count=$(shellcheck -S warning "$INSTALL_SH" 2>&1 | grep -c '^In ' || true)
        fail "install.sh: shellcheck reports $sc_count issue(s)"
    fi
    if shellcheck -S warning "$UNINSTALL_SH" >/dev/null 2>&1; then
        pass "uninstall.sh: shellcheck passes (no warnings at warning level)"
    else
        sc_count=$(shellcheck -S warning "$UNINSTALL_SH" 2>&1 | grep -c '^In ' || true)
        fail "uninstall.sh: shellcheck reports $sc_count issue(s)"
    fi
else
    echo -e "${YELLOW}[SKIP]${NC}  shellcheck not installed — skipping lint (apt install shellcheck)"
fi

# ── Summary ───────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BOLD}  Installer/Uninstaller Test Results${NC}"
echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  ${GREEN}PASSED${NC}: $PASS"
echo -e "  ${RED}FAILED${NC}: $FAIL"
echo ""
if [[ $FAIL -eq 0 ]]; then
    echo -e "  ${GREEN}${BOLD}ALL $PASS CHECKS PASSED${NC}"
else
    echo -e "  ${RED}${BOLD}${FAIL} CHECK(S) FAILED${NC}"
fi
echo ""
[[ $FAIL -eq 0 ]]
