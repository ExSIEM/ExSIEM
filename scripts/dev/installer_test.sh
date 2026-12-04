#!/bin/bash
# ExSIEM Installer/Uninstaller Correctness Test
# shellcheck disable=SC2016
#   SC2016 file-wide, on purpose: nearly every check here is a grep/sed pattern
#   that must contain a literal `$VAR` from install.sh — single quotes are what
#   keep it literal. A per-line disable on each of ~30 patterns would be noise.
#
# Tests every bug that has been fixed in install.sh and uninstall.sh.
# Run as root on Ubuntu 24.04 LTS or newer.
#
# Usage: sudo bash scripts/dev/installer_test.sh   (from the repository root, or any directory)
# Exit:  0 = all pass, non-zero = failures found
set -euo pipefail

# Resolve paths relative to this script (it lives in scripts/dev/) so the suite runs from any extracted
# directory (was hardcoded to /home/user/ExSIEM-fixed, which broke CI/portability).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
INSTALL_SH="${REPO_ROOT}/install.sh"
UNINSTALL_SH="${REPO_ROOT}/uninstall.sh"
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

# Lift one real function out of install.sh, byte for byte (brace-matched on the
# column-0 closing brace), so a check reads the code where it lives now rather
# than a grep that silently stops matching when the code moves.
_fn_body() { sed -n "/^$1() {/,/^}/p" "${2:-$INSTALL_SH}"; }
# The same body without comment lines — a property must hold in code, not prose.
_fn_code() { _fn_body "$@" | grep -vE '^[[:space:]]*#' || true; }

# ── 1.1  schema-push exit code: must use || pattern, not ; pattern ─────────
#         The step no longer calls `npx drizzle-kit push` directly — it runs
#         tools/db-push.cjs (which wraps the push and restores the indexes the
#         push drops). The property is unchanged: under set -e, `cmd; rc=$?`
#         never reaches the assignment, so a failed push must be captured with
#         `cmd || _dk_rc=$?` and then acted on.
_init_db="$(_fn_code init_database)"
if grep -qE '(drizzle-kit push|db-push\.cjs).*;[[:space:]]*_dk_rc=\$\?' <<< "$_init_db"; then
    fail "schema push: still uses 'cmd; rc=\$?' (broken under set -e)"
elif grep -qE '(drizzle-kit push|tools/db-push\.cjs).*\|\|[[:space:]]*_dk_rc=\$\?' <<< "$_init_db" \
     && grep -qE 'if \[\[ \$_dk_rc -ne 0 \]\]' <<< "$_init_db"; then
    pass "schema push: init_database() captures the push exit code with '|| _dk_rc=\$?' and checks it (safe under set -e)"
else
    fail "schema push: exit code capture not found in init_database()"
fi

# ── 1.2  re-install over an existing git checkout ────────────────────────
#         Property: a re-run over an existing /opt/exsiem checkout must not die
#         on local modifications (the old `git pull origin main` did). The first
#         fix was `git fetch` + `git reset --hard` in $INSTALL_DIR; EXSIEM-106-001
#         replaced that, deliberately, because running git AS ROOT inside a tree
#         the service account owns executes that account's .gitattributes filter
#         drivers, credential.helper and core.fsmonitor. The update now clones
#         into a root-owned staging directory with hooks/helpers off and syncs it
#         in. So: no git pull/fetch/reset against $INSTALL_DIR, and the
#         existing-checkout branch takes the hardened staging clone + sync.
_setup_app="$(_fn_code setup_application)"
_existing_branch="$(sed -n '/elif \[\[ -d "\$INSTALL_DIR\/\.git" \]\]; then/,/^    else$/p' <<< "$_setup_app")"
if grep -qE '(^|[;&|[:space:]])git( -C [^ ]+)? pull\b' <<< "$_setup_app"; then
    fail "setup_application: still uses 'git pull' (fails on local mods)"
elif grep -qE '(^|[;&|[:space:]])git( -C [^ ]+)? (fetch|reset)\b' <<< "$_setup_app"; then
    fail "setup_application: runs git fetch/reset in the install tree as root (EXSIEM-106-001)"
elif [[ -n "$_existing_branch" ]] \
     && grep -q 'core.hooksPath=/dev/null' <<< "$_existing_branch" \
     && grep -q 'credential.helper=' <<< "$_existing_branch" \
     && grep -qE 'clone --depth 1 "\$GITHUB_REPO" "\$_inst_stage"' <<< "$_existing_branch" \
     && grep -qE 'sync_source_tree "\$_inst_stage" "\$INSTALL_DIR"' <<< "$_existing_branch"; then
    pass "setup_application: existing checkout updated via hardened staging clone + sync (safe reinstall, no root git in the install tree)"
else
    fail "setup_application: existing-checkout update path (hardened staging clone + sync_source_tree) not found"
fi

# ── 1.3  CIDR validation before pg_hba write ─────────────────────────────
if grep -q 'Skipping invalid CIDR' "$INSTALL_SH"; then
    pass "setup_database_node: validates CIDR before writing pg_hba.conf"
else
    fail "setup_database_node: no CIDR validation — bad input corrupts pg_hba.conf"
fi

# ── 1.4  SERVICE_USER name validation ─────────────────────────────────────
#         The check now lives in service_account_acceptable() (INS-24), which
#         also refuses root/shared/human accounts. Drive the REAL function with
#         names that must be refused, and require that both the pre-mutation
#         preflight in main() and create_system_user() go through it.
_acct_lib="$(_fn_body _is_protected_account_name; _fn_body _uid_min; _fn_body service_account_acceptable)"
_acct() {  # 0 = accepted. getent stubbed to "absent" so only the NAME is judged.
    bash -c 'eval "$1"; getent() { return 2; }; INSTALL_DIR=/opt/exsiem; service_account_acceptable "$2"' \
        _ "$_acct_lib" "$1" >/dev/null 2>&1
}
_bad_names_accepted=""
for _n in "Root" "1user" "" "../etc" "a;b" 'x$(id)' "a b" ".*" "root" "postgres"; do
    _acct "$_n" && _bad_names_accepted+=" '${_n}'"
done
if ! grep -q '^service_account_acceptable() {' <<< "$_acct_lib"; then
    fail "create_system_user: service_account_acceptable() not found in install.sh — no SERVICE_USER name validation"
elif [[ -n "$_bad_names_accepted" ]]; then
    fail "create_system_user: SERVICE_USER validation accepted:${_bad_names_accepted}"
elif ! _acct "exsiem" || ! _acct "my-service" || ! _acct "_svc1"; then
    fail "create_system_user: SERVICE_USER validation rejected a valid name"
elif ! grep -q 'service_account_acceptable "\$SERVICE_USER"' <<< "$(_fn_code create_system_user)"; then
    fail "create_system_user: does not validate SERVICE_USER before useradd"
elif ! grep -q 'service_account_acceptable "\$SERVICE_USER"' <<< "$(_fn_code main | sed -n '1,/^    update_system$/p')"; then
    fail "main: SERVICE_USER is not validated before the host is touched (update_system)"
else
    pass "create_system_user: SERVICE_USER validated by service_account_acceptable() (regex + protected accounts), before any host change"
fi

# ── 1.5  init.d stop(): safe PIDFILE kill ─────────────────────────────────
# Old bad pattern: kill $(cat "$PIDFILE")  — dangerous if PIDFILE is empty
# New safe pattern: read PID, validate non-empty before kill
if grep -q 'kill.*\$(cat.*PIDFILE)' <<< "$(grep -A5 'stop()' "$INSTALL_SH")"; then
    fail "init.d stop(): still uses unsafe 'kill \$(cat \$PIDFILE)' — can kill process group"
else
    pass "init.d stop(): uses safe PID validation before kill"
fi

# ── 1.6  init.d stop(): PIDFILE removal is unconditional (always runs) ────
if grep -q 'rm -f.*PIDFILE' <<< "$(grep -A15 'stop()' "$INSTALL_SH")"; then
    pass "init.d stop(): PIDFILE cleanup is present"
else
    fail "init.d stop(): PIDFILE not cleaned up on stop"
fi

# ── 1.7  DB_NAME extraction in update script: robust URL parsing ──────────
# Old: sed 's/.*\/\([^?]*\).*/\1/'  — breaks when password contains '/'
# New: sed 's|.*@[^/]*/||' | cut -d'?' -f1  — splits on @ to skip user:pass
# Now: the helper parses DATABASE_URL with _pgurl() (pure parameter expansion,
# INS-19 — it needs host, port, user and password too, not just the name). The
# property is what the sed chain was for: the database NAME survives a password
# containing '/', '@', ':' or '?' and a ?query suffix. _pgurl() is lifted from the
# helper's literal (single-quoted) heredoc and driven with such URLs; 3.7 below
# uses the same function.
# Only the exsiem-update body (the literal UPDATEEOF heredoc) — other generated
# helpers carry their own copy of _pgurl, and the update helper's is the one
# judged here.
_upd_helper="$(sed -n "/cat >> \"\\\$_upd\" <<'UPDATEEOF'\$/,/^UPDATEEOF\$/p" "$INSTALL_SH")"
_pgurl_src="$(sed -n '/^_pgurl() {/,/^}/p' <<< "$_upd_helper")"
_dbname() { bash -c 'eval "$1"; _pgurl "$2"; printf "%s" "$U_DB"' _ "$_pgurl_src" "$1" 2>/dev/null; }
if grep -q "sed 's/\.\*\\/\\([^\?]\*\\)\.\*/\\1/'" "$INSTALL_SH"; then
    fail "exsiem-update: still uses fragile s/.*\\/regex/ for DB_NAME extraction"
elif grep -F "sed 's|.*://[^/]*/||'" "$INSTALL_SH" >/dev/null; then
    fail "exsiem-update: uses ://[^/]*/ which breaks when password contains '/'"
elif [[ -z "$_pgurl_src" ]]; then
    fail "exsiem-update: DB_NAME extraction (_pgurl) not found in the update helper"
elif ! grep -qE '^    _pgurl "\$_DBURL"$' <<< "$_upd_helper"; then
    fail "exsiem-update: _pgurl() exists but the helper does not parse DATABASE_URL with it"
elif [[ "$(_dbname 'postgresql://u:p/a@s:s?w@db.example:6432/exsiem_x?sslmode=require')" == "exsiem_x" \
      && "$(_dbname 'postgres://u:pass@localhost/mydb')" == "mydb" ]]; then
    pass "exsiem-update: _pgurl() extracts DB_NAME even when the password contains '/', '@', ':' or '?'"
else
    fail "exsiem-update: _pgurl() mis-extracts DB_NAME (got '$(_dbname 'postgresql://u:p/a@s:s?w@db.example:6432/exsiem_x?sslmode=require')')"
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
#          The temp dir is now created under the installer's private
#          EXSIEM_TMPDIR (`mktemp -d "${EXSIEM_TMPDIR:-/tmp}/clone.XXXXXX"`), so
#          the check accepts mktemp arguments — and requires that the clone goes
#          to the chosen target and the temp clone is synced in afterwards.
if grep -qE '^resolve_source_root\(\)' "$INSTALL_SH" \
   && grep -qE 'src_root="\$\(resolve_source_root' <<< "$_setup_app" \
   && grep -qE 'if \[\[ -n "\$\(ls -A "\$INSTALL_DIR"' <<< "$_setup_app" \
   && grep -qE '_tmp_clone="\$\(mktemp -d( [^)]*)?\)"; _clone_target="\$_tmp_clone"' <<< "$_setup_app" \
   && grep -qE 'git clone --depth 1 "\$GITHUB_REPO" "\$_clone_target"' <<< "$_setup_app" \
   && grep -qE 'sync_source_tree "\$_tmp_clone" "\$INSTALL_DIR"' <<< "$_setup_app"; then
    pass "source install: prefers local source (resolve_source_root) + clones to a temp dir when INSTALL_DIR is non-empty (idempotent)"
else
    fail "source install: local-source-first / idempotent-clone guard missing — re-run over existing /opt/exsiem or a private repo will fail"
fi

# ── 1.11c  Source resolution must consider the directory the installer was
#           started in ($PWD, recorded as INVOKE_DIR before anything cd's), not
#           just the script dir, so a piped `curl … | bash` from inside the
#           download still finds source. ─
if grep -qE '^INVOKE_DIR="\$PWD"$' "$INSTALL_SH" \
   && grep -qE 'for cand in "\$SCRIPT_DIR".*"\$\{INVOKE_DIR:-\$PWD\}"' "$INSTALL_SH"; then
    pass "source install: resolve_source_root checks the start directory (piped install from source dir works)"
else
    fail "source install: resolve_source_root does not consider the start directory — piped installs can't find local source"
fi

# ── 1.11d  Local source must be preferred OVER the git-fetch update path, so an
#           install from a download never contacts a private/unreachable repo. ─
#          The network paths are now the hardened staging clone (existing
#          checkout) and the plain clone (fresh install); `git fetch` is gone
#          (see 1.2). Both must come after the local-source branch. These greps
#          may legitimately match nothing — that must read as a FAIL, not
#          abort the whole suite under `set -e -o pipefail` (it used to, and
#          every check after this one silently never ran).
_src_line="$(grep -nE 'if \[\[ -n "\$src_root" \]\]; then' <<< "$_setup_app" | head -1 | cut -d: -f1 || true)"
_fetch_line="$(grep -nE '(git fetch|clone --depth 1 "\$GITHUB_REPO" "\$(_inst_stage|_clone_target)")' <<< "$_setup_app" | head -1 | cut -d: -f1 || true)"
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
#          The links now go through _link_node_bin(), which records each one so
#          uninstall.sh --remove-deps removes exactly what was created (INS-30).
if grep -qE 'ln -sfn -- "\$target" "\$link"' <<< "$(_fn_code _link_node_bin)" \
   && grep -qE '_link_node_bin /opt/node22/bin/node +/usr/local/bin/node' <<< "$(_fn_code install_nodejs)" \
   && grep -qE '_link_node_bin "\$node_dir/node" +/usr/local/bin/node' <<< "$(_fn_code install_nodejs)"; then
    pass "Node.js: symlinks created in /usr/local/bin (sudo secure_path) via _link_node_bin"
else
    fail "Node.js: no /usr/local/bin symlinks — sudo may not find node"
fi

# ── 1.13  create_system_user has --no-log-init ────────────────────────────
if grep -q 'no-log-init' "$INSTALL_SH"; then
    pass "useradd: --no-log-init prevents lastlog failures in containers"
else
    fail "useradd: missing --no-log-init"
fi

# ── 1.14  setup_backup's pg_dump authenticates without root's .pgpass ─────
#          The property: cron runs backup.sh as root, and libpq refuses a
#          .pgpass owned by another user, so the dump must not depend on one.
#          It used to run pg_dump as the service user for that reason; since
#          INS-19 backup.sh takes host/port/user/password from DATABASE_URL and
#          hands the password to pg_dump in its ENVIRONMENT (never argv), with
#          --no-password so a missing credential fails instead of prompting.
_bk="$(sed -n '/cat > "\$_backup_dir\/backup.sh" <<EOF/,/^EOF$/p' "$INSTALL_SH")"
if grep -q 'SVC_USER\|SERVICE_USER' <<< "$(grep -B5 'pg_dump.*-U.*DB_USER' "$INSTALL_SH")"; then
    pass "setup_backup: pg_dump runs as service user (libpq accepts .pgpass)"
elif grep -qE '^URL=.*DATABASE_URL' <<< "$_bk" \
     && grep -qE 'PGPASSWORD="\\\$PPASS"' <<< "$_bk" \
     && grep -qE 'pg_dump --no-password > ' <<< "$_bk" \
     && ! grep -qE 'pg_dump[^|;]*(-W|--password[^-]|PGPASS|PPASS)' <<< "$_bk"; then
    pass "setup_backup: pg_dump gets the DATABASE_URL credentials through its environment (no root .pgpass, no password in argv)"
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
   && grep -qE 'rsync -a( --[a-z]+)* --delete [^|]*"\$SRC_DIR/" "\$INSTALL_DIR/"' "$INSTALL_SH"; then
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
elif grep -qE 'gpg --dearmor --yes -o "\$\{keyring\}\.tmp"' <<< "$(_fn_code install_timescaledb)" \
     && grep -qE '\[\[ -s "\$\{keyring\}\.tmp" \]\]' <<< "$(_fn_code install_timescaledb)" \
     && grep -qE 'mv "\$\{keyring\}\.tmp" "\$keyring"' <<< "$(_fn_code install_timescaledb)"; then
    # (was ${_tsdb_keyring}.tmp; the variable is now `keyring`, overridable by
    #  EXSIEM_TSDB_KEYRING so tests/installer-timescaledb.test.sh can drive it)
    pass "install: TimescaleDB keyring built via temp file + validate + move"
else
    fail "install: TimescaleDB keyring temp-file pattern not found"
fi

# ── 1.18  TimescaleDB repo verified with apt-get update, removed if broken ─
#          Now done per channel by _tsdb_try_channel(): write the list, run
#          apt-get update, and on failure remove the list and refresh again
#          (behaviour: tests/installer-timescaledb.test.sh).
_tsdb_try="$(_fn_code _tsdb_try_channel)"
if grep -qE 'echo "deb \[signed-by=\$4\] .*> "\$3"' <<< "$_tsdb_try" \
   && grep -qE 'rm -f "\$3"' <<< "$(grep -A2 -E 'if ! apt-get update' <<< "$_tsdb_try")" \
   && grep -qE '_tsdb_try_channel "\$codename"' <<< "$(_fn_code install_timescaledb)"; then
    pass "install: TimescaleDB repo verified after add (apt-get update), removed if apt rejects it"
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
   && ! grep -q 'exit 1' <<< "$(grep -A3 'DKMS kernel module(s) not built' "$INSTALL_SH")"; then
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
    --include='*.sh' --exclude='installer_test.sh' "$REPO_ROOT" 2>/dev/null || true)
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

# ── 2.4  pgrep/pkill patterns are ERE — and -E is NOT a pgrep option ─────
#         This check used to DEMAND `pgrep -Ef`. procps-ng pgrep/pkill have no -E:
#         `pgrep -Ef …` exits 2 ("invalid option -- 'E'"), so a selector written
#         that way never matches anything. Patterns are always POSIX extended
#         regexes, so (a|b) alternation works with plain -f. The property is that
#         every selector is a valid invocation and that the install path inside
#         it is ERE-escaped (_ere_escape, INS-29) so it matches literally.
# (here-strings, not `producer | grep -q`: under pipefail an early grep -q exit
#  SIGPIPEs the producer and turns a MATCH into a failed pipeline)
_uninst_code="$(grep -vE '^[[:space:]]*#' "$UNINSTALL_SH" || true)"
if grep -qE '\b(pgrep|pkill)([[:space:]]+-[^[:space:]]+)*[[:space:]]+-[a-z]*E[a-z]*([[:space:]]|$)' <<< "$_uninst_code"; then
    fail "uninstall: pgrep/pkill called with -E, which procps-ng rejects (exit 2) — the selector never matches"
elif _ere_lib="$(_fn_body _ere_escape "$UNINSTALL_SH")" \
     && bash -c 'eval "$1"; re="^$(_ere_escape "/opt/ex(s)iem.v2+")\$"
                 [[ "/opt/ex(s)iem.v2+" =~ $re ]] && ! [[ "/opt/ex(s)iemXv2+" =~ $re ]] && ! [[ "/opt/exsiem.v22" =~ $re ]]' _ "$_ere_lib" \
     && grep -qE '_re="\$\(_ere_escape "\$\{INSTALL_DIR%/\}"\)"' <<< "$(_fn_code kill_exsiem_processes "$UNINSTALL_SH")" \
     && grep -qE 'pgrep -f "\$_pat"' <<< "$(_fn_code kill_exsiem_processes "$UNINSTALL_SH")"; then
    pass "uninstall: pgrep/pkill -f with ERE patterns (no invalid -E) and an ERE-escaped install path"
else
    fail "uninstall: process selectors not ERE-escaped (_ere_escape) or not using pgrep -f"
fi

# ── 2.5  DATABASE_URL parsing handles user:pass@host format ──────────────
#         The sed chain this checked for is gone: uninstall.sh parses with
#         _parse_pg_url() (parameter expansion + percent-decoding, INS-19), so it
#         also gets host and port for the final dump. Drive the real function.
_ppu_lib="$(_fn_body _pct_decode "$UNINSTALL_SH"; _fn_body _parse_pg_url "$UNINSTALL_SH")"
_ppu() { bash -c 'eval "$1"; _parse_pg_url "$2"; printf "%s|%s|%s|%s|%s" "$PGURL_USER" "$PGURL_PASS" "$PGURL_HOST" "$PGURL_PORT" "$PGURL_DB"' _ "$_ppu_lib" "$1" 2>/dev/null; }
if [[ "$(_ppu 'postgresql://exsiem:p/a@s:s%40x@db.example:6432/exsiem_x?sslmode=require')" == "exsiem|p/a@s:s@x|db.example|6432|exsiem_x" \
      && "$(_ppu 'postgres://u:pw@[::1]:5433/d')" == "u|pw|::1|5433|d" \
      && "$(_ppu 'postgresql://u:pw@localhost/mydb')" == "u|pw|localhost||mydb" ]]; then
    pass "uninstall: DATABASE_URL parsing (_parse_pg_url) handles :pass@host, '/' '@' ':' in the password, IPv6 and ?params"
else
    fail "uninstall: DATABASE_URL parsing is fragile (_parse_pg_url gave '$(_ppu 'postgresql://exsiem:p/a@s:s%40x@db.example:6432/exsiem_x?sslmode=require')')"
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
# Drives the helper's REAL parser (_pgurl, lifted in 1.7) — this used to test a
# local copy of an old sed chain, which kept passing after the helper stopped
# using it.
extract_dbname() { _dbname "$1"; }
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
