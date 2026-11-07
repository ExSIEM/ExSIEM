#!/usr/bin/env bash
# Source-level test for the exsiem-update root-execution boundary (HIGH finding
# #1 of the 2.1366.0 external review, revisited by Assessment 110 INS-10).
#
# exsiem-update runs as root. After syncing the new code in it hands the WHOLE
# install tree to the service account (`chown -R`) so npm ci / npm run build can
# run unprivileged — and on success root executes tools/validate-install.sh and
# sources install.sh. The 2.1366.0 fix snapshotted a sha256 of both files before
# the chown and re-checked it just before use. Assessment 110 (INS-10): a
# check-then-execute of a path the service account can still rewrite is a race,
# not a guard — the file can change between the hash and the exec.
#
# The fix now: both files are COPIED, from the trusted source tree itself (never
# from $INSTALL_DIR), into the root-only snapshot directory before the chown,
# and root executes/sources those copies and nothing else. The behavioural proof
# (an npm hook rewriting the validator in the install tree is not executed) is
# tests/update-rollback-lifecycle.test.sh; this pins the shape in the generated
# helper.
#
# Usage: bash tests/update-helper-script-integrity-guard.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Generate the real helper.
EXSIEM_HELPER_BIN_DIR="$TMP" EXSIEM_INSTALL_DIR=/opt/exsiem EXSIEM_PORT=5000 \
  EXSIEM_SERVICE_USER=exsiem EXSIEM_UPDATE_STATE_DIR=/var/backups/exsiem \
  bash -c 'set -euo pipefail; source "$1"; create_update_script' _ "$INSTALL_SH" >/dev/null 2>&1
UPD="$TMP/exsiem-update"
if [ -f "$UPD" ]; then ok "create_update_script generated exsiem-update"; else no "exsiem-update was not generated"; echo; exit 1; fi

line_of() { grep -nF -- "$1" "$UPD" | head -1 | cut -d: -f1; }
L_COPY="$(line_of 'install -m 0500 "$SRC_DIR/$_tf" "$_TRUSTED_DIR/${_tf##*/}"')"
L_LIST="$(line_of 'for _tf in tools/validate-install.sh install.sh; do')"
L_STAGE_RM="$(line_of 'rm -rf "$_stage_root" 2>/dev/null || warn "Could not remove the staging directory')"
L_CHOWN="$(line_of 'chown -R "$SVC_USER":"$SVC_USER" "$INSTALL_DIR" 2>/dev/null || true')"
L_EXEC_V="$(line_of 'bash "$_TRUSTED_DIR/validate-install.sh" --fix')"
L_SOURCE_I="$(line_of 'source "$1"; create_update_script'"'"' _ "$_TRUSTED_DIR/install.sh"')"

[ -n "$L_LIST" ] && ok "both root-run files are staged (line $L_LIST)" || no "the trusted-copy loop over validate-install.sh and install.sh is missing"
[ -n "$L_COPY" ] && ok "they are copied from the trusted SOURCE tree into the root-only snapshot dir (line $L_COPY)" \
                 || no "the copy must come from \$SRC_DIR into \$_TRUSTED_DIR"
if [ -n "$L_COPY" ] && [ -n "$L_CHOWN" ] && [ "$L_COPY" -lt "$L_CHOWN" ]; then
  ok "the copies are made BEFORE the tree is handed to the service account"
else
  no "the trusted copies must precede the chown"
fi
if [ -n "$L_COPY" ] && [ -n "$L_STAGE_RM" ] && [ "$L_COPY" -lt "$L_STAGE_RM" ]; then
  ok "…and before the root-owned staging clone they come from is removed"
else
  no "the trusted copies must be taken before the staging clone is removed"
fi
[ -n "$L_EXEC_V" ] && ok "the validator root runs is the trusted copy (line $L_EXEC_V)" || no "the validator is not run from \$_TRUSTED_DIR"
[ -n "$L_SOURCE_I" ] && ok "the install.sh root sources is the trusted copy (line $L_SOURCE_I)" || no "install.sh is not sourced from \$_TRUSTED_DIR"

# Nothing under $INSTALL_DIR is executed or sourced as code by root any more.
if grep -nE '(bash|source|\.) +"\$INSTALL_DIR/(tools/validate-install\.sh|install\.sh)"|source "\$1/install\.sh"' "$UPD" >/dev/null; then
  no "root still executes or sources a script from the service-writable \$INSTALL_DIR: $(grep -nE '(bash|source) +"\$INSTALL_DIR/' "$UPD" | head -2 | tr '\n' ' ')"
else
  ok "no script under the service-writable \$INSTALL_DIR is executed or sourced by root"
fi

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Update-helper script-integrity guard: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[ "$FAIL" -eq 0 ] || exit 1
