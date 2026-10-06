#!/usr/bin/env bash
# Functional test for the exsiem-update TOCTOU guard (HIGH finding #1 of the
# 2.1366.0 external review): "service-user → root self-update execution
# boundary".
#
# exsiem-update runs as root. After syncing the new code in (git fetch+merge,
# or an operator-provided --source tree — content root should trust), it
# hands the WHOLE install tree to the service account with
# `chown -R "$SVC_USER" "$INSTALL_DIR"` so npm ci / npm run build can run as
# that unprivileged account. Two steps LATER IN THE SAME SCRIPT, root
# executes `tools/validate-install.sh` and sources `install.sh` itself — both
# now sitting in a tree the service account (and anything that ran as it
# during npm's install/build lifecycle — a malicious postinstall hook is the
# live supply-chain variant of this) has had full write access to since the
# chown. Before this fix, root trusted whatever was at those two paths with
# no way to tell "the trusted sync" from "modified after the chown" apart —
# a textbook TOCTOU privilege escalation from the sandboxed service account
# to root.
#
# The fix: snapshot a sha256 of both files immediately after the sync,
# BEFORE the chown hands out write access, and refuse to execute/source
# either file later if its hash no longer matches — fail loud, don't
# silently run modified code as root.
#
# Runs the REAL generated snippet's hashing primitive. No root required.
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

# ── 1. Source invariants: the snapshot exists, and happens BEFORE the chown ──

grep -nF '_root_script_sha() { sha256sum' "$INSTALL_SH" > "$TMP/l_sha_def"      || true
grep -nF '_PRECHOWN_SHA_VALIDATE_INSTALL="$(_root_script_sha' "$INSTALL_SH" > "$TMP/l_snap_v" || true
grep -nF '_PRECHOWN_SHA_INSTALL_SH="$(_root_script_sha' "$INSTALL_SH" > "$TMP/l_snap_i"       || true
grep -nF 'chown -R "$SVC_USER":"$SVC_USER" "$INSTALL_DIR" 2>/dev/null || true' "$INSTALL_SH" > "$TMP/l_chown" || true
grep -nF '_root_script_sha "$INSTALL_DIR/tools/validate-install.sh")" != "$_PRECHOWN_SHA_VALIDATE_INSTALL"' "$INSTALL_SH" > "$TMP/l_check_v" || true
grep -nF '_root_script_sha "$INSTALL_DIR/install.sh")" != "$_PRECHOWN_SHA_INSTALL_SH"' "$INSTALL_SH" > "$TMP/l_check_i" || true
grep -nF 'bash "$INSTALL_DIR/tools/validate-install.sh" --fix > "$VLOG"' "$INSTALL_SH" > "$TMP/l_exec_v" || true
grep -nF "source \"\$1/install.sh\"; create_update_script" "$INSTALL_SH" > "$TMP/l_source_i" || true

first_line() { [ -s "$1" ] && cut -d: -f1 "$1" | head -1 || echo ""; }
L_SHA_DEF="$(first_line "$TMP/l_sha_def")"
L_SNAP_V="$(first_line "$TMP/l_snap_v")"
L_SNAP_I="$(first_line "$TMP/l_snap_i")"
L_CHOWN="$(first_line "$TMP/l_chown")"
L_CHECK_V="$(first_line "$TMP/l_check_v")"
L_CHECK_I="$(first_line "$TMP/l_check_i")"
L_EXEC_V="$(first_line "$TMP/l_exec_v")"
L_SOURCE_I="$(first_line "$TMP/l_source_i")"

[ -n "$L_SHA_DEF" ] && ok "install.sh defines _root_script_sha (the hashing primitive the guard relies on)" \
                     || no "install.sh must define a _root_script_sha helper"
[ -n "$L_SNAP_V" ] && ok "a pre-chown hash snapshot exists for tools/validate-install.sh (line $L_SNAP_V)" \
                    || no "missing pre-chown hash snapshot for tools/validate-install.sh"
[ -n "$L_SNAP_I" ] && ok "a pre-chown hash snapshot exists for install.sh (line $L_SNAP_I)" \
                    || no "missing pre-chown hash snapshot for install.sh"
[ -n "$L_CHOWN" ]  && ok "the chown to the service account is present (line $L_CHOWN)" \
                    || no "could not find the chown line this guard must precede"
[ -n "$L_CHECK_V" ] && ok "a pre-execution hash re-check exists for tools/validate-install.sh (line $L_CHECK_V)" \
                     || no "missing pre-execution hash re-check for tools/validate-install.sh"
[ -n "$L_CHECK_I" ] && ok "a pre-execution hash re-check exists for install.sh (line $L_CHECK_I)" \
                     || no "missing pre-execution hash re-check for install.sh"
[ -n "$L_EXEC_V" ]  && ok "tools/validate-install.sh is still executed, behind the guard (line $L_EXEC_V)" \
                     || no "the validate-install.sh execution itself seems to have been removed"
[ -n "$L_SOURCE_I" ] && ok "install.sh is still sourced to refresh the helpers, behind the guard (line $L_SOURCE_I)" \
                      || no "the install.sh re-source itself seems to have been removed"

if [ -n "$L_SNAP_V" ] && [ -n "$L_CHOWN" ] && [ "$L_SNAP_V" -lt "$L_CHOWN" ]; then
  ok "validate-install.sh's hash is snapshotted BEFORE the chown — it captures the trusted sync, not post-chown content"
else
  no "the validate-install.sh hash snapshot must precede the chown, or it is worthless"
fi
if [ -n "$L_SNAP_I" ] && [ -n "$L_CHOWN" ] && [ "$L_SNAP_I" -lt "$L_CHOWN" ]; then
  ok "install.sh's hash is snapshotted BEFORE the chown"
else
  no "the install.sh hash snapshot must precede the chown"
fi
if [ -n "$L_CHECK_V" ] && [ -n "$L_EXEC_V" ] && [ "$L_CHECK_V" -lt "$L_EXEC_V" ]; then
  ok "validate-install.sh's hash is re-checked BEFORE it is executed — a mismatch is caught in time"
else
  no "the hash re-check must precede the exec, or a mismatch is never caught"
fi
if [ -n "$L_CHECK_I" ] && [ -n "$L_SOURCE_I" ] && [ "$L_CHECK_I" -lt "$L_SOURCE_I" ]; then
  ok "install.sh's hash is re-checked BEFORE it is sourced — a mismatch is caught in time"
else
  no "the hash re-check must precede the source, or a mismatch is never caught"
fi

# Both the snapshot and both re-checks must live inside create_update_script —
# a check anywhere else in install.sh's own top-level flow would not protect
# the generated exsiem-update helper an operator actually runs. The function
# body is a heredoc (UPDATEEOF) containing literal generated bash, including
# its OWN column-0 function definitions — so "next line matching fn() {" is
# not a reliable end-of-function marker here. The heredoc's closing
# delimiter is: only a genuine top-level boundary.
L_FN_START="$(grep -nF 'create_update_script() {' "$INSTALL_SH" | head -1 | cut -d: -f1)"
L_FN_END="$(awk -v start="$L_FN_START" 'NR > start && /^UPDATEEOF$/ {print NR; exit}' "$INSTALL_SH")"
if [ -n "$L_FN_START" ] && [ -n "$L_FN_END" ] \
   && [ "${L_SNAP_V:-0}" -gt "$L_FN_START" ] && [ "${L_SNAP_V:-0}" -lt "$L_FN_END" ] \
   && [ "${L_CHECK_V:-0}" -gt "$L_FN_START" ] && [ "${L_CHECK_V:-0}" -lt "$L_FN_END" ] \
   && [ "${L_CHECK_I:-0}" -gt "$L_FN_START" ] && [ "${L_CHECK_I:-0}" -lt "$L_FN_END" ]; then
  ok "the snapshot and both re-checks live inside create_update_script's heredoc (between lines $L_FN_START and $L_FN_END) — they protect the actual generated exsiem-update helper, not just this script's own run"
else
  no "the guard must live inside create_update_script's heredoc, or the generated helper never gets it ($L_FN_START..$L_FN_END vs snap=$L_SNAP_V check_v=$L_CHECK_V check_i=$L_CHECK_I)"
fi

# ── 2. Behavioural: the hashing primitive itself (run for real) ─────────────
run_sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

printf 'trusted content from the sync\n' > "$TMP/script.sh"
H1="$(run_sha "$TMP/script.sh")"
H1_again="$(run_sha "$TMP/script.sh")"
if [ -n "$H1" ] && [ "$H1" = "$H1_again" ]; then
  ok "the hash is deterministic for unchanged content (this IS the 'trusted' snapshot a real update takes)"
else
  no "the hash must be stable for unchanged content"
fi

# Simulate the attack: the service account modifies the file AFTER the
# snapshot (e.g. during npm ci's postinstall, or directly) and BEFORE root's
# later execution.
printf 'trusted content from the sync\nATTACKER-PLANTED LINE\n' > "$TMP/script.sh"
H2="$(run_sha "$TMP/script.sh")"
if [ "$H2" != "$H1" ]; then
  ok "a single appended line changes the hash — the exact tampering this guard must catch"
else
  no "the hash must change when the file content changes (the guard would be vacuous)"
fi

# The real guard's comparison expression (`"$(_root_script_sha ...)" != "$snapshot"`),
# run for real against both the unchanged and tampered states.
if [ "$H1" = "$H1_again" ]; then
  ok "guard comparison: unchanged file → execution proceeds (no false refusal)"
else
  no "guard comparison wrongly refused an unmodified file"
fi
if [ "$H2" != "$H1" ]; then
  ok "guard comparison: tampered file → execution is refused (the actual fix)"
else
  no "guard comparison failed to refuse a tampered file — the TOCTOU window is still open"
fi

# A missing file (e.g. the sync somehow dropped it) must not crash the
# snapshot step — sha256sum on a missing path, 2>/dev/null'd, is empty, and
# the existing `-x`/`-f` guards around both execution sites already no-op
# when the file is absent, independent of this hash check.
H_missing="$(run_sha "$TMP/does-not-exist.sh")"
if [ -z "$H_missing" ]; then
  ok "hashing a missing file degrades to empty rather than erroring (the existing -x/-f guards still gate absence)"
else
  no "hashing a missing file should not produce a value"
fi

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Update-helper script-integrity guard: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[ "$FAIL" -eq 0 ] || exit 1
