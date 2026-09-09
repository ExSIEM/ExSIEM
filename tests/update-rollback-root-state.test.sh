#!/usr/bin/env bash
# Functional test for the exsiem-update / exsiem-rollback root-state hardening.
#
# Both helpers run as root. Their snapshot root used to be "${INSTALL_DIR}-backups"
# — a directory install.sh chowns to the SERVICE USER — and both ends of the
# restore were attacker-controlled from that (deliberately sandboxed,
# NoNewPrivileges=true, ProtectSystem=strict) account:
#
#   * SOURCE: owning the PARENT grants rename/delete on its children regardless of
#     who created them, so the service user could swap in its own
#     pre-update-<ts>/ directory, or pre-seed schema.sql / git-commit.txt as
#     symlinks that root's `>` redirect then wrote through.
#   * DESTINATION: `cp "$BACKUP_DIR/.env" "$INSTALL_DIR/.env"` — INSTALL_DIR is
#     service-user owned, so $INSTALL_DIR/.env could be replaced with a symlink to
#     any root-owned file. GNU cp follows an existing destination symlink and
#     preserves the target's mode, so this was an arbitrary root-file write, e.g.
#     onto the root-owned mode-755 /etc/cron.hourly/exsiem-logrotate that
#     install.sh itself creates and cron runs as root every hour.
#   * STEERING: `TIMESTAMP="${1:-$(cat /tmp/exsiem-last-update-timestamp)}"` — after
#     a reboot clears /tmp any local user could seed that file, and the value was
#     pasted into a path with no validation, so "../../.." walked BACKUP_DIR
#     anywhere on disk.
#
# Now: snapshots live in a root-only dir (default /var/backups/exsiem, 0700
# root:root) that both scripts refuse to use unless it really is root-owned and
# root-only; the timestamp must match exactly YYYYMMDD_HHMMSS; the "last update"
# pointer lives in that root-only dir; and every restore goes through
# _safe_restore, which unlinks the destination before copying.
#
# Runs the REAL generated scripts' guard functions. No root required.
#
# Usage: bash tests/update-rollback-root-state.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# ── 1. Source invariants on install.sh ───────────────────────────────────────

if grep -qE '^UPDATE_STATE_DIR="\$\{EXSIEM_UPDATE_STATE_DIR:-/var/backups/exsiem\}"' "$INSTALL_SH"; then
  ok "install.sh defines a root-only UPDATE_STATE_DIR (default /var/backups/exsiem)"
else
  no "install.sh must define UPDATE_STATE_DIR outside any service-user-writable path"
fi

if grep -q 'chown root:root "\$UPDATE_STATE_DIR"' "$INSTALL_SH" \
   && grep -q 'chmod 700 "\$UPDATE_STATE_DIR"' "$INSTALL_SH"; then
  ok "install.sh creates the snapshot root as root:root 0700"
else
  no "install.sh must create UPDATE_STATE_DIR root:root 0700"
fi

# The service-user-writable runtime backup dir (for the in-app /api/backups
# endpoint) must STILL exist and STILL be service-user owned — it is a different
# thing and must not be conflated with the update snapshot root.
if grep -q '_runtime_backup_dir="\${INSTALL_DIR%/}-backups"' "$INSTALL_SH" \
   && grep -q 'chown "\$SERVICE_USER":"\$SERVICE_USER" "\$_runtime_backup_dir"' "$INSTALL_SH"; then
  ok "the in-app /api/backups dir is untouched and still service-user owned"
else
  no "the in-app runtime backup dir must remain service-user owned"
fi

# Neither helper may derive its snapshot root from INSTALL_DIR any more.
if grep -qE 'BACKUP_ROOT="\\?\$\{INSTALL_DIR%/\}-backups"' "$INSTALL_SH"; then
  no "BACKUP_ROOT is still derived from INSTALL_DIR (service-user writable)"
else
  ok "no BACKUP_ROOT is derived from the service-user-writable INSTALL_DIR"
fi

if [ "$(grep -c 'BACKUP_ROOT="\${UPDATE_STATE_DIR}"' "$INSTALL_SH")" -eq 2 ]; then
  ok "both exsiem-update and exsiem-rollback take BACKUP_ROOT from UPDATE_STATE_DIR"
else
  no "both generated helpers must take BACKUP_ROOT from UPDATE_STATE_DIR"
fi

# The world-writable /tmp pointer must be gone from both helpers.
if grep -q '/tmp/exsiem-last-update-timestamp' "$INSTALL_SH"; then
  no "the last-update pointer is still read/written under world-writable /tmp"
else
  ok "the last-update pointer no longer lives in /tmp"
fi
if [ "$(grep -c 'last-update-timestamp' "$INSTALL_SH")" -eq 2 ]; then
  ok "the last-update pointer is written and read inside the root-only snapshot root"
else
  no "expected exactly one write and one read of the last-update pointer"
fi

# Plain `cp` into INSTALL_DIR/.env must be gone from both helpers.
if grep -qE 'cp "\$BACKUP_DIR/\.env" "\$INSTALL_DIR/\.env"' "$INSTALL_SH"; then
  no "a plain cp still writes .env into the service-user-owned INSTALL_DIR"
else
  ok "no plain cp writes .env into INSTALL_DIR (would follow a destination symlink)"
fi
if [ "$(grep -c '_safe_restore "\$BACKUP_DIR/\.env" "\$INSTALL_DIR/\.env"' "$INSTALL_SH")" -eq 2 ]; then
  ok "both helpers restore .env through _safe_restore"
else
  no "both helpers must restore .env through _safe_restore"
fi

if grep -q 'TIMESTAMP" =~ \^\[0-9\]{8}_\[0-9\]{6}\$' "$INSTALL_SH"; then
  ok "exsiem-rollback validates the timestamp shape before building a path from it"
else
  no "exsiem-rollback must validate the timestamp (path traversal otherwise)"
fi

if [ "$(grep -c '^_assert_root_only_dir() {' "$INSTALL_SH")" -eq 2 ] \
   && [ "$(grep -c '^_assert_root_only_dir "\$BACKUP_ROOT"' "$INSTALL_SH")" -eq 2 ]; then
  ok "both helpers define AND call _assert_root_only_dir"
else
  no "both helpers must define and call _assert_root_only_dir"
fi

# ── 2. Behavioural: run the REAL guard functions ─────────────────────────────
# Extract _assert_root_only_dir + _safe_restore verbatim from the rollback
# generator (they are byte-identical in both helpers apart from the messages).

extract_first_fn() {
  awk -v fn="$1" '
    $0 == fn "() {" && !seen { inside = 1; seen = 1 }
    inside { print }
    inside && $0 == "}" { inside = 0 }
  ' "$INSTALL_SH"
}
extract_first_fn _assert_root_only_dir  > "$TMP/guards.sh"
extract_first_fn _safe_restore         >> "$TMP/guards.sh"
bash -n "$TMP/guards.sh" && ok "the extracted guard functions parse" || no "extracted guards do not parse"

# Run a guard exactly as the real script would: `die` EXITS there, so the guard
# must be invoked in a subshell with an exiting die. (An earlier version of this
# test stubbed die as `return 1`; the guard then fell through to the next check
# and a non-root-owned dir was wrongly reported as accepted — the stub, not the
# guard, was wrong. Keep die exiting.)
guard() {
  ( set -uo pipefail
    # Read by the sourced installer snippet below (exported so a subshell sees them too).
    export RED='' NC=''
    die() { echo "DIE: $*" >&2; exit 1; }
    # shellcheck source=/dev/null
    source "$TMP/guards.sh"
    "$@" )
}

if grep -q '^_assert_root_only_dir() {' "$TMP/guards.sh" && grep -q '^_safe_restore() {' "$TMP/guards.sh"; then
  ok "extracted both guard functions from the generated helpers"
else
  no "could not extract the guard functions"
fi

# _assert_root_only_dir: a NON-root-owned dir must be refused — this is the arm
# that matters, since the whole defect was a snapshot root owned by the service
# user. Build one owned by a real unprivileged account when we can (running as
# root), else use a dir owned by whoever we are (already non-root).
mkdir -p "$TMP/notroot"
chmod 700 "$TMP/notroot"
if [ "$(id -u)" -eq 0 ]; then
  # Pick any existing unprivileged account to stand in for the service user.
  _other_uid="$(awk -F: '$3 >= 1000 && $3 < 65534 {print $3; exit}' /etc/passwd)"
  [ -n "${_other_uid:-}" ] || _other_uid="$(awk -F: '$3 > 0 && $3 < 65534 {print $3; exit}' /etc/passwd)"
  if [ -n "${_other_uid:-}" ]; then
    chown "$_other_uid" "$TMP/notroot"
  else
    echo "[SKIP] no unprivileged account on this host to own the fixture"
  fi
fi
if [ "$(stat -c '%u' "$TMP/notroot")" = "0" ]; then
  echo "[SKIP] could not build a non-root-owned fixture"
else
  if guard _assert_root_only_dir "$TMP/notroot" 2>/dev/null; then
    no "a non-root-owned snapshot root must be REFUSED (uid $(stat -c '%u' "$TMP/notroot"))"
  else
    ok "a non-root-owned snapshot root is refused (uid $(stat -c '%u' "$TMP/notroot"))"
  fi
  # And the real root-owned 0700 shape must be ACCEPTED, or the guard is useless.
  mkdir -p "$TMP/good"; chmod 700 "$TMP/good"
  if [ "$(stat -c '%u' "$TMP/good")" = "0" ]; then
    if guard _assert_root_only_dir "$TMP/good" 2>/dev/null; then
      ok "a genuine root:root 0700 snapshot root is accepted"
    else
      no "the guard must ACCEPT a root-owned 0700 dir"
    fi
  fi
fi

# A symlinked snapshot root must be refused regardless of what it points at.
ln -sfn "$TMP/notroot" "$TMP/link"
if guard _assert_root_only_dir "$TMP/link" 2>/dev/null; then
  no "a symlinked snapshot root must be REFUSED"
else
  ok "a symlinked snapshot root is refused"
fi

# A group/other-accessible dir must be refused even when root-owned. Simulate by
# checking the mode arm directly with a 0755 dir (ownership arm is covered above;
# as root the mode arm is the one that must still bite).
mkdir -p "$TMP/loose"; chmod 755 "$TMP/loose"
if [ "$(id -u)" -eq 0 ]; then
  if guard _assert_root_only_dir "$TMP/loose" 2>/dev/null; then
    no "a root-owned but 0755 snapshot root must be REFUSED"
  else
    ok "a root-owned but group/other-accessible snapshot root is refused"
  fi
else
  echo "[SKIP] mode arm needs a root-owned dir"
fi

# A non-existent dir is tolerated (exsiem-update creates it root:root 0700).
if guard _assert_root_only_dir "$TMP/does-not-exist" 2>/dev/null; then
  ok "a not-yet-created snapshot root is tolerated (update creates it 0700 root:root)"
else
  # The rollback variant dies on a missing dir by design; accept either, but the
  # update variant (the one extracted first) must tolerate it.
  no "the update variant must tolerate a not-yet-created snapshot root"
fi

# ── _safe_restore must NOT write through a destination symlink ──────────────
mkdir -p "$TMP/snap" "$TMP/app"
printf 'REAL_ENV=1\n' > "$TMP/snap/.env"
printf 'ROOT OWNED SCRIPT\n' > "$TMP/victim"
chmod 755 "$TMP/victim"
ln -sfn "$TMP/victim" "$TMP/app/.env"          # the attacker's symlink

guard _safe_restore "$TMP/snap/.env" "$TMP/app/.env"

if [ "$(cat "$TMP/victim")" = "ROOT OWNED SCRIPT" ]; then
  ok "_safe_restore did NOT write through the destination symlink (victim intact)"
else
  no "_safe_restore wrote through the symlink — victim was overwritten"
fi
if [ -L "$TMP/app/.env" ]; then
  no "the destination is still a symlink — it must have been replaced by a real file"
else
  ok "the destination symlink was replaced by a real file"
fi
if [ "$(cat "$TMP/app/.env")" = "REAL_ENV=1" ]; then
  ok "_safe_restore still restores the real .env contents"
else
  no "_safe_restore did not restore the .env contents"
fi

# Demonstrate the OLD behaviour on the same fixture, so the guard is not vacuous.
ln -sfn "$TMP/victim" "$TMP/app/.env2"
cp "$TMP/snap/.env" "$TMP/app/.env2" 2>/dev/null || true
if [ "$(cat "$TMP/victim")" = "REAL_ENV=1" ]; then
  ok "control: a plain cp DOES write through the symlink (the defect being fixed)"
else
  no "control: expected a plain cp to follow the destination symlink"
fi

# A missing source is a no-op, not an error (matches the old `2>/dev/null || true`).
printf 'KEEP\n' > "$TMP/app/.env3"
if guard _safe_restore "$TMP/snap/absent" "$TMP/app/.env3" && [ "$(cat "$TMP/app/.env3")" = "KEEP" ]; then
  ok "a missing snapshot source leaves the destination untouched"
else
  no "a missing snapshot source must be a no-op"
fi

# ── 3. Timestamp validation ─────────────────────────────────────────────────
ts_ok() { [[ "$1" =~ ^[0-9]{8}_[0-9]{6}$ ]]; }
for good in 20260101_000000 20991231_235959 20260727_184512; do
  if ts_ok "$good"; then ok "accepts a real timestamp: $good"; else no "should ACCEPT: $good"; fi
done
for bad in "../../etc" "20260101" "2026-01-01_000000" "20260101_00000" "20260101_0000000" \
           "20260101_000000/../.." "" " 20260101_000000" "20260101_000000 " "\$(id)"; do
  if ts_ok "$bad"; then no "should REFUSE: '$bad'"; else ok "refuses bad timestamp: '${bad:-<empty>}'"; fi
done

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Update/rollback root-state safety: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[ "$FAIL" -eq 0 ] || exit 1
