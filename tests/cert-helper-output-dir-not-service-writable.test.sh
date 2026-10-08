#!/usr/bin/env bash
# Functional test for the TLS cert-helper symlink/file-clobber fix (HIGH
# finding #2 of the 2.1366.0 external review).
#
# When --enable-cert-ui is on, a root systemd path unit (exsiem-apply-cert.path
# / .service) watches $INSTALL_DIR/tls-staging/apply.request and, on root, runs
# the fixed cert-install helper. Before this fix, the SAME service unit also
# wrote its own output there:
#   ExecStart=... 'if /usr/local/sbin/exsiem-apply-cert >"$S/apply.log" ...
#     then echo OK >"$S/apply.result" ...; chown ${SERVICE_USER} "$S/apply.result" "$S/apply.log"'
# where $S = $INSTALL_DIR/tls-staging — a directory the SERVICE ACCOUNT OWNS
# (INSTALL_DIR is chowned to it). Owning a directory grants rename/delete/
# symlink-planting rights over its children regardless of who else touches
# them: the service account could replace apply.log or apply.result with a
# symlink to any root-owned file. A plain bash `>` redirect follows an
# EXISTING destination symlink (truncate + write through); `chown` without
# `-h` ALSO follows it. Dropping apply.request (the account's normal job —
# that is literally how it asks for a cert to be applied) was enough to make
# root clobber and then hand ownership of an arbitrary root-owned file to the
# service account.
#
# The fix: apply.log/apply.result move to /var/lib/exsiem-cert-helper, a
# directory install.sh creates root-owned (root:$SERVICE_USER, mode 0750) —
# the service account can read/traverse it but cannot write, so it can never
# plant a symlink there in the first place. apply.request stays in
# tls-staging (the correct, service-user-writable TRIGGER direction).
#
# Runs real filesystem permission checks. No root required (the write-bit
# invariant being tested — "no write permission → no symlink creation" — is a
# universal POSIX mechanism, not one that depends on UID 0 vs. the service
# account; see part 2).
#
# Usage: bash tests/cert-helper-output-dir-not-service-writable.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
UNINSTALL_SH="$REPO_ROOT/uninstall.sh"
TLSCERT_TS="$REPO_ROOT/server/tlsCert.ts"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# ── 1. Source invariants ─────────────────────────────────────────────────────

if grep -qF 'install -d -o root -g "${SERVICE_USER}" -m 0750 /var/lib/exsiem-cert-helper' "$INSTALL_SH"; then
  ok "install.sh creates /var/lib/exsiem-cert-helper as root:SERVICE_USER, mode 0750 (service account can read, not write)"
else
  no "install.sh must create the cert-helper output dir root-owned and not service-writable"
fi

# The ExecStart line must no longer redirect its output INTO tls-staging. Its
# literal text has backslash-escaped dollars (\$S, \$D) — it is written via a
# heredoc where $INSTALL_DIR/${SERVICE_USER} expand at install.sh generation
# time but \$S/\$D must survive as literal $S/$D in the GENERATED unit file.
EXECSTART_LINE="$(grep -F 'ExecStart=' "$INSTALL_SH" | grep -F 'exsiem-apply-cert' | head -1)"
if [ -n "$EXECSTART_LINE" ]; then
  if echo "$EXECSTART_LINE" | grep -qF '>"\$S/apply.log"' || echo "$EXECSTART_LINE" | grep -qF '>"\$S/apply.result"'; then
    no "ExecStart still redirects apply.log/apply.result into \$S (tls-staging — service-user owned)"
  else
    ok "ExecStart no longer redirects apply.log/apply.result into tls-staging"
  fi
  if echo "$EXECSTART_LINE" | grep -qF '>"\$D/apply.log"' && echo "$EXECSTART_LINE" | grep -qF '>"\$D/apply.result"'; then
    ok "ExecStart redirects apply.log/apply.result into \$D (the new root-owned dir)"
  else
    no "ExecStart must redirect apply.log/apply.result into \$D"
  fi
  if echo "$EXECSTART_LINE" | grep -qF 'D="/var/lib/exsiem-cert-helper"'; then
    ok "\$D is pinned to /var/lib/exsiem-cert-helper, matching the directory install.sh creates"
  else
    no "\$D must be set to /var/lib/exsiem-cert-helper"
  fi
  # The trigger-removal direction is unchanged and correct: `rm -f` does not
  # follow symlinks for deletion, and tls-staging IS where the app writes the
  # request — this one line is fine to stay as-is.
  if echo "$EXECSTART_LINE" | grep -qF 'rm -f "\$S/apply.request"'; then
    ok "apply.request is still consumed from tls-staging (the correct app-writable trigger direction; rm -f does not follow symlinks)"
  else
    no "apply.request removal must still target tls-staging"
  fi
else
  no "could not find the exsiem-apply-cert ExecStart line at all"
fi

# server/tlsCert.ts must read result/log from the new dir, not stageDir.
TS_SRC="$(cat "$TLSCERT_TS")"
if echo "$TS_SRC" | grep -qF 'CERT_HELPER_STATE_DIR = "/var/lib/exsiem-cert-helper"'; then
  ok "server/tlsCert.ts defines CERT_HELPER_STATE_DIR matching install.sh's directory"
else
  no "server/tlsCert.ts must define CERT_HELPER_STATE_DIR = /var/lib/exsiem-cert-helper"
fi
if echo "$TS_SRC" | grep -qF 'const result = join(CERT_HELPER_STATE_DIR, "apply.result");' \
   && echo "$TS_SRC" | grep -qF 'const logFile = join(CERT_HELPER_STATE_DIR, "apply.log");'; then
  ok "applyViaPathUnit reads apply.result/apply.log from CERT_HELPER_STATE_DIR, not stageDir"
else
  no "applyViaPathUnit must read result/log from CERT_HELPER_STATE_DIR"
fi
if echo "$TS_SRC" | grep -qF 'const request = join(stageDir, "apply.request");'; then
  ok "apply.request is still written into stageDir (tls-staging) — the correct trigger direction, unchanged"
else
  no "apply.request must still be written into stageDir"
fi

# uninstall.sh must clean up the new root-owned dir.
if grep -qF 'rm -rf /var/lib/exsiem-cert-helper' "$UNINSTALL_SH"; then
  ok "uninstall.sh removes /var/lib/exsiem-cert-helper"
else
  no "uninstall.sh must remove /var/lib/exsiem-cert-helper"
fi

# ── 2. Behavioural: the permission mechanism the fix relies on, for real ────
# "No write permission on a directory -> cannot plant a symlink in it" is a
# POSIX guarantee, but root is EXEMPT from directory write-permission checks
# entirely — and this suite itself commonly runs as root (CI, containers). A
# bare `chmod` + `ln` here would pass for the wrong reason (root can always
# write, mode bits or not). So the write attempt must be made as a real,
# non-owning, unprivileged identity — same technique as
# tests/update-rollback-root-state.test.sh's _other_uid.
UNPRIV_USER=""
if [ "$(id -u)" -eq 0 ]; then
  UNPRIV_USER="$(awk -F: '$3 >= 1000 && $3 < 65534 {print $1; exit}' /etc/passwd)"
  [ -n "$UNPRIV_USER" ] || UNPRIV_USER="$(awk -F: '$3 > 0 && $3 < 65534 {print $1; exit}' /etc/passwd)"
fi
chmod 0711 "$TMP"   # let an unprivileged user traverse into $TMP itself —
                     # the nested dirs below still carry the real modes under test
as_unpriv() {
  if [ -n "$UNPRIV_USER" ]; then runuser -u "$UNPRIV_USER" -- "$@"; else "$@"; fi
}

if [ "$(id -u)" -ne 0 ] || [ -n "$UNPRIV_USER" ]; then
  mkdir -p "$TMP/locked_down"
  chmod 0500 "$TMP/locked_down"   # r-x------: readable/traversable, NOT writable
  printf 'ROOT OWNED SECRET\n' > "$TMP/victim"
  chmod 644 "$TMP/victim"

  if as_unpriv ln -sfn "$TMP/victim" "$TMP/locked_down/apply.log" 2>/dev/null; then
    no "a symlink was created inside a directory with no write permission — the permission model this fix relies on did not hold"
  else
    ok "a directory without write permission refuses a new symlink (ln fails) — this is the exact mechanism /var/lib/exsiem-cert-helper's 0750 relies on to keep the service account out"
  fi
  if [ ! -L "$TMP/locked_down/apply.log" ]; then
    ok "...and confirmed: no symlink exists at the target path afterward"
  else
    no "a symlink exists despite the directory lacking write permission"
  fi

  # Control: the OLD shape — a directory OWNED and WRITABLE by the acting
  # (unprivileged) identity, matching a service-user-owned tls-staging — DOES
  # allow exactly this, so the gate above is proven non-vacuous (it is the
  # directory's write permission, not something about the paths/names
  # involved, that gated the old vulnerability).
  mkdir -p "$TMP/writable_like_tls_staging"
  chmod 0750 "$TMP/writable_like_tls_staging"
  [ -n "$UNPRIV_USER" ] && chown "$UNPRIV_USER" "$TMP/writable_like_tls_staging"
  if as_unpriv ln -sfn "$TMP/victim" "$TMP/writable_like_tls_staging/apply.log" 2>/dev/null \
     && [ -L "$TMP/writable_like_tls_staging/apply.log" ]; then
    ok "control: a WRITABLE directory (modeling the old tls-staging shape) DOES allow a symlink to be planted — confirms the directory's write permission, not the filename, is what gated the old vulnerability"
  else
    no "control: expected the writable directory to accept the symlink"
  fi

  # And the classic follow-through, so the full chain the old code was
  # exposed to is shown end to end: `>` redirect through an existing
  # destination symlink truncates and writes the TARGET, not a fresh file at
  # the symlink's own path. (Run as whoever we are — this step demonstrates
  # a generic shell-redirect behavior, not a permission boundary.)
  : > "$TMP/writable_like_tls_staging/apply.log"   # `>` through the symlink — the old ExecStart's exact operation
  if [ "$(cat "$TMP/victim")" = "" ]; then
    ok "control: a plain \`>\` redirect through a destination symlink DOES truncate the symlink's TARGET (the old escalation primitive, reproduced for comparison)"
  else
    no "control: expected the redirect to write through the symlink to the victim file"
  fi
else
  echo "[SKIP] no unprivileged account on this host to drop to — cannot exercise the real permission boundary (root bypasses it)"
fi

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Cert-helper output dir is not service-writable: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[ "$FAIL" -eq 0 ] || exit 1
