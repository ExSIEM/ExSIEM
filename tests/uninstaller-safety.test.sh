#!/usr/bin/env bash
# Functional test for the uninstaller's destructive-path safety guard. Sources
# uninstall.sh (main is guarded, so nothing runs) and checks is_safe_install_dir
# accepts real install dirs and refuses system/shallow paths. No root required.
#
# Usage: bash tests/uninstaller-safety.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNINSTALL_SH="$REPO_ROOT/uninstall.sh"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }

# shellcheck disable=SC1090
source "$UNINSTALL_SH" >/dev/null 2>&1 || true
set +euo pipefail

declare -F is_safe_install_dir >/dev/null && ok "function defined: is_safe_install_dir" || no "function MISSING: is_safe_install_dir"

# Paths that MUST be allowed (real install dirs, ≥2 levels deep, not a denylisted system path)
for d in /opt/exsiem /srv/exsiem /opt/exsiem/ /home/user/exsiem-app /data/exsiem; do
  if is_safe_install_dir "$d"; then ok "allows install dir: $d"; else no "should ALLOW: $d"; fi
done

# Paths that MUST be refused (system/critical/shallow/empty)
for d in "" "/" /opt /usr /var /etc /home /root /usr/local /var/lib /var/log /usr/bin /tmp /bin /boot /srv /mnt; do
  if is_safe_install_dir "$d"; then no "should REFUSE: '$d'"; else ok "refuses dangerous path: '${d:-<empty>}'"; fi
done

# main() must be guarded so sourcing did not run the uninstaller.
if grep -qE '\$\{BASH_SOURCE\[0\]:-\$0\}.*==.*\$\{0\}' "$UNINSTALL_SH"; then
  ok "main() is guarded (source-safe)"
else
  no "main() not guarded — sourcing could run the uninstaller"
fi

echo ""
echo "═══════════════════════════════════════════════════"
echo "  Uninstaller safety: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[[ $FAIL -eq 0 ]] || exit 1
