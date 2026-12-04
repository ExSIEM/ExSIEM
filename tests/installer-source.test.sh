#!/usr/bin/env bash
# shellcheck disable=SC2015  # `cond && ok … || no …`: ok always returns 0, so no runs only when cond fails.
# Functional test for the installer's source-resolution + copy logic — the part
# that broke when the (private) GitHub repo couldn't be cloned and the local
# source wasn't detected. Sources install.sh (main is guarded, so it won't run)
# and exercises the real functions. No root / postgres / network required.
#
# Usage: bash tests/installer-source.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }

# Source the installer for its functions; main() is guarded so nothing executes.
# shellcheck disable=SC1090
source "$INSTALL_SH" >/dev/null 2>&1 || true
set +euo pipefail   # install.sh sets -euo pipefail; relax it for the harness

# Confirm the functions we depend on were actually defined.
for fn in is_exsiem_source resolve_source_root sync_source_tree; do
  if declare -F "$fn" >/dev/null; then ok "function defined: $fn"; else no "function MISSING: $fn"; fi
done

# Build a fake ExSIEM source tree.
SRC="$(mktemp -d)"
printf '{\n  "name": "exsiem",\n  "version": "1.0.0"\n}\n' > "$SRC/package.json"
echo "app" > "$SRC/server.js"
mkdir -p "$SRC/server" "$SRC/logs" "$SRC/node_modules/foo"
echo "code" > "$SRC/server/index.ts"
echo "SECRET=keep" > "$SRC/.env"
echo "old log" > "$SRC/logs/app.log"

# A non-exsiem dir (wrong package.json) must NOT be treated as source.
NOPE="$(mktemp -d)"; printf '{\n  "name": "something-else"\n}\n' > "$NOPE/package.json"

# 1. is_exsiem_source
is_exsiem_source "$SRC"  && ok "is_exsiem_source: true for the exsiem tree"  || no "is_exsiem_source: should be true for exsiem tree"
is_exsiem_source "$NOPE" && no "is_exsiem_source: should be false for non-exsiem" || ok "is_exsiem_source: false for a non-exsiem package.json"

# 2. resolve_source_root via SCRIPT_DIR (normal `bash /path/install.sh`)
SCRIPT_DIR="$SRC"; OLDPWD=""; out="$(cd /tmp && resolve_source_root)"
[[ "$out" == "$(cd "$SRC" && pwd)" ]] && ok "resolve_source_root: finds source via SCRIPT_DIR" || no "resolve_source_root via SCRIPT_DIR (got '$out')"

# 3. resolve_source_root via $PWD (the curl|bash-from-source-dir case — the bug)
# shellcheck disable=SC2034  # read by resolve_source_root, extracted from install.sh above
# (sourcing install.sh recorded THIS harness's directory as INVOKE_DIR; a piped
# install started in $SRC records $SRC.)
SCRIPT_DIR=""; out="$(cd "$SRC" && export INVOKE_DIR="$SRC" && resolve_source_root)"
[[ "$out" == "$(cd "$SRC" && pwd)" ]] && ok "resolve_source_root: finds source via the start directory when SCRIPT_DIR is empty (piped install)" || no "resolve_source_root via the start directory (got '$out')"

# 4. resolve_source_root returns non-zero when no source on ANY candidate path.
#    Isolate every candidate (SCRIPT_DIR, its parent, the start directory) to
#    non-source dirs; OLDPWD is seeded too, and must not be consulted.
NOPE2="$(mktemp -d)"   # a second non-source dir to seed OLDPWD
out="$(cd "$NOPE2" && cd "$NOPE" && SCRIPT_DIR="$NOPE" INVOKE_DIR="$NOPE" resolve_source_root)"; rc=$?
[[ $rc -ne 0 && -z "$out" ]] && ok "resolve_source_root: no source found → non-zero, empty" || no "resolve_source_root no-source (rc=$rc out='$out')"
rm -rf "$NOPE2"

# 4b. The directory the shell was in BEFORE (OLDPWD) is not a source: an
#     operator who left an old checkout for /root and piped the installer must
#     get main, not that checkout. The start directory (INVOKE_DIR) is, even
#     after the installer has cd'd elsewhere (setup_database runs `cd /`).
out="$(cd "$SRC" && cd "$NOPE" && SCRIPT_DIR="" INVOKE_DIR="$NOPE" resolve_source_root)"; rc=$?
[[ $rc -ne 0 && -z "$out" ]] && ok "resolve_source_root: an unrelated previous directory (OLDPWD) is never taken as the source" || no "resolve_source_root took OLDPWD (rc=$rc out='$out')"
out="$(cd / && SCRIPT_DIR="" INVOKE_DIR="$SRC" resolve_source_root)"
[[ "$out" == "$(cd "$SRC" && pwd)" ]] && ok "resolve_source_root: the start directory is found after the installer cd's to /" || no "resolve_source_root via INVOKE_DIR (got '$out')"

# 5. sync_source_tree copies code, excludes .git/logs/.env/node_modules, --delete clears stale
DEST="$(mktemp -d)"
echo "stale" > "$DEST/stale-file.txt"          # should be deleted (not in source, not excluded)
echo "PRESERVE=me" > "$DEST/.env"              # excluded → preserved
mkdir -p "$DEST/logs"; echo "keep" > "$DEST/logs/old.log"   # excluded → preserved
mkdir -p "$SRC/.git"; echo "gitdata" > "$SRC/.git/config"   # must NOT be copied
sync_source_tree "$SRC" "$DEST"
[[ -f "$DEST/server.js" && -f "$DEST/server/index.ts" ]] && ok "sync: source code copied" || no "sync: source code missing in dest"
[[ ! -e "$DEST/.git" ]] && ok "sync: .git excluded" || no "sync: .git was copied"
[[ ! -e "$DEST/node_modules" ]] && ok "sync: node_modules excluded" || no "sync: node_modules copied"
[[ "$(cat "$DEST/.env" 2>/dev/null)" == "PRESERVE=me" ]] && ok "sync: existing .env preserved" || no "sync: .env not preserved"
[[ "$(cat "$DEST/logs/old.log" 2>/dev/null)" == "keep" ]] && ok "sync: existing logs preserved" || no "sync: logs not preserved"
[[ ! -e "$DEST/stale-file.txt" ]] && ok "sync: --delete removed stale file" || no "sync: stale file not removed"

rm -rf "$SRC" "$NOPE" "$DEST"
echo ""
echo "═══════════════════════════════════════════════════"
echo "  Installer source-resolution: $PASS passed, $FAIL failed"
echo "═══════════════════════════════════════════════════"
[[ $FAIL -eq 0 ]] || exit 1
