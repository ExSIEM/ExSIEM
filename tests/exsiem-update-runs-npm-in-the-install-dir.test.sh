#!/usr/bin/env bash
# ExSIEM — release regression test.
#
# exsiem-update runs npm in the INSTALL TREE, whatever directory the operator
# launched it from — and a failed build tells them how to roll back.
#
# What happened. Every npm step in the generated helper — `npm ci`, `npm run
# build`, `npm run db:migrate` — runs as the service user and reads package.json
# from the CURRENT DIRECTORY, and nothing in the script set it. The git path used
# to `cd "$INSTALL_DIR"` before its fetch+merge and every later step leaned on
# that without saying so; EXSIEM-106-001 (3ec6202f) moved the git work into a
# root-owned staging clone and the cd went with it. From then on the helper
# inherited whatever directory it was started in:
#
#   root@host:/home/jstump/Downloads# sudo exsiem-update --source ./ExSIEM-fixed-main
#   [WARN]  npm ci failed — retrying with npm install
#   [WARN]  npm install also failed
#   [UPDATE] Building application...
#   npm error EACCES: permission denied, open '/home/jstump/Downloads/package.json'
#   /usr/local/bin/exsiem-update: line 471: TS: unbound variable
#
# Three npm runs in ~/Downloads as an account that cannot even read it — and then
# the one message that names the rollback command died on `set -u`, because it
# said `$TS` where the variable is `$TIMESTAMP`. The Update button's systemd path
# unit starts the helper from `/`, where there is no package.json at all: same
# bug, second entry point.
#
# This runs the REAL generated exsiem-update end to end against a fake install
# tree, with sudo/npm/systemctl/curl/stat/chown/apt-get/sleep replaced by stubs
# on PATH. The npm stub behaves like npm in the one way that matters here — it
# refuses to run where there is no package.json — and records the directory it
# was invoked in. No root, no network, no database.
#
# Usage: bash tests/exsiem-update-runs-npm-in-the-install-dir.test.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
PASS=0; FAIL=0
ok() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
no() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# ── 1. Generate the real helpers into a sandbox ─────────────────────────────
HELPERS="$TMP/helpers"
INSTALL="$TMP/opt/exsiem"           # the fake install tree (EXSIEM_INSTALL_DIR)
STATE="$TMP/var/backups/exsiem"     # the snapshot root, baked in at generation
mkdir -p "$HELPERS" "$TMP/opt" "$TMP/var/backups"
if EXSIEM_HELPER_BIN_DIR="$HELPERS" EXSIEM_INSTALL_DIR="$INSTALL" EXSIEM_PORT=5099 \
   EXSIEM_SERVICE_USER=exsiem-probe EXSIEM_UPDATE_STATE_DIR="$STATE" \
   bash -c 'set -euo pipefail; source "$1"; create_update_script' _ "$INSTALL_SH" >/dev/null 2>&1 \
   && [ -x "$HELPERS/exsiem-update" ]; then
  ok "create_update_script generated exsiem-update"
else
  no "create_update_script did not generate exsiem-update — nothing below can run"
  echo; echo "Passed: $PASS  Failed: $FAIL"; exit 1
fi
UPD="$HELPERS/exsiem-update"

# The one line this harness cannot satisfy: the helper refuses to run as anyone
# but root, and CI is not root. Neutralise exactly that line, and insist it was
# found — a silently missing substitution would mean the harness is no longer
# running the script it thinks it is.
ROOT_CHECK='[[ $EUID -ne 0 ]] && die "Run as root: sudo exsiem-update"'
if grep -qxF "$ROOT_CHECK" "$UPD"; then
  sed -i 's|^\[\[ \$EUID -ne 0 \]\] && die "Run as root: sudo exsiem-update"$|: # root check neutralised by the test harness|' "$UPD"
  ok "the helper's root check was located and neutralised for the harness"
else
  no "could not find the helper's root check line — the harness cannot run the script"
fi

# ── 2. Stubs on PATH ────────────────────────────────────────────────────────
BIN="$TMP/bin"; mkdir -p "$BIN"
export EXSIEM_TEST_NPM_LOG="$TMP/npm-calls.log"
export EXSIEM_TEST_STATE="$TMP/stub-state"; mkdir -p "$EXSIEM_TEST_STATE"
REAL_STAT="$(command -v stat)"

# sudo: drop `-u <user>`, apply the VAR=value assignments, run the command here.
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
[[ "${1:-}" == "-u" ]] && shift 2
envs=(); while [[ $# -gt 0 && "$1" == *=* ]]; do envs+=("$1"); shift; done
exec env "${envs[@]}" "$@"
STUB
# npm: records where it ran; like the real one, it needs a package.json there.
# `run build` fails when the harness asks it to.
cat > "$BIN/npm" <<'STUB'
#!/usr/bin/env bash
printf '%s\t%s\n' "$(pwd -P)" "$*" >> "$EXSIEM_TEST_NPM_LOG"
if [[ ! -f package.json ]]; then
  echo "npm error Could not read package.json: ENOENT: no such file, open '$PWD/package.json'" >&2
  exit 1
fi
if [[ "${1:-} ${2:-}" == "run build" && -e "$EXSIEM_TEST_STATE/fail-build" ]]; then
  echo "npm error (harness) the build was told to fail" >&2
  exit 1
fi
exit 0
STUB
# stat: the snapshot root reads as root-owned 0700 whoever runs the test.
cat > "$BIN/stat" <<STUB
#!/usr/bin/env bash
case "\$*" in *'%u'*) echo 0 ;; *'%a'*) echo 700 ;; *) exec "$REAL_STAT" "\$@" ;; esac
STUB
# systemctl: `show -p MainPID --value` answers a NEW pid each call so the health
# check sees the process change; everything else succeeds.
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "show" ]]; then
  n=$(cat "$EXSIEM_TEST_STATE/pid" 2>/dev/null || echo 4242)
  echo $((n + 1)) > "$EXSIEM_TEST_STATE/pid"
  echo "$n"
fi
exit 0
STUB
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/chown"     # the tree cannot be chowned to a probe user
printf '#!/usr/bin/env bash\nexit 1\n' > "$BIN/apt-get"   # the msitools attempt: fail fast, no network
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/sleep"     # the restart/health waits
printf '#!/usr/bin/env bash\necho %s\n' "'{\"status\":\"healthy\"}'" > "$BIN/curl"
chmod +x "$BIN"/*

# ── 3. A fake install and a fake download ───────────────────────────────────
make_tree() { # $1 = dir, $2 = version
  mkdir -p "$1/server" "$1/client" "$1/tools"
  printf '{"name":"exsiem","version":"%s"}\n' "$2" > "$1/package.json"
  printf '%s\n' "$2" > "$1/VERSION"
  # Every real source tree carries these two; the helper hashes them after the
  # sync and, on success, runs the validator and sources install.sh to
  # regenerate itself. Stubs with the same shape keep those steps honest.
  printf '#!/usr/bin/env bash\necho "✓ stub validator"\nexit 0\n' > "$1/tools/validate-install.sh"
  chmod +x "$1/tools/validate-install.sh"
  printf '#!/usr/bin/env bash\ncreate_update_script() { :; }\n' > "$1/install.sh"
}
make_tree "$INSTALL" "2.0.0"
printf 'DATABASE_URL=postgresql://exsiem:pw@127.0.0.1:5432/exsiem\nSESSION_SECRET=keep-me\n' > "$INSTALL/.env"
mkdir -p "$INSTALL/node_modules/.bin"
printf '#!/bin/sh\n' > "$INSTALL/node_modules/.bin/vite"; chmod +x "$INSTALL/node_modules/.bin/vite"
OPERATOR_CWD="$TMP/home/operator/Downloads"
SRC="$OPERATOR_CWD/ExSIEM-fixed-main"
make_tree "$SRC" "2.1.0"
mkdir -p "$STATE"; chmod 700 "$STATE"
EXPECT_DIR="$(cd "$INSTALL" && pwd -P)"

run_helper() { # $1 = directory to start from, rest = helper arguments
  local from="$1"; shift
  : > "$EXSIEM_TEST_NPM_LOG"
  ( cd "$from" && PATH="$BIN:$PATH" EXSIEM_INSTALL_DIR="$INSTALL" bash "$UPD" "$@" ) > "$TMP/run.log" 2>&1
}
npm_dirs()  { cut -f1 "$EXSIEM_TEST_NPM_LOG" | sort -u; }
npm_steps() { cut -f2 "$EXSIEM_TEST_NPM_LOG"; }

# ── 4. The operator's shape: started in ~/Downloads with a RELATIVE --source ─
echo "── from the download directory, --source ./ExSIEM-fixed-main"
rm -f "$EXSIEM_TEST_STATE/fail-build"
if run_helper "$OPERATOR_CWD" --source ./ExSIEM-fixed-main; then
  ok "the update completes when started from the operator's download directory"
else
  no "the update failed when started from the operator's download directory — last lines:"
  tail -n 8 "$TMP/run.log" | sed 's/^/        /'
fi
if [ -s "$EXSIEM_TEST_NPM_LOG" ] && [ "$(npm_dirs)" = "$EXPECT_DIR" ]; then
  ok "every npm invocation ran in the install tree ($EXPECT_DIR)"
else
  no "npm ran outside the install tree — directories seen: $(npm_dirs | tr '\n' ' ')"
fi
for step in 'ci --prefer-offline' 'run build' 'run db:migrate'; do
  if npm_steps | grep -qxF "$step"; then ok "npm $step ran"; else no "npm $step did not run"; fi
done
if [ "$(tr -d '[:space:]' < "$INSTALL/VERSION")" = "2.1.0" ]; then
  ok "the relative --source was resolved before the directory changed: the install tree now carries the new VERSION"
else
  no "the install tree was not updated from the relative --source (VERSION=$(cat "$INSTALL/VERSION" 2>/dev/null))"
fi
grep -qxF 'SESSION_SECRET=keep-me' "$INSTALL/.env" && ok ".env survived the sync" || no ".env was lost or rewritten"
[ -x "$INSTALL/node_modules/.bin/vite" ] && ok "node_modules survived the sync" || no "node_modules was removed by the sync"

# ── 5. The Update button's shape: the systemd path unit starts it from / ─────
echo "── from /, --source $SRC"
make_tree "$SRC" "2.2.0"
if run_helper / --source "$SRC"; then
  ok "the update completes when started from / (how exsiem-update.service runs it)"
else
  no "the update failed when started from / — last lines:"
  tail -n 8 "$TMP/run.log" | sed 's/^/        /'
fi
if [ -s "$EXSIEM_TEST_NPM_LOG" ] && [ "$(npm_dirs)" = "$EXPECT_DIR" ]; then
  ok "every npm invocation ran in the install tree when started from /"
else
  no "npm ran outside the install tree when started from / — directories seen: $(npm_dirs | tr '\n' ' ')"
fi

# ── 6. A failed build says how to roll back, instead of dying on set -u ──────
echo "── a failing build"
touch "$EXSIEM_TEST_STATE/fail-build"
if run_helper "$OPERATOR_CWD" --source ./ExSIEM-fixed-main; then
  no "the update reported success although the build failed"
else
  ok "a failed build fails the update"
fi
if grep -q 'unbound variable' "$TMP/run.log"; then
  no "the failure path died on an unbound variable: $(grep -m1 'unbound variable' "$TMP/run.log")"
else
  ok "the failure path did not trip set -u"
fi
if grep -qE 'Build failed.*sudo exsiem-rollback [0-9]{8}_[0-9]{6}' "$TMP/run.log"; then
  ok "the build-failure message names the rollback command with this run's timestamp"
else
  no "the build-failure message does not name the rollback command — last lines:"
  tail -n 4 "$TMP/run.log" | sed 's/^/        /'
fi
rm -f "$EXSIEM_TEST_STATE/fail-build"

echo
echo "Passed: $PASS  Failed: $FAIL"
[ "$FAIL" -eq 0 ]
