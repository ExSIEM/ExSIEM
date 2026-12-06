#!/usr/bin/env bash
# ExSIEM trial setup — the part of `bash scripts/quickstart.sh try` that runs
# once the stack answers: it does what a person would otherwise do by hand in
# their first ten minutes, so the first thing they see is a populated console.
#
#   1. reads the one-time first-admin bootstrap token from the server's output
#      (the server prints it to its console the first time it is asked, and
#      never to a log file);
#   2. registers an admin account with a random password;
#   3. signs in and loads the built-in demo data (the same scenarios as the
#      onboarding page's "Load demo data" button), which flows through the real
#      parsers, correlation rules and offense engine;
#   4. prints the address and the credentials, and keeps them in a file only
#      you can read.
#
# It does nothing on a server that already has an account: it will not make a
# second admin or seed demo data into a real install.
#
#   EXSIEM_TRY_URL        where the server answers   (default http://127.0.0.1:$PORT, PORT from .env or 5000)
#   EXSIEM_TRY_LOGS_CMD   prints the server's output (default: docker compose logs --no-color --no-log-prefix exsiem)
#   EXSIEM_TRY_CREDS      where the credentials go   (default: .trial-credentials, mode 600)
#   EXSIEM_TRY_NO_DEMO=1  register only; load no demo data
set -euo pipefail
cd "$(dirname "$0")/.."

port=$( { sed -n 's/^PORT=\([0-9][0-9]*\)$/\1/p' .env 2>/dev/null || true; } | tail -n1)
URL="${EXSIEM_TRY_URL:-http://127.0.0.1:${port:-5000}}"
LOGS_CMD="${EXSIEM_TRY_LOGS_CMD:-docker compose logs --no-color --no-log-prefix exsiem}"
CREDS="${EXSIEM_TRY_CREDS:-.trial-credentials}"
EMAIL="admin@exsiem.local"

say()  { printf '── %s\n' "$*"; }
fail() { printf 'trial setup: %s\n' "$*" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v openssl >/dev/null 2>&1 || fail "openssl is required"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
jar="$work/cookies"

say "waiting for ExSIEM at ${URL} (the first start runs the database migrations)"
for i in $(seq 1 180); do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "${URL}/api/health" || true)
  [[ "$code" == 200 ]] && break
  (( i == 180 )) && fail "ExSIEM did not answer at ${URL}/api/health within 15 minutes — see: ${LOGS_CMD}"
  sleep 5
done

# Asking for the setup status is what makes the server mint and print the
# token, so this comes before reading the output.
status=$(curl -fsS --max-time 20 "${URL}/api/auth/setup-status") || fail "setup-status did not answer"
if [[ "$status" != *'"firstInstall":true'* ]]; then
  say "this ExSIEM already has an account — nothing to set up. Sign in at ${URL}"
  [[ -f "$CREDS" ]] && say "credentials from the earlier trial setup: ${CREDS}"
  exit 0
fi

say "reading the one-time bootstrap token from the server's output"
token=""
for i in $(seq 1 30); do
  # The token is the 32-character line two below the banner. grep -E, not awk:
  # mawk (Ubuntu's default awk) has no {n} repetition. A "service | " prefix
  # from a compose log is tolerated.
  token=$( { eval "$LOGS_CMD" 2>&1 || true; } | sed 's/\r$//' \
    | grep -A3 'FIRST-ADMIN BOOTSTRAP TOKEN' \
    | grep -oE '(^|[[:space:]|])[A-Za-z0-9_-]{32}[[:space:]]*$' \
    | tail -n1 | tr -d ' \t|' || true)
  [[ -n "$token" ]] && break
  sleep 2
done
[[ -n "$token" ]] || fail "no bootstrap token in the server's output (${LOGS_CMD}). Register by hand at ${URL}/register."

# Random, and long enough for the password policy; the fixed tail guarantees
# every character class whatever the random part holds.
password="$(openssl rand -base64 24 | tr -d '/+=\n' | cut -c1-20)-Aa1!"

json() { printf '{"email":"%s","password":"%s","firstName":"Trial","lastName":"Admin","bootstrapToken":"%s"}' "$EMAIL" "$password" "$token"; }
say "registering ${EMAIL}"
code=$(curl -sS -o "$work/register.json" -w '%{http_code}' --max-time 30 -c "$jar" -b "$jar" \
  -H 'Content-Type: application/json' --data-binary @- "${URL}/api/auth/register" < <(json))
[[ "$code" =~ ^20[01]$ ]] || fail "registration refused (HTTP ${code}): $(head -c 300 "$work/register.json")"

( umask 077; printf 'ExSIEM trial\nurl=%s\nemail=%s\npassword=%s\n' "$URL" "$EMAIL" "$password" > "$CREDS" )

say "signing in"
code=$(curl -sS -o "$work/login.json" -w '%{http_code}' --max-time 30 -c "$jar" -b "$jar" \
  -H 'Content-Type: application/json' \
  --data-binary @- "${URL}/api/auth/login" < <(printf '{"email":"%s","password":"%s"}' "$EMAIL" "$password"))
[[ "$code" == 200 ]] || fail "sign-in refused (HTTP ${code}): $(head -c 300 "$work/login.json")"

if [[ "${EXSIEM_TRY_NO_DEMO:-}" != 1 ]]; then
  say "loading the demo data (realistic attacks through the real detection pipeline; a minute or two)"
  code=$(curl -sS -o "$work/seed.json" -w '%{http_code}' --max-time 900 -c "$jar" -b "$jar" \
    -H 'Content-Type: application/json' --data '{"scenario":"all"}' "${URL}/api/demo/seed")
  [[ "$code" == 200 ]] || fail "demo data was not loaded (HTTP ${code}): $(head -c 300 "$work/seed.json"). The account works; load it from the onboarding page."
fi

cat <<EOF

ExSIEM is ready.

  Open      ${URL}
  Email     ${EMAIL}
  Password  ${password}

The credentials are also in ${CREDS} (readable only by you). Change the
password under your profile once you are in.
Send your own logs to udp/tcp port 5514 (syslog) to see real events beside
the demo ones. When you are done: bash scripts/quickstart.sh destroy
removes the whole trial, data included.
EOF
