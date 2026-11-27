#!/usr/bin/env bash
# ExSIEM — release regression test.
#
# What a finished `install.sh` must have left behind on Ubuntu 22.04, 24.04 or
# 26.04 LTS — checked ON the host it ran on, as root.
#
# Ubuntu is the platform ExSIEM is installed on most, and until this lane its
# installer was tested only by reading it and by driving single functions out
# of it. Nothing said that a host ends up with a working ExSIEM. The first real
# runs on the RHEL family found four defects that way, one of which (the
# service crash-looping at first start) was not RHEL's at all. So
# `.github/workflows/installer-ubuntu.yml` boots Ubuntu's own cloud images,
# runs the installer on them with ufw active, and then runs this.
#
#   bash tests/ubuntu-installed-host.test.sh installed      after install.sh
#   bash tests/ubuntu-installed-host.test.sh uninstalled    after uninstall.sh --force
#
# EXSIEM_EXPECT_UFW=1 turns "ufw is not active here" into a failure, so the
# lane that exists to prove the firewall rules cannot pass without a firewall.
set -uo pipefail
MODE="${1:-installed}"
INSTALL_DIR="${EXSIEM_INSTALL_DIR:-/opt/exsiem}"
passed=0; failed=0; skipped=0
ok()   { if [[ $1 == 0 ]]; then passed=$((passed+1)); echo "  ✓ $2"; else failed=$((failed+1)); echo "  ✗ FAIL: $2"; fi; }
skip() { skipped=$((skipped+1)); echo "  - not checked here: $1"; }
has()  { command -v "$1" >/dev/null 2>&1; }
nope() { [[ $1 -ne 0 ]]; }   # the command before it did NOT succeed

[[ $EUID -eq 0 ]] || { echo "run as root on the installed host"; exit 2; }
SCRATCH="$(mktemp -d)"; trap 'rm -rf "$SCRATCH"' EXIT

os_id=$(sed -n 's/^ID=//p' /etc/os-release | head -n1 | tr -d '"')
os_ver=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | head -n1 | tr -d '"')
echo "=== host: ${os_id} ${os_ver} · $(uname -r) · mode: ${MODE} ==="
[[ "$os_id" == "ubuntu" ]]; ok $? "this is an Ubuntu host (${os_id} ${os_ver})"
case "$os_ver" in 22.04|24.04|26.04) ok 0 "…a supported LTS release (${os_ver})" ;; *) ok 1 "…a supported LTS release — found ${os_ver}" ;; esac

ufw_on=false
has ufw && ufw status 2>/dev/null | grep -q "Status: active" && ufw_on=true
echo "    ufw active: ${ufw_on}"
if [[ "${EXSIEM_EXPECT_UFW:-}" == "1" ]]; then
  [[ "$ufw_on" == true ]]; ok $? "ufw is active on this host (this lane exists to prove the rules)"
fi
UFW_MARKER=/etc/exsiem/installer-ufw-rules
pg_major=$(find /etc/postgresql -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | sort -n | tail -n1)

# ─────────────────────────────────────────────────────────────────────────────
if [[ "$MODE" == "uninstalled" ]]; then
  echo
  echo "=== uninstall.sh took back what install.sh put on this host ==="
  [[ ! -e /etc/nginx/sites-enabled/exsiem && ! -L /etc/nginx/sites-enabled/exsiem ]]; ok $? "the sites-enabled link is gone"
  [[ ! -e /etc/nginx/sites-available/exsiem ]]; ok $? "the nginx site file is gone"
  [[ ! -e /etc/systemd/system/exsiem.service ]]; ok $? "the service unit is gone"
  systemctl is-active --quiet exsiem 2>/dev/null; nope $?; ok $? "the service is not running"
  [[ ! -d "$INSTALL_DIR" ]]; ok $? "the install directory is gone"
  [[ ! -e /etc/cron.d/exsiem-backup ]]; ok $? "the nightly backup schedule is gone"
  [[ ! -e /usr/local/bin/exsiem-update && ! -e /usr/local/bin/exsiem-rollback && ! -e /usr/local/bin/exsiem-recovery ]]; ok $? "the helper commands are gone"
  [[ ! -e /etc/systemd/system/postgresql@.service.d/exsiem-resilience.conf ]]; ok $? "the PostgreSQL unit drop-in is gone"
  if [[ -n "$pg_major" && -f "/etc/postgresql/$pg_major/main/postgresql.conf" ]]; then
    grep -q 'ExSIEM tuning (managed)' "/etc/postgresql/$pg_major/main/postgresql.conf"; nope $?; ok $? "ExSIEM's tuning block is out of postgresql.conf"
    leftover=$(find "/etc/postgresql/$pg_major/main/conf.d" -maxdepth 1 -name '*exsiem*' 2>/dev/null)
    [[ -z "$leftover" ]]; ok $? "…and no ExSIEM file is left in conf.d (${leftover:-none})"
  fi
  if [[ "$ufw_on" == true ]]; then
    rules=$(ufw status 2>/dev/null)
    grep -q '5514' <<<"$rules"; nope $?; ok $? "ufw: 5514 is closed again"
    grep -q 'Nginx' <<<"$rules"; nope $?; ok $? "ufw: the nginx profile is closed again"
    grep -Eq '^22/tcp[[:space:]]+ALLOW' <<<"$rules"; ok $? "ufw: 22/tcp — which the installer never opened — is still open"
    [[ ! -e "$UFW_MARKER" ]]; ok $? "the installer's ufw record is gone, so nothing is left unaccounted for"
  else
    skip "ufw rules after uninstall (ufw is not active here)"
  fi
  echo
  echo "${passed} passed, ${failed} failed, ${skipped} not checked on this host"
  [[ $failed -eq 0 ]] && { echo "✅ uninstall.sh left this Ubuntu host as it found it."; exit 0; }
  exit 1
fi

# ─────────────────────────────────────────────────────────────────────────────
echo
echo "=== Node.js and PostgreSQL ==="
has node; ok $? "node is on PATH"
node_major=$(node --version 2>/dev/null | sed 's/v//' | cut -d. -f1)
[[ "${node_major:-0}" -ge 22 ]]; ok $? "Node.js is 22 or newer ($(node --version 2>/dev/null || echo none))"
node_real=$(readlink -f "$(command -v node)")
node_pkg=$(dpkg -S "$node_real" 2>/dev/null | cut -d: -f1 | head -n1)
if [[ -n "$node_pkg" ]]; then
  echo "    node belongs to the package '${node_pkg}' ($(dpkg-query -W -f='${Version}' "$node_pkg" 2>/dev/null))"
else
  # Snap or the checksummed nodejs.org tarball: documented fallbacks, said out loud.
  echo "    note: node is not from an apt package here (${node_real}) — a fallback was used"
fi
found=$(sudo sh -c "command -v npm" 2>/dev/null)
[[ -n "$found" ]]; ok $? "npm is reachable through sudo, which is how every build and migration step runs it (${found:-not found})"
dpkg -s postgresql >/dev/null 2>&1; ok $? "PostgreSQL is installed from apt"
[[ -n "$pg_major" ]]; ok $? "a PostgreSQL configuration tree exists (/etc/postgresql/${pg_major:-?})"
case "$os_ver" in 22.04) want_pg=14 ;; 24.04) want_pg=16 ;; 26.04) want_pg=18 ;; *) want_pg="" ;; esac
[[ -n "$want_pg" && "$pg_major" == "$want_pg" ]]; ok $? "it is the release's own major, which is what the README promises (${pg_major:-none}; ${os_ver} ships ${want_pg:-?})"

echo
echo "=== PostgreSQL: the cluster is up, UTF8, and takes the application's password ==="
systemctl is-active --quiet "postgresql@${pg_major}-main"; ok $? "postgresql@${pg_major}-main is active"
systemctl is-enabled --quiet postgresql; ok $? "postgresql is enabled, so it survives a reboot"
has pg_lsclusters && pg_lsclusters -h 2>/dev/null | awk '{print $4}' | grep -qx online; ok $? "pg_lsclusters reports the cluster online"
enc=$(cd / && sudo -u postgres psql -tAc "SHOW server_encoding;" 2>/dev/null)
[[ "$enc" == "UTF8" ]]; ok $? "the server encoding is UTF8 (found '${enc}')"
db_url=$(sed -n 's/^DATABASE_URL=//p' "$INSTALL_DIR/.env" 2>/dev/null | head -n1 | tr -d '"'"'")
[[ -n "$db_url" ]]; ok $? "the installer wrote DATABASE_URL"
one=$(cd / && psql "$db_url" -tAc "SELECT 1;" 2>&1)
[[ "$one" == "1" ]]; ok $? "that URL logs in with its password over TCP (${one:0:120})"
tables=$(cd / && psql "$db_url" -tAc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';" 2>/dev/null)
[[ "${tables:-0}" -ge 100 ]]; ok $? "the schema was created (${tables:-0} tables)"
(cd / && psql "$db_url" -tAc "SELECT 1 FROM information_schema.tables WHERE table_name='security_logs';" 2>/dev/null) | grep -q 1
ok $? "…including security_logs, where every event is stored"
# On by default since 2026-11-18. It is built by the service after it starts
# (CONCURRENTLY, behind the other indexes), so give it a moment to finish.
kwi=""
for _ in $(seq 1 36); do
  kwi=$(cd / && psql "$db_url" -tAc "SELECT i.indisvalid AND i.indisready FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'idx_security_logs_event_text_trgm';" 2>/dev/null)
  [[ "$kwi" == t ]] && break
  sleep 5
done
[[ "$kwi" == t ]]; ok $? "the whole-event search index was built on a fresh install and is valid (${kwi:-absent})"
preload=$(cd / && sudo -u postgres psql -tAc "SHOW shared_preload_libraries;" 2>/dev/null)
[[ "$preload" == *pg_stat_statements* ]]; ok $? "pg-tune.sh's settings were applied and the server restarted with them (shared_preload_libraries = ${preload})"
walc=$(cd / && sudo -u postgres psql -tAc "SHOW wal_compression;" 2>/dev/null)
[[ -n "$walc" && "$walc" != "off" ]]; ok $? "wal_compression took a value this build accepts (${walc})"
fsync=$(cd / && sudo -u postgres psql -tAc "SHOW fsync;" 2>/dev/null); sc=$(cd / && sudo -u postgres psql -tAc "SHOW synchronous_commit;" 2>/dev/null)
[[ "$fsync" == "on" ]]; ok $? "fsync is on — tuning never trades stored events for speed (synchronous_commit = ${sc})"
[[ -f /etc/systemd/system/postgresql@.service.d/exsiem-resilience.conf ]]; ok $? "the restart-on-crash drop-in is on the postgresql@ template unit"
systemctl show "postgresql@${pg_major}-main" -p Restart 2>/dev/null | grep -q 'Restart=always'; ok $? "…and systemd reports Restart=always for the cluster's unit"
tsdb=$(cd / && psql "$db_url" -tAc "SELECT extversion FROM pg_extension WHERE extname='timescaledb';" 2>/dev/null)
echo "    TimescaleDB (optional): ${tsdb:-not installed in the database}"
{ journalctl -u exsiem --no-pager 2>/dev/null; cat /var/log/exsiem/*.log 2>/dev/null; } | grep -ai 'timescale' | tail -n 4 | cut -c1-260 | sed 's/^/      service log: /'

echo
echo "=== the application is running and answers ==="
systemctl is-active --quiet exsiem; ok $? "exsiem.service is active"
systemctl is-enabled --quiet exsiem; ok $? "…and enabled"
restarts=$(systemctl show exsiem -p NRestarts --value 2>/dev/null)
[[ "${restarts:-0}" -eq 0 ]]; ok $? "…and has not been restarted by systemd since it was started — no crash loop at first start (NRestarts=${restarts:-?})"
app_port=$(sed -n 's/^PORT=//p' "$INSTALL_DIR/.env" 2>/dev/null | head -n1 | tr -d '"'"'"); app_port=${app_port:-5000}
code=$(curl -s -o "$SCRATCH/health.json" -w '%{http_code}' --max-time 15 "http://127.0.0.1:${app_port}/api/health" || true)
[[ "$code" == "200" ]]; ok $? "the app answers /api/health on its own port ${app_port} (HTTP ${code})"
grep -q '"status"' "$SCRATCH/health.json" 2>/dev/null; ok $? "…with a status body: $(head -c 160 "$SCRATCH/health.json" 2>/dev/null)"
if has ss; then
  for _ in $(seq 1 36); do
    ss -Hlun 2>/dev/null | grep -Eq ':5514[[:space:]]' && ss -Hltn 2>/dev/null | grep -Eq ':5514[[:space:]]' && break
    sleep 5
  done
  ss -Hlun 2>/dev/null | grep -Eq ':5514[[:space:]]'; ok $? "the syslog listener is bound on 5514/udp"
  ss -Hltn 2>/dev/null | grep -Eq ':5514[[:space:]]'; ok $? "…and on 5514/tcp"
fi

echo
echo "=== nginx: the site is enabled, and the proxy reaches the app ==="
systemctl is-active --quiet nginx; ok $? "nginx.service is active"
[[ -L /etc/nginx/sites-enabled/exsiem ]]; ok $? "/etc/nginx/sites-enabled/exsiem is a link"
[[ "$(readlink /etc/nginx/sites-enabled/exsiem 2>/dev/null)" == /etc/nginx/sites-available/exsiem ]]; ok $? "…to /etc/nginx/sites-available/exsiem"
[[ ! -e /etc/nginx/sites-enabled/default ]]; ok $? "the distribution's default site is no longer enabled beside it"
nginx -t >/dev/null 2>&1; ok $? "nginx -t accepts the configuration on this nginx ($(nginx -v 2>&1 | sed 's/.*\///'))"
code=$(curl -ks -o "$SCRATCH/health-tls.json" -w '%{http_code}' --max-time 15 https://127.0.0.1/api/health || true)
[[ "$code" == "200" ]]; ok $? "https://127.0.0.1/api/health through nginx returns 200 (HTTP ${code})"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 http://127.0.0.1/ || true)
[[ "$code" == "301" ]]; ok $? "plain HTTP is redirected to HTTPS (HTTP ${code})"
code=$(curl -ks -o "$SCRATCH/index.html" -w '%{http_code}' --max-time 15 https://127.0.0.1/ || true)
[[ "$code" == "200" ]] && grep -qi '<html' "$SCRATCH/index.html"; ok $? "the web UI is served through nginx (HTTP ${code})"

echo
echo "=== ufw: exactly what this install answers on, and a record of it ==="
if [[ "$ufw_on" == true ]]; then
  rules=$(ufw status 2>/dev/null)
  grep -Eq '^Nginx Full[[:space:]]+ALLOW' <<<"$rules"; ok $? "the 'Nginx Full' profile (80 and 443) is allowed"
  grep -Eq '^5514/udp[[:space:]]+ALLOW' <<<"$rules"; ok $? "5514/udp is allowed"
  grep -Eq '^5514/tcp[[:space:]]+ALLOW' <<<"$rules"; ok $? "5514/tcp is allowed"
  grep -q '5044' <<<"$rules"; nope $?; ok $? "5044 (Beats) is NOT open — it was not asked for"
  grep -Eq "^${app_port}(/tcp)?[[:space:]]" <<<"$rules"; nope $?; ok $? "the app's own port ${app_port} is NOT open — nginx is its one client"
  grep -q '5432' <<<"$rules"; nope $?; ok $? "PostgreSQL's port is NOT open on a standalone install"
  for line in 'Nginx Full' '5514/udp' '5514/tcp'; do
    grep -qxF "$line" "$UFW_MARKER" 2>/dev/null; ok $? "the record names '$line'"
  done
  grep -q '^22' "$UFW_MARKER" 2>/dev/null; nope $?; ok $? "…and does not claim 22/tcp, which was open before the install"
else
  skip "ufw (it is not active on this host)"
fi

echo
echo "=== scheduled work: cron runs the backup, and the backup works ==="
systemctl is-active --quiet cron; ok $? "cron.service is active"
systemctl is-enabled --quiet cron; ok $? "…and enabled"
[[ -f /etc/cron.d/exsiem-backup ]]; ok $? "the nightly backup is scheduled in /etc/cron.d"
backup_sh=$(awk '{print $NF}' /etc/cron.d/exsiem-backup 2>/dev/null | head -n1)
[[ -x "$backup_sh" ]]; ok $? "…and names a script that exists (${backup_sh})"
if [[ -x "$backup_sh" ]]; then
  out=$("$backup_sh" 2>&1); rc=$?
  ok $rc "running it now succeeds (${out##*$'\n'})"
  latest=$(find "$(dirname "$backup_sh")" -maxdepth 1 -name 'exsiem_*.tar.gz' -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n1 | cut -d' ' -f2-)
  [[ -s "$latest" ]]; ok $? "…and leaves an archive (${latest##*/})"
  [[ -n "$latest" ]] && tar -xzOf "$latest" --wildcards '*/database.sql' 2>/dev/null | tail -n 5 | grep -q 'PostgreSQL database dump complete'
  ok $? "…whose database dump is complete"
fi
[[ -x /etc/cron.hourly/exsiem-logrotate ]]; ok $? "the hourly log-rotation driver is in place"
has logrotate && logrotate -d /etc/logrotate.d/exsiem >/dev/null 2>&1; ok $? "…and logrotate accepts its configuration"

echo
echo "=== the helper commands ==="
for h in exsiem-update exsiem-rollback exsiem-recovery; do
  found=$(sudo sh -c "command -v $h" 2>/dev/null)
  [[ -n "$found" ]]; ok $? "sudo $h finds the command (${found:-not on the PATH sudo uses})"
done
bash -n /usr/local/bin/exsiem-update; ok $? "exsiem-update parses"
has msibuild; ok $? "msitools is installed, so the Agents page can build the per-agent Windows MSI"

echo
echo "=== the UDP syslog socket outlives a restart ==="
# Last, because it restarts the service. The proof is the kernel's own table:
# the socket bound to the syslog port has the SAME inode before, at every look
# during, and after `systemctl restart` — so there was no moment with no socket
# for a datagram to be queued on.
sd_ver=$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}')
syslog_port=$(sed -n 's/^SYSLOG_PORT=//p' "$INSTALL_DIR/.env" 2>/dev/null | head -n1 | tr -d '"'"'"); syslog_port=${syslog_port:-5514}
port_hex=$(printf '%04X' "$syslog_port")
udp_inodes() { awk -v p=":${port_hex}" '$2 ~ p"$" {print $(NF-3)}' /proc/net/udp 2>/dev/null | sort -u; }
grep -q '^FileDescriptorStoreMax=' /etc/systemd/system/exsiem.service; ok $? "the unit lets the service keep descriptors across a restart"
grep -q '^NotifyAccess=all' /etc/systemd/system/exsiem.service; ok $? "…and accepts the notification that hands one over"
if [[ "${sd_ver:-0}" -lt 254 ]]; then
  skip "the socket surviving a restart — systemd ${sd_ver:-?} here; its systemd-notify cannot send a descriptor (254 or later can), so a restart is as before"
else
  stored=0
  for _ in $(seq 1 24); do
    stored=$(systemctl show exsiem -p NFileDescriptorStore --value 2>/dev/null); stored=${stored:-0}
    [[ "$stored" -ge 1 ]] && break
    sleep 5
  done
  [[ "$stored" -ge 1 ]]; ok $? "systemd is keeping the syslog socket for the service (NFileDescriptorStore=${stored})"
  udp_inodes > "$SCRATCH/inodes.before"
  systemctl restart exsiem &
  restart_pid=$!
  looks=0; missing=0
  while kill -0 "$restart_pid" 2>/dev/null; do
    looks=$((looks+1))
    [[ -n "$(udp_inodes)" ]] || missing=$((missing+1))
    sleep 0.02
  done
  wait "$restart_pid"; ok $? "systemctl restart exsiem succeeds"
  [[ "$looks" -gt 0 && "$missing" -eq 0 ]]; ok $? "a socket was bound to ${syslog_port}/udp at every look during the restart (${looks} looks, ${missing} without one)"
  for _ in $(seq 1 60); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${app_port}/api/health" || true)
    [[ "$code" == "200" ]] && ss -Hltn 2>/dev/null | grep -Eq ":${syslog_port}[[:space:]]" && break
    sleep 5
  done
  [[ "$code" == "200" ]]; ok $? "the service answers again after the restart (HTTP ${code})"
  udp_inodes > "$SCRATCH/inodes.after"
  same=$(comm -12 "$SCRATCH/inodes.before" "$SCRATCH/inodes.after" | head -n1)
  [[ -n "$same" ]]; ok $? "…and a kernel socket from before the restart is still the one bound (inode ${same:-none; before: $(tr '\n' ' ' < "$SCRATCH/inodes.before")after: $(tr '\n' ' ' < "$SCRATCH/inodes.after")})"
  stored=$(systemctl show exsiem -p NFileDescriptorStore --value 2>/dev/null)
  [[ "${stored:-0}" -ge 1 ]]; ok $? "…which systemd is still keeping (NFileDescriptorStore=${stored:-0})"
fi

echo
echo "${passed} passed, ${failed} failed, ${skipped} not checked on this host"
if [[ $failed -eq 0 ]]; then
  echo "✅ install.sh produced a working ExSIEM on ${os_id} ${os_ver}."
  exit 0
fi
exit 1
