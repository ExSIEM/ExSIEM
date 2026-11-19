#!/usr/bin/env bash
# ExSIEM — release regression test.
#
# What a finished `install.sh` must have left behind on Red Hat Enterprise
# Linux, Rocky Linux or AlmaLinux — checked ON the host it ran on, as root.
#
# This is not a unit test: it cannot run on a developer's machine or in the
# main CI job. `.github/workflows/installer-rhel.yml` boots real RHEL-family
# systems (virtual machines with SELinux enforcing and firewalld running, and
# Red Hat's own UBI builds under systemd), runs the installer there, and then
# runs this. Everything the Ubuntu path takes for granted is a separate claim
# here, and each one below is a way the first port could have been wrong:
#
#   - dnf, not apt; Node.js and PostgreSQL from the distribution, not from a
#     third-party repository;
#   - a PostgreSQL cluster the RPM does not create, whose default TCP
#     authentication (`ident`) refuses every password login;
#   - nginx reading conf.d/*.conf, not sites-enabled;
#   - SELinux refusing nginx's connection to the app until one boolean is set;
#   - firewalld, not ufw; crond, not cron.
#
#   bash tests/rhel-installed-host.test.sh installed      after install.sh
#   bash tests/rhel-installed-host.test.sh uninstalled    after uninstall.sh --force
#
# EXSIEM_EXPECT_SELINUX=enforcing and EXSIEM_EXPECT_FIREWALLD=1 turn "skipped,
# not present on this host" into a failure, so the lane that exists to prove
# those two cannot pass on a host that quietly has neither.
set -uo pipefail
MODE="${1:-installed}"
INSTALL_DIR="${EXSIEM_INSTALL_DIR:-/opt/exsiem}"
passed=0; failed=0; skipped=0
ok()   { if [[ $1 == 0 ]]; then passed=$((passed+1)); echo "  ✓ $2"; else failed=$((failed+1)); echo "  ✗ FAIL: $2"; fi; }
skip() { skipped=$((skipped+1)); echo "  - not checked here: $1"; }
has()  { command -v "$1" >/dev/null 2>&1; }

[[ $EUID -eq 0 ]] || { echo "run as root on the installed host"; exit 2; }
SCRATCH="$(mktemp -d)"; trap 'rm -rf "$SCRATCH"' EXIT

os_id=$(sed -n 's/^ID=//p' /etc/os-release | head -n1 | tr -d '"')
os_ver=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | head -n1 | tr -d '"')
echo "=== host: ${os_id} ${os_ver} · $(uname -r) · mode: ${MODE} ==="
case "$os_id" in rhel|rocky|almalinux) ok 0 "this is a RHEL-family host (${os_id} ${os_ver})" ;;
  *) ok 1 "this is a RHEL-family host — found '${os_id}', so nothing below would mean anything" ;; esac

selinux="absent"
has getenforce && selinux=$(getenforce 2>/dev/null | tr '[:upper:]' '[:lower:]')
fwd=false
has firewall-cmd && firewall-cmd --state >/dev/null 2>&1 && fwd=true
echo "    SELinux: ${selinux} · firewalld running: ${fwd}"
if [[ "${EXSIEM_EXPECT_SELINUX:-}" == "enforcing" ]]; then
  [[ "$selinux" == "enforcing" ]]; ok $? "SELinux is enforcing on this host (this lane exists to prove the install under it)"
fi
if [[ "${EXSIEM_EXPECT_FIREWALLD:-}" == "1" ]]; then
  [[ "$fwd" == true ]]; ok $? "firewalld is running on this host (this lane exists to prove the rules)"
fi

FWD_MARKER=/etc/exsiem/installer-firewalld-rules
SE_MARKER=/etc/exsiem/installer-selinux-booleans

# ─────────────────────────────────────────────────────────────────────────────
if [[ "$MODE" == "uninstalled" ]]; then
  echo
  echo "=== uninstall.sh took back what install.sh put on this host ==="
  [[ ! -e /etc/nginx/conf.d/exsiem.conf && ! -L /etc/nginx/conf.d/exsiem.conf ]]; ok $? "the conf.d link is gone"
  [[ ! -e /etc/nginx/sites-available/exsiem ]]; ok $? "the nginx site file is gone"
  [[ ! -e /etc/systemd/system/exsiem.service ]]; ok $? "the service unit is gone"
  ! systemctl is-active --quiet exsiem 2>/dev/null; ok $? "the service is not running"
  [[ ! -d "$INSTALL_DIR" ]]; ok $? "the install directory is gone"
  [[ ! -e /etc/cron.d/exsiem-backup ]]; ok $? "the nightly backup schedule is gone"
  [[ ! -e /usr/bin/exsiem-update && ! -L /usr/bin/exsiem-update && ! -L /usr/bin/exsiem-rollback && ! -L /usr/bin/exsiem-recovery ]]; ok $? "the helper links in /usr/bin are gone"
  [[ ! -e /etc/systemd/system/postgresql.service.d/exsiem-resilience.conf ]]; ok $? "the PostgreSQL unit drop-in is gone"
  if [[ -f /var/lib/pgsql/data/postgresql.conf ]]; then
    ! grep -q 'ExSIEM tuning (managed)' /var/lib/pgsql/data/postgresql.conf; ok $? "ExSIEM's tuning block is out of postgresql.conf"
  fi
  if [[ "$fwd" == true ]]; then
    for p in 5514/udp 5514/tcp; do
      ! firewall-cmd --permanent --query-port="$p" >/dev/null 2>&1; ok $? "firewalld: $p is closed again (permanent)"
      ! firewall-cmd --query-port="$p" >/dev/null 2>&1; ok $? "firewalld: $p is closed again (running)"
    done
    for s in http https; do
      ! firewall-cmd --permanent --query-service="$s" >/dev/null 2>&1; ok $? "firewalld: the $s service is closed again"
    done
    firewall-cmd --permanent --query-service=ssh >/dev/null 2>&1; ok $? "firewalld: ssh — which the installer never opened — is still open"
    [[ ! -e "$FWD_MARKER" ]]; ok $? "the installer's firewalld record is gone, so nothing is left unaccounted for"
  else
    skip "firewalld rules after uninstall (firewalld is not running here)"
  fi
  if [[ "$selinux" == "enforcing" || "$selinux" == "permissive" ]]; then
    getsebool httpd_can_network_connect 2>/dev/null | grep -q -- '--> off'; ok $? "SELinux: httpd_can_network_connect is off again"
  else
    skip "the SELinux boolean after uninstall (SELinux is ${selinux} here)"
  fi
  echo
  echo "${passed} passed, ${failed} failed, ${skipped} not checked on this host"
  [[ $failed -eq 0 ]] && { echo "✅ uninstall.sh left this RHEL-family host as it found it."; exit 0; }
  exit 1
fi

# ─────────────────────────────────────────────────────────────────────────────
echo
echo "=== packages came from the distribution, not from a third-party repository ==="
has node; ok $? "node is on PATH"
node_major=$(node --version 2>/dev/null | sed 's/v//' | cut -d. -f1)
[[ "${node_major:-0}" -ge 22 ]]; ok $? "Node.js is 22 or newer ($(node --version 2>/dev/null || echo none))"
node_pkg=$(rpm -qf "$(readlink -f "$(command -v node)")" 2>/dev/null || true)
if [[ "$node_pkg" == nodejs-* ]]; then
  ok 0 "node belongs to the distribution's package ($node_pkg)"
  rpm -qi "${node_pkg}" 2>/dev/null | grep -Eq '^Vendor *: *(Red Hat|Rocky|AlmaLinux)'; ok $? "…built by the distribution's vendor ($(rpm -q --qf '%{VENDOR}' "$node_pkg" 2>/dev/null))"
else
  # The checksummed nodejs.org tarball is the documented fallback, not a failure —
  # but it is said out loud so a lane that always falls back gets noticed.
  echo "    note: node is not an RPM here (${node_pkg:-no owner}) — the nodejs.org fallback was used"
  [[ -x /opt/node22/bin/node ]]; ok $? "…and the fallback is the recorded /opt/node22 build"
  sudo -u exsiem bash -c 'command -v npm' >/dev/null 2>&1; ok $? "…which the service user can still reach through sudo's secure_path"
fi
rpm -q postgresql-server >/dev/null 2>&1; ok $? "postgresql-server is installed as an RPM ($(rpm -q postgresql-server 2>/dev/null))"
third_party=$(find /etc/yum.repos.d -maxdepth 1 \( -iname '*nodesource*' -o -iname '*pgdg*' -o -iname '*timescale*' \) 2>/dev/null)
[[ -z "$third_party" ]]; ok $? "no NodeSource, PGDG or Timescale repository was added to this host"
rpm -q nginx >/dev/null 2>&1; ok $? "nginx is installed as an RPM ($(rpm -q nginx 2>/dev/null))"

echo
echo "=== PostgreSQL: a cluster exists, is UTF8, and takes the application's password ==="
systemctl is-active --quiet postgresql; ok $? "postgresql.service is active"
systemctl is-enabled --quiet postgresql; ok $? "…and enabled, so it survives a reboot"
[[ -s /var/lib/pgsql/data/PG_VERSION ]]; ok $? "the cluster lives in /var/lib/pgsql/data (PostgreSQL $(cat /var/lib/pgsql/data/PG_VERSION 2>/dev/null))"
pg_major=$(cat /var/lib/pgsql/data/PG_VERSION 2>/dev/null || echo 0)
[[ "$pg_major" -ge 14 ]]; ok $? "PostgreSQL is 14 or newer — the oldest major ExSIEM is exercised on (found $pg_major)"
enc=$(cd / && sudo -u postgres psql -tAc "SHOW server_encoding;" 2>/dev/null)
[[ "$enc" == "UTF8" ]]; ok $? "the server encoding is UTF8 (found '${enc}')"
! grep -Eq '^host[[:space:]]+all[[:space:]]+all[[:space:]]+(127\.0\.0\.1/32|::1/128)[[:space:]]+ident' /var/lib/pgsql/data/pg_hba.conf
ok $? "pg_hba.conf has no loopback 'ident' line — the default that refuses every password login"
db_url=$(sed -n 's/^DATABASE_URL=//p' "$INSTALL_DIR/.env" 2>/dev/null | head -n1 | tr -d '"'"'")
[[ -n "$db_url" ]]; ok $? "the installer wrote DATABASE_URL"
[[ "$db_url" == *"@127.0.0.1"* || "$db_url" == *"@localhost"* ]]; ok $? "…pointing at the loopback, over TCP"
# The exact connection the application makes: TCP, password, as the app's role.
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
[[ "$preload" == *pg_stat_statements* ]]; ok $? "pg-tune.sh's block was applied and the server restarted with it (shared_preload_libraries = ${preload})"
walc=$(cd / && sudo -u postgres psql -tAc "SHOW wal_compression;" 2>/dev/null)
[[ -n "$walc" && "$walc" != "off" ]]; ok $? "wal_compression took a value this build accepts (${walc}) — an unsupported one stops the server"
fsync=$(cd / && sudo -u postgres psql -tAc "SHOW fsync;" 2>/dev/null); sc=$(cd / && sudo -u postgres psql -tAc "SHOW synchronous_commit;" 2>/dev/null)
[[ "$fsync" == "on" ]]; ok $? "fsync is on — tuning never trades stored events for speed (synchronous_commit = ${sc})"
[[ -f /etc/systemd/system/postgresql.service.d/exsiem-resilience.conf ]]; ok $? "the restart-on-crash drop-in is on RHEL's plain postgresql.service"
systemctl show postgresql -p Restart 2>/dev/null | grep -q 'Restart=always'; ok $? "…and systemd reports Restart=always for it"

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
  # The ingest listeners bind once the server has finished starting, which is
  # after /api/health first answers — so give them a bounded wait.
  for _ in $(seq 1 36); do
    ss -Hlun 2>/dev/null | grep -Eq ':5514[[:space:]]' && ss -Hltn 2>/dev/null | grep -Eq ':5514[[:space:]]' && break
    sleep 5
  done
  ss -Hlun 2>/dev/null | grep -Eq ':5514[[:space:]]'; ok $? "the syslog listener is bound on 5514/udp"
  ss -Hltn 2>/dev/null | grep -Eq ':5514[[:space:]]'; ok $? "…and on 5514/tcp"
  if ! ss -Hlun 2>/dev/null | grep -Eq ':5514[[:space:]]'; then
    echo "    listening UDP sockets:"; ss -Hlunp 2>/dev/null | sed 's/^/      /' | head -n 20
    echo "    listening TCP sockets:"; ss -Hltnp 2>/dev/null | sed 's/^/      /' | head -n 20
    echo "    what the service said about syslog:"; journalctl -u exsiem --no-pager 2>/dev/null | grep -i 'syslog' | tail -n 15 | sed 's/^/      /'
    grep -iE '^(SYSLOG|CLUSTER_WORKERS|INGEST_WORKERS)' "$INSTALL_DIR/.env" 2>/dev/null | sed 's/^/      .env: /'
  fi
fi

echo
echo "=== nginx: the site is in conf.d, and the proxy reaches the app ==="
systemctl is-active --quiet nginx; ok $? "nginx.service is active"
[[ -L /etc/nginx/conf.d/exsiem.conf ]]; ok $? "/etc/nginx/conf.d/exsiem.conf is a link (conf.d is what RHEL's nginx reads)"
[[ "$(readlink /etc/nginx/conf.d/exsiem.conf 2>/dev/null)" == /etc/nginx/sites-available/exsiem ]]; ok $? "…to the one site file, /etc/nginx/sites-available/exsiem"
nginx -t >/dev/null 2>&1; ok $? "nginx -t accepts the configuration on this nginx ($(nginx -v 2>&1 | sed 's/.*\///'))"
code=$(curl -ks -o "$SCRATCH/health-tls.json" -w '%{http_code}' --max-time 15 https://127.0.0.1/api/health || true)
# A 502 here is the SELinux failure: nginx up, config valid, connection to the app refused by policy.
[[ "$code" == "200" ]]; ok $? "https://127.0.0.1/api/health through nginx returns 200 (HTTP ${code}; 502 = nginx could not connect to the app)"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 http://127.0.0.1/ || true)
[[ "$code" == "301" ]]; ok $? "plain HTTP is redirected to HTTPS (HTTP ${code})"
code=$(curl -ks -o "$SCRATCH/index.html" -w '%{http_code}' --max-time 15 https://127.0.0.1/ || true)
[[ "$code" == "200" ]] && grep -qi '<html' "$SCRATCH/index.html"; ok $? "the web UI is served through nginx (HTTP ${code})"

echo
echo "=== SELinux stays on, and nothing the install runs is being denied ==="
if [[ "$selinux" == "enforcing" || "$selinux" == "permissive" ]]; then
  getsebool httpd_can_network_connect 2>/dev/null | grep -q -- '--> on'; ok $? "httpd_can_network_connect is on"
  grep -qx 'httpd_can_network_connect' "$SE_MARKER" 2>/dev/null; ok $? "…and recorded as the installer's doing, so uninstall can turn it back off"
  [[ "$(getenforce | tr '[:upper:]' '[:lower:]')" == "$selinux" ]]; ok $? "the installer did not change the SELinux mode (${selinux})"
  ! grep -Eq '^SELINUX=(disabled|permissive)' /etc/selinux/config 2>/dev/null || [[ "$selinux" == "permissive" ]]; ok $? "…nor /etc/selinux/config"
  data_label=$(stat -c %C /var/lib/pgsql/data 2>/dev/null)
  [[ "$data_label" == *postgresql_db_t* ]]; ok $? "the data directory carries the database label (${data_label})"
  if has ausearch; then
    denials=$(ausearch -m avc,user_avc -ts boot 2>/dev/null | grep -E 'denied' | grep -E 'comm="(nginx|node|postgres|postmaster|crond|logrotate|pg_dump|bash|sh|tar)"' || true)
    [[ -z "$denials" ]]; ok $? "no SELinux denial for nginx, node, PostgreSQL, cron or the backup since boot"
    [[ -z "$denials" ]] || printf '%s\n' "$denials" | head -n 20
  else
    skip "the audit log for denials (ausearch is not installed)"
  fi
else
  skip "SELinux (it is ${selinux} on this host — a container shares its host's kernel)"
fi

echo
echo "=== firewalld: exactly what this install answers on, and a record of it ==="
if [[ "$fwd" == true ]]; then
  for s in http https; do
    firewall-cmd --permanent --query-service="$s" >/dev/null 2>&1; ok $? "the $s service is open (permanent — survives a reboot)"
    firewall-cmd --query-service="$s" >/dev/null 2>&1; ok $? "…and in the running firewall"
  done
  for p in 5514/udp 5514/tcp; do
    firewall-cmd --permanent --query-port="$p" >/dev/null 2>&1 && firewall-cmd --query-port="$p" >/dev/null 2>&1; ok $? "$p is open, permanent and running"
  done
  ! firewall-cmd --permanent --query-port=5044/tcp >/dev/null 2>&1; ok $? "5044/tcp (Beats) is NOT open — it was not asked for"
  ! firewall-cmd --permanent --query-port="${app_port}/tcp" >/dev/null 2>&1; ok $? "the app's own port ${app_port} is NOT open — nginx is its one client"
  ! firewall-cmd --permanent --query-port=5432/tcp >/dev/null 2>&1; ok $? "PostgreSQL's port is NOT open on a standalone install"
  for line in 'service http' 'service https' 'port 5514/udp' 'port 5514/tcp'; do
    grep -qxF "$line" "$FWD_MARKER" 2>/dev/null; ok $? "the record names '$line'"
  done
  ! grep -q 'ssh' "$FWD_MARKER" 2>/dev/null; ok $? "…and does not claim ssh, which was open before the install"
else
  skip "firewalld (it is not running on this host)"
fi

echo
echo "=== scheduled work: crond runs the backup, and the backup works ==="
systemctl is-active --quiet crond; ok $? "crond.service is active (the service is not called 'cron' here)"
systemctl is-enabled --quiet crond; ok $? "…and enabled"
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
echo "=== the updater is installed and knows this host ==="
[[ -x /usr/local/bin/exsiem-update ]]; ok $? "exsiem-update is installed"
# sudo resets PATH to its secure_path, which on this family has no /usr/local/bin.
for h in exsiem-update exsiem-rollback exsiem-recovery; do
  found=$(sudo sh -c "command -v $h" 2>/dev/null)
  [[ -n "$found" ]]; ok $? "sudo $h finds the command (${found:-not on the PATH sudo uses})"
done
bash -n /usr/local/bin/exsiem-update; ok $? "…and parses"

echo
echo "${passed} passed, ${failed} failed, ${skipped} not checked on this host"
if [[ $failed -eq 0 ]]; then
  echo "✅ install.sh produced a working ExSIEM on ${os_id} ${os_ver}."
  exit 0
fi
exit 1
