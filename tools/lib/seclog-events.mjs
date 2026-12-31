/**
 * seclog-events — the synthetic enterprise behind ./generate_seclogs and the
 * Log Simulator page.
 *
 * One source for both, so the command line and the GUI send the same kinds of
 * event: background traffic in seven families (firewall, Linux auth, Windows,
 * web, DNS, endpoint, VPN/cloud) and six multi-stage attack campaigns built so
 * correlation and threshold rules have a real pattern to match. Addresses are
 * from the RFC 5737 documentation ranges, so nothing generated can be
 * attributed to a real external host.
 *
 * Every timestamp comes from now(), which setClock() can move: the Log
 * Simulator's "past days" mode walks the clock back through a window instead
 * of waiting for it. Lines that carry no syslog header of their own (web
 * access lines, JSON) get one from envelope(), because a syslog receiver takes
 * a bare line's time from when it arrived, and a backdated event would land
 * as "now".
 *
 * Module state (the RNG, the clock, the indicator pool) is shared, so one run
 * at a time per process — the CLI is its own process, and the server runs one
 * simulation at a time.
 */

// ── Clock ─────────────────────────────────────────────────────────────────────
let _clock = () => new Date();
/** Replace the clock every generated timestamp is read from; null restores real time. */
export function setClock(fn) { _clock = typeof fn === "function" ? fn : () => new Date(); }
export const now = () => _clock();

// ── Deterministic RNG (mulberry32) ────────────────────────────────────────────
let _rand = Math.random;
/** Make generation deterministic from `seed`; null or undefined goes back to Math.random. */
export function seedRng(seed) {
  if (seed === null || seed === undefined) { _rand = Math.random; return; }
  let t = seed >>> 0;
  _rand = function () {
    t = (t + 0x6d2b79f5) >>> 0;
    let x = Math.imul(t ^ (t >>> 15), 1 | t);
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}
export const rnd = () => _rand();
export const ri = (min, max) => Math.floor(rnd() * (max - min + 1)) + min;
export const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
export const chance = (p) => rnd() < p;

// ── Environment fixtures ──────────────────────────────────────────────────────
export const HOSTS = {
  web:  ["web-01", "web-02", "web-03"],
  db:   ["db-01", "db-02"],
  dc:   ["dc-01", "dc-02"],
  fw:   ["fw-edge-01", "fw-core-01"],
  vpn:  ["vpn-01"],
  wks:  Array.from({ length: 12 }, (_, i) => `wks-${String(i + 101).padStart(4, "0")}`),
  srv:  ["app-01", "app-02", "file-01", "mail-01", "jump-01"],
};
export const ALL_HOSTS = Object.values(HOSTS).flat();

const USERS = ["jsmith", "mgarcia", "achen", "rpatel", "kwilson", "dmurphy",
               "tnguyen", "bfoster", "svc_backup", "svc_sql", "deploy", "dbadmin"];
const ADMINS = ["administrator", "root", "admin", "svc_admin"];
const DOMAIN = "CORP";

const internalIp = () => chance(0.6)
  ? `10.0.${ri(1, 8)}.${ri(2, 250)}`
  : `192.168.${ri(1, 20)}.${ri(2, 250)}`;
// Documentation ranges (RFC 5737) so synthetic traffic can never be confused
// with, or attributed to, a real external host.
const externalIp = () => pick([
  `203.0.113.${ri(1, 254)}`, `198.51.100.${ri(1, 254)}`, `192.0.2.${ri(1, 254)}`,
]);

const BENIGN_DOMAINS = ["update.microsoft.com", "api.github.com", "cdn.jsdelivr.net",
  "login.corp.local", "s3.amazonaws.com", "pkg.ubuntu.com", "outlook.office365.com"];
const BENIGN_UA = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
  "curl/8.5.0", "python-requests/2.31.0",
];
const ATTACK_UA = ["sqlmap/1.7", "nikto/2.5.0", "Nmap Scripting Engine", "() { :; }; /bin/bash -c 'id'",
                   "Mozilla/5.0 zgrab/0.x"];
const WEB_PATHS = ["/", "/index.html", "/api/v1/users", "/api/v1/orders", "/static/app.js",
                   "/health", "/login", "/dashboard", "/assets/logo.png"];
const ATTACK_PATHS = [
  "/admin/../../../etc/passwd",
  "/search?q=1'+OR+1=1--+-",
  "/search?q='+UNION+SELECT+username,password+FROM+users--",
  "/wp-admin/admin-ajax.php?action=revslider_show_image&img=../../../wp-config.php",
  "/cgi-bin/test.cgi",
  "/.env",
  "/.git/config",
  "/api/v1/../../admin/keys",
];
const PROCS = ["powershell.exe", "cmd.exe", "wscript.exe", "rundll32.exe", "certutil.exe",
               "mshta.exe", "regsvr32.exe"];
const AV_SIGS = ["Trojan:Win32/Wacatac.B!ml", "Backdoor:Linux/Mirai.A", "Ransom:Win32/Conti",
                 "HackTool:Win32/Mimikatz", "Trojan:PowerShell/Empire"];

// Known-bad indicator pool. Populated at startup; when --iocs is used these
// exact values are also pushed into the IOC store so matching fires.
export const IOC_POOL = { ip: [], domain: [], hash: [], url: [] };

const hexHash = (len) => Array.from({ length: len }, () => "0123456789abcdef"[ri(0, 15)]).join("");

export function buildIocPool(count) {
  for (const k of Object.keys(IOC_POOL)) IOC_POOL[k] = [];
  const tlds = ["top", "xyz", "click", "cc", "ru", "su"];
  const words = ["secure", "update", "cdn", "login", "cloud", "verify", "portal", "sync",
                 "delivery", "invoice", "cache", "node"];
  const nIp = Math.max(4, Math.round(count * 0.4));
  const nDom = Math.max(3, Math.round(count * 0.3));
  const nHash = Math.max(2, Math.round(count * 0.2));
  const nUrl = Math.max(1, count - nIp - nDom - nHash);
  for (let i = 0; i < nIp; i++) IOC_POOL.ip.push(externalIp());
  for (let i = 0; i < nDom; i++) {
    IOC_POOL.domain.push(`${pick(words)}-${pick(words)}${ri(10, 99)}.${pick(tlds)}`);
  }
  for (let i = 0; i < nHash; i++) IOC_POOL.hash.push(hexHash(64));
  for (let i = 0; i < nUrl; i++) {
    IOC_POOL.url.push(`http://${pick(IOC_POOL.domain)}/${pick(["gate.php", "panel/upload", "c2/beacon", "pay/inv.exe"])}`);
  }
  // De-duplicate: the API enforces a per-tenant unique (type,value) and a dupe
  // would otherwise be reported as a seeding failure.
  for (const k of Object.keys(IOC_POOL)) IOC_POOL[k] = [...new Set(IOC_POOL[k])];
}

const badIp     = () => pick(IOC_POOL.ip);
const badDomain = () => pick(IOC_POOL.domain);
const badHash   = () => pick(IOC_POOL.hash);

// ── Syslog framing ────────────────────────────────────────────────────────────
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n) => String(n).padStart(2, "0");

function syslogStamp(d) {
  return `${MONTHS[d.getMonth()]} ${String(d.getDate()).padStart(2, " ")} ` +
         `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}

/** RFC 3164 framed line: <PRI>TIMESTAMP HOST TAG[PID]: MESSAGE */
function sysline(host, tag, msg, sev = 6, fac = 16) {
  const pri = fac * 8 + sev;
  return `<${pri}>${syslogStamp(now())} ${host} ${tag}: ${msg}`;
}

function clfStamp(d) {
  const tz = -d.getTimezoneOffset();
  const sign = tz >= 0 ? "+" : "-";
  const tzh = p2(Math.floor(Math.abs(tz) / 60));
  const tzm = p2(Math.abs(tz) % 60);
  return `${p2(d.getDate())}/${MONTHS[d.getMonth()]}/${d.getFullYear()}:` +
         `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())} ${sign}${tzh}${tzm}`;
}

// ── Background event generators ───────────────────────────────────────────────
// Each returns a single ready-to-send line. `useIoc` asks the generator to work
// a known-bad indicator into the event so IOC matching has something to hit.

function evLinuxAuth(useIoc) {
  const host = pick([...HOSTS.web, ...HOSTS.srv, ...HOSTS.db]);
  const src = useIoc ? badIp() : (chance(0.75) ? internalIp() : externalIp());
  const user = chance(0.2) ? pick(ADMINS) : pick(USERS);
  const pid = ri(1000, 65000);
  const variants = [
    () => sysline(host, `sshd[${pid}]`, `Accepted publickey for ${user} from ${src} port ${ri(30000, 60000)} ssh2: RSA SHA256:${hexHash(20)}`),
    () => sysline(host, `sshd[${pid}]`, `Failed password for ${user} from ${src} port ${ri(30000, 60000)} ssh2`, 4),
    () => sysline(host, `sshd[${pid}]`, `Invalid user ${pick(["oracle", "test", "guest", "ubuntu", "pi"])} from ${src} port ${ri(30000, 60000)}`, 4),
    () => sysline(host, `sshd[${pid}]`, `Connection closed by authenticating user ${user} ${src} port ${ri(30000, 60000)} [preauth]`),
    () => sysline(host, "sudo", ` ${user} : TTY=pts/${ri(0, 4)} ; PWD=/home/${user} ; USER=root ; COMMAND=${pick(["/usr/bin/apt update", "/bin/systemctl restart nginx", "/usr/bin/tail -f /var/log/syslog", "/bin/cat /etc/shadow"])}`),
    () => sysline(host, `su[${pid}]`, `pam_unix(su:session): session opened for user root by ${user}(uid=${ri(1000, 1999)})`),
    () => sysline(host, "CRON", `pam_unix(cron:session): session opened for user ${pick(["root", "backup"])}(uid=0)`),
  ];
  return pick(variants)();
}

function evFirewall(useIoc) {
  const host = pick(HOSTS.fw);
  const src = useIoc ? badIp() : (chance(0.5) ? externalIp() : internalIp());
  const dst = internalIp();
  const dpt = pick([22, 80, 443, 445, 3389, 3306, 5432, 8080, 53, 123, 25]);
  const proto = chance(0.85) ? "TCP" : "UDP";
  const action = chance(0.35) ? "BLOCK" : "ALLOW";
  if (chance(0.5)) {
    return sysline(host, "kernel",
      `[UFW ${action}] IN=eth0 OUT= SRC=${src} DST=${dst} LEN=${ri(40, 1500)} TOS=0x00 PREC=0x00 TTL=${ri(48, 64)} ID=${ri(1000, 65000)} PROTO=${proto} SPT=${ri(1024, 65000)} DPT=${dpt} WINDOW=${ri(1024, 65535)} RES=0x00 SYN URGP=0`,
      action === "BLOCK" ? 4 : 6);
  }
  // JSON firewall event (matches the shape in samples/attack-scenario.log)
  return JSON.stringify({
    timestamp: now().toISOString(),
    level: action === "BLOCK" ? "error" : "info",
    source: "firewall",
    message: `${action === "BLOCK" ? "DROP" : "PERMIT"} ${proto} ${src}:${ri(1024, 65000)} -> ${dst}:${dpt}`,
    action: action === "BLOCK" ? "blocked" : "allowed",
    protocol: proto, source_ip: src, dest_ip: dst, dest_port: dpt,
    bytes: ri(64, 250000), device: host,
  });
}

function evWindows(useIoc) {
  const host = pick([...HOSTS.dc, ...HOSTS.wks]);
  const user = chance(0.15) ? pick(ADMINS) : pick(USERS);
  const src = useIoc ? badIp() : (chance(0.8) ? internalIp() : externalIp());
  const variants = [
    () => `EventID=4624 Computer=${host} Account Name: ${user} Account Domain: ${DOMAIN} Logon Type: ${pick([2, 3, 10])} Source Network Address: ${src} An account was successfully logged on`,
    () => `EventID=4625 Computer=${host} Account Name: ${user} Account Domain: ${DOMAIN} Logon Type: 3 Source Network Address: ${src} Failure Reason: Unknown user name or bad password An account failed to log on`,
    () => `EventID=4672 Computer=${host} Account Name: ${user} Privileges: SeDebugPrivilege SeTcbPrivilege Special privileges assigned to new logon`,
    () => `EventID=4688 Computer=${host} Account Name: ${user} New Process Name: C:\\Windows\\System32\\${pick(PROCS)} Command Line: ${pick(["-enc SQBFAFgA", "/c whoami /all", "-nop -w hidden", "-urlcache -split -f http://" + (useIoc ? badDomain() : pick(BENIGN_DOMAINS)) + "/a.exe"])} A new process has been created`,
    () => `EventID=4720 Computer=${host} Account Name: ${pick(ADMINS)} New Account Name: ${pick(["svc_helper", "tempadmin", "backup2"])} A user account was created`,
    () => `EventID=4768 Computer=${host} Account Name: ${user} Service Name: krbtgt/${DOMAIN} Client Address: ${src} A Kerberos authentication ticket (TGT) was requested`,
    () => `EventID=5140 Computer=${host} Account Name: ${user} Share Name: \\\\*\\${pick(["ADMIN$", "C$", "IPC$", "finance"])} Source Address: ${src} A network share object was accessed`,
  ];
  return sysline(host, "MSWinEventLog", pick(variants)());
}

function evWeb(useIoc) {
  const attack = useIoc || chance(0.12);
  const src = useIoc ? badIp() : (chance(0.7) ? externalIp() : internalIp());
  const path = attack ? pick(ATTACK_PATHS) : pick(WEB_PATHS);
  const ua = attack ? pick(ATTACK_UA) : pick(BENIGN_UA);
  const method = attack ? pick(["GET", "POST"]) : pick(["GET", "GET", "GET", "POST"]);
  const code = attack ? pick([200, 401, 403, 404, 500]) : pick([200, 200, 200, 204, 301, 304, 404]);
  return `${src} - - [${clfStamp(now())}] "${method} ${path} HTTP/1.1" ${code} ${ri(0, 45000)} "-" "${ua}"`;
}

function evDns(useIoc) {
  const host = pick([...HOSTS.wks, ...HOSTS.srv]);
  const client = internalIp();
  const q = useIoc ? badDomain() : pick(BENIGN_DOMAINS);
  const type = pick(["A", "A", "AAAA", "TXT", "CNAME"]);
  return sysline(host, "named",
    `client @0x7f ${client}#${ri(30000, 60000)} (${q}): query: ${q} IN ${type} +E(0)K (${internalIp()})`);
}

function evEndpoint(useIoc) {
  const host = pick([...HOSTS.wks, ...HOSTS.srv]);
  const user = pick(USERS);
  if (useIoc || chance(0.25)) {
    return sysline(host, "edr-agent",
      `threat_detected severity=high user=${DOMAIN}\\${user} signature="${pick(AV_SIGS)}" sha256=${useIoc ? badHash() : hexHash(64)} path=C:\\Users\\${user}\\AppData\\Local\\Temp\\${pick(["invoice.exe", "update.dll", "setup.scr"])} action=quarantined`, 3);
  }
  return sysline(host, "edr-agent",
    `process_start user=${DOMAIN}\\${user} image=C:\\Program Files\\${pick(["Office", "Chrome", "Zoom"])}\\app.exe sha256=${hexHash(64)} parent=explorer.exe action=allowed`);
}

function evVpnCloud(useIoc) {
  const src = useIoc ? badIp() : externalIp();
  const user = pick(USERS);
  if (chance(0.5)) {
    return sysline(pick(HOSTS.vpn), "vpnd",
      `user=${user} action=${pick(["login", "login", "logout", "login-failed"])} src_ip=${src} assigned_ip=10.8.0.${ri(2, 250)} duration=${ri(60, 28800)}s`);
  }
  return JSON.stringify({
    eventVersion: "1.08",
    eventTime: now().toISOString(),
    eventSource: pick(["s3.amazonaws.com", "iam.amazonaws.com", "ec2.amazonaws.com"]),
    eventName: pick(["GetObject", "PutObject", "CreateAccessKey", "ConsoleLogin",
                     "AuthorizeSecurityGroupIngress", "DeleteTrail"]),
    sourceIPAddress: src,
    userIdentity: { type: "IAMUser", userName: user, arn: `arn:aws:iam::${ri(100000000000, 999999999999)}:user/${user}` },
    awsRegion: pick(["us-east-1", "us-west-2", "eu-west-1"]),
    requestParameters: { bucketName: pick(["corp-backups", "corp-logs", "corp-public"]) },
  });
}

// Weighted background mix — roughly what a mid-size enterprise SIEM sees.
// key/label/description are what the Log Simulator page lists.
export const FAMILIES = [
  { key: "firewall",   fn: evFirewall,  weight: 32, label: "Firewall",
    description: "UFW kernel lines and JSON allow/deny records, edge and core" },
  { key: "linux-auth", fn: evLinuxAuth, weight: 20, label: "Linux authentication",
    description: "sshd logins and failures, sudo, su, cron sessions" },
  { key: "windows",    fn: evWindows,   weight: 18, label: "Windows security",
    description: "Event IDs 4624/4625/4672/4688/4720/4768/5140" },
  { key: "web",        fn: evWeb,       weight: 12, label: "Web access",
    description: "Combined-log-format requests, with scanners and injection attempts mixed in" },
  { key: "dns",        fn: evDns,       weight: 9,  label: "DNS",
    description: "BIND query logs" },
  { key: "endpoint",   fn: evEndpoint,  weight: 5,  label: "Endpoint (EDR)",
    description: "Process starts and quarantined detections" },
  { key: "vpn-cloud",  fn: evVpnCloud,  weight: 4,  label: "VPN and cloud",
    description: "VPN logins and AWS CloudTrail API calls" },
];
export const FAMILY_KEYS = FAMILIES.map((f) => f.key);

/**
 * One background event. `families` narrows the mix to those keys (by their
 * usual weights); omitted or empty, every family takes part.
 */
export function backgroundEvent(useIoc, families) {
  const pool = families && families.length ? FAMILIES.filter((f) => families.includes(f.key)) : FAMILIES;
  const mix = pool.length ? pool : FAMILIES;
  let r = rnd() * mix.reduce((a, f) => a + f.weight, 0);
  for (const f of mix) {
    if ((r -= f.weight) <= 0) return f.fn(useIoc);
  }
  return mix[0].fn(useIoc);
}

// ── Attack campaigns ──────────────────────────────────────────────────────────
// Multi-stage sequences emitted as a coherent burst so correlation/threshold
// rules (brute force -> success -> escalation) have a real pattern to match.

function campSshBruteForce() {
  const out = [];
  const host = pick([...HOSTS.web, ...HOSTS.srv]);
  const src = chance(0.6) ? badIp() : externalIp();
  const user = pick([...ADMINS, ...USERS]);
  const tries = ri(12, 40);
  for (let i = 0; i < tries; i++) {
    out.push(sysline(host, `sshd[${ri(1000, 65000)}]`,
      `Failed password for ${chance(0.7) ? user : pick(USERS)} from ${src} port ${ri(30000, 60000)} ssh2`, 4));
  }
  if (chance(0.4)) {
    out.push(sysline(host, `sshd[${ri(1000, 65000)}]`,
      `Accepted password for ${user} from ${src} port ${ri(30000, 60000)} ssh2`));
    out.push(sysline(host, "sudo", ` ${user} : TTY=pts/0 ; PWD=/home/${user} ; USER=root ; COMMAND=/bin/bash`));
    out.push(sysline(host, `useradd[${ri(1000, 65000)}]`,
      `new user: name=${pick(["backdoor", "svc_x", "support1"])}, UID=${ri(1001, 1099)}, GID=100, home=/home/x, shell=/bin/bash`, 4));
    out.push(sysline(host, "sudo", ` ${user} : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/cat /etc/shadow`, 4));
  }
  return out;
}

function campPasswordSpray() {
  const out = [];
  const dc = pick(HOSTS.dc);
  const src = chance(0.6) ? badIp() : externalIp();
  const targets = [...USERS].sort(() => rnd() - 0.5).slice(0, ri(8, 12));
  for (const u of targets) {
    out.push(sysline(dc, "MSWinEventLog",
      `EventID=4625 Computer=${dc} Account Name: ${u} Account Domain: ${DOMAIN} Logon Type: 3 Source Network Address: ${src} Failure Reason: Unknown user name or bad password An account failed to log on`));
  }
  if (chance(0.35)) {
    const u = pick(targets);
    out.push(sysline(dc, "MSWinEventLog",
      `EventID=4624 Computer=${dc} Account Name: ${u} Account Domain: ${DOMAIN} Logon Type: 3 Source Network Address: ${src} An account was successfully logged on`));
    out.push(sysline(dc, "MSWinEventLog",
      `EventID=4672 Computer=${dc} Account Name: ${u} Privileges: SeDebugPrivilege SeTcbPrivilege Special privileges assigned to new logon`));
    out.push(sysline(dc, "MSWinEventLog",
      `EventID=4688 Computer=${dc} Account Name: ${u} New Process Name: C:\\Windows\\System32\\cmd.exe Command Line: /c net group "Domain Admins" /domain A new process has been created`));
  }
  return out;
}

function campPortSweep() {
  const out = [];
  const fw = pick(HOSTS.fw);
  const src = chance(0.7) ? badIp() : externalIp();
  const dst = internalIp();
  const ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433,
                 3306, 3389, 5432, 5900, 8080, 8443];
  for (const p of ports.slice(0, ri(12, 20))) {
    out.push(sysline(fw, "kernel",
      `[UFW BLOCK] IN=eth0 OUT= SRC=${src} DST=${dst} LEN=60 TOS=0x00 PREC=0x00 TTL=${ri(48, 64)} ID=${ri(1000, 65000)} PROTO=TCP SPT=${ri(40000, 60000)} DPT=${p} WINDOW=1024 RES=0x00 SYN URGP=0`, 4));
  }
  return out;
}

function campWebAttack() {
  const out = [];
  const src = chance(0.6) ? badIp() : externalIp();
  const ua = pick(ATTACK_UA);
  const paths = [...ATTACK_PATHS].sort(() => rnd() - 0.5);
  for (const p of paths.slice(0, ri(6, ATTACK_PATHS.length))) {
    out.push(`${src} - - [${clfStamp(now())}] "GET ${p} HTTP/1.1" ${pick([200, 403, 404, 500])} ${ri(0, 20000)} "-" "${ua}"`);
  }
  if (chance(0.4)) {
    out.push(`${src} - - [${clfStamp(now())}] "POST /upload.php HTTP/1.1" 200 45 "-" "${ua}"`);
    out.push(sysline(pick(HOSTS.web), "php",
      `PHP Warning: system(): Cannot execute in /var/www/html/uploads/${pick(["shell.php", "cmd.php"])} on line 3`, 4));
  }
  return out;
}

function campC2Beacon() {
  const out = [];
  const wks = pick(HOSTS.wks);
  const client = internalIp();
  const dom = badDomain();
  const ip = badIp();
  const beats = ri(8, 20);
  for (let i = 0; i < beats; i++) {
    out.push(sysline(wks, "named",
      `client @0x7f ${client}#${ri(30000, 60000)} (${dom}): query: ${dom} IN A +E(0)K`));
    out.push(JSON.stringify({
      timestamp: now().toISOString(), level: "warn", source: "firewall",
      message: `PERMIT TCP ${client}:${ri(40000, 60000)} -> ${ip}:443`,
      action: "allowed", protocol: "TCP", source_ip: client, dest_ip: ip,
      dest_port: 443, bytes: ri(300, 1400), device: pick(HOSTS.fw),
    }));
  }
  out.push(sysline(wks, "edr-agent",
    `threat_detected severity=critical user=${DOMAIN}\\${pick(USERS)} signature="${pick(AV_SIGS)}" sha256=${badHash()} path=C:\\Users\\Public\\svchost.exe action=blocked`, 2));
  return out;
}

function campExfil() {
  const out = [];
  const src = internalIp();
  const dst = chance(0.7) ? badIp() : externalIp();
  const host = pick([...HOSTS.db, ...HOSTS.srv]);
  out.push(sysline(host, "MSWinEventLog",
    `EventID=5140 Computer=${host} Account Name: ${pick(USERS)} Share Name: \\\\*\\finance Source Address: ${src} A network share object was accessed`));
  for (let i = 0; i < ri(5, 12); i++) {
    out.push(JSON.stringify({
      timestamp: now().toISOString(), level: "warn", source: "firewall",
      message: `PERMIT TCP ${src}:${ri(40000, 60000)} -> ${dst}:443`,
      action: "allowed", protocol: "TCP", source_ip: src, dest_ip: dst,
      dest_port: 443, bytes: ri(20000000, 900000000), device: pick(HOSTS.fw),
    }));
  }
  return out;
}

export const CAMPAIGNS = [
  ["ssh-brute-force", campSshBruteForce],
  ["password-spray", campPasswordSpray],
  ["port-sweep", campPortSweep],
  ["web-attack-chain", campWebAttack],
  ["c2-beacon", campC2Beacon],
  ["data-exfil", campExfil],
];

/** What the Log Simulator page lists for each campaign. */
export const CAMPAIGN_INFO = {
  "ssh-brute-force":  { label: "SSH brute force", description: "12–40 failed passwords from one address; sometimes a success, sudo, a new user and /etc/shadow read" },
  "password-spray":   { label: "Password spray", description: "4625 failures across 8–12 accounts from one address; sometimes a success and Domain Admins enumeration" },
  "port-sweep":       { label: "Port sweep", description: "One source blocked on 12–20 ports of one host" },
  "web-attack-chain": { label: "Web attack chain", description: "Traversal, SQL injection and secrets probes from one scanner; sometimes a web-shell upload" },
  "c2-beacon":        { label: "C2 beaconing", description: "Repeated lookups of a known-bad domain and outbound 443 to a known-bad address, then an EDR hit" },
  "data-exfil":       { label: "Data exfiltration", description: "A finance share opened, then 5–12 large transfers to one outside address" },
};

/**
 * Give a line a syslog header if it has none, so the receiver files it at the
 * event's time rather than its arrival time. A line that already starts with
 * <PRI> carries its own (RFC 3164) timestamp from now() and is left alone.
 * The host is the device a record names (a web server for an access line,
 * "cloudtrail" for a CloudTrail record), else `fallbackHost`.
 */
export function envelope(line, at, fallbackHost = "exsiem-sim") {
  if (line.startsWith("<")) return line;
  let host = fallbackHost;
  if (line.startsWith("{")) {
    try {
      const o = JSON.parse(line);
      if (typeof o.device === "string" && o.device) host = o.device;
      else if (o.eventSource) host = "cloudtrail";
    } catch { /* keep the fallback */ }
  } else if (/^\S+ - - \[/.test(line)) {
    host = pick(HOSTS.web);   // a web access line
  }
  return `<134>1 ${at.toISOString()} ${host} exsiem-sim - - - ${line}`;
}

// ── Devices as log sources ────────────────────────────────────────────────────
// Every hostname the generator writes is a device a real estate would have:
// a firewall, a domain controller, a web server. A SIEM tells its log sources
// apart by the address a line ARRIVES from — never by the hostname inside it,
// which the sender writes and can forge (server/sourceAutoDiscovery.ts) — so
// when every device's lines leave through one socket, ExSIEM sees one source.
// Each device therefore has an address of its own: when the generator runs on
// the SIEM's host it sends each device's lines from that address, and ExSIEM
// files each device as its own source with its own traffic.

/** What each kind of host is, as a Log Sources row names it. */
const DEVICE_KIND = {
  web: "Web server", db: "Database server", dc: "Domain controller", fw: "Firewall",
  vpn: "VPN gateway", wks: "Workstation", srv: "Server",
};

/**
 * Every device the generator names, in a fixed order, with what it is.
 * envelope()'s fallback host ("exsiem-sim") is not one: no event family
 * produces a line without a device, and a row registered for it would sit
 * idle forever.
 */
export const DEVICES = [
  ...Object.entries(HOSTS).flatMap(([kind, names]) => names.map((name) => ({ name, kind: DEVICE_KIND[kind] }))),
  { name: "cloudtrail", kind: "AWS CloudTrail" },
];

/**
 * The address block devices send from: 127.77.0.10 upwards. Linux delivers the
 * whole of 127.0.0.0/8 to the loopback interface, so a socket can bind any of
 * these with no configuration; other systems may only have 127.0.0.1, and the
 * senders then fall back to one shared address.
 */
export const DEVICE_ADDRESS_BLOCK = "127.77.0.0/24";

/** The address a device sends from, or null for a name that is not one of DEVICES. */
export function deviceAddress(name) {
  const i = DEVICES.findIndex((d) => d.name === name);
  return i < 0 ? null : `127.77.0.${10 + i}`;
}

/** The name a device's Log Sources row carries: "fw-edge-01 — Firewall". */
export function deviceSourceName(name) {
  const d = DEVICES.find((x) => x.name === name);
  return d ? `${d.name} — ${d.kind}` : name;
}

/**
 * The device a framed line came from: the hostname in its syslog header
 * (RFC 3164, as sysline writes it, or RFC 5424, as envelope writes it).
 */
export function deviceOf(line) {
  const m = /^<\d{1,3}>1 \S+ (\S+) /.exec(line) ?? /^<\d{1,3}>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (\S+) /.exec(line);
  return m ? m[1] : null;
}

/**
 * True for an IPv4 loopback target, where per-device addresses work. The
 * device block is IPv4, so an IPv6 target (::1) cannot use it; "localhost"
 * counts, and a sender should then aim at 127.0.0.1 rather than let it
 * resolve to ::1 (see loopbackTarget).
 */
export function isLoopbackTarget(host) {
  const h = String(host ?? "").trim().toLowerCase();
  return h === "localhost" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

/** The IPv4 address to send to for a loopback target: "localhost" may resolve to ::1, which an IPv4 device address cannot reach. */
export function loopbackTarget(host) {
  return String(host ?? "").trim().toLowerCase() === "localhost" ? "127.0.0.1" : host;
}
