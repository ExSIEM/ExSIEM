#!/usr/bin/env node
/**
 * seclog-generator — synthetic security-log generator for ExSIEM soak testing.
 *
 * Invoked through the ./generate_seclogs wrapper at the repo root; see that
 * script (or --help) for usage. Kept as .mjs so Node always treats it as an ES
 * module regardless of the package.json "type" field.
 *
 * What it does:
 *   - Streams realistic, randomly generated security logs at a controlled rate
 *     (default 20 EPS, capped at 100 unless --force-eps) over syslog UDP/TCP.
 *   - Mixes benign background noise with multi-stage attack campaigns (SSH
 *     brute force, password spray, web attack chains, port sweeps, C2 beacons,
 *     exfil) so correlation rules have something to correlate.
 *   - Optionally seeds the IOC store over the API (--iocs) and then salts the
 *     generated logs with those exact indicators, so IOC matching fires and
 *     raises offenses.
 *
 * Designed for multi-hour/multi-day soaks: constant memory, no unbounded
 * queues, periodic throughput stats, clean shutdown on SIGINT/SIGTERM.
 *
 * #StumpIndustriesLLC;)
 */

import dgram from "node:dgram";
import net from "node:net";
import os from "node:os";
import process from "node:process";

// ── Defaults ──────────────────────────────────────────────────────────────────
const DEFAULTS = {
  host: process.env.EXSIEM_SYSLOG_HOST || "127.0.0.1",
  port: parseInt(process.env.SYSLOG_PORT || "5514", 10),
  proto: "udp",
  eps: 20,
  // The generator is a soak tool, not a load tester: a runaway --eps on the
  // same box as the SIEM competes with it for CPU and muddies the very
  // measurement being taken. 100 EPS is the documented ceiling; --force-eps
  // is the explicit opt-out.
  epsCeiling: 100,
  durationSec: 3600,
  iocCount: 24,
  iocRate: 0.04,       // fraction of events that carry a known-bad indicator
  burstRate: 0.02,     // per-second chance of starting an attack campaign
  statsInterval: 15,
  api: process.env.EXSIEM_API || "http://127.0.0.1:5000",
  email: process.env.EXSIEM_EMAIL || "",
  password: process.env.EXSIEM_PASSWORD || "",
  pendingCap: 20000,   // hard bound on queued campaign events (memory safety)
};

// ── Arg parsing ───────────────────────────────────────────────────────────────
const UNIT_SEC = {
  s: 1, sec: 1, secs: 1, second: 1, seconds: 1,
  m: 60, min: 60, mins: 60, minute: 60, minutes: 60,
  h: 3600, hr: 3600, hrs: 3600, hour: 3600, hours: 3600,
  d: 86400, day: 86400, days: 86400,
};

function parseDuration(raw) {
  if (raw == null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === "forever" || s === "infinite") return Infinity;
  // Bare seconds: "3600"
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  // Value+unit: "2h", "90m", "24hrs", "1d"
  const m = s.match(/^(\d+(?:\.\d+)?)\s*([a-z]+)$/);
  if (!m) return null;
  const mult = UNIT_SEC[m[2]];
  if (!mult) return null;
  return Math.round(parseFloat(m[1]) * mult);
}

function fmtDuration(sec) {
  if (!isFinite(sec)) return "forever";
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = Math.floor(sec % 60);
  return [h, m, s].map((n) => String(n).padStart(2, "0")).join(":");
}

const num = (n) => n.toLocaleString("en-US");

function usage() {
  console.log(`
generate_seclogs — synthetic security logs for ExSIEM soak testing

USAGE
  ./generate_seclogs [duration] [options]

DURATION  (pick one; default 1h)
  --2hrs --24hr --30m --45s --7d     shorthand: --<number><unit>
  --duration 2h                      explicit (s/m/h/d, or bare seconds)
  --forever                          run until interrupted

RATE
  --eps <n>              events per second (default ${DEFAULTS.eps}, ceiling ${DEFAULTS.epsCeiling})
  --force-eps            allow --eps above the ${DEFAULTS.epsCeiling} EPS ceiling
  --burst-rate <0..1>    chance per second of starting an attack campaign
                         (default ${DEFAULTS.burstRate}; 0 disables campaigns)

TARGET
  --host <ip>            syslog host          (default ${DEFAULTS.host})
  --port <n>             syslog port          (default ${DEFAULTS.port})
  --proto udp|tcp        transport            (default ${DEFAULTS.proto})
  --dry-run              print to stdout instead of sending

IOC SEEDING  (drives IOC matching -> offenses)
  --iocs                 seed indicators via the API, then salt logs with them
  --ioc-count <n>        indicators to seed    (default ${DEFAULTS.iocCount})
  --ioc-rate <0..1>      fraction of events carrying an indicator (default ${DEFAULTS.iocRate})
  --api <url>            ExSIEM API base       (default ${DEFAULTS.api})
  --email <addr>         API login (or \$EXSIEM_EMAIL)
  --password <pw>        API login (or \$EXSIEM_PASSWORD)
  --require-iocs         abort if IOC seeding fails (default: warn and continue)

OTHER
  --seed <n>             deterministic generation
  --stats-interval <s>   throughput line cadence (default ${DEFAULTS.statsInterval}, 0 = off)
  --quiet                suppress the periodic stats line
  --help

EXAMPLES
  # 2-hour soak at 50 EPS with IOC-driven offenses
  ./generate_seclogs --2hrs --eps 50 --iocs --email admin@corp.local --password 'S3cret!'

  # 24-hour overnight soak, backgrounded, log kept for review
  nohup ./generate_seclogs --24hr --eps 100 --iocs > /var/log/exsiem-soak.log 2>&1 &

  # See what it emits without sending anything
  ./generate_seclogs --30s --eps 5 --dry-run
`);
}

function parseArgs(argv) {
  const cfg = { ...DEFAULTS, dryRun: false, quiet: false, seedIocs: false,
                requireIocs: false, forceEps: false, seed: null, durationSet: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      const v = argv[++i];
      if (v === undefined) fail(`${a} needs a value`);
      return v;
    };
    // Shorthand duration: --2hrs, --24hr, --30m ...
    const short = a.match(/^--(\d+(?:\.\d+)?[a-z]+)$/i);
    if (short && parseDuration(short[1]) !== null) {
      cfg.durationSec = parseDuration(short[1]);
      cfg.durationSet = true;
      continue;
    }
    switch (a) {
      case "--duration": {
        const d = parseDuration(next());
        if (d === null) fail("--duration must look like 2h, 90m, 1d, or a number of seconds");
        cfg.durationSec = d; cfg.durationSet = true; break;
      }
      case "--forever": case "--infinite":
        cfg.durationSec = Infinity; cfg.durationSet = true; break;
      case "--eps":            cfg.eps = parseFloat(next()); break;
      case "--force-eps":      cfg.forceEps = true; break;
      case "--burst-rate":     cfg.burstRate = parseFloat(next()); break;
      case "--host":           cfg.host = next(); break;
      case "--port":           cfg.port = parseInt(next(), 10); break;
      case "--proto":          cfg.proto = next().toLowerCase(); break;
      case "--dry-run":        cfg.dryRun = true; break;
      case "--iocs":           cfg.seedIocs = true; break;
      case "--ioc-count":      cfg.iocCount = parseInt(next(), 10); break;
      case "--ioc-rate":       cfg.iocRate = parseFloat(next()); break;
      case "--api":            cfg.api = next().replace(/\/+$/, ""); break;
      case "--email":          cfg.email = next(); break;
      case "--password":       cfg.password = next(); break;
      case "--require-iocs":   cfg.requireIocs = true; break;
      case "--seed":           cfg.seed = parseInt(next(), 10); break;
      case "--stats-interval": cfg.statsInterval = parseFloat(next()); break;
      case "--quiet":          cfg.quiet = true; break;
      case "--help": case "-h": usage(); process.exit(0);
      default: fail(`unknown option: ${a}  (try --help)`);
    }
  }
  // Validation
  if (!(cfg.eps > 0)) fail("--eps must be greater than 0");
  if (cfg.eps > cfg.epsCeiling && !cfg.forceEps) {
    fail(`--eps ${cfg.eps} exceeds the ${cfg.epsCeiling} EPS ceiling for this tool.\n` +
         `  This generator is meant to run beside the SIEM during a soak; higher rates\n` +
         `  compete with it for CPU. Re-run with --force-eps if that is what you want.`);
  }
  if (!["udp", "tcp"].includes(cfg.proto)) fail("--proto must be udp or tcp");
  if (!(cfg.durationSec > 0)) fail("duration must be greater than 0");
  if (!(cfg.iocRate >= 0 && cfg.iocRate <= 1)) fail("--ioc-rate must be between 0 and 1");
  if (!(cfg.burstRate >= 0 && cfg.burstRate <= 1)) fail("--burst-rate must be between 0 and 1");
  if (cfg.seedIocs && (!cfg.email || !cfg.password)) {
    fail("--iocs needs API credentials: pass --email/--password or set EXSIEM_EMAIL/EXSIEM_PASSWORD.\n" +
         "  (Use the admin account you registered on first login.)");
  }
  return cfg;
}

function fail(msg) {
  console.error(`[generate_seclogs] ERROR: ${msg}`);
  process.exit(2);
}

// ── Deterministic RNG (mulberry32) ────────────────────────────────────────────
let _rand = Math.random;
function seedRng(seed) {
  let t = seed >>> 0;
  _rand = function () {
    t = (t + 0x6d2b79f5) >>> 0;
    let x = Math.imul(t ^ (t >>> 15), 1 | t);
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}
const rnd = () => _rand();
const ri = (min, max) => Math.floor(rnd() * (max - min + 1)) + min;
const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
const chance = (p) => rnd() < p;

// ── Environment fixtures ──────────────────────────────────────────────────────
const HOSTS = {
  web:  ["web-01", "web-02", "web-03"],
  db:   ["db-01", "db-02"],
  dc:   ["dc-01", "dc-02"],
  fw:   ["fw-edge-01", "fw-core-01"],
  vpn:  ["vpn-01"],
  wks:  Array.from({ length: 12 }, (_, i) => `wks-${String(i + 101).padStart(4, "0")}`),
  srv:  ["app-01", "app-02", "file-01", "mail-01", "jump-01"],
};
const ALL_HOSTS = Object.values(HOSTS).flat();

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
const IOC_POOL = { ip: [], domain: [], hash: [], url: [] };

const hexHash = (len) => Array.from({ length: len }, () => "0123456789abcdef"[ri(0, 15)]).join("");

function buildIocPool(count) {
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
  return `<${pri}>${syslogStamp(new Date())} ${host} ${tag}: ${msg}`;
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
    timestamp: new Date().toISOString(),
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
  return `${src} - - [${clfStamp(new Date())}] "${method} ${path} HTTP/1.1" ${code} ${ri(0, 45000)} "-" "${ua}"`;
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
    eventTime: new Date().toISOString(),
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
const BACKGROUND = [
  [evFirewall, 32], [evLinuxAuth, 20], [evWindows, 18],
  [evWeb, 12], [evDns, 9], [evEndpoint, 5], [evVpnCloud, 4],
];
const BG_TOTAL = BACKGROUND.reduce((a, [, w]) => a + w, 0);

function backgroundEvent(useIoc) {
  let r = rnd() * BG_TOTAL;
  for (const [fn, w] of BACKGROUND) {
    if ((r -= w) <= 0) return fn(useIoc);
  }
  return evFirewall(useIoc);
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
    out.push(`${src} - - [${clfStamp(new Date())}] "GET ${p} HTTP/1.1" ${pick([200, 403, 404, 500])} ${ri(0, 20000)} "-" "${ua}"`);
  }
  if (chance(0.4)) {
    out.push(`${src} - - [${clfStamp(new Date())}] "POST /upload.php HTTP/1.1" 200 45 "-" "${ua}"`);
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
      timestamp: new Date().toISOString(), level: "warn", source: "firewall",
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
      timestamp: new Date().toISOString(), level: "warn", source: "firewall",
      message: `PERMIT TCP ${src}:${ri(40000, 60000)} -> ${dst}:443`,
      action: "allowed", protocol: "TCP", source_ip: src, dest_ip: dst,
      dest_port: 443, bytes: ri(20000000, 900000000), device: pick(HOSTS.fw),
    }));
  }
  return out;
}

const CAMPAIGNS = [
  ["ssh-brute-force", campSshBruteForce],
  ["password-spray", campPasswordSpray],
  ["port-sweep", campPortSweep],
  ["web-attack-chain", campWebAttack],
  ["c2-beacon", campC2Beacon],
  ["data-exfil", campExfil],
];

// ── Transport ─────────────────────────────────────────────────────────────────
class Sender {
  constructor(cfg) {
    this.cfg = cfg;
    this.sent = 0;
    this.bytes = 0;
    this.errors = 0;
    this.closed = false;
    if (cfg.dryRun) return;
    if (cfg.proto === "udp") {
      this.sock = dgram.createSocket("udp4");
      this.sock.on("error", () => { this.errors++; });
      this.sock.unref();
    } else {
      this._connectTcp();
    }
  }

  _connectTcp() {
    this.tcpReady = false;
    this.sock = net.createConnection({ host: this.cfg.host, port: this.cfg.port });
    this.sock.setNoDelay(true);
    this.sock.on("connect", () => { this.tcpReady = true; });
    this.sock.on("error", () => { this.errors++; this.tcpReady = false; });
    this.sock.on("close", () => {
      this.tcpReady = false;
      // Reconnect with a short delay so a SIEM restart mid-soak doesn't end
      // the run; the timer is unref'd so it can never hold the process open.
      if (!this.closed) setTimeout(() => this._connectTcp(), 2000).unref();
    });
    this.sock.unref();
  }

  send(line) {
    const buf = Buffer.from(line + "\n");
    this.bytes += buf.length;
    this.sent++;
    if (this.cfg.dryRun) { process.stdout.write(line + "\n"); return; }
    if (this.cfg.proto === "udp") {
      this.sock.send(buf, 0, buf.length - 1, this.cfg.port, this.cfg.host, (err) => {
        if (err) this.errors++;
      });
    } else if (this.tcpReady) {
      this.sock.write(buf);
    } else {
      this.errors++;   // dropped while disconnected
    }
  }

  close() {
    this.closed = true;
    try { this.sock?.close?.(); this.sock?.end?.(); } catch { /* already gone */ }
  }
}

// ── IOC seeding over the API ──────────────────────────────────────────────────
async function seedIocs(cfg) {
  const res = { created: 0, existing: 0, failed: 0, ok: false, reason: "" };
  const loginUrl = `${cfg.api}/api/auth/login`;
  let cookie = "";
  try {
    const r = await fetch(loginUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: cfg.email, password: cfg.password }),
    });
    if (!r.ok) {
      res.reason = `login failed (HTTP ${r.status}) — check --email/--password`;
      return res;
    }
    const setCookie = r.headers.getSetCookie?.() ?? [r.headers.get("set-cookie")].filter(Boolean);
    cookie = setCookie.map((c) => String(c).split(";")[0]).join("; ");
    if (!cookie) { res.reason = "login succeeded but returned no session cookie"; return res; }
  } catch (e) {
    res.reason = `cannot reach ${cfg.api} (${e.message})`;
    return res;
  }

  const items = [
    ...IOC_POOL.ip.map((v) => ({ type: "IP", value: v })),
    ...IOC_POOL.domain.map((v) => ({ type: "Domain", value: v })),
    ...IOC_POOL.hash.map((v) => ({ type: "Hash", value: v })),
    ...IOC_POOL.url.map((v) => ({ type: "URL", value: v })),
  ];
  for (const it of items) {
    try {
      const r = await fetch(`${cfg.api}/api/iocs`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({
          ...it,
          source: "seclog-soak",
          confidence: ri(70, 95),
          threatLevel: pick(["medium", "high", "high", "critical"]),
          description: "Synthetic indicator seeded by generate_seclogs for soak testing",
          tags: ["synthetic", "soak-test"],
        }),
      });
      if (r.ok) res.created++;
      else if (r.status === 409) res.existing++;
      else {
        // A duplicate can also surface as a 400/500 from the unique index.
        const body = await r.text().catch(() => "");
        if (/duplicate|already exists|unique/i.test(body)) res.existing++;
        else { res.failed++; if (!res.reason) res.reason = `HTTP ${r.status} ${body.slice(0, 160)}`; }
      }
    } catch (e) {
      res.failed++;
      if (!res.reason) res.reason = e.message;
    }
  }
  res.ok = res.created + res.existing > 0;
  return res;
}

// ── Main ──────────────────────────────────────────────────────────────────────
async function main() {
  const cfg = parseArgs(process.argv.slice(2));
  if (cfg.seed !== null) seedRng(cfg.seed);
  buildIocPool(cfg.iocCount);

  const log = (m) => { if (!cfg.quiet) console.log(m); };
  const banner = cfg.dryRun ? "DRY RUN (stdout)"
                            : `${cfg.proto.toUpperCase()} ${cfg.host}:${cfg.port}`;
  log(`generate_seclogs — ExSIEM soak generator`);
  log(`  target      : ${banner}`);
  log(`  duration    : ${fmtDuration(cfg.durationSec)}   rate: ${cfg.eps} EPS` +
      (isFinite(cfg.durationSec) ? `   (~${num(Math.round(cfg.eps * cfg.durationSec))} events)` : ""));
  log(`  campaigns   : ${cfg.burstRate > 0 ? `enabled (p=${cfg.burstRate}/s)` : "disabled"}` +
      `   ioc-salting: ${(cfg.iocRate * 100).toFixed(1)}% of events`);
  if (cfg.seed !== null) log(`  seed        : ${cfg.seed} (deterministic)`);

  // IOC seeding happens before the stream starts, so the very first salted log
  // already has a matching indicator to hit.
  let iocSeeded = false;
  // Sticky: a 24h run prints its startup warning once and then scrolls it away,
  // leaving an operator to conclude the SIEM is broken when the real answer is
  // that no indicators were ever seeded. Repeat it on every stats line.
  let iocFailed = false;
  if (cfg.seedIocs) {
    log(`  seeding IOCs into ${cfg.api} ...`);
    const r = await seedIocs(cfg);
    if (r.ok) {
      iocSeeded = true;
      log(`  IOCs        : ${r.created} created, ${r.existing} already present` +
          (r.failed ? `, ${r.failed} failed (${r.reason})` : ""));
    } else {
      const msg = `IOC seeding failed: ${r.reason || "unknown error"}`;
      if (cfg.requireIocs) fail(msg);
      iocFailed = true;
      console.error(`[generate_seclogs] WARNING: ${msg}`);
      console.error(`  Continuing WITHOUT seeded indicators — logs still stream, but IOC`);
      console.error(`  matching will not fire, so IOC-driven offenses will NOT appear.`);
      console.error(`  Re-run with --require-iocs to make this fatal.`);
    }
  }

  const sender = new Sender(cfg);
  const started = Date.now();
  const endAt = isFinite(cfg.durationSec) ? started + cfg.durationSec * 1000 : Infinity;
  const stats = { campaigns: 0, iocSalted: 0, lastSent: 0, lastAt: started };
  let pending = [];      // queued campaign lines
  let stopping = false;

  // Pace in 100 ms slices with a carry-over accumulator: at low EPS an integer
  // per-tick count would truncate to zero (5 EPS -> 0.5/tick) and stall.
  const TICK_MS = 100;
  let credit = 0;

  const tick = () => {
    if (stopping) return;
    const now = Date.now();
    if (now >= endAt) { finish("duration reached"); return; }

    credit += (cfg.eps * TICK_MS) / 1000;
    let n = Math.floor(credit);
    credit -= n;

    // Start a campaign? burstRate is per second, so scale to the tick.
    if (cfg.burstRate > 0 && pending.length < cfg.pendingCap &&
        chance(cfg.burstRate * (TICK_MS / 1000))) {
      const [, fn] = pick(CAMPAIGNS);
      const lines = fn();
      // Drop the burst rather than grow past the cap: a soak must not trade
      // unbounded memory for fidelity.
      if (pending.length + lines.length <= cfg.pendingCap) {
        pending.push(...lines);
        stats.campaigns++;
      }
    }

    while (n-- > 0) {
      let line;
      if (pending.length > 0) {
        line = pending.shift();
      } else {
        const salt = cfg.iocRate > 0 && chance(cfg.iocRate);
        if (salt) stats.iocSalted++;
        line = backgroundEvent(salt);
      }
      sender.send(line);
    }
  };

  const timer = setInterval(tick, TICK_MS);

  let statsTimer = null;
  if (cfg.statsInterval > 0 && !cfg.quiet && !cfg.dryRun) {
    statsTimer = setInterval(() => {
      const now = Date.now();
      const elapsed = (now - started) / 1000;
      const inst = (sender.sent - stats.lastSent) / Math.max(0.001, (now - stats.lastAt) / 1000);
      stats.lastSent = sender.sent; stats.lastAt = now;
      const remain = isFinite(endAt) ? Math.max(0, (endAt - now) / 1000) : Infinity;
      console.log(
        `[soak] ${fmtDuration(elapsed)} elapsed | ${num(sender.sent)} sent | ` +
        `${inst.toFixed(1)} EPS now | ${(sender.sent / Math.max(1, elapsed)).toFixed(1)} EPS avg | ` +
        `campaigns ${stats.campaigns} | ioc-salted ${num(stats.iocSalted)} | ` +
        `queued ${pending.length} | errors ${sender.errors} | remaining ${fmtDuration(remain)}` +
        (iocFailed ? `  [!] IOC seeding FAILED at startup — no IOC matches will fire` : "")
      );
    }, cfg.statsInterval * 1000);
  }

  function finish(reason) {
    if (stopping) return;
    stopping = true;
    clearInterval(timer);
    if (statsTimer) clearInterval(statsTimer);
    const elapsed = (Date.now() - started) / 1000;
    sender.close();
    if (!cfg.dryRun) {
      console.log("");
      console.log(`generate_seclogs finished — ${reason}`);
      console.log(`  elapsed     : ${fmtDuration(elapsed)}`);
      console.log(`  events sent : ${num(sender.sent)}  (${(sender.sent / Math.max(1, elapsed)).toFixed(1)} EPS avg)`);
      console.log(`  volume      : ${(sender.bytes / 1048576).toFixed(1)} MiB`);
      console.log(`  campaigns   : ${stats.campaigns}`);
      console.log(`  ioc-salted  : ${num(stats.iocSalted)}${iocSeeded ? " (indicators seeded — expect IOC matches/offenses)" : ""}`);
    if (iocFailed) {
      console.log(`  NOTE        : IOC seeding failed at startup, so none of those ${num(stats.iocSalted)} salted`);
      console.log(`                events had a matching indicator to hit. Fix the API credentials`);
      console.log(`                (--email/--password against --api) and re-run for IOC offenses.`);
    }
      if (sender.errors) console.log(`  send errors : ${sender.errors}`);
    }
    // Give UDP callbacks a moment to drain, then exit cleanly.
    setTimeout(() => process.exit(0), 150);
  }

  process.on("SIGINT", () => finish("interrupted (SIGINT)"));
  process.on("SIGTERM", () => finish("terminated (SIGTERM)"));
}

main().catch((e) => {
  console.error(`[generate_seclogs] fatal: ${e?.stack || e?.message || e}`);
  process.exit(1);
});
