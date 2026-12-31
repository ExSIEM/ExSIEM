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
 *   - Plays a mid-size company's estate — Palo Alto, FortiGate, Cisco ASA and
 *     Check Point firewalls, Suricata, Zscaler, Cisco Umbrella, Cloudflare,
 *     CrowdStrike Falcon, Defender for Endpoint, Windows and Sysmon via NXLog,
 *     Okta, Entra ID, Duo, Microsoft 365, Proofpoint, AWS, SQL Server, vCenter,
 *     Linux — each device writing its product's own log format.
 *   - Mixes that background with multi-stage attack campaigns (phishing to
 *     mailbox takeover, ransomware, password spray, VPN brute force, perimeter
 *     exploitation, web attacks, Active Directory attacks, AWS takeover,
 *     insider theft, DDoS, C2 over DNS) that fire the shipped detection rules
 *     and, through them, the SOAR playbooks.
 *   - Optionally seeds the IOC store over the API (--iocs) and then salts the
 *     generated logs with those exact indicators, so IOC matching fires and
 *     raises offenses.
 *   - Sends each simulated device (pa-edge-01, dc-01, okta, …) from an
 *     address of its own when the SIEM is on this machine, so ExSIEM files
 *     every device as its own log source with its own traffic — and, given
 *     API credentials, registers each one under its name first.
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
import {
  seedRng, ri, pick, chance, now as eventTime, IOC_POOL, buildIocPool, backgroundEvent, CAMPAIGNS, envelope,
  DEVICES, DEVICE_ADDRESS_BLOCK, deviceAddress, deviceSourceName, deviceOf, isLoopbackTarget, loopbackTarget,
} from "./lib/seclog-events.mjs";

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
  --single-source        send every device from one address (see LOG SOURCES)
  --dry-run              print to stdout instead of sending

LOG SOURCES
  ExSIEM tells log sources apart by the address a line arrives from. When the
  target is this machine (127.x / localhost), each simulated device sends from
  its own address in ${DEVICE_ADDRESS_BLOCK}, so Log Sources lists every device
  (${DEVICES.length}) with its own traffic. With API credentials (--email/--password
  or \$EXSIEM_EMAIL/\$EXSIEM_PASSWORD) each is registered first under its name,
  e.g. "${deviceSourceName("fw-edge-01")}"; without them ExSIEM auto-discovers
  each as "Auto-discovered syslog (<address>)". A remote target sees one sender.
  --no-register-sources  never create or rename Log Sources rows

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
                requireIocs: false, forceEps: false, seed: null, durationSet: false,
                singleSource: false, registerSources: true };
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
      case "--single-source":  cfg.singleSource = true; break;
      case "--no-register-sources": cfg.registerSources = false; break;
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

// ── The synthetic enterprise ──────────────────────────────────────────────────
// Event families, attack campaigns, the indicator pool and the RNG live in
// tools/lib/seclog-events.mjs, shared with the Log Simulator page.

// ── Transport ─────────────────────────────────────────────────────────────────
// One socket per device when the target is this machine (see LOG SOURCES in
// --help); otherwise, or when the system will not bind a device's address,
// every line leaves through one shared socket.
class Sender {
  constructor(cfg) {
    this.cfg = cfg;
    this.sent = 0;
    this.bytes = 0;
    this.errors = 0;
    this.closed = false;
    this.perDevice = !cfg.dryRun && !cfg.singleSource && isLoopbackTarget(cfg.host);
    // An IPv4 device address cannot reach ::1, which "localhost" may resolve to.
    this.target = this.perDevice ? loopbackTarget(cfg.host) : cfg.host;
    this.perDeviceFailed = null;   // the reason per-device addresses were given up, once
    this.devices = new Map();      // device name -> { sock, tcpReady }
    this.devicesUsed = new Set();
    if (cfg.dryRun) return;
    this.shared = this._open(null);
  }

  /** A socket from `localAddress` (null: whatever the system picks). */
  _open(localAddress) {
    const ch = { sock: null, tcpReady: false, localAddress };
    if (this.cfg.proto === "udp") {
      ch.sock = dgram.createSocket("udp4");
      ch.sock.on("error", (e) => this._fail(ch, e));
      if (localAddress) ch.sock.bind({ address: localAddress, port: 0 });
      ch.sock.unref();
    } else {
      this._connectTcp(ch);
    }
    return ch;
  }

  _connectTcp(ch) {
    ch.tcpReady = false;
    ch.sock = net.createConnection({ host: this.target, port: this.cfg.port, ...(ch.localAddress ? { localAddress: ch.localAddress } : {}) });
    ch.sock.setNoDelay(true);
    ch.sock.on("connect", () => { ch.tcpReady = true; });
    ch.sock.on("error", (e) => { ch.tcpReady = false; this._fail(ch, e); });
    ch.sock.on("close", () => {
      ch.tcpReady = false;
      // Reconnect with a short delay so a SIEM restart mid-soak doesn't end
      // the run; the timer is unref'd so it can never hold the process open.
      if (!this.closed && !ch.abandoned) setTimeout(() => this._connectTcp(ch), 2000).unref();
    });
    ch.sock.unref();
  }

  /** A device's address the system will not bind: give up per-device sending, once, and say so. */
  _fail(ch, e) {
    this.errors++;
    if (ch.localAddress && (e?.code === "EADDRNOTAVAIL" || e?.code === "EINVAL" || e?.code === "EACCES")) {
      ch.abandoned = true;
      if (this.perDevice) {
        this.perDevice = false;
        this.perDeviceFailed = `${ch.localAddress}: ${e.code}`;
        console.error(`[generate_seclogs] WARNING: this system will not send from ${ch.localAddress} (${e.code}); ` +
          `every device now sends from one address, so ExSIEM will list ONE log source.`);
      }
    }
  }

  /** The channel a line leaves through: its device's own, or the shared one. */
  _channelFor(line) {
    if (!this.perDevice) return this.shared;
    const dev = deviceOf(line);
    const addr = dev ? deviceAddress(dev) : null;
    if (!addr) return this.shared;
    let ch = this.devices.get(dev);
    if (!ch) { ch = this._open(addr); this.devices.set(dev, ch); }
    if (ch.abandoned) return this.shared;
    this.devicesUsed.add(dev);
    return ch;
  }

  /**
   * Open every device's TCP connection before the stream starts, so a
   * device's first lines are not dropped while it connects. UDP needs none:
   * a send made while the socket binds is queued until it has.
   */
  async warmUp(timeoutMs = 3000) {
    if (!this.perDevice || this.cfg.proto !== "tcp") return;
    for (const d of DEVICES) {
      if (!this.devices.has(d.name)) this.devices.set(d.name, this._open(deviceAddress(d.name)));
    }
    const until = Date.now() + timeoutMs;
    while (Date.now() < until && this.perDevice &&
           [...this.devices.values()].some((ch) => !ch.tcpReady && !ch.abandoned)) {
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  send(line) {
    const buf = Buffer.from(line + "\n");
    this.bytes += buf.length;
    this.sent++;
    if (this.cfg.dryRun) { process.stdout.write(line + "\n"); return; }
    const ch = this._channelFor(line);
    if (this.cfg.proto === "udp") {
      ch.sock.send(buf, 0, buf.length - 1, this.cfg.port, this.target, (err) => {
        if (err) this._fail(ch, err);
      });
    } else if (ch.tcpReady) {
      ch.sock.write(buf);
    } else {
      this.errors++;   // dropped while disconnected
    }
  }

  close() {
    this.closed = true;
    for (const ch of [this.shared, ...this.devices.values()]) {
      try { ch?.sock?.close?.(); ch?.sock?.end?.(); } catch { /* already gone */ }
    }
  }
}

// ── IOC seeding over the API ──────────────────────────────────────────────────
/** Sign in to the API; the session cookie, or the reason there is none. */
async function apiLogin(cfg) {
  try {
    const r = await fetch(`${cfg.api}/api/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: cfg.email, password: cfg.password }),
    });
    if (!r.ok) return { cookie: "", reason: `login failed (HTTP ${r.status}) — check --email/--password` };
    const setCookie = r.headers.getSetCookie?.() ?? [r.headers.get("set-cookie")].filter(Boolean);
    const cookie = setCookie.map((c) => String(c).split(";")[0]).join("; ");
    return cookie ? { cookie, reason: "" } : { cookie: "", reason: "login succeeded but returned no session cookie" };
  } catch (e) {
    return { cookie: "", reason: `cannot reach ${cfg.api} (${e.message})` };
  }
}

async function seedIocs(cfg) {
  const res = { created: 0, existing: 0, failed: 0, ok: false, reason: "" };
  const { cookie, reason } = await apiLogin(cfg);
  if (!cookie) { res.reason = reason; return res; }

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

// ── Log Sources rows for the devices ─────────────────────────────────────────
/** A row this generator or the Log Simulator registered: its description says so. */
const SIMULATED_ROW = /^Simulated .+ from (?:generate_seclogs|the Log Simulator)\. Its lines arrive from 127\.77\.0\.\d+ /;
/**
 * Register each device as a Log Sources row under its name, keyed on the
 * address it sends from — what an admin does when onboarding real devices.
 * A device that already has a row for its address keeps it; one ExSIEM
 * auto-discovered ("Auto-discovered syslog (<address>)") is renamed to the
 * device, and so is one an earlier generator or Log Simulator registered for
 * whichever device held that address then (the device list grows between
 * releases). Nothing is created twice, however many times the generator runs.
 */
async function registerDevices(cfg) {
  const res = { created: 0, renamed: 0, updated: 0, kept: 0, failed: 0, ok: false, reason: "" };
  const { cookie, reason } = await apiLogin(cfg);
  if (!cookie) { res.reason = reason; return res; }
  const headers = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest", cookie };
  let existing = [];
  try {
    // Narrowed to the device block: the list is capped, and on a large install
    // an unnarrowed page could miss a device's row and register it twice.
    // Both forms carry the address — an auto-discovered row in its name, a
    // registered one in its description.
    const r = await fetch(`${cfg.api}/api/siem/log-sources?search=${encodeURIComponent("127.77.0.")}`, { headers });
    if (!r.ok) { res.reason = `listing Log Sources failed (HTTP ${r.status})`; return res; }
    existing = await r.json();
  } catch (e) {
    res.reason = `cannot list Log Sources (${e.message})`;
    return res;
  }
  const byAddress = new Map((Array.isArray(existing) ? existing : []).filter((x) => x?.sourceIp).map((x) => [x.sourceIp, x]));
  const sourceType = cfg.proto === "tcp" ? "syslog_tcp" : "syslog_udp";
  for (const d of DEVICES) {
    const address = deviceAddress(d.name);
    const name = deviceSourceName(d.name);
    const description = `Simulated ${d.kind} from generate_seclogs. Its lines arrive from ${address} over the syslog listener, like a real device's.`;
    const row = byAddress.get(address);
    try {
      if (!row) {
        const r = await fetch(`${cfg.api}/api/siem/log-sources`, {
          method: "POST", headers,
          body: JSON.stringify({ name, description, sourceType, sourceIp: address, parserType: "auto", isEnabled: true }),
        });
        if (r.ok) res.created++;
        else { res.failed++; if (!res.reason) res.reason = `HTTP ${r.status} ${(await r.text().catch(() => "")).slice(0, 160)}`; }
      } else if (/^Auto-discovered syslog \(/.test(String(row.name ?? ""))) {
        const r = await fetch(`${cfg.api}/api/siem/log-sources/${row.id}`, {
          method: "PATCH", headers, body: JSON.stringify({ name, description }),
        });
        if (r.ok) res.renamed++;
        else { res.failed++; if (!res.reason) res.reason = `HTTP ${r.status} ${(await r.text().catch(() => "")).slice(0, 160)}`; }
      } else if (row.name !== name && SIMULATED_ROW.test(String(row.description ?? ""))) {
        const r = await fetch(`${cfg.api}/api/siem/log-sources/${row.id}`, {
          method: "PATCH", headers, body: JSON.stringify({ name, description }),
        });
        if (r.ok) res.updated++;
        else { res.failed++; if (!res.reason) res.reason = `HTTP ${r.status} ${(await r.text().catch(() => "")).slice(0, 160)}`; }
      } else {
        res.kept++;
      }
    } catch (e) {
      res.failed++;
      if (!res.reason) res.reason = e.message;
    }
  }
  res.ok = res.failed === 0;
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
  const perDevice = !cfg.dryRun && !cfg.singleSource && isLoopbackTarget(cfg.host);
  log(`  log sources : ` + (cfg.dryRun ? "n/a (dry run)"
    : perDevice ? `one per device — ${DEVICES.length} devices, each from its own address in ${DEVICE_ADDRESS_BLOCK}`
    : cfg.singleSource ? "one (--single-source): every device shares this machine's address"
    : "one: the target is another machine, so every device arrives from this machine's address"));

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

  // Name the devices before their first line, so each is listed under its
  // name rather than its address. Best effort: without it the stream still
  // runs and ExSIEM auto-discovers each device by address.
  const canRegister = perDevice && cfg.registerSources && cfg.email && cfg.password;
  if (canRegister) {
    log(`  registering ${DEVICES.length} devices as Log Sources in ${cfg.api} ...`);
    const r = await registerDevices(cfg);
    log(`  sources     : ${r.created} created, ${r.renamed} renamed from auto-discovered, ${r.kept} already registered` +
        (r.updated ? `, ${r.updated} renamed to the current device list` : "") +
        (r.failed ? `, ${r.failed} failed (${r.reason})` : ""));
  } else if (perDevice && cfg.registerSources) {
    log(`  sources     : not registered (no --email/--password) — ExSIEM auto-discovers each device by its address`);
  }

  const sender = new Sender(cfg);
  await sender.warmUp();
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
      // Every line names its device in a syslog header — the device whose
      // address it leaves from, and the time the event happened.
      sender.send(envelope(line, eventTime()));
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
        `queued ${pending.length} | devices ${sender.perDevice ? sender.devicesUsed.size : 1} | ` +
        `errors ${sender.errors} | remaining ${fmtDuration(remain)}` +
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
      console.log(`  log sources : ${sender.perDevice ? `${sender.devicesUsed.size} devices, each from its own address`
        : sender.perDeviceFailed ? `one (per-device addresses refused: ${sender.perDeviceFailed})` : "one"}`);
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
