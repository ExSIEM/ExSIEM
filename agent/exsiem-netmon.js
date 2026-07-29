/**
 * ExSIEM network connection monitor + C2 beaconing detection.
 *
 * Gives the endpoint agent ACTIVE network visibility to sit next to its file
 * (FIM) and process (pre-detect) coverage. Every cycle it enumerates the host's
 * live connections from native OS interfaces — no packet capture, no bundled
 * binaries, no npm dependencies — and turns three signals into events:
 *
 *   1. NEW EXTERNAL CONNECTIONS — a first-seen established connection to a
 *      PUBLIC remote endpoint (loopback / RFC1918 / link-local / multicast are
 *      skipped unless include-internal is set). Only NEW (remoteIp:remotePort:pid)
 *      tuples since the last cycle are reported, capped per cycle, so a busy host
 *      doesn't flood the pipeline. The first scan seeds the baseline silently.
 *   2. POSSIBLE C2 BEACONING — a destination (process → remoteIp:remotePort) that
 *      re-establishes at a roughly regular cadence over several observations
 *      (low coefficient of variation on the inter-arrival intervals). A single
 *      long-lived connection has ONE rising edge and never beacons; the signal is
 *      the drop/re-connect rhythm classic implants exhibit.
 *   3. RULE-MATCHED CONNECTIONS — each enumerated connection is fed through the
 *      agent's pre-detection engine (target 'connection'), so admin-authored
 *      detection rules fire (remotePort equals 4444, remoteIp regex for a bad
 *      CIDR, process contains powershell + outbound, …). Those verdicts ride the
 *      same durable spool as every other pre-detect event, so a match made while
 *      the manager is offline is buffered and delivered on reconnect.
 *
 * ── Enumeration per OS ────────────────────────────────────────────────────────
 *   Linux (fullest): parse /proc/net/{tcp,tcp6,udp,udp6}. TCP state 01 =
 *     ESTABLISHED (→ outbound), 0A = LISTEN (→ listen); UDP state 01 with a real
 *     remote = connected (→ outbound), 07 = bound (→ listen). Local/remote
 *     ip:port are hex-decoded (v4 + v6). The owning pid/process is resolved by
 *     mapping the socket inode (10th field) to a /proc/<pid>/fd socket link, then
 *     reading /proc/pid/comm. The fd walk is bounded (cap pids + fds + a wall-
 *     clock budget) so a busy host can't stall a cycle. (Same robust hex-decode +
 *     inode→pid approach as exsiem-rootcheck.js.)
 *   Windows: `netstat -ano` (ESTABLISHED/LISTENING rows → local, remote, pid),
 *     pid→process via `tasklist /fo csv`.
 *   macOS (best-effort): `netstat -anv -p tcp` for the endpoints, `lsof -i -n -P`
 *     for the owning process when available; degrades honestly (process null)
 *     when lsof isn't present.
 *
 * ── Honest limits ─────────────────────────────────────────────────────────────
 *   - Poll-based snapshots: a connection that opens AND closes entirely between
 *     two polls is never seen. Short-lived beacons faster than the poll interval
 *     can be missed or aliased.
 *   - Direction is inferred from state, not from who initiated the socket, so an
 *     inbound ESTABLISHED connection is also labelled 'outbound'.
 *   - Beaconing math is deliberately simple (mean interval + coefficient of
 *     variation); it is a heuristic, not a classifier.
 *   - Bounded by design: baseline tuple set, beacon-state map, per-cycle new-
 *     connection + rule-event caps, and the fd-walk budget all have hard ceilings
 *     with oldest-first eviction.
 *
 * All impurity (exec, fs reads, clock, log, and the pre-detect evalConnection
 * hook) is injectable through createNetMon() so the module is fully unit-testable
 * without a live system — same testability pattern as exsiem-rootcheck.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_MAX_PIDS = 4096;            // pids walked when resolving inode→pid
const DEFAULT_MAX_FDS_PER_PID = 2048;     // fds inspected per pid
const DEFAULT_FD_WALK_BUDGET_MS = 2500;   // wall-clock cap on the whole fd walk
const DEFAULT_MAX_BASELINE = 20000;       // seen (remoteIp:remotePort:pid) tuples kept
const DEFAULT_MAX_BEACON_KEYS = 4096;     // tracked beacon destinations
const DEFAULT_MAX_BEACON_TIMESTAMPS = 64; // observations retained per destination
const DEFAULT_MAX_NEW_PER_CYCLE = 50;     // new-external-connection events per cycle
const DEFAULT_MAX_RULE_EVENTS_PER_CYCLE = 100;
const DEFAULT_EXEC_TIMEOUT_MS = 10_000;

// Beaconing heuristic knobs.
const DEFAULT_MIN_BEACON_OBSERVATIONS = 4; // rising edges before a verdict (→ 3 intervals)
const DEFAULT_BEACON_CV_THRESHOLD = 0.25;  // max coefficient-of-variation to call it regular
const DEFAULT_MIN_BEACON_INTERVAL_MS = 1000; // ignore sub-second "cadence" as noise

// ── Pure parsing / classification helpers (exported for tests) ────────────────

/**
 * Decode a /proc/net hex address (identical semantics to the rootcheck decoder,
 * replicated here so the two collectors stay independent). IPv4 is one little-
 * endian 32-bit word ("0100007F" -> "127.0.0.1"); IPv6 is four little-endian
 * 32-bit words. Unknown widths pass through.
 */
function decodeHexAddress(hex) {
  const h = String(hex || "");
  if (h.length === 8) {
    const bytes = [];
    for (let i = 6; i >= 0; i -= 2) bytes.push(parseInt(h.slice(i, i + 2), 16));
    return bytes.join(".");
  }
  if (h.length === 32) {
    const groups = [];
    for (let w = 0; w < 4; w++) {
      const word = h.slice(w * 8, w * 8 + 8);
      const be = word.slice(6, 8) + word.slice(4, 6) + word.slice(2, 4) + word.slice(0, 2);
      groups.push(be.slice(0, 4), be.slice(4, 8));
    }
    const g = groups.map((x) => x.toLowerCase());
    // IPv4-MAPPED (::ffff:a.b.c.d) carries a real IPv4 peer. Dual-stack listeners
    // (sshd, nginx, anything bound to ::) put EVERY IPv4 client in /proc/net/tcp6
    // in exactly this shape, so leaving it as "0:0:0:0:0:ffff:7f00:1" both hid the
    // address from the SIEM and — because classifyIp only inspects the FIRST group,
    // always "0" here — classified loopback and RFC1918 peers as `external`.
    // Render the embedded IPv4. (The deprecated IPv4-COMPATIBLE form ::a.b.c.d is
    // deliberately NOT folded: the kernel does not produce it for dual-stack
    // sockets, and doing so would reinterpret ordinary low IPv6 addresses.)
    const v4 = mappedGroupsToIpv4(g);
    if (v4) return v4;
    return g.map((x) => x.replace(/^0+(?=.)/, "")).join(":");
  }
  return h;
}

/**
 * Eight hex groups -> the dotted quad of an IPv4-MAPPED address (first five
 * groups zero, sixth ffff), else null.
 */
function mappedGroupsToIpv4(g) {
  if (!Array.isArray(g) || g.length !== 8) return null;
  for (let i = 0; i < 5; i++) if (!/^0+$/.test(g[i])) return null;
  if (!/^0*ffff$/.test(g[5])) return null;
  const hi = parseInt(g[6], 16), lo = parseInt(g[7], 16);
  if (!Number.isFinite(hi) || !Number.isFinite(lo)) return null;
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * If `s` is an IPv4-mapped IPv6 address in any textual form we can receive —
 * "::ffff:1.2.3.4" (Node / Windows netstat / macOS), or the decoded group form
 * "0:0:0:0:0:ffff:102:304" — return the embedded dotted-quad IPv4, else null.
 * Kept separate from decodeHexAddress so addresses arriving from the netstat
 * paths are classified identically to those from /proc.
 */
function embeddedIpv4(s) {
  const t = String(s || "").toLowerCase().replace(/%[^:]*$/, ""); // drop any zone id
  const dotted = t.match(/^(?:0{1,4}:){5}f{4}:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$|^::f{4}:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) {
    const quad = dotted[1] || dotted[2];
    return quad.split(".").every((o) => Number(o) >= 0 && Number(o) <= 255) ? quad : null;
  }
  return mappedGroupsToIpv4(t.split(":"));
}

/**
 * Classify an IP string into an address scope. Works on both dotted-quad IPv4
 * and the colon-grouped IPv6 form decodeHexAddress emits. Used to decide whether
 * a remote endpoint is external (public) or internal.
 */
function classifyIp(ip) {
  if (!ip) return "unknown";
  const s = String(ip).toLowerCase();
  if (s.indexOf(":") !== -1) {
    // IPv4-mapped/compatible first: an IPv4 peer reached through a dual-stack
    // socket must classify by its IPv4 scope. Without this the group-form
    // "0:0:0:0:0:ffff:7f00:1" (= 127.0.0.1) falls past every guard below —
    // which only inspect the FIRST group, always "0" here — and lands on
    // `external`, so localhost and RFC1918 peers of any listener bound to ::
    // (sshd, nginx, most servers) were reported as new EXTERNAL connections.
    const v4 = embeddedIpv4(s);
    if (v4) return classifyIp(v4);
    // IPv6 (decoded groups, leading zeros stripped per group)
    if (s === "0:0:0:0:0:0:0:1" || s === "::1") return "loopback";
    if (s === "::" || /^0(:0)*$/.test(s)) return "unspecified";
    const first = s.split(":")[0];
    // fe80::/10 link-local (fe8, fe9, fea, feb)
    if (/^fe[89ab]/.test(first)) return "link-local";
    if (/^f[cd]/.test(first)) return "private";      // fc00::/7 unique-local
    if (first.startsWith("ff")) return "multicast";  // ff00::/8
    return "external";
  }
  const p = s.split(".");
  if (p.length !== 4) return "unknown";
  const n = p.map((x) => parseInt(x, 10));
  if (n.some((x) => !Number.isFinite(x) || x < 0 || x > 255)) return "unknown";
  const [a, b] = n;
  if (a === 0) return "unspecified";
  if (a === 127) return "loopback";
  if (a === 10) return "private";
  if (a === 172 && b >= 16 && b <= 31) return "private";
  if (a === 192 && b === 168) return "private";
  if (a === 100 && b >= 64 && b <= 127) return "private"; // 100.64/10 CGNAT
  if (a === 169 && b === 254) return "link-local";
  if (a >= 224 && a <= 239) return "multicast";
  if (a === 255 && b === 255) return "broadcast";
  return "external";
}

function isExternalIp(ip) {
  return classifyIp(ip) === "external";
}

/**
 * Should a remote endpoint be reported as a "new connection"? External always;
 * private/link-local only when include-internal is set; loopback / unspecified /
 * multicast / broadcast / unknown are never a meaningful external connection.
 */
function shouldReportRemote(ip, includeInternal) {
  const scope = classifyIp(ip);
  if (scope === "external") return true;
  if (includeInternal && (scope === "private" || scope === "link-local")) return true;
  return false;
}

/**
 * Parse /proc/net/{tcp,tcp6,udp,udp6} text into normalized connection rows,
 * keeping only ESTABLISHED (→ outbound) and LISTEN (→ listen) sockets.
 * Returns [{ proto, localIp, localPort, remoteIp, remotePort, state, direction,
 *            inode }]. pid/process are resolved by the caller.
 */
function parseProcNetConnections(text, file) {
  const proto = String(file || "").startsWith("udp") ? "udp" : "tcp";
  const rows = [];
  for (const line of String(text || "").split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 10) continue;
    const local = (f[1] || "").split(":");
    const rem = (f[2] || "").split(":");
    if (local.length !== 2 || rem.length !== 2) continue;
    const localPort = parseInt(local[1], 16);
    const remotePort = parseInt(rem[1], 16);
    if (!Number.isFinite(localPort)) continue;
    const st = (f[3] || "").toUpperCase();

    let state = null;
    let direction = null;
    if (proto === "tcp") {
      if (st === "0A") { state = "LISTEN"; direction = "listen"; }
      else if (st === "01") { state = "ESTABLISHED"; direction = "outbound"; }
      else continue;
    } else {
      // UDP: 07 = bound listener, 01 = "connected" (has a real peer).
      if (st === "07") { state = "LISTEN"; direction = "listen"; }
      else if (st === "01" && Number.isFinite(remotePort) && remotePort > 0) { state = "ESTABLISHED"; direction = "outbound"; }
      else continue;
    }

    rows.push({
      proto,
      localIp: decodeHexAddress(local[0]),
      localPort,
      remoteIp: decodeHexAddress(rem[0]),
      remotePort: Number.isFinite(remotePort) ? remotePort : 0,
      state,
      direction,
      inode: f[9],
    });
  }
  return rows;
}

// Split a "host:port" (IPv4) or "[v6]:port" / "v6:...:port" endpoint from
// Windows netstat into { ip, port }. Handles bracketed IPv6 and zone ids.
function splitHostPort(token) {
  const t = String(token || "");
  if (!t) return null;
  const lastColon = t.lastIndexOf(":");
  if (lastColon === -1) return null;
  let ip = t.slice(0, lastColon);
  const portStr = t.slice(lastColon + 1);
  const port = portStr === "*" ? 0 : parseInt(portStr, 10);
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1);
  ip = ip.replace(/%.*$/, ""); // strip IPv6 zone id
  return { ip, port: Number.isFinite(port) ? port : 0 };
}

/**
 * Parse `netstat -ano` (Windows) into normalized rows. TCP rows carry a state
 * column and PID last; UDP rows have no state column (PID is the 4th field).
 * Only ESTABLISHED / LISTENING are kept. process is resolved by the caller.
 */
function parseNetstatAno(output) {
  const rows = [];
  for (const line of String(output || "").split("\n")) {
    const t = line.trim().split(/\s+/);
    if (t.length < 4) continue;
    const proto = (t[0] || "").toLowerCase();
    if (proto !== "tcp" && proto !== "udp") continue;
    const local = splitHostPort(t[1]);
    if (!local) continue;
    const remote = splitHostPort(t[2]);

    let rawState = "";
    let pid = NaN;
    if (proto === "tcp") { rawState = (t[3] || "").toUpperCase(); pid = parseInt(t[4], 10); }
    else { pid = parseInt(t[3], 10); }

    let state = null;
    let direction = null;
    if (rawState === "LISTENING") { state = "LISTEN"; direction = "listen"; }
    else if (rawState === "ESTABLISHED") { state = "ESTABLISHED"; direction = "outbound"; }
    else continue; // UDP (no state) and transient TCP states are not reported

    rows.push({
      proto,
      localIp: local.ip,
      localPort: local.port,
      remoteIp: remote ? remote.ip : null,
      remotePort: remote ? remote.port : 0,
      state,
      direction,
      pid: Number.isFinite(pid) ? pid : null,
      process: null,
    });
  }
  return rows;
}

/** Parse `tasklist /fo csv /nh` into a Map of pid -> image name. */
function parseTasklistCsv(output) {
  const map = new Map();
  for (const line of String(output || "").split("\n")) {
    const m = line.match(/^"([^"]*)","(\d+)"/);
    if (m) map.set(parseInt(m[2], 10), m[1]);
  }
  return map;
}

// Split a macOS endpoint "1.2.3.4.443" or "::1.5432" or "*.22" into { ip, port }
// (BSD netstat uses a dot before the port).
function splitMacHostPort(token) {
  const t = String(token || "");
  const lastDot = t.lastIndexOf(".");
  if (lastDot === -1) return null;
  const ip = t.slice(0, lastDot);
  const portStr = t.slice(lastDot + 1);
  const port = portStr === "*" ? 0 : parseInt(portStr, 10);
  return { ip: ip === "*" ? "0.0.0.0" : ip, port: Number.isFinite(port) ? port : 0 };
}

/**
 * Parse `netstat -anv -p tcp` (macOS) into normalized rows. Endpoints use a dot
 * before the port; the state is the token after the foreign address. Only
 * ESTABLISHED / LISTEN kept. process is resolved best-effort via lsof by caller.
 */
function parseMacNetstat(output) {
  const rows = [];
  for (const line of String(output || "").split("\n")) {
    const t = line.trim().split(/\s+/);
    if (t.length < 6) continue;
    const proto = (t[0] || "").toLowerCase();
    if (!/^(tcp|udp)[46]?$/.test(proto)) continue;
    const local = splitMacHostPort(t[3]);
    const remote = splitMacHostPort(t[4]);
    if (!local) continue;
    const rawState = (t[5] || "").toUpperCase();

    let state = null;
    let direction = null;
    if (rawState === "LISTEN") { state = "LISTEN"; direction = "listen"; }
    else if (rawState === "ESTABLISHED") { state = "ESTABLISHED"; direction = "outbound"; }
    else continue;

    rows.push({
      proto: proto.startsWith("udp") ? "udp" : "tcp",
      localIp: local.ip,
      localPort: local.port,
      remoteIp: remote ? remote.ip : null,
      remotePort: remote ? remote.port : 0,
      state,
      direction,
      pid: null,
      process: null,
    });
  }
  return rows;
}

/**
 * Parse `lsof -i -n -P` into a Map keyed by "localIp:localPort" -> { pid,
 * process }, used to attribute macOS netstat rows to a process best-effort.
 */
function parseLsof(output) {
  const map = new Map();
  for (const line of String(output || "").split("\n")) {
    const t = line.trim().split(/\s+/);
    if (t.length < 9) continue;
    const command = t[0];
    const pid = parseInt(t[1], 10);
    if (!Number.isFinite(pid)) continue;
    // The endpoint is the token right after the NODE column ("TCP"/"UDP"), of the
    // form "192.168.1.5:52341->93.184.216.34:443", "*:22" or "[::1]:5432"; the
    // row may be followed by a "(STATE)" token, so we don't assume it's last.
    const nodeIdx = t.findIndex((x) => x === "TCP" || x === "UDP");
    const addr = nodeIdx !== -1 && nodeIdx + 1 < t.length ? t[nodeIdx + 1] : null;
    if (!addr) continue;
    const localPart = addr.split("->")[0].replace(/^\*/, "0.0.0.0");
    const hp = splitHostPort(localPart);
    if (!hp) continue;
    map.set(`${hp.ip}:${hp.port}`, { pid, process: command });
  }
  return map;
}

/**
 * Beaconing verdict over an ordered list of rising-edge timestamps. Regular
 * cadence = low coefficient of variation (stddev / mean) on the inter-arrival
 * intervals over enough observations. Pure; returns { beacon, meanMs, cv, count }.
 */
function evaluateBeacon(timestamps, opts = {}) {
  const minObs = opts.minObservations || DEFAULT_MIN_BEACON_OBSERVATIONS;
  const cvThreshold = opts.cvThreshold != null ? opts.cvThreshold : DEFAULT_BEACON_CV_THRESHOLD;
  const minInterval = opts.minIntervalMs != null ? opts.minIntervalMs : DEFAULT_MIN_BEACON_INTERVAL_MS;
  const ts = Array.isArray(timestamps) ? timestamps : [];
  if (ts.length < minObs) return { beacon: false, count: ts.length };
  const intervals = [];
  for (let i = 1; i < ts.length; i++) intervals.push(ts[i] - ts[i - 1]);
  const mean = intervals.reduce((a, b) => a + b, 0) / intervals.length;
  if (!(mean >= minInterval)) return { beacon: false, meanMs: mean, count: ts.length };
  const variance = intervals.reduce((a, x) => a + (x - mean) * (x - mean), 0) / intervals.length;
  const std = Math.sqrt(variance);
  const cv = mean > 0 ? std / mean : 1;
  return { beacon: cv <= cvThreshold, meanMs: mean, cv, count: ts.length };
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * @param {{
 *   platform?: string,
 *   now?: () => number,
 *   log?: (msg: string) => void,
 *   exec?: (cmd: string, timeoutMs: number) => string,
 *   readFile?: (p: string) => string,
 *   readdir?: (p: string) => string[],
 *   readlink?: (p: string) => string,
 *   statSync?: (p: string) => any,
 *   evalConnection?: (row) => any[],   // pre-detect hook; returns detection events
 *   execTimeoutMs?, maxPids?, maxFdsPerPid?, fdWalkBudgetMs?, maxBaseline?,
 *   maxBeaconKeys?, maxBeaconTimestamps?, maxNewPerCycle?, maxRuleEventsPerCycle?,
 *   minBeaconObservations?, beaconCvThreshold?, minBeaconIntervalMs?
 * }} options
 */
function createNetMon(options = {}) {
  const platform = options.platform || process.platform;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((msg) => console.warn(msg));
  const evalConnection = typeof options.evalConnection === "function" ? options.evalConnection : () => [];
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;

  const maxPids = options.maxPids > 0 ? options.maxPids : DEFAULT_MAX_PIDS;
  const maxFdsPerPid = options.maxFdsPerPid > 0 ? options.maxFdsPerPid : DEFAULT_MAX_FDS_PER_PID;
  const fdWalkBudgetMs = options.fdWalkBudgetMs > 0 ? options.fdWalkBudgetMs : DEFAULT_FD_WALK_BUDGET_MS;
  const maxBaseline = options.maxBaseline > 0 ? options.maxBaseline : DEFAULT_MAX_BASELINE;
  const maxBeaconKeys = options.maxBeaconKeys > 0 ? options.maxBeaconKeys : DEFAULT_MAX_BEACON_KEYS;
  const maxBeaconTimestamps = options.maxBeaconTimestamps > 0 ? options.maxBeaconTimestamps : DEFAULT_MAX_BEACON_TIMESTAMPS;
  const maxNewPerCycle = options.maxNewPerCycle > 0 ? options.maxNewPerCycle : DEFAULT_MAX_NEW_PER_CYCLE;
  const maxRuleEventsPerCycle = options.maxRuleEventsPerCycle > 0 ? options.maxRuleEventsPerCycle : DEFAULT_MAX_RULE_EVENTS_PER_CYCLE;
  // Destinations to exclude from beacon/new-conn detection (the SIEM/manager
  // endpoint the agent itself polls, plus any operator allowlist). Prevents the
  // agent from flagging its own regular heartbeat to the SIEM as C2 beaconing.
  // May be an array or a function returning one — the agent resolves the SIEM IP
  // asynchronously AFTER this module is constructed, so it's evaluated per scan.
  const suppressRemoteIpsOpt = options.suppressRemoteIps;
  const resolveSuppressIps = () => new Set(
    (typeof suppressRemoteIpsOpt === "function" ? suppressRemoteIpsOpt() : (Array.isArray(suppressRemoteIpsOpt) ? suppressRemoteIpsOpt : []))
      .map((s) => String(s)).filter(Boolean)
  );
  const beaconOpts = {
    minObservations: options.minBeaconObservations || DEFAULT_MIN_BEACON_OBSERVATIONS,
    cvThreshold: options.beaconCvThreshold != null ? options.beaconCvThreshold : DEFAULT_BEACON_CV_THRESHOLD,
    minIntervalMs: options.minBeaconIntervalMs != null ? options.minBeaconIntervalMs : DEFAULT_MIN_BEACON_INTERVAL_MS,
  };

  const deps = {
    exec: options.exec || ((cmd, timeoutMs) => {
      try {
        return execSync(cmd, {
          encoding: "utf8",
          timeout: timeoutMs,
          maxBuffer: 8 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch (e) {
        // netstat/lsof exit non-zero on partial results — keep their stdout.
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    readdir: options.readdir || ((p) => fs.readdirSync(p)),
    readlink: options.readlink || ((p) => fs.readlinkSync(p)),
    statSync: options.statSync || ((p) => fs.statSync(p)),
  };

  // Warn once per failure kind per process — a permanently broken tool must not
  // spam the console every cycle.
  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`[netmon] ${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  // ── State (bounded) ─────────────────────────────────────────────────────────
  const seenTuples = new Map();  // "remoteIp:remotePort:pid" -> firstSeen ms
  const beaconState = new Map(); // "process|remoteIp:remotePort" -> beacon tracker
  let firstScan = true;

  function evictOldest(map, cap) {
    while (map.size > cap) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
  }

  // ── Linux enumeration ───────────────────────────────────────────────────────
  function buildInodePidMap() {
    const map = new Map();
    let names;
    try { names = deps.readdir("/proc"); } catch (e) { warnOnce("proc-readdir", e); return map; }
    const started = now();
    let pidsWalked = 0;
    for (const name of names) {
      if (!/^\d+$/.test(name)) continue;
      if (pidsWalked >= maxPids) break;
      if (now() - started > fdWalkBudgetMs) break;
      pidsWalked++;
      let fds;
      try { fds = deps.readdir(`/proc/${name}/fd`); } catch { continue; }
      let fdsWalked = 0;
      for (const fd of fds) {
        if (fdsWalked >= maxFdsPerPid) break;
        fdsWalked++;
        let link;
        try { link = deps.readlink(`/proc/${name}/fd/${fd}`); } catch { continue; }
        const m = /^socket:\[(\d+)\]$/.exec(String(link));
        if (m) map.set(m[1], parseInt(name, 10));
      }
    }
    return map;
  }

  function commForPid(pid, cache) {
    if (cache.has(pid)) return cache.get(pid);
    let comm = null;
    try { comm = String(deps.readFile(`/proc/${pid}/comm`)).trim() || null; } catch { comm = null; }
    cache.set(pid, comm);
    return comm;
  }

  function enumerateLinux() {
    const rows = [];
    for (const file of ["tcp", "tcp6", "udp", "udp6"]) {
      let text;
      try { text = String(deps.readFile(`/proc/net/${file}`)); } catch { continue; }
      rows.push(...parseProcNetConnections(text, file));
    }
    if (rows.length === 0) return rows;
    const inodePid = buildInodePidMap();
    const commCache = new Map();
    for (const r of rows) {
      const pid = r.inode ? inodePid.get(r.inode) : undefined;
      r.pid = pid != null ? pid : null;
      r.process = pid != null ? commForPid(pid, commCache) : null;
      delete r.inode;
    }
    return rows;
  }

  // ── Windows enumeration ─────────────────────────────────────────────────────
  function enumerateWindows() {
    const rows = parseNetstatAno(deps.exec("netstat -ano", execTimeoutMs));
    if (rows.length === 0) return rows;
    const names = parseTasklistCsv(deps.exec("tasklist /fo csv /nh", execTimeoutMs));
    for (const r of rows) {
      if (r.pid != null && names.has(r.pid)) r.process = names.get(r.pid);
    }
    return rows;
  }

  // ── macOS enumeration (best-effort) ─────────────────────────────────────────
  function enumerateMac() {
    const rows = parseMacNetstat(deps.exec("netstat -anv -p tcp", execTimeoutMs));
    if (rows.length === 0) return rows;
    const lsofMap = parseLsof(deps.exec("lsof -i -n -P", execTimeoutMs));
    if (lsofMap.size > 0) {
      for (const r of rows) {
        const hit = lsofMap.get(`${r.localIp}:${r.localPort}`);
        if (hit) { r.pid = hit.pid; r.process = hit.process; }
      }
    }
    return rows;
  }

  function enumerate() {
    if (platform === "linux") return enumerateLinux();
    if (platform === "win32") return enumerateWindows();
    if (platform === "darwin") return enumerateMac();
    return []; // unknown platform — honest empty
  }

  // ── Event builders ──────────────────────────────────────────────────────────
  function newConnEvent(r) {
    const proc = r.process ? ` (${r.process}${r.pid != null ? ` pid ${r.pid}` : ""})` : (r.pid != null ? ` (pid ${r.pid})` : "");
    return {
      message: `Network: new external connection ${r.proto} to ${r.remoteIp}:${r.remotePort}${proc}`,
      source: "network-monitor",
      level: "info",
      category: "network",
      metadata: {
        event: "new-external-connection",
        remoteIp: r.remoteIp, remotePort: r.remotePort, proto: r.proto,
        localPort: r.localPort, direction: r.direction,
        process: r.process || null, pid: r.pid != null ? r.pid : null,
      },
    };
  }

  function beaconEvent(tracker, verdict) {
    const proc = tracker.process ? ` from ${tracker.process}${tracker.pid != null ? ` (pid ${tracker.pid})` : ""}` : "";
    const secs = Math.round(verdict.meanMs / 1000);
    return {
      message: `Network: possible C2 beaconing to ${tracker.remoteIp}:${tracker.remotePort}${proc}` +
        ` — ~${secs}s interval over ${verdict.count} observations`,
      source: "network-monitor",
      level: "warn",
      category: "network",
      metadata: {
        event: "beaconing",
        remoteIp: tracker.remoteIp, remotePort: tracker.remotePort, proto: tracker.proto,
        process: tracker.process || null, pid: tracker.pid != null ? tracker.pid : null,
        direction: "outbound",
        intervalMs: Math.round(verdict.meanMs),
        intervalSecs: secs,
        observations: verdict.count,
        cv: Math.round((verdict.cv || 0) * 1000) / 1000,
      },
    };
  }

  // ── Scan ────────────────────────────────────────────────────────────────────
  /**
   * One monitoring cycle. Never throws: enumeration + each analysis stage is
   * wrapped; a failure warns once and yields no events. Returns
   * { rows, events, counts, durationMs, platform, errors }.
   */
  function scan(opts = {}) {
    const started = now();
    const includeInternal = !!opts.includeInternal;
    const suppressRemoteIps = resolveSuppressIps();
    let errors = 0;

    let rows;
    try { rows = enumerate(); }
    catch (e) { errors++; warnOnce("enumerate", e); rows = []; }
    if (!Array.isArray(rows)) rows = [];

    const events = [];
    const counts = { enumerated: rows.length, newExternal: 0, beacon: 0, ruleMatch: 0, listen: 0, outbound: 0 };
    const tScan = now();

    // 1 + 2 + 3: walk every row once.
    let newCount = 0;
    let ruleEventCount = 0;
    const presentBeaconKeys = new Set();

    for (const r of rows) {
      if (r.direction === "listen") counts.listen++;
      else if (r.direction === "outbound") counts.outbound++;

      // Rule evaluation (all rows, listen + outbound).
      try {
        const ruleEvents = evalConnection(r) || [];
        for (const ev of ruleEvents) {
          if (ruleEventCount >= maxRuleEventsPerCycle) break;
          ruleEventCount++;
          counts.ruleMatch++;
          events.push(ev);
        }
      } catch (e) { errors++; warnOnce("eval-connection", e); }

      if (r.direction !== "outbound") continue;

      // Suppress the SIEM/manager endpoint (and any operator-allowlisted dest):
      // the agent's own per-poll connection to the SIEM is a textbook regular
      // cadence and would otherwise be flagged as "possible C2 beaconing" to the
      // SIEM itself. suppressRemoteIps is passed by the agent (resolved SIEM IPs).
      if (r.remoteIp && suppressRemoteIps.has(r.remoteIp)) continue;

      // Beacon presence (per process→dest), tracked regardless of scope so an
      // internal C2 can still be caught by cadence.
      const bkey = `${r.process || "?"}|${r.remoteIp}:${r.remotePort}`;
      presentBeaconKeys.add(bkey);

      // New-tuple baseline (per remoteIp:remotePort:pid).
      const tkey = `${r.remoteIp}:${r.remotePort}:${r.pid != null ? r.pid : "?"}`;
      if (!seenTuples.has(tkey)) {
        seenTuples.set(tkey, tScan);
        evictOldest(seenTuples, maxBaseline);
        if (!firstScan && shouldReportRemote(r.remoteIp, includeInternal) && newCount < maxNewPerCycle) {
          newCount++;
          counts.newExternal++;
          events.push(newConnEvent(r));
        }
      }
    }

    // Beacon rising edges: a destination that was absent last cycle and is
    // present now records one timestamp. Then re-evaluate its cadence.
    try {
      for (const bkey of presentBeaconKeys) {
        let st = beaconState.get(bkey);
        if (!st) {
          // Parse dest metadata back out of the row set (cheap — small N).
          st = { timestamps: [], present: false, alerted: false, process: null, remoteIp: null, remotePort: null, proto: null, pid: null };
          beaconState.set(bkey, st);
        }
        const risingEdge = !st.present;
        st.present = true;
        st.lastSeen = tScan;
        if (risingEdge) {
          st.timestamps.push(tScan);
          if (st.timestamps.length > maxBeaconTimestamps) st.timestamps.shift();
          const verdict = evaluateBeacon(st.timestamps, beaconOpts);
          // Alert once per beaconing episode. The old guard keyed on
          // timestamps.length, but that array is capped at maxBeaconTimestamps
          // (64) — once full, every rising edge does push()+shift() so length
          // stays pinned at 64 and `length !== lastAlertLen` was permanently
          // false. A steady C2 beacon that reconnects >64 times then went
          // SILENT forever — the longer it persisted, the less it alerted. Use a
          // per-destination episode flag: alert when it starts looking like a
          // beacon, stay quiet while it keeps beaconing, and re-arm only when the
          // cadence stops looking beacon-like (absence between beacons is normal
          // and must NOT re-arm, or every interval would re-alert).
          if (verdict.beacon) {
            if (!st.alerted) {
              st.alerted = true;
              counts.beacon++;
              events.push(beaconEvent(st, verdict));
            }
          } else {
            st.alerted = false;
          }
        }
      }
      // Refresh dest metadata from the freshest rows (process/pid can change).
      for (const r of rows) {
        if (r.direction !== "outbound") continue;
        const bkey = `${r.process || "?"}|${r.remoteIp}:${r.remotePort}`;
        const st = beaconState.get(bkey);
        if (st) { st.process = r.process || null; st.remoteIp = r.remoteIp; st.remotePort = r.remotePort; st.proto = r.proto; st.pid = r.pid != null ? r.pid : null; }
      }
      // Mark now-absent destinations (so their next appearance is a rising edge).
      for (const [bkey, st] of beaconState) {
        if (!presentBeaconKeys.has(bkey)) st.present = false;
      }
      evictOldest(beaconState, maxBeaconKeys);
    } catch (e) { errors++; warnOnce("beacon", e); }

    firstScan = false;
    return {
      rows,
      events,
      counts,
      durationMs: now() - started,
      platform,
      errors,
    };
  }

  return { scan };
}

module.exports = {
  createNetMon,
  // Pure helpers exported for unit tests + reuse.
  decodeHexAddress,
  embeddedIpv4,
  classifyIp,
  isExternalIp,
  shouldReportRemote,
  parseProcNetConnections,
  parseNetstatAno,
  parseTasklistCsv,
  parseMacNetstat,
  parseLsof,
  splitHostPort,
  evaluateBeacon,
};
