/**
 * exsiem-decoy.js — endpoint deception: decoy network listeners + canary files.
 *
 * The platform's deception layer (server/deceptionEngine.ts) runs entirely on
 * the SIEM server's own HTTP origin — an attacker roaming the estate never
 * touches it unless they probe the SIEM itself. This module puts the traps
 * where attackers actually are: on the monitored endpoints, run by the agent.
 *
 * Two trap kinds:
 *
 *   1. DECOY SERVICE LISTENERS — plain TCP sockets on ports nothing legitimate
 *      uses (config `decoyPorts`, e.g. "2323=telnet,8087=http,2222=ssh").
 *      Any connection is hostile by construction: nothing on the host
 *      advertises these ports, so there is no false-positive story beyond
 *      authorized scanners. The persona controls the banner served so scanners
 *      see something worth poking; up to CAPTURE_MAX bytes of what the peer
 *      sends are captured (control chars stripped) for the analyst.
 *
 *   2. CANARY FILES — bait files (config `decoyFiles`) the module creates if
 *      absent (content chosen by extension: fake .env, fake SSH key, fake
 *      password list) and then watches. Any modification / rename / deletion
 *      fires an event and the bait is re-planted. NOTE the honest limitation:
 *      fs.watch surfaces WRITES, renames and deletions on every platform, but
 *      pure READS are not observable portably — pair with exsiem-whodata on
 *      estates that need read auditing.
 *
 * Events are emitted through the agent's ordinary pipeline (source "decoy",
 * category "deception", level critical) so they inherit spooling/batching and
 * arrive at POST /api/agents/logs like all telemetry. The server recognizes
 * that shape and routes each hit into the deception engine: the trap is
 * auto-registered as a honeypot row (visible in the Deception dashboard next
 * to the server-side traps) and every hit fires the same critical alert path.
 *
 * Per-source-IP rate limiting (RATE_WINDOW_MS / maxEventsPerMin) keeps a
 * port-scan sweep from flooding the pipeline; suppressed hits are COUNTED and
 * the count is attached to the next emitted event, so nothing is silently lost.
 *
 * Dependency-free (net/fs/path only), like every agent module. OFF BY DEFAULT.
 */
"use strict";

const net = require("net");
const fs = require("fs");
const path = require("path");

const CAPTURE_MAX = 512;         // bytes of peer input kept per connection
const CAPTURE_WINDOW_MS = 5000;  // how long a connection may linger for capture
const RATE_WINDOW_MS = 60_000;
const DEFAULT_MAX_EVENTS_PER_MIN = 30;
const MAX_LISTENERS = 16;
const MAX_CANARIES = 32;

// Personas: what a scanner sees when it connects. Keep them plausible but
// generic — no real product versions to misdirect patch-level fingerprinting.
const PERSONAS = {
  telnet: { banner: "\r\nlogin: ", mitre: "T1046" },
  ssh: { banner: "SSH-2.0-OpenSSH_8.2\r\n", mitre: "T1021.004" },
  http: {
    banner: "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"admin\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    mitre: "T1046",
  },
  redis: { banner: "-NOAUTH Authentication required.\r\n", mitre: "T1046" },
  generic: { banner: "", mitre: "T1046" },
};

/** Parse "2323=telnet,8087=http,9999" → [{port, persona}]. Invalid entries dropped. */
function parseDecoyPorts(spec) {
  const out = [];
  const seen = new Set();
  for (const part of String(spec || "").split(",")) {
    const t = part.trim();
    if (!t) continue;
    const [portRaw, personaRaw] = t.split("=");
    const port = parseInt(portRaw, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535 || seen.has(port)) continue;
    // Never squat the ports the agent's own estate legitimately serves.
    if (port === 22 || port === 3389 || port === 5514) continue;
    const persona = PERSONAS[String(personaRaw || "").trim().toLowerCase()] ? String(personaRaw).trim().toLowerCase() : "generic";
    seen.add(port);
    out.push({ port, persona });
    if (out.length >= MAX_LISTENERS) break;
  }
  return out;
}

/** Parse a comma-separated file list → absolute paths, bounded. */
// Where a server-pushed canary may NOT go. decoyFiles is remote config, the
// agent runs as root, and plantCanary creates the file (and its parent dirs)
// when it does not exist — so a hostile or compromised server could drop a
// file into /etc/sudoers.d, /etc/cron.d or a service's expected path. The
// canary is fixed bait content and only ever created if absent, so this is a
// DoS/pre-emption primitive rather than code execution; still, the system
// directories are simply not where honeytokens belong. Case-insensitive on
// Windows-style prefixes too.
const DECOY_DENIED_PREFIXES = [
  "/etc", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
  "/proc", "/sys", "/dev", "/run", "/var/spool/cron", "/var/lib/exsiem", "/var/lib/dpkg", "/var/lib/apt", "/var/lib/systemd",
  "/snap", "/opt/exsiem",
  "c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\programdata\\exsiem",
];
function decoyPathAllowed(abs) {
  const norm = process.platform === "win32" ? abs.toLowerCase() : abs;
  if (norm === "/" || /^[a-z]:\\?$/.test(norm)) return false;
  for (const p of DECOY_DENIED_PREFIXES) {
    const pre = process.platform === "win32" ? p.toLowerCase() : p;
    if (norm === pre || norm.startsWith(pre + (pre.includes("\\") ? "\\" : "/"))) return false;
  }
  return true;
}

function parseDecoyFiles(spec) {
  const out = [];
  const seen = new Set();
  for (const part of String(spec || "").split(",")) {
    const t = part.trim();
    if (!t) continue;
    if (!path.isAbsolute(t)) continue;           // a relative canary is a canary somewhere unintended
    const abs = path.resolve(t);
    if (!decoyPathAllowed(abs)) continue;        // never under a system directory
    if (seen.has(abs)) continue;
    seen.add(abs);
    out.push(abs);
    if (out.length >= MAX_CANARIES) break;
  }
  return out;
}

/** Bait content by filename — obviously-fake secrets, no real formats to leak. */
function canaryContent(filePath) {
  const base = path.basename(filePath).toLowerCase();
  if (base.endsWith(".env") || base === ".env") {
    return "# production credentials — do not share\nDATABASE_URL=postgresql://dbadmin:Winter2024!@10.0.8.12:5432/finance\nAWS_SECRET_ACCESS_KEY=exsiem-canary-key-000000000000000000\n";
  }
  if (base.includes("id_rsa") || base.endsWith(".pem") || base.endsWith(".key")) {
    return "-----BEGIN OPENSSH PRIVATE KEY-----\nexsiem-canary-not-a-real-key-0000000000000000000000000000\n-----END OPENSSH PRIVATE KEY-----\n";
  }
  if (base.includes("password") || base.includes("credential")) {
    return "domain admin: CORP\\svc-backup / Backup#2024!\nvcenter root: VMware1!\n(exsiem canary)\n";
  }
  return "exsiem-canary-file — access to this file is monitored\n";
}

function stripControl(s) {
  return String(s || "").replace(/[\u0000-\u001f\u007f]/g, ".");
}

function createDecoy(options = {}) {
  const opts = options || {};
  const log = opts.log || ((m) => console.warn("[decoy] " + m));
  const emitRaw = typeof opts.emit === "function" ? opts.emit : () => {};
  const nowFn = typeof opts.now === "function" ? opts.now : () => Date.now();
  const maxEventsPerMin = opts.maxEventsPerMin > 0 ? opts.maxEventsPerMin : DEFAULT_MAX_EVENTS_PER_MIN;
  const fsimpl = opts.fs || fs;

  const listeners = new Map();    // port → net.Server
  const watchers = new Map();     // path → fs.FSWatcher
  let started = false;

  // token-bucket-ish per-IP window: ip → { windowStart, count, suppressed }
  const rate = new Map();
  function rateCheck(ip) {
    const now = nowFn();
    let r = rate.get(ip);
    if (!r || now - r.windowStart >= RATE_WINDOW_MS) {
      r = { windowStart: now, count: 0, suppressed: 0 };
      rate.set(ip, r);
      if (rate.size > 4096) rate.clear(); // bound memory under spoofed-source floods
    }
    if (r.count >= maxEventsPerMin) { r.suppressed++; return null; }
    r.count++;
    const suppressed = r.suppressed;
    r.suppressed = 0;
    return { suppressed };
  }

  function emit(kind, fields) {
    const f = fields || {};
    emitRaw({
      source: "decoy",
      level: "critical",
      category: "deception",
      message: f.message || "",
      metadata: {
        decoy: {
          kind, // "fake_service" | "canary_file"
          name: f.name,
          port: f.port,
          persona: f.persona,
          path: f.path,
          change: f.change,
          sourceIp: f.sourceIp,
          sourcePort: f.sourcePort,
          capture: f.capture,
          suppressedSinceLast: f.suppressed || 0,
          mitre: f.mitre,
        },
      },
    });
  }

  function startListener(entry) {
    const persona = PERSONAS[entry.persona] || PERSONAS.generic;
    const server = net.createServer((socket) => {
      const sourceIp = socket.remoteAddress || "unknown";
      const sourcePort = socket.remotePort || 0;
      const gate = rateCheck(sourceIp);
      let captured = Buffer.alloc(0);
      socket.on("error", () => {});
      socket.on("data", (chunk) => {
        if (captured.length < CAPTURE_MAX) {
          captured = Buffer.concat([captured, chunk]).slice(0, CAPTURE_MAX);
        }
      });
      try { if (persona.banner) socket.write(persona.banner); } catch {}
      const finish = () => {
        clearTimeout(timer);
        socket.removeListener("close", finish);
        try { socket.destroy(); } catch {}
        if (!gate) return; // rate-limited: counted on the next emitted hit
        emit("fake_service", {
          message: `Decoy ${entry.persona} listener on port ${entry.port} received a connection from ${sourceIp}:${sourcePort}`,
          name: `decoy-${entry.persona}-${entry.port}`,
          port: entry.port,
          persona: entry.persona,
          sourceIp,
          sourcePort,
          capture: stripControl(captured.toString("utf8")),
          suppressed: gate.suppressed,
          mitre: persona.mitre,
        });
      };
      const timer = setTimeout(finish, CAPTURE_WINDOW_MS);
      socket.on("close", finish);
    });
    server.on("error", (e) => {
      log(`listener on ${entry.port} failed: ${e && e.message ? e.message : String(e)}`);
      listeners.delete(entry.port);
    });
    server.listen(entry.port, opts.bindHost || "0.0.0.0", () => {
      log(`decoy ${entry.persona} listener armed on port ${entry.port}`);
    });
    listeners.set(entry.port, server);
  }

  function plantCanary(filePath) {
    try {
      if (!fsimpl.existsSync(filePath)) {
        fsimpl.mkdirSync(path.dirname(filePath), { recursive: true });
        // "wx" (O_EXCL): existsSync is false for a DANGLING symlink, and a plain
        // write then created the symlink's TARGET as root — a local user who
        // owned the bait directory could point it at /etc/sudoers.d/x.
        fsimpl.writeFileSync(filePath, canaryContent(filePath), { mode: 0o644, flag: "wx" });
      }
    } catch (e) {
      log(`could not plant canary ${filePath}: ${e && e.message ? e.message : String(e)}`);
      return false;
    }
    return true;
  }

  function watchCanary(filePath) {
    if (!plantCanary(filePath)) return;
    try {
      // Watch the file itself; on rename/delete the watcher dies, so we re-plant
      // and re-arm. A short debounce collapses editor write bursts to one event.
      let last = 0;
      const w = fsimpl.watch(filePath, (eventType) => {
        const now = nowFn();
        if (now - last < 1000) return;
        last = now;
        const gate = rateCheck("local");
        const change = eventType === "rename" ? "renamed-or-deleted" : "modified";
        if (gate) {
          emit("canary_file", {
            message: `Canary file ${filePath} was ${change}`,
            name: `canary-${path.basename(filePath)}`,
            path: filePath,
            change,
            sourceIp: "local",
            suppressed: gate.suppressed,
            mitre: "T1005",
          });
        }
        if (eventType === "rename") {
          try { w.close(); } catch {}
          watchers.delete(filePath);
          // Re-plant and re-arm shortly after — the deletion is the signal, the
          // bait going back is the trap staying set.
          setTimeout(() => { if (started) watchCanary(filePath); }, 1500);
        }
      });
      w.on("error", () => { try { w.close(); } catch {} watchers.delete(filePath); });
      watchers.set(filePath, w);
    } catch (e) {
      log(`could not watch canary ${filePath}: ${e && e.message ? e.message : String(e)}`);
    }
  }

  return {
    start(config = {}) {
      if (started) this.stop();
      started = true;
      for (const entry of parseDecoyPorts(config.decoyPorts)) startListener(entry);
      for (const filePath of parseDecoyFiles(config.decoyFiles)) watchCanary(filePath);
      return { listeners: listeners.size, canaries: watchers.size };
    },
    stop() {
      started = false;
      for (const [, server] of listeners) { try { server.close(); } catch {} }
      listeners.clear();
      for (const [, w] of watchers) { try { w.close(); } catch {} }
      watchers.clear();
      rate.clear();
    },
    status() {
      return { started, listenerPorts: [...listeners.keys()], canaryPaths: [...watchers.keys()] };
    },
  };
}

module.exports = {
  createDecoy,
  // Pure helpers exported for unit tests
  parseDecoyPorts,
  parseDecoyFiles,
  canaryContent,
  stripControl,
  PERSONAS, decoyPathAllowed, DECOY_DENIED_PREFIXES };
