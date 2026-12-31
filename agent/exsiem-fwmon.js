/**
 * ExSIEM host-firewall monitor (MITRE Impair Defenses: Disable or Modify System
 * Firewall — T1562.004).
 *
 * Turning the host firewall OFF, or quietly punching an inbound ALLOW hole in it,
 * is one of the cleanest defense-evasion / backdoor-exposure moves an attacker
 * can make: it is a single command, it survives a reboot, and it opens the door
 * for a listener / C2 implant without dropping a file FIM would catch. No existing
 * ExSIEM module watched the firewall POSTURE itself — FIM sees a config file
 * change once, and the network monitor sees a connection after the fact, but
 * nothing tied "the firewall was disabled" or "a new inbound allow rule appeared"
 * into ONE cross-OS stream. This module snapshots the firewall state per platform
 * every poll, baselines it on the first cycle (silently, like a FIM baseline), and
 * from then on emits a high-signal event when the firewall is DISABLED, a warning
 * when an inbound ALLOW rule is ADDED or REMOVED (a flushed ruleset is also
 * evasion), and a low-noise info event when it is RE-ENABLED. Every change is
 * normalized and mapped to MITRE ATT&CK T1562.004.
 *
 * The normalized per-poll state captures TWO things:
 *   1. Firewall enabled/disabled — a per-profile/backend boolean map (e.g. ufw
 *      active, each Windows profile ON/OFF, the macOS application firewall state).
 *   2. Inbound ALLOW rules — a set of { proto, port, action:'allow', direction:
 *      'in', source } records keyed by a stable key so they diff cleanly.
 *
 * Sources per platform (each collector is best-effort and independently wrapped —
 * a broken/absent tool warns once and yields nothing; the best available backend
 * wins):
 *   Linux:
 *     • `ufw status verbose` — "Status: active/inactive" + the ALLOW rule table
 *       (parsed by parseUfwStatus). Preferred when present (explicit posture).
 *     • else `iptables-save` / `iptables -S` — the INPUT chain policy (ACCEPT vs
 *       DROP tells you posture) + `-A INPUT ... -j ACCEPT --dport N` inbound allows
 *       (parsed by parseIptablesSave). Heuristic: the firewall is "disabled" when
 *       the INPUT policy is ACCEPT AND there is no restrictive (DROP/REJECT) rule.
 *     • else `firewall-cmd --state` for firewalld (running == enabled; rules are
 *       not enumerated for firewalld — posture only).
 *   Windows (via netsh — ships on every edition):
 *     • `netsh advfirewall show allprofiles state` → per-profile State ON/OFF
 *       (parseNetshProfiles). A profile flipped OFF is the high-signal disable.
 *     • `netsh advfirewall firewall show rule name=all dir=in` → inbound rules;
 *       kept when Enabled=Yes + Action=Allow, normalized by Protocol+LocalPort
 *       (parseNetshRules).
 *   macOS (best-effort):
 *     • `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` →
 *       enabled/disabled (parseSocketfilterState).
 *     • `pfctl -sr` best-effort for pf `pass in ... port N` allow rules
 *       (parsePfRules). Minimal.
 *
 * Poll-driven only (isPollDriven() === true): the agent drives poll() on a
 * managed interval, exactly like exsiem-usbmon.js / exsiem-identity.js. It is
 * strictly READ-ONLY — it only enumerates firewall state; it NEVER adds, removes,
 * enables, disables or otherwise modifies a rule or the firewall. Emits are
 * rate-limited with a periodic dropped-count summary (same approach as usbmon).
 *
 * NOTE: firewall state — like a USB device — is NOT a process / connection /
 * container, so (as with exsiem-usbmon.js) this module does NOT feed the
 * pre-detection evalProcess. There is no live cmdline / subject to rule-match on a
 * firewall posture; it only emits normalized firewall-change events. OFF BY
 * DEFAULT.
 *
 * Zero dependencies (Node core only). All impurity (exec, fs reads, clock, emit)
 * is injectable via createFwMon() so the enumeration / parse / diff logic is fully
 * unit-testable without a live OS — same testability pattern as exsiem-usbmon.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_EXEC_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_RECORDS = 4096;      // rule records enumerated per cycle
const DEFAULT_MAX_EVENTS_PER_SEC = 20; // emit cap; excess is summarized
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000;
const MAX_FIELD_LEN = 256;             // per-record string field cap

// MITRE ATT&CK technique names for every technique this module surfaces.
// Disabling the firewall or altering its ruleset is Impair Defenses: Disable or
// Modify System Firewall (T1562.004), a sub-technique of Impair Defenses (T1562).
const TECHNIQUES = {
  "T1562": "Impair Defenses",
  "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
};

// The default technique attributed to every firewall change this module emits.
const DEFAULT_TECHNIQUE_ID = "T1562.004";

/** The MITRE fields an event carries when the change IS the technique. */
function techniqueFields() {
  return {
    techniqueId: DEFAULT_TECHNIQUE_ID,
    techniqueName: TECHNIQUES[DEFAULT_TECHNIQUE_ID],
    mitre: { techniqueId: DEFAULT_TECHNIQUE_ID, techniqueName: TECHNIQUES[DEFAULT_TECHNIQUE_ID] },
  };
}

/** Technique family from a (sub-)technique id ("T1562.004" → "T1562"). */
function techniqueFamily(id) {
  const s = String(id || "");
  const dot = s.indexOf(".");
  return dot === -1 ? s : s.slice(0, dot);
}

/** Clamp a string field to MAX_FIELD_LEN, collapsing whitespace. Null-safe. */
function clampField(s) {
  if (s == null) return null;
  const t = String(s).replace(/\s+/g, " ").trim();
  if (!t) return null;
  return t.length > MAX_FIELD_LEN ? t.slice(0, MAX_FIELD_LEN) : t;
}

/**
 * Build a normalized inbound-allow rule record. proto is lower-cased (tcp/udp/
 * any); port is a string ("22", "6000:6010") or null (any port); source is null
 * for an "anywhere" source; dest is null for an unrestricted destination. A
 * STABLE key (direction|proto|port|source|dest) lets the SAME rule re-poll
 * without churning as add+remove. Never throws.
 */
function makeRule(fields) {
  const f = fields || {};
  const proto = clampField(f.proto);
  const port = clampField(f.port);
  const source = clampField(f.source);
  const dest = clampField(f.dest);
  const direction = f.direction === "out" ? "out" : "in";
  const rec = {
    proto: proto ? String(proto).toLowerCase() : "any",
    port: port || null,
    action: "allow",
    direction,
    source: source || null,
    dest: dest || null,
  };
  // The DESTINATION is part of a rule's identity: "allow tcp/8080 to 10.0.0.5"
  // and "allow tcp/8080 to 10.0.0.9" are different exposures. Leaving it out of
  // the key made them collide, so `enumerate()`'s dedupe silently discarded the
  // second and diffFirewall saw no change — a newly-added inbound allow rule
  // produced no event at all.
  rec.key = `${rec.direction}|allow|${rec.proto}|${rec.port || "any"}|${rec.source || "any"}|${rec.dest || "any"}`;
  if (f.name != null) rec.name = clampField(f.name);
  return rec;
}

// ── Pure parsing helpers (exported for tests) ─────────────────────────────────

/**
 * Split a ufw "To" column into { proto, port, dest }.
 *
 * The column is `[<destination> ]<port>[/<proto>][ on <iface>]`, or a bare
 * destination / app-profile name with no port at all ("Anywhere", "OpenSSH").
 * The port must therefore be anchored to the LAST whitespace-separated token,
 * not matched anywhere in the string: `to.match(/(\d+(?::\d+)?)/)` on
 * "10.0.0.5 8080/tcp" returns the first IP octet, **10**, so every dest-IP rule
 * on a 10.x host parsed as port 10 and collapsed onto one key — a newly-added
 * inbound allow rule was deduped away and emitted no event — while the events
 * that did fire reported the wrong port to the SIEM.
 */
function parseUfwTo(to) {
  let t = String(to || "").trim();
  // "22/tcp on eth0" — the interface qualifier is not part of the destination.
  const ifM = t.match(/\s+on\s+\S+$/i);
  if (ifM) t = t.slice(0, t.length - ifM[0].length).trim();

  const parts = t.split(/\s+/).filter(Boolean);
  let proto = "any", port = null, dest = null;
  if (parts.length) {
    const last = parts[parts.length - 1];
    // A port spec is digits, optionally a range, optionally /tcp|/udp — nothing
    // else. An IPv4 dest ("10.0.0.5") has dots and an IPv6 dest ("2001:db8::1")
    // has non-digits, so neither can be mistaken for one.
    const pm = last.match(/^(\d{1,5}(?::\d{1,5})?)(?:\/(tcp|udp))?$/i);
    if (pm) {
      port = pm[1];
      if (pm[2]) proto = pm[2].toLowerCase();
      parts.pop();
    }
    if (parts.length) {
      const d = parts.join(" ");
      if (!/^anywhere$/i.test(d)) dest = d;
    }
  }
  return { proto, port, dest };
}

/**
 * Parse `ufw status` / `ufw status verbose` / `ufw status numbered` text into
 * { enabled, rules }. `enabled` is true for "Status: active", false for
 * "Status: inactive", null when neither appears. `rules` is the list of INBOUND
 * ALLOW rules (normalized via makeRule) — only ALLOW is kept (DENY/REJECT/LIMIT
 * are protective, not exposure). IPv6 duplicate rows collapse to the same key.
 * Never throws.
 */
function parseUfwStatus(text) {
  const t = String(text || "");
  let enabled = null;
  const statusM = t.match(/Status:\s*(active|inactive)/i);
  if (statusM) enabled = statusM[1].toLowerCase() === "active";

  const rules = [];
  for (const raw of t.split("\n")) {
    let line = raw.replace(/\r$/, "").trim();
    if (!line) continue;
    // Drop a leading "[ N]" numbered-mode prefix.
    line = line.replace(/^\[\s*\d+\s*\]\s*/, "");
    // <To> <ACTION>[ IN|OUT] <From>. Only ALLOW rules matter here.
    const m = line.match(/^(.*?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT))?\s+(.+)$/i);
    if (!m) continue;
    if (m[2].toUpperCase() !== "ALLOW") continue;
    const direction = m[3] ? m[3].toLowerCase() : "in"; // ufw To/From table is inbound
    if (direction !== "in") continue;
    const to = m[1].replace(/\(v6\)/i, "").trim();
    const from = m[4].replace(/\(v6\)/i, "").trim();
    const { proto, port, dest } = parseUfwTo(to);
    // "Anywhere" (and "Anywhere (v6)") means no source restriction.
    const source = /^anywhere\b/i.test(from) || from === "" ? null : from;
    rules.push(makeRule({ proto, port, source, dest, direction: "in" }));
  }
  return { enabled, rules };
}

/**
 * Parse `iptables-save` / `iptables -S` text into { policy, enabled, rules }.
 * `policy` is the INPUT chain default policy (ACCEPT/DROP/REJECT, default ACCEPT
 * when absent). `rules` is the list of INBOUND ALLOW rules — `-A INPUT ... -j
 * ACCEPT` lines that carry a --dport (a service being allowed in). `enabled`
 * applies the documented heuristic: the firewall is DISABLED only when the INPUT
 * policy is ACCEPT AND there is no restrictive (DROP/REJECT) rule in INPUT; a DROP
 * policy, or an explicit deny rule, means the firewall is doing its job. Never
 * throws.
 */
function parseIptablesSave(text) {
  const t = String(text || "");
  let policy = null;
  let hasRestrictive = false;
  const rules = [];
  for (const raw of t.split("\n")) {
    const line = raw.replace(/\r$/, "").trim();
    if (!line) continue;
    // Policy line: ":INPUT DROP [0:0]" (iptables-save) or "-P INPUT DROP" (-S).
    const polM = line.match(/^:INPUT\s+(\S+)/) || line.match(/^-P\s+INPUT\s+(\S+)/);
    if (polM) { policy = polM[1].toUpperCase(); continue; }
    if (!/^-A\s+INPUT\b/.test(line)) continue;         // only INPUT chain rules
    const targetM = line.match(/-j\s+(\S+)/);
    const target = targetM ? targetM[1].toUpperCase() : null;
    if (target === "DROP" || target === "REJECT") hasRestrictive = true;
    if (target !== "ACCEPT") continue;
    const dportM = line.match(/--dports?\s+(\S+)/);
    if (!dportM) continue;                             // no dport → not a service allow
    const protoM = line.match(/-p\s+(\S+)/);
    const srcM = line.match(/-s\s+(\S+)/);
    const proto = protoM ? protoM[1].toLowerCase() : "any";
    rules.push(makeRule({ proto, port: dportM[1], source: srcM ? srcM[1] : null, direction: "in" }));
  }
  const pol = policy || "ACCEPT";                      // kernel default INPUT policy
  const enabled = pol !== "ACCEPT" || hasRestrictive;
  return { policy: pol, enabled, rules };
}

/**
 * Parse `netsh advfirewall show allprofiles state` into a { Domain, Private,
 * Public } → boolean map (true == State ON). Tracks the current "<Name> Profile
 * Settings:" header and the following "State  ON|OFF" line. Never throws.
 */
function parseNetshProfiles(text) {
  const profiles = {};
  let current = null;
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    const hdr = line.match(/^\s*(Domain|Private|Public)\s+Profile\s+Settings\s*:?/i);
    if (hdr) {
      current = hdr[1].charAt(0).toUpperCase() + hdr[1].slice(1).toLowerCase();
      continue;
    }
    const st = line.match(/^\s*State\s+(ON|OFF)\b/i);
    if (st && current) {
      profiles[current] = st[1].toUpperCase() === "ON";
      current = null;
    }
  }
  return profiles;
}

/**
 * Parse `netsh advfirewall firewall show rule name=all dir=in` into a list of
 * normalized inbound ALLOW rules. The output is a set of "Key: Value" blocks
 * separated by "Rule Name:" lines; a block is kept only when Enabled=Yes,
 * Action=Allow and Direction=In, normalized by Protocol + LocalPort (RemoteIP
 * becomes the source when it is not "Any"). Never throws.
 */
function parseNetshRules(text) {
  const t = String(text || "");
  const out = [];
  let block = null;
  const flush = () => {
    if (!block) return;
    const enabled = /^yes$/i.test(block.Enabled || "");
    const action = String(block.Action || "").toLowerCase();
    const dir = String(block.Direction || "").toLowerCase();
    if (enabled && action === "allow" && dir === "in") {
      const proto = block.Protocol ? String(block.Protocol).toLowerCase() : "any";
      const portRaw = block.LocalPort && !/^any$/i.test(block.LocalPort) ? block.LocalPort : null;
      const src = block.RemoteIP && !/^any$/i.test(block.RemoteIP) ? block.RemoteIP : null;
      out.push(makeRule({ proto, port: portRaw, source: src, direction: "in", name: block["Rule Name"] }));
    }
    block = null;
  };
  for (const raw of t.split("\n")) {
    const line = raw.replace(/\r$/, "");
    const m = line.match(/^\s*([A-Za-z][A-Za-z ]*?)\s*:\s*(.*)$/);
    if (!m) continue;
    const key = m[1].trim();
    const val = m[2].trim();
    if (/^Rule Name$/i.test(key)) { flush(); block = { "Rule Name": val }; continue; }
    if (!block) continue;
    // Normalize the field names we care about to a canonical casing.
    if (/^Enabled$/i.test(key)) block.Enabled = val;
    else if (/^Direction$/i.test(key)) block.Direction = val;
    else if (/^Action$/i.test(key)) block.Action = val;
    else if (/^Protocol$/i.test(key)) block.Protocol = val;
    else if (/^LocalPort$/i.test(key)) block.LocalPort = val;
    else if (/^RemoteIP$/i.test(key)) block.RemoteIP = val;
  }
  flush();
  return out;
}

/**
 * Parse `socketfilterfw --getglobalstate` text into a boolean (true == enabled),
 * or null when the state can't be read. Matches "State = 1"/"State = 0" and the
 * "Firewall is enabled/disabled" phrasing. Never throws.
 */
function parseSocketfilterState(text) {
  const t = String(text || "");
  const stM = t.match(/State\s*=\s*(\d+)/i);
  if (stM) return parseInt(stM[1], 10) > 0;
  if (/firewall is enabled/i.test(t)) return true;
  if (/firewall is disabled/i.test(t)) return false;
  return null;
}

/**
 * Parse `pfctl -sr` (pf ruleset) text into a list of normalized inbound ALLOW
 * rules — `pass in ... port N` lines. Best-effort / minimal: `block` lines are
 * ignored, only `pass in` with a port yields a rule. Never throws.
 */
function parsePfRules(text) {
  const out = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "").trim();
    if (!line || line.startsWith("#")) continue;
    if (!/^pass\s+in\b/i.test(line)) continue;        // inbound pass (allow) only
    const protoM = line.match(/\bproto\s+(tcp|udp)\b/i);
    const portM = line.match(/\bport\s*=?\s*(\d+(?::\d+)?)/i);
    if (!portM) continue;                             // require a port to be a service allow
    const proto = protoM ? protoM[1].toLowerCase() : "any";
    out.push(makeRule({ proto, port: portM[1], source: null, direction: "in" }));
  }
  return out;
}

/**
 * Diff two normalized firewall states. Each state is
 *   { backend, profiles: { name: bool }, rules: [makeRule…] }.
 * Returns { disabled, enabled, rulesAdded, rulesRemoved, flushed } where each
 * profile/rule element carries a `changeType`:
 *   • a profile that went enabled→disabled → disabled (highest signal)
 *   • a profile that went disabled→enabled → enabled
 *   • a rule key present now but not before → rule-added
 *   • a rule key present before but not now → rule-removed
 * Only profiles present in BOTH states are compared, so switching backend does not
 * churn. `flushed` is true when the ruleset went from non-empty to EMPTY (a whole
 * protective ruleset dropped — treated as evasion, not a benign single removal).
 * Pure; the caller handles rate-limiting + event building. Never throws.
 */
function diffFirewall(prev, curr) {
  const p = prev && typeof prev === "object" ? prev : {};
  const c = curr && typeof curr === "object" ? curr : {};
  const pProfiles = p.profiles && typeof p.profiles === "object" ? p.profiles : {};
  const cProfiles = c.profiles && typeof c.profiles === "object" ? c.profiles : {};
  const pRules = Array.isArray(p.rules) ? p.rules : [];
  const cRules = Array.isArray(c.rules) ? c.rules : [];
  const backend = c.backend || p.backend || null;

  const disabled = [];
  const enabled = [];
  for (const name of Object.keys(cProfiles)) {
    if (!Object.prototype.hasOwnProperty.call(pProfiles, name)) continue; // only compare shared
    const before = pProfiles[name];
    const after = cProfiles[name];
    if (before === true && after === false) {
      disabled.push({ backend, profile: name, changeType: "disabled" });
    } else if (before === false && after === true) {
      enabled.push({ backend, profile: name, changeType: "enabled" });
    }
  }

  // Two backends' rule lists are two vocabularies (ufw switched on or off
  // moves the monitor between ufw and iptables): the profile change is the
  // event; diffing the lists would call every rule of one "added" or
  // "removed" in the other.
  if (p.backend && c.backend && p.backend !== c.backend) {
    return { disabled, enabled, rulesAdded: [], rulesRemoved: [], flushed: false };
  }
  const pKeys = new Map();
  for (const r of pRules) if (r && r.key) pKeys.set(r.key, r);
  const cKeys = new Map();
  for (const r of cRules) if (r && r.key) cKeys.set(r.key, r);

  const rulesAdded = [];
  const rulesRemoved = [];
  for (const [key, r] of cKeys) {
    if (!pKeys.has(key)) rulesAdded.push({ ...r, backend, changeType: "rule-added" });
  }
  for (const [key, r] of pKeys) {
    if (!cKeys.has(key)) rulesRemoved.push({ ...r, backend, changeType: "rule-removed" });
  }
  const flushed = pKeys.size > 0 && cKeys.size === 0;
  return { disabled, enabled, rulesAdded, rulesRemoved, flushed };
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * @param {{
 *   platform?: string,
 *   pollSecs?: number,
 *   maxEventsPerSec?: number,
 *   maxRecords?: number,
 *   now?: () => number,
 *   log?: (msg: string) => void,
 *   emit?: (event: object) => void,
 *   exec?: (cmd: string, timeoutMs: number) => string,
 *   readFileSync?: (p: string) => string,
 *   existsSync?: (p: string) => boolean,
 * }} options
 */
function createFwMon(options = {}) {
  const platform = options.platform || process.platform;
  const pollSecs = options.pollSecs > 0 ? options.pollSecs : 120;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const maxRecords = options.maxRecords > 0 ? options.maxRecords : DEFAULT_MAX_RECORDS;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[firewall-monitor] " + m));
  const emitRaw = typeof options.emit === "function" ? options.emit : () => {};

  const deps = {
    exec: options.exec || ((cmd, timeoutMs) => {
      try {
        return execSync(cmd, {
          encoding: "utf8",
          timeout: timeoutMs,
          maxBuffer: 16 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch (e) {
        // A non-zero exit (missing tool / no ruleset) has no usable stdout; ""
        // degrades the collector honestly rather than throwing.
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFileSync: options.readFileSync || ((p) => fs.readFileSync(p, "utf8")),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
  };

  // ── State ──
  let source = null;
  let baseline = null;      // normalized state — null until the first poll seeds it
  let started = false;

  // Rate-limit state (same shape as usbmon/identity).
  let rateWindowStart = now();
  let rateCount = 0;
  let dropped = 0;
  let lastDropSummaryAt = 0;

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  // ── Safe dep helpers (never throw) ──
  function safeExec(cmd, name) {
    try { return String(deps.exec(cmd, execTimeoutMs) || ""); }
    catch (e) { warnOnce(name, e); return ""; }
  }

  // ── Rate limiting ──
  function rateAllows() {
    const t = now();
    if (t - rateWindowStart >= 1000) { rateWindowStart = t; rateCount = 0; }
    if (rateCount >= maxEventsPerSec) return false;
    rateCount++;
    return true;
  }
  function maybeEmitDropSummary() {
    const t = now();
    if (dropped > 0 && t - lastDropSummaryAt >= RATE_SUMMARY_MIN_INTERVAL_MS) {
      const n = dropped;
      dropped = 0;
      lastDropSummaryAt = t;
      try {
        emitRaw({
          message: `firewall: rate limit exceeded — dropped ${n} change${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "firewall",
          level: "warning",
          category: "firewall",
          timestamp: new Date(t).toISOString(),
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // ── Linux collector ─────────────────────────────────────────────────────────
  function collectLinux() {
    // 1. ufw — the explicit posture surface (preferred when it reports a status).
    const ufwText = safeExec("ufw status verbose", "ufw");
    const ufw = parseUfwStatus(ufwText);
    if (ufw.enabled === true) {
      return { backend: "ufw", profiles: { ufw: true }, rules: ufw.rules };
    }
    // 2. iptables — INPUT policy + explicit inbound ACCEPT --dport rules. Also
    // when ufw is installed but INACTIVE (Ubuntu's default): iptables is then
    // the firewall in force, and stopping at "ufw: off" left an allow rule
    // added with iptables or nft unreported. The ufw profile is kept, so ufw
    // switched off is still reported as such.
    let iptText = safeExec("iptables-save", "iptables-save");
    if (!iptText.trim()) iptText = safeExec("iptables -S", "iptables-s");
    if (iptText.trim()) {
      const ipt = parseIptablesSave(iptText);
      return { backend: "iptables", profiles: { ...(ufw.enabled === false ? { ufw: false } : {}), iptables: ipt.enabled }, rules: ipt.rules };
    }
    if (ufw.enabled === false) {
      return { backend: "ufw", profiles: { ufw: false }, rules: ufw.rules };
    }
    // 3. firewalld — posture only (running == enabled); rules not enumerated.
    const fwState = safeExec("firewall-cmd --state", "firewall-cmd");
    if (/\b(running|not running)\b/i.test(fwState)) {
      const running = /(^|[^t])\brunning\b/i.test(fwState) && !/not running/i.test(fwState);
      return { backend: "firewalld", profiles: { firewalld: running }, rules: [] };
    }
    return { backend: null, profiles: {}, rules: [] };
  }

  // ── Windows collector ───────────────────────────────────────────────────────
  function collectWindows() {
    const profileText = safeExec("netsh advfirewall show allprofiles state", "netsh-profiles");
    const profiles = parseNetshProfiles(profileText);
    const ruleText = safeExec("netsh advfirewall firewall show rule name=all dir=in", "netsh-rules");
    const rules = parseNetshRules(ruleText);
    return { backend: "netsh", profiles, rules };
  }

  // ── macOS collector ─────────────────────────────────────────────────────────
  function collectMac() {
    const sfw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    const stateText = safeExec(`${sfw} --getglobalstate`, "socketfilterfw");
    const enabled = parseSocketfilterState(stateText);
    const profiles = {};
    if (enabled !== null) profiles.alf = enabled;
    // pf allow rules are best-effort — pfctl needs privilege and may yield nothing.
    const pfText = safeExec("pfctl -sr", "pfctl");
    const rules = parsePfRules(pfText);
    return { backend: "socketfilterfw", profiles, rules };
  }

  // ── Enumeration dispatch ──────────────────────────────────────────────────
  /**
   * Snapshot the current firewall state for this platform into a normalized
   * { backend, profiles, rules } object. Never throws: the collector is wrapped;
   * a failure warns once and yields an empty state. The rule list is deduped by
   * key and capped at maxRecords.
   */
  function enumerate() {
    let state = { backend: null, profiles: {}, rules: [] };
    try {
      if (platform === "linux") state = collectLinux();
      else if (platform === "win32") state = collectWindows();
      else if (platform === "darwin") state = collectMac();
    } catch (e) {
      warnOnce("enumerate", e);
      state = { backend: null, profiles: {}, rules: [] };
    }
    if (!state || typeof state !== "object") state = { backend: null, profiles: {}, rules: [] };
    if (!state.profiles || typeof state.profiles !== "object") state.profiles = {};
    // Dedupe rules by stable key and cap.
    const seen = new Set();
    const deduped = [];
    for (const r of Array.isArray(state.rules) ? state.rules : []) {
      if (!r || !r.key || seen.has(r.key)) continue;
      seen.add(r.key);
      deduped.push(r);
      if (deduped.length >= maxRecords) break;
    }
    state.rules = deduped;
    return state;
  }

  // ── Event emit ──────────────────────────────────────────────────────────────
  /** Emit a firewall PROFILE state change (disabled → error, enabled → info). */
  function emitProfileChange(rec) {
    if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
    const disabled = rec.changeType === "disabled";
    const level = disabled ? "error" : "info";
    const verb = disabled ? "DISABLED" : "re-enabled";
    const label = rec.profile ? `${rec.profile} (${rec.backend})` : String(rec.backend || "firewall");
    // Only a firewall switched OFF is the technique. One switched on is not an
    // attack, and the server promotes any event carrying a technique to an
    // alert — so a re-enable carrying T1562.004 read as "Impair Defenses" on
    // the console. It stays an info event, with no technique.
    const metadata = {
      backend: rec.backend,
      profile: rec.profile,
      changeType: rec.changeType,
      ...(disabled ? techniqueFields() : {}),
    };
    try {
      emitRaw({
        message: `Host firewall ${verb}${disabled ? ` [${DEFAULT_TECHNIQUE_ID} ${TECHNIQUES[DEFAULT_TECHNIQUE_ID]}]` : ""}: ${label}`,
        source: "firewall",
        level,
        category: "firewall",
        timestamp: new Date(now()).toISOString(),
        metadata,
      });
    } catch (e) { warnOnce("emit", e); }
  }

  /**
   * Emit an inbound-allow rule change. A new allow rule is a warning (it may
   * expose a listener). A removed rule is a warning when the whole ruleset was
   * flushed (protective ruleset dropped == evasion), else a low-noise info.
   */
  function emitRuleChange(rec, flushed) {
    if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
    const added = rec.changeType === "rule-added";
    const level = added ? "warning" : (flushed ? "warning" : "info");
    const verb = added ? "added" : "removed";
    const portLabel = `${rec.proto}/${rec.port || "any"}${rec.dest ? ` to ${rec.dest}` : ""}${rec.source ? ` from ${rec.source}` : ""}`;
    const note = added ? " — may expose a listener" : (flushed ? " — protective ruleset flushed" : "");
    const metadata = {
      backend: rec.backend,
      proto: rec.proto,
      port: rec.port,
      action: rec.action,
      direction: rec.direction,
      source: rec.source,
      dest: rec.dest || null,
      key: rec.key,
      changeType: rec.changeType,
      // An added allow rule or a flushed ruleset weakens the firewall; one
      // allow rule removed tightens it, and carries no technique.
      ...(added || flushed ? techniqueFields() : {}),
    };
    if (rec.name) metadata.name = rec.name;
    try {
      emitRaw({
        message: `Host firewall inbound allow rule ${verb}${added || flushed ? ` [${DEFAULT_TECHNIQUE_ID} ${TECHNIQUES[DEFAULT_TECHNIQUE_ID]}]` : ""}: ${portLabel}${note}`,
        source: "firewall",
        level,
        category: "firewall",
        timestamp: new Date(now()).toISOString(),
        metadata,
      });
    } catch (e) { warnOnce("emit", e); }
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────
  /** Arm the module. Firewall monitoring is always poll-driven; "firewall-poll". */
  function start() {
    started = true;
    source = "firewall-poll";
    return source;
  }

  /**
   * One snapshot + diff cycle. The first call seeds the baseline SILENTLY (logs a
   * summary, emits nothing) exactly like a FIM baseline; later calls emit a
   * disabled (error) / re-enabled (info) event per profile that flipped, and a
   * rule-added (warning) / rule-removed (warning|info) event per inbound allow
   * rule that changed. Never throws out.
   */
  function poll() {
    try {
      let state;
      try { state = enumerate(); } catch (e) { warnOnce("enumerate", e); return; }
      if (!state || typeof state !== "object") state = { backend: null, profiles: {}, rules: [] };
      if (baseline === null) {
        baseline = state;
        const profs = Object.keys(state.profiles);
        const enabledCount = profs.filter((n) => state.profiles[n] === true).length;
        log(`baseline established: backend=${state.backend || "none"}, ${profs.length} profile${profs.length === 1 ? "" : "s"} (${enabledCount} enabled), ${state.rules.length} inbound allow rule${state.rules.length === 1 ? "" : "s"}`);
        return;
      }
      const { disabled, enabled, rulesAdded, rulesRemoved, flushed } = diffFirewall(baseline, state);
      for (const r of disabled) emitProfileChange(r);
      for (const r of enabled) emitProfileChange(r);
      for (const r of rulesAdded) emitRuleChange(r, flushed);
      for (const r of rulesRemoved) emitRuleChange(r, flushed);
      baseline = state;
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** Firewall monitoring is always agent-driven on a managed interval. */
  function isPollDriven() { return true; }

  /** Stop the module. No timers/rules are owned, so this only clears state. */
  function stop() {
    started = false;
    baseline = null;
  }

  return {
    start,
    stop,
    poll,
    isPollDriven,
    getSource: () => source,
    isStarted: () => started,
    pollSecs: () => pollSecs,
    baselineSize: () => (baseline ? (Object.keys(baseline.profiles).length + baseline.rules.length) : 0),
    // Test / introspection hooks
    enumerate,
  };
}

module.exports = {
  createFwMon,
  TECHNIQUES,
  DEFAULT_TECHNIQUE_ID,
  DEFAULT_MAX_EVENTS_PER_SEC,
  // Pure helpers exported for unit tests
  parseUfwTo,
  parseUfwStatus,
  parseIptablesSave,
  parseNetshProfiles,
  parseNetshRules,
  parseSocketfilterState,
  parsePfRules,
  diffFirewall,
  makeRule,
  techniqueFamily,
};
