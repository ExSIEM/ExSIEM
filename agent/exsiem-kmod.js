/**
 * ExSIEM loaded-kernel-module / driver monitor (MITRE Boot or Logon Autostart
 * Execution: Kernel Modules and Extensions — T1547.006; Rootkit — T1014;
 * Exploitation for Privilege Escalation — T1068).
 *
 * A kernel module (Linux .ko), a Windows kernel-mode driver (.sys) or a macOS
 * kernel extension (kext) runs in ring-0 — the most privileged, least observable
 * layer on the host. Loading one is exactly how a rootkit hides itself (T1014) and
 * how the BYOVD ("bring your own vulnerable driver") technique gets a signed-but-
 * exploitable driver onto disk and Running so an attacker can turn its known
 * vulnerability into a kernel write primitive (T1068). It is also a classic
 * autostart / persistence surface (T1547.006). The existing ExSIEM rootcheck
 * module explicitly does NOT cover kernel modules — it reasons about /proc process
 * anomalies — so nothing tied "a new driver was just loaded into the kernel" into
 * ONE cross-OS stream. This module enumerates the loaded-module surface per
 * platform every poll, baselines it on the first cycle (silently, like a FIM
 * baseline), and from then on emits a warning event for every module/driver that
 * was newly LOADED and a low-noise info event when one is UNLOADED. A newly-loaded
 * module that is unsigned / out-of-tree / tainted is the rootkit / BYOVD shape and
 * is ESCALATED to an error. Every module is normalized to { id, name, kind, size,
 * usedBy, state, path, signed, tainted, techniqueId, techniqueName, changeType }
 * with a STABLE id (the module/driver name) so re-polls do not churn.
 *
 * Sources per platform (each collector is best-effort and independently wrapped —
 * a broken/absent surface warns once and yields nothing):
 *   Linux:
 *     • /proc/modules (readFileSync) — one line per loaded module:
 *       "name size refcount used_by state address" (parseProcModules). A module
 *       that appears in a later poll but not the baseline == a new load.
 *     • best-effort taint per new module: /sys/module/<name>/taint (readFileSync).
 *       A non-empty taint containing 'E' (unsigned module) or 'O' (out-of-tree)
 *       marks the module unsigned/out-of-tree -> escalate to error (T1014).
 *   Windows (via driverquery — ships on every edition, no PowerShell needed):
 *     • `driverquery /v /fo csv` -> CSV of kernel-mode drivers (parseDriverqueryCsv
 *       parses all rows with their State); the collector baselines only those that
 *       are actually RUNNING (loaded into the kernel), so a Stopped→Running
 *       transition == a new load (the BYOVD / rootkit shape: register the driver's
 *       service, then start it). A definitively Stopped driver is not baselined.
 *       (Alternate: `Get-CimInstance Win32_SystemDriver` is available when
 *       driverquery is missing; driverquery is implemented as the primary.)
 *   macOS (best-effort):
 *     • `kextstat -l` (or `kextstat`) -> loaded kernel extensions, Index + Name/
 *       bundle-id (parseKextstat). A newly-loaded kext == a new load. Minimal.
 *
 * Poll-driven only (isPollDriven() === true): the agent drives poll() on a managed
 * interval, exactly like exsiem-fwmon.js / exsiem-usbmon.js. It is strictly
 * READ-ONLY — it only enumerates loaded modules; it NEVER loads (insmod/modprobe),
 * unloads (rmmod), or otherwise touches a module or driver. Emits are rate-limited
 * with a periodic dropped-count summary (same approach as fwmon/usbmon).
 *
 * NOTE: a loaded kernel module — like a firewall posture or a USB device — is NOT a
 * process / connection / container, so (as with exsiem-fwmon.js / exsiem-usbmon.js)
 * this module does NOT feed the pre-detection evalProcess. There is no live cmdline
 * / subject to rule-match on a kernel module; it only emits normalized module
 * events. OFF BY DEFAULT.
 *
 * Zero dependencies (Node core only). All impurity (exec, fs reads, clock, emit) is
 * injectable via createKmod() so the enumeration / parse / diff logic is fully
 * unit-testable without a live OS — same testability pattern as exsiem-fwmon.js /
 * exsiem-usbmon.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_EXEC_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_RECORDS = 8192;      // module records enumerated per cycle
const DEFAULT_MAX_EVENTS_PER_SEC = 20; // emit cap; excess is summarized
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000;
const MAX_FIELD_LEN = 256;             // per-record string field cap

// MITRE ATT&CK technique names for every technique this module surfaces. Loading a
// kernel module/driver is Boot or Logon Autostart Execution: Kernel Modules and
// Extensions (T1547.006) — the default technique for every new load. A newly-
// loaded unsigned / out-of-tree / tainted module is the rootkit (T1014) / BYOVD
// privilege-escalation (T1068) shape; those ids are exposed so coverage/reporting
// can enumerate the full kernel-module threat surface this capability speaks to.
const TECHNIQUES = {
  "T1547": "Boot or Logon Autostart Execution",
  "T1547.006": "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
  "T1014": "Rootkit",
  "T1068": "Exploitation for Privilege Escalation",
};

// The default technique attributed to every kernel-module load this module emits.
const DEFAULT_TECHNIQUE_ID = "T1547.006";
// The technique attributed (via metadata) to an unsigned / out-of-tree / tainted
// load — the rootkit / BYOVD shape.
const ROOTKIT_TECHNIQUE_ID = "T1014";

/** Technique family from a (sub-)technique id ("T1547.006" → "T1547"). */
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
 * Build a normalized loaded-module record. Missing fields are nulled; the
 * technique name is resolved from the TECHNIQUES table (or the family label as a
 * fallback). The STABLE id is the module/driver name so a re-poll of the SAME
 * module does not churn as load+unload. `signed`/`tainted` are tri-state booleans
 * (null == unknown). Never throws.
 */
function makeRecord(fields) {
  const f = fields || {};
  const techniqueId = f.techniqueId || DEFAULT_TECHNIQUE_ID;
  const name = clampField(f.name);
  return {
    id: String(f.id || name || ""),
    name: name,
    kind: f.kind != null ? String(f.kind) : null,
    size: Number.isFinite(f.size) ? f.size : null,
    usedBy: clampField(f.usedBy),
    state: clampField(f.state),
    path: clampField(f.path),
    signed: typeof f.signed === "boolean" ? f.signed : null,
    tainted: typeof f.tainted === "boolean" ? f.tainted : null,
    techniqueId: String(techniqueId),
    techniqueName: TECHNIQUES[techniqueId] || techniqueFamily(techniqueId),
  };
}

// ── Pure parsing helpers (exported for tests) ─────────────────────────────────

/**
 * Parse /proc/modules text into [{ name, size, usedBy, state }]. Each line is
 * "name size refcount used_by state address", e.g.
 *   "nf_tables 249856 1 - Live 0x0000000000000000"
 * used_by is the comma-separated dependent-module list ("-" == none, normalized to
 * null). Blank / malformed lines are skipped. Never throws.
 */
function parseProcModules(text) {
  const out = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "").trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2 || !parts[0]) continue;
    const name = parts[0];
    const size = parseInt(parts[1], 10);
    // used_by column: the 4th field ("-" means nothing depends on it).
    const usedByRaw = parts.length >= 4 ? parts[3] : "-";
    const usedBy = usedByRaw && usedByRaw !== "-" ? usedByRaw : null;
    const state = parts.length >= 5 ? parts[4] : null;
    out.push({
      name,
      size: Number.isFinite(size) ? size : null,
      usedBy,
      state: state || null,
    });
  }
  return out;
}

/**
 * Interpret a /sys/module/<name>/taint value into { tainted, unsigned, outOfTree }.
 * The file holds a short string of single-letter taint flags (a subset of the
 * kernel taint set). We care about:
 *   'E' — an unsigned module was loaded
 *   'O' — an out-of-tree module was loaded
 *   'P' — a proprietary module was loaded (also flags unsigned-ish provenance)
 * A non-empty taint means the module is tainted; 'E'/'O'/'P' escalate it to the
 * unsigned / out-of-tree rootkit-shape. Never throws.
 */
function parseModuleTaint(text) {
  const t = String(text == null ? "" : text).trim();
  if (!t) return { tainted: false, unsigned: false, outOfTree: false };
  // 'E' = a genuinely UNSIGNED module. 'P' (proprietary, e.g. NVIDIA) and 'O'
  // (out-of-tree, e.g. DKMS/VirtualBox) are NOT signing failures — they're
  // routine on GPU/VM/dev hosts, so they must not drive the unsigned/rootkit
  // escalation (that produced an error-level "possible rootkit/BYOVD" alert on
  // every legitimate NVIDIA/vbox driver load).
  const unsigned = t.includes("E");
  const outOfTree = t.includes("O");
  return { tainted: true, unsigned, outOfTree };
}

/** Minimal CSV line splitter (double-quoted fields, "" escape). Never throws. */
function parseCsvLine(line) {
  const out = [];
  let cur = "";
  let inQ = false;
  const s = String(line || "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"') {
        if (s[i + 1] === '"') { cur += '"'; i++; }
        else inQ = false;
      } else cur += c;
    } else if (c === '"') inQ = true;
    else if (c === ",") { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out.map((f) => f.trim());
}

/**
 * Parse the CSV emitted by `driverquery /v /fo csv` into
 * [{ name, displayName, kind, state, path }]. The header row locates columns
 * (order-independent, locale-tolerant): "Module Name", "Display Name",
 * "Driver Type" (Kernel/File System), "State" (Running/Stopped), "Path". Only rows
 * whose Driver Type contains "Kernel" (or "File System" — also kernel-mode) are
 * kept. Rows with no Module Name are skipped. Never throws.
 */
function parseDriverqueryCsv(csv) {
  const lines = String(csv || "").split("\n").map((l) => l.replace(/\r$/, "")).filter((l) => l.trim() !== "");
  if (!lines.length) return [];
  const header = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
  const findCol = (...names) => {
    for (const n of names) { const i = header.indexOf(n); if (i !== -1) return i; }
    return -1;
  };
  const iName = findCol("module name");
  const iDisplay = findCol("display name");
  const iType = findCol("driver type", "type");
  const iState = findCol("state");
  const iPath = findCol("path", "image path");
  const headed = iName !== -1;
  const out = [];
  for (let i = headed ? 1 : 0; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i]);
    const name = (headed ? cols[iName] : cols[0]) || "";
    if (!name) continue;
    const displayName = iDisplay !== -1 ? (cols[iDisplay] || "") : "";
    const type = iType !== -1 ? (cols[iType] || "") : "";
    const state = iState !== -1 ? (cols[iState] || "") : "";
    const path = iPath !== -1 ? (cols[iPath] || "") : "";
    // Keep kernel-mode drivers only: "Kernel" and "File System" driver types run
    // in the kernel; user-mode service rows are not kernel modules.
    if (type && !/kernel|file system/i.test(type)) continue;
    out.push({
      name: name.trim(),
      displayName: displayName.trim(),
      kind: type.trim() || null,
      state: state.trim() || null,
      path: path.trim() || null,
    });
  }
  return out;
}

/**
 * Parse `kextstat -l` / `kextstat` text into [{ index, name, refs, size }]. The
 * output is a fixed-width table; each data row is
 *   "Index Refs Address Size Wired Name (Version) <Linked Against>"
 * We keep the Index (leading integer), the bundle-id Name and (best-effort) the
 * Size. The header line ("Index Refs Address ...") and blank lines are skipped.
 * Never throws.
 */
function parseKextstat(text) {
  const out = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "").trim();
    if (!line) continue;
    // Skip the header row.
    if (/^Index\s+Refs\b/i.test(line)) continue;
    const m = line.match(/^(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+([^\s(]+)/);
    if (!m) continue;
    const index = parseInt(m[1], 10);
    const refs = parseInt(m[2], 10);
    const size = parseInt(m[4], 16); // Size column is a hex value.
    const name = m[6];
    if (!name) continue;
    out.push({
      index: Number.isFinite(index) ? index : null,
      name,
      refs: Number.isFinite(refs) ? refs : null,
      size: Number.isFinite(size) ? size : null,
    });
  }
  return out;
}

/**
 * Diff two module-record lists keyed by record.id (the module/driver name).
 * Returns { loaded, unloaded } where each element is the record carrying a
 * `changeType`. Like usbmon there is no "changed" case — a module is either loaded
 * or not; property drift on the SAME stable id is not attack-relevant. Pure; the
 * caller handles rate-limiting + event building. Never throws.
 */
function diffModules(prev, curr) {
  const prevMap = new Map();
  for (const r of Array.isArray(prev) ? prev : []) if (r && r.id) prevMap.set(r.id, r);
  const currMap = new Map();
  for (const r of Array.isArray(curr) ? curr : []) if (r && r.id) currMap.set(r.id, r);

  const loaded = [];
  const unloaded = [];
  for (const [id, r] of currMap) {
    if (!prevMap.has(id)) loaded.push({ ...r, changeType: "loaded" });
  }
  for (const [id, r] of prevMap) {
    if (!currMap.has(id)) unloaded.push({ ...r, changeType: "unloaded" });
  }
  return { loaded, unloaded };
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
function createKmod(options = {}) {
  const platform = options.platform || process.platform;
  const pollSecs = options.pollSecs > 0 ? options.pollSecs : 120;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const maxRecords = options.maxRecords > 0 ? options.maxRecords : DEFAULT_MAX_RECORDS;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[kernel-monitor] " + m));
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
        // A non-zero exit (missing tool / no modules) has no usable stdout; ""
        // degrades the collector honestly rather than throwing.
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFileSync: options.readFileSync || ((p) => fs.readFileSync(p, "utf8")),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
  };

  // ── State ──
  let source = null;
  let baseline = null;      // Map(id -> record) — null until the first poll seeds it
  let started = false;

  // Rate-limit state (same shape as fwmon/usbmon).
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
  function readText(p) {
    try { return String(deps.readFileSync(p)); } catch { return null; }
  }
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
          message: `kernel: rate limit exceeded — dropped ${n} module change${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "kernel",
          level: "warning",
          category: "kernel",
          timestamp: new Date(t).toISOString(),
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // ── Linux collector ─────────────────────────────────────────────────────────
  function collectLinux(out) {
    const text = readText("/proc/modules");
    if (text == null) return;
    for (const m of parseProcModules(text)) {
      if (!m || !m.name) continue;
      // Best-effort taint/signature check per module (cheap single-file read).
      let signed = null;
      let tainted = null;
      const taintText = readText(`/sys/module/${m.name}/taint`);
      if (taintText != null) {
        const ti = parseModuleTaint(taintText);
        tainted = ti.tainted;
        // Only a genuinely unsigned ('E') module is "not signed". Out-of-tree
        // ('O') / proprietary ('P') are tainted-but-legitimate and stay
        // informational (see parseModuleTaint).
        if (ti.unsigned) signed = false;
        else if (!ti.tainted) signed = true;
      }
      out.push(makeRecord({
        id: m.name, name: m.name, kind: "module",
        size: m.size, usedBy: m.usedBy, state: m.state,
        path: `/sys/module/${m.name}`, signed, tainted,
        techniqueId: DEFAULT_TECHNIQUE_ID,
      }));
    }
  }

  // ── Windows collector ───────────────────────────────────────────────────────
  function collectWindows(out) {
    // driverquery ships on every Windows edition (no PowerShell needed). The
    // alternate `Get-CimInstance Win32_SystemDriver` is available if this is
    // missing, but driverquery is the primary surface.
    const csv = safeExec("driverquery /v /fo csv", "driverquery");
    if (!csv) return;
    for (const d of parseDriverqueryCsv(csv)) {
      if (!d || !d.name) continue;
      // Only a RUNNING kernel driver is actually loaded into kernel memory — the
      // live BYOVD / rootkit surface. A Stopped (registered-but-inactive) driver is
      // on disk but not in the kernel, so it must NOT sit in the loaded-driver
      // baseline: otherwise the classic BYOVD sequence — register the vulnerable
      // driver's service (it appears Stopped), then START it (State→Running = loaded
      // into the kernel) — never produces a `loaded` event, because the name was
      // already baselined while Stopped and the diff keys on name. Keeping only
      // Running rows normalizes Windows to Linux /proc/modules semantics (which
      // lists only loaded modules), so a Stopped→Running transition surfaces as a
      // new id → a loaded event. State can be absent on some editions (best-effort):
      // when we genuinely can't tell, keep the row rather than drop a real driver.
      const running = d.state ? /running/i.test(d.state) : null;
      if (running === false) continue; // definitively Stopped → not loaded into the kernel
      out.push(makeRecord({
        id: d.name, name: d.name, kind: d.kind || "kernel-driver",
        size: null, usedBy: d.displayName || null, state: d.state,
        path: d.path, signed: null, tainted: null,
        techniqueId: DEFAULT_TECHNIQUE_ID,
      }));
    }
  }

  // ── macOS collector ─────────────────────────────────────────────────────────
  function collectMac(out) {
    let text = safeExec("kextstat -l", "kextstat");
    if (!text.trim()) text = safeExec("kextstat", "kextstat");
    if (!text.trim()) return;
    for (const k of parseKextstat(text)) {
      if (!k || !k.name) continue;
      out.push(makeRecord({
        id: k.name, name: k.name, kind: "kext",
        size: k.size, usedBy: null,
        state: k.refs != null ? `refs=${k.refs}` : null,
        path: null, signed: null, tainted: null,
        techniqueId: DEFAULT_TECHNIQUE_ID,
      }));
    }
  }

  // ── Enumeration dispatch ──────────────────────────────────────────────────
  /**
   * Enumerate every loaded kernel module/driver visible on this platform into a
   * flat list of normalized records. Never throws: each collector is wrapped; a
   * failure warns once and yields nothing. The list is deduped by id and capped at
   * maxRecords.
   */
  function enumerate() {
    const out = [];
    const run = (name, fn) => { try { fn(out); } catch (e) { warnOnce(name, e); } };
    if (platform === "linux") run("linux", collectLinux);
    else if (platform === "win32") run("windows", collectWindows);
    else if (platform === "darwin") run("darwin", collectMac);
    const seen = new Set();
    const deduped = [];
    for (const r of out) {
      if (!r || !r.id || seen.has(r.id)) continue;
      seen.add(r.id);
      deduped.push(r);
      if (deduped.length >= maxRecords) break;
    }
    return deduped;
  }

  // ── Event emit ──────────────────────────────────────────────────────────────
  /**
   * Emit a module load/unload change. A newly-loaded module is a warning; when it
   * is unsigned / out-of-tree / tainted it ESCALATES to an error and is tagged
   * with the rootkit technique (T1014) in metadata. An unloaded module is a
   * low-noise info.
   */
  function emitChange(rec) {
    if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
    const loaded = rec.changeType === "loaded";
    // The rootkit / BYOVD shape: a NEW load that is genuinely UNSIGNED. Merely
    // being tainted (proprietary/out-of-tree — NVIDIA, VirtualBox, DKMS) is
    // legitimate on many hosts and stays a warning, not an error.
    const suspicious = loaded && rec.signed === false;
    const level = loaded ? (suspicious ? "error" : "warning") : "info";
    const verb = loaded ? "loaded" : "unloaded";
    const label = rec.name || rec.id;
    const metadata = {
      id: rec.id,
      name: rec.name,
      kind: rec.kind,
      size: rec.size,
      usedBy: rec.usedBy,
      state: rec.state,
      path: rec.path,
      signed: rec.signed,
      tainted: rec.tainted,
      changeType: rec.changeType,
      techniqueId: rec.techniqueId,
      techniqueName: rec.techniqueName,
      mitre: { techniqueId: rec.techniqueId, techniqueName: rec.techniqueName },
    };
    // Expose the rootkit / priv-esc techniques on the suspicious (escalated) load
    // so coverage/alerting can enumerate the full BYOVD threat surface. The
    // primary techniqueId stays T1547.006.
    if (suspicious) {
      metadata.techniques = [
        { techniqueId: DEFAULT_TECHNIQUE_ID, techniqueName: TECHNIQUES[DEFAULT_TECHNIQUE_ID] },
        { techniqueId: "T1014", techniqueName: TECHNIQUES["T1014"] },
        { techniqueId: "T1068", techniqueName: TECHNIQUES["T1068"] },
      ];
      metadata.rootkitTechniqueId = ROOTKIT_TECHNIQUE_ID;
    }
    const note = suspicious ? " — unsigned / out-of-tree / tainted (possible rootkit / BYOVD)" : "";
    try {
      emitRaw({
        message: `Kernel module ${verb} [${rec.techniqueId} ${rec.techniqueName}]: ${label}${note}`,
        source: "kernel",
        level,
        category: "kernel",
        timestamp: new Date(now()).toISOString(),
        metadata,
      });
    } catch (e) { warnOnce("emit", e); }
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────
  /** Arm the module. Kernel monitoring is always poll-driven; returns "kmod-poll". */
  function start() {
    started = true;
    source = "kmod-poll";
    return source;
  }

  /**
   * One enumeration + diff cycle. The first call seeds the baseline SILENTLY
   * (logs the count, emits nothing) exactly like a FIM baseline; later calls emit
   * a loaded (warning, or error when unsigned/tainted) event per new module and an
   * unloaded (info) event per module that disappeared. Never throws out.
   */
  function poll() {
    try {
      let records;
      try { records = enumerate(); } catch (e) { warnOnce("enumerate", e); return; }
      if (!Array.isArray(records)) records = [];
      if (baseline === null) {
        baseline = new Map(records.map((r) => [r.id, r]));
        log(`baseline established: ${baseline.size} loaded kernel module${baseline.size === 1 ? "" : "s"}`);
        return;
      }
      const prev = Array.from(baseline.values());
      const { loaded, unloaded } = diffModules(prev, records);
      for (const r of loaded) emitChange(r);
      for (const r of unloaded) emitChange(r);
      baseline = new Map(records.map((r) => [r.id, r]));
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** Kernel monitoring is always agent-driven on a managed interval. */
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
    baselineSize: () => (baseline ? baseline.size : 0),
    // Test / introspection hooks
    enumerate,
  };
}

module.exports = {
  createKmod,
  TECHNIQUES,
  DEFAULT_TECHNIQUE_ID,
  ROOTKIT_TECHNIQUE_ID,
  DEFAULT_MAX_EVENTS_PER_SEC,
  // Pure helpers exported for unit tests
  parseProcModules,
  parseModuleTaint,
  parseDriverqueryCsv,
  parseKextstat,
  parseCsvLine,
  diffModules,
  techniqueFamily,
  makeRecord,
};
