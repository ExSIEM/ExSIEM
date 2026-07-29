/**
 * ExSIEM removable-media / USB storage monitor (MITRE Initial Access, Lateral
 * Movement & Exfiltration via removable media — T1091 / T1200 / T1025 /
 * T1052.001).
 *
 * A USB thumb drive, external SSD or SD card plugged into an endpoint is one of
 * the oldest and still most common ways malware crosses an air gap (Replication
 * Through Removable Media, T1091), a rogue device is smuggled in (Hardware
 * Additions, T1200), sensitive data is read off a host (Data from Removable
 * Media, T1025) or copied OUT of the estate (Exfiltration over USB, T1052.001).
 * No existing ExSIEM module covers this insider-threat / DLP / malware-via-USB
 * dimension — FIM sees files change once a device is mounted, but nothing tied
 * the ATTACHMENT of the device itself into ONE cross-OS "a removable device
 * appeared / disappeared" stream. This module enumerates the removable-storage
 * surfaces per platform every poll, baselines them on the first cycle (silently,
 * like a FIM baseline), and from then on emits a warning event for every device
 * that was ATTACHED and a low-noise info event when one is REMOVED. Every device
 * is normalized to { id, kind, device, mountpoint, vendor, model, serial,
 * sizeBytes, fs, techniqueId, techniqueName, changeType } and mapped to a MITRE
 * ATT&CK technique.
 *
 * Sources per platform (each collector is best-effort and independently wrapped —
 * a broken/absent surface warns once and yields nothing):
 *   Linux:
 *     • /sys/block/<dev> where /sys/block/<dev>/removable reads "1" — the
 *       removable block devices. vendor/model/serial come from
 *       /sys/block/<dev>/device/{vendor,model,serial}; size from
 *       /sys/block/<dev>/size (512-byte sectors → bytes). /proc/mounts is
 *       cross-referenced to attach a mountpoint + fs for any mounted partition
 *       of that device (e.g. /dev/sdb1).
 *   Windows (via Get-CimInstance — NOT wmic, which recent Windows 11 builds are
 *   removing; Get-CimInstance ships on every popular edition, PS 3+/Server 2012+):
 *     • Win32_LogicalDisk DriveType=2 (removable) → DeviceID / VolumeName /
 *       VolumeSerialNumber / Size, parsed from ConvertTo-Csv output.
 *   macOS (best-effort):
 *     • entries under /Volumes (excluding the boot volume) → a new mounted
 *       volume; `diskutil info <vol>` fills in device/serial/size when available.
 *
 * Poll-driven only (isPollDriven() === true): the agent drives poll() on a
 * managed interval, exactly like exsiem-persist.js / exsiem-identity.js. It is
 * READ-ONLY — it only enumerates; it never mounts, unmounts, formats or otherwise
 * touches a device. Emits are rate-limited with a periodic dropped-count summary
 * (same approach as persist/identity).
 *
 * NOTE: a removable-storage device is NOT a process / connection / container, so
 * — unlike exsiem-persist.js and exsiem-identity.js — this module does NOT feed
 * the pre-detection evalProcess. There is no live cmdline / subject to rule-match
 * on a block device; it only emits normalized device events. OFF BY DEFAULT.
 *
 * Zero dependencies (Node core only). All impurity (exec, fs reads, clock, emit)
 * is injectable via createUsbMon() so the enumeration / parse / diff logic is
 * fully unit-testable without a live OS — same testability pattern as
 * exsiem-persist.js / exsiem-identity.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_EXEC_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_RECORDS = 1024;      // device records enumerated per cycle
const DEFAULT_MAX_EVENTS_PER_SEC = 20; // emit cap; excess is summarized
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000;
const MAX_FIELD_LEN = 256;             // per-record string field cap

// MITRE ATT&CK technique names for every technique this module surfaces. T1091
// (attaching a removable-storage device) is the default technique for an added
// device; the others are exposed so coverage/reporting can enumerate the full
// removable-media threat surface this capability speaks to.
const TECHNIQUES = {
  "T1091": "Replication Through Removable Media",
  "T1200": "Hardware Additions",
  "T1025": "Data from Removable Media",
  "T1052.001": "Exfiltration Over Physical Medium: Exfiltration over USB",
};

// The default technique attributed to a newly-attached removable-storage device.
const DEFAULT_TECHNIQUE_ID = "T1091";

/** Technique family from a (sub-)technique id ("T1052.001" → "T1052"). */
function techniqueFamily(id) {
  const s = String(id || "");
  const dot = s.indexOf(".");
  return dot === -1 ? s : s.slice(0, dot);
}

/** basename of a Windows or POSIX path. */
function baseName(p) {
  if (!p) return null;
  return String(p).replace(/^.*[\\/]/, "").trim() || null;
}

/** Clamp a string field to MAX_FIELD_LEN, collapsing whitespace. Null-safe. */
function clampField(s) {
  if (s == null) return null;
  const t = String(s).replace(/\s+/g, " ").trim();
  if (!t) return null;
  return t.length > MAX_FIELD_LEN ? t.slice(0, MAX_FIELD_LEN) : t;
}

/**
 * Build a normalized removable-device record. Missing fields are nulled; the
 * technique name is resolved from the TECHNIQUES table (or the family label as a
 * fallback). A STABLE id is chosen by the collector (prefer a serial / volume
 * serial, else device node + model) so a re-poll of the SAME device does not
 * churn as add+remove.
 */
function makeRecord(fields) {
  const f = fields || {};
  const techniqueId = f.techniqueId || DEFAULT_TECHNIQUE_ID;
  return {
    id: String(f.id || ""),
    kind: f.kind != null ? String(f.kind) : null,
    device: clampField(f.device),
    mountpoint: clampField(f.mountpoint),
    vendor: clampField(f.vendor),
    model: clampField(f.model),
    serial: clampField(f.serial),
    sizeBytes: Number.isFinite(f.sizeBytes) ? f.sizeBytes : null,
    fs: clampField(f.fs),
    techniqueId: String(techniqueId),
    techniqueName: TECHNIQUES[techniqueId] || techniqueFamily(techniqueId),
  };
}

// ── Pure parsing helpers (exported for tests) ─────────────────────────────────

/**
 * Parse /proc/mounts text into [{ device, mountpoint, fs }]. Format is
 * "device mountpoint fstype options dump pass"; the device + mountpoint are
 * octal-escaped for spaces (\040) etc. Comment / malformed lines are skipped.
 * Only real block-device mounts (device starting with "/") are meaningful here,
 * but all rows are returned; the caller filters. Never throws.
 */
function parseProcMounts(text) {
  const rows = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 3 || !parts[0]) continue;
    rows.push({
      device: unescapeMount(parts[0]),
      mountpoint: unescapeMount(parts[1]),
      fs: parts[2],
    });
  }
  return rows;
}

/** Decode the octal \NNN escapes /proc/mounts uses for space/tab/etc. */
function unescapeMount(s) {
  return String(s || "").replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)));
}

/**
 * Parse the CSV emitted by
 *   Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2'
 *     | Select-Object DeviceID,VolumeName,VolumeSerialNumber,Size
 *     | ConvertTo-Csv -NoTypeInformation
 * into [{ deviceId, volumeName, volumeSerial, sizeBytes }]. The header row is
 * used to locate columns (order-independent, locale-tolerant). Rows with no
 * DeviceID are skipped. Never throws.
 */
function parseWinLogicalDisks(csv) {
  const lines = String(csv || "").split("\n").map((l) => l.replace(/\r$/, "")).filter((l) => l.trim() !== "");
  if (!lines.length) return [];
  const header = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
  const idx = (name) => header.indexOf(name);
  const iDev = idx("deviceid");
  const iName = idx("volumename");
  const iSerial = idx("volumeserialnumber");
  const iSize = idx("size");
  // No recognizable header → treat every line as data with positional columns.
  const headed = iDev !== -1;
  const out = [];
  for (let i = headed ? 1 : 0; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i]);
    const deviceId = (headed ? cols[iDev] : cols[0]) || "";
    if (!deviceId) continue;
    const volumeName = (headed ? (iName !== -1 ? cols[iName] : "") : cols[1]) || "";
    const volumeSerial = (headed ? (iSerial !== -1 ? cols[iSerial] : "") : cols[2]) || "";
    const sizeRaw = (headed ? (iSize !== -1 ? cols[iSize] : "") : cols[3]) || "";
    const size = parseInt(String(sizeRaw).replace(/[^0-9]/g, ""), 10);
    out.push({
      deviceId: deviceId.trim(),
      volumeName: volumeName.trim(),
      volumeSerial: volumeSerial.trim(),
      sizeBytes: Number.isFinite(size) ? size : null,
    });
  }
  return out;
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
 * Parse `diskutil info <volume>` text into
 * { device, serial, sizeBytes, fs, volumeName }. The output is a "Key: Value"
 * grid; keys vary by macOS version so several aliases are matched. Size is taken
 * from the "(NNN Bytes)" fragment of "Disk Size" / "Volume Used Space". Never
 * throws.
 */
function parseDiskutilInfo(text) {
  const t = String(text || "");
  const grab = (re) => { const m = t.match(re); return m ? m[1].trim() : null; };
  const device = grab(/Device Node\s*:\s*(.+)/i);
  const volumeName = grab(/Volume Name\s*:\s*(.+)/i);
  const fsType = grab(/(?:Type \(Bundle\)|File System Personality|Partition Type)\s*:\s*(.+)/i);
  // Serial isn't always exposed; "Disk / Partition UUID" is a stable fallback id.
  const serial = grab(/(?:Disk \/ Partition UUID|Volume UUID)\s*:\s*(.+)/i);
  const sizeM = t.match(/(?:Disk Size|Total Size|Container Total Space)\s*:\s*[^(]*\(\s*([0-9,]+)\s*Bytes/i);
  const sizeBytes = sizeM ? parseInt(sizeM[1].replace(/,/g, ""), 10) : null;
  return {
    device: device || null,
    serial: serial || null,
    sizeBytes: Number.isFinite(sizeBytes) ? sizeBytes : null,
    fs: fsType || null,
    volumeName: volumeName || null,
  };
}

/**
 * Diff two device-record lists keyed by record.id. Returns { added, removed }
 * where each element is the record carrying a `changeType`. Unlike persist/
 * identity there is no "changed" case — a device is either present or not; a
 * property drift on the SAME stable id is not attack-relevant. Pure; the caller
 * handles rate-limiting + event building. Never throws.
 */
function diffDevices(prev, curr) {
  const prevMap = new Map();
  for (const r of Array.isArray(prev) ? prev : []) if (r && r.id) prevMap.set(r.id, r);
  const currMap = new Map();
  for (const r of Array.isArray(curr) ? curr : []) if (r && r.id) currMap.set(r.id, r);

  const added = [];
  const removed = [];
  for (const [id, r] of currMap) {
    if (!prevMap.has(id)) added.push({ ...r, changeType: "added" });
  }
  for (const [id, r] of prevMap) {
    if (!currMap.has(id)) removed.push({ ...r, changeType: "removed" });
  }
  return { added, removed };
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
 *   readdirSync?: (p: string) => string[],
 *   existsSync?: (p: string) => boolean,
 * }} options
 */
function createUsbMon(options = {}) {
  const platform = options.platform || process.platform;
  const pollSecs = options.pollSecs > 0 ? options.pollSecs : 60;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const maxRecords = options.maxRecords > 0 ? options.maxRecords : DEFAULT_MAX_RECORDS;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[usb-monitor] " + m));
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
        // A non-zero exit (missing tool / no devices) has no usable stdout; ""
        // degrades the collector honestly rather than throwing.
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFileSync: options.readFileSync || ((p) => fs.readFileSync(p, "utf8")),
    readdirSync: options.readdirSync || ((p) => fs.readdirSync(p)),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
  };

  // ── State ──
  let source = null;
  let baseline = null;      // Map(id -> record) — null until the first poll seeds it
  let started = false;

  // Rate-limit state (same shape as persist/identity).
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

  // ── Safe fs helpers (never throw) ──
  function readText(p) {
    try { return String(deps.readFileSync(p)); } catch { return null; }
  }
  function listDir(p) {
    try { const l = deps.readdirSync(p); return Array.isArray(l) ? l : []; } catch { return []; }
  }
  function exists(p) {
    try { return !!deps.existsSync(p); } catch { return false; }
  }
  function joinPath(dir, name) {
    const sep = platform === "win32" ? "\\" : "/";
    return dir.endsWith(sep) ? dir + name : dir + sep + name;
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
          message: `usb: rate limit exceeded — dropped ${n} device change${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "usb",
          level: "warning",
          category: "device",
          timestamp: new Date(t).toISOString(),
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // ── Linux collector ─────────────────────────────────────────────────────────
  function collectLinux(out) {
    const blocks = listDir("/sys/block");
    if (!blocks.length) return;
    // Build device → [{ mountpoint, fs }] index from /proc/mounts once.
    const mountsText = readText("/proc/mounts");
    const mounts = mountsText != null ? parseProcMounts(mountsText) : [];
    for (const dev of blocks) {
      if (!dev || dev.startsWith(".")) continue;
      const base = `/sys/block/${dev}`;
      const removable = (readText(`${base}/removable`) || "").trim();
      if (removable !== "1") continue;            // only removable block devices
      const vendor = (readText(`${base}/device/vendor`) || "").trim() || null;
      const model = (readText(`${base}/device/model`) || "").trim() || null;
      const serial = (readText(`${base}/device/serial`) || "").trim() || null;
      const sectorsRaw = (readText(`${base}/size`) || "").trim();
      const sectors = parseInt(sectorsRaw, 10);
      const sizeBytes = Number.isFinite(sectors) ? sectors * 512 : null;
      // Attach a mountpoint/fs from any mounted partition of this device
      // (/dev/sdb, /dev/sdb1, /dev/sdb2…). First match wins.
      const devNode = `/dev/${dev}`;
      let mountpoint = null;
      let fsType = null;
      for (const m of mounts) {
        if (m.device === devNode || (m.device.startsWith(devNode) && /^[0-9]+$/.test(m.device.slice(devNode.length)))) {
          mountpoint = m.mountpoint;
          fsType = m.fs;
          break;
        }
      }
      // Stable id: serial when present (survives remount to a different node),
      // else the device node + model.
      const id = serial ? `usb|${serial}` : `usb|${devNode}|${model || ""}`;
      out.push(makeRecord({
        id, kind: "block", device: devNode, mountpoint,
        vendor, model, serial, sizeBytes, fs: fsType,
        techniqueId: DEFAULT_TECHNIQUE_ID,
      }));
    }
  }

  // ── Windows collector ───────────────────────────────────────────────────────
  function collectWindows(out) {
    const cmd = "powershell -NoProfile -Command \"Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | Select-Object DeviceID,VolumeName,VolumeSerialNumber,Size | ConvertTo-Csv -NoTypeInformation\"";
    const csv = safeExec(cmd, "win-logicaldisk");
    if (!csv) return;
    for (const d of parseWinLogicalDisks(csv)) {
      // Stable id: volume serial when present (a formatted stick keeps its
      // DeviceID drive letter but gets a new serial), else the drive letter.
      const id = d.volumeSerial ? `usb|${d.volumeSerial}` : `usb|${d.deviceId}`;
      out.push(makeRecord({
        id, kind: "logical-disk", device: d.deviceId, mountpoint: d.deviceId,
        vendor: null, model: d.volumeName || null, serial: d.volumeSerial || null,
        sizeBytes: d.sizeBytes, fs: null, techniqueId: DEFAULT_TECHNIQUE_ID,
      }));
    }
  }

  // ── macOS collector ─────────────────────────────────────────────────────────
  function collectMac(out) {
    const vols = listDir("/Volumes");
    if (!vols.length) return;
    for (const name of vols) {
      if (!name || name.startsWith(".")) continue;
      const volPath = joinPath("/Volumes", name);
      // Exclude the boot volume — its realpath is "/" or it is "Macintosh HD".
      if (name === "Macintosh HD" || realPathIsRoot(volPath)) continue;
      let info = { device: null, serial: null, sizeBytes: null, fs: null, volumeName: name };
      const text = safeExec(`diskutil info ${shellQuote(volPath)}`, "diskutil");
      if (text) {
        try { info = parseDiskutilInfo(text); } catch (e) { warnOnce("diskutil-parse", e); }
      }
      // Stable id: serial/UUID when present, else the volume name.
      const id = info.serial ? `usb|${info.serial}` : `usb|/Volumes/${name}`;
      out.push(makeRecord({
        id, kind: "volume", device: info.device, mountpoint: volPath,
        vendor: null, model: info.volumeName || name, serial: info.serial,
        sizeBytes: info.sizeBytes, fs: info.fs, techniqueId: DEFAULT_TECHNIQUE_ID,
      }));
    }
  }

  /** True when a /Volumes entry resolves to "/" (the boot volume symlink). */
  function realPathIsRoot(p) {
    try {
      if (typeof fs.realpathSync === "function" && !options.readFileSync) {
        return fs.realpathSync(p) === "/";
      }
    } catch { /* fall through */ }
    return false;
  }

  /** Single-quote a macOS shell argument (best-effort; paths only). */
  function shellQuote(s) {
    return "'" + String(s == null ? "" : s).replace(/'/g, "'\\''") + "'";
  }

  // ── Enumeration dispatch ──────────────────────────────────────────────────
  /**
   * Enumerate every removable-storage device visible on this platform into a
   * flat list of normalized records. Never throws: each collector is wrapped; a
   * failure warns once and yields nothing. The list is deduped by id and capped
   * at maxRecords.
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
  function emitChange(rec) {
    if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
    const changeType = rec.changeType;
    const level = changeType === "removed" ? "info" : "warning";
    const verb = changeType === "added" ? "attached" : "removed";
    const label = rec.model || rec.serial || rec.device || rec.id;
    const metadata = {
      id: rec.id,
      kind: rec.kind,
      device: rec.device,
      mountpoint: rec.mountpoint,
      vendor: rec.vendor,
      model: rec.model,
      serial: rec.serial,
      sizeBytes: rec.sizeBytes,
      fs: rec.fs,
      techniqueId: rec.techniqueId,
      techniqueName: rec.techniqueName,
      changeType,
      mitre: { techniqueId: rec.techniqueId, techniqueName: rec.techniqueName },
    };
    try {
      emitRaw({
        message: `Removable media ${verb} [${rec.techniqueId} ${rec.techniqueName}]: ${label}${rec.mountpoint ? ` at ${rec.mountpoint}` : ""}`,
        source: "usb",
        level,
        category: "device",
        timestamp: new Date(now()).toISOString(),
        metadata,
      });
    } catch (e) { warnOnce("emit", e); }
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────
  /** Arm the module. USB monitoring is always poll-driven; returns "usb-poll". */
  function start() {
    started = true;
    source = "usb-poll";
    return source;
  }

  /**
   * One enumeration + diff cycle. The first call seeds the baseline SILENTLY
   * (logs the count, emits nothing) exactly like a FIM baseline; later calls emit
   * an attached (warning) event per new device and a removed (info) event per
   * device that disappeared. Never throws out.
   */
  function poll() {
    try {
      let records;
      try { records = enumerate(); } catch (e) { warnOnce("enumerate", e); return; }
      if (!Array.isArray(records)) records = [];
      if (baseline === null) {
        baseline = new Map(records.map((r) => [r.id, r]));
        log(`baseline established: ${baseline.size} removable device${baseline.size === 1 ? "" : "s"} attached`);
        return;
      }
      const prev = Array.from(baseline.values());
      const { added, removed } = diffDevices(prev, records);
      for (const r of added) emitChange(r);
      for (const r of removed) emitChange(r);
      baseline = new Map(records.map((r) => [r.id, r]));
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** USB monitoring is always agent-driven on a managed interval. */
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
  createUsbMon,
  TECHNIQUES,
  DEFAULT_TECHNIQUE_ID,
  DEFAULT_MAX_EVENTS_PER_SEC,
  // Pure helpers exported for unit tests
  parseProcMounts,
  parseWinLogicalDisks,
  parseCsvLine,
  parseDiskutilInfo,
  diffDevices,
  techniqueFamily,
  baseName,
  makeRecord,
};
