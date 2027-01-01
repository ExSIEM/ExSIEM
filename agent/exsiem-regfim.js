/**
 * ExSIEM Windows registry FIM.
 *
 * Poll-based integrity monitoring for a configurable list of registry keys,
 * defaulting to the persistence classics (Run/RunOnce for HKLM and HKCU,
 * Services, Image File Execution Options, Winlogon). On every FIM interval
 * the agent runs `reg query <key> /s` (bounded output), parses the value
 * lines into a per-key snapshot, and diffs against a baseline persisted in
 * agent-registry-baseline.json (sibling of the FIM file baseline, same state
 * dir). The first scan of a key is silent (baseline establishment); later
 * scans report added/removed/changed VALUES with old/new data truncated to
 * 200 chars, as "file-integrity" events with metadata.kind = "registry".
 *
 * Severity: changes under Run/RunOnce/Image File Execution Options/Winlogon
 * are level "error" (classic autorun/hijack persistence); Services changes
 * are "warn" (high-churn — legitimate installs touch it constantly).
 *
 * Honest limits:
 *  - Poll-based, NOT real-time: a value changed and reverted between two FIM
 *    intervals is invisible. There is no SACL/EventLog-based who-data here —
 *    events say WHAT changed, not who changed it.
 *  - A `reg query` that fails or returns nothing while a baseline exists is
 *    treated as a failed run (warned once, baseline kept) — a broken tool
 *    must not replay every value as "removed" and then "added".
 *  - Value data longer than 200 chars is compared by hash and reported
 *    truncated.
 *  - Non-win32 platforms: scan() is a silent no-op.
 *
 * Zero dependencies; exec/fs are injectable via createRegistryFim() options
 * (same testability pattern as exsiem-rootcheck.js).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const crypto = require("crypto");
const { execSync } = require("child_process");

// Default watch list: the autorun/persistence keys attackers reach for first.
const DEFAULT_REGISTRY_PATHS = [
  "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
  "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
  "HKLM\\SYSTEM\\CurrentControlSet\\Services",
  "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
  "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
];

// Reported/stored value data is truncated to this many characters; longer
// data is compared via a hash so changes past the cutoff still register.
const MAX_VALUE_DATA_CHARS = 200;

// Per-key cap on individual change events per scan (a Services wipe or a
// restored baseline must not flood the pipeline).
const MAX_EVENTS_PER_KEY = 50;

// Keys are interpolated into a shell command, so only accept plausible
// registry paths: a known hive prefix, backslash-separated segments, no
// quotes or cmd metacharacters.
const SAFE_KEY_RE = /^(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)(\\[^\\"&|<>^%\r\n]+)+$/i;

// ── Pure helpers (exported for tests) ────────────────────────────────────────

/**
 * Severity for a change under a watched key: autorun/hijack surfaces are
 * "error", the high-churn Services tree (and anything unrecognized) is "warn".
 */
function severityForKey(key) {
  const k = String(key || "").toLowerCase();
  if (k.includes("\\services")) return "warn";
  if (/\\run(once)?(\\|$)/.test(k)) return "error";
  if (k.includes("image file execution options")) return "error";
  if (k.includes("winlogon")) return "error";
  return "warn";
}

function hashData(data) {
  return crypto.createHash("sha256").update(String(data)).digest("hex").slice(0, 16);
}

/**
 * Parse `reg query <key> /s` output into a value snapshot:
 *   { values: { "<subkeyPath>\u0000<valueName>": { type, data, hash } },
 *     subkeys: [subkeyPath, ...] }
 * Key lines are flush-left ("HKEY_..."); value lines are indented
 * "    <name>    <REG_TYPE>    <data>". Value names may contain spaces, so
 * the REG_* type token is the column separator. Data is truncated to
 * MAX_VALUE_DATA_CHARS with a hash of the full data kept for comparison.
 */
function parseRegQueryOutput(text) {
  const values = {};
  const subkeys = [];
  let currentKey = null;
  for (const raw of String(text || "").split(/\r?\n/)) {
    if (!raw.trim()) continue;
    if (/^\s/.test(raw)) {
      if (!currentKey) continue;
      const m = raw.match(/^\s+(.*?)\s{2,}(REG_[A-Z0-9_]+)(?:\s{2,}(.*))?$/);
      if (!m) continue;
      const name = m[1].trim() || "(Default)";
      const data = (m[3] === undefined ? "" : m[3]).trim();
      values[`${currentKey}\u0000${name}`] = {
        type: m[2],
        data: data.slice(0, MAX_VALUE_DATA_CHARS),
        hash: data.length > MAX_VALUE_DATA_CHARS ? hashData(data) : null,
      };
    } else if (/^HKEY_/i.test(raw.trim())) {
      currentKey = raw.trim();
      subkeys.push(currentKey);
    }
  }
  return { values, subkeys };
}

/**
 * Diff two value snapshots (prev -> curr). Returns
 * [{ action: "added"|"removed"|"changed", keyPath, valueName, type,
 *    oldType?, oldData?, newData? }] — data already truncated.
 */
function diffRegistryValues(prev, curr) {
  const diffs = [];
  const p = prev || {};
  const c = curr || {};
  const split = (vk) => {
    const i = vk.indexOf("\u0000");
    return { keyPath: vk.slice(0, i), valueName: vk.slice(i + 1) };
  };
  for (const vk of Object.keys(c)) {
    const nv = c[vk];
    const ov = p[vk];
    if (!ov) {
      diffs.push({ action: "added", ...split(vk), type: nv.type, newData: nv.data });
    } else if (ov.type !== nv.type || ov.data !== nv.data || (ov.hash || null) !== (nv.hash || null)) {
      diffs.push({
        action: "changed", ...split(vk), type: nv.type,
        ...(ov.type !== nv.type ? { oldType: ov.type } : {}),
        oldData: ov.data, newData: nv.data,
      });
    }
  }
  for (const vk of Object.keys(p)) {
    if (!c[vk]) diffs.push({ action: "removed", ...split(vk), type: p[vk].type, oldData: p[vk].data });
  }
  return diffs;
}

// ── Factory ───────────────────────────────────────────────────────────────────

/**
 * @param {{
 *   platform?: string,        // override process.platform
 *   baselinePath?: string,    // state-dir JSON (agent-registry-baseline.json)
 *   exec?: (cmd: string, timeoutMs: number) => string, // "" on failure
 *   readFile?: (p: string) => string,
 *   writeFile?: (p: string, data: string) => void,
 *   log?: (msg: string) => void,
 *   execTimeoutMs?: number,   // per reg query (default 20s)
 * }} options
 */
function createRegistryFim(options = {}) {
  const platform = options.platform || process.platform;
  const baselinePath = options.baselinePath || null;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : 20_000;
  const log = options.log || ((msg) => console.warn(msg));

  const deps = {
    exec: options.exec || ((cmd, timeoutMs) => {
      try {
        return execSync(cmd, {
          encoding: "utf8",
          timeout: timeoutMs,
          maxBuffer: 16 * 1024 * 1024, // Services /s output is large
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch (e) {
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    writeFile: options.writeFile || ((p, data) => require("./exsiem-hostfiles").writeFileAtomic(p, data)),
  };

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`[regfim] ${name}: ${err && err.message ? err.message : err}`);
  }

  let memoryBaseline = null; // used when no baselinePath is configured
  function loadBaseline() {
    if (!baselinePath) return memoryBaseline;
    try {
      const parsed = JSON.parse(deps.readFile(baselinePath));
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch {
      return null; // missing or corrupt — every key is a first run
    }
  }
  function saveBaseline(baseline) {
    memoryBaseline = baseline;
    if (!baselinePath) return;
    try {
      deps.writeFile(baselinePath, JSON.stringify(baseline));
    } catch (e) {
      warnOnce("baseline-save", e);
    }
  }

  /**
   * Scan the configured keys against the baseline. Never throws. Returns
   * { events, firstRunKeys, truncated, errors, skipped } — events are ready
   * for the agent's enqueue() (source/category "file-integrity",
   * metadata.kind "registry").
   */
  function scan(paths) {
    const result = { events: [], firstRunKeys: [], truncated: 0, errors: 0, skipped: false };
    try {
      if (platform !== "win32") {
        result.skipped = true;
        return result;
      }
      const list = (Array.isArray(paths) ? paths : [])
        .filter((p) => typeof p === "string" && p.trim().length > 0)
        .map((p) => p.trim());
      if (list.length === 0) {
        result.skipped = true;
        return result;
      }

      const baseline = loadBaseline() || {};
      if (!baseline.keys || typeof baseline.keys !== "object") baseline.keys = {};
      let dirty = false;

      for (const key of list) {
        if (!SAFE_KEY_RE.test(key)) {
          result.errors++;
          warnOnce(`unsafe-key ${key}`, new Error("not a valid registry key path — skipped"));
          continue;
        }
        let out = "";
        try {
          out = deps.exec(`reg query "${key}" /s`, execTimeoutMs);
        } catch (e) {
          out = (e && typeof e.stdout === "string") ? e.stdout : "";
        }

        const prior = baseline.keys[key];
        if (!String(out || "").trim()) {
          // Query failed or key missing. With a baseline present this is a
          // failed run, not a mass deletion — keep the baseline, warn once.
          if (prior) {
            result.errors++;
            warnOnce(`query-failed ${key}`, new Error("reg query produced no output — keeping baseline"));
          }
          continue;
        }

        let parsed;
        try {
          parsed = parseRegQueryOutput(out);
        } catch (e) {
          result.errors++;
          warnOnce(`parse ${key}`, e);
          continue;
        }

        if (!prior || !prior.values || typeof prior.values !== "object") {
          // First scan of this key: establish the baseline silently.
          baseline.keys[key] = { values: parsed.values };
          result.firstRunKeys.push(key);
          dirty = true;
          continue;
        }

        const diffs = diffRegistryValues(prior.values, parsed.values);
        const level = severityForKey(key);
        let emitted = 0;
        for (const d of diffs) {
          if (emitted >= MAX_EVENTS_PER_KEY) {
            result.truncated += diffs.length - emitted;
            break;
          }
          emitted++;
          result.events.push({
            message: `Registry integrity: value ${d.action} — ${d.keyPath}\\${d.valueName}`,
            source: "file-integrity",
            level,
            category: "file-integrity",
            metadata: {
              kind: "registry",
              watchedKey: key,
              keyPath: d.keyPath,
              valueName: d.valueName,
              action: d.action,
              type: d.type,
              ...(d.oldType !== undefined ? { oldType: d.oldType } : {}),
              ...(d.oldData !== undefined ? { oldData: d.oldData } : {}),
              ...(d.newData !== undefined ? { newData: d.newData } : {}),
            },
          });
        }
        if (diffs.length > 0) {
          baseline.keys[key] = { values: parsed.values };
          dirty = true;
        }
      }

      // Drop baseline entries for keys no longer configured.
      for (const known of Object.keys(baseline.keys)) {
        if (!list.includes(known)) {
          delete baseline.keys[known];
          dirty = true;
        }
      }
      if (dirty) {
        baseline.updatedAt = new Date().toISOString();
        saveBaseline(baseline);
      }
      return result;
    } catch (e) {
      result.errors++;
      warnOnce("scan", e);
      return result;
    }
  }

  return { scan };
}

module.exports = {
  createRegistryFim,
  DEFAULT_REGISTRY_PATHS,
  MAX_VALUE_DATA_CHARS,
  MAX_EVENTS_PER_KEY,
  // Pure helpers exported for unit tests
  parseRegQueryOutput,
  diffRegistryValues,
  severityForKey,
};
