/**
 * ExSIEM Endpoint Agent — self-protection / anti-tamper
 *
 * An attacker who lands on a host can otherwise blind the agent silently: kill
 * it, edit agent-config.json to switch monitoring off, or swap out a runtime
 * .js module. This module does not make the agent UNKILLABLE (nothing running as
 * an ordinary process on a box a root attacker owns can be) — it makes tampering
 * tamper-EVIDENT: it DETECTS the three attacks and REPORTS them through the same
 * durable spool every other event rides, so the alert survives even if the agent
 * is stopped right after. Where it is safe, it self-heals (re-baselines).
 *
 * Three protections, all injectable + fully unit-testable (no live system):
 *
 *   1. RUNTIME-INTEGRITY BASELINE — on start it sha256-hashes the agent's own
 *      runtime files (the same RUNTIME_JS set the signed self-upgrade manages,
 *      plus the sca-policies it loads — INCLUDING this module, so it protects
 *      itself) and stores a baseline next to agent-fim-baseline.json. Each check
 *      cycle re-hashes and diffs: a changed / added / removed runtime file is a
 *      HIGH-severity tamper event (level "error", category "agent-tamper"). After
 *      reporting it re-baselines, so a given change is reported ONCE.
 *
 *      UPGRADE HANDSHAKE (critical — avoids a false positive on every legitimate
 *      self-upgrade): a signed self-upgrade legitimately rewrites these exact
 *      files. The agent injects isUpgradeInProgress() which returns true whenever
 *      the self-upgrade marker exists (the window from a swap's restart until
 *      confirmUpgrade() commits it). While that is true, check() RE-BASELINES
 *      SILENTLY instead of alerting. The agent ALSO calls rebaseline() explicitly
 *      when selfupdate.confirmUpgrade() confirms the new version healthy, and when
 *      a rollback restores the old files — so the trusted baseline always tracks
 *      the authorized file set and a real upgrade never trips the alarm.
 *
 *   2. CONFIG-TAMPER DETECTION — it baselines the hash of the on-disk
 *      agent-config.json plus a snapshot of its enable* flags (no secrets are
 *      stored — only the boolean toggles). When the file changes it REPORTS the
 *      change with a before/after diff of the security-relevant flags. Turning a
 *      monitor OFF locally (enableFim / enableThreatScan / enableNetworkMonitor /
 *      … true→false) is level "error" ("monitoring was disabled locally"); any
 *      other edit is a "warn". The agent's job is to SURFACE it honestly — an
 *      operator editing local config is legitimate, an attacker disabling
 *      monitoring is not, and only the server/analyst has the context to decide.
 *      It re-baselines after reporting so each change is reported once.
 *
 *   3. STOP / LIVENESS RECORDING — the agent calls stopSignalEvent() in its
 *      SIGTERM/SIGINT path BEFORE flushing, so a deliberate stop is recorded and
 *      (via the spool) delivered on the next successful round trip even if the
 *      process is killed immediately after. A managed stop (systemd/launchd, or an
 *      in-progress upgrade restart) is expected → "info"; an unexpected stop is
 *      suspicious → "warn". It never BLOCKS the shutdown — refusing a stop is
 *      hostile and pointless — it only RECORDS intent. A hard kill (kill -9) fires
 *      no handler, so the agent also writes a clean-exit marker on graceful stop;
 *      on the next start a MISSING marker means the previous run died unexpectedly
 *      → "agent previously terminated unexpectedly" (warn), catching kill -9.
 *
 * HONEST LIMITS: this is tamper-EVIDENT, not tamper-PROOF. A root attacker who
 * stops the agent AND wipes the on-disk spool before it flushes can still evade
 * detection, and could rewrite this baseline file too. It raises the bar and
 * records intent; run the agent as a protected systemd service (Restart=always,
 * a hardened unit) for real resilience.
 *
 * Zero dependencies (crypto/fs/path are built in). Every external effect
 * (hashFile, fs I/O, clock, the upgrade-marker probe, the service-managed probe,
 * log) is injectable through createSelfProtect() — same testability pattern as
 * exsiem-selfupdate.js / exsiem-netmon.js. A check failure logs once and never
 * throws into the loop or breaks shutdown.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const BASELINE_VERSION = 1;

// Extract the security-relevant toggles from a parsed config object: every
// boolean key that starts with "enable" (enableFim, enableThreatScan,
// enableNetworkMonitor, enableRootcheck, …). We store ONLY these booleans in the
// baseline — never url/apiKey/tenantId or any other value — so the baseline file
// carries no secret and the config diff is limited to monitoring posture.
function extractEnableFlags(configText) {
  let obj;
  try {
    obj = JSON.parse(configText);
  } catch {
    return null; // unparseable — caller keeps the previous flag snapshot
  }
  if (!obj || typeof obj !== "object") return {};
  const flags = {};
  for (const key of Object.keys(obj)) {
    if (/^enable/i.test(key) && typeof obj[key] === "boolean") flags[key] = obj[key];
  }
  return flags;
}

// Which enable* flags flipped true → false (monitoring turned OFF locally) — the
// suspicious case that escalates a config edit from "warn" to "error".
function disabledFlags(prevFlags, nextFlags) {
  const out = [];
  const prev = prevFlags || {};
  const next = nextFlags || {};
  for (const key of Object.keys(prev)) {
    if (prev[key] === true && next[key] === false) out.push(key);
  }
  return out;
}

// Full before/after diff of the enable* flags (any change, not just off).
function flagDiff(prevFlags, nextFlags) {
  const prev = prevFlags || {};
  const next = nextFlags || {};
  const changed = {};
  const keys = new Set([...Object.keys(prev), ...Object.keys(next)]);
  for (const key of keys) {
    if (prev[key] !== next[key]) changed[key] = { from: prev[key], to: next[key] };
  }
  return changed;
}

/**
 * @param {{
 *   installDir: string,          // agent runtime dir (__dirname)
 *   runtimeFiles: string[],      // RUNTIME_JS set (+ sca-policies) to hash
 *   baselinePath: string,        // agent-selfprotect-baseline.json
 *   cleanMarkerPath: string,     // agent-selfprotect-clean.marker
 *   configPath: string,          // on-disk agent-config.json
 *   isUpgradeInProgress?: () => boolean,   // self-upgrade handshake
 *   serviceManaged?: () => boolean,        // systemd/launchd/SCM supervision
 *   hashFile?: (absPath) => string,        // REUSE the agent's FIM sha256 helper
 *   readFile?, writeFile?, existsSync?, statSync?, readdir?, rm?,
 *   log?: (msg) => void,
 *   now?: () => number,
 * }} options
 */
function createSelfProtect(options = {}) {
  const installDir = options.installDir;
  const runtimeFiles = Array.isArray(options.runtimeFiles) ? options.runtimeFiles.slice() : [];
  const baselinePath = options.baselinePath;
  const cleanMarkerPath = options.cleanMarkerPath;
  const configPath = options.configPath;
  if (!installDir || !baselinePath || !cleanMarkerPath || !configPath) {
    throw new Error("createSelfProtect: installDir, runtimeFiles, baselinePath, cleanMarkerPath, configPath are required");
  }

  const log = typeof options.log === "function" ? options.log : (m) => console.warn("[self-protect] " + m);
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const isUpgradeInProgress = typeof options.isUpgradeInProgress === "function" ? options.isUpgradeInProgress : () => false;
  const serviceManaged = typeof options.serviceManaged === "function" ? options.serviceManaged : () => false;

  // Injected I/O — real agent wires hashFile to FIM's sha256 helper; tests inject
  // an in-memory store. statSync/readdir are accepted for injection parity.
  const deps = {
    hashFile: options.hashFile || ((p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex")),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    writeFile: options.writeFile || ((p, c) => { fs.writeFileSync(p, c, { encoding: "utf8", mode: 0o600 }); try { fs.chmodSync(p, 0o600); } catch { /* unsupported */ } }),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
    statSync: options.statSync || ((p) => fs.statSync(p)),
    readdir: options.readdir || ((p) => fs.readdirSync(p)),
    rm: options.rm || ((p) => fs.rmSync(p, { force: true })),
  };

  // Warn once per failure kind — a permanently broken read must not spam.
  const warned = new Set();
  function warnOnce(kind, err) {
    if (warned.has(kind)) return;
    warned.add(kind);
    log(`${kind} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  function nowIso() {
    try { return new Date(now()).toISOString(); } catch { return new Date().toISOString(); }
  }

  // ── State ─────────────────────────────────────────────────────────────────
  // Bounded: baseline.runtime has exactly one entry per configured runtime file;
  // baseline.config holds a single hash + the enable* flag snapshot. Nothing grows
  // per-cycle.
  let baseline = null;
  let loaded = false;
  let baselineExisted = false;

  // Hash every configured runtime file that is present. A file listed in the set
  // but absent on disk is simply omitted here — the diff against the baseline is
  // what turns a missing file into a "removed" event.
  function computeRuntimeHashes() {
    const map = {};
    for (const rel of runtimeFiles) {
      const abs = path.join(installDir, rel);
      try {
        if (!deps.existsSync(abs)) continue;
        map[rel] = deps.hashFile(abs);
      } catch (e) {
        warnOnce(`hash ${rel}`, e); // unreadable — treated as absent (→ removed)
      }
    }
    return map;
  }

  // Read the on-disk config's hash + enable* flag snapshot. hashFile hashes the
  // raw bytes (consistent with the runtime hashes); the flags come from parsing.
  function readConfigState() {
    let exists = false;
    try { exists = deps.existsSync(configPath); } catch {}
    if (!exists) return { exists: false, hash: null, flags: {} };
    let hash = null;
    let flags = {};
    try { hash = deps.hashFile(configPath); } catch (e) { warnOnce("hash config", e); }
    try {
      const parsed = extractEnableFlags(deps.readFile(configPath));
      if (parsed) flags = parsed;
    } catch (e) { warnOnce("read config", e); }
    return { exists: !!hash, hash, flags };
  }

  function buildBaseline() {
    const cfg = readConfigState();
    return {
      version: BASELINE_VERSION,
      ts: nowIso(),
      runtime: computeRuntimeHashes(),
      config: { hash: cfg.hash, flags: cfg.flags },
    };
  }

  function saveBaseline() {
    try {
      deps.writeFile(baselinePath, JSON.stringify(baseline));
      return true;
    } catch (e) {
      warnOnce("save baseline", e);
      return false;
    }
  }

  // Load the baseline from disk, or compute + persist a fresh one on first run.
  // Idempotent — safe to call at startup and on a live enable. Records whether a
  // baseline already existed (used to suppress a first-run unclean-shutdown).
  function ensureBaseline() {
    if (loaded) return baseline;
    let onDisk = null;
    let existed = false;
    try {
      if (deps.existsSync(baselinePath)) {
        onDisk = JSON.parse(deps.readFile(baselinePath));
        existed = true;
      }
    } catch (e) {
      warnOnce("load baseline", e); // corrupt — rebuild fresh
      onDisk = null;
    }
    if (onDisk && typeof onDisk === "object" && onDisk.runtime) {
      baseline = onDisk;
      if (!baseline.config) baseline.config = { hash: null, flags: {} };
      baselineExisted = true;
    } else {
      baseline = buildBaseline();
      baselineExisted = existed; // corrupt-but-present still means "ran before"
      saveBaseline();
    }
    loaded = true;
    return baseline;
  }

  // ── Event builders ──────────────────────────────────────────────────────────
  function runtimeEvent(file, action, previousHash, hash) {
    return {
      message: `Agent self-protection: runtime file ${action} — ${file}`,
      source: "agent-selfprotect",
      level: "error",
      category: "agent-tamper",
      metadata: {
        event: "runtime-tamper",
        file,
        action, // "modified" | "removed" | "added"
        previousHash: previousHash || null,
        hash: hash || null,
      },
    };
  }

  function configEvent(previousHash, hash, disabled, changed) {
    const disabling = disabled.length > 0;
    const detail = disabling
      ? `monitoring disabled locally (${disabled.join(", ")})`
      : "local edit";
    return {
      message: `Agent self-protection: local agent-config.json changed — ${detail}`,
      source: "agent-selfprotect",
      level: disabling ? "error" : "warn",
      category: "agent-tamper",
      metadata: {
        event: "config-tamper",
        file: "agent-config.json",
        previousHash: previousHash || null,
        hash: hash || null,
        disabledFlags: disabled,
        changedFlags: changed,
      },
    };
  }

  function uncleanShutdownEvent() {
    return {
      message: "Agent self-protection: previous run terminated unexpectedly — no clean-shutdown marker (possible kill -9 or crash)",
      source: "agent-selfprotect",
      level: "warn",
      category: "agent-tamper",
      metadata: { event: "unclean-shutdown" },
    };
  }

  // ── Public: check cycle ─────────────────────────────────────────────────────
  // One monitoring cycle. Never throws — each stage is wrapped; a failure warns
  // once and yields no events. Returns { events, suppressed }.
  function check() {
    ensureBaseline();
    const events = [];

    // Suppress during a confirmed / in-progress self-upgrade: the runtime files
    // change LEGITIMATELY, so re-baseline silently instead of raising the alarm.
    let upgrading = false;
    try { upgrading = !!isUpgradeInProgress(); } catch (e) { warnOnce("upgrade-probe", e); }
    if (upgrading) {
      rebaseline("upgrade-in-progress");
      return { events, suppressed: true };
    }

    // 1. Runtime integrity.
    try {
      const current = computeRuntimeHashes();
      const prev = (baseline && baseline.runtime) || {};
      let changed = false;
      for (const rel of Object.keys(prev)) {
        if (!(rel in current)) {
          events.push(runtimeEvent(rel, "removed", prev[rel], null));
          changed = true;
        } else if (current[rel] !== prev[rel]) {
          events.push(runtimeEvent(rel, "modified", prev[rel], current[rel]));
          changed = true;
        }
      }
      for (const rel of Object.keys(current)) {
        if (!(rel in prev)) {
          events.push(runtimeEvent(rel, "added", null, current[rel]));
          changed = true;
        }
      }
      // Re-baseline after reporting so a change is reported ONCE, not every cycle.
      if (changed) {
        baseline.runtime = current;
        baseline.ts = nowIso();
        saveBaseline();
      }
    } catch (e) { warnOnce("runtime-check", e); }

    // 2. Config tamper.
    try {
      const cfg = readConfigState();
      const prevHash = (baseline && baseline.config && baseline.config.hash) || null;
      if (cfg.hash && cfg.hash !== prevHash) {
        const prevFlags = (baseline.config && baseline.config.flags) || {};
        if (prevHash) {
          // A real change from a known baseline — report it (once).
          const disabled = disabledFlags(prevFlags, cfg.flags);
          const changed = flagDiff(prevFlags, cfg.flags);
          events.push(configEvent(prevHash, cfg.hash, disabled, changed));
        }
        // Whether reported or seeded-late, re-baseline so it fires once.
        baseline.config = { hash: cfg.hash, flags: cfg.flags };
        baseline.ts = nowIso();
        saveBaseline();
      }
    } catch (e) { warnOnce("config-check", e); }

    return { events, suppressed: false };
  }

  // ── Public: re-baseline (upgrade confirm / rollback handshake) ──────────────
  // Recompute + persist the trusted baseline over the CURRENT files. Called by
  // the agent when a self-upgrade is confirmed healthy or rolled back, so the new
  // (or restored) files become the trusted set with no tamper alert.
  function rebaseline(reason) {
    try {
      baseline = buildBaseline();
      if (reason) baseline.reason = reason;
      loaded = true;
      saveBaseline();
      return { status: "rebaselined", reason: reason || null, files: Object.keys(baseline.runtime).length };
    } catch (e) {
      warnOnce("rebaseline", e);
      return { status: "error", error: e && e.message };
    }
  }

  // ── Public: liveness / shutdown recording ───────────────────────────────────
  // Called ONCE at startup (after ensureBaseline). A present clean marker means
  // the previous run stopped gracefully → consume it (it is absent during a live
  // run, so a subsequent kill -9 leaves it absent). A missing marker means the
  // previous run did NOT record a clean shutdown → report — UNLESS this is the
  // very first run (no baseline existed), which has nothing to judge.
  function checkStartupLiveness() {
    let present = false;
    try { present = deps.existsSync(cleanMarkerPath); } catch (e) { warnOnce("liveness-probe", e); }
    if (present) {
      try { deps.rm(cleanMarkerPath); } catch (e) { warnOnce("liveness-consume", e); }
      return null;
    }
    if (!baselineExisted) return null; // genuine first run — nothing to judge
    return uncleanShutdownEvent();
  }

  // Write the clean-exit marker on a graceful stop (called from shutdown() after
  // the final flush). Its presence on the next start proves an orderly stop.
  function markCleanExit() {
    try {
      deps.writeFile(cleanMarkerPath, JSON.stringify({ ts: nowIso() }));
      return true;
    } catch (e) {
      warnOnce("mark-clean-exit", e);
      return false;
    }
  }

  // Build the stop-signal event the agent enqueues in its SIGTERM/SIGINT path
  // BEFORE flushing. A managed stop (service manager) or an in-progress upgrade
  // restart is expected → "info"; anything else is suspicious → "warn". This only
  // RECORDS the stop — it never blocks it.
  function stopSignalEvent(signal) {
    let managed = false;
    let upgrading = false;
    try { managed = !!serviceManaged(); } catch (e) { warnOnce("service-probe", e); }
    try { upgrading = !!isUpgradeInProgress(); } catch (e) { warnOnce("upgrade-probe", e); }
    const expected = managed || upgrading;
    return {
      message: `Agent self-protection: received ${signal} stop signal` +
        (expected ? " (managed / expected stop)" : " — UNEXPECTED, possible tamper"),
      source: "agent-selfprotect",
      level: expected ? "info" : "warn",
      category: "agent-tamper",
      metadata: {
        event: "stop-signal",
        signal,
        managed: expected,
        serviceManaged: managed,
        duringUpgrade: upgrading,
      },
    };
  }

  return {
    ensureBaseline,
    check,
    rebaseline,
    checkStartupLiveness,
    markCleanExit,
    stopSignalEvent,
    // Introspection for tests / status.
    _baseline: () => baseline,
    _baselineExisted: () => baselineExisted,
  };
}

module.exports = {
  createSelfProtect,
  // Pure helpers exported for unit tests + reuse.
  extractEnableFlags,
  disabledFlags,
  flagDiff,
};
