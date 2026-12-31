/**
 * ExSIEM Endpoint Agent — stable bootstrap.
 *
 * What the service manager runs (systemd ExecStart, the launchd plist, the
 * Windows scheduled task, the .deb unit, the container command): this file,
 * which then loads exsiem-agent.js. It exists for one reason (2.1402.0 audit
 * AGT-07): the rollback guard in exsiem-selfupdate.js runs from INSIDE the
 * runtime it guards. exsiem-agent.js requires ~45 modules at top level before
 * it reaches selfUpdate.onStartup(), so an upgrade that installs a runtime
 * which cannot load — a syntax error, a module that throws while loading, a
 * require of a file the manifest did not ship — never reaches the guard: the
 * boot is never counted, nothing is rolled back, and the service manager
 * restarts the same broken runtime forever.
 *
 * So the guard's first half lives here, outside everything an upgrade
 * replaces:
 *   - Before the runtime is loaded, a boot under an armed upgrade marker is
 *     COUNTED (marker.bootAttempts, written to disk first). Past
 *     MAX_BOOT_ATTEMPTS boots without the runtime confirming health, the
 *     backup is restored before the runtime is loaded at all.
 *   - If loading the runtime throws while a marker is armed, the backup is
 *     restored at once, every module of the failed runtime is dropped from
 *     the require cache, and the restored runtime is loaded in this process.
 *   - A load failure with no upgrade in flight is not this file's to fix: it
 *     is rethrown, exactly as if the runtime had been started directly.
 *
 * This file is NEVER replaced by a self-upgrade: it is not in the signed
 * manifest (server/agentInstaller.ts RUNTIME_JS) and exsiem-selfupdate.js
 * refuses a manifest that names it. It changes only by reinstalling (an
 * install that predates it gets it once, verified against a pin in the signed
 * runtime — exsiem-selfupdate.js adoptBootstrap — and never replaced). It uses
 * nothing but fs and path, and reads the same marker and backup the updater
 * writes (relative to the working directory, as exsiem-agent.js does).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const nodeFs = require("fs");
const path = require("path");

const BOOTSTRAP_NAME = "exsiem-boot.js";
const RUNTIME_ENTRY = "exsiem-agent.js";
// Boots of an unconfirmed upgrade before the backup is put back. The runtime's
// own guard (exsiem-selfupdate.js MAX_START_ATTEMPTS) uses the same number.
const MAX_BOOT_ATTEMPTS = 3;

/**
 * The guard. opts: { installDir, workDir, fs?, log?, loadRuntime?(), clearRuntimeCache?(),
 * displaceRunning?, reloadInProcess? }.
 * Returns what happened ({ status, ... }); throws only what loading the
 * runtime threw when no upgrade was in flight (or the restored runtime threw too).
 *
 * The single-file ExSIEMAgent.exe (exsiem-agent-sea.js run()) uses the same
 * guard with two differences, because there the "runtime" is the executable
 * that is running: displaceRunning renames the running image aside before the
 * backup is moved into its name (Windows refuses to overwrite a running image
 * but allows renaming it; the runtime's stale-image sweep deletes the aside
 * copy later), and reloadInProcess:false returns "rolled-back-restart" instead
 * of loading the restored runtime here — the restored code is a different
 * executable, so the caller exits for the scheduled task to start it.
 */
function bootGuard(opts = {}) {
  const fs = opts.fs || nodeFs;
  const installDir = opts.installDir || __dirname;
  const workDir = opts.workDir || process.cwd();
  const markerPath = path.join(workDir, "agent-upgrade.marker");
  const backupDir = path.join(workDir, "agent-upgrade-backup");
  const log = typeof opts.log === "function" ? opts.log : (m) => console.error(`[exsiem-boot] ${m}`);
  const displaceRunning = opts.displaceRunning === true;
  const reloadInProcess = opts.reloadInProcess !== false;
  const loadRuntime = typeof opts.loadRuntime === "function" ? opts.loadRuntime : () => require(path.join(installDir, RUNTIME_ENTRY));
  const clearRuntimeCache = typeof opts.clearRuntimeCache === "function" ? opts.clearRuntimeCache : () => {
    const prefix = path.resolve(installDir) + path.sep;
    for (const key of Object.keys(require.cache)) {
      if (key.startsWith(prefix) && path.basename(key) !== BOOTSTRAP_NAME) delete require.cache[key];
    }
  };

  const readMarker = () => {
    let text;
    try { text = fs.readFileSync(markerPath, "utf8"); } catch { return null; }
    try { const m = JSON.parse(text); return m && typeof m === "object" ? m : null; } catch { return null; }
  };
  const writeMarker = (m) => {
    const tmp = `${markerPath}.tmp`;
    const fd = fs.openSync(tmp, "w", 0o600);
    // ALL of it, or the old marker stays. writeSync may write less than it was
    // given; the count was ignored, so 15 of 189 bytes were fsynced and renamed
    // over a valid marker, and the rollback it described could not be read.
    let whole = false;
    try {
      const buf = Buffer.from(JSON.stringify(m), "utf8");
      let off = 0;
      while (off < buf.length) {
        const n = fs.writeSync(fd, buf, off, buf.length - off);
        if (!(n > 0)) throw new Error(`short write (${off} of ${buf.length} bytes)`);
        off += n;
      }
      fs.fsyncSync(fd);
      whole = true;
    } finally {
      fs.closeSync(fd);
      if (!whole) { try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ } }
    }
    fs.renameSync(tmp, markerPath);
  };

  /** Put every backed-up file of the marker back; true when all are back (then the marker is removed). */
  const restore = (marker, why) => {
    const files = Array.isArray(marker.files) ? marker.files : [];
    const failures = [];
    for (const name of files) {
      if (typeof name !== "string" || !name || name === BOOTSTRAP_NAME || path.isAbsolute(name) || name.split(/[\\/]/).includes("..")) continue;
      const bak = path.join(backupDir, name);
      const dst = path.join(installDir, name);
      if (!fs.existsSync(bak)) continue; // a file the upgrade added: the old runtime never requires it
      try {
        try { fs.renameSync(bak, dst); } catch (_renameErr) {
          if (displaceRunning && fs.existsSync(dst)) {
            const aside = `${dst}.old-${Date.now()}`;
            fs.renameSync(dst, aside);
            try { fs.renameSync(bak, dst); } catch (e2) {
              try { fs.renameSync(aside, dst); } catch { /* leave it aside; the marker stays armed */ }
              throw e2;
            }
          } else {
            fs.writeFileSync(dst, fs.readFileSync(bak));
          }
        }
      } catch (e) { failures.push(`${name}: ${e && e.message}`); }
    }
    if (failures.length) {
      log(`rollback of the upgrade to ${marker.toVersion} (${why}) FAILED for ${failures.length} file(s): ${failures.join("; ")} — the marker stays armed and the restore is retried on the next start`);
      return false;
    }
    try { fs.rmSync(markerPath, { force: true }); } catch { /* best effort */ }
    try { fs.rmSync(backupDir, { recursive: true, force: true }); } catch { /* best effort */ }
    log(`upgrade to ${marker.toVersion} ROLLED BACK to ${marker.fromVersion} by the bootstrap: ${why}`);
    return true;
  };

  let marker = readMarker();
  if (marker) {
    marker.bootAttempts = (Number(marker.bootAttempts) || 0) + 1;
    try { writeMarker(marker); } catch (e) { log(`could not record this boot under the upgrade marker (${e && e.message})`); }
    if (marker.bootAttempts > MAX_BOOT_ATTEMPTS) {
      const failedVersion = marker.toVersion, restoredVersion = marker.fromVersion;
      const restored = restore(marker, `${marker.bootAttempts - 1} boots of ${marker.toVersion} without it confirming healthy`);
      if (restored && !reloadInProcess) return { status: "rolled-back-restart", failedVersion, restoredVersion };
      if (restored) marker = null;
    }
  }

  try {
    loadRuntime();
    return { status: marker ? "loaded-pending-confirm" : "loaded", bootAttempts: marker ? marker.bootAttempts : 0 };
  } catch (err) {
    // The marker on disk; or, when a marker file is there but cannot be read
    // (damaged by an older bootstrap's short write), the one this boot read.
    // A marker that is GONE means the upgrade was confirmed or already undone.
    const armed = readMarker() || (marker && fs.existsSync(markerPath) ? marker : null);
    if (!armed) throw err;
    if (!restore(armed, `the runtime failed to load: ${err && err.message ? err.message : String(err)}`)) throw err;
    if (!reloadInProcess) return { status: "rolled-back-restart", failedVersion: armed.toVersion, restoredVersion: armed.fromVersion, error: err && err.message };
    clearRuntimeCache();
    loadRuntime(); // the restored runtime; if this throws too, it is not an upgrade's doing
    return { status: "rolled-back", failedVersion: armed.toVersion, restoredVersion: armed.fromVersion, error: err && err.message };
  }
}

module.exports = { bootGuard, BOOTSTRAP_NAME, RUNTIME_ENTRY, MAX_BOOT_ATTEMPTS };

if (require.main === module) {
  try {
    bootGuard();
  } catch (err) {
    console.error(err && err.stack ? err.stack : String(err));
    process.exit(1);
  }
}
