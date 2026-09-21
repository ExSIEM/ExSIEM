/**
 * ExSIEM Endpoint Agent — signed self-upgrade
 *
 * Gated by config.enableAutoUpgrade (default FALSE — opt-in; it replaces the
 * running agent binaries). On an interval / at heartbeat the agent GETs
 * /api/agents/version and, when the server advertises a newer semver, downloads
 * each manifest file to a STAGING dir, verifies sha256 PER FILE, and only if ALL
 * files verify swaps them into the install dir (backing the current files up to
 * a .bak rollback dir first) and restarts.
 *
 * TRUST MODEL (honest — identical to active-response):
 *   - The agent authenticates every request with its Bearer API key over TLS.
 *     That authenticated channel is the real trust boundary.
 *   - The per-file sha256 gives integrity against a corrupted/truncated
 *     download — an all-or-nothing gate: ANY mismatch aborts before ANY file is
 *     swapped into the install dir.
 *   - The manifest HMAC signature is defence-in-depth the SERVER owns. The agent
 *     does NOT hold the server secret, so by DEFAULT it cannot verify the
 *     signature (exactly like active-response). An operator who wants true
 *     end-to-end verification sets config.updateVerifyToken to the server's HMAC
 *     signing secret; the agent then re-derives and checks the signature itself.
 *
 * ROLLBACK: a swap writes an "upgrade-in-progress" marker BEFORE moving files.
 * The post-restart agent calls onStartup() early (counts the boot attempt) and
 * confirmUpgrade() once it is healthy (clears the marker + backup). If the new
 * version keeps failing to reach a healthy state (attempts exceed a threshold),
 * or the running version isn't the target at all, onStartup() ROLLS BACK from
 * the .bak dir and restarts. Conservative by design — it never bricks the agent.
 *
 * systemd vs bare: restart() is injected by the agent. Under a service manager
 * (systemd/launchd/SCM) the agent exits cleanly and is restarted; a bare run
 * just exits and logs "restart me". Documented in agent/README.md.
 *
 * Zero dependencies (crypto/fs/path are built in) — same constraint as
 * exsiem-agent.js. Every external effect (fetch manifest, download, restart,
 * event emit) is injected so this file is fully unit-testable.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const crypto = require("crypto");
const nodeFs = require("fs");
const path = require("path");

const MAX_START_ATTEMPTS = 3; // boots of the new version before we roll back

// ── Semver comparison (tiny, dependency-free) ─────────────────────────────────
// Handles "1.8.0", "1.10.0", and prerelease-ish "1.8.0-rc1". A release outranks
// its own prerelease (1.8.0 > 1.8.0-rc1); two prereleases compare by identifier.
function parseVersion(v) {
  const s = String(v == null ? "" : v).trim().replace(/^v/, "");
  const [mainPart, ...preParts] = s.split("-");
  const nums = mainPart.split(".").map((n) => {
    const p = parseInt(n, 10);
    return Number.isFinite(p) ? p : 0;
  });
  while (nums.length < 3) nums.push(0);
  return { nums: nums.slice(0, 3), pre: preParts.join("-") };
}

/** -1 if a<b, 0 if equal, 1 if a>b. */
function compareVersions(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  for (let i = 0; i < 3; i++) {
    if (pa.nums[i] > pb.nums[i]) return 1;
    if (pa.nums[i] < pb.nums[i]) return -1;
  }
  // Main versions equal — a release (no pre) beats a prerelease.
  if (pa.pre === pb.pre) return 0;
  if (!pa.pre) return 1;
  if (!pb.pre) return -1;
  return pa.pre < pb.pre ? -1 : 1;
}

/** True when serverVersion is strictly newer than currentVersion. */
function isNewerVersion(serverVersion, currentVersion) {
  return compareVersions(serverVersion, currentVersion) > 0;
}

// ── Manifest canonicalization + optional signature verification ───────────────
// MUST match server/agentVersion.ts canonicalManifest exactly.
function canonicalManifest(version, files) {
  const lines = (files || [])
    .slice()
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((f) => `${f.name}:${f.sha256}`);
  return [version, ...lines].join("\n");
}

/**
 * Verify the manifest HMAC using a pre-shared token (== the server's signing
 * secret). Constant-time compare. Returns false on any error / missing input.
 */
function verifyManifestSignature(manifest, token) {
  try {
    if (!manifest || !token || typeof manifest.signature !== "string") return false;
    const expected = crypto
      .createHmac("sha256", token)
      .update(canonicalManifest(manifest.version, manifest.files), "utf8")
      .digest("hex");
    const a = Buffer.from(expected, "utf8");
    const b = Buffer.from(String(manifest.signature), "utf8");
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

// Reject path traversal / absolute paths in manifest file names. Allows a
// forward-slash subdir (e.g. sca-policies/linux-baseline.json) but no '..',
// no leading '/', no backslashes, no drive letters.
function isSafeName(name) {
  if (typeof name !== "string" || !name) return false;
  if (name.length > 256) return false;
  if (!/^[A-Za-z0-9._\-/]+$/.test(name)) return false;
  if (name.startsWith("/")) return false;
  if (name.split("/").some((seg) => seg === "" || seg === "." || seg === "..")) return false;
  return true;
}

/**
 * Will a service manager restart this agent if it exits?
 *
 * It decides the EXIT CODE after an upgrade, and getting it wrong leaves an
 * endpoint with no agent. The units and tasks the installers have shipped for
 * years restart a FAILED process (systemd Restart=on-failure, the Windows task's
 * -RestartCount), so a supervised agent must exit non-zero — 75, EX_TEMPFAIL —
 * and an unsupervised one exits 0 and says "restart me".
 *
 * systemd sets INVOCATION_ID. launchd and the installers set
 * EXSIEM_SERVICE_MANAGED. WINDOWS SETS NEITHER: its only supported deployment is
 * the scheduled task, which cannot easily hand the process an environment
 * variable — so every Windows agent read as unsupervised, exited 0 after an
 * upgrade, and stayed stopped until the next reboot. Hence the platform default,
 * and the explicit "0" escape hatch for someone running the agent by hand.
 *
 * Pure, so a test can ask it about a platform it is not running on.
 */
function isSupervised(platform, env) {
  const e = env || {};
  if (e.EXSIEM_SERVICE_MANAGED === "0") return false;
  if (e.EXSIEM_SERVICE_MANAGED === "1") return true;
  if (e.INVOCATION_ID) return true;
  return platform === "win32";
}

function createSelfUpdate(opts = {}) {
  const fs = opts.fs || nodeFs;
  const installDir = opts.installDir;
  const stagingDir = opts.stagingDir;
  const backupDir = opts.backupDir;
  const markerPath = opts.markerPath;
  if (!installDir || !stagingDir || !backupDir || !markerPath) {
    throw new Error("createSelfUpdate: installDir, stagingDir, backupDir, markerPath are required");
  }
  const currentVersion = String(opts.currentVersion || "0.0.0");
  const maxStartAttempts = opts.maxStartAttempts || MAX_START_ATTEMPTS;

  const log = typeof opts.log === "function" ? opts.log : () => {};
  const emit = typeof opts.emit === "function" ? opts.emit : () => {};
  const restart = typeof opts.restart === "function" ? opts.restart : () => {};
  const now = typeof opts.now === "function" ? opts.now : () => new Date();
  const isEnabled = typeof opts.enabled === "function" ? opts.enabled : () => !!opts.enabled;
  const verifyToken = () => (typeof opts.verifyToken === "function" ? opts.verifyToken() : opts.verifyToken) || null;
  // Local-only, informed waiver of the signature requirement (see checkAndUpgrade).
  const allowUnsigned = () =>
    !!(typeof opts.allowUnsignedUpgrade === "function" ? opts.allowUnsignedUpgrade() : opts.allowUnsignedUpgrade);

  // Injected I/O — real agent wires these to its HTTP helpers; tests inject mocks.
  const fetchManifest = opts.fetchManifest; // async () => manifest
  const downloadFile = opts.downloadFile;   // async (name, destAbsPath) => void
  const sha256File = typeof opts.sha256File === "function"
    ? opts.sha256File
    : (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");

  function emitEvent(message, level, metadata) {
    try {
      emit({ message, level: level || "info", source: "agent-upgrade", category: "agent-health", metadata: metadata || {} });
    } catch {}
  }

  function ensureParent(absPath) {
    const dir = path.dirname(absPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  }
  function prepDir(dir, clean) {
    if (clean && fs.existsSync(dir)) {
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
    }
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  }
  function cleanupDir(dir) {
    try { if (fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  }
  function copyFile(src, dst) {
    ensureParent(dst);
    fs.writeFileSync(dst, fs.readFileSync(src));
  }
  // Files renamed aside to make room at the name of a running executable.
  // Deleted once the new version confirms healthy, or by the rollback once the
  // backup is back in place — except the image that is still running, which
  // Windows will not let go of; that one stays beside the executable as
  // <name>.old-<timestamp> until the next boot.
  const displaced = [];

  function moveInto(src, dst) {
    ensureParent(dst);
    try {
      fs.renameSync(src, dst); // fast path (same filesystem)
      return;
    } catch (err) {
      // WINDOWS REFUSES TO OVERWRITE A RUNNING EXECUTABLE — and the agent that
      // is performing this upgrade IS that executable when it was installed as
      // ExSIEMAgent.exe. What Windows does allow is RENAMING a running image,
      // so displace the target and then move the new one into the name the
      // scheduled task launches. Without this the .exe upgrade fails at the
      // last step with EPERM/EBUSY, having verified everything.
      if (fs.existsSync(dst)) {
        const aside = `${dst}.old-${Date.now()}`;
        try {
          fs.renameSync(dst, aside);
          displaced.push(aside);
          try { fs.renameSync(src, dst); return; }
          catch (e2) {
            // Put it back rather than leaving the install without the file the
            // service starts. Then fall through to the copy path below.
            try { fs.renameSync(aside, dst); displaced.pop(); } catch {}
            void e2;
          }
        } catch { /* could not displace either — fall through */ }
      }
      void err;
    }
    copyFile(src, dst);        // cross-device fallback
    try { fs.rmSync(src, { force: true }); } catch {}
  }
  function writeMarker(m) {
    ensureParent(markerPath);
    fs.writeFileSync(markerPath, JSON.stringify(m), "utf8");
  }
  function readMarker() {
    try {
      if (!fs.existsSync(markerPath)) return null;
      return JSON.parse(fs.readFileSync(markerPath, "utf8"));
    } catch { return null; }
  }
  function removeMarker() {
    try { if (fs.existsSync(markerPath)) fs.rmSync(markerPath, { force: true }); } catch {}
  }

  function rollback(marker) {
    try {
      // Restore with the SAME rename-based install the swap used. This was a
      // copy — writeFileSync over the install path — which Windows refuses for
      // the running ExSIEMAgent.exe, the exact constraint moveInto() exists
      // for. So the rollback of a failed executable upgrade threw EBUSY/EPERM
      // here, returned {status:"error"} before the marker was cleared or the
      // restart requested, and the broken version kept running, re-failing on
      // every boot with the marker still armed: the one outcome the marker was
      // written to prevent. Renaming the running image aside is allowed, so the
      // backup is moved into place the way the upgrade was.
      displaced.length = 0;
      for (const name of (marker.files || [])) {
        const bak = path.join(backupDir, name);
        if (fs.existsSync(bak)) moveInto(bak, path.join(installDir, name));
      }
      removeMarker();
      cleanupDir(backupDir);
      // Everything renamed aside — by the swap (the previous image, recorded in
      // the marker) and by this restore (the failed one) — is stale now. Best
      // effort: the image still running survives the delete on Windows.
      for (const aside of [...(marker.displaced || []), ...displaced]) {
        try { if (fs.existsSync(aside)) fs.rmSync(aside, { force: true }); } catch {}
      }
      displaced.length = 0;
      emitEvent(
        `Agent upgrade ROLLED BACK to ${marker.fromVersion} after failed start of ${marker.toVersion}`,
        "error",
        { event: "rollback", failedVersion: marker.toVersion, restoredVersion: marker.fromVersion },
      );
      restart();
      return { status: "rolled-back", failedVersion: marker.toVersion, restoredVersion: marker.fromVersion };
    } catch (err) {
      // The marker stays armed on purpose: the next boot retries the restore.
      // Say so, because a silent {status:"error"} here is a host that keeps
      // booting a broken agent with nothing in the SIEM to explain it.
      emitEvent(
        `Agent upgrade rollback to ${marker.fromVersion} FAILED: ${err.message}. The install still holds ${marker.toVersion}; the rollback is retried on the next start.`,
        "error",
        { event: "rollback-failed", failedVersion: marker.toVersion, restoredVersion: marker.fromVersion, error: err.message },
      );
      return { status: "error", error: err.message };
    }
  }

  // ── Main check: fetch manifest, verify, stage, swap, restart ────────────────
  async function check(runtimeOpts = {}) {
    const dryRun = !!runtimeOpts.dryRun;
    // `force` is an operator pressing "Update agent" in the console, which is a
    // different thing from the unattended timer that enableAutoUpgrade governs.
    // It bypasses that switch and NOTHING else: the signature requirement, the
    // per-file sha256 and the all-or-nothing swap all still apply, because they
    // protect against a bad payload rather than against the operator.
    const forced = !!runtimeOpts.force;
    try {
      if (!forced && !isEnabled()) return { status: "disabled" };
      if (typeof fetchManifest !== "function") return { status: "error", error: "no fetchManifest" };

      const manifest = await fetchManifest();
      if (!manifest || typeof manifest.version !== "string" || !Array.isArray(manifest.files)) {
        return { status: "invalid-manifest" };
      }
      if (!isNewerVersion(manifest.version, currentVersion)) {
        return { status: "up-to-date", serverVersion: manifest.version, currentVersion };
      }

      emitEvent(
        `Agent upgrade available: ${currentVersion} -> ${manifest.version}`,
        "info",
        { event: "available", fromVersion: currentVersion, toVersion: manifest.version, fileCount: manifest.files.length },
      );

      // End-to-end signature verification. FAIL CLOSED without a token.
      //
      // The manifest's per-file sha256 comes from the same server that serves
      // the files, so it proves integrity of the download, not authenticity of
      // the sender; and enableAutoUpgrade is server-pushable (fleet-wide via a
      // group template). Accepting an unsigned manifest therefore let anyone
      // who could impersonate or compromise the server push
      // {enableAutoUpgrade:true} and ship arbitrary JavaScript that this
      // process — root/SYSTEM — installs and restarts into. The kernel-telemetry
      // sidecar closed exactly this in 2.617.0; the core runtime, a bigger
      // primitive, kept the weaker rule. Same posture now: a missing token is
      // refused LOUDLY, naming the setting, and an operator who knowingly
      // accepts unsigned delivery says so locally via allowUnsignedUpgrade
      // (never remote-pushable, default false).
      const token = verifyToken();
      if (!token) {
        if (!allowUnsigned()) {
          emitEvent(
            "Agent upgrade ABORTED: no manifest verification token configured. The manifest's sha256 values " +
            "come from the same source as the files, so they cannot stand in for a signature, and the files " +
            "replace this agent's own runtime as root. Set UPDATE_VERIFY_TOKEN (agent) to the server's " +
            "AGENT_MANIFEST_SIGNING_KEY, or — if you accept unsigned delivery — set allowUnsignedUpgrade=true locally.",
            "error",
            { event: "verify-failure", reason: "no-verify-token", toVersion: manifest.version },
          );
          return { status: "verify-failed", reason: "no-verify-token" };
        }
        emitEvent(
          "Agent upgrade proceeding WITHOUT manifest signature verification (allowUnsignedUpgrade=true): " +
          "the downloaded runtime runs as root and is trusted on the server's word alone.",
          "warn",
          { event: "verify-skipped", reason: "unsigned-allowed", toVersion: manifest.version },
        );
      } else if (!verifyManifestSignature(manifest, token)) {
        emitEvent(
          "Agent upgrade ABORTED: manifest signature verification failed",
          "error",
          { event: "verify-failure", reason: "signature", toVersion: manifest.version },
        );
        return { status: "verify-failed", reason: "signature" };
      }

      // A newer version that ships NOTHING is not an upgrade. Left unguarded
      // this path stages zero files, backs up zero files, writes the marker,
      // moves zero files and reports "applied" — the agent restarts, runs the
      // code it already had, and the fleet view shows every endpoint upgraded.
      // The SEA manifest can legitimately be empty (the server has not built
      // ExSIEMAgent.exe yet), so this is a real state, not a theoretical one.
      if (manifest.files.length === 0) {
        emitEvent(
          `Agent upgrade to ${manifest.version} SKIPPED: the server advertises the version but lists no files for this ` +
          "install kind. For an agent installed as a single executable this means the server has not built " +
          "ExSIEMAgent.exe yet; it will be offered again on the next check.",
          "warn",
          { event: "no-files", toVersion: manifest.version, fromVersion: currentVersion },
        );
        return { status: "no-files", serverVersion: manifest.version, currentVersion };
      }

      // Stage every file, verifying sha256. ALL-OR-NOTHING: any bad entry or
      // hash mismatch aborts before ANY install-dir mutation.
      prepDir(stagingDir, true);
      const staged = [];
      for (const f of manifest.files) {
        if (!f || !isSafeName(f.name) || typeof f.sha256 !== "string") {
          emitEvent(
            `Agent upgrade ABORTED: invalid manifest entry (${f && f.name})`,
            "error",
            { event: "verify-failure", reason: "bad-entry", file: f && f.name },
          );
          cleanupDir(stagingDir);
          return { status: "verify-failed", reason: "bad-entry", file: f && f.name };
        }
        const dest = path.join(stagingDir, f.name);
        ensureParent(dest);
        await downloadFile(f.name, dest);
        const got = String(sha256File(dest) || "").toLowerCase();
        if (got !== String(f.sha256).toLowerCase()) {
          emitEvent(
            `Agent upgrade ABORTED: sha256 mismatch for ${f.name}`,
            "error",
            { event: "verify-failure", reason: "sha256", file: f.name, expected: f.sha256, got },
          );
          cleanupDir(stagingDir);
          return { status: "verify-failed", reason: "sha256", file: f.name };
        }
        staged.push(f.name);
      }

      emitEvent(
        `Agent upgrade staged & verified: ${staged.length} file(s) for ${manifest.version}`,
        "info",
        { event: "staged", toVersion: manifest.version, files: staged },
      );

      // Swap: back up current files, write the marker, then move staged in.
      prepDir(backupDir, true);
      for (const name of staged) {
        const cur = path.join(installDir, name);
        if (fs.existsSync(cur)) copyFile(cur, path.join(backupDir, name));
      }
      writeMarker({
        fromVersion: currentVersion,
        toVersion: manifest.version,
        ts: now().toISOString(),
        files: staged,
        attempts: 0,
      });
      displaced.length = 0;
      for (const name of staged) {
        moveInto(path.join(stagingDir, name), path.join(installDir, name));
      }
      cleanupDir(stagingDir);
      // Re-write the marker now that the swap is done, so the paths displaced
      // by it survive a restart and confirmUpgrade() can clean them up.
      if (displaced.length) {
        try {
          const m = readMarker();
          if (m) writeMarker({ ...m, displaced: displaced.slice() });
        } catch {}
      }

      emitEvent(
        `Agent upgrade applied: ${currentVersion} -> ${manifest.version}. Restarting.`,
        "info",
        { event: "applied", fromVersion: currentVersion, toVersion: manifest.version, files: staged },
      );

      if (!dryRun) restart();
      return { status: "applied", fromVersion: currentVersion, toVersion: manifest.version, files: staged };
    } catch (err) {
      // NEVER throw — a failed upgrade must not take down the agent.
      emitEvent(`Agent upgrade error: ${err.message}`, "warn", { event: "error", error: err.message });
      return { status: "error", error: err.message };
    }
  }

  // Called EARLY at agent startup. Counts this boot of the post-upgrade version
  // and rolls back if the new version isn't reaching a healthy state.
  function onStartup() {
    try {
      const marker = readMarker();
      if (!marker) return { status: "no-marker" };
      marker.attempts = (marker.attempts || 0) + 1;
      writeMarker(marker);
      if (marker.toVersion === currentVersion) {
        if (marker.attempts > maxStartAttempts) {
          return rollback(marker);
        }
        return { status: "pending-confirm", attempts: marker.attempts, toVersion: marker.toVersion };
      }
      // Running a version that isn't the upgrade target — swap didn't take.
      return rollback(marker);
    } catch (err) {
      return { status: "error", error: err.message };
    }
  }

  /** True while an upgrade marker is present (a swap not yet confirmed healthy). */
  function hasPendingUpgrade() {
    try { return !!readMarker(); } catch { return false; }
  }

  // Called once the agent is HEALTHY (e.g. after a successful heartbeat/config
  // pull). Commits the upgrade: clears the marker + backup.
  function confirmUpgrade() {
    try {
      const marker = readMarker();
      if (!marker) return { status: "no-marker" };
      if (marker.toVersion === currentVersion) {
        removeMarker();
        cleanupDir(backupDir);
        // The previous executable, renamed aside because Windows would not let
        // it be overwritten while it was running. Now that its replacement has
        // booted healthy, it is just a stale 80 MB file.
        for (const aside of (marker.displaced || [])) {
          try { if (fs.existsSync(aside)) fs.rmSync(aside, { force: true }); } catch {}
        }
        emitEvent(
          `Agent upgrade confirmed healthy on ${currentVersion}`,
          "info",
          { event: "confirmed", version: currentVersion },
        );
        return { status: "confirmed", version: currentVersion };
      }
      return { status: "mismatch", markerVersion: marker.toVersion, currentVersion };
    } catch (err) {
      return { status: "error", error: err.message };
    }
  }

  return { check, onStartup, confirmUpgrade, currentVersion, hasPendingUpgrade };
}

module.exports = {
  createSelfUpdate,
  isSupervised,
  compareVersions,
  isNewerVersion,
  canonicalManifest,
  verifyManifestSignature,
  isSafeName,
  parseVersion,
  MAX_START_ATTEMPTS,
};
