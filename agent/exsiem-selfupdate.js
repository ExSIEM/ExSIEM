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
 * TRUST MODEL:
 *   - The agent authenticates every request with its Bearer API key over TLS.
 *   - The per-file sha256 gives integrity against a corrupted/truncated
 *     download — an all-or-nothing gate: ANY mismatch aborts before ANY file is
 *     swapped into the install dir. It comes from the same server as the
 *     files, so it proves nothing about WHO published the manifest.
 *   - Authenticity comes from the manifest's Ed25519 `signatureEd25519`,
 *     verified HERE against the server's public key this agent pins as
 *     config.serverSigningKey (baked in by the installer, or pinned on first
 *     contact — see exsiem-agent.js). No server secret is on the endpoint, so a
 *     compromised endpoint cannot sign for the fleet. With a pinned key, a
 *     manifest whose Ed25519 signature is missing, from another key, or
 *     invalid is REFUSED (verify-failed / bad-signature).
 *   - The legacy HMAC `signature` under a copied config.updateVerifyToken is
 *     still checked when the token is configured — an additional check, not
 *     the anchor. Without a pinned key the token/allowUnsignedUpgrade policy
 *     below applies unchanged, and the agent says once that no key is pinned.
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
// The stable bootstrap (exsiem-boot.js): never part of an upgrade (AGT-07).
const BOOTSTRAP_NAME = "exsiem-boot.js";
// sha256 of the agent/exsiem-boot.js this runtime was released with. This file
// is in the signed manifest, so the pin is as trustworthy as the upgrade that
// delivered it; adoptBootstrap() installs a downloaded bootstrap only when it
// matches. tests/agents-installed-agents-adopt-the-bootstrap.test.ts recomputes
// it from the source, so an edit to exsiem-boot.js that forgets the pin fails CI.
const BOOTSTRAP_SHA256 = "4bd3e4e02e0d27f7cec6c0e0c40b6446e14e136f46d7553b16832e0581fb29c7";
// A bootstrap already on disk from an earlier release is good enough to point
// the unit at (2.1403.0 shipped this one); it is never overwritten.
const KNOWN_BOOTSTRAP_SHA256 = [
  BOOTSTRAP_SHA256,
  "f13d7080c71370a60fca2032d5d7f426bd45e1c86f34fe1fa5017f972e64c466",
];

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

// ── Ed25519 (asymmetric) verification — shared with exsiem-ktelfetch.js and
// exsiem-actions.js, which require these from here so the fleet has ONE
// implementation of the check that gates root-privileged code.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** True when `value` is a canonical base64 Ed25519 SPKI public key (44 DER bytes). */
function isEd25519PublicKey(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]+=*$/.test(value)) return false;
  const der = Buffer.from(value, "base64");
  return der.length === 44
    && der.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)
    && der.toString("base64") === value;
}

/** First 8 hex of sha256 over the SPKI DER — the server's `signingKeyId`. */
function signingKeyIdOf(publicKeyBase64) {
  try {
    return crypto.createHash("sha256").update(Buffer.from(String(publicKeyBase64), "base64")).digest("hex").slice(0, 8);
  } catch {
    return null;
  }
}

/**
 * Verify a base64 Ed25519 signature over a canonical string with a base64 SPKI
 * public key. Never throws; anything malformed is a failed verification.
 */
function verifyEd25519Signature(canonical, signatureBase64, publicKeyBase64) {
  try {
    if (typeof signatureBase64 !== "string" || !signatureBase64 || !isEd25519PublicKey(publicKeyBase64)) return false;
    const sig = Buffer.from(signatureBase64, "base64");
    if (sig.length !== 64) return false;
    const key = crypto.createPublicKey({ key: Buffer.from(publicKeyBase64, "base64"), format: "der", type: "spki" });
    return crypto.verify(null, Buffer.from(String(canonical), "utf8"), key, sig);
  } catch {
    return false;
  }
}

/**
 * The pinned-key verdict for a manifest-shaped object: `canonical` is the
 * string both signatures cover, `manifest.signatureEd25519` the signature and
 * `manifest.signingKeyId` the server's claim of which key signed. The reason
 * distinguishes "no signature" (an older server, or one stripped in flight),
 * "another key" (a rotated server, or an impersonator) and "invalid" so the
 * refusal in the SIEM says what to do about it.
 * @returns {{ok:boolean, reason?:string, keyId:string|null, signingKeyId:any}}
 */
function verifyEd25519Manifest(canonical, manifest, publicKeyBase64) {
  const keyId = signingKeyIdOf(publicKeyBase64);
  const signingKeyId = manifest && manifest.signingKeyId;
  if (!isEd25519PublicKey(publicKeyBase64)) return { ok: false, reason: "pinned-key-invalid", keyId, signingKeyId };
  if (!manifest || typeof manifest.signatureEd25519 !== "string" || !manifest.signatureEd25519) {
    return { ok: false, reason: "no-ed25519-signature", keyId, signingKeyId };
  }
  if (typeof signingKeyId === "string" && signingKeyId && signingKeyId !== keyId) {
    return { ok: false, reason: "other-key", keyId, signingKeyId };
  }
  if (!verifyEd25519Signature(canonical, manifest.signatureEd25519, publicKeyBase64)) {
    return { ok: false, reason: "invalid", keyId, signingKeyId };
  }
  return { ok: true, keyId, signingKeyId };
}

/** Ed25519 verdict for an upgrade manifest (canonical form = canonicalManifest). */
function verifyManifestEd25519(manifest, publicKeyBase64) {
  const canonical = manifest ? canonicalManifest(manifest.version, manifest.files) : "";
  return verifyEd25519Manifest(canonical, manifest, publicKeyBase64);
}

/** One sentence an operator can act on, for a failed Ed25519 verdict. */
function describeEd25519Failure(verdict, what) {
  switch (verdict && verdict.reason) {
    case "pinned-key-invalid":
      return `the pinned serverSigningKey in agent-config.json is not a valid Ed25519 public key — fix it or remove it and reinstall`;
    case "no-ed25519-signature":
      return `the ${what} carries no Ed25519 signature — this agent pins the server's signing key (${verdict.keyId}) and refuses an unsigned ${what}`;
    case "other-key":
      return `the ${what} was signed by key ${verdict.signingKeyId}, but this agent pins ${verdict.keyId}; if the server's key was rotated, update serverSigningKey in agent-config.json or reinstall`;
    default:
      return `the ${what}'s Ed25519 signature does not verify under the pinned server key (${verdict && verdict.keyId})`;
  }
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
  // The server's Ed25519 public key this agent pins (config.serverSigningKey).
  // Local-only like the token: a server that could set it would be choosing
  // the key its own manifests are checked against.
  const pinnedKey = () => (typeof opts.serverSigningKey === "function" ? opts.serverSigningKey() : opts.serverSigningKey) || null;
  let noPinLogged = false;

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

  /**
   * Undo a swap that failed part-way: every file already moved in goes back
   * from the backup (a file the upgrade added, with no backup, is removed), the
   * marker is cleared and the agent keeps running the version it was. If the
   * restore itself fails, the marker stays armed — so the next start (the
   * bootstrap, exsiem-boot.js, then onStartup) retries it — and a restart is
   * requested so that retry happens now rather than whenever the host reboots.
   */
  function restoreAfterFailedSwap(swapped, staged, toVersion, swapErr) {
    const failures = [];
    displaced.length = 0;
    for (const name of swapped) {
      const bak = path.join(backupDir, name);
      const dst = path.join(installDir, name);
      try {
        if (fs.existsSync(bak)) moveInto(bak, dst);
        else fs.rmSync(dst, { force: true });
      } catch (e) { failures.push(`${name}: ${e && e.message}`); }
    }
    cleanupDir(stagingDir);
    for (const aside of displaced) { try { if (fs.existsSync(aside)) fs.rmSync(aside, { force: true }); } catch {} }
    displaced.length = 0;
    if (failures.length === 0) {
      removeMarker();
      cleanupDir(backupDir);
      emitEvent(
        `Agent upgrade to ${toVersion} FAILED while swapping files (${swapErr.message}); the ${swapped.length} file(s) already swapped were restored and ${currentVersion} keeps running unchanged.`,
        "error",
        { event: "swap-failed-restored", fromVersion: currentVersion, toVersion, swapped, staged, error: swapErr.message },
      );
      return { status: "error", error: swapErr.message, restored: true, swapped };
    }
    emitEvent(
      `Agent upgrade to ${toVersion} FAILED while swapping files (${swapErr.message}) and restoring ${failures.length} of them failed too (${failures.join("; ")}). The install is mixed; the upgrade marker stays armed and the agent restarts so the bootstrap retries the restore.`,
      "error",
      { event: "rollback-failed", fromVersion: currentVersion, toVersion, swapped, staged, error: swapErr.message, restoreFailures: failures },
    );
    try { restart(); } catch {}
    return { status: "error", error: swapErr.message, restored: false, restoreFailures: failures };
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

      // Asymmetric verification first: with the server's public key pinned, the
      // manifest must carry an Ed25519 signature that verifies under it. This
      // needs no secret on the endpoint, so it is the anchor; the HMAC token
      // below is then an ADDITIONAL check when configured, never a substitute.
      const pinned = pinnedKey();
      if (pinned) {
        const verdict = verifyManifestEd25519(manifest, pinned);
        if (!verdict.ok) {
          emitEvent(
            `Agent upgrade ABORTED: ${describeEd25519Failure(verdict, "manifest")}`,
            "error",
            { event: "verify-failure", reason: "bad-signature", detail: verdict.reason, keyId: verdict.keyId, signingKeyId: verdict.signingKeyId, toVersion: manifest.version },
          );
          return { status: "verify-failed", reason: "bad-signature", detail: verdict.reason };
        }
        const extraToken = verifyToken();
        if (extraToken && !verifyManifestSignature(manifest, extraToken)) {
          emitEvent(
            "Agent upgrade ABORTED: manifest signature verification failed (the Ed25519 signature verified; the HMAC under updateVerifyToken did not)",
            "error",
            { event: "verify-failure", reason: "signature", toVersion: manifest.version },
          );
          return { status: "verify-failed", reason: "signature" };
        }
      } else {
        if (!noPinLogged) {
          noPinLogged = true;
          log("no server signing key is pinned yet (serverSigningKey); the manifest is checked under the updateVerifyToken / allowUnsignedUpgrade policy until the server's key is pinned");
        }
      }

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
      const token = pinned ? null : verifyToken();
      if (pinned) {
        // Verified above under the pinned key (and the token, when set).
      } else if (!token) {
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
        // exsiem-boot.js is the stable bootstrap that rolls back a runtime which
        // cannot even load (AGT-07): an upgrade that could replace it could
        // replace the rollback with it. It changes only by reinstalling.
        if (!f || !isSafeName(f.name) || typeof f.sha256 !== "string" || f.name === BOOTSTRAP_NAME) {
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
      const swapped = [];
      try {
        for (const name of staged) {
          moveInto(path.join(stagingDir, name), path.join(installDir, name));
          swapped.push(name);
        }
      } catch (swapErr) {
        // AGT-06: a swap that fails part-way (EACCES/EBUSY/ENOSPC on the second
        // file) left the first files new and the rest old — a mixed install,
        // running, with the marker armed and no restart. Put back every file
        // already swapped NOW, from the backup taken above, and only then
        // report; the startup guard is the second line, not the first.
        return restoreAfterFailedSwap(swapped, staged, manifest.version, swapErr);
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
      if (!marker) {
        const swept = sweepStaleImages();
        return swept.length ? { status: "no-marker", sweptStaleImages: swept } : { status: "no-marker" };
      }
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

  // Everything a swap or rollback renamed aside — <name>.old-<timestamp> beside
  // the executable — is deleted once the new version confirms healthy, EXCEPT
  // the image that was still running, which Windows will not let go of. It is
  // an 80 MB file nothing will ever clean up, and a rollback that itself
  // failed can leave several. On a boot with no marker (nothing in flight) the
  // install dir is swept for them: bounded, per name, and logged, so a sweep
  // that fails on one file (still locked) says so and moves on.
  const MAX_STALE_SWEEP = 20;
  function sweepStaleImages() {
    const swept = [];
    try {
      if (typeof fs.readdirSync !== "function") return swept;
      const names = fs.readdirSync(installDir);
      for (const name of names) {
        if (!/\.old-\d+$/.test(name)) continue;
        if (swept.length >= MAX_STALE_SWEEP) {
          log(`stale-image sweep stopped at ${MAX_STALE_SWEEP} files; the rest go on the next start`);
          break;
        }
        const abs = path.join(installDir, name);
        try {
          fs.rmSync(abs, { force: true });
          swept.push(name);
          log(`removed stale image ${name} left by a previous upgrade`);
        } catch (e) {
          log(`could not remove stale image ${name} (${e && e.message}); it will be retried on the next start`);
        }
      }
    } catch (e) {
      log(`stale-image sweep skipped: ${e && e.message}`);
    }
    return swept;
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

// ── Delivering the bootstrap to agents installed before it existed (AGT-07) ──
//
// An agent installed before 2.1403.0 has a systemd unit that runs
// exsiem-agent.js directly, so the bootstrap's guard never runs for it, and a
// self-upgrade cannot fix that by itself: the bootstrap is deliberately not in
// the manifest (an upgrade must never be able to replace the thing that rolls
// upgrades back). What the upgraded runtime CAN do, once it has confirmed
// healthy, is adopt it ONCE, conservatively:
//
//   1. Only on Linux, only as a script install (not the single executable),
//      only when started by systemd (INVOCATION_ID) as exsiem-agent.service
//      (from /proc/self/cgroup), and only when the process entry is
//      exsiem-agent.js. An agent already started through the bootstrap is done.
//   2. The unit must be exactly what an installer wrote: systemd's own view
//      (systemctl show) of ExecStart is [<node>, <installDir>/exsiem-agent.js],
//      the fragment is /etc/systemd/system/exsiem-agent.service, and it holds
//      exactly one ExecStart= line with that value. Anything else — extra
//      arguments, another unit file, a path that would need quoting — is left
//      alone and reported, never "fixed".
//   3. exsiem-boot.js is downloaded from the server and installed only if its
//      sha256 equals BOOTSTRAP_SHA256 (pinned in this signed file), and only
//      after the unit's own node has loaded it and found bootGuard. A bootstrap
//      already present is never overwritten; an unrecognised one stops here.
//   4. The one ExecStart= line is rewritten (atomically, the rest of the unit
//      byte-for-byte), systemd reloads, and systemd is asked again: unless it
//      now reports [<node>, <installDir>/exsiem-boot.js], the original unit is
//      written back and reloaded. Nothing is restarted: the bootstrap takes
//      over at the next restart (the next upgrade's, or a reboot).
//
// Not covered, and said so in agent/README.md: launchd (macOS), the Windows
// scheduled task of a PowerShell/MSI install, and Docker — those keep running
// exsiem-agent.js until reinstalled.
const UNIT_NAME = "exsiem-agent.service";
const RUNTIME_ENTRY = "exsiem-agent.js";
// What systemd accepts unquoted in ExecStart= and what we are willing to write.
const PLAIN_PATH = /^\/[A-Za-z0-9_./+-]+$/;

/** argv of systemd's `ExecStart={ path=… ; argv[]=a b c ; … }`, or null. */
function parseSystemdExecStart(value) {
  const m = /argv\[\]=([^;]*?)\s*;/.exec(String(value || ""));
  if (!m) return null;
  const argv = m[1].trim().split(/\s+/).filter(Boolean);
  return argv.length ? argv : null;
}

/** "Key=Value" lines of `systemctl show` → object. */
function parseSystemctlShow(text) {
  const out = {};
  for (const line of String(text || "").split("\n")) {
    const i = line.indexOf("=");
    if (i > 0) out[line.slice(0, i)] = line.slice(i + 1);
  }
  return out;
}

/**
 * Adopt the bootstrap on an existing systemd install. Never throws; returns
 * { status, ... } where status is one of: not-applicable, already-bootstrapped,
 * refused (nothing changed; reason says why), adopted, failed-reverted.
 *
 * deps: { platform, isSea, mainFile, env, cgroup (text of /proc/self/cgroup),
 *   installDir, unitDir?, fs?, exec(cmd, args) → { status, stdout, stderr },
 *   download(name, destPath) → Promise, pendingUpgrade?() → bool, log?,
 *   emit?(message, level, metadata) }
 */
async function adoptBootstrap(deps) {
  const d = deps || {};
  const fs = d.fs || nodeFs;
  const log = typeof d.log === "function" ? d.log : () => {};
  const emit = typeof d.emit === "function" ? d.emit : () => {};
  const na = (reason) => ({ status: "not-applicable", reason });
  const refused = (reason) => {
    log(`bootstrap not adopted: ${reason}`);
    return { status: "refused", reason };
  };
  try {
    if (d.platform !== "linux") return na("not Linux");
    if (d.isSea) return na("single executable");
    const entry = path.basename(String(d.mainFile || ""));
    if (entry === BOOTSTRAP_NAME) return { status: "already-bootstrapped" };
    if (entry !== RUNTIME_ENTRY) return na(`started as ${entry || "?"}`);
    const env = d.env || {};
    if (!env.INVOCATION_ID) return na("not started by systemd");
    if (!new RegExp(`/${UNIT_NAME.replace(".", "\\.")}$`, "m").test(String(d.cgroup || ""))) return na(`not running as ${UNIT_NAME}`);
    if (typeof d.pendingUpgrade === "function" && d.pendingUpgrade()) return na("an upgrade is still unconfirmed");

    const installDir = path.resolve(String(d.installDir || ""));
    const runtimePath = path.join(installDir, RUNTIME_ENTRY);
    const bootPath = path.join(installDir, BOOTSTRAP_NAME);
    const unitPath = path.join(d.unitDir || "/etc/systemd/system", UNIT_NAME);
    if (!PLAIN_PATH.test(runtimePath)) return refused(`install path ${JSON.stringify(installDir)} would need quoting in ExecStart=`);

    const show = () => {
      const r = d.exec("systemctl", ["show", UNIT_NAME, "-p", "FragmentPath", "-p", "ExecStart", "-p", "DropInPaths"]);
      return r && r.status === 0 ? parseSystemctlShow(r.stdout) : null;
    };
    const before = show();
    if (!before) return refused("systemctl show failed");
    const argv = parseSystemdExecStart(before.ExecStart);
    if (!argv || argv.length !== 2 || argv[1] !== runtimePath || !PLAIN_PATH.test(argv[0])) {
      return refused(`ExecStart is not [<node>, ${runtimePath}] (systemd reports ${JSON.stringify(argv)})`);
    }
    if (before.FragmentPath !== unitPath) return refused(`unit file is ${JSON.stringify(before.FragmentPath)}, not ${unitPath}`);
    // Drop-ins are not refused outright (some distributions add vendor ones to
    // every service); one that overrides ExecStart= makes systemd's answer
    // after the edit differ, and the edit is then reverted.
    const node = argv[0];
    const original = fs.readFileSync(unitPath, "utf8");
    const lines = original.split("\n");
    const execIdx = lines.map((l, i) => (/^\s*ExecStart\s*=/.test(l) ? i : -1)).filter((i) => i >= 0);
    if (execIdx.length !== 1 || lines[execIdx[0]].replace(/^\s*ExecStart\s*=\s*/, "").trim() !== `${node} ${runtimePath}`) {
      return refused(`${unitPath} does not hold exactly one ExecStart=${node} ${runtimePath}`);
    }

    // The bootstrap file: present and known, or downloaded and verified.
    const sha = (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
    let staged = null;
    if (fs.existsSync(bootPath)) {
      const have = sha(bootPath);
      if (!KNOWN_BOOTSTRAP_SHA256.includes(have)) return refused(`${bootPath} is present but is not a bootstrap this runtime recognises (sha256 ${have}); reinstall the agent`);
    } else {
      staged = `${bootPath}.adopt-${process.pid}`;
      try { fs.rmSync(staged, { force: true }); } catch {}
      try { await d.download(BOOTSTRAP_NAME, staged); }
      catch (e) { try { fs.rmSync(staged, { force: true }); } catch {} return refused(`download of ${BOOTSTRAP_NAME} failed: ${e && e.message}`); }
      const got = fs.existsSync(staged) ? sha(staged) : "missing";
      if (got !== BOOTSTRAP_SHA256) {
        try { fs.rmSync(staged, { force: true }); } catch {}
        return refused(`downloaded ${BOOTSTRAP_NAME} sha256 ${got} != pinned ${BOOTSTRAP_SHA256}`);
      }
    }
    // The unit's own node must load it (requiring it does not start the agent).
    const probe = d.exec(node, ["-e",
      "const b=require(process.argv[1]);if(typeof b.bootGuard!=='function'||b.RUNTIME_ENTRY!=='exsiem-agent.js')process.exit(3)",
      staged || bootPath]);
    if (!probe || probe.status !== 0) {
      if (staged) { try { fs.rmSync(staged, { force: true }); } catch {} }
      return refused(`${node} could not load ${BOOTSTRAP_NAME} (exit ${probe && probe.status})`);
    }
    if (staged) {
      try { fs.chmodSync(staged, 0o644); } catch {}
      fs.renameSync(staged, bootPath);
    }

    // Rewrite the one line, reload, and ask systemd what it now runs.
    const writeUnit = (text) => {
      const tmp = path.join(path.dirname(unitPath), `.${UNIT_NAME}.adopt-${process.pid}`);
      const fd = fs.openSync(tmp, "w", 0o644);
      try { fs.writeSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      fs.renameSync(tmp, unitPath);
    };
    const next = lines.slice();
    next[execIdx[0]] = `ExecStart=${node} ${bootPath}`;
    next.splice(execIdx[0], 0, `# ${BOOTSTRAP_NAME} adopted by the agent (AGT-07); was: ExecStart=${node} ${runtimePath}`);
    writeUnit(next.join("\n"));
    const reload = d.exec("systemctl", ["daemon-reload"]);
    const after = reload && reload.status === 0 ? show() : null;
    const afterArgv = after ? parseSystemdExecStart(after.ExecStart) : null;
    if (!afterArgv || afterArgv.length !== 2 || afterArgv[0] !== node || afterArgv[1] !== bootPath) {
      try { writeUnit(original); } catch (e) { log(`could not write ${unitPath} back: ${e && e.message}`); }
      d.exec("systemctl", ["daemon-reload"]);
      const reason = reload && reload.status === 0 ? `systemd reports ExecStart ${JSON.stringify(afterArgv)} after the edit` : "systemctl daemon-reload failed";
      log(`bootstrap adoption reverted: ${reason}`);
      emit(`Agent bootstrap adoption reverted: ${reason}`, "warn", { event: "bootstrap-adoption-reverted", reason });
      return { status: "failed-reverted", reason };
    }
    log(`${UNIT_NAME} now runs ${bootPath}; it takes over at the next restart`);
    emit(`Agent service now starts through the stable bootstrap (${bootPath}) from the next restart`, "info",
      { event: "bootstrap-adopted", unit: unitPath, from: runtimePath, to: bootPath, downloaded: !!staged });
    return { status: "adopted", unit: unitPath, from: runtimePath, to: bootPath, downloaded: !!staged };
  } catch (e) {
    log(`bootstrap adoption error: ${e && e.message}`);
    return { status: "refused", reason: `error: ${e && e.message}` };
  }
}

module.exports = {
  createSelfUpdate,
  adoptBootstrap,
  parseSystemdExecStart,
  BOOTSTRAP_SHA256,
  KNOWN_BOOTSTRAP_SHA256,
  isSupervised,
  compareVersions,
  isNewerVersion,
  canonicalManifest,
  verifyManifestSignature,
  // Ed25519 helpers — shared with exsiem-ktelfetch.js and exsiem-actions.js.
  isEd25519PublicKey,
  signingKeyIdOf,
  verifyEd25519Signature,
  verifyEd25519Manifest,
  verifyManifestEd25519,
  describeEd25519Failure,
  isSafeName,
  parseVersion,
  MAX_START_ATTEMPTS,
  BOOTSTRAP_NAME,
};
