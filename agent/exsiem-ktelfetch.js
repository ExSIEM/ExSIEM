/**
 * ExSIEM kernel-telemetry sidecar auto-provisioner (OPTIONAL, off by default).
 *
 * Turnkey, verified delivery of the optional native kernel-telemetry sidecar —
 * the "zero-touch sensor" path. When enabled, the agent fetches the SIGNED
 * add-ons manifest (GET /api/agents/addons), selects the artifact matching THIS
 * host's os+arch, and — if the local binary is missing or its sha256 doesn't
 * match the manifest — downloads it (GET /downloads/agent-addons/<name>), stages
 * it, VERIFIES the sha256, and only then atomically installs it (chmod +x on
 * POSIX). It returns the verified { path, sha256 } the agent feeds straight into
 * the kernel-telemetry consumer's verify-before-spawn gate.
 *
 * TRUST MODEL (mirrors exsiem-selfupdate.js): the Bearer-auth'd TLS channel is
 * the trust boundary; the manifest's per-binary sha256 gives integrity against a
 * corrupted/swapped download and is re-verified AFTER writing — FAIL CLOSED: any
 * mismatch deletes the staged file and provisions nothing (the agent stays on
 * userland polling). An operator holding the server's signing token can also
 * enable end-to-end manifest-signature verification (verifyToken).
 *
 * The agent core stays pure-JS and zero-dependency: every external effect (fetch
 * manifest, download, fs, hash, clock) is injected, so this is fully unit-testable
 * with no network, no filesystem, and no native binary. Same testability pattern
 * as exsiem-selfupdate.js / exsiem-ktelemetry.js.
 *
 * GPLv2.
 *
 * #StumpIndustriesLLC;)
 */

const nodeFs = require("fs");
const path = require("path");
const crypto = require("crypto");

// process.platform / process.arch → the manifest's os / arch tokens (the CI
// artifact naming). Unmapped values (e.g. darwin, 386) yield null → "no sidecar
// for this platform", a clean no-op.
function mapOs(platform) {
  if (platform === "linux") return "linux";
  if (platform === "win32") return "windows";
  return null;
}
function mapArch(arch) {
  if (arch === "x64" || arch === "amd64") return "amd64";
  if (arch === "arm64" || arch === "aarch64") return "arm64";
  return null;
}

// Reject anything that could escape the install dir; artifact names are flat
// basenames from a server whitelist, but never trust the wire.
function isSafeName(name) {
  return (
    typeof name === "string" &&
    name.length > 0 &&
    name.length <= 128 &&
    !name.includes("/") &&
    !name.includes("\\") &&
    !name.includes("\0") &&
    name !== "." &&
    name !== ".." &&
    /^[A-Za-z0-9._-]+$/.test(name)
  );
}

// Canonical string the manifest HMAC is computed over — MUST match
// server/agentAddons.ts canonicalAddonsManifest exactly (version line, then each
// addon as `name:sha256` sorted by name).
function canonicalAddonsManifest(version, addons) {
  const lines = (addons || [])
    .slice()
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((a) => `${a.name}:${a.sha256}`);
  return [version, ...lines].join("\n");
}

function verifyManifestSignature(manifest, token) {
  try {
    if (!manifest || typeof manifest.signature !== "string") return false;
    const expected = crypto
      .createHmac("sha256", token)
      .update(canonicalAddonsManifest(manifest.version, manifest.addons), "utf8")
      .digest("hex");
    // Constant-time compare (equal-length hex from the same HMAC).
    const a = Buffer.from(manifest.signature, "utf8");
    const b = Buffer.from(expected, "utf8");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

/**
 * @param {{
 *   fs?: object,
 *   installDir: string,                 // where the sidecar binary lives
 *   platform?: string,                  // defaults to process.platform
 *   arch?: string,                      // defaults to process.arch
 *   enabled?: boolean | (() => boolean),
 *   verifyToken?: string | (() => string|null),
 *   allowUnsignedManifest?: boolean | (() => boolean), // default false; see ensure()
 *   fetchAddonsManifest: () => Promise<object>, // GET /api/agents/addons
 *   downloadAddon: (name: string, destAbsPath: string) => Promise<void>,
 *   sha256File?: (p: string) => string,
 *   log?: (m: string) => void,
 *   emit?: (ev: object) => void,
 * }} opts
 */
function createSidecarProvisioner(opts = {}) {
  const fs = opts.fs || nodeFs;
  const installDir = opts.installDir;
  if (!installDir) throw new Error("createSidecarProvisioner: installDir is required");

  const platform = opts.platform || process.platform;
  const arch = opts.arch || process.arch;
  const wantOs = mapOs(platform);
  const wantArch = mapArch(arch);

  const isEnabled = typeof opts.enabled === "function" ? opts.enabled : () => !!opts.enabled;
  const verifyToken = () => (typeof opts.verifyToken === "function" ? opts.verifyToken() : opts.verifyToken) || null;
  // Explicit, informed opt-out from the required manifest signature (see ensure()).
  // Local-only and default false: absent configuration must never mean "accept unsigned".
  const allowUnsigned = () =>
    !!(typeof opts.allowUnsignedManifest === "function" ? opts.allowUnsignedManifest() : opts.allowUnsignedManifest);
  const fetchAddonsManifest = opts.fetchAddonsManifest;
  const downloadAddon = opts.downloadAddon;
  const sha256File = typeof opts.sha256File === "function"
    ? opts.sha256File
    : (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
  const log = typeof opts.log === "function" ? opts.log : () => {};
  const emit = typeof opts.emit === "function" ? opts.emit : () => {};

  function emitEvent(message, level, metadata) {
    try {
      emit({ message, level: level || "info", source: "agent-sidecar", category: "agent-health", metadata: metadata || {} });
    } catch { /* best-effort */ }
  }

  function ensureDir(dir) {
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  }

  function safeHash(p) {
    try { return String(sha256File(p) || "").toLowerCase(); } catch { return null; }
  }

  /**
   * Provision (if needed) the sidecar for this host. Returns a status object; on
   * "installed"/"current" it also carries { path, sha256, version, name } so the
   * caller can wire the kernel-telemetry consumer (sidecarPath + expectedSha256).
   * NEVER throws — all failures return a status and leave the install dir clean.
   */
  async function ensure() {
    try {
      if (!isEnabled()) return { status: "disabled" };
      if (typeof fetchAddonsManifest !== "function" || typeof downloadAddon !== "function") {
        return { status: "error", error: "no fetchAddonsManifest/downloadAddon" };
      }
      if (!wantOs || !wantArch) {
        return { status: "unsupported-platform", platform, arch };
      }

      let manifest;
      try {
        manifest = await fetchAddonsManifest();
      } catch (err) {
        return { status: "error", error: `fetch failed: ${err && err.message ? err.message : err}` };
      }
      if (!manifest || typeof manifest.version !== "string" || !Array.isArray(manifest.addons)) {
        return { status: "invalid-manifest" };
      }

      // End-to-end signature verification (pre-shared token path) — REQUIRED by default.
      //
      // This manifest names a binary that will be downloaded and SPAWNED AS ROOT, and the
      // only other integrity check is the manifest's own sha256 — i.e. a hash supplied by
      // the same party that supplied the binary, which is self-referential and worth
      // nothing against a rogue/compromised server or a spoofed download host. Treating
      // the signature as optional therefore meant the default configuration accepted
      // UNSIGNED root-binary delivery.
      //
      // Failing closed is the correct posture, but it must not silently disable a working
      // deployment: refusing with no explanation would look like auto-provisioning simply
      // stopped. So an absent token is refused LOUDLY, naming the exact setting to
      // configure, and an operator who knowingly accepts unsigned delivery can opt out
      // explicitly via allowUnsignedManifest (local-only, default false) — an informed
      // choice rather than an invisible default.
      const token = verifyToken();
      if (!token) {
        if (!allowUnsigned()) {
          emitEvent(
            "Sidecar provisioning ABORTED: no manifest verification token configured. This manifest selects a binary " +
            "that would run as root, and its sha256 comes from the same source as the binary, so it cannot stand in " +
            "for a signature. Set UPDATE_VERIFY_TOKEN (agent) to the server's signing secret, or — if you accept " +
            "unsigned delivery — set kernelTelemetryAllowUnsignedManifest=true locally.",
            "error",
            { event: "verify-failure", reason: "no-verify-token" },
          );
          return { status: "verify-failed", reason: "no-verify-token" };
        }
        emitEvent(
          "Sidecar provisioning proceeding WITHOUT manifest signature verification " +
          "(kernelTelemetryAllowUnsignedManifest=true): the downloaded binary runs as root and is trusted on the " +
          "server's word alone.",
          "warn",
          { event: "verify-skipped", reason: "unsigned-allowed" },
        );
      } else if (!verifyManifestSignature(manifest, token)) {
        emitEvent("Sidecar provisioning ABORTED: manifest signature verification failed", "error",
          { event: "verify-failure", reason: "signature" });
        return { status: "verify-failed", reason: "signature" };
      }

      const pick = manifest.addons.find((a) => a && a.os === wantOs && a.arch === wantArch);
      if (!pick) {
        return { status: "no-artifact", os: wantOs, arch: wantArch };
      }
      if (!isSafeName(pick.name) || typeof pick.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(pick.sha256)) {
        emitEvent(`Sidecar provisioning ABORTED: invalid manifest entry (${pick.name})`, "error",
          { event: "verify-failure", reason: "bad-entry", name: pick.name });
        return { status: "verify-failed", reason: "bad-entry", name: pick.name };
      }
      const wantSha = pick.sha256.toLowerCase();
      const destPath = path.join(installDir, pick.name);

      // Already provisioned & intact → no-op (idempotent).
      if (fs.existsSync(destPath) && safeHash(destPath) === wantSha) {
        return { status: "current", path: destPath, sha256: wantSha, version: pick.version, name: pick.name };
      }

      // Download to a staging path, verify, then atomically move into place.
      ensureDir(installDir);
      const stagePath = destPath + ".part";
      try { if (fs.existsSync(stagePath)) fs.rmSync(stagePath, { force: true }); } catch {}

      try {
        await downloadAddon(pick.name, stagePath);
      } catch (err) {
        try { if (fs.existsSync(stagePath)) fs.rmSync(stagePath, { force: true }); } catch {}
        return { status: "error", error: `download failed: ${err && err.message ? err.message : err}` };
      }

      const got = safeHash(stagePath);
      if (got !== wantSha) {
        // FAIL CLOSED: a tampered/corrupt/truncated binary is deleted, never run.
        try { if (fs.existsSync(stagePath)) fs.rmSync(stagePath, { force: true }); } catch {}
        emitEvent(`Sidecar provisioning ABORTED: sha256 mismatch for ${pick.name}`, "error",
          { event: "verify-failure", reason: "sha256", name: pick.name, expected: wantSha, got });
        return { status: "verify-failed", reason: "sha256", name: pick.name };
      }

      // POSIX: make it executable before it becomes the live path.
      if (platform !== "win32") {
        try { fs.chmodSync(stagePath, 0o755); } catch { /* best-effort */ }
      }
      try {
        fs.renameSync(stagePath, destPath); // atomic on same filesystem
      } catch {
        // Cross-device fallback: copy then remove the stage file.
        try {
          fs.writeFileSync(destPath, fs.readFileSync(stagePath));
          if (platform !== "win32") { try { fs.chmodSync(destPath, 0o755); } catch {} }
          fs.rmSync(stagePath, { force: true });
        } catch (err) {
          return { status: "error", error: `install failed: ${err && err.message ? err.message : err}` };
        }
      }

      emitEvent(`Kernel-telemetry sidecar provisioned & verified: ${pick.name} v${pick.version}`, "info",
        { event: "installed", name: pick.name, version: pick.version, sha256: wantSha, os: wantOs, arch: wantArch });
      return { status: "installed", path: destPath, sha256: wantSha, version: pick.version, name: pick.name };
    } catch (err) {
      return { status: "error", error: err && err.message ? err.message : String(err) };
    }
  }

  return {
    ensure,
    // Introspection / test hooks.
    targetOs: () => wantOs,
    targetArch: () => wantArch,
  };
}

module.exports = {
  createSidecarProvisioner,
  // Pure helpers exported for unit tests.
  mapOs,
  mapArch,
  isSafeName,
  canonicalAddonsManifest,
  verifyManifestSignature,
};
