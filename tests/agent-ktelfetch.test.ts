/**
 * Agent kernel-telemetry sidecar auto-provisioner tests (Wave K-5 — off by default).
 *
 * Exercises agent/exsiem-ktelfetch.js with a fully in-memory fake fs + injected
 * fetchAddonsManifest / downloadAddon / sha256File — no network, no real files,
 * no native binary:
 *   - pure helpers: mapOs / mapArch, isSafeName, canonical + HMAC signature verify
 *   - ensure(): disabled, unsupported platform, no-artifact, invalid manifest,
 *     bad entry, download-then-verify (installed), idempotent "current", the
 *     FAIL-CLOSED sha256-mismatch path (staged file deleted, nothing installed),
 *     signature verify gate, and never-throws contract
 *
 * Standalone tsx test, same style as tests/agent-ktelemetry.test.ts.
 */

import { createRequire } from "module";
import { createHash, createHmac } from "crypto";

const requireCjs = createRequire(import.meta.url);
const {
  createSidecarProvisioner,
  mapOs,
  mapArch,
  isSafeName,
  canonicalAddonsManifest,
  verifyManifestSignature,
} = requireCjs("../agent/exsiem-ktelfetch.js");

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const sha = (s: string) => createHash("sha256").update(s).digest("hex");

// ── In-memory fake fs (only the calls the provisioner uses) ─────────────────────
function makeFakeFs(initial: Record<string, string> = {}) {
  const files = new Map<string, string>(Object.entries(initial));
  const dirs = new Set<string>();
  const chmods: Record<string, number> = {};
  return {
    files, dirs, chmods,
    api: {
      existsSync: (p: string) => files.has(p) || dirs.has(p),
      mkdirSync: (p: string, _o?: any) => { dirs.add(p); },
      readFileSync: (p: string) => {
        if (!files.has(p)) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
        return Buffer.from(files.get(p)!);
      },
      writeFileSync: (p: string, data: any) => { files.set(p, Buffer.isBuffer(data) ? data.toString() : String(data)); },
      rmSync: (p: string, _o?: any) => { files.delete(p); },
      renameSync: (a: string, b: string) => {
        if (!files.has(a)) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
        files.set(b, files.get(a)!); files.delete(a);
      },
      chmodSync: (p: string, mode: number) => { chmods[p] = mode; },
    },
  };
}

// A provisioner whose downloadAddon writes `content` to the staging path.
function makeProv(opts: {
  fsInit?: Record<string, string>;
  enabled?: boolean;
  platform?: string;
  arch?: string;
  manifest?: any;
  content?: string;
  downloadThrows?: boolean;
  verifyToken?: string;
}) {
  const ff = makeFakeFs(opts.fsInit || {});
  const events: any[] = [];
  const prov = createSidecarProvisioner({
    fs: ff.api,
    installDir: "/opt/exsiem",
    platform: opts.platform || "linux",
    arch: opts.arch || "x64",
    enabled: opts.enabled !== undefined ? opts.enabled : true,
    verifyToken: opts.verifyToken,
    // A manifest signature is now REQUIRED by default (the manifest names a binary that
    // runs as root). These cases exercise download/hash/install MECHANICS rather than
    // signature policy, so unless a case says otherwise they stand in for a deployment
    // that has knowingly waived it. The policy itself is covered by its own section.
    allowUnsignedManifest: opts.allowUnsignedManifest !== undefined ? opts.allowUnsignedManifest : true,
    fetchAddonsManifest: async () => opts.manifest,
    downloadAddon: async (_name: string, dest: string) => {
      if (opts.downloadThrows) throw new Error("net down");
      ff.api.writeFileSync(dest, opts.content == null ? "BINARY" : opts.content);
    },
    sha256File: (p: string) => sha(ff.files.get(p) || ""),
    emit: (ev: any) => events.push(ev),
  });
  return { prov, ff, events };
}

const linuxAmd64 = (name: string, content: string, version = "0.3.0") =>
  ({ version: "1.28.0", addons: [{ name, os: "linux", arch: "amd64", version, sha256: sha(content), size: content.length }] });

// ── pure helpers ────────────────────────────────────────────────────────────────
section("mapOs / mapArch");
{
  assertEq(mapOs("linux"), "linux", "mapOs linux");
  assertEq(mapOs("win32"), "windows", "mapOs win32→windows");
  assertEq(mapOs("darwin"), null, "mapOs darwin→null (no sidecar)");
  assertEq(mapArch("x64"), "amd64", "mapArch x64→amd64");
  assertEq(mapArch("arm64"), "arm64", "mapArch arm64");
  assertEq(mapArch("ia32"), null, "mapArch ia32→null");
}

section("isSafeName");
{
  assert(isSafeName("exsiem-ktel-ebpf-linux-amd64"), "safe: normal artifact name");
  assert(isSafeName("exsiem-ktel-etw-windows-amd64.exe"), "safe: .exe name");
  assert(!isSafeName("../../etc/passwd"), "unsafe: traversal");
  assert(!isSafeName("a/b"), "unsafe: slash");
  assert(!isSafeName("a\\b"), "unsafe: backslash");
  assert(!isSafeName(""), "unsafe: empty");
  assert(!isSafeName(".."), "unsafe: dotdot");
}

section("canonical + signature verify (matches server)");
{
  const addons = [
    { name: "b-bin", os: "linux", arch: "amd64", version: "1", sha256: "bb", size: 1 },
    { name: "a-bin", os: "linux", arch: "arm64", version: "1", sha256: "aa", size: 1 },
  ];
  assertEq(canonicalAddonsManifest("9.9.9", addons), "9.9.9\na-bin:aa\nb-bin:bb", "canonical sorted+version-first");
  const token = "server-secret";
  const sig = createHmac("sha256", token).update(canonicalAddonsManifest("9.9.9", addons)).digest("hex");
  assert(verifyManifestSignature({ version: "9.9.9", addons, signature: sig }, token), "verify: good signature");
  assert(!verifyManifestSignature({ version: "9.9.9", addons, signature: "deadbeef" }, token), "verify: bad signature");
  assert(!verifyManifestSignature({ version: "9.9.9", addons, signature: sig }, "wrong-token"), "verify: wrong token");
}

// ── ensure(): the states ─────────────────────────────────────────────────────────
section("ensure — disabled / unsupported / no-artifact");
{
  const off = makeProv({ enabled: false, manifest: linuxAmd64("x", "y") });
  assertEq((await off.prov.ensure()).status, "disabled", "disabled: no-op");

  const mac = makeProv({ platform: "darwin", manifest: linuxAmd64("x", "y") });
  assertEq((await mac.prov.ensure()).status, "unsupported-platform", "darwin: unsupported-platform");

  // Manifest only offers windows; this host is linux → no-artifact.
  const winOnly = makeProv({ platform: "linux", arch: "x64", manifest: { version: "1", addons: [{ name: "w.exe", os: "windows", arch: "amd64", version: "0.1.0", sha256: sha("w"), size: 1 }] } });
  assertEq((await winOnly.prov.ensure()).status, "no-artifact", "linux host + windows-only manifest → no-artifact");
}

section("ensure — invalid manifest / bad entry");
{
  const bad1 = makeProv({ manifest: { nope: true } });
  assertEq((await bad1.prov.ensure()).status, "invalid-manifest", "invalid: missing version/addons");

  // Matching os/arch but a non-hex sha256 → bad-entry (fail closed).
  const bad2 = makeProv({ manifest: { version: "1", addons: [{ name: "exsiem-ktel-ebpf-linux-amd64", os: "linux", arch: "amd64", version: "0.3.0", sha256: "not-a-hash", size: 1 }] } });
  const r = await bad2.prov.ensure();
  assertEq(r.status, "verify-failed", "bad-entry: verify-failed");
  assertEq(r.reason, "bad-entry", "bad-entry: reason");
}

section("ensure — download + verify → installed (turnkey)");
{
  const name = "exsiem-ktel-ebpf-linux-amd64";
  const content = "REAL-EBPF-BINARY";
  const m = makeProv({ manifest: linuxAmd64(name, content), content });
  const r = await m.prov.ensure();
  assertEq(r.status, "installed", "installed: status");
  assertEq(r.path, "/opt/exsiem/" + name, "installed: path");
  assertEq(r.sha256, sha(content), "installed: sha256 returned");
  assertEq(r.version, "0.3.0", "installed: sidecar version");
  // The binary is in place, the .part staging file is gone, and it's chmod +x.
  assert(m.ff.files.has("/opt/exsiem/" + name), "installed: binary present at dest");
  assert(!m.ff.files.has("/opt/exsiem/" + name + ".part"), "installed: staging file cleaned up");
  assertEq(m.ff.chmods["/opt/exsiem/" + name + ".part"], 0o755, "installed: chmod +x before move");
  assert(m.events.some((e) => e.metadata && e.metadata.event === "installed"), "installed: emits installed event");
}

section("ensure — idempotent 'current' when hash already matches");
{
  const name = "exsiem-ktel-ebpf-linux-amd64";
  const content = "REAL-EBPF-BINARY";
  // Pre-seed the install dir with the exact bytes.
  const m = makeProv({ manifest: linuxAmd64(name, content), fsInit: { ["/opt/exsiem/" + name]: content } });
  let downloaded = false;
  // Wrap downloadAddon to detect any (unwanted) download.
  const prov = createSidecarProvisioner({
    fs: m.ff.api, installDir: "/opt/exsiem", platform: "linux", arch: "x64", enabled: true,
    allowUnsignedManifest: true, // this case is about idempotency, not signature policy
    fetchAddonsManifest: async () => linuxAmd64(name, content),
    downloadAddon: async () => { downloaded = true; },
    sha256File: (p: string) => sha(m.ff.files.get(p) || ""),
  });
  const r = await prov.ensure();
  assertEq(r.status, "current", "current: already provisioned");
  assertEq(r.sha256, sha(content), "current: returns sha256");
  assert(!downloaded, "current: does NOT re-download (idempotent)");
}

section("ensure — FAIL CLOSED when no manifest verification token is configured");
{
  // The manifest names a binary that will be spawned AS ROOT, and its sha256 comes from
  // the same source as the binary — self-referential, so it cannot substitute for a
  // signature. An unconfigured token must therefore REFUSE, not silently accept unsigned
  // delivery (which was the previous default).
  const name = "exsiem-ktel-ebpf-linux-amd64";
  const content = "ROGUE-SERVER-BINARY";
  const m = makeProv({
    manifest: linuxAmd64(name, content),
    content,
    allowUnsignedManifest: false, // the shipped default
    // verifyToken deliberately absent
  });
  const r = await m.prov.ensure();
  assertEq(r.status, "verify-failed", "no-token: refuses to provision");
  assertEq(r.reason, "no-verify-token", "no-token: reason names the missing token");
  assert(!m.ff.files.has("/opt/exsiem/" + name), "no-token: NOTHING is installed");
  const ev = m.events.find((e: any) => e?.metadata?.event === "verify-failure");
  assert(!!ev, "no-token: emits a verify-failure event (the refusal is loud, not silent)");
  assert(/UPDATE_VERIFY_TOKEN/.test(String(ev?.message || "")),
    "no-token: the message names the exact setting to configure");
  assert(/kernelTelemetryAllowUnsignedManifest/.test(String(ev?.message || "")),
    "no-token: the message names the explicit opt-out");
}

section("ensure — explicit opt-out permits unsigned delivery, loudly");
{
  // An operator may knowingly accept unsigned delivery; that must be an explicit local
  // choice AND must still announce itself.
  const name = "exsiem-ktel-ebpf-linux-amd64";
  const content = "OPERATOR-ACCEPTED-BINARY";
  const m = makeProv({ manifest: linuxAmd64(name, content), content, allowUnsignedManifest: true });
  const r = await m.prov.ensure();
  assertEq(r.status, "installed", "opt-out: provisioning proceeds");
  const warn = m.events.find((e: any) => e?.metadata?.event === "verify-skipped");
  assert(!!warn, "opt-out: emits a verify-skipped warning");
  assertEq(warn?.level, "warn", "opt-out: the waiver is surfaced at warn level");
}

section("ensure — FAIL CLOSED on sha256 mismatch (tamper/corruption)");
{
  const name = "exsiem-ktel-ebpf-linux-amd64";
  // Manifest claims the hash of GOOD, but the download delivers EVIL.
  const manifest = linuxAmd64(name, "GOOD-BYTES");
  const m = makeProv({ manifest, content: "EVIL-SWAPPED-BYTES" });
  const r = await m.prov.ensure();
  assertEq(r.status, "verify-failed", "mismatch: verify-failed");
  assertEq(r.reason, "sha256", "mismatch: reason sha256");
  assert(!m.ff.files.has("/opt/exsiem/" + name), "mismatch: binary NOT installed");
  assert(!m.ff.files.has("/opt/exsiem/" + name + ".part"), "mismatch: staged file DELETED");
  assert(m.events.some((e) => e.level === "error" && e.metadata && e.metadata.reason === "sha256"), "mismatch: emits tamper error");
}

section("ensure — signature gate blocks a forged manifest");
{
  const name = "exsiem-ktel-ebpf-linux-amd64";
  const content = "REAL";
  const good = linuxAmd64(name, content);
  // No/........wrong signature but a verifyToken is required → verify-failed.
  const forged = { ...good, signature: "0".repeat(64) };
  const m = makeProv({ manifest: forged, content, verifyToken: "server-secret" });
  const r = await m.prov.ensure();
  assertEq(r.status, "verify-failed", "sig-gate: verify-failed");
  assertEq(r.reason, "signature", "sig-gate: reason signature");
  assert(!m.ff.files.has("/opt/exsiem/" + name), "sig-gate: nothing installed");
}

section("ensure — download throws → error, install dir untouched, never throws");
{
  const m = makeProv({ manifest: linuxAmd64("exsiem-ktel-ebpf-linux-amd64", "X"), downloadThrows: true });
  const r = await m.prov.ensure();
  assertEq(r.status, "error", "download-throw: returns error status (no throw)");
  assert(!m.ff.files.has("/opt/exsiem/exsiem-ktel-ebpf-linux-amd64"), "download-throw: nothing installed");
}

// ── summary ─────────────────────────────────────────────────────────────────────
console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  Sidecar auto-provisioner tests: ${passed} passed, ${failed} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (failed > 0) {
  console.log(`\n❌ Failures:\n${failures.map((f) => `  - ${f}`).join("\n")}`);
  process.exit(1);
}
console.log(`\n✅ All sidecar auto-provisioner tests passed!`);
