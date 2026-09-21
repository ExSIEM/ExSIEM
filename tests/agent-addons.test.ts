/**
 * Signed kernel-telemetry add-on (sidecar) distribution — server manifest tests.
 *
 * Exercises server/agentAddons.ts:
 *  - canonicalAddonsManifest is deterministic + order-independent (sorted by name)
 *  - buildAgentAddonsManifest hashes only the sidecar binaries actually present in
 *    a dist dir, tags os/arch/version correctly, and produces a stable HMAC
 *    signature over the canonical string
 *  - an empty / absent dist dir yields a signed, empty manifest (agent degrades)
 *  - the download whitelist matches the known artifact set
 *
 * Standalone tsx test (no server boot, no DB) — writes fake binaries to a temp dir.
 */

// The manifest HMAC uses the server signing secret (FIELD_ENCRYPTION_KEY, else
// SESSION_SECRET). Provision one for the test if the environment has none.
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-agent-addons-manifest";

import { createHash } from "crypto";
import { mkdtempSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { createRequire } from "module";
import {
  buildAgentAddonsManifest,
  canonicalAddonsManifest,
  ADDON_DOWNLOADABLES,
  KNOWN_ADDONS,
} from "../server/agentAddons";
import { agentSigningPublicKeyBase64, agentSigningKeyId } from "../server/agentSigning";

const requireCjs = createRequire(import.meta.url);
const { verifyAddonsManifestEd25519 } = requireCjs("../agent/exsiem-ktelfetch.js");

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

// ── canonicalAddonsManifest ─────────────────────────────────────────────────────
section("canonicalAddonsManifest — deterministic + sorted");
{
  const a = { name: "z-bin", os: "linux" as const, arch: "amd64" as const, version: "1", sha256: "ff", size: 1 };
  const b = { name: "a-bin", os: "linux" as const, arch: "arm64" as const, version: "1", sha256: "aa", size: 1 };
  const c1 = canonicalAddonsManifest("9.9.9", [a, b]);
  const c2 = canonicalAddonsManifest("9.9.9", [b, a]); // reversed input
  assertEq(c1, c2, "canonical: order-independent (sorted by name)");
  assertEq(c1, "9.9.9\na-bin:aa\nz-bin:ff", "canonical: version first, then sorted name:sha256");
}

// ── buildAgentAddonsManifest ────────────────────────────────────────────────────
section("buildAgentAddonsManifest — hashes present sidecars, signs");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-addons-"));
  try {
    // Drop two of the four known artifacts with known contents.
    const ebpf = KNOWN_ADDONS.find((a) => a.name.includes("ebpf") && a.arch === "amd64")!;
    const etw = KNOWN_ADDONS.find((a) => a.name.includes("etw") && a.arch === "amd64")!;
    writeFileSync(join(dir, ebpf.name), "EBPF-BINARY-BYTES");
    writeFileSync(join(dir, etw.name), "ETW-BINARY-BYTES");
    // A stray non-whitelisted file must be ignored.
    writeFileSync(join(dir, "evil.sh"), "#!/bin/sh\nrm -rf /\n");

    const m = buildAgentAddonsManifest(dir);
    assertEq(m.addons.length, 2, "build: only the two present known artifacts are listed");

    const gotEbpf = m.addons.find((a) => a.name === ebpf.name)!;
    assert(gotEbpf != null, "build: ebpf artifact present");
    assertEq(gotEbpf.sha256, sha("EBPF-BINARY-BYTES"), "build: ebpf sha256 correct");
    assertEq(gotEbpf.os, "linux", "build: ebpf os=linux");
    assertEq(gotEbpf.arch, "amd64", "build: ebpf arch=amd64");
    assertEq(gotEbpf.size, "EBPF-BINARY-BYTES".length, "build: ebpf size correct");

    const gotEtw = m.addons.find((a) => a.name === etw.name)!;
    assertEq(gotEtw.sha256, sha("ETW-BINARY-BYTES"), "build: etw sha256 correct");
    assertEq(gotEtw.os, "windows", "build: etw os=windows");

    assert(!m.addons.some((a) => a.name === "evil.sh"), "build: non-whitelisted file NOT advertised");
    assert(typeof m.signature === "string" && m.signature.length > 0, "build: manifest is signed");

    // Signature is a stable HMAC over the canonical string: rebuilding the same
    // dir yields the identical signature (deterministic).
    const m2 = buildAgentAddonsManifest(dir);
    assertEq(m2.signature, m.signature, "build: signature deterministic across rebuilds");

    // The Ed25519 signature beside it: over the same canonical string, under
    // the server's agent signing key, verifiable by the AGENT with the public
    // key alone (tests/agent-signing-ed25519.test.ts has the full gate).
    assert(typeof m.signatureEd25519 === "string" && Buffer.from(m.signatureEd25519, "base64").length === 64, "build: manifest carries a 64-byte Ed25519 signature");
    assertEq(m.signingKeyId, agentSigningKeyId(), "build: signingKeyId names the server's agent signing key");
    assertEq(m2.signatureEd25519, m.signatureEd25519, "build: Ed25519 signature deterministic across rebuilds");
    assert(verifyAddonsManifestEd25519(m, agentSigningPublicKeyBase64()).ok === true, "build: the agent's provisioner verifies it with the public key");
    assert(!verifyAddonsManifestEd25519({ ...m, version: "0.0.1" }, agentSigningPublicKeyBase64()).ok, "build: …and refuses it once the version is altered");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ── empty / absent dist dir ─────────────────────────────────────────────────────
section("buildAgentAddonsManifest — empty dir → signed empty manifest");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-addons-empty-"));
  try {
    const m = buildAgentAddonsManifest(dir);
    assertEq(m.addons.length, 0, "empty: no addons advertised");
    assert(typeof m.signature === "string" && m.signature.length > 0, "empty: still signed (agent degrades cleanly)");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ── download whitelist ──────────────────────────────────────────────────────────
section("ADDON_DOWNLOADABLES whitelist");
{
  assertEq(ADDON_DOWNLOADABLES.size, KNOWN_ADDONS.length, "whitelist: covers every known artifact");
  for (const a of KNOWN_ADDONS) {
    assert(ADDON_DOWNLOADABLES.has(a.name), `whitelist: contains ${a.name}`);
  }
  assert(!ADDON_DOWNLOADABLES.has("../../etc/passwd"), "whitelist: rejects traversal name");
}

// ── summary ─────────────────────────────────────────────────────────────────────
console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  Agent add-ons manifest tests: ${passed} passed, ${failed} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (failed > 0) {
  console.log(`\n❌ Failures:\n${failures.map((f) => `  - ${f}`).join("\n")}`);
  process.exit(1);
}
console.log(`\n✅ All agent add-ons manifest tests passed!`);
