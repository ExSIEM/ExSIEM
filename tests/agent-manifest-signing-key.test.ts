/**
 * Agent upgrade / add-on manifests can be signed with a DEDICATED key.
 *
 * The agent verifies a manifest only if it holds the signing key, and the
 * documented way to provide one was to copy FIELD_ENCRYPTION_KEY (or
 * SESSION_SECRET) onto every endpoint — the same value that is the at-rest
 * encryption master key, the audit-seal HMAC key and the active-response
 * signing key. One compromised endpoint then decrypted every stored
 * credential from a database dump. AGENT_MANIFEST_SIGNING_KEY is the one
 * secret meant to leave the server; nothing else is unlocked by it.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

async function main() {
  process.env.FIELD_ENCRYPTION_KEY = "server-master-key-0123456789abcdef";
  delete process.env.AGENT_MANIFEST_SIGNING_KEY;
  const { agentManifestHmac, agentSecretHmac, manifestSigningKeyIsDedicated, effectiveManifestVerifyToken } = await import("../server/activeResponse");
  const { createHmac } = await import("crypto");

  console.log("\n── unset → signs with a key DERIVED from the shared key (never the master), and says so ──");
  const warnings: string[] = [];
  const origWarn = console.warn;
  console.warn = (m: any) => { warnings.push(String(m)); };
  try {
    ok(agentManifestHmac("v1\na:b") !== agentSecretHmac("v1\na:b"), "without AGENT_MANIFEST_SIGNING_KEY the manifest HMAC is NOT the shared-key HMAC (an agent holding the verify token cannot recover the master)");
    ok(agentManifestHmac("v1\na:b") === createHmac("sha256", effectiveManifestVerifyToken()).update("v1\na:b", "utf8").digest("hex"), "…it is the HMAC under the derived key that GET /api/agents/manifest-key hands agents");
    ok(!manifestSigningKeyIsDedicated(), "manifestSigningKeyIsDedicated() is false");
    ok(warnings.some((w) => /AGENT_MANIFEST_SIGNING_KEY/.test(w)), "the fallback is logged, naming the setting");
  } finally { console.warn = origWarn; }

  console.log("\n── dedicated key: manifests no longer reveal the master key ──");
  process.env.AGENT_MANIFEST_SIGNING_KEY = "dedicated-manifest-key-fedcba9876543210";
  ok(agentManifestHmac("v1\na:b") !== agentSecretHmac("v1\na:b"), "with it set, the manifest HMAC is NOT the shared-key HMAC");
  ok(manifestSigningKeyIsDedicated(), "manifestSigningKeyIsDedicated() is true");
  ok(agentManifestHmac("v1\na:b") === createHmac("sha256", "dedicated-manifest-key-fedcba9876543210").update("v1\na:b", "utf8").digest("hex"),
    "…and is exactly HMAC-SHA256 over the canonical manifest with the dedicated key (what the agent computes)");

  console.log("\n── both manifest builders use it ──");
  for (const f of ["server/agentVersion.ts", "server/agentAddons.ts"]) {
    const s = readFileSync(new URL("../" + f, import.meta.url), "utf8").replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
    ok(/agentManifestHmac\(canonical/.test(s), `${f} signs with agentManifestHmac`);
    ok(!/agentSecretHmac\(/.test(s), `${f} no longer signs with the shared-key HMAC`);
  }

  console.log("\n── the docs stop telling operators to ship the master key ──");
  const readme = readFileSync(new URL("../agent/README.md", import.meta.url), "utf8");
  ok(!/`updateVerifyToken` to the server's HMAC signing secret\s*\(`FIELD_ENCRYPTION_KEY`/.test(readme),
    "agent/README.md no longer says to copy FIELD_ENCRYPTION_KEY/SESSION_SECRET into the agent config");
  ok(/AGENT_MANIFEST_SIGNING_KEY/.test(readme), "…and points at AGENT_MANIFEST_SIGNING_KEY instead");
  const conf = readFileSync(new URL("../docs/CONFIGURATION.md", import.meta.url), "utf8");
  ok(/`AGENT_MANIFEST_SIGNING_KEY`/.test(conf), "docs/CONFIGURATION.md has the reference entry");

  console.log(`\n  Agent manifest signing key: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });
