/**
 * EDR-collector extraConfig secrets must be ENCRYPTED at rest for every key the
 * response layer masks (server/edrCollectors.ts encryptExtraConfig + the shared
 * EXTRA_CONFIG_SECRET_KEY_RE).
 *
 * extraConfig is a free-form JSONB bag carrying live external-service credentials
 * (GCP private_key, custom api_key, passphrase, ...). The at-rest encryption regex was
 * a strict SUBSET of the response-masking regex, so private_key / api_key / passphrase /
 * credential / access_key were shown as "***" in every API response — so the operator
 * believed they were protected — but written to the DB in CLEARTEXT, bypassing the
 * AES-256-GCM-at-rest protection. The fix makes both use ONE shared secret-key regex.
 * This proves every masked secret key now encrypts + round-trips, non-secret keys pass
 * through, and the two call sites share the constant.
 *
 * Behavioral (real encryptExtraConfig/decryptExtraConfig) + a source-invariant that the
 * mask uses the shared regex.
 * Run: npx tsx tests/edr-extraconfig-encryption.test.ts
 */
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);

import { readFileSync } from "fs";
import { join } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

async function main() {
  const { encryptExtraConfig, decryptExtraConfig, EXTRA_CONFIG_SECRET_KEY_RE } = await import("../server/edrCollectors");

  // Every secret-named key the response layer masks must now be encrypted at rest.
  const SECRET_KEYS = ["private_key", "private-key", "privateKey", "api_key", "apiKey", "passphrase", "credential", "access_key", "awsSecretAccessKey", "client_secret", "authToken", "password"];
  const PLAINTEXT = "-----BEGIN PRIVATE KEY-----MIIEsk-live-SECRET-----END-----";
  for (const k of SECRET_KEYS) {
    ok(EXTRA_CONFIG_SECRET_KEY_RE.test(k), `regex classifies "${k}" as a secret key`);
    const enc = encryptExtraConfig({ [k]: PLAINTEXT });
    ok(enc[k] !== PLAINTEXT, `  "${k}" is ENCRYPTED at rest (not stored as cleartext)`);
    const dec = decryptExtraConfig(enc);
    ok(dec[k] === PLAINTEXT, `  "${k}" round-trips back to the original plaintext on read`);
  }

  // Non-secret config keys pass through untouched (no needless encryption).
  const nonSecret = encryptExtraConfig({ region: "us-east-1", projectId: "p-123", zoneId: "z", org: "acme" });
  ok(nonSecret.region === "us-east-1" && nonSecret.projectId === "p-123" && nonSecret.zoneId === "z" && nonSecret.org === "acme",
    "non-secret keys (region/projectId/zoneId/org) pass through unencrypted");

  // Already-encrypted values are not double-encrypted; empty/undefined tolerated.
  const twice = encryptExtraConfig(encryptExtraConfig({ api_key: PLAINTEXT }));
  ok(decryptExtraConfig(twice).api_key === PLAINTEXT, "re-encrypting an already-encrypted value stays correct (no double-encrypt)");
  ok(JSON.stringify(encryptExtraConfig(null as any)) === "{}", "null config → {} (no throw)");

  // ── Source-invariant: masking and encryption share the one regex (no drift) ──
  const edr = read("server/edrCollectors.ts");
  ok(/export const EXTRA_CONFIG_SECRET_KEY_RE\s*=/.test(edr), "edrCollectors exports the shared EXTRA_CONFIG_SECRET_KEY_RE");
  const rt = readRouteSource();
  ok(/EXTRA_CONFIG_SECRET_KEY_RE\.test\(k\)/.test(rt), "routes.ts redactExtraConfig uses the shared EXTRA_CONFIG_SECRET_KEY_RE");
  ok(!/const EDR_SECRET_KEY_RE\s*=\s*\//.test(rt), "routes.ts no longer defines its own (drift-prone) EDR_SECRET_KEY_RE literal");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  EDR extraConfig encryption parity: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Every masked extraConfig secret is now encrypted at rest via the one shared secret-key regex.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
