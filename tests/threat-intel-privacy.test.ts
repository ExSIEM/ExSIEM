/**
 * Threat-intel follow-ups (tracked) — two privacy/secret fixes.
 *
 * (A) MISP API key encryption at rest. The MISP server API key was stored PLAINTEXT
 *     in misp_configurations.api_key — the GET routes masked it in responses, but any
 *     DB read / replica / backup leaked the real key. It is now encrypted on write and
 *     decrypted on read (dual-read for legacy plaintext), mirroring the AI-model-key
 *     scheme (encryptAiKey/decryptAiKey → encryptMispKey/decryptMispKey).
 *
 * (B) Private-IP exclusion before community share. shareIOC() contributed IP IOCs to
 *     the community feed with no check that the IP is public — a 10.x / 192.168.x /
 *     169.254.x address (or an *.internal host, or a URL/email at one) is useless as
 *     shared intel and leaks the contributor's internal topology. isNonShareableIndicator
 *     now gates the share.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "test-field-key-0123456789abcdef0123456789abcdef";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

// Dynamic imports AFTER env is set (these modules pull in db / security at import).
const { isNonShareableIndicator } = await import("../server/communityThreatNetwork.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== (A) MISP API key is encrypted at rest (source invariants) ===");
{
  const s = read("server/storage.ts");
  ok(/const encryptMispKey = encryptAiKey;/.test(s) && /const decryptMispKey = decryptAiKey;/.test(s),
    "storage defines encryptMispKey/decryptMispKey (reusing the apiKey-field crypto helpers)");
  ok(/insert\(mispConfigurations\)\.values\(encryptMispKey\(config as any\) as any\)/.test(s),
    "createMispConfiguration encrypts the key on insert");
  ok(/set\(\{ \.\.\.\(encryptMispKey\(config as any\) as any\)/.test(s),
    "updateMispConfiguration encrypts the key on update");
  ok((s.match(/decryptMispKey\(/g) || []).length >= 4,
    "reads (get one / get many / create-return / update-return) decrypt the key");
  // Response masking is still in place (defense in depth) — the plaintext never leaves.
  const routes = readRouteSource();
  ok(/apiKey: "\*\*\*hidden\*\*\*"/.test(routes), "GET routes still mask the key in responses");
}

console.log("\n=== (B) private / internal indicators are NOT shareable ===");
{
  for (const ip of ["10.0.0.5", "192.168.1.10", "172.16.4.4", "127.0.0.1", "169.254.169.254", "::1", "fe80::1", "fd00::1"]) {
    ok(isNonShareableIndicator("ip", ip) === true, `private/reserved IP is non-shareable: ${ip}`);
  }
  ok(isNonShareableIndicator("domain", "dc01.corp.internal") === true, "*.internal domain is non-shareable");
  ok(isNonShareableIndicator("domain", "printer.local") === true, "*.local domain is non-shareable");
  ok(isNonShareableIndicator("url", "http://10.0.0.5/panel") === true, "URL at a private IP is non-shareable");
  ok(isNonShareableIndicator("url", "https://intranet.corp/login") === true, "URL at an internal host is non-shareable");
  ok(isNonShareableIndicator("email", "admin@fileserver.local") === true, "email at an internal domain is non-shareable");
  ok(isNonShareableIndicator("ip", "") === true, "an empty value is non-shareable (fail closed)");
}

console.log("\n=== (B) genuine public indicators REMAIN shareable ===");
{
  for (const ip of ["8.8.8.8", "203.0.113.9", "1.1.1.1", "2606:4700:4700::1111"]) {
    ok(isNonShareableIndicator("ip", ip) === false, `public IP is shareable: ${ip}`);
  }
  ok(isNonShareableIndicator("domain", "evil-malware.com") === false, "a public malicious domain is shareable");
  ok(isNonShareableIndicator("url", "https://phish.example.com/login") === false, "a public URL is shareable");
  ok(isNonShareableIndicator("hash_sha256", "a".repeat(64)) === false, "a file hash is always shareable (no host)");
  ok(isNonShareableIndicator("cve", "CVE-2021-44228") === false, "a CVE is always shareable");
}

console.log("\n=== (B) shareIOC gates on the exclusion before contributing ===");
{
  const c = read("server/communityThreatNetwork.ts");
  // Pin the GUARD, not its return shape: shareIOC now returns a
  // { status: "skipped", reason } object instead of a bare `return;`, which is
  // strictly better (the caller learns why) but broke the old exact-text pin.
  ok(/if \(isNonShareableIndicator\(iocType, rawValue\)\) return\b/.test(c),
    "shareIOC returns early for a non-shareable indicator (before the INSERT/POST)");
  // The guard must come BEFORE the community INSERT.
  const guardIdx = c.indexOf("if (isNonShareableIndicator(iocType, rawValue)) return");
  const insertIdx = c.indexOf("INSERT INTO community_shares");
  ok(guardIdx !== -1 && insertIdx !== -1 && guardIdx < insertIdx, "the exclusion runs before the community_shares INSERT");
}

console.log(`\n=== threat-intel-privacy: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ MISP key encrypted at rest; private/internal indicators are never contributed to the community feed.");
process.exit(0);
