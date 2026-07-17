/**
 * Outbound-integration audit — two fixes.
 *
 * FIND-1 (MEDIUM): Twilio `authToken` is a full-account credential (send SMS/voice,
 * drain balance), but it was absent from BOTH the encrypt-at-rest list
 * (INTEGRATION_SECRET_KEYS) and the response-mask list (sanitizeConfig) — so it was
 * persisted PLAINTEXT in the config jsonb (unlike every other provider secret) and
 * returned in CLEARTEXT by GET /api/integrations[/:id] to any authenticated tenant
 * user, including read-only viewers. Both lists now include `authToken`.
 *
 * FIND-2 (LOW/MEDIUM): the data-export webhook/HEC *test* senders used a bare global
 * fetch() guarded only by a one-shot pre-flight DNS check — undici re-resolves at
 * connect time, so a 0-TTL name (public at check time, 169.254.169.254 at connect
 * time) reached cloud metadata (TOCTOU DNS-rebind). They now dispatch via
 * safeFetchJson, which pins the socket to the guard-resolved IP and refuses redirects.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== FIND-1: Twilio authToken is encrypted at rest AND masked in responses ===");
{
  const svc = read("server/integrationService.ts");
  // Extract the INTEGRATION_SECRET_KEYS array literal.
  const m = svc.match(/export const INTEGRATION_SECRET_KEYS = \[([\s\S]*?)\];/);
  ok(!!m, "INTEGRATION_SECRET_KEYS array is present");
  const encryptList = m ? m[1] : "";
  ok(/['"]authToken['"]/.test(encryptList), "authToken is in the encrypt-at-rest list (write path encrypts it)");
  // Sanity: the other well-known secrets are still there (no accidental replacement).
  for (const k of ["password", "botToken", "apiKey", "token"]) {
    ok(new RegExp(`['"]${k}['"]`).test(encryptList), `encrypt list still contains ${k}`);
  }

  const routes = read("server/integrationRoutes.ts");
  const s = routes.match(/const sensitiveFields = \[([^\]]*)\];/);
  ok(!!s, "sanitizeConfig sensitiveFields array is present");
  const maskList = s ? s[1] : "";
  ok(/['"]authToken['"]/.test(maskList), "authToken is in the response-mask list (GET responses redact it)");
  ok(/['"]webhookUrl['"]/.test(maskList), "mask list still redacts webhookUrl (no regression)");
}

console.log("\n=== FIND-1 model: masking replaces the secret value, preserves shape ===");
{
  const sensitiveFields = ["password", "botToken", "authHeader", "apiKey", "apiToken", "routingKey", "secret", "webhookUrl", "token", "authToken"];
  const sanitize = (config: Record<string, any>) => {
    const out = { ...config };
    for (const f of sensitiveFields) if (out[f]) out[f] = "••••••••";
    return out;
  };
  const twilio = { accountSid: "ACxxxx", authToken: "supersecret-token", fromNumber: "+1", toNumber: "+2" };
  const masked = sanitize(twilio);
  ok(masked.authToken === "••••••••", "Twilio authToken is masked in the sanitized response");
  ok(masked.fromNumber === "+1" && masked.toNumber === "+2", "non-secret Twilio fields are preserved");
}

console.log("\n=== FIND-2: data-export test senders use the DNS-pinned safeFetchJson ===");
{
  const dx = read("server/dataExportRoutes.ts");
  ok(/import \{ safeFetchJson \} from "\.\/lib\/ssrfGuard";/.test(dx), "dataExportRoutes imports safeFetchJson");
  ok(!/isPublicFetchUrlSafe/.test(dx), "the one-shot pre-flight isPublicFetchUrlSafe check is gone");
  ok(!/await fetch\(/.test(dx), "no bare global fetch() remains in the export test senders");
  ok((dx.match(/await safeFetchJson\(/g) || []).length >= 2, "both webhook and HEC test senders route through safeFetchJson");
}

console.log(`\n=== integration-secret-and-export-ssrf: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Twilio authToken encrypted+masked; data-export test fetches are SSRF-pinned.");
process.exit(0);
