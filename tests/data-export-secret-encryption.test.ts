/**
 * Data-export secrets must be encrypted at rest.
 *
 * data_export_webhooks.secret (the HMAC signing key) and data_export_hec.hec_token
 * (a live Splunk ingest token) were stored in cleartext — unlike every other stored
 * credential (bucket creds are encryptField'd, API keys hashed). The GET routes
 * already omit them from responses, proving they're known-sensitive, yet any DB-read
 * exposure (backup, replica, snapshot, SQLi elsewhere) handed out live tokens and a
 * forgeable webhook signing secret. Both are now encryptField'd on write and
 * decrypted on read (tolerating legacy plaintext via isEncrypted).
 *
 * Behavioral round-trip on the real crypto + source-invariants on the wiring.
 * Usage: npx tsx tests/data-export-secret-encryption.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { encryptField, decryptField, isEncrypted } = await import("../server/security.ts");

  console.log("\n=== the at-rest primitive round-trips (and ciphertext ≠ plaintext) ===");
  const token = "Splunk 11111111-2222-3333-4444-555555555555";
  const ct = encryptField(token);
  ok(ct !== token, "encryptField output differs from the plaintext token");
  ok(isEncrypted(ct), "the stored value is recognized as ciphertext");
  ok(!ct.includes(token), "the plaintext token does not appear inside the ciphertext");
  ok(decryptField(ct) === token, "decryptField recovers the exact token");
  // Legacy-plaintext tolerance (the read helper only decrypts when isEncrypted).
  ok(!isEncrypted(token), "a legacy plaintext token is NOT mistaken for ciphertext (passes through on read)");

  console.log("\n=== dataExportRoutes encrypts on write, decrypts on read ===");
  const src = readFileSync(join(__dirname, "..", "server", "dataExportRoutes.ts"), "utf8");
  ok(/import\s*\{[^}]*encryptField[^}]*decryptField[^}]*isEncrypted[^}]*\}\s*from\s*['"]\.\/security['"]/.test(src),
    "imports encryptField/decryptField/isEncrypted");
  // Writes: webhook INSERT + UPDATE encrypt the secret; HEC upsert encrypts the token.
  ok(/INSERT INTO data_export_webhooks[\s\S]*?secret \? encryptField\(secret\) : null/.test(src),
    "webhook INSERT stores encryptField(secret), not the raw secret");
  ok(/secret\s*=\s*CASE WHEN[\s\S]*?secret \? encryptField\(secret\) : null/.test(src),
    "webhook UPDATE stores encryptField(secret)");
  ok(/INSERT INTO data_export_hec[\s\S]*?\$\{encryptField\(token\)\}/.test(src),
    "HEC upsert stores encryptField(token), not the raw token");
  // No raw secret/token remains in a write.
  ok(!/VALUES \([^)]*\$\{secret \?\? null\}/.test(src), "no webhook write persists the raw ${secret ?? null}");
  ok(!/VALUES \(\$\{tenantId\}, \$\{splunkUrl\}, \$\{token\},/.test(src), "no HEC write persists the raw ${token}");
  // Reads: both test routes decrypt before use.
  ok(/sendWebhookTest\(row\.url, decSecret\(row\.secret\)/.test(src), "webhook test decrypts the secret before signing");
  ok(/sendHecTest\(row\.splunk_url, decSecret\(row\.hec_token\)/.test(src), "HEC test decrypts the token before use");

  console.log(`\n=== data-export-secret-encryption: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Webhook HMAC secrets and Splunk HEC tokens are now encrypted at rest.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
