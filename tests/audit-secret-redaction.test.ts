/**
 * Audit-log request-body sanitizer must redact ALL secret fields (not a short list).
 *
 * The global auditMiddleware logs every write request's body into the 365-day audit log
 * via sanitizeRequestBody (server/middleware/audit.ts). The old sanitizer redacted only
 * password/currentPassword/newPassword/apiKey/accessToken at the TOP LEVEL, so other
 * secret fields reached the log in PLAINTEXT: `token` (Splunk HEC bearer), `secret`
 * (webhook HMAC signing key), `authToken`, `clientSecret`, `awsSecretAccessKey`/
 * `minioSecretKey`/`gcpServiceAccountJson` (cloud creds), `connectionString`, and
 * anything nested. Anyone with log read access / a forwarding pipeline recovered live
 * credentials.
 *
 * Fix: sanitizeRequestBody now delegates to the recursive sanitizeObject, whose key
 * predicate was broadened to also catch connectionString / serviceAccount / webhookUrl
 * (key names containing none of password/token/secret/key).
 *
 * This calls the real sanitizeRequestBody and asserts each secret value is gone while
 * the non-secret fields survive, at top level and nested.
 *
 * Usage: npx tsx tests/audit-secret-redaction.test.ts   (no DB needed)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { sanitizeRequestBody } = await import("../server/middleware/audit");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const SECRET = "s3cr3t-DO-NOT-LOG-9f8a7b6c5d4e";
const cases: Array<{ name: string; body: any; nonSecret?: string }> = [
  { name: "webhook secret (HMAC signing key)", body: { name: "wh", url: "https://x", secret: SECRET }, nonSecret: "wh" },
  { name: "Splunk HEC token", body: { name: "hec", token: SECRET }, nonSecret: "hec" },
  { name: "authToken", body: { authToken: SECRET } },
  { name: "clientSecret", body: { clientSecret: SECRET } },
  { name: "awsSecretAccessKey", body: { awsSecretAccessKey: SECRET } },
  { name: "minioSecretKey", body: { minioSecretKey: SECRET } },
  { name: "gcpServiceAccountJson (name lacks password/token/secret/key)", body: { gcpServiceAccountJson: SECRET } },
  { name: "connectionString (name lacks password/token/secret/key)", body: { connectionString: `postgres://u:${SECRET}@h/db` } },
  { name: "webhookUrl (bearer-secret URL)", body: { webhookUrl: `https://hooks.slack.com/${SECRET}` } },
  { name: "nested config.token", body: { provider: "slack", config: { token: SECRET } }, nonSecret: "slack" },
  { name: "password (still redacted)", body: { username: "alice", password: SECRET }, nonSecret: "alice" },
  { name: "apiKey (still redacted)", body: { name: "k", apiKey: SECRET }, nonSecret: "k" },
];

for (const { name, body, nonSecret } of cases) {
  const out = sanitizeRequestBody(body, "/api/x");
  const blob = JSON.stringify(out);
  ok(!blob.includes(SECRET), `${name}: secret value is redacted`);
  if (nonSecret) ok(blob.includes(nonSecret), `${name}: non-secret field ("${nonSecret}") preserved`);
}

// The original object must not be mutated (sanitizer returns a copy).
{
  const original = { token: SECRET };
  sanitizeRequestBody(original, "/api/x");
  ok(original.token === SECRET, "the sanitizer does not mutate the caller's request body");
}

console.log("\nSource-invariant:");
const src = readFileSync(join(ROOT, "server", "middleware", "audit.ts"), "utf8");
// Window widened 700 → 1600: the function gained Buffer/oversize-string
// guards ahead of the delegation (tests/audit-firehose-exemption.test.ts) —
// the delegation this pin protects is unchanged and still asserted here.
ok(/export function sanitizeRequestBody[\s\S]{0,1600}return sanitizeObject\(body\);/.test(src),
  "sanitizeRequestBody delegates to the recursive sanitizeObject");
ok(/lowerKey\.includes\('connectionstring'\)/.test(src)
  && /lowerKey\.includes\('serviceaccount'\)/.test(src)
  && /lowerKey\.includes\('webhookurl'\)/.test(src),
  "sanitizeObject redacts connectionString / serviceAccount / webhookUrl key names");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
