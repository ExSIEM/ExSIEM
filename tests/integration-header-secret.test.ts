/**
 * custom_webhook nested-header secret hygiene (notification-routing audit F2).
 *
 * `sanitizeConfig` (read) / `encryptConfigSecrets` (write) / `decryptConfigSecrets`
 * (dispatch) previously operated only on a fixed list of TOP-LEVEL config keys.
 * A custom_webhook connector supports a free-form `config.headers: {...}`; a secret
 * placed there (e.g. `Authorization: Bearer …` instead of the dedicated authHeader
 * field) was stored PLAINTEXT in the jsonb column and returned in CLEAR by
 * GET /api/integrations[/:id] — routes that are isAuthenticated-only, so any tenant
 * member (incl. a read-only viewer) could read it.
 *
 * The fix masks sensitive-named headers on read, encrypts them at rest on write,
 * and decrypts them at the dispatch boundary — while leaving non-sensitive headers
 * (Content-Type, etc.) untouched.
 *
 * This test exercises the real functions end-to-end (SESSION_SECRET-derived field
 * crypto) plus a source-invariant check.
 *
 * Usage: npx tsx tests/integration-header-secret.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-of-sufficient-length-1234567890";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const MASK = "••••••••";

const svc = await import("../server/integrationService.ts");
const routes = await import("../server/integrationRoutes.ts");
const { isSensitiveHeaderName, decryptConfigSecrets } = svc as any;
const { encryptConfigSecrets } = routes as any;

console.log("Sensitive header-name matcher:");
for (const n of ["Authorization", "X-Api-Key", "x-auth-token", "Cookie", "X-Secret", "api_key"]) {
  ok(isSensitiveHeaderName(n), `"${n}" is treated as sensitive`);
}
for (const n of ["Content-Type", "Accept", "User-Agent"]) {
  ok(!isSensitiveHeaderName(n), `"${n}" is NOT treated as sensitive`);
}

console.log("\nWrite → encrypted at rest; non-sensitive header untouched:");
const raw = {
  webhookUrl: "https://example.com/hook",
  headers: { Authorization: "Bearer super-secret-token", "Content-Type": "application/json" },
};
const stored = encryptConfigSecrets(raw) as any;
ok(stored.headers.Authorization !== "Bearer super-secret-token", "Authorization header is not stored in cleartext");
ok(stored.headers["Content-Type"] === "application/json", "Content-Type passes through unchanged");

console.log("\nRead → masked (no cleartext leak to a tenant member):");
// sanitizeConfig is module-private; assert its behavior via source + the mask on
// the stored (encrypted) value never being the real secret. Source check:
const routesSrc = readFileSync(join(__dirname, "..", "server", "integrationRoutes.ts"), "utf8");
const sanIdx = routesSrc.indexOf("function sanitizeConfig");
const sanBody = routesSrc.slice(sanIdx, routesSrc.indexOf("\n}", sanIdx) + 2);
ok(
  /sanitized\.headers[\s\S]{0,300}?isSensitiveHeaderName\(name\)[\s\S]{0,40}?['"]••••••••['"]/.test(sanBody),
  "sanitizeConfig masks sensitive nested headers to the sentinel",
);

console.log("\nDispatch → decrypts back to the original plaintext:");
const atSend = decryptConfigSecrets(stored) as any;
ok(atSend.headers.Authorization === "Bearer super-secret-token", "dispatch recovers the original Authorization value");
ok(atSend.headers["Content-Type"] === "application/json", "Content-Type intact through the round-trip");

console.log("\nMask-sentinel round-trip does not destroy the stored secret:");
// Re-submitting the masked sentinel for the header must restore the prior value.
const resubmit = { webhookUrl: "https://example.com/hook", headers: { Authorization: MASK, "Content-Type": "application/json" } };
const restored = encryptConfigSecrets(resubmit, stored) as any;
ok(restored.headers.Authorization === stored.headers.Authorization, "re-submitted sentinel restores the previously-stored encrypted header");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
