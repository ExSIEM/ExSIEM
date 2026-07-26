/**
 * Deception cross-tenant custom-path collision guard (deferred design item from
 * the deception audit: cross-tenant hijack/suppression).
 *
 * activeRoutes is keyed purely by path (no tenant dimension), so if tenant B
 * registers a custom honeypot on a path tenant A already occupies, B's row can
 * shadow A's — serving B's responseTemplate and mis-attributing A's trap hits to
 * B. createHoneypot (and the path-changing PATCH) now refuse a custom path that a
 * DIFFERENT tenant already has an ACTIVE honeypot on (throws HONEYPOT_PATH_TAKEN →
 * 409). Built-in standard decoy paths (/.env, /admin, …) are intentionally shared
 * across every tenant and are exempt.
 *
 * Source-invariant (assertHoneypotPathAvailable is DB-bound). Usage:
 *   npx tsx tests/deception-path-collision.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const eng = readFileSync(join(__dirname, "..", "server", "deceptionEngine.ts"), "utf8");
const routes = readFileSync(join(__dirname, "..", "server", "deceptionRoutes.ts"), "utf8");

console.log("\n=== assertHoneypotPathAvailable guard ===");
const fn = eng.slice(eng.indexOf("export async function assertHoneypotPathAvailable"),
                     eng.indexOf("export async function createHoneypot"));
ok(fn.length > 0, "assertHoneypotPathAvailable is defined and exported");
ok(/if \(!path \|\| BUILT_IN_TRAP_PATHS\.has\(path\)\) return/.test(fn),
  "built-in shared decoy paths (and empty path) are exempt");
ok(/eq\(honeypots\.path, path\)/.test(fn) && /eq\(honeypots\.isActive, true\)/.test(fn) &&
   /ne\(honeypots\.tenantId, tenantId\)/.test(fn),
  "the conflict query matches the same path, active, and a DIFFERENT tenant");
ok(/code: "HONEYPOT_PATH_TAKEN"/.test(fn), "a conflict throws HONEYPOT_PATH_TAKEN");

console.log("\n=== create + patch enforce the guard ===");
ok(/await assertHoneypotPathAvailable\(data\.path, data\.tenantId\)/.test(eng),
  "createHoneypot calls the guard before inserting");

const patch = routes.slice(routes.indexOf('app.patch("/api/deception/honeypots/:id"'),
                           routes.indexOf('app.delete("/api/deception/honeypots/:id"'));
// The guard now runs on the EFFECTIVE post-update path: a path change OR a
// reactivation ({isActive:true} with no path) must be checked, since reactivating a
// decoy onto a path another tenant has since taken is the cross-tenant collision this
// guard prevents. (Old test expected the weaker body.path-only form — QA-003.)
ok(/if \(body\.path !== undefined \|\| willBeActive\)\s*\{\s*await assertHoneypotPathAvailable\(effectivePath, tenantId\)/.test(patch),
  "PATCH runs the guard on the effective path when a path change OR reactivation is requested (no bypass)");
ok(patch.indexOf("assertHoneypotPathAvailable") < patch.indexOf("db\n") ||
   patch.indexOf("assertHoneypotPathAvailable") < patch.indexOf(".update(honeypots)"),
  "the PATCH guard runs before the update");

console.log("\n=== both create routes + patch map the conflict to 409 ===");
// Count HONEYPOT_PATH_TAKEN -> 409 handlers (main create + patch).
const handlers = (routes.match(/err\?\.code === "HONEYPOT_PATH_TAKEN"[\s\S]{0,80}?res\.status\(409\)/g) || []).length;
ok(handlers >= 2, "at least the create and patch handlers return 409 on HONEYPOT_PATH_TAKEN");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
