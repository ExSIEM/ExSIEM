/**
 * API keys must confine READS of sensitive admin-surface namespaces (adversarial
 * audit: HIGH confused-deputy read exfiltration).
 *
 * A key authenticates AS its owner, so a key the UI presents as narrowly scoped
 * (e.g. ["read:logs"]) inherited the owner role's FULL read surface: there was a
 * write-floor but no read-floor, so a read:logs key could GET /api/users,
 * /api/audit, /api/integrations, /api/config and exfiltrate the user directory,
 * audit trail, and connector config its scope never granted.
 *
 * keyAllowsReadToPath adds a read-floor for a curated set of clearly admin-surface
 * namespaces only (users, audit, tenants, api-keys, integrations/config/sso).
 * Every OTHER read path stays allowed (no coarse read-floor), so ordinary scoped
 * integrations keep working. Wired into auth.ts for GET/HEAD, mirroring the write
 * floor for POST/PUT/PATCH/DELETE.
 *
 * Usage: npx tsx tests/api-key-read-scope-floor.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { keyAllowsReadToPath } = await import("../server/apiKeyService");

console.log("\n=== sensitive read namespaces are confined ===");
// A narrow read:logs key must NOT reach admin-surface reads.
for (const path of ["/api/users", "/api/users/abc", "/api/roles", "/api/audit",
                    "/api/security-audit-logs", "/api/tenants", "/api/api-keys",
                    "/api/integrations", "/api/config", "/api/sso-config"]) {
  ok(keyAllowsReadToPath(["read:logs"], path) === false,
    `read:logs key is DENIED ${path}`);
}

console.log("\n=== matching read/manage scope grants the sensitive read ===");
ok(keyAllowsReadToPath(["read:users"], "/api/users") === true, "read:users grants /api/users");
ok(keyAllowsReadToPath(["manage:users"], "/api/roles") === true, "manage:users grants /api/roles (manage implies read)");
ok(keyAllowsReadToPath(["read:audit"], "/api/audit") === true, "read:audit grants /api/audit");
ok(keyAllowsReadToPath(["read:config"], "/api/integrations") === true, "read:config grants /api/integrations");
ok(keyAllowsReadToPath(["manage:config"], "/api/config") === true, "manage:config grants /api/config");
ok(keyAllowsReadToPath(["manage:tenants"], "/api/tenants") === true, "manage:tenants grants /api/tenants");
ok(keyAllowsReadToPath(["manage:config"], "/api/api-keys") === true, "manage:config grants /api/api-keys");

console.log("\n=== wildcards / unrestricted keys are unaffected ===");
ok(keyAllowsReadToPath(["admin"], "/api/users") === true, "admin scope grants everything");
ok(keyAllowsReadToPath([], "/api/users") === true, "empty (unrestricted) key is owner-bounded, not floored");
ok(keyAllowsReadToPath(null, "/api/users") === true, "null scopes = unrestricted");

console.log("\n=== UNMAPPED reads stay allowed (no coarse read-floor, no breakage) ===");
// This block used to list /api/offenses, /api/alerts, /api/analytics,
// /api/dashboards, /api/iocs and /api/assets as "non-sensitive" and assert a
// read:logs key could read them. That was true when only the ADMIN tier was
// gated, and it stopped being true when the DATA tier landed — the granular read
// scopes had been advertised in the key UI while only the admin tier was
// enforced, so read:logs inherited the whole investigation surface. Those six
// paths are now deliberately DENIED, and are asserted as such below.
//
// Left here is the actual invariant: a path the floor does not map stays allowed,
// so long-tail routes keep working for scoped integrations.
for (const path of ["/api/logs", "/api/search",
                    "/api/users-export", "/api/configuration-wizard"]) {
  ok(keyAllowsReadToPath(["read:logs"], path) === true,
    `read:logs key is ALLOWED unmapped/own-scope ${path}`);
}

console.log("\n=== the DATA tier is enforced, not merely advertised ===");
// The granular read scopes (read:alerts, read:cases, …) were listed in the key UI
// while only the admin tier was gated, so a key scoped read:logs inherited the
// entire investigation/threat-intel surface it was never granted. Each data
// namespace now requires its own scope.
for (const [path, granting] of [
  ["/api/offenses", "read:offenses"],
  ["/api/alerts", "read:alerts"],
  ["/api/cases", "read:cases"],
  ["/api/iocs", "read:ioc"],
  ["/api/analytics", "read:analytics"],
  ["/api/dashboards", "read:analytics"],
  ["/api/assets", "read:assets"],
  ["/api/ueba", "read:ueba"],
  ["/api/soar", "read:soar"],
  ["/api/threat-intel", "read:threat-intel"],
  ["/api/compliance", "read:compliance"],
] as const) {
  ok(keyAllowsReadToPath(["read:logs"], path) === false,
    `read:logs is DENIED ${path} — it holds no scope covering it`);
  ok(keyAllowsReadToPath([granting], path) === true,
    `…and ${granting} grants it`);
}

console.log("\n=== prefix boundary: no over-match on sibling namespaces ===");
ok(keyAllowsReadToPath(["read:logs"], "/api/users-export") === true,
  "/api/users-export is NOT captured by the /api/users rule (boundary-matched)");
ok(keyAllowsReadToPath(["read:logs"], "/api/configuration") === true,
  "/api/configuration is NOT captured by the /api/config rule");

console.log("\n=== auth.ts wiring (GET/HEAD floor) ===");
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const auth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server", "auth.ts"), "utf8");
ok(/keyAllowsReadToPath/.test(auth) && /import\('\.\/apiKeyService'\)/.test(auth),
  "auth.ts imports keyAllowsReadToPath from apiKeyService");
ok(/\(m === 'GET' \|\| m === 'HEAD'\) && !keyAllowsReadToPath\(apiKey\.scopes, fullWritePath\)/.test(auth),
  "auth.ts enforces the read floor on GET/HEAD");
ok(/insufficient_scope/.test(auth.slice(auth.indexOf("keyAllowsReadToPath"))),
  "denied reads return insufficient_scope (403)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
