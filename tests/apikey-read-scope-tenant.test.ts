/**
 * API-key read-scope enforcement + superadmin-key tenant pinning.
 *
 * From the API-key lifecycle audit:
 *
 *  F1 (HIGH) — the granular read scopes (read:logs, read:alerts, read:cases,
 *  read:offenses, read:ioc, read:threat-intel, read:ueba, read:analytics,
 *  read:assets, read:compliance) were ADVERTISED in the key UI but only 5
 *  admin-surface namespaces were gated; every other read defaulted to ALLOW. So a
 *  key scoped ["read:logs"] inherited the owner's full read surface and could read
 *  the entire investigation/threat-intel/case surface it was never granted. The
 *  read floor now maps the data namespaces to their read scopes and enforces them
 *  (mirroring the write floor's mapped-path enforcement).
 *
 *  F3 (MEDIUM) — a superadmin-OWNED scoped key honored a client X-Selected-Tenant
 *  header, so a key the operator believes is "tenant X only" could read/act across
 *  ALL tenants. enforceTenantIsolation now hard-binds an api_key request to the
 *  key's own tenant and drops the cross-tenant capability.
 *
 * Behavioral (keyAllowsReadToPath) + source-invariant (security.ts pinning).
 *
 * Usage: npx tsx tests/apikey-read-scope-tenant.test.ts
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

const svc = await import("../server/apiKeyService.ts");
const { keyAllowsReadToPath } = svc as any;

console.log("F1 — granular read scopes are enforced on data namespaces:");

// A read:logs-only key can read logs but NOT the rest of the data surface.
ok(keyAllowsReadToPath(["read:logs"], "/api/logs/search") === true, "read:logs → /api/logs allowed");
for (const [path, label] of [
  ["/api/alerts", "alerts"],
  ["/api/offenses/abc", "offenses"],
  ["/api/cases/xyz", "cases"],
  ["/api/iocs", "iocs"],
  ["/api/threat-intel/feeds", "threat-intel"],
  ["/api/ueba/anomalies", "ueba"],
  ["/api/analytics/soc", "analytics"],
  ["/api/assets", "assets"],
  ["/api/compliance/frameworks", "compliance"],
] as const) {
  ok(keyAllowsReadToPath(["read:logs"], path) === false, `read:logs → ${label} DENIED (no matching scope)`);
}

// The matching scope grants its own namespace.
ok(keyAllowsReadToPath(["read:alerts"], "/api/alerts") === true, "read:alerts → /api/alerts allowed");
ok(keyAllowsReadToPath(["read:cases"], "/api/cases/1") === true, "read:cases → /api/cases allowed");
// A manage variant implies read.
ok(keyAllowsReadToPath(["manage:threat-intel"], "/api/iocs") === true, "manage:threat-intel → /api/iocs allowed (manage implies read)");
ok(keyAllowsReadToPath(["manage:reports"], "/api/reports/1") === true, "manage:reports → /api/reports allowed");

// Unrestricted (empty) and admin keys are unaffected; unmapped paths stay lenient.
ok(keyAllowsReadToPath([], "/api/alerts") === true, "empty-scope key → allowed (owner role governs)");
ok(keyAllowsReadToPath(["admin"], "/api/cases") === true, "admin scope → allowed");
ok(keyAllowsReadToPath(["read:logs"], "/api/some-unmapped-widget") === true, "unmapped path stays lenient");

console.log("\nF3 — superadmin-owned API key is tenant-pinned (security.ts):");
const security = readFileSync(join(__dirname, "..", "server", "security.ts"), "utf8");
const supIdx = security.indexOf('if (userRole === "superadmin")');
const supBlock = security.slice(supIdx, supIdx + 1400);
ok(
  /authMethod\s*===\s*["']api_key["']/.test(supBlock),
  "the superadmin branch special-cases api_key auth",
);
ok(
  /apiKey\?\.tenantId[\s\S]{0,120}?\(req as any\)\.tenantId\s*=\s*keyTenant/.test(supBlock),
  "an api_key request is hard-bound to the key's own tenant",
);
ok(
  /authMethod\s*===\s*["']api_key["'][\s\S]{0,260}?isSuperAdmin\s*=\s*false/.test(supBlock),
  "the cross-tenant (isSuperAdmin) capability is dropped for the key",
);
// The pin happens BEFORE the X-Selected-Tenant selector is read.
const selIdx = supBlock.indexOf("x-selected-tenant");
const pinIdx = supBlock.indexOf("api_key");
ok(pinIdx !== -1 && (selIdx === -1 || pinIdx < selIdx), "the api_key pin runs before the tenant selector is consulted");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
