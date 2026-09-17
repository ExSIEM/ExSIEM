/**
 * Regression: ~123 by-id routes were a cross-tenant EXISTENCE ORACLE.
 *
 * DEFECT (server/security.ts, assertTenantAccess): the by-id routes fetch a
 * resource WITHOUT a tenant filter (so a superadmin can legitimately read across
 * tenants) and only then check access:
 *
 *     const offense = await storage.getOffense(id);
 *     if (!offense) return res.status(404).json({ message: "Offense not found" });
 *     if (!assertTenantAccess(req, res, offense.tenantId, "Offense")) return;
 *
 * assertTenantAccess denied with
 *     403 { error: "Access denied: Offense belongs to a different tenant" }
 * so a caller could distinguish, for ANY id:
 *     404 → no such resource anywhere
 *     403 → exists, in someone else's tenant
 *
 * Verified live before the fix against two real non-superadmin tenant admins:
 *     GET /api/offenses/<alpha's id>  as bravo-admin → 403
 *     GET /api/offenses/<random id>   as bravo-admin → 404
 *
 * That is a cross-tenant information disclosure on every by-id route that uses
 * the helper — offenses, IOCs, agents, SOAR playbooks, webhooks, custom
 * dashboards, UEBA profiles/anomalies/risk-rules, credential breaches, dark-web
 * mentions, MISP configs, storage buckets, AI models, detection rules, report
 * templates, attack paths, themes and more (~123 routes). In an MSSP deployment
 * one client can enumerate another client's resource id space.
 *
 * The codebase had already reached this conclusion twice on individual
 * surfaces — caseRoutes.getCaseWithAccessCheck and apiKeyRoutes.fetchKey both
 * fold a cross-tenant id into the same 404 as not-found, and
 * tests/case-existence-oracle.test.ts pins it for cases. This centralises the
 * same correction in the shared helper, fixing every remaining call site.
 *
 * FIX: assertTenantAccess denies with 404 `{ message: "<Label> not found" }` —
 * byte-identical to the not-found the callers themselves emit. The access
 * DECISION is unchanged and still fail-closed (a null/empty resource tenant is
 * never public); only the disclosure in the denial changes.
 *
 * Verified live after the fix, as bravo-admin:
 *     GET /api/offenses/alpha-off-1     → 404 {"message":"Offense not found"}
 *     GET /api/offenses/nonexistent-... → 404 {"message":"Offense not found"}
 *     GET /api/iocs/alpha-x             → 404 {"message":"IOC not found"}
 *     GET /api/iocs/nonexistent-...     → 404 {"message":"IOC not found"}
 * and cross-tenant PATCH/DELETE/POST-tags all 404 with the row untouched.
 *
 * Run:
 *   npx tsx tests/cross-tenant-existence-oracle-global.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-abcdef0123456789";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

// The REAL helper — not a mirror — so every behavioural assertion below fails
// if the fix is reverted.
const { assertTenantAccess } = await import("../server/security");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const security = readFileSync(join(here, "..", "server", "security.ts"), "utf8");
const routes = readRouteSource();
const code = security.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. The helper no longer discloses cross-tenant existence ────────────────
ok(!/res\.status\(403\)\.json\(\{\s*error:\s*`Access denied: \$\{resourceLabel\} belongs to a different tenant`/.test(code),
  "the 403 'belongs to a different tenant' denial is gone");
ok(!/belongs to a different tenant/.test(code),
  "the helper no longer emits any message that confirms cross-tenant existence");
ok(/res\.status\(404\)\.json\(\{ message: `\$\{resourceLabel\} not found` \}\)/.test(code),
  "denial is a 404 whose body mirrors the callers' own not-found shape");

// ── 2. The access DECISION is still fail-closed ─────────────────────────────
// B50-UI-003 update: the superadmin bypass is no longer unconditional — it is
// scoped to the server-resolved workspace. Only the explicit "All tenants"
// aggregate view (or a null resolution) spans tenants; under a concrete
// selected tenant a foreign-tenant object is denied with the same 404, so the
// no-existence-oracle property this test pins is preserved for superadmins too.
ok(/if \(req\.isSuperAdmin\) \{\s*\n\s*if \(req\.viewAllTenants \|\| !req\.tenantId\) return true;/m.test(code),
  "superadmin per-row access follows the resolved workspace (aggregate view spans tenants; a concrete workspace does not)");
ok(/if \(resourceTenantId && resourceTenantId === req\.tenantId\) return true;/.test(code),
  "an exact tenant match is still required to allow — a null/empty tenant is not public");
ok(/return false;/.test(code), "denial still returns false so callers bail out");

// ── 3. The callers' not-found shape really is `{ message: ... }` ────────────
// If the callers used { error: ... } the two responses would still differ.
const notFoundShapes = routes.match(/res\.status\(404\)\.json\(\{ message: "[^"]*not found"/gi) ?? [];
ok(notFoundShapes.length > 20,
  `callers emit { message: "<X> not found" } on 404 (${notFoundShapes.length} sites) — the helper now matches that shape`);

// ── 4. The oracle pattern is widespread, so a central fix is the right one ──
const oracleSites = (() => {
  const lines = routes.split("\n");
  let n = 0;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes("assertTenantAccess(req, res,")) {
      const window = lines.slice(Math.max(0, i - 4), i).join("\n");
      if (window.includes("status(404)")) n++;
    }
  }
  return n;
})();
ok(oracleSites > 100,
  `the fetch-then-check pattern appears at ${oracleSites} sites in routes.ts — all fixed by the single helper change`);

// ── 5. Exercise the REAL helper's decision + response contract ──────────────
type Res = { statusCode?: number; body?: any };
const mkRes = (): Res & { status: (c: number) => any; json: (b: any) => any } => {
  const r: any = {};
  r.status = (c: number) => { r.statusCode = c; return r; };
  r.json = (b: any) => { r.body = b; return r; };
  return r;
};
const bravo = { isSuperAdmin: false, tenantId: "tenant-bravo" };

// The oracle: a cross-tenant hit and a total miss must be indistinguishable.
const crossRes = mkRes();
assertTenantAccess(bravo, crossRes, "tenant-alpha", "Offense");
const missRes = mkRes();
missRes.status(404).json({ message: "Offense not found" }); // what the caller emits for a miss
ok(crossRes.statusCode === missRes.statusCode,
  "cross-tenant and nonexistent produce the SAME status (404)");
ok(JSON.stringify(crossRes.body) === JSON.stringify(missRes.body),
  `cross-tenant and nonexistent produce the SAME body (${JSON.stringify(crossRes.body)})`);

// Decision table still correct.
ok(assertTenantAccess({ isSuperAdmin: true, tenantId: null }, mkRes(), "tenant-alpha") === true,
  "superadmin may access another tenant's resource");
ok(assertTenantAccess(bravo, mkRes(), "tenant-bravo") === true,
  "own-tenant resource is allowed");
ok(assertTenantAccess(bravo, mkRes(), "tenant-alpha") === false,
  "other-tenant resource is denied");
ok(assertTenantAccess(bravo, mkRes(), null) === false,
  "a null-tenant (orphaned) resource is denied — never public");
ok(assertTenantAccess(bravo, mkRes(), "") === false,
  "an empty-string tenant is denied");
ok(assertTenantAccess(bravo, mkRes(), undefined) === false,
  "an undefined tenant is denied");

// The label flows into the message so each route still reads naturally, while
// remaining identical to that same route's own miss response.
const labelled = mkRes();
assertTenantAccess(bravo, labelled, "tenant-alpha", "IOC");
ok(labelled.body?.message === "IOC not found",
  "the resource label is preserved in the 404 body");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
