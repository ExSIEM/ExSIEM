/**
 * Case by-id routes must not be a cross-tenant existence oracle (cases audit: LOW).
 *
 * getCaseWithAccessCheck(req, res, caseId) fetches a case WITHOUT a tenant filter
 * (the by-id routes legitimately allow superadmin cross-tenant reads), then decides
 * access. Previously a nonexistent id returned 404 "Case not found" while an id that
 * exists in ANOTHER tenant returned assertTenantAccess's 403 "…belongs to a different
 * tenant" — so a tenant-A analyst could distinguish "this id exists in tenant B" (403)
 * from "no such case" (404) across the GET/PATCH/DELETE + activities/evidence/assign/
 * link sub-routes. The mismatch now folds into the same 404 as not-found (mirroring
 * apiKeyRoutes.fetchKey's uniform not-found), leaking neither existence nor content.
 *
 * Two-part proof: (1) the source pattern is present; (2) the decision truth table is
 * exercised as a pure mirror of the helper's predicate.
 *
 * Source-invariant + logic test (no server boot). Usage:
 *   npx tsx tests/case-existence-oracle.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "caseRoutes.ts"), "utf8");

console.log("\n=== source: helper answers cross-tenant with a uniform 404 ===");
ok(/const superadminReach = !!req\.isSuperAdmin && \(!!req\.viewAllTenants \|\| !req\.tenantId\);\s*if \(!row \|\| \(!superadminReach && \(!row\.tenantId \|\| row\.tenantId !== req\.tenantId\)\)\) \{[\s\S]{0,120}?res\.status\(404\)\.json\(\{ error: "Case not found" \}\)/.test(src),
  "getCaseWithAccessCheck returns 404 'Case not found' for both a missing id and a cross-tenant id (superadmin reach only in the all-tenants view)");
ok(!/assertTenantAccess\(req, res, rows\[0\]\.tenantId, "Case"\)/.test(src),
  "the helper no longer surfaces assertTenantAccess's 403 (which revealed cross-tenant existence)");
ok(!/import \{[^}]*assertTenantAccess[^}]*\} from ".\/security"/.test(src),
  "assertTenantAccess is no longer imported into caseRoutes (unused after the fix)");

console.log("\n=== logic: the access predicate's truth table (pure mirror) ===");
// Exact mirror of the helper's decision (B50-UI-003 rule, same as
// assertTenantAccess): a superadmin reaches across tenants only in the
// all-tenants view or with no workspace; otherwise 404 iff no row, or the row's
// tenant is missing / differs from the caller's workspace.
function decide(row: { tenantId: string | null } | undefined, req: { isSuperAdmin: boolean; tenantId: string | null; viewAllTenants?: boolean }): "404" | "ok" {
  const superadminReach = !!req.isSuperAdmin && (!!req.viewAllTenants || !req.tenantId);
  if (!row || (!superadminReach && (!row.tenantId || row.tenantId !== req.tenantId))) return "404";
  return "ok";
}
const analystA = { isSuperAdmin: false, tenantId: "tenant-A" };
const superA = { isSuperAdmin: true, tenantId: "tenant-A" };
const superAll = { isSuperAdmin: true, tenantId: null, viewAllTenants: true };

ok(decide(undefined, analystA) === "404", "nonexistent id → 404");
ok(decide({ tenantId: "tenant-B" }, analystA) === "404", "cross-tenant id → 404 (same response as nonexistent — no oracle)");
ok(decide({ tenantId: null }, analystA) === "404", "tenant-less (orphaned) row → 404 (never cross-tenant readable)");
ok(decide({ tenantId: "tenant-A" }, analystA) === "ok", "own-tenant id → returned (positive path intact)");
ok(decide({ tenantId: "tenant-B" }, superA) === "404", "superadmin with Tenant A SELECTED → a Tenant B case is 404 (workspace confines them, like every other object)");
ok(decide({ tenantId: "tenant-A" }, superA) === "ok", "superadmin with Tenant A selected → a Tenant A case is returned");
ok(decide({ tenantId: "tenant-B" }, superAll) === "ok", "superadmin in the all-tenants view → any tenant's case is returned");
// The oracle is closed precisely because these two produce an identical outcome:
ok(decide(undefined, analystA) === decide({ tenantId: "tenant-B" }, analystA),
  "nonexistent and cross-tenant are INDISTINGUISHABLE to a normal analyst (oracle closed)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
console.log("✅ case-existence-oracle: all checks passed");
