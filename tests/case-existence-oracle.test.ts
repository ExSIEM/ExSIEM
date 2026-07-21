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
ok(/if \(!row \|\| \(!req\.isSuperAdmin && \(!row\.tenantId \|\| row\.tenantId !== req\.tenantId\)\)\) \{[\s\S]{0,120}?res\.status\(404\)\.json\(\{ error: "Case not found" \}\)/.test(src),
  "getCaseWithAccessCheck returns 404 'Case not found' for both a missing id and a cross-tenant id");
ok(!/assertTenantAccess\(req, res, rows\[0\]\.tenantId, "Case"\)/.test(src),
  "the helper no longer surfaces assertTenantAccess's 403 (which revealed cross-tenant existence)");
ok(!/import \{[^}]*assertTenantAccess[^}]*\} from ".\/security"/.test(src),
  "assertTenantAccess is no longer imported into caseRoutes (unused after the fix)");

console.log("\n=== logic: the access predicate's truth table (pure mirror) ===");
// Exact mirror of the helper's decision: 404 iff no row, or (non-superadmin AND
// (row has no tenant OR row tenant != caller tenant)). Otherwise the row is returned.
function decide(row: { tenantId: string | null } | undefined, req: { isSuperAdmin: boolean; tenantId: string }): "404" | "ok" {
  if (!row || (!req.isSuperAdmin && (!row.tenantId || row.tenantId !== req.tenantId))) return "404";
  return "ok";
}
const analystA = { isSuperAdmin: false, tenantId: "tenant-A" };
const superA = { isSuperAdmin: true, tenantId: "tenant-A" };

ok(decide(undefined, analystA) === "404", "nonexistent id → 404");
ok(decide({ tenantId: "tenant-B" }, analystA) === "404", "cross-tenant id → 404 (same response as nonexistent — no oracle)");
ok(decide({ tenantId: null }, analystA) === "404", "tenant-less (orphaned) row → 404 (never cross-tenant readable)");
ok(decide({ tenantId: "tenant-A" }, analystA) === "ok", "own-tenant id → returned (positive path intact)");
ok(decide({ tenantId: "tenant-B" }, superA) === "ok", "superadmin cross-tenant id → returned (admin global access preserved)");
// The oracle is closed precisely because these two produce an identical outcome:
ok(decide(undefined, analystA) === decide({ tenantId: "tenant-B" }, analystA),
  "nonexistent and cross-tenant are INDISTINGUISHABLE to a normal analyst (oracle closed)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
console.log("✅ case-existence-oracle: all checks passed");
