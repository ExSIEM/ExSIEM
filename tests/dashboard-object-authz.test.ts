/**
 * Custom-dashboard / widget object-level authorization (dashboards audit F2).
 *
 * Dashboards have a private/shared model (createdBy = owner, isShared = tenant-wide
 * read) plus a per-user share ACL (view/edit/admin). The list endpoint enforced
 * private-by-default, but the by-id read/update and widget CRUD paths checked ONLY
 * tenantId — so any tenant analyst could, by direct id, read another user's PRIVATE
 * dashboard/widgets, overwrite its layout/widgets, or flip isShared to expose a
 * colleague's private board. (DELETE and share already checked createdBy, proving
 * the intended owner-scoping the read/update paths omitted.)
 *
 * The fix adds a shared `dashboardAccessAllowed(dashboard, userId, req, mode)` gate
 * to GET /:id, update (PUT/PATCH), the widgets-list, widget create, widget GET/:id,
 * widget PUT, and widget DELETE; isShared may be toggled only by the owner.
 *
 * Source-invariant on routes.ts.
 *
 * Usage: npx tsx tests/dashboard-object-authz.test.ts
 */
import { fileURLToPath } from "url";
import { dirname } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const routes = readRouteSource();

console.log("Shared object-level access helper:");
const helpIdx = routes.indexOf("const dashboardAccessAllowed =");
const helpBody = routes.slice(helpIdx, helpIdx + 900);
ok(helpIdx !== -1, "dashboardAccessAllowed helper defined");
ok(/isSuperAdmin\) return true/.test(helpBody), "superadmin passes (cross-tenant already checked)");
ok(/createdBy[\s\S]{0,40}?userId[\s\S]{0,40}?return true/.test(helpBody), "owner passes");
ok(/mode === "read" && dashboard\?\.isShared === true/.test(helpBody), "isShared grants READ only");
ok(/getDashboardShares\(dashboard\.id\)/.test(helpBody), "consults the per-user share ACL");
ok(/accessLevel === "edit" \|\| .*accessLevel === "admin"/.test(helpBody), "edit requires an edit/admin share");

console.log("\nGate applied on every by-id read + every mutation:");
// Count the call sites: GET /:id, update, widgets-list, widget POST, widget GET, widget PUT, widget DELETE = 7.
const calls = (routes.match(/await dashboardAccessAllowed\(/g) || []).length;
ok(calls >= 7, `dashboardAccessAllowed is called on all guarded paths (found ${calls}, expect >= 7)`);

// Read-denials return 404 (existence hidden); the read GET /:id uses "read".
ok(
  /dashboardAccessAllowed\(dashboard, userId, req, "read"\)[\s\S]{0,120}?status\(404\)/.test(routes),
  "a private dashboard read-deny returns 404 (no existence oracle)",
);
// Edit-denials on update return 403.
ok(
  /dashboardAccessAllowed\(existingDashboard, userId, req, "edit"\)[\s\S]{0,120}?status\(403\)/.test(routes),
  "an edit-deny on the dashboard update returns 403",
);

console.log("\nisShared toggle restricted to owner/superadmin:");
ok(
  /isOwnerOrSuper\s*=\s*\(req as any\)\.isSuperAdmin\s*\|\|\s*\(existingDashboard\.createdBy/.test(routes),
  "owner/superadmin determination present for the isShared toggle",
);
ok(
  /isShared\s*!==\s*undefined\s*&&\s*isOwnerOrSuper\)\s*dashUpdateData\.isShared\s*=\s*isShared/.test(routes),
  "isShared is only written when the caller is owner/superadmin",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
