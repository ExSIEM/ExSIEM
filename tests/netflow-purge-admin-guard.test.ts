/**
 * NetFlow "Purge >30d" role-guard drift (client contract lane).
 *
 * DELETE /api/netflow/flows is admin-only server-side — the handler rejects any
 * caller whose role is not admin/superadmin with 403 "Admin access required to
 * delete flow records" (server/netflowRoutes.ts). The Network Flow page, however,
 * is only page-gated to `analyst` (RoleGuard minimum="analyst"), and the
 * destructive "Purge >30d" button that calls deleteMutation was rendered
 * unconditionally inside that page.
 *
 * Net effect: every analyst and content_developer saw a red "Purge >30d" button
 * that 403'd the moment they clicked it — a control shown to users the server
 * will always reject. The fix wraps just that button in <AdminOnly> (the same
 * admin-only-destructive-action pattern the dark-web page uses), so lower roles
 * never see it while the rest of the read-only page stays analyst-visible.
 *
 * This test pins BOTH sides of the contract so it fails if either drifts:
 *   - server keeps the purge admin-only, and
 *   - the client no longer exposes that purge to non-admins.
 *
 * Source-invariant (client JSX / server route bound). Usage:
 *   npx tsx tests/netflow-purge-admin-guard.test.ts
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

const routes = readFileSync(join(__dirname, "..", "server", "netflowRoutes.ts"), "utf8");
const page = readFileSync(join(__dirname, "..", "client", "src", "pages", "network-flow.tsx"), "utf8");

console.log("\n=== server: purging flow records is admin-only ===");
// Isolate the DELETE /flows handler body.
const delIdx = routes.indexOf('router.delete("/flows"');
ok(delIdx >= 0, "DELETE /api/netflow/flows handler exists");
const delHandler = routes.slice(delIdx, delIdx + 900);
ok(/\["admin",\s*"superadmin"\]\.includes\(userRole\)/.test(delHandler)
   && /res\.status\(403\)/.test(delHandler),
  "the handler 403s any caller whose role is not admin/superadmin");

console.log("\n=== client: the destructive purge control is gated to admins ===");
// The purge button is the one whose onClick fires deleteMutation.mutate(...).
const purgeIdx = page.indexOf("deleteMutation.mutate(30)");
ok(purgeIdx >= 0, "the 'Purge >30d' button triggers deleteMutation");

// Find the innermost element open-tag boundaries around the purge button and
// confirm an <AdminOnly> wrapper opens before it and closes after it, with no
// intervening </AdminOnly> that would leave the button outside the guard.
const before = page.slice(0, purgeIdx);
const after = page.slice(purgeIdx);
const lastAdminOpen = before.lastIndexOf("<AdminOnly>");
const closeBetweenOpenAndButton = before.indexOf("</AdminOnly>", lastAdminOpen);
const nextAdminClose = after.indexOf("</AdminOnly>");

ok(lastAdminOpen >= 0 && closeBetweenOpenAndButton === -1,
  "an <AdminOnly> guard opens before the purge button and is still open at the button");
ok(nextAdminClose >= 0,
  "…and closes after it — the purge button is enclosed by <AdminOnly>");

// The page must import the guard it uses.
ok(/import\s*\{[^}]*\bAdminOnly\b[^}]*\}\s*from\s*"@\/components\/RoleGuard"/.test(page),
  "AdminOnly is imported from the RoleGuard module");

// Guard against a too-broad fix: the page must still be reachable by analysts
// (read-only netflow analysis is analyst-level), only the purge is admin-gated.
ok(/<RoleGuard\s+minimum="analyst"/.test(page),
  "the page itself stays analyst-visible (only the purge is admin-gated)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
