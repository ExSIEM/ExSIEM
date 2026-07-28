/**
 * GET /api/license/status must not leak key detail to non-admins
 * (adversarial audit: LOW info-disclosure).
 *
 * The route is intentionally accessible to any authenticated user (the frontend
 * banner needs active/tier/expiry), but it previously spread the FULL
 * getActiveLicense() object — including `company`, `features`, `maxTenants`,
 * `maxEps` — so a viewer in any tenant could read the deployment's commercial
 * license details. The handler now projects only the banner fields for non-admins
 * and returns the full object only to admin/superadmin.
 *
 * The commercial tiers were later removed entirely (see
 * `license-support-only.test.ts`): the only key ExSIEM issues is an optional,
 * expiring SUPPORT ACCESS grant, whose only detail field is the free-text
 * `company` label — still admin-only. `features`/`maxTenants`/`maxEps` no longer
 * exist anywhere, so those assertions now guard against them being reintroduced
 * into the non-admin projection.
 *
 * Source-invariant (thin Express route; getActiveLicense is state-bound).
 * Usage: npx tsx tests/license-status-disclosure.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "licenseRoutes.ts"), "utf8");
const handler = src.slice(src.indexOf('app.get("/api/license/status"'),
                          src.indexOf('app.post("/api/license/activate"'));

console.log("\n=== license status projection ===");
ok(handler.length > 0, "status route present");

// The handler branches on the caller's role.
ok(/const role = \(req as any\)\.user\?\.role/.test(handler),
  "role is read from the server-side session user (not request body)");
ok(/const isAdmin = role === "admin" \|\| role === "superadmin"/.test(handler),
  "admin/superadmin determines the full-vs-projected response");

// Non-admin branch returns only banner fields and NOT the sensitive spread.
const nonAdmin = handler.slice(handler.indexOf("if (!isAdmin)"),
                               handler.indexOf("Backward-compatible"));
ok(/return res\.json\(/.test(nonAdmin), "there is a non-admin early return");
ok(!/\.\.\.status/.test(nonAdmin),
  "the non-admin response does NOT spread the full status object");
for (const secret of ["company", "features", "maxTenants", "maxEps"]) {
  ok(!new RegExp(`\\b${secret}\\b`).test(nonAdmin),
    `non-admin response omits sensitive field '${secret}'`);
}
ok(/active/.test(nonAdmin) && /tier/.test(nonAdmin) && /expiresAt/.test(nonAdmin),
  "non-admin response still carries active/tier/expiresAt for the banner");

// The full spread only happens after the non-admin early return (admin path).
const idxReturn = handler.indexOf("if (!isAdmin)");
const idxSpread = handler.indexOf("...status", handler.indexOf("Backward-compatible"));
ok(idxReturn !== -1 && idxSpread !== -1 && idxReturn < idxSpread,
  "the full ...status spread is only reachable on the admin path");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
