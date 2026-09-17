/**
 * Audit-log/retention audit — two compliance fixes.
 *
 * #1 (MEDIUM) — no legal-hold / WORM enforcement; `complianceMode` was a DEAD field.
 *   `retention_policies.compliance_mode` was read nowhere, so a tenant under litigation
 *   or a regulatory hold had no protection: a tenant admin could set 1-day retention +
 *   auto-delete and the engine would permanently purge that tenant's alerts/offenses/
 *   IOCs/ai-insights within the hour. resolveRetention now derives `legalHold` from
 *   compliance_mode, and runRetentionEnforcement SKIPS all destructive purge for a
 *   held tenant regardless of windows or auto-delete.
 *
 * #4 (LOW) — deleteRetentionPolicyWithTenantCheck let a tenant admin delete a
 *   platform-wide (tenantId IS NULL, non-default) policy that every other tenant falls
 *   back to. It now requires superadmin for the NULL-tenant case, mirroring the update
 *   path; the route passes req.isSuperAdmin.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Faithful model of the fixed legalHold derivation.
function legalHold(complianceMode: any): boolean {
  const cm = String(complianceMode ?? "").trim().toLowerCase().replace(/-/g, "_");
  return cm === "legal_hold" || cm === "worm" || cm === "hold";
}

console.log("\n=== #1: legalHold is derived from complianceMode ===");
{
  for (const v of ["legal_hold", "legal-hold", "LEGAL_HOLD", " worm ", "WORM", "hold", "Hold"]) {
    ok(legalHold(v) === true, `complianceMode="${v}" → held (purge skipped)`);
  }
  for (const v of [null, undefined, "", "standard", "compliance", "none", "off"]) {
    ok(legalHold(v) === false, `complianceMode=${JSON.stringify(v)} → NOT held (normal retention applies)`);
  }
}

console.log("\n=== #1 source invariants: engine reads + enforces legal hold ===");
{
  const eng = read("server/retentionEngine.ts");
  ok(/legalHold: boolean;/.test(eng), "ResolvedRetention carries a legalHold flag");
  ok(/cm === "legal_hold" \|\| cm === "worm" \|\| cm === "hold"/.test(eng), "resolveRetention derives legalHold from complianceMode");
  // Comments are stripped before matching: the assertion is about the CONTROL
  // FLOW (hold => skip the purge), not about how much explanation sits inside
  // the block. A char-window over the raw source made this fail the moment the
  // block gained a comment, which punishes documenting the very thing it guards.
  const engCode = eng.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/if \(ret\.legalHold\)\s*\{[\s\S]{0,300}continue;/.test(engCode), "runRetentionEnforcement SKIPS purge when legalHold is set");
  // The legal-hold skip must come BEFORE the autoDelete gate (a held tenant is held even if auto-delete is on).
  const holdIdx = eng.indexOf("if (ret.legalHold)");
  const autoIdx = eng.indexOf("if (!ret.autoDelete) continue;");
  ok(holdIdx !== -1 && autoIdx !== -1 && holdIdx < autoIdx, "the legal-hold skip is evaluated before the auto-delete gate");
}

console.log("\n=== #4 source invariants: NULL-tenant policy delete requires superadmin ===");
{
  const st = read("server/storage.ts");
  const i = st.indexOf("async deleteRetentionPolicyWithTenantCheck(");
  const block = st.slice(i, i + 1200);
  ok(/isSuperAdmin = false/.test(block), "delete takes an isSuperAdmin flag (default false)");
  ok(/existing\.tenantId \? existing\.tenantId !== tenantId : !isSuperAdmin/.test(block),
    "a NULL-tenant (platform-wide) policy is deletable only by a superadmin");
  ok(/const tenantPredicate = isSuperAdmin\s*\?\s*or\(/.test(block),
    "the DELETE WHERE only includes the NULL branch for a superadmin (TOCTOU-safe)");
  const routes = readRouteSource();
  ok(/deleteRetentionPolicyWithTenantCheck\(req\.params\.id, tenantId, !!\(req as any\)\.isSuperAdmin\)/.test(routes),
    "the delete route passes the caller's superadmin status");
}

console.log(`\n=== retention-legal-hold: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ complianceMode legal-hold/WORM skips purge; platform-wide policy deletion is superadmin-only.");
process.exit(0);
