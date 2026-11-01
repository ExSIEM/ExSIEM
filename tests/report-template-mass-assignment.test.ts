/**
 * PATCH /api/report-templates/:id must allow-list its update fields, not blacklist
 * (server/routes/reportTemplates.ts).
 *
 * The handler previously did `const { tenantId, createdBy, ...updateData } = req.body`
 * and spread updateData straight into `db.update(reportTemplates).set(...)`. That
 * blacklist stripped only two fields, so a caller could MASS-ASSIGN the server-managed
 * columns insertReportTemplateSchema deliberately omits — the primary key `id` (row
 * collision / orphaned refs), the `generationCount` / `lastGenerated` usage counters,
 * and `createdAt`/`updatedAt`. The CREATE path validates via insertReportTemplateSchema
 * (which omits exactly those). Fix: validate the PATCH body with the same schema,
 * `.omit({tenantId, createdBy}).partial()`, so forbidden + unknown keys are stripped.
 *
 * Pure - no DB. Run: npx tsx tests/report-template-mass-assignment.test.ts
 */
import { readRouteSource } from "./_route-source";
import { insertReportTemplateSchema } from "../shared/schema";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

function main() {
  // The exact allow-list schema the fixed handler applies.
  const updateSchema = insertReportTemplateSchema.omit({ tenantId: true, createdBy: true }).partial();

  const malicious: Record<string, any> = {
    name: "My Template",                 // legit, editable
    id: "11111111-1111-1111-1111-111111111111", // primary-key reassignment
    generationCount: 999999,             // server-managed usage counter
    lastGenerated: "2030-01-01T00:00:00Z", // server-managed
    createdAt: "1999-01-01T00:00:00Z",   // server-managed
    updatedAt: "1999-01-01T00:00:00Z",   // server-managed
    tenantId: "other-tenant",            // must not move the row cross-tenant
    createdBy: "attacker",               // must not reforge ownership
    bogusUnknownKey: "x",                // unknown key
  };

  const parsed = updateSchema.safeParse(malicious);
  ok(parsed.success, "the allow-list schema parses a mixed body (stripping, not rejecting, extra keys)");
  const data: Record<string, any> = parsed.success ? parsed.data : {};

  ok("name" in data, "a legitimate editable field (name) is kept");
  for (const forbidden of ["id", "generationCount", "lastGenerated", "createdAt", "updatedAt", "tenantId", "createdBy", "bogusUnknownKey"]) {
    ok(!(forbidden in data), `forbidden/server-managed field '${forbidden}' is stripped`);
  }

  // Contrast: the OLD blacklist (replicated) would have RETAINED the dangerous fields.
  {
    const { tenantId: _t, createdBy: _c, ...oldUpdateData } = malicious;
    ok("id" in oldUpdateData && "generationCount" in oldUpdateData && "lastGenerated" in oldUpdateData,
      "the old blacklist retained id/generationCount/lastGenerated (the mass-assignment) — the bug");
  }

  // ── Source invariant (revert-gate): the handler validates via the schema ──
  {
    // The route corpus: the handler moved to server/routes/reportTemplates.ts in the split.
    const src = readRouteSource();
    const anchor = src.indexOf('app.patch("/api/report-templates/:id"');
    ok(anchor > 0, "found the PATCH /api/report-templates/:id handler");
    const handler = src.slice(anchor, anchor + 2200);
    ok(/partialForPatch\(insertReportTemplateSchema\.omit\(\{ tenantId: true, createdBy: true \}\)\)\.safeParse\(req\.body\)/.test(handler),
      "the handler allow-lists the body via partialForPatch(insertReportTemplateSchema.omit(...)).safeParse");
    ok(!/const \{ tenantId: _, createdBy: __, \.\.\.updateData \} = req\.body/.test(handler),
      "the old blacklist rest-spread (`...updateData = req.body`) is gone");
    ok(/updateReportTemplate\(req\.params\.id, _parsed\.data\)/.test(handler),
      "the DB update receives the validated data, not the raw body");
  }

  console.log("");
  console.log("  Report-template mass-assignment: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - report-template PATCH allow-lists its fields; server-managed columns can't be mass-assigned.");
  process.exit(0);
}

main();
