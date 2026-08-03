// `require` is not defined in an ES module: this line threw at import time, so
// this suite had never actually run once.
import { randomBytes as _randomBytes } from "node:crypto";

/**
 * SOAR tag_entity — the trigger entity (triggerEntityId / triggerEntityType) was
 * never wired into the execution context, so tag_entity's documented fallback was dead.
 *
 * DEFECT (server/soarEngine.ts): the tag_entity executor resolves its target as
 *   resolvedTarget(config.entityId) || context.triggerData?.id || context.triggerEntityId
 * and picks the table via `config.entityType || context.triggerEntityType || "alert"`.
 * But executePlaybook built its `context` object with ONLY {playbookName, tenantId,
 * triggerData, executionId} — it wrote the caller's triggerEntityId / triggerEntityType
 * into the DB execution ROW but NOT into the context an executor reads. Callers pass the
 * entity SEPARATELY from inputData: the manual POST /api/soar/playbooks/:id/execute route
 * reads `{ triggerEntityId, triggerEntityType, inputData }` as distinct req.body fields
 * (routes.ts), and the AI/mobile paths mirror it. So when inputData is contextual data
 * that does NOT duplicate the entity's `id`, tag_entity had no way to recover the target:
 *   - context.triggerData.id  → undefined (inputData carried no id)
 *   - context.triggerEntityId → undefined (never populated)
 * and the step threw "No entityId specified" — a compliance / legal-hold tag on the very
 * entity the playbook was triggered on could never be applied. For an OFFENSE trigger the
 * table also defaulted to "alert" (0-row no-op → R389 guard fails the step).
 *
 * FIX: populate context.triggerEntityId + context.triggerEntityType in executePlaybook
 * (and default tag_entity's table from triggerEntityType). Both are added to
 * PROTECTED_CONTEXT_KEYS so a playbook-authored set_variable/storeAs can't redirect the
 * engine-supplied trigger entity.
 *
 * This drives the REAL executePlaybook end-to-end against live Postgres. Each assertion
 * fails when the corresponding part of the fix is reverted:
 *   (A) alert case fails on revert of the context.triggerEntityId wiring
 *   (B) offense case fails on revert of the triggerEntityType wiring OR the table default
 *   (C) control (no trigger entity anywhere) must still FAIL — guards over-broad fixes
 *
 * Run: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *      SESSION_SECRET=$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))") \
 *      npx tsx tests/soar-tag-trigger-entity.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || _randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "x".repeat(64);
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { db } = await import("../server/db.ts");
  const { executePlaybook } = await import("../server/soarEngine.ts");
  const { soarPlaybooks, soarPlaybookSteps, alerts, offenses, tenants } = await import("../shared/schema.ts");
  const { eq, sql } = await import("drizzle-orm");

  const [tenant] = await db.insert(tenants).values({ name: "soar-tag-trig-test", contactEmail: "t@example.com" } as any).returning();
  const TID = tenant.id;
  const pbIds: string[] = [];

  async function mk(name: string, steps: any[]) {
    const [pb] = await db.insert(soarPlaybooks).values({
      tenantId: TID, name, description: name, category: "test", triggerType: "manual", isEnabled: true,
    } as any).returning();
    pbIds.push(pb.id);
    await db.insert(soarPlaybookSteps).values(steps.map((s, i) => ({
      playbookId: pb.id, stepOrder: i + 1, name: s.name, actionType: s.actionType,
      actionConfig: s.actionConfig || {}, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30,
    } as any)));
    return pb;
  }
  const stepStatus = (r: any, i = 0) => r.log[i]?.status;

  try {
    // Real entities to tag.
    const [al] = await db.insert(alerts).values({
      tenantId: TID, title: "trigger-alert", severity: "high", category: "other", status: "new",
    } as any).returning();
    const [off] = await db.insert(offenses).values({
      tenantId: TID, title: "trigger-offense", description: "d", severity: "high",
      status: "open", source: "test", category: "other", lastUpdated: new Date(),
    } as any).returning();

    // ── (A) ALERT trigger: entity named via triggerEntityId, inputData has NO id ──
    console.log("\n=== (A) tag_entity resolves the triggering ALERT via triggerEntityId ===");
    const pAlert = await mk("tag-trigger-alert", [
      { name: "tag", actionType: "tag_entity", actionConfig: { tag: "legal-hold-do-not-delete" } },
    ]);
    // inputData deliberately omits `id` — it carries only contextual fields, exactly
    // like a manual/API run that names the entity via triggerEntityId separately.
    const rAlert = await executePlaybook(pAlert.id, null, "manual", al.id, "alert", { severity: "high", sourceIp: "203.0.113.7" });
    const [alAfter] = await db.select().from(alerts).where(eq(alerts.id, al.id));
    const alTags = (alAfter as any).tags || [];
    ok(rAlert.status === "completed" && stepStatus(rAlert) === "success",
      "tag_entity step SUCCEEDS when the entity is supplied via triggerEntityId (was 'No entityId' failure)");
    ok(Array.isArray(alTags) && alTags.includes("legal-hold-do-not-delete"),
      "the tag actually landed on the triggering alert row");

    // ── (B) OFFENSE trigger: type must come from triggerEntityType, not default alert ─
    console.log("\n=== (B) tag_entity tags the triggering OFFENSE (right table from triggerEntityType) ===");
    const pOff = await mk("tag-trigger-offense", [
      { name: "tag", actionType: "tag_entity", actionConfig: { tag: "compliance-incident-under-review" } },
    ]);
    const rOff = await executePlaybook(pOff.id, null, "offense_based", off.id, "offense", { severity: "high" });
    const offRows = await db.execute(sql`SELECT tags FROM offenses WHERE id = ${off.id}`);
    const offTags = (offRows as any).rows?.[0]?.tags || [];
    ok(rOff.status === "completed" && stepStatus(rOff) === "success",
      "offense-triggered tag_entity (no entityType in config) SUCCEEDS against the offenses table");
    ok(Array.isArray(offTags) && offTags.includes("compliance-incident-under-review"),
      "the tag actually landed on the triggering offense row");
    // The alert must NOT have been touched by the offense run (correct-table proof).
    const [alUntouched] = await db.select().from(alerts).where(eq(alerts.id, al.id));
    ok(!((alUntouched as any).tags || []).includes("compliance-incident-under-review"),
      "the offense tag did NOT leak onto the alert table (right entity/table)");

    // ── (C) CONTROL: no trigger entity + no id → must still FAIL (no over-broad fix) ──
    console.log("\n=== (C) control: with no addressable entity anywhere, the step still fails ===");
    const pNone = await mk("tag-trigger-none", [
      { name: "tag", actionType: "tag_entity", actionConfig: { tag: "x" } },
    ]);
    const rNone = await executePlaybook(pNone.id, null, "manual", undefined, undefined, { severity: "high" });
    ok(rNone.status === "failed" && stepStatus(rNone) === "failed",
      "no triggerEntityId + no triggerData.id → tag_entity FAILS (fix is not over-broad)");

  } finally {
    await db.execute(sql`DELETE FROM soar_playbook_executions WHERE tenant_id = ${TID}`);
    for (const id of pbIds) await db.delete(soarPlaybooks).where(eq(soarPlaybooks.id, id));
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${TID}`);
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${TID}`);
    await db.delete(tenants).where(eq(tenants.id, TID));
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
  console.log("ALL PASSED");
  process.exit(0);
}
main().catch((e) => { console.error("TEST ERROR", e); process.exit(1); });
