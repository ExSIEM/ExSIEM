/**
 * SOAR executor no-op-success defects (this round) — live Postgres, drives the
 * REAL executePlaybook step loop and asserts the observable DB outcome.
 *
 * DEFECT 1 — tag_entity swallowed a ZERO-ROW UPDATE and reported success.
 *   tag_entity applies an investigative/audit/legal tag to an alert or offense via
 *   `UPDATE ... WHERE id = $entityId AND tenant_id = $tenant` (scoped to the alerts
 *   OR offenses table). When the target row does not exist for that tenant/type —
 *   a stale/deleted entity, an id left as an unresolved {{token}}, a cross-tenant
 *   id, or the very common case of an OFFENSE-triggered playbook whose tag_entity
 *   step kept the DEFAULT entityType "alert" (so the offense id is matched against
 *   the alerts table) — the UPDATE affects 0 rows but does NOT throw. The executor
 *   still returned {action:"tagged"} SUCCESS, so a "legal-hold-do-not-delete" /
 *   "compliance-incident-under-review" tag read as applied while the entity stayed
 *   untagged (and purgeable). Fix: capture rowCount, throw on a 0-row tag; also
 *   reject an unsupported entityType instead of silently no-op'ing.
 *
 * DEFECT 2 — isolate_host reported success while isolating `undefined`.
 *   When neither the (resolved) config host nor triggerData.hostname yielded a
 *   target, the executor returned "host_isolation_requested for undefined" as a
 *   SUCCESSFUL step — a containment action recorded as done while isolating
 *   nothing. Sibling block_ip already throws "No IP address specified"; isolate_host
 *   now mirrors it.
 *
 * Both are audit item #1 (executor reports success on a no-op). Each assertion
 * fails when the corresponding fix is reverted.
 *
 * Usage: npx tsx tests/soar-tag-isolate-noop.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "x".repeat(64);
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { db } = await import("../server/db.ts");
  const { executePlaybook } = await import("../server/soarEngine.ts");
  const { soarPlaybooks, soarPlaybookSteps, alerts, tenants } = await import("../shared/schema.ts");
  const { eq, sql } = await import("drizzle-orm");

  const [tenant] = await db.insert(tenants).values({ name: "soar-noop-test", contactEmail: "t@example.com" } as any).returning();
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
    // ── DEFECT 1: tag_entity ───────────────────────────────────────────────
    console.log("\n=== DEFECT 1: tag_entity must fail on a zero-row (no-op) tag ===");

    // 1a. Ghost alert id — no such row for this tenant.
    const pGhost = await mk("tag-ghost", [
      { name: "tag", actionType: "tag_entity", actionConfig: { entityType: "alert", tag: "x", entityId: "00000000-0000-0000-0000-000000000000" } },
    ]);
    const rGhost = await executePlaybook(pGhost.id, null, "manual", undefined, undefined, {});
    ok(rGhost.status === "failed" && stepStatus(rGhost) === "failed",
      "tag_entity on a non-existent alert id → step FAILED (was silent success)");

    // 1b. Offense-triggered playbook, tag step left at DEFAULT entityType "alert".
    const pOffDefault = await mk("tag-offense-default", [
      { name: "tag", actionType: "tag_entity", actionConfig: { tag: "legal-hold" } },
    ]);
    const rOffDefault = await executePlaybook(pOffDefault.id, null, "offense_based", "o1", "offense", { id: "11111111-1111-1111-1111-111111111111" });
    ok(rOffDefault.status === "failed",
      "offense id tagged against default entityType 'alert' → FAILED (0-row no-op caught)");

    // 1c. Unsupported entityType → fail (was a silent no-op success).
    const pBadType = await mk("tag-badtype", [
      { name: "tag", actionType: "tag_entity", actionConfig: { entityType: "host", tag: "x", entityId: "abc" } },
    ]);
    const rBadType = await executePlaybook(pBadType.id, null, "manual", undefined, undefined, {});
    ok(rBadType.status === "failed", "tag_entity with unsupported entityType → FAILED");

    // 1d. Legit tag on a real alert → success AND tag actually persisted.
    const [al] = await db.insert(alerts).values({ tenantId: TID, title: "real-alert", severity: "high", category: "other", status: "new" } as any).returning();
    const pReal = await mk("tag-real", [
      { name: "tag", actionType: "tag_entity", actionConfig: { entityType: "alert", tag: "soar-applied" } },
    ]);
    const rReal = await executePlaybook(pReal.id, null, "manual", al.id, "alert", { id: al.id });
    const [alAfter] = await db.select().from(alerts).where(eq(alerts.id, al.id));
    const tags = (alAfter as any).tags || [];
    ok(rReal.status === "completed" && stepStatus(rReal) === "success", "tag_entity on a real alert → step success");
    ok(Array.isArray(tags) && tags.includes("soar-applied"), "the tag actually landed on the alert row");

    // 1e. Real offense created by create_ticket, tagged via a cross-step {{token}}.
    const pMkTag = await mk("mk-and-tag-offense", [
      { name: "mk", actionType: "create_ticket", actionConfig: { title: "SOAR ticket", storeAs: "tk" } },
      { name: "tag", actionType: "tag_entity", actionConfig: { entityType: "offense", tag: "held", entityId: "{{tk.offenseId}}" } },
    ]);
    const rMkTag = await executePlaybook(pMkTag.id, null, "manual", undefined, undefined, {});
    const offId = rMkTag.log[0]?.output?.offenseId;
    const offRows = await db.execute(sql`SELECT tags FROM offenses WHERE id = ${offId}`);
    const offTags = (offRows as any).rows?.[0]?.tags || [];
    ok(rMkTag.status === "completed" && stepStatus(rMkTag, 1) === "success",
      "create_ticket → tag_entity(offense) via {{tk.offenseId}} token → success");
    ok(Array.isArray(offTags) && offTags.includes("held"), "the tag actually landed on the offense row");

    // ── DEFECT 2: isolate_host ─────────────────────────────────────────────
    console.log("\n=== DEFECT 2: isolate_host must fail with no resolvable host ===");
    const pIsoNo = await mk("iso-no-host", [{ name: "iso", actionType: "isolate_host", actionConfig: {} }]);
    const rIsoNo = await executePlaybook(pIsoNo.id, null, "manual", undefined, undefined, {});
    ok(rIsoNo.status === "failed" && stepStatus(rIsoNo) === "failed",
      "isolate_host with no host anywhere → FAILED (was 'isolated undefined' success)");

    // unresolved {{token}} host + no triggerData.hostname → also fails.
    const pIsoTok = await mk("iso-token", [{ name: "iso", actionType: "isolate_host", actionConfig: { hostname: "{{hostname}}" } }]);
    const rIsoTok = await executePlaybook(pIsoTok.id, null, "manual", undefined, undefined, {});
    ok(rIsoTok.status === "failed", "isolate_host with an unresolved {{hostname}} and no fallback → FAILED");

    // Legit host via triggerData → success. isolate_host was later hardened to
    // require an actual enforcement path (a covering agent or a configured EDR
    // connector) before reporting success — the same "no silent no-op success"
    // principle as DEFECT 1/2 above, extended one step. The test environment has
    // neither, so the success case uses the documented escape hatch
    // allowManualFallback:true, which records the isolation for manual action
    // and legitimately completes (effected:false, via:"none").
    const pIsoYes = await mk("iso-host", [{ name: "iso", actionType: "isolate_host", actionConfig: { hostname: "{{hostname}}", allowManualFallback: true } }]);
    const rIsoYes = await executePlaybook(pIsoYes.id, null, "manual", undefined, undefined, { hostname: "web01" });
    ok(rIsoYes.status === "completed" && rIsoYes.log[0]?.output?.host === "web01",
      "isolate_host with a resolvable host + manual fallback → success, targets the right host");

  } finally {
    // Cleanup — executions FK is NOT cascade, so delete those first; steps cascade
    // from the playbook. Then alerts/offenses/tenant.
    await db.execute(sql`DELETE FROM soar_playbook_executions WHERE tenant_id = ${TID}`);
    for (const id of pbIds) await db.delete(soarPlaybooks).where(eq(soarPlaybooks.id, id));
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${TID}`);
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${TID}`);
    await db.delete(tenants).where(eq(tenants.id, TID));
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error("TEST ERROR", e); process.exit(1); });
