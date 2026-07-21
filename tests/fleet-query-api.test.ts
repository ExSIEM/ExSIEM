/**
 * Fleet-wide live query broadcast — server-side tests
 *
 * Covers the broadcast half of live query without a live DB or full Express app,
 * mirroring tests/live-query-api.test.ts. A broadcast is NOT a new agent
 * protocol: it creates ONE batch row plus N individually-signed per-agent
 * agentQueries that flow through the SAME machine pull/result path the single
 * live query already exercises. So these tests verify:
 *   - allowlist validation is shared with the single query (validateQuery)
 *   - target resolution per mode (all / group / agents) within the tenant
 *   - one SIGNED child query per target, each carrying queryBatchId
 *   - the fan-out cap is enforced and cross-tenant agentIds are rejected
 *   - RBAC (admin-only) via requireAdmin
 *   - batch rollup status derives correctly from child statuses
 *   - the batch aggregation reads back its children
 *
 * The target-resolution + fan-out block below mirrors the route in
 * server/routes.ts (POST /api/agents/queries/broadcast) exactly; it reuses the
 * REAL validateQuery / computeQuerySignature / computeBatchRollupStatus and the
 * REAL MemStorage so the moving parts are the production ones.
 */

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const MAX_BROADCAST_TARGETS = 1000;

async function main() {
  const { validateQuery, computeQuerySignature, verifyQuerySignature } = await import("../server/liveQuery");
  const { MemStorage, computeBatchRollupStatus } = await import("../server/storage");
  const { requireAdmin } = await import("../server/rbac");

  // Faithful reimplementation of the route's target resolution + fan-out. Returns
  // an HTTP-style { code } on rejection or { batchId, totalTargets } on success.
  async function broadcast(storage: any, tenantId: string, body: any): Promise<{ code: number; batchId?: string; totalTargets?: number; message?: string }> {
    const { queryType, params, target, ttlSecs } = body ?? {};
    const validated = validateQuery(queryType, params);
    if (!validated.ok) return { code: 400, message: validated.error };
    // Mirror the route's audit-reason gate. These fan-out/targeting tests don't
    // exercise the reason itself, so default a valid one when the case omits it.
    const reason = typeof body?.reason === "string" ? body.reason : "audit test reason";
    if (reason.trim().length < 3) return { code: 400, message: "A reason (min 3 chars) is required for audit." };
    const mode = target?.mode;
    if (mode !== "all" && mode !== "group" && mode !== "agents") return { code: 400, message: "bad mode" };
    const ttl = Number.isInteger(ttlSecs) ? Math.min(Math.max(ttlSecs, 30), 3600) : 300;

    const tenantAgents = await storage.getAgents(tenantId);
    const activeAgents = tenantAgents.filter((a: any) => a.status === "active");
    let targets: any[] = [];
    const targetSpec: any = { mode };

    if (mode === "all") {
      targets = activeAgents;
    } else if (mode === "group") {
      const groupId = typeof target.groupId === "string" ? target.groupId : "";
      if (!groupId) return { code: 400, message: "groupId required" };
      const group = await storage.getAgentGroupById(groupId);
      if (!group || group.tenantId !== tenantId) return { code: 404, message: "group not found" };
      targetSpec.groupId = groupId;
      targets = activeAgents.filter((a: any) => a.groupId === groupId);
    } else {
      const agentIds: string[] = Array.isArray(target.agentIds) ? target.agentIds.filter((x: any) => typeof x === "string") : [];
      if (agentIds.length === 0) return { code: 400, message: "agentIds required" };
      targetSpec.agentIds = agentIds;
      const byId = new Map(tenantAgents.map((a: any) => [a.id, a]));
      for (const id of agentIds) {
        const a = byId.get(id);
        if (!a) return { code: 404, message: `agent ${id} not in tenant` };
        if ((a as any).status === "active") targets.push(a);
      }
      const seen = new Set<string>();
      targets = targets.filter((a: any) => (seen.has(a.id) ? false : (seen.add(a.id), true)));
    }

    if (targets.length === 0) return { code: 400, message: "no targets" };
    if (targets.length > MAX_BROADCAST_TARGETS) return { code: 400, message: "cap exceeded" };

    const createdAt = new Date();
    const batch = await storage.createAgentQueryBatch({
      tenantId, queryType: validated.queryType, params: validated.params,
      targetSpec, requestedBy: "user-1", totalTargets: targets.length, status: "pending",
    });
    for (const agent of targets) {
      const signature = computeQuerySignature({ agentId: agent.id, queryType: validated.queryType!, params: validated.params!, createdAt, ttlSecs: ttl });
      await storage.createAgentQuery({
        tenantId, agentId: agent.id, queryBatchId: batch.id,
        queryType: validated.queryType, params: validated.params,
        status: "pending", requestedBy: "user-1", ttlSecs: ttl, signature, createdAt,
      });
    }
    return { code: 201, batchId: batch.id, totalTargets: targets.length };
  }

  // ── Fixture: two tenants, agents, a group ─────────────────────────────────
  const storage = new MemStorage();
  async function mkAgent(id: string, tenantId: string, status = "active", groupId: string | null = null) {
    (storage as any).agents = (storage as any).agents || new Map();
    (storage as any).agents.set(id, { id, name: `agent-${id}`, hostname: `host-${id}`, tenantId, status, groupId, apiKeyHash: "x" });
  }
  await mkAgent("a1", "t1", "active", "g1");
  await mkAgent("a2", "t1", "active", "g1");
  await mkAgent("a3", "t1", "active", null);
  await mkAgent("a4", "t1", "inactive", null);  // not active — excluded from 'all'
  await mkAgent("b1", "t2", "active", null);     // different tenant
  (storage as any).agentGroups.set("g1", { id: "g1", name: "G1", tenantId: "t1" });
  (storage as any).agentGroups.set("g2", { id: "g2", name: "G2", tenantId: "t2" });

  // ── Allowlist validation is shared with the single query ──────────────────
  section("Allowlist validation");
  let r = await broadcast(storage, "t1", { queryType: "shell_exec", params: {}, target: { mode: "all" } });
  assert(r.code === 400, "unknown queryType rejected (allowlist)");
  r = await broadcast(storage, "t1", { queryType: "file", params: {}, target: { mode: "all" } });
  assert(r.code === 400, "file without a path rejected");
  r = await broadcast(storage, "t1", { queryType: "find_file", params: { dir: "etc", namePattern: "*.conf" }, target: { mode: "all" } });
  assert(r.code === 400, "find_file relative dir rejected");

  // ── Target resolution: mode 'all' ────────────────────────────────────────
  section("Target resolution — all");
  r = await broadcast(storage, "t1", { queryType: "processes", params: {}, target: { mode: "all" } });
  assert(r.code === 201 && r.totalTargets === 3, "mode 'all' targets the 3 ACTIVE tenant agents (inactive excluded)");
  const allBatchId = r.batchId!;
  const allChildren = await storage.getAgentQueries("t1", { queryBatchId: allBatchId });
  assert(allChildren.length === 3, "3 child queries created for the batch");
  assert(allChildren.every((c: any) => c.queryBatchId === allBatchId), "every child carries queryBatchId");
  assert(allChildren.every((c: any) => c.status === "pending"), "children start pending");
  assert(allChildren.every((c: any) => ["a1", "a2", "a3"].includes(c.agentId)), "children target only t1 active agents");
  assert(!allChildren.some((c: any) => c.agentId === "b1"), "no cross-tenant agent (b1) targeted");

  // ── Each child is individually signed for ITS agent ──────────────────────
  section("Per-agent signing");
  const c1 = allChildren.find((c: any) => c.agentId === "a1")!;
  assert(typeof c1.signature === "string" && c1.signature.length === 64, "child has a 64-hex HMAC signature");
  assert(verifyQuerySignature({ agentId: c1.agentId, queryType: c1.queryType, params: c1.params as any, createdAt: c1.createdAt as any, ttlSecs: c1.ttlSecs }, c1.signature), "signature verifies for its own agent");
  assert(!verifyQuerySignature({ agentId: "a2", queryType: c1.queryType, params: c1.params as any, createdAt: c1.createdAt as any, ttlSecs: c1.ttlSecs }, c1.signature), "signature does NOT verify for a different agent");

  // ── Target resolution: mode 'group' ──────────────────────────────────────
  section("Target resolution — group");
  r = await broadcast(storage, "t1", { queryType: "processes", params: {}, target: { mode: "group", groupId: "g1" } });
  assert(r.code === 201 && r.totalTargets === 2, "mode 'group' targets the 2 members of g1");
  r = await broadcast(storage, "t1", { queryType: "processes", params: {}, target: { mode: "group", groupId: "g2" } });
  assert(r.code === 404, "cross-tenant group (g2 in t2) rejected");
  r = await broadcast(storage, "t1", { queryType: "processes", params: {}, target: { mode: "group", groupId: "nope" } });
  assert(r.code === 404, "unknown group rejected");

  // ── Target resolution: mode 'agents' + cross-tenant reject ───────────────
  section("Target resolution — agents");
  r = await broadcast(storage, "t1", { queryType: "processes", params: {}, target: { mode: "agents", agentIds: ["a1", "a3"] } });
  assert(r.code === 201 && r.totalTargets === 2, "mode 'agents' targets the given ids");
  r = await broadcast(storage, "t1", { queryType: "processes", params: {}, target: { mode: "agents", agentIds: ["a1", "a1"] } });
  assert(r.code === 201 && r.totalTargets === 1, "duplicate ids de-duped");
  r = await broadcast(storage, "t1", { queryType: "processes", params: {}, target: { mode: "agents", agentIds: ["a1", "b1"] } });
  assert(r.code === 404, "cross-tenant agentId (b1) rejected");
  r = await broadcast(storage, "t1", { queryType: "processes", params: {}, target: { mode: "agents", agentIds: [] } });
  assert(r.code === 400, "empty agentIds rejected");

  // ── Fan-out cap ──────────────────────────────────────────────────────────
  section("Fan-out cap");
  const big = new MemStorage();
  (big as any).agents = new Map();
  for (let i = 0; i < MAX_BROADCAST_TARGETS + 5; i++) {
    (big as any).agents.set(`x${i}`, { id: `x${i}`, name: `x${i}`, tenantId: "t1", status: "active", groupId: null, apiKeyHash: "x" });
  }
  r = await broadcast(big, "t1", { queryType: "processes", params: {}, target: { mode: "all" } });
  assert(r.code === 400 && /cap/.test(r.message || ""), `fan-out over ${MAX_BROADCAST_TARGETS} rejected`);

  // ── RBAC gate ────────────────────────────────────────────────────────────
  section("RBAC gate (requireAdmin)");
  function runGate(role: string | undefined): number {
    let statusCode = 200; let nexted = false;
    const req: any = { user: role ? { role } : undefined };
    const res: any = { status: (c: number) => { statusCode = c; return { json: () => {} }; } };
    requireAdmin(req, res, () => { nexted = true; });
    return nexted ? 200 : statusCode;
  }
  assert(runGate("analyst") === 403, "analyst is denied (403)");
  assert(runGate("content_developer") === 403, "content_developer is denied (403)");
  assert(runGate("admin") === 200, "admin is allowed");
  assert(runGate(undefined) === 403, "unauthenticated is denied");

  // ── Batch rollup status ──────────────────────────────────────────────────
  section("Batch rollup status");
  assert(computeBatchRollupStatus([]) === "pending", "no children -> pending");
  assert(computeBatchRollupStatus(["pending", "sent"]) === "in_progress", "any in-flight -> in_progress");
  assert(computeBatchRollupStatus(["completed", "pending"]) === "in_progress", "some done + some pending -> in_progress");
  assert(computeBatchRollupStatus(["completed", "completed"]) === "completed", "all completed -> completed");
  assert(computeBatchRollupStatus(["completed", "expired"]) === "partial", "some completed + some expired -> partial");
  assert(computeBatchRollupStatus(["completed", "failed"]) === "partial", "some completed + some failed -> partial");
  assert(computeBatchRollupStatus(["expired", "expired"]) === "expired", "all expired, none answered -> expired");

  // ── Aggregation reads back children + reflects answers ───────────────────
  section("Batch aggregation");
  const aggStorage = new MemStorage();
  (aggStorage as any).agents = new Map();
  (aggStorage as any).agents.set("m1", { id: "m1", name: "m1", hostname: "hm1", tenantId: "t1", status: "active", groupId: null, apiKeyHash: "x" });
  (aggStorage as any).agents.set("m2", { id: "m2", name: "m2", hostname: "hm2", tenantId: "t1", status: "active", groupId: null, apiKeyHash: "x" });
  const rr = await broadcast(aggStorage, "t1", { queryType: "processes", params: {}, target: { mode: "all" } });
  const batchId = rr.batchId!;
  let kids = await aggStorage.getAgentQueries("t1", { queryBatchId: batchId });
  assert(computeBatchRollupStatus(kids.map((k: any) => k.status)) === "in_progress", "fresh batch rolls up in_progress");

  // Simulate one agent answering (as the real machine result callback would).
  const answered = kids[0];
  await aggStorage.updateAgentQueryStatus(answered.id, "completed", { rows: [{ pid: 1, name: "init" }], truncated: false }, 1);
  kids = await aggStorage.getAgentQueries("t1", { queryBatchId: batchId });
  assert(computeBatchRollupStatus(kids.map((k: any) => k.status)) === "in_progress", "one answered, one pending -> still in_progress");
  const doneKid = kids.find((k: any) => k.id === answered.id)!;
  assert(doneKid.status === "completed" && doneKid.rowCount === 1 && (doneKid.result as any).rows.length === 1, "answered child records rows + rowCount");

  // Both answered -> completed rollup.
  const other = kids.find((k: any) => k.id !== answered.id)!;
  await aggStorage.updateAgentQueryStatus(other.id, "completed", { rows: [], truncated: false }, 0);
  kids = await aggStorage.getAgentQueries("t1", { queryBatchId: batchId });
  assert(computeBatchRollupStatus(kids.map((k: any) => k.status)) === "completed", "all answered -> completed");
  const matched = kids.filter((k: any) => (k.rowCount ?? 0) > 0).length;
  assert(matched === 1, "aggregation identifies 1 matching host");

  // Batch history listing.
  const listed = await aggStorage.getAgentQueryBatches("t1", {});
  assert(listed.length === 1 && listed[0].id === batchId, "getAgentQueryBatches lists the tenant's batch");
  assert((await aggStorage.getAgentQueryBatchById(batchId))!.totalTargets === 2, "getAgentQueryBatchById returns the batch with totalTargets");
  assert((await aggStorage.getAgentQueryBatches("t2", {})).length === 0, "batches are tenant-isolated");

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  Fleet Query API tests: ${passed} passed, ${failed} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ All fleet-query API tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(2); });
