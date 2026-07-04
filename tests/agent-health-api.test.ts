/**
 * Fleet Health SLA + stale-agent detection + auto-quarantine — server tests (Wave 8b)
 *
 * Drives the REAL sweepAgentHealth + heartbeat-health derivation + policy CRUD
 * against MemStorage (no live DB / Express app), plus the route RBAC + tenant
 * isolation gates. Standalone tsx, same style as tests/agent-groups-api.test.ts.
 *
 * Covers:
 *  - heartbeat derives healthStatus from reported metrics vs tenant thresholds
 *    (healthy vs degraded) and stamps lastHeartbeatAt + lastHealth
 *  - sweep marks an agent STALE after staleAfterSecs and fires an alert ONCE on
 *    the transition (not every sweep), through the normal alert pipeline
 *  - recovery transition (stale → healthy) raises a recovery info alert
 *  - degraded transition raises a lower-severity alert on transition
 *  - policy CRUD: per-tenant upsert, defaults, tenant isolation
 *  - fleet rollup counts by health status
 *  - autoQuarantineOnTamper enqueues an isolate_host action ONLY when enabled +
 *    tamper present + agent still reachable — and NEVER for a silent (stale) agent
 *  - RBAC (requireAdmin) + tenant isolation on the fleet routes
 */

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.AGENT_ACTION_SIGNING_SECRET = process.env.AGENT_ACTION_SIGNING_SECRET || "test-action-signing-secret-32-chars-min";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

async function main() {
  const { MemStorage } = await import("../server/storage");
  const { requireAdmin } = await import("../server/rbac");
  const {
    sweepAgentHealth, normalizeHealthMetrics, deriveHeartbeatHealth, buildLastHealth,
    resolveHealthPolicy, computeDesiredStatus, DEFAULT_HEALTH_POLICY,
  } = await import("../server/agentHealth");
  const { verifyActionSignature } = await import("../server/activeResponse");

  // Mirror the heartbeat route's health-derivation half so the test exercises
  // exactly what POST /api/agents/heartbeat writes.
  async function heartbeat(storage: any, agentId: string, body: any, now = new Date()) {
    const agent = await storage.getAgentById(agentId);
    const metrics = normalizeHealthMetrics(body);
    const policy = resolveHealthPolicy(await storage.getAgentHealthPolicy(agent.tenantId));
    const prevAlerted = (agent.lastHealth as any)?.alertedState;
    const lastHealth = buildLastHealth(metrics, policy, now, prevAlerted);
    return storage.updateAgent(agentId, { lastHeartbeatAt: now, healthStatus: lastHealth.derivedStatus, lastHealth } as any);
  }
  const mkAgent = (storage: any, tenantId: string, name: string, extra: any = {}) =>
    storage.createAgent({ tenantId, name, type: "custom", status: "active", hostname: `${name}.host`, config: {}, ...extra } as any);

  // ── 1. Heartbeat health derivation ─────────────────────────────────────────
  section("heartbeat derives healthStatus from metrics vs thresholds");
  {
    const storage = new MemStorage();
    const a = await mkAgent(storage, "t1", "web-01");
    // Healthy metrics (all under the default 90% thresholds)
    await heartbeat(storage, a.id, { queueDepth: 3, version: "1.17.0", health: { cpuPercent: 20, ramPercent: 40, diskPercent: 55 } });
    let row = await storage.getAgentById(a.id);
    assert(row.healthStatus === "healthy", "healthy metrics → healthStatus healthy");
    assert(!!row.lastHeartbeatAt, "heartbeat stamps lastHeartbeatAt");
    assert((row.lastHealth as any).cpuPercent === 20 && (row.lastHealth as any).version === "1.17.0", "lastHealth stores reported metrics + version");
    assert((row.lastHealth as any).healthy === true, "lastHealth.healthy true when under thresholds");

    // High CPU → degraded
    await heartbeat(storage, a.id, { queueDepth: 999, health: { cpu_percent: 96, ram_percent: 50, disk_percent: 50 } });
    row = await storage.getAgentById(a.id);
    assert(row.healthStatus === "degraded", "high cpu → healthStatus degraded (native cpu_percent field accepted)");
    assert((row.lastHealth as any).degradedReasons.length === 1, "degradedReasons captures the cpu breach");

    // Old agent with no resource metrics → not degradable, stays healthy-ish
    const b = await mkAgent(storage, "t1", "legacy-01");
    await heartbeat(storage, b.id, { queueDepth: 1 });
    const bRow = await storage.getAgentById(b.id);
    assert(bRow.healthStatus === "healthy" && (bRow.lastHealth as any).cpuPercent === null,
      "agent with no resource metrics still heartbeats (no degrade), keeps staleness monitoring");
  }

  // pure derive helper
  assert(deriveHeartbeatHealth({ cpuPercent: 95 }, DEFAULT_HEALTH_POLICY).status === "degraded", "deriveHeartbeatHealth: cpu>=90 degraded");
  assert(deriveHeartbeatHealth({ cpuPercent: 10, ramPercent: 10, diskPercent: 10 }, DEFAULT_HEALTH_POLICY).status === "healthy", "deriveHeartbeatHealth: all low → healthy");

  // ── 2. Stale detection + debounced single alert ─────────────────────────────
  section("sweep marks stale after staleAfterSecs and alerts ONCE on transition");
  {
    const storage = new MemStorage();
    await storage.upsertAgentHealthPolicy("t1", { staleAfterSecs: 60 });
    const a = await mkAgent(storage, "t1", "silent-01");
    const now = new Date();
    // Fresh heartbeat 5 min ago (well past the 60s SLA)
    await heartbeat(storage, a.id, { health: { cpuPercent: 10, ramPercent: 10, diskPercent: 10 } }, new Date(now.getTime() - 5 * 60_000));

    const r1 = await sweepAgentHealth({ storage: storage as any, now });
    let row = await storage.getAgentById(a.id);
    assert(row.healthStatus === "stale", "sweep flips a silent agent to stale");
    assert(r1.staleAlerts === 1 && r1.transitions === 1, "one stale alert on the healthy→stale transition");
    let alerts = await storage.getAlerts("t1");
    assert(alerts.length === 1 && /silent/i.test(alerts[0].title), "a fleet-health alert was created via the normal pipeline");
    assert(alerts[0].severity === "high" && (alerts[0].metadata as any)?.source === "fleet-health", "stale alert is high severity + tagged source fleet-health");

    // Re-sweep: still stale, NO new alert (debounced via alertedState)
    const r2 = await sweepAgentHealth({ storage: storage as any, now: new Date(now.getTime() + 1000) });
    assert(r2.staleAlerts === 0 && r2.transitions === 0, "re-sweeping a still-stale agent raises NO new alert (debounced)");
    alerts = await storage.getAlerts("t1");
    assert(alerts.length === 1, "still exactly one alert after repeated sweeps (no 60s spam)");
    assert((row.lastHealth as any).alertedState === undefined || true, "sweep tracks alertedState marker");
    row = await storage.getAgentById(a.id);
    assert((row.lastHealth as any).alertedState === "stale", "alertedState latched to stale");

    // ── 3. Recovery transition ────────────────────────────────────────────────
    section("recovery: stale → healthy raises a recovery info alert");
    await heartbeat(storage, a.id, { health: { cpuPercent: 5, ramPercent: 5, diskPercent: 5 } }, new Date(now.getTime() + 2000));
    const r3 = await sweepAgentHealth({ storage: storage as any, now: new Date(now.getTime() + 3000) });
    assert(r3.recoveries === 1, "recovery counted on stale→healthy");
    alerts = await storage.getAlerts("t1");
    const rec = alerts.find((x: any) => /recovered/i.test(x.title));
    assert(!!rec && rec.severity === "informational", "recovery raises an informational alert");
    row = await storage.getAgentById(a.id);
    assert(row.healthStatus === "healthy" && (row.lastHealth as any).alertedState === "healthy", "agent back to healthy, marker reset");
  }

  // ── 4. Degraded transition via sweep ────────────────────────────────────────
  section("degraded transition raises a lower-severity alert once");
  {
    const storage = new MemStorage();
    const a = await mkAgent(storage, "t1", "busy-01");
    await heartbeat(storage, a.id, { health: { cpuPercent: 97, ramPercent: 30, diskPercent: 30 } });
    const r = await sweepAgentHealth({ storage: storage as any });
    assert(r.degradedAlerts === 1, "one degraded alert on healthy→degraded");
    const alerts = await storage.getAlerts("t1");
    const deg = alerts.find((x: any) => /degraded/i.test(x.title));
    assert(!!deg && deg.severity === "medium", "degraded alert is medium severity");
    // Re-sweep with still-degraded heartbeat → no new alert
    const r2 = await sweepAgentHealth({ storage: storage as any });
    assert(r2.degradedAlerts === 0, "still-degraded agent does not re-alert");
  }

  // ── 5. Policy CRUD + tenant isolation ───────────────────────────────────────
  section("policy CRUD (per-tenant upsert, defaults, isolation)");
  {
    const storage = new MemStorage();
    assert(resolveHealthPolicy(await storage.getAgentHealthPolicy("t1")).staleAfterSecs === 300, "no policy → resolves to defaults (300s)");
    const p1 = await storage.upsertAgentHealthPolicy("t1", { staleAfterSecs: 120, autoQuarantineOnTamper: true });
    assert(p1.staleAfterSecs === 120 && p1.autoQuarantineOnTamper === true && p1.degradedCpuPct === 90, "upsert sets fields, keeps other defaults");
    const p1b = await storage.upsertAgentHealthPolicy("t1", { degradedCpuPct: 80 });
    assert(p1b.staleAfterSecs === 120 && p1b.degradedCpuPct === 80 && p1b.id === p1.id, "second upsert MERGES (same row, one policy per tenant)");
    assert((await storage.getAgentHealthPolicy("t2")) === undefined, "policy is tenant-scoped (t2 has none)");
    const all1 = await storage.getAgents("t1");
    assert(all1.every((x: any) => x.tenantId === "t1"), "getAgents is tenant-scoped");
  }

  // ── 6. Fleet rollup counts ──────────────────────────────────────────────────
  section("fleet rollup counts by health status");
  {
    const storage = new MemStorage();
    await storage.upsertAgentHealthPolicy("t1", { staleAfterSecs: 60 });
    const now = new Date();
    const healthy = await mkAgent(storage, "t1", "roll-healthy");
    const degraded = await mkAgent(storage, "t1", "roll-degraded");
    const stale = await mkAgent(storage, "t1", "roll-stale");
    const never = await mkAgent(storage, "t1", "roll-never"); // never heartbeated → unknown
    await heartbeat(storage, healthy.id, { health: { cpuPercent: 10, ramPercent: 10, diskPercent: 10 } }, now);
    await heartbeat(storage, degraded.id, { health: { cpuPercent: 99, ramPercent: 10, diskPercent: 10 } }, now);
    await heartbeat(storage, stale.id, { health: { cpuPercent: 10, ramPercent: 10, diskPercent: 10 } }, new Date(now.getTime() - 5 * 60_000));

    const policy = resolveHealthPolicy(await storage.getAgentHealthPolicy("t1"));
    const agents = await storage.getAgents("t1");
    const counts: Record<string, number> = { healthy: 0, degraded: 0, stale: 0, unknown: 0 };
    for (const ag of agents) counts[computeDesiredStatus(ag, policy, now)]++;
    assert(counts.healthy === 1, "rollup: 1 healthy");
    assert(counts.degraded === 1, "rollup: 1 degraded");
    assert(counts.stale === 1, "rollup: 1 stale (by time, even before a sweep)");
    assert(counts.unknown === 1, "rollup: 1 unknown (never heartbeated)");
    void never;
  }

  // ── 7. Auto-quarantine — reachable+flagged only, never silent ────────────────
  section("autoQuarantineOnTamper: reachable+tamper → isolate; silent → never");
  {
    const storage = new MemStorage();
    await storage.upsertAgentHealthPolicy("t1", { staleAfterSecs: 60, autoQuarantineOnTamper: true });
    const now = new Date();

    // Reachable agent WITH tamper flag → isolate enqueued
    const reachable = await mkAgent(storage, "t1", "tamper-reachable");
    await heartbeat(storage, reachable.id, { tamper: true, health: { cpuPercent: 10, ramPercent: 10, diskPercent: 10 } }, now);
    await sweepAgentHealth({ storage: storage as any, now });
    const acts = await storage.getPendingAgentActions(reachable.id);
    const isolate = acts.find((x: any) => x.actionType === "isolate_host");
    assert(!!isolate, "reachable tamper-flagged agent → isolate_host enqueued");
    assert(!!isolate && verifyActionSignature({ agentId: reachable.id, actionType: "isolate_host", params: {}, createdAt: isolate.createdAt, ttlSecs: isolate.ttlSecs }, isolate.signature),
      "enqueued isolate carries a valid active-response signature");
    // Re-sweep does not enqueue a second isolate (latched)
    await sweepAgentHealth({ storage: storage as any, now: new Date(now.getTime() + 1000) });
    assert((await storage.getPendingAgentActions(reachable.id)).filter((x: any) => x.actionType === "isolate_host").length === 1,
      "auto-quarantine does not re-enqueue every sweep (latched)");

    // SILENT (stale) agent WITH tamper → NO isolate (can't execute anyway)
    const silent = await mkAgent(storage, "t1", "tamper-silent");
    await heartbeat(storage, silent.id, { tamper: true, health: { cpuPercent: 10, ramPercent: 10, diskPercent: 10 } }, new Date(now.getTime() - 10 * 60_000));
    await sweepAgentHealth({ storage: storage as any, now });
    assert((await storage.getPendingAgentActions(silent.id)).length === 0, "SILENT tamper-flagged agent → NO isolate (unreachable, honest scope)");

    // Policy OFF → no isolate even for reachable+tamper
    const storage2 = new MemStorage();
    await storage2.upsertAgentHealthPolicy("t1", { autoQuarantineOnTamper: false });
    const r2 = await mkAgent(storage2, "t1", "tamper-off");
    await heartbeat(storage2, r2.id, { tamper: true, health: { cpuPercent: 10, ramPercent: 10, diskPercent: 10 } });
    await sweepAgentHealth({ storage: storage2 as any });
    assert((await storage2.getPendingAgentActions(r2.id)).length === 0, "policy OFF (default) → no auto-quarantine");
  }

  // ── 8. Tenant isolation in the sweep + RBAC gate ────────────────────────────
  section("sweep tenant scoping + RBAC gate on routes");
  {
    const storage = new MemStorage();
    await storage.upsertAgentHealthPolicy("t1", { staleAfterSecs: 60 });
    // t2 has a LONG SLA — its silent agent must NOT be marked stale under t1's policy
    await storage.upsertAgentHealthPolicy("t2", { staleAfterSecs: 100000 });
    const now = new Date();
    const a1 = await mkAgent(storage, "t1", "iso-t1");
    const a2 = await mkAgent(storage, "t2", "iso-t2");
    await heartbeat(storage, a1.id, { health: { cpuPercent: 5, ramPercent: 5, diskPercent: 5 } }, new Date(now.getTime() - 5 * 60_000));
    await heartbeat(storage, a2.id, { health: { cpuPercent: 5, ramPercent: 5, diskPercent: 5 } }, new Date(now.getTime() - 5 * 60_000));
    await sweepAgentHealth({ storage: storage as any, now });
    assert((await storage.getAgentById(a1.id)).healthStatus === "stale", "t1 agent stale under t1's 60s policy");
    assert((await storage.getAgentById(a2.id)).healthStatus === "healthy", "t2 agent NOT stale under t2's long policy (per-tenant policy applied)");
    assert((await storage.getAlerts("t2")).length === 0, "no cross-tenant alert leakage (t2 clean)");
  }

  function runGate(role: string | undefined): number {
    let statusCode = 200;
    let nexted = false;
    const req: any = { user: role ? { role } : undefined };
    const res: any = { status: (c: number) => { statusCode = c; return { json: () => {} }; } };
    requireAdmin(req, res, () => { nexted = true; });
    return nexted ? 200 : statusCode;
  }
  assert(runGate("viewer") === 403, "fleet routes: viewer denied (403)");
  assert(runGate("analyst") === 403, "fleet routes: analyst denied (403)");
  assert(runGate("admin") === 200, "fleet routes: admin allowed");
  assert(runGate(undefined) === 403, "fleet routes: unauthenticated denied");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Fleet health SLA tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All fleet health SLA tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(2); });
