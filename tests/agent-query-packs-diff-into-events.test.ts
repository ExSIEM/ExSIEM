/** ExSIEM — release regression test. */
/**
 * Agent query packs: a live query fanned out to the fleet on an interval, each
 * agent's answer snapshotted by row identity, and the DIFFERENCE between answers
 * written into the event stream — a process that was not there last time, a
 * listening port that appeared, a user that vanished — so detection, search
 * and SOAR see endpoint state changes as events (server/agentQueryPacks.ts).
 *
 * Pins (live database):
 *   1. validatePackInput: name, queryType, params, targetSpec, interval floor,
 *      severity — the same rules the create and patch routes apply;
 *   2. isPackDue: disabled never; never run → due; ran inside its interval → not;
 *      interval elapsed → due;
 *   3. rowIdentity/diffAnswer: volatile fields (pid, cpu, mem, uptime…) do not
 *      make a row new; a genuinely new row is added; a vanished row is removed;
 *   4. runAgentQueryPack fans out one signed agent_queries row per ACTIVE agent
 *      in the target, the batch is stamped with the pack id, the audit activity
 *      carries the reason, and the pack's schedule moves;
 *   5. an agent's first answer is its baseline (snapshot, no events); the next
 *      answer's additions and removals become security_logs events (category
 *      agent_query_pack, the pack's severity as level, rawPayload.queryPack with
 *      the row); an answer that differs only in volatile fields emits nothing;
 *   6. runDueAgentQueryPacks runs a due pack once and not again until its interval.
 *
 * Shown to fail: drop "pid" from VOLATILE_FIELDS — pin 3 goes red (a pid bump
 * is a "new process") and pin 5's unchanged-answer check emits phantom events.
 *
 * Needs DATABASE_URL (the repo runner provides a private clone).
 */
import { randomUUID } from "node:crypto";
import { and, eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.INGEST_QUEUE_MODE = "off";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}

if (!requireLiveDb("agent query packs")) {
  console.log("agent-query-packs-diff-into-events: NOT VERIFIED (no database)");
  process.exit(1);
}

const { db, pool } = await import("../server/db");
const { tenants, agents, agentQueries, agentQueryBatches, agentQueryPacks, agentQueryPackSnapshots } = await import("../shared/schema");
const packs = await import("../server/agentQueryPacks");
const { batchLogWriter } = await import("../server/batchLogWriter");
const routes = await import("../server/routes");
packs.setAgentQueryPackIngest((logs, tenantId, batchId, ingestSource, sourceAgentId) => routes.processIngestedLogs(logs, tenantId, batchId, ingestSource, sourceAgentId)); // as routes.ts does at load

const TENANT = "query-pack-test";
const RUN = randomUUID().slice(0, 8);
async function cleanup(): Promise<void> {
  await pool.query(`DELETE FROM agent_query_pack_snapshots WHERE pack_id IN (SELECT id FROM agent_query_packs WHERE tenant_id = $1)`, [TENANT]);
  await db.delete(agentQueryPacks).where(eq(agentQueryPacks.tenantId, TENANT));
  await db.delete(agentQueries).where(eq(agentQueries.tenantId, TENANT));
  await db.delete(agentQueryBatches).where(eq(agentQueryBatches.tenantId, TENANT));
  await pool.query(`DELETE FROM agent_activity WHERE agent_id IN (SELECT id FROM agents WHERE tenant_id = $1)`, [TENANT]);
  await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]);
  await db.delete(agents).where(eq(agents.tenantId, TENANT));
  await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
}
await db.insert(tenants).values({ id: TENANT, name: "query pack test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await cleanup().catch(() => undefined);
await db.insert(tenants).values({ id: TENANT, name: "query pack test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
const [a1, a2] = await db.insert(agents).values([
  { tenantId: TENANT, name: `pack-agent-1-${RUN}`, hostname: "pack-host-1", type: "endpoint", apiKeyHash: "x", status: "active", lastSeen: new Date(), config: { enableLiveQuery: true } },
  { tenantId: TENANT, name: `pack-agent-2-${RUN}`, hostname: "pack-host-2", type: "endpoint", apiKeyHash: "x", status: "active", lastSeen: new Date(), config: { enableLiveQuery: true } },
  { tenantId: TENANT, name: `pack-agent-off-${RUN}`, hostname: "pack-host-off", type: "endpoint", apiKeyHash: "x", status: "inactive", lastSeen: null, config: {} },
] as any).returning({ id: agents.id });

console.log("\n── 1. validatePackInput applies the shape rules ──");
{
  const good = packs.validatePackInput({ name: "Listening ports", queryType: "listening_ports", params: {}, targetSpec: { mode: "all" }, intervalSecs: 900, severity: "medium" });
  ok(good.ok && (good as any).value.intervalSecs === 900 && (good as any).value.queryType === "listening_ports", "a well-formed pack validates");
  ok(!packs.validatePackInput({ name: "x", queryType: "processes", targetSpec: { mode: "all" } }).ok, "a one-character name is refused");
  ok(!packs.validatePackInput({ name: "Bad type", queryType: "shell", targetSpec: { mode: "all" } }).ok, "an unknown queryType is refused");
  ok(!packs.validatePackInput({ name: "No params", queryType: "installed_package", params: {}, targetSpec: { mode: "all" } }).ok, "a parameterised type without its params is refused (same validator as the live query)");
  ok(!packs.validatePackInput({ name: "Bad target", queryType: "processes", targetSpec: { mode: "group" } }).ok, "targetSpec.mode group without groupId is refused");
  ok(!packs.validatePackInput({ name: "Too often", queryType: "processes", targetSpec: { mode: "all" }, intervalSecs: 5 }).ok, `an interval under ${packs.PACK_MIN_INTERVAL_SECS} s is refused`);
  ok(!packs.validatePackInput({ name: "Sev", queryType: "processes", targetSpec: { mode: "all" }, severity: "urgent" }).ok, "an unknown severity is refused");
  const partial = packs.validatePackInput({ enabled: false }, true);
  ok(partial.ok && Object.keys((partial as any).value).join() === "enabled", "a partial (PATCH) body validates only what it carries");
}

console.log("\n── 2. isPackDue ──");
{
  const now = Date.now();
  ok(packs.isPackDue({ enabled: false, lastRunAt: null, intervalSecs: 60 } as any, now) === false, "a disabled pack is never due");
  ok(packs.isPackDue({ enabled: true, lastRunAt: null, intervalSecs: 60 } as any, now) === true, "a pack that never ran is due");
  ok(packs.isPackDue({ enabled: true, lastRunAt: new Date(now - 30_000), intervalSecs: 60 } as any, now) === false, "a pack that ran 30 s ago on a 60 s interval is not due");
  ok(packs.isPackDue({ enabled: true, lastRunAt: new Date(now - 61_000), intervalSecs: 60 } as any, now) === true, "…and is due once the interval has elapsed");
}

console.log("\n── 3. row identity ignores volatile fields; the diff is additions and removals ──");
{
  const before = [{ name: "sshd", pid: 100, user: "root", cpu: 0.1, mem: 1.2 }, { name: "nginx", pid: 200, user: "www-data", cpu: 1.5, mem: 3.0 }];
  const after = [{ name: "sshd", pid: 101, user: "root", cpu: 7.9, mem: 1.3 }, { name: "ncat", pid: 300, user: "root", cpu: 0.0, mem: 0.1 }];
  ok(packs.rowIdentity(before[0]) === packs.rowIdentity(after[0]), "sshd with a new pid, cpu and mem is the same row");
  const first = packs.diffAnswer(before, []);
  ok(first.added.length === 2 && first.removed.length === 0 && first.keys.length === 2, "against no snapshot every row is an addition (the baseline)");
  const d = packs.diffAnswer(after, first.keys);
  ok(d.added.length === 1 && (d.added[0] as any).name === "ncat", `one addition: ${(d.added[0] as any)?.name}`);
  ok(d.removed.length === 1 && (d.removed[0] as any).name === "nginx", `one removal: ${(d.removed[0] as any)?.name}`);
}

console.log("\n── 4. a run fans out one signed query per active target, stamped with the pack ──");
const [pack] = await db.insert(agentQueryPacks).values({
  tenantId: TENANT, name: `Pack ${RUN}`, enabled: true, queryType: "processes", params: {}, targetSpec: { mode: "all" },
  intervalSecs: 60, emitEvents: true, emitRemoved: true, severity: "high",
} as any).returning();
const run1 = await packs.runAgentQueryPack(pack, "manual", null);
const batch1 = run1.ok ? (run1 as any).batchId : "";
{
  const r = run1;
  ok(r.ok === true && (r as any).totalTargets === 2, `the run reached the 2 active agents, not the inactive one (${r.ok ? (r as any).totalTargets : (r as any).message})`);
  const [b] = await db.select().from(agentQueryBatches).where(eq(agentQueryBatches.id, batch1));
  ok((b?.targetSpec as any)?.packId === pack.id, "the batch's targetSpec carries the pack id (how an answer finds its pack)");
  const qs = await db.select().from(agentQueries).where(and(eq(agentQueries.tenantId, TENANT), eq(agentQueries.queryBatchId, batch1)));
  ok(qs.length === 2 && qs.every((q) => q.status === "pending" && typeof (q as any).signature === "string" && (q as any).signature.length > 20), "one pending, signed agent_queries row per target");
  const act = await pool.query(`SELECT metadata FROM agent_activity WHERE agent_id = ANY($1) AND metadata->>'packId' = $2 LIMIT 1`, [[a1.id, a2.id], pack.id]);
  ok(String(act.rows[0]?.metadata?.reason ?? "").includes(`query pack "Pack ${RUN}" (manual)`) && act.rows[0]?.metadata?.packId === pack.id, "the audit activity records the reason and the pack");
  const [p2] = await db.select().from(agentQueryPacks).where(eq(agentQueryPacks.id, pack.id));
  ok(p2.lastRunAt !== null && p2.lastBatchId === batch1 && p2.lastError === null, "the pack's schedule moved (lastRunAt, lastBatchId set, no error)");
}

const complete = async (batchId: string, agentId: string, rows: Record<string, unknown>[]) => {
  const [q] = await db.select().from(agentQueries).where(and(eq(agentQueries.queryBatchId, batchId), eq(agentQueries.agentId, agentId)));
  const [done] = await db.update(agentQueries).set({ status: "completed", result: { rows }, rowCount: rows.length, completedAt: new Date() } as any).where(eq(agentQueries.id, q.id)).returning();
  await packs.onAgentQueryCompleted(done);
  await batchLogWriter.flushAll();
};
const events = async () => (await pool.query(`SELECT level, message, raw_payload FROM security_logs WHERE tenant_id = $1 AND category = 'agent_query_pack' ORDER BY timestamp, message`, [TENANT])).rows;

console.log("\n── 5. first answer is the baseline; later differences become events ──");
{
  await complete(batch1, a1.id, [{ name: "sshd", pid: 100, user: "root", cpu: 0.1 }, { name: "nginx", pid: 200, user: "www-data", cpu: 1.5 }]);
  const [snap] = await db.select().from(agentQueryPackSnapshots).where(and(eq(agentQueryPackSnapshots.packId, pack.id), eq(agentQueryPackSnapshots.agentId, a1.id)));
  ok(snap && snap.rowCount === 2 && Array.isArray(snap.rowKeys) && (snap.rowKeys as string[]).length === 2 && snap.batchId === batch1, "the first answer is snapshotted (2 row keys)");
  ok((await events()).length === 0, "…and emits no events: it is the baseline");

  const r2 = await packs.runAgentQueryPack(pack, "schedule");
  const batch2 = r2.ok ? (r2 as any).batchId : "";
  await complete(batch2, a1.id, [{ name: "sshd", pid: 101, user: "root", cpu: 6.2 }, { name: "ncat", pid: 300, user: "root", cpu: 0.0 }]);
  const ev = await events();
  ok(ev.length === 2, `the second answer's one addition and one removal became ${ev.length} events`);
  const added = ev.find((e) => e.raw_payload?.queryPack?.change === "added"), removed = ev.find((e) => e.raw_payload?.queryPack?.change === "removed");
  ok(!!added && /new processes on pack-host-1: .*name=ncat/.test(added.message) && added.level === "error", `addition: "${added?.message?.slice(0, 90)}" at level ${added?.level} (severity high)`);
  ok(!!removed && /gone processes on pack-host-1: .*name=nginx/.test(removed.message), `removal: "${removed?.message?.slice(0, 90)}"`);
  ok(added?.raw_payload?.queryPack?.id === pack.id && added?.raw_payload?.queryPack?.row?.name === "ncat" && added?.raw_payload?.queryPack?.agentId === a1.id, "rawPayload.queryPack carries the pack, the agent and the row");
  const [snap2] = await db.select().from(agentQueryPackSnapshots).where(and(eq(agentQueryPackSnapshots.packId, pack.id), eq(agentQueryPackSnapshots.agentId, a1.id)));
  ok(snap2.batchId === batch2 && snap2.rowCount === 2, "the snapshot now reflects the second answer");

  const r3 = await packs.runAgentQueryPack(pack, "schedule");
  await complete(r3.ok ? (r3 as any).batchId : "", a1.id, [{ name: "sshd", pid: 102, user: "root", cpu: 0.4 }, { name: "ncat", pid: 300, user: "root", cpu: 9.1 }]);
  ok((await events()).length === 2, "a third answer differing only in pid and cpu emits nothing");
  await complete(r3.ok ? (r3 as any).batchId : "", a2.id, [{ name: "sshd", pid: 7, user: "root" }]);
  ok((await events()).length === 2, "the other agent's first answer is its own baseline, no events");
}

console.log("\n── 6. the scheduler runs a due pack once ──");
{
  await db.update(agentQueryPacks).set({ lastRunAt: null } as any).where(eq(agentQueryPacks.id, pack.id));
  const before = (await db.select().from(agentQueryBatches).where(eq(agentQueryBatches.tenantId, TENANT))).length;
  const ran = await packs.runDueAgentQueryPacks(Date.now());
  const after = (await db.select().from(agentQueryBatches).where(eq(agentQueryBatches.tenantId, TENANT))).length;
  ok(ran >= 1 && after === before + 1, `a due pack ran (${ran} ran, batches ${before} → ${after})`);
  const again = await packs.runDueAgentQueryPacks(Date.now());
  ok(again === 0 && (await db.select().from(agentQueryBatches).where(eq(agentQueryBatches.tenantId, TENANT))).length === after, "…and not again inside its interval");
  const s = packs.getAgentQueryPackStats();
  ok(s.packsRun >= 4 && s.baselined >= 2 && s.answersDiffed >= 2 && s.eventsEmitted >= 2, `stats: ${JSON.stringify({ packsRun: s.packsRun, baselined: s.baselined, answersDiffed: s.answersDiffed, eventsEmitted: s.eventsEmitted })}`);
}

await cleanup();
console.log(`\n${failed ? "❌" : "✅"} agent-query-packs-diff-into-events: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
