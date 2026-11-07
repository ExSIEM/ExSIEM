/**
 * Agent query packs — recurring live queries, diffed into security events.
 *
 * WHAT A PACK IS. An osquery-style schedule: "every 15 minutes, ask every agent
 * in the Servers group for its listening ports". The server fans the query out
 * on the interval through exactly the signed per-agent agent_queries rows a
 * manual broadcast creates (fanOutAgentQuery below is that broadcast, moved out
 * of the route so both callers share it); the agent polls, answers and never
 * knows a pack from an analyst's query. Nothing changes in the runtime.
 *
 * WHAT MAKES IT DETECTION, NOT INVENTORY. The server keeps one snapshot per
 * (pack, agent): the identity keys of the rows in the last answer. When the
 * next answer arrives, the DIFFERENCE is what matters — a port that was not
 * listening before, a local user that did not exist, a package that appeared,
 * a kernel module that loaded, a service that stopped — and each change becomes
 * a security event through the same gate → writer path every collector uses,
 * with category `agent_query_pack`, so correlation rules, searches and
 * dashboards see it like any other event. The first answer from an agent is
 * its baseline and emits nothing; a second run reports changes only.
 *
 * Row identity is the row minus the fields that change on every answer (pid,
 * CPU, memory, uptime, timestamps): a process is "the same process" when its
 * name, path and user match, even across restarts.
 *
 * The scheduler is leader-only in a cluster (isClusterLeader); the result hook
 * runs on whichever node the agent reported to.
 *
 * #StumpIndustriesLLC;)
 */
import { and, eq } from "drizzle-orm";
import { db } from "./db";
import { storage } from "./storage";
import { AGENT_QUERY_TYPES, agentQueries, agentQueryPacks, agentQueryPackSnapshots, type AgentQuery, type AgentQueryPack } from "@shared/schema";
import { computeQuerySignature, validateQuery } from "./liveQuery";
import { isClusterLeader } from "./leaderElection";
import { createChildLogger } from "./logger";

// No import of routes.ts here, static or dynamic. This module is imported
// dynamically (index.ts's engine stop list, the SOAR agent_query step), and a
// dynamically imported module that sits in a static cycle with routes.ts makes
// esbuild wrap routes.ts — and everything under it — in lazy async
// initializers, under which the pre-existing mitreCoverageRoutes ↔
// detectionCoverage ↔ mitreTechniqueIds cycle deadlocks at boot (exit 13,
// "unsettled top-level await", before the first log line). routes.ts hands
// processIngestedLogs over at load instead (setAgentQueryPackIngest).
// tests/routes-is-never-imported-dynamically.test.ts pins the bundle shape.
type PackIngestFn = (logs: any[], tenantId: string, batchId: string, ingestSource: string, sourceAgentId?: string) => Promise<{ accepted: number }>;
let _ingest: PackIngestFn | null = null;
/** routes.ts calls this at load with processIngestedLogs; nothing else should. */
export function setAgentQueryPackIngest(fn: PackIngestFn): void { _ingest = fn; }

const qlog = createChildLogger("agent-query-packs");

export const MAX_FAN_OUT_TARGETS = 1000;
export const PACK_MIN_INTERVAL_SECS = 60;
export const PACK_DEFAULT_INTERVAL_SECS = 900;
export const PACK_SCHEDULER_TICK_MS = Math.max(5_000, parseInt(process.env.AGENT_QUERY_PACK_TICK_MS ?? "30000", 10) || 30_000);
/** Changes one answer may turn into events; beyond this the rest is counted, not emitted. */
export const PACK_MAX_EVENTS_PER_ANSWER = Math.max(10, parseInt(process.env.AGENT_QUERY_PACK_MAX_EVENTS ?? "500", 10) || 500);
export const PACK_SEVERITIES = ["info", "medium", "high", "critical"] as const;

export interface QueryTarget { mode: "all" | "group" | "agents"; groupId?: string; agentIds?: string[] }
export type FanOutResult =
  | { ok: true; batchId: string; totalTargets: number }
  | { ok: false; status: number; message: string };

const stats = { packsRun: 0, batches: 0, baselined: 0, answersDiffed: 0, changesSeen: 0, eventsEmitted: 0, errors: 0, ingestUnwired: 0, lastError: "" };
export function getAgentQueryPackStats() { return { ...stats, tickMs: PACK_SCHEDULER_TICK_MS }; }

/**
 * One live query to many agents: validate, resolve the targets among the
 * tenant's active agents, create the batch and one signed agent_queries row per
 * target, nudge the agents' config version so they poll now. This is the body
 * of POST /api/agents/queries/broadcast; packs call it on their interval.
 */
export async function fanOutAgentQuery(opts: {
  tenantId: string; queryType: unknown; params: unknown; target: QueryTarget | undefined;
  requestedBy?: string | null; ttlSecs?: unknown; reason: string; ip?: string; userAgent?: string; packId?: string;
}): Promise<FanOutResult> {
  const { tenantId } = opts;
  if (!tenantId) return { ok: false, status: 400, message: "No tenant context" };
  const validated = validateQuery(opts.queryType, opts.params);
  if (!validated.ok) return { ok: false, status: 400, message: `Validation failed: ${validated.error}` };
  const reason = typeof opts.reason === "string" ? opts.reason.trim() : "";
  if (reason.length < 3) return { ok: false, status: 400, message: "A reason (min 3 chars) is required for audit." };
  const auditReason = reason.slice(0, 2000);
  const mode = opts.target?.mode;
  if (mode !== "all" && mode !== "group" && mode !== "agents") return { ok: false, status: 400, message: "target.mode must be 'all', 'group', or 'agents'" };
  const ttl = Number.isInteger(opts.ttlSecs) ? Math.min(Math.max(opts.ttlSecs as number, 30), 3600) : 300;

  const tenantAgents = await storage.getAgents(tenantId);
  const activeAgents = tenantAgents.filter((a: any) => a.status === "active");
  let targets: any[] = [];
  const targetSpec: Record<string, unknown> = { mode };
  if (opts.packId) targetSpec.packId = opts.packId;
  if (mode === "all") {
    targets = activeAgents;
  } else if (mode === "group") {
    const groupId = typeof opts.target?.groupId === "string" ? opts.target.groupId : "";
    if (!groupId) return { ok: false, status: 400, message: "target.groupId is required for mode 'group'" };
    const group = await storage.getAgentGroupById(groupId);
    if (!group || (group as any).tenantId !== tenantId) return { ok: false, status: 404, message: "Group not found" };
    targetSpec.groupId = groupId;
    targets = activeAgents.filter((a: any) => a.groupId === groupId);
  } else {
    const agentIds: string[] = Array.isArray(opts.target?.agentIds) ? opts.target!.agentIds!.filter((x: any) => typeof x === "string") : [];
    if (agentIds.length === 0) return { ok: false, status: 400, message: "target.agentIds must be a non-empty array for mode 'agents'" };
    targetSpec.agentIds = agentIds;
    const byId = new Map(tenantAgents.map((a: any) => [a.id, a]));
    for (const id of agentIds) {
      const a = byId.get(id);
      if (!a) return { ok: false, status: 404, message: `Agent ${id} not found in this tenant` };
      if ((a as any).status === "active") targets.push(a);
    }
    const seen = new Set<string>();
    targets = targets.filter((a: any) => (seen.has(a.id) ? false : (seen.add(a.id), true)));
  }
  if (targets.length === 0) return { ok: false, status: 400, message: "No active target agents matched the selection" };
  if (targets.length > MAX_FAN_OUT_TARGETS) {
    return { ok: false, status: 400, message: `Fan-out too large: ${targets.length} targets exceeds the cap of ${MAX_FAN_OUT_TARGETS}. Narrow the selection.` };
  }

  const userId = opts.requestedBy ?? null;
  const createdAt = new Date();
  const batch = await storage.createAgentQueryBatch({
    tenantId, queryType: validated.queryType!, params: validated.params!, targetSpec,
    requestedBy: userId, totalTargets: targets.length, status: "pending",
  } as any);
  const queryRows = targets.map((agent: any) => ({
    tenantId, agentId: agent.id, queryBatchId: batch.id,
    queryType: validated.queryType!, params: validated.params!, status: "pending", requestedBy: userId, ttlSecs: ttl,
    signature: computeQuerySignature({ agentId: agent.id, queryType: validated.queryType!, params: validated.params!, createdAt, ttlSecs: ttl }),
    createdAt,
  }));
  await storage.createAgentQueries(queryRows as any);
  try {
    await storage.bumpAgentsConfig(tenantId, targets.map((a: any) => a.id));
  } catch (e: any) {
    qlog.warn(`fan-out configUpdatedAt bump failed (agents will still poll on interval): ${e?.message ?? String(e)}`);
  }
  await storage.recordAgentActivity({
    agentId: targets[0].id, activityType: "live_query_broadcast", ipAddress: opts.ip || undefined, userAgent: opts.userAgent || undefined, status: "success",
    metadata: { queryType: validated.queryType, batchId: batch.id, totalTargets: targets.length, mode, requestedBy: userId, reason: auditReason, ...(opts.packId ? { packId: opts.packId } : {}) },
  } as any);
  stats.batches++;
  return { ok: true, batchId: batch.id, totalTargets: targets.length };
}

/**
 * Ask ONE agent a live question and, optionally, wait for its answer. The SOAR
 * agent_query step and the AI investigator's agent_live_query tool share it:
 * the same signed dispatch as the Fleet Query page (fanOutAgentQuery, so the
 * reason is audited), then a bounded poll of the answer (at most 300 s).
 */
export async function askAgent(opts: {
  tenantId: string; agentId: string; queryType: unknown; params?: unknown; reason: string; requestedBy?: string | null; waitSecs?: unknown;
  /** Stops the wait (not the dispatched query) when the caller is cancelled or times out. */
  signal?: AbortSignal;
}): Promise<{ ok: false; status: number; message: string } | { ok: true; batchId: string; answered: boolean; status: string; rowCount: number; rows: Record<string, unknown>[] }> {
  const r = await fanOutAgentQuery({
    tenantId: opts.tenantId, queryType: opts.queryType, params: opts.params ?? {}, target: { mode: "agents", agentIds: [opts.agentId] },
    reason: opts.reason, requestedBy: opts.requestedBy ?? null,
  });
  if (!r.ok) return r;
  const waitSecs = Math.min(Math.max(Number(opts.waitSecs) || 0, 0), 300);
  const deadline = Date.now() + waitSecs * 1000;
  let answer: AgentQuery | null = null;
  while (waitSecs > 0 && Date.now() < deadline && !opts.signal?.aborted) {
    const [q] = await db.select().from(agentQueries).where(and(eq(agentQueries.queryBatchId, r.batchId), eq(agentQueries.agentId, opts.agentId))).limit(1);
    if (q && (q.status === "completed" || q.status === "failed" || q.status === "expired")) { answer = q; break; }
    await new Promise<void>((res) => {
      const t = setTimeout(done, 2000);
      function done() { clearTimeout(t); opts.signal?.removeEventListener("abort", done); res(); }
      opts.signal?.addEventListener("abort", done, { once: true });
    });
  }
  const rows = Array.isArray((answer?.result as any)?.rows) ? ((answer!.result as any).rows as Record<string, unknown>[]).slice(0, 200) : [];
  return { ok: true, batchId: r.batchId, answered: !!answer, status: answer?.status ?? "pending", rowCount: answer?.rowCount ?? rows.length, rows };
}

// ── Packs ────────────────────────────────────────────────────────────────────

export function isPackDue(pack: Pick<AgentQueryPack, "enabled" | "lastRunAt" | "intervalSecs">, now = Date.now()): boolean {
  if (!pack.enabled) return false;
  if (!pack.lastRunAt) return true;
  const interval = Math.max(PACK_MIN_INTERVAL_SECS, pack.intervalSecs || PACK_DEFAULT_INTERVAL_SECS) * 1000;
  return new Date(pack.lastRunAt).getTime() + interval <= now;
}

export async function runAgentQueryPack(pack: AgentQueryPack, trigger: "schedule" | "manual", requestedBy?: string | null): Promise<FanOutResult> {
  const r = await fanOutAgentQuery({
    tenantId: pack.tenantId, queryType: pack.queryType, params: pack.params, target: pack.targetSpec as QueryTarget,
    requestedBy: requestedBy ?? pack.createdBy ?? null,
    ttlSecs: Math.min(3600, Math.max(60, pack.intervalSecs || PACK_DEFAULT_INTERVAL_SECS)),
    reason: `query pack "${pack.name}" (${trigger})`, packId: pack.id,
  });
  await db.update(agentQueryPacks).set({
    lastRunAt: new Date(), lastBatchId: r.ok ? r.batchId : null, lastError: r.ok ? null : r.message, updatedAt: new Date(),
  }).where(eq(agentQueryPacks.id, pack.id));
  stats.packsRun++;
  if (!r.ok) { stats.errors++; stats.lastError = r.message; qlog.warn(`pack "${pack.name}" (${pack.id}) did not run: ${r.message}`); }
  return r;
}

let _running = false;
/** Run every enabled pack whose interval has elapsed. Leader-only in a cluster. */
export async function runDueAgentQueryPacks(now = Date.now()): Promise<number> {
  if (!isClusterLeader() || _running) return 0;
  _running = true;
  let ran = 0;
  try {
    const packs = await db.select().from(agentQueryPacks).where(eq(agentQueryPacks.enabled, true));
    for (const pack of packs) {
      if (!isPackDue(pack, now)) continue;
      try { await runAgentQueryPack(pack, "schedule"); ran++; }
      catch (e: any) { stats.errors++; stats.lastError = String(e?.message ?? e); qlog.error(`pack "${pack.name}" failed: ${stats.lastError}`); }
    }
  } catch (e: any) {
    stats.errors++; stats.lastError = String(e?.message ?? e);
    qlog.error(`pack scheduler tick failed: ${stats.lastError}`);
  } finally {
    _running = false;
  }
  return ran;
}

let _timer: NodeJS.Timeout | null = null;
export function startAgentQueryPackScheduler(): void {
  if (_timer) return;
  _timer = setInterval(() => { void runDueAgentQueryPacks(); }, PACK_SCHEDULER_TICK_MS);
  _timer.unref?.();
}
export function stopAgentQueryPackScheduler(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}

// ── Diffing an answer into events ────────────────────────────────────────────

/** Fields that change on every answer without the row being a different thing. */
const VOLATILE_FIELDS = new Set([
  "pid", "ppid", "cpu", "cpuPercent", "cpu_percent", "mem", "memPercent", "mem_percent", "rss", "vsz", "memory", "memoryMb",
  "uptime", "started", "startTime", "start_time", "start", "elapsed", "etime", "timestamp", "ts", "collectedAt", "lastSeen",
  "bytesIn", "bytesOut", "rx", "tx", "packets", "mtime", "atime", "ctime", "threads", "handles",
]);

/** The identity of a row: its non-volatile fields, keys sorted, as JSON. */
export function rowIdentity(row: Record<string, unknown>): string {
  const keys = Object.keys(row).filter((k) => !VOLATILE_FIELDS.has(k)).sort();
  const picked: Record<string, unknown> = {};
  for (const k of keys) picked[k] = row[k];
  return JSON.stringify(picked);
}

export interface AnswerDiff { added: Record<string, unknown>[]; removed: Record<string, unknown>[]; keys: string[] }

/** Rows in `rows` that were not in `previousKeys`, and previous identities no longer present. */
export function diffAnswer(rows: Record<string, unknown>[], previousKeys: string[]): AnswerDiff {
  const keys = rows.map(rowIdentity);
  const keySet = new Set(keys);
  const prev = new Set(previousKeys);
  const added = rows.filter((_, i) => !prev.has(keys[i]));
  const removed: Record<string, unknown>[] = [];
  for (const k of prev) if (!keySet.has(k)) { try { removed.push(JSON.parse(k)); } catch { removed.push({ identity: k }); } }
  return { added, removed, keys: Array.from(keySet) };
}

function summarize(row: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(row)) {
    if (VOLATILE_FIELDS.has(k) || v === null || v === undefined || v === "") continue;
    parts.push(`${k}=${typeof v === "string" ? v : JSON.stringify(v)}`);
    if (parts.length >= 6) break;
  }
  const s = parts.join(" ");
  return s.length > 300 ? s.slice(0, 300) + "…" : s;
}

function levelFor(severity: string): "error" | "warn" | "info" {
  return severity === "critical" || severity === "high" ? "error" : severity === "medium" ? "warn" : "info";
}

/**
 * Called when an agent reports a completed query. If the query belongs to a
 * pack run, snapshot the answer and turn the changes since the last answer
 * into security events. Never throws into the result route.
 */
export async function onAgentQueryCompleted(query: AgentQuery): Promise<void> {
  try {
    if (!query.queryBatchId || query.status !== "completed") return;
    const batch = await storage.getAgentQueryBatchById(query.queryBatchId);
    const packId = (batch?.targetSpec as any)?.packId;
    if (typeof packId !== "string" || !packId) return;
    const [pack] = await db.select().from(agentQueryPacks).where(eq(agentQueryPacks.id, packId)).limit(1);
    if (!pack) return;
    const rows = (Array.isArray((query.result as any)?.rows) ? (query.result as any).rows : []) as Record<string, unknown>[];
    const [snap] = await db.select().from(agentQueryPackSnapshots)
      .where(and(eq(agentQueryPackSnapshots.packId, pack.id), eq(agentQueryPackSnapshots.agentId, query.agentId))).limit(1);
    const diff = diffAnswer(rows, Array.isArray(snap?.rowKeys) ? (snap!.rowKeys as string[]) : []);
    await db.insert(agentQueryPackSnapshots).values({
      packId: pack.id, agentId: query.agentId, rowKeys: diff.keys, rowCount: rows.length, batchId: query.queryBatchId, updatedAt: new Date(),
    }).onConflictDoUpdate({
      target: [agentQueryPackSnapshots.packId, agentQueryPackSnapshots.agentId],
      set: { rowKeys: diff.keys, rowCount: rows.length, batchId: query.queryBatchId, updatedAt: new Date() },
    });
    if (!snap) { stats.baselined++; return; } // first answer: the baseline
    stats.answersDiffed++;
    const changes = [
      ...diff.added.map((row) => ({ change: "added" as const, row })),
      ...(pack.emitRemoved ? diff.removed.map((row) => ({ change: "removed" as const, row })) : []),
    ];
    stats.changesSeen += changes.length;
    if (!pack.emitEvents || changes.length === 0) return;
    const agent = await storage.getAgentById(query.agentId);
    const host = agent?.hostname || agent?.name || query.agentId;
    const now = new Date();
    const entries = changes.slice(0, PACK_MAX_EVENTS_PER_ANSWER).map(({ change, row }) => ({
      timestamp: now,
      source: host,
      level: levelFor(pack.severity),
      category: "agent_query_pack",
      message: `[query pack ${pack.name}] ${change === "added" ? "new" : "gone"} ${pack.queryType} on ${host}: ${summarize(row)}`,
      rawPayload: {
        queryPack: { id: pack.id, name: pack.name, queryType: pack.queryType, change, agentId: query.agentId, agentName: agent?.name ?? null, batchId: query.queryBatchId, row },
      },
      sourceAgentType: agent?.type ?? "endpoint",
      sourceAgentId: query.agentId,
    }));
    if (!_ingest) {
      // Never silent: a pack whose changes have nowhere to go is a detection lost.
      stats.errors++; stats.ingestUnwired++; stats.lastError = "ingest not wired (routes.ts has not called setAgentQueryPackIngest)";
      qlog.error(`pack "${pack.name}": ${changes.length} change(s) on ${host} DROPPED — ${stats.lastError}`);
      return;
    }
    const r = await _ingest(entries as any, pack.tenantId, query.queryBatchId, "agent_query_pack", query.agentId);
    stats.eventsEmitted += r.accepted;
    if (changes.length > PACK_MAX_EVENTS_PER_ANSWER) {
      qlog.warn(`pack "${pack.name}": ${changes.length} changes on ${host}, ${PACK_MAX_EVENTS_PER_ANSWER} emitted (AGENT_QUERY_PACK_MAX_EVENTS)`);
    }
  } catch (e: any) {
    stats.errors++; stats.lastError = String(e?.message ?? e);
    qlog.error(`pack answer handling failed for query ${query.id}: ${stats.lastError}`);
  }
}

/** Shape checks shared by the create and patch routes. */
export function validatePackInput(body: any, partial = false): { ok: true; value: Record<string, unknown> } | { ok: false; message: string } {
  const out: Record<string, unknown> = {};
  const has = (k: string) => body && Object.prototype.hasOwnProperty.call(body, k);
  if (!partial || has("name")) {
    const name = typeof body?.name === "string" ? body.name.trim() : "";
    if (name.length < 2 || name.length > 120) return { ok: false, message: "name must be 2–120 characters" };
    out.name = name;
  }
  if (has("description")) out.description = typeof body.description === "string" ? body.description.slice(0, 2000) : null;
  if (has("enabled")) out.enabled = body.enabled === true;
  if (!partial || has("queryType") || has("params")) {
    const queryType = has("queryType") ? body.queryType : undefined;
    const params = has("params") ? body.params : undefined;
    if (!partial || has("queryType")) {
      if (!(AGENT_QUERY_TYPES as readonly string[]).includes(queryType)) return { ok: false, message: `queryType must be one of ${AGENT_QUERY_TYPES.join(", ")}` };
      const v = validateQuery(queryType, params ?? {});
      if (!v.ok) return { ok: false, message: `params: ${v.error}` };
      out.queryType = v.queryType; out.params = v.params ?? {};
    } else if (has("params")) {
      out.params = params ?? {};
    }
  }
  if (!partial || has("targetSpec")) {
    const t = body?.targetSpec;
    const mode = t?.mode;
    if (mode !== "all" && mode !== "group" && mode !== "agents") return { ok: false, message: "targetSpec.mode must be 'all', 'group', or 'agents'" };
    const spec: QueryTarget = { mode };
    if (mode === "group") { if (typeof t.groupId !== "string" || !t.groupId) return { ok: false, message: "targetSpec.groupId is required for mode 'group'" }; spec.groupId = t.groupId; }
    if (mode === "agents") {
      const ids = Array.isArray(t.agentIds) ? t.agentIds.filter((x: any) => typeof x === "string") : [];
      if (ids.length === 0) return { ok: false, message: "targetSpec.agentIds must be a non-empty array for mode 'agents'" };
      spec.agentIds = ids;
    }
    out.targetSpec = spec;
  }
  if (!partial || has("intervalSecs")) {
    const n = Number(body?.intervalSecs ?? PACK_DEFAULT_INTERVAL_SECS);
    if (!Number.isInteger(n) || n < PACK_MIN_INTERVAL_SECS || n > 86_400 * 7) return { ok: false, message: `intervalSecs must be an integer between ${PACK_MIN_INTERVAL_SECS} and ${86_400 * 7}` };
    out.intervalSecs = n;
  }
  if (has("emitEvents")) out.emitEvents = body.emitEvents !== false;
  if (has("emitRemoved")) out.emitRemoved = body.emitRemoved !== false;
  if (has("severity")) {
    if (!(PACK_SEVERITIES as readonly string[]).includes(body.severity)) return { ok: false, message: `severity must be one of ${PACK_SEVERITIES.join(", ")}` };
    out.severity = body.severity;
  }
  return { ok: true, value: out };
}
