/**
 * Does the FLEET need to grow? — every node's figures, read together.
 *
 * Each node says whether it needs to grow (server/growthAdvisor.ts) and how
 * long its room lasts (server/growthHistory.ts). With several nodes or pods
 * behind one database that is one answer per node, on whichever node the
 * operator's request happened to reach — and the question an operator of a
 * fleet has is a different one: do I need MORE NODES, or bigger ones, or is it
 * the database? The per-node answers cannot say, and two of the three have a
 * fix that adding nodes does nothing for:
 *
 *   - CPU short on most nodes        → the fleet needs more nodes (or a higher
 *                                      autoscaler maximum). Adding nodes helps.
 *   - CPU short on a few, room on    → load is uneven. More nodes will not fix
 *     the rest                         a balancer sending most logs to one.
 *   - memory short                   → every node keeps every tenant's rules,
 *                                      so every node needs the same memory.
 *                                      MORE NODES DO NOT HELP: bigger ones do.
 *   - ingest behind while CPU has    → the database is the limit. More nodes
 *     room                             make it worse, not better.
 *
 * Every node already writes its hour to `capacity_history` in the database
 * they share, so the fleet view needs nothing new from them: it reads each
 * node's newest row (a node silent for two hours has left the fleet), runs the
 * same per-node advice over it, and `adviseFleet` — a pure function — draws
 * the conclusion above. The fleet's own trend is a line through its daily
 * peaks, as for one node.
 *
 * WHAT IT IS NOT. It does not move load, start nodes or change the
 * autoscaler; it says what the figures show. A node's row is up to an hour
 * old. And "node" is whatever names itself — a pod, a VM — by hostname or
 * EXSIEM_NODE_NAME.
 *
 * #StumpIndustriesLLC;)
 */
import { sql } from "drizzle-orm";
import { adviseGrowth, GROWTH_WINDOW, type GrowthAdvice } from "./growthAdvisor";
import { ensureCapacityHistoryTable, projectTrend, trendSentence, CPU_LIMIT_PCT, MEMORY_LIMIT_SHARE, TREND_ALERT_DAYS, TREND_MENTION_DAYS, TREND_WINDOW_DAYS, type Trend } from "./growthHistory";
import { createChildLogger } from "./logger";

const log = createChildLogger("growth-fleet");
const database = async () => (await import("./db")).db;

/** A node whose newest row is older than this has left the fleet (scaled away, stopped, renamed). */
export const FLEET_NODE_FRESH_HOURS = 2;

export interface FleetNodeRow {
  node: string; hour: string;
  busyPct: number; busyAvgPct: number; heapPct: number; rssMb: number; memLimitMb: number; laggingPct: number; workers: number; cores: number;
}
export interface FleetNode extends FleetNodeRow { advice: GrowthAdvice[]; needs: Array<"cpu" | "memory" | "ingest"> }

/** One node's row as the per-node advisor sees it. */
export function nodeAdvice(r: FleetNodeRow): FleetNode {
  const advice = adviseGrowth({
    minutes: GROWTH_WINDOW, busyPct: r.busyPct, busyAvgPct: r.busyAvgPct, heapPct: r.heapPct, laggingPct: r.laggingPct,
    rssTotalMb: r.rssMb, memLimitMb: r.memLimitMb, workers: Math.max(1, r.workers), cores: Math.max(1, r.cores || r.workers || 1),
  });
  return { ...r, advice, needs: advice.filter((a) => a.level === "act").map((a) => a.resource) };
}

export interface FleetAdvice {
  level: "act" | "watch" | "fine" | "measuring";
  headline: string;
  evidence: string;
  action: string;
  /** Will adding nodes help? null when there is nothing to fix or it cannot be said. */
  moreNodesHelp: boolean | null;
  nodes: number;
  needing: { cpu: string[]; memory: string[]; ingest: string[] };
}

const list = (names: string[]) => (names.length <= 3 ? names.join(", ") : `${names.slice(0, 3).join(", ")} and ${names.length - 3} more`);

/** What the nodes' figures, taken together, say to do. Pure. */
export function adviseFleet(nodes: ReadonlyArray<FleetNode>, trends?: { cpu: Trend; memory: Trend } | null): FleetAdvice {
  const n = nodes.length;
  const needing = {
    cpu: nodes.filter((x) => x.needs.includes("cpu")).map((x) => x.node),
    memory: nodes.filter((x) => x.needs.includes("memory")).map((x) => x.node),
    ingest: nodes.filter((x) => x.needs.includes("ingest")).map((x) => x.node),
  };
  if (n === 0) {
    return { level: "measuring", headline: "Not yet measured", evidence: "No node has recorded an hour of capacity figures yet — the first is written about fifteen minutes after a node starts.", action: "", moreNodesHelp: null, nodes: 0, needing };
  }
  const of = `${n} node${n === 1 ? "" : "s"}`;
  const avgBusy = Math.round(nodes.reduce((a, x) => a + x.busyAvgPct, 0) / n);
  const rss = nodes.reduce((a, x) => a + x.rssMb, 0), limit = nodes.reduce((a, x) => a + x.memLimitMb, 0);
  const memPct = limit > 0 ? Math.round((rss / limit) * 100) : 0;
  const figures = `Across ${of}: ${avgBusy}% busy on average, ${(rss / 1024).toFixed(1)} GB of ${(limit / 1024).toFixed(1)} GB of memory held (${memPct}%).`;

  // Memory first: it is the one more nodes cannot fix, and saying "add nodes" over it would be wrong advice.
  if (needing.memory.length > 0) {
    return {
      level: "act", moreNodesHelp: false, nodes: n, needing,
      headline: n === 1 ? "This server needs more memory" : "Every node needs more memory — adding nodes will not help",
      evidence: `${needing.memory.length} of ${of} ${needing.memory.length === 1 ? "is" : "are"} short of memory (${list(needing.memory)}). ${figures} Each node keeps every tenant's detection rules in memory, so each needs the same amount however many nodes there are.`,
      action: "Give each node more memory (raise the pod's memory limit, or the server's RAM), and a worker's own limit with it if that is what is short. Fewer workers per node also fits, at the cost of CPU.",
    };
  }
  const cpuFine = needing.cpu.length === 0;
  if (needing.ingest.length > 0 && cpuFine) {
    return {
      level: "act", moreNodesHelp: false, nodes: n, needing,
      headline: "The database is the limit — adding nodes will not help",
      evidence: `Logs were waiting to be stored on ${needing.ingest.length} of ${of} (${list(needing.ingest)}) while no node was short of CPU. ${figures} None were lost: they are kept until they are written.`,
      action: "Grow the database: more connections, faster storage, or a larger database server. More nodes would send it more to write, not write it faster.",
    };
  }
  if (needing.cpu.length > 0) {
    const most = needing.cpu.length * 2 >= n;
    if (n === 1 || most) {
      return {
        level: "act", moreNodesHelp: true, nodes: n, needing,
        headline: n === 1 ? "This server needs more CPU" : "The fleet needs more nodes",
        evidence: `${needing.cpu.length} of ${of} ${needing.cpu.length === 1 ? "is" : "are"} short of CPU (${list(needing.cpu)}). ${figures}`,
        action: n === 1
          ? nodes[0].advice.find((a) => a.resource === "cpu")?.action ?? "Add workers, cores, or another node behind the same database."
          : "Add nodes — or raise the autoscaler's maximum (autoscaling.maxReplicas in the Helm chart) if it is already at it. Where a node has idle cores, raising CLUSTER_WORKERS on it comes first.",
      };
    }
    return {
      level: "act", moreNodesHelp: false, nodes: n, needing,
      headline: "Load is uneven across the fleet",
      evidence: `${needing.cpu.length} of ${of} ${needing.cpu.length === 1 ? "is" : "are"} short of CPU (${list(needing.cpu)}) while the rest have room. ${figures}`,
      action: "Look at how logs reach the nodes before adding any: a load balancer or a sender pinned to one node sends most of the work there, and a new node would sit as idle as the others.",
    };
  }

  // Nothing to do now. How long that lasts, for the fleet as a whole.
  let level: FleetAdvice["level"] = "fine", headline = n === 1 ? "This server has room" : "The fleet has room", action = "";
  let moreNodesHelp: boolean | null = null;
  const extra: string[] = [];
  if (trends) {
    for (const [t, what, limitName, noun, fix, helps] of [
      [trends.cpu, "The fleet's average load", "the point where it needs more nodes", "nodes", "Plan to add nodes (or raise the autoscaler's maximum) before then.", true],
      [trends.memory, "The share of memory held", "the point where every node needs more", "memory on every node", "Plan for more memory on each node before then — more nodes will not help.", false],
    ] as const) {
      extra.push(trendSentence(t, what, (d) => `${d.toFixed(1)} points`, limitName));
      if (t.status === "rising" && t.daysToLimit <= TREND_MENTION_DAYS && level !== "act") {
        const soon = t.daysToLimit <= TREND_ALERT_DAYS;
        if (soon || level === "fine") {
          level = soon ? "act" : "watch";
          headline = `At this rate the fleet needs more ${noun} ${t.daysToLimit < 21 ? `within about ${t.daysToLimit} day${t.daysToLimit === 1 ? "" : "s"}` : `in about ${Math.round(t.daysToLimit / 7)} weeks`}`;
          action = fix; moreNodesHelp = helps;
        }
      }
    }
  }
  return { level, headline, evidence: [figures, ...extra].join(" "), action, moreNodesHelp, nodes: n, needing };
}

/** One value per day for the fleet, from every node's hourly rows: the day's PEAK hour of the fleet-wide average. */
export function fleetTrends(hours: ReadonlyArray<{ day: number; busyAvgPct: number; memPct: number }>): { cpu: Trend; memory: Trend } {
  return {
    cpu: projectTrend(hours.map((h) => ({ day: h.day, value: h.busyAvgPct })), CPU_LIMIT_PCT),
    memory: projectTrend(hours.map((h) => ({ day: h.day, value: h.memPct })), MEMORY_LIMIT_SHARE * 100),
  };
}

export interface FleetView { generatedAt: string; nodes: FleetNode[]; advice: FleetAdvice; trends: { cpu: Trend; memory: Trend } | null }

let cached: { at: number; value: FleetView } | null = null;
export function _resetFleetCacheForTest(): void { cached = null; }

/** The fleet as its nodes last reported it. `only` narrows to node names with a prefix (the gate uses it; production reads all). */
export async function readFleet(opts: { only?: string; maxAgeMs?: number } = {}): Promise<FleetView | null> {
  if (!opts.only && cached && Date.now() - cached.at < (opts.maxAgeMs ?? 60_000)) return cached.value;
  if (!(await ensureCapacityHistoryTable())) return null;
  try {
    const db = await database();
    const like = `${(opts.only ?? "").replace(/[\\%_]/g, "\\$&")}%`;
    const latest: any = await db.execute(sql`
      SELECT DISTINCT ON (node) node, hour, busy_pct, busy_avg_pct, heap_pct, rss_mb, mem_limit_mb, lagging_pct, workers, cores
        FROM capacity_history
       WHERE hour > now() - make_interval(hours => ${FLEET_NODE_FRESH_HOURS}) AND node LIKE ${like}
       ORDER BY node, hour DESC`);
    const nodes = ((latest.rows ?? latest) as any[]).map((r) => nodeAdvice({
      node: String(r.node), hour: new Date(r.hour).toISOString(), busyPct: Number(r.busy_pct), busyAvgPct: Number(r.busy_avg_pct), heapPct: Number(r.heap_pct),
      rssMb: Number(r.rss_mb), memLimitMb: Number(r.mem_limit_mb), laggingPct: Number(r.lagging_pct), workers: Number(r.workers), cores: Number(r.cores),
    })).sort((a, b) => b.needs.length - a.needs.length || b.busyAvgPct - a.busyAvgPct || a.node.localeCompare(b.node));
    // The fleet per hour: the average load of the nodes reporting that hour, and the share of their memory held.
    const perHour: any = await db.execute(sql`
      SELECT (extract(epoch FROM date_trunc('day', hour)) / 86400)::int AS day,
             avg(busy_avg_pct)::float AS busy, CASE WHEN sum(mem_limit_mb) > 0 THEN (sum(rss_mb)::float / sum(mem_limit_mb)) * 100 ELSE 0 END AS mem
        FROM capacity_history
       WHERE hour > now() - make_interval(days => ${TREND_WINDOW_DAYS + 1}) AND node LIKE ${like}
       GROUP BY hour`);
    const trends = fleetTrends(((perHour.rows ?? perHour) as any[]).map((r) => ({ day: Number(r.day), busyAvgPct: Number(r.busy), memPct: Number(r.mem) })));
    const value: FleetView = { generatedAt: new Date().toISOString(), nodes, advice: adviseFleet(nodes, trends), trends };
    if (!opts.only) cached = { at: Date.now(), value };
    return value;
  } catch (e: any) { log.warn(`[Growth] the fleet's capacity figures could not be read: ${e?.message ?? String(e)}`); return null; }
}
