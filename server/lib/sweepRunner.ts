/**
 * The cross-tenant sweep's limits: how many tenants one sweep may name, how
 * many of their legs run at once, and how long the whole sweep may take.
 *
 * WHAT WAS THERE. POST /api/logs/ai-search refused a sweep of more than 20
 * tenants outright, and ran the ones it accepted with
 * `Promise.all(validTenants.map(performAiLogSearch))` — every tenant's full
 * multi-tier search started at the same instant, against one worker's
 * connection pool, inside a request the reverse proxy kills when it outlives its
 * read timeout. The 20 was the only thing standing between that and an MSSP
 * with 150 customers.
 *
 * WHAT IT IS NOW. Three bounds, each tied to something real:
 *
 *   HOW MANY TENANTS — 20 per data node. One capacity unit is this server, plus
 *     every data-serving node registered with the manager that is online with
 *     a fresh heartbeat (cluster_nodes, node_type database/data/clickhouse/
 *     search — an ingest node forwards logs and adds no search capacity), plus
 *     ClickHouse. NOT a read replica: Log Search, and so every sweep leg, reads
 *     the primary (exqlEngine's `db`), so a replica would raise the number
 *     without adding anything a sweep uses. An all-in-one box sweeps 20; a
 *     manager with one database node sweeps 40. SWEEP_TENANTS_PER_NODE changes
 *     the 20; SWEEP_MAX_TENANTS replaces the computed number outright for an
 *     operator who knows their hardware.
 *
 *   HOW MANY AT ONCE — a pool, never all of them. A quarter of this worker's
 *     main DB pool per capacity unit (at least 2), never more than half that
 *     pool and never more than the worker's own bound on concurrent ExQL
 *     searches (server/exqlInFlight.ts): one leg can hold two connections at once
 *     (the hot tier counts and fetches in parallel), and every other request
 *     on the worker shares that pool. SWEEP_CONCURRENCY overrides it, clamped
 *     to the pool.
 *
 *   HOW LONG — a time budget under the tightest timeout in front of the
 *     request. The page's own fetch gives up at 120 s (MUTATION_TIMEOUT_MS in
 *     client/src/lib/queryClient.ts), install.sh's nginx at 300 s, the Compose
 *     nginx at 300 s for this route. After SWEEP_TIME_BUDGET_MS (default 90 s)
 *     no new tenant leg starts; a leg already running gets a grace of a tenth of
 *     the budget (at most 20 s) to finish. Every tenant the budget did not
 *     reach is returned as "not searched — time budget reached", by name —
 *     never dropped, never a 504 — and the page offers to search exactly those.
 *
 * A leg abandoned at the grace deadline is still running a query on this
 * worker; it is counted against the next sweep's concurrency until it ends, so
 * a quick "search the remaining tenants" cannot stack a second pool on top.
 *
 * #StumpIndustriesLLC;)
 */
import { runWithRowScope } from "./rowSecurityContext";
import { sql } from "drizzle-orm";
import { inFlightSnapshot } from "../exqlInFlight";
import { createChildLogger } from "../logger";
import {
  DEFAULT_SWEEP_TENANTS_PER_NODE, NOT_SEARCHED_TIME_BUDGET, explainSweepCapacity, howToRaiseSweepLimit,
  type SweepCapacity, type SweepCapacityPart, type SweepLegStatus,
} from "@shared/sweep";

const log = createChildLogger("sweep");

// ── Capacity ────────────────────────────────────────────────────────────────

/** cluster_nodes.node_type values that serve stored data to queries. "ingest" and "manager" do not. */
export const DATA_NODE_TYPES = ["database", "data", "clickhouse", "search"] as const;
/** The health monitor marks a node offline after 90 s without a heartbeat; a node is counted only inside that. */
export const DATA_NODE_HEARTBEAT_FRESH_SECONDS = 90;
/** The registered-node count is re-read at most this often — never per request. */
export const DATA_NODE_CACHE_MS = 30_000;
export const DEFAULT_SWEEP_TIME_BUDGET_MS = 90_000;
const MAX_GRACE_MS = 20_000;

export interface DataNode { type: string; ip: string }

export interface SweepCapacityInputs {
  perNode: number;
  /** Online, freshly heartbeating data-serving nodes. */
  dataNodes: ReadonlyArray<DataNode>;
  /** CLICKHOUSE_URL when the ClickHouse client is enabled. */
  clickhouseUrl: string | null;
  overrideLimit: number | null;
  overrideConcurrency: number | null;
  timeBudgetMs: number;
  /** This worker's main DB pool size (`max`). */
  mainPoolMax: number;
  /** The worker's ExQL in-flight cap (server/exqlInFlight.ts, its only reader); 0 = no bound. */
  workerSearchCap: number;
}

const hostOf = (url: string): string | null => {
  try { return new URL(url).hostname.toLowerCase() || null; } catch { return null; }
};

/** The whole rule, pure: what a deployment shaped like `i` may sweep, and how. */
export function resolveSweepCapacity(i: SweepCapacityInputs): SweepCapacity {
  const perNode = Math.max(1, Math.floor(i.perNode));
  const parts: SweepCapacityPart[] = [{ kind: "server", label: "this server", units: 1 }];
  const byType = new Map<string, number>();
  for (const n of i.dataNodes) byType.set(n.type, (byType.get(n.type) ?? 0) + 1);
  for (const [type, n] of [...byType].sort(([a], [b]) => a.localeCompare(b))) {
    parts.push({ kind: "data-node", label: `${n} ${type} node${n === 1 ? "" : "s"}`, units: n });
  }
  // A ClickHouse host that is ALSO registered as a data node is the same
  // machine — count it once.
  const nodeHosts = new Set(i.dataNodes.map((n) => n.ip.toLowerCase()));
  const separate = (url: string) => { const h = hostOf(url); return !h || !nodeHosts.has(h); };
  // No read-replica unit, on purpose: the search path reads the primary, so a
  // replica takes dashboard and report reads off it but carries no sweep leg.
  // ClickHouse counts as ONE unit, not one per node of its cluster: the app
  // reads it through one CLICKHOUSE_URL into a table that is not Distributed,
  // so a sweep's reads do not fan out across ClickHouse replicas.
  if (i.clickhouseUrl && separate(i.clickhouseUrl)) parts.push({ kind: "clickhouse", label: "ClickHouse", units: 1 });

  const units = parts.reduce((n, p) => n + p.units, 0);
  const computedLimit = perNode * units;
  const override = i.overrideLimit != null && i.overrideLimit >= 1 ? Math.floor(i.overrideLimit) : null;

  const pool = Math.max(1, Math.floor(i.mainPoolMax));
  const perUnit = Math.max(2, Math.floor(pool / 4));
  const ceiling = Math.max(2, Math.min(Math.floor(pool / 2), i.workerSearchCap > 0 ? i.workerSearchCap : Infinity));
  const concurrency = i.overrideConcurrency != null && i.overrideConcurrency >= 1
    ? Math.min(Math.floor(i.overrideConcurrency), pool)
    : Math.min(perUnit * units, ceiling);
  const timeBudgetMs = Math.max(1, Math.floor(i.timeBudgetMs));

  return {
    limit: override ?? computedLimit,
    perNode, units, parts, computedLimit, override,
    explanation: explainSweepCapacity(perNode, parts, override),
    howToRaise: howToRaiseSweepLimit(perNode, override),
    concurrency,
    timeBudgetMs,
    graceMs: Math.min(MAX_GRACE_MS, Math.floor(timeBudgetMs / 10)),
  };
}

/**
 * A positive integer from an environment value, or null — a value that does not
 * parse is unset, never NaN. (Each setting is read below by its literal name,
 * so tests/env-reference-ratchet.test.ts sees every one.)
 */
function positiveInt(raw: string | undefined): number | null {
  const n = parseInt(raw ?? "", 10);
  return Number.isFinite(n) && n >= 1 ? n : null;
}

let _nodeCache: { at: number; nodes: DataNode[] } | null = null;
let _nodeLoad: Promise<DataNode[]> | null = null;

async function onlineDataNodes(): Promise<DataNode[]> {
  if (_nodeCache && Date.now() - _nodeCache.at < DATA_NODE_CACHE_MS) return _nodeCache.nodes;
  _nodeLoad ??= (async () => {
    let nodes: DataNode[] = [];
    try {
      const { db } = await import("../db");
      const r = await db.execute(sql`
        SELECT lower(node_type) AS node_type, ip_address
        FROM cluster_nodes
        WHERE status = 'online'
          AND last_heartbeat > NOW() - (${DATA_NODE_HEARTBEAT_FRESH_SECONDS} * INTERVAL '1 second')
          AND lower(node_type) IN (${sql.join(DATA_NODE_TYPES.map((t) => sql`${t}`), sql`, `)})
      `);
      nodes = (r.rows as Array<{ node_type: string; ip_address: string }>).map((row) => ({ type: row.node_type, ip: String(row.ip_address ?? "") }));
    } catch (e: any) {
      // No cluster_nodes table (a single box that never registered a node) or a
      // failed read: count this server alone — the floor, never a guess upward.
      log.debug(`data-node count unavailable, counting this server only: ${e?.message ?? String(e)}`);
    }
    _nodeCache = { at: Date.now(), nodes };
    return nodes;
  })().finally(() => { _nodeLoad = null; });
  return _nodeLoad;
}

/** Test seam: forget the cached data-node count so the next call re-reads it. */
export function __resetSweepCapacityCacheForTests(): void { _nodeCache = null; }

/** The deployment's sweep capacity now — the number the route enforces and the page shows. */
export async function getSweepCapacity(): Promise<SweepCapacity> {
  const [{ pool }, { clickhouse }, dataNodes] = await Promise.all([
    import("../db"), import("../clickhouseClient"), onlineDataNodes(),
  ]);
  return resolveSweepCapacity({
    perNode: positiveInt(process.env.SWEEP_TENANTS_PER_NODE) ?? DEFAULT_SWEEP_TENANTS_PER_NODE,
    dataNodes,
    clickhouseUrl: clickhouse?.isEnabled ? (process.env.CLICKHOUSE_URL?.trim() || null) : null,
    overrideLimit: positiveInt(process.env.SWEEP_MAX_TENANTS),
    overrideConcurrency: positiveInt(process.env.SWEEP_CONCURRENCY),
    timeBudgetMs: positiveInt(process.env.SWEEP_TIME_BUDGET_MS) ?? DEFAULT_SWEEP_TIME_BUDGET_MS,
    mainPoolMax: Number((pool as any)?.options?.max) || 10,
    workerSearchCap: inFlightSnapshot().perWorkerMax,
  });
}

// ── Running the legs ────────────────────────────────────────────────────────

export interface SweepLeg<T, R> {
  tenant: T;
  status: SweepLegStatus;
  result: R | null;
  error: string | null;
  notSearchedReason: string | null;
}

export interface SweepRun<T, R> {
  /** One per tenant, in the order the tenants were given — never fewer. */
  legs: Array<SweepLeg<T, R>>;
  /** Legs run at once (the concurrency, less legs a previous sweep left running). */
  workers: number;
  /** The most legs that were actually in flight at any moment. */
  peakInFlight: number;
  budgetReached: boolean;
  elapsedMs: number;
}

type LegHook = (tenantId: string, run: () => Promise<unknown>) => Promise<unknown>;
let _legHook: LegHook | null = null;
/** Test seam: wrap every leg (to observe its concurrency, or slow it down). */
export function __setSweepLegHookForTests(hook: LegHook | null): void { _legHook = hook; }

let _orphaned = 0;
/** Legs abandoned at a time budget that are still running on this worker. */
export function orphanedSweepLegs(): number { return _orphaned; }

/**
 * Run one leg per tenant through a pool of `concurrency` workers, inside the
 * time budget. A tenant whose leg did not start before the budget, or did not
 * finish within the grace after it, comes back `not-searched` with the reason.
 */
export async function runSweepLegs<T extends { id: string }, R>(
  tenants: readonly T[],
  runLeg: (t: T) => Promise<R>,
  opts: { concurrency: number; timeBudgetMs: number; graceMs: number; startedAt?: number },
): Promise<SweepRun<T, R>> {
  const startedAt = opts.startedAt ?? Date.now();
  const deadline = startedAt + Math.max(0, opts.timeBudgetMs);
  const hardDeadline = deadline + Math.max(0, opts.graceMs);
  const legs: Array<SweepLeg<T, R> | undefined> = new Array(tenants.length);
  const workers = Math.max(1, Math.min(tenants.length, Math.floor(opts.concurrency) - _orphaned));
  let next = 0, inFlight = 0, peakInFlight = 0, budgetReached = false;

  const runOne = async (i: number): Promise<boolean> => {
    const t = tenants[i];
    inFlight++;
    peakInFlight = Math.max(peakInFlight, inFlight);
    const leg = (async () => {
      try {
        // Each leg reads ONE tenant — the one the sweep was authorised to
        // reach — whatever tenant the request itself is scoped to. Under row
        // security the request's own scope would hide every other tenant's
        // rows and the sweep would report zeros for them.
        const confined = () => runWithRowScope([t.id], () => runLeg(t));
        const value = (await (_legHook ? _legHook(t.id, confined) : confined())) as R;
        return { ok: true as const, value };
      } catch (e: any) {
        return { ok: false as const, error: String(e?.message ?? e).slice(0, 300) };
      } finally {
        inFlight--;
      }
    })();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<"late">((resolve) => { timer = setTimeout(() => resolve("late"), Math.max(0, hardDeadline - Date.now())); });
    const r = await Promise.race([leg, late]);
    clearTimeout(timer);
    if (r === "late") {
      budgetReached = true;
      _orphaned++;
      void leg.finally(() => { _orphaned--; });
      legs[i] = { tenant: t, status: "not-searched", result: null, error: null, notSearchedReason: NOT_SEARCHED_TIME_BUDGET };
      return false;
    }
    legs[i] = r.ok
      ? { tenant: t, status: "searched", result: r.value, error: null, notSearchedReason: null }
      : { tenant: t, status: "error", result: null, error: r.error, notSearchedReason: null };
    return true;
  };

  const worker = async (): Promise<void> => {
    while (next < tenants.length) {
      if (Date.now() >= deadline) { budgetReached = true; return; }
      if (!(await runOne(next++))) return;
    }
  };
  await Promise.all(Array.from({ length: workers }, worker));

  for (let i = 0; i < tenants.length; i++) {
    legs[i] ??= { tenant: tenants[i], status: "not-searched", result: null, error: null, notSearchedReason: NOT_SEARCHED_TIME_BUDGET };
  }
  const unreached = legs.filter((l) => l!.status === "not-searched").length;
  if (unreached > 0) log.info(`sweep time budget reached: ${tenants.length - unreached} of ${tenants.length} tenant(s) searched in ${Date.now() - startedAt} ms; ${unreached} not searched`);
  return { legs: legs as Array<SweepLeg<T, R>>, workers, peakInFlight, budgetReached, elapsedMs: Date.now() - startedAt };
}
