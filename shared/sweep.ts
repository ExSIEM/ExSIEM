/**
 * A cross-tenant sweep — one Log Search query fanned out over a chosen set of
 * tenants (the MSSP motion "this IOC hit Customer A — check the others").
 *
 * The rules a sweep is read by, shared so the server that answers it and the
 * page that renders (and merges) it apply ONE reading:
 *
 *   · how many tenants one sweep may name — 20 per data node: an all-in-one
 *     box sweeps 20, and every data node the deployment adds raises it by 20
 *     (server/lib/sweepRunner.ts computes the number; this explains it);
 *   · what happened to each tenant's leg — searched, failed, or NOT SEARCHED
 *     because the sweep's time budget ran out before the leg could start or
 *     finish. A tenant that was not searched is never dropped from the answer
 *     and never reads as a zero;
 *   · the sweep-level verdict rolled up from its legs, and the merge of a
 *     "search the remaining tenants" run into the sweep it completes.
 *
 * Pure.
 *
 * #StumpIndustriesLLC;)
 */
import { sweepCompleteness, type SearchCompleteness } from "./searchCompleteness";

/** What happened to one tenant's leg of a sweep. */
export type SweepLegStatus = "searched" | "error" | "not-searched";

/** Why a leg was not searched. The time budget is the only reason today. */
export const NOT_SEARCHED_TIME_BUDGET = "time budget reached";

/** How a not-searched leg is written wherever an analyst reads it. */
export function notSearchedLabel(reason: string | null | undefined): string {
  return `not searched — ${reason || NOT_SEARCHED_TIME_BUDGET}`;
}

// ── How many tenants one sweep may name ─────────────────────────────────────

/** Tenants per sweep for each unit of search capacity (SWEEP_TENANTS_PER_NODE). */
export const DEFAULT_SWEEP_TENANTS_PER_NODE = 20;

/** One contributor to the deployment's search capacity. */
export interface SweepCapacityPart {
  /** No "read replica": searches read the primary, so a replica adds nothing a sweep uses. */
  kind: "server" | "data-node" | "clickhouse";
  /** As an operator reads it: "this server", "2 database nodes", "ClickHouse". */
  label: string;
  units: number;
}

/** What GET /api/logs/sweep-capacity returns, and what a refused sweep carries. */
export interface SweepCapacity {
  /** The most tenants one sweep may name on this deployment right now. */
  limit: number;
  /** Tenants per capacity unit (SWEEP_TENANTS_PER_NODE, default 20). */
  perNode: number;
  /** Capacity units: this server + online data nodes + ClickHouse. */
  units: number;
  parts: SweepCapacityPart[];
  /** perNode × units — what the limit would be without SWEEP_MAX_TENANTS. */
  computedLimit: number;
  /** SWEEP_MAX_TENANTS when an operator set it; it replaces the computed limit outright. */
  override: number | null;
  /** One line: "20 per data node × 2: this server + 1 database node". */
  explanation: string;
  /** What raises the limit, in the operator's terms. */
  howToRaise: string;
  /** Tenant legs one sweep runs at once (never all of them). */
  concurrency: number;
  /** After this many ms of a sweep no new tenant leg starts. */
  timeBudgetMs: number;
  /** How long a leg already running at the budget may still take to finish. */
  graceMs: number;
}

/** The capacity sentence: "20 per data node × 2: this server + 1 database node". */
export function explainSweepCapacity(perNode: number, parts: ReadonlyArray<SweepCapacityPart>, override: number | null): string {
  const units = parts.reduce((n, p) => n + p.units, 0);
  const computed = `${perNode} per data node × ${units}: ${parts.map((p) => p.label).join(" + ")}`;
  return override == null ? computed : `SWEEP_MAX_TENANTS=${override} — without it, ${computed} = ${perNode * units}`;
}

/** What to do to sweep more tenants at once. */
export function howToRaiseSweepLimit(perNode: number, override: number | null): string {
  return override == null
    ? `Each data node registered and online adds ${perNode} (ClickHouse adds ${perNode} too; a read replica does not, since searches read the primary); or set SWEEP_MAX_TENANTS.`
    : "Raise SWEEP_MAX_TENANTS, or unset it to use the computed limit.";
}

/** The 400 body for a sweep that names more tenants than the deployment allows. */
export function sweepLimitRefusal(capacity: SweepCapacity, requested: number) {
  return {
    message: `This sweep names ${requested} tenants; this deployment sweeps at most ${capacity.limit} per query (${capacity.explanation}). ` +
      `${capacity.howToRaise} Or split the selection into sweeps of ${capacity.limit} or fewer.`,
    code: "SWEEP_TENANT_LIMIT",
    requested,
    limit: capacity.limit,
    capacity,
  };
}

// ── The sweep-level verdict ─────────────────────────────────────────────────

/** The parts of one leg's receipt (a tenantCounts entry) the roll-up reads. */
export interface SweepLegLike {
  tenantId: string;
  tenantName: string;
  count: number;
  error?: string | null;
  status?: SweepLegStatus;
  notSearchedReason?: string | null;
  reliability?: string | null;
  hotStoreFallback?: boolean;
  fallbackReason?: string | null;
  completeness?: SearchCompleteness | null;
}

/** A leg's status, for a receipt written before legs carried one. */
export function legStatus(l: SweepLegLike): SweepLegStatus {
  return l.status ?? (l.error ? "error" : "searched");
}

/**
 * Sweep-level reliability is the WORST case across tenants, never a hardcoded
 * "direct" — a reader of only the top-line summary must not be told a sweep
 * containing a fallback or unverified-zero tenant is clean. "partial" (a tenant
 * leg never ran at all, or did not finish) outranks unverified-zero (no risk
 * conclusion possible for those rows) outranks fallback (rows are
 * evidence-store substitutes) outranks direct.
 *
 * M-102-04 (Differential Hotfix Assessment, 2026-10-01): a thrown tenant leg
 * has `reliability: null`, and `if (t.reliability && …)` is false for null,
 * which SKIPPED that tenant in this ranking entirely: a sweep where one tenant
 * errored out and every other was a clean direct hit rolled up as "direct".
 * An errored leg — and a leg the time budget never reached — ranks as
 * "partial", ahead of every other state, since "some tenant wasn't searched"
 * is a worse guarantee than "every tenant was searched but some result needs
 * scrutiny".
 */
export const RELIABILITY_RANK: Record<string, number> = { partial: 3, "unverified-zero": 2, fallback: 1, direct: 0 };

export interface SweepRollup {
  totalCount: number;
  tenantsWithHits: number;
  reliability: "direct" | "fallback" | "unverified-zero" | "partial";
  hotStoreFallback: boolean;
  fallbackReason: "indexing-lag" | "query-rewrite" | null;
  /** The tenants this sweep did not search, in the order they were asked for. */
  notSearched: Array<{ tenantId: string; tenantName: string; reason: string }>;
}

/** Roll a sweep's legs up into its verdict. */
export function rollUpSweep(legs: ReadonlyArray<SweepLegLike>): SweepRollup {
  let reliability: SweepRollup["reliability"] = "direct";
  for (const t of legs) {
    const rank = legStatus(t) !== "searched" ? "partial" : t.reliability;
    if (rank && (RELIABILITY_RANK[rank] ?? 0) > RELIABILITY_RANK[reliability]) reliability = rank as SweepRollup["reliability"];
  }
  // Fallback REASON has different remedies ("retry" vs "rewrite the query"),
  // so when tenants disagree the more actionable one wins: query-rewrite
  // means retrying is useless for at least one of them.
  let fallbackReason: SweepRollup["fallbackReason"] = null;
  for (const t of legs) {
    if (t.fallbackReason === "query-rewrite") { fallbackReason = "query-rewrite"; break; }
    if (t.fallbackReason === "indexing-lag") fallbackReason = "indexing-lag";
  }
  return {
    totalCount: legs.reduce((n, t) => n + (legStatus(t) === "searched" ? t.count : 0), 0),
    tenantsWithHits: legs.filter((t) => t.count > 0).length,
    reliability,
    hotStoreFallback: legs.some((t) => t.hotStoreFallback),
    fallbackReason,
    notSearched: legs.filter((t) => legStatus(t) === "not-searched")
      .map((t) => ({ tenantId: t.tenantId, tenantName: t.tenantName, reason: t.notSearchedReason || NOT_SEARCHED_TIME_BUDGET })),
  };
}

/** The one-line summary a sweep answers with. */
export function sweepSummary(legs: ReadonlyArray<SweepLegLike>): string {
  const r = rollUpSweep(legs);
  const unreached = r.notSearched.length;
  return `Sweep across ${legs.length} tenant(s): ${r.totalCount} matching event(s); ${r.tenantsWithHits} tenant(s) had hits.` +
    (unreached > 0 ? ` ${unreached} tenant(s) ${notSearchedLabel(r.notSearched[0].reason)} — run the sweep for the remaining tenants to complete it.` : "");
}

// ── Completing a sweep: "Search the remaining N tenants" ────────────────────

/** The parts of a sweep response the merge reads and writes. */
export interface SweepResultLike<L extends SweepLegLike = SweepLegLike, R = any> {
  sweep?: boolean;
  logs: R[];
  totalCount: number;
  tenantCounts?: L[];
  executionTime: number;
  aiSummary: string;
  warnings?: string[];
  reliability?: string;
  hotStoreFallback?: boolean;
  fallbackReason?: string | null;
  completeness?: SearchCompleteness | null;
  notSearchedTenants?: Array<{ tenantId: string; tenantName: string; reason: string }>;
}

/** Rows a sweep response carries (the first N of its merged, newest-first rows). */
export const SWEEP_ROWS_RETURNED = 200;

const rowTime = (r: any): number => new Date(r?.timestamp ?? 0).getTime() || 0;

/**
 * Fold a run over a sweep's not-searched tenants into the sweep it completes:
 * ONE combined answer over the original tenant set, in the original order.
 * A tenant the follow-up searched (or failed) replaces its "not searched"
 * entry; a tenant the follow-up did not reach either stays not searched, so
 * the next "Search the remaining N" offers exactly those. Rows are re-merged
 * newest first and capped as the server caps them; every verdict — total,
 * reliability, fallback, completeness — is re-derived from the combined legs
 * by the same rules the server used, never carried over from either half.
 */
export function mergeSweepResults<T extends SweepResultLike>(prev: T, next: T): T {
  const nextLegs = new Map((next.tenantCounts ?? []).map((t) => [t.tenantId, t]));
  const legs = (prev.tenantCounts ?? []).map((t) => (legStatus(t) === "not-searched" && nextLegs.get(t.tenantId)) || t);
  const roll = rollUpSweep(legs);
  const logs = [...(prev.logs ?? []), ...(next.logs ?? [])].sort((a, b) => rowTime(b) - rowTime(a)).slice(0, SWEEP_ROWS_RETURNED);
  return {
    ...prev,
    logs,
    tenantCounts: legs,
    totalCount: roll.totalCount,
    executionTime: (prev.executionTime ?? 0) + (next.executionTime ?? 0),
    aiSummary: sweepSummary(legs),
    warnings: [...(prev.warnings ?? []), ...(next.warnings ?? [])].slice(0, 20),
    reliability: roll.reliability,
    hotStoreFallback: roll.hotStoreFallback,
    fallbackReason: roll.fallbackReason,
    completeness: sweepCompleteness(legs),
    notSearchedTenants: roll.notSearched,
  };
}
