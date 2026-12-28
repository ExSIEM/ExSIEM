/**
 * How complete a search answer is — the receipt Log Search and the ExQL
 * Explorer show beside their count.
 *
 * A long-range search is answered by up to three tiers: Postgres (hot/warm),
 * ClickHouse and the cold archive. The ExQL engine knows when that answer is
 * not the whole one — a tier failed or could not be asked, a read stopped at its
 * row limit, rows could not be evaluated — and says so on its query plan
 * (`incomplete`, `degraded`, `totalCountIsLowerBound`). The ExQL Explorer read
 * some of those fields; Log Search, where most searches are run, dropped the
 * plan and printed "Total Logs: 1" over a 95-day search ClickHouse never
 * answered (EXSIEM-109-011). This turns a plan into one small receipt: the
 * search API returns it, and both pages render it with the same component
 * (client/src/components/SearchCompleteness.tsx).
 *
 * Shared, so the server and the page read a plan by ONE rule. Pure.
 */

/** The parts of an ExQL query plan (server/exqlEngine.ts ExQLResult["plan"]) a receipt reads. */
export interface SearchPlanLike {
  tiers: readonly string[];
  reason: string;
  degraded?: ReadonlyArray<{ tier: string; error: string }>;
  incomplete?: boolean;
  totalCountIsLowerBound?: boolean;
  totalPending?: boolean;
  totalProgress?: { before: string; start: string; counted: number };
}

export interface SearchCompleteness {
  /** The tiers that answered, in the engine's names (hot_warm, clickhouse, cold_parquet). */
  tiers: string[];
  /** The rows are NOT the exhaustive answer for the window asked — never present them as one. */
  partial: boolean;
  /** totalCount is a floor: read it as "at least N". */
  totalIsLowerBound: boolean;
  /**
   * The floor can be completed: the archive holds too many events to count while
   * the page waits, and asking again with `completeTotal` counts them. Present
   * only when true.
   */
  totalPending?: boolean;
  /** Tiers that should have answered and did not, and why. */
  degraded: Array<{ tier: string; error: string }>;
  /** The engine's own account of how the query was answered. */
  reason: string;
  /**
   * A sweep only: tenants whose leg never ran (or never finished) — the time
   * budget ran out first. Their rows are not in the answer at all, so a sweep
   * carrying any is partial whatever every other tenant's tiers said.
   */
  notSearched?: Array<{ tenantName: string; reason: string }>;
  /** A sweep only: tenants whose leg ran and FAILED (status "error") — no answer from them at all (Q20). */
  notAnswered?: Array<{ tenantName: string; error: string }>;
}

/** The receipt for one executed query, or null when the source has no tiered plan (alerts, assets, …). */
export function searchCompleteness(plan: SearchPlanLike | null | undefined): SearchCompleteness | null {
  if (!plan) return null;
  const degraded = (plan.degraded ?? []).map((d) => ({ tier: d.tier, error: d.error }));
  return {
    tiers: [...plan.tiers],
    partial: plan.incomplete === true || degraded.length > 0,
    totalIsLowerBound: plan.totalCountIsLowerBound === true,
    ...(plan.totalPending === true && plan.totalCountIsLowerBound === true ? { totalPending: true } : {}),
    degraded,
    reason: plan.reason,
  };
}

/**
 * A sweep's receipt: the same query run per tenant and summed, so the sum is a
 * floor when any tenant's count is, and the answer is partial when any
 * tenant's is — or when any tenant was not searched at all (`status:
 * "not-searched"`: the sweep's time budget ran out before its leg started or
 * finished), which is named in `notSearched` and in the reason. A tenant leg
 * that THREW (`status: "error"`) answered nothing: it is named in `notAnswered`
 * and makes the sweep partial (Q20 — it used to be ignored, so the receipt read
 * "every tenant's answer is complete" beside `reliability: "partial"`).
 */
export function sweepCompleteness(legs: ReadonlyArray<{ tenantName?: string; completeness?: SearchCompleteness | null; status?: string; notSearchedReason?: string | null; error?: string | null }>): SearchCompleteness | null {
  const withPlan = legs.filter((l) => l.completeness);
  const unreached = legs.filter((l) => l.status === "not-searched")
    .map((l) => ({ tenantName: l.tenantName ?? "tenant", reason: l.notSearchedReason || "time budget reached" }));
  const errored = legs.filter((l) => l.status === "error" || (l.status !== "not-searched" && !!l.error && !l.completeness))
    .map((l) => ({ tenantName: l.tenantName ?? "tenant", error: l.error || "the search failed" }));
  if (withPlan.length === 0 && unreached.length === 0 && errored.length === 0) return null;
  const name = (l: { tenantName?: string }) => `[${l.tenantName ?? "tenant"}]`;
  const short = withPlan.filter((l) => l.completeness!.partial || l.completeness!.totalIsLowerBound);
  const reasons = short.map((l) => `${name(l)} ${l.completeness!.reason}`);
  if (unreached.length > 0) {
    const named = unreached.slice(0, 5).map(name).join(", ") + (unreached.length > 5 ? ` and ${unreached.length - 5} more` : "");
    reasons.unshift(`${unreached.length} of ${legs.length} tenant(s) not searched — ${unreached[0].reason}: ${named}`);
  }
  if (errored.length > 0) {
    const named = errored.slice(0, 5).map((e) => `${name(e)} ${e.error}`).join("; ") + (errored.length > 5 ? ` and ${errored.length - 5} more` : "");
    reasons.unshift(`${errored.length} of ${legs.length} tenant(s) failed and answered nothing: ${named}`);
  }
  return {
    tiers: [...new Set(withPlan.flatMap((l) => l.completeness!.tiers))],
    partial: unreached.length > 0 || errored.length > 0 || short.some((l) => l.completeness!.partial),
    totalIsLowerBound: short.some((l) => l.completeness!.totalIsLowerBound),
    degraded: withPlan.flatMap((l) => l.completeness!.degraded.map((d) => ({ tier: d.tier, error: `${name(l)} ${d.error}` }))),
    reason: reasons.length === 0 ? "every tenant's answer is complete" : reasons.join(" | "),
    ...(unreached.length > 0 ? { notSearched: unreached } : {}),
    ...(errored.length > 0 ? { notAnswered: errored } : {}),
  };
}

/** A tier's name as an analyst reads it. */
export function tierLabel(tier: string): string {
  return tier === "hot_warm" ? "hot/warm (PostgreSQL)" : tier === "clickhouse" ? "ClickHouse" : tier === "cold_parquet" ? "cold archive" : tier;
}
